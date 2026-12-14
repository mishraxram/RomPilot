#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

pub mod first_flight;
pub mod lifeline;

use planner::{validate_plan_invariants, FlashPlan, PlanAction, PlanStep, PlannerError};
use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use thiserror::Error;

const MAX_JOURNAL_FILE_BYTES: u64 = 8 * 1024 * 1024;
static JOURNAL_TMP_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Lifecycle phase recorded in an [`ExecutionJournal`] for each step.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum StepPhase {
    Pending,
    DryRunValidated,
    PreLogged,
    Applied,
    PostVerified,
    Failed,
    Recovered,
}

/// Immutable execution context bound into an [`ExecutionJournal`] to block cross-device or
/// stale-image resume replays (P0-3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JournalContext {
    pub operation_kind: String,
    pub codename: String,
    pub model: String,
    pub sku: Option<String>,
    pub target_fingerprint: Option<String>,
    pub stock_version: Option<String>,
    pub rom_sha256: Option<String>,
}

/// Append-only journal record for a single plan step transition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JournalEntry {
    pub step_id: String,
    pub phase: StepPhase,
    pub detail: String,
}

/// Errors returned when validating or guarding a [`FlashPlan`] execution.
#[derive(Debug, Error)]
pub enum ExecutorError {
    #[error("cannot validate or execute an empty flash plan")]
    EmptyPlan,
    #[error("step '{0}' cannot proceed without complete dry-run safety invariants")]
    DestructiveStepRequiresDryRun(String),
    #[error("explicit plain-language data erasure consent is required before execution (S12)")]
    ConsentRequired,
    #[error("dry-run validation journal cannot be replayed as an execution resume checkpoint")]
    DryRunJournalNotResumable,
    #[error("execution journal context mismatch: {0}")]
    JournalContextMismatch(String),
    #[error("refusing unsafe symlink, oversized, or non-regular journal file at '{0}'")]
    UnsafeJournalFile(String),
    #[error("plan safety invariant failed: {0}")]
    PlanInvariant(#[from] PlannerError),
    #[error("journal persistence error: {0}")]
    JournalIo(#[from] std::io::Error),
    #[error("journal serialization error: {0}")]
    JournalSerialization(#[from] serde_json::Error),
}

/// Ordered audit trail of step validations and transitions, optionally bound to a [`JournalContext`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionJournal {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context: Option<JournalContext>,
    pub entries: Vec<JournalEntry>,
}

impl ExecutionJournal {
    /// Returns the most recent [`StepPhase`] logged for `step_id`, if any.
    pub fn latest_phase(&self, step_id: &str) -> Option<StepPhase> {
        self.entries
            .iter()
            .rev()
            .find(|entry| entry.step_id == step_id)
            .map(|entry| entry.phase)
    }

    /// Rejects dry-run phases and ensures any non-empty journal matches `expected` [`JournalContext`].
    pub fn bind_or_verify_context(&mut self, expected: JournalContext) -> Result<(), String> {
        if self
            .entries
            .iter()
            .any(|entry| entry.phase == StepPhase::DryRunValidated)
        {
            return Err(
                "Refusing to resume from a dry-run journal (DryRunValidated != PostVerified; P0-3)."
                    .to_string(),
            );
        }
        if self.entries.is_empty() && self.context.is_none() {
            self.context = Some(expected);
            return Ok(());
        }
        match &self.context {
            Some(existing) if existing == &expected => Ok(()),
            Some(existing) => Err(format!(
                "Execution journal context mismatch: expected {} / '{}' (rom={:?}), found {} / '{}' (rom={:?}).",
                expected.operation_kind,
                expected.codename,
                expected.rom_sha256,
                existing.operation_kind,
                existing.codename,
                existing.rom_sha256
            )),
            None => Err(
                "Non-empty execution journal lacks immutable context binding; refusing unsafe resume (P0-3)."
                    .to_string(),
            ),
        }
    }

    /// Atomically persists the journal to `path` via a unique `0600` temp file, `sync_all`,
    /// rename, and parent-directory sync without following symlinks.
    pub fn save_atomic(&self, path: &Path) -> Result<(), ExecutorError> {
        match fs::symlink_metadata(path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                    return Err(ExecutorError::UnsafeJournalFile(path.display().to_string()));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(ExecutorError::JournalIo(err)),
        }
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let tmp_path = temp_journal_path(path);
        let json = serde_json::to_string_pretty(self)?;
        let write_result: Result<(), ExecutorError> = (|| {
            let mut opts = OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut file = opts.open(&tmp_path)?;
            file.write_all(json.as_bytes())?;
            file.sync_all()?;
            Ok(())
        })();
        if let Err(err) = write_result {
            let _ = fs::remove_file(&tmp_path);
            return Err(err);
        }
        fs::rename(&tmp_path, path)?;
        sync_parent_dir(path);
        Ok(())
    }

    /// Loads an [`ExecutionJournal`] from disk after rejecting symlinks, special files, and oversized payloads.
    pub fn load_from_path(path: &Path) -> Result<Self, ExecutorError> {
        let link_meta = fs::symlink_metadata(path)?;
        if link_meta.file_type().is_symlink() || !link_meta.file_type().is_file() {
            return Err(ExecutorError::UnsafeJournalFile(path.display().to_string()));
        }
        let file = File::open(path)?;
        let open_meta = file.metadata()?;
        if !open_meta.file_type().is_file() || open_meta.len() > MAX_JOURNAL_FILE_BYTES {
            return Err(ExecutorError::UnsafeJournalFile(path.display().to_string()));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if link_meta.dev() != open_meta.dev() || link_meta.ino() != open_meta.ino() {
                return Err(ExecutorError::UnsafeJournalFile(path.display().to_string()));
            }
        }
        let mut raw = String::new();
        file.take(MAX_JOURNAL_FILE_BYTES + 1)
            .read_to_string(&mut raw)?;
        if raw.len() as u64 > MAX_JOURNAL_FILE_BYTES {
            return Err(ExecutorError::UnsafeJournalFile(path.display().to_string()));
        }
        Ok(serde_json::from_str(&raw)?)
    }
}

/// Driver implementing concrete or simulated execution for each typed [`PlanStep`].
pub trait StepDriver {
    fn check_preconditions(&mut self, step: &PlanStep) -> Result<(), String>;
    fn apply_step(&mut self, step: &PlanStep) -> Result<(), String>;
    fn verify_postcondition(&mut self, step: &PlanStep) -> Result<(), String>;
    fn recover_to_stock(&mut self, failed_step: &PlanStep, reason: &str) -> Result<(), String>;
}

/// Simulated interruption / fault hook for v0.4 Rehearsal testing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InterruptPoint {
    BeforeApply,
    AfterApplyBeforePostVerify,
    ApplyFails,
    PostVerifyFails,
}

/// Optional deterministic interruption target injected into [`execute_plan`] or [`resume_plan`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InjectedInterruption {
    pub step_id: String,
    pub point: InterruptPoint,
}

/// Runtime safety configuration gating plan execution.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionConfig {
    pub erasure_consent_granted: bool,
    pub inject: Option<InjectedInterruption>,
}

/// Outcome of running or resuming a [`FlashPlan`] under the journaled state machine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum ExecutorOutcome {
    Completed {
        steps_verified: usize,
        journal: ExecutionJournal,
    },
    Interrupted {
        step_id: String,
        phase: StepPhase,
        journal: ExecutionJournal,
    },
    AbortedCleanly {
        step_id: String,
        reason: String,
        journal: ExecutionJournal,
    },
    RecoveredToStock {
        step_id: String,
        reason: String,
        journal: ExecutionJournal,
    },
}

/// Validates every step's safety invariants and records pre/post entries in dry-run mode.
///
/// No transport or flashing operation is performed.
pub fn dry_run_validate(plan: &FlashPlan) -> Result<ExecutionJournal, ExecutorError> {
    if plan.steps.is_empty() {
        return Err(ExecutorError::EmptyPlan);
    }

    let mut entries = Vec::with_capacity(plan.steps.len() * 2);

    for step in &plan.steps {
        let has_empty_precondition = step.preconditions.iter().any(|p| p.trim().is_empty());
        let missing_preconditions = step.preconditions.is_empty() || has_empty_precondition;
        let missing_postcondition = step.postcondition.trim().is_empty();
        let missing_recovery = step.on_failure.trim().is_empty();

        if step.id.trim().is_empty()
            || missing_preconditions
            || missing_postcondition
            || missing_recovery
        {
            return Err(ExecutorError::DestructiveStepRequiresDryRun(
                step.id.clone(),
            ));
        }

        entries.push(JournalEntry {
            step_id: step.id.clone(),
            phase: StepPhase::PreLogged,
            detail: format!(
                "dry-run checked {} precondition(s) (destructive={})",
                step.preconditions.len(),
                step.destructive
            ),
        });
        entries.push(JournalEntry {
            step_id: step.id.clone(),
            phase: StepPhase::DryRunValidated,
            detail: format!("dry-run validated postcondition: {}", step.postcondition),
        });
    }

    validate_plan_invariants(plan)?;
    Ok(ExecutionJournal {
        context: Some(JournalContext {
            operation_kind: "dry_run_validate".to_string(),
            codename: plan.codename.clone(),
            model: String::new(),
            sku: None,
            target_fingerprint: None,
            stock_version: None,
            rom_sha256: None,
        }),
        entries,
    })
}

/// Executes `plan` from the beginning with a fresh [`ExecutionJournal`].
pub fn execute_plan(
    plan: &FlashPlan,
    driver: &mut dyn StepDriver,
    config: &ExecutionConfig,
    journal_path: Option<&Path>,
) -> Result<ExecutorOutcome, ExecutorError> {
    resume_plan(
        plan,
        driver,
        ExecutionJournal::default(),
        config,
        journal_path,
    )
}

/// Resumes `plan` from an existing [`ExecutionJournal`], skipping `PostVerified` steps and
/// recovering to stock if a destructive post-flash step fails or cannot verify.
pub fn resume_plan(
    plan: &FlashPlan,
    driver: &mut dyn StepDriver,
    mut journal: ExecutionJournal,
    config: &ExecutionConfig,
    journal_path: Option<&Path>,
) -> Result<ExecutorOutcome, ExecutorError> {
    let _dry_run = dry_run_validate(plan)?;
    let expected_ctx = JournalContext {
        operation_kind: "plan".to_string(),
        codename: plan.codename.clone(),
        model: String::new(),
        sku: None,
        target_fingerprint: None,
        stock_version: None,
        rom_sha256: None,
    };
    if journal
        .entries
        .iter()
        .any(|entry| entry.phase == StepPhase::DryRunValidated)
    {
        return Err(ExecutorError::DryRunJournalNotResumable);
    }
    if let Err(reason) = journal.bind_or_verify_context(expected_ctx) {
        return Err(ExecutorError::JournalContextMismatch(reason));
    }
    let has_destructive = plan.steps.iter().any(|s| s.destructive);
    if has_destructive && !config.erasure_consent_granted {
        return Err(ExecutorError::ConsentRequired);
    }

    let mut steps_verified = 0usize;
    let mut flash_started_previously = plan.steps.iter().any(|s| {
        s.action == PlanAction::FlashVerifiedRom
            && matches!(
                journal.latest_phase(&s.id),
                Some(StepPhase::Applied | StepPhase::PostVerified | StepPhase::Failed)
            )
    });

    for step in &plan.steps {
        match journal.latest_phase(&step.id) {
            Some(StepPhase::PostVerified) => {
                steps_verified += 1;
                continue;
            }
            Some(StepPhase::Recovered) => {
                return Ok(ExecutorOutcome::RecoveredToStock {
                    step_id: step.id.clone(),
                    reason: "Prior run already recovered this step to stock.".to_string(),
                    journal,
                });
            }
            Some(StepPhase::Applied) => {
                // Interrupted after apply before post-verification: verify or recover cleanly.
                if is_injected(config, &step.id, InterruptPoint::PostVerifyFails) {
                    return handle_step_failure(
                        step,
                        "Simulated post-verification failure after interruption.",
                        flash_started_previously || step.action == PlanAction::FlashVerifiedRom,
                        driver,
                        &mut journal,
                        journal_path,
                    );
                }

                match driver.verify_postcondition(step) {
                    Ok(()) => {
                        record_phase(
                            &mut journal,
                            &step.id,
                            StepPhase::PostVerified,
                            format!("Resumed and verified postcondition: {}", step.postcondition),
                            journal_path,
                        )?;
                        steps_verified += 1;
                        continue;
                    }
                    Err(err) => {
                        return handle_step_failure(
                            step,
                            &err,
                            flash_started_previously || step.action == PlanAction::FlashVerifiedRom,
                            driver,
                            &mut journal,
                            journal_path,
                        );
                    }
                }
            }
            None
            | Some(
                StepPhase::Pending
                | StepPhase::DryRunValidated
                | StepPhase::PreLogged
                | StepPhase::Failed,
            ) => {}
        }

        if let Err(err) = driver.check_preconditions(step) {
            return handle_step_failure(
                step,
                &err,
                flash_started_previously,
                driver,
                &mut journal,
                journal_path,
            );
        }

        record_phase(
            &mut journal,
            &step.id,
            StepPhase::PreLogged,
            format!("Preconditions checked for {:?}", step.action),
            journal_path,
        )?;

        if is_injected(config, &step.id, InterruptPoint::BeforeApply) {
            return Ok(ExecutorOutcome::Interrupted {
                step_id: step.id.clone(),
                phase: StepPhase::PreLogged,
                journal,
            });
        }

        if is_injected(config, &step.id, InterruptPoint::ApplyFails) {
            let triggered_flash =
                flash_started_previously || step.action == PlanAction::FlashVerifiedRom;
            return handle_step_failure(
                step,
                "Simulated fault during step execution.",
                triggered_flash,
                driver,
                &mut journal,
                journal_path,
            );
        }

        if let Err(err) = driver.apply_step(step) {
            let triggered_flash =
                flash_started_previously || step.action == PlanAction::FlashVerifiedRom;
            return handle_step_failure(
                step,
                &err,
                triggered_flash,
                driver,
                &mut journal,
                journal_path,
            );
        }

        if step.action == PlanAction::FlashVerifiedRom {
            flash_started_previously = true;
        }

        record_phase(
            &mut journal,
            &step.id,
            StepPhase::Applied,
            format!("Applied {:?}", step.action),
            journal_path,
        )?;

        if is_injected(config, &step.id, InterruptPoint::AfterApplyBeforePostVerify) {
            return Ok(ExecutorOutcome::Interrupted {
                step_id: step.id.clone(),
                phase: StepPhase::Applied,
                journal,
            });
        }

        if is_injected(config, &step.id, InterruptPoint::PostVerifyFails) {
            return handle_step_failure(
                step,
                "Simulated post-verification failure.",
                flash_started_previously,
                driver,
                &mut journal,
                journal_path,
            );
        }

        if let Err(err) = driver.verify_postcondition(step) {
            return handle_step_failure(
                step,
                &err,
                flash_started_previously,
                driver,
                &mut journal,
                journal_path,
            );
        }

        record_phase(
            &mut journal,
            &step.id,
            StepPhase::PostVerified,
            format!("Verified postcondition: {}", step.postcondition),
            journal_path,
        )?;
        steps_verified += 1;
    }

    Ok(ExecutorOutcome::Completed {
        steps_verified,
        journal,
    })
}

fn handle_step_failure(
    step: &PlanStep,
    reason: &str,
    needs_stock_recovery: bool,
    driver: &mut dyn StepDriver,
    journal: &mut ExecutionJournal,
    journal_path: Option<&Path>,
) -> Result<ExecutorOutcome, ExecutorError> {
    record_phase(
        journal,
        &step.id,
        StepPhase::Failed,
        reason.to_string(),
        journal_path,
    )?;

    if needs_stock_recovery || step.action == PlanAction::VerifyBoot {
        match driver.recover_to_stock(step, reason) {
            Ok(()) => {
                record_phase(
                    journal,
                    &step.id,
                    StepPhase::Recovered,
                    format!(
                        "Recovered device to verified stock image after failure in '{}'",
                        step.id
                    ),
                    journal_path,
                )?;
                return Ok(ExecutorOutcome::RecoveredToStock {
                    step_id: step.id.clone(),
                    reason: reason.to_string(),
                    journal: journal.clone(),
                });
            }
            Err(rec_err) => {
                return Ok(ExecutorOutcome::AbortedCleanly {
                    step_id: step.id.clone(),
                    reason: format!("{reason}; stock recovery reported: {rec_err}"),
                    journal: journal.clone(),
                });
            }
        }
    }

    Ok(ExecutorOutcome::AbortedCleanly {
        step_id: step.id.clone(),
        reason: reason.to_string(),
        journal: journal.clone(),
    })
}

fn record_phase(
    journal: &mut ExecutionJournal,
    step_id: &str,
    phase: StepPhase,
    detail: String,
    journal_path: Option<&Path>,
) -> Result<(), ExecutorError> {
    journal.entries.push(JournalEntry {
        step_id: step_id.to_string(),
        phase,
        detail,
    });
    if let Some(path) = journal_path {
        journal.save_atomic(path)?;
    }
    Ok(())
}

fn is_injected(config: &ExecutionConfig, step_id: &str, point: InterruptPoint) -> bool {
    matches!(
        &config.inject,
        Some(inj) if inj.step_id == step_id && inj.point == point
    )
}

fn temp_journal_path(path: &Path) -> PathBuf {
    let seq = JOURNAL_TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let mut os = path.as_os_str().to_os_string();
    os.push(format!(".{}.{seq}.tmp", std::process::id()));
    PathBuf::from(os)
}

fn sync_parent_dir(path: &Path) {
    #[cfg(unix)]
    if let Some(parent) = path.parent() {
        if let Ok(dir) = File::open(parent) {
            let _ = dir.sync_all();
        }
    }
    #[cfg(not(unix))]
    let _ = path;
}

pub(crate) fn format_vault_error_without_host_paths(err: &vault::VaultError) -> String {
    match err {
        vault::VaultError::UnsafeFileType(_) => {
            "unsafe symlink or non-regular file rejected".to_string()
        }
        vault::VaultError::TruncatedFile { expected, actual } => {
            format!("truncated artifact (expected {expected} bytes, got {actual})")
        }
        vault::VaultError::HashMismatch { expected, actual } => {
            format!("SHA-256 mismatch (expected {expected}, got {actual})")
        }
        vault::VaultError::MissingStockRestore(_) => {
            "missing verified stock restore image on disk (S4)".to_string()
        }
        vault::VaultError::Io(io_err) => format!("local artifact I/O error ({:?})", io_err.kind()),
        other => other.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::{
        execute_plan, resume_plan, ExecutionConfig, ExecutionJournal, ExecutorError,
        ExecutorOutcome, InjectedInterruption, InterruptPoint, StepDriver, StepPhase,
    };
    use planner::{build_plan, FlashPlan, PlanAction, PlanStep};
    use probe::{DeviceProfile, TransportMode};
    use std::collections::BTreeMap;
    use verdict::Verdict;

    #[derive(Default)]
    struct MockDriver {
        unlocked: bool,
        rom_flashed: bool,
        recovered: bool,
        fail_post_verify_for: Option<String>,
    }

    impl StepDriver for MockDriver {
        fn check_preconditions(&mut self, _step: &PlanStep) -> Result<(), String> {
            Ok(())
        }

        fn apply_step(&mut self, step: &PlanStep) -> Result<(), String> {
            match step.action {
                PlanAction::RequireUserUnlockConfirm => self.unlocked = true,
                PlanAction::FlashVerifiedRom => self.rom_flashed = true,
                PlanAction::VerifyPreflight
                | PlanAction::VerifyStockRestore
                | PlanAction::VerifyBoot => {}
            }
            Ok(())
        }

        fn verify_postcondition(&mut self, step: &PlanStep) -> Result<(), String> {
            if self.fail_post_verify_for.as_deref() == Some(step.id.as_str()) {
                return Err("injected postcondition failure".to_string());
            }
            match step.action {
                PlanAction::RequireUserUnlockConfirm if !self.unlocked => {
                    Err("bootloader still locked".to_string())
                }
                PlanAction::FlashVerifiedRom if !self.rom_flashed => {
                    Err("ROM checksum unverified".to_string())
                }
                _ => Ok(()),
            }
        }

        fn recover_to_stock(
            &mut self,
            _failed_step: &PlanStep,
            _reason: &str,
        ) -> Result<(), String> {
            self.recovered = true;
            Ok(())
        }
    }

    fn supported_plan(unlocked: bool) -> FlashPlan {
        let profile = DeviceProfile {
            codename: "sim-device".to_string(),
            model: "RomPilot Sim Phone".to_string(),
            sku: Some("SIM-01".to_string()),
            android_version: Some("16".to_string()),
            security_patch: Some("2026-10-05".to_string()),
            bootloader_unlocked: Some(unlocked),
            battery_percent: Some(85),
            ab_slots: Some(true),
            anti_rollback_index: Some(1),
            transport_mode: TransportMode::UsbAdb,
            properties: BTreeMap::new(),
        };
        let verdict = Verdict::Supported {
            evidence: Vec::new(),
        };
        build_plan(&profile, &verdict).expect("supported fixture should produce plan")
    }

    #[test]
    fn dry_run_validate_rejects_empty_plan() {
        let plan = FlashPlan {
            codename: "sim-device".to_string(),
            steps: Vec::new(),
        };
        assert!(matches!(
            super::dry_run_validate(&plan),
            Err(ExecutorError::EmptyPlan)
        ));
    }

    #[test]
    fn dry_run_validate_rejects_missing_preconditions_or_postcondition() {
        let plan = FlashPlan {
            codename: "sim-device".to_string(),
            steps: vec![PlanStep {
                id: "flash-rom".to_string(),
                action: PlanAction::FlashVerifiedRom,
                preconditions: Vec::new(),
                postcondition: "ROM flashed".to_string(),
                on_failure: "Restore stock".to_string(),
                needs_user: true,
                destructive: true,
                interrupt_safe: false,
            }],
        };

        assert!(matches!(
            super::dry_run_validate(&plan),
            Err(ExecutorError::DestructiveStepRequiresDryRun(ref id)) if id == "flash-rom"
        ));
    }

    #[test]
    fn dry_run_validate_records_pre_and_post_without_executing() {
        let plan = supported_plan(true);
        let journal = super::dry_run_validate(&plan).expect("valid plan should pass dry-run");
        assert_eq!(journal.entries.len(), plan.steps.len() * 2);
        assert!(journal.entries.iter().all(
            |entry| entry.phase != StepPhase::Applied && entry.phase != StepPhase::PostVerified
        ));
        assert_eq!(journal.entries[0].phase, StepPhase::PreLogged);
        assert_eq!(journal.entries[1].phase, StepPhase::DryRunValidated);

        // Passing a dry-run journal into resume_plan must fail closed (P0-3).
        let mut driver = MockDriver::default();
        assert!(matches!(
            resume_plan(
                &plan,
                &mut driver,
                journal,
                &ExecutionConfig {
                    erasure_consent_granted: true,
                    inject: None,
                },
                None,
            ),
            Err(ExecutorError::DryRunJournalNotResumable)
        ));
    }

    #[test]
    fn executor_requires_erasure_consent_and_persists_resumable_journal() {
        let plan = supported_plan(false);
        let mut driver = MockDriver::default();

        // S12: refuse destructive plan without consent.
        assert!(matches!(
            execute_plan(&plan, &mut driver, &ExecutionConfig::default(), None),
            Err(ExecutorError::ConsentRequired)
        ));

        let journal_path =
            std::env::temp_dir().join(format!("rompilot-exec-journal-{}.json", std::process::id()));
        let _ = std::fs::remove_file(&journal_path);

        // Interrupt mid-flash (after Applied, before PostVerified) and persist journal.
        let interrupt_cfg = ExecutionConfig {
            erasure_consent_granted: true,
            inject: Some(InjectedInterruption {
                step_id: "flash-verified-rom".to_string(),
                point: InterruptPoint::AfterApplyBeforePostVerify,
            }),
        };
        let interrupted = execute_plan(&plan, &mut driver, &interrupt_cfg, Some(&journal_path))
            .expect("interruption returns Interrupted outcome");
        assert!(matches!(
            interrupted,
            ExecutorOutcome::Interrupted {
                ref step_id,
                phase: StepPhase::Applied,
                ..
            } if step_id == "flash-verified-rom"
        ));

        let loaded = ExecutionJournal::load_from_path(&journal_path).expect("journal loads");
        let resumed = resume_plan(
            &plan,
            &mut driver,
            loaded,
            &ExecutionConfig {
                erasure_consent_granted: true,
                inject: None,
            },
            Some(&journal_path),
        )
        .expect("resume completes cleanly");
        assert!(matches!(
            resumed,
            ExecutorOutcome::Completed {
                steps_verified: 5,
                ..
            }
        ));

        // Simulate post-verify failure on flash -> must recover to stock.
        let mut recover_driver = MockDriver {
            fail_post_verify_for: Some("flash-verified-rom".to_string()),
            ..MockDriver::default()
        };
        let recovered = execute_plan(
            &plan,
            &mut recover_driver,
            &ExecutionConfig {
                erasure_consent_granted: true,
                inject: None,
            },
            None,
        )
        .expect("failure during flash recovers to stock");
        assert!(matches!(
            recovered,
            ExecutorOutcome::RecoveredToStock { ref step_id, .. } if step_id == "flash-verified-rom"
        ));
        assert!(recover_driver.recovered);

        let _ = std::fs::remove_file(&journal_path);
    }
}
