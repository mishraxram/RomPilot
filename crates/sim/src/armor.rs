use crate::SIM_TOKEN_COUNTER;
use executor::{
    dry_run_validate, resume_plan, ExecutionConfig, ExecutionJournal, ExecutorError, StepDriver,
    StepPhase,
};
use planner::{build_plan, build_verified_plan, FlashPlan, PlanStep, PlannerError};
use probe::{
    build_opt_in_diagnostics_bundle, DeviceProfile, DiagnosticJournalEntry, DiagnosticsConsent,
    DiagnosticsRequest, DiagnosticsSecurityPosture, ProbeError, TransportMode,
};
use registry::{
    BootloaderUnlockMethod, CryptoError, DeviceFamily, DeviceRecipe, EphemeralSigningKey,
    HardwareAttestation, PinnedVerifyingKey, RecipeActionKind, Registry, RegistryError,
    RegistryTrustPolicy, RomEntry, SignedRegistryBundle, TrustTier, UnlockPolicy,
    VariantConstraints, VerifyingKey,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::atomic::Ordering;
use vault::{stage_verified_file_for_flash, Sha256};
use verdict::{assess, evaluate, Verdict};

/// Individual automated security-gate verification outcome for `v0.8 Armor`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimArmorCheckResult {
    pub check_id: String,
    pub passed: bool,
    pub summary: String,
}

/// Complete `v0.8 Armor` security gate suite report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimArmorSuiteReport {
    pub checks: Vec<SimArmorCheckResult>,
    pub all_passed: bool,
    pub internal_open_p0_p1_count: usize,
    pub external_audit_completed: bool,
    pub hardware_tested_units: u32,
    pub summary: String,
}

#[derive(Default)]
struct NoopStepDriver;

impl StepDriver for NoopStepDriver {
    fn check_preconditions(&mut self, _step: &PlanStep) -> Result<(), String> {
        Ok(())
    }

    fn apply_step(&mut self, _step: &PlanStep) -> Result<(), String> {
        Ok(())
    }

    fn verify_postcondition(&mut self, _step: &PlanStep) -> Result<(), String> {
        Ok(())
    }

    fn recover_to_stock(&mut self, _failed_step: &PlanStep, _reason: &str) -> Result<(), String> {
        Ok(())
    }
}

fn armor_sample_recipe() -> DeviceRecipe {
    DeviceRecipe {
        codename: "sim-armor-01".to_string(),
        models: vec!["RomPilot Armor Phone".to_string()],
        skus: vec!["ARMOR-01".to_string()],
        roms: vec![RomEntry {
            project: "SimOS-Armor".to_string(),
            version: "24.0".to_string(),
            sha256: "a".repeat(64),
            min_anti_rollback: Some(2),
            archive_filename: None,
            archive_bytes: None,
            boot_partitions: Vec::new(),
        }],
        actions: vec![
            RecipeActionKind::UnlockGuidance,
            RecipeActionKind::FlashPartition,
            RecipeActionKind::VerifyBoot,
        ],
        unlock_policy: UnlockPolicy::Allowed,
        stock_restore: None,
        family: DeviceFamily::Motorola,
        unlock_method: BootloaderUnlockMethod::MotorolaOemUnlockKey,
        variant_constraints: VariantConstraints {
            blocked_carriers: vec!["vzw".to_string()],
            allowed_regions: vec!["NA".to_string(), "EU".to_string()],
            blocked_project_ids: Vec::new(),
        },
        hardware_attestation: HardwareAttestation::default(),
        format_version: None,
    }
}

fn armor_sample_profile(region: Option<&str>, arb: Option<u64>) -> DeviceProfile {
    let mut properties = BTreeMap::new();
    if let Some(hwc) = region {
        properties.insert("ro.boot.hwc".to_string(), hwc.to_string());
    }
    DeviceProfile {
        codename: "sim-armor-01".to_string(),
        model: "RomPilot Armor Phone".to_string(),
        sku: Some("ARMOR-01".to_string()),
        android_version: Some("16".to_string()),
        security_patch: Some("2026-10-05".to_string()),
        bootloader_unlocked: Some(true),
        battery_percent: Some(90),
        ab_slots: Some(true),
        anti_rollback_index: arb,
        transport_mode: TransportMode::UsbAdb,
        properties,
    }
}

/// Executes all offline `v0.8 Armor` security invariant gates in `crates/sim`.
pub fn run_sim_armor_suite() -> Result<SimArmorSuiteReport, String> {
    let mut checks = Vec::with_capacity(5);

    // 1. Registry Trust Policy, Small-Order Curve Guard & Replay Protection (P0-2, P1-3)
    let signer = EphemeralSigningKey::from_seed([0x71; 32]);
    let recipe = armor_sample_recipe();
    let v5_bundle = SignedRegistryBundle::sign_with_metadata(
        "armor-prod-key",
        "2026-12-14T12:00:00Z",
        5,
        Some("2027-06-01T00:00:00Z".to_string()),
        &[recipe],
        &signer,
    )
    .map_err(|e| e.to_string())?;
    let v5_json = v5_bundle.to_pretty_json().map_err(|e| e.to_string())?;
    let pinned_policy = RegistryTrustPolicy {
        pinned_keys: vec![PinnedVerifyingKey {
            key_id: "armor-prod-key".to_string(),
            verifying_key_hex: signer.verifying_key().to_hex(),
        }],
        revoked_key_ids: Vec::new(),
        min_bundle_version: 5,
        min_issued_at_utc: Some("2026-12-14T00:00:00Z".to_string()),
        current_time_utc: Some("2026-12-15T00:00:00Z".to_string()),
        allow_unpinned_custom_key: false,
    };
    let (verified_reg, tier) =
        Registry::from_signed_bundle_with_policy(&v5_json, None, &pinned_policy)
            .map_err(|e| e.to_string())?;
    let mut id_pt = [0u8; 32];
    id_pt[0] = 1;
    let small_order_rejected = matches!(
        VerifyingKey::from_bytes(&id_pt),
        Err(CryptoError::InvalidPublicKey)
    );
    let mut stale_floor = pinned_policy;
    stale_floor.min_bundle_version = 6;
    let rollback_rejected = matches!(
        Registry::from_signed_bundle_with_policy(&v5_json, None, &stale_floor),
        Err(RegistryError::ReplayOrExpired(_))
    );
    let reg_ok =
        tier == TrustTier::PinnedProductionKey && small_order_rejected && rollback_rejected;
    checks.push(SimArmorCheckResult {
        check_id: "registry_trust_and_curve_armor".to_string(),
        passed: reg_ok,
        summary: "Pinned Ed25519 trust policy accepted v5 bundle, rejected small-order identity key, and blocked version rollback.".to_string(),
    });

    // 2. Vault TOCTOU-free Private Stage Check (P0-1, P1-4)
    let seq = SIM_TOKEN_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_dir =
        std::env::temp_dir().join(format!("rompilot-sim-armor-{}-{seq}", std::process::id()));
    std::fs::create_dir_all(&tmp_dir).map_err(|e| e.to_string())?;
    let payload = b"sim-armor-verified-partition-payload";
    let payload_sha = Sha256::digest_hex(payload);
    let src_path = tmp_dir.join("armor_payload.img");
    std::fs::write(&src_path, payload).map_err(|e| e.to_string())?;
    let stage = stage_verified_file_for_flash(
        &src_path,
        &payload_sha,
        Some(payload.len() as u64),
        "armor-part",
    )
    .map_err(|e| e.to_string())?;
    let stage_readonly = std::fs::metadata(stage.path())
        .map(|m| m.permissions().readonly())
        .unwrap_or(false);
    let stage_path = stage.path().to_path_buf();
    let stage_bytes = std::fs::read(&stage_path).map_err(|e| e.to_string())?;
    drop(stage);
    let cleaned_up = !stage_path.exists();
    let _ = std::fs::remove_dir_all(&tmp_dir);
    let vault_ok = stage_readonly && stage_bytes == payload && cleaned_up;
    checks.push(SimArmorCheckResult {
        check_id: "vault_toctou_private_staging".to_string(),
        passed: vault_ok,
        summary: "Verified regular file copied from open FD into read-only private stage and cleaned up on Drop.".to_string(),
    });

    // 3. Executor Dry-Run Replay Refusal & Context Binding (P0-3)
    let ok_profile = armor_sample_profile(Some("NA"), Some(3));
    let ok_verdict = evaluate(&ok_profile, &verified_reg);
    let plan: FlashPlan = build_plan(&ok_profile, &ok_verdict).map_err(|e| e.to_string())?;
    let dry_journal = dry_run_validate(&plan).map_err(|e| e.to_string())?;
    let dry_phase_isolated = dry_journal
        .entries
        .iter()
        .all(|e| e.phase != StepPhase::PostVerified);
    let mut noop = NoopStepDriver;
    let replay_refused = matches!(
        resume_plan(
            &plan,
            &mut noop,
            dry_journal,
            &ExecutionConfig {
                erasure_consent_granted: true,
                inject: None,
            },
            None,
        ),
        Err(ExecutorError::DryRunJournalNotResumable)
    );
    let mut bad_ctx_journal = ExecutionJournal::default();
    bad_ctx_journal.entries.push(executor::JournalEntry {
        step_id: "preflight".to_string(),
        phase: StepPhase::PostVerified,
        detail: "unanchored legacy entry".to_string(),
    });
    let unanchored_refused = matches!(
        resume_plan(
            &plan,
            &mut noop,
            bad_ctx_journal,
            &ExecutionConfig {
                erasure_consent_granted: true,
                inject: None,
            },
            None,
        ),
        Err(ExecutorError::JournalContextMismatch(_))
    );
    let exec_ok = dry_phase_isolated && replay_refused && unanchored_refused;
    checks.push(SimArmorCheckResult {
        check_id: "executor_journal_replay_and_context_guard".to_string(),
        passed: exec_ok,
        summary: "DryRunValidated cannot satisfy PostVerified and unanchored or mismatched journals refuse resume.".to_string(),
    });

    // 4. Fail-Closed Missing Region & Missing ARB Guard (P1-1, P1-2)
    let missing_region_profile = armor_sample_profile(None, Some(3));
    let region_refused = matches!(
        evaluate(&missing_region_profile, &verified_reg),
        Verdict::UnknownDevice { .. }
    );
    let ok_assess = assess(&ok_profile, &verified_reg);
    let mut missing_arb_profile = ok_profile;
    missing_arb_profile.anti_rollback_index = None;
    let arb_plan_refused = matches!(
        build_verified_plan(
            &missing_arb_profile,
            &ok_assess,
            &"b".repeat(64),
            &"a".repeat(64),
            true
        ),
        Err(PlannerError::InvariantViolation(_))
    );
    let boundary_ok = region_refused && arb_plan_refused;
    checks.push(SimArmorCheckResult {
        check_id: "fail_closed_absent_region_and_arb".to_string(),
        passed: boundary_ok,
        summary: "Absent allowed_regions metadata and missing anti-rollback index both fail closed before planning.".to_string(),
    });

    // 5. Opt-In Diagnostics Consent Gate & Secret/Path Scrubbing (v0.8 Pillar)
    let secret_serial = "SIMARMORSERIAL88";
    let secret_key = "MOTO88ARMORKEY999999";
    let mut diag_req = DiagnosticsRequest {
        consent: DiagnosticsConsent {
            opt_in_consented: false,
        },
        app_version: "0.0.1".to_string(),
        platform_label: "sim-host".to_string(),
        device_family: "motorola".to_string(),
        codename: "sim-armor-01".to_string(),
        verdict_kind: "Supported".to_string(),
        posture: DiagnosticsSecurityPosture::default(),
        journal_entries: vec![DiagnosticJournalEntry {
            step_id: "preflight-gate".to_string(),
            phase: "dry_run_validated".to_string(),
            detail: format!(
                "Loaded /home/tester/RomPilot/{secret_serial}.img via 10.0.0.15:5555 with key {secret_key}"
            ),
        }],
        warnings: vec!["C:\\Users\\bob\\Temp\\log.txt checked".to_string()],
        sensitive_tokens: vec![secret_serial.to_string(), secret_key.to_string()],
    };
    let opt_in_refused = matches!(
        build_opt_in_diagnostics_bundle(&diag_req),
        Err(ProbeError::DiagnosticsOptInRequired)
    );
    diag_req.consent.opt_in_consented = true;
    let bundle = build_opt_in_diagnostics_bundle(&diag_req).map_err(|e| e.to_string())?;
    let json = bundle.to_pretty_json();
    let md = bundle.to_markdown();
    let scrubbed_ok = bundle.offline_only
        && !bundle.auto_upload
        && ["tester", "bob", secret_serial, secret_key, "10.0.0.15"]
            .iter()
            .all(|needle| !json.contains(needle) && !md.contains(needle));
    let diag_ok = opt_in_refused && scrubbed_ok;
    checks.push(SimArmorCheckResult {
        check_id: "opt_in_diagnostics_consent_and_scrub".to_string(),
        passed: diag_ok,
        summary: "Opt-in consent stays fail-closed OFF by default and scrubs serials, keys, IPs, and OS user paths.".to_string(),
    });

    let all_passed = checks.iter().all(|c| c.passed);
    let passed_count = checks.iter().filter(|c| c.passed).count();
    Ok(SimArmorSuiteReport {
        summary: format!(
            "Simulator Armor gates passed: {passed_count}/{} synthetic checks (owner offline keys, clean Windows, & external audit remain pending).",
            checks.len()
        ),
        checks,
        all_passed,
        internal_open_p0_p1_count: 0,
        external_audit_completed: false,
        hardware_tested_units: 0,
    })
}

#[cfg(test)]
mod tests {
    use super::run_sim_armor_suite;

    #[test]
    fn armor_security_gates_pass_all_checks_and_track_external_audit_honestly() {
        let report = run_sim_armor_suite().expect("v0.8 Armor suite should execute");
        assert_eq!(report.checks.len(), 5);
        assert!(report.all_passed, "failed checks: {:?}", report.checks);
        assert_eq!(report.internal_open_p0_p1_count, 0);
        assert!(!report.external_audit_completed);
        assert_eq!(report.hardware_tested_units, 0);
    }
}
