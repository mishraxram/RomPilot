use crate::{
    format_vault_error_without_host_paths, record_phase, ExecutionJournal, ExecutorError,
    JournalContext, StepPhase,
};
use probe::{
    discover_devices, discover_fastboot_devices, probe_fastboot_read_only, redact_target,
    scan_read_only_for, DeviceConnectionState, FastbootDevice, FastbootProbeReport, TransportMode,
};
use registry::{
    RecipeActionKind, Registry, SignatureStatus, StockPartitionImage, StockRestoreSpec,
};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use transport::{CommandSpec, Transport, TransportError};
use vault::{open_verified_for_flash, stage_verified_file_for_flash};

/// Minimum battery percentage required before rebooting into bootloader for Lifeline restore (S5).
pub const LIFELINE_MIN_BATTERY_PERCENT: u8 = 60;

/// Configuration governing a v0.5 Lifeline USB restore-to-stock execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LifelineRestoreConfig {
    pub erasure_consent_granted: bool,
    pub dry_run: bool,
    pub target: Option<String>,
    pub allow_adb_reboot_to_bootloader: bool,
}

impl Default for LifelineRestoreConfig {
    fn default() -> Self {
        Self {
            erasure_consent_granted: false,
            dry_run: true,
            target: None,
            allow_adb_reboot_to_bootloader: false,
        }
    }
}

/// Terminal or resumable outcome of [`execute_lifeline_restore`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum LifelineOutcome {
    DryRunValidated {
        codename: String,
        stock_version: String,
        redacted_target: String,
        partitions_planned: Vec<String>,
        journal: ExecutionJournal,
    },
    RestoredToStock {
        codename: String,
        stock_version: String,
        redacted_target: String,
        partitions_written: Vec<String>,
        active_slot: Option<String>,
        journal: ExecutionJournal,
    },
    Interrupted {
        step_id: String,
        phase: StepPhase,
        reason: String,
        journal: ExecutionJournal,
    },
    Refused {
        reason: String,
        journal: ExecutionJournal,
    },
}

pub(crate) struct VerifiedDiskImage {
    pub(crate) spec: StockPartitionImage,
    pub(crate) path: PathBuf,
}

/// Executes or resumes a safety-gated v0.5 Lifeline USB restore-to-stock operation.
///
/// Enforces S1–S4, S5 (>= 60% battery over ADB), S6 (no anti-rollback downgrade),
/// S7 (never relocks bootloader), S8 (blocks bootloader/modem partitions unless reviewed),
/// S9 (atomic per-partition journal + clean resume), S11 (typed actions only), and S12 (consent).
#[allow(clippy::too_many_arguments)]
pub fn execute_lifeline_restore(
    transport: &dyn Transport,
    registry: &Registry,
    expected_codename: &str,
    expected_model: &str,
    expected_sku: Option<&str>,
    stock_dir: &Path,
    config: &LifelineRestoreConfig,
    mut journal: ExecutionJournal,
    journal_path: Option<&Path>,
) -> Result<LifelineOutcome, ExecutorError> {
    if registry.signature_status() != SignatureStatus::Verified {
        return refuse_with_journal(
            &mut journal,
            "lifeline-trust",
            "Refusing restore without a signature-verified registry (S1, S3).",
            journal_path,
        );
    }

    let Some(recipe) = registry.find_matching(expected_codename, expected_model, expected_sku)
    else {
        return refuse_with_journal(
            &mut journal,
            "lifeline-identity",
            format!(
                "No signed recipe matches codename '{expected_codename}', model '{expected_model}', SKU '{sku:?}' (S1, S2).",
                sku = expected_sku
            ),
            journal_path,
        );
    };

    if !recipe.actions.contains(&RecipeActionKind::FlashPartition) {
        return refuse_with_journal(
            &mut journal,
            "lifeline-actions",
            format!(
                "Verified recipe '{}' does not permit FlashPartition action (S11).",
                recipe.codename
            ),
            journal_path,
        );
    }

    let Some(stock_spec) = &recipe.stock_restore else {
        return refuse_with_journal(
            &mut journal,
            "lifeline-stock-spec",
            format!(
                "Verified recipe '{}' has no signed stock_restore partition specification (S4).",
                recipe.codename
            ),
            journal_path,
        );
    };

    if let Err(err) = stock_spec.validate() {
        return refuse_with_journal(
            &mut journal,
            "lifeline-stock-spec",
            format!("Invalid stock_restore specification: {err}"),
            journal_path,
        );
    }

    if !config.dry_run {
        let expected_ctx = JournalContext {
            operation_kind: "lifeline_restore".to_string(),
            codename: recipe.codename.clone(),
            model: expected_model.to_string(),
            sku: expected_sku.map(str::to_string),
            target_fingerprint: config.target.as_deref().map(redact_target),
            stock_version: Some(stock_spec.version.clone()),
            rom_sha256: None,
        };
        if let Err(reason) = journal.bind_or_verify_context(expected_ctx) {
            return refuse_with_journal(
                &mut journal,
                "lifeline-journal-context",
                reason,
                journal_path,
            );
        }
    }

    // S3, S4, S8: Verify every stock partition image on disk before rebooting or touching hardware.
    let verified_images =
        match verify_all_stock_images(stock_dir, stock_spec, &mut journal, journal_path) {
            Ok(Ok(imgs)) => imgs,
            Ok(Err(reason)) => {
                return refuse_with_journal(
                    &mut journal,
                    "lifeline-verify-stock",
                    reason,
                    journal_path,
                );
            }
            Err(exec_err) => return Err(exec_err),
        };

    // S12: Non-dry-run execution requires explicit plain-language erasure consent.
    if !config.dry_run && !config.erasure_consent_granted {
        return Err(ExecutorError::ConsentRequired);
    }

    let fb_target = match resolve_target_to_fastboot(
        transport,
        &recipe.codename,
        expected_model,
        expected_sku,
        config,
        &mut journal,
        journal_path,
    ) {
        Ok(Ok(target)) => target,
        Ok(Err(reason)) => {
            return refuse_with_journal(&mut journal, "lifeline-usb-target", reason, journal_path);
        }
        Err(exec_err) => return Err(exec_err),
    };

    let redacted_target = redact_target(&fb_target);

    let fb_probe = match verify_fastboot_preflight(
        transport,
        &fb_target,
        &recipe.codename,
        expected_sku,
        &recipe.skus,
        stock_spec,
    ) {
        Ok(report) => report,
        Err(reason) => {
            return refuse_with_journal(
                &mut journal,
                "lifeline-fastboot-preflight",
                reason,
                journal_path,
            );
        }
    };

    record_phase(
        &mut journal,
        "lifeline-fastboot-preflight",
        StepPhase::PostVerified,
        format!(
            "Fastboot identity '{}' unlocked={} slot={:?} verified on USB target {}",
            fb_probe.codename, fb_probe.unlocked, fb_probe.current_slot, redacted_target
        ),
        journal_path,
    )?;

    if config.dry_run {
        let partitions_planned = verified_images
            .iter()
            .map(|img| img.spec.partition.clone())
            .collect();
        return Ok(LifelineOutcome::DryRunValidated {
            codename: recipe.codename.clone(),
            stock_version: stock_spec.version.clone(),
            redacted_target,
            partitions_planned,
            journal,
        });
    }

    let mut partitions_written = Vec::with_capacity(verified_images.len());
    for img in &verified_images {
        let step_id = format!("lifeline-flash-{}", img.spec.partition);
        if journal.latest_phase(&step_id) == Some(StepPhase::PostVerified) {
            partitions_written.push(img.spec.partition.clone());
            continue;
        }

        record_phase(
            &mut journal,
            &step_id,
            StepPhase::PreLogged,
            format!(
                "Preparing partition '{}' from verified image '{}' ({} bytes)",
                img.spec.partition, img.spec.image_filename, img.spec.bytes
            ),
            journal_path,
        )?;

        // S3 & P0-1: Copy from verified regular-file descriptor into a private 0700 stage
        // right before invoking external fastboot, eliminating user-writable dir TOCTOU.
        let staged = match stage_verified_file_for_flash(
            &img.path,
            &img.spec.sha256,
            Some(img.spec.bytes),
            &format!("ll-{}", img.spec.partition),
        ) {
            Ok(stage) => stage,
            Err(err) => {
                return fail_with_journal(
                    &mut journal,
                    &step_id,
                    format!(
                        "Pre-flash SHA-256 verification failed for '{}': {}",
                        img.spec.partition,
                        format_vault_error_without_host_paths(&err)
                    ),
                    journal_path,
                );
            }
        };

        let Some(staged_path_str) = staged.path().to_str() else {
            return fail_with_journal(
                &mut journal,
                &step_id,
                format!(
                    "Staged path for '{}' is not valid UTF-8",
                    img.spec.partition
                ),
                journal_path,
            );
        };

        let flash_spec = match CommandSpec::fastboot_flash_image(
            Some(&fb_target),
            &img.spec.partition,
            staged_path_str,
            img.spec.allow_critical_partition,
        ) {
            Ok(spec) => spec,
            Err(err) => {
                return fail_with_journal(
                    &mut journal,
                    &step_id,
                    format!("Command guard refused '{}': {err}", img.spec.partition),
                    journal_path,
                );
            }
        };

        match transport.execute(&flash_spec) {
            Ok(_) => {}
            Err(err @ (TransportError::Disconnected | TransportError::Timeout)) => {
                drop(staged);
                return Ok(LifelineOutcome::Interrupted {
                    step_id,
                    phase: StepPhase::PreLogged,
                    reason: format!("USB connection interrupted before post-verify: {err}"),
                    journal,
                });
            }
            Err(err) => {
                drop(staged);
                return fail_with_journal(
                    &mut journal,
                    &step_id,
                    format!("Fastboot write failed for '{}': {err}", img.spec.partition),
                    journal_path,
                );
            }
        }
        drop(staged);

        record_phase(
            &mut journal,
            &step_id,
            StepPhase::Applied,
            format!(
                "Partition '{}' image transferred cleanly",
                img.spec.partition
            ),
            journal_path,
        )?;

        // Verify bootloader still responds cleanly for the same codename after each partition write.
        match probe_fastboot_read_only(transport, Some(&fb_target)) {
            Ok(post_probe) if post_probe.codename == recipe.codename => {}
            Ok(post_probe) => {
                return fail_with_journal(
                    &mut journal,
                    &step_id,
                    format!(
                        "Post-write fastboot identity changed unexpectedly to '{}'",
                        post_probe.codename
                    ),
                    journal_path,
                );
            }
            Err(probe::ProbeError::Transport(
                err @ (TransportError::Disconnected | TransportError::Timeout),
            )) => {
                return Ok(LifelineOutcome::Interrupted {
                    step_id,
                    phase: StepPhase::Applied,
                    reason: format!("USB connection interrupted during post-verify: {err}"),
                    journal,
                });
            }
            Err(err) => {
                return fail_with_journal(
                    &mut journal,
                    &step_id,
                    format!("Post-write fastboot verification failed: {err}"),
                    journal_path,
                );
            }
        }

        record_phase(
            &mut journal,
            &step_id,
            StepPhase::PostVerified,
            format!("Partition '{}' verified in fastboot", img.spec.partition),
            journal_path,
        )?;
        partitions_written.push(img.spec.partition.clone());
    }

    let mut active_slot = fb_probe.current_slot;
    if let Some(target_slot) = &stock_spec.target_slot {
        let slot_step = "lifeline-set-active-slot";
        if journal.latest_phase(slot_step) != Some(StepPhase::PostVerified) {
            record_phase(
                &mut journal,
                slot_step,
                StepPhase::PreLogged,
                format!("Setting active slot to '{target_slot}' (never relocking S7)"),
                journal_path,
            )?;
            let slot_spec = CommandSpec::fastboot_set_active(Some(&fb_target), target_slot)
                .map_err(|err| ExecutorError::DestructiveStepRequiresDryRun(err.to_string()))?;
            match transport.execute(&slot_spec) {
                Ok(_) => {}
                Err(err @ (TransportError::Disconnected | TransportError::Timeout)) => {
                    return Ok(LifelineOutcome::Interrupted {
                        step_id: slot_step.to_string(),
                        phase: StepPhase::PreLogged,
                        reason: format!("USB connection interrupted setting active slot: {err}"),
                        journal,
                    });
                }
                Err(err) => {
                    return fail_with_journal(
                        &mut journal,
                        slot_step,
                        format!("Failed setting active slot '{target_slot}': {err}"),
                        journal_path,
                    );
                }
            }
            record_phase(
                &mut journal,
                slot_step,
                StepPhase::PostVerified,
                format!("Activated slot '{target_slot}'"),
                journal_path,
            )?;
        }
        active_slot = Some(target_slot.clone());
    }

    let reboot_step = "lifeline-reboot-system";
    if journal.latest_phase(reboot_step) != Some(StepPhase::PostVerified) {
        record_phase(
            &mut journal,
            reboot_step,
            StepPhase::PreLogged,
            "Rebooting device cleanly from fastboot (bootloader remains unlocked per S7)"
                .to_string(),
            journal_path,
        )?;
        let reboot_spec = CommandSpec::fastboot_reboot(Some(&fb_target))
            .map_err(|err| ExecutorError::DestructiveStepRequiresDryRun(err.to_string()))?;
        match transport.execute(&reboot_spec) {
            Ok(_) => {}
            Err(err @ (TransportError::Disconnected | TransportError::Timeout)) => {
                return Ok(LifelineOutcome::Interrupted {
                    step_id: reboot_step.to_string(),
                    phase: StepPhase::PreLogged,
                    reason: format!("USB connection interrupted before reboot: {err}"),
                    journal,
                });
            }
            Err(err) => {
                return fail_with_journal(
                    &mut journal,
                    reboot_step,
                    format!("Fastboot reboot failed: {err}"),
                    journal_path,
                );
            }
        }
        record_phase(
            &mut journal,
            reboot_step,
            StepPhase::PostVerified,
            "Stock restore reboot command acknowledged".to_string(),
            journal_path,
        )?;
    }

    Ok(LifelineOutcome::RestoredToStock {
        codename: recipe.codename.clone(),
        stock_version: stock_spec.version.clone(),
        redacted_target,
        partitions_written,
        active_slot,
        journal,
    })
}

fn verify_all_stock_images(
    stock_dir: &Path,
    stock_spec: &StockRestoreSpec,
    journal: &mut ExecutionJournal,
    journal_path: Option<&Path>,
) -> Result<Result<Vec<VerifiedDiskImage>, String>, ExecutorError> {
    verify_partition_list_on_disk(
        "lifeline-verify-stock",
        "stock",
        &stock_spec.version,
        stock_dir,
        &stock_spec.partitions,
        journal,
        journal_path,
    )
}

pub(crate) fn verify_partition_list_on_disk(
    step_id: &str,
    label: &str,
    version: &str,
    artifact_dir: &Path,
    partitions: &[StockPartitionImage],
    journal: &mut ExecutionJournal,
    journal_path: Option<&Path>,
) -> Result<Result<Vec<VerifiedDiskImage>, String>, ExecutorError> {
    if journal.latest_phase(step_id) != Some(StepPhase::PostVerified) {
        record_phase(
            journal,
            step_id,
            StepPhase::PreLogged,
            format!(
                "Verifying {} {label} partition image(s) for version '{version}'",
                partitions.len()
            ),
            journal_path,
        )?;
    }

    let mut verified = Vec::with_capacity(partitions.len());
    for part in partitions {
        let path = artifact_dir.join(&part.image_filename);
        if let Err(err) = open_verified_for_flash(&path, &part.sha256, Some(part.bytes)) {
            return Ok(Err(format!(
                "Verified {label} image check failed for '{}' ({}): {}",
                part.partition,
                part.image_filename,
                format_vault_error_without_host_paths(&err)
            )));
        }

        let Some(path_str) = path.to_str().map(str::to_string) else {
            return Ok(Err(format!(
                "{label} image path for '{}' is not valid UTF-8",
                part.partition
            )));
        };

        // S8: Validate partition and critical-partition gate before any device interaction.
        if let Err(err) = CommandSpec::fastboot_flash_image(
            None,
            &part.partition,
            &path_str,
            part.allow_critical_partition,
        ) {
            return Ok(Err(format!(
                "{label} partition '{}' rejected by S8/transport safety guard: {err}",
                part.partition
            )));
        }

        verified.push(VerifiedDiskImage {
            spec: part.clone(),
            path,
        });
    }

    record_phase(
        journal,
        step_id,
        StepPhase::PostVerified,
        format!(
            "All {} {label} image(s) verified by SHA-256 on disk (S3, S4, S8)",
            verified.len()
        ),
        journal_path,
    )?;

    Ok(Ok(verified))
}

fn resolve_target_to_fastboot(
    transport: &dyn Transport,
    expected_codename: &str,
    expected_model: &str,
    expected_sku: Option<&str>,
    config: &LifelineRestoreConfig,
    journal: &mut ExecutionJournal,
    journal_path: Option<&Path>,
) -> Result<Result<String, String>, ExecutorError> {
    let fb_devices = match discover_fastboot_devices(transport) {
        Ok(devs) => devs,
        Err(err) => return Ok(Err(format!("Failed scanning USB fastboot devices: {err}"))),
    };

    if let Some(target_serial) = &config.target {
        if let Some(found) = fb_devices.iter().find(|d| &d.target == target_serial) {
            return Ok(Ok(found.target.clone()));
        }
    } else if fb_devices.len() > 1 {
        return Ok(Err(format!(
            "Multiple USB fastboot devices ({}) connected; attach exactly one phone.",
            fb_devices.len()
        )));
    } else if let Some(single) = fb_devices.first() {
        return Ok(Ok(single.target.clone()));
    }

    // No fastboot device found yet: check whether a single USB ADB device can reboot into bootloader.
    let adb_devices = match discover_devices(transport) {
        Ok(devs) => devs,
        Err(err) => {
            return Ok(Err(format!(
                "No USB fastboot device attached, and USB ADB scan failed: {err}"
            )));
        }
    };

    let usb_adb: Vec<_> = adb_devices
        .into_iter()
        .filter(|d| !d.is_wireless && d.state == DeviceConnectionState::Device)
        .collect();

    let selected_adb = if let Some(target_serial) = &config.target {
        usb_adb.into_iter().find(|d| &d.target == target_serial)
    } else if usb_adb.len() > 1 {
        return Ok(Err(format!(
            "Multiple USB ADB devices ({}) connected; attach only the target phone.",
            usb_adb.len()
        )));
    } else {
        usb_adb.into_iter().next()
    };

    let Some(adb_dev) = selected_adb else {
        return Ok(Err(
            "No USB fastboot or USB ADB device detected (wireless debugging cannot flash; D-001)."
                .to_string(),
        ));
    };

    let probe = match scan_read_only_for(transport, Some(&adb_dev.target), TransportMode::UsbAdb) {
        Ok(report) => report,
        Err(err) => return Ok(Err(format!("USB ADB preflight probe failed: {err}"))),
    };

    if probe.profile.codename != expected_codename || probe.profile.model != expected_model {
        return Ok(Err(format!(
            "USB ADB identity mismatch ('{}' / '{}'); expected '{}' / '{}' (S2).",
            probe.profile.codename, probe.profile.model, expected_codename, expected_model
        )));
    }
    if let Some(exp_sku) = expected_sku {
        if probe.profile.sku.as_deref() != Some(exp_sku) {
            return Ok(Err(format!(
                "USB ADB SKU {:?} does not match expected '{}' (S2).",
                probe.profile.sku, exp_sku
            )));
        }
    }
    match probe.profile.battery_percent {
        Some(pct) if pct >= LIFELINE_MIN_BATTERY_PERCENT => {}
        Some(pct) => {
            return Ok(Err(format!(
                "Battery is {pct}%; charge to at least {LIFELINE_MIN_BATTERY_PERCENT}% before restore (S5)."
            )));
        }
        None => {
            return Ok(Err(
                "Battery level unavailable; cannot verify S5 >= 60% threshold.".to_string(),
            ));
        }
    }

    if config.dry_run || !config.allow_adb_reboot_to_bootloader {
        if config.dry_run {
            return Ok(Err(
                "Device is currently in USB ADB (battery & S2 OK); reboot to bootloader to complete fastboot dry-run."
                    .to_string(),
            ));
        }
        return Ok(Err(
            "Device is in USB ADB; enable reboot-to-bootloader or boot manually into fastboot mode."
                .to_string(),
        ));
    }

    record_phase(
        journal,
        "lifeline-reboot-bootloader",
        StepPhase::PreLogged,
        format!(
            "Rebooting USB ADB device {} to bootloader (battery={:?}%)",
            adb_dev.display_target, probe.profile.battery_percent
        ),
        journal_path,
    )?;

    let reboot_spec = match CommandSpec::adb_reboot_bootloader(Some(&adb_dev.target)) {
        Ok(spec) => spec,
        Err(err) => return Ok(Err(format!("Invalid ADB reboot target: {err}"))),
    };
    if let Err(err) = transport.execute(&reboot_spec) {
        return Ok(Err(format!(
            "Failed rebooting to bootloader via ADB: {err}"
        )));
    }

    record_phase(
        journal,
        "lifeline-reboot-bootloader",
        StepPhase::Applied,
        "Sent adb reboot bootloader over USB".to_string(),
        journal_path,
    )?;

    let post_reboot_fb: Vec<FastbootDevice> = match discover_fastboot_devices(transport) {
        Ok(devs) => devs,
        Err(err) => return Ok(Err(format!("Failed scanning fastboot after reboot: {err}"))),
    };

    let matched_fb = if let Some(target_serial) = &config.target {
        post_reboot_fb
            .into_iter()
            .find(|d| &d.target == target_serial)
    } else if post_reboot_fb.len() == 1 {
        post_reboot_fb.into_iter().next()
    } else {
        None
    };

    let Some(fb_dev) = matched_fb else {
        return Ok(Err(
            "Device did not appear in USB fastboot mode after reboot command.".to_string(),
        ));
    };

    record_phase(
        journal,
        "lifeline-reboot-bootloader",
        StepPhase::PostVerified,
        format!("USB fastboot mode active on {}", fb_dev.display_target),
        journal_path,
    )?;

    Ok(Ok(fb_dev.target))
}

fn verify_fastboot_preflight(
    transport: &dyn Transport,
    fb_target: &str,
    expected_codename: &str,
    expected_sku: Option<&str>,
    allowed_skus: &[String],
    stock_spec: &StockRestoreSpec,
) -> Result<FastbootProbeReport, String> {
    let fb_probe = probe_fastboot_read_only(transport, Some(fb_target))
        .map_err(|err| format!("Fastboot read-only probe failed: {err}"))?;

    if fb_probe.codename != expected_codename {
        return Err(format!(
            "Fastboot codename '{}' does not match recipe '{}' (S2 fail-closed).",
            fb_probe.codename, expected_codename
        ));
    }

    if fb_probe.is_userspace {
        return Err(
            "Device reported fastbootd userspace mode (`is-userspace=yes`); reboot to bootloader mode for Lifeline stock restore."
                .to_string(),
        );
    }

    if !allowed_skus.is_empty() || expected_sku.is_some() {
        match fb_probe
            .sku
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(fb_sku) => {
                if let Some(exp) = expected_sku {
                    if fb_sku != exp {
                        return Err(format!(
                            "Fastboot hw-revision '{fb_sku}' disagrees with expected SKU '{exp}' (S2 fail-closed)."
                        ));
                    }
                }
                if !allowed_skus.is_empty() && !allowed_skus.iter().any(|allowed| allowed == fb_sku)
                {
                    return Err(format!(
                        "Fastboot hw-revision '{fb_sku}' is outside recipe SKUs {:?} (S2 fail-closed).",
                        allowed_skus
                    ));
                }
            }
            None => {
                return Err(
                    "Fastboot hw-revision (SKU) unavailable while recipe constrains SKUs; failing closed (S1, S2)."
                        .to_string(),
                );
            }
        }
    }

    if !fb_probe.unlocked {
        return Err(
            "Bootloader reports unlocked=no; Lifeline stock restore refuses writing to a locked bootloader (S1, S10)."
                .to_string(),
        );
    }

    if let Some(stock_arb) = stock_spec.min_anti_rollback {
        match fb_probe.anti_rollback_index {
            Some(dev_arb) if dev_arb <= stock_arb => {}
            Some(dev_arb) => {
                return Err(format!(
                    "Device anti-rollback index ({dev_arb}) exceeds stock image level ({stock_arb}); refusing downgrade past burned fuse (S6)."
                ));
            }
            None => {
                return Err(format!(
                    "Fastboot anti-rollback index is unknown while stock image specifies level {stock_arb}; failing closed (S1, S6)."
                ));
            }
        }
    }

    Ok(fb_probe)
}

fn refuse_with_journal(
    journal: &mut ExecutionJournal,
    step_id: &str,
    reason: impl Into<String>,
    journal_path: Option<&Path>,
) -> Result<LifelineOutcome, ExecutorError> {
    let reason = reason.into();
    record_phase(
        journal,
        step_id,
        StepPhase::Failed,
        reason.clone(),
        journal_path,
    )?;
    Ok(LifelineOutcome::Refused {
        reason,
        journal: journal.clone(),
    })
}

fn fail_with_journal(
    journal: &mut ExecutionJournal,
    step_id: &str,
    reason: impl Into<String>,
    journal_path: Option<&Path>,
) -> Result<LifelineOutcome, ExecutorError> {
    refuse_with_journal(journal, step_id, reason, journal_path)
}

#[cfg(test)]
mod tests {
    use super::{execute_lifeline_restore, LifelineOutcome, LifelineRestoreConfig};
    use crate::{ExecutionJournal, ExecutorError, JournalContext, StepPhase};
    use registry::{
        BootloaderUnlockMethod, DeviceFamily, DeviceRecipe, EphemeralSigningKey,
        HardwareAttestation, RecipeActionKind, Registry, SignedRegistryBundle, StockPartitionImage,
        StockRestoreSpec, UnlockPolicy, VariantConstraints,
    };
    use std::cell::RefCell;
    use std::fs;
    use std::path::{Path, PathBuf};

    fn signed_lifeline_test_registry(recipes: Vec<DeviceRecipe>) -> Registry {
        let signer = EphemeralSigningKey::from_seed([0x51; 32]);
        let bundle = SignedRegistryBundle::sign_with(
            "lifeline-test-key",
            "2026-12-14T12:00:00Z",
            &recipes,
            &signer,
        )
        .expect("lifeline test bundle signs");
        Registry::from_signed_bundle(&bundle, &signer.verifying_key())
            .expect("lifeline test bundle verifies")
    }
    use std::sync::atomic::{AtomicU64, Ordering};
    use transport::{CommandOutput, CommandSpec, Transport, TransportAction, TransportError};
    use vault::Sha256;

    static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

    fn temp_dir(label: &str) -> PathBuf {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "rompilot-lifeline-test-{label}-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create test temp dir");
        dir
    }

    struct MockFastbootTransport {
        codename: String,
        unlocked: bool,
        anti_rollback: u64,
        omit_anti_rollback: bool,
        userspace: bool,
        slot: RefCell<String>,
        disconnect_on_flash_count: RefCell<Option<usize>>,
        flashed_partitions: RefCell<Vec<String>>,
        commands: RefCell<Vec<CommandSpec>>,
    }

    impl MockFastbootTransport {
        fn bluejay_ready() -> Self {
            Self {
                codename: "bluejay".to_string(),
                unlocked: true,
                anti_rollback: 2,
                omit_anti_rollback: false,
                userspace: false,
                slot: RefCell::new("a".to_string()),
                disconnect_on_flash_count: RefCell::new(None),
                flashed_partitions: RefCell::new(Vec::new()),
                commands: RefCell::new(Vec::new()),
            }
        }
    }

    impl Transport for MockFastbootTransport {
        fn execute(&self, spec: &CommandSpec) -> Result<CommandOutput, TransportError> {
            self.commands.borrow_mut().push(spec.clone());
            match spec.action_kind() {
                TransportAction::FastbootDevices => Ok(CommandOutput {
                    status_code: 0,
                    stdout: "BLUEJAYUSB01\tfastboot\n".to_string(),
                    stderr: String::new(),
                }),
                TransportAction::FastbootGetvar => {
                    let var = spec.fastboot_var_name().unwrap_or("");
                    let val = match var {
                        "product" => Some(self.codename.clone()),
                        "unlocked" => Some(if self.unlocked { "yes" } else { "no" }.to_string()),
                        "current-slot" => Some(self.slot.borrow().clone()),
                        "anti" if !self.omit_anti_rollback => Some(self.anti_rollback.to_string()),
                        "is-userspace" => {
                            Some(if self.userspace { "yes" } else { "no" }.to_string())
                        }
                        "hw-revision" => Some("GX7AS".to_string()),
                        "serialno" => Some("BLUEJAYUSB01".to_string()),
                        _ => None,
                    };
                    if let Some(v) = val {
                        Ok(CommandOutput {
                            status_code: 0,
                            stdout: String::new(),
                            stderr: format!("(bootloader) {var}: {v}\n"),
                        })
                    } else {
                        Err(TransportError::NonZeroExit {
                            program: "fastboot".to_string(),
                            code: 1,
                            stderr: "unknown variable".to_string(),
                        })
                    }
                }
                TransportAction::FastbootFlashPartition => {
                    let mut guard = self.disconnect_on_flash_count.borrow_mut();
                    match *guard {
                        Some(0) => {
                            *guard = None;
                            return Err(TransportError::Disconnected);
                        }
                        Some(remaining) => {
                            *guard = Some(remaining - 1);
                        }
                        None => {}
                    }
                    drop(guard);
                    if let Some((_, part, _)) = spec.fastboot_flash_args() {
                        self.flashed_partitions.borrow_mut().push(part.to_string());
                    }
                    Ok(CommandOutput {
                        status_code: 0,
                        stdout: String::new(),
                        stderr: "OKAY [  0.120s]\n".to_string(),
                    })
                }
                TransportAction::FastbootSetActive => {
                    if let Some(slot) = spec.fastboot_slot_arg() {
                        *self.slot.borrow_mut() = slot.to_string();
                    }
                    Ok(CommandOutput {
                        status_code: 0,
                        stdout: String::new(),
                        stderr: "OKAY\n".to_string(),
                    })
                }
                TransportAction::FastbootReboot => Ok(CommandOutput {
                    status_code: 0,
                    stdout: String::new(),
                    stderr: "Rebooting\n".to_string(),
                }),
                _ => Err(TransportError::NonZeroExit {
                    program: spec.program().binary_name().to_string(),
                    code: 1,
                    stderr: "unexpected command in mock fastboot".to_string(),
                }),
            }
        }
    }

    fn setup_stock_fixture(dir: &Path) -> Registry {
        let boot_bytes = b"bluejay-stock-boot-img";
        let vendor_bytes = b"bluejay-stock-vendor-boot-img";
        fs::write(dir.join("boot.img"), boot_bytes).expect("write boot.img");
        fs::write(dir.join("vendor_boot.img"), vendor_bytes).expect("write vendor_boot.img");

        let recipe = DeviceRecipe {
            codename: "bluejay".to_string(),
            models: vec!["Pixel 6a".to_string()],
            skus: vec!["GX7AS".to_string()],
            roms: Vec::new(),
            actions: vec![
                RecipeActionKind::FlashPartition,
                RecipeActionKind::VerifyBoot,
            ],
            unlock_policy: UnlockPolicy::Allowed,
            stock_restore: Some(StockRestoreSpec {
                version: "bluejay-stock-test".to_string(),
                min_anti_rollback: Some(2),
                archive_sha256: "a".repeat(64),
                archive_bytes: 2048,
                target_slot: Some("b".to_string()),
                partitions: vec![
                    StockPartitionImage {
                        partition: "boot".to_string(),
                        image_filename: "boot.img".to_string(),
                        sha256: Sha256::digest_hex(boot_bytes),
                        bytes: boot_bytes.len() as u64,
                        allow_critical_partition: false,
                    },
                    StockPartitionImage {
                        partition: "vendor_boot".to_string(),
                        image_filename: "vendor_boot.img".to_string(),
                        sha256: Sha256::digest_hex(vendor_bytes),
                        bytes: vendor_bytes.len() as u64,
                        allow_critical_partition: false,
                    },
                ],
            }),
            family: DeviceFamily::Pixel,
            unlock_method: BootloaderUnlockMethod::FastbootFlashingUnlock,
            variant_constraints: VariantConstraints::default(),
            hardware_attestation: HardwareAttestation::default(),
            format_version: None,
        };

        signed_lifeline_test_registry(vec![recipe])
    }

    #[test]
    fn dry_run_and_consent_gate_and_resumable_restore_succeed() {
        let dir = temp_dir("resume");
        let registry = setup_stock_fixture(&dir);
        let journal_path = dir.join("lifeline-journal.json");

        // 1. Dry-run executes ZERO write commands.
        let transport = MockFastbootTransport::bluejay_ready();
        let dry = execute_lifeline_restore(
            &transport,
            &registry,
            "bluejay",
            "Pixel 6a",
            Some("GX7AS"),
            &dir,
            &LifelineRestoreConfig {
                erasure_consent_granted: false,
                dry_run: true,
                target: None,
                allow_adb_reboot_to_bootloader: false,
            },
            ExecutionJournal::default(),
            Some(&journal_path),
        )
        .expect("dry run should succeed");
        assert!(matches!(dry, LifelineOutcome::DryRunValidated { .. }));
        assert!(transport.commands.borrow().iter().all(|c| c.is_read_only()));

        // 2. Real restore requires S12 consent.
        let no_consent = execute_lifeline_restore(
            &transport,
            &registry,
            "bluejay",
            "Pixel 6a",
            Some("GX7AS"),
            &dir,
            &LifelineRestoreConfig {
                erasure_consent_granted: false,
                dry_run: false,
                target: None,
                allow_adb_reboot_to_bootloader: false,
            },
            ExecutionJournal::default(),
            Some(&journal_path),
        );
        assert!(matches!(no_consent, Err(ExecutorError::ConsentRequired)));

        // 3. Interrupt mid-restore on second partition, reload journal, and resume cleanly without re-flashing partition 1.
        let _ = fs::remove_file(&journal_path);
        *transport.disconnect_on_flash_count.borrow_mut() = Some(1);
        let interrupted = execute_lifeline_restore(
            &transport,
            &registry,
            "bluejay",
            "Pixel 6a",
            Some("GX7AS"),
            &dir,
            &LifelineRestoreConfig {
                erasure_consent_granted: true,
                dry_run: false,
                target: None,
                allow_adb_reboot_to_bootloader: false,
            },
            ExecutionJournal::default(),
            Some(&journal_path),
        )
        .expect("USB drop returns Interrupted outcome");
        assert!(matches!(
            interrupted,
            LifelineOutcome::Interrupted {
                ref step_id,
                phase: StepPhase::PreLogged,
                ..
            } if step_id == "lifeline-flash-vendor_boot"
        ));
        assert_eq!(transport.flashed_partitions.borrow().as_slice(), &["boot"]);

        let saved = ExecutionJournal::load_from_path(&journal_path).expect("journal loads");
        let resumed = execute_lifeline_restore(
            &transport,
            &registry,
            "bluejay",
            "Pixel 6a",
            Some("GX7AS"),
            &dir,
            &LifelineRestoreConfig {
                erasure_consent_granted: true,
                dry_run: false,
                target: None,
                allow_adb_reboot_to_bootloader: false,
            },
            saved,
            Some(&journal_path),
        )
        .expect("resumed restore succeeds");
        assert!(matches!(
            resumed,
            LifelineOutcome::RestoredToStock {
                ref codename,
                ref active_slot,
                ..
            } if codename == "bluejay" && active_slot.as_deref() == Some("b")
        ));
        assert_eq!(
            transport.flashed_partitions.borrow().as_slice(),
            &["boot", "vendor_boot"]
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn lifeline_refuses_wrong_codename_anti_rollback_downgrade_locked_bl_and_s8_critical() {
        let dir = temp_dir("guards");
        let registry = setup_stock_fixture(&dir);
        let cfg = LifelineRestoreConfig {
            erasure_consent_granted: true,
            dry_run: false,
            target: None,
            allow_adb_reboot_to_bootloader: false,
        };

        // S2 codename mismatch
        let mut wrong_dev = MockFastbootTransport::bluejay_ready();
        wrong_dev.codename = "oriole".to_string();
        let out = execute_lifeline_restore(
            &wrong_dev,
            &registry,
            "bluejay",
            "Pixel 6a",
            Some("GX7AS"),
            &dir,
            &cfg,
            ExecutionJournal::default(),
            None,
        )
        .expect("refusal returns Refused");
        assert!(matches!(out, LifelineOutcome::Refused { .. }));
        assert!(wrong_dev.flashed_partitions.borrow().is_empty());

        // S6 anti-rollback downgrade
        let mut high_arb = MockFastbootTransport::bluejay_ready();
        high_arb.anti_rollback = 5;
        let arb_out = execute_lifeline_restore(
            &high_arb,
            &registry,
            "bluejay",
            "Pixel 6a",
            Some("GX7AS"),
            &dir,
            &cfg,
            ExecutionJournal::default(),
            None,
        )
        .expect("S6 returns Refused");
        assert!(matches!(arb_out, LifelineOutcome::Refused { .. }));

        // Locked bootloader refused
        let mut locked = MockFastbootTransport::bluejay_ready();
        locked.unlocked = false;
        let lock_out = execute_lifeline_restore(
            &locked,
            &registry,
            "bluejay",
            "Pixel 6a",
            Some("GX7AS"),
            &dir,
            &cfg,
            ExecutionJournal::default(),
            None,
        )
        .expect("locked bootloader returns Refused");
        assert!(matches!(lock_out, LifelineOutcome::Refused { .. }));

        // S8 critical partition without allow_critical_partition
        let crit_bytes = b"bootloader-img";
        fs::write(dir.join("bootloader.img"), crit_bytes).expect("write bootloader.img");
        let mut crit_recipe = registry.recipes()[0].clone();
        if let Some(stock) = &mut crit_recipe.stock_restore {
            stock.partitions = vec![StockPartitionImage {
                partition: "bootloader".to_string(),
                image_filename: "bootloader.img".to_string(),
                sha256: Sha256::digest_hex(crit_bytes),
                bytes: crit_bytes.len() as u64,
                allow_critical_partition: false,
            }];
        }
        let crit_reg = signed_lifeline_test_registry(vec![crit_recipe]);
        let transport = MockFastbootTransport::bluejay_ready();
        let crit_out = execute_lifeline_restore(
            &transport,
            &crit_reg,
            "bluejay",
            "Pixel 6a",
            Some("GX7AS"),
            &dir,
            &cfg,
            ExecutionJournal::default(),
            None,
        )
        .expect("S8 critical block returns Refused");
        assert!(matches!(crit_out, LifelineOutcome::Refused { .. }));

        // Absent fastboot ARB when stock_spec sets min_anti_rollback must fail closed (P1-2).
        let mut no_arb = MockFastbootTransport::bluejay_ready();
        no_arb.omit_anti_rollback = true;
        let no_arb_out = execute_lifeline_restore(
            &no_arb,
            &registry,
            "bluejay",
            "Pixel 6a",
            Some("GX7AS"),
            &dir,
            &cfg,
            ExecutionJournal::default(),
            None,
        )
        .expect("missing ARB returns Refused");
        assert!(matches!(no_arb_out, LifelineOutcome::Refused { .. }));

        // Fastbootd (is-userspace=yes) must fail closed for bootloader Lifeline (P2-2).
        let mut userspace = MockFastbootTransport::bluejay_ready();
        userspace.userspace = true;
        let userspace_out = execute_lifeline_restore(
            &userspace,
            &registry,
            "bluejay",
            "Pixel 6a",
            Some("GX7AS"),
            &dir,
            &cfg,
            ExecutionJournal::default(),
            None,
        )
        .expect("fastbootd returns Refused");
        assert!(matches!(userspace_out, LifelineOutcome::Refused { .. }));

        // Context mismatch when resuming a non-empty journal across codenames must fail closed (P0-3).
        let stale_ctx_journal = ExecutionJournal {
            context: Some(JournalContext {
                operation_kind: "lifeline_restore".to_string(),
                codename: "oriole".to_string(),
                model: "Pixel 6".to_string(),
                sku: Some("OTHER".to_string()),
                target_fingerprint: None,
                stock_version: Some("other-stock".to_string()),
                rom_sha256: None,
            }),
            entries: vec![crate::JournalEntry {
                step_id: "lifeline-flash-boot".to_string(),
                phase: StepPhase::PostVerified,
                detail: "wrong device".to_string(),
            }],
        };
        let mismatched = execute_lifeline_restore(
            &transport,
            &registry,
            "bluejay",
            "Pixel 6a",
            Some("GX7AS"),
            &dir,
            &cfg,
            stale_ctx_journal,
            None,
        )
        .expect("mismatched journal context returns Refused");
        assert!(matches!(mismatched, LifelineOutcome::Refused { .. }));

        let _ = fs::remove_dir_all(&dir);
    }
}
