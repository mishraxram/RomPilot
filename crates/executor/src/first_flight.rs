use crate::lifeline::{
    execute_lifeline_restore, verify_partition_list_on_disk, LifelineOutcome,
    LifelineRestoreConfig, VerifiedDiskImage, LIFELINE_MIN_BATTERY_PERCENT,
};
use crate::{
    format_vault_error_without_host_paths, record_phase, ExecutionJournal, ExecutorError,
    JournalContext, StepPhase,
};
use inspect::{InspectionReport, TrustLevel};
use planner::EXPERT_LANE_CONFIRMATION_PHRASE;
use probe::{
    discover_devices, discover_fastboot_devices, extract_motorola_unlock_data,
    probe_fastboot_read_only, redact_target, scan_read_only_for, DeviceConnectionState,
    DeviceProfile, FastbootDevice, FastbootProbeReport, ProbeError, ProbeReport, TransportMode,
};
use registry::{
    BootloaderUnlockMethod, RecipeActionKind, Registry, RomEntry, SignatureStatus,
    StockRestoreSpec, UnlockPolicy, VariantConstraints,
};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::path::{Path, PathBuf};
use transport::{CommandSpec, Transport, TransportError};
use vault::{open_verified_for_flash, stage_verified_file_for_flash};

/// Configuration governing a v0.6 First Flight guided unlock & verified ROM installation.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirstFlightConfig {
    pub project: String,
    pub version: String,
    pub erasure_consent_granted: bool,
    pub dry_run: bool,
    pub target: Option<String>,
    pub allow_adb_reboot_to_bootloader: bool,
    pub unlock_confirmed_on_device: bool,
    #[serde(default)]
    pub motorola_unlock_key: Option<String>,
}

impl fmt::Debug for FirstFlightConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FirstFlightConfig")
            .field("project", &self.project)
            .field("version", &self.version)
            .field("erasure_consent_granted", &self.erasure_consent_granted)
            .field("dry_run", &self.dry_run)
            .field("target", &self.target.as_deref().map(redact_target))
            .field(
                "allow_adb_reboot_to_bootloader",
                &self.allow_adb_reboot_to_bootloader,
            )
            .field(
                "unlock_confirmed_on_device",
                &self.unlock_confirmed_on_device,
            )
            .field(
                "motorola_unlock_key",
                &self.motorola_unlock_key.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

/// Validates ADR `D-011` / amended S3: guided installs may ONLY use `L3Verified` or `L2SourceMatched`.
pub fn validate_guided_inspection_gate(report: &InspectionReport) -> Result<(), String> {
    if report.may_flash_guided
        && matches!(
            report.trust_level,
            TrustLevel::L3Verified | TrustLevel::L2SourceMatched
        )
    {
        Ok(())
    } else {
        Err(format!(
            "Artifact trust tier '{}' cannot enter guided install (S3, D-011).",
            report.trust_level.label()
        ))
    }
}

/// Validates every Expert lane invariant from `docs/next/03_DROP_AND_CHECK.md` before `L1` could
/// ever be considered in a non-automatic future Step 5+ session.
pub fn validate_expert_lane_prerequisites(
    profile: &DeviceProfile,
    stock_dir: &Path,
    stock_spec: &StockRestoreSpec,
    report: &InspectionReport,
    typed_confirmation: &str,
    requested_partitions: &[String],
) -> Result<(), String> {
    if report.trust_level != TrustLevel::L1FitsUnknownOrigin {
        return Err(format!(
            "Expert lane requires TrustLevel::L1FitsUnknownOrigin (got '{}').",
            report.trust_level.label()
        ));
    }
    if profile.bootloader_unlocked != Some(true) {
        return Err(
            "Expert lane requires the bootloader to already be unlocked by the user.".to_string(),
        );
    }
    if typed_confirmation.trim() != EXPERT_LANE_CONFIRMATION_PHRASE {
        return Err(format!(
            "Expert lane requires exact typed confirmation '{EXPERT_LANE_CONFIRMATION_PHRASE}' after reading the ROM malware warning."
        ));
    }

    for part in requested_partitions {
        let lower = part.trim().to_ascii_lowercase();
        let forbidden = [
            "bootloader",
            "abl",
            "xbl",
            "tz",
            "hyp",
            "devcfg",
            "rpm",
            "modem",
            "radio",
            "efs",
            "persist",
            "gpt",
            "partition",
        ];
        if forbidden
            .iter()
            .any(|bad| lower == *bad || lower.starts_with(&format!("{bad}_")))
        {
            return Err(format!(
                "Expert lane strictly forbids critical partition '{part}' writes (S8, D-011)."
            ));
        }
    }

    stock_spec
        .validate()
        .map_err(|err| format!("Verified stock restore spec invalid (S4): {err}"))?;
    for part in &stock_spec.partitions {
        let path = stock_dir.join(&part.image_filename);
        open_verified_for_flash(&path, &part.sha256, Some(part.bytes)).map_err(|err| {
            format!(
                "Expert lane requires verified stock restore image on disk (S4): {}",
                format_vault_error_without_host_paths(&err)
            )
        })?;
    }

    Ok(())
}

/// Terminal, interactive, resumable, or recovered outcome of [`execute_first_flight_install`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum FirstFlightOutcome {
    DryRunValidated {
        codename: String,
        rom_project: String,
        rom_version: String,
        redacted_target: String,
        boot_partitions_planned: Vec<String>,
        needs_unlock: bool,
        journal: ExecutionJournal,
    },
    UnlockGuidanceRequired {
        codename: String,
        instructions: Vec<String>,
        journal: ExecutionJournal,
    },
    Installed {
        codename: String,
        rom_project: String,
        rom_version: String,
        redacted_target: String,
        boot_partitions_written: Vec<String>,
        unlocked_during_run: bool,
        journal: ExecutionJournal,
    },
    Interrupted {
        step_id: String,
        phase: StepPhase,
        reason: String,
        journal: ExecutionJournal,
    },
    RecoveredToStock {
        codename: String,
        stock_version: String,
        failure_reason: String,
        journal: ExecutionJournal,
    },
    Refused {
        reason: String,
        journal: ExecutionJournal,
    },
}

/// Executes or resumes a safety-gated v0.6 First Flight guided unlock & verified ROM install.
///
/// Enforces S1–S12, verifies stock restore images (S4) on disk before any unlock or flash,
/// pauses with plain-language vendor instructions if OEM unlock or on-device unlock confirmation
/// is missing, supports atomic `ExecutionJournal` resume across USB drops, and automatically
/// rolls back via [`execute_lifeline_restore`] if any post-flash/boot verification fails.
#[allow(clippy::too_many_arguments)]
pub fn execute_first_flight_install(
    transport: &dyn Transport,
    registry: &Registry,
    expected_codename: &str,
    expected_model: &str,
    expected_sku: Option<&str>,
    stock_dir: &Path,
    rom_dir: &Path,
    config: &FirstFlightConfig,
    mut journal: ExecutionJournal,
    journal_path: Option<&Path>,
) -> Result<FirstFlightOutcome, ExecutorError> {
    if registry.signature_status() != SignatureStatus::Verified {
        return refuse_ff(
            &mut journal,
            "first-flight-trust",
            "Refusing install without a signature-verified registry (S1, S3).",
            journal_path,
        );
    }

    let Some(recipe) = registry.find_matching(expected_codename, expected_model, expected_sku)
    else {
        return refuse_ff(
            &mut journal,
            "first-flight-identity",
            format!(
                "No signed recipe matches codename '{expected_codename}', model '{expected_model}', SKU '{expected_sku:?}' (S1, S2)."
            ),
            journal_path,
        );
    };

    if !recipe.actions.contains(&RecipeActionKind::FlashPartition) {
        return refuse_ff(
            &mut journal,
            "first-flight-actions",
            format!(
                "Verified recipe '{}' does not permit FlashPartition action (S11).",
                recipe.codename
            ),
            journal_path,
        );
    }

    let Some(stock_spec) = &recipe.stock_restore else {
        return refuse_ff(
            &mut journal,
            "first-flight-stock-s4",
            format!(
                "Verified recipe '{}' lacks stock_restore metadata required before destructive actions (S4).",
                recipe.codename
            ),
            journal_path,
        );
    };

    if let Err(err) = stock_spec.validate() {
        return refuse_ff(
            &mut journal,
            "first-flight-stock-s4",
            format!("Invalid stock_restore specification: {err}"),
            journal_path,
        );
    }

    let Some(rom_entry) = recipe
        .roms
        .iter()
        .find(|r| r.project == config.project && r.version == config.version)
    else {
        return refuse_ff(
            &mut journal,
            "first-flight-rom",
            format!(
                "Signed recipe '{}' does not list verified ROM '{} {}' (S3).",
                recipe.codename, config.project, config.version
            ),
            journal_path,
        );
    };

    if !config.dry_run {
        let expected_ctx = JournalContext {
            operation_kind: "first_flight_install".to_string(),
            codename: recipe.codename.clone(),
            model: expected_model.to_string(),
            sku: expected_sku.map(str::to_string),
            target_fingerprint: config.target.as_deref().map(redact_target),
            stock_version: Some(stock_spec.version.clone()),
            rom_sha256: Some(rom_entry.sha256.clone()),
        };
        if let Err(reason) = journal.bind_or_verify_context(expected_ctx) {
            return refuse_ff(
                &mut journal,
                "first-flight-journal-context",
                reason,
                journal_path,
            );
        }
    }

    // S4: Verify all stock restore images on disk BEFORE any destructive step or unlock.
    match verify_partition_list_on_disk(
        "first-flight-verify-stock",
        "stock",
        &stock_spec.version,
        stock_dir,
        &stock_spec.partitions,
        &mut journal,
        journal_path,
    )? {
        Ok(_) => {}
        Err(reason) => {
            return refuse_ff(
                &mut journal,
                "first-flight-verify-stock",
                reason,
                journal_path,
            );
        }
    }

    // S3 & S8: Verify custom ROM archive & optional boot partition images on disk.
    let rom_artifacts =
        match verify_rom_artifacts_on_disk(rom_dir, rom_entry, &mut journal, journal_path) {
            Ok(Ok(artifacts)) => artifacts,
            Ok(Err(reason)) => {
                return refuse_ff(
                    &mut journal,
                    "first-flight-verify-rom",
                    reason,
                    journal_path,
                );
            }
            Err(exec_err) => return Err(exec_err),
        };
    let rom_zip_path = rom_artifacts.archive_path;
    let verified_boot_parts = rom_artifacts.boot_parts;

    // S12: Explicit plain-language erasure consent required before any non-dry-run install.
    if !config.dry_run && !config.erasure_consent_granted {
        return Err(ExecutorError::ConsentRequired);
    }

    let recovery_rebooted_previously =
        journal.latest_phase("first-flight-reboot-recovery") == Some(StepPhase::PostVerified);
    let mut unlocked_during_run =
        journal.latest_phase("first-flight-unlock") == Some(StepPhase::PostVerified);
    let boot_partitions_written: Vec<String> = verified_boot_parts
        .iter()
        .map(|p| p.spec.partition.clone())
        .collect();

    if !recovery_rebooted_previously {
        let fastboot_target = match ensure_fastboot_or_unlock_guidance(
            transport,
            &recipe.codename,
            expected_model,
            expected_sku,
            &recipe.unlock_policy,
            &recipe.variant_constraints,
            config,
            &mut journal,
            journal_path,
        )? {
            FastbootOrGuide::Ready(target) => target,
            FastbootOrGuide::ReadyDryRunAdb { target, unlocked } => {
                return Ok(FirstFlightOutcome::DryRunValidated {
                    codename: recipe.codename.clone(),
                    rom_project: rom_entry.project.clone(),
                    rom_version: rom_entry.version.clone(),
                    redacted_target: redact_target(&target),
                    boot_partitions_planned: boot_partitions_written,
                    needs_unlock: !unlocked,
                    journal,
                });
            }
            FastbootOrGuide::UnlockGuidance(instructions) => {
                return Ok(FirstFlightOutcome::UnlockGuidanceRequired {
                    codename: recipe.codename.clone(),
                    instructions,
                    journal,
                });
            }
            FastbootOrGuide::Refused(reason) => {
                return refuse_ff(&mut journal, "first-flight-preflight", reason, journal_path);
            }
        };

        let fb_probe = match probe_fastboot_read_only(transport, Some(&fastboot_target)) {
            Ok(report) => report,
            Err(err) => {
                return refuse_ff(
                    &mut journal,
                    "first-flight-fastboot-probe",
                    format!("Fastboot read-only probe failed: {err}"),
                    journal_path,
                );
            }
        };

        if fb_probe.codename != recipe.codename {
            return refuse_ff(
                &mut journal,
                "first-flight-s2",
                format!(
                    "Fastboot codename '{}' does not match recipe '{}' (S2).",
                    fb_probe.codename, recipe.codename
                ),
                journal_path,
            );
        }

        if fb_probe.is_userspace {
            return refuse_ff(
                &mut journal,
                "first-flight-fastbootd",
                "Device reported fastbootd userspace mode (`is-userspace=yes`); reboot to bootloader mode before unlocking or flashing.",
                journal_path,
            );
        }

        if !recipe.skus.is_empty() || expected_sku.is_some() {
            match fb_probe
                .sku
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(fb_sku) => {
                    if let Some(exp) = expected_sku {
                        if fb_sku != exp {
                            return refuse_ff(
                                &mut journal,
                                "first-flight-s2-sku",
                                format!(
                                    "Fastboot hw-revision '{fb_sku}' disagrees with expected SKU '{exp}' (S2)."
                                ),
                                journal_path,
                            );
                        }
                    }
                    if !recipe.skus.is_empty()
                        && !recipe.skus.iter().any(|allowed| allowed == fb_sku)
                    {
                        return refuse_ff(
                            &mut journal,
                            "first-flight-s2-sku",
                            format!(
                                "Fastboot hw-revision '{fb_sku}' is outside recipe SKUs {:?} (S2).",
                                recipe.skus
                            ),
                            journal_path,
                        );
                    }
                }
                None => {
                    return refuse_ff(
                        &mut journal,
                        "first-flight-s2-sku",
                        "Fastboot hw-revision (SKU) unavailable while recipe constrains SKUs; failing closed (S1, S2).",
                        journal_path,
                    );
                }
            }
        }

        if let Some(req_arb) = rom_entry.min_anti_rollback {
            match fb_probe.anti_rollback_index {
                Some(dev_arb) if dev_arb >= req_arb => {}
                Some(dev_arb) => {
                    return refuse_ff(
                        &mut journal,
                        "first-flight-s6",
                        format!(
                            "Device anti-rollback ({dev_arb}) is below ROM minimum ({req_arb}) (S6)."
                        ),
                        journal_path,
                    );
                }
                None => {
                    return refuse_ff(
                        &mut journal,
                        "first-flight-s6",
                        format!(
                            "Fastboot anti-rollback index unknown while ROM requires >= {req_arb}; failing closed (S1, S6)."
                        ),
                        journal_path,
                    );
                }
            }
        }

        if let Some(stock_arb) = stock_spec.min_anti_rollback {
            match fb_probe.anti_rollback_index {
                Some(dev_arb) if dev_arb <= stock_arb => {}
                Some(dev_arb) => {
                    return refuse_ff(
                        &mut journal,
                        "first-flight-s4-s6",
                        format!(
                            "Device anti-rollback ({dev_arb}) exceeds stock restore floor ({stock_arb}); refusing unlock/install without valid S4 rollback (S4, S6)."
                        ),
                        journal_path,
                    );
                }
                None => {
                    return refuse_ff(
                        &mut journal,
                        "first-flight-s4-s6",
                        format!(
                            "Fastboot anti-rollback index unknown while stock restore ceiling is {stock_arb}; failing closed (S1, S4, S6)."
                        ),
                        journal_path,
                    );
                }
            }
        }

        if let Some(reason) =
            check_fastboot_variant_constraints(&fb_probe, &recipe.variant_constraints)
        {
            return refuse_ff(&mut journal, "first-flight-variant", reason, journal_path);
        }

        let needs_unlock = !fb_probe.unlocked;
        if needs_unlock {
            match &recipe.unlock_policy {
                UnlockPolicy::Allowed => {}
                UnlockPolicy::Blocked { reason } => {
                    return refuse_ff(
                        &mut journal,
                        "first-flight-unlock-policy",
                        format!(
                            "Bootloader unlock blocked by vendor/carrier policy: {reason} (S10)."
                        ),
                        journal_path,
                    );
                }
                UnlockPolicy::RequiresVendorApproval { reason } => {
                    return Ok(FirstFlightOutcome::UnlockGuidanceRequired {
                        codename: recipe.codename.clone(),
                        instructions: vec![format!(
                            "Vendor unlock approval is required before unlocking: {reason}"
                        )],
                        journal,
                    });
                }
            }
        }

        if config.dry_run {
            return Ok(FirstFlightOutcome::DryRunValidated {
                codename: recipe.codename.clone(),
                rom_project: rom_entry.project.clone(),
                rom_version: rom_entry.version.clone(),
                redacted_target: redact_target(&fastboot_target),
                boot_partitions_planned: boot_partitions_written,
                needs_unlock,
                journal,
            });
        }

        if needs_unlock {
            let unlock_step = "first-flight-unlock";
            let (unlock_spec, pre_detail) = match recipe.unlock_method {
                BootloaderUnlockMethod::FastbootFlashingUnlock => {
                    if !config.unlock_confirmed_on_device {
                        return Ok(FirstFlightOutcome::UnlockGuidanceRequired {
                            codename: recipe.codename.clone(),
                            instructions: vec![
                                "On your phone's bootloader screen, select 'Unlock the bootloader' using Volume keys and press Power to confirm (this erases all user data).".to_string(),
                                "Tick 'I have confirmed bootloader unlock on my phone' and resume.".to_string(),
                            ],
                            journal,
                        });
                    }
                    let spec = CommandSpec::fastboot_flashing_unlock(Some(&fastboot_target))
                        .map_err(|err| {
                            ExecutorError::DestructiveStepRequiresDryRun(err.to_string())
                        })?;
                    (
                        spec,
                        "Sending guided fastboot flashing unlock (S7: never relocked automatically)"
                            .to_string(),
                    )
                }
                BootloaderUnlockMethod::MotorolaOemUnlockKey => {
                    let unlock_data =
                        match extract_motorola_unlock_data(transport, Some(&fastboot_target)) {
                            Ok(data) => data,
                            Err(ProbeError::Transport(
                                err @ (TransportError::Disconnected | TransportError::Timeout),
                            )) => {
                                return Ok(FirstFlightOutcome::Interrupted {
                                    step_id: unlock_step.to_string(),
                                    phase: StepPhase::Pending,
                                    reason: format!(
                                    "USB connection interrupted reading Motorola unlock data: {err}"
                                ),
                                    journal,
                                });
                            }
                            Err(err) => {
                                return refuse_ff(
                                    &mut journal,
                                    unlock_step,
                                    format!("Failed reading Motorola unlock data: {err}"),
                                    journal_path,
                                );
                            }
                        };

                    let Some(key) = config
                        .motorola_unlock_key
                        .as_deref()
                        .map(str::trim)
                        .filter(|k| !k.is_empty())
                    else {
                        return Ok(FirstFlightOutcome::UnlockGuidanceRequired {
                            codename: recipe.codename.clone(),
                            instructions: vec![
                                format!(
                                    "Captured Motorola unlock data token ({} hex/chunk chars; raw value redacted for privacy).",
                                    unlock_data.len()
                                ),
                                "Submit your device unlock data on Motorola's official bootloader unlock portal to receive your 16-32 character unlock key (S10: RomPilot never bypasses vendor authorization).".to_string(),
                                "Enter your official Motorola unlock key, confirm data erasure on your device, and resume First Flight.".to_string(),
                            ],
                            journal,
                        });
                    };

                    if !config.unlock_confirmed_on_device {
                        return Ok(FirstFlightOutcome::UnlockGuidanceRequired {
                            codename: recipe.codename.clone(),
                            instructions: vec![
                                "Official Motorola unlock key supplied. Confirm on your phone that unlocking erases all user data.".to_string(),
                                "Tick 'I have confirmed bootloader unlock on my phone' and resume.".to_string(),
                            ],
                            journal,
                        });
                    }

                    let spec = match CommandSpec::fastboot_oem_unlock(Some(&fastboot_target), key) {
                        Ok(s) => s,
                        Err(err) => {
                            return refuse_ff(
                                &mut journal,
                                unlock_step,
                                format!("Invalid Motorola unlock key: {err}"),
                                journal_path,
                            );
                        }
                    };
                    (
                        spec,
                        "Sending official Motorola OEM unlock key (S7: never relocked automatically)"
                            .to_string(),
                    )
                }
            };

            record_phase(
                &mut journal,
                unlock_step,
                StepPhase::PreLogged,
                pre_detail,
                journal_path,
            )?;
            match transport.execute(&unlock_spec) {
                Ok(_) => {}
                Err(err @ (TransportError::Disconnected | TransportError::Timeout)) => {
                    return Ok(FirstFlightOutcome::Interrupted {
                        step_id: unlock_step.to_string(),
                        phase: StepPhase::PreLogged,
                        reason: format!("USB connection interrupted during unlock: {err}"),
                        journal,
                    });
                }
                Err(err) => {
                    return refuse_ff(
                        &mut journal,
                        unlock_step,
                        format!("Bootloader unlock failed without modifying ROM partitions: {err}"),
                        journal_path,
                    );
                }
            }

            let post_unlock = match probe_fastboot_read_only(transport, Some(&fastboot_target)) {
                Ok(r) => r,
                Err(err) => {
                    return refuse_ff(
                        &mut journal,
                        unlock_step,
                        format!(
                            "Could not verify bootloader unlock state after unlock command: {err}"
                        ),
                        journal_path,
                    );
                }
            };
            if !post_unlock.unlocked {
                return refuse_ff(
                    &mut journal,
                    unlock_step,
                    "Device still reports unlocked=no after bootloader unlock.",
                    journal_path,
                );
            }
            record_phase(
                &mut journal,
                unlock_step,
                StepPhase::PostVerified,
                "Bootloader unlock confirmed on target device".to_string(),
                journal_path,
            )?;
            unlocked_during_run = true;
        }

        // Flash optional verified LineageOS boot / vendor_boot partitions with per-partition journaling.
        for img in &verified_boot_parts {
            let step_id = format!("first-flight-flash-{}", img.spec.partition);
            if journal.latest_phase(&step_id) == Some(StepPhase::PostVerified) {
                continue;
            }
            record_phase(
                &mut journal,
                &step_id,
                StepPhase::PreLogged,
                format!(
                    "Flashing verified ROM partition '{}' from '{}'",
                    img.spec.partition, img.spec.image_filename
                ),
                journal_path,
            )?;

            let staged = match stage_verified_file_for_flash(
                &img.path,
                &img.spec.sha256,
                Some(img.spec.bytes),
                &format!("ff-{}", img.spec.partition),
            ) {
                Ok(stage) => stage,
                Err(err) => {
                    return recover_to_stock_or_refuse(
                        transport,
                        registry,
                        &recipe.codename,
                        expected_model,
                        expected_sku,
                        &stock_spec.version,
                        stock_dir,
                        config,
                        &mut journal,
                        &step_id,
                        format!(
                            "ROM partition SHA-256 verification failed: {}",
                            format_vault_error_without_host_paths(&err)
                        ),
                        journal_path,
                    );
                }
            };

            let Some(staged_path_str) = staged.path().to_str() else {
                return recover_to_stock_or_refuse(
                    transport,
                    registry,
                    &recipe.codename,
                    expected_model,
                    expected_sku,
                    &stock_spec.version,
                    stock_dir,
                    config,
                    &mut journal,
                    &step_id,
                    format!(
                        "Staged ROM partition path for '{}' is not valid UTF-8",
                        img.spec.partition
                    ),
                    journal_path,
                );
            };

            let flash_spec = match CommandSpec::fastboot_flash_image(
                Some(&fastboot_target),
                &img.spec.partition,
                staged_path_str,
                img.spec.allow_critical_partition,
            ) {
                Ok(s) => s,
                Err(err) => {
                    return recover_to_stock_or_refuse(
                        transport,
                        registry,
                        &recipe.codename,
                        expected_model,
                        expected_sku,
                        &stock_spec.version,
                        stock_dir,
                        config,
                        &mut journal,
                        &step_id,
                        format!("Transport guard blocked '{}': {err}", img.spec.partition),
                        journal_path,
                    );
                }
            };

            match transport.execute(&flash_spec) {
                Ok(_) => {}
                Err(err @ (TransportError::Disconnected | TransportError::Timeout)) => {
                    drop(staged);
                    return Ok(FirstFlightOutcome::Interrupted {
                        step_id,
                        phase: StepPhase::PreLogged,
                        reason: format!(
                            "USB connection interrupted flashing '{}': {err}",
                            img.spec.partition
                        ),
                        journal,
                    });
                }
                Err(err) => {
                    drop(staged);
                    return recover_to_stock_or_refuse(
                        transport,
                        registry,
                        &recipe.codename,
                        expected_model,
                        expected_sku,
                        &stock_spec.version,
                        stock_dir,
                        config,
                        &mut journal,
                        &step_id,
                        format!("Fastboot flash error for '{}': {err}", img.spec.partition),
                        journal_path,
                    );
                }
            }
            drop(staged);

            record_phase(
                &mut journal,
                &step_id,
                StepPhase::PostVerified,
                format!(
                    "ROM boot partition '{}' written cleanly",
                    img.spec.partition
                ),
                journal_path,
            )?;
        }

        // Reboot into recovery for verified adb sideload.
        let rec_step = "first-flight-reboot-recovery";
        record_phase(
            &mut journal,
            rec_step,
            StepPhase::PreLogged,
            "Rebooting into recovery for verified ROM sideload".to_string(),
            journal_path,
        )?;
        let rec_spec = CommandSpec::fastboot_reboot_recovery(Some(&fastboot_target))
            .map_err(|err| ExecutorError::DestructiveStepRequiresDryRun(err.to_string()))?;
        match transport.execute(&rec_spec) {
            Ok(_) => {}
            Err(err @ (TransportError::Disconnected | TransportError::Timeout)) => {
                return Ok(FirstFlightOutcome::Interrupted {
                    step_id: rec_step.to_string(),
                    phase: StepPhase::PreLogged,
                    reason: format!("USB connection interrupted entering recovery: {err}"),
                    journal,
                });
            }
            Err(err) => {
                return recover_to_stock_or_refuse(
                    transport,
                    registry,
                    &recipe.codename,
                    expected_model,
                    expected_sku,
                    &stock_spec.version,
                    stock_dir,
                    config,
                    &mut journal,
                    rec_step,
                    format!("Reboot to recovery failed: {err}"),
                    journal_path,
                );
            }
        }
        record_phase(
            &mut journal,
            rec_step,
            StepPhase::PostVerified,
            "Device transitioned to recovery sideload mode".to_string(),
            journal_path,
        )?;
    }

    // Sideload verified ROM zip over USB ADB (re-verify target identity on resume per P0-3).
    let sideload_step = "first-flight-sideload-rom";
    let sideload_target = if journal.latest_phase(sideload_step) != Some(StepPhase::PostVerified) {
        let dev = match find_usb_adb_device(
            transport,
            config.target.as_deref(),
            &[
                DeviceConnectionState::Sideload,
                DeviceConnectionState::Recovery,
            ],
        ) {
            Ok(d) => d,
            Err(reason) => {
                return recover_to_stock_or_refuse(
                    transport,
                    registry,
                    &recipe.codename,
                    expected_model,
                    expected_sku,
                    &stock_spec.version,
                    stock_dir,
                    config,
                    &mut journal,
                    sideload_step,
                    reason,
                    journal_path,
                );
            }
        };
        if let Some(prod) = dev.product.as_deref() {
            if prod != recipe.codename {
                return recover_to_stock_or_refuse(
                    transport,
                    registry,
                    &recipe.codename,
                    expected_model,
                    expected_sku,
                    &stock_spec.version,
                    stock_dir,
                    config,
                    &mut journal,
                    sideload_step,
                    format!(
                        "Recovery/sideload ADB device product '{prod}' does not match recipe '{}' (S2, P0-3).",
                        recipe.codename
                    ),
                    journal_path,
                );
            }
        }
        if dev.state == DeviceConnectionState::Recovery {
            if let Ok(rec_codename) =
                CommandSpec::adb_getprop_for(Some(&dev.target), "ro.product.device")
                    .and_then(|spec| transport.execute(&spec))
            {
                let reported = rec_codename.stdout.trim();
                if !reported.is_empty() && reported != recipe.codename {
                    return recover_to_stock_or_refuse(
                        transport,
                        registry,
                        &recipe.codename,
                        expected_model,
                        expected_sku,
                        &stock_spec.version,
                        stock_dir,
                        config,
                        &mut journal,
                        sideload_step,
                        format!(
                            "Recovery ro.product.device '{reported}' does not match recipe '{}' (S2, P0-3).",
                            recipe.codename
                        ),
                        journal_path,
                    );
                }
            }
        }
        let target = dev.target;

        record_phase(
            &mut journal,
            sideload_step,
            StepPhase::PreLogged,
            format!(
                "Sideloading verified '{} {}' archive",
                rom_entry.project, rom_entry.version
            ),
            journal_path,
        )?;

        // S3 & P0-1: Stage verified ROM archive from open FD into private 0700 stage before adb sideload.
        let staged_rom = match stage_verified_file_for_flash(
            &rom_zip_path,
            &rom_entry.sha256,
            rom_entry.archive_bytes,
            "ff-rom-archive",
        ) {
            Ok(stage) => stage,
            Err(err) => {
                return recover_to_stock_or_refuse(
                    transport,
                    registry,
                    &recipe.codename,
                    expected_model,
                    expected_sku,
                    &stock_spec.version,
                    stock_dir,
                    config,
                    &mut journal,
                    sideload_step,
                    format!(
                        "Pre-sideload SHA-256 verification failed: {}",
                        format_vault_error_without_host_paths(&err)
                    ),
                    journal_path,
                );
            }
        };

        let Some(staged_rom_str) = staged_rom.path().to_str() else {
            return recover_to_stock_or_refuse(
                transport,
                registry,
                &recipe.codename,
                expected_model,
                expected_sku,
                &stock_spec.version,
                stock_dir,
                config,
                &mut journal,
                sideload_step,
                "Staged ROM archive path is not valid UTF-8.".to_string(),
                journal_path,
            );
        };

        let sideload_spec = CommandSpec::adb_sideload(Some(&target), staged_rom_str)
            .map_err(|err| ExecutorError::DestructiveStepRequiresDryRun(err.to_string()))?;
        match transport.execute(&sideload_spec) {
            Ok(_) => {}
            Err(err @ (TransportError::Disconnected | TransportError::Timeout)) => {
                drop(staged_rom);
                return Ok(FirstFlightOutcome::Interrupted {
                    step_id: sideload_step.to_string(),
                    phase: StepPhase::PreLogged,
                    reason: format!("USB cable interrupted during sideload: {err}"),
                    journal,
                });
            }
            Err(err) => {
                drop(staged_rom);
                return recover_to_stock_or_refuse(
                    transport,
                    registry,
                    &recipe.codename,
                    expected_model,
                    expected_sku,
                    &stock_spec.version,
                    stock_dir,
                    config,
                    &mut journal,
                    sideload_step,
                    format!("ROM sideload failed: {err}"),
                    journal_path,
                );
            }
        }
        drop(staged_rom);

        record_phase(
            &mut journal,
            sideload_step,
            StepPhase::PostVerified,
            format!(
                "Verified ROM '{} {}' sideloaded cleanly",
                rom_entry.project, rom_entry.version
            ),
            journal_path,
        )?;
        Some(target)
    } else {
        None
    };

    // Reboot from recovery into the newly installed custom ROM and verify boot.
    let reboot_step = "first-flight-reboot-system";
    if journal.latest_phase(reboot_step) != Some(StepPhase::PostVerified) {
        let target = match sideload_target {
            Some(t) => t,
            None => match find_usb_adb_target(
                transport,
                config.target.as_deref(),
                &[
                    DeviceConnectionState::Recovery,
                    DeviceConnectionState::Sideload,
                    DeviceConnectionState::Device,
                ],
            ) {
                Ok(t) => t,
                Err(reason) => {
                    return recover_to_stock_or_refuse(
                        transport,
                        registry,
                        &recipe.codename,
                        expected_model,
                        expected_sku,
                        &stock_spec.version,
                        stock_dir,
                        config,
                        &mut journal,
                        reboot_step,
                        reason,
                        journal_path,
                    );
                }
            },
        };

        record_phase(
            &mut journal,
            reboot_step,
            StepPhase::PreLogged,
            "Rebooting into newly installed ROM system".to_string(),
            journal_path,
        )?;
        let reboot_spec = CommandSpec::adb_reboot(Some(&target))
            .map_err(|err| ExecutorError::DestructiveStepRequiresDryRun(err.to_string()))?;
        if let Err(err) = transport.execute(&reboot_spec) {
            return recover_to_stock_or_refuse(
                transport,
                registry,
                &recipe.codename,
                expected_model,
                expected_sku,
                &stock_spec.version,
                stock_dir,
                config,
                &mut journal,
                reboot_step,
                format!("Post-sideload reboot failed: {err}"),
                journal_path,
            );
        }
        record_phase(
            &mut journal,
            reboot_step,
            StepPhase::PostVerified,
            "System reboot triggered after ROM install".to_string(),
            journal_path,
        )?;
    }

    // Verify booted ROM identity & readiness via read-only USB ADB probe; roll back to stock on failure.
    let verify_step = "first-flight-verify-boot";
    record_phase(
        &mut journal,
        verify_step,
        StepPhase::PreLogged,
        "Verifying booted custom ROM over read-only USB ADB".to_string(),
        journal_path,
    )?;

    let booted_target = match find_usb_adb_target(
        transport,
        config.target.as_deref(),
        &[DeviceConnectionState::Device],
    ) {
        Ok(t) => t,
        Err(reason) => {
            return recover_to_stock_or_refuse(
                transport,
                registry,
                &recipe.codename,
                expected_model,
                expected_sku,
                &stock_spec.version,
                stock_dir,
                config,
                &mut journal,
                verify_step,
                format!("Device failed to boot into USB ADB after install: {reason}"),
                journal_path,
            );
        }
    };

    let probe_report: ProbeReport =
        match scan_read_only_for(transport, Some(&booted_target), TransportMode::UsbAdb) {
            Ok(r) => r,
            Err(err) => {
                return recover_to_stock_or_refuse(
                    transport,
                    registry,
                    &recipe.codename,
                    expected_model,
                    expected_sku,
                    &stock_spec.version,
                    stock_dir,
                    config,
                    &mut journal,
                    verify_step,
                    format!("Booted ROM probe failed: {err}"),
                    journal_path,
                );
            }
        };

    if probe_report.profile.codename != recipe.codename {
        return recover_to_stock_or_refuse(
            transport,
            registry,
            &recipe.codename,
            expected_model,
            expected_sku,
            &stock_spec.version,
            stock_dir,
            config,
            &mut journal,
            verify_step,
            format!(
                "Booted codename '{}' does not match recipe '{}' (S2)",
                probe_report.profile.codename, recipe.codename
            ),
            journal_path,
        );
    }

    record_phase(
        &mut journal,
        verify_step,
        StepPhase::PostVerified,
        format!(
            "Boot verified for {} {} on {}",
            rom_entry.project,
            rom_entry.version,
            redact_target(&booted_target)
        ),
        journal_path,
    )?;

    Ok(FirstFlightOutcome::Installed {
        codename: recipe.codename.clone(),
        rom_project: rom_entry.project.clone(),
        rom_version: rom_entry.version.clone(),
        redacted_target: redact_target(&booted_target),
        boot_partitions_written,
        unlocked_during_run,
        journal,
    })
}

enum FastbootOrGuide {
    Ready(String),
    ReadyDryRunAdb { target: String, unlocked: bool },
    UnlockGuidance(Vec<String>),
    Refused(String),
}

fn check_adb_variant_constraints(
    properties: &std::collections::BTreeMap<String, String>,
    constraints: &VariantConstraints,
) -> Option<String> {
    for key in ["ro.carrier", "ro.boot.carrier", "ro.boot.cid"] {
        if let Some(val) = properties.get(key) {
            let trimmed = val.trim();
            if constraints
                .blocked_carriers
                .iter()
                .any(|blocked| blocked.eq_ignore_ascii_case(trimmed))
            {
                return Some(format!(
                    "Carrier/CID '{val}' ({key}) is blocked from bootloader unlocking (S10)."
                ));
            }
        }
    }

    if let Some(proj) = properties.get("ro.boot.project_name") {
        let trimmed = proj.trim();
        if constraints
            .blocked_project_ids
            .iter()
            .any(|blocked| blocked.eq_ignore_ascii_case(trimmed))
        {
            return Some(format!(
                "Project ID '{proj}' (ro.boot.project_name) is blocked from bootloader unlocking (S10)."
            ));
        }
    }

    if !constraints.allowed_regions.is_empty() {
        match properties
            .get("ro.boot.hwc")
            .map(|v| v.trim())
            .filter(|v| !v.is_empty())
        {
            Some(trimmed) => {
                if !constraints
                    .allowed_regions
                    .iter()
                    .any(|allowed| allowed.eq_ignore_ascii_case(trimmed))
                {
                    return Some(format!(
                        "Hardware region '{trimmed}' is outside verified allowed_regions {:?} (S2).",
                        constraints.allowed_regions
                    ));
                }
            }
            None => {
                return Some(format!(
                    "Hardware region (ro.boot.hwc) is missing while recipe requires allowed_regions {:?}; failing closed (S1, S2).",
                    constraints.allowed_regions
                ));
            }
        }
    }

    None
}

fn check_fastboot_variant_constraints(
    fb_probe: &FastbootProbeReport,
    constraints: &VariantConstraints,
) -> Option<String> {
    for key in ["carrier", "ro.carrier", "cid"] {
        if let Some(val) = fb_probe.vars.get(key) {
            let trimmed = val.trim();
            if constraints
                .blocked_carriers
                .iter()
                .any(|blocked| blocked.eq_ignore_ascii_case(trimmed))
            {
                return Some(format!(
                    "Fastboot carrier/CID '{val}' ({key}) is blocked from bootloader unlocking (S10)."
                ));
            }
        }
    }

    if let Some(proj) = fb_probe.vars.get("project_name") {
        let trimmed = proj.trim();
        if constraints
            .blocked_project_ids
            .iter()
            .any(|blocked| blocked.eq_ignore_ascii_case(trimmed))
        {
            return Some(format!(
                "Fastboot project_name '{proj}' is blocked from bootloader unlocking (S10)."
            ));
        }
    }

    if !constraints.allowed_regions.is_empty() {
        let fb_region = ["hwc", "region"].into_iter().find_map(|key| {
            fb_probe
                .vars
                .get(key)
                .map(|val| val.trim())
                .filter(|val| !val.is_empty())
        });
        match fb_region {
            Some(trimmed) => {
                if !constraints
                    .allowed_regions
                    .iter()
                    .any(|allowed| allowed.eq_ignore_ascii_case(trimmed))
                {
                    return Some(format!(
                        "Fastboot region '{trimmed}' is outside verified allowed_regions {:?} (S2).",
                        constraints.allowed_regions
                    ));
                }
            }
            None => {
                return Some(format!(
                    "Fastboot region (hwc/region) is unavailable while recipe requires allowed_regions {:?}; failing closed (S1, S2).",
                    constraints.allowed_regions
                ));
            }
        }
    }

    if !fb_probe.unlocked && fb_probe.vars.get("unlock_ability").map(|v| v.trim()) == Some("0") {
        return Some(
            "Fastboot reports unlock_ability=0 while bootloader is locked; bootloader unlocking is blocked (S10)."
                .to_string(),
        );
    }

    None
}

#[allow(clippy::too_many_arguments)]
fn ensure_fastboot_or_unlock_guidance(
    transport: &dyn Transport,
    expected_codename: &str,
    expected_model: &str,
    expected_sku: Option<&str>,
    unlock_policy: &UnlockPolicy,
    variant_constraints: &VariantConstraints,
    config: &FirstFlightConfig,
    journal: &mut ExecutionJournal,
    journal_path: Option<&Path>,
) -> Result<FastbootOrGuide, ExecutorError> {
    let fb_devices: Vec<FastbootDevice> = match discover_fastboot_devices(transport) {
        Ok(devs) => devs,
        Err(err) => {
            return Ok(FastbootOrGuide::Refused(format!(
                "Failed scanning USB fastboot devices: {err}"
            )));
        }
    };

    if let Some(target_serial) = &config.target {
        if let Some(found) = fb_devices.iter().find(|d| &d.target == target_serial) {
            return Ok(FastbootOrGuide::Ready(found.target.clone()));
        }
    } else if fb_devices.len() > 1 {
        return Ok(FastbootOrGuide::Refused(format!(
            "Multiple USB fastboot devices ({}) connected; attach one device only.",
            fb_devices.len()
        )));
    } else if let Some(single) = fb_devices.first() {
        return Ok(FastbootOrGuide::Ready(single.target.clone()));
    }

    let adb_target = match find_usb_adb_target(
        transport,
        config.target.as_deref(),
        &[DeviceConnectionState::Device],
    ) {
        Ok(t) => t,
        Err(reason) => return Ok(FastbootOrGuide::Refused(reason)),
    };

    let probe = match scan_read_only_for(transport, Some(&adb_target), TransportMode::UsbAdb) {
        Ok(r) => r,
        Err(err) => {
            return Ok(FastbootOrGuide::Refused(format!(
                "USB ADB preflight probe failed: {err}"
            )));
        }
    };

    if probe.profile.codename != expected_codename || probe.profile.model != expected_model {
        return Ok(FastbootOrGuide::Refused(format!(
            "USB ADB identity mismatch ('{}' / '{}'); expected '{}' / '{}' (S2).",
            probe.profile.codename, probe.profile.model, expected_codename, expected_model
        )));
    }
    if let Some(exp_sku) = expected_sku {
        if probe.profile.sku.as_deref() != Some(exp_sku) {
            return Ok(FastbootOrGuide::Refused(format!(
                "USB ADB SKU {:?} does not match expected '{exp_sku}' (S2).",
                probe.profile.sku
            )));
        }
    }
    if !matches!(probe.profile.battery_percent, Some(pct) if pct >= LIFELINE_MIN_BATTERY_PERCENT) {
        return Ok(FastbootOrGuide::Refused(format!(
            "Battery is {:?}%; charge to at least {LIFELINE_MIN_BATTERY_PERCENT}% before install (S5).",
            probe.profile.battery_percent
        )));
    }
    if let Some(reason) =
        check_adb_variant_constraints(&probe.profile.properties, variant_constraints)
    {
        return Ok(FastbootOrGuide::Refused(reason));
    }

    if probe.profile.bootloader_unlocked != Some(true) {
        match unlock_policy {
            UnlockPolicy::Blocked { reason } => {
                return Ok(FastbootOrGuide::Refused(format!(
                    "Bootloader unlock blocked by vendor/carrier policy: {reason} (S10)."
                )));
            }
            UnlockPolicy::RequiresVendorApproval { reason } => {
                return Ok(FastbootOrGuide::UnlockGuidance(vec![format!(
                    "Vendor approval required before unlock: {reason}"
                )]));
            }
            UnlockPolicy::Allowed => {}
        }

        if probe
            .profile
            .properties
            .get("sys.oem_unlock_allowed")
            .map(String::as_str)
            != Some("1")
        {
            return Ok(FastbootOrGuide::UnlockGuidance(vec![
                "On Android, open Settings -> System -> Developer options.".to_string(),
                "Enable the 'OEM unlocking' toggle manually (S10: RomPilot never bypasses vendor toggles).".to_string(),
                "Keep the USB cable attached and re-run First Flight.".to_string(),
            ]));
        }
    }

    if config.dry_run {
        return Ok(FastbootOrGuide::ReadyDryRunAdb {
            target: adb_target,
            unlocked: probe.profile.bootloader_unlocked == Some(true),
        });
    }
    if !config.allow_adb_reboot_to_bootloader {
        return Ok(FastbootOrGuide::UnlockGuidance(vec![
            "Boot the phone into bootloader/fastboot mode (hold Volume Down + Power) or allow USB reboot-to-bootloader.".to_string(),
        ]));
    }

    let step_id = "first-flight-reboot-bootloader";
    record_phase(
        journal,
        step_id,
        StepPhase::PreLogged,
        format!(
            "Rebooting USB ADB device {} to bootloader",
            redact_target(&adb_target)
        ),
        journal_path,
    )?;
    let spec = CommandSpec::adb_reboot_bootloader(Some(&adb_target))
        .map_err(|err| ExecutorError::DestructiveStepRequiresDryRun(err.to_string()))?;
    if let Err(err) = transport.execute(&spec) {
        return Ok(FastbootOrGuide::Refused(format!(
            "Failed rebooting to bootloader via ADB: {err}"
        )));
    }

    let fb_after = match discover_fastboot_devices(transport) {
        Ok(devs) => devs,
        Err(err) => {
            return Ok(FastbootOrGuide::Refused(format!(
                "Failed scanning fastboot after ADB reboot: {err}"
            )));
        }
    };
    let matched_fb = if let Some(target_serial) = &config.target {
        fb_after.into_iter().find(|d| &d.target == target_serial)
    } else if fb_after.len() == 1 {
        fb_after.into_iter().next()
    } else if fb_after.len() > 1 {
        return Ok(FastbootOrGuide::Refused(format!(
            "Multiple USB fastboot devices ({}) connected after reboot; attach target device only (P1-5).",
            fb_after.len()
        )));
    } else {
        None
    };
    let Some(first_fb) = matched_fb else {
        return Ok(FastbootOrGuide::Refused(
            "Target device did not appear in USB fastboot mode after ADB reboot.".to_string(),
        ));
    };

    record_phase(
        journal,
        step_id,
        StepPhase::PostVerified,
        format!("USB fastboot mode active on {}", first_fb.display_target),
        journal_path,
    )?;

    Ok(FastbootOrGuide::Ready(first_fb.target))
}

struct VerifiedRomArtifacts {
    archive_path: PathBuf,
    boot_parts: Vec<VerifiedDiskImage>,
}

fn verify_rom_artifacts_on_disk(
    rom_dir: &Path,
    rom_entry: &RomEntry,
    journal: &mut ExecutionJournal,
    journal_path: Option<&Path>,
) -> Result<Result<VerifiedRomArtifacts, String>, ExecutorError> {
    let Some(archive_filename) = &rom_entry.archive_filename else {
        return Ok(Err(format!(
            "ROM entry '{} {}' has no archive_filename metadata (S3).",
            rom_entry.project, rom_entry.version
        )));
    };
    let rom_zip_path = rom_dir.join(archive_filename);
    if let Err(err) =
        open_verified_for_flash(&rom_zip_path, &rom_entry.sha256, rom_entry.archive_bytes)
    {
        return Ok(Err(format!(
            "Verified ROM archive check failed for '{}': {}",
            archive_filename,
            format_vault_error_without_host_paths(&err)
        )));
    }
    let Some(rom_zip_str) = rom_zip_path.to_str().map(str::to_string) else {
        return Ok(Err("ROM archive path is not valid UTF-8.".to_string()));
    };
    if let Err(err) = CommandSpec::adb_sideload(None, &rom_zip_str) {
        return Ok(Err(format!("ROM archive path guard failed: {err}")));
    }

    let boot_parts = match verify_partition_list_on_disk(
        "first-flight-verify-rom-boots",
        "rom-boot",
        &rom_entry.version,
        rom_dir,
        &rom_entry.boot_partitions,
        journal,
        journal_path,
    )? {
        Ok(parts) => parts,
        Err(reason) => return Ok(Err(reason)),
    };

    record_phase(
        journal,
        "first-flight-verify-rom",
        StepPhase::PostVerified,
        format!(
            "Verified ROM '{} {}' archive and {} boot image(s) by SHA-256 (S3)",
            rom_entry.project,
            rom_entry.version,
            boot_parts.len()
        ),
        journal_path,
    )?;

    Ok(Ok(VerifiedRomArtifacts {
        archive_path: rom_zip_path,
        boot_parts,
    }))
}

fn find_usb_adb_device(
    transport: &dyn Transport,
    requested_target: Option<&str>,
    allowed_states: &[DeviceConnectionState],
) -> Result<probe::DiscoveredDevice, String> {
    let devices =
        discover_devices(transport).map_err(|err| format!("USB ADB scan failed: {err}"))?;
    let matches: Vec<_> = devices
        .into_iter()
        .filter(|d| !d.is_wireless && allowed_states.contains(&d.state))
        .collect();

    if let Some(serial) = requested_target {
        return matches
            .into_iter()
            .find(|d| d.target == serial)
            .ok_or_else(|| {
                format!(
                    "Target USB ADB device '{}' not found in expected state.",
                    redact_target(serial)
                )
            });
    }

    if matches.len() > 1 {
        return Err(format!(
            "Multiple USB ADB devices ({}) attached; connect only the target device.",
            matches.len()
        ));
    }

    matches
        .into_iter()
        .next()
        .ok_or_else(|| "No USB ADB/sideload device attached in expected state.".to_string())
}

fn find_usb_adb_target(
    transport: &dyn Transport,
    requested_target: Option<&str>,
    allowed_states: &[DeviceConnectionState],
) -> Result<String, String> {
    find_usb_adb_device(transport, requested_target, allowed_states).map(|d| d.target)
}

#[allow(clippy::too_many_arguments)]
fn recover_to_stock_or_refuse(
    transport: &dyn Transport,
    registry: &Registry,
    codename: &str,
    model: &str,
    sku: Option<&str>,
    stock_version: &str,
    stock_dir: &Path,
    config: &FirstFlightConfig,
    journal: &mut ExecutionJournal,
    failed_step_id: &str,
    failure_reason: String,
    journal_path: Option<&Path>,
) -> Result<FirstFlightOutcome, ExecutorError> {
    record_phase(
        journal,
        failed_step_id,
        StepPhase::Failed,
        failure_reason.clone(),
        journal_path,
    )?;

    let lifeline_cfg = LifelineRestoreConfig {
        erasure_consent_granted: true,
        dry_run: false,
        target: config.target.clone(),
        allow_adb_reboot_to_bootloader: true,
    };
    let mut lifeline_journal = ExecutionJournal::default();
    match execute_lifeline_restore(
        transport,
        registry,
        codename,
        model,
        sku,
        stock_dir,
        &lifeline_cfg,
        lifeline_journal.clone(),
        None,
    )? {
        LifelineOutcome::RestoredToStock {
            journal: stock_log, ..
        } => {
            lifeline_journal = stock_log;
            journal.entries.extend(lifeline_journal.entries);
            record_phase(
                journal,
                failed_step_id,
                StepPhase::Recovered,
                format!("Automatic Lifeline rollback restored stock '{stock_version}' after '{failure_reason}'."),
                journal_path,
            )?;
            Ok(FirstFlightOutcome::RecoveredToStock {
                codename: codename.to_string(),
                stock_version: stock_version.to_string(),
                failure_reason,
                journal: journal.clone(),
            })
        }
        other => refuse_ff(
            journal,
            failed_step_id,
            format!("{failure_reason}; stock recovery returned {other:?}"),
            journal_path,
        ),
    }
}

fn refuse_ff(
    journal: &mut ExecutionJournal,
    step_id: &str,
    reason: impl Into<String>,
    journal_path: Option<&Path>,
) -> Result<FirstFlightOutcome, ExecutorError> {
    let reason = reason.into();
    record_phase(
        journal,
        step_id,
        StepPhase::Failed,
        reason.clone(),
        journal_path,
    )?;
    Ok(FirstFlightOutcome::Refused {
        reason,
        journal: journal.clone(),
    })
}

#[cfg(test)]
mod tests {
    use super::{execute_first_flight_install, FirstFlightConfig, FirstFlightOutcome};
    use crate::{ExecutionJournal, ExecutorError, JournalContext, StepPhase};
    use registry::{
        BootloaderUnlockMethod, DeviceFamily, DeviceRecipe, EphemeralSigningKey,
        HardwareAttestation, RecipeActionKind, Registry, RomEntry, SignedRegistryBundle,
        StockPartitionImage, StockRestoreSpec, UnlockPolicy, VariantConstraints,
    };

    fn signed_ff_test_registry(recipes: Vec<DeviceRecipe>) -> Registry {
        let signer = EphemeralSigningKey::from_seed([0x61; 32]);
        let bundle = SignedRegistryBundle::sign_with(
            "ff-test-key",
            "2026-12-14T12:00:00Z",
            &recipes,
            &signer,
        )
        .expect("ff test bundle signs");
        Registry::from_signed_bundle(&bundle, &signer.verifying_key())
            .expect("ff test bundle verifies")
    }
    use std::cell::RefCell;
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};
    use transport::{CommandOutput, CommandSpec, Transport, TransportAction, TransportError};
    use vault::Sha256;

    static FF_TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

    fn temp_dir(label: &str) -> PathBuf {
        let seq = FF_TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "rompilot-ff-test-{label}-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create test dir");
        dir
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Mode {
        AdbSystem,
        Fastboot,
        RecoverySideload,
        BootedCustomRom,
    }

    struct MockFirstFlightTransport {
        mode: RefCell<Mode>,
        unlocked: RefCell<bool>,
        oem_unlock_allowed: bool,
        drop_on_sideload: RefCell<bool>,
        fail_boot_after_sideload: bool,
        commands: RefCell<Vec<CommandSpec>>,
    }

    impl MockFirstFlightTransport {
        fn locked_bluejay(oem_unlock_allowed: bool) -> Self {
            Self {
                mode: RefCell::new(Mode::AdbSystem),
                unlocked: RefCell::new(false),
                oem_unlock_allowed,
                drop_on_sideload: RefCell::new(false),
                fail_boot_after_sideload: false,
                commands: RefCell::new(Vec::new()),
            }
        }
    }

    impl Transport for MockFirstFlightTransport {
        fn execute(&self, spec: &CommandSpec) -> Result<CommandOutput, TransportError> {
            self.commands.borrow_mut().push(spec.clone());
            let mode = *self.mode.borrow();
            match spec.action_kind() {
                TransportAction::AdbDevices => {
                    let line = match mode {
                        Mode::AdbSystem | Mode::BootedCustomRom => {
                            "BLUEJAYUSB\tdevice usb:1 product:bluejay model:Pixel_6a device:bluejay\n"
                        }
                        Mode::RecoverySideload => "BLUEJAYUSB\tsideload usb:1\n",
                        Mode::Fastboot => "",
                    };
                    Ok(CommandOutput {
                        status_code: 0,
                        stdout: format!("List of devices attached\n{line}"),
                        stderr: String::new(),
                    })
                }
                TransportAction::AdbGetprop => {
                    if mode == Mode::BootedCustomRom && self.fail_boot_after_sideload {
                        return Err(TransportError::Disconnected);
                    }
                    let key = spec.args().last().map(String::as_str).unwrap_or("");
                    let val = match key {
                        "ro.product.device" => "bluejay",
                        "ro.product.model" => "Pixel 6a",
                        "ro.boot.hardware.sku" => "GX7AS",
                        "ro.boot.flash.locked" => {
                            if *self.unlocked.borrow() {
                                "0"
                            } else {
                                "1"
                            }
                        }
                        "sys.oem_unlock_allowed" => {
                            if self.oem_unlock_allowed {
                                "1"
                            } else {
                                "0"
                            }
                        }
                        "ro.serialno" | "ro.boot.serialno" => "BLUEJAYUSB",
                        _ => "",
                    };
                    Ok(CommandOutput {
                        status_code: 0,
                        stdout: if val.is_empty() {
                            String::new()
                        } else {
                            format!("{val}\n")
                        },
                        stderr: String::new(),
                    })
                }
                TransportAction::AdbDumpsysBattery => Ok(CommandOutput {
                    status_code: 0,
                    stdout: "Current Battery Service state:\n  level: 85\n".to_string(),
                    stderr: String::new(),
                }),
                TransportAction::AdbRebootBootloader => {
                    *self.mode.borrow_mut() = Mode::Fastboot;
                    Ok(CommandOutput {
                        status_code: 0,
                        stdout: String::new(),
                        stderr: String::new(),
                    })
                }
                TransportAction::FastbootDevices => {
                    let stdout = if mode == Mode::Fastboot {
                        "BLUEJAYUSB\tfastboot\n".to_string()
                    } else {
                        String::new()
                    };
                    Ok(CommandOutput {
                        status_code: 0,
                        stdout,
                        stderr: String::new(),
                    })
                }
                TransportAction::FastbootGetvar => {
                    if mode != Mode::Fastboot {
                        return Err(TransportError::Disconnected);
                    }
                    let var = spec.fastboot_var_name().unwrap_or("");
                    let val = match var {
                        "product" => Some("bluejay".to_string()),
                        "unlocked" => {
                            Some(if *self.unlocked.borrow() { "yes" } else { "no" }.to_string())
                        }
                        "current-slot" => Some("a".to_string()),
                        "anti" => Some("2".to_string()),
                        "is-userspace" => Some("no".to_string()),
                        "hw-revision" => Some("GX7AS".to_string()),
                        "serialno" => Some("BLUEJAYUSB".to_string()),
                        _ => None,
                    };
                    match val {
                        Some(v) => Ok(CommandOutput {
                            status_code: 0,
                            stdout: String::new(),
                            stderr: format!("(bootloader) {var}: {v}\n"),
                        }),
                        None => Err(TransportError::NonZeroExit {
                            program: "fastboot".to_string(),
                            code: 1,
                            stderr: "unknown variable".to_string(),
                        }),
                    }
                }
                TransportAction::FastbootFlashingUnlock => {
                    *self.unlocked.borrow_mut() = true;
                    Ok(CommandOutput {
                        status_code: 0,
                        stdout: String::new(),
                        stderr: "OKAY\n".to_string(),
                    })
                }
                TransportAction::FastbootFlashPartition => Ok(CommandOutput {
                    status_code: 0,
                    stdout: String::new(),
                    stderr: "OKAY\n".to_string(),
                }),
                TransportAction::FastbootRebootRecovery => {
                    *self.mode.borrow_mut() = Mode::RecoverySideload;
                    Ok(CommandOutput {
                        status_code: 0,
                        stdout: String::new(),
                        stderr: String::new(),
                    })
                }
                TransportAction::AdbSideload => {
                    if *self.drop_on_sideload.borrow() {
                        *self.drop_on_sideload.borrow_mut() = false;
                        return Err(TransportError::Disconnected);
                    }
                    Ok(CommandOutput {
                        status_code: 0,
                        stdout: "Total xfer: 1.00x\n".to_string(),
                        stderr: String::new(),
                    })
                }
                TransportAction::AdbReboot => {
                    *self.mode.borrow_mut() = if self.fail_boot_after_sideload {
                        Mode::Fastboot
                    } else {
                        Mode::BootedCustomRom
                    };
                    Ok(CommandOutput {
                        status_code: 0,
                        stdout: String::new(),
                        stderr: String::new(),
                    })
                }
                TransportAction::FastbootSetActive | TransportAction::FastbootReboot => {
                    if spec.action_kind() == TransportAction::FastbootReboot {
                        *self.mode.borrow_mut() = Mode::AdbSystem;
                    }
                    Ok(CommandOutput {
                        status_code: 0,
                        stdout: String::new(),
                        stderr: "OKAY\n".to_string(),
                    })
                }
                _ => Err(TransportError::NonZeroExit {
                    program: spec.program().binary_name().to_string(),
                    code: 1,
                    stderr: "unexpected command in mock first flight".to_string(),
                }),
            }
        }
    }

    fn setup_first_flight_fixtures(stock_dir: &Path, rom_dir: &Path) -> Registry {
        let stock_boot = b"stock-boot-14";
        fs::write(stock_dir.join("stock-boot.img"), stock_boot).expect("write stock boot");

        let lineage_boot = b"lineage-boot-24";
        let lineage_zip = b"lineage-24.0-bluejay-signed-zip-payload";
        fs::write(rom_dir.join("lineage-boot.img"), lineage_boot).expect("write rom boot");
        fs::write(rom_dir.join("lineage-24.0-bluejay.zip"), lineage_zip).expect("write rom zip");

        let recipe = DeviceRecipe {
            codename: "bluejay".to_string(),
            models: vec!["Pixel 6a".to_string()],
            skus: vec!["GX7AS".to_string()],
            roms: vec![RomEntry {
                project: "LineageOS".to_string(),
                version: "24.0".to_string(),
                sha256: Sha256::digest_hex(lineage_zip),
                min_anti_rollback: Some(2),
                archive_filename: Some("lineage-24.0-bluejay.zip".to_string()),
                archive_bytes: Some(lineage_zip.len() as u64),
                boot_partitions: vec![StockPartitionImage {
                    partition: "boot".to_string(),
                    image_filename: "lineage-boot.img".to_string(),
                    sha256: Sha256::digest_hex(lineage_boot),
                    bytes: lineage_boot.len() as u64,
                    allow_critical_partition: false,
                }],
            }],
            actions: vec![
                RecipeActionKind::UnlockGuidance,
                RecipeActionKind::FlashPartition,
                RecipeActionKind::RebootBootloader,
                RecipeActionKind::VerifyBoot,
            ],
            unlock_policy: UnlockPolicy::Allowed,
            stock_restore: Some(StockRestoreSpec {
                version: "bluejay-stock-14".to_string(),
                min_anti_rollback: Some(2),
                archive_sha256: "b".repeat(64),
                archive_bytes: 1024,
                target_slot: Some("a".to_string()),
                partitions: vec![StockPartitionImage {
                    partition: "boot".to_string(),
                    image_filename: "stock-boot.img".to_string(),
                    sha256: Sha256::digest_hex(stock_boot),
                    bytes: stock_boot.len() as u64,
                    allow_critical_partition: false,
                }],
            }),
            family: DeviceFamily::Pixel,
            unlock_method: BootloaderUnlockMethod::FastbootFlashingUnlock,
            variant_constraints: VariantConstraints::default(),
            hardware_attestation: HardwareAttestation::default(),
            format_version: None,
        };

        signed_ff_test_registry(vec![recipe])
    }

    #[test]
    fn first_flight_guards_unlock_sideload_resume_and_automatic_stock_recovery() {
        let dir = temp_dir("flow");
        let stock_dir = dir.join("stock");
        let rom_dir = dir.join("rom");
        fs::create_dir_all(&stock_dir).expect("stock dir");
        fs::create_dir_all(&rom_dir).expect("rom dir");
        let registry = setup_first_flight_fixtures(&stock_dir, &rom_dir);
        let journal_path = dir.join("ff-journal.json");

        let base_cfg = FirstFlightConfig {
            project: "LineageOS".to_string(),
            version: "24.0".to_string(),
            erasure_consent_granted: true,
            dry_run: false,
            target: None,
            allow_adb_reboot_to_bootloader: true,
            unlock_confirmed_on_device: true,
            motorola_unlock_key: None,
        };

        // 1. Dry run requires no consent and executes zero write commands.
        let dry_t = MockFirstFlightTransport::locked_bluejay(true);
        let dry = execute_first_flight_install(
            &dry_t,
            &registry,
            "bluejay",
            "Pixel 6a",
            Some("GX7AS"),
            &stock_dir,
            &rom_dir,
            &FirstFlightConfig {
                erasure_consent_granted: false,
                dry_run: true,
                ..base_cfg.clone()
            },
            ExecutionJournal::default(),
            None,
        )
        .expect("dry run returns DryRunValidated");
        assert!(matches!(dry, FirstFlightOutcome::DryRunValidated { .. }));
        assert!(dry_t.commands.borrow().iter().all(|c| c.is_read_only()));

        // 2. Non-dry-run refuses without S12 consent.
        assert!(matches!(
            execute_first_flight_install(
                &dry_t,
                &registry,
                "bluejay",
                "Pixel 6a",
                Some("GX7AS"),
                &stock_dir,
                &rom_dir,
                &FirstFlightConfig {
                    erasure_consent_granted: false,
                    ..base_cfg.clone()
                },
                ExecutionJournal::default(),
                None,
            ),
            Err(ExecutorError::ConsentRequired)
        ));

        // 3. Locked device without OEM unlocking enabled returns UnlockGuidanceRequired (S10).
        let no_oem = MockFirstFlightTransport::locked_bluejay(false);
        let guide = execute_first_flight_install(
            &no_oem,
            &registry,
            "bluejay",
            "Pixel 6a",
            Some("GX7AS"),
            &stock_dir,
            &rom_dir,
            &base_cfg,
            ExecutionJournal::default(),
            None,
        )
        .expect("OEM disabled returns guidance");
        assert!(matches!(
            guide,
            FirstFlightOutcome::UnlockGuidanceRequired { .. }
        ));

        // 4. Interrupt during sideload, reload journal, and resume cleanly to Installed.
        let drop_t = MockFirstFlightTransport::locked_bluejay(true);
        *drop_t.drop_on_sideload.borrow_mut() = true;
        let interrupted = execute_first_flight_install(
            &drop_t,
            &registry,
            "bluejay",
            "Pixel 6a",
            Some("GX7AS"),
            &stock_dir,
            &rom_dir,
            &base_cfg,
            ExecutionJournal::default(),
            Some(&journal_path),
        )
        .expect("sideload drop returns Interrupted");
        assert!(matches!(
            interrupted,
            FirstFlightOutcome::Interrupted {
                ref step_id,
                phase: StepPhase::PreLogged,
                ..
            } if step_id == "first-flight-sideload-rom"
        ));

        let saved = ExecutionJournal::load_from_path(&journal_path).expect("journal loads");
        let installed = execute_first_flight_install(
            &drop_t,
            &registry,
            "bluejay",
            "Pixel 6a",
            Some("GX7AS"),
            &stock_dir,
            &rom_dir,
            &base_cfg,
            saved,
            Some(&journal_path),
        )
        .expect("resume installs cleanly");
        assert!(matches!(
            installed,
            FirstFlightOutcome::Installed {
                ref codename,
                unlocked_during_run: true,
                ..
            } if codename == "bluejay"
        ));

        // 5. Boot verification failure triggers automatic Lifeline stock recovery (0 unrecovered failures).
        let mut fail_boot_t = MockFirstFlightTransport::locked_bluejay(true);
        fail_boot_t.fail_boot_after_sideload = true;
        let recovered = execute_first_flight_install(
            &fail_boot_t,
            &registry,
            "bluejay",
            "Pixel 6a",
            Some("GX7AS"),
            &stock_dir,
            &rom_dir,
            &base_cfg,
            ExecutionJournal::default(),
            None,
        )
        .expect("boot failure rolls back cleanly via Lifeline");
        assert!(matches!(
            recovered,
            FirstFlightOutcome::RecoveredToStock { ref stock_version, .. }
                if stock_version == "bluejay-stock-14"
        ));

        let _ = fs::remove_dir_all(&dir);
    }

    struct MotoAndCarrierMock {
        codename: String,
        model: String,
        sku: String,
        carrier: String,
        project_name: String,
        mode: RefCell<Mode>,
        unlocked: RefCell<bool>,
        commands: RefCell<Vec<CommandSpec>>,
    }

    impl Transport for MotoAndCarrierMock {
        fn execute(&self, spec: &CommandSpec) -> Result<CommandOutput, TransportError> {
            self.commands.borrow_mut().push(spec.clone());
            let mode = *self.mode.borrow();
            match spec.action_kind() {
                TransportAction::AdbDevices => {
                    let line = match mode {
                        Mode::AdbSystem | Mode::BootedCustomRom => format!(
                            "MOTODEV01\tdevice usb:1 product:{} model:{} device:{}\n",
                            self.codename, self.codename, self.codename
                        ),
                        Mode::RecoverySideload => "MOTODEV01\tsideload usb:1\n".to_string(),
                        Mode::Fastboot => String::new(),
                    };
                    Ok(CommandOutput {
                        status_code: 0,
                        stdout: format!("List of devices attached\n{line}"),
                        stderr: String::new(),
                    })
                }
                TransportAction::AdbGetprop => {
                    let key = spec.args().last().map(String::as_str).unwrap_or("");
                    let val = match key {
                        "ro.product.device" => self.codename.as_str(),
                        "ro.product.model" => self.model.as_str(),
                        "ro.boot.hardware.sku" => self.sku.as_str(),
                        "ro.boot.flash.locked" => {
                            if *self.unlocked.borrow() {
                                "0"
                            } else {
                                "1"
                            }
                        }
                        "sys.oem_unlock_allowed" => "1",
                        "ro.carrier" => self.carrier.as_str(),
                        "ro.boot.project_name" => self.project_name.as_str(),
                        "ro.serialno" | "ro.boot.serialno" => "MOTODEV01",
                        _ => "",
                    };
                    Ok(CommandOutput {
                        status_code: 0,
                        stdout: if val.is_empty() {
                            String::new()
                        } else {
                            format!("{val}\n")
                        },
                        stderr: String::new(),
                    })
                }
                TransportAction::AdbDumpsysBattery => Ok(CommandOutput {
                    status_code: 0,
                    stdout: "Current Battery Service state:\n  level: 85\n".to_string(),
                    stderr: String::new(),
                }),
                TransportAction::AdbRebootBootloader => {
                    *self.mode.borrow_mut() = Mode::Fastboot;
                    Ok(CommandOutput {
                        status_code: 0,
                        stdout: String::new(),
                        stderr: String::new(),
                    })
                }
                TransportAction::FastbootDevices => Ok(CommandOutput {
                    status_code: 0,
                    stdout: if mode == Mode::Fastboot {
                        "MOTODEV01\tfastboot\n".to_string()
                    } else {
                        String::new()
                    },
                    stderr: String::new(),
                }),
                TransportAction::FastbootGetvar => {
                    let var = spec.fastboot_var_name().unwrap_or("");
                    let val = match var {
                        "product" => Some(self.codename.clone()),
                        "unlocked" => {
                            Some(if *self.unlocked.borrow() { "yes" } else { "no" }.to_string())
                        }
                        "current-slot" => Some("a".to_string()),
                        "anti" => Some("2".to_string()),
                        "is-userspace" => Some("no".to_string()),
                        "hw-revision" => Some(self.sku.clone()),
                        "hwc" => Some("NA".to_string()),
                        "ro.carrier" => Some(self.carrier.clone()),
                        "serialno" => Some("MOTODEV01".to_string()),
                        _ => None,
                    };
                    match val {
                        Some(v) => Ok(CommandOutput {
                            status_code: 0,
                            stdout: String::new(),
                            stderr: format!("(bootloader) {var}: {v}\n"),
                        }),
                        None => Err(TransportError::NonZeroExit {
                            program: "fastboot".to_string(),
                            code: 1,
                            stderr: "unknown variable".to_string(),
                        }),
                    }
                }
                TransportAction::FastbootOemGetUnlockData => Ok(CommandOutput {
                    status_code: 0,
                    stdout: String::new(),
                    stderr: concat!(
                        "(bootloader) Unlock data:\n",
                        "(bootloader) 3A55000011112222#\n",
                        "(bootloader) 3333444455556666\n",
                        "OKAY\n",
                    )
                    .to_string(),
                }),
                TransportAction::FastbootOemUnlock => {
                    *self.unlocked.borrow_mut() = true;
                    Ok(CommandOutput {
                        status_code: 0,
                        stdout: String::new(),
                        stderr: "OKAY\n".to_string(),
                    })
                }
                TransportAction::FastbootFlashPartition => Ok(CommandOutput {
                    status_code: 0,
                    stdout: String::new(),
                    stderr: "OKAY\n".to_string(),
                }),
                TransportAction::FastbootRebootRecovery => {
                    *self.mode.borrow_mut() = Mode::RecoverySideload;
                    Ok(CommandOutput {
                        status_code: 0,
                        stdout: String::new(),
                        stderr: String::new(),
                    })
                }
                TransportAction::AdbSideload => Ok(CommandOutput {
                    status_code: 0,
                    stdout: "Total xfer: 1.00x\n".to_string(),
                    stderr: String::new(),
                }),
                TransportAction::AdbReboot => {
                    *self.mode.borrow_mut() = Mode::BootedCustomRom;
                    Ok(CommandOutput {
                        status_code: 0,
                        stdout: String::new(),
                        stderr: String::new(),
                    })
                }
                _ => Err(TransportError::NonZeroExit {
                    program: spec.program().binary_name().to_string(),
                    code: 1,
                    stderr: "unexpected command".to_string(),
                }),
            }
        }
    }

    #[test]
    fn motorola_oem_unlock_key_flow_and_carrier_refusal_work_cleanly() {
        let dir = temp_dir("moto-fleet");
        let stock_dir = dir.join("stock");
        let rom_dir = dir.join("rom");
        fs::create_dir_all(&stock_dir).expect("stock dir");
        fs::create_dir_all(&rom_dir).expect("rom dir");

        let stock_boot = b"moto-stock-boot";
        let rom_vbmeta = b"moto-rom-vbmeta";
        let rom_dtbo = b"moto-rom-dtbo";
        let rom_boot = b"moto-rom-boot";
        let rom_zip = b"moto-rom-zip";
        fs::write(stock_dir.join("boot.img"), stock_boot).expect("write stock");
        fs::write(rom_dir.join("vbmeta.img"), rom_vbmeta).expect("write vbmeta");
        fs::write(rom_dir.join("dtbo.img"), rom_dtbo).expect("write dtbo");
        fs::write(rom_dir.join("boot.img"), rom_boot).expect("write boot");
        fs::write(rom_dir.join("simos-moto.zip"), rom_zip).expect("write zip");

        let recipe = DeviceRecipe {
            codename: "sim-moto-fleet".to_string(),
            models: vec!["RomPilot Sim Moto".to_string()],
            skus: vec!["SIM-MOTO-RETUS".to_string()],
            roms: vec![RomEntry {
                project: "SimOS-Fleet".to_string(),
                version: "24.0-sim".to_string(),
                sha256: Sha256::digest_hex(rom_zip),
                min_anti_rollback: Some(1),
                archive_filename: Some("simos-moto.zip".to_string()),
                archive_bytes: Some(rom_zip.len() as u64),
                boot_partitions: vec![
                    StockPartitionImage {
                        partition: "vbmeta".to_string(),
                        image_filename: "vbmeta.img".to_string(),
                        sha256: Sha256::digest_hex(rom_vbmeta),
                        bytes: rom_vbmeta.len() as u64,
                        allow_critical_partition: false,
                    },
                    StockPartitionImage {
                        partition: "dtbo".to_string(),
                        image_filename: "dtbo.img".to_string(),
                        sha256: Sha256::digest_hex(rom_dtbo),
                        bytes: rom_dtbo.len() as u64,
                        allow_critical_partition: false,
                    },
                    StockPartitionImage {
                        partition: "boot".to_string(),
                        image_filename: "boot.img".to_string(),
                        sha256: Sha256::digest_hex(rom_boot),
                        bytes: rom_boot.len() as u64,
                        allow_critical_partition: false,
                    },
                ],
            }],
            actions: vec![
                RecipeActionKind::UnlockGuidance,
                RecipeActionKind::FlashPartition,
                RecipeActionKind::RebootBootloader,
                RecipeActionKind::VerifyBoot,
            ],
            unlock_policy: UnlockPolicy::Allowed,
            stock_restore: Some(StockRestoreSpec {
                version: "moto-stock-14".to_string(),
                min_anti_rollback: Some(2),
                archive_sha256: "d".repeat(64),
                archive_bytes: 512,
                target_slot: Some("a".to_string()),
                partitions: vec![StockPartitionImage {
                    partition: "boot".to_string(),
                    image_filename: "boot.img".to_string(),
                    sha256: Sha256::digest_hex(stock_boot),
                    bytes: stock_boot.len() as u64,
                    allow_critical_partition: false,
                }],
            }),
            family: DeviceFamily::Motorola,
            unlock_method: BootloaderUnlockMethod::MotorolaOemUnlockKey,
            variant_constraints: VariantConstraints {
                blocked_carriers: vec!["vzw".to_string(), "att".to_string()],
                allowed_regions: vec!["NA".to_string()],
                blocked_project_ids: Vec::new(),
            },
            hardware_attestation: HardwareAttestation::default(),
            format_version: None,
        };
        let registry = signed_ff_test_registry(vec![recipe]);

        // 1. Carrier-blocked variant is refused BEFORE any write commands.
        let vzw = MotoAndCarrierMock {
            codename: "sim-moto-fleet".to_string(),
            model: "RomPilot Sim Moto".to_string(),
            sku: "SIM-MOTO-RETUS".to_string(),
            carrier: "vzw".to_string(),
            project_name: String::new(),
            mode: RefCell::new(Mode::AdbSystem),
            unlocked: RefCell::new(false),
            commands: RefCell::new(Vec::new()),
        };
        let cfg_with_key = FirstFlightConfig {
            project: "SimOS-Fleet".to_string(),
            version: "24.0-sim".to_string(),
            erasure_consent_granted: true,
            dry_run: false,
            target: None,
            allow_adb_reboot_to_bootloader: true,
            unlock_confirmed_on_device: true,
            motorola_unlock_key: Some("MOTO99SIMKEY12345678".to_string()),
        };
        let refused = execute_first_flight_install(
            &vzw,
            &registry,
            "sim-moto-fleet",
            "RomPilot Sim Moto",
            Some("SIM-MOTO-RETUS"),
            &stock_dir,
            &rom_dir,
            &cfg_with_key,
            ExecutionJournal::default(),
            None,
        )
        .expect("carrier block returns Refused");
        assert!(matches!(refused, FirstFlightOutcome::Refused { .. }));
        assert!(vzw.commands.borrow().iter().all(|c| c.is_read_only()));

        // 2. Without motorola_unlock_key, Motorola queries oem get_unlock_data and guides user.
        let retus = MotoAndCarrierMock {
            codename: "sim-moto-fleet".to_string(),
            model: "RomPilot Sim Moto".to_string(),
            sku: "SIM-MOTO-RETUS".to_string(),
            carrier: "retus".to_string(),
            project_name: String::new(),
            mode: RefCell::new(Mode::Fastboot),
            unlocked: RefCell::new(false),
            commands: RefCell::new(Vec::new()),
        };
        let need_key = execute_first_flight_install(
            &retus,
            &registry,
            "sim-moto-fleet",
            "RomPilot Sim Moto",
            Some("SIM-MOTO-RETUS"),
            &stock_dir,
            &rom_dir,
            &FirstFlightConfig {
                motorola_unlock_key: None,
                ..cfg_with_key.clone()
            },
            ExecutionJournal::default(),
            None,
        )
        .expect("missing Motorola unlock key returns guidance");
        assert!(matches!(
            need_key,
            FirstFlightOutcome::UnlockGuidanceRequired { .. }
        ));
        assert!(retus
            .commands
            .borrow()
            .iter()
            .any(|c| c.action_kind() == TransportAction::FastbootOemGetUnlockData));

        // 3. With valid unlock key, executes oem unlock <key>, flashes vbmeta/dtbo/boot, sideloads, verifies boot.
        let installed = execute_first_flight_install(
            &retus,
            &registry,
            "sim-moto-fleet",
            "RomPilot Sim Moto",
            Some("SIM-MOTO-RETUS"),
            &stock_dir,
            &rom_dir,
            &cfg_with_key,
            ExecutionJournal::default(),
            None,
        )
        .expect("valid Motorola key installs cleanly");
        assert!(matches!(
            installed,
            FirstFlightOutcome::Installed {
                ref boot_partitions_written,
                unlocked_during_run: true,
                ..
            } if boot_partitions_written == &vec!["vbmeta", "dtbo", "boot"]
        ));
        assert!(retus
            .commands
            .borrow()
            .iter()
            .any(|c| c.action_kind() == TransportAction::FastbootOemUnlock));

        // Verify FirstFlightConfig::Debug redacts secrets and target mismatch fails cleanly with redacted serial (P1-6).
        let debug_str = format!("{cfg_with_key:?}");
        assert!(!debug_str.contains("MOTO99SIMKEY12345678"));
        let bad_target = execute_first_flight_install(
            &retus,
            &registry,
            "sim-moto-fleet",
            "RomPilot Sim Moto",
            Some("SIM-MOTO-RETUS"),
            &stock_dir,
            &rom_dir,
            &FirstFlightConfig {
                target: Some("SECRET_SERIAL_XYZ".to_string()),
                ..cfg_with_key.clone()
            },
            ExecutionJournal::default(),
            None,
        )
        .expect("missing target returns Refused");
        if let FirstFlightOutcome::Refused { reason, .. } = bad_target {
            assert!(!reason.contains("SECRET_SERIAL_XYZ"));
        } else {
            panic!("expected Refused outcome on missing target");
        }

        // Verify stale JournalContext fails closed on resume (P0-3).
        let stale_ff_journal = ExecutionJournal {
            context: Some(JournalContext {
                operation_kind: "first_flight_install".to_string(),
                codename: "other-codename".to_string(),
                model: "Other".to_string(),
                sku: None,
                target_fingerprint: None,
                stock_version: Some("other-stock".to_string()),
                rom_sha256: Some("0".repeat(64)),
            }),
            entries: vec![crate::JournalEntry {
                step_id: "first-flight-reboot-recovery".to_string(),
                phase: StepPhase::PostVerified,
                detail: "spoofed recovery".to_string(),
            }],
        };
        let spoofed = execute_first_flight_install(
            &retus,
            &registry,
            "sim-moto-fleet",
            "RomPilot Sim Moto",
            Some("SIM-MOTO-RETUS"),
            &stock_dir,
            &rom_dir,
            &cfg_with_key,
            stale_ff_journal,
            None,
        )
        .expect("spoofed journal returns Refused");
        assert!(matches!(spoofed, FirstFlightOutcome::Refused { .. }));

        // Verify Step 3 / D-011 guided vs expert-lane gates enforce S3 & S8 boundaries cleanly.
        let l1_report = inspect::InspectionReport {
            trust_level: inspect::TrustLevel::L1FitsUnknownOrigin,
            trust_label: "L1 Fits, unknown origin".to_string(),
            headline: "L1".to_string(),
            may_flash_guided: false,
            may_flash_expert_only: true,
            artifact_kind: inspect::ArtifactKind::OtaZip,
            staged_sha256: "a".repeat(64),
            staged_bytes: 123,
            redacted_file_label: "<FILE>.zip".to_string(),
            device_row: inspect::InspectRow {
                label: "Device".to_string(),
                status: "Fit".to_string(),
                detail: "fit".to_string(),
            },
            firmware_row: inspect::InspectRow {
                label: "Firmware".to_string(),
                status: "Inspected".to_string(),
                detail: "ok".to_string(),
            },
            rollback_row: inspect::InspectRow {
                label: "Rollback".to_string(),
                status: "OK".to_string(),
                detail: "ok".to_string(),
            },
            origin_row: inspect::InspectRow {
                label: "Origin".to_string(),
                status: "Unknown".to_string(),
                detail: "unknown".to_string(),
            },
            not_checked_row: inspect::InspectRow {
                label: "Not Checked".to_string(),
                status: "Limits".to_string(),
                detail: "not checked".to_string(),
            },
            malware_notice: inspect::MALWARE_DISCLAIMER.to_string(),
            expert_warning: Some(inspect::L1_EXPERT_WARNING.to_string()),
            warnings: Vec::new(),
        };
        assert!(super::validate_guided_inspection_gate(&l1_report).is_err());

        let moto_profile = probe::DeviceProfile {
            codename: "sim-moto-fleet".to_string(),
            model: "RomPilot Sim Moto".to_string(),
            sku: Some("SIM-MOTO-RETUS".to_string()),
            android_version: Some("15".to_string()),
            security_patch: Some("2026-10-05".to_string()),
            bootloader_unlocked: Some(true),
            battery_percent: Some(90),
            ab_slots: Some(true),
            anti_rollback_index: Some(2),
            transport_mode: probe::TransportMode::UsbAdb,
            properties: std::collections::BTreeMap::new(),
        };
        let moto_stock_spec = registry
            .find_matching(
                "sim-moto-fleet",
                "RomPilot Sim Moto",
                Some("SIM-MOTO-RETUS"),
            )
            .expect("moto recipe")
            .stock_restore
            .clone()
            .expect("moto stock spec");

        assert!(super::validate_expert_lane_prerequisites(
            &moto_profile,
            &stock_dir,
            &moto_stock_spec,
            &l1_report,
            "wrong phrase",
            &["boot".to_string()],
        )
        .is_err());
        assert!(super::validate_expert_lane_prerequisites(
            &moto_profile,
            &stock_dir,
            &moto_stock_spec,
            &l1_report,
            planner::EXPERT_LANE_CONFIRMATION_PHRASE,
            &["modem".to_string()],
        )
        .is_err());
        assert!(super::validate_expert_lane_prerequisites(
            &moto_profile,
            &stock_dir,
            &moto_stock_spec,
            &l1_report,
            planner::EXPERT_LANE_CONFIRMATION_PHRASE,
            &["boot".to_string()],
        )
        .is_ok());

        let _ = fs::remove_dir_all(&dir);
    }
}
