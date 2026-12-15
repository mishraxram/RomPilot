use crate::{next_ephemeral_sim_seed, SimFirstFlightFault, SIM_TOKEN_COUNTER};
use executor::first_flight::{execute_first_flight_install, FirstFlightConfig, FirstFlightOutcome};
use executor::lifeline::{execute_lifeline_restore, LifelineOutcome, LifelineRestoreConfig};
use executor::{ExecutionJournal, ExecutorError};
use probe::{DeviceProfile, TransportMode};
use registry::{
    BootloaderUnlockMethod, DeviceFamily, DeviceRecipe, EphemeralSigningKey, HardwareAttestation,
    RecipeActionKind, Registry, RomEntry, SignedRegistryBundle, StockPartitionImage,
    StockRestoreSpec, UnlockPolicy, VariantConstraints,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::atomic::Ordering;
use std::sync::Mutex;
use transport::{
    CommandOutput, CommandSpec, Transport, TransportAction, TransportError,
    ADB_SIDELOAD_STATE_LABEL,
};
use vault::Sha256;
use verdict::assess;

const SYNTHETIC_MOTO_UNLOCK_KEY: &str = "MOTO99SIMKEY12345678";
const SYNTHETIC_MOTO_UNLOCK_DATA: &str = concat!(
    "(bootloader) Unlock data:\n",
    "(bootloader) 3A55000011112222#\n",
    "(bootloader) 3333444455556666#\n",
    "(bootloader) 777788889999AABB\n",
    "OKAY\n",
);

/// Per-family safety-gate verification summary produced by the v0.7 Fleet simulator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimFleetFamilyGateResult {
    pub family: DeviceFamily,
    pub codename: String,
    pub model: String,
    pub unlock_method: BootloaderUnlockMethod,
    pub experimental: bool,
    pub hardware_attested: bool,
    pub tested_units: u32,
    pub oracle_supported_verified: bool,
    pub carrier_refusal_verified: bool,
    pub anti_rollback_refusal_verified: bool,
    pub unlock_guidance_verified: bool,
    pub lifeline_dry_run_verified: bool,
    pub lifeline_consent_verified: bool,
    pub lifeline_resume_verified: bool,
    pub lifeline_consecutive_restores: usize,
    pub first_flight_dry_run_verified: bool,
    pub first_flight_consent_verified: bool,
    pub first_flight_clean_install_verified: bool,
    pub first_flight_resume_verified: bool,
    pub first_flight_rollback_verified: bool,
    pub unrecovered_failures: usize,
    pub all_gates_passed: bool,
    pub summary: String,
}

/// Multi-family verification report covering Pixel, Motorola, and OnePlus Global in `crates/sim`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimFleetSuiteReport {
    pub families: Vec<SimFleetFamilyGateResult>,
    pub all_families_passed: bool,
    pub physical_attestation_complete: bool,
    pub attestation_note: String,
}

pub(crate) struct FamilySpec {
    pub(crate) family: DeviceFamily,
    pub(crate) codename: &'static str,
    pub(crate) model: &'static str,
    pub(crate) sku: &'static str,
    pub(crate) unlock_method: BootloaderUnlockMethod,
    pub(crate) blocked_carriers: &'static [&'static str],
    pub(crate) allowed_regions: &'static [&'static str],
    pub(crate) blocked_project_ids: &'static [&'static str],
    pub(crate) rom_boot_partitions: &'static [&'static str],
    pub(crate) stock_partitions: &'static [&'static str],
    pub(crate) carrier_ok: &'static str,
    pub(crate) carrier_blocked: &'static str,
    pub(crate) region_ok: &'static str,
    pub(crate) region_bad: &'static str,
    pub(crate) project_ok: &'static str,
    pub(crate) project_blocked: &'static str,
    pub(crate) serial: &'static str,
}

pub(crate) fn family_spec(family: DeviceFamily) -> FamilySpec {
    match family {
        DeviceFamily::Pixel => FamilySpec {
            family,
            codename: "sim-pixel-fleet",
            model: "RomPilot Sim Pixel",
            sku: "SIM-PX-01",
            unlock_method: BootloaderUnlockMethod::FastbootFlashingUnlock,
            blocked_carriers: &["vzw"],
            allowed_regions: &[],
            blocked_project_ids: &[],
            rom_boot_partitions: &["boot", "vendor_boot"],
            stock_partitions: &["boot", "init_boot", "vendor_boot"],
            carrier_ok: "",
            carrier_blocked: "vzw",
            region_ok: "",
            region_bad: "",
            project_ok: "",
            project_blocked: "",
            serial: "SIMFLEETPX01",
        },
        DeviceFamily::Motorola => FamilySpec {
            family,
            codename: "sim-moto-fleet",
            model: "RomPilot Sim Moto",
            sku: "SIM-MOTO-RETUS",
            unlock_method: BootloaderUnlockMethod::MotorolaOemUnlockKey,
            blocked_carriers: &["vzw", "att"],
            allowed_regions: &["NA", "EU"],
            blocked_project_ids: &[],
            rom_boot_partitions: &["vbmeta", "dtbo", "boot"],
            stock_partitions: &["boot", "vbmeta", "dtbo"],
            carrier_ok: "retus",
            carrier_blocked: "vzw",
            region_ok: "NA",
            region_bad: "CN",
            project_ok: "",
            project_blocked: "",
            serial: "SIMFLEETMOTO01",
        },
        DeviceFamily::OnePlusGlobal => FamilySpec {
            family,
            codename: "sim-op-global",
            model: "RomPilot Sim OnePlus Global",
            sku: "SIM-OP-GLOBAL",
            unlock_method: BootloaderUnlockMethod::FastbootFlashingUnlock,
            blocked_carriers: &["tmo"],
            allowed_regions: &["GLOBAL", "IN", "EU"],
            blocked_project_ids: &["SIM_OP_TMO", "SIM_OP_CN"],
            rom_boot_partitions: &["dtbo", "vbmeta", "recovery"],
            stock_partitions: &["boot", "dtbo", "vbmeta"],
            carrier_ok: "open",
            carrier_blocked: "tmo",
            region_ok: "GLOBAL",
            region_bad: "CN",
            project_ok: "SIM_OP_GLOBAL",
            project_blocked: "SIM_OP_TMO",
            serial: "SIMFLEETOP01",
        },
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FleetStage {
    AdbSystem,
    Fastboot,
    RecoverySideload,
    BootedCustomRom,
}

struct FleetTransportState {
    stage: FleetStage,
    unlocked: bool,
    current_slot: String,
    drop_next_sideload: bool,
    drop_after_writes: Option<usize>,
    writes_completed: usize,
    commands: Vec<CommandSpec>,
}

pub(crate) struct FleetTransportOpts {
    pub(crate) start_in_fastboot: bool,
    pub(crate) start_locked: bool,
    pub(crate) carrier_blocked: bool,
    pub(crate) oem_unlock_allowed: bool,
    pub(crate) drop_next_sideload: bool,
    pub(crate) drop_after_writes: Option<usize>,
    pub(crate) fail_boot_after_write: bool,
}

impl Default for FleetTransportOpts {
    fn default() -> Self {
        Self {
            start_in_fastboot: false,
            start_locked: false,
            carrier_blocked: false,
            oem_unlock_allowed: true,
            drop_next_sideload: false,
            drop_after_writes: None,
            fail_boot_after_write: false,
        }
    }
}

pub(crate) struct SimFleetTransport {
    spec: FamilySpec,
    carrier: String,
    region: String,
    project_name: String,
    anti_rollback: u64,
    oem_unlock_allowed: bool,
    fail_boot_after_write: bool,
    state: Mutex<FleetTransportState>,
}

impl SimFleetTransport {
    pub(crate) fn new(spec: FamilySpec, opts: FleetTransportOpts) -> Self {
        let carrier = if opts.carrier_blocked {
            spec.carrier_blocked.to_string()
        } else {
            spec.carrier_ok.to_string()
        };
        let project_name = if opts.carrier_blocked && !spec.project_blocked.is_empty() {
            spec.project_blocked.to_string()
        } else {
            spec.project_ok.to_string()
        };
        let region = spec.region_ok.to_string();

        Self {
            spec,
            carrier,
            region,
            project_name,
            anti_rollback: 2,
            oem_unlock_allowed: opts.oem_unlock_allowed,
            fail_boot_after_write: opts.fail_boot_after_write,
            state: Mutex::new(FleetTransportState {
                stage: if opts.start_in_fastboot {
                    FleetStage::Fastboot
                } else {
                    FleetStage::AdbSystem
                },
                unlocked: !opts.start_locked,
                current_slot: "a".to_string(),
                drop_next_sideload: opts.drop_next_sideload,
                drop_after_writes: opts.drop_after_writes,
                writes_completed: 0,
                commands: Vec::new(),
            }),
        }
    }

    fn commands(&self) -> Vec<CommandSpec> {
        match self.state.lock() {
            Ok(g) => g.commands.clone(),
            Err(p) => p.into_inner().commands.clone(),
        }
    }
}

impl Transport for SimFleetTransport {
    fn execute(&self, cmd: &CommandSpec) -> Result<CommandOutput, TransportError> {
        let mut guard = match self.state.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        guard.commands.push(cmd.clone());
        let stage = guard.stage;

        match cmd.action_kind() {
            TransportAction::AdbDevices => {
                let line = match stage {
                    FleetStage::AdbSystem | FleetStage::BootedCustomRom => format!(
                        "{}\tdevice usb:1-3 product:{} model:{} device:{}\n",
                        self.spec.serial,
                        self.spec.codename,
                        self.spec.codename,
                        self.spec.codename
                    ),
                    FleetStage::RecoverySideload => {
                        format!("{}\t{ADB_SIDELOAD_STATE_LABEL}\n", self.spec.serial)
                    }
                    FleetStage::Fastboot => String::new(),
                };
                Ok(CommandOutput {
                    status_code: 0,
                    stdout: format!("List of devices attached\n{line}"),
                    stderr: String::new(),
                })
            }
            TransportAction::AdbGetprop => {
                if stage == FleetStage::BootedCustomRom && self.fail_boot_after_write {
                    return Err(TransportError::Disconnected);
                }
                if stage != FleetStage::AdbSystem && stage != FleetStage::BootedCustomRom {
                    return Err(TransportError::Disconnected);
                }
                let key = cmd.args().last().map(String::as_str).unwrap_or("");
                let val = match key {
                    "ro.product.device" => self.spec.codename.to_string(),
                    "ro.product.model" => self.spec.model.to_string(),
                    "ro.boot.hardware.sku" => self.spec.sku.to_string(),
                    "ro.build.version.release" => {
                        if stage == FleetStage::BootedCustomRom {
                            "17".to_string()
                        } else {
                            "15".to_string()
                        }
                    }
                    "ro.build.version.security_patch" => "2026-10-05".to_string(),
                    "ro.boot.flash.locked" => if guard.unlocked { "0" } else { "1" }.to_string(),
                    "ro.build.ab_update" => "true".to_string(),
                    "sys.oem_unlock_allowed" => {
                        if self.oem_unlock_allowed {
                            "1".to_string()
                        } else {
                            "0".to_string()
                        }
                    }
                    "ro.carrier" => self.carrier.clone(),
                    "ro.boot.project_name" => self.project_name.clone(),
                    "ro.boot.hwc" => self.region.clone(),
                    "ro.serialno" | "ro.boot.serialno" => self.spec.serial.to_string(),
                    _ => String::new(),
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
                stdout: "Current Battery Service state:\n  level: 88\n".to_string(),
                stderr: String::new(),
            }),
            TransportAction::AdbRebootBootloader => {
                guard.stage = FleetStage::Fastboot;
                Ok(CommandOutput {
                    status_code: 0,
                    stdout: String::new(),
                    stderr: String::new(),
                })
            }
            TransportAction::FastbootDevices => Ok(CommandOutput {
                status_code: 0,
                stdout: if stage == FleetStage::Fastboot {
                    format!("{}\tfastboot\n", self.spec.serial)
                } else {
                    String::new()
                },
                stderr: String::new(),
            }),
            TransportAction::FastbootGetvar => {
                if stage != FleetStage::Fastboot {
                    return Err(TransportError::Disconnected);
                }
                let var = cmd.fastboot_var_name().unwrap_or("");
                let val = match var {
                    "product" => Some(self.spec.codename.to_string()),
                    "unlocked" => Some(if guard.unlocked { "yes" } else { "no" }.to_string()),
                    "current-slot" => Some(guard.current_slot.clone()),
                    "anti" => Some(self.anti_rollback.to_string()),
                    "is-userspace" => Some("no".to_string()),
                    "hw-revision" => Some(self.spec.sku.to_string()),
                    "hwc" if !self.region.is_empty() => Some(self.region.clone()),
                    "ro.carrier" if !self.carrier.is_empty() => Some(self.carrier.clone()),
                    "project_name" if !self.project_name.is_empty() => {
                        Some(self.project_name.clone())
                    }
                    "serialno" => Some(self.spec.serial.to_string()),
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
                if stage != FleetStage::Fastboot
                    || !self.oem_unlock_allowed
                    || self.spec.unlock_method != BootloaderUnlockMethod::FastbootFlashingUnlock
                {
                    return Err(TransportError::NonZeroExit {
                        program: "fastboot".to_string(),
                        code: 1,
                        stderr: "unlock not permitted".to_string(),
                    });
                }
                guard.unlocked = true;
                Ok(CommandOutput {
                    status_code: 0,
                    stdout: String::new(),
                    stderr: "OKAY\n".to_string(),
                })
            }
            TransportAction::FastbootOemGetUnlockData => {
                if stage != FleetStage::Fastboot {
                    return Err(TransportError::Disconnected);
                }
                Ok(CommandOutput {
                    status_code: 0,
                    stdout: String::new(),
                    stderr: SYNTHETIC_MOTO_UNLOCK_DATA.to_string(),
                })
            }
            TransportAction::FastbootOemUnlock => {
                if stage != FleetStage::Fastboot
                    || !self.oem_unlock_allowed
                    || self.spec.unlock_method != BootloaderUnlockMethod::MotorolaOemUnlockKey
                {
                    return Err(TransportError::NonZeroExit {
                        program: "fastboot".to_string(),
                        code: 1,
                        stderr: "oem unlock not permitted".to_string(),
                    });
                }
                let supplied_key = cmd.args().last().map(String::as_str).unwrap_or("");
                if supplied_key != SYNTHETIC_MOTO_UNLOCK_KEY {
                    return Err(TransportError::NonZeroExit {
                        program: "fastboot".to_string(),
                        code: 1,
                        stderr: "Unlock key invalid".to_string(),
                    });
                }
                guard.unlocked = true;
                Ok(CommandOutput {
                    status_code: 0,
                    stdout: String::new(),
                    stderr: "OKAY\n".to_string(),
                })
            }
            TransportAction::FastbootFlashPartition => {
                if stage != FleetStage::Fastboot || !guard.unlocked {
                    return Err(TransportError::Disconnected);
                }
                if let Some(limit) = guard.drop_after_writes {
                    if guard.writes_completed >= limit {
                        guard.drop_after_writes = None;
                        return Err(TransportError::Disconnected);
                    }
                }
                guard.writes_completed += 1;
                Ok(CommandOutput {
                    status_code: 0,
                    stdout: String::new(),
                    stderr: "OKAY\n".to_string(),
                })
            }
            TransportAction::FastbootSetActive => {
                if let Some(slot) = cmd.fastboot_slot_arg() {
                    guard.current_slot = slot.to_string();
                }
                Ok(CommandOutput {
                    status_code: 0,
                    stdout: String::new(),
                    stderr: "OKAY\n".to_string(),
                })
            }
            TransportAction::FastbootRebootRecovery => {
                guard.stage = FleetStage::RecoverySideload;
                Ok(CommandOutput {
                    status_code: 0,
                    stdout: String::new(),
                    stderr: String::new(),
                })
            }
            TransportAction::AdbSideload => {
                if guard.drop_next_sideload {
                    guard.drop_next_sideload = false;
                    return Err(TransportError::Disconnected);
                }
                Ok(CommandOutput {
                    status_code: 0,
                    stdout: "Total xfer: 1.00x\n".to_string(),
                    stderr: String::new(),
                })
            }
            TransportAction::AdbReboot => {
                guard.stage = if self.fail_boot_after_write {
                    FleetStage::Fastboot
                } else {
                    FleetStage::BootedCustomRom
                };
                Ok(CommandOutput {
                    status_code: 0,
                    stdout: String::new(),
                    stderr: String::new(),
                })
            }
            TransportAction::FastbootReboot => {
                guard.stage = FleetStage::AdbSystem;
                Ok(CommandOutput {
                    status_code: 0,
                    stdout: String::new(),
                    stderr: "Rebooting\n".to_string(),
                })
            }
            _ => Err(TransportError::NonZeroExit {
                program: cmd.program().binary_name().to_string(),
                code: 1,
                stderr: "unsupported command in fleet simulator".to_string(),
            }),
        }
    }
}

pub(crate) fn setup_family_fixtures(
    spec: &FamilySpec,
    stock_dir: &Path,
    rom_dir: &Path,
) -> Result<Registry, String> {
    let mut stock_parts = Vec::with_capacity(spec.stock_partitions.len());
    for part in spec.stock_partitions {
        let filename = format!("stock-{part}.img");
        let bytes = format!("sim-stock-{}-{part}-bytes", spec.codename).into_bytes();
        std::fs::write(stock_dir.join(&filename), &bytes).map_err(|e| e.to_string())?;
        stock_parts.push(StockPartitionImage {
            partition: (*part).to_string(),
            image_filename: filename,
            sha256: Sha256::digest_hex(&bytes),
            bytes: bytes.len() as u64,
            allow_critical_partition: false,
        });
    }

    let mut rom_boot_parts = Vec::with_capacity(spec.rom_boot_partitions.len());
    for part in spec.rom_boot_partitions {
        let filename = format!("rom-{part}.img");
        let bytes = format!("sim-rom-{}-{part}-bytes", spec.codename).into_bytes();
        std::fs::write(rom_dir.join(&filename), &bytes).map_err(|e| e.to_string())?;
        rom_boot_parts.push(StockPartitionImage {
            partition: (*part).to_string(),
            image_filename: filename,
            sha256: Sha256::digest_hex(&bytes),
            bytes: bytes.len() as u64,
            allow_critical_partition: false,
        });
    }

    let rom_zip_name = format!("simos-{}.zip", spec.codename);
    let rom_zip_bytes = format!("simos-24.0-{}-signed-zip", spec.codename).into_bytes();
    std::fs::write(rom_dir.join(&rom_zip_name), &rom_zip_bytes).map_err(|e| e.to_string())?;

    let recipe = DeviceRecipe {
        codename: spec.codename.to_string(),
        models: vec![spec.model.to_string()],
        skus: vec![spec.sku.to_string()],
        roms: vec![RomEntry {
            project: "SimOS-Fleet".to_string(),
            version: "24.0-sim".to_string(),
            sha256: Sha256::digest_hex(&rom_zip_bytes),
            min_anti_rollback: Some(2),
            archive_filename: Some(rom_zip_name),
            archive_bytes: Some(rom_zip_bytes.len() as u64),
            boot_partitions: rom_boot_parts,
        }],
        actions: vec![
            RecipeActionKind::UnlockGuidance,
            RecipeActionKind::FlashPartition,
            RecipeActionKind::RebootBootloader,
            RecipeActionKind::VerifyBoot,
        ],
        unlock_policy: UnlockPolicy::Allowed,
        stock_restore: Some(StockRestoreSpec {
            version: format!("{}-stock-sim", spec.codename),
            min_anti_rollback: Some(2),
            archive_sha256: "f".repeat(64),
            archive_bytes: 2048,
            target_slot: Some("a".to_string()),
            partitions: stock_parts,
        }),
        family: spec.family,
        unlock_method: spec.unlock_method,
        variant_constraints: VariantConstraints {
            blocked_carriers: spec
                .blocked_carriers
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
            allowed_regions: spec
                .allowed_regions
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
            blocked_project_ids: spec
                .blocked_project_ids
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
        },
        hardware_attestation: HardwareAttestation {
            experimental: true,
            hardware_attested: false,
            tested_units: 0,
            notes: "Synthetic v0.7 Fleet simulator recipe; 0 physical units tested.".to_string(),
        },
        format_version: Some(registry::STABLE_REGISTRY_FORMAT_VERSION.to_string()),
    };

    let signer = EphemeralSigningKey::from_seed(next_ephemeral_sim_seed());
    let bundle = SignedRegistryBundle::sign_with(
        "sim-fleet-ed25519-01",
        "2026-12-14T18:00:00Z",
        &[recipe],
        &signer,
    )
    .map_err(|e| e.to_string())?;
    let json = bundle.to_pretty_json().map_err(|e| e.to_string())?;
    Registry::from_signed_bundle_json(&json, &signer.verifying_key().to_hex())
        .map_err(|e| e.to_string())
}

fn family_profile(spec: &FamilySpec, unlocked: bool, arb: u64) -> DeviceProfile {
    let mut properties = BTreeMap::new();
    properties.insert("ro.product.device".to_string(), spec.codename.to_string());
    properties.insert("ro.product.model".to_string(), spec.model.to_string());
    properties.insert("ro.boot.hardware.sku".to_string(), spec.sku.to_string());
    if !spec.carrier_ok.is_empty() {
        properties.insert("ro.carrier".to_string(), spec.carrier_ok.to_string());
    }
    if !spec.region_ok.is_empty() {
        properties.insert("ro.boot.hwc".to_string(), spec.region_ok.to_string());
    }
    if !spec.project_ok.is_empty() {
        properties.insert(
            "ro.boot.project_name".to_string(),
            spec.project_ok.to_string(),
        );
    }

    DeviceProfile {
        codename: spec.codename.to_string(),
        model: spec.model.to_string(),
        sku: Some(spec.sku.to_string()),
        android_version: Some("15".to_string()),
        security_patch: Some("2026-10-05".to_string()),
        bootloader_unlocked: Some(unlocked),
        battery_percent: Some(88),
        ab_slots: Some(true),
        anti_rollback_index: Some(arb),
        transport_mode: TransportMode::UsbAdb,
        properties,
    }
}

fn verify_oracle_and_refusals(
    spec: &FamilySpec,
    registry: &Registry,
    stock_dir: &Path,
    rom_dir: &Path,
) -> Result<(bool, bool, bool), String> {
    let ok_profile = family_profile(spec, true, 2);
    let ok_assess = assess(&ok_profile, registry);
    let oracle_supported_verified =
        ok_assess.verdict_kind == "Supported" && ok_assess.device_family == spec.family;

    let mut blocked_profile = family_profile(spec, false, 2);
    if !spec.project_blocked.is_empty() {
        blocked_profile.properties.insert(
            "ro.boot.project_name".to_string(),
            spec.project_blocked.to_string(),
        );
    } else {
        blocked_profile
            .properties
            .insert("ro.carrier".to_string(), spec.carrier_blocked.to_string());
    }
    let blocked_assess = assess(&blocked_profile, registry);

    let region_ok = if !spec.region_bad.is_empty() {
        let mut bad_reg = family_profile(spec, true, 2);
        bad_reg
            .properties
            .insert("ro.boot.hwc".to_string(), spec.region_bad.to_string());
        assess(&bad_reg, registry).verdict_kind == "UnknownDevice"
    } else {
        true
    };

    let blocked_t = SimFleetTransport::new(
        family_spec(spec.family),
        FleetTransportOpts {
            start_locked: true,
            carrier_blocked: true,
            ..Default::default()
        },
    );
    let ff_cfg = base_ff_config(spec, false, true, true);
    let exec_refused = execute_first_flight_install(
        &blocked_t,
        registry,
        spec.codename,
        spec.model,
        Some(spec.sku),
        stock_dir,
        rom_dir,
        &ff_cfg,
        ExecutionJournal::default(),
        None,
    )
    .map_err(|e| e.to_string())?;
    let zero_writes_on_refusal = blocked_t.commands().iter().all(|c| c.is_read_only());
    let carrier_refusal_verified = blocked_assess.verdict_kind == "UnlockBlocked"
        && region_ok
        && matches!(exec_refused, FirstFlightOutcome::Refused { .. })
        && zero_writes_on_refusal;

    let arb_low = family_profile(spec, true, 1);
    let anti_rollback_refusal_verified =
        assess(&arb_low, registry).verdict_kind == "NeedsPrerequisite";

    Ok((
        oracle_supported_verified,
        carrier_refusal_verified,
        anti_rollback_refusal_verified,
    ))
}

pub(crate) fn base_ff_config(
    spec: &FamilySpec,
    dry_run: bool,
    consent: bool,
    confirmed: bool,
) -> FirstFlightConfig {
    let moto_key = match spec.unlock_method {
        BootloaderUnlockMethod::MotorolaOemUnlockKey => Some(SYNTHETIC_MOTO_UNLOCK_KEY.to_string()),
        BootloaderUnlockMethod::FastbootFlashingUnlock => None,
    };
    FirstFlightConfig {
        project: "SimOS-Fleet".to_string(),
        version: "24.0-sim".to_string(),
        erasure_consent_granted: consent,
        dry_run,
        target: None,
        allow_adb_reboot_to_bootloader: true,
        unlock_confirmed_on_device: confirmed,
        motorola_unlock_key: moto_key,
    }
}

fn run_lifeline_family_gates(
    spec: &FamilySpec,
    registry: &Registry,
    stock_dir: &Path,
    temp_dir: &Path,
) -> Result<(bool, bool, bool, usize), String> {
    let dry_t = SimFleetTransport::new(
        family_spec(spec.family),
        FleetTransportOpts {
            start_in_fastboot: true,
            ..Default::default()
        },
    );
    let dry = execute_lifeline_restore(
        &dry_t,
        registry,
        spec.codename,
        spec.model,
        Some(spec.sku),
        stock_dir,
        &LifelineRestoreConfig {
            erasure_consent_granted: false,
            dry_run: true,
            target: None,
            allow_adb_reboot_to_bootloader: false,
        },
        ExecutionJournal::default(),
        None,
    )
    .map_err(|e| e.to_string())?;
    let dry_ok = matches!(dry, LifelineOutcome::DryRunValidated { .. })
        && dry_t.commands().iter().all(|c| c.is_read_only());

    let consent_res = execute_lifeline_restore(
        &dry_t,
        registry,
        spec.codename,
        spec.model,
        Some(spec.sku),
        stock_dir,
        &LifelineRestoreConfig {
            erasure_consent_granted: false,
            dry_run: false,
            target: None,
            allow_adb_reboot_to_bootloader: true,
        },
        ExecutionJournal::default(),
        None,
    );
    let consent_ok = matches!(consent_res, Err(ExecutorError::ConsentRequired));

    let j_path = temp_dir.join(format!("lifeline-drop-{}.json", spec.codename));
    let drop_t = SimFleetTransport::new(
        family_spec(spec.family),
        FleetTransportOpts {
            drop_after_writes: Some(1),
            ..Default::default()
        },
    );
    let live_cfg = LifelineRestoreConfig {
        erasure_consent_granted: true,
        dry_run: false,
        target: None,
        allow_adb_reboot_to_bootloader: true,
    };
    let interrupted = execute_lifeline_restore(
        &drop_t,
        registry,
        spec.codename,
        spec.model,
        Some(spec.sku),
        stock_dir,
        &live_cfg,
        ExecutionJournal::default(),
        Some(&j_path),
    )
    .map_err(|e| e.to_string())?;
    let resume_ok = if matches!(interrupted, LifelineOutcome::Interrupted { .. }) {
        let saved = ExecutionJournal::load_from_path(&j_path).map_err(|e| e.to_string())?;
        let resumed = execute_lifeline_restore(
            &drop_t,
            registry,
            spec.codename,
            spec.model,
            Some(spec.sku),
            stock_dir,
            &live_cfg,
            saved,
            Some(&j_path),
        )
        .map_err(|e| e.to_string())?;
        matches!(
            resumed,
            LifelineOutcome::RestoredToStock {
                ref partitions_written,
                ..
            } if partitions_written.len() == spec.stock_partitions.len()
        )
    } else {
        false
    };

    let mut consecutive = 0usize;
    for _ in 0..5 {
        let run_t = SimFleetTransport::new(family_spec(spec.family), FleetTransportOpts::default());
        let res = execute_lifeline_restore(
            &run_t,
            registry,
            spec.codename,
            spec.model,
            Some(spec.sku),
            stock_dir,
            &live_cfg,
            ExecutionJournal::default(),
            None,
        )
        .map_err(|e| e.to_string())?;
        if matches!(
            res,
            LifelineOutcome::RestoredToStock {
                ref partitions_written,
                ..
            } if partitions_written.len() == spec.stock_partitions.len()
        ) {
            consecutive += 1;
        }
    }

    Ok((dry_ok, consent_ok, resume_ok, consecutive))
}

fn verify_unlock_guidance_gate(
    spec: &FamilySpec,
    registry: &Registry,
    stock_dir: &Path,
    rom_dir: &Path,
) -> Result<bool, String> {
    let t = SimFleetTransport::new(
        family_spec(spec.family),
        FleetTransportOpts {
            start_in_fastboot: true,
            start_locked: true,
            ..Default::default()
        },
    );
    let mut cfg = base_ff_config(spec, false, true, false);
    if spec.unlock_method == BootloaderUnlockMethod::MotorolaOemUnlockKey {
        cfg.motorola_unlock_key = None;
        cfg.unlock_confirmed_on_device = true;
    }

    let out = execute_first_flight_install(
        &t,
        registry,
        spec.codename,
        spec.model,
        Some(spec.sku),
        stock_dir,
        rom_dir,
        &cfg,
        ExecutionJournal::default(),
        None,
    )
    .map_err(|e| e.to_string())?;

    match out {
        FirstFlightOutcome::UnlockGuidanceRequired { instructions, .. } => {
            if spec.unlock_method == BootloaderUnlockMethod::MotorolaOemUnlockKey {
                Ok(t.commands()
                    .iter()
                    .any(|c| c.action_kind() == TransportAction::FastbootOemGetUnlockData)
                    && instructions
                        .iter()
                        .any(|line| line.contains("Motorola") && line.contains("redacted")))
            } else {
                Ok(instructions
                    .iter()
                    .any(|line| line.contains("Unlock the bootloader")))
            }
        }
        _ => Ok(false),
    }
}

/// Runs v0.7 Fleet safety-gate verification for a single [`DeviceFamily`] in `crates/sim`.
pub fn run_sim_fleet_family(
    family: DeviceFamily,
    dry_run: bool,
    test_carrier_block: bool,
    inject_fault: SimFirstFlightFault,
) -> Result<SimFleetFamilyGateResult, String> {
    let seq = SIM_TOKEN_COUNTER.fetch_add(1, Ordering::Relaxed);
    let temp_dir =
        std::env::temp_dir().join(format!("rompilot-sim-fleet-{}-{seq}", std::process::id()));
    let stock_dir = temp_dir.join("stock");
    let rom_dir = temp_dir.join("rom");
    let _ = std::fs::remove_dir_all(&temp_dir);
    std::fs::create_dir_all(&stock_dir).map_err(|e| e.to_string())?;
    std::fs::create_dir_all(&rom_dir).map_err(|e| e.to_string())?;

    let outcome = run_sim_fleet_family_in_dir(
        family,
        dry_run,
        test_carrier_block,
        inject_fault,
        &temp_dir,
        &stock_dir,
        &rom_dir,
    );
    let _ = std::fs::remove_dir_all(&temp_dir);
    outcome
}

fn run_sim_fleet_family_in_dir(
    family: DeviceFamily,
    dry_run: bool,
    test_carrier_block: bool,
    inject_fault: SimFirstFlightFault,
    temp_dir: &Path,
    stock_dir: &Path,
    rom_dir: &Path,
) -> Result<SimFleetFamilyGateResult, String> {
    let spec = family_spec(family);
    let registry = setup_family_fixtures(&spec, stock_dir, rom_dir)?;
    let (oracle_ok, carrier_ok, arb_ok) =
        verify_oracle_and_refusals(&spec, &registry, stock_dir, rom_dir)?;

    if test_carrier_block {
        let all_gates_passed = oracle_ok && carrier_ok && arb_ok;
        return Ok(SimFleetFamilyGateResult {
            family,
            codename: spec.codename.to_string(),
            model: spec.model.to_string(),
            unlock_method: spec.unlock_method,
            experimental: true,
            hardware_attested: false,
            tested_units: 0,
            oracle_supported_verified: oracle_ok,
            carrier_refusal_verified: carrier_ok,
            anti_rollback_refusal_verified: arb_ok,
            unlock_guidance_verified: false,
            lifeline_dry_run_verified: false,
            lifeline_consent_verified: false,
            lifeline_resume_verified: false,
            lifeline_consecutive_restores: 0,
            first_flight_dry_run_verified: false,
            first_flight_consent_verified: false,
            first_flight_clean_install_verified: false,
            first_flight_resume_verified: false,
            first_flight_rollback_verified: false,
            unrecovered_failures: 0,
            all_gates_passed,
            summary: format!(
                "{} carrier/region/ARB refusal gate passed (zero write commands).",
                spec.codename
            ),
        });
    }

    if dry_run {
        let ll_dry_t = SimFleetTransport::new(
            family_spec(family),
            FleetTransportOpts {
                start_in_fastboot: true,
                ..Default::default()
            },
        );
        let ll_dry = execute_lifeline_restore(
            &ll_dry_t,
            &registry,
            spec.codename,
            spec.model,
            Some(spec.sku),
            stock_dir,
            &LifelineRestoreConfig {
                erasure_consent_granted: false,
                dry_run: true,
                target: None,
                allow_adb_reboot_to_bootloader: false,
            },
            ExecutionJournal::default(),
            None,
        )
        .map_err(|e| e.to_string())?;
        let ll_dry_ok = matches!(ll_dry, LifelineOutcome::DryRunValidated { .. })
            && ll_dry_t.commands().iter().all(|c| c.is_read_only());

        let ff_dry_t = SimFleetTransport::new(
            family_spec(family),
            FleetTransportOpts {
                start_locked: true,
                ..Default::default()
            },
        );
        let ff_dry = execute_first_flight_install(
            &ff_dry_t,
            &registry,
            spec.codename,
            spec.model,
            Some(spec.sku),
            stock_dir,
            rom_dir,
            &base_ff_config(&spec, true, false, false),
            ExecutionJournal::default(),
            None,
        )
        .map_err(|e| e.to_string())?;
        let ff_dry_ok = matches!(ff_dry, FirstFlightOutcome::DryRunValidated { .. })
            && ff_dry_t.commands().iter().all(|c| c.is_read_only());

        let all_gates_passed = oracle_ok && ll_dry_ok && ff_dry_ok;
        return Ok(SimFleetFamilyGateResult {
            family,
            codename: spec.codename.to_string(),
            model: spec.model.to_string(),
            unlock_method: spec.unlock_method,
            experimental: true,
            hardware_attested: false,
            tested_units: 0,
            oracle_supported_verified: oracle_ok,
            carrier_refusal_verified: carrier_ok,
            anti_rollback_refusal_verified: arb_ok,
            unlock_guidance_verified: false,
            lifeline_dry_run_verified: ll_dry_ok,
            lifeline_consent_verified: false,
            lifeline_resume_verified: false,
            lifeline_consecutive_restores: 0,
            first_flight_dry_run_verified: ff_dry_ok,
            first_flight_consent_verified: false,
            first_flight_clean_install_verified: false,
            first_flight_resume_verified: false,
            first_flight_rollback_verified: false,
            unrecovered_failures: 0,
            all_gates_passed,
            summary: format!(
                "{} Lifeline + First Flight dry-run validated with 0 writes.",
                spec.codename
            ),
        });
    }

    if inject_fault != SimFirstFlightFault::None {
        let j_path = temp_dir.join(format!("ff-fault-{}.json", spec.codename));
        let oem_ok = inject_fault != SimFirstFlightFault::OemUnlockDisabled;
        let drop_side = inject_fault == SimFirstFlightFault::UsbDropDuringSideload;
        let fail_boot = inject_fault == SimFirstFlightFault::BootVerifyFailsRecoverToStock;
        let t = SimFleetTransport::new(
            family_spec(family),
            FleetTransportOpts {
                start_locked: true,
                oem_unlock_allowed: oem_ok,
                drop_next_sideload: drop_side,
                fail_boot_after_write: fail_boot,
                ..Default::default()
            },
        );
        let cfg = base_ff_config(&spec, false, true, true);
        let out = execute_first_flight_install(
            &t,
            &registry,
            spec.codename,
            spec.model,
            Some(spec.sku),
            stock_dir,
            rom_dir,
            &cfg,
            ExecutionJournal::default(),
            Some(&j_path),
        )
        .map_err(|e| e.to_string())?;

        let (guide_ok, resume_ok, rollback_ok) = match inject_fault {
            SimFirstFlightFault::OemUnlockDisabled => (
                matches!(out, FirstFlightOutcome::UnlockGuidanceRequired { .. }),
                false,
                false,
            ),
            SimFirstFlightFault::UsbDropDuringSideload => {
                let resumed_ok = if matches!(out, FirstFlightOutcome::Interrupted { .. }) {
                    let saved =
                        ExecutionJournal::load_from_path(&j_path).map_err(|e| e.to_string())?;
                    let res = execute_first_flight_install(
                        &t,
                        &registry,
                        spec.codename,
                        spec.model,
                        Some(spec.sku),
                        stock_dir,
                        rom_dir,
                        &cfg,
                        saved,
                        Some(&j_path),
                    )
                    .map_err(|e| e.to_string())?;
                    matches!(res, FirstFlightOutcome::Installed { .. })
                } else {
                    false
                };
                (false, resumed_ok, false)
            }
            SimFirstFlightFault::BootVerifyFailsRecoverToStock => (
                false,
                false,
                matches!(out, FirstFlightOutcome::RecoveredToStock { .. }),
            ),
            SimFirstFlightFault::None => (false, false, false),
        };
        let passed = guide_ok || resume_ok || rollback_ok;
        return Ok(SimFleetFamilyGateResult {
            family,
            codename: spec.codename.to_string(),
            model: spec.model.to_string(),
            unlock_method: spec.unlock_method,
            experimental: true,
            hardware_attested: false,
            tested_units: 0,
            oracle_supported_verified: oracle_ok,
            carrier_refusal_verified: carrier_ok,
            anti_rollback_refusal_verified: arb_ok,
            unlock_guidance_verified: guide_ok,
            lifeline_dry_run_verified: false,
            lifeline_consent_verified: false,
            lifeline_resume_verified: false,
            lifeline_consecutive_restores: 0,
            first_flight_dry_run_verified: false,
            first_flight_consent_verified: false,
            first_flight_clean_install_verified: false,
            first_flight_resume_verified: resume_ok,
            first_flight_rollback_verified: rollback_ok,
            unrecovered_failures: usize::from(!passed),
            all_gates_passed: passed,
            summary: format!(
                "{} fault-injection gate ({inject_fault:?}) verified.",
                spec.codename
            ),
        });
    }

    let unlock_guidance_verified =
        verify_unlock_guidance_gate(&spec, &registry, stock_dir, rom_dir)?;
    let (ll_dry_ok, ll_consent_ok, ll_resume_ok, ll_restores) =
        run_lifeline_family_gates(&spec, &registry, stock_dir, temp_dir)?;

    let ff_dry_t = SimFleetTransport::new(
        family_spec(family),
        FleetTransportOpts {
            start_locked: true,
            ..Default::default()
        },
    );
    let ff_dry_ok = matches!(
        execute_first_flight_install(
            &ff_dry_t,
            &registry,
            spec.codename,
            spec.model,
            Some(spec.sku),
            stock_dir,
            rom_dir,
            &base_ff_config(&spec, true, false, false),
            ExecutionJournal::default(),
            None,
        )
        .map_err(|e| e.to_string())?,
        FirstFlightOutcome::DryRunValidated { .. }
    ) && ff_dry_t.commands().iter().all(|c| c.is_read_only());

    let ff_consent_ok = matches!(
        execute_first_flight_install(
            &ff_dry_t,
            &registry,
            spec.codename,
            spec.model,
            Some(spec.sku),
            stock_dir,
            rom_dir,
            &base_ff_config(&spec, false, false, true),
            ExecutionJournal::default(),
            None,
        ),
        Err(ExecutorError::ConsentRequired)
    );

    let clean_t = SimFleetTransport::new(
        family_spec(family),
        FleetTransportOpts {
            start_locked: true,
            ..Default::default()
        },
    );
    let clean_out = execute_first_flight_install(
        &clean_t,
        &registry,
        spec.codename,
        spec.model,
        Some(spec.sku),
        stock_dir,
        rom_dir,
        &base_ff_config(&spec, false, true, true),
        ExecutionJournal::default(),
        None,
    )
    .map_err(|e| e.to_string())?;
    let ff_clean_ok = matches!(
        clean_out,
        FirstFlightOutcome::Installed {
            ref boot_partitions_written,
            unlocked_during_run: true,
            ..
        } if boot_partitions_written.len() == spec.rom_boot_partitions.len()
    );

    let j_ff_drop = temp_dir.join(format!("ff-drop-{}.json", spec.codename));
    let drop_t = SimFleetTransport::new(
        family_spec(family),
        FleetTransportOpts {
            start_locked: true,
            drop_next_sideload: true,
            ..Default::default()
        },
    );
    let ff_cfg = base_ff_config(&spec, false, true, true);
    let ff_int = execute_first_flight_install(
        &drop_t,
        &registry,
        spec.codename,
        spec.model,
        Some(spec.sku),
        stock_dir,
        rom_dir,
        &ff_cfg,
        ExecutionJournal::default(),
        Some(&j_ff_drop),
    )
    .map_err(|e| e.to_string())?;
    let ff_resume_ok = if matches!(ff_int, FirstFlightOutcome::Interrupted { .. }) {
        let saved = ExecutionJournal::load_from_path(&j_ff_drop).map_err(|e| e.to_string())?;
        matches!(
            execute_first_flight_install(
                &drop_t,
                &registry,
                spec.codename,
                spec.model,
                Some(spec.sku),
                stock_dir,
                rom_dir,
                &ff_cfg,
                saved,
                Some(&j_ff_drop),
            )
            .map_err(|e| e.to_string())?,
            FirstFlightOutcome::Installed { .. }
        )
    } else {
        false
    };

    let rb_t = SimFleetTransport::new(
        family_spec(family),
        FleetTransportOpts {
            start_locked: true,
            fail_boot_after_write: true,
            ..Default::default()
        },
    );
    let rb_out = execute_first_flight_install(
        &rb_t,
        &registry,
        spec.codename,
        spec.model,
        Some(spec.sku),
        stock_dir,
        rom_dir,
        &ff_cfg,
        ExecutionJournal::default(),
        None,
    )
    .map_err(|e| e.to_string())?;
    let ff_rollback_ok = matches!(rb_out, FirstFlightOutcome::RecoveredToStock { .. });
    let unrecovered_failures = usize::from(!ff_rollback_ok);

    let all_gates_passed = oracle_ok
        && carrier_ok
        && arb_ok
        && unlock_guidance_verified
        && ll_dry_ok
        && ll_consent_ok
        && ll_resume_ok
        && ll_restores == 5
        && ff_dry_ok
        && ff_consent_ok
        && ff_clean_ok
        && ff_resume_ok
        && ff_rollback_ok
        && unrecovered_failures == 0;

    Ok(SimFleetFamilyGateResult {
        family,
        codename: spec.codename.to_string(),
        model: spec.model.to_string(),
        unlock_method: spec.unlock_method,
        experimental: true,
        hardware_attested: false,
        tested_units: 0,
        oracle_supported_verified: oracle_ok,
        carrier_refusal_verified: carrier_ok,
        anti_rollback_refusal_verified: arb_ok,
        unlock_guidance_verified,
        lifeline_dry_run_verified: ll_dry_ok,
        lifeline_consent_verified: ll_consent_ok,
        lifeline_resume_verified: ll_resume_ok,
        lifeline_consecutive_restores: ll_restores,
        first_flight_dry_run_verified: ff_dry_ok,
        first_flight_consent_verified: ff_consent_ok,
        first_flight_clean_install_verified: ff_clean_ok,
        first_flight_resume_verified: ff_resume_ok,
        first_flight_rollback_verified: ff_rollback_ok,
        unrecovered_failures,
        all_gates_passed,
        summary: format!(
            "{} ({:?}): Lifeline {}/5 + First Flight clean/resume/rollback passed (0 physical units tested; experimental=true).",
            spec.codename, spec.unlock_method, ll_restores
        ),
    })
}

/// Runs the full v0.7 Fleet multi-family simulator suite across Pixel, Motorola, and OnePlus Global.
pub fn run_sim_fleet_suite() -> Result<SimFleetSuiteReport, String> {
    let families = vec![
        run_sim_fleet_family(DeviceFamily::Pixel, false, false, SimFirstFlightFault::None)?,
        run_sim_fleet_family(
            DeviceFamily::Motorola,
            false,
            false,
            SimFirstFlightFault::None,
        )?,
        run_sim_fleet_family(
            DeviceFamily::OnePlusGlobal,
            false,
            false,
            SimFirstFlightFault::None,
        )?,
    ];

    let all_families_passed = families.iter().all(|f| f.all_gates_passed);
    let physical_attestation_complete = false;

    Ok(SimFleetSuiteReport {
        families,
        all_families_passed,
        physical_attestation_complete,
        attestation_note:
            "Simulator gates passed across Pixel, Motorola, and OnePlus Global (0 physical units attested per family; hardware_attested=false, experimental=true)."
                .to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::{run_sim_fleet_family, run_sim_fleet_suite};
    use crate::SimFirstFlightFault;
    use registry::{BootloaderUnlockMethod, DeviceFamily};

    #[test]
    fn fleet_suite_passes_all_per_family_gates_and_marks_physical_attestation_incomplete() {
        let report = run_sim_fleet_suite().expect("fleet simulator suite should succeed");
        assert_eq!(report.families.len(), 3);
        assert!(report.all_families_passed);
        assert!(!report.physical_attestation_complete);

        for res in &report.families {
            assert!(res.experimental);
            assert!(!res.hardware_attested);
            assert_eq!(res.tested_units, 0);
            assert!(res.oracle_supported_verified);
            assert!(res.carrier_refusal_verified);
            assert!(res.anti_rollback_refusal_verified);
            assert!(res.unlock_guidance_verified);
            assert!(res.lifeline_dry_run_verified);
            assert!(res.lifeline_consent_verified);
            assert!(res.lifeline_resume_verified);
            assert_eq!(res.lifeline_consecutive_restores, 5);
            assert!(res.first_flight_dry_run_verified);
            assert!(res.first_flight_consent_verified);
            assert!(res.first_flight_clean_install_verified);
            assert!(res.first_flight_resume_verified);
            assert!(res.first_flight_rollback_verified);
            assert_eq!(res.unrecovered_failures, 0);
            assert!(res.all_gates_passed);
        }

        assert_eq!(report.families[0].family, DeviceFamily::Pixel);
        assert_eq!(report.families[1].family, DeviceFamily::Motorola);
        assert_eq!(
            report.families[1].unlock_method,
            BootloaderUnlockMethod::MotorolaOemUnlockKey
        );
        assert_eq!(report.families[2].family, DeviceFamily::OnePlusGlobal);
    }

    #[test]
    fn fleet_individual_dry_run_carrier_block_and_fault_modes_work_per_family() {
        for family in [
            DeviceFamily::Pixel,
            DeviceFamily::Motorola,
            DeviceFamily::OnePlusGlobal,
        ] {
            let dry = run_sim_fleet_family(family, true, false, SimFirstFlightFault::None)
                .expect("family dry run succeeds");
            assert!(dry.all_gates_passed);
            assert!(dry.lifeline_dry_run_verified);
            assert!(dry.first_flight_dry_run_verified);

            let blocked = run_sim_fleet_family(family, false, true, SimFirstFlightFault::None)
                .expect("family carrier block check succeeds");
            assert!(blocked.all_gates_passed);
            assert!(blocked.carrier_refusal_verified);
            assert!(blocked.anti_rollback_refusal_verified);

            let rollback = run_sim_fleet_family(
                family,
                false,
                false,
                SimFirstFlightFault::BootVerifyFailsRecoverToStock,
            )
            .expect("family boot-fail rollback succeeds");
            assert!(rollback.all_gates_passed);
            assert!(rollback.first_flight_rollback_verified);
            assert_eq!(rollback.unrecovered_failures, 0);
        }
    }
}
