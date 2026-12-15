#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

pub mod armor;
pub mod beta;
pub mod fleet;
pub mod ga;

pub use armor::{run_sim_armor_suite, SimArmorCheckResult, SimArmorSuiteReport};
pub use beta::{run_sim_public_beta_suite, SimPublicBetaSuiteReport};
pub use fleet::{
    run_sim_fleet_family, run_sim_fleet_suite, SimFleetFamilyGateResult, SimFleetSuiteReport,
};
pub use ga::{run_sim_ga_readiness_suite, SimGaCheckResult, SimGaReadinessReport};

use executor::first_flight::{execute_first_flight_install, FirstFlightConfig, FirstFlightOutcome};
use executor::lifeline::{execute_lifeline_restore, LifelineOutcome, LifelineRestoreConfig};
use executor::{
    dry_run_validate, execute_plan, resume_plan, ExecutionConfig, ExecutionJournal, ExecutorError,
    ExecutorOutcome, InjectedInterruption, InterruptPoint, StepDriver, StepPhase,
};
use planner::{build_verified_plan, FlashPlan, PlanAction, PlanStep, ERASURE_CONSENT_STATEMENT};
use probe::{
    discover_devices, discover_fastboot_devices, pair_and_connect_with_code, pair_from_qr_mdns,
    probe_fastboot_read_only, DeviceProfile, FastbootDevice, FastbootProbeReport, PairingOutcome,
    PairingQrPayload, ProbeError, ProbeReport, ScoutEvidenceItem, ScoutReport, TransportMode,
};
use registry::{
    BootloaderUnlockMethod, DeviceFamily, DeviceRecipe, EphemeralSigningKey, HardwareAttestation,
    RecipeActionKind, Registry, RegistryError, RomEntry, SignedRegistryBundle, StockPartitionImage,
    StockRestoreSpec, UnlockPolicy, VariantConstraints,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};
use transport::{
    CommandOutput, CommandSpec, Transport, TransportAction, TransportError, TransportProgram,
    ADB_SIDELOAD_STATE_LABEL,
};
use vault::{
    create_verified_backup, open_verified_for_flash, restore_and_verify_backup,
    resumable_download_and_verify, validate_archive_member_path, verify_stock_restore_on_disk,
    ArchiveEntryKind, BackupSource, DownloadChunk, DownloadFetcher, DownloadSpec, RestoreTarget,
    Sha256, VaultError, BACKUP_LIMITATION_NOTICE, DEFAULT_ALLOWED_DOWNLOAD_HOSTS,
};
use verdict::{assess, OracleAssessment, Verdict};

pub(crate) static SIM_TOKEN_COUNTER: AtomicU64 = AtomicU64::new(1);

fn next_ephemeral_sim_qr_passcode() -> String {
    let seq = SIM_TOKEN_COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos() as u64)
        .unwrap_or(1);
    let mixed = (nanos ^ seq.wrapping_mul(0x9E37_79B9_7F4A_7C15)) % 900_000 + 100_000;
    format!("sim-{mixed:06}")
}

/// Faults injected by [`SimTransport`] to verify fail-closed error handling.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum FaultMode {
    None,
    Disconnect,
    Timeout,
    GarbledOutput,
    UnsupportedCommand,
}

/// Synthetic device fixture used to test probes, pairing, and verdicts without hardware.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimulatedPhone {
    pub codename: String,
    pub model: String,
    pub sku: Option<String>,
    pub android_version: String,
    pub security_patch: String,
    pub battery_percent: u8,
    pub fake_serial: String,
    pub fault: FaultMode,
    pub pairing_endpoint: String,
    pub pairing_code: String,
    pub qr_service_name: String,
    pub qr_passcode: String,
    pub connect_endpoint: String,
    pub manufacturer: String,
    pub cpu_abi: String,
    pub verified_boot_state: String,
}

impl Default for SimulatedPhone {
    fn default() -> Self {
        Self {
            codename: "sim-device".to_string(),
            model: "RomPilot Sim Phone".to_string(),
            sku: Some("SIM-01".to_string()),
            android_version: "16".to_string(),
            security_patch: "2026-10-05".to_string(),
            battery_percent: 85,
            fake_serial: "SIMSERIAL0001".to_string(),
            fault: FaultMode::None,
            pairing_endpoint: "192.168.50.10:37123".to_string(),
            pairing_code: "654321".to_string(),
            qr_service_name: "rompilot-sim-pair".to_string(),
            qr_passcode: next_ephemeral_sim_qr_passcode(),
            connect_endpoint: "192.168.50.10:41234".to_string(),
            manufacturer: "RomPilot Sim Mfg".to_string(),
            cpu_abi: "arm64-v8a".to_string(),
            verified_boot_state: "green".to_string(),
        }
    }
}

/// In-memory [`Transport`] backed by a [`SimulatedPhone`] that records all commands.
pub struct SimTransport {
    phone: SimulatedPhone,
    recorded_commands: Mutex<Vec<CommandSpec>>,
    paired: Mutex<bool>,
    connected: Mutex<bool>,
}

impl Default for SimTransport {
    fn default() -> Self {
        Self::new(SimulatedPhone::default())
    }
}

impl SimTransport {
    /// Creates a new simulator transport for the supplied [`SimulatedPhone`].
    pub fn new(phone: SimulatedPhone) -> Self {
        Self {
            phone,
            recorded_commands: Mutex::new(Vec::new()),
            paired: Mutex::new(false),
            connected: Mutex::new(false),
        }
    }

    /// Returns a snapshot of every [`CommandSpec`] executed through this transport.
    pub fn recorded_commands(&self) -> Vec<CommandSpec> {
        match self.recorded_commands.lock() {
            Ok(guard) => guard.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        }
    }

    fn is_paired(&self) -> bool {
        match self.paired.lock() {
            Ok(guard) => *guard,
            Err(poisoned) => *poisoned.into_inner(),
        }
    }

    fn set_paired(&self, val: bool) {
        match self.paired.lock() {
            Ok(mut guard) => *guard = val,
            Err(mut poisoned) => **poisoned.get_mut() = val,
        }
    }

    fn is_connected(&self) -> bool {
        match self.connected.lock() {
            Ok(guard) => *guard,
            Err(poisoned) => *poisoned.into_inner(),
        }
    }

    fn set_connected(&self, val: bool) {
        match self.connected.lock() {
            Ok(mut guard) => *guard = val,
            Err(mut poisoned) => **poisoned.get_mut() = val,
        }
    }

    fn check_target(&self, target: Option<&str>) -> Result<(), TransportError> {
        if let Some(t) = target {
            if t != self.phone.connect_endpoint && t != self.phone.fake_serial {
                return Err(TransportError::NonZeroExit {
                    program: "adb".to_string(),
                    code: 1,
                    stderr: format!("error: device '{t}' not found"),
                });
            }
        }
        Ok(())
    }

    fn prop_value(&self, key: &str) -> String {
        match key {
            "ro.product.device" => format!("{}\n", self.phone.codename),
            "ro.product.model" => format!("{}\n", self.phone.model),
            "ro.boot.hardware.sku" => self
                .phone
                .sku
                .as_deref()
                .map(|sku| format!("{sku}\n"))
                .unwrap_or_default(),
            "ro.build.version.release" => format!("{}\n", self.phone.android_version),
            "ro.build.version.security_patch" => format!("{}\n", self.phone.security_patch),
            "ro.boot.flash.locked" => "1\n".to_string(),
            "ro.build.ab_update" => "true\n".to_string(),
            "ro.serialno" | "ro.boot.serialno" => format!("{}\n", self.phone.fake_serial),
            "ro.product.manufacturer" | "ro.product.brand" => {
                format!("{}\n", self.phone.manufacturer)
            }
            "ro.product.cpu.abi" => format!("{}\n", self.phone.cpu_abi),
            "ro.boot.verifiedbootstate" => format!("{}\n", self.phone.verified_boot_state),
            "ro.boot.dynamic_partitions" | "ro.treble.enabled" => "true\n".to_string(),
            "ro.oem_unlock_supported" => "1\n".to_string(),
            "sys.oem_unlock_allowed" => "0\n".to_string(),
            "ro.build.fingerprint" => format!(
                "sim/{}/{}:16/{}/release-keys\n",
                self.phone.codename, self.phone.fake_serial, self.phone.security_patch
            ),
            _ => String::new(),
        }
    }
}

impl Transport for SimTransport {
    fn execute(&self, spec: &CommandSpec) -> Result<CommandOutput, TransportError> {
        match self.recorded_commands.lock() {
            Ok(mut guard) => guard.push(spec.clone()),
            Err(mut poisoned) => poisoned.get_mut().push(spec.clone()),
        }

        match self.phone.fault {
            FaultMode::Disconnect => return Err(TransportError::Disconnected),
            FaultMode::Timeout => return Err(TransportError::Timeout),
            FaultMode::UnsupportedCommand => {
                return Err(TransportError::NonZeroExit {
                    program: spec.program().binary_name().to_string(),
                    code: 127,
                    stderr: "simulated unsupported command".to_string(),
                });
            }
            FaultMode::GarbledOutput => {
                return Ok(CommandOutput {
                    status_code: 0,
                    stdout: "\u{FFFD}###GARBLED###\nnot-valid-probe-data\n".to_string(),
                    stderr: String::new(),
                });
            }
            FaultMode::None => {}
        }

        spec.validate_scout_safe()?;

        let arg_refs: Vec<&str> = spec.args().iter().map(String::as_str).collect();
        match (spec.program(), arg_refs.as_slice()) {
            (TransportProgram::Adb, ["mdns", "check"]) => Ok(CommandOutput {
                status_code: 0,
                stdout: "mdns daemon version [RomPilot Sim mDNS 0.1]\n".to_string(),
                stderr: String::new(),
            }),
            (TransportProgram::Adb, ["mdns", "services"]) => {
                let mut out = format!(
                    "{}\t_adb-tls-pairing._tcp\t{}\n",
                    self.phone.qr_service_name, self.phone.pairing_endpoint
                );
                if self.is_paired() {
                    out.push_str(&format!(
                        "adb-{}-sim._adb-tls-connect._tcp\t_adb-tls-connect._tcp\t{}\n",
                        self.phone.fake_serial, self.phone.connect_endpoint
                    ));
                }
                Ok(CommandOutput {
                    status_code: 0,
                    stdout: out,
                    stderr: String::new(),
                })
            }
            (TransportProgram::Adb, ["pair", ep, code]) => {
                let valid_ep = *ep == self.phone.pairing_endpoint;
                let valid_code =
                    *code == self.phone.pairing_code || *code == self.phone.qr_passcode;
                if valid_ep && valid_code {
                    self.set_paired(true);
                    Ok(CommandOutput {
                        status_code: 0,
                        stdout: format!("Successfully paired to {ep} [guid=adb-sim]\n"),
                        stderr: String::new(),
                    })
                } else {
                    Err(TransportError::NonZeroExit {
                        program: "adb".to_string(),
                        code: 1,
                        stderr: "Failed: Wrong password or pairing endpoint".to_string(),
                    })
                }
            }
            (TransportProgram::Adb, ["connect", ep]) => {
                if *ep == self.phone.connect_endpoint {
                    self.set_connected(true);
                    Ok(CommandOutput {
                        status_code: 0,
                        stdout: format!("connected to {ep}\n"),
                        stderr: String::new(),
                    })
                } else {
                    Err(TransportError::NonZeroExit {
                        program: "adb".to_string(),
                        code: 1,
                        stderr: format!("failed to connect to {ep}"),
                    })
                }
            }
            (TransportProgram::Adb, ["disconnect"])
            | (TransportProgram::Adb, ["disconnect", _]) => {
                self.set_connected(false);
                Ok(CommandOutput {
                    status_code: 0,
                    stdout: "disconnected everything\n".to_string(),
                    stderr: String::new(),
                })
            }
            (TransportProgram::Adb, ["devices"]) | (TransportProgram::Adb, ["devices", "-l"]) => {
                let stdout = if self.is_connected() {
                    format!(
                        "List of devices attached\n{}\tdevice product:sim_prod model:{} \
                         device:{} transport_id:1\n",
                        self.phone.connect_endpoint,
                        self.phone.model.replace(' ', "_"),
                        self.phone.codename
                    )
                } else {
                    "List of devices attached\n\n".to_string()
                };
                Ok(CommandOutput {
                    status_code: 0,
                    stdout,
                    stderr: String::new(),
                })
            }
            (TransportProgram::Adb, ["shell", "getprop", key]) => Ok(CommandOutput {
                status_code: 0,
                stdout: self.prop_value(key),
                stderr: String::new(),
            }),
            (TransportProgram::Adb, ["-s", target, "shell", "getprop", key]) => {
                self.check_target(Some(target))?;
                Ok(CommandOutput {
                    status_code: 0,
                    stdout: self.prop_value(key),
                    stderr: String::new(),
                })
            }
            (TransportProgram::Adb, ["shell", "dumpsys", "battery"]) => Ok(CommandOutput {
                status_code: 0,
                stdout: battery_stdout(self.phone.battery_percent),
                stderr: String::new(),
            }),
            (TransportProgram::Adb, ["-s", target, "shell", "dumpsys", "battery"]) => {
                self.check_target(Some(target))?;
                Ok(CommandOutput {
                    status_code: 0,
                    stdout: battery_stdout(self.phone.battery_percent),
                    stderr: String::new(),
                })
            }
            _ => Err(TransportError::NonZeroExit {
                program: spec.program().binary_name().to_string(),
                code: 1,
                stderr: "unsupported simulated command".to_string(),
            }),
        }
    }
}

fn battery_stdout(battery_percent: u8) -> String {
    format!(
        "Current Battery Service state:\n  AC powered: false\n  \
         USB powered: false\n  Wireless powered: true\n  status: 3\n  \
         level: {battery_percent}\n  scale: 100\n"
    )
}

/// Result of running a read-only simulated scan and fail-closed verdict evaluation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimScanOutcome {
    pub report: ProbeReport,
    pub verdict: Verdict,
    pub recorded_commands_count: usize,
    pub all_commands_read_only: bool,
}

/// Complete v0.1 Scout simulator outcome including optional pairing and exportable report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimScoutOutcome {
    pub pairing: Option<PairingOutcome>,
    pub scout_report: ScoutReport,
    pub all_commands_read_only: bool,
    pub recorded_commands_count: usize,
}

/// Runs a simulated wireless ADB scan against an empty (unverified) registry.
pub fn run_fake_scan(phone: SimulatedPhone) -> Result<SimScanOutcome, ProbeError> {
    let transport = SimTransport::new(phone);
    let report = probe::scan_read_only(&transport, TransportMode::WirelessAdb)?;
    let verdict = verdict::evaluate(&report.profile, &Registry::empty());
    let commands = transport.recorded_commands();
    let recorded_commands_count = commands.len();
    let all_commands_read_only = !commands.is_empty() && commands.iter().all(|c| c.is_read_only());

    Ok(SimScanOutcome {
        report,
        verdict,
        recorded_commands_count,
        all_commands_read_only,
    })
}

/// Runs a simulated v0.1 Scout scan without prior pairing and produces a [`ScoutReport`].
pub fn run_fake_scout_scan(phone: SimulatedPhone) -> Result<SimScoutOutcome, ProbeError> {
    let transport = SimTransport::new(phone);
    let probe_report = probe::scan_read_only(&transport, TransportMode::WirelessAdb)?;
    build_scout_outcome(&transport, None, "[REDACTED]", probe_report)
}

/// Pairs with a simulated phone via pairing code, discovers via mDNS/devices, and runs a scan.
pub fn run_fake_scout_code_pair_and_scan(
    phone: SimulatedPhone,
    endpoint: &str,
    code: &str,
) -> Result<SimScoutOutcome, ProbeError> {
    let transport = SimTransport::new(phone);
    let pairing = pair_and_connect_with_code(&transport, endpoint, code, None)?;
    let devices = discover_devices(&transport)?;
    let target = devices
        .first()
        .map(|d| d.target.as_str())
        .or(pairing.connected_endpoint.as_deref());
    let target_display = devices
        .first()
        .map(|d| d.display_target.clone())
        .unwrap_or_else(|| pairing.device_redacted.clone());
    let probe_report = probe::scan_read_only_for(&transport, target, TransportMode::WirelessAdb)?;
    build_scout_outcome(&transport, Some(pairing), &target_display, probe_report)
}

/// Pairs with a simulated phone via QR mDNS discovery, connects, and runs a read-only scan.
pub fn run_fake_scout_qr_pair_and_scan(
    phone: SimulatedPhone,
    qr: &PairingQrPayload,
) -> Result<SimScoutOutcome, ProbeError> {
    let transport = SimTransport::new(phone);
    let pairing = pair_from_qr_mdns(&transport, qr)?;
    let devices = discover_devices(&transport)?;
    let target = devices
        .first()
        .map(|d| d.target.as_str())
        .or(pairing.connected_endpoint.as_deref());
    let target_display = devices
        .first()
        .map(|d| d.display_target.clone())
        .unwrap_or_else(|| pairing.device_redacted.clone());
    let probe_report = probe::scan_read_only_for(&transport, target, TransportMode::WirelessAdb)?;
    build_scout_outcome(&transport, Some(pairing), &target_display, probe_report)
}

fn build_scout_outcome(
    transport: &SimTransport,
    pairing: Option<PairingOutcome>,
    target_display: &str,
    probe_report: ProbeReport,
) -> Result<SimScoutOutcome, ProbeError> {
    let verdict = verdict::evaluate(&probe_report.profile, &Registry::empty());
    let evidence: Vec<ScoutEvidenceItem> = verdict
        .evidence()
        .iter()
        .map(|item| ScoutEvidenceItem {
            source: item.source.clone(),
            key: item.key.clone(),
            value: item.value.clone(),
        })
        .collect();

    let commands = transport.recorded_commands();
    let recorded_commands_count = commands.len();
    let all_commands_read_only = !commands.is_empty()
        && commands
            .iter()
            .all(|cmd| cmd.is_read_only() && cmd.validate_scout_safe().is_ok());
    let pairing_method = pairing.as_ref().map(|p| p.method.clone());

    let scout_report = ScoutReport::new(
        probe_report,
        false,
        all_commands_read_only,
        recorded_commands_count,
        pairing_method,
        target_display,
        verdict.kind_label(),
        verdict.reason(),
        evidence,
    );

    Ok(SimScoutOutcome {
        pairing,
        scout_report,
        all_commands_read_only,
        recorded_commands_count,
    })
}

/// Synthetic v0.2 Oracle fixture scenarios backed by an ephemeral signed simulator registry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SimOracleScenario {
    Supported,
    NeedsPrerequisite,
    UnlockBlocked,
    NoVerifiedRom,
    WrongSku,
    WrongCodename,
    UnverifiedRegistry,
}

/// Result of running a synthetic v0.2 Oracle scenario in `crates/sim`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimOracleOutcome {
    pub scenario: SimOracleScenario,
    pub profile: DeviceProfile,
    pub bundle_json: String,
    pub verifying_key_hex: String,
    pub assessment: OracleAssessment,
}

pub(crate) fn next_ephemeral_sim_seed() -> [u8; 32] {
    let seq = SIM_TOKEN_COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(1);
    let mut seed = [0u8; 32];
    for (idx, byte) in seed.iter_mut().enumerate() {
        let mix = nanos
            .wrapping_add(seq.wrapping_mul(0x9E37_79B9_7F4A_7C15))
            .rotate_left((idx % 29) as u32);
        *byte = ((mix >> ((idx % 8) * 8)) as u8) ^ ((idx as u8).wrapping_mul(19));
    }
    seed
}

/// Builds and signs a synthetic simulator registry bundle using an ephemeral runtime Ed25519 keypair.
pub fn build_signed_sim_oracle_bundle() -> Result<(SignedRegistryBundle, String), RegistryError> {
    let signer = EphemeralSigningKey::from_seed(next_ephemeral_sim_seed());
    let recipes = vec![
        DeviceRecipe {
            codename: "sim-device".to_string(),
            models: vec!["RomPilot Sim Phone".to_string()],
            skus: vec!["SIM-01".to_string()],
            roms: vec![RomEntry {
                project: "SimOS (Synthetic)".to_string(),
                version: "24.0-sim".to_string(),
                sha256: "a".repeat(64),
                min_anti_rollback: Some(1),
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
            family: DeviceFamily::Pixel,
            unlock_method: BootloaderUnlockMethod::FastbootFlashingUnlock,
            variant_constraints: VariantConstraints::default(),
            hardware_attestation: HardwareAttestation::default(),
            format_version: None,
        },
        DeviceRecipe {
            codename: "sim-blocked".to_string(),
            models: vec!["RomPilot Carrier Locked".to_string()],
            skus: vec!["SIM-LOCKED".to_string()],
            roms: vec![RomEntry {
                project: "SimOS (Synthetic)".to_string(),
                version: "24.0-sim".to_string(),
                sha256: "b".repeat(64),
                min_anti_rollback: Some(1),
                archive_filename: None,
                archive_bytes: None,
                boot_partitions: Vec::new(),
            }],
            actions: vec![RecipeActionKind::VerifyBoot],
            unlock_policy: UnlockPolicy::Blocked {
                reason:
                    "Carrier/vendor policy permanently disables bootloader unlocking on SIM-LOCKED."
                        .to_string(),
            },
            stock_restore: None,
            family: DeviceFamily::Pixel,
            unlock_method: BootloaderUnlockMethod::FastbootFlashingUnlock,
            variant_constraints: VariantConstraints::default(),
            hardware_attestation: HardwareAttestation::default(),
            format_version: None,
        },
        DeviceRecipe {
            codename: "sim-norom".to_string(),
            models: vec!["RomPilot NoRom Phone".to_string()],
            skus: vec!["SIM-NOROM".to_string()],
            roms: Vec::new(),
            actions: vec![RecipeActionKind::UnlockGuidance],
            unlock_policy: UnlockPolicy::Allowed,
            stock_restore: None,
            family: DeviceFamily::Pixel,
            unlock_method: BootloaderUnlockMethod::FastbootFlashingUnlock,
            variant_constraints: VariantConstraints::default(),
            hardware_attestation: HardwareAttestation::default(),
            format_version: None,
        },
    ];

    let bundle = SignedRegistryBundle::sign_with(
        "sim-ephemeral-ed25519-01",
        "2026-12-14T12:00:00Z",
        &recipes,
        &signer,
    )?;
    Ok((bundle, signer.verifying_key().to_hex()))
}

fn sim_oracle_profile(
    codename: &str,
    model: &str,
    sku: Option<&str>,
    bootloader_unlocked: Option<bool>,
    battery_percent: Option<u8>,
    anti_rollback_index: Option<u64>,
) -> DeviceProfile {
    let mut properties = BTreeMap::new();
    properties.insert("ro.product.device".to_string(), codename.to_string());
    properties.insert("ro.product.model".to_string(), model.to_string());
    if let Some(s) = sku {
        properties.insert("ro.boot.hardware.sku".to_string(), s.to_string());
    }
    properties.insert("ro.serialno".to_string(), "[REDACTED]".to_string());

    DeviceProfile {
        codename: codename.to_string(),
        model: model.to_string(),
        sku: sku.map(str::to_string),
        android_version: Some("16".to_string()),
        security_patch: Some("2026-10-05".to_string()),
        bootloader_unlocked,
        battery_percent,
        ab_slots: Some(true),
        anti_rollback_index,
        transport_mode: TransportMode::WirelessAdb,
        properties,
    }
}

/// Evaluates a synthetic v0.2 Oracle scenario against a runtime-signed simulator bundle (or unverified empty registry).
pub fn evaluate_sim_oracle_scenario(
    scenario: SimOracleScenario,
) -> Result<SimOracleOutcome, RegistryError> {
    let (bundle, verifying_key_hex) = build_signed_sim_oracle_bundle()?;
    let bundle_json = bundle.to_pretty_json()?;
    let verified_registry = Registry::from_signed_bundle_json(&bundle_json, &verifying_key_hex)?;

    let (profile, registry_ref) = match scenario {
        SimOracleScenario::Supported => (
            sim_oracle_profile(
                "sim-device",
                "RomPilot Sim Phone",
                Some("SIM-01"),
                Some(true),
                Some(85),
                Some(2),
            ),
            &verified_registry,
        ),
        SimOracleScenario::NeedsPrerequisite => (
            sim_oracle_profile(
                "sim-device",
                "RomPilot Sim Phone",
                Some("SIM-01"),
                Some(false),
                Some(45),
                Some(0),
            ),
            &verified_registry,
        ),
        SimOracleScenario::UnlockBlocked => (
            sim_oracle_profile(
                "sim-blocked",
                "RomPilot Carrier Locked",
                Some("SIM-LOCKED"),
                Some(false),
                Some(85),
                Some(1),
            ),
            &verified_registry,
        ),
        SimOracleScenario::NoVerifiedRom => (
            sim_oracle_profile(
                "sim-norom",
                "RomPilot NoRom Phone",
                Some("SIM-NOROM"),
                Some(true),
                Some(85),
                Some(1),
            ),
            &verified_registry,
        ),
        SimOracleScenario::WrongSku => (
            sim_oracle_profile(
                "sim-device",
                "RomPilot Sim Phone",
                Some("SIM-CARRIER-WRONG"),
                Some(true),
                Some(85),
                Some(2),
            ),
            &verified_registry,
        ),
        SimOracleScenario::WrongCodename => (
            sim_oracle_profile(
                "sim-unknown-99",
                "RomPilot Sim Phone",
                Some("SIM-01"),
                Some(true),
                Some(85),
                Some(2),
            ),
            &verified_registry,
        ),
        SimOracleScenario::UnverifiedRegistry => {
            let profile = sim_oracle_profile(
                "sim-device",
                "RomPilot Sim Phone",
                Some("SIM-01"),
                Some(true),
                Some(85),
                Some(2),
            );
            let empty = Registry::empty();
            let assessment = assess(&profile, &empty);
            return Ok(SimOracleOutcome {
                scenario,
                profile,
                bundle_json,
                verifying_key_hex,
                assessment,
            });
        }
    };

    let assessment = assess(&profile, registry_ref);
    Ok(SimOracleOutcome {
        scenario,
        profile,
        bundle_json,
        verifying_key_hex,
        assessment,
    })
}

/// Synthetic v0.3 Vault verification scenarios.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SimVaultScenario {
    ResumableDownload,
    CorruptedFileRejected,
    TruncatedFileRejected,
    UnsafeArchiveRejected,
    BackupAndRestoreVerified,
    StockRestoreGate,
}

/// Result of exercising a v0.3 Vault check inside `crates/sim`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimVaultOutcome {
    pub scenario: SimVaultScenario,
    pub passed: bool,
    pub summary: String,
    pub detail: String,
    pub limitation_notice: String,
    pub backup_files_count: usize,
    pub includes_app_data: bool,
}

struct SimChunkFetcher {
    bytes: Vec<u8>,
    chunk_size: usize,
    fail_at_second_call: Mutex<bool>,
}

impl DownloadFetcher for SimChunkFetcher {
    fn fetch_range(&self, _url: &str, offset: u64) -> Result<DownloadChunk, VaultError> {
        let start = offset as usize;
        if start >= self.bytes.len() {
            return Ok(DownloadChunk {
                bytes: Vec::new(),
                eof: true,
            });
        }
        let should_fail = match self.fail_at_second_call.lock() {
            Ok(mut guard) => {
                if *guard && start > 0 {
                    *guard = false;
                    true
                } else {
                    false
                }
            }
            Err(mut poisoned) => {
                let guard = poisoned.get_mut();
                if **guard && start > 0 {
                    **guard = false;
                    true
                } else {
                    false
                }
            }
        };
        if should_fail {
            return Err(VaultError::DownloadFailed(
                "simulated connection drop mid-transfer".to_string(),
            ));
        }
        let end = (start + self.chunk_size).min(self.bytes.len());
        Ok(DownloadChunk {
            bytes: self.bytes[start..end].to_vec(),
            eof: end == self.bytes.len(),
        })
    }
}

struct SimMediaStore {
    files: BTreeMap<String, Vec<u8>>,
}

impl BackupSource for SimMediaStore {
    fn list_relative_files(&self) -> Result<Vec<String>, VaultError> {
        Ok(self.files.keys().cloned().collect())
    }
    fn read_file_bytes(&self, relative_path: &str) -> Result<Vec<u8>, VaultError> {
        self.files
            .get(relative_path)
            .cloned()
            .ok_or_else(|| VaultError::BackupVerificationFailed("missing sim file".to_string()))
    }
}

impl RestoreTarget for SimMediaStore {
    fn write_restored_file(&mut self, relative_path: &str, bytes: &[u8]) -> Result<(), VaultError> {
        self.files.insert(relative_path.to_string(), bytes.to_vec());
        Ok(())
    }
    fn read_restored_file(&self, relative_path: &str) -> Result<Vec<u8>, VaultError> {
        self.files.get(relative_path).cloned().ok_or_else(|| {
            VaultError::BackupVerificationFailed("missing restored file".to_string())
        })
    }
}

/// Executes a synthetic v0.3 Vault verification scenario in an isolated temp directory.
pub fn run_sim_vault_scenario(scenario: SimVaultScenario) -> Result<SimVaultOutcome, VaultError> {
    let seq = SIM_TOKEN_COUNTER.fetch_add(1, Ordering::Relaxed);
    let temp_dir =
        std::env::temp_dir().join(format!("rompilot-sim-vault-{}-{seq}", std::process::id()));
    let _ = std::fs::remove_dir_all(&temp_dir);
    std::fs::create_dir_all(&temp_dir)?;

    let outcome = run_sim_vault_in_dir(scenario, &temp_dir);
    let _ = std::fs::remove_dir_all(&temp_dir);
    outcome
}

fn run_sim_vault_in_dir(
    scenario: SimVaultScenario,
    temp_dir: &std::path::Path,
) -> Result<SimVaultOutcome, VaultError> {
    let payload = b"SimOS-24.0-verified-partition-payload-bytes".to_vec();
    let expected_sha = Sha256::digest_hex(&payload);
    let spec = DownloadSpec::new(
        "https://releases.rompilot.invalid/sim/simos-24.zip",
        DEFAULT_ALLOWED_DOWNLOAD_HOSTS,
        &expected_sha,
        payload.len() as u64,
    )?;

    match scenario {
        SimVaultScenario::ResumableDownload => {
            let dest = temp_dir.join("simos-24.zip");
            let fetcher = SimChunkFetcher {
                bytes: payload.clone(),
                chunk_size: 16,
                fail_at_second_call: Mutex::new(true),
            };
            let first = resumable_download_and_verify(&fetcher, &spec, &dest);
            let resumed = resumable_download_and_verify(&fetcher, &spec, &dest)?;
            let (_file, opened_sha, opened_len) =
                open_verified_for_flash(&dest, &expected_sha, Some(payload.len() as u64))?;
            Ok(SimVaultOutcome {
                scenario,
                passed: first.is_err()
                    && resumed.resumed_from_bytes == 16
                    && opened_sha == expected_sha
                    && opened_len == payload.len() as u64,
                summary: format!(
                    "Resumed interrupted download from {} bytes and verified SHA-256 ({} bytes).",
                    resumed.resumed_from_bytes, resumed.bytes
                ),
                detail: format!("SHA-256: {opened_sha}"),
                limitation_notice: BACKUP_LIMITATION_NOTICE.to_string(),
                backup_files_count: 0,
                includes_app_data: false,
            })
        }
        SimVaultScenario::CorruptedFileRejected => {
            let dest = temp_dir.join("corrupted.zip");
            let mut bad_bytes = payload;
            bad_bytes[0] ^= 0xff;
            let fetcher = SimChunkFetcher {
                bytes: bad_bytes,
                chunk_size: 64,
                fail_at_second_call: Mutex::new(false),
            };
            let res = resumable_download_and_verify(&fetcher, &spec, &dest);
            let rejected = matches!(res, Err(VaultError::HashMismatch { .. })) && !dest.exists();
            Ok(SimVaultOutcome {
                scenario,
                passed: rejected,
                summary: "Corrupted artifact rejected by SHA-256 check before promotion."
                    .to_string(),
                detail: format!("{res:?}"),
                limitation_notice: BACKUP_LIMITATION_NOTICE.to_string(),
                backup_files_count: 0,
                includes_app_data: false,
            })
        }
        SimVaultScenario::TruncatedFileRejected => {
            let dest = temp_dir.join("truncated.zip");
            let fetcher = SimChunkFetcher {
                bytes: payload[..12].to_vec(),
                chunk_size: 12,
                fail_at_second_call: Mutex::new(false),
            };
            let res = resumable_download_and_verify(&fetcher, &spec, &dest);
            let rejected = matches!(res, Err(VaultError::TruncatedFile { .. })) && !dest.exists();
            Ok(SimVaultOutcome {
                scenario,
                passed: rejected,
                summary: "Truncated artifact (12 vs 43 bytes) rejected cleanly.".to_string(),
                detail: format!("{res:?}"),
                limitation_notice: BACKUP_LIMITATION_NOTICE.to_string(),
                backup_files_count: 0,
                includes_app_data: false,
            })
        }
        SimVaultScenario::UnsafeArchiveRejected => {
            let trav = validate_archive_member_path("../escape.img", ArchiveEntryKind::RegularFile);
            let sym = validate_archive_member_path("boot.img", ArchiveEntryKind::Symlink);
            let abs = validate_archive_member_path("/etc/passwd", ArchiveEntryKind::RegularFile);
            let passed = matches!(trav, Err(VaultError::UnsafeArchiveEntry(_)))
                && matches!(sym, Err(VaultError::UnsafeArchiveEntry(_)))
                && matches!(abs, Err(VaultError::UnsafeArchiveEntry(_)));
            Ok(SimVaultOutcome {
                scenario,
                passed,
                summary: "Archive validator rejected '..', absolute paths, and symlinks."
                    .to_string(),
                detail: "Blocked ../escape.img, /etc/passwd, and symlink entry.".to_string(),
                limitation_notice: BACKUP_LIMITATION_NOTICE.to_string(),
                backup_files_count: 0,
                includes_app_data: false,
            })
        }
        SimVaultScenario::BackupAndRestoreVerified => {
            let mut src_files = BTreeMap::new();
            src_files.insert(
                "DCIM/Camera/IMG_0001.jpg".to_string(),
                b"photo-bytes".to_vec(),
            );
            src_files.insert("Documents/recovery.txt".to_string(), b"doc-bytes".to_vec());
            let source = SimMediaStore { files: src_files };

            let backup_root = temp_dir.join("vault-media");
            let manifest = create_verified_backup(&source, &backup_root)?;
            let mut restore_target = SimMediaStore {
                files: BTreeMap::new(),
            };
            let restored = restore_and_verify_backup(&backup_root, &mut restore_target)?;
            Ok(SimVaultOutcome {
                scenario,
                passed: restored == 2 && !manifest.includes_app_data,
                summary: format!(
                    "Backed up and verified restore of {restored} media/shared files (app data NOT included)."
                ),
                detail: format!(
                    "Manifest schema: {} · Redacted labels: {}",
                    manifest.schema_version,
                    manifest
                        .files
                        .iter()
                        .map(|f| f.redacted_label.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
                limitation_notice: manifest.limitation_notice,
                backup_files_count: restored,
                includes_app_data: manifest.includes_app_data,
            })
        }
        SimVaultScenario::StockRestoreGate => {
            let stock_path = temp_dir.join("stock-restore.zip");
            let missing =
                verify_stock_restore_on_disk(&stock_path, &expected_sha, payload.len() as u64);
            std::fs::write(&stock_path, &payload)?;
            let present =
                verify_stock_restore_on_disk(&stock_path, &expected_sha, payload.len() as u64)?;
            Ok(SimVaultOutcome {
                scenario,
                passed: matches!(missing, Err(VaultError::MissingStockRestore(_)))
                    && present.sha256 == expected_sha,
                summary: "S4 stock restore gate blocks missing image and passes once SHA-256 matches on disk."
                    .to_string(),
                detail: format!("Verified stock restore SHA-256: {}", present.sha256),
                limitation_notice: BACKUP_LIMITATION_NOTICE.to_string(),
                backup_files_count: 0,
                includes_app_data: false,
            })
        }
    }
}

/// Simulated in-memory execution driver for v0.4 Rehearsal fault injection.
#[derive(Debug, Clone, Default)]
pub struct SimRehearsalRunner {
    pub battery_percent: u8,
    pub stock_restore_verified: bool,
    pub unlocked: bool,
    pub rom_flashed: bool,
    pub boot_verified: bool,
    pub recovered_to_stock: bool,
}

impl SimRehearsalRunner {
    pub fn new_ready(already_unlocked: bool) -> Self {
        Self {
            battery_percent: 85,
            stock_restore_verified: false,
            unlocked: already_unlocked,
            rom_flashed: false,
            boot_verified: false,
            recovered_to_stock: false,
        }
    }
}

impl StepDriver for SimRehearsalRunner {
    fn check_preconditions(&mut self, step: &PlanStep) -> Result<(), String> {
        if self.battery_percent < 60 {
            return Err(format!(
                "battery {}% is below 60% threshold (S5)",
                self.battery_percent
            ));
        }
        if step.destructive && !self.stock_restore_verified {
            return Err(
                "verified stock restore image required before destructive step (S4)".into(),
            );
        }
        Ok(())
    }

    fn apply_step(&mut self, step: &PlanStep) -> Result<(), String> {
        match step.action {
            PlanAction::VerifyPreflight => Ok(()),
            PlanAction::VerifyStockRestore => {
                self.stock_restore_verified = true;
                Ok(())
            }
            PlanAction::RequireUserUnlockConfirm => {
                self.unlocked = true;
                Ok(())
            }
            PlanAction::FlashVerifiedRom => {
                self.rom_flashed = true;
                Ok(())
            }
            PlanAction::VerifyBoot => {
                if !self.rom_flashed {
                    return Err("cannot verify boot before verified ROM write".to_string());
                }
                self.boot_verified = true;
                Ok(())
            }
        }
    }

    fn verify_postcondition(&mut self, step: &PlanStep) -> Result<(), String> {
        match step.action {
            PlanAction::VerifyPreflight => Ok(()),
            PlanAction::VerifyStockRestore => {
                if self.stock_restore_verified {
                    Ok(())
                } else {
                    Err("stock restore image not verified".to_string())
                }
            }
            PlanAction::RequireUserUnlockConfirm => {
                if self.unlocked {
                    Ok(())
                } else {
                    Err("bootloader unlock not confirmed".to_string())
                }
            }
            PlanAction::FlashVerifiedRom => {
                if self.rom_flashed {
                    Ok(())
                } else {
                    Err("verified ROM write not verified".to_string())
                }
            }
            PlanAction::VerifyBoot => {
                if self.boot_verified {
                    Ok(())
                } else {
                    Err("device boot check did not pass".to_string())
                }
            }
        }
    }

    fn recover_to_stock(&mut self, _failed_step: &PlanStep, _reason: &str) -> Result<(), String> {
        if !self.stock_restore_verified {
            return Err("missing verified stock restore image".to_string());
        }
        self.rom_flashed = false;
        self.boot_verified = false;
        self.recovered_to_stock = true;
        Ok(())
    }
}

/// Summary of building and dry-run validating a simulator flash plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimRehearsalPlanDto {
    pub plan: FlashPlan,
    pub dry_run_journal: ExecutionJournal,
    pub consent_statement: String,
}

/// Single step x fault outcome in the v0.4 Rehearsal matrix.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RehearsalFaultCaseResult {
    pub step_id: String,
    pub point: InterruptPoint,
    pub initial_status: String,
    pub final_status: String,
    pub recovered_to_stock: bool,
    pub passed: bool,
    pub summary: String,
    pub journal: ExecutionJournal,
}

/// Exhaustive v0.4 Rehearsal report verifying every step interruption resumes or recovers to stock.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimRehearsalMatrixReport {
    pub total_cases: usize,
    pub passed_cases: usize,
    pub all_passed: bool,
    pub consent_gate_verified: bool,
    pub cases: Vec<RehearsalFaultCaseResult>,
}

/// Builds and dry-run validates a synthetic v0.4 Rehearsal [`FlashPlan`] using `crates/verdict` + `crates/planner`.
pub fn build_sim_rehearsal_plan(already_unlocked: bool) -> Result<SimRehearsalPlanDto, String> {
    let (bundle, key_hex) = build_signed_sim_oracle_bundle().map_err(|e| e.to_string())?;
    let bundle_json = bundle.to_pretty_json().map_err(|e| e.to_string())?;
    let registry =
        Registry::from_signed_bundle_json(&bundle_json, &key_hex).map_err(|e| e.to_string())?;

    let mut profile = sim_oracle_profile(
        "sim-device",
        "RomPilot Sim Phone",
        Some("SIM-01"),
        Some(already_unlocked),
        Some(85),
        Some(2),
    );
    profile.transport_mode = TransportMode::UsbAdb;
    let assessment = assess(&profile, &registry);
    let rom_sha = "a".repeat(64);
    let stock_sha = "b".repeat(64);

    // For locked-device rehearsal, build_plan still models RequireUserUnlockConfirm when Verdict is Supported.
    let plan = if already_unlocked {
        build_verified_plan(&profile, &assessment, &stock_sha, &rom_sha, true)
            .map_err(|e| e.to_string())?
    } else {
        let unlocked_probe = sim_oracle_profile(
            "sim-device",
            "RomPilot Sim Phone",
            Some("SIM-01"),
            Some(true),
            Some(85),
            Some(2),
        );
        let ok_assessment = assess(&unlocked_probe, &registry);
        let mut p =
            build_verified_plan(&unlocked_probe, &ok_assessment, &stock_sha, &rom_sha, true)
                .map_err(|e| e.to_string())?;
        let locked_step = PlanStep {
            id: "unlock-confirm".to_string(),
            action: PlanAction::RequireUserUnlockConfirm,
            preconditions: vec![
                "Verified stock restore image present on disk".to_string(),
                "Explicit plain-language data erasure consent recorded".to_string(),
            ],
            postcondition: "Bootloader unlock confirmed on device by user".to_string(),
            on_failure: "Stop plan with bootloader unchanged".to_string(),
            needs_user: true,
            destructive: true,
            interrupt_safe: false,
        };
        p.steps.insert(2, locked_step);
        p
    };

    let dry_run_journal = dry_run_validate(&plan).map_err(|e| e.to_string())?;
    Ok(SimRehearsalPlanDto {
        plan,
        dry_run_journal,
        consent_statement: ERASURE_CONSENT_STATEMENT.to_string(),
    })
}

/// Runs a single simulated rehearsal (optionally injecting an interruption/fault) and resumes if interrupted.
pub fn run_single_sim_rehearsal(
    already_unlocked: bool,
    inject_step_id: Option<String>,
    inject_point: Option<InterruptPoint>,
    erasure_consent_granted: bool,
) -> Result<RehearsalFaultCaseResult, String> {
    let dto = build_sim_rehearsal_plan(already_unlocked)?;
    let plan = dto.plan;

    let inject = match (inject_step_id, inject_point) {
        (Some(step_id), Some(point)) => Some(InjectedInterruption { step_id, point }),
        _ => None,
    };

    let mut runner = SimRehearsalRunner::new_ready(already_unlocked);
    let seq = SIM_TOKEN_COUNTER.fetch_add(1, Ordering::Relaxed);
    let journal_path = std::env::temp_dir().join(format!(
        "rompilot-sim-rehearsal-{}-{seq}.json",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&journal_path);

    let cfg = ExecutionConfig {
        erasure_consent_granted,
        inject: inject.clone(),
    };

    let outcome = execute_plan(&plan, &mut runner, &cfg, Some(&journal_path));
    let result = match outcome {
        Err(ExecutorError::ConsentRequired) => RehearsalFaultCaseResult {
            step_id: inject
                .as_ref()
                .map(|i| i.step_id.clone())
                .unwrap_or_else(|| "consent-gate".to_string()),
            point: inject
                .as_ref()
                .map(|i| i.point)
                .unwrap_or(InterruptPoint::BeforeApply),
            initial_status: "ConsentRequired".to_string(),
            final_status: "ConsentRequired".to_string(),
            recovered_to_stock: false,
            passed: !erasure_consent_granted,
            summary: "Refused destructive rehearsal without explicit S12 erasure consent."
                .to_string(),
            journal: ExecutionJournal::default(),
        },
        Err(err) => {
            let _ = std::fs::remove_file(&journal_path);
            return Err(err.to_string());
        }
        Ok(ExecutorOutcome::Completed {
            steps_verified,
            journal,
        }) => RehearsalFaultCaseResult {
            step_id: inject
                .as_ref()
                .map(|i| i.step_id.clone())
                .unwrap_or_else(|| "all-steps".to_string()),
            point: inject
                .as_ref()
                .map(|i| i.point)
                .unwrap_or(InterruptPoint::BeforeApply),
            initial_status: "Completed".to_string(),
            final_status: "Completed".to_string(),
            recovered_to_stock: runner.recovered_to_stock,
            passed: inject.is_none() && steps_verified == plan.steps.len(),
            summary: format!("Completed all {steps_verified} steps with clean journal."),
            journal,
        },
        Ok(ExecutorOutcome::Interrupted {
            step_id,
            phase,
            journal: _,
        }) => {
            let saved =
                ExecutionJournal::load_from_path(&journal_path).map_err(|e| e.to_string())?;
            let resumed = resume_plan(
                &plan,
                &mut runner,
                saved,
                &ExecutionConfig {
                    erasure_consent_granted,
                    inject: None,
                },
                Some(&journal_path),
            )
            .map_err(|e| e.to_string())?;
            match resumed {
                ExecutorOutcome::Completed {
                    steps_verified,
                    journal,
                } => RehearsalFaultCaseResult {
                    step_id: step_id.clone(),
                    point: inject
                        .as_ref()
                        .map(|i| i.point)
                        .unwrap_or(InterruptPoint::BeforeApply),
                    initial_status: format!("Interrupted({phase:?})"),
                    final_status: "Completed".to_string(),
                    recovered_to_stock: runner.recovered_to_stock,
                    passed: steps_verified == plan.steps.len(),
                    summary: format!(
                        "Interrupted at '{step_id}' ({phase:?}), reloaded journal, resumed cleanly to Completed ({steps_verified} steps)."
                    ),
                    journal,
                },
                other => RehearsalFaultCaseResult {
                    step_id,
                    point: inject
                        .as_ref()
                        .map(|i| i.point)
                        .unwrap_or(InterruptPoint::BeforeApply),
                    initial_status: format!("Interrupted({phase:?})"),
                    final_status: format!("{other:?}"),
                    recovered_to_stock: runner.recovered_to_stock,
                    passed: false,
                    summary: "Resume did not complete.".to_string(),
                    journal: ExecutionJournal::default(),
                },
            }
        }
        Ok(ExecutorOutcome::AbortedCleanly {
            step_id,
            reason,
            journal,
        }) => RehearsalFaultCaseResult {
            step_id: step_id.clone(),
            point: inject
                .as_ref()
                .map(|i| i.point)
                .unwrap_or(InterruptPoint::ApplyFails),
            initial_status: "AbortedCleanly".to_string(),
            final_status: "AbortedCleanly".to_string(),
            recovered_to_stock: runner.recovered_to_stock,
            passed: !runner.rom_flashed,
            summary: format!("Aborted cleanly at '{step_id}' before any ROM write: {reason}"),
            journal,
        },
        Ok(ExecutorOutcome::RecoveredToStock {
            step_id,
            reason,
            journal,
        }) => RehearsalFaultCaseResult {
            step_id: step_id.clone(),
            point: inject
                .as_ref()
                .map(|i| i.point)
                .unwrap_or(InterruptPoint::ApplyFails),
            initial_status: "RecoveredToStock".to_string(),
            final_status: "RecoveredToStock".to_string(),
            recovered_to_stock: runner.recovered_to_stock,
            passed: runner.recovered_to_stock
                && journal.latest_phase(&step_id) == Some(StepPhase::Recovered),
            summary: format!("Recovered to verified stock image at '{step_id}': {reason}"),
            journal,
        },
    };

    let _ = std::fs::remove_file(&journal_path);
    Ok(result)
}

/// Runs the exhaustive v0.4 Rehearsal matrix across EVERY step and EVERY interruption/fault point.
pub fn run_exhaustive_rehearsal_fault_matrix() -> Result<SimRehearsalMatrixReport, String> {
    let dto = build_sim_rehearsal_plan(false)?;
    let consent_check = run_single_sim_rehearsal(false, None, None, false)?;
    let consent_gate_verified =
        consent_check.final_status == "ConsentRequired" && consent_check.passed;

    let points = [
        InterruptPoint::BeforeApply,
        InterruptPoint::AfterApplyBeforePostVerify,
        InterruptPoint::ApplyFails,
        InterruptPoint::PostVerifyFails,
    ];

    let mut cases = Vec::with_capacity(dto.plan.steps.len() * points.len());
    for step in &dto.plan.steps {
        for point in points {
            let outcome =
                run_single_sim_rehearsal(false, Some(step.id.clone()), Some(point), true)?;
            cases.push(outcome);
        }
    }

    let total_cases = cases.len();
    let passed_cases = cases.iter().filter(|c| c.passed).count();
    Ok(SimRehearsalMatrixReport {
        total_cases,
        passed_cases,
        all_passed: consent_gate_verified && total_cases > 0 && passed_cases == total_cases,
        consent_gate_verified,
        cases,
    })
}

/// Read-only USB fastboot discovery snapshot returned by [`inspect_sim_lifeline_fastboot`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimUsbFastbootSnapshot {
    pub devices: Vec<FastbootDevice>,
    pub probe: Option<FastbootProbeReport>,
    pub note: String,
}

/// Result of a single simulated v0.5 Lifeline stock-recovery run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimLifelineRunResult {
    pub run_index: usize,
    pub outcome_status: String,
    pub codename: String,
    pub redacted_target: String,
    pub partitions_written: Vec<String>,
    pub active_slot: Option<String>,
    pub passed: bool,
    pub summary: String,
    pub journal: ExecutionJournal,
}

/// Aggregate verification report for v0.5 Lifeline (5 consecutive runs + safety gates).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimLifelineSuiteReport {
    pub runs_requested: usize,
    pub consecutive_passed: usize,
    pub dry_run_verified: bool,
    pub consent_gate_verified: bool,
    pub disconnect_resume_verified: bool,
    pub all_passed: bool,
    pub runs: Vec<SimLifelineRunResult>,
}

struct SimLifelineUsbState {
    in_bootloader: bool,
    current_slot: String,
    drop_after_writes: Option<usize>,
    writes_completed: Vec<String>,
    commands: Vec<CommandSpec>,
}

struct SimLifelineUsbTransport {
    codename: String,
    model: String,
    sku: String,
    serial: String,
    battery_percent: u8,
    unlocked: bool,
    anti_rollback: u64,
    state: Mutex<SimLifelineUsbState>,
}

impl SimLifelineUsbTransport {
    fn new_bluejay(in_bootloader: bool, slot: &str, drop_after_writes: Option<usize>) -> Self {
        Self {
            codename: "bluejay".to_string(),
            model: "Pixel 6a".to_string(),
            sku: "GX7AS".to_string(),
            serial: "SIMBLUEJAYUSB01".to_string(),
            battery_percent: 88,
            unlocked: true,
            anti_rollback: 2,
            state: Mutex::new(SimLifelineUsbState {
                in_bootloader,
                current_slot: slot.to_string(),
                drop_after_writes,
                writes_completed: Vec::new(),
                commands: Vec::new(),
            }),
        }
    }
}

impl Transport for SimLifelineUsbTransport {
    fn execute(&self, spec: &CommandSpec) -> Result<CommandOutput, TransportError> {
        let mut guard = match self.state.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.commands.push(spec.clone());

        match spec.action_kind() {
            TransportAction::AdbDevices => {
                let stdout = if guard.in_bootloader {
                    "List of devices attached\n".to_string()
                } else {
                    format!(
                        "List of devices attached\n{}\tdevice usb:1-2 product:{} model:{} device:{}\n",
                        self.serial, self.codename, self.codename, self.codename
                    )
                };
                Ok(CommandOutput {
                    status_code: 0,
                    stdout,
                    stderr: String::new(),
                })
            }
            TransportAction::AdbGetprop => {
                if guard.in_bootloader {
                    return Err(TransportError::Disconnected);
                }
                let key = spec.args().last().map(String::as_str).unwrap_or("");
                let val = match key {
                    "ro.product.device" => self.codename.clone(),
                    "ro.product.model" => self.model.clone(),
                    "ro.boot.hardware.sku" => self.sku.clone(),
                    "ro.build.version.release" => "14".to_string(),
                    "ro.build.version.security_patch" => "2026-10-05".to_string(),
                    "ro.boot.flash.locked" => if self.unlocked { "0" } else { "1" }.to_string(),
                    "ro.build.ab_update" => "true".to_string(),
                    "ro.serialno" | "ro.boot.serialno" => self.serial.clone(),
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
            TransportAction::AdbDumpsysBattery => {
                if guard.in_bootloader {
                    return Err(TransportError::Disconnected);
                }
                Ok(CommandOutput {
                    status_code: 0,
                    stdout: format!(
                        "Current Battery Service state:\n  AC powered: true\n  level: {}\n",
                        self.battery_percent
                    ),
                    stderr: String::new(),
                })
            }
            TransportAction::AdbRebootBootloader => {
                guard.in_bootloader = true;
                Ok(CommandOutput {
                    status_code: 0,
                    stdout: String::new(),
                    stderr: String::new(),
                })
            }
            TransportAction::FastbootDevices => {
                let stdout = if guard.in_bootloader {
                    format!("{}\tfastboot\n", self.serial)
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
                if !guard.in_bootloader {
                    return Err(TransportError::Disconnected);
                }
                let var = spec.fastboot_var_name().unwrap_or("");
                let val = match var {
                    "product" => Some(self.codename.clone()),
                    "unlocked" => Some(if self.unlocked { "yes" } else { "no" }.to_string()),
                    "current-slot" => Some(guard.current_slot.clone()),
                    "anti" => Some(self.anti_rollback.to_string()),
                    "is-userspace" => Some("no".to_string()),
                    "max-download-size" => Some("0x10000000".to_string()),
                    "hw-revision" => Some(self.sku.clone()),
                    "serialno" => Some(self.serial.clone()),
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
                if !guard.in_bootloader {
                    return Err(TransportError::Disconnected);
                }
                if let Some(limit) = guard.drop_after_writes {
                    if guard.writes_completed.len() >= limit {
                        guard.drop_after_writes = None;
                        return Err(TransportError::Disconnected);
                    }
                }
                if let Some((_, part, _)) = spec.fastboot_flash_args() {
                    guard.writes_completed.push(part.to_string());
                }
                Ok(CommandOutput {
                    status_code: 0,
                    stdout: String::new(),
                    stderr: "OKAY\n".to_string(),
                })
            }
            TransportAction::FastbootSetActive => {
                if !guard.in_bootloader {
                    return Err(TransportError::Disconnected);
                }
                if let Some(slot) = spec.fastboot_slot_arg() {
                    guard.current_slot = slot.to_string();
                }
                Ok(CommandOutput {
                    status_code: 0,
                    stdout: String::new(),
                    stderr: "OKAY\n".to_string(),
                })
            }
            TransportAction::FastbootReboot => {
                guard.in_bootloader = false;
                Ok(CommandOutput {
                    status_code: 0,
                    stdout: String::new(),
                    stderr: "Rebooting\n".to_string(),
                })
            }
            _ => Err(TransportError::NonZeroExit {
                program: spec.program().binary_name().to_string(),
                code: 1,
                stderr: "unsupported command in lifeline sim transport".to_string(),
            }),
        }
    }
}

fn setup_sim_bluejay_stock_dir(
    temp_dir: &std::path::Path,
) -> Result<(Registry, StockRestoreSpec), String> {
    let boot_bytes = b"rompilot-sim-bluejay-stock-boot-14";
    let init_boot_bytes = b"rompilot-sim-bluejay-stock-init-boot-14";
    let vendor_boot_bytes = b"rompilot-sim-bluejay-stock-vendor-boot-14";

    std::fs::write(temp_dir.join("boot.img"), boot_bytes).map_err(|e| e.to_string())?;
    std::fs::write(temp_dir.join("init_boot.img"), init_boot_bytes).map_err(|e| e.to_string())?;
    std::fs::write(temp_dir.join("vendor_boot.img"), vendor_boot_bytes)
        .map_err(|e| e.to_string())?;

    let archive_payload = [boot_bytes.as_slice(), init_boot_bytes, vendor_boot_bytes].concat();
    let stock_spec = StockRestoreSpec {
        version: "bluejay-sim-14.0-lifeline".to_string(),
        min_anti_rollback: Some(2),
        archive_sha256: Sha256::digest_hex(&archive_payload),
        archive_bytes: archive_payload.len() as u64,
        target_slot: Some("a".to_string()),
        partitions: vec![
            StockPartitionImage {
                partition: "boot".to_string(),
                image_filename: "boot.img".to_string(),
                sha256: Sha256::digest_hex(boot_bytes),
                bytes: boot_bytes.len() as u64,
                allow_critical_partition: false,
            },
            StockPartitionImage {
                partition: "init_boot".to_string(),
                image_filename: "init_boot.img".to_string(),
                sha256: Sha256::digest_hex(init_boot_bytes),
                bytes: init_boot_bytes.len() as u64,
                allow_critical_partition: false,
            },
            StockPartitionImage {
                partition: "vendor_boot".to_string(),
                image_filename: "vendor_boot.img".to_string(),
                sha256: Sha256::digest_hex(vendor_boot_bytes),
                bytes: vendor_boot_bytes.len() as u64,
                allow_critical_partition: false,
            },
        ],
    };

    let recipe = DeviceRecipe {
        codename: "bluejay".to_string(),
        models: vec!["Pixel 6a".to_string()],
        skus: vec!["GX7AS".to_string()],
        roms: Vec::new(),
        actions: vec![
            RecipeActionKind::RebootBootloader,
            RecipeActionKind::FlashPartition,
            RecipeActionKind::VerifyBoot,
        ],
        unlock_policy: UnlockPolicy::Allowed,
        stock_restore: Some(stock_spec.clone()),
        family: DeviceFamily::Pixel,
        unlock_method: BootloaderUnlockMethod::FastbootFlashingUnlock,
        variant_constraints: VariantConstraints::default(),
        hardware_attestation: HardwareAttestation::default(),
        format_version: None,
    };

    let signer = EphemeralSigningKey::from_seed(next_ephemeral_sim_seed());
    let bundle = SignedRegistryBundle::sign_with(
        "sim-lifeline-key-01",
        "2026-12-14T12:00:00Z",
        &[recipe],
        &signer,
    )
    .map_err(|e| e.to_string())?;
    let json = bundle.to_pretty_json().map_err(|e| e.to_string())?;
    let registry = Registry::from_signed_bundle_json(&json, &signer.verifying_key().to_hex())
        .map_err(|e| e.to_string())?;

    Ok((registry, stock_spec))
}

/// Runs a read-only simulated USB fastboot probe for v0.5 Lifeline UI inspection.
pub fn inspect_sim_lifeline_fastboot() -> Result<SimUsbFastbootSnapshot, ProbeError> {
    let transport = SimLifelineUsbTransport::new_bluejay(true, "a", None);
    let devices = discover_fastboot_devices(&transport)?;
    let probe = if let Some(first) = devices.first() {
        Some(probe_fastboot_read_only(&transport, Some(&first.target))?)
    } else {
        None
    };

    Ok(SimUsbFastbootSnapshot {
        devices,
        probe,
        note: "Simulated Pixel 6a (bluejay) USB bootloader attached; zero real hardware accessed."
            .to_string(),
    })
}

/// Executes a single simulated v0.5 Lifeline stock-recovery workflow in an isolated temp directory.
pub fn run_sim_lifeline_single(
    dry_run: bool,
    inject_usb_drop: bool,
    erasure_consent_granted: bool,
) -> Result<SimLifelineRunResult, String> {
    run_sim_lifeline_indexed(
        1,
        dry_run,
        inject_usb_drop,
        erasure_consent_granted,
        !dry_run,
    )
}

fn run_sim_lifeline_indexed(
    run_index: usize,
    dry_run: bool,
    inject_usb_drop: bool,
    erasure_consent_granted: bool,
    start_from_usb_adb: bool,
) -> Result<SimLifelineRunResult, String> {
    let seq = SIM_TOKEN_COUNTER.fetch_add(1, Ordering::Relaxed);
    let temp_dir = std::env::temp_dir().join(format!(
        "rompilot-sim-lifeline-{}-{seq}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&temp_dir);
    std::fs::create_dir_all(&temp_dir).map_err(|e| e.to_string())?;

    let result = run_sim_lifeline_in_dir(
        run_index,
        &temp_dir,
        dry_run,
        inject_usb_drop,
        erasure_consent_granted,
        start_from_usb_adb,
    );
    let _ = std::fs::remove_dir_all(&temp_dir);
    result
}

fn run_sim_lifeline_in_dir(
    run_index: usize,
    temp_dir: &std::path::Path,
    dry_run: bool,
    inject_usb_drop: bool,
    erasure_consent_granted: bool,
    start_from_usb_adb: bool,
) -> Result<SimLifelineRunResult, String> {
    let (registry, _stock) = setup_sim_bluejay_stock_dir(temp_dir)?;
    let journal_path = temp_dir.join(format!("lifeline-run-{run_index}.json"));
    let drop_limit = if !dry_run && inject_usb_drop {
        Some(1usize)
    } else {
        None
    };

    let transport = SimLifelineUsbTransport::new_bluejay(!start_from_usb_adb, "b", drop_limit);
    let cfg = LifelineRestoreConfig {
        erasure_consent_granted,
        dry_run,
        target: None,
        allow_adb_reboot_to_bootloader: start_from_usb_adb && !dry_run,
    };

    let outcome = execute_lifeline_restore(
        &transport,
        &registry,
        "bluejay",
        "Pixel 6a",
        Some("GX7AS"),
        temp_dir,
        &cfg,
        ExecutionJournal::default(),
        Some(&journal_path),
    );

    match outcome {
        Err(ExecutorError::ConsentRequired) => Ok(SimLifelineRunResult {
            run_index,
            outcome_status: "ConsentRequired".to_string(),
            codename: "bluejay".to_string(),
            redacted_target: "[REDACTED]".to_string(),
            partitions_written: Vec::new(),
            active_slot: None,
            passed: !dry_run && !erasure_consent_granted,
            summary: "Refused USB Lifeline stock-recovery operation without S12 erasure consent."
                .to_string(),
            journal: ExecutionJournal::default(),
        }),
        Err(err) => Err(err.to_string()),
        Ok(LifelineOutcome::DryRunValidated {
            codename,
            stock_version,
            redacted_target,
            partitions_planned,
            journal,
        }) => {
            let zero_writes = transport
                .state
                .lock()
                .map(|g| g.commands.iter().all(|c| c.is_read_only()))
                .unwrap_or(false);
            Ok(SimLifelineRunResult {
                run_index,
                outcome_status: "DryRunValidated".to_string(),
                codename,
                redacted_target,
                partitions_written: partitions_planned,
                active_slot: Some("b".to_string()),
                passed: dry_run && zero_writes,
                summary: format!(
                    "Dry-run verified {stock_version} images & read-only fastboot state with 0 writes."
                ),
                journal,
            })
        }
        Ok(LifelineOutcome::Interrupted {
            step_id,
            phase: _,
            reason,
            journal: _,
        }) => {
            let reloaded =
                ExecutionJournal::load_from_path(&journal_path).map_err(|e| e.to_string())?;
            let resumed = execute_lifeline_restore(
                &transport,
                &registry,
                "bluejay",
                "Pixel 6a",
                Some("GX7AS"),
                temp_dir,
                &cfg,
                reloaded,
                Some(&journal_path),
            )
            .map_err(|e| e.to_string())?;

            match resumed {
                LifelineOutcome::RestoredToStock {
                    codename,
                    stock_version,
                    redacted_target,
                    partitions_written,
                    active_slot,
                    journal,
                } => Ok(SimLifelineRunResult {
                    run_index,
                    outcome_status: "ResumedAndRestored".to_string(),
                    codename,
                    redacted_target,
                    partitions_written: partitions_written.clone(),
                    active_slot,
                    passed: partitions_written.len() == 3,
                    summary: format!(
                        "USB dropped at '{step_id}' ({reason}); reloaded journal and completed {stock_version} ({} partitions).",
                        partitions_written.len()
                    ),
                    journal,
                }),
                other => Ok(SimLifelineRunResult {
                    run_index,
                    outcome_status: format!("{other:?}"),
                    codename: "bluejay".to_string(),
                    redacted_target: "[REDACTED]".to_string(),
                    partitions_written: Vec::new(),
                    active_slot: None,
                    passed: false,
                    summary: "Resume after USB disconnect failed.".to_string(),
                    journal: ExecutionJournal::default(),
                }),
            }
        }
        Ok(LifelineOutcome::RestoredToStock {
            codename,
            stock_version,
            redacted_target,
            partitions_written,
            active_slot,
            journal,
        }) => Ok(SimLifelineRunResult {
            run_index,
            outcome_status: "RestoredToStock".to_string(),
            codename,
            redacted_target,
            partitions_written: partitions_written.clone(),
            active_slot: active_slot.clone(),
            passed: partitions_written.len() == 3 && active_slot.as_deref() == Some("a"),
            summary: format!(
                "Run #{run_index}: restored {stock_version} across {} partitions (slot {:?}, S7 bootloader kept unlocked).",
                partitions_written.len(),
                active_slot
            ),
            journal,
        }),
        Ok(LifelineOutcome::Refused { reason, journal }) => Ok(SimLifelineRunResult {
            run_index,
            outcome_status: "Refused".to_string(),
            codename: "bluejay".to_string(),
            redacted_target: "[REDACTED]".to_string(),
            partitions_written: Vec::new(),
            active_slot: None,
            passed: false,
            summary: format!("Refused: {reason}"),
            journal,
        }),
    }
}

/// Runs the v0.5 Lifeline simulator gate: dry-run, S12 consent, USB-drop resume, and `runs` consecutive stock recoveries.
pub fn run_sim_lifeline_consecutive_suite(runs: usize) -> Result<SimLifelineSuiteReport, String> {
    let target_runs = if runs == 0 { 5 } else { runs.min(20) };

    let dry = run_sim_lifeline_indexed(0, true, false, false, false)?;
    let dry_run_verified = dry.outcome_status == "DryRunValidated" && dry.passed;

    let consent = run_sim_lifeline_indexed(0, false, false, false, true)?;
    let consent_gate_verified = consent.outcome_status == "ConsentRequired" && consent.passed;

    let usb_drop = run_sim_lifeline_indexed(0, false, true, true, true)?;
    let disconnect_resume_verified =
        usb_drop.outcome_status == "ResumedAndRestored" && usb_drop.passed;

    let mut suite_runs = Vec::with_capacity(target_runs);
    for idx in 1..=target_runs {
        suite_runs.push(run_sim_lifeline_indexed(idx, false, false, true, true)?);
    }

    let consecutive_passed = suite_runs.iter().filter(|r| r.passed).count();
    let all_passed = dry_run_verified
        && consent_gate_verified
        && disconnect_resume_verified
        && consecutive_passed == target_runs;

    Ok(SimLifelineSuiteReport {
        runs_requested: target_runs,
        consecutive_passed,
        dry_run_verified,
        consent_gate_verified,
        disconnect_resume_verified,
        all_passed,
        runs: suite_runs,
    })
}

/// Fault modes injectable into the v0.6 First Flight USB reference simulator.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SimFirstFlightFault {
    None,
    OemUnlockDisabled,
    UsbDropDuringSideload,
    BootVerifyFailsRecoverToStock,
}

/// Result of a single simulated v0.6 First Flight guided unlock & LineageOS run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimFirstFlightRunResult {
    pub run_index: usize,
    pub outcome_status: String,
    pub codename: String,
    pub rom_project: String,
    pub rom_version: String,
    pub redacted_target: String,
    pub unlocked_during_run: bool,
    pub recovered_to_stock: bool,
    pub passed: bool,
    pub summary: String,
    pub journal: ExecutionJournal,
}

/// Aggregate verification report for v0.6 First Flight (20 consecutive installs + 0 unrecovered failures).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimFirstFlightSuiteReport {
    pub installs_requested: usize,
    pub consecutive_passed: usize,
    pub unrecovered_failures: usize,
    pub dry_run_verified: bool,
    pub consent_gate_verified: bool,
    pub oem_guidance_verified: bool,
    pub disconnect_resume_verified: bool,
    pub boot_failure_rollback_verified: bool,
    pub all_passed: bool,
    pub runs: Vec<SimFirstFlightRunResult>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SimFfDeviceStage {
    AdbSystem,
    Fastboot,
    RecoverySideload,
    BootedLineage,
}

struct SimFfInnerState {
    stage: SimFfDeviceStage,
    unlocked: bool,
    current_slot: String,
    drop_next_sideload: bool,
    commands: Vec<CommandSpec>,
}

struct SimFirstFlightUsbTransport {
    codename: String,
    model: String,
    sku: String,
    serial: String,
    oem_unlock_allowed: bool,
    fail_boot_after_rom_write: bool,
    state: Mutex<SimFfInnerState>,
}

impl SimFirstFlightUsbTransport {
    fn new_bluejay(
        start_locked: bool,
        oem_unlock_allowed: bool,
        drop_next_sideload: bool,
        fail_boot_after_rom_write: bool,
    ) -> Self {
        Self {
            codename: "bluejay".to_string(),
            model: "Pixel 6a".to_string(),
            sku: "GX7AS".to_string(),
            serial: "SIMFFBLUEJAY01".to_string(),
            oem_unlock_allowed,
            fail_boot_after_rom_write,
            state: Mutex::new(SimFfInnerState {
                stage: SimFfDeviceStage::AdbSystem,
                unlocked: !start_locked,
                current_slot: "a".to_string(),
                drop_next_sideload,
                commands: Vec::new(),
            }),
        }
    }
}

impl Transport for SimFirstFlightUsbTransport {
    fn execute(&self, spec: &CommandSpec) -> Result<CommandOutput, TransportError> {
        let mut guard = match self.state.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.commands.push(spec.clone());
        let stage = guard.stage;

        match spec.action_kind() {
            TransportAction::AdbDevices => {
                let line = match stage {
                    SimFfDeviceStage::AdbSystem | SimFfDeviceStage::BootedLineage => {
                        format!(
                            "{}\tdevice usb:1-2 product:{} model:{} device:{}\n",
                            self.serial, self.codename, self.codename, self.codename
                        )
                    }
                    SimFfDeviceStage::RecoverySideload => {
                        format!("{}\t{ADB_SIDELOAD_STATE_LABEL}\n", self.serial)
                    }
                    SimFfDeviceStage::Fastboot => String::new(),
                };
                Ok(CommandOutput {
                    status_code: 0,
                    stdout: format!("List of devices attached\n{line}"),
                    stderr: String::new(),
                })
            }
            TransportAction::AdbGetprop => {
                if stage == SimFfDeviceStage::BootedLineage && self.fail_boot_after_rom_write {
                    return Err(TransportError::Disconnected);
                }
                if stage != SimFfDeviceStage::AdbSystem && stage != SimFfDeviceStage::BootedLineage
                {
                    return Err(TransportError::Disconnected);
                }
                let key = spec.args().last().map(String::as_str).unwrap_or("");
                let val = match key {
                    "ro.product.device" => self.codename.clone(),
                    "ro.product.model" => self.model.clone(),
                    "ro.boot.hardware.sku" => self.sku.clone(),
                    "ro.build.version.release" => {
                        if stage == SimFfDeviceStage::BootedLineage {
                            "17".to_string()
                        } else {
                            "14".to_string()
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
                    "ro.serialno" | "ro.boot.serialno" => self.serial.clone(),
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
                guard.stage = SimFfDeviceStage::Fastboot;
                Ok(CommandOutput {
                    status_code: 0,
                    stdout: String::new(),
                    stderr: String::new(),
                })
            }
            TransportAction::FastbootDevices => {
                let stdout = if stage == SimFfDeviceStage::Fastboot {
                    format!("{}\tfastboot\n", self.serial)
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
                if stage != SimFfDeviceStage::Fastboot {
                    return Err(TransportError::Disconnected);
                }
                let var = spec.fastboot_var_name().unwrap_or("");
                let val = match var {
                    "product" => Some(self.codename.clone()),
                    "unlocked" => Some(if guard.unlocked { "yes" } else { "no" }.to_string()),
                    "current-slot" => Some(guard.current_slot.clone()),
                    "anti" => Some("2".to_string()),
                    "is-userspace" => Some("no".to_string()),
                    "hw-revision" => Some(self.sku.clone()),
                    "serialno" => Some(self.serial.clone()),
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
                if stage != SimFfDeviceStage::Fastboot || !self.oem_unlock_allowed {
                    return Err(TransportError::NonZeroExit {
                        program: "fastboot".to_string(),
                        code: 1,
                        stderr: "unlock not allowed".to_string(),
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
                if stage != SimFfDeviceStage::Fastboot || !guard.unlocked {
                    return Err(TransportError::Disconnected);
                }
                Ok(CommandOutput {
                    status_code: 0,
                    stdout: String::new(),
                    stderr: "OKAY\n".to_string(),
                })
            }
            TransportAction::FastbootSetActive => {
                if let Some(slot) = spec.fastboot_slot_arg() {
                    guard.current_slot = slot.to_string();
                }
                Ok(CommandOutput {
                    status_code: 0,
                    stdout: String::new(),
                    stderr: "OKAY\n".to_string(),
                })
            }
            TransportAction::FastbootRebootRecovery => {
                guard.stage = SimFfDeviceStage::RecoverySideload;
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
                guard.stage = if self.fail_boot_after_rom_write {
                    SimFfDeviceStage::Fastboot
                } else {
                    SimFfDeviceStage::BootedLineage
                };
                Ok(CommandOutput {
                    status_code: 0,
                    stdout: String::new(),
                    stderr: String::new(),
                })
            }
            TransportAction::FastbootReboot => {
                guard.stage = SimFfDeviceStage::AdbSystem;
                Ok(CommandOutput {
                    status_code: 0,
                    stdout: String::new(),
                    stderr: "Rebooting\n".to_string(),
                })
            }
            _ => Err(TransportError::NonZeroExit {
                program: spec.program().binary_name().to_string(),
                code: 1,
                stderr: "unsupported command in first flight sim".to_string(),
            }),
        }
    }
}

fn setup_sim_first_flight_dirs(
    stock_dir: &std::path::Path,
    rom_dir: &std::path::Path,
) -> Result<(Registry, StockRestoreSpec), String> {
    let (_base_reg, stock_spec) = setup_sim_bluejay_stock_dir(stock_dir)?;
    let lineage_boot = b"rompilot-sim-lineage-boot-24.0";
    let lineage_vendor_boot = b"rompilot-sim-lineage-vendor-boot-24.0";
    let lineage_zip = b"rompilot-sim-lineage-24.0-bluejay-signed-ota-package";

    std::fs::write(rom_dir.join("lineage-boot.img"), lineage_boot).map_err(|e| e.to_string())?;
    std::fs::write(rom_dir.join("lineage-vendor_boot.img"), lineage_vendor_boot)
        .map_err(|e| e.to_string())?;
    std::fs::write(rom_dir.join("lineage-24.0-bluejay.zip"), lineage_zip)
        .map_err(|e| e.to_string())?;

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
            boot_partitions: vec![
                StockPartitionImage {
                    partition: "boot".to_string(),
                    image_filename: "lineage-boot.img".to_string(),
                    sha256: Sha256::digest_hex(lineage_boot),
                    bytes: lineage_boot.len() as u64,
                    allow_critical_partition: false,
                },
                StockPartitionImage {
                    partition: "vendor_boot".to_string(),
                    image_filename: "lineage-vendor_boot.img".to_string(),
                    sha256: Sha256::digest_hex(lineage_vendor_boot),
                    bytes: lineage_vendor_boot.len() as u64,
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
        stock_restore: Some(stock_spec.clone()),
        family: DeviceFamily::Pixel,
        unlock_method: BootloaderUnlockMethod::FastbootFlashingUnlock,
        variant_constraints: VariantConstraints::default(),
        hardware_attestation: HardwareAttestation::default(),
        format_version: None,
    };

    let signer = EphemeralSigningKey::from_seed(next_ephemeral_sim_seed());
    let bundle = SignedRegistryBundle::sign_with(
        "sim-first-flight-key-01",
        "2026-12-14T12:00:00Z",
        &[recipe],
        &signer,
    )
    .map_err(|e| e.to_string())?;
    let json = bundle.to_pretty_json().map_err(|e| e.to_string())?;
    let registry = Registry::from_signed_bundle_json(&json, &signer.verifying_key().to_hex())
        .map_err(|e| e.to_string())?;

    Ok((registry, stock_spec))
}

/// Runs a single simulated v0.6 First Flight guided unlock & LineageOS workflow.
pub fn run_sim_first_flight_single(
    dry_run: bool,
    start_locked: bool,
    inject_fault: SimFirstFlightFault,
    erasure_consent_granted: bool,
    unlock_confirmed_on_device: bool,
) -> Result<SimFirstFlightRunResult, String> {
    run_sim_first_flight_indexed(
        1,
        dry_run,
        start_locked,
        inject_fault,
        erasure_consent_granted,
        unlock_confirmed_on_device,
    )
}

fn run_sim_first_flight_indexed(
    run_index: usize,
    dry_run: bool,
    start_locked: bool,
    inject_fault: SimFirstFlightFault,
    erasure_consent_granted: bool,
    unlock_confirmed_on_device: bool,
) -> Result<SimFirstFlightRunResult, String> {
    let seq = SIM_TOKEN_COUNTER.fetch_add(1, Ordering::Relaxed);
    let temp_dir = std::env::temp_dir().join(format!(
        "rompilot-sim-first-flight-{}-{seq}",
        std::process::id()
    ));
    let stock_dir = temp_dir.join("stock");
    let rom_dir = temp_dir.join("rom");
    let _ = std::fs::remove_dir_all(&temp_dir);
    std::fs::create_dir_all(&stock_dir).map_err(|e| e.to_string())?;
    std::fs::create_dir_all(&rom_dir).map_err(|e| e.to_string())?;

    let result = run_sim_first_flight_in_dir(
        run_index,
        &temp_dir,
        &stock_dir,
        &rom_dir,
        dry_run,
        start_locked,
        inject_fault,
        erasure_consent_granted,
        unlock_confirmed_on_device,
    );
    let _ = std::fs::remove_dir_all(&temp_dir);
    result
}

#[allow(clippy::too_many_arguments)]
fn run_sim_first_flight_in_dir(
    run_index: usize,
    temp_dir: &std::path::Path,
    stock_dir: &std::path::Path,
    rom_dir: &std::path::Path,
    dry_run: bool,
    start_locked: bool,
    inject_fault: SimFirstFlightFault,
    erasure_consent_granted: bool,
    unlock_confirmed_on_device: bool,
) -> Result<SimFirstFlightRunResult, String> {
    let (registry, _stock) = setup_sim_first_flight_dirs(stock_dir, rom_dir)?;
    let journal_path = temp_dir.join(format!("ff-run-{run_index}.json"));
    let oem_allowed = inject_fault != SimFirstFlightFault::OemUnlockDisabled;
    let drop_sideload = !dry_run && inject_fault == SimFirstFlightFault::UsbDropDuringSideload;
    let fail_boot = !dry_run && inject_fault == SimFirstFlightFault::BootVerifyFailsRecoverToStock;

    let transport = SimFirstFlightUsbTransport::new_bluejay(
        start_locked,
        oem_allowed,
        drop_sideload,
        fail_boot,
    );
    let cfg = FirstFlightConfig {
        project: "LineageOS".to_string(),
        version: "24.0".to_string(),
        erasure_consent_granted,
        dry_run,
        target: None,
        allow_adb_reboot_to_bootloader: true,
        unlock_confirmed_on_device,
        motorola_unlock_key: None,
    };

    let outcome = execute_first_flight_install(
        &transport,
        &registry,
        "bluejay",
        "Pixel 6a",
        Some("GX7AS"),
        stock_dir,
        rom_dir,
        &cfg,
        ExecutionJournal::default(),
        Some(&journal_path),
    );

    match outcome {
        Err(ExecutorError::ConsentRequired) => Ok(SimFirstFlightRunResult {
            run_index,
            outcome_status: "ConsentRequired".to_string(),
            codename: "bluejay".to_string(),
            rom_project: "LineageOS".to_string(),
            rom_version: "24.0".to_string(),
            redacted_target: "[REDACTED]".to_string(),
            unlocked_during_run: false,
            recovered_to_stock: false,
            passed: !dry_run && !erasure_consent_granted,
            summary: "Refused destructive First Flight workflow without explicit S12 erasure consent."
                .to_string(),
            journal: ExecutionJournal::default(),
        }),
        Err(err) => Err(err.to_string()),
        Ok(FirstFlightOutcome::DryRunValidated {
            codename,
            rom_project,
            rom_version,
            redacted_target,
            boot_partitions_planned,
            needs_unlock,
            journal,
        }) => {
            let zero_writes = transport
                .state
                .lock()
                .map(|g| g.commands.iter().all(|c| c.is_read_only()))
                .unwrap_or(false);
            Ok(SimFirstFlightRunResult {
                run_index,
                outcome_status: "DryRunValidated".to_string(),
                codename,
                rom_project: rom_project.clone(),
                rom_version: rom_version.clone(),
                redacted_target,
                unlocked_during_run: false,
                recovered_to_stock: false,
                passed: dry_run && zero_writes,
                summary: format!(
                    "Dry-run verified stock + {rom_project} {rom_version} ({} boot parts, needs_unlock={needs_unlock}) with 0 writes.",
                    boot_partitions_planned.len()
                ),
                journal,
            })
        }
        Ok(FirstFlightOutcome::UnlockGuidanceRequired {
            codename,
            instructions,
            journal,
        }) => Ok(SimFirstFlightRunResult {
            run_index,
            outcome_status: "UnlockGuidanceRequired".to_string(),
            codename,
            rom_project: "LineageOS".to_string(),
            rom_version: "24.0".to_string(),
            redacted_target: "[REDACTED]".to_string(),
            unlocked_during_run: false,
            recovered_to_stock: false,
            passed: !oem_allowed || !unlock_confirmed_on_device,
            summary: instructions.join(" "),
            journal,
        }),
        Ok(FirstFlightOutcome::Interrupted {
            step_id,
            phase: _,
            reason,
            journal: _,
        }) => {
            let reloaded =
                ExecutionJournal::load_from_path(&journal_path).map_err(|e| e.to_string())?;
            let resumed = execute_first_flight_install(
                &transport,
                &registry,
                "bluejay",
                "Pixel 6a",
                Some("GX7AS"),
                stock_dir,
                rom_dir,
                &cfg,
                reloaded,
                Some(&journal_path),
            )
            .map_err(|e| e.to_string())?;

            match resumed {
                FirstFlightOutcome::Installed {
                    codename,
                    rom_project,
                    rom_version,
                    redacted_target,
                    boot_partitions_written: _,
                    unlocked_during_run,
                    journal,
                } => Ok(SimFirstFlightRunResult {
                    run_index,
                    outcome_status: "ResumedAndInstalled".to_string(),
                    codename,
                    rom_project: rom_project.clone(),
                    rom_version: rom_version.clone(),
                    redacted_target,
                    unlocked_during_run,
                    recovered_to_stock: false,
                    passed: true,
                    summary: format!(
                        "USB dropped at '{step_id}' ({reason}); reloaded journal and finished {rom_project} {rom_version}."
                    ),
                    journal,
                }),
                other => Ok(SimFirstFlightRunResult {
                    run_index,
                    outcome_status: format!("{other:?}"),
                    codename: "bluejay".to_string(),
                    rom_project: "LineageOS".to_string(),
                    rom_version: "24.0".to_string(),
                    redacted_target: "[REDACTED]".to_string(),
                    unlocked_during_run: false,
                    recovered_to_stock: false,
                    passed: false,
                    summary: "Resume after sideload disconnect failed.".to_string(),
                    journal: ExecutionJournal::default(),
                }),
            }
        }
        Ok(FirstFlightOutcome::RecoveredToStock {
            codename,
            stock_version,
            failure_reason,
            journal,
        }) => Ok(SimFirstFlightRunResult {
            run_index,
            outcome_status: "RecoveredToStock".to_string(),
            codename,
            rom_project: "LineageOS".to_string(),
            rom_version: "24.0".to_string(),
            redacted_target: "[REDACTED]".to_string(),
            unlocked_during_run: true,
            recovered_to_stock: true,
            passed: fail_boot,
            summary: format!(
                "Boot check failed ({failure_reason}); Lifeline restored stock '{stock_version}' (0 unrecovered failures)."
            ),
            journal,
        }),
        Ok(FirstFlightOutcome::Installed {
            codename,
            rom_project,
            rom_version,
            redacted_target,
            boot_partitions_written,
            unlocked_during_run,
            journal,
        }) => Ok(SimFirstFlightRunResult {
            run_index,
            outcome_status: "Installed".to_string(),
            codename,
            rom_project: rom_project.clone(),
            rom_version: rom_version.clone(),
            redacted_target,
            unlocked_during_run,
            recovered_to_stock: false,
            passed: inject_fault == SimFirstFlightFault::None,
            summary: format!(
                "Run #{run_index}: unlocked={} -> {rom_project} {rom_version} active ({} boot partition(s), boot verified).",
                unlocked_during_run,
                boot_partitions_written.len()
            ),
            journal,
        }),
        Ok(FirstFlightOutcome::Refused { reason, journal }) => Ok(SimFirstFlightRunResult {
            run_index,
            outcome_status: "Refused".to_string(),
            codename: "bluejay".to_string(),
            rom_project: "LineageOS".to_string(),
            rom_version: "24.0".to_string(),
            redacted_target: "[REDACTED]".to_string(),
            unlocked_during_run: false,
            recovered_to_stock: false,
            passed: false,
            summary: format!("Refused: {reason}"),
            journal,
        }),
    }
}

/// Runs the v0.6 First Flight gate: dry-run, S12 consent, OEM guidance, USB-drop resume,
/// boot-failure stock rollback, and `installs` (default 20) consecutive clean installs.
pub fn run_sim_first_flight_suite(installs: usize) -> Result<SimFirstFlightSuiteReport, String> {
    let target_installs = if installs == 0 { 20 } else { installs.min(50) };

    let dry = run_sim_first_flight_indexed(0, true, true, SimFirstFlightFault::None, false, false)?;
    let dry_run_verified = dry.outcome_status == "DryRunValidated" && dry.passed;

    let consent =
        run_sim_first_flight_indexed(0, false, true, SimFirstFlightFault::None, false, true)?;
    let consent_gate_verified = consent.outcome_status == "ConsentRequired" && consent.passed;

    let oem_guide = run_sim_first_flight_indexed(
        0,
        false,
        true,
        SimFirstFlightFault::OemUnlockDisabled,
        true,
        true,
    )?;
    let oem_guidance_verified =
        oem_guide.outcome_status == "UnlockGuidanceRequired" && oem_guide.passed;

    let usb_drop = run_sim_first_flight_indexed(
        0,
        false,
        true,
        SimFirstFlightFault::UsbDropDuringSideload,
        true,
        true,
    )?;
    let disconnect_resume_verified =
        usb_drop.outcome_status == "ResumedAndInstalled" && usb_drop.passed;

    let rollback = run_sim_first_flight_indexed(
        0,
        false,
        true,
        SimFirstFlightFault::BootVerifyFailsRecoverToStock,
        true,
        true,
    )?;
    let boot_failure_rollback_verified = rollback.outcome_status == "RecoveredToStock"
        && rollback.recovered_to_stock
        && rollback.passed;

    let mut runs = Vec::with_capacity(target_installs);
    for idx in 1..=target_installs {
        runs.push(run_sim_first_flight_indexed(
            idx,
            false,
            true,
            SimFirstFlightFault::None,
            true,
            true,
        )?);
    }

    let consecutive_passed = runs.iter().filter(|r| r.passed).count();
    let unrecovered_failures = runs
        .iter()
        .filter(|r| !r.passed && !r.recovered_to_stock)
        .count()
        + usize::from(!boot_failure_rollback_verified);

    let all_passed = dry_run_verified
        && consent_gate_verified
        && oem_guidance_verified
        && disconnect_resume_verified
        && boot_failure_rollback_verified
        && consecutive_passed == target_installs
        && unrecovered_failures == 0;

    Ok(SimFirstFlightSuiteReport {
        installs_requested: target_installs,
        consecutive_passed,
        unrecovered_failures,
        dry_run_verified,
        consent_gate_verified,
        oem_guidance_verified,
        disconnect_resume_verified,
        boot_failure_rollback_verified,
        all_passed,
        runs,
    })
}

#[cfg(test)]
mod tests {
    use super::{FaultMode, SimulatedPhone};
    use probe::{PairingQrPayload, ProbeError};
    use transport::TransportError;
    use verdict::Verdict;

    #[test]
    fn fake_device_scan_returns_redacted_profile_and_fail_closed_verdict() {
        let phone = SimulatedPhone::default();
        let raw_serial = phone.fake_serial.clone();

        let outcome = super::run_fake_scan(phone).expect("default simulated scan should succeed");
        assert_eq!(outcome.report.profile.codename, "sim-device");
        assert_eq!(outcome.report.profile.model, "RomPilot Sim Phone");
        assert_eq!(outcome.report.profile.sku.as_deref(), Some("SIM-01"));
        assert_eq!(outcome.report.profile.battery_percent, Some(85));
        assert!(outcome.report.redacted);
        assert_eq!(
            outcome
                .report
                .profile
                .properties
                .get("ro.serialno")
                .map(String::as_str),
            Some("[REDACTED]")
        );
        assert!(outcome.all_commands_read_only);
        assert!(outcome.recorded_commands_count > 0);
        assert!(matches!(outcome.verdict, Verdict::UnknownDevice { .. }));

        let serialized = format!("{:?}", outcome.report);
        assert!(
            !serialized.contains(&raw_serial),
            "fake serial must never leak into ProbeReport"
        );
    }

    #[test]
    fn fault_injection_disconnect_and_garbled_output_fail_closed() {
        let disconnected = SimulatedPhone {
            fault: FaultMode::Disconnect,
            ..SimulatedPhone::default()
        };
        assert!(matches!(
            super::run_fake_scan(disconnected),
            Err(ProbeError::Transport(TransportError::Disconnected))
        ));

        let timed_out = SimulatedPhone {
            fault: FaultMode::Timeout,
            ..SimulatedPhone::default()
        };
        assert!(matches!(
            super::run_fake_scan(timed_out),
            Err(ProbeError::Transport(TransportError::Timeout))
        ));

        let unsupported = SimulatedPhone {
            fault: FaultMode::UnsupportedCommand,
            ..SimulatedPhone::default()
        };
        assert!(matches!(
            super::run_fake_scan(unsupported),
            Err(ProbeError::Transport(TransportError::NonZeroExit { .. }))
        ));

        let garbled = SimulatedPhone {
            fault: FaultMode::GarbledOutput,
            ..SimulatedPhone::default()
        };
        assert!(matches!(
            super::run_fake_scan(garbled),
            Err(ProbeError::UnparsableOutput(_))
        ));
    }

    #[test]
    fn scout_qr_pair_and_scan_exports_redacted_json_and_markdown() {
        let phone = SimulatedPhone::default();
        let raw_serial = phone.fake_serial.clone();
        let qr = PairingQrPayload::new(&phone.qr_service_name, &phone.qr_passcode)
            .expect("default QR credentials should be valid");

        let outcome = super::run_fake_scout_qr_pair_and_scan(phone, &qr)
            .expect("simulated QR pairing + scan should succeed");

        assert!(outcome.all_commands_read_only);
        assert!(outcome.recorded_commands_count > 0);
        assert!(outcome.scout_report.read_only_verified);
        assert!(!outcome.scout_report.hardware_verified);
        assert_eq!(
            outcome.scout_report.pairing_method.as_deref(),
            Some("qr_mdns")
        );
        assert_eq!(outcome.scout_report.target_display, "192.168.50.10:41234");
        assert_eq!(outcome.scout_report.verdict_kind, "UnknownDevice");
        assert!(outcome.scout_report.redacted);

        let json = outcome
            .scout_report
            .to_pretty_json()
            .expect("ScoutReport JSON export should succeed");
        let md = outcome.scout_report.to_markdown();
        assert!(!json.contains(&raw_serial));
        assert!(!md.contains(&raw_serial));
    }

    #[test]
    fn scout_code_pair_and_scan_handles_success_wrong_code_and_plain_scan() {
        let phone = SimulatedPhone::default();
        let raw_serial = phone.fake_serial.clone();
        let ep = phone.pairing_endpoint.clone();
        let code = phone.pairing_code.clone();

        let code_outcome = super::run_fake_scout_code_pair_and_scan(phone.clone(), &ep, &code)
            .expect("simulated code pairing + scan should succeed");
        assert!(code_outcome.all_commands_read_only);
        assert_eq!(
            code_outcome.scout_report.pairing_method.as_deref(),
            Some("pairing_code")
        );

        let wrong_code = super::run_fake_scout_code_pair_and_scan(phone.clone(), &ep, "000000");
        assert!(matches!(
            wrong_code,
            Err(ProbeError::Transport(TransportError::NonZeroExit { .. }))
        ));

        let plain = super::run_fake_scout_scan(phone).expect("plain fake scout scan succeeds");
        assert!(plain.pairing.is_none());
        assert!(plain.all_commands_read_only);
        assert!(!plain
            .scout_report
            .to_pretty_json()
            .expect("json export")
            .contains(&raw_serial));
    }

    #[test]
    fn sim_oracle_scenarios_cover_all_verdict_kinds_and_refusals() {
        use super::{evaluate_sim_oracle_scenario, SimOracleScenario};

        let cases = [
            (SimOracleScenario::Supported, "Supported"),
            (SimOracleScenario::NeedsPrerequisite, "NeedsPrerequisite"),
            (SimOracleScenario::UnlockBlocked, "UnlockBlocked"),
            (SimOracleScenario::NoVerifiedRom, "NoVerifiedRom"),
            (SimOracleScenario::WrongSku, "UnknownDevice"),
            (SimOracleScenario::WrongCodename, "UnknownDevice"),
            (SimOracleScenario::UnverifiedRegistry, "UnknownDevice"),
        ];

        for (scenario, expected_kind) in cases {
            let outcome = evaluate_sim_oracle_scenario(scenario)
                .expect("simulator oracle scenario should evaluate");
            assert_eq!(outcome.assessment.verdict_kind, expected_kind);
            assert!(!outcome.assessment.headline.is_empty());
            assert!(!outcome.assessment.why_summary.is_empty());
            assert!(!outcome.assessment.verdict.evidence().is_empty());
        }
    }

    #[test]
    fn sim_vault_scenarios_verify_downloads_rejections_and_backup_restore() {
        use super::{run_sim_vault_scenario, SimVaultScenario};

        for scenario in [
            SimVaultScenario::ResumableDownload,
            SimVaultScenario::CorruptedFileRejected,
            SimVaultScenario::TruncatedFileRejected,
            SimVaultScenario::UnsafeArchiveRejected,
            SimVaultScenario::BackupAndRestoreVerified,
            SimVaultScenario::StockRestoreGate,
        ] {
            let outcome =
                run_sim_vault_scenario(scenario).expect("simulator vault scenario should execute");
            assert!(
                outcome.passed,
                "scenario {scenario:?} failed: {}",
                outcome.summary
            );
            assert!(!outcome.includes_app_data);
            assert!(outcome.limitation_notice.contains("NOT backed up"));
        }
    }

    #[test]
    fn exhaustive_rehearsal_matrix_resumes_or_recovers_on_every_step() {
        let matrix = super::run_exhaustive_rehearsal_fault_matrix()
            .expect("rehearsal fault matrix should execute cleanly");
        assert!(matrix.consent_gate_verified);
        assert_eq!(matrix.total_cases, 20);
        assert_eq!(matrix.passed_cases, 20);
        assert!(matrix.all_passed);
    }

    #[test]
    fn lifeline_usb_probe_and_five_consecutive_sim_restores_succeed() {
        let snapshot =
            super::inspect_sim_lifeline_fastboot().expect("sim fastboot discovery should succeed");
        assert_eq!(snapshot.devices.len(), 1);
        assert_eq!(snapshot.devices[0].display_target, "[REDACTED]");
        assert_eq!(
            snapshot.probe.as_ref().map(|p| p.codename.as_str()),
            Some("bluejay")
        );

        let suite = super::run_sim_lifeline_consecutive_suite(5)
            .expect("5 consecutive simulated Lifeline restores should succeed");
        assert!(suite.dry_run_verified);
        assert!(suite.consent_gate_verified);
        assert!(suite.disconnect_resume_verified);
        assert_eq!(suite.runs_requested, 5);
        assert_eq!(suite.consecutive_passed, 5);
        assert!(suite.all_passed);
    }

    #[test]
    fn first_flight_twenty_consecutive_sim_installs_and_rollbacks_succeed() {
        let suite = super::run_sim_first_flight_suite(20)
            .expect("20 consecutive simulated First Flight installs should succeed");
        assert!(suite.dry_run_verified);
        assert!(suite.consent_gate_verified);
        assert!(suite.oem_guidance_verified);
        assert!(suite.disconnect_resume_verified);
        assert!(suite.boot_failure_rollback_verified);
        assert_eq!(suite.installs_requested, 20);
        assert_eq!(suite.consecutive_passed, 20);
        assert_eq!(suite.unrecovered_failures, 0);
        assert!(suite.all_passed);
    }
}
