#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

use executor::{
    dry_run_validate, execute_plan, resume_plan, ExecutionConfig, ExecutionJournal, ExecutorError,
    ExecutorOutcome, InjectedInterruption, InterruptPoint, StepDriver, StepPhase,
};
use planner::{build_verified_plan, FlashPlan, PlanAction, PlanStep, ERASURE_CONSENT_STATEMENT};
use probe::{
    discover_devices, pair_and_connect_with_code, pair_from_qr_mdns, DeviceProfile, PairingOutcome,
    PairingQrPayload, ProbeError, ProbeReport, ScoutEvidenceItem, ScoutReport, TransportMode,
};
use registry::{
    DeviceRecipe, EphemeralSigningKey, RecipeActionKind, Registry, RegistryError, RomEntry,
    SignedRegistryBundle, UnlockPolicy,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};
use transport::{CommandOutput, CommandSpec, Transport, TransportError, TransportProgram};
use vault::{
    create_verified_backup, open_verified_for_flash, restore_and_verify_backup,
    resumable_download_and_verify, validate_archive_member_path, verify_stock_restore_on_disk,
    ArchiveEntryKind, BackupSource, DownloadChunk, DownloadFetcher, DownloadSpec, RestoreTarget,
    Sha256, VaultError, BACKUP_LIMITATION_NOTICE, DEFAULT_ALLOWED_DOWNLOAD_HOSTS,
};
use verdict::{assess, OracleAssessment, Verdict};

static SIM_TOKEN_COUNTER: AtomicU64 = AtomicU64::new(1);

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
                    program: spec.program.binary_name().to_string(),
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

        let arg_refs: Vec<&str> = spec.args.iter().map(String::as_str).collect();
        match (spec.program, arg_refs.as_slice()) {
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
                program: spec.program.binary_name().to_string(),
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
    let all_commands_read_only = !commands.is_empty() && commands.iter().all(|c| c.read_only);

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
            .all(|cmd| cmd.read_only && cmd.validate_scout_safe().is_ok());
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

fn next_ephemeral_sim_seed() -> [u8; 32] {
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
            }],
            actions: vec![
                RecipeActionKind::UnlockGuidance,
                RecipeActionKind::FlashPartition,
                RecipeActionKind::VerifyBoot,
            ],
            unlock_policy: UnlockPolicy::Allowed,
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
            }],
            actions: vec![RecipeActionKind::VerifyBoot],
            unlock_policy: UnlockPolicy::Blocked {
                reason:
                    "Carrier/vendor policy permanently disables bootloader unlocking on SIM-LOCKED."
                        .to_string(),
            },
        },
        DeviceRecipe {
            codename: "sim-norom".to_string(),
            models: vec!["RomPilot NoRom Phone".to_string()],
            skus: vec!["SIM-NOROM".to_string()],
            roms: Vec::new(),
            actions: vec![RecipeActionKind::UnlockGuidance],
            unlock_policy: UnlockPolicy::Allowed,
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
}
