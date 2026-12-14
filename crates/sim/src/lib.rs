#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

use probe::{
    discover_devices, pair_and_connect_with_code, pair_from_qr_mdns, PairingOutcome,
    PairingQrPayload, ProbeError, ProbeReport, ScoutEvidenceItem, ScoutReport, TransportMode,
};
use registry::Registry;
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};
use transport::{CommandOutput, CommandSpec, Transport, TransportError, TransportProgram};
use verdict::Verdict;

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
}
