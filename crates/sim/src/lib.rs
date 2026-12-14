#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

use probe::{ProbeError, ProbeReport, TransportMode};
use registry::Registry;
use serde::{Deserialize, Serialize};
use std::sync::Mutex;
use transport::{CommandOutput, CommandSpec, Transport, TransportError, TransportProgram};
use verdict::Verdict;

/// Faults injected by [`SimTransport`] to verify fail-closed error handling.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum FaultMode {
    None,
    Disconnect,
    Timeout,
    GarbledOutput,
    UnsupportedCommand,
}

/// Synthetic device fixture used to test probes and verdicts without hardware.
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
        }
    }
}

/// In-memory [`Transport`] backed by a [`SimulatedPhone`] that records all commands.
pub struct SimTransport {
    phone: SimulatedPhone,
    recorded_commands: Mutex<Vec<CommandSpec>>,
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
        }
    }

    /// Returns a snapshot of every [`CommandSpec`] executed through this transport.
    pub fn recorded_commands(&self) -> Vec<CommandSpec> {
        match self.recorded_commands.lock() {
            Ok(guard) => guard.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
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

        if !spec.read_only {
            return Err(TransportError::NonZeroExit {
                program: spec.program.binary_name().to_string(),
                code: 1,
                stderr: "write commands are rejected by simulator read-only guard".to_string(),
            });
        }

        match (spec.program, spec.args.as_slice()) {
            (TransportProgram::Adb, [shell, getprop, key])
                if shell == "shell" && getprop == "getprop" =>
            {
                let stdout = match key.as_str() {
                    "ro.product.device" => format!("{}\n", self.phone.codename),
                    "ro.product.model" => format!("{}\n", self.phone.model),
                    "ro.boot.hardware.sku" => self
                        .phone
                        .sku
                        .as_deref()
                        .map(|sku| format!("{sku}\n"))
                        .unwrap_or_default(),
                    "ro.build.version.release" => format!("{}\n", self.phone.android_version),
                    "ro.build.version.security_patch" => {
                        format!("{}\n", self.phone.security_patch)
                    }
                    "ro.boot.flash.locked" => "1\n".to_string(),
                    "ro.build.ab_update" => "true\n".to_string(),
                    "ro.serialno" => format!("{}\n", self.phone.fake_serial),
                    _ => String::new(),
                };
                Ok(CommandOutput {
                    status_code: 0,
                    stdout,
                    stderr: String::new(),
                })
            }
            (TransportProgram::Adb, [shell, dumpsys, battery])
                if shell == "shell" && dumpsys == "dumpsys" && battery == "battery" =>
            {
                Ok(CommandOutput {
                    status_code: 0,
                    stdout: format!(
                        "Current Battery Service state:\n  AC powered: false\n  \
                         USB powered: false\n  Wireless powered: true\n  status: 3\n  \
                         level: {}\n  scale: 100\n",
                        self.phone.battery_percent
                    ),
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

/// Result of running a read-only simulated scan and fail-closed verdict evaluation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimScanOutcome {
    pub report: ProbeReport,
    pub verdict: Verdict,
    pub recorded_commands_count: usize,
    pub all_commands_read_only: bool,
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

#[cfg(test)]
mod tests {
    use super::{FaultMode, SimulatedPhone};
    use probe::ProbeError;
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
}
