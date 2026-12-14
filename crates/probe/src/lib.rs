#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use thiserror::Error;
use transport::{CommandSpec, Transport, TransportError};

const SENSITIVE_KEY_TOKENS: &[&str] = &["serial", "imei", "meid", "iccid", "account", "mac"];

/// Physical or logical transport mode used during a device probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TransportMode {
    WirelessAdb,
    UsbAdb,
    Fastboot,
    Unknown,
}

/// Normalized device identity and health snapshot gathered from read-only probes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceProfile {
    pub codename: String,
    pub model: String,
    pub sku: Option<String>,
    pub android_version: Option<String>,
    pub security_patch: Option<String>,
    pub bootloader_unlocked: Option<bool>,
    pub battery_percent: Option<u8>,
    pub ab_slots: Option<bool>,
    pub anti_rollback_index: Option<u64>,
    pub transport_mode: TransportMode,
    pub properties: BTreeMap<String, String>,
}

/// Complete output of a read-only device probe, including warnings and redaction status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeReport {
    pub profile: DeviceProfile,
    pub warnings: Vec<String>,
    pub redacted: bool,
}

/// Errors produced when probing a device fails or produces unparsable output.
#[derive(Debug, Error)]
pub enum ProbeError {
    #[error("transport failure: {0}")]
    Transport(#[from] TransportError),
    #[error("missing required device field: {0}")]
    MissingRequiredField(&'static str),
    #[error("unparsable probe output: {0}")]
    UnparsableOutput(String),
}

/// Replaces values of sensitive property keys with `"[REDACTED]"` in place.
///
/// Returns `true` if any key matched a sensitive identifier token.
pub fn redact_sensitive_fields(properties: &mut BTreeMap<String, String>) -> bool {
    let mut redacted = false;
    for (key, value) in properties.iter_mut() {
        let lower = key.to_ascii_lowercase();
        if SENSITIVE_KEY_TOKENS
            .iter()
            .any(|token| lower.contains(token))
        {
            *value = "[REDACTED]".to_string();
            redacted = true;
        }
    }
    redacted
}

/// Performs a strictly read-only device scan over the given [`Transport`].
pub fn scan_read_only(
    transport: &dyn Transport,
    mode: TransportMode,
) -> Result<ProbeReport, ProbeError> {
    let mut properties = BTreeMap::new();
    let mut warnings = Vec::new();

    let codename = query_prop(transport, "ro.product.device", &mut properties)?
        .ok_or(ProbeError::MissingRequiredField("codename"))?;
    let model = query_prop(transport, "ro.product.model", &mut properties)?
        .ok_or(ProbeError::MissingRequiredField("model"))?;

    let sku = query_prop(transport, "ro.boot.hardware.sku", &mut properties)?;
    let android_version = query_prop(transport, "ro.build.version.release", &mut properties)?;
    let security_patch = query_prop(
        transport,
        "ro.build.version.security_patch",
        &mut properties,
    )?;

    let bootloader_unlocked =
        match query_prop(transport, "ro.boot.flash.locked", &mut properties)?.as_deref() {
            Some("0") => Some(true),
            Some("1") => Some(false),
            Some(other) => {
                return Err(ProbeError::UnparsableOutput(format!(
                    "unexpected ro.boot.flash.locked value: {other}"
                )));
            }
            None => {
                warnings.push(
                    "ro.boot.flash.locked unavailable; bootloader lock state unknown".to_string(),
                );
                None
            }
        };

    let ab_prop = query_prop(transport, "ro.build.ab_update", &mut properties)?;
    let ab_slots = match ab_prop.as_deref() {
        Some("true") => Some(true),
        Some("false") => Some(false),
        Some(other) => {
            return Err(ProbeError::UnparsableOutput(format!(
                "unexpected ro.build.ab_update value: {other}"
            )));
        }
        None => None,
    };

    let _serial = query_prop(transport, "ro.serialno", &mut properties)?;

    let battery_output = transport.execute(&CommandSpec::adb_dumpsys_battery())?;
    let battery_percent = Some(parse_battery_level(&battery_output.stdout)?);

    warnings.push("Anti-rollback index requires fastboot verification".to_string());
    let redacted = redact_sensitive_fields(&mut properties);

    let profile = DeviceProfile {
        codename,
        model,
        sku,
        android_version,
        security_patch,
        bootloader_unlocked,
        battery_percent,
        ab_slots,
        anti_rollback_index: None,
        transport_mode: mode,
        properties,
    };

    Ok(ProbeReport {
        profile,
        warnings,
        redacted,
    })
}

fn query_prop(
    transport: &dyn Transport,
    key: &str,
    properties: &mut BTreeMap<String, String>,
) -> Result<Option<String>, ProbeError> {
    let spec = CommandSpec::adb_getprop(key)?;
    let output = transport.execute(&spec)?;
    let trimmed = output.stdout.trim();
    if trimmed.chars().any(|c| c == '\u{FFFD}' || c.is_control()) {
        return Err(ProbeError::UnparsableOutput(format!(
            "property {key} contains invalid control or replacement characters"
        )));
    }
    if trimmed.is_empty() {
        return Ok(None);
    }
    let value = trimmed.to_string();
    properties.insert(key.to_string(), value.clone());
    Ok(Some(value))
}

fn parse_battery_level(stdout: &str) -> Result<u8, ProbeError> {
    if stdout.contains('\u{FFFD}') {
        return Err(ProbeError::UnparsableOutput(
            "battery output contains invalid UTF-8 replacement characters".to_string(),
        ));
    }
    for line in stdout.lines() {
        let trimmed = line.trim();
        if let Some(raw_level) = trimmed.strip_prefix("level:") {
            let level = raw_level.trim().parse::<u8>().map_err(|err| {
                ProbeError::UnparsableOutput(format!("invalid battery level: {err}"))
            })?;
            if level > 100 {
                return Err(ProbeError::UnparsableOutput(format!(
                    "battery level out of range: {level}"
                )));
            }
            return Ok(level);
        }
    }
    Err(ProbeError::UnparsableOutput(
        "battery level not found in dumpsys battery output".to_string(),
    ))
}

#[cfg(test)]
mod tests {
    use super::{ProbeError, TransportMode};
    use std::collections::BTreeMap;
    use transport::{CommandOutput, CommandSpec, Transport, TransportError, TransportProgram};

    struct StubTransport {
        responses: BTreeMap<String, String>,
        battery: String,
    }

    impl StubTransport {
        fn healthy_fixture() -> Self {
            let mut responses = BTreeMap::new();
            responses.insert("ro.product.device".to_string(), "sim-fixture\n".to_string());
            responses.insert(
                "ro.product.model".to_string(),
                "Sim Fixture 1\n".to_string(),
            );
            responses.insert("ro.boot.hardware.sku".to_string(), "SIM-SKU\n".to_string());
            responses.insert("ro.build.version.release".to_string(), "16\n".to_string());
            responses.insert(
                "ro.build.version.security_patch".to_string(),
                "2026-10-05\n".to_string(),
            );
            responses.insert("ro.boot.flash.locked".to_string(), "1\n".to_string());
            responses.insert("ro.build.ab_update".to_string(), "true\n".to_string());
            responses.insert("ro.serialno".to_string(), "FAKESERIAL999\n".to_string());
            Self {
                responses,
                battery: "Current Battery Service state:\n  level: 85\n".to_string(),
            }
        }
    }

    impl Transport for StubTransport {
        fn execute(&self, spec: &CommandSpec) -> Result<CommandOutput, TransportError> {
            assert!(spec.read_only);
            match (spec.program, spec.args.as_slice()) {
                (TransportProgram::Adb, [shell, getprop, key])
                    if shell == "shell" && getprop == "getprop" =>
                {
                    let stdout = self.responses.get(key).cloned().unwrap_or_default();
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
                        stdout: self.battery.clone(),
                        stderr: String::new(),
                    })
                }
                _ => Err(TransportError::NonZeroExit {
                    program: spec.program.binary_name().to_string(),
                    code: 1,
                    stderr: "unexpected command".to_string(),
                }),
            }
        }
    }

    #[test]
    fn redact_sensitive_fields_replaces_case_insensitive_keys() {
        let mut props = BTreeMap::new();
        props.insert("ro.serialno".to_string(), "ABC123".to_string());
        props.insert("persist.radio.IMEI".to_string(), "111222".to_string());
        props.insert("ro.boot.meid".to_string(), "333444".to_string());
        props.insert("ril.iccid".to_string(), "555666".to_string());
        props.insert("persist.sys.AccountName".to_string(), "user".to_string());
        props.insert("ro.boot.wifimacaddr".to_string(), "00:11:22".to_string());
        props.insert("ro.product.model".to_string(), "Sim Phone".to_string());

        let changed = super::redact_sensitive_fields(&mut props);
        assert!(changed);
        for key in [
            "ro.serialno",
            "persist.radio.IMEI",
            "ro.boot.meid",
            "ril.iccid",
            "persist.sys.AccountName",
            "ro.boot.wifimacaddr",
        ] {
            assert_eq!(props.get(key).map(String::as_str), Some("[REDACTED]"));
        }
        assert_eq!(
            props.get("ro.product.model").map(String::as_str),
            Some("Sim Phone")
        );

        let mut clean = BTreeMap::new();
        clean.insert("ro.product.device".to_string(), "sim-fixture".to_string());
        assert!(!super::redact_sensitive_fields(&mut clean));
    }

    #[test]
    fn scan_read_only_fails_closed_when_required_fields_are_missing() {
        let mut missing_codename = StubTransport::healthy_fixture();
        missing_codename.responses.remove("ro.product.device");
        assert!(matches!(
            super::scan_read_only(&missing_codename, TransportMode::WirelessAdb),
            Err(ProbeError::MissingRequiredField("codename"))
        ));

        let mut missing_model = StubTransport::healthy_fixture();
        missing_model.responses.remove("ro.product.model");
        assert!(matches!(
            super::scan_read_only(&missing_model, TransportMode::WirelessAdb),
            Err(ProbeError::MissingRequiredField("model"))
        ));
    }

    #[test]
    fn scan_read_only_parses_profile_and_redacts_serial() {
        let transport = StubTransport::healthy_fixture();
        let report = super::scan_read_only(&transport, TransportMode::WirelessAdb)
            .expect("healthy stub probe should succeed");
        assert!(report.redacted);
        assert_eq!(report.profile.codename, "sim-fixture");
        assert_eq!(report.profile.model, "Sim Fixture 1");
        assert_eq!(report.profile.sku.as_deref(), Some("SIM-SKU"));
        assert_eq!(report.profile.bootloader_unlocked, Some(false));
        assert_eq!(report.profile.battery_percent, Some(85));
        assert_eq!(report.profile.ab_slots, Some(true));
        assert_eq!(
            report
                .profile
                .properties
                .get("ro.serialno")
                .map(String::as_str),
            Some("[REDACTED]")
        );
    }

    #[test]
    fn scan_read_only_rejects_unparsable_battery_or_lock_state() {
        let mut bad_battery = StubTransport::healthy_fixture();
        bad_battery.battery = "garbled".to_string();
        assert!(matches!(
            super::scan_read_only(&bad_battery, TransportMode::UsbAdb),
            Err(ProbeError::UnparsableOutput(_))
        ));

        let mut bad_lock = StubTransport::healthy_fixture();
        bad_lock
            .responses
            .insert("ro.boot.flash.locked".to_string(), "unknown".to_string());
        assert!(matches!(
            super::scan_read_only(&bad_lock, TransportMode::UsbAdb),
            Err(ProbeError::UnparsableOutput(_))
        ));
    }
}
