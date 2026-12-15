#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

pub mod beta_ledger;
pub mod diagnostics;
pub mod pairing;
pub mod qr;
pub mod report;

pub use beta_ledger::{
    build_incident_triage_report, evaluate_ga_readiness, BetaInstallLedger, BetaOutcomeInput,
    BetaOutcomeKind, BetaSuccessRateReport, FamilyBetaStats, GaReadinessInput, GaReadinessReport,
    IncidentSeverity, IncidentTriageReport, IncidentTriageRequest, BETA_LEDGER_SCHEMA_VERSION,
    BETA_PRIVACY_NOTICE, GA_READINESS_SCHEMA_VERSION, INCIDENT_REPORT_SCHEMA_VERSION,
    MIN_GA_HARDWARE_BETA_UNITS,
};
pub use diagnostics::{
    build_opt_in_diagnostics_bundle, scrub_diagnostic_text, DiagnosticJournalEntry,
    DiagnosticsBundle, DiagnosticsConsent, DiagnosticsRequest, DiagnosticsSecurityPosture,
    DIAGNOSTICS_PRIVACY_NOTICE, DIAGNOSTICS_SCHEMA_VERSION,
};
pub use pairing::{
    discover_devices, discover_devices_dedup, discover_mdns_services, pair_and_connect_with_code,
    pair_from_qr_mdns, parse_adb_devices, parse_mdns_services, redact_target,
    DeviceConnectionState, DiscoveredDevice, DiscoveryDedupOutcome, MdnsService, MdnsServiceType,
    PairingOutcome, PairingQrPayload,
};
pub use qr::render_qr_svg;
pub use report::{ScoutEvidenceItem, ScoutReport};

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use thiserror::Error;
use transport::{CommandSpec, Transport, TransportError};

const SENSITIVE_KEY_TOKENS: &[&str] = &["serial", "imei", "meid", "iccid", "account", "mac"];

const EXTRA_READ_ONLY_PROPS: &[&str] = &[
    "ro.product.manufacturer",
    "ro.product.brand",
    "ro.product.cpu.abi",
    "ro.boot.verifiedbootstate",
    "ro.boot.dynamic_partitions",
    "ro.treble.enabled",
    "ro.oem_unlock_supported",
    "sys.oem_unlock_allowed",
    "ro.build.fingerprint",
    "ro.boot.serialno",
    "ro.carrier",
    "ro.boot.carrier",
    "ro.boot.project_name",
    "ro.boot.cid",
    "ro.boot.hwc",
];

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

/// Bootloader execution mode reported by `fastboot devices`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum FastbootMode {
    Bootloader,
    Fastbootd,
}

/// Discovered USB device attached in bootloader or fastbootd mode (serial redacted in `display_target`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FastbootDevice {
    pub target: String,
    pub display_target: String,
    pub mode: FastbootMode,
}

/// Read-only device snapshot gathered from `fastboot getvar` over USB (S2, S6, S7).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FastbootProbeReport {
    pub codename: String,
    pub unlocked: bool,
    pub current_slot: Option<String>,
    pub anti_rollback_index: Option<u64>,
    pub is_userspace: bool,
    pub max_download_size: Option<String>,
    pub sku: Option<String>,
    pub vars: BTreeMap<String, String>,
    pub redacted: bool,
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
    #[error("explicit opt-in consent is required before generating diagnostics")]
    DiagnosticsOptInRequired,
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
    scan_read_only_for(transport, None, mode)
}

/// Performs a strictly read-only device scan targeting an optional ADB device serial/endpoint.
pub fn scan_read_only_for(
    transport: &dyn Transport,
    target: Option<&str>,
    mode: TransportMode,
) -> Result<ProbeReport, ProbeError> {
    scan_read_only_for_inner(transport, target, mode)
}

fn scan_read_only_for_inner(
    transport: &dyn Transport,
    target: Option<&str>,
    mode: TransportMode,
) -> Result<ProbeReport, ProbeError> {
    let mut properties = BTreeMap::new();
    let mut warnings = Vec::new();

    let codename = query_prop_for(transport, target, "ro.product.device", &mut properties)
        .map_err(|err| scrub_and_map_scan_error(err, target, &properties))?
        .ok_or(ProbeError::MissingRequiredField("codename"))?;
    let model = query_prop_for(transport, target, "ro.product.model", &mut properties)
        .map_err(|err| scrub_and_map_scan_error(err, target, &properties))?
        .ok_or(ProbeError::MissingRequiredField("model"))?;

    let sku = query_prop_for(transport, target, "ro.boot.hardware.sku", &mut properties)
        .map_err(|err| scrub_and_map_scan_error(err, target, &properties))?;
    let android_version = query_prop_for(
        transport,
        target,
        "ro.build.version.release",
        &mut properties,
    )
    .map_err(|err| scrub_and_map_scan_error(err, target, &properties))?;
    let security_patch = query_prop_for(
        transport,
        target,
        "ro.build.version.security_patch",
        &mut properties,
    )
    .map_err(|err| scrub_and_map_scan_error(err, target, &properties))?;

    let flash_locked = query_prop_for(transport, target, "ro.boot.flash.locked", &mut properties)
        .map_err(|err| scrub_and_map_scan_error(err, target, &properties))?;
    let bootloader_unlocked = match flash_locked.as_deref() {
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

    let ab_prop = query_prop_for(transport, target, "ro.build.ab_update", &mut properties)
        .map_err(|err| scrub_and_map_scan_error(err, target, &properties))?;
    let ab_slots = match ab_prop.as_deref() {
        Some("true") => Some(true),
        Some("false") => Some(false),
        Some(other) => {
            return Err(ProbeError::UnparsableOutput(format!(
                "unexpected ro.build.ab_update value: {other}"
            )));
        }
        None => {
            warnings
                .push("ro.build.ab_update unavailable; A/B partition layout unknown".to_string());
            None
        }
    };

    let _serial = query_prop_for(transport, target, "ro.serialno", &mut properties)
        .map_err(|err| scrub_and_map_scan_error(err, target, &properties))?;

    for &extra_key in EXTRA_READ_ONLY_PROPS {
        let _ = query_prop_for(transport, target, extra_key, &mut properties)
            .map_err(|err| scrub_and_map_scan_error(err, target, &properties))?;
    }

    let battery_spec = CommandSpec::adb_dumpsys_battery_for(target)?;
    let battery_output = transport
        .execute(&battery_spec)
        .map_err(|err| scrub_and_map_scan_error(ProbeError::Transport(err), target, &properties))?;
    let battery_percent = Some(parse_battery_level(&battery_output.stdout)?);

    warnings.push("Anti-rollback index requires fastboot verification".to_string());

    let mut raw_secrets = collect_raw_secrets(&properties);
    if let Some(raw_target) = target {
        if !pairing::is_host_port(raw_target)
            && !raw_target.is_empty()
            && !raw_secrets.iter().any(|s| s == raw_target)
        {
            raw_secrets.push(raw_target.to_string());
        }
    }
    let mut redacted = redact_sensitive_fields(&mut properties);
    if !raw_secrets.is_empty() {
        for value in properties.values_mut() {
            if scrub_secrets_in_text(value, &raw_secrets) {
                redacted = true;
            }
        }
        for warning in &mut warnings {
            if scrub_secrets_in_text(warning, &raw_secrets) {
                redacted = true;
            }
        }
    }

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

/// Parses output of `fastboot devices [-l]` into [`FastbootDevice`] entries with redacted display targets.
pub fn parse_fastboot_devices(stdout: &str) -> Result<Vec<FastbootDevice>, ProbeError> {
    if stdout.contains('\u{FFFD}') {
        return Err(ProbeError::UnparsableOutput(
            "fastboot devices output contains invalid UTF-8 replacement characters".to_string(),
        ));
    }

    let mut devices = Vec::new();
    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut tokens = trimmed.split_whitespace();
        let target = tokens.next().ok_or_else(|| {
            ProbeError::UnparsableOutput(format!("missing fastboot target in line: {trimmed}"))
        })?;
        let mode_raw = tokens.next().ok_or_else(|| {
            ProbeError::UnparsableOutput(format!("missing fastboot mode in line: {trimmed}"))
        })?;

        let mode = match mode_raw {
            "fastboot" => FastbootMode::Bootloader,
            "fastbootd" => FastbootMode::Fastbootd,
            other => {
                return Err(ProbeError::UnparsableOutput(format!(
                    "unexpected fastboot device mode '{other}'"
                )));
            }
        };

        devices.push(FastbootDevice {
            target: target.to_string(),
            display_target: redact_target(target),
            mode,
        });
    }

    Ok(devices)
}

/// Lists attached USB devices in bootloader/fastbootd mode using `fastboot devices -l`.
pub fn discover_fastboot_devices(
    transport: &dyn Transport,
) -> Result<Vec<FastbootDevice>, ProbeError> {
    let output = transport.execute(&CommandSpec::fastboot_devices())?;
    parse_fastboot_devices(&output.stdout)
}

/// Executes read-only `fastboot getvar` queries to verify identity, unlock state, slot, and anti-rollback (S1, S2, S6).
pub fn probe_fastboot_read_only(
    transport: &dyn Transport,
    target: Option<&str>,
) -> Result<FastbootProbeReport, ProbeError> {
    let mut vars = BTreeMap::new();

    let codename = query_fastboot_var(transport, target, "product", &mut vars)?
        .ok_or(ProbeError::MissingRequiredField("fastboot product"))?;

    let unlocked_raw = query_fastboot_var(transport, target, "unlocked", &mut vars)?
        .ok_or(ProbeError::MissingRequiredField("fastboot unlocked"))?;
    let unlocked = match unlocked_raw.to_ascii_lowercase().as_str() {
        "yes" | "true" | "1" => true,
        "no" | "false" | "0" => false,
        other => {
            return Err(ProbeError::UnparsableOutput(format!(
                "unexpected fastboot unlocked value: {other}"
            )));
        }
    };

    let current_slot = query_fastboot_var(transport, target, "current-slot", &mut vars)?
        .map(|s| s.trim_start_matches('_').to_string());

    let anti_rollback_index = match query_fastboot_var(transport, target, "anti", &mut vars)?.or(
        query_fastboot_var(transport, target, "rollback-index", &mut vars)?,
    ) {
        Some(raw) => {
            let parsed = raw.parse::<u64>().map_err(|err| {
                ProbeError::UnparsableOutput(format!(
                    "invalid fastboot anti-rollback '{raw}': {err}"
                ))
            })?;
            Some(parsed)
        }
        None => None,
    };

    let is_userspace = match query_fastboot_var(transport, target, "is-userspace", &mut vars)? {
        Some(raw) => match raw.to_ascii_lowercase().as_str() {
            "yes" | "true" | "1" => true,
            "no" | "false" | "0" => false,
            other => {
                return Err(ProbeError::UnparsableOutput(format!(
                    "unexpected fastboot is-userspace value: {other}"
                )));
            }
        },
        None => false,
    };

    let max_download_size = query_fastboot_var(transport, target, "max-download-size", &mut vars)?;
    let sku = query_fastboot_var(transport, target, "hw-revision", &mut vars)?;
    for &extra_var in &[
        "cid",
        "ro.carrier",
        "carrier",
        "project_name",
        "unlock_ability",
        "hwc",
        "region",
        "variant",
    ] {
        let _ = query_fastboot_var(transport, target, extra_var, &mut vars)?;
    }
    let _serial = query_fastboot_var(transport, target, "serialno", &mut vars)?;

    let raw_secrets = collect_raw_secrets(&vars);
    let mut redacted = redact_sensitive_fields(&mut vars);
    if !raw_secrets.is_empty() {
        for value in vars.values_mut() {
            if scrub_secrets_in_text(value, &raw_secrets) {
                redacted = true;
            }
        }
    }

    Ok(FastbootProbeReport {
        codename,
        unlocked,
        current_slot,
        anti_rollback_index,
        is_userspace,
        max_download_size,
        sku,
        vars,
        redacted,
    })
}

/// Queries Motorola `get_unlock_data` and parses `(bootloader) ` lines into trimmed hex chunks.
pub fn extract_motorola_unlock_data(
    transport: &dyn Transport,
    target: Option<&str>,
) -> Result<String, ProbeError> {
    let spec = CommandSpec::fastboot_oem_get_unlock_data(target)?;
    let output = transport.execute(&spec)?;
    let combined = format!("{}\n{}", output.stdout, output.stderr);
    if combined.contains('\u{FFFD}')
        || combined
            .chars()
            .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
    {
        return Err(ProbeError::UnparsableOutput(
            "Motorola unlock data output contains invalid UTF-8 or control characters".to_string(),
        ));
    }

    let mut chunks = Vec::new();
    for (line_idx, line) in combined.lines().enumerate() {
        let trimmed = line.trim();
        let Some(after) = trimmed.strip_prefix("(bootloader)") else {
            continue;
        };
        let chunk = after.trim();
        if chunk.is_empty()
            || chunk.eq_ignore_ascii_case("unlock data:")
            || chunk.eq_ignore_ascii_case("okay")
            || chunk.starts_with("Finished.")
        {
            continue;
        }
        if !chunk.bytes().all(|b| b.is_ascii_hexdigit() || b == b'#')
            || !chunk.bytes().any(|b| b.is_ascii_hexdigit())
        {
            return Err(ProbeError::UnparsableOutput(format!(
                "invalid Motorola unlock data chunk at line {}",
                line_idx + 1
            )));
        }
        chunks.push(chunk);
    }

    if chunks.is_empty() {
        return Err(ProbeError::UnparsableOutput(
            "Motorola unlock data output contained no hex chunks".to_string(),
        ));
    }

    Ok(chunks.concat())
}

fn query_fastboot_var(
    transport: &dyn Transport,
    target: Option<&str>,
    var: &str,
    vars: &mut BTreeMap<String, String>,
) -> Result<Option<String>, ProbeError> {
    let spec = CommandSpec::fastboot_getvar_for(target, var)?;
    let output = match transport.execute(&spec) {
        Ok(out) => out,
        Err(TransportError::NonZeroExit { stderr, .. })
            if stderr.to_ascii_lowercase().contains("variable not found")
                || stderr.to_ascii_lowercase().contains("unknown variable") =>
        {
            return Ok(None);
        }
        Err(err) => return Err(ProbeError::Transport(err)),
    };

    let combined = format!("{}\n{}", output.stdout, output.stderr);
    if combined.contains('\u{FFFD}') {
        return Err(ProbeError::UnparsableOutput(format!(
            "fastboot getvar {var} contains invalid UTF-8 replacement characters"
        )));
    }

    for line in combined.lines() {
        let trimmed = line.trim();
        let stripped = trimmed
            .strip_prefix("(bootloader)")
            .map(str::trim)
            .unwrap_or(trimmed);
        if let Some((key_part, val_part)) = stripped.split_once(':') {
            if key_part.trim() == var {
                let value = val_part.trim();
                if value.is_empty() {
                    return Ok(None);
                }
                if value.chars().any(char::is_control) {
                    return Err(ProbeError::UnparsableOutput(format!(
                        "fastboot getvar {var} contains control characters"
                    )));
                }
                let owned = value.to_string();
                vars.insert(var.to_string(), owned.clone());
                return Ok(Some(owned));
            }
        }
    }

    Ok(None)
}

fn scrub_and_map_scan_error(
    err: ProbeError,
    target: Option<&str>,
    properties: &BTreeMap<String, String>,
) -> ProbeError {
    match err {
        ProbeError::Transport(TransportError::NonZeroExit {
            program,
            code,
            mut stderr,
        }) => {
            let lower = stderr.to_ascii_lowercase();
            if lower.contains("not found")
                || lower.contains("offline")
                || lower.contains("closed")
                || lower.contains("disconnected")
                || lower.contains("no devices")
            {
                return ProbeError::Transport(TransportError::Disconnected);
            }
            let mut secrets = collect_raw_secrets(properties);
            if let Some(raw_target) = target {
                if !pairing::is_host_port(raw_target) && !raw_target.is_empty() {
                    secrets.push(raw_target.to_string());
                }
            }
            scrub_secrets_in_text(&mut stderr, &secrets);
            ProbeError::Transport(TransportError::NonZeroExit {
                program,
                code,
                stderr,
            })
        }
        other => other,
    }
}

pub(crate) fn scrub_secrets_in_text(text: &mut String, secrets: &[String]) -> bool {
    let mut changed = false;
    for secret in secrets {
        if !secret.is_empty() && text.contains(secret.as_str()) {
            *text = text.replace(secret.as_str(), "[REDACTED]");
            changed = true;
        }
    }
    changed
}

fn collect_raw_secrets(properties: &BTreeMap<String, String>) -> Vec<String> {
    let mut secrets = Vec::new();
    for (key, value) in properties {
        let lower = key.to_ascii_lowercase();
        if SENSITIVE_KEY_TOKENS
            .iter()
            .any(|token| lower.contains(token))
            && !value.is_empty()
            && value != "[REDACTED]"
        {
            secrets.push(value.clone());
        }
    }
    secrets
}

fn query_prop_for(
    transport: &dyn Transport,
    target: Option<&str>,
    key: &str,
    properties: &mut BTreeMap<String, String>,
) -> Result<Option<String>, ProbeError> {
    let spec = CommandSpec::adb_getprop_for(target, key)?;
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
            responses.insert(
                "ro.build.fingerprint".to_string(),
                "sim/FAKESERIAL999/release-keys\n".to_string(),
            );
            Self {
                responses,
                battery: "Current Battery Service state:\n  level: 85\n".to_string(),
            }
        }
    }

    impl Transport for StubTransport {
        fn execute(&self, spec: &CommandSpec) -> Result<CommandOutput, TransportError> {
            assert!(spec.is_read_only());
            let args: Vec<&str> = spec.args().iter().map(String::as_str).collect();
            match (spec.program(), args.as_slice()) {
                (TransportProgram::Adb, ["shell", "getprop", key])
                | (TransportProgram::Adb, ["-s", _, "shell", "getprop", key]) => {
                    let stdout = self.responses.get(*key).cloned().unwrap_or_default();
                    Ok(CommandOutput {
                        status_code: 0,
                        stdout,
                        stderr: String::new(),
                    })
                }
                (TransportProgram::Adb, ["shell", "dumpsys", "battery"])
                | (TransportProgram::Adb, ["-s", _, "shell", "dumpsys", "battery"]) => {
                    Ok(CommandOutput {
                        status_code: 0,
                        stdout: self.battery.clone(),
                        stderr: String::new(),
                    })
                }
                (TransportProgram::Fastboot, ["devices"])
                | (TransportProgram::Fastboot, ["devices", "-l"]) => Ok(CommandOutput {
                    status_code: 0,
                    stdout: "USBSERIAL42\tfastboot\n".to_string(),
                    stderr: String::new(),
                }),
                (TransportProgram::Fastboot, ["getvar", var])
                | (TransportProgram::Fastboot, ["-s", _, "getvar", var]) => {
                    if let Some(val) = self.responses.get(&format!("fb:{var}")) {
                        Ok(CommandOutput {
                            status_code: 0,
                            stdout: String::new(),
                            stderr: format!(
                                "(bootloader) {var}: {val}\nFinished. Total time: 0.001s\n"
                            ),
                        })
                    } else {
                        Err(TransportError::NonZeroExit {
                            program: "fastboot".to_string(),
                            code: 1,
                            stderr: format!("getvar:{var} FAILED (remote: 'unknown variable')"),
                        })
                    }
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
    fn scan_read_only_parses_profile_and_scrubs_raw_serial_across_props() {
        let transport = StubTransport::healthy_fixture();
        let report = super::scan_read_only_for(
            &transport,
            Some("192.168.1.42:41234"),
            TransportMode::WirelessAdb,
        )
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
        assert_eq!(
            report
                .profile
                .properties
                .get("ro.build.fingerprint")
                .map(String::as_str),
            Some("sim/[REDACTED]/release-keys")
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

    #[test]
    fn fastboot_devices_and_read_only_probe_parse_and_redact_serials() {
        let mut transport = StubTransport::healthy_fixture();
        transport
            .responses
            .insert("fb:product".to_string(), "bluejay".to_string());
        transport
            .responses
            .insert("fb:unlocked".to_string(), "yes".to_string());
        transport
            .responses
            .insert("fb:current-slot".to_string(), "a".to_string());
        transport
            .responses
            .insert("fb:anti".to_string(), "2".to_string());
        transport
            .responses
            .insert("fb:is-userspace".to_string(), "no".to_string());
        transport
            .responses
            .insert("fb:serialno".to_string(), "USBSERIAL42".to_string());

        let devices = super::discover_fastboot_devices(&transport)
            .expect("fastboot devices parser should succeed");
        assert_eq!(devices.len(), 1);
        assert_eq!(devices[0].display_target, "[REDACTED]");
        assert_eq!(devices[0].mode, super::FastbootMode::Bootloader);

        let fb_report = super::probe_fastboot_read_only(&transport, Some("USBSERIAL42"))
            .expect("fastboot read-only probe should succeed");
        assert_eq!(fb_report.codename, "bluejay");
        assert!(fb_report.unlocked);
        assert_eq!(fb_report.current_slot.as_deref(), Some("a"));
        assert_eq!(fb_report.anti_rollback_index, Some(2));
        assert!(!fb_report.is_userspace);
        assert!(fb_report.redacted);
        assert_eq!(
            fb_report.vars.get("serialno").map(String::as_str),
            Some("[REDACTED]")
        );

        let mut missing_unlock = StubTransport::healthy_fixture();
        missing_unlock
            .responses
            .insert("fb:product".to_string(), "bluejay".to_string());
        assert!(matches!(
            super::probe_fastboot_read_only(&missing_unlock, None),
            Err(ProbeError::MissingRequiredField("fastboot unlocked"))
        ));
    }

    struct MotoUnlockStub {
        payload: String,
    }

    impl Transport for MotoUnlockStub {
        fn execute(&self, spec: &CommandSpec) -> Result<CommandOutput, TransportError> {
            assert_eq!(
                spec.action_kind(),
                transport::TransportAction::FastbootOemGetUnlockData
            );
            Ok(CommandOutput {
                status_code: 0,
                stdout: String::new(),
                stderr: self.payload.clone(),
            })
        }
    }

    #[test]
    fn extract_motorola_unlock_data_parses_hex_chunks_and_fails_closed() {
        let valid = MotoUnlockStub {
            payload: concat!(
                "(bootloader) Unlock data:\n",
                "(bootloader) 3A55000011112222#\n",
                "(bootloader) 3333444455556666#\n",
                "(bootloader) 777788889999AABB\n",
                "OKAY\n",
            )
            .to_string(),
        };
        let parsed = super::extract_motorola_unlock_data(&valid, Some("MOTOUSB01"))
            .expect("valid Motorola unlock data should parse");
        assert_eq!(parsed, "3A55000011112222#3333444455556666#777788889999AABB");

        for bad in [
            "",
            "(bootloader) Unlock data:\nOKAY\n",
            "(bootloader) invalid-non-hex!\n",
            "(bootloader) 3A55\u{FFFD}\n",
            "(bootloader) 3A55\x07\n",
        ] {
            let stub = MotoUnlockStub {
                payload: bad.to_string(),
            };
            assert!(
                matches!(
                    super::extract_motorola_unlock_data(&stub, None),
                    Err(ProbeError::UnparsableOutput(_))
                ),
                "malformed Motorola unlock output must fail closed: {bad:?}"
            );
        }
    }

    struct MidScanDisconnectTransport {
        serial: &'static str,
    }

    impl Transport for MidScanDisconnectTransport {
        fn execute(&self, spec: &CommandSpec) -> Result<CommandOutput, TransportError> {
            let args = spec.args();
            if args.last().map(String::as_str) == Some("ro.product.device") {
                return Ok(CommandOutput {
                    status_code: 0,
                    stdout: "flame\n".to_string(),
                    stderr: String::new(),
                });
            }
            if args.last().map(String::as_str) == Some("ro.product.model") {
                return Ok(CommandOutput {
                    status_code: 0,
                    stdout: "Pixel 4\n".to_string(),
                    stderr: String::new(),
                });
            }
            Err(TransportError::NonZeroExit {
                program: "adb".to_string(),
                code: 1,
                stderr: format!("adb: device '{}' not found", self.serial),
            })
        }
    }

    #[test]
    fn scan_read_only_for_fails_closed_without_partial_report_on_mid_scan_disconnect() {
        let transport = MidScanDisconnectTransport {
            serial: "USBSECRET_DISCONNECT",
        };
        let err = super::scan_read_only_for(
            &transport,
            Some("USBSECRET_DISCONNECT"),
            TransportMode::UsbAdb,
        )
        .expect_err("mid-scan USB disconnect must return Err rather than partial ProbeReport");
        assert!(matches!(
            err,
            ProbeError::Transport(TransportError::Disconnected)
        ));
        assert!(
            !err.to_string().contains("USBSECRET_DISCONNECT"),
            "disconnect error must never expose hardware serial"
        );
    }

    #[test]
    fn real_hardware_fixture_samsung_gta7lite_debian_adb_parses_cleanly() {
        // Anonymized property/output capture from a physical Samsung Galaxy Tab A7 Lite LTE
        // (SM-T225 / gta7lite, Android 14) probed on Linux Debian adb 34.0.5.
        struct Gta7LiteFixtureTransport {
            serial: &'static str,
        }

        impl Transport for Gta7LiteFixtureTransport {
            fn execute(&self, spec: &CommandSpec) -> Result<CommandOutput, TransportError> {
                spec.validate_scout_safe()?;
                let refs: Vec<&str> = spec.args().iter().map(String::as_str).collect();
                let out = match (spec.program(), refs.as_slice()) {
                    (TransportProgram::Adb, ["devices", "-l"]) => format!(
                        "List of devices attached\n{}\tdevice usb:3-2 product:gta7litexx model:SM_T225 device:gta7lite transport_id:2\n",
                        self.serial
                    ),
                    (TransportProgram::Adb, ["mdns", "services"]) => {
                        "List of discovered mdns services\n".to_string()
                    }
                    (TransportProgram::Adb, ["-s", target, "shell", "getprop", key]) => {
                        assert_eq!(*target, self.serial);
                        match *key {
                            "ro.product.device" => "gta7lite\n",
                            "ro.product.model" => "SM-T225\n",
                            "ro.boot.hardware.sku" => "",
                            "ro.build.version.release" => "14\n",
                            "ro.build.version.security_patch" => "2025-05-01\n",
                            "ro.boot.flash.locked" => "0\n",
                            "ro.build.ab_update" => "",
                            "ro.serialno" | "ro.boot.serialno" => self.serial,
                            "ro.product.manufacturer" | "ro.product.brand" => "samsung\n",
                            "ro.product.cpu.abi" => "arm64-v8a\n",
                            "ro.boot.verifiedbootstate" => "orange\n",
                            "ro.boot.dynamic_partitions" | "ro.treble.enabled" => "true\n",
                            "sys.oem_unlock_allowed" => "1\n",
                            "ro.build.fingerprint" => {
                                "samsung/gta7litexx/gta7lite:14/UP1A.231005.007/T225XXSBEYE4:user/release-keys\n"
                            }
                            "ro.carrier" => "unknown\n",
                            _ => "",
                        }
                        .to_string()
                    }
                    (TransportProgram::Adb, ["-s", target, "shell", "dumpsys", "battery"]) => {
                        assert_eq!(*target, self.serial);
                        concat!(
                            "Current Battery Service state:\n",
                            "  AC powered: false\n",
                            "  USB powered: true\n",
                            "  Wireless powered: false\n",
                            "  Dock powered: false\n",
                            "  level: 95\n",
                            "  scale: 100\n",
                            "  voltage: 4108\n",
                        )
                        .to_string()
                    }
                    _ => return Err(TransportError::Disconnected),
                };
                Ok(CommandOutput {
                    status_code: 0,
                    stdout: out,
                    stderr: String::new(),
                })
            }
        }

        let transport = Gta7LiteFixtureTransport {
            serial: "FIXTURE_GTA7_SERIAL",
        };
        let devices = super::discover_devices(&transport).expect("devices parse");
        assert_eq!(devices.len(), 1);
        assert_eq!(devices[0].display_target, "[REDACTED]");
        assert_eq!(devices[0].transport_mode, TransportMode::UsbAdb);

        let mdns = super::discover_mdns_services(&transport).expect("Debian header must parse");
        assert!(mdns.is_empty());

        let probe = super::scan_read_only_for(
            &transport,
            Some("FIXTURE_GTA7_SERIAL"),
            TransportMode::UsbAdb,
        )
        .expect("real Samsung fixture probe succeeds");
        assert_eq!(probe.profile.codename, "gta7lite");
        assert_eq!(probe.profile.model, "SM-T225");
        assert_eq!(probe.profile.sku, None);
        assert_eq!(probe.profile.ab_slots, None);
        assert_eq!(probe.profile.bootloader_unlocked, Some(true));
        assert_eq!(probe.profile.battery_percent, Some(95));
        assert!(probe.redacted);
        assert!(probe
            .warnings
            .iter()
            .any(|w| w.contains("A/B partition layout unknown")));

        let report = super::ScoutReport::new(
            probe,
            true,
            true,
            20,
            None,
            "FIXTURE_GTA7_SERIAL",
            "UnknownDevice",
            "No production recipe provisioned yet.",
            Vec::new(),
        );
        let json = report.to_pretty_json().expect("json");
        let share_md = report.to_shareable_markdown();
        assert!(!json.contains("FIXTURE_GTA7_SERIAL"));
        assert!(!share_md.contains("FIXTURE_GTA7_SERIAL"));
        assert!(share_md.contains("gta7lite"));
        assert!(share_md.contains("SM-T225"));
    }
}
