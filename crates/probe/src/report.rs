use crate::diagnostics::scrub_diagnostic_text;
use crate::pairing::redact_target;
use crate::{
    redact_sensitive_fields, scrub_secrets_in_text, DeviceProfile, ProbeError, ProbeReport,
    TransportMode,
};
use serde::{Deserialize, Serialize};
use std::fmt::Write as _;

pub const SCOUT_SCHEMA_VERSION: &str = "rompilot.scout.v1";
pub const SCOUT_GENERATOR_LABEL: &str = "RomPilot v0.1 Scout";

const SENSITIVE_KEY_TOKENS: &[&str] = &["serial", "imei", "meid", "iccid", "account", "mac"];

/// Evidence entry included inside an exportable [`ScoutReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScoutEvidenceItem {
    pub source: String,
    pub key: String,
    pub value: String,
}

/// Exportable JSON and Markdown device scan report produced by RomPilot v0.1 Scout.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScoutReport {
    pub schema_version: String,
    pub generated_by: String,
    pub hardware_verified: bool,
    pub read_only_verified: bool,
    pub commands_executed: usize,
    pub pairing_method: Option<String>,
    pub target_display: String,
    pub profile: DeviceProfile,
    pub warnings: Vec<String>,
    pub redacted: bool,
    pub verdict_kind: String,
    pub verdict_reason: String,
    pub evidence: Vec<ScoutEvidenceItem>,
}

impl ScoutReport {
    /// Creates a privacy-scrubbed [`ScoutReport`] from a [`ProbeReport`] and verdict summary.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        mut probe_report: ProbeReport,
        hardware_verified: bool,
        read_only_verified: bool,
        commands_executed: usize,
        pairing_method: Option<String>,
        target_display: impl Into<String>,
        verdict_kind: impl Into<String>,
        verdict_reason: impl Into<String>,
        mut evidence: Vec<ScoutEvidenceItem>,
    ) -> Self {
        let raw_secrets = collect_sensitive_values(&probe_report.profile.properties);
        let key_redacted = redact_sensitive_fields(&mut probe_report.profile.properties);
        let mut redacted = probe_report.redacted || key_redacted;

        let mut target_display = redact_target(&target_display.into());
        let mut verdict_reason = verdict_reason.into();

        if !raw_secrets.is_empty() {
            for value in probe_report.profile.properties.values_mut() {
                if scrub_secrets_in_text(value, &raw_secrets) {
                    redacted = true;
                }
            }
            for warning in &mut probe_report.warnings {
                if scrub_secrets_in_text(warning, &raw_secrets) {
                    redacted = true;
                }
            }
            if scrub_secrets_in_text(&mut target_display, &raw_secrets) {
                redacted = true;
            }
            if scrub_secrets_in_text(&mut verdict_reason, &raw_secrets) {
                redacted = true;
            }
        }

        for item in &mut evidence {
            let lower = item.key.to_ascii_lowercase();
            if SENSITIVE_KEY_TOKENS
                .iter()
                .any(|token| lower.contains(token))
            {
                item.value = "[REDACTED]".to_string();
                redacted = true;
            } else if scrub_secrets_in_text(&mut item.value, &raw_secrets) {
                redacted = true;
            }
        }

        Self {
            schema_version: SCOUT_SCHEMA_VERSION.to_string(),
            generated_by: SCOUT_GENERATOR_LABEL.to_string(),
            hardware_verified,
            read_only_verified,
            commands_executed,
            pairing_method,
            target_display,
            profile: probe_report.profile,
            warnings: probe_report.warnings,
            redacted,
            verdict_kind: verdict_kind.into(),
            verdict_reason,
            evidence,
        }
    }

    /// Serializes the [`ScoutReport`] as pretty-printed RFC 8259 JSON with a trailing newline.
    pub fn to_pretty_json(&self) -> Result<String, ProbeError> {
        let mut out = String::with_capacity(1024);
        out.push_str("{\n");
        write_json_str_field(&mut out, 2, "schema_version", &self.schema_version, true);
        write_json_str_field(&mut out, 2, "generated_by", &self.generated_by, true);
        write_json_bool_field(
            &mut out,
            2,
            "hardware_verified",
            self.hardware_verified,
            true,
        );
        write_json_bool_field(
            &mut out,
            2,
            "read_only_verified",
            self.read_only_verified,
            true,
        );
        write_json_num_field(
            &mut out,
            2,
            "commands_executed",
            self.commands_executed,
            true,
        );
        write_json_opt_str_field(
            &mut out,
            2,
            "pairing_method",
            self.pairing_method.as_deref(),
            true,
        );
        write_json_str_field(&mut out, 2, "target_display", &self.target_display, true);

        out.push_str("  \"profile\": ");
        write_profile_json(&mut out, 2, &self.profile);
        out.push_str(",\n");

        write_json_str_array_field(&mut out, 2, "warnings", &self.warnings, true);
        write_json_bool_field(&mut out, 2, "redacted", self.redacted, true);
        write_json_str_field(&mut out, 2, "verdict_kind", &self.verdict_kind, true);
        write_json_str_field(&mut out, 2, "verdict_reason", &self.verdict_reason, true);
        write_evidence_array_field(&mut out, 2, "evidence", &self.evidence, false);
        out.push_str("}\n");
        Ok(out)
    }

    /// Renders a human-readable Markdown summary of the [`ScoutReport`].
    pub fn to_markdown(&self) -> String {
        let mut md = String::new();
        let _ = writeln!(md, "# RomPilot Scout Report");
        let _ = writeln!(md);
        let _ = writeln!(md, "- **Schema:** `{}`", self.schema_version);
        let _ = writeln!(md, "- **Generator:** {}", self.generated_by);
        let _ = writeln!(md, "- **Target:** `{}`", self.target_display);
        let _ = writeln!(
            md,
            "- **Pairing Method:** {}",
            self.pairing_method.as_deref().unwrap_or("none")
        );
        let _ = writeln!(md, "- **Hardware Verified:** {}", self.hardware_verified);
        let _ = writeln!(md, "- **Read-Only Verified:** {}", self.read_only_verified);
        let _ = writeln!(md, "- **Commands Executed:** {}", self.commands_executed);
        let _ = writeln!(md, "- **Sensitive Fields Redacted:** {}", self.redacted);
        let _ = writeln!(md);
        let _ = writeln!(md, "## Device Profile");
        let _ = writeln!(md);
        let _ = writeln!(md, "- **Codename:** `{}`", self.profile.codename);
        let _ = writeln!(md, "- **Model:** {}", self.profile.model);
        let _ = writeln!(
            md,
            "- **SKU:** {}",
            self.profile.sku.as_deref().unwrap_or("unavailable")
        );
        let _ = writeln!(
            md,
            "- **Android Version:** {}",
            self.profile
                .android_version
                .as_deref()
                .unwrap_or("unavailable")
        );
        let _ = writeln!(
            md,
            "- **Security Patch:** {}",
            self.profile
                .security_patch
                .as_deref()
                .unwrap_or("unavailable")
        );
        let _ = writeln!(
            md,
            "- **Battery:** {}",
            self.profile
                .battery_percent
                .map(|pct| format!("{pct}%"))
                .unwrap_or_else(|| "unavailable".to_string())
        );
        let _ = writeln!(
            md,
            "- **A/B Slots:** {}",
            self.profile
                .ab_slots
                .map(|ab| ab.to_string())
                .unwrap_or_else(|| "unavailable".to_string())
        );
        let _ = writeln!(md);
        let _ = writeln!(md, "## Verdict");
        let _ = writeln!(md);
        let _ = writeln!(md, "- **Kind:** `{}`", self.verdict_kind);
        let _ = writeln!(md, "- **Reason:** {}", self.verdict_reason);

        if !self.warnings.is_empty() {
            let _ = writeln!(md);
            let _ = writeln!(md, "## Warnings");
            let _ = writeln!(md);
            for warning in &self.warnings {
                let _ = writeln!(md, "- {warning}");
            }
        }

        if !self.evidence.is_empty() {
            let _ = writeln!(md);
            let _ = writeln!(md, "## Evidence");
            let _ = writeln!(md);
            for item in &self.evidence {
                let _ = writeln!(md, "- `{}.{}` = `{}`", item.source, item.key, item.value);
            }
        }

        md
    }

    /// Renders a share-ready Markdown summary with LAN IPv4/IPv6 endpoints, OS home paths,
    /// and device serials scrubbed cleanly for public issue reports or maintainer feedback.
    pub fn to_shareable_markdown(&self) -> String {
        let mut scrubbed = scrub_diagnostic_text(&self.to_markdown(), &[]);
        scrubbed.push_str("\n---\n_Shareable redacted report: hardware serials, IMEIs, MACs, LAN IP endpoints, and OS user paths redacted._\n");
        scrubbed
    }
}

fn write_indent(out: &mut String, indent: usize) {
    for _ in 0..indent {
        out.push(' ');
    }
}

pub(crate) fn push_json_escaped(out: &mut String, value: &str) {
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

pub(crate) fn write_comma_nl(out: &mut String, trailing_comma: bool) {
    if trailing_comma {
        out.push(',');
    }
    out.push('\n');
}

pub(crate) fn write_json_str_field(
    out: &mut String,
    indent: usize,
    key: &str,
    value: &str,
    trailing_comma: bool,
) {
    write_indent(out, indent);
    push_json_escaped(out, key);
    out.push_str(": ");
    push_json_escaped(out, value);
    write_comma_nl(out, trailing_comma);
}

fn write_json_opt_str_field(
    out: &mut String,
    indent: usize,
    key: &str,
    value: Option<&str>,
    trailing_comma: bool,
) {
    write_indent(out, indent);
    push_json_escaped(out, key);
    out.push_str(": ");
    match value {
        Some(v) => push_json_escaped(out, v),
        None => out.push_str("null"),
    }
    write_comma_nl(out, trailing_comma);
}

pub(crate) fn write_json_bool_field(
    out: &mut String,
    indent: usize,
    key: &str,
    value: bool,
    trailing_comma: bool,
) {
    write_indent(out, indent);
    push_json_escaped(out, key);
    out.push_str(": ");
    out.push_str(if value { "true" } else { "false" });
    write_comma_nl(out, trailing_comma);
}

fn write_json_opt_bool_field(
    out: &mut String,
    indent: usize,
    key: &str,
    value: Option<bool>,
    trailing_comma: bool,
) {
    write_indent(out, indent);
    push_json_escaped(out, key);
    out.push_str(": ");
    match value {
        Some(true) => out.push_str("true"),
        Some(false) => out.push_str("false"),
        None => out.push_str("null"),
    }
    write_comma_nl(out, trailing_comma);
}

pub(crate) fn write_json_num_field(
    out: &mut String,
    indent: usize,
    key: &str,
    value: usize,
    trailing_comma: bool,
) {
    write_indent(out, indent);
    push_json_escaped(out, key);
    let _ = write!(out, ": {value}");
    write_comma_nl(out, trailing_comma);
}

fn write_json_opt_u64_field(
    out: &mut String,
    indent: usize,
    key: &str,
    value: Option<u64>,
    trailing_comma: bool,
) {
    write_indent(out, indent);
    push_json_escaped(out, key);
    out.push_str(": ");
    match value {
        Some(n) => {
            let _ = write!(out, "{n}");
        }
        None => out.push_str("null"),
    }
    write_comma_nl(out, trailing_comma);
}

pub(crate) fn write_json_str_array_field(
    out: &mut String,
    indent: usize,
    key: &str,
    values: &[String],
    trailing_comma: bool,
) {
    write_indent(out, indent);
    push_json_escaped(out, key);
    out.push_str(": ");
    if values.is_empty() {
        out.push_str("[]");
    } else {
        out.push_str("[\n");
        for (idx, val) in values.iter().enumerate() {
            write_indent(out, indent + 2);
            push_json_escaped(out, val);
            write_comma_nl(out, idx + 1 < values.len());
        }
        write_indent(out, indent);
        out.push(']');
    }
    write_comma_nl(out, trailing_comma);
}

fn write_profile_json(out: &mut String, indent: usize, profile: &DeviceProfile) {
    let inner = indent + 2;
    let mode_label = match profile.transport_mode {
        TransportMode::WirelessAdb => "WirelessAdb",
        TransportMode::UsbAdb => "UsbAdb",
        TransportMode::Fastboot => "Fastboot",
        TransportMode::Unknown => "Unknown",
    };

    out.push_str("{\n");
    write_json_str_field(out, inner, "codename", &profile.codename, true);
    write_json_str_field(out, inner, "model", &profile.model, true);
    write_json_opt_str_field(out, inner, "sku", profile.sku.as_deref(), true);
    write_json_opt_str_field(
        out,
        inner,
        "android_version",
        profile.android_version.as_deref(),
        true,
    );
    write_json_opt_str_field(
        out,
        inner,
        "security_patch",
        profile.security_patch.as_deref(),
        true,
    );
    write_json_opt_bool_field(
        out,
        inner,
        "bootloader_unlocked",
        profile.bootloader_unlocked,
        true,
    );
    write_json_opt_u64_field(
        out,
        inner,
        "battery_percent",
        profile.battery_percent.map(u64::from),
        true,
    );
    write_json_opt_bool_field(out, inner, "ab_slots", profile.ab_slots, true);
    write_json_opt_u64_field(
        out,
        inner,
        "anti_rollback_index",
        profile.anti_rollback_index,
        true,
    );
    write_json_str_field(out, inner, "transport_mode", mode_label, true);

    write_indent(out, inner);
    out.push_str("\"properties\": ");
    if profile.properties.is_empty() {
        out.push_str("{}\n");
    } else {
        out.push_str("{\n");
        let len = profile.properties.len();
        for (idx, (k, v)) in profile.properties.iter().enumerate() {
            write_json_str_field(out, inner + 2, k, v, idx + 1 < len);
        }
        write_indent(out, inner);
        out.push_str("}\n");
    }

    write_indent(out, indent);
    out.push('}');
}

fn write_evidence_array_field(
    out: &mut String,
    indent: usize,
    key: &str,
    items: &[ScoutEvidenceItem],
    trailing_comma: bool,
) {
    write_indent(out, indent);
    push_json_escaped(out, key);
    out.push_str(": ");
    if items.is_empty() {
        out.push_str("[]");
    } else {
        out.push_str("[\n");
        for (idx, item) in items.iter().enumerate() {
            write_indent(out, indent + 2);
            out.push_str("{\n");
            write_json_str_field(out, indent + 4, "source", &item.source, true);
            write_json_str_field(out, indent + 4, "key", &item.key, true);
            write_json_str_field(out, indent + 4, "value", &item.value, false);
            write_indent(out, indent + 2);
            out.push('}');
            write_comma_nl(out, idx + 1 < items.len());
        }
        write_indent(out, indent);
        out.push(']');
    }
    write_comma_nl(out, trailing_comma);
}

fn collect_sensitive_values(
    properties: &std::collections::BTreeMap<String, String>,
) -> Vec<String> {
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

#[cfg(test)]
mod tests {
    use super::{ScoutEvidenceItem, ScoutReport, SCOUT_GENERATOR_LABEL, SCOUT_SCHEMA_VERSION};
    use crate::{DeviceProfile, ProbeReport, TransportMode};
    use std::collections::BTreeMap;

    #[test]
    fn scout_report_scrubs_raw_sensitive_tokens_and_exports_json_and_markdown() {
        let mut properties = BTreeMap::new();
        properties.insert("ro.product.device".to_string(), "sim-device".to_string());
        properties.insert("ro.serialno".to_string(), "RAW_SERIAL_777".to_string());
        properties.insert(
            "ro.build.fingerprint".to_string(),
            "sim/RAW_SERIAL_777/test".to_string(),
        );

        let probe_report = ProbeReport {
            profile: DeviceProfile {
                codename: "sim-device".to_string(),
                model: "RomPilot Sim Phone".to_string(),
                sku: Some("SIM-01".to_string()),
                android_version: Some("16".to_string()),
                security_patch: Some("2026-10-05".to_string()),
                bootloader_unlocked: Some(false),
                battery_percent: Some(85),
                ab_slots: Some(true),
                anti_rollback_index: None,
                transport_mode: TransportMode::WirelessAdb,
                properties,
            },
            warnings: vec!["Saw RAW_SERIAL_777 during scan".to_string()],
            redacted: false,
        };

        let report = ScoutReport::new(
            probe_report,
            false,
            true,
            9,
            Some("qr_mdns".to_string()),
            "RAW_SERIAL_777",
            "UnknownDevice",
            "Unverified \"registry\"\nline2",
            vec![
                ScoutEvidenceItem {
                    source: "probe".to_string(),
                    key: "ro.serialno".to_string(),
                    value: "RAW_SERIAL_777".to_string(),
                },
                ScoutEvidenceItem {
                    source: "probe".to_string(),
                    key: "codename".to_string(),
                    value: "sim-device".to_string(),
                },
            ],
        );

        assert_eq!(report.schema_version, SCOUT_SCHEMA_VERSION);
        assert_eq!(report.generated_by, SCOUT_GENERATOR_LABEL);
        assert!(report.redacted);
        assert_eq!(report.target_display, "[REDACTED]");
        assert_eq!(
            report
                .profile
                .properties
                .get("ro.build.fingerprint")
                .map(String::as_str),
            Some("sim/[REDACTED]/test")
        );
        assert_eq!(report.warnings[0], "Saw [REDACTED] during scan");
        assert_eq!(report.evidence[0].value, "[REDACTED]");

        let json = report.to_pretty_json().expect("JSON export should succeed");
        let md = report.to_markdown();
        assert!(!json.contains("RAW_SERIAL_777"));
        assert!(!md.contains("RAW_SERIAL_777"));
        assert!(json.ends_with('\n'));
        assert!(json.contains("\"schema_version\": \"rompilot.scout.v1\""));
        assert!(json.contains("\"verdict_reason\": \"Unverified \\\"registry\\\"\\nline2\""));
        assert!(md.contains("rompilot.scout.v1"));

        let mut wifi_report = report.clone();
        wifi_report.target_display = "192.168.1.40:41234".to_string();
        wifi_report
            .warnings
            .push("Host dir /home/alice/roms mentioned".to_string());
        let share_md = wifi_report.to_shareable_markdown();
        assert!(!share_md.contains("192.168.1.40"));
        assert!(!share_md.contains("/home/alice"));
        assert!(share_md.contains("[IP_REDACTED]"));
        assert!(share_md.contains("<HOME>"));
    }
}
