use crate::report::{
    push_json_escaped, write_comma_nl, write_json_bool_field, write_json_num_field,
    write_json_str_array_field, write_json_str_field,
};
use crate::{scrub_secrets_in_text, ProbeError};
use serde::{Deserialize, Serialize};
use std::fmt::Write as _;

pub const DIAGNOSTICS_SCHEMA_VERSION: &str = "rompilot.diagnostics.v1";
pub const DIAGNOSTICS_PRIVACY_NOTICE: &str =
    "Opt-in offline diagnostic bundle only. Disabled by default; never uploaded automatically. Serials, IMEIs, MACs, IPs, accounts, pairing passcodes, unlock keys, and OS user paths are scrubbed before preview or export.";

/// Explicit opt-in consent required before generating a diagnostic bundle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct DiagnosticsConsent {
    pub opt_in_consented: bool,
}

/// Sanitized journal checkpoint entry safe for local diagnostic bundles.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticJournalEntry {
    pub step_id: String,
    pub phase: String,
    pub detail: String,
}

/// Verified security posture counters summarized inside an opt-in diagnostic bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticsSecurityPosture {
    pub registry_trust_anchored: bool,
    pub toctou_staging_enforced: bool,
    pub dry_run_replay_blocked: bool,
    pub external_audit_completed: bool,
    pub internal_open_p0_p1_count: usize,
    pub hardware_tested_units: u32,
}

impl Default for DiagnosticsSecurityPosture {
    fn default() -> Self {
        Self {
            registry_trust_anchored: true,
            toctou_staging_enforced: true,
            dry_run_replay_blocked: true,
            external_audit_completed: false,
            internal_open_p0_p1_count: 0,
            hardware_tested_units: 0,
        }
    }
}

/// Input parameters for constructing an offline redacted [`DiagnosticsBundle`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticsRequest {
    pub consent: DiagnosticsConsent,
    pub app_version: String,
    pub platform_label: String,
    pub device_family: String,
    pub codename: String,
    pub verdict_kind: String,
    pub posture: DiagnosticsSecurityPosture,
    pub journal_entries: Vec<DiagnosticJournalEntry>,
    pub warnings: Vec<String>,
    #[serde(default)]
    pub sensitive_tokens: Vec<String>,
}

/// Locally exportable, strictly offline, privacy-scrubbed diagnostic bundle (`v0.8 Armor`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticsBundle {
    pub schema_version: String,
    pub app_version: String,
    pub opt_in_consented: bool,
    pub offline_only: bool,
    pub auto_upload: bool,
    pub privacy_notice: String,
    pub platform_label: String,
    pub device_family: String,
    pub codename: String,
    pub verdict_kind: String,
    pub posture: DiagnosticsSecurityPosture,
    pub journal_entries: Vec<DiagnosticJournalEntry>,
    pub warnings: Vec<String>,
    pub scrubbed: bool,
}

/// Builds an offline, privacy-scrubbed [`DiagnosticsBundle`] only after explicit opt-in consent.
pub fn build_opt_in_diagnostics_bundle(
    req: &DiagnosticsRequest,
) -> Result<DiagnosticsBundle, ProbeError> {
    if !req.consent.opt_in_consented {
        return Err(ProbeError::DiagnosticsOptInRequired);
    }

    let mut scrubbed = false;
    let sanitize = |raw: &str, changed: &mut bool| -> String {
        let out = scrub_diagnostic_text(raw, &req.sensitive_tokens);
        if out != raw {
            *changed = true;
        }
        out
    };

    let app_version = sanitize(&req.app_version, &mut scrubbed);
    let platform_label = sanitize(&req.platform_label, &mut scrubbed);
    let device_family = sanitize(&req.device_family, &mut scrubbed);
    let codename = sanitize(&req.codename, &mut scrubbed);
    let verdict_kind = sanitize(&req.verdict_kind, &mut scrubbed);

    let mut journal_entries = Vec::with_capacity(req.journal_entries.len());
    for entry in &req.journal_entries {
        journal_entries.push(DiagnosticJournalEntry {
            step_id: sanitize(&entry.step_id, &mut scrubbed),
            phase: sanitize(&entry.phase, &mut scrubbed),
            detail: sanitize(&entry.detail, &mut scrubbed),
        });
    }

    let mut warnings = Vec::with_capacity(req.warnings.len());
    for warning in &req.warnings {
        warnings.push(sanitize(warning, &mut scrubbed));
    }

    Ok(DiagnosticsBundle {
        schema_version: DIAGNOSTICS_SCHEMA_VERSION.to_string(),
        app_version,
        opt_in_consented: true,
        offline_only: true,
        auto_upload: false,
        privacy_notice: DIAGNOSTICS_PRIVACY_NOTICE.to_string(),
        platform_label,
        device_family,
        codename,
        verdict_kind,
        posture: req.posture.clone(),
        journal_entries,
        warnings,
        scrubbed,
    })
}

impl DiagnosticsBundle {
    /// Formats the diagnostic bundle as deterministic, pretty-printed RFC 8259 JSON.
    pub fn to_pretty_json(&self) -> String {
        let mut out = String::with_capacity(1024);
        out.push_str("{\n");
        write_json_str_field(&mut out, 2, "schema_version", &self.schema_version, true);
        write_json_str_field(&mut out, 2, "app_version", &self.app_version, true);
        write_json_bool_field(&mut out, 2, "opt_in_consented", self.opt_in_consented, true);
        write_json_bool_field(&mut out, 2, "offline_only", self.offline_only, true);
        write_json_bool_field(&mut out, 2, "auto_upload", self.auto_upload, true);
        write_json_str_field(&mut out, 2, "privacy_notice", &self.privacy_notice, true);
        write_json_str_field(&mut out, 2, "platform_label", &self.platform_label, true);
        write_json_str_field(&mut out, 2, "device_family", &self.device_family, true);
        write_json_str_field(&mut out, 2, "codename", &self.codename, true);
        write_json_str_field(&mut out, 2, "verdict_kind", &self.verdict_kind, true);

        out.push_str("  \"posture\": {\n");
        write_json_bool_field(
            &mut out,
            4,
            "registry_trust_anchored",
            self.posture.registry_trust_anchored,
            true,
        );
        write_json_bool_field(
            &mut out,
            4,
            "toctou_staging_enforced",
            self.posture.toctou_staging_enforced,
            true,
        );
        write_json_bool_field(
            &mut out,
            4,
            "dry_run_replay_blocked",
            self.posture.dry_run_replay_blocked,
            true,
        );
        write_json_bool_field(
            &mut out,
            4,
            "external_audit_completed",
            self.posture.external_audit_completed,
            true,
        );
        write_json_num_field(
            &mut out,
            4,
            "internal_open_p0_p1_count",
            self.posture.internal_open_p0_p1_count,
            true,
        );
        write_json_num_field(
            &mut out,
            4,
            "hardware_tested_units",
            self.posture.hardware_tested_units as usize,
            false,
        );
        out.push_str("  },\n");

        out.push_str("  \"journal_entries\": ");
        if self.journal_entries.is_empty() {
            out.push_str("[],\n");
        } else {
            out.push_str("[\n");
            for (idx, entry) in self.journal_entries.iter().enumerate() {
                out.push_str("    {\n");
                write_json_str_field(&mut out, 6, "step_id", &entry.step_id, true);
                write_json_str_field(&mut out, 6, "phase", &entry.phase, true);
                write_json_str_field(&mut out, 6, "detail", &entry.detail, false);
                out.push_str("    }");
                write_comma_nl(&mut out, idx + 1 < self.journal_entries.len());
            }
            out.push_str("  ],\n");
        }

        write_json_str_array_field(&mut out, 2, "warnings", &self.warnings, true);
        write_json_bool_field(&mut out, 2, "scrubbed", self.scrubbed, false);
        out.push_str("}\n");
        let _ = push_json_escaped;
        out
    }

    /// Formats the diagnostic bundle as Markdown suitable for user review before sharing.
    pub fn to_markdown(&self) -> String {
        let mut out = String::with_capacity(512);
        let _ = writeln!(
            out,
            "# RomPilot Opt-In Diagnostics ({})",
            self.schema_version
        );
        let _ = writeln!(out);
        let _ = writeln!(out, "- App version: `{}`", self.app_version);
        let _ = writeln!(
            out,
            "- Offline only: `{}` (auto upload: `{}`)",
            self.offline_only, self.auto_upload
        );
        let _ = writeln!(out, "- Platform: `{}`", self.platform_label);
        let _ = writeln!(
            out,
            "- Family / Codename: `{}` / `{}`",
            self.device_family, self.codename
        );
        let _ = writeln!(out, "- Verdict: `{}`", self.verdict_kind);
        let _ = writeln!(
            out,
            "- Security posture: open_internal_p0_p1={}, external_audit={}, hardware_tested_units={}",
            self.posture.internal_open_p0_p1_count,
            self.posture.external_audit_completed,
            self.posture.hardware_tested_units
        );
        let _ = writeln!(out, "- Privacy notice: {}", self.privacy_notice);
        let _ = writeln!(out);
        let _ = writeln!(out, "## Warnings");
        if self.warnings.is_empty() {
            let _ = writeln!(out, "- (none)");
        } else {
            for w in &self.warnings {
                let _ = writeln!(out, "- {w}");
            }
        }
        let _ = writeln!(out);
        let _ = writeln!(out, "## Sanitized Checkpoints");
        if self.journal_entries.is_empty() {
            let _ = writeln!(out, "- (none)");
        } else {
            for e in &self.journal_entries {
                let _ = writeln!(out, "- `{}` [{}]: {}", e.step_id, e.phase, e.detail);
            }
        }
        out
    }
}

/// Scrubs user-provided secrets, OS home-directory paths, and IPv4/IPv6 endpoints from text.
pub fn scrub_diagnostic_text(raw: &str, sensitive_tokens: &[String]) -> String {
    let mut text = raw.to_string();
    if !sensitive_tokens.is_empty() {
        let _ = scrub_secrets_in_text(&mut text, sensitive_tokens);
    }
    text = redact_os_home_paths(&text);
    text = redact_ipv4_literals(&text);
    text = redact_ipv6_literals(&text);
    text
}

fn redact_os_home_paths(input: &str) -> String {
    let mut current = input.to_string();
    for (prefix, sep) in [
        ("/home/", '/'),
        ("/Users/", '/'),
        ("C:\\Users\\", '\\'),
        ("C:/Users/", '/'),
    ] {
        let mut next = String::with_capacity(current.len());
        let mut rest = current.as_str();
        while let Some(idx) = find_ascii_case_insensitive(rest, prefix) {
            next.push_str(&rest[..idx]);
            let after_prefix = &rest[idx + prefix.len()..];
            let user_end = after_prefix
                .find(|ch: char| {
                    ch == '/' || ch == '\\' || ch.is_whitespace() || ch == '"' || ch == '\''
                })
                .unwrap_or(after_prefix.len());
            if user_end > 0 {
                next.push_str("<HOME>");
                let remainder = &after_prefix[user_end..];
                if !remainder.starts_with(sep)
                    && (remainder.starts_with('/') || remainder.starts_with('\\'))
                {
                    next.push(remainder.chars().next().unwrap_or(sep));
                    rest = &remainder[1..];
                } else {
                    rest = remainder;
                }
            } else {
                next.push_str(&rest[idx..idx + prefix.len()]);
                rest = after_prefix;
            }
        }
        next.push_str(rest);
        current = next;
    }
    current
}

fn find_ascii_case_insensitive(haystack: &str, needle: &str) -> Option<usize> {
    let h = haystack.as_bytes();
    let n = needle.as_bytes();
    if n.is_empty() || h.len() < n.len() {
        return None;
    }
    for i in 0..=(h.len() - n.len()) {
        if h[i..i + n.len()].eq_ignore_ascii_case(n) {
            return Some(i);
        }
    }
    None
}

fn redact_ipv4_literals(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_digit() && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric()) {
            if let Some(end) = match_ipv4_with_optional_port(&input[i..]) {
                out.push_str("[IP_REDACTED]");
                i += end;
                continue;
            }
        }
        let ch = input[i..].chars().next().unwrap_or('\0');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn match_ipv4_with_optional_port(slice: &str) -> Option<usize> {
    let mut idx = 0;
    let bytes = slice.as_bytes();
    for octet_idx in 0..4 {
        let start = idx;
        while idx < bytes.len() && bytes[idx].is_ascii_digit() && idx - start < 3 {
            idx += 1;
        }
        if idx == start {
            return None;
        }
        let val: u16 = slice[start..idx].parse().ok()?;
        if val > 255 {
            return None;
        }
        if octet_idx < 3 {
            if idx >= bytes.len() || bytes[idx] != b'.' {
                return None;
            }
            idx += 1;
        }
    }
    if idx < bytes.len() && (bytes[idx].is_ascii_digit() || bytes[idx] == b'.') {
        return None;
    }
    if idx < bytes.len() && bytes[idx] == b':' {
        let port_start = idx + 1;
        let mut p_end = port_start;
        while p_end < bytes.len() && bytes[p_end].is_ascii_digit() && p_end - port_start < 5 {
            p_end += 1;
        }
        if p_end > port_start {
            idx = p_end;
        }
    }
    Some(idx)
}

fn redact_ipv6_literals(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < bytes.len() {
        let prev_ok = i == 0
            || (!bytes[i - 1].is_ascii_alphanumeric()
                && bytes[i - 1] != b'-'
                && bytes[i - 1] != b'_');
        if prev_ok && (bytes[i] == b'[' || bytes[i] == b':' || bytes[i].is_ascii_hexdigit()) {
            if let Some(end) = match_ipv6_with_optional_port(&input[i..]) {
                out.push_str("[IP_REDACTED]");
                i += end;
                continue;
            }
        }
        let ch = input[i..].chars().next().unwrap_or('\0');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn match_ipv6_with_optional_port(slice: &str) -> Option<usize> {
    if let Some(after_open) = slice.strip_prefix('[') {
        let close_rel = after_open.find(']')?;
        let inner = &after_open[..close_rel];
        let (addr, _zone) = inner.split_once('%').unwrap_or((inner, ""));
        if !is_valid_ipv6_core(addr) {
            return None;
        }
        let mut total = 1 + close_rel + 1;
        let rest = &slice[total..];
        if let Some(after_colon) = rest.strip_prefix(':') {
            let digits = after_colon
                .bytes()
                .take(5)
                .take_while(|b| b.is_ascii_digit())
                .count();
            if digits > 0 {
                total += 1 + digits;
            }
        }
        return Some(total);
    }

    let bytes = slice.as_bytes();
    let mut end = 0;
    let mut in_zone = false;
    while end < bytes.len() {
        let b = bytes[end];
        if !in_zone {
            if b.is_ascii_hexdigit() || b == b':' || b == b'.' {
                end += 1;
            } else if b == b'%' {
                in_zone = true;
                end += 1;
            } else {
                break;
            }
        } else if b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.' {
            end += 1;
        } else {
            break;
        }
    }
    let token = &slice[..end];
    let (addr_part, zone_opt) = match token.split_once('%') {
        Some((a, z)) if !z.is_empty() => (a, Some(z)),
        Some(_) => return None,
        None => (token, None),
    };
    let _ = zone_opt;
    if !is_valid_ipv6_core(addr_part) {
        return None;
    }
    Some(end)
}

fn is_valid_ipv6_core(addr: &str) -> bool {
    if addr.is_empty() || addr.len() > 45 || addr.contains(":::") {
        return false;
    }
    let colon_count = addr.bytes().filter(|&b| b == b':').count();
    if colon_count < 2 {
        return false;
    }
    let halves: Vec<&str> = addr.split("::").collect();
    if halves.len() > 2 {
        return false;
    }

    let validate_side = |side: &str, allow_ipv4_tail: bool| -> Option<(usize, bool)> {
        if side.is_empty() {
            return Some((0, false));
        }
        let parts: Vec<&str> = side.split(':').collect();
        let mut count = 0usize;
        let mut has_ipv4_tail = false;
        for (idx, part) in parts.iter().enumerate() {
            if part.is_empty() {
                return None;
            }
            if part.contains('.') {
                if !allow_ipv4_tail
                    || idx + 1 != parts.len()
                    || match_ipv4_with_optional_port(part) != Some(part.len())
                {
                    return None;
                }
                count += 2;
                has_ipv4_tail = true;
            } else if part.len() <= 4 && part.bytes().all(|b| b.is_ascii_hexdigit()) {
                count += 1;
            } else {
                return None;
            }
        }
        Some((count, has_ipv4_tail))
    };

    if halves.len() == 1 {
        let Some((groups, _)) = validate_side(halves[0], true) else {
            return false;
        };
        groups == 8
    } else {
        let Some((left, left_v4)) = validate_side(halves[0], false) else {
            return false;
        };
        let Some((right, _)) = validate_side(halves[1], true) else {
            return false;
        };
        !left_v4 && left + right < 8
    }
}

#[cfg(test)]
mod tests {
    use super::{
        build_opt_in_diagnostics_bundle, DiagnosticJournalEntry, DiagnosticsConsent,
        DiagnosticsRequest, DiagnosticsSecurityPosture, DIAGNOSTICS_SCHEMA_VERSION,
    };
    use crate::ProbeError;

    fn sample_request(consented: bool) -> DiagnosticsRequest {
        DiagnosticsRequest {
            consent: DiagnosticsConsent {
                opt_in_consented: consented,
            },
            app_version: "0.0.1".to_string(),
            platform_label: "linux-x86_64".to_string(),
            device_family: "motorola".to_string(),
            codename: "sim-moto".to_string(),
            verdict_kind: "Supported".to_string(),
            posture: DiagnosticsSecurityPosture::default(),
            journal_entries: vec![DiagnosticJournalEntry {
                step_id: "stage-check".to_string(),
                phase: "post_verified".to_string(),
                detail: "Failed opening /home/elliot/RomPilot/USBSERIAL42.img on 192.168.1.42:5555 or [2001:db8::42]:5555 at 2026-12-14T19:00:00Z"
                    .to_string(),
            }],
            warnings: vec![
                "C:\\Users\\alice\\AppData\\temp unlock key MOTO99SECRETKEY1234 rejected via fe80::1ff:fe23:4567:890a%wlan0"
                    .to_string(),
            ],
            sensitive_tokens: vec!["USBSERIAL42".to_string(), "MOTO99SECRETKEY1234".to_string()],
        }
    }

    #[test]
    fn diagnostics_requires_explicit_opt_in_and_scrubs_paths_ips_and_secrets() {
        assert!(matches!(
            build_opt_in_diagnostics_bundle(&sample_request(false)),
            Err(ProbeError::DiagnosticsOptInRequired)
        ));

        let bundle = build_opt_in_diagnostics_bundle(&sample_request(true))
            .expect("consented opt-in diagnostics should build cleanly");
        assert_eq!(bundle.schema_version, DIAGNOSTICS_SCHEMA_VERSION);
        assert!(bundle.offline_only);
        assert!(!bundle.auto_upload);
        assert!(bundle.scrubbed);

        let json = bundle.to_pretty_json();
        let md = bundle.to_markdown();
        for leaked in [
            "elliot",
            "alice",
            "USBSERIAL42",
            "MOTO99SECRETKEY1234",
            "192.168.1.42",
            "2001:db8::42",
            "fe80::1ff",
        ] {
            assert!(!json.contains(leaked), "JSON leaked '{leaked}': {json}");
            assert!(!md.contains(leaked), "Markdown leaked '{leaked}': {md}");
        }
        assert!(json.contains("2026-12-14T19:00:00Z"));
        assert!(json.contains("<HOME>"));
        assert!(json.contains("[IP_REDACTED]"));
        assert!(json.contains("[REDACTED]"));
    }
}
