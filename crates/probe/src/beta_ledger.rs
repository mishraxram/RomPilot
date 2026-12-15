use crate::diagnostics::scrub_diagnostic_text;
use crate::report::{
    push_json_escaped, write_comma_nl, write_json_bool_field, write_json_num_field,
    write_json_str_array_field, write_json_str_field,
};
use crate::ProbeError;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt::Write as _;

pub const BETA_LEDGER_SCHEMA_VERSION: &str = "rompilot.beta_ledger.v1";
pub const INCIDENT_REPORT_SCHEMA_VERSION: &str = "rompilot.incident_report.v1";
pub const GA_READINESS_SCHEMA_VERSION: &str = "rompilot.ga_readiness.v1";
pub const MIN_GA_HARDWARE_BETA_UNITS: u32 = 100;
pub const BETA_PRIVACY_NOTICE: &str = "Public beta outcome counts & incident triage drafts are opt-in and offline-only. Unconsented runs are never recorded. Serials, IMEIs, MACs, IPs, unlock keys, and OS user paths are scrubbed before export.";

/// Outcome class for an explicitly consented public-beta execution record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum BetaOutcomeKind {
    CleanSuccess,
    RecoveredToStock,
    BlockedByPrecondition,
    UnrecoveredFailure,
}

impl BetaOutcomeKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::CleanSuccess => "CleanSuccess",
            Self::RecoveredToStock => "RecoveredToStock",
            Self::BlockedByPrecondition => "BlockedByPrecondition",
            Self::UnrecoveredFailure => "UnrecoveredFailure",
        }
    }
}

/// Input submitted to [`BetaInstallLedger`] after an operation finishes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BetaOutcomeInput {
    pub opt_in_consented: bool,
    pub device_family: String,
    pub codename: String,
    pub rom_project: String,
    pub rom_version: String,
    pub outcome: BetaOutcomeKind,
    pub resumed_from_interruption: bool,
    pub hardware_attested: bool,
}

/// Per-family aggregate counters published in [`BetaSuccessRateReport`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct FamilyBetaStats {
    pub opt_in_attempts: usize,
    pub clean_successes: usize,
    pub recovered_to_stock: usize,
    pub blocked_by_precondition: usize,
    pub unrecovered_failures: usize,
    pub interrupted_resumes: usize,
    pub hardware_attested_count: usize,
}

/// Public-beta success-rate summary report separating simulator counts from hardware units.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BetaSuccessRateReport {
    pub schema_version: String,
    pub privacy_notice: String,
    pub opt_in_records: usize,
    pub clean_successes: usize,
    pub recovered_to_stock: usize,
    pub blocked_by_precondition: usize,
    pub unrecovered_failures: usize,
    pub interrupted_resumes: usize,
    pub success_rate_bps: u32,
    pub success_rate_display: String,
    pub hardware_tested_units: u32,
    pub simulator_only_records: usize,
    pub p0_incident_triggered: bool,
    pub per_family: BTreeMap<String, FamilyBetaStats>,
    pub summary: String,
}

/// Offline fail-closed accumulator for explicitly consented beta outcome records.
#[derive(Debug, Clone, Default)]
pub struct BetaInstallLedger {
    opt_in_records: usize,
    clean_successes: usize,
    recovered_to_stock: usize,
    blocked_by_precondition: usize,
    unrecovered_failures: usize,
    interrupted_resumes: usize,
    hardware_tested_units: u32,
    simulator_only_records: usize,
    per_family: BTreeMap<String, FamilyBetaStats>,
}

impl BetaInstallLedger {
    /// Creates an empty opt-in public-beta ledger.
    pub fn new() -> Self {
        Self::default()
    }

    /// Records a single run strictly when `input.opt_in_consented` is `true`.
    pub fn record(&mut self, input: &BetaOutcomeInput) -> Result<(), ProbeError> {
        if !input.opt_in_consented {
            return Err(ProbeError::DiagnosticsOptInRequired);
        }

        let family_clean = scrub_diagnostic_text(input.device_family.trim(), &[]);
        let family_key = if family_clean.is_empty() {
            "unknown".to_string()
        } else {
            family_clean.to_ascii_lowercase()
        };

        self.opt_in_records += 1;
        let fam = self.per_family.entry(family_key).or_default();
        fam.opt_in_attempts += 1;

        match input.outcome {
            BetaOutcomeKind::CleanSuccess => {
                self.clean_successes += 1;
                fam.clean_successes += 1;
            }
            BetaOutcomeKind::RecoveredToStock => {
                self.recovered_to_stock += 1;
                fam.recovered_to_stock += 1;
            }
            BetaOutcomeKind::BlockedByPrecondition => {
                self.blocked_by_precondition += 1;
                fam.blocked_by_precondition += 1;
            }
            BetaOutcomeKind::UnrecoveredFailure => {
                self.unrecovered_failures += 1;
                fam.unrecovered_failures += 1;
            }
        }

        if input.resumed_from_interruption {
            self.interrupted_resumes += 1;
            fam.interrupted_resumes += 1;
        }

        if input.hardware_attested {
            self.hardware_tested_units = self.hardware_tested_units.saturating_add(1);
            fam.hardware_attested_count += 1;
        } else {
            self.simulator_only_records += 1;
        }

        Ok(())
    }

    /// Builds a deterministic, honest success-rate summary report from recorded runs.
    pub fn publish_report(&self) -> BetaSuccessRateReport {
        let executed = self.clean_successes + self.recovered_to_stock + self.unrecovered_failures;
        let success_rate_bps: u32 = if executed == 0 {
            0
        } else {
            ((self.clean_successes as u128 * 10_000) / executed as u128) as u32
        };
        let whole = success_rate_bps / 100;
        let frac = success_rate_bps % 100;
        let success_rate_display = format!("{whole}.{frac:02}%");
        let p0_incident_triggered = self.unrecovered_failures > 0;

        let summary = format!(
            "Opt-in records: {} ({} clean, {} recovered to stock, {} precondition blocked, {} unrecovered; clean rate {} across executed runs; {} hardware units, {} simulator records).",
            self.opt_in_records,
            self.clean_successes,
            self.recovered_to_stock,
            self.blocked_by_precondition,
            self.unrecovered_failures,
            success_rate_display,
            self.hardware_tested_units,
            self.simulator_only_records,
        );

        BetaSuccessRateReport {
            schema_version: BETA_LEDGER_SCHEMA_VERSION.to_string(),
            privacy_notice: BETA_PRIVACY_NOTICE.to_string(),
            opt_in_records: self.opt_in_records,
            clean_successes: self.clean_successes,
            recovered_to_stock: self.recovered_to_stock,
            blocked_by_precondition: self.blocked_by_precondition,
            unrecovered_failures: self.unrecovered_failures,
            interrupted_resumes: self.interrupted_resumes,
            success_rate_bps,
            success_rate_display,
            hardware_tested_units: self.hardware_tested_units,
            simulator_only_records: self.simulator_only_records,
            p0_incident_triggered,
            per_family: self.per_family.clone(),
            summary,
        }
    }
}

impl BetaSuccessRateReport {
    /// Renders the public-beta success-rate ledger as deterministic RFC 8259 JSON.
    pub fn to_pretty_json(&self) -> String {
        let mut out = String::with_capacity(1024);
        out.push_str("{\n");
        write_json_str_field(&mut out, 2, "schema_version", &self.schema_version, true);
        write_json_str_field(&mut out, 2, "privacy_notice", &self.privacy_notice, true);
        write_json_num_field(&mut out, 2, "opt_in_records", self.opt_in_records, true);
        write_json_num_field(&mut out, 2, "clean_successes", self.clean_successes, true);
        write_json_num_field(
            &mut out,
            2,
            "recovered_to_stock",
            self.recovered_to_stock,
            true,
        );
        write_json_num_field(
            &mut out,
            2,
            "blocked_by_precondition",
            self.blocked_by_precondition,
            true,
        );
        write_json_num_field(
            &mut out,
            2,
            "unrecovered_failures",
            self.unrecovered_failures,
            true,
        );
        write_json_num_field(
            &mut out,
            2,
            "interrupted_resumes",
            self.interrupted_resumes,
            true,
        );
        write_json_num_field(
            &mut out,
            2,
            "success_rate_bps",
            self.success_rate_bps as usize,
            true,
        );
        write_json_str_field(
            &mut out,
            2,
            "success_rate_display",
            &self.success_rate_display,
            true,
        );
        write_json_num_field(
            &mut out,
            2,
            "hardware_tested_units",
            self.hardware_tested_units as usize,
            true,
        );
        write_json_num_field(
            &mut out,
            2,
            "simulator_only_records",
            self.simulator_only_records,
            true,
        );
        write_json_bool_field(
            &mut out,
            2,
            "p0_incident_triggered",
            self.p0_incident_triggered,
            true,
        );

        out.push_str("  \"per_family\": {");
        if self.per_family.is_empty() {
            out.push_str("},\n");
        } else {
            out.push('\n');
            for (idx, (fam, stats)) in self.per_family.iter().enumerate() {
                out.push_str("    \"");
                push_json_escaped(&mut out, fam);
                out.push_str("\": {\n");
                write_json_num_field(&mut out, 6, "opt_in_attempts", stats.opt_in_attempts, true);
                write_json_num_field(&mut out, 6, "clean_successes", stats.clean_successes, true);
                write_json_num_field(
                    &mut out,
                    6,
                    "recovered_to_stock",
                    stats.recovered_to_stock,
                    true,
                );
                write_json_num_field(
                    &mut out,
                    6,
                    "blocked_by_precondition",
                    stats.blocked_by_precondition,
                    true,
                );
                write_json_num_field(
                    &mut out,
                    6,
                    "unrecovered_failures",
                    stats.unrecovered_failures,
                    true,
                );
                write_json_num_field(
                    &mut out,
                    6,
                    "interrupted_resumes",
                    stats.interrupted_resumes,
                    true,
                );
                write_json_num_field(
                    &mut out,
                    6,
                    "hardware_attested_count",
                    stats.hardware_attested_count,
                    false,
                );
                out.push_str("    }");
                write_comma_nl(&mut out, idx + 1 < self.per_family.len());
            }
            out.push_str("  },\n");
        }

        write_json_str_field(&mut out, 2, "summary", &self.summary, false);
        out.push_str("}\n");
        out
    }

    /// Renders a Markdown summary suitable for public-beta release & status reports.
    pub fn to_markdown(&self) -> String {
        let mut out = String::with_capacity(512);
        let _ = writeln!(
            out,
            "# RomPilot Public Beta Success Ledger (`{}`)",
            self.schema_version
        );
        let _ = writeln!(out);
        let _ = writeln!(out, "- Opt-in records: {}", self.opt_in_records);
        let _ = writeln!(out, "- Clean successes: {}", self.clean_successes);
        let _ = writeln!(out, "- Recovered to stock: {}", self.recovered_to_stock);
        let _ = writeln!(
            out,
            "- Precondition blocked: {}",
            self.blocked_by_precondition
        );
        let _ = writeln!(out, "- Unrecovered failures: {}", self.unrecovered_failures);
        let _ = writeln!(out, "- Interrupted & resumed: {}", self.interrupted_resumes);
        let _ = writeln!(
            out,
            "- Clean success rate (executed runs): {}",
            self.success_rate_display
        );
        let _ = writeln!(
            out,
            "- Hardware tested units: {} (simulator-only records: {})",
            self.hardware_tested_units, self.simulator_only_records
        );
        let _ = writeln!(
            out,
            "- P0 incident freeze triggered: {}",
            self.p0_incident_triggered
        );
        out
    }
}

/// Incident severity tiers from `docs/guides/v0.9-incident-playbook.md`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum IncidentSeverity {
    P0,
    P1,
    P2,
}

impl IncidentSeverity {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::P0 => "P0",
            Self::P1 => "P1",
            Self::P2 => "P2",
        }
    }
}

/// Consent-gated request for building a redacted Incident Playbook triage draft.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IncidentTriageRequest {
    pub opt_in_consented: bool,
    pub severity: IncidentSeverity,
    pub app_version: String,
    pub host_os: String,
    pub device_family: String,
    pub codename: String,
    pub bootloader_unlocked: Option<bool>,
    pub failing_step: String,
    pub symptom: String,
    #[serde(default)]
    pub sensitive_tokens: Vec<String>,
}

/// Offline, scrubbed Incident Playbook draft enforcing S7 never-relock and P0 freeze rules.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IncidentTriageReport {
    pub schema_version: String,
    pub opt_in_consented: bool,
    pub offline_only: bool,
    pub severity: IncidentSeverity,
    pub freeze_recipe_recommended: bool,
    pub never_relock_bootloader_rule: String,
    pub safe_recovery_steps: Vec<String>,
    pub app_version: String,
    pub host_os: String,
    pub device_family: String,
    pub codename: String,
    pub bootloader_unlocked: Option<bool>,
    pub failing_step: String,
    pub symptom: String,
    pub scrubbed: bool,
    pub summary: String,
    pub markdown: String,
    pub json: String,
}

/// Builds an offline, redacted incident triage report only when opt-in consent is granted.
pub fn build_incident_triage_report(
    req: &IncidentTriageRequest,
) -> Result<IncidentTriageReport, ProbeError> {
    if !req.opt_in_consented {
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
    let host_os = sanitize(&req.host_os, &mut scrubbed);
    let device_family = sanitize(&req.device_family, &mut scrubbed);
    let codename = sanitize(&req.codename, &mut scrubbed);
    let failing_step = sanitize(&req.failing_step, &mut scrubbed);
    let symptom = sanitize(&req.symptom, &mut scrubbed);

    let freeze_recipe_recommended = matches!(req.severity, IncidentSeverity::P0);
    let never_relock_bootloader_rule =
        "NEVER relock the bootloader while firmware or boot state is unhealthy (Safety Invariant S7)."
            .to_string();

    let mut safe_recovery_steps = Vec::new();
    if freeze_recipe_recommended {
        safe_recovery_steps.push(
            "FREEZE RECOMMENDED (P0): Halt public-beta rollout for this recipe and check signing key revocation / min_bundle_version before retrying."
                .to_string(),
        );
    }
    safe_recovery_steps.push(never_relock_bootloader_rule.clone());
    safe_recovery_steps.push(
        "Stop ad-hoc commands; keep verified partition digests untouched (Invariants S3, S8)."
            .to_string(),
    );
    safe_recovery_steps.push(
        "Recover using your verified Lifeline stock image on disk (Invariant S4) or official vendor rescue guide."
            .to_string(),
    );

    let summary = format!(
        "Incident triage ({}, freeze_recipe={}): {} / {} at step '{}' (offline redacted).",
        req.severity.as_str(),
        freeze_recipe_recommended,
        device_family,
        codename,
        failing_step
    );

    let mut md = String::with_capacity(512);
    let _ = writeln!(
        md,
        "# RomPilot Incident Playbook Report (`{}`)",
        req.severity.as_str()
    );
    let _ = writeln!(md);
    let _ = writeln!(md, "- schema_version: `{INCIDENT_REPORT_SCHEMA_VERSION}`");
    let _ = writeln!(md, "- offline_only: true");
    let _ = writeln!(md, "- severity: {}", req.severity.as_str());
    let _ = writeln!(
        md,
        "- freeze_recipe_recommended: {freeze_recipe_recommended}"
    );
    let _ = writeln!(md, "- app_version: `{app_version}`");
    let _ = writeln!(md, "- host_os: `{host_os}`");
    let _ = writeln!(md, "- device_family: `{device_family}`");
    let _ = writeln!(md, "- codename: `{codename}`");
    let _ = writeln!(
        md,
        "- bootloader_unlocked: {}",
        req.bootloader_unlocked
            .map_or_else(|| "unknown".to_string(), |b| b.to_string())
    );
    let _ = writeln!(md, "- failing_step: `{failing_step}`");
    let _ = writeln!(md, "- symptom: {symptom}");
    let _ = writeln!(md, "- scrubbed: {scrubbed}");
    let _ = writeln!(md);
    let _ = writeln!(md, "## Immediate Safe Playbook Actions");
    for step in &safe_recovery_steps {
        let _ = writeln!(md, "- {step}");
    }

    let mut json = String::with_capacity(512);
    json.push_str("{\n");
    write_json_str_field(
        &mut json,
        2,
        "schema_version",
        INCIDENT_REPORT_SCHEMA_VERSION,
        true,
    );
    write_json_bool_field(&mut json, 2, "opt_in_consented", true, true);
    write_json_bool_field(&mut json, 2, "offline_only", true, true);
    write_json_str_field(&mut json, 2, "severity", req.severity.as_str(), true);
    write_json_bool_field(
        &mut json,
        2,
        "freeze_recipe_recommended",
        freeze_recipe_recommended,
        true,
    );
    write_json_str_field(
        &mut json,
        2,
        "never_relock_bootloader_rule",
        &never_relock_bootloader_rule,
        true,
    );
    write_json_str_array_field(
        &mut json,
        2,
        "safe_recovery_steps",
        &safe_recovery_steps,
        true,
    );
    write_json_str_field(&mut json, 2, "app_version", &app_version, true);
    write_json_str_field(&mut json, 2, "host_os", &host_os, true);
    write_json_str_field(&mut json, 2, "device_family", &device_family, true);
    write_json_str_field(&mut json, 2, "codename", &codename, true);
    write_json_str_field(&mut json, 2, "failing_step", &failing_step, true);
    write_json_str_field(&mut json, 2, "symptom", &symptom, true);
    write_json_bool_field(&mut json, 2, "scrubbed", scrubbed, false);
    json.push_str("}\n");

    Ok(IncidentTriageReport {
        schema_version: INCIDENT_REPORT_SCHEMA_VERSION.to_string(),
        opt_in_consented: true,
        offline_only: true,
        severity: req.severity,
        freeze_recipe_recommended,
        never_relock_bootloader_rule,
        safe_recovery_steps,
        app_version,
        host_os,
        device_family,
        codename,
        bootloader_unlocked: req.bootloader_unlocked,
        failing_step,
        symptom,
        scrubbed,
        summary,
        markdown: md,
        json,
    })
}

/// Inputs evaluated by [`evaluate_ga_readiness`] before declaring `v1.0 General Availability`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GaReadinessInput {
    pub beta_report: BetaSuccessRateReport,
    pub registry_format_stable: bool,
    pub registry_format_version: String,
    pub auto_update_signature_verified: bool,
    pub external_audit_completed: bool,
    pub signing_secrets_configured: bool,
}

/// Fail-closed `v1.0 GA` exit-gate evaluation separating software checks from physical hardware readiness.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GaReadinessReport {
    pub schema_version: String,
    pub registry_format_version: String,
    pub registry_format_stable: bool,
    pub auto_update_signature_verified: bool,
    pub beta_window_opt_in_runs: usize,
    pub beta_window_unrecovered_bricks: usize,
    pub zero_unrecovered_bricks: bool,
    pub software_gates_passed: bool,
    pub hardware_tested_units: u32,
    pub hardware_beta_window_satisfied: bool,
    pub external_audit_completed: bool,
    pub signing_secrets_configured: bool,
    pub production_ga_ready: bool,
    pub blocking_reasons: Vec<String>,
    pub summary: String,
}

fn is_valid_stable_1x_format_version(raw: &str) -> bool {
    let mut parts = raw.split('.');
    let Some(major) = parts.next() else {
        return false;
    };
    let Some(minor) = parts.next() else {
        return false;
    };
    let Some(patch) = parts.next() else {
        return false;
    };
    if parts.next().is_some() {
        return false;
    }
    let valid_part = |p: &str| {
        !p.is_empty()
            && p.bytes().all(|b| b.is_ascii_digit())
            && (p.len() == 1 || !p.starts_with('0'))
    };
    major == "1" && valid_part(minor) && valid_part(patch)
}

/// Evaluates `v1.0 GA` release readiness (`roadmap.md` §3):
/// fails closed if the final beta window has zero executed installs, inconsistent counters,
/// any unrecovered brick (`unrecovered_failures > 0`), unstable/non-1.x.y registry schema,
/// unverified auto-update pipeline, `< 100` physical executed beta installs,
/// missing external audit, or missing maintainer release signing secrets.
pub fn evaluate_ga_readiness(input: &GaReadinessInput) -> GaReadinessReport {
    let reg_ver_clean = scrub_diagnostic_text(input.registry_format_version.trim(), &[]);
    let registry_version_valid = is_valid_stable_1x_format_version(&reg_ver_clean);
    let registry_format_effective = input.registry_format_stable && registry_version_valid;

    let report = &input.beta_report;
    let total_outcomes = report
        .clean_successes
        .saturating_add(report.recovered_to_stock)
        .saturating_add(report.blocked_by_precondition)
        .saturating_add(report.unrecovered_failures);
    let executed_installs = report
        .clean_successes
        .saturating_add(report.recovered_to_stock)
        .saturating_add(report.unrecovered_failures);
    let per_family_unrecovered: usize = report
        .per_family
        .values()
        .map(|f| f.unrecovered_failures)
        .sum();
    let per_family_hardware_units: usize = report
        .per_family
        .values()
        .map(|f| f.hardware_attested_count)
        .sum();
    let per_family_attempts: usize = report.per_family.values().map(|f| f.opt_in_attempts).sum();
    let report_consistent = total_outcomes == report.opt_in_records
        && (report.hardware_tested_units as usize).saturating_add(report.simulator_only_records)
            == report.opt_in_records
        && per_family_attempts == report.opt_in_records
        && per_family_unrecovered == report.unrecovered_failures
        && per_family_hardware_units == report.hardware_tested_units as usize;

    let beta_window_has_runs = executed_installs > 0 && report.opt_in_records > 0;
    let zero_unrecovered_bricks = report_consistent
        && beta_window_has_runs
        && report.unrecovered_failures == 0
        && per_family_unrecovered == 0
        && !report.p0_incident_triggered;
    let software_gates_passed = registry_format_effective
        && input.auto_update_signature_verified
        && zero_unrecovered_bricks;
    let hardware_beta_window_satisfied = report_consistent
        && report.hardware_tested_units >= MIN_GA_HARDWARE_BETA_UNITS
        && executed_installs >= MIN_GA_HARDWARE_BETA_UNITS as usize
        && zero_unrecovered_bricks;
    let production_ga_ready = software_gates_passed
        && hardware_beta_window_satisfied
        && input.external_audit_completed
        && input.signing_secrets_configured;

    let mut blocking_reasons = Vec::new();
    if !registry_format_effective {
        blocking_reasons.push(
            "Registry schema format is not locked to a verified stable 1.x.y contract.".to_string(),
        );
    }
    if !input.auto_update_signature_verified {
        blocking_reasons.push(
            "Signed auto-update manifest & Ed25519 anti-rollback verification has not passed."
                .to_string(),
        );
    }
    if !report_consistent {
        blocking_reasons.push(
            "CRITICAL (GA Exit Gate): BetaSuccessRateReport counters are internally inconsistent; failing closed."
                .to_string(),
        );
    } else if !beta_window_has_runs {
        blocking_reasons.push(
            "Final beta window contains 0 executed installs (blocked-only runs cannot satisfy zero-brick exit gate)."
                .to_string(),
        );
    } else if !zero_unrecovered_bricks {
        blocking_reasons.push(format!(
            "CRITICAL (GA Exit Gate): final beta window recorded {} unrecovered failure(s) (P0 freeze required until resolved).",
            report.unrecovered_failures.max(per_family_unrecovered)
        ));
    }
    if report.hardware_tested_units < MIN_GA_HARDWARE_BETA_UNITS {
        blocking_reasons.push(format!(
            "Physical hardware beta gate incomplete: {}/{} real opt-in units tested.",
            report.hardware_tested_units, MIN_GA_HARDWARE_BETA_UNITS
        ));
    }
    if !input.external_audit_completed {
        blocking_reasons.push(
            "Independent external human security audit of executor & trust path is pending."
                .to_string(),
        );
    }
    if !input.signing_secrets_configured {
        blocking_reasons.push(
            "Maintainer release signing & notarisation secrets (APPLE_*, WINDOWS_*, ROMPILOT_RELEASE_SIGNING_KEY) are not configured in this environment."
                .to_string(),
        );
    }

    let summary = if production_ga_ready {
        format!(
            "v1.0 GA READY: stable registry {} verified, signed auto-update verified, {} beta runs with 0 unrecovered bricks across {} hardware units, external audit & release secrets confirmed.",
            reg_ver_clean,
            report.opt_in_records,
            report.hardware_tested_units,
        )
    } else if software_gates_passed {
        format!(
            "v1.0 GA software gates PASSED (registry {}, signed updater verified, 0 unrecovered bricks across {} beta window runs); production GA remains BLOCKED on physical hardware ({}/{} units), external audit ({}), and signing secrets ({}).",
            reg_ver_clean,
            report.opt_in_records,
            report.hardware_tested_units,
            MIN_GA_HARDWARE_BETA_UNITS,
            input.external_audit_completed,
            input.signing_secrets_configured,
        )
    } else {
        format!(
            "v1.0 GA BLOCKED: {} blocking issue(s) (unrecovered bricks: {}, registry stable: {}, updater verified: {}).",
            blocking_reasons.len(),
            report.unrecovered_failures,
            registry_format_effective,
            input.auto_update_signature_verified,
        )
    };

    GaReadinessReport {
        schema_version: GA_READINESS_SCHEMA_VERSION.to_string(),
        registry_format_version: if reg_ver_clean.is_empty() {
            "unknown".to_string()
        } else {
            reg_ver_clean
        },
        registry_format_stable: registry_format_effective,
        auto_update_signature_verified: input.auto_update_signature_verified,
        beta_window_opt_in_runs: report.opt_in_records,
        beta_window_unrecovered_bricks: report.unrecovered_failures,
        zero_unrecovered_bricks,
        software_gates_passed,
        hardware_tested_units: report.hardware_tested_units,
        hardware_beta_window_satisfied,
        external_audit_completed: input.external_audit_completed,
        signing_secrets_configured: input.signing_secrets_configured,
        production_ga_ready,
        blocking_reasons,
        summary,
    }
}

#[cfg(test)]
mod tests {
    use super::{
        build_incident_triage_report, BetaInstallLedger, BetaOutcomeInput, BetaOutcomeKind,
        IncidentSeverity, IncidentTriageRequest,
    };
    use crate::ProbeError;

    #[test]
    fn beta_ledger_requires_opt_in_and_tracks_hardware_honestly() {
        let mut ledger = BetaInstallLedger::new();
        let unconsented = BetaOutcomeInput {
            opt_in_consented: false,
            device_family: "pixel".to_string(),
            codename: "sim-pixel".to_string(),
            rom_project: "LineageOS".to_string(),
            rom_version: "24.0".to_string(),
            outcome: BetaOutcomeKind::CleanSuccess,
            resumed_from_interruption: false,
            hardware_attested: false,
        };
        assert!(matches!(
            ledger.record(&unconsented),
            Err(ProbeError::DiagnosticsOptInRequired)
        ));

        for idx in 0..95 {
            ledger
                .record(&BetaOutcomeInput {
                    opt_in_consented: true,
                    device_family: if idx % 3 == 0 {
                        "pixel"
                    } else if idx % 3 == 1 {
                        "motorola"
                    } else {
                        "one_plus_global"
                    }
                    .to_string(),
                    codename: "sim-beta".to_string(),
                    rom_project: "LineageOS".to_string(),
                    rom_version: "24.0".to_string(),
                    outcome: BetaOutcomeKind::CleanSuccess,
                    resumed_from_interruption: idx % 10 == 0,
                    hardware_attested: false,
                })
                .expect("record consented clean run");
        }
        for _ in 0..5 {
            ledger
                .record(&BetaOutcomeInput {
                    opt_in_consented: true,
                    device_family: "pixel".to_string(),
                    codename: "sim-beta".to_string(),
                    rom_project: "LineageOS".to_string(),
                    rom_version: "24.0".to_string(),
                    outcome: BetaOutcomeKind::RecoveredToStock,
                    resumed_from_interruption: false,
                    hardware_attested: false,
                })
                .expect("record consented stock recovery");
        }

        let report = ledger.publish_report();
        assert_eq!(report.opt_in_records, 100);
        assert_eq!(report.clean_successes, 95);
        assert_eq!(report.recovered_to_stock, 5);
        assert_eq!(report.unrecovered_failures, 0);
        assert_eq!(report.success_rate_bps, 9500);
        assert_eq!(report.success_rate_display, "95.00%");
        assert_eq!(report.hardware_tested_units, 0);
        assert_eq!(report.simulator_only_records, 100);
        assert!(!report.p0_incident_triggered);
        assert!(report
            .to_pretty_json()
            .contains("\"success_rate_display\": \"95.00%\""));
        assert!(report.to_markdown().contains("Hardware tested units: 0"));
    }

    #[test]
    fn incident_triage_enforces_consent_p0_freeze_and_scrubs_secrets() {
        let mut req = IncidentTriageRequest {
            opt_in_consented: false,
            severity: IncidentSeverity::P0,
            app_version: "0.0.1".to_string(),
            host_os: "linux".to_string(),
            device_family: "motorola".to_string(),
            codename: "sim-moto".to_string(),
            bootloader_unlocked: Some(true),
            failing_step: "verify_boot".to_string(),
            symptom: "Boot loop on /home/bob/imgs/MOTOSERIAL99.img from [2001:db8::9]:5555"
                .to_string(),
            sensitive_tokens: vec!["MOTOSERIAL99".to_string()],
        };
        assert!(matches!(
            build_incident_triage_report(&req),
            Err(ProbeError::DiagnosticsOptInRequired)
        ));

        req.opt_in_consented = true;
        let report = build_incident_triage_report(&req).expect("consented triage succeeds");
        assert!(report.freeze_recipe_recommended);
        assert!(report.scrubbed);
        assert!(report.never_relock_bootloader_rule.contains("S7"));
        for leaked in ["bob", "MOTOSERIAL99", "2001:db8::9"] {
            assert!(!report.json.contains(leaked));
            assert!(!report.markdown.contains(leaked));
        }
    }

    #[test]
    fn ga_readiness_enforces_zero_brick_beta_window_and_honest_hardware_gate() {
        let mut ledger = BetaInstallLedger::new();
        for _ in 0..10 {
            ledger
                .record(&BetaOutcomeInput {
                    opt_in_consented: true,
                    device_family: "pixel".to_string(),
                    codename: "sim-beta".to_string(),
                    rom_project: "LineageOS".to_string(),
                    rom_version: "24.0".to_string(),
                    outcome: BetaOutcomeKind::CleanSuccess,
                    resumed_from_interruption: false,
                    hardware_attested: false,
                })
                .expect("record sim run");
        }
        let sim_only = super::evaluate_ga_readiness(&super::GaReadinessInput {
            beta_report: ledger.publish_report(),
            registry_format_stable: true,
            registry_format_version: "1.0.0".to_string(),
            auto_update_signature_verified: true,
            external_audit_completed: false,
            signing_secrets_configured: false,
        });
        assert!(sim_only.zero_unrecovered_bricks);
        assert!(sim_only.software_gates_passed);
        assert!(!sim_only.hardware_beta_window_satisfied);
        assert!(!sim_only.production_ga_ready);

        // One unrecovered brick flips zero-brick gate AND software_gates_passed to false.
        ledger
            .record(&BetaOutcomeInput {
                opt_in_consented: true,
                device_family: "pixel".to_string(),
                codename: "sim-beta".to_string(),
                rom_project: "LineageOS".to_string(),
                rom_version: "24.0".to_string(),
                outcome: BetaOutcomeKind::UnrecoveredFailure,
                resumed_from_interruption: false,
                hardware_attested: false,
            })
            .expect("record brick");
        let bricked = super::evaluate_ga_readiness(&super::GaReadinessInput {
            beta_report: ledger.publish_report(),
            registry_format_stable: true,
            registry_format_version: "1.0.0".to_string(),
            auto_update_signature_verified: true,
            external_audit_completed: true,
            signing_secrets_configured: true,
        });
        assert!(!bricked.zero_unrecovered_bricks);
        assert!(!bricked.software_gates_passed);
        assert!(!bricked.production_ga_ready);
        assert!(bricked
            .blocking_reasons
            .iter()
            .any(|msg| msg.contains("CRITICAL (GA Exit Gate)")));

        // 100 clean real hardware units + audit + secrets passes production GA readiness cleanly.
        let mut real_ledger = BetaInstallLedger::new();
        for _ in 0..100 {
            real_ledger
                .record(&BetaOutcomeInput {
                    opt_in_consented: true,
                    device_family: "pixel".to_string(),
                    codename: "bluejay".to_string(),
                    rom_project: "LineageOS".to_string(),
                    rom_version: "24.0".to_string(),
                    outcome: BetaOutcomeKind::CleanSuccess,
                    resumed_from_interruption: false,
                    hardware_attested: true,
                })
                .expect("record real unit");
        }
        let full_ga = super::evaluate_ga_readiness(&super::GaReadinessInput {
            beta_report: real_ledger.publish_report(),
            registry_format_stable: true,
            registry_format_version: "1.0.0".to_string(),
            auto_update_signature_verified: true,
            external_audit_completed: true,
            signing_secrets_configured: true,
        });
        assert!(full_ga.production_ga_ready);
        assert!(full_ga.blocking_reasons.is_empty());

        // 100 BlockedByPrecondition-only runs (0 executed installs) fail closed.
        let mut blocked_only = BetaInstallLedger::new();
        for _ in 0..100 {
            blocked_only
                .record(&BetaOutcomeInput {
                    opt_in_consented: true,
                    device_family: "pixel".to_string(),
                    codename: "sim-beta".to_string(),
                    rom_project: "LineageOS".to_string(),
                    rom_version: "24.0".to_string(),
                    outcome: BetaOutcomeKind::BlockedByPrecondition,
                    resumed_from_interruption: false,
                    hardware_attested: false,
                })
                .expect("record blocked");
        }
        let blocked_eval = super::evaluate_ga_readiness(&super::GaReadinessInput {
            beta_report: blocked_only.publish_report(),
            registry_format_stable: true,
            registry_format_version: "1.0.0".to_string(),
            auto_update_signature_verified: true,
            external_audit_completed: false,
            signing_secrets_configured: false,
        });
        assert!(!blocked_eval.zero_unrecovered_bricks);
        assert!(!blocked_eval.software_gates_passed);

        // Inconsistent counters in deserialized BetaSuccessRateReport fail closed.
        let mut tampered_report = real_ledger.publish_report();
        tampered_report.simulator_only_records = 999;
        let tampered_eval = super::evaluate_ga_readiness(&super::GaReadinessInput {
            beta_report: tampered_report,
            registry_format_stable: true,
            registry_format_version: "1.0.0".to_string(),
            auto_update_signature_verified: true,
            external_audit_completed: true,
            signing_secrets_configured: true,
        });
        assert!(!tampered_eval.zero_unrecovered_bricks);
        assert!(!tampered_eval.hardware_beta_window_satisfied);
        assert!(!tampered_eval.production_ga_ready);
    }
}
