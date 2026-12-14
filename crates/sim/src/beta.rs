use crate::fleet::{
    base_ff_config, family_spec, setup_family_fixtures, FamilySpec, FleetTransportOpts,
    SimFleetTransport,
};
use crate::SIM_TOKEN_COUNTER;
use executor::first_flight::{execute_first_flight_install, FirstFlightOutcome};
use executor::ExecutionJournal;
use probe::{
    build_incident_triage_report, BetaInstallLedger, BetaOutcomeInput, BetaOutcomeKind,
    BetaSuccessRateReport, IncidentSeverity, IncidentTriageRequest, ProbeError,
};
use registry::{DeviceFamily, Registry};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::sync::atomic::Ordering;

/// Aggregate verification report for `v0.9 Public beta` in `crates/sim`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimPublicBetaSuiteReport {
    pub opt_in_requested: usize,
    pub ledger_report: BetaSuccessRateReport,
    pub unconsented_refusal_verified: bool,
    pub incident_playbook_verified: bool,
    pub p0_freeze_verified: bool,
    pub all_passed: bool,
    pub published_real_beta_count: u32,
    pub hardware_tested_units: u32,
    pub external_audit_completed: bool,
    pub summary: String,
}

struct FamilyFixture {
    spec: FamilySpec,
    registry: Registry,
    stock_dir: PathBuf,
    rom_dir: PathBuf,
}

/// Runs `opt_in_installs` (default 100) simulated opt-in beta runs across Pixel, Motorola, and
/// OnePlus Global alongside Incident Playbook & P0-freeze checks without touching real hardware.
pub fn run_sim_public_beta_suite(
    opt_in_installs: usize,
) -> Result<SimPublicBetaSuiteReport, String> {
    let target_runs = if opt_in_installs == 0 {
        100
    } else {
        opt_in_installs.min(500)
    };

    let seq = SIM_TOKEN_COUNTER.fetch_add(1, Ordering::Relaxed);
    let root_dir =
        std::env::temp_dir().join(format!("rompilot-sim-beta-{}-{seq}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root_dir);
    std::fs::create_dir_all(&root_dir).map_err(|e| e.to_string())?;

    let result = run_public_beta_in_dir(target_runs, &root_dir);
    let _ = std::fs::remove_dir_all(&root_dir);
    result
}

fn prepare_family_fixture(
    root_dir: &std::path::Path,
    family: DeviceFamily,
    label: &str,
) -> Result<FamilyFixture, String> {
    let spec = family_spec(family);
    let fam_dir = root_dir.join(label);
    let stock_dir = fam_dir.join("stock");
    let rom_dir = fam_dir.join("rom");
    std::fs::create_dir_all(&stock_dir).map_err(|e| e.to_string())?;
    std::fs::create_dir_all(&rom_dir).map_err(|e| e.to_string())?;
    let registry = setup_family_fixtures(&spec, &stock_dir, &rom_dir)?;
    Ok(FamilyFixture {
        spec,
        registry,
        stock_dir,
        rom_dir,
    })
}

fn run_public_beta_in_dir(
    target_runs: usize,
    root_dir: &std::path::Path,
) -> Result<SimPublicBetaSuiteReport, String> {
    let fixtures = [
        prepare_family_fixture(root_dir, DeviceFamily::Pixel, "pixel")?,
        prepare_family_fixture(root_dir, DeviceFamily::Motorola, "motorola")?,
        prepare_family_fixture(root_dir, DeviceFamily::OnePlusGlobal, "oneplus")?,
    ];

    let mut ledger = BetaInstallLedger::new();
    let unconsented_refusal_verified = matches!(
        ledger.record(&BetaOutcomeInput {
            opt_in_consented: false,
            device_family: "pixel".to_string(),
            codename: "sim-pixel-fleet".to_string(),
            rom_project: "SimOS-Fleet".to_string(),
            rom_version: "24.0-sim".to_string(),
            outcome: BetaOutcomeKind::CleanSuccess,
            resumed_from_interruption: false,
            hardware_attested: false,
        }),
        Err(ProbeError::DiagnosticsOptInRequired)
    );

    let journal_path = root_dir.join("beta-run-journal.json");

    for idx in 0..target_runs {
        let fix = &fixtures[idx % fixtures.len()];
        let family_label = match fix.spec.family {
            DeviceFamily::Pixel => "pixel",
            DeviceFamily::Motorola => "motorola",
            DeviceFamily::OnePlusGlobal => "one_plus_global",
        };
        let inject_drop = idx % 20 == 10;
        let inject_boot_fail = !inject_drop && idx % 33 == 32;
        let _ = std::fs::remove_file(&journal_path);

        let transport = SimFleetTransport::new(
            family_spec(fix.spec.family),
            FleetTransportOpts {
                start_locked: true,
                drop_next_sideload: inject_drop,
                fail_boot_after_write: inject_boot_fail,
                ..Default::default()
            },
        );
        let cfg = base_ff_config(&fix.spec, false, true, true);
        let first_out = execute_first_flight_install(
            &transport,
            &fix.registry,
            fix.spec.codename,
            fix.spec.model,
            Some(fix.spec.sku),
            &fix.stock_dir,
            &fix.rom_dir,
            &cfg,
            ExecutionJournal::default(),
            Some(&journal_path),
        )
        .map_err(|e| e.to_string())?;

        let (outcome_kind, resumed) = if inject_drop {
            if matches!(first_out, FirstFlightOutcome::Interrupted { .. }) {
                let saved =
                    ExecutionJournal::load_from_path(&journal_path).map_err(|e| e.to_string())?;
                let resumed_out = execute_first_flight_install(
                    &transport,
                    &fix.registry,
                    fix.spec.codename,
                    fix.spec.model,
                    Some(fix.spec.sku),
                    &fix.stock_dir,
                    &fix.rom_dir,
                    &cfg,
                    saved,
                    Some(&journal_path),
                )
                .map_err(|e| e.to_string())?;
                if matches!(resumed_out, FirstFlightOutcome::Installed { .. }) {
                    (BetaOutcomeKind::CleanSuccess, true)
                } else {
                    (BetaOutcomeKind::UnrecoveredFailure, true)
                }
            } else {
                (BetaOutcomeKind::UnrecoveredFailure, false)
            }
        } else {
            match first_out {
                FirstFlightOutcome::Installed { .. } => (BetaOutcomeKind::CleanSuccess, false),
                FirstFlightOutcome::RecoveredToStock { .. } => {
                    (BetaOutcomeKind::RecoveredToStock, false)
                }
                FirstFlightOutcome::DryRunValidated { .. }
                | FirstFlightOutcome::UnlockGuidanceRequired { .. }
                | FirstFlightOutcome::Refused { .. } => {
                    (BetaOutcomeKind::BlockedByPrecondition, false)
                }
                FirstFlightOutcome::Interrupted { .. } => {
                    (BetaOutcomeKind::UnrecoveredFailure, false)
                }
            }
        };

        ledger
            .record(&BetaOutcomeInput {
                opt_in_consented: true,
                device_family: family_label.to_string(),
                codename: fix.spec.codename.to_string(),
                rom_project: "SimOS-Fleet".to_string(),
                rom_version: "24.0-sim".to_string(),
                outcome: outcome_kind,
                resumed_from_interruption: resumed,
                hardware_attested: false,
            })
            .map_err(|e| e.to_string())?;
    }

    let ledger_report = ledger.publish_report();

    let mut incident_req = IncidentTriageRequest {
        opt_in_consented: false,
        severity: IncidentSeverity::P0,
        app_version: "0.0.1".to_string(),
        host_os: "sim-host".to_string(),
        device_family: "motorola".to_string(),
        codename: "sim-moto-fleet".to_string(),
        bootloader_unlocked: Some(true),
        failing_step: "verify_boot".to_string(),
        symptom:
            "Simulated P0 boot check loop on /home/betatester/BETASERIAL77.img via 10.0.0.22:5555"
                .to_string(),
        sensitive_tokens: vec!["BETASERIAL77".to_string()],
    };
    let incident_consent_refused = matches!(
        build_incident_triage_report(&incident_req),
        Err(ProbeError::DiagnosticsOptInRequired)
    );
    incident_req.opt_in_consented = true;
    let triage = build_incident_triage_report(&incident_req).map_err(|e| e.to_string())?;
    let p0_freeze_verified = triage.freeze_recipe_recommended
        && triage.never_relock_bootloader_rule.contains("S7")
        && ["betatester", "BETASERIAL77", "10.0.0.22"]
            .iter()
            .all(|s| !triage.json.contains(s) && !triage.markdown.contains(s));
    let incident_playbook_verified = incident_consent_refused && p0_freeze_verified;

    let all_passed = unconsented_refusal_verified
        && incident_playbook_verified
        && p0_freeze_verified
        && ledger_report.opt_in_records == target_runs
        && ledger_report.unrecovered_failures == 0
        && ledger_report.hardware_tested_units == 0;

    let summary = format!(
        "v0.9 Public Beta simulator passed {}/{} opt-in runs ({} clean, {} recovered to stock, {} unrecovered; clean rate {}; 0 real hardware beta installs yet).",
        ledger_report.opt_in_records,
        target_runs,
        ledger_report.clean_successes,
        ledger_report.recovered_to_stock,
        ledger_report.unrecovered_failures,
        ledger_report.success_rate_display,
    );

    Ok(SimPublicBetaSuiteReport {
        opt_in_requested: target_runs,
        ledger_report,
        unconsented_refusal_verified,
        incident_playbook_verified,
        p0_freeze_verified,
        all_passed,
        published_real_beta_count: 0,
        hardware_tested_units: 0,
        external_audit_completed: false,
        summary,
    })
}

#[cfg(test)]
mod tests {
    use super::run_sim_public_beta_suite;

    #[test]
    fn public_beta_hundred_sim_installs_publish_honest_success_rate_and_verify_playbook() {
        let report = run_sim_public_beta_suite(100).expect("v0.9 beta suite runs cleanly");
        assert!(report.all_passed);
        assert!(report.unconsented_refusal_verified);
        assert!(report.incident_playbook_verified);
        assert!(report.p0_freeze_verified);
        assert_eq!(report.opt_in_requested, 100);
        assert_eq!(report.ledger_report.opt_in_records, 100);
        assert_eq!(report.ledger_report.unrecovered_failures, 0);
        assert!(report.ledger_report.interrupted_resumes >= 4);
        assert!(report.ledger_report.recovered_to_stock >= 2);
        assert_eq!(report.ledger_report.hardware_tested_units, 0);
        assert_eq!(report.ledger_report.simulator_only_records, 100);
        assert_eq!(report.published_real_beta_count, 0);
        assert_eq!(report.hardware_tested_units, 0);
        assert!(!report.external_audit_completed);
    }
}
