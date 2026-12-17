// SPDX-License-Identifier: GPL-3.0-only
//! The fixture is written by apps/android-scout (ScanTest), so this checks both sides agree.

#[test]
fn android_scout_report_parses() {
    let report: probe::ScoutReport =
        serde_json::from_str(include_str!("fixtures/android-scout.json")).unwrap();
    assert_eq!(report.schema_version, probe::report::SCOUT_SCHEMA_VERSION);
    assert!(report.redacted && !report.hardware_verified);
    assert_eq!(report.profile.battery_percent, None);
    assert_eq!(report.profile.ab_slots, Some(false));
}
