use probe::{DeviceProfile, TransportMode};
use registry::Registry;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

fn synthetic_profile() -> DeviceProfile {
    let mut properties = BTreeMap::new();
    properties.insert("ro.product.device".to_string(), "sim-golden-01".to_string());
    properties.insert(
        "ro.product.model".to_string(),
        "RomPilot Golden Fixture".to_string(),
    );
    properties.insert("ro.boot.hardware.sku".to_string(), "SIM-GOLD".to_string());
    properties.insert("ro.serialno".to_string(), "[REDACTED]".to_string());

    DeviceProfile {
        codename: "sim-golden-01".to_string(),
        model: "RomPilot Golden Fixture".to_string(),
        sku: Some("SIM-GOLD".to_string()),
        android_version: Some("16".to_string()),
        security_patch: Some("2026-10-05".to_string()),
        bootloader_unlocked: Some(false),
        battery_percent: Some(85),
        ab_slots: Some(true),
        anti_rollback_index: None,
        transport_mode: TransportMode::WirelessAdb,
        properties,
    }
}

#[test]
fn unknown_device_verdict_matches_golden_file() {
    let profile = synthetic_profile();
    let verdict = verdict::evaluate(&profile, &Registry::empty());
    let actual = verdict
        .to_pretty_json()
        .expect("verdict should serialize to pretty JSON");

    let golden_path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("golden")
        .join("unknown_device.json");

    if std::env::var("UPDATE_GOLDEN").as_deref() == Ok("1") {
        if let Some(parent) = golden_path.parent() {
            fs::create_dir_all(parent).expect("failed to create golden directory");
        }
        fs::write(&golden_path, &actual).expect("failed to write golden file");
    }

    let expected = fs::read_to_string(&golden_path)
        .unwrap_or_else(|err| {
            panic!(
                "failed to read golden file {}: {err}",
                golden_path.display()
            )
        })
        .replace("\r\n", "\n");
    assert_eq!(actual, expected);
}
