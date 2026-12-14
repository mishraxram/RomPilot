use probe::{DeviceProfile, TransportMode};
use registry::{
    DeviceRecipe, EphemeralSigningKey, RecipeActionKind, Registry, RomEntry, SignedRegistryBundle,
    UnlockPolicy,
};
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

fn signed_golden_registry(recipes: Vec<DeviceRecipe>) -> Registry {
    let mut seed = [0u8; 32];
    for (idx, byte) in seed.iter_mut().enumerate() {
        *byte = (idx as u8).wrapping_mul(11).wrapping_add(5);
    }
    let signer = EphemeralSigningKey::from_seed(seed);
    let bundle = SignedRegistryBundle::sign_with(
        "golden-test-key",
        "2026-12-14T00:00:00Z",
        &recipes,
        &signer,
    )
    .expect("golden recipe bundle should sign");
    Registry::from_signed_bundle(&bundle, &signer.verifying_key())
        .expect("golden recipe bundle should verify")
}

fn golden_recipe(with_rom: bool, unlock_policy: UnlockPolicy) -> DeviceRecipe {
    let roms = if with_rom {
        vec![RomEntry {
            project: "LineageOS".to_string(),
            version: "24.0-golden".to_string(),
            sha256: "c".repeat(64),
            min_anti_rollback: Some(2),
            archive_filename: None,
            archive_bytes: None,
            boot_partitions: Vec::new(),
        }]
    } else {
        Vec::new()
    };

    DeviceRecipe {
        codename: "sim-golden-01".to_string(),
        models: vec!["RomPilot Golden Fixture".to_string()],
        skus: vec!["SIM-GOLD".to_string()],
        roms,
        actions: vec![
            RecipeActionKind::UnlockGuidance,
            RecipeActionKind::FlashPartition,
            RecipeActionKind::VerifyBoot,
        ],
        unlock_policy,
        stock_restore: None,
    }
}

fn assert_matches_golden(name: &str, verdict: &verdict::Verdict) {
    let actual = verdict
        .to_pretty_json()
        .expect("verdict should serialize to pretty JSON");

    let golden_path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("golden")
        .join(name);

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
    assert_eq!(actual, expected, "golden mismatch for {name}");
}

#[test]
fn unknown_device_verdict_matches_golden_file() {
    let profile = synthetic_profile();
    let verdict = verdict::evaluate(&profile, &Registry::empty());
    assert_eq!(verdict.kind_label(), "UnknownDevice");
    assert_matches_golden("unknown_device.json", &verdict);
}

#[test]
fn supported_verdict_matches_golden_file() {
    let mut profile = synthetic_profile();
    profile.bootloader_unlocked = Some(true);
    profile.anti_rollback_index = Some(3);
    let registry = signed_golden_registry(vec![golden_recipe(true, UnlockPolicy::Allowed)]);
    let verdict = verdict::evaluate(&profile, &registry);
    assert_eq!(verdict.kind_label(), "Supported");
    assert_matches_golden("supported.json", &verdict);
}

#[test]
fn needs_prerequisite_verdict_matches_golden_file() {
    let mut profile = synthetic_profile();
    profile.battery_percent = Some(45);
    profile.anti_rollback_index = Some(1);
    let registry = signed_golden_registry(vec![golden_recipe(
        true,
        UnlockPolicy::RequiresVendorApproval {
            reason: "Request vendor bootloader unlock approval token.".to_string(),
        },
    )]);
    let verdict = verdict::evaluate(&profile, &registry);
    assert_eq!(verdict.kind_label(), "NeedsPrerequisite");
    assert_matches_golden("needs_prerequisite.json", &verdict);
}

#[test]
fn unlock_blocked_verdict_matches_golden_file() {
    let profile = synthetic_profile();
    let registry = signed_golden_registry(vec![golden_recipe(
        true,
        UnlockPolicy::Blocked {
            reason: "Bootloader unlocking is disabled on this carrier/OEM firmware.".to_string(),
        },
    )]);
    let verdict = verdict::evaluate(&profile, &registry);
    assert_eq!(verdict.kind_label(), "UnlockBlocked");
    assert_matches_golden("unlock_blocked.json", &verdict);
}

#[test]
fn no_verified_rom_verdict_matches_golden_file() {
    let mut profile = synthetic_profile();
    profile.bootloader_unlocked = Some(true);
    let registry = signed_golden_registry(vec![golden_recipe(false, UnlockPolicy::Allowed)]);
    let verdict = verdict::evaluate(&profile, &registry);
    assert_eq!(verdict.kind_label(), "NoVerifiedRom");
    assert_matches_golden("no_verified_rom.json", &verdict);
}

#[test]
fn wrong_codename_and_sku_fixtures_are_refused() {
    let registry = signed_golden_registry(vec![golden_recipe(true, UnlockPolicy::Allowed)]);

    let mut wrong_codename = synthetic_profile();
    wrong_codename.codename = "other-codename".to_string();
    let codename_verdict = verdict::evaluate(&wrong_codename, &registry);
    assert_eq!(codename_verdict.kind_label(), "UnknownDevice");
    assert_matches_golden("wrong_codename_refused.json", &codename_verdict);

    let mut wrong_sku = synthetic_profile();
    wrong_sku.sku = Some("CARRIER-LOCKED-99".to_string());
    let sku_verdict = verdict::evaluate(&wrong_sku, &registry);
    assert_eq!(sku_verdict.kind_label(), "UnknownDevice");
    assert_matches_golden("wrong_sku_refused.json", &sku_verdict);

    let mut fastboot_mismatch = synthetic_profile();
    fastboot_mismatch.properties.insert(
        "fastboot.product".to_string(),
        "mismatched-board".to_string(),
    );
    let fb_verdict = verdict::evaluate(&fastboot_mismatch, &registry);
    assert_eq!(fb_verdict.kind_label(), "UnknownDevice");
    assert_matches_golden("fastboot_mismatch_refused.json", &fb_verdict);
}
