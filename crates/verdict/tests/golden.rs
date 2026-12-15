use probe::{DeviceProfile, TransportMode};
use registry::{
    BootloaderUnlockMethod, DeviceFamily, DeviceRecipe, EphemeralSigningKey, HardwareAttestation,
    RecipeActionKind, Registry, RomEntry, SignedRegistryBundle, UnlockPolicy, VariantConstraints,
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
        family: DeviceFamily::Pixel,
        unlock_method: BootloaderUnlockMethod::FastbootFlashingUnlock,
        variant_constraints: VariantConstraints::default(),
        hardware_attestation: HardwareAttestation::default(),
        format_version: None,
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

fn motorola_golden_recipe() -> DeviceRecipe {
    DeviceRecipe {
        codename: "sim-moto-fleet".to_string(),
        models: vec!["RomPilot Sim Moto".to_string()],
        skus: vec!["SIM-MOTO-RETUS".to_string()],
        roms: vec![RomEntry {
            project: "SimOS-Fleet".to_string(),
            version: "24.0-sim".to_string(),
            sha256: "d".repeat(64),
            min_anti_rollback: Some(1),
            archive_filename: None,
            archive_bytes: None,
            boot_partitions: Vec::new(),
        }],
        actions: vec![
            RecipeActionKind::UnlockGuidance,
            RecipeActionKind::FlashPartition,
            RecipeActionKind::RebootBootloader,
            RecipeActionKind::VerifyBoot,
        ],
        unlock_policy: UnlockPolicy::Allowed,
        stock_restore: None,
        family: DeviceFamily::Motorola,
        unlock_method: BootloaderUnlockMethod::MotorolaOemUnlockKey,
        variant_constraints: VariantConstraints {
            blocked_carriers: vec!["vzw".to_string(), "att".to_string()],
            allowed_regions: vec!["NA".to_string(), "EU".to_string()],
            blocked_project_ids: Vec::new(),
        },
        hardware_attestation: HardwareAttestation::default(),
        format_version: None,
    }
}

fn oneplus_global_golden_recipe() -> DeviceRecipe {
    DeviceRecipe {
        codename: "sim-op-global".to_string(),
        models: vec!["RomPilot Sim OnePlus Global".to_string()],
        skus: vec!["SIM-OP-GLOBAL".to_string()],
        roms: vec![RomEntry {
            project: "SimOS-Fleet".to_string(),
            version: "24.0-sim".to_string(),
            sha256: "e".repeat(64),
            min_anti_rollback: Some(1),
            archive_filename: None,
            archive_bytes: None,
            boot_partitions: Vec::new(),
        }],
        actions: vec![
            RecipeActionKind::UnlockGuidance,
            RecipeActionKind::FlashPartition,
            RecipeActionKind::RebootBootloader,
            RecipeActionKind::VerifyBoot,
        ],
        unlock_policy: UnlockPolicy::Allowed,
        stock_restore: None,
        family: DeviceFamily::OnePlusGlobal,
        unlock_method: BootloaderUnlockMethod::FastbootFlashingUnlock,
        variant_constraints: VariantConstraints {
            blocked_carriers: vec!["tmo".to_string()],
            allowed_regions: vec!["GLOBAL".to_string(), "IN".to_string(), "EU".to_string()],
            blocked_project_ids: vec!["SIM_OP_TMO".to_string(), "SIM_OP_CN".to_string()],
        },
        hardware_attestation: HardwareAttestation::default(),
        format_version: None,
    }
}

#[test]
fn motorola_and_oneplus_fleet_verdicts_match_golden_files() {
    let registry = signed_golden_registry(vec![
        motorola_golden_recipe(),
        oneplus_global_golden_recipe(),
    ]);

    let mut moto_ok = synthetic_profile();
    moto_ok.codename = "sim-moto-fleet".to_string();
    moto_ok.model = "RomPilot Sim Moto".to_string();
    moto_ok.sku = Some("SIM-MOTO-RETUS".to_string());
    moto_ok.bootloader_unlocked = Some(true);
    moto_ok.anti_rollback_index = Some(2);
    moto_ok
        .properties
        .insert("ro.carrier".to_string(), "retus".to_string());
    moto_ok
        .properties
        .insert("ro.boot.hwc".to_string(), "NA".to_string());
    let moto_ok_verdict = verdict::evaluate(&moto_ok, &registry);
    assert_eq!(moto_ok_verdict.kind_label(), "Supported");
    assert_matches_golden("motorola_supported.json", &moto_ok_verdict);

    let mut moto_vzw = moto_ok.clone();
    moto_vzw.bootloader_unlocked = Some(false);
    moto_vzw
        .properties
        .insert("ro.carrier".to_string(), "vzw".to_string());
    let moto_blocked = verdict::evaluate(&moto_vzw, &registry);
    assert_eq!(moto_blocked.kind_label(), "UnlockBlocked");
    assert_matches_golden("motorola_carrier_blocked.json", &moto_blocked);

    let mut op_ok = synthetic_profile();
    op_ok.codename = "sim-op-global".to_string();
    op_ok.model = "RomPilot Sim OnePlus Global".to_string();
    op_ok.sku = Some("SIM-OP-GLOBAL".to_string());
    op_ok.bootloader_unlocked = Some(true);
    op_ok.anti_rollback_index = Some(2);
    op_ok.properties.insert(
        "ro.boot.project_name".to_string(),
        "SIM_OP_GLOBAL".to_string(),
    );
    op_ok
        .properties
        .insert("ro.boot.hwc".to_string(), "GLOBAL".to_string());
    let op_ok_verdict = verdict::evaluate(&op_ok, &registry);
    assert_eq!(op_ok_verdict.kind_label(), "Supported");
    assert_matches_golden("oneplus_global_supported.json", &op_ok_verdict);

    let mut op_tmo = op_ok;
    op_tmo.bootloader_unlocked = Some(false);
    op_tmo
        .properties
        .insert("ro.boot.project_name".to_string(), "SIM_OP_TMO".to_string());
    let op_blocked = verdict::evaluate(&op_tmo, &registry);
    assert_eq!(op_blocked.kind_label(), "UnlockBlocked");
    assert_matches_golden("oneplus_tmobile_blocked.json", &op_blocked);
}
