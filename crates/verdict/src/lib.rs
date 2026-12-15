#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

use probe::DeviceProfile;
use registry::{
    BootloaderUnlockMethod, DeviceFamily, DeviceRecipe, Registry, RomEntry, SignatureStatus,
    TrustTier, UnlockPolicy,
};
use serde::{Deserialize, Serialize};

/// Single observable fact contributing to a compatibility [`Verdict`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceItem {
    pub source: String,
    pub key: String,
    pub value: String,
}

/// Fail-closed compatibility determination for a probed device against a registry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Verdict {
    Supported {
        evidence: Vec<EvidenceItem>,
    },
    NeedsPrerequisite {
        reason: String,
        prerequisites: Vec<String>,
        evidence: Vec<EvidenceItem>,
    },
    UnlockBlocked {
        reason: String,
        evidence: Vec<EvidenceItem>,
    },
    NoVerifiedRom {
        reason: String,
        evidence: Vec<EvidenceItem>,
    },
    UnknownDevice {
        reason: String,
        evidence: Vec<EvidenceItem>,
    },
    Unverified {
        reason: String,
        evidence: Vec<EvidenceItem>,
    },
}

/// Structured "Why" explanation for UI presentation alongside matched recipe metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OracleAssessment {
    pub verdict: Verdict,
    pub verdict_kind: String,
    pub headline: String,
    pub why_summary: String,
    pub prerequisites: Vec<String>,
    pub next_steps: Vec<String>,
    pub safety_notes: Vec<String>,
    pub registry_verified: bool,
    pub registry_key_id: Option<String>,
    pub matched_recipe: Option<DeviceRecipe>,
    pub device_family: DeviceFamily,
    pub unlock_method: BootloaderUnlockMethod,
    pub hardware_attested: bool,
    pub experimental: bool,
}

impl Verdict {
    /// Returns the stable variant label for UI display and error reporting.
    pub fn kind_label(&self) -> &'static str {
        match self {
            Self::Supported { .. } => "Supported",
            Self::NeedsPrerequisite { .. } => "NeedsPrerequisite",
            Self::UnlockBlocked { .. } => "UnlockBlocked",
            Self::NoVerifiedRom { .. } => "NoVerifiedRom",
            Self::UnknownDevice { .. } => "UnknownDevice",
            Self::Unverified { .. } => "Unverified",
        }
    }

    /// Returns a human-readable explanation for this verdict.
    pub fn reason(&self) -> &str {
        match self {
            Self::Supported { .. } => {
                "Device matches a verified recipe and satisfies all checked prerequisites."
            }
            Self::NeedsPrerequisite { reason, .. }
            | Self::UnlockBlocked { reason, .. }
            | Self::NoVerifiedRom { reason, .. }
            | Self::UnknownDevice { reason, .. }
            | Self::Unverified { reason, .. } => reason.as_str(),
        }
    }

    /// Returns the ordered evidence slice recorded while evaluating this verdict.
    pub fn evidence(&self) -> &[EvidenceItem] {
        match self {
            Self::Supported { evidence }
            | Self::NeedsPrerequisite { evidence, .. }
            | Self::UnlockBlocked { evidence, .. }
            | Self::NoVerifiedRom { evidence, .. }
            | Self::UnknownDevice { evidence, .. }
            | Self::Unverified { evidence, .. } => evidence.as_slice(),
        }
    }

    /// Serializes this verdict as pretty-printed JSON with a trailing newline.
    pub fn to_pretty_json(&self) -> Result<String, serde_json::Error> {
        let mut json = serde_json::to_string_pretty(self)?;
        json.push('\n');
        Ok(json)
    }
}

/// Evaluates whether `profile` is supported by `registry` and returns a complete [`OracleAssessment`].
pub fn assess(profile: &DeviceProfile, registry: &Registry) -> OracleAssessment {
    let verdict = evaluate(profile, registry);
    let matched_recipe = if registry.signature_status() == SignatureStatus::Verified
        && fastboot_identity_mismatch(profile).is_none()
    {
        registry
            .find_matching(&profile.codename, &profile.model, profile.sku.as_deref())
            .cloned()
    } else {
        None
    };

    let (headline, prerequisites, next_steps) = match &verdict {
        Verdict::Supported { .. } => (
            format!(
                "Supported: {} ({}) is eligible for verified ROM installation",
                profile.model, profile.codename
            ),
            Vec::new(),
            vec![
                "Choose a signed ROM entry from the verified recipe below.".to_string(),
                "Future v0.3 Vault / v0.5 Lifeline steps will download and verify a stock restore image before flashing over USB.".to_string(),
            ],
        ),
        Verdict::NeedsPrerequisite { prerequisites, .. } => (
            format!(
                "Action needed before flashing {} ({})",
                profile.model, profile.codename
            ),
            prerequisites.clone(),
            vec![
                "Resolve each prerequisite listed above, then re-scan the device.".to_string(),
                "Do not attempt flashing until battery >= 60%, anti-rollback floor, and bootloader unlock prerequisites are satisfied.".to_string(),
            ],
        ),
        Verdict::UnlockBlocked { .. } => (
            format!(
                "Bootloader unlock blocked on {} ({})",
                profile.model, profile.codename
            ),
            Vec::new(),
            vec![
                "Stop: RomPilot does not bypass carrier locks, OEM unlock restrictions, or FRP (invariant S10).".to_string(),
                "Only proceed if the vendor officially unlocks this exact variant.".to_string(),
            ],
        ),
        Verdict::NoVerifiedRom { .. } => (
            format!(
                "No verified ROM build listed for {} ({})",
                profile.model, profile.codename
            ),
            Vec::new(),
            vec![
                "Device identity matched a signed recipe, but zero verified ROM entries exist yet.".to_string(),
                "Wait for a signed registry update with a SHA-256 verified build (invariant S3).".to_string(),
            ],
        ),
        Verdict::UnknownDevice { .. } => (
            format!(
                "Refused (Unknown / Unverified): {} ({})",
                profile.model, profile.codename
            ),
            Vec::new(),
            vec![
                "Fail-closed refusal: RomPilot never flashes a device without a signature-verified exact codename, model, and SKU match (invariants S1, S2).".to_string(),
                "Load a valid signed registry bundle or check whether this device variant is supported.".to_string(),
            ],
        ),
        Verdict::Unverified { .. } => (
            format!(
                "Unverified override: {} ({}) is NOT Supported for production flashing",
                profile.model, profile.codename
            ),
            Vec::new(),
            vec![
                "Rebuild without dev-key-override and supply a registry bundle signed by a compiled-in pinned production key.".to_string(),
                "Fail-closed guarantee: an unpinned development key override can inspect compatibility only and never yields Verdict::Supported.".to_string(),
            ],
        ),
    };

    let safety_notes = vec![
        "Invariants S1/S2: Exact codename, model, and SKU must match a verified recipe in both Android and fastboot.".to_string(),
        "Invariant S3/S11: Only SHA-256 verified ROMs and typed recipe actions are permitted; no shell commands from registry data.".to_string(),
        "Invariant S7/S10: RomPilot never automatically relocks bootloaders or bypasses carrier/OEM/FRP locks.".to_string(),
    ];

    let (device_family, unlock_method, hardware_attested, experimental) =
        if let Some(recipe) = &matched_recipe {
            (
                recipe.family,
                recipe.unlock_method,
                recipe.hardware_attestation.hardware_attested,
                recipe.hardware_attestation.experimental,
            )
        } else {
            (
                DeviceFamily::default(),
                BootloaderUnlockMethod::default(),
                false,
                true,
            )
        };

    OracleAssessment {
        verdict_kind: verdict.kind_label().to_string(),
        why_summary: verdict.reason().to_string(),
        verdict,
        headline,
        prerequisites,
        next_steps,
        safety_notes,
        registry_verified: registry.signature_status() == SignatureStatus::Verified
            && registry.trust_tier() != Some(TrustTier::CustomKeyUnpinned),
        registry_key_id: registry.key_id().map(str::to_string),
        matched_recipe,
        device_family,
        unlock_method,
        hardware_attested,
        experimental,
    }
}

/// Evaluates whether `profile` is supported by `registry`, failing closed on any gap.
pub fn evaluate(profile: &DeviceProfile, registry: &Registry) -> Verdict {
    let mut evidence = collect_baseline_evidence(profile, registry);

    if let Some(key_id) = registry.key_id() {
        evidence.push(EvidenceItem {
            source: "registry".to_string(),
            key: "key_id".to_string(),
            value: key_id.to_string(),
        });
    }

    if registry.signature_status() != SignatureStatus::Verified {
        return Verdict::UnknownDevice {
            reason: "Device registry signature is unverified; failing closed.".to_string(),
            evidence,
        };
    }

    if registry.trust_tier() == Some(TrustTier::CustomKeyUnpinned) {
        return Verdict::Unverified {
            reason: "Registry bundle used an unpinned dev-key-override key; production trust requires a compiled-in pinned key and never reports Supported.".to_string(),
            evidence,
        };
    }

    if profile.codename.trim().is_empty() || profile.model.trim().is_empty() {
        return Verdict::UnknownDevice {
            reason: "Device codename or model is empty; failing closed.".to_string(),
            evidence,
        };
    }

    if let Some(fb_prod) = profile.properties.get("fastboot.product") {
        evidence.push(EvidenceItem {
            source: "fastboot".to_string(),
            key: "product".to_string(),
            value: fb_prod.clone(),
        });
    }
    if let Some(fb_var) = profile.properties.get("fastboot.variant") {
        evidence.push(EvidenceItem {
            source: "fastboot".to_string(),
            key: "variant".to_string(),
            value: fb_var.clone(),
        });
    }

    if let Some(mismatch_reason) = fastboot_identity_mismatch(profile) {
        return Verdict::UnknownDevice {
            reason: mismatch_reason,
            evidence,
        };
    }

    let sku = profile.sku.as_deref();
    let Some(recipe) = registry.find_matching(&profile.codename, &profile.model, sku) else {
        let reason = describe_identity_refusal(profile, registry, &mut evidence);
        return Verdict::UnknownDevice { reason, evidence };
    };

    evidence.push(EvidenceItem {
        source: "registry".to_string(),
        key: "matched_recipe".to_string(),
        value: recipe.codename.clone(),
    });

    if recipe.family != DeviceFamily::Pixel {
        let family_label = match recipe.family {
            DeviceFamily::Pixel => "pixel",
            DeviceFamily::Motorola => "motorola",
            DeviceFamily::OnePlusGlobal => "one_plus_global",
        };
        let unlock_label = match recipe.unlock_method {
            BootloaderUnlockMethod::FastbootFlashingUnlock => "fastboot_flashing_unlock",
            BootloaderUnlockMethod::MotorolaOemUnlockKey => "motorola_oem_unlock_key",
        };
        evidence.push(EvidenceItem {
            source: "registry".to_string(),
            key: "device_family".to_string(),
            value: family_label.to_string(),
        });
        evidence.push(EvidenceItem {
            source: "registry".to_string(),
            key: "unlock_method".to_string(),
            value: unlock_label.to_string(),
        });
    }

    if let Some(refusal) = check_variant_constraints(profile, recipe, &mut evidence) {
        return refusal;
    }

    if profile.bootloader_unlocked != Some(true) {
        if let UnlockPolicy::Blocked { reason } = &recipe.unlock_policy {
            evidence.push(EvidenceItem {
                source: "registry".to_string(),
                key: "unlock_policy".to_string(),
                value: "blocked".to_string(),
            });
            return Verdict::UnlockBlocked {
                reason: reason.clone(),
                evidence,
            };
        }

        if profile
            .properties
            .get("ro.oem_unlock_supported")
            .map(String::as_str)
            == Some("0")
        {
            evidence.push(EvidenceItem {
                source: "probe".to_string(),
                key: "ro.oem_unlock_supported".to_string(),
                value: "0".to_string(),
            });
            return Verdict::UnlockBlocked {
                reason: "Device reports ro.oem_unlock_supported=0 while bootloader is locked; bootloader unlocking is blocked by vendor or carrier policy.".to_string(),
                evidence,
            };
        }

        if profile
            .properties
            .get("fastboot.unlock_ability")
            .map(|v| v.trim())
            == Some("0")
        {
            evidence.push(EvidenceItem {
                source: "fastboot".to_string(),
                key: "unlock_ability".to_string(),
                value: "0".to_string(),
            });
            return Verdict::UnlockBlocked {
                reason: "Fastboot reports unlock_ability=0 while bootloader is locked; bootloader unlocking is blocked by vendor or carrier policy (S10).".to_string(),
                evidence,
            };
        }
    }

    if recipe.roms.is_empty() {
        return Verdict::NoVerifiedRom {
            reason: format!(
                "Verified recipe for {} contains no verified ROM entries.",
                recipe.codename
            ),
            evidence,
        };
    }

    let mut prerequisites = Vec::new();
    if profile.bootloader_unlocked != Some(true) {
        if let UnlockPolicy::RequiresVendorApproval { reason } = &recipe.unlock_policy {
            evidence.push(EvidenceItem {
                source: "registry".to_string(),
                key: "unlock_policy".to_string(),
                value: "requires_vendor_approval".to_string(),
            });
            prerequisites.push(reason.clone());
        }
    }

    check_anti_rollback(&recipe.roms, profile, &mut prerequisites, &mut evidence);
    check_lock_and_battery(profile, &mut prerequisites);

    if !prerequisites.is_empty() {
        return Verdict::NeedsPrerequisite {
            reason: prerequisites.join(" "),
            prerequisites,
            evidence,
        };
    }

    Verdict::Supported { evidence }
}

fn check_variant_constraints(
    profile: &DeviceProfile,
    recipe: &DeviceRecipe,
    evidence: &mut Vec<EvidenceItem>,
) -> Option<Verdict> {
    let constraints = &recipe.variant_constraints;
    let found_region = ["ro.boot.hwc", "fastboot.hwc", "fastboot.region"]
        .into_iter()
        .find_map(|key| {
            profile
                .properties
                .get(key)
                .filter(|val| !val.trim().is_empty())
                .map(|val| (key, val))
        });

    if !constraints.allowed_regions.is_empty() {
        if let Some((key, hwc)) = found_region {
            evidence.push(EvidenceItem {
                source: if key.starts_with("fastboot.") {
                    "fastboot"
                } else {
                    "probe"
                }
                .to_string(),
                key: key.to_string(),
                value: hwc.clone(),
            });
            let trimmed = hwc.trim();
            if !constraints
                .allowed_regions
                .iter()
                .any(|allowed| allowed.eq_ignore_ascii_case(trimmed))
            {
                return Some(Verdict::UnknownDevice {
                    reason: format!(
                        "Hardware region '{hwc}' is outside verified allowed_regions {:?}; failing closed (S2).",
                        constraints.allowed_regions
                    ),
                    evidence: evidence.clone(),
                });
            }
        }
    }

    for key in [
        "ro.carrier",
        "ro.boot.carrier",
        "fastboot.carrier",
        "fastboot.ro.carrier",
        "fastboot.cid",
        "ro.boot.cid",
    ] {
        if let Some(val) = profile.properties.get(key) {
            let trimmed = val.trim();
            if constraints
                .blocked_carriers
                .iter()
                .any(|blocked| blocked.eq_ignore_ascii_case(trimmed))
            {
                let source = if key.starts_with("fastboot.") {
                    "fastboot"
                } else {
                    "probe"
                };
                let ev_key = key.strip_prefix("fastboot.").unwrap_or(key);
                evidence.push(EvidenceItem {
                    source: source.to_string(),
                    key: ev_key.to_string(),
                    value: val.clone(),
                });
                return Some(Verdict::UnlockBlocked {
                    reason: format!(
                        "Carrier/CID '{val}' ({key}) is permanently blocked from bootloader unlocking on '{}' (S10).",
                        recipe.codename
                    ),
                    evidence: evidence.clone(),
                });
            }
        }
    }

    for key in ["ro.boot.project_name", "fastboot.project_name"] {
        if let Some(val) = profile.properties.get(key) {
            let trimmed = val.trim();
            if constraints
                .blocked_project_ids
                .iter()
                .any(|blocked| blocked.eq_ignore_ascii_case(trimmed))
            {
                let source = if key.starts_with("fastboot.") {
                    "fastboot"
                } else {
                    "probe"
                };
                let ev_key = key.strip_prefix("fastboot.").unwrap_or(key);
                evidence.push(EvidenceItem {
                    source: source.to_string(),
                    key: ev_key.to_string(),
                    value: val.clone(),
                });
                return Some(Verdict::UnlockBlocked {
                    reason: format!(
                        "Project ID '{val}' ({key}) is a locked/unsupported regional variant on '{}' (S10).",
                        recipe.codename
                    ),
                    evidence: evidence.clone(),
                });
            }
        }
    }

    if !constraints.allowed_regions.is_empty() && found_region.is_none() {
        return Some(Verdict::UnknownDevice {
            reason: format!(
                "Hardware region (ro.boot.hwc / fastboot.hwc / fastboot.region) is absent for recipe requiring allowed_regions {:?}; failing closed (S1, S2).",
                constraints.allowed_regions
            ),
            evidence: evidence.clone(),
        });
    }

    None
}

fn fastboot_identity_mismatch(profile: &DeviceProfile) -> Option<String> {
    if let Some(fb_prod) = profile.properties.get("fastboot.product") {
        if fb_prod != &profile.codename {
            return Some(format!(
                "Fastboot product '{fb_prod}' disagrees with Android codename '{}'; failing closed (S2).",
                profile.codename
            ));
        }
    }
    if let (Some(fb_var), Some(sku)) = (
        profile.properties.get("fastboot.variant"),
        profile.sku.as_deref(),
    ) {
        if fb_var != sku {
            return Some(format!(
                "Fastboot variant '{fb_var}' disagrees with Android SKU '{sku}'; failing closed (S2)."
            ));
        }
    }
    if let (Some(fb_sku), Some(sku)) = (
        profile.properties.get("fastboot.hw-revision"),
        profile.sku.as_deref(),
    ) {
        if !fb_sku.trim().is_empty() && fb_sku != sku {
            return Some(format!(
                "Fastboot hw-revision '{fb_sku}' disagrees with Android SKU '{sku}'; failing closed (S2)."
            ));
        }
    }
    None
}

fn describe_identity_refusal(
    profile: &DeviceProfile,
    registry: &Registry,
    evidence: &mut Vec<EvidenceItem>,
) -> String {
    if let Some(candidate) = registry
        .recipes()
        .iter()
        .find(|r| r.codename == profile.codename)
    {
        if !candidate.models.iter().any(|m| m == &profile.model) {
            evidence.push(EvidenceItem {
                source: "registry".to_string(),
                key: "refusal_reason".to_string(),
                value: "model_mismatch".to_string(),
            });
            return format!(
                "Recipe for '{}' exists, but reported model '{}' is not in the verified model allowlist; failing closed (S2).",
                profile.codename, profile.model
            );
        }

        evidence.push(EvidenceItem {
            source: "registry".to_string(),
            key: "refusal_reason".to_string(),
            value: "sku_mismatch".to_string(),
        });
        let sku_label = profile.sku.as_deref().unwrap_or("<missing>");
        return format!(
            "Recipe for '{}' exists, but reported SKU '{}' does not match the verified SKU allowlist; failing closed (S2).",
            profile.codename, sku_label
        );
    }

    "No verified recipe matches the reported device identity.".to_string()
}

fn collect_baseline_evidence(profile: &DeviceProfile, registry: &Registry) -> Vec<EvidenceItem> {
    let status_label = match registry.signature_status() {
        SignatureStatus::Verified => "Verified",
        SignatureStatus::Unverified => "Unverified",
    };

    let mut evidence = vec![
        EvidenceItem {
            source: "registry".to_string(),
            key: "signature_status".to_string(),
            value: status_label.to_string(),
        },
        EvidenceItem {
            source: "probe".to_string(),
            key: "codename".to_string(),
            value: profile.codename.clone(),
        },
        EvidenceItem {
            source: "probe".to_string(),
            key: "model".to_string(),
            value: profile.model.clone(),
        },
    ];

    if let Some(sku) = &profile.sku {
        evidence.push(EvidenceItem {
            source: "probe".to_string(),
            key: "sku".to_string(),
            value: sku.clone(),
        });
    }
    if let Some(battery) = profile.battery_percent {
        evidence.push(EvidenceItem {
            source: "probe".to_string(),
            key: "battery_percent".to_string(),
            value: battery.to_string(),
        });
    }
    if let Some(unlocked) = profile.bootloader_unlocked {
        evidence.push(EvidenceItem {
            source: "probe".to_string(),
            key: "bootloader_unlocked".to_string(),
            value: unlocked.to_string(),
        });
    }
    if let Some(arb) = profile.anti_rollback_index {
        evidence.push(EvidenceItem {
            source: "probe".to_string(),
            key: "anti_rollback_index".to_string(),
            value: arb.to_string(),
        });
    }

    evidence
}

fn check_anti_rollback(
    roms: &[RomEntry],
    profile: &DeviceProfile,
    prerequisites: &mut Vec<String>,
    evidence: &mut Vec<EvidenceItem>,
) {
    let any_rom_allowed =
        roms.iter().any(
            |rom| match (rom.min_anti_rollback, profile.anti_rollback_index) {
                (None, _) => true,
                (Some(required), Some(current)) => current >= required,
                (Some(_), None) => false,
            },
        );

    if any_rom_allowed {
        return;
    }

    if let Some(min_required) = roms.iter().filter_map(|r| r.min_anti_rollback).min() {
        evidence.push(EvidenceItem {
            source: "registry".to_string(),
            key: "required_min_anti_rollback".to_string(),
            value: min_required.to_string(),
        });
        match profile.anti_rollback_index {
            Some(current) => prerequisites.push(format!(
                "Device anti-rollback index ({current}) is below required ({min_required})."
            )),
            None => prerequisites.push(format!(
                "Verify device anti-rollback index is at least {min_required} in fastboot."
            )),
        }
    }
}

fn check_lock_and_battery(profile: &DeviceProfile, prerequisites: &mut Vec<String>) {
    match profile.bootloader_unlocked {
        Some(true) => {}
        Some(false) => prerequisites.push("Unlock bootloader with user confirmation.".into()),
        None => prerequisites.push("Confirm bootloader unlock state in fastboot.".into()),
    }

    match profile.battery_percent {
        Some(level) if level >= 60 => {}
        Some(level) => prerequisites.push(format!("Battery at {level}%; at least 60% required.")),
        None => prerequisites.push("Verify battery level is at least 60%.".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::Verdict;
    use probe::{DeviceProfile, TransportMode};
    use registry::{
        BootloaderUnlockMethod, DeviceFamily, DeviceRecipe, EphemeralSigningKey,
        HardwareAttestation, RecipeActionKind, Registry, RomEntry, SignedRegistryBundle,
        UnlockPolicy, VariantConstraints,
    };
    use std::collections::BTreeMap;

    fn signed_test_registry(recipes: Vec<DeviceRecipe>) -> Registry {
        let signer = EphemeralSigningKey::from_seed([0x31; 32]);
        let bundle = SignedRegistryBundle::sign_with(
            "verdict-test-key",
            "2026-12-14T12:00:00Z",
            &recipes,
            &signer,
        )
        .expect("verdict test bundle signs");
        Registry::from_signed_bundle(&bundle, &signer.verifying_key())
            .expect("verdict test bundle verifies")
    }

    fn sim_profile() -> DeviceProfile {
        DeviceProfile {
            codename: "sim-device".to_string(),
            model: "RomPilot Sim Phone".to_string(),
            sku: Some("SIM-01".to_string()),
            android_version: Some("16".to_string()),
            security_patch: Some("2026-10-05".to_string()),
            bootloader_unlocked: Some(true),
            battery_percent: Some(85),
            ab_slots: Some(true),
            anti_rollback_index: Some(2),
            transport_mode: TransportMode::WirelessAdb,
            properties: BTreeMap::new(),
        }
    }

    fn sim_recipe(
        min_arb: Option<u64>,
        with_rom: bool,
        unlock_policy: UnlockPolicy,
    ) -> DeviceRecipe {
        let roms = if with_rom {
            vec![RomEntry {
                project: "SimOS".to_string(),
                version: "1.0".to_string(),
                sha256: "b".repeat(64),
                min_anti_rollback: min_arb,
                archive_filename: None,
                archive_bytes: None,
                boot_partitions: Vec::new(),
            }]
        } else {
            Vec::new()
        };

        DeviceRecipe {
            codename: "sim-device".to_string(),
            models: vec!["RomPilot Sim Phone".to_string()],
            skus: vec!["SIM-01".to_string()],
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

    #[test]
    fn unverified_registry_fails_closed() {
        let verdict = super::evaluate(&sim_profile(), &Registry::empty());
        assert_eq!(verdict.kind_label(), "UnknownDevice");
        assert!(!verdict.evidence().is_empty());
    }

    #[test]
    fn matching_recipe_without_roms_returns_no_verified_rom() {
        let registry = signed_test_registry(vec![sim_recipe(None, false, UnlockPolicy::Allowed)]);
        let verdict = super::evaluate(&sim_profile(), &registry);
        assert_eq!(verdict.kind_label(), "NoVerifiedRom");
    }

    #[test]
    fn anti_rollback_and_locked_bootloader_require_prerequisites() {
        let registry = signed_test_registry(vec![sim_recipe(Some(5), true, UnlockPolicy::Allowed)]);
        let mut profile = sim_profile();
        profile.bootloader_unlocked = Some(false);
        let verdict = super::evaluate(&profile, &registry);
        assert_eq!(verdict.kind_label(), "NeedsPrerequisite");
        if let Verdict::NeedsPrerequisite { prerequisites, .. } = verdict {
            assert_eq!(prerequisites.len(), 2);
        } else {
            panic!("expected NeedsPrerequisite verdict");
        }
    }

    #[test]
    fn blocked_unlock_policy_and_oem_unsupported_return_unlock_blocked() {
        let blocked_registry = signed_test_registry(vec![sim_recipe(
            Some(1),
            true,
            UnlockPolicy::Blocked {
                reason: "Carrier/vendor permanently blocks bootloader unlocking.".to_string(),
            },
        )]);
        let mut locked = sim_profile();
        locked.bootloader_unlocked = Some(false);
        let verdict = super::evaluate(&locked, &blocked_registry);
        assert_eq!(verdict.kind_label(), "UnlockBlocked");

        let allowed_registry =
            signed_test_registry(vec![sim_recipe(Some(1), true, UnlockPolicy::Allowed)]);
        locked
            .properties
            .insert("ro.oem_unlock_supported".to_string(), "0".to_string());
        let oem_blocked = super::evaluate(&locked, &allowed_registry);
        assert_eq!(oem_blocked.kind_label(), "UnlockBlocked");
    }

    #[test]
    fn fastboot_mismatch_and_sku_mismatch_fail_closed() {
        let registry = signed_test_registry(vec![sim_recipe(Some(1), true, UnlockPolicy::Allowed)]);

        let mut bad_sku = sim_profile();
        bad_sku.sku = Some("WRONG-SKU".to_string());
        let sku_verdict = super::evaluate(&bad_sku, &registry);
        assert_eq!(sku_verdict.kind_label(), "UnknownDevice");
        assert!(sku_verdict.reason().contains("SKU"));

        let mut bad_fastboot = sim_profile();
        bad_fastboot
            .properties
            .insert("fastboot.product".to_string(), "other-board".to_string());
        let fb_verdict = super::evaluate(&bad_fastboot, &registry);
        assert_eq!(fb_verdict.kind_label(), "UnknownDevice");
        assert!(fb_verdict.reason().contains("Fastboot product"));
    }

    #[test]
    fn satisfied_verified_device_returns_supported_and_assessment() {
        let registry = signed_test_registry(vec![sim_recipe(Some(2), true, UnlockPolicy::Allowed)]);
        let assessment = super::assess(&sim_profile(), &registry);
        assert_eq!(assessment.verdict_kind, "Supported");
        assert!(assessment.registry_verified);
        assert!(assessment.matched_recipe.is_some());
        assert_eq!(assessment.device_family, DeviceFamily::Pixel);
        assert_eq!(
            assessment.unlock_method,
            BootloaderUnlockMethod::FastbootFlashingUnlock
        );
        assert!(!assessment.hardware_attested);
        assert!(assessment.experimental);
        assert!(!assessment.headline.is_empty());
        assert!(!assessment.safety_notes.is_empty());
    }

    #[test]
    fn fleet_variant_constraints_and_unlock_ability_fail_closed() {
        let mut moto = sim_recipe(Some(1), true, UnlockPolicy::Allowed);
        moto.family = DeviceFamily::Motorola;
        moto.unlock_method = BootloaderUnlockMethod::MotorolaOemUnlockKey;
        moto.variant_constraints = VariantConstraints {
            blocked_carriers: vec!["vzw".to_string(), "att".to_string()],
            allowed_regions: vec!["NA".to_string(), "EU".to_string()],
            blocked_project_ids: vec!["SIM_MOTO_TMO".to_string()],
        };
        let registry = signed_test_registry(vec![moto]);

        // Absent ro.boot.hwc/fastboot.hwc must fail closed when allowed_regions is configured (P1-1).
        let absent_region = sim_profile();
        let absent_verdict = super::evaluate(&absent_region, &registry);
        assert_eq!(absent_verdict.kind_label(), "UnknownDevice");
        assert!(absent_verdict.reason().contains("Hardware region"));

        let mut vzw_profile = sim_profile();
        vzw_profile
            .properties
            .insert("ro.carrier".to_string(), "VZW".to_string());
        let vzw_verdict = super::evaluate(&vzw_profile, &registry);
        assert_eq!(vzw_verdict.kind_label(), "UnlockBlocked");

        let mut bad_region = sim_profile();
        bad_region
            .properties
            .insert("ro.boot.hwc".to_string(), "CN".to_string());
        let region_verdict = super::evaluate(&bad_region, &registry);
        assert_eq!(region_verdict.kind_label(), "UnknownDevice");

        let mut locked_ability = sim_profile();
        locked_ability.bootloader_unlocked = Some(false);
        locked_ability
            .properties
            .insert("ro.boot.hwc".to_string(), "NA".to_string());
        locked_ability
            .properties
            .insert("fastboot.unlock_ability".to_string(), "0".to_string());
        let ability_verdict = super::evaluate(&locked_ability, &registry);
        assert_eq!(ability_verdict.kind_label(), "UnlockBlocked");

        let mut ok_profile = sim_profile();
        ok_profile
            .properties
            .insert("ro.carrier".to_string(), "retus".to_string());
        ok_profile
            .properties
            .insert("ro.boot.hwc".to_string(), "NA".to_string());
        let ok_assess = super::assess(&ok_profile, &registry);
        assert_eq!(ok_assess.verdict_kind, "Supported");
        assert_eq!(ok_assess.device_family, DeviceFamily::Motorola);
        assert_eq!(
            ok_assess.unlock_method,
            BootloaderUnlockMethod::MotorolaOemUnlockKey
        );

        let mut fastboot_hw_rev_mismatch = ok_profile;
        fastboot_hw_rev_mismatch
            .properties
            .insert("fastboot.hw-revision".to_string(), "WRONG-SKU".to_string());
        let fb_sku_verdict = super::evaluate(&fastboot_hw_rev_mismatch, &registry);
        assert_eq!(fb_sku_verdict.kind_label(), "UnknownDevice");
    }

    #[test]
    fn custom_key_override_trust_policy_behavior() {
        let signer = registry::EphemeralSigningKey::from_seed([0x66; 32]);
        let recipe = registry::DeviceRecipe {
            codename: "sim-device".to_string(),
            models: vec!["RomPilot Sim Phone".to_string()],
            skus: vec!["SIM-01".to_string()],
            roms: vec![registry::RomEntry {
                project: "SimOS".to_string(),
                version: "1.0".to_string(),
                sha256: "a".repeat(64),
                min_anti_rollback: None,
                archive_filename: None,
                archive_bytes: None,
                boot_partitions: Vec::new(),
            }],
            actions: vec![registry::RecipeActionKind::FlashPartition],
            unlock_policy: registry::UnlockPolicy::Allowed,
            stock_restore: None,
            family: registry::DeviceFamily::Pixel,
            unlock_method: registry::BootloaderUnlockMethod::FastbootFlashingUnlock,
            variant_constraints: registry::VariantConstraints::default(),
            hardware_attestation: registry::HardwareAttestation::default(),
            format_version: None,
        };
        let bundle = registry::SignedRegistryBundle::sign_with(
            "dev-override-key",
            "2026-12-15T00:00:00Z",
            &[recipe],
            &signer,
        )
        .expect("bundle signs");
        let policy = registry::RegistryTrustPolicy {
            allow_unpinned_custom_key: true,
            current_time_utc: Some("2026-12-15T01:00:00Z".to_string()),
            ..registry::RegistryTrustPolicy::default()
        };
        let res = registry::Registry::from_signed_bundle_with_policy(
            &bundle.to_pretty_json().expect("json"),
            Some(&signer.verifying_key().to_hex()),
            &policy,
        );

        #[cfg(not(feature = "dev-key-override"))]
        {
            assert!(matches!(
                res,
                Err(registry::RegistryError::UntrustedKey(ref kid)) if kid == "dev-override-key"
            ));
        }

        #[cfg(feature = "dev-key-override")]
        {
            let (override_reg, tier) = res.expect("dev-key-override parses bundle");
            assert_eq!(tier, registry::TrustTier::CustomKeyUnpinned);

            let assessment = super::assess(&sim_profile(), &override_reg);
            assert_eq!(assessment.verdict_kind, "Unverified");
            assert!(!assessment.registry_verified);
            assert!(matches!(
                assessment.verdict,
                super::Verdict::Unverified { .. }
            ));
        }
    }
}
