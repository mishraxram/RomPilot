#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

use probe::DeviceProfile;
use registry::{Registry, RomEntry, SignatureStatus};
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
            | Self::UnknownDevice { reason, .. } => reason.as_str(),
        }
    }

    /// Returns the ordered evidence slice recorded while evaluating this verdict.
    pub fn evidence(&self) -> &[EvidenceItem] {
        match self {
            Self::Supported { evidence }
            | Self::NeedsPrerequisite { evidence, .. }
            | Self::UnlockBlocked { evidence, .. }
            | Self::NoVerifiedRom { evidence, .. }
            | Self::UnknownDevice { evidence, .. } => evidence.as_slice(),
        }
    }

    /// Serializes this verdict as pretty-printed JSON with a trailing newline.
    pub fn to_pretty_json(&self) -> Result<String, serde_json::Error> {
        let mut json = serde_json::to_string_pretty(self)?;
        json.push('\n');
        Ok(json)
    }
}

/// Evaluates whether `profile` is supported by `registry`, failing closed on any gap.
pub fn evaluate(profile: &DeviceProfile, registry: &Registry) -> Verdict {
    let mut evidence = collect_baseline_evidence(profile, registry);

    if registry.signature_status() != SignatureStatus::Verified {
        return Verdict::UnknownDevice {
            reason: "Device registry signature is unverified; failing closed.".to_string(),
            evidence,
        };
    }

    if profile.codename.trim().is_empty() || profile.model.trim().is_empty() {
        return Verdict::UnknownDevice {
            reason: "Device codename or model is empty; failing closed.".to_string(),
            evidence,
        };
    }

    let sku = profile.sku.as_deref();
    let Some(recipe) = registry.find_matching(&profile.codename, &profile.model, sku) else {
        return Verdict::UnknownDevice {
            reason: "No verified recipe matches the reported device identity.".to_string(),
            evidence,
        };
    };

    evidence.push(EvidenceItem {
        source: "registry".to_string(),
        key: "matched_recipe".to_string(),
        value: recipe.codename.clone(),
    });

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
    use registry::{DeviceRecipe, RecipeActionKind, Registry, RomEntry};
    use std::collections::BTreeMap;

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

    fn sim_recipe(min_arb: Option<u64>, with_rom: bool) -> DeviceRecipe {
        let roms = if with_rom {
            vec![RomEntry {
                project: "SimOS".to_string(),
                version: "1.0".to_string(),
                sha256: "b".repeat(64),
                min_anti_rollback: min_arb,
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
        let registry = Registry::from_verified_recipes(vec![sim_recipe(None, false)]);
        let verdict = super::evaluate(&sim_profile(), &registry);
        assert_eq!(verdict.kind_label(), "NoVerifiedRom");
    }

    #[test]
    fn anti_rollback_and_locked_bootloader_require_prerequisites() {
        let registry = Registry::from_verified_recipes(vec![sim_recipe(Some(5), true)]);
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
    fn satisfied_verified_device_returns_supported() {
        let registry = Registry::from_verified_recipes(vec![sim_recipe(Some(2), true)]);
        let verdict = super::evaluate(&sim_profile(), &registry);
        assert_eq!(verdict.kind_label(), "Supported");
        assert!(!verdict.reason().is_empty());
    }
}
