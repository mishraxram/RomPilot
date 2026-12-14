#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Cryptographic verification status of a loaded device recipe registry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SignatureStatus {
    Verified,
    Unverified,
}

/// Typed, non-shell actions permitted inside a device recipe (safety invariant S11).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RecipeActionKind {
    UnlockGuidance,
    FlashPartition,
    RebootBootloader,
    VerifyBoot,
}

/// Signed ROM artifact metadata bound to a [`DeviceRecipe`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RomEntry {
    pub project: String,
    pub version: String,
    pub sha256: String,
    pub min_anti_rollback: Option<u64>,
}

/// Curated, typed recipe describing compatible models, ROM entries, and actions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceRecipe {
    pub codename: String,
    pub models: Vec<String>,
    pub skus: Vec<String>,
    pub roms: Vec<RomEntry>,
    pub actions: Vec<RecipeActionKind>,
}

/// Validation or trust errors when inspecting registry data.
#[derive(Debug, Error)]
pub enum RegistryError {
    #[error("registry signature is unverified")]
    UnverifiedSignature,
    #[error("invalid device recipe: {0}")]
    InvalidRecipe(String),
}

impl DeviceRecipe {
    /// Validates structural invariants for a device recipe before evaluation.
    pub fn validate(&self) -> Result<(), RegistryError> {
        if self.codename.trim().is_empty() {
            return Err(RegistryError::InvalidRecipe(
                "codename must not be empty".to_string(),
            ));
        }
        if self.models.is_empty() || self.models.iter().any(|m| m.trim().is_empty()) {
            return Err(RegistryError::InvalidRecipe(
                "models must contain at least one non-empty entry".to_string(),
            ));
        }
        for rom in &self.roms {
            if rom.project.trim().is_empty() || rom.version.trim().is_empty() {
                return Err(RegistryError::InvalidRecipe(
                    "ROM entry project and version must not be empty".to_string(),
                ));
            }
            if !is_valid_sha256_hex(&rom.sha256) {
                return Err(RegistryError::InvalidRecipe(format!(
                    "ROM entry '{}' has invalid SHA-256 hex digest",
                    rom.project
                )));
            }
        }
        Ok(())
    }
}

/// In-memory device recipe store that refuses lookups unless verified.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Registry {
    signature_status: SignatureStatus,
    recipes: Vec<DeviceRecipe>,
}

impl Default for Registry {
    fn default() -> Self {
        Self::empty()
    }
}

impl Registry {
    /// Creates an empty, unverified registry that fails closed on all lookups.
    pub fn empty() -> Self {
        Self {
            signature_status: SignatureStatus::Unverified,
            recipes: Vec::new(),
        }
    }

    /// Creates a registry marked as signature-verified from pre-verified recipes.
    pub fn from_verified_recipes(recipes: Vec<DeviceRecipe>) -> Self {
        Self {
            signature_status: SignatureStatus::Verified,
            recipes,
        }
    }

    /// Returns the trust status of this registry instance.
    pub fn signature_status(&self) -> SignatureStatus {
        self.signature_status
    }

    /// Finds an exact recipe match for `codename`, `model`, and optional `sku`.
    ///
    /// Always returns `None` when [`SignatureStatus::Verified`] is not held.
    pub fn find_matching(
        &self,
        codename: &str,
        model: &str,
        sku: Option<&str>,
    ) -> Option<&DeviceRecipe> {
        if self.signature_status != SignatureStatus::Verified {
            return None;
        }
        if codename.trim().is_empty() || model.trim().is_empty() {
            return None;
        }

        self.recipes.iter().find(|recipe| {
            recipe.codename == codename
                && recipe.models.iter().any(|allowed| allowed == model)
                && sku_matches(&recipe.skus, sku)
        })
    }
}

fn sku_matches(allowed_skus: &[String], device_sku: Option<&str>) -> bool {
    if allowed_skus.is_empty() {
        return true;
    }
    match device_sku {
        Some(sku) if !sku.trim().is_empty() => allowed_skus.iter().any(|allowed| allowed == sku),
        _ => false,
    }
}

fn is_valid_sha256_hex(digest: &str) -> bool {
    digest.len() == 64
        && digest
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

#[cfg(test)]
mod tests {
    use super::{DeviceRecipe, RecipeActionKind, Registry};
    use super::{RegistryError, RomEntry, SignatureStatus};

    fn synthetic_recipe() -> DeviceRecipe {
        DeviceRecipe {
            codename: "sim-device".to_string(),
            models: vec!["RomPilot Sim Phone".to_string()],
            skus: vec!["SIM-01".to_string()],
            roms: vec![RomEntry {
                project: "SimOS".to_string(),
                version: "1.0".to_string(),
                sha256: "a".repeat(64),
                min_anti_rollback: Some(1),
            }],
            actions: vec![
                RecipeActionKind::UnlockGuidance,
                RecipeActionKind::FlashPartition,
                RecipeActionKind::VerifyBoot,
            ],
        }
    }

    #[test]
    fn empty_registry_is_unverified_and_returns_none() {
        let registry = Registry::empty();
        assert_eq!(registry.signature_status(), SignatureStatus::Unverified);
        assert!(registry
            .find_matching("sim-device", "RomPilot Sim Phone", Some("SIM-01"))
            .is_none());
    }

    #[test]
    fn verified_registry_enforces_exact_codename_model_and_sku() {
        let registry = Registry::from_verified_recipes(vec![synthetic_recipe()]);
        assert_eq!(registry.signature_status(), SignatureStatus::Verified);

        assert!(registry
            .find_matching("sim-device", "RomPilot Sim Phone", Some("SIM-01"))
            .is_some());
        assert!(registry
            .find_matching("other-device", "RomPilot Sim Phone", Some("SIM-01"))
            .is_none());
        assert!(registry
            .find_matching("sim-device", "Other Model", Some("SIM-01"))
            .is_none());
        assert!(registry
            .find_matching("sim-device", "RomPilot Sim Phone", Some("OTHER-SKU"))
            .is_none());
        assert!(registry
            .find_matching("sim-device", "RomPilot Sim Phone", None)
            .is_none());
    }

    #[test]
    fn recipe_validation_rejects_bad_sha256() {
        let mut bad = synthetic_recipe();
        bad.roms[0].sha256 = "not-a-hash".to_string();
        assert!(matches!(
            bad.validate(),
            Err(RegistryError::InvalidRecipe(_))
        ));
    }
}
