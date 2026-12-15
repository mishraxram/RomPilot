#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

#[cfg(all(feature = "dev-key-override", not(debug_assertions)))]
compile_error!("dev-key-override cannot be enabled in release builds (`not(debug_assertions)`)");

pub mod crypto;
pub mod pinned_keys;

#[cfg(any(test, feature = "test-signing"))]
pub use crypto::EphemeralSigningKey;
pub use crypto::{CryptoError, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use thiserror::Error;

/// Schema version required for signed registry bundles.
pub const REGISTRY_BUNDLE_SCHEMA_VERSION: &str = "rompilot.registry.v1";
/// Frozen stable major schema version for GA device recipes.
pub const STABLE_REGISTRY_FORMAT_MAJOR: u64 = 1;
/// Canonical stable GA recipe format string (`v1.0 GA`).
pub const STABLE_REGISTRY_FORMAT_VERSION: &str = "1.0.0";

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

/// Hardware device family determining carrier/region checks and unlock flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceFamily {
    #[default]
    Pixel,
    Motorola,
    OnePlusGlobal,
}

/// Bootloader unlock protocol required by a [`DeviceRecipe`] family.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BootloaderUnlockMethod {
    #[default]
    FastbootFlashingUnlock,
    MotorolaOemUnlockKey,
}

/// Carrier, regional, and project-ID restrictions enforced before unlocking or flashing (S2, S10).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct VariantConstraints {
    #[serde(default)]
    pub blocked_carriers: Vec<String>,
    #[serde(default)]
    pub allowed_regions: Vec<String>,
    #[serde(default)]
    pub blocked_project_ids: Vec<String>,
}

fn default_experimental() -> bool {
    true
}

/// Physical hardware attestation metadata for a device recipe (`roadmap.md` §3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HardwareAttestation {
    #[serde(default = "default_experimental")]
    pub experimental: bool,
    #[serde(default)]
    pub hardware_attested: bool,
    #[serde(default)]
    pub tested_units: u32,
    #[serde(default)]
    pub notes: String,
}

impl Default for HardwareAttestation {
    fn default() -> Self {
        Self {
            experimental: true,
            hardware_attested: false,
            tested_units: 0,
            notes: String::new(),
        }
    }
}

/// Vendor or carrier bootloader unlock policy recorded for a device recipe.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum UnlockPolicy {
    #[default]
    Allowed,
    RequiresVendorApproval {
        reason: String,
    },
    Blocked {
        reason: String,
    },
}

/// Signed ROM artifact metadata bound to a [`DeviceRecipe`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RomEntry {
    pub project: String,
    pub version: String,
    pub sha256: String,
    pub min_anti_rollback: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub archive_filename: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub archive_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub boot_partitions: Vec<StockPartitionImage>,
}

/// Signed stock partition image descriptor used by v0.5 Lifeline restore plans (S3, S4, S8).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StockPartitionImage {
    pub partition: String,
    pub image_filename: String,
    pub sha256: String,
    pub bytes: u64,
    #[serde(default)]
    pub allow_critical_partition: bool,
}

/// Verified stock firmware bundle specification bound to a [`DeviceRecipe`] (S3, S4, S6, S8).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StockRestoreSpec {
    pub version: String,
    pub min_anti_rollback: Option<u64>,
    pub archive_sha256: String,
    pub archive_bytes: u64,
    #[serde(default)]
    pub target_slot: Option<String>,
    pub partitions: Vec<StockPartitionImage>,
}

/// Curated, typed recipe describing compatible models, ROM entries, and actions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceRecipe {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub format_version: Option<String>,
    pub codename: String,
    pub models: Vec<String>,
    pub skus: Vec<String>,
    pub roms: Vec<RomEntry>,
    pub actions: Vec<RecipeActionKind>,
    #[serde(default)]
    pub unlock_policy: UnlockPolicy,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stock_restore: Option<StockRestoreSpec>,
    #[serde(default)]
    pub family: DeviceFamily,
    #[serde(default)]
    pub unlock_method: BootloaderUnlockMethod,
    #[serde(default)]
    pub variant_constraints: VariantConstraints,
    #[serde(default)]
    pub hardware_attestation: HardwareAttestation,
}

fn default_bundle_version() -> u64 {
    1
}

/// Pinned production Ed25519 verifying key bound to an allowed `key_id`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PinnedVerifyingKey {
    pub key_id: String,
    pub verifying_key_hex: String,
}

/// Provenance trust tier established when verifying a [`SignedRegistryBundle`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustTier {
    PinnedProductionKey,
    CustomKeyUnpinned,
}

/// Fail-closed verification policy enforcing pinned keys, revocation, expiry, and bundle anti-rollback (P0-2, P1-3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistryTrustPolicy {
    #[serde(default)]
    pub pinned_keys: Vec<PinnedVerifyingKey>,
    #[serde(default)]
    pub revoked_key_ids: Vec<String>,
    #[serde(default = "default_bundle_version")]
    pub min_bundle_version: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_issued_at_utc: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_time_utc: Option<String>,
    #[serde(default)]
    pub allow_unpinned_custom_key: bool,
}

impl Default for RegistryTrustPolicy {
    fn default() -> Self {
        Self {
            pinned_keys: Vec::new(),
            revoked_key_ids: Vec::new(),
            min_bundle_version: 1,
            min_issued_at_utc: None,
            current_time_utc: None,
            allow_unpinned_custom_key: false,
        }
    }
}

impl RegistryTrustPolicy {
    /// Constructs the fail-closed production trust policy using compiled-in pinned keys and revocations.
    pub fn production_pinned(current_time_utc: Option<String>) -> Self {
        Self {
            pinned_keys: crate::pinned_keys::production_registry_pinned_keys(),
            revoked_key_ids: crate::pinned_keys::production_registry_revoked_key_ids(),
            min_bundle_version: 1,
            min_issued_at_utc: None,
            current_time_utc,
            allow_unpinned_custom_key: false,
        }
    }
}

/// Offline-signed registry bundle verified before parsing untrusted recipe JSON.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedRegistryBundle {
    pub schema_version: String,
    pub key_id: String,
    pub issued_at: String,
    #[serde(default = "default_bundle_version")]
    pub bundle_version: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
    pub recipes_json: String,
    pub signature_hex: String,
}

/// Validation or trust errors when inspecting registry data.
#[derive(Debug, Error)]
pub enum RegistryError {
    #[error("registry signature is unverified")]
    UnverifiedSignature,
    #[error("registry signing key '{0}' is revoked or untrusted by policy")]
    UntrustedKey(String),
    #[error("registry bundle expired or rolled back: {0}")]
    ReplayOrExpired(String),
    #[error("invalid registry bundle: {0}")]
    InvalidBundle(String),
    #[error("invalid device recipe: {0}")]
    InvalidRecipe(String),
    #[error("unsupported registry format version '{0}' (supported stable major: 1.x.y)")]
    UnsupportedSchemaFormat(String),
}

impl DeviceRecipe {
    /// Validates structural invariants and stable schema format compatibility before evaluation.
    pub fn validate(&self) -> Result<(), RegistryError> {
        if let Some(fv) = &self.format_version {
            parse_stable_format_version(fv)?;
        }
        if !is_valid_codename(&self.codename) {
            return Err(RegistryError::InvalidRecipe(
                "codename must be non-empty and match [A-Za-z0-9._-]+".to_string(),
            ));
        }
        if self.actions.is_empty() {
            return Err(RegistryError::InvalidRecipe(
                "actions must contain at least one typed RecipeActionKind".to_string(),
            ));
        }
        if self.models.is_empty() || self.models.iter().any(|m| m.trim().is_empty()) {
            return Err(RegistryError::InvalidRecipe(
                "models must contain at least one non-empty entry".to_string(),
            ));
        }
        if self.skus.iter().any(|s| s.trim().is_empty()) {
            return Err(RegistryError::InvalidRecipe(
                "skus must not contain empty entries".to_string(),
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
            if let Some(filename) = &rom.archive_filename {
                if !is_safe_image_filename(filename) {
                    return Err(RegistryError::InvalidRecipe(format!(
                        "ROM entry '{}' has unsafe archive_filename '{filename}'",
                        rom.project
                    )));
                }
            }
            if rom.archive_bytes == Some(0) {
                return Err(RegistryError::InvalidRecipe(format!(
                    "ROM entry '{}' archive_bytes must be non-zero",
                    rom.project
                )));
            }
            if !rom.boot_partitions.is_empty() {
                validate_partition_list("rom.boot_partitions", &rom.boot_partitions)?;
            }
        }
        match &self.unlock_policy {
            UnlockPolicy::Allowed => {}
            UnlockPolicy::RequiresVendorApproval { reason } | UnlockPolicy::Blocked { reason } => {
                if reason.trim().is_empty() {
                    return Err(RegistryError::InvalidRecipe(
                        "unlock_policy reason must not be empty".to_string(),
                    ));
                }
            }
        }
        if let Some(stock) = &self.stock_restore {
            stock.validate()?;
        }
        if self
            .variant_constraints
            .blocked_carriers
            .iter()
            .any(|c| c.trim().is_empty())
            || self
                .variant_constraints
                .allowed_regions
                .iter()
                .any(|r| r.trim().is_empty())
            || self
                .variant_constraints
                .blocked_project_ids
                .iter()
                .any(|p| p.trim().is_empty())
        {
            return Err(RegistryError::InvalidRecipe(
                "variant_constraints must not contain empty entries".to_string(),
            ));
        }
        if self.hardware_attestation.hardware_attested
            && self.hardware_attestation.tested_units == 0
        {
            return Err(RegistryError::InvalidRecipe(
                "hardware_attested recipe must record tested_units >= 1".to_string(),
            ));
        }
        if !self.hardware_attestation.hardware_attested && !self.hardware_attestation.experimental {
            return Err(RegistryError::InvalidRecipe(
                "unattested recipe must remain marked experimental: true".to_string(),
            ));
        }
        Ok(())
    }
}

impl StockRestoreSpec {
    /// Validates stock firmware metadata, partition identifiers, S8 critical flags, and SHA-256 digests.
    pub fn validate(&self) -> Result<(), RegistryError> {
        if self.version.trim().is_empty() {
            return Err(RegistryError::InvalidRecipe(
                "stock_restore version must not be empty".to_string(),
            ));
        }
        if !is_valid_sha256_hex(&self.archive_sha256) {
            return Err(RegistryError::InvalidRecipe(
                "stock_restore archive_sha256 must be 64 lowercase hex chars".to_string(),
            ));
        }
        if self.archive_bytes == 0 {
            return Err(RegistryError::InvalidRecipe(
                "stock_restore archive_bytes must be non-zero".to_string(),
            ));
        }
        if let Some(slot) = &self.target_slot {
            if slot != "a" && slot != "b" {
                return Err(RegistryError::InvalidRecipe(format!(
                    "stock_restore target_slot must be 'a' or 'b', got '{slot}'"
                )));
            }
        }
        if self.partitions.is_empty() {
            return Err(RegistryError::InvalidRecipe(
                "stock_restore partitions must not be empty".to_string(),
            ));
        }

        validate_partition_list("stock_restore", &self.partitions)
    }
}

fn validate_partition_list(
    context: &str,
    partitions: &[StockPartitionImage],
) -> Result<(), RegistryError> {
    let mut seen_parts = BTreeSet::new();
    for part in partitions {
        if !is_valid_partition_ident(&part.partition) {
            return Err(RegistryError::InvalidRecipe(format!(
                "invalid {context} partition '{}'",
                part.partition
            )));
        }
        if !seen_parts.insert(part.partition.as_str()) {
            return Err(RegistryError::InvalidRecipe(format!(
                "duplicate {context} partition '{}'",
                part.partition
            )));
        }
        if !is_safe_image_filename(&part.image_filename) {
            return Err(RegistryError::InvalidRecipe(format!(
                "invalid {context} image_filename '{}'",
                part.image_filename
            )));
        }
        if !is_valid_sha256_hex(&part.sha256) {
            return Err(RegistryError::InvalidRecipe(format!(
                "{context} partition '{}' has invalid sha256",
                part.partition
            )));
        }
        if part.bytes == 0 {
            return Err(RegistryError::InvalidRecipe(format!(
                "{context} partition '{}' bytes must be non-zero",
                part.partition
            )));
        }
    }
    Ok(())
}

impl SignedRegistryBundle {
    /// Returns the unambiguously delimited domain-separated byte payload covered by `signature_hex`.
    pub fn signing_payload(&self) -> Vec<u8> {
        format!(
            "{}\n{}\n{}\n{}\n{}\n{}\n{}",
            self.schema_version,
            self.key_id,
            self.issued_at,
            self.bundle_version,
            self.expires_at.as_deref().unwrap_or(""),
            self.recipes_json.len(),
            self.recipes_json
        )
        .into_bytes()
    }

    /// Deserializes a JSON-encoded signed registry bundle.
    pub fn from_json(bundle_json: &str) -> Result<Self, RegistryError> {
        serde_json::from_str(bundle_json)
            .map_err(|err| RegistryError::InvalidBundle(format!("invalid bundle JSON: {err}")))
    }

    /// Serializes this bundle as pretty-printed JSON.
    pub fn to_pretty_json(&self) -> Result<String, RegistryError> {
        serde_json::to_string_pretty(self).map_err(|err| {
            RegistryError::InvalidBundle(format!("failed to serialize bundle: {err}"))
        })
    }

    /// Validates `recipes`, serializes them canonically, and signs the bundle offline (`bundle_version = 1`).
    #[cfg(any(test, feature = "test-signing"))]
    pub fn sign_with(
        key_id: impl Into<String>,
        issued_at: impl Into<String>,
        recipes: &[DeviceRecipe],
        signer: &EphemeralSigningKey,
    ) -> Result<Self, RegistryError> {
        Self::sign_with_metadata(key_id, issued_at, 1, None, recipes, signer)
    }

    /// Validates `recipes`, metadata (`key_id`, RFC 3339 UTC `issued_at`/`expires_at`, `bundle_version`),
    /// and signs the bundle offline.
    #[cfg(any(test, feature = "test-signing"))]
    pub fn sign_with_metadata(
        key_id: impl Into<String>,
        issued_at: impl Into<String>,
        bundle_version: u64,
        expires_at: Option<String>,
        recipes: &[DeviceRecipe],
        signer: &EphemeralSigningKey,
    ) -> Result<Self, RegistryError> {
        let key_id = key_id.into();
        let issued_at = issued_at.into();
        validate_bundle_metadata(&key_id, &issued_at, bundle_version, expires_at.as_deref())?;
        validate_recipe_collection(recipes)?;
        let recipes_json = serde_json::to_string(recipes).map_err(|err| {
            RegistryError::InvalidBundle(format!("failed to serialize recipes: {err}"))
        })?;

        let mut bundle = Self {
            schema_version: REGISTRY_BUNDLE_SCHEMA_VERSION.to_string(),
            key_id,
            issued_at,
            bundle_version,
            expires_at,
            recipes_json,
            signature_hex: String::new(),
        };
        let payload = bundle.signing_payload();
        bundle.signature_hex = signer.sign_hex(&payload);
        Ok(bundle)
    }
}

/// In-memory device recipe store that refuses lookups unless verified.
///
/// Intentionally does NOT derive `Deserialize` so untrusted JSON cannot forge `SignatureStatus::Verified`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Registry {
    signature_status: SignatureStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    trust_tier: Option<TrustTier>,
    key_id: Option<String>,
    issued_at: Option<String>,
    bundle_version: Option<u64>,
    expires_at: Option<String>,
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
            trust_tier: None,
            key_id: None,
            issued_at: None,
            bundle_version: None,
            expires_at: None,
            recipes: Vec::new(),
        }
    }

    /// Creates a registry marked as signature-verified from pre-verified recipes (tests only).
    #[cfg(test)]
    pub fn from_verified_recipes(recipes: Vec<DeviceRecipe>) -> Self {
        Self {
            signature_status: SignatureStatus::Verified,
            trust_tier: None,
            key_id: None,
            issued_at: None,
            bundle_version: None,
            expires_at: None,
            recipes,
        }
    }

    /// Verifies `bundle`'s Ed25519 signature against `verifying_key` BEFORE parsing recipes.
    ///
    /// Never downgrades to unsigned: any signature, metadata, JSON, or schema failure returns `Err`.
    #[cfg(any(test, feature = "test-signing"))]
    pub fn from_signed_bundle(
        bundle: &SignedRegistryBundle,
        verifying_key: &VerifyingKey,
    ) -> Result<Self, RegistryError> {
        Self::verify_signed_bundle_with_tier(bundle, verifying_key, None)
    }

    fn verify_signed_bundle_with_tier(
        bundle: &SignedRegistryBundle,
        verifying_key: &VerifyingKey,
        trust_tier: Option<TrustTier>,
    ) -> Result<Self, RegistryError> {
        if bundle.schema_version != REGISTRY_BUNDLE_SCHEMA_VERSION {
            return Err(RegistryError::InvalidBundle(format!(
                "unsupported schema_version '{}'",
                bundle.schema_version
            )));
        }
        validate_bundle_metadata(
            &bundle.key_id,
            &bundle.issued_at,
            bundle.bundle_version,
            bundle.expires_at.as_deref(),
        )?;

        // Verify signature on raw untrusted payload BEFORE deserializing recipes_json.
        let payload = bundle.signing_payload();
        verifying_key
            .verify_hex(&payload, &bundle.signature_hex)
            .map_err(|_| RegistryError::UnverifiedSignature)?;

        let recipes: Vec<DeviceRecipe> = serde_json::from_str(&bundle.recipes_json)
            .map_err(|err| RegistryError::InvalidRecipe(format!("invalid recipes JSON: {err}")))?;
        validate_recipe_collection(&recipes)?;

        Ok(Self {
            signature_status: SignatureStatus::Verified,
            trust_tier,
            key_id: Some(bundle.key_id.clone()),
            issued_at: Some(bundle.issued_at.clone()),
            bundle_version: Some(bundle.bundle_version),
            expires_at: bundle.expires_at.clone(),
            recipes,
        })
    }

    /// Parses and verifies a JSON-encoded [`SignedRegistryBundle`] using a hex verifying key.
    #[cfg(any(test, feature = "test-signing"))]
    pub fn from_signed_bundle_json(
        bundle_json: &str,
        verifying_key_hex: &str,
    ) -> Result<Self, RegistryError> {
        let vk = VerifyingKey::from_hex(verifying_key_hex.trim())
            .map_err(|_| RegistryError::UnverifiedSignature)?;
        let bundle = SignedRegistryBundle::from_json(bundle_json)?;
        Self::from_signed_bundle(&bundle, &vk)
    }

    /// Verifies a JSON-encoded [`SignedRegistryBundle`] under a [`RegistryTrustPolicy`],
    /// enforcing pinned keys, key revocation, RFC 3339 timestamps, and monotonic anti-rollback floors.
    pub fn from_signed_bundle_with_policy(
        bundle_json: &str,
        supplied_key_hex: Option<&str>,
        policy: &RegistryTrustPolicy,
    ) -> Result<(Self, TrustTier), RegistryError> {
        let bundle = SignedRegistryBundle::from_json(bundle_json)?;
        if bundle.schema_version != REGISTRY_BUNDLE_SCHEMA_VERSION {
            return Err(RegistryError::InvalidBundle(format!(
                "unsupported schema_version '{}'",
                bundle.schema_version
            )));
        }
        validate_bundle_metadata(
            &bundle.key_id,
            &bundle.issued_at,
            bundle.bundle_version,
            bundle.expires_at.as_deref(),
        )?;

        if policy
            .revoked_key_ids
            .iter()
            .any(|rev| rev == &bundle.key_id)
        {
            return Err(RegistryError::UntrustedKey(bundle.key_id));
        }

        let (vk, trust_tier) = if let Some(pinned) = policy
            .pinned_keys
            .iter()
            .find(|pk| pk.key_id == bundle.key_id)
        {
            let pinned_vk = VerifyingKey::from_hex(pinned.verifying_key_hex.trim())
                .map_err(|_| RegistryError::UntrustedKey(bundle.key_id.clone()))?;
            if let Some(supplied) = supplied_key_hex {
                let supplied_vk = VerifyingKey::from_hex(supplied.trim())
                    .map_err(|_| RegistryError::UnverifiedSignature)?;
                if supplied_vk != pinned_vk {
                    return Err(RegistryError::UnverifiedSignature);
                }
            }
            (pinned_vk, TrustTier::PinnedProductionKey)
        } else if cfg!(any(test, feature = "dev-key-override")) && policy.allow_unpinned_custom_key
        {
            let key_hex = supplied_key_hex.ok_or(RegistryError::UnverifiedSignature)?;
            let custom_vk = VerifyingKey::from_hex(key_hex.trim())
                .map_err(|_| RegistryError::UnverifiedSignature)?;
            (custom_vk, TrustTier::CustomKeyUnpinned)
        } else {
            return Err(RegistryError::UntrustedKey(bundle.key_id));
        };

        if bundle.bundle_version < policy.min_bundle_version {
            return Err(RegistryError::ReplayOrExpired(format!(
                "bundle_version {} is below policy minimum {}",
                bundle.bundle_version, policy.min_bundle_version
            )));
        }
        if let Some(min_issued) = &policy.min_issued_at_utc {
            let min_ts = parse_rfc3339_utc(min_issued).map_err(|msg| {
                RegistryError::InvalidBundle(format!("invalid policy min_issued_at_utc: {msg}"))
            })?;
            let issued_ts = parse_rfc3339_utc(&bundle.issued_at)?;
            if issued_ts < min_ts {
                return Err(RegistryError::ReplayOrExpired(format!(
                    "bundle issued_at '{}' precedes policy floor '{}'",
                    bundle.issued_at, min_issued
                )));
            }
        }
        if let (Some(now_utc), Some(exp_utc)) = (&policy.current_time_utc, &bundle.expires_at) {
            let now_ts = parse_rfc3339_utc(now_utc).map_err(|msg| {
                RegistryError::InvalidBundle(format!("invalid policy current_time_utc: {msg}"))
            })?;
            let exp_ts = parse_rfc3339_utc(exp_utc)?;
            if exp_ts < now_ts {
                return Err(RegistryError::ReplayOrExpired(format!(
                    "bundle expired at '{exp_utc}' (current UTC '{now_utc}')"
                )));
            }
        } else if let Some(exp_utc) = &bundle.expires_at {
            return Err(RegistryError::ReplayOrExpired(format!(
                "bundle declares expires_at '{exp_utc}' but policy current_time_utc is missing"
            )));
        }

        let registry = Self::verify_signed_bundle_with_tier(&bundle, &vk, Some(trust_tier))?;
        Ok((registry, trust_tier))
    }

    /// Inspects a signed registry bundle under `policy`, failing closed on untrusted/tampered bundles
    /// or unsupported breaking schema format versions before reporting GA compatibility statistics.
    pub fn inspect_signed_bundle_compatibility(
        bundle_json: &str,
        supplied_key_hex: Option<&str>,
        policy: &RegistryTrustPolicy,
    ) -> Result<RegistryCompatibilityReport, RegistryError> {
        let (registry, trust_tier) =
            Self::from_signed_bundle_with_policy(bundle_json, supplied_key_hex, policy)?;
        let versioned_recipes_count = registry
            .recipes()
            .iter()
            .filter(|recipe| recipe.format_version.is_some())
            .count();
        let legacy_unversioned_recipes_count = registry
            .recipes()
            .len()
            .saturating_sub(versioned_recipes_count);
        let experimental_recipes_count = registry
            .recipes()
            .iter()
            .filter(|recipe| recipe.hardware_attestation.experimental)
            .count();
        let attested_recipes_count = registry
            .recipes()
            .iter()
            .filter(|recipe| recipe.hardware_attestation.hardware_attested)
            .count();
        let key_id = registry.key_id().unwrap_or_default().to_string();
        let bundle_version = registry.bundle_version().unwrap_or(1);

        Ok(RegistryCompatibilityReport {
            bundle_schema_version: REGISTRY_BUNDLE_SCHEMA_VERSION.to_string(),
            bundle_version,
            key_id,
            trust_tier,
            supported_format_major: STABLE_REGISTRY_FORMAT_MAJOR,
            stable_format_version: STABLE_REGISTRY_FORMAT_VERSION.to_string(),
            recipes_count: registry.recipes().len(),
            versioned_recipes_count,
            legacy_unversioned_recipes_count,
            experimental_recipes_count,
            attested_recipes_count,
            backwards_compatible: true,
            summary: format!(
                "Verified {REGISTRY_BUNDLE_SCHEMA_VERSION} bundle v{bundle_version} ({} recipes: {versioned_recipes_count} tagged v1.x, {legacy_unversioned_recipes_count} legacy-compatible, {attested_recipes_count} hardware-attested).",
                registry.recipes().len()
            ),
        })
    }

    /// Returns the trust status of this registry instance.
    pub fn signature_status(&self) -> SignatureStatus {
        self.signature_status
    }

    /// Returns the provenance tier (`PinnedProductionKey` vs `CustomKeyUnpinned`) when loaded via policy.
    pub fn trust_tier(&self) -> Option<TrustTier> {
        self.trust_tier
    }

    /// Returns the signing key identifier if loaded from a signed bundle.
    pub fn key_id(&self) -> Option<&str> {
        self.key_id.as_deref()
    }

    /// Returns the bundle issuance timestamp if loaded from a signed bundle.
    pub fn issued_at(&self) -> Option<&str> {
        self.issued_at.as_deref()
    }

    /// Returns the monotonic bundle version if loaded from a signed bundle.
    pub fn bundle_version(&self) -> Option<u64> {
        self.bundle_version
    }

    /// Returns the optional RFC 3339 UTC expiration timestamp if present on the bundle.
    pub fn expires_at(&self) -> Option<&str> {
        self.expires_at.as_deref()
    }

    /// Returns the loaded recipes slice (empty unless verified).
    pub fn recipes(&self) -> &[DeviceRecipe] {
        &self.recipes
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

/// Summary of signature verification and GA `1.x.y` format compatibility for a [`SignedRegistryBundle`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistryCompatibilityReport {
    pub bundle_schema_version: String,
    pub bundle_version: u64,
    pub key_id: String,
    pub trust_tier: TrustTier,
    pub supported_format_major: u64,
    pub stable_format_version: String,
    pub recipes_count: usize,
    pub versioned_recipes_count: usize,
    pub legacy_unversioned_recipes_count: usize,
    pub experimental_recipes_count: usize,
    pub attested_recipes_count: usize,
    pub backwards_compatible: bool,
    pub summary: String,
}

/// Validates a standalone device recipe JSON document against the frozen `v1.0` schema rules.
pub fn parse_stable_recipe_json(recipe_json: &str) -> Result<DeviceRecipe, RegistryError> {
    let recipe: DeviceRecipe = serde_json::from_str(recipe_json)
        .map_err(|err| RegistryError::InvalidRecipe(format!("invalid recipe JSON: {err}")))?;
    recipe.validate()?;
    Ok(recipe)
}

/// Parses and enforces `MAJOR.MINOR.PATCH` stable registry format compatibility (`major == 1`).
pub fn parse_stable_format_version(raw: &str) -> Result<(u64, u64, u64), RegistryError> {
    let parts: Vec<&str> = raw.split('.').collect();
    if parts.len() != 3
        || parts.iter().any(|p| {
            p.is_empty()
                || !p.bytes().all(|b| b.is_ascii_digit())
                || (p.len() > 1 && p.starts_with('0'))
        })
    {
        return Err(RegistryError::UnsupportedSchemaFormat(raw.to_string()));
    }
    let major = parts[0]
        .parse::<u64>()
        .map_err(|_| RegistryError::UnsupportedSchemaFormat(raw.to_string()))?;
    let minor = parts[1]
        .parse::<u64>()
        .map_err(|_| RegistryError::UnsupportedSchemaFormat(raw.to_string()))?;
    let patch = parts[2]
        .parse::<u64>()
        .map_err(|_| RegistryError::UnsupportedSchemaFormat(raw.to_string()))?;
    if major != STABLE_REGISTRY_FORMAT_MAJOR {
        return Err(RegistryError::UnsupportedSchemaFormat(raw.to_string()));
    }
    Ok((major, minor, patch))
}

/// Validates bundle/manifest metadata (`key_id`, UTC RFC 3339 `issued_at`/`expires_at`, monotonic version).
pub fn validate_signing_metadata(
    key_id: &str,
    issued_at: &str,
    monotonic_version: u64,
    expires_at: Option<&str>,
) -> Result<(), RegistryError> {
    validate_bundle_metadata(key_id, issued_at, monotonic_version, expires_at)
}

/// Parses a strict UTC RFC 3339 timestamp (`YYYY-MM-DDTHH:MM:SSZ`) into calendar components.
pub fn parse_rfc3339_utc_components(raw: &str) -> Result<(u16, u8, u8, u8, u8, u8), RegistryError> {
    parse_rfc3339_utc(raw)
}

/// Validates a slice of device recipes and rejects duplicate codenames.
pub fn validate_recipe_collection(recipes: &[DeviceRecipe]) -> Result<(), RegistryError> {
    let mut seen_codenames = BTreeSet::new();
    for recipe in recipes {
        recipe.validate()?;
        if !seen_codenames.insert(recipe.codename.as_str()) {
            return Err(RegistryError::InvalidRecipe(format!(
                "duplicate recipe codename '{}'",
                recipe.codename
            )));
        }
    }
    Ok(())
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

fn is_valid_codename(codename: &str) -> bool {
    !codename.is_empty()
        && codename
            .bytes()
            .all(|b| matches!(b, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'))
}

fn is_valid_sha256_hex(digest: &str) -> bool {
    digest.len() == 64
        && digest
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_valid_partition_ident(partition: &str) -> bool {
    !partition.is_empty()
        && partition.len() <= 32
        && partition
            .bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_'))
}

fn is_safe_image_filename(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('-')
        && !name.contains("..")
        && !name.contains('/')
        && !name.contains('\\')
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

/// Validates signed registry bundle metadata (`key_id`, UTC `issued_at`/`expires_at`, and version).
pub fn validate_bundle_metadata(
    key_id: &str,
    issued_at: &str,
    bundle_version: u64,
    expires_at: Option<&str>,
) -> Result<(), RegistryError> {
    if key_id.is_empty()
        || key_id.len() > 64
        || !key_id
            .bytes()
            .all(|b| matches!(b, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'))
    {
        return Err(RegistryError::InvalidBundle(
            "bundle key_id must be 1..=64 ASCII [A-Za-z0-9._-] characters without whitespace/newlines".to_string(),
        ));
    }
    if bundle_version == 0 {
        return Err(RegistryError::InvalidBundle(
            "bundle_version must be >= 1".to_string(),
        ));
    }
    let issued_ts = parse_rfc3339_utc(issued_at)?;
    if let Some(exp) = expires_at {
        let exp_ts = parse_rfc3339_utc(exp)?;
        if exp_ts < issued_ts {
            return Err(RegistryError::InvalidBundle(
                "bundle expires_at cannot precede issued_at".to_string(),
            ));
        }
    }
    Ok(())
}

fn parse_rfc3339_utc(raw: &str) -> Result<(u16, u8, u8, u8, u8, u8), RegistryError> {
    let b = raw.as_bytes();
    if b.len() != 20
        || b[4] != b'-'
        || b[7] != b'-'
        || b[10] != b'T'
        || b[13] != b':'
        || b[16] != b':'
        || b[19] != b'Z'
    {
        return Err(RegistryError::InvalidBundle(format!(
            "timestamp '{raw}' must match strict UTC RFC 3339 format YYYY-MM-DDTHH:MM:SSZ"
        )));
    }
    let parse_num = |slice: &[u8]| -> Result<u16, RegistryError> {
        let s = std::str::from_utf8(slice)
            .map_err(|_| RegistryError::InvalidBundle(format!("invalid timestamp '{raw}'")))?;
        if !s.bytes().all(|c| c.is_ascii_digit()) {
            return Err(RegistryError::InvalidBundle(format!(
                "invalid digit in timestamp '{raw}'"
            )));
        }
        s.parse::<u16>()
            .map_err(|_| RegistryError::InvalidBundle(format!("invalid timestamp '{raw}'")))
    };
    let year = parse_num(&b[0..4])?;
    let month = parse_num(&b[5..7])? as u8;
    let day = parse_num(&b[8..10])? as u8;
    let hour = parse_num(&b[11..13])? as u8;
    let min = parse_num(&b[14..16])? as u8;
    let sec = parse_num(&b[17..19])? as u8;

    let leap = (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400);
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => {
            return Err(RegistryError::InvalidBundle(format!(
                "invalid month in timestamp '{raw}'"
            )));
        }
    };
    if year < 1970 || day == 0 || day > max_day || hour > 23 || min > 59 || sec > 59 {
        return Err(RegistryError::InvalidBundle(format!(
            "out-of-range calendar field in timestamp '{raw}'"
        )));
    }
    Ok((year, month, day, hour, min, sec))
}

#[cfg(test)]
mod tests {
    use super::{
        BootloaderUnlockMethod, DeviceFamily, DeviceRecipe, EphemeralSigningKey,
        HardwareAttestation, PinnedVerifyingKey, RecipeActionKind, Registry, RegistryError,
        RegistryTrustPolicy, RomEntry, SignatureStatus, SignedRegistryBundle, StockPartitionImage,
        StockRestoreSpec, TrustTier, UnlockPolicy, VariantConstraints,
    };
    use std::time::{SystemTime, UNIX_EPOCH};

    fn ephemeral_test_signer(offset: u8) -> EphemeralSigningKey {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or(1);
        let mut buf = [0u8; 32];
        for (idx, byte) in buf.iter_mut().enumerate() {
            *byte = ((nanos as usize + idx * 13 + usize::from(offset)) & 0xff) as u8;
        }
        EphemeralSigningKey::from_seed(buf)
    }

    fn synthetic_recipe() -> DeviceRecipe {
        DeviceRecipe {
            format_version: Some(super::STABLE_REGISTRY_FORMAT_VERSION.to_string()),
            codename: "sim-device".to_string(),
            models: vec!["RomPilot Sim Phone".to_string()],
            skus: vec!["SIM-01".to_string()],
            roms: vec![RomEntry {
                project: "SimOS".to_string(),
                version: "1.0".to_string(),
                sha256: "a".repeat(64),
                min_anti_rollback: Some(1),
                archive_filename: None,
                archive_bytes: None,
                boot_partitions: Vec::new(),
            }],
            actions: vec![
                RecipeActionKind::UnlockGuidance,
                RecipeActionKind::FlashPartition,
                RecipeActionKind::VerifyBoot,
            ],
            unlock_policy: UnlockPolicy::Allowed,
            stock_restore: None,
            family: DeviceFamily::Pixel,
            unlock_method: BootloaderUnlockMethod::FastbootFlashingUnlock,
            variant_constraints: VariantConstraints::default(),
            hardware_attestation: HardwareAttestation::default(),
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
    fn recipe_validation_rejects_bad_sha256_and_invalid_codename() {
        let mut bad = synthetic_recipe();
        bad.roms[0].sha256 = "not-a-hash".to_string();
        assert!(matches!(
            bad.validate(),
            Err(RegistryError::InvalidRecipe(_))
        ));

        let mut bad_name = synthetic_recipe();
        bad_name.codename = "bad codename/!".to_string();
        assert!(matches!(
            bad_name.validate(),
            Err(RegistryError::InvalidRecipe(_))
        ));
    }

    #[test]
    fn signed_bundle_verifies_valid_signature_and_refuses_tampering_or_wrong_key() {
        let signer = ephemeral_test_signer(1);
        let other_signer = ephemeral_test_signer(99);
        let bundle = SignedRegistryBundle::sign_with(
            "sim-key-01",
            "2026-12-14T12:00:00Z",
            &[synthetic_recipe()],
            &signer,
        )
        .expect("signing valid recipe succeeds");

        let json = bundle.to_pretty_json().expect("bundle serializes");
        let verified = Registry::from_signed_bundle_json(&json, &signer.verifying_key().to_hex())
            .expect("signed bundle verifies");
        assert_eq!(verified.signature_status(), SignatureStatus::Verified);
        assert_eq!(verified.key_id(), Some("sim-key-01"));
        assert_eq!(verified.recipes().len(), 1);

        // Wrong verifying key must fail closed.
        assert!(matches!(
            Registry::from_signed_bundle(&bundle, &other_signer.verifying_key()),
            Err(RegistryError::UnverifiedSignature)
        ));

        // Tampered recipes_json (even valid JSON) must fail closed before parsing.
        let mut tampered = bundle.clone();
        tampered.recipes_json = "[]".to_string();
        assert!(matches!(
            Registry::from_signed_bundle(&tampered, &signer.verifying_key()),
            Err(RegistryError::UnverifiedSignature)
        ));

        // Tampered metadata (issued_at) must fail closed.
        let mut tampered_meta = bundle;
        tampered_meta.issued_at = "2026-12-15T00:00:00Z".to_string();
        assert!(matches!(
            Registry::from_signed_bundle(&tampered_meta, &signer.verifying_key()),
            Err(RegistryError::UnverifiedSignature)
        ));
    }

    #[test]
    fn signed_bundle_refuses_invalid_schema_even_if_signature_check_precedes_parse() {
        let signer = ephemeral_test_signer(3);
        let mut bundle = SignedRegistryBundle::sign_with(
            "sim-key-02",
            "2026-12-14T12:00:00Z",
            &[synthetic_recipe()],
            &signer,
        )
        .expect("valid recipe signs");
        // Re-sign an invalid schema payload to verify post-signature validation still refuses.
        bundle.recipes_json =
            r#"[{"codename":"bad name","models":["m"],"skus":[],"roms":[],"actions":[]}]"#
                .to_string();
        let payload = bundle.signing_payload();
        bundle.signature_hex = signer.sign_hex(&payload);

        assert!(matches!(
            Registry::from_signed_bundle(&bundle, &signer.verifying_key()),
            Err(RegistryError::InvalidRecipe(_))
        ));
    }

    #[test]
    fn stock_restore_spec_validation_enforces_hashes_slots_and_partition_names() {
        let mut recipe = synthetic_recipe();
        recipe.stock_restore = Some(StockRestoreSpec {
            version: "bluejay-stock-14".to_string(),
            min_anti_rollback: Some(2),
            archive_sha256: "e".repeat(64),
            archive_bytes: 1024,
            target_slot: Some("a".to_string()),
            partitions: vec![
                StockPartitionImage {
                    partition: "boot".to_string(),
                    image_filename: "boot.img".to_string(),
                    sha256: "f".repeat(64),
                    bytes: 512,
                    allow_critical_partition: false,
                },
                StockPartitionImage {
                    partition: "vendor_boot".to_string(),
                    image_filename: "vendor_boot.img".to_string(),
                    sha256: "1".repeat(64),
                    bytes: 512,
                    allow_critical_partition: false,
                },
            ],
        });
        assert!(recipe.validate().is_ok());

        let mut bad_slot = recipe.clone();
        if let Some(stock) = &mut bad_slot.stock_restore {
            stock.target_slot = Some("c".to_string());
        }
        assert!(matches!(
            bad_slot.validate(),
            Err(RegistryError::InvalidRecipe(_))
        ));

        let mut bad_file = recipe;
        if let Some(stock) = &mut bad_file.stock_restore {
            stock.partitions[0].image_filename = "../boot.img".to_string();
        }
        assert!(matches!(
            bad_file.validate(),
            Err(RegistryError::InvalidRecipe(_))
        ));
    }

    #[test]
    fn fleet_variant_constraints_and_hardware_attestation_validate_cleanly() {
        let mut recipe = synthetic_recipe();
        recipe.family = DeviceFamily::OnePlusGlobal;
        recipe.unlock_method = BootloaderUnlockMethod::FastbootFlashingUnlock;
        recipe.variant_constraints = VariantConstraints {
            blocked_carriers: vec!["tmo".to_string()],
            allowed_regions: vec!["GLOBAL".to_string()],
            blocked_project_ids: vec!["SIM_OP_TMO".to_string()],
        };
        assert!(recipe.validate().is_ok());

        let json = serde_json::to_string(&recipe).expect("recipe serializes");
        assert!(json.contains("\"one_plus_global\""));
        assert!(json.contains("\"fastboot_flashing_unlock\""));

        let mut empty_carrier = recipe.clone();
        empty_carrier.variant_constraints.blocked_carriers = vec!["   ".to_string()];
        assert!(matches!(
            empty_carrier.validate(),
            Err(RegistryError::InvalidRecipe(_))
        ));

        let mut uncounted_attestation = recipe.clone();
        uncounted_attestation.hardware_attestation = HardwareAttestation {
            experimental: false,
            hardware_attested: true,
            tested_units: 0,
            notes: "invalid zero units".to_string(),
        };
        assert!(matches!(
            uncounted_attestation.validate(),
            Err(RegistryError::InvalidRecipe(_))
        ));

        let mut unattested_non_exp = recipe;
        unattested_non_exp.hardware_attestation = HardwareAttestation {
            experimental: false,
            hardware_attested: false,
            tested_units: 0,
            notes: "must stay experimental".to_string(),
        };
        assert!(matches!(
            unattested_non_exp.validate(),
            Err(RegistryError::InvalidRecipe(_))
        ));
    }

    #[test]
    fn trust_policy_enforces_pinned_keys_revocation_expiry_and_anti_rollback() {
        let signer = ephemeral_test_signer(7);
        let other = ephemeral_test_signer(11);
        let bundle = SignedRegistryBundle::sign_with_metadata(
            "prod-key-2026",
            "2026-12-14T10:00:00Z",
            5,
            Some("2027-01-15T00:00:00Z".to_string()),
            &[synthetic_recipe()],
            &signer,
        )
        .expect("v5 bundle signs");
        let json = bundle.to_pretty_json().expect("bundle serializes");

        let strict_policy = RegistryTrustPolicy {
            pinned_keys: vec![PinnedVerifyingKey {
                key_id: "prod-key-2026".to_string(),
                verifying_key_hex: signer.verifying_key().to_hex(),
            }],
            revoked_key_ids: Vec::new(),
            min_bundle_version: 5,
            min_issued_at_utc: Some("2026-12-14T00:00:00Z".to_string()),
            current_time_utc: Some("2026-12-15T00:00:00Z".to_string()),
            allow_unpinned_custom_key: false,
        };

        let (reg, tier) = Registry::from_signed_bundle_with_policy(&json, None, &strict_policy)
            .expect("pinned key policy accepts valid v5 bundle");
        assert_eq!(tier, TrustTier::PinnedProductionKey);
        assert_eq!(reg.bundle_version(), Some(5));
        assert_eq!(reg.expires_at(), Some("2027-01-15T00:00:00Z"));

        // Supplied wrong key conflicts with pinned key_id.
        assert!(matches!(
            Registry::from_signed_bundle_with_policy(
                &json,
                Some(&other.verifying_key().to_hex()),
                &strict_policy
            ),
            Err(RegistryError::UnverifiedSignature)
        ));

        // Revoked key_id fails closed.
        let mut revoked_policy = strict_policy.clone();
        revoked_policy.revoked_key_ids = vec!["prod-key-2026".to_string()];
        assert!(matches!(
            Registry::from_signed_bundle_with_policy(&json, None, &revoked_policy),
            Err(RegistryError::UntrustedKey(_))
        ));

        // Monotonic bundle_version rollback rejected.
        let mut higher_floor = strict_policy.clone();
        higher_floor.min_bundle_version = 6;
        assert!(matches!(
            Registry::from_signed_bundle_with_policy(&json, None, &higher_floor),
            Err(RegistryError::ReplayOrExpired(_))
        ));

        // Expired bundle rejected.
        let mut expired_policy = strict_policy;
        expired_policy.current_time_utc = Some("2027-02-01T00:00:00Z".to_string());
        assert!(matches!(
            Registry::from_signed_bundle_with_policy(&json, None, &expired_policy),
            Err(RegistryError::ReplayOrExpired(_))
        ));

        // Unpinned custom key accepted only when policy explicitly allows lab keys.
        let unpinned_bundle = SignedRegistryBundle::sign_with(
            "sim-ephemeral-01",
            "2026-12-14T12:00:00Z",
            &[synthetic_recipe()],
            &other,
        )
        .expect("custom bundle signs")
        .to_pretty_json()
        .expect("custom bundle serializes");
        let deny_custom = RegistryTrustPolicy::default();
        assert!(matches!(
            Registry::from_signed_bundle_with_policy(
                &unpinned_bundle,
                Some(&other.verifying_key().to_hex()),
                &deny_custom
            ),
            Err(RegistryError::UntrustedKey(_))
        ));
        let allow_custom = RegistryTrustPolicy {
            allow_unpinned_custom_key: true,
            ..RegistryTrustPolicy::default()
        };
        let (_lab_reg, lab_tier) = Registry::from_signed_bundle_with_policy(
            &unpinned_bundle,
            Some(&other.verifying_key().to_hex()),
            &allow_custom,
        )
        .expect("explicit lab policy accepts custom key");
        assert_eq!(lab_tier, TrustTier::CustomKeyUnpinned);

        // Newline or bad timestamp in key_id / issued_at rejected.
        assert!(matches!(
            SignedRegistryBundle::sign_with(
                "bad\nkey",
                "2026-12-14T12:00:00Z",
                &[synthetic_recipe()],
                &signer
            ),
            Err(RegistryError::InvalidBundle(_))
        ));
        assert!(matches!(
            SignedRegistryBundle::sign_with(
                "ok-key",
                "not-a-timestamp",
                &[synthetic_recipe()],
                &signer
            ),
            Err(RegistryError::InvalidBundle(_))
        ));
    }

    #[test]
    fn stable_registry_v1_format_enforces_backwards_compatibility_and_rejects_v2() {
        let legacy_json = serde_json::json!({
            "codename": "sim-legacy-v0",
            "models": ["Legacy Sim"],
            "skus": [],
            "roms": [],
            "actions": ["UnlockGuidance"]
        })
        .to_string();
        let legacy_recipe = super::parse_stable_recipe_json(&legacy_json)
            .expect("v0.x unversioned recipe remains compatible");
        assert_eq!(legacy_recipe.format_version, None);

        let v1_recipe = synthetic_recipe();
        assert_eq!(v1_recipe.format_version.as_deref(), Some("1.0.0"));

        let mut v2_recipe = synthetic_recipe();
        v2_recipe.format_version = Some("2.0.0".to_string());
        assert!(matches!(
            v2_recipe.validate(),
            Err(RegistryError::UnsupportedSchemaFormat(ref s)) if s == "2.0.0"
        ));

        let mut bad_fv = synthetic_recipe();
        bad_fv.format_version = Some("0.9.0".to_string());
        assert!(matches!(
            bad_fv.validate(),
            Err(RegistryError::UnsupportedSchemaFormat(ref s)) if s == "0.9.0"
        ));

        for leading_zero in ["01.0.0", "1.01.0", "1.0.01"] {
            let mut zero_fv = synthetic_recipe();
            zero_fv.format_version = Some(leading_zero.to_string());
            assert!(matches!(
                zero_fv.validate(),
                Err(RegistryError::UnsupportedSchemaFormat(_))
            ));
        }

        let signer = ephemeral_test_signer(23);
        let bundle = SignedRegistryBundle::sign_with_metadata(
            "ga-stable-key",
            "2026-12-15T00:00:00Z",
            1,
            Some("2028-01-01T00:00:00Z".to_string()),
            &[v1_recipe, legacy_recipe],
            &signer,
        )
        .expect("mixed v1 + v0.x bundle signs");
        let bundle_json = bundle.to_pretty_json().expect("serializes");
        let policy = RegistryTrustPolicy {
            pinned_keys: vec![PinnedVerifyingKey {
                key_id: "ga-stable-key".to_string(),
                verifying_key_hex: signer.verifying_key().to_hex(),
            }],
            revoked_key_ids: Vec::new(),
            min_bundle_version: 1,
            min_issued_at_utc: None,
            current_time_utc: Some("2026-12-15T12:00:00Z".to_string()),
            allow_unpinned_custom_key: false,
        };
        let report = Registry::inspect_signed_bundle_compatibility(&bundle_json, None, &policy)
            .expect("GA compatibility inspection succeeds");
        assert_eq!(report.recipes_count, 2);
        assert_eq!(report.versioned_recipes_count, 1);
        assert_eq!(report.legacy_unversioned_recipes_count, 1);
        assert_eq!(report.attested_recipes_count, 0);
        assert!(report.backwards_compatible);

        // Signed payload carrying v2.0.0 recipe inside raw recipes_json fails closed on verification.
        let v2_raw_json = serde_json::to_string(&vec![v2_recipe]).expect("serialize v2 recipe");
        let mut forged_v2_bundle = SignedRegistryBundle {
            schema_version: super::REGISTRY_BUNDLE_SCHEMA_VERSION.to_string(),
            key_id: "ga-stable-key".to_string(),
            issued_at: "2026-12-15T00:00:00Z".to_string(),
            bundle_version: 2,
            expires_at: None,
            recipes_json: v2_raw_json,
            signature_hex: String::new(),
        };
        forged_v2_bundle.signature_hex = signer.sign_hex(&forged_v2_bundle.signing_payload());
        let forged_v2_json = forged_v2_bundle.to_pretty_json().expect("serializes");
        assert!(matches!(
            Registry::inspect_signed_bundle_compatibility(&forged_v2_json, None, &policy),
            Err(RegistryError::UnsupportedSchemaFormat(ref s)) if s == "2.0.0"
        ));

        // Bundle declaring expires_at fails closed when policy lacks current_time_utc.
        let mut no_clock_policy = policy;
        no_clock_policy.current_time_utc = None;
        assert!(matches!(
            Registry::inspect_signed_bundle_compatibility(&bundle_json, None, &no_clock_policy),
            Err(RegistryError::ReplayOrExpired(_))
        ));
    }

    #[test]
    fn production_pinned_policy_rejects_unknown_key_bundle() {
        let unknown_signer = ephemeral_test_signer(77);
        let bundle = SignedRegistryBundle::sign_with(
            "rogue-unpinned-key",
            "2026-12-15T00:00:00Z",
            &[synthetic_recipe()],
            &unknown_signer,
        )
        .expect("bundle signs for adversarial test");
        let bundle_json = bundle.to_pretty_json().expect("serializes");
        let policy =
            RegistryTrustPolicy::production_pinned(Some("2026-12-15T12:00:00Z".to_string()));

        assert!(matches!(
            Registry::from_signed_bundle_with_policy(
                &bundle_json,
                Some(&unknown_signer.verifying_key().to_hex()),
                &policy,
            ),
            Err(RegistryError::UntrustedKey(ref kid)) if kid == "rogue-unpinned-key"
        ));
        assert!(matches!(
            Registry::from_signed_bundle_with_policy(&bundle_json, None, &policy),
            Err(RegistryError::UntrustedKey(ref kid)) if kid == "rogue-unpinned-key"
        ));
    }
}
