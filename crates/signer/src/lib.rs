#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

//! Offline maintainer & repository owner Ed25519 signing library and CLI (`rompilot-signer`).
//!
//! Strictly isolated from `apps/desktop/src-tauri` so release desktop binaries contain zero
//! signing functionality or private key handling. Validates payloads using the exact production
//! verification rules from `registry`, `vault`, and `sources` before emitting signed JSON.

pub mod key_loader;

pub use key_loader::{LoadedSigningKey, MAX_PRIVATE_KEY_FILE_BYTES};

use registry::{
    parse_rfc3339_utc_components, validate_bundle_metadata, validate_recipe_collection,
    validate_signing_metadata, DeviceRecipe, PinnedVerifyingKey, Registry, RegistryTrustPolicy,
    SignedRegistryBundle, TrustTier, VerifyingKey, REGISTRY_BUNDLE_SCHEMA_VERSION,
};
use serde::{Deserialize, Serialize};
use sources::{
    current_epoch_secs, epoch_secs_to_iso_utc, validate_no_telegram_scraping_url,
    validate_publisher_payload, PublisherPayload, PublisherTrustPolicy, SignedPublisherManifest,
    DEFAULT_SOURCE_DOWNLOAD_HOSTS, DEFAULT_SOURCE_DOWNLOAD_SUFFIXES,
    PUBLISHER_MANIFEST_SCHEMA_VERSION,
};
use thiserror::Error;
use vault::{
    validate_semver, validate_update_payload, verify_signed_update_manifest, SignedUpdateManifest,
    UpdateChannel, UpdatePayload, UpdateTrustPolicy, DEFAULT_ALLOWED_UPDATE_HOSTS,
    UPDATE_MANIFEST_SCHEMA_VERSION,
};

#[derive(Debug, Error)]
pub enum SignerError {
    #[error("{0}")]
    Usage(String),
    #[error("I/O error: {0}")]
    Io(String),
    #[error("invalid signing key: {0}")]
    InvalidKeyFormat(String),
    #[error("invalid registry bundle input: {0}")]
    Registry(#[from] registry::RegistryError),
    #[error("invalid update manifest input: {0}")]
    Vault(#[from] vault::VaultError),
    #[error("invalid publisher manifest input: {0}")]
    Source(#[from] sources::SourceError),
    #[error("JSON serialization/deserialization failed: {0}")]
    Json(#[from] serde_json::Error),
    #[error("post-sign self-verification failed: {0}")]
    SelfVerifyFailed(String),
}

/// Artifact kind supported by offline verification (`verify` subcommand).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArtifactKind {
    Registry,
    Update,
    Publisher,
}

impl ArtifactKind {
    pub fn parse(raw: &str) -> Result<Self, SignerError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "registry" => Ok(Self::Registry),
            "update" => Ok(Self::Update),
            "publisher" => Ok(Self::Publisher),
            other => Err(SignerError::Usage(format!(
                "unknown artifact kind '{other}' (expected registry, update, or publisher)"
            ))),
        }
    }
}

/// Parses an update channel (`stable` or `beta`).
pub fn parse_update_channel(raw: &str) -> Result<UpdateChannel, SignerError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "stable" => Ok(UpdateChannel::Stable),
        "beta" => Ok(UpdateChannel::Beta),
        other => Err(SignerError::Usage(format!(
            "invalid update channel '{other}' (expected stable or beta)"
        ))),
    }
}

/// Structured offline verification summary printed by `rompilot-signer verify`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerificationSummary {
    pub kind: String,
    pub schema_version: String,
    pub key_id: String,
    pub trust_tier: TrustTier,
    pub details: String,
}

/// Formats an entry suitable for `crates/registry/src/pinned_keys.rs` after validating `key_id` & public key hex.
pub fn format_pinned_key_rust_snippet(
    key_id: &str,
    pubkey_hex: &str,
) -> Result<String, SignerError> {
    validate_bundle_metadata(key_id, "2026-01-01T00:00:00Z", 1, None)?;
    let vk = VerifyingKey::from_hex(pubkey_hex.trim())
        .map_err(|err| SignerError::InvalidKeyFormat(format!("invalid public key hex: {err}")))?;
    Ok(format!("(\"{key_id}\", \"{}\"),", vk.to_hex()))
}

/// Validates recipes + metadata, signs `rompilot.registry.v1` offline, and round-trip verifies via `Registry::from_signed_bundle_with_policy`.
pub fn sign_registry_bundle(
    key_id: &str,
    issued_at: &str,
    bundle_version: u64,
    expires_at: Option<&str>,
    recipes: &[DeviceRecipe],
    key: &LoadedSigningKey,
) -> Result<SignedRegistryBundle, SignerError> {
    validate_bundle_metadata(key_id, issued_at, bundle_version, expires_at)?;
    validate_recipe_collection(recipes)?;
    let recipes_json = serde_json::to_string(recipes)?;

    let mut bundle = SignedRegistryBundle {
        schema_version: REGISTRY_BUNDLE_SCHEMA_VERSION.to_string(),
        key_id: key_id.to_string(),
        issued_at: issued_at.to_string(),
        bundle_version,
        expires_at: expires_at.map(str::to_string),
        recipes_json,
        signature_hex: String::new(),
    };
    let payload = bundle.signing_payload();
    bundle.signature_hex = key.sign_hex(&payload);

    let pub_hex = key.verifying_key_hex()?;
    let pretty = bundle.to_pretty_json()?;
    let policy = RegistryTrustPolicy {
        pinned_keys: vec![PinnedVerifyingKey {
            key_id: key_id.to_string(),
            verifying_key_hex: pub_hex,
        }],
        revoked_key_ids: Vec::new(),
        min_bundle_version: bundle_version,
        min_issued_at_utc: None,
        current_time_utc: expires_at.map(|_| issued_at.to_string()),
        allow_unpinned_custom_key: false,
    };
    Registry::from_signed_bundle_with_policy(&pretty, None, &policy)
        .map_err(|err| SignerError::SelfVerifyFailed(err.to_string()))?;

    Ok(bundle)
}

/// Validates metadata, SemVer, and payload URLs/digests, signs `rompilot.update.v1` offline,
/// and round-trip verifies every platform artifact against `verify_signed_update_manifest`.
#[allow(clippy::too_many_arguments)]
pub fn sign_update_manifest(
    key_id: &str,
    issued_at: &str,
    expires_at: Option<&str>,
    manifest_version: u64,
    channel: UpdateChannel,
    app_version: &str,
    payload: &UpdatePayload,
    allowed_hosts: &[&str],
    key: &LoadedSigningKey,
) -> Result<SignedUpdateManifest, SignerError> {
    validate_signing_metadata(key_id, issued_at, manifest_version, expires_at)
        .map_err(SignerError::Registry)?;
    validate_semver(app_version)?;
    validate_update_payload(payload, allowed_hosts)?;
    let payload_json = serde_json::to_string(payload)?;

    let mut manifest = SignedUpdateManifest {
        schema_version: UPDATE_MANIFEST_SCHEMA_VERSION.to_string(),
        key_id: key_id.to_string(),
        issued_at: issued_at.to_string(),
        expires_at: expires_at.map(str::to_string),
        manifest_version,
        channel,
        app_version: app_version.to_string(),
        payload_json,
        signature_hex: String::new(),
    };
    let msg = manifest.signing_payload();
    manifest.signature_hex = key.sign_hex(&msg);

    let pub_hex = key.verifying_key_hex()?;
    let pretty = manifest.to_pretty_json()?;
    for entry in &payload.artifacts {
        let policy = UpdateTrustPolicy {
            pinned_keys: vec![PinnedVerifyingKey {
                key_id: key_id.to_string(),
                verifying_key_hex: pub_hex.clone(),
            }],
            revoked_key_ids: Vec::new(),
            current_app_version: "0.0.0".to_string(),
            min_manifest_version: manifest_version,
            target_platform: entry.platform,
            allowed_hosts: allowed_hosts.iter().map(|h| (*h).to_string()).collect(),
            allow_prerelease: true,
            current_time_utc: expires_at.map(|_| issued_at.to_string()),
            allow_unpinned_custom_key: false,
        };
        verify_signed_update_manifest(&pretty, None, &policy)
            .map_err(|err| SignerError::SelfVerifyFailed(err.to_string()))?;
    }

    Ok(manifest)
}

/// Validates metadata, non-scraping rules, expiry (`expires_at > issued_at`), and payload rules,
/// signs `rompilot.publisher.v1` offline, and round-trip verifies via `SignedPublisherManifest::verify_with_policy`.
#[allow(clippy::too_many_arguments)]
pub fn sign_publisher_manifest(
    key_id: &str,
    publisher_id: &str,
    channel_handle: &str,
    manifest_version: u64,
    issued_at: &str,
    expires_at: &str,
    payload: &PublisherPayload,
    allowed_hosts: &[&str],
    allowed_suffixes: &[&str],
    key: &LoadedSigningKey,
) -> Result<SignedPublisherManifest, SignerError> {
    if publisher_id.trim().is_empty() || !channel_handle.trim().starts_with('@') {
        return Err(SignerError::Usage(
            "publisher manifest requires non-empty --publisher-id and --channel-handle starting with '@'"
                .to_string(),
        ));
    }
    validate_no_telegram_scraping_url(channel_handle)?;
    validate_signing_metadata(key_id, issued_at, manifest_version, Some(expires_at))?;
    let issued_ts = parse_rfc3339_utc_components(issued_at)?;
    let expires_ts = parse_rfc3339_utc_components(expires_at)?;
    if expires_ts <= issued_ts {
        return Err(SignerError::Usage(
            "publisher manifest expires_at must be strictly later than issued_at".to_string(),
        ));
    }
    validate_publisher_payload(payload, None, allowed_hosts, allowed_suffixes)?;

    let payload_json = serde_json::to_string(payload)?;
    let mut manifest = SignedPublisherManifest {
        schema_version: PUBLISHER_MANIFEST_SCHEMA_VERSION.to_string(),
        key_id: key_id.to_string(),
        publisher_id: publisher_id.trim().to_string(),
        channel_handle: channel_handle.trim().to_string(),
        manifest_version,
        issued_at: issued_at.to_string(),
        expires_at: expires_at.to_string(),
        payload_json,
        signature_hex: String::new(),
    };
    let msg = manifest.signing_payload();
    manifest.signature_hex = key.sign_hex(&msg);

    let pub_hex = key.verifying_key_hex()?;
    let policy = PublisherTrustPolicy {
        pinned_keys: vec![PinnedVerifyingKey {
            key_id: key_id.to_string(),
            verifying_key_hex: pub_hex,
        }],
        revoked_key_ids: Default::default(),
        current_utc: Some(issued_at.to_string()),
        allow_unpinned_custom_key: false,
        allowed_download_hosts: allowed_hosts.iter().map(|h| (*h).to_string()).collect(),
        allowed_download_host_suffixes: allowed_suffixes.iter().map(|s| (*s).to_string()).collect(),
    };
    manifest
        .verify_with_policy(None, &policy, None)
        .map_err(|err| SignerError::SelfVerifyFailed(err.to_string()))?;

    Ok(manifest)
}

/// Options governing offline verification via `rompilot-signer verify`.
#[derive(Debug, Clone)]
pub struct VerifyOptions<'a> {
    pub pubkey_hex: &'a str,
    pub now_utc: Option<&'a str>,
    pub current_app_version: Option<&'a str>,
    pub allow_prerelease: bool,
    pub expected_codename: Option<&'a str>,
    pub allowed_hosts: &'a [&'a str],
    pub allowed_suffixes: &'a [&'a str],
}

/// Verifies a signed JSON artifact offline against an explicit public key using production policy checks.
pub fn verify_signed_artifact(
    kind: ArtifactKind,
    raw_json: &str,
    opts: &VerifyOptions<'_>,
) -> Result<VerificationSummary, SignerError> {
    let vk = VerifyingKey::from_hex(opts.pubkey_hex.trim())
        .map_err(|err| SignerError::InvalidKeyFormat(format!("invalid public key hex: {err}")))?;
    let pub_hex = vk.to_hex();
    let default_now = epoch_secs_to_iso_utc(current_epoch_secs());
    let now_utc = opts.now_utc.unwrap_or(&default_now);

    match kind {
        ArtifactKind::Registry => {
            let parsed = SignedRegistryBundle::from_json(raw_json)?;
            let policy = RegistryTrustPolicy {
                pinned_keys: vec![PinnedVerifyingKey {
                    key_id: parsed.key_id.clone(),
                    verifying_key_hex: pub_hex,
                }],
                revoked_key_ids: Vec::new(),
                min_bundle_version: 1,
                min_issued_at_utc: None,
                current_time_utc: Some(now_utc.to_string()),
                allow_unpinned_custom_key: false,
            };
            let (reg, tier) = Registry::from_signed_bundle_with_policy(raw_json, None, &policy)?;
            Ok(VerificationSummary {
                kind: "registry".to_string(),
                schema_version: parsed.schema_version,
                key_id: parsed.key_id,
                trust_tier: tier,
                details: format!(
                    "verified bundle_version={} with {} device recipe(s)",
                    parsed.bundle_version,
                    reg.recipes().len()
                ),
            })
        }
        ArtifactKind::Update => {
            let parsed = SignedUpdateManifest::from_json(raw_json)?;
            let hosts: Vec<&str> = if opts.allowed_hosts.is_empty() {
                DEFAULT_ALLOWED_UPDATE_HOSTS.to_vec()
            } else {
                opts.allowed_hosts.to_vec()
            };
            let raw_payload: UpdatePayload = serde_json::from_str(&parsed.payload_json)?;
            let first_platform = raw_payload
                .artifacts
                .first()
                .map(|a| a.platform)
                .ok_or_else(|| {
                    SignerError::Usage("update payload has no platform artifacts".to_string())
                })?;
            let policy = UpdateTrustPolicy {
                pinned_keys: vec![PinnedVerifyingKey {
                    key_id: parsed.key_id.clone(),
                    verifying_key_hex: pub_hex,
                }],
                revoked_key_ids: Vec::new(),
                current_app_version: opts.current_app_version.unwrap_or("0.0.0").to_string(),
                min_manifest_version: 1,
                target_platform: first_platform,
                allowed_hosts: hosts.into_iter().map(str::to_string).collect(),
                allow_prerelease: opts.allow_prerelease || parsed.channel == UpdateChannel::Beta,
                current_time_utc: Some(now_utc.to_string()),
                allow_unpinned_custom_key: false,
            };
            let verified = verify_signed_update_manifest(raw_json, None, &policy)?;
            for extra in raw_payload.artifacts.iter().skip(1) {
                let mut extra_policy = policy.clone();
                extra_policy.target_platform = extra.platform;
                verify_signed_update_manifest(raw_json, None, &extra_policy)?;
            }
            Ok(VerificationSummary {
                kind: "update".to_string(),
                schema_version: verified.schema_version,
                key_id: verified.key_id,
                trust_tier: verified.trust_tier,
                details: format!(
                    "verified channel={} app_version={} manifest_version={} ({} platform artifact(s))",
                    verified.channel.as_str(),
                    verified.app_version,
                    verified.manifest_version,
                    raw_payload.artifacts.len()
                ),
            })
        }
        ArtifactKind::Publisher => {
            let parsed = SignedPublisherManifest::from_json(raw_json)?;
            let hosts: Vec<String> = if opts.allowed_hosts.is_empty() {
                DEFAULT_SOURCE_DOWNLOAD_HOSTS
                    .iter()
                    .map(|s| (*s).to_string())
                    .collect()
            } else {
                opts.allowed_hosts
                    .iter()
                    .map(|s| (*s).to_string())
                    .collect()
            };
            let suffixes: Vec<String> = if opts.allowed_suffixes.is_empty() {
                DEFAULT_SOURCE_DOWNLOAD_SUFFIXES
                    .iter()
                    .map(|s| (*s).to_string())
                    .collect()
            } else {
                opts.allowed_suffixes
                    .iter()
                    .map(|s| (*s).to_string())
                    .collect()
            };
            let policy = PublisherTrustPolicy {
                pinned_keys: vec![PinnedVerifyingKey {
                    key_id: parsed.key_id.clone(),
                    verifying_key_hex: pub_hex,
                }],
                revoked_key_ids: Default::default(),
                current_utc: Some(now_utc.to_string()),
                allow_unpinned_custom_key: false,
                allowed_download_hosts: hosts,
                allowed_download_host_suffixes: suffixes,
            };
            let verified = parsed.verify_with_policy(None, &policy, opts.expected_codename)?;
            Ok(VerificationSummary {
                kind: "publisher".to_string(),
                schema_version: parsed.schema_version,
                key_id: verified.key_id,
                trust_tier: verified.trust_tier,
                details: format!(
                    "verified signed by publisher '{}' ({}) — NOT vouched safe (build {} {})",
                    verified.publisher_id,
                    verified.channel_handle,
                    verified.build.project,
                    verified.build.version
                ),
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::key_loader::encode_lower_hex;
    use ed25519_dalek::SigningKey;
    use registry::{
        BootloaderUnlockMethod, DeviceFamily, HardwareAttestation, RecipeActionKind, RomEntry,
        UnlockPolicy, VariantConstraints,
    };
    use std::fs;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};
    use vault::{UpdateArtifactEntry, UpdatePlatform};

    fn test_seed(tag: u8) -> [u8; 32] {
        let mut seed = [0u8; 32];
        for (idx, slot) in seed.iter_mut().enumerate() {
            *slot = tag.wrapping_add((idx as u8).wrapping_mul(17));
        }
        seed
    }

    fn pkcs8_v1_der_from_seed(seed: [u8; 32]) -> Vec<u8> {
        let mut der = vec![
            0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22,
            0x04, 0x20,
        ];
        der.extend_from_slice(&seed);
        der
    }

    fn pem_from_der(der: &[u8]) -> String {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut b64 = String::new();
        for chunk in der.chunks(3) {
            let b0 = chunk[0] as usize;
            let b1 = *chunk.get(1).unwrap_or(&0) as usize;
            let b2 = *chunk.get(2).unwrap_or(&0) as usize;
            let triple = (b0 << 16) | (b1 << 8) | b2;
            b64.push(TABLE[(triple >> 18) & 0x3f] as char);
            b64.push(TABLE[(triple >> 12) & 0x3f] as char);
            b64.push(if chunk.len() > 1 {
                TABLE[(triple >> 6) & 0x3f] as char
            } else {
                '='
            });
            b64.push(if chunk.len() > 2 {
                TABLE[triple & 0x3f] as char
            } else {
                '='
            });
        }
        format!("-----BEGIN PRIVATE KEY-----\r\n{b64}\r\n-----END PRIVATE KEY-----\r\n")
    }

    fn temp_dir_for(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock valid")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("rompilot-signer-{label}-{nanos}"));
        fs::create_dir_all(&dir).expect("temp dir creates");
        dir
    }

    fn sample_recipe() -> DeviceRecipe {
        let digest = "a".repeat(64);
        DeviceRecipe {
            format_version: Some(registry::STABLE_REGISTRY_FORMAT_VERSION.to_string()),
            codename: "bluejay".to_string(),
            models: vec!["Pixel 6a".to_string()],
            skus: vec!["GX7AS".to_string()],
            roms: vec![RomEntry {
                project: "LineageOS".to_string(),
                version: "24.0".to_string(),
                sha256: digest,
                min_anti_rollback: Some(1),
                archive_filename: Some("lineage-24.0.zip".to_string()),
                archive_bytes: Some(1_024_000),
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
    fn key_loader_parses_pkcs8_pem_der_hex_and_raw_and_rejects_bad_keys() {
        let seed = test_seed(0x41);
        let expected_vk_hex =
            encode_lower_hex(&SigningKey::from_bytes(&seed).verifying_key().to_bytes());
        let der = pkcs8_v1_der_from_seed(seed);
        let pem = pem_from_der(&der);
        let hex_seed = encode_lower_hex(&seed);

        let k_pem = LoadedSigningKey::from_bytes_auto(pem.as_bytes()).expect("pem loads");
        let k_der = LoadedSigningKey::from_bytes_auto(&der).expect("der loads");
        let k_hex =
            LoadedSigningKey::from_bytes_auto(format!("{hex_seed}\n").as_bytes()).expect("hex");
        let k_raw = LoadedSigningKey::from_bytes_auto(&seed).expect("raw 32-byte seed");

        assert_eq!(k_pem.verifying_key_hex().unwrap(), expected_vk_hex);
        assert_eq!(k_der.verifying_key_hex().unwrap(), expected_vk_hex);
        assert_eq!(k_hex.verifying_key_hex().unwrap(), expected_vk_hex);
        assert_eq!(k_raw.verifying_key_hex().unwrap(), expected_vk_hex);
        assert!(format!("{k_pem:?}").contains("REDACTED"));

        // PKCS#8 v2 OneAsymmetricKey with embedded [1] BIT STRING public key
        let mut der_v2 = vec![
            0x30, 0x51, 0x02, 0x01, 0x01, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22,
            0x04, 0x20,
        ];
        der_v2.extend_from_slice(&seed);
        der_v2.extend_from_slice(&[0x81, 0x21, 0x00]);
        der_v2.extend_from_slice(&SigningKey::from_bytes(&seed).verifying_key().to_bytes());
        let k_v2 = LoadedSigningKey::from_bytes_auto(&der_v2).expect("v2 pkcs8 loads");
        assert_eq!(k_v2.verifying_key_hex().unwrap(), expected_vk_hex);

        // Mismatched v2 embedded public key is rejected.
        let mut bad_v2 = der_v2.clone();
        let last = bad_v2.len() - 1;
        bad_v2[last] ^= 0xff;
        assert!(matches!(
            LoadedSigningKey::from_bytes_auto(&bad_v2),
            Err(SignerError::InvalidKeyFormat(_))
        ));

        // Encrypted PEM rejected with actionable error.
        let encrypted =
            "-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----\n";
        assert!(matches!(
            LoadedSigningKey::from_bytes_auto(encrypted.as_bytes()),
            Err(SignerError::InvalidKeyFormat(_))
        ));

        // Trailing DER garbage rejected.
        let mut trailing_der = der;
        trailing_der.push(0x00);
        assert!(LoadedSigningKey::from_bytes_auto(&trailing_der).is_err());

        // Non-Ed25519 OID rejected.
        let bad_oid_der = pkcs8_v1_der_from_seed(seed)
            .into_iter()
            .enumerate()
            .map(|(idx, b)| if idx == 11 { 0x6e } else { b })
            .collect::<Vec<_>>();
        assert!(LoadedSigningKey::from_bytes_auto(&bad_oid_der).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn key_loader_rejects_symlinks_on_disk() {
        let dir = temp_dir_for("symlink");
        let real_path = dir.join("real.pem");
        let link_path = dir.join("link.pem");
        let pem = pem_from_der(&pkcs8_v1_der_from_seed(test_seed(0x12)));
        fs::write(&real_path, pem).expect("writes real key");
        std::os::unix::fs::symlink(&real_path, &link_path).expect("creates symlink");

        let res = LoadedSigningKey::from_key_file(&link_path);
        assert!(matches!(res, Err(SignerError::Io(_))));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn signs_and_verifies_registry_update_and_publisher_round_trip() {
        let key = LoadedSigningKey::from_bytes_auto(&pkcs8_v1_der_from_seed(test_seed(0x55)))
            .expect("key parses");
        let pub_hex = key.verifying_key_hex().expect("pub hex");

        // 1. Registry
        let bundle = sign_registry_bundle(
            "rompilot-registry-prod-v1",
            "2026-12-16T00:00:00Z",
            2,
            Some("2027-01-01T00:00:00Z"),
            &[sample_recipe()],
            &key,
        )
        .expect("registry signs");
        let bundle_json = bundle.to_pretty_json().expect("pretty json");
        let summary = verify_signed_artifact(
            ArtifactKind::Registry,
            &bundle_json,
            &VerifyOptions {
                pubkey_hex: &pub_hex,
                now_utc: Some("2026-12-16T01:00:00Z"),
                current_app_version: None,
                allow_prerelease: false,
                expected_codename: None,
                allowed_hosts: &[],
                allowed_suffixes: &[],
            },
        )
        .expect("registry verifies offline");
        assert_eq!(summary.key_id, "rompilot-registry-prod-v1");
        assert_eq!(summary.trust_tier, TrustTier::PinnedProductionKey);

        // 2. Auto-Update
        let upd_payload = UpdatePayload {
            release_notes_url: Some(
                "https://github.com/virtual-atharvv/RomPilot/releases/tag/v0.1.0".to_string(),
            ),
            summary: "Offline test release".to_string(),
            artifacts: vec![
                UpdateArtifactEntry {
                    platform: UpdatePlatform::Linux,
                    filename: "RomPilot-0.1.0.deb".to_string(),
                    url: "https://github.com/virtual-atharvv/RomPilot/releases/download/v0.1.0/RomPilot-0.1.0.deb".to_string(),
                    sha256: "b".repeat(64),
                    bytes: 42_000_000,
                },
                UpdateArtifactEntry {
                    platform: UpdatePlatform::Windows,
                    filename: "RomPilot-0.1.0-setup.exe".to_string(),
                    url: "https://github.com/virtual-atharvv/RomPilot/releases/download/v0.1.0/RomPilot-0.1.0-setup.exe".to_string(),
                    sha256: "c".repeat(64),
                    bytes: 48_000_000,
                },
            ],
        };
        let upd = sign_update_manifest(
            "rompilot-release-prod-v1",
            "2026-12-16T00:00:00Z",
            Some("2027-02-01T00:00:00Z"),
            3,
            UpdateChannel::Stable,
            "0.1.0",
            &upd_payload,
            DEFAULT_ALLOWED_UPDATE_HOSTS,
            &key,
        )
        .expect("update signs");
        let upd_json = upd.to_pretty_json().expect("pretty json");
        let upd_summary = verify_signed_artifact(
            ArtifactKind::Update,
            &upd_json,
            &VerifyOptions {
                pubkey_hex: &pub_hex,
                now_utc: Some("2026-12-16T01:00:00Z"),
                current_app_version: Some("0.0.1"),
                allow_prerelease: false,
                expected_codename: None,
                allowed_hosts: DEFAULT_ALLOWED_UPDATE_HOSTS,
                allowed_suffixes: &[],
            },
        )
        .expect("update verifies offline");
        assert!(upd_summary.details.contains("2 platform artifact(s)"));

        // 3. Telegram Path B Publisher Manifest
        let pub_payload = PublisherPayload {
            codename: "bluejay".to_string(),
            project: "CustomOSS".to_string(),
            version: "1.2".to_string(),
            android: Some("16".to_string()),
            download_url:
                "https://sourceforge.net/projects/crdroid/files/bluejay/custom.zip/download"
                    .to_string(),
            sha256: "d".repeat(64),
            bytes: 999_000_000,
            published_at: "2026-12-15T12:00:00Z".to_string(),
            maintainer_claim: Some("Tested VoLTE on Airtel".to_string()),
        };
        let pub_manifest = sign_publisher_manifest(
            "alice-k1",
            "alice",
            "@alice_bluejay",
            2,
            "2026-12-16T00:00:00Z",
            "2026-12-30T00:00:00Z",
            &pub_payload,
            DEFAULT_SOURCE_DOWNLOAD_HOSTS,
            DEFAULT_SOURCE_DOWNLOAD_SUFFIXES,
            &key,
        )
        .expect("publisher manifest signs");
        let pub_json = serde_json::to_string_pretty(&pub_manifest).expect("pretty json");
        let pub_summary = verify_signed_artifact(
            ArtifactKind::Publisher,
            &pub_json,
            &VerifyOptions {
                pubkey_hex: &pub_hex,
                now_utc: Some("2026-12-16T01:00:00Z"),
                current_app_version: None,
                allow_prerelease: false,
                expected_codename: Some("bluejay"),
                allowed_hosts: &[],
                allowed_suffixes: &[],
            },
        )
        .expect("publisher verifies offline");
        assert!(pub_summary.details.contains("NOT vouched safe"));

        // Tamper test: flipped signature/payload must fail verification.
        let tampered_pub_json = pub_json.replace("CustomOSS", "FakeOSS");
        assert!(verify_signed_artifact(
            ArtifactKind::Publisher,
            &tampered_pub_json,
            &VerifyOptions {
                pubkey_hex: &pub_hex,
                now_utc: Some("2026-12-16T01:00:00Z"),
                current_app_version: None,
                allow_prerelease: false,
                expected_codename: None,
                allowed_hosts: &[],
                allowed_suffixes: &[],
            },
        )
        .is_err());
    }

    #[test]
    fn formats_pinned_key_snippet() {
        let vk = LoadedSigningKey::from_bytes_auto(&test_seed(0x7a))
            .expect("key loads")
            .verifying_key_hex()
            .expect("pub hex");
        let snippet = format_pinned_key_rust_snippet("rompilot-registry-prod-v1", &vk)
            .expect("snippet formats");
        assert_eq!(
            snippet,
            format!("(\"rompilot-registry-prod-v1\", \"{vk}\"),")
        );
        assert!(format_pinned_key_rust_snippet("bad key id", &vk).is_err());
    }
}
