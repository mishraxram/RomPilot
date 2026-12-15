//! Telegram Path B opt-in signed maintainer manifest (`rompilot.json`) verifier (`04_ROM_SOURCES.md`).
//!
//! Rules enforced here:
//! - Path C (user account MTProto client) is excluded; `t.me/s/` HTML scraping URLs are rejected cleanly.
//! - Publisher keys live strictly in a revocable pinned table (`PRODUCTION_PUBLISHER_PINNED_KEYS`),
//!   empty by default until a consenting maintainer key is reviewed and committed.
//! - Every maintainer claim (e.g. "tested") is surfaced explicitly as an unverified claim, never proof.

use crate::contract::RomSourceBuild;
use crate::SourceError;
use registry::pinned_keys::{
    production_publisher_pinned_keys, production_publisher_revoked_key_ids,
};
#[cfg(any(test, feature = "test-signing"))]
use registry::EphemeralSigningKey;
use registry::{
    parse_rfc3339_utc_components, validate_signing_metadata, PinnedVerifyingKey, TrustTier,
    VerifyingKey,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use vault::{is_valid_sha256_hex, validate_https_allowlisted_url_with_suffixes};

/// Schema identifier required on opt-in maintainer manifests (`rompilot.json`).
pub const PUBLISHER_MANIFEST_SCHEMA_VERSION: &str = "rompilot.publisher.v1";
/// Domain separation prefix isolating publisher manifests from registry & updater signatures.
pub const PUBLISHER_MANIFEST_DOMAIN_TAG: &str = "ROMPILOT_PUBLISHER_MANIFEST_V1";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublisherPayload {
    pub codename: String,
    pub project: String,
    pub version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub android: Option<String>,
    pub download_url: String,
    pub sha256: String,
    pub bytes: u64,
    pub published_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub maintainer_claim: Option<String>,
}

/// Offline-signed Telegram Path B manifest (`rompilot.json`) verified prior to parsing `payload_json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedPublisherManifest {
    pub schema_version: String,
    pub key_id: String,
    pub publisher_id: String,
    pub channel_handle: String,
    #[serde(default = "default_manifest_version")]
    pub manifest_version: u64,
    pub issued_at: String,
    pub expires_at: String,
    pub payload_json: String,
    pub signature_hex: String,
}

#[derive(Debug, Clone)]
pub struct PublisherTrustPolicy {
    pub pinned_keys: Vec<PinnedVerifyingKey>,
    pub revoked_key_ids: BTreeSet<String>,
    pub current_utc: Option<String>,
    pub allow_unpinned_custom_key: bool,
    pub allowed_download_hosts: Vec<String>,
    pub allowed_download_host_suffixes: Vec<String>,
}

impl PublisherTrustPolicy {
    /// Strict production posture reading revocable pinned publisher keys from `crates/registry`.
    pub fn production_pinned(
        current_utc: Option<String>,
        allowed_download_hosts: Vec<String>,
        allowed_download_host_suffixes: Vec<String>,
    ) -> Self {
        Self {
            pinned_keys: production_publisher_pinned_keys(),
            revoked_key_ids: production_publisher_revoked_key_ids().into_iter().collect(),
            current_utc,
            allow_unpinned_custom_key: false,
            allowed_download_hosts,
            allowed_download_host_suffixes,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedPublisherManifest {
    pub publisher_id: String,
    pub channel_handle: String,
    pub key_id: String,
    pub trust_tier: TrustTier,
    pub build: RomSourceBuild,
}

/// Rejects Telegram web scraping URLs (`t.me/s/` or `telegram.me/s/`).
pub fn validate_no_telegram_scraping_url(url: &str) -> Result<(), SourceError> {
    let lower = url.trim().to_ascii_lowercase();
    if lower.contains("t.me/s/") || lower.contains("telegram.me/s/") {
        return Err(SourceError::ScrapingForbidden(
            "Telegram web scraping URLs (t.me/s/) are strictly prohibited (04_ROM_SOURCES.md)."
                .to_string(),
        ));
    }
    Ok(())
}

fn default_manifest_version() -> u64 {
    1
}

impl SignedPublisherManifest {
    pub fn signing_payload(&self) -> Vec<u8> {
        format!(
            "{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}",
            PUBLISHER_MANIFEST_DOMAIN_TAG,
            self.schema_version,
            self.key_id,
            self.publisher_id,
            self.channel_handle,
            self.manifest_version,
            self.issued_at,
            self.expires_at,
            self.payload_json.len(),
            self.payload_json
        )
        .into_bytes()
    }

    pub fn from_json(raw: &str) -> Result<Self, SourceError> {
        serde_json::from_str(raw).map_err(|err| {
            SourceError::InvalidPublisherManifest(format!("invalid rompilot.json syntax: {err}"))
        })
    }

    #[cfg(any(test, feature = "test-signing"))]
    #[allow(clippy::too_many_arguments)]
    pub fn sign_with(
        key_id: impl Into<String>,
        publisher_id: impl Into<String>,
        channel_handle: impl Into<String>,
        issued_at: impl Into<String>,
        expires_at: impl Into<String>,
        payload: &PublisherPayload,
        signing_key: &EphemeralSigningKey,
    ) -> Result<Self, SourceError> {
        let key_id = key_id.into();
        let publisher_id = publisher_id.into();
        let channel_handle = channel_handle.into();
        let issued_at = issued_at.into();
        let expires_at = expires_at.into();
        validate_signing_metadata(&key_id, &issued_at, 1, Some(&expires_at))
            .map_err(|err| SourceError::InvalidPublisherManifest(err.to_string()))?;
        let payload_json = serde_json::to_string(payload)
            .map_err(|err| SourceError::InvalidPublisherManifest(err.to_string()))?;

        let mut manifest = Self {
            schema_version: PUBLISHER_MANIFEST_SCHEMA_VERSION.to_string(),
            key_id,
            publisher_id,
            channel_handle,
            manifest_version: 1,
            issued_at,
            expires_at,
            payload_json,
            signature_hex: String::new(),
        };
        let msg = manifest.signing_payload();
        manifest.signature_hex = signing_key.sign_hex(&msg);
        Ok(manifest)
    }

    /// Strictly verifies signature BEFORE parsing `payload_json`, checking key pinning, revocation,
    /// expiration, non-scraping rules, HTTPS host allowlist, and SHA-256 format.
    pub fn verify_with_policy(
        &self,
        supplied_verifying_key_hex: Option<&str>,
        policy: &PublisherTrustPolicy,
        expected_codename: Option<&str>,
    ) -> Result<VerifiedPublisherManifest, SourceError> {
        if self.schema_version != PUBLISHER_MANIFEST_SCHEMA_VERSION {
            return Err(SourceError::InvalidPublisherManifest(format!(
                "unsupported publisher manifest schema '{}'",
                self.schema_version
            )));
        }
        if self.publisher_id.trim().is_empty() || !self.channel_handle.trim().starts_with('@') {
            return Err(SourceError::InvalidPublisherManifest(
                "publisher manifest requires non-empty publisher_id and @channel_handle"
                    .to_string(),
            ));
        }
        validate_no_telegram_scraping_url(&self.channel_handle)?;
        validate_signing_metadata(
            &self.key_id,
            &self.issued_at,
            self.manifest_version,
            Some(&self.expires_at),
        )
        .map_err(|err| SourceError::InvalidPublisherManifest(err.to_string()))?;
        let issued = parse_rfc3339_utc_components(&self.issued_at)
            .map_err(|err| SourceError::InvalidPublisherManifest(err.to_string()))?;
        let expires = parse_rfc3339_utc_components(&self.expires_at)
            .map_err(|err| SourceError::InvalidPublisherManifest(err.to_string()))?;
        if expires <= issued {
            return Err(SourceError::PublisherManifestExpired(
                "expires_at must be strictly later than issued_at".to_string(),
            ));
        }

        if policy.revoked_key_ids.contains(&self.key_id) {
            return Err(SourceError::PublisherKeyRevoked(self.key_id.clone()));
        }

        let pinned_entry = policy
            .pinned_keys
            .iter()
            .find(|entry| entry.key_id == self.key_id);
        let (verifying_key, trust_tier) = match pinned_entry {
            Some(pinned) => {
                let vk = VerifyingKey::from_hex(&pinned.verifying_key_hex)
                    .map_err(|_| SourceError::UntrustedPublisherKey(self.key_id.clone()))?;
                (vk, TrustTier::PinnedProductionKey)
            }
            None => {
                if !policy.allow_unpinned_custom_key {
                    return Err(SourceError::UntrustedPublisherKey(self.key_id.clone()));
                }
                let supplied = supplied_verifying_key_hex
                    .ok_or_else(|| SourceError::UntrustedPublisherKey(self.key_id.clone()))?;
                let vk = VerifyingKey::from_hex(supplied)
                    .map_err(|_| SourceError::UntrustedPublisherKey(self.key_id.clone()))?;
                (vk, TrustTier::CustomKeyUnpinned)
            }
        };

        let msg = self.signing_payload();
        verifying_key
            .verify_hex(&msg, &self.signature_hex)
            .map_err(|_| SourceError::InvalidPublisherSignature)?;

        if let Some(now_raw) = policy.current_utc.as_deref() {
            let now = parse_rfc3339_utc_components(now_raw)
                .map_err(|err| SourceError::InvalidPublisherManifest(err.to_string()))?;
            if now >= expires {
                return Err(SourceError::PublisherManifestExpired(format!(
                    "manifest expired at {}",
                    self.expires_at
                )));
            }
        }

        let payload: PublisherPayload =
            serde_json::from_str(&self.payload_json).map_err(|err| {
                SourceError::InvalidPublisherManifest(format!("invalid signed payload_json: {err}"))
            })?;
        let allowed_hosts: Vec<&str> = policy
            .allowed_download_hosts
            .iter()
            .map(String::as_str)
            .collect();
        let allowed_suffixes: Vec<&str> = policy
            .allowed_download_host_suffixes
            .iter()
            .map(String::as_str)
            .collect();
        let filename = validate_publisher_payload(
            &payload,
            expected_codename,
            &allowed_hosts,
            &allowed_suffixes,
        )?;

        let claim_formatted = payload
            .maintainer_claim
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|c| format!("Claim (NOT verified by RomPilot): {c}"));

        let build = RomSourceBuild {
            project: payload.project,
            version: payload.version,
            android: payload.android,
            url: payload.download_url,
            size: Some(payload.bytes),
            sha256: Some(payload.sha256),
            signature: Some(format!(
                "Telegram Path B manifest signed by publisher '{}' (key {}, tier {:?})",
                self.publisher_id, self.key_id, trust_tier
            )),
            published_at: payload.published_at,
            official: false,
            filename,
            auxiliary_files: Vec::new(),
            unverified_claim: claim_formatted,
            provenance_note: format!(
                "Opt-in signed manifest from {} ({}); trust is decided by Step 3 Inspector.",
                self.channel_handle, self.publisher_id
            ),
        };

        Ok(VerifiedPublisherManifest {
            publisher_id: self.publisher_id.clone(),
            channel_handle: self.channel_handle.clone(),
            key_id: self.key_id.clone(),
            trust_tier,
            build,
        })
    }
}

/// Validates inner [`PublisherPayload`] fields (non-scraping, optional codename match,
/// non-empty project/version, RFC 3339 UTC `published_at`, SHA-256, non-zero byte count,
/// and allowlisted HTTPS host/suffix) and returns the sanitized fallback filename.
pub fn validate_publisher_payload(
    payload: &PublisherPayload,
    expected_codename: Option<&str>,
    allowed_download_hosts: &[&str],
    allowed_download_host_suffixes: &[&str],
) -> Result<String, SourceError> {
    if payload.codename.trim().is_empty() {
        return Err(SourceError::InvalidPublisherManifest(
            "publisher payload codename must not be empty".to_string(),
        ));
    }
    if payload.project.trim().is_empty() || payload.version.trim().is_empty() {
        return Err(SourceError::InvalidPublisherManifest(
            "publisher payload project and version must not be empty".to_string(),
        ));
    }
    parse_rfc3339_utc_components(&payload.published_at)
        .map_err(|err| SourceError::InvalidPublisherManifest(err.to_string()))?;
    validate_no_telegram_scraping_url(&payload.download_url)?;

    if let Some(target_codename) = expected_codename {
        if !payload
            .codename
            .trim()
            .eq_ignore_ascii_case(target_codename.trim())
        {
            return Err(SourceError::InvalidPublisherManifest(format!(
                "manifest targets '{}', scanned device is '{}'",
                payload.codename, target_codename
            )));
        }
    }
    if !is_valid_sha256_hex(&payload.sha256) {
        return Err(SourceError::InvalidPublisherManifest(
            "publisher payload sha256 must be 64 lowercase hex characters".to_string(),
        ));
    }
    if payload.bytes == 0 {
        return Err(SourceError::InvalidPublisherManifest(
            "publisher payload bytes must be greater than zero".to_string(),
        ));
    }

    validate_https_allowlisted_url_with_suffixes(
        &payload.download_url,
        allowed_download_hosts,
        allowed_download_host_suffixes,
    )?;

    let filename = payload
        .download_url
        .rsplit('/')
        .next()
        .filter(|s| !s.is_empty() && *s != "download")
        .unwrap_or("rom-package.zip")
        .to_string();
    Ok(filename)
}

#[cfg(test)]
mod tests {
    use super::{PublisherPayload, PublisherTrustPolicy, SignedPublisherManifest};
    use crate::contract::to_official_inspect_hash_match;
    use crate::http_client::{DEFAULT_SOURCE_DOWNLOAD_HOSTS, DEFAULT_SOURCE_DOWNLOAD_SUFFIXES};
    use crate::SourceError;
    use registry::pinned_keys::production_publisher_pinned_keys;
    use registry::{EphemeralSigningKey, PinnedVerifyingKey, TrustTier};

    #[test]
    fn telegram_path_b_enforces_pinned_keys_revocation_expiry_non_scraping_and_claim_honesty() {
        // Compiled-in production publisher table stays fail-closed empty unless reviewed & committed.
        assert!(production_publisher_pinned_keys().is_empty());

        let signer = EphemeralSigningKey::from_seed([0x77; 32]);
        let pub_hex = signer.verifying_key().to_hex();
        let sha = "a".repeat(64);
        let payload = PublisherPayload {
            codename: "bluejay".to_string(),
            project: "LineageOS-Maintainer".to_string(),
            version: "24.0-unofficial".to_string(),
            android: Some("17".to_string()),
            download_url: "https://sourceforge.net/projects/crdroid/files/bluejay/rom.zip/download"
                .to_string(),
            sha256: sha,
            bytes: 1_200_000_000,
            published_at: "2026-12-15T12:00:00Z".to_string(),
            maintainer_claim: Some("Tested clean boot on my Pixel 6a".to_string()),
        };
        let manifest = SignedPublisherManifest::sign_with(
            "maintainer-bluejay-k1",
            "maintainer-alice",
            "@rompilot_maintainer",
            "2026-12-15T12:00:00Z",
            "2026-12-30T12:00:00Z",
            &payload,
            &signer,
        )
        .expect("publisher manifest signs");

        let prod_policy = PublisherTrustPolicy::production_pinned(
            Some("2026-12-16T00:00:00Z".to_string()),
            DEFAULT_SOURCE_DOWNLOAD_HOSTS
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
            DEFAULT_SOURCE_DOWNLOAD_SUFFIXES
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
        );
        assert!(matches!(
            manifest.verify_with_policy(Some(&pub_hex), &prod_policy, Some("bluejay")),
            Err(SourceError::UntrustedPublisherKey(_))
        ));

        let mut pinned_policy = prod_policy;
        pinned_policy.pinned_keys.push(PinnedVerifyingKey {
            key_id: "maintainer-bluejay-k1".to_string(),
            verifying_key_hex: pub_hex,
        });
        let verified = manifest
            .verify_with_policy(None, &pinned_policy, Some("bluejay"))
            .expect("pinned maintainer manifest verifies");
        assert_eq!(verified.trust_tier, TrustTier::PinnedProductionKey);
        assert!(!verified.build.official);
        assert!(verified
            .build
            .unverified_claim
            .as_deref()
            .is_some_and(|c| c.contains("NOT verified by RomPilot")));
        assert!(to_official_inspect_hash_match(&verified.build).is_none());

        let mut revoked_policy = pinned_policy.clone();
        revoked_policy
            .revoked_key_ids
            .insert("maintainer-bluejay-k1".to_string());
        assert!(matches!(
            manifest.verify_with_policy(None, &revoked_policy, Some("bluejay")),
            Err(SourceError::PublisherKeyRevoked(_))
        ));

        let mut expired_policy = pinned_policy.clone();
        expired_policy.current_utc = Some("2027-01-01T00:00:00Z".to_string());
        assert!(matches!(
            manifest.verify_with_policy(None, &expired_policy, Some("bluejay")),
            Err(SourceError::PublisherManifestExpired(_))
        ));

        let mut tampered = manifest.clone();
        tampered.payload_json = tampered.payload_json.replace("bluejay", "oriole");
        assert!(matches!(
            tampered.verify_with_policy(None, &pinned_policy, None),
            Err(SourceError::InvalidPublisherSignature)
        ));

        let scrape_payload = PublisherPayload {
            download_url: "https://t.me/s/somechannel/123".to_string(),
            ..payload
        };
        let scrape_manifest = SignedPublisherManifest::sign_with(
            "maintainer-bluejay-k1",
            "maintainer-alice",
            "@rompilot_maintainer",
            "2026-12-15T12:00:00Z",
            "2026-12-30T12:00:00Z",
            &scrape_payload,
            &signer,
        )
        .expect("signs");
        assert!(matches!(
            scrape_manifest.verify_with_policy(None, &pinned_policy, Some("bluejay")),
            Err(SourceError::ScrapingForbidden(_))
        ));
    }
}
