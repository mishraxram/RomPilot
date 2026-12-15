use crate::{
    is_valid_sha256_hex, resumable_download_and_verify, stage_verified_file_for_flash,
    validate_https_allowlisted_url, DownloadFetcher, DownloadSpec, VaultError, VerifiedFlashStage,
};
use registry::pinned_keys::{production_update_pinned_keys, production_update_revoked_key_ids};
#[cfg(any(test, feature = "test-signing"))]
use registry::EphemeralSigningKey;
use registry::{
    parse_rfc3339_utc_components, validate_signing_metadata, PinnedVerifyingKey, TrustTier,
    VerifyingKey,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// Schema version required for signed RomPilot auto-update manifests (`v1.0 GA`).
pub const UPDATE_MANIFEST_SCHEMA_VERSION: &str = "rompilot.update.v1";
/// Domain separation prefix preventing cross-protocol replay with registry bundles.
pub const UPDATE_SIGNING_DOMAIN_TAG: &str = "ROMPILOT_UPDATE_MANIFEST_V1";
/// Default allowlisted HTTPS origins permitted to serve signed updater artifacts and notes.
pub const DEFAULT_ALLOWED_UPDATE_HOSTS: &[&str] = &[
    "github.com",
    "objects.githubusercontent.com",
    "releases.rompilot.invalid",
];

/// Update release channel enforced by [`UpdateTrustPolicy`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdateChannel {
    Stable,
    Beta,
}

impl UpdateChannel {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Stable => "stable",
            Self::Beta => "beta",
        }
    }
}

/// Target desktop OS binary inside a signed update manifest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdatePlatform {
    Linux,
    MacOs,
    Windows,
}

impl UpdatePlatform {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Linux => "linux",
            Self::MacOs => "macos",
            Self::Windows => "windows",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, VaultError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "linux" => Ok(Self::Linux),
            "macos" | "darwin" => Ok(Self::MacOs),
            "windows" => Ok(Self::Windows),
            other => Err(VaultError::InvalidUpdateManifest(format!(
                "unsupported target platform '{other}'"
            ))),
        }
    }

    pub fn current_host() -> Self {
        #[cfg(target_os = "macos")]
        {
            Self::MacOs
        }
        #[cfg(target_os = "windows")]
        {
            Self::Windows
        }
        #[cfg(not(any(target_os = "macos", target_os = "windows")))]
        {
            Self::Linux
        }
    }
}

/// Single OS installer descriptor inside a verified update manifest payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateArtifactEntry {
    pub platform: UpdatePlatform,
    pub filename: String,
    pub url: String,
    pub sha256: String,
    pub bytes: u64,
}

/// Inner JSON payload authenticated by [`SignedUpdateManifest::signature_hex`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdatePayload {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release_notes_url: Option<String>,
    pub summary: String,
    pub artifacts: Vec<UpdateArtifactEntry>,
}

/// Domain-separated, offline-signed auto-update manifest verified before parsing `payload_json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedUpdateManifest {
    pub schema_version: String,
    pub key_id: String,
    pub issued_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
    pub manifest_version: u64,
    pub channel: UpdateChannel,
    pub app_version: String,
    pub payload_json: String,
    pub signature_hex: String,
}

impl SignedUpdateManifest {
    /// Returns the domain-separated byte sequence covered by `signature_hex`.
    pub fn signing_payload(&self) -> Vec<u8> {
        format!(
            "{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}",
            UPDATE_SIGNING_DOMAIN_TAG,
            self.schema_version,
            self.key_id,
            self.issued_at,
            self.expires_at.as_deref().unwrap_or(""),
            self.manifest_version,
            self.channel.as_str(),
            self.app_version,
            self.payload_json.len(),
            self.payload_json
        )
        .into_bytes()
    }

    /// Parses a JSON-encoded signed update manifest.
    pub fn from_json(raw: &str) -> Result<Self, VaultError> {
        serde_json::from_str(raw).map_err(|err| {
            VaultError::InvalidUpdateManifest(format!("invalid update manifest JSON: {err}"))
        })
    }

    /// Serializes this update manifest as pretty-printed JSON.
    pub fn to_pretty_json(&self) -> Result<String, VaultError> {
        serde_json::to_string_pretty(self).map_err(|err| {
            VaultError::InvalidUpdateManifest(format!("failed to serialize update manifest: {err}"))
        })
    }

    /// Validates metadata, SemVer, and payload URLs/digests, then signs offline with Ed25519.
    #[cfg(any(test, feature = "test-signing"))]
    #[allow(clippy::too_many_arguments)]
    pub fn sign_with(
        key_id: impl Into<String>,
        issued_at: impl Into<String>,
        expires_at: Option<String>,
        manifest_version: u64,
        channel: UpdateChannel,
        app_version: impl Into<String>,
        payload: &UpdatePayload,
        allowed_hosts: &[&str],
        signer: &EphemeralSigningKey,
    ) -> Result<Self, VaultError> {
        let key_id = key_id.into();
        let issued_at = issued_at.into();
        let app_version = app_version.into();
        validate_signing_metadata(&key_id, &issued_at, manifest_version, expires_at.as_deref())
            .map_err(|err| VaultError::InvalidUpdateManifest(err.to_string()))?;
        parse_semver(&app_version)?;
        validate_update_payload(payload, allowed_hosts)?;

        let payload_json = serde_json::to_string(payload).map_err(|err| {
            VaultError::InvalidUpdateManifest(format!("failed to serialize update payload: {err}"))
        })?;

        let mut manifest = Self {
            schema_version: UPDATE_MANIFEST_SCHEMA_VERSION.to_string(),
            key_id,
            issued_at,
            expires_at,
            manifest_version,
            channel,
            app_version,
            payload_json,
            signature_hex: String::new(),
        };
        let bytes = manifest.signing_payload();
        manifest.signature_hex = signer.sign_hex(&bytes);
        Ok(manifest)
    }
}

/// Fail-closed policy governing signed auto-update verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateTrustPolicy {
    #[serde(default)]
    pub pinned_keys: Vec<PinnedVerifyingKey>,
    #[serde(default)]
    pub revoked_key_ids: Vec<String>,
    pub current_app_version: String,
    pub min_manifest_version: u64,
    pub target_platform: UpdatePlatform,
    pub allowed_hosts: Vec<String>,
    #[serde(default)]
    pub allow_prerelease: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_time_utc: Option<String>,
    #[serde(default)]
    pub allow_unpinned_custom_key: bool,
}

impl Default for UpdateTrustPolicy {
    fn default() -> Self {
        Self {
            pinned_keys: Vec::new(),
            revoked_key_ids: Vec::new(),
            current_app_version: env!("CARGO_PKG_VERSION").to_string(),
            min_manifest_version: 1,
            target_platform: UpdatePlatform::current_host(),
            allowed_hosts: DEFAULT_ALLOWED_UPDATE_HOSTS
                .iter()
                .map(|host| (*host).to_string())
                .collect(),
            allow_prerelease: false,
            current_time_utc: None,
            allow_unpinned_custom_key: false,
        }
    }
}

impl UpdateTrustPolicy {
    /// Constructs a fail-closed production update policy wired to compiled-in release keys.
    pub fn production_pinned(
        current_app_version: impl Into<String>,
        target_platform: UpdatePlatform,
        current_time_utc: Option<String>,
    ) -> Self {
        Self {
            pinned_keys: production_update_pinned_keys(),
            revoked_key_ids: production_update_revoked_key_ids(),
            current_app_version: current_app_version.into(),
            min_manifest_version: 1,
            target_platform,
            allowed_hosts: DEFAULT_ALLOWED_UPDATE_HOSTS
                .iter()
                .map(|host| (*host).to_string())
                .collect(),
            allow_prerelease: false,
            current_time_utc,
            allow_unpinned_custom_key: false,
        }
    }
}

/// Authenticated update decision ready for user-confirmed staged download.
///
/// Intentionally omits `Deserialize` so untrusted JSON cannot forge a verified update plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VerifiedUpdatePlan {
    pub schema_version: String,
    pub key_id: String,
    pub trust_tier: TrustTier,
    pub channel: UpdateChannel,
    pub app_version: String,
    pub manifest_version: u64,
    pub issued_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub release_notes_url: Option<String>,
    pub summary: String,
    pub artifact: UpdateArtifactEntry,
    pub needs_user_confirmation: bool,
}

/// Staged, read-only verified update installer held inside an app-owned `0700` directory.
#[derive(Debug)]
pub struct StagedUpdateInstall {
    pub app_version: String,
    pub manifest_version: u64,
    pub key_id: String,
    pub trust_tier: TrustTier,
    pub downloaded_path: PathBuf,
    pub resumed_from_bytes: u64,
    pub stage: VerifiedFlashStage,
    pub needs_user_confirmation: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SemVer {
    major: u64,
    minor: u64,
    patch: u64,
    prerelease: Vec<PrereleaseId>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum PrereleaseId {
    Numeric(u64),
    AlphaNum(String),
}

impl Ord for PrereleaseId {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        match (self, other) {
            (Self::Numeric(a), Self::Numeric(b)) => a.cmp(b),
            (Self::Numeric(_), Self::AlphaNum(_)) => std::cmp::Ordering::Less,
            (Self::AlphaNum(_), Self::Numeric(_)) => std::cmp::Ordering::Greater,
            (Self::AlphaNum(a), Self::AlphaNum(b)) => a.cmp(b),
        }
    }
}

impl PartialOrd for PrereleaseId {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for SemVer {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        (self.major, self.minor, self.patch)
            .cmp(&(other.major, other.minor, other.patch))
            .then_with(
                || match (self.prerelease.is_empty(), other.prerelease.is_empty()) {
                    (true, true) => std::cmp::Ordering::Equal,
                    (true, false) => std::cmp::Ordering::Greater,
                    (false, true) => std::cmp::Ordering::Less,
                    (false, false) => {
                        for (a, b) in self.prerelease.iter().zip(other.prerelease.iter()) {
                            let ord = a.cmp(b);
                            if ord != std::cmp::Ordering::Equal {
                                return ord;
                            }
                        }
                        self.prerelease.len().cmp(&other.prerelease.len())
                    }
                },
            )
    }
}

impl PartialOrd for SemVer {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

/// Validates that `raw` is a clean strict `MAJOR.MINOR.PATCH[-PRERELEASE]` SemVer string.
pub fn validate_semver(raw: &str) -> Result<(), VaultError> {
    parse_semver(raw).map(|_| ())
}

fn parse_semver(raw: &str) -> Result<SemVer, VaultError> {
    if raw.is_empty()
        || raw != raw.trim()
        || raw.contains('+')
        || raw.chars().any(char::is_whitespace)
    {
        return Err(VaultError::InvalidUpdateManifest(format!(
            "invalid SemVer version '{raw}'"
        )));
    }
    let trimmed = raw;
    let (core, pre_opt) = match trimmed.split_once('-') {
        Some((c, p)) => {
            if p.is_empty() {
                return Err(VaultError::InvalidUpdateManifest(format!(
                    "empty prerelease suffix in version '{raw}'"
                )));
            }
            (c, Some(p))
        }
        None => (trimmed, None),
    };

    let core_parts: Vec<&str> = core.split('.').collect();
    if core_parts.len() != 3 {
        return Err(VaultError::InvalidUpdateManifest(format!(
            "version '{raw}' must contain MAJOR.MINOR.PATCH"
        )));
    }
    let parse_core = |part: &str| -> Result<u64, VaultError> {
        if part.is_empty()
            || !part.bytes().all(|b| b.is_ascii_digit())
            || (part.len() > 1 && part.starts_with('0'))
        {
            return Err(VaultError::InvalidUpdateManifest(format!(
                "invalid SemVer numeric component '{part}' in '{raw}'"
            )));
        }
        part.parse::<u64>()
            .map_err(|_| VaultError::InvalidUpdateManifest(format!("overflow in '{raw}'")))
    };

    let major = parse_core(core_parts[0])?;
    let minor = parse_core(core_parts[1])?;
    let patch = parse_core(core_parts[2])?;

    let mut prerelease = Vec::new();
    if let Some(pre) = pre_opt {
        for seg in pre.split('.') {
            if seg.is_empty() || !seg.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
                return Err(VaultError::InvalidUpdateManifest(format!(
                    "invalid prerelease identifier '{seg}' in '{raw}'"
                )));
            }
            if seg.bytes().all(|b| b.is_ascii_digit()) {
                if seg.len() > 1 && seg.starts_with('0') {
                    return Err(VaultError::InvalidUpdateManifest(format!(
                        "leading zero in numeric prerelease '{seg}' of '{raw}'"
                    )));
                }
                let val = seg.parse::<u64>().map_err(|_| {
                    VaultError::InvalidUpdateManifest(format!("overflow in '{raw}'"))
                })?;
                prerelease.push(PrereleaseId::Numeric(val));
            } else {
                prerelease.push(PrereleaseId::AlphaNum(seg.to_string()));
            }
        }
    }

    Ok(SemVer {
        major,
        minor,
        patch,
        prerelease,
    })
}

fn is_safe_update_filename(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('-')
        && !name.contains("..")
        && !name.contains('/')
        && !name.contains('\\')
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

/// Validates update payload summary, optional release-notes URL, and non-duplicate platform artifacts.
pub fn validate_update_payload(
    payload: &UpdatePayload,
    allowed_hosts: &[&str],
) -> Result<(), VaultError> {
    if payload.summary.trim().is_empty() {
        return Err(VaultError::InvalidUpdateManifest(
            "update payload summary must not be empty".to_string(),
        ));
    }
    if let Some(notes_url) = &payload.release_notes_url {
        validate_https_allowlisted_url(notes_url, allowed_hosts)?;
    }
    if payload.artifacts.is_empty() {
        return Err(VaultError::InvalidUpdateManifest(
            "update payload must contain at least one platform artifact".to_string(),
        ));
    }
    let mut seen_platforms = BTreeSet::new();
    for entry in &payload.artifacts {
        if !seen_platforms.insert(entry.platform.as_str()) {
            return Err(VaultError::InvalidUpdateManifest(format!(
                "duplicate artifact entry for platform '{}'",
                entry.platform.as_str()
            )));
        }
        if !is_safe_update_filename(&entry.filename) {
            return Err(VaultError::InvalidUpdateManifest(format!(
                "unsafe update filename '{}'",
                entry.filename
            )));
        }
        validate_https_allowlisted_url(&entry.url, allowed_hosts)?;
        if !is_valid_sha256_hex(&entry.sha256) {
            return Err(VaultError::HashMismatch {
                expected: "64 lowercase hex chars".to_string(),
                actual: entry.sha256.clone(),
            });
        }
        if entry.bytes == 0 {
            return Err(VaultError::TruncatedFile {
                expected: 1,
                actual: 0,
            });
        }
    }
    Ok(())
}

/// Verifies a signed auto-update manifest fail-closed under [`UpdateTrustPolicy`]:
/// 1. Validates envelope metadata, channel/prerelease gate, key pinning/revocation, rollback floor,
///    UTC expiry, and strict SemVer upgrade monotonicity (`candidate > current`).
/// 2. Verifies the Ed25519 signature over [`SignedUpdateManifest::signing_payload`] BEFORE
///    deserializing untrusted `payload_json`.
/// 3. Validates every artifact URL (`https://` + allowlist), safe filename, byte size, and SHA-256.
pub fn verify_signed_update_manifest(
    manifest_json: &str,
    supplied_key_hex: Option<&str>,
    policy: &UpdateTrustPolicy,
) -> Result<VerifiedUpdatePlan, VaultError> {
    let manifest = SignedUpdateManifest::from_json(manifest_json)?;
    if manifest.schema_version != UPDATE_MANIFEST_SCHEMA_VERSION {
        return Err(VaultError::InvalidUpdateManifest(format!(
            "unsupported update manifest schema_version '{}'",
            manifest.schema_version
        )));
    }
    validate_signing_metadata(
        &manifest.key_id,
        &manifest.issued_at,
        manifest.manifest_version,
        manifest.expires_at.as_deref(),
    )
    .map_err(|err| VaultError::InvalidUpdateManifest(err.to_string()))?;

    let current_ver = parse_semver(&policy.current_app_version)?;
    let candidate_ver = parse_semver(&manifest.app_version)?;

    if policy
        .revoked_key_ids
        .iter()
        .any(|rev| rev == &manifest.key_id)
    {
        return Err(VaultError::UpdateUntrustedKey(manifest.key_id));
    }

    let (vk, trust_tier) = if let Some(pinned) = policy
        .pinned_keys
        .iter()
        .find(|pk| pk.key_id == manifest.key_id)
    {
        let pinned_vk = VerifyingKey::from_hex(pinned.verifying_key_hex.trim())
            .map_err(|_| VaultError::UpdateUntrustedKey(manifest.key_id.clone()))?;
        if let Some(supplied) = supplied_key_hex {
            let supplied_vk = VerifyingKey::from_hex(supplied.trim())
                .map_err(|_| VaultError::UpdateSignatureInvalid)?;
            if supplied_vk != pinned_vk {
                return Err(VaultError::UpdateSignatureInvalid);
            }
        }
        (pinned_vk, TrustTier::PinnedProductionKey)
    } else if cfg!(any(test, feature = "dev-key-override")) && policy.allow_unpinned_custom_key {
        let key_hex = supplied_key_hex.ok_or(VaultError::UpdateSignatureInvalid)?;
        let custom_vk = VerifyingKey::from_hex(key_hex.trim())
            .map_err(|_| VaultError::UpdateSignatureInvalid)?;
        (custom_vk, TrustTier::CustomKeyUnpinned)
    } else {
        return Err(VaultError::UpdateUntrustedKey(manifest.key_id));
    };

    if manifest.manifest_version < policy.min_manifest_version {
        return Err(VaultError::UpdateReplayOrDowngrade(format!(
            "manifest_version {} is below policy minimum {}",
            manifest.manifest_version, policy.min_manifest_version
        )));
    }
    if candidate_ver <= current_ver {
        return Err(VaultError::UpdateReplayOrDowngrade(format!(
            "candidate version '{}' does not exceed current '{}'",
            manifest.app_version, policy.current_app_version
        )));
    }
    if !policy.allow_prerelease
        && (manifest.channel == UpdateChannel::Beta || !candidate_ver.prerelease.is_empty())
    {
        return Err(VaultError::UpdateReplayOrDowngrade(format!(
            "prerelease/beta update '{}' rejected by Stable channel policy",
            manifest.app_version
        )));
    }
    if let (Some(now_utc), Some(exp_utc)) = (&policy.current_time_utc, &manifest.expires_at) {
        let now_ts = parse_rfc3339_utc_components(now_utc)
            .map_err(|err| VaultError::InvalidUpdateManifest(err.to_string()))?;
        let exp_ts = parse_rfc3339_utc_components(exp_utc)
            .map_err(|err| VaultError::InvalidUpdateManifest(err.to_string()))?;
        if exp_ts < now_ts {
            return Err(VaultError::UpdateReplayOrDowngrade(format!(
                "update manifest expired at '{exp_utc}' (current UTC '{now_utc}')"
            )));
        }
    } else if let Some(exp_utc) = &manifest.expires_at {
        return Err(VaultError::UpdateReplayOrDowngrade(format!(
            "update manifest declares expires_at '{exp_utc}' but policy current_time_utc is missing"
        )));
    }

    // Verify Ed25519 signature over domain-separated canonical envelope BEFORE parsing payload_json.
    let signing_bytes = manifest.signing_payload();
    vk.verify_hex(&signing_bytes, &manifest.signature_hex)
        .map_err(|_| VaultError::UpdateSignatureInvalid)?;

    let payload: UpdatePayload = serde_json::from_str(&manifest.payload_json).map_err(|err| {
        VaultError::InvalidUpdateManifest(format!("invalid verified update payload JSON: {err}"))
    })?;
    let host_refs: Vec<&str> = policy.allowed_hosts.iter().map(String::as_str).collect();
    validate_update_payload(&payload, &host_refs)?;

    let artifact = payload
        .artifacts
        .into_iter()
        .find(|entry| entry.platform == policy.target_platform)
        .ok_or_else(|| {
            VaultError::InvalidUpdateManifest(format!(
                "no verified update artifact published for platform '{}'",
                policy.target_platform.as_str()
            ))
        })?;

    Ok(VerifiedUpdatePlan {
        schema_version: manifest.schema_version,
        key_id: manifest.key_id,
        trust_tier,
        channel: manifest.channel,
        app_version: manifest.app_version,
        manifest_version: manifest.manifest_version,
        issued_at: manifest.issued_at,
        expires_at: manifest.expires_at,
        release_notes_url: payload.release_notes_url,
        summary: payload.summary,
        artifact,
        needs_user_confirmation: true,
    })
}

/// Resumably downloads the verified installer from `plan` (checking `https://`, allowlisted host,
/// byte count, and SHA-256) and copies it into an app-owned read-only `0700` staging directory.
pub fn stage_verified_update_download(
    fetcher: &dyn DownloadFetcher,
    plan: &VerifiedUpdatePlan,
    allowed_hosts: &[&str],
    download_dir: &Path,
) -> Result<StagedUpdateInstall, VaultError> {
    if !is_safe_update_filename(&plan.artifact.filename) {
        return Err(VaultError::InvalidUpdateManifest(format!(
            "unsafe staged installer filename '{}'",
            plan.artifact.filename
        )));
    }
    let spec = DownloadSpec::new(
        plan.artifact.url.clone(),
        allowed_hosts,
        plan.artifact.sha256.clone(),
        plan.artifact.bytes,
    )?;
    let dest = download_dir.join(&plan.artifact.filename);
    let verified = resumable_download_and_verify(fetcher, &spec, &dest)?;
    let stage = stage_verified_file_for_flash(
        &verified.path,
        &plan.artifact.sha256,
        Some(plan.artifact.bytes),
        &format!("update_{}", plan.artifact.platform.as_str()),
    )?;

    Ok(StagedUpdateInstall {
        app_version: plan.app_version.clone(),
        manifest_version: plan.manifest_version,
        key_id: plan.key_id.clone(),
        trust_tier: plan.trust_tier,
        downloaded_path: verified.path,
        resumed_from_bytes: verified.resumed_from_bytes,
        stage,
        needs_user_confirmation: true,
    })
}

#[cfg(test)]
mod tests {
    use super::{
        stage_verified_update_download, verify_signed_update_manifest, SignedUpdateManifest,
        UpdateArtifactEntry, UpdateChannel, UpdatePayload, UpdatePlatform, UpdateTrustPolicy,
        DEFAULT_ALLOWED_UPDATE_HOSTS, UPDATE_MANIFEST_SCHEMA_VERSION,
    };
    use crate::{DownloadChunk, DownloadFetcher, Sha256, VaultError};
    use registry::{EphemeralSigningKey, PinnedVerifyingKey, TrustTier};
    use std::cell::RefCell;
    use std::fs;
    use std::path::PathBuf;

    struct ResumableUpdateFetcher {
        bytes: Vec<u8>,
        drop_once: RefCell<bool>,
    }

    impl DownloadFetcher for ResumableUpdateFetcher {
        fn fetch_range(&self, _url: &str, offset: u64) -> Result<DownloadChunk, VaultError> {
            let start = offset as usize;
            if start >= self.bytes.len() {
                return Ok(DownloadChunk {
                    bytes: Vec::new(),
                    eof: true,
                });
            }
            if *self.drop_once.borrow() && start > 0 {
                *self.drop_once.borrow_mut() = false;
                return Err(VaultError::DownloadFailed(
                    "simulated connection reset".to_string(),
                ));
            }
            let end = (start + 16).min(self.bytes.len());
            Ok(DownloadChunk {
                bytes: self.bytes[start..end].to_vec(),
                eof: end == self.bytes.len(),
            })
        }
    }

    fn temp_update_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "rompilot-updater-test-{label}-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    fn sample_payload(installer_bytes: &[u8]) -> UpdatePayload {
        let digest = Sha256::digest_hex(installer_bytes);
        UpdatePayload {
            release_notes_url: Some(
                "https://github.com/virtual-atharvv/RomPilot/releases/tag/v1.0.0".to_string(),
            ),
            summary: "RomPilot v1.0.0 GA with frozen 1.0.0 registry schema and signed updates."
                .to_string(),
            artifacts: vec![
                UpdateArtifactEntry {
                    platform: UpdatePlatform::Linux,
                    filename: "RomPilot_1.0.0_amd64.AppImage".to_string(),
                    url: "https://github.com/virtual-atharvv/RomPilot/releases/download/v1.0.0/RomPilot_1.0.0_amd64.AppImage".to_string(),
                    sha256: digest.clone(),
                    bytes: installer_bytes.len() as u64,
                },
                UpdateArtifactEntry {
                    platform: UpdatePlatform::MacOs,
                    filename: "RomPilot_1.0.0_universal.dmg".to_string(),
                    url: "https://github.com/virtual-atharvv/RomPilot/releases/download/v1.0.0/RomPilot_1.0.0_universal.dmg".to_string(),
                    sha256: digest.clone(),
                    bytes: installer_bytes.len() as u64,
                },
                UpdateArtifactEntry {
                    platform: UpdatePlatform::Windows,
                    filename: "RomPilot_1.0.0_x64-setup.exe".to_string(),
                    url: "https://github.com/virtual-atharvv/RomPilot/releases/download/v1.0.0/RomPilot_1.0.0_x64-setup.exe".to_string(),
                    sha256: digest,
                    bytes: installer_bytes.len() as u64,
                },
            ],
        }
    }

    #[test]
    fn signed_update_verifies_pinned_key_resumes_and_stages_cleanly() {
        let dir = temp_update_dir("ok");
        let signer = EphemeralSigningKey::from_seed([0x31u8; 32]);
        let installer_bytes = b"ROMPILOT_SIGNED_INSTALLER_PAYLOAD_BYTES_1.0.0".to_vec();
        let payload = sample_payload(&installer_bytes);

        let manifest = SignedUpdateManifest::sign_with(
            "ga-updater-2026",
            "2026-12-15T00:00:00Z",
            Some("2027-06-01T00:00:00Z".to_string()),
            2,
            UpdateChannel::Stable,
            "1.0.0",
            &payload,
            DEFAULT_ALLOWED_UPDATE_HOSTS,
            &signer,
        )
        .expect("update manifest signs");
        let manifest_json = manifest.to_pretty_json().expect("serializes");

        let policy = UpdateTrustPolicy {
            pinned_keys: vec![PinnedVerifyingKey {
                key_id: "ga-updater-2026".to_string(),
                verifying_key_hex: signer.verifying_key().to_hex(),
            }],
            revoked_key_ids: Vec::new(),
            current_app_version: "0.0.1".to_string(),
            min_manifest_version: 2,
            target_platform: UpdatePlatform::Linux,
            allowed_hosts: DEFAULT_ALLOWED_UPDATE_HOSTS
                .iter()
                .map(|h| (*h).to_string())
                .collect(),
            allow_prerelease: false,
            current_time_utc: Some("2026-12-15T12:00:00Z".to_string()),
            allow_unpinned_custom_key: false,
        };

        let plan = verify_signed_update_manifest(&manifest_json, None, &policy)
            .expect("pinned GA update verifies");
        assert_eq!(plan.trust_tier, TrustTier::PinnedProductionKey);
        assert_eq!(plan.app_version, "1.0.0");
        assert!(plan.needs_user_confirmation);

        let fetcher = ResumableUpdateFetcher {
            bytes: installer_bytes.clone(),
            drop_once: RefCell::new(true),
        };
        assert!(stage_verified_update_download(
            &fetcher,
            &plan,
            DEFAULT_ALLOWED_UPDATE_HOSTS,
            &dir,
        )
        .is_err());

        let staged =
            stage_verified_update_download(&fetcher, &plan, DEFAULT_ALLOWED_UPDATE_HOSTS, &dir)
                .expect("resumed update installer verifies SHA-256 and stages into 0700 dir");
        assert!(staged.resumed_from_bytes > 0);
        assert!(staged.needs_user_confirmation);
        assert_eq!(staged.stage.bytes(), installer_bytes.len() as u64);
        assert_eq!(
            fs::read(staged.stage.path()).expect("read stage"),
            installer_bytes
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn signed_update_refuses_tampering_downgrade_prerelease_revoked_and_bad_hosts() {
        let signer = EphemeralSigningKey::from_seed([0x32u8; 32]);
        let other = EphemeralSigningKey::from_seed([0x33u8; 32]);
        let installer = b"signed-binary-bytes";
        let payload = sample_payload(installer);

        let manifest = SignedUpdateManifest::sign_with(
            "ga-updater-2026",
            "2026-12-15T00:00:00Z",
            Some("2027-06-01T00:00:00Z".to_string()),
            5,
            UpdateChannel::Stable,
            "1.0.0",
            &payload,
            DEFAULT_ALLOWED_UPDATE_HOSTS,
            &signer,
        )
        .expect("manifest signs");

        let policy = UpdateTrustPolicy {
            pinned_keys: vec![PinnedVerifyingKey {
                key_id: "ga-updater-2026".to_string(),
                verifying_key_hex: signer.verifying_key().to_hex(),
            }],
            revoked_key_ids: Vec::new(),
            current_app_version: "0.9.0".to_string(),
            min_manifest_version: 5,
            target_platform: UpdatePlatform::MacOs,
            allowed_hosts: DEFAULT_ALLOWED_UPDATE_HOSTS
                .iter()
                .map(|h| (*h).to_string())
                .collect(),
            allow_prerelease: false,
            current_time_utc: Some("2026-12-15T12:00:00Z".to_string()),
            allow_unpinned_custom_key: false,
        };

        // Tampered payload rejected BEFORE parsing JSON payload.
        let mut tampered = manifest.clone();
        tampered.payload_json = "{not valid json".to_string();
        assert!(matches!(
            verify_signed_update_manifest(&tampered.to_pretty_json().expect("json"), None, &policy),
            Err(VaultError::UpdateSignatureInvalid)
        ));

        // Conflicting supplied key rejected.
        assert!(matches!(
            verify_signed_update_manifest(
                &manifest.to_pretty_json().expect("json"),
                Some(&other.verifying_key().to_hex()),
                &policy
            ),
            Err(VaultError::UpdateSignatureInvalid)
        ));

        // Revoked key fails closed.
        let mut revoked_policy = policy.clone();
        revoked_policy.revoked_key_ids = vec!["ga-updater-2026".to_string()];
        assert!(matches!(
            verify_signed_update_manifest(
                &manifest.to_pretty_json().expect("json"),
                None,
                &revoked_policy
            ),
            Err(VaultError::UpdateUntrustedKey(_))
        ));

        // Equal / downgrade app_version fails closed.
        let mut downgrade_policy = policy.clone();
        downgrade_policy.current_app_version = "1.0.0".to_string();
        assert!(matches!(
            verify_signed_update_manifest(
                &manifest.to_pretty_json().expect("json"),
                None,
                &downgrade_policy
            ),
            Err(VaultError::UpdateReplayOrDowngrade(_))
        ));
        downgrade_policy.current_app_version = "1.1.0".to_string();
        assert!(matches!(
            verify_signed_update_manifest(
                &manifest.to_pretty_json().expect("json"),
                None,
                &downgrade_policy
            ),
            Err(VaultError::UpdateReplayOrDowngrade(_))
        ));

        // Manifest rollback fails closed.
        let mut min_manifest_policy = policy.clone();
        min_manifest_policy.min_manifest_version = 6;
        assert!(matches!(
            verify_signed_update_manifest(
                &manifest.to_pretty_json().expect("json"),
                None,
                &min_manifest_policy
            ),
            Err(VaultError::UpdateReplayOrDowngrade(_))
        ));

        // Prerelease / Beta manifest rejected on Stable policy.
        let beta_manifest = SignedUpdateManifest::sign_with(
            "ga-updater-2026",
            "2026-12-15T00:00:00Z",
            None,
            6,
            UpdateChannel::Beta,
            "1.1.0-beta.1",
            &payload,
            DEFAULT_ALLOWED_UPDATE_HOSTS,
            &signer,
        )
        .expect("beta manifest signs");
        assert!(matches!(
            verify_signed_update_manifest(
                &beta_manifest.to_pretty_json().expect("json"),
                None,
                &policy
            ),
            Err(VaultError::UpdateReplayOrDowngrade(_))
        ));

        // Plain http:// or untrusted host rejected during signing and verification.
        let mut bad_url_payload = payload.clone();
        bad_url_payload.artifacts[0].url =
            "http://evil.example.invalid/RomPilot_1.0.0_amd64.AppImage".to_string();
        assert!(matches!(
            SignedUpdateManifest::sign_with(
                "ga-updater-2026",
                "2026-12-15T00:00:00Z",
                None,
                7,
                UpdateChannel::Stable,
                "1.0.1",
                &bad_url_payload,
                DEFAULT_ALLOWED_UPDATE_HOSTS,
                &signer,
            ),
            Err(VaultError::UntrustedUrl(_))
        ));

        // Expiring manifest fails closed if current_time_utc is missing.
        let mut no_clock_policy = policy.clone();
        no_clock_policy.current_time_utc = None;
        assert!(matches!(
            verify_signed_update_manifest(
                &manifest.to_pretty_json().expect("json"),
                None,
                &no_clock_policy
            ),
            Err(VaultError::UpdateReplayOrDowngrade(_))
        ));

        // Whitespace in app_version is rejected without trimming.
        assert!(matches!(
            SignedUpdateManifest::sign_with(
                "ga-updater-2026",
                "2026-12-15T00:00:00Z",
                None,
                8,
                UpdateChannel::Stable,
                "1.0.2\n",
                &payload,
                DEFAULT_ALLOWED_UPDATE_HOSTS,
                &signer,
            ),
            Err(VaultError::InvalidUpdateManifest(_))
        ));

        let valid_manifest_json = manifest.to_pretty_json().expect("json");

        // Wrong schema version rejected.
        let mut wrong_schema = manifest;
        wrong_schema.schema_version = format!("{UPDATE_MANIFEST_SCHEMA_VERSION}.legacy");
        assert!(matches!(
            verify_signed_update_manifest(
                &wrong_schema.to_pretty_json().expect("json"),
                None,
                &policy
            ),
            Err(VaultError::InvalidUpdateManifest(_))
        ));

        // Unknown-key update manifest fails closed against compiled-in production pinned policy.
        let prod_policy = UpdateTrustPolicy::production_pinned(
            "0.0.1",
            UpdatePlatform::Linux,
            Some("2026-12-15T12:00:00Z".to_string()),
        );
        assert!(matches!(
            verify_signed_update_manifest(
                &valid_manifest_json,
                Some(&signer.verifying_key().to_hex()),
                &prod_policy,
            ),
            Err(VaultError::UpdateUntrustedKey(ref kid)) if kid == "ga-updater-2026"
        ));
    }
}
