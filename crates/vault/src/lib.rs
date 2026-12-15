#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

pub mod archive;
pub mod platform_tools;
pub mod sha256;
pub mod updater;

pub use archive::{
    extract_entries_safely, validate_archive_member_path, ArchiveEntry, ArchiveEntryKind,
};
pub use platform_tools::{
    android_sdk_license_prompt, check_platform_tools_status, install_platform_tools,
    platform_tools_artifact_for, AndroidSdkLicensePrompt, PlatformToolsArtifactSpec,
    PlatformToolsStatus, ReqwestBlockingFetcher, ANDROID_SDK_LICENSE_ID, ANDROID_SDK_TERMS_URL,
    PLATFORM_TOOLS_ALLOWED_HOSTS, PLATFORM_TOOLS_REVISION,
};
pub use sha256::{hash_open_file, hash_path, Sha256};
pub use updater::{
    stage_verified_update_download, validate_semver, validate_update_payload,
    verify_signed_update_manifest, SignedUpdateManifest, StagedUpdateInstall, UpdateArtifactEntry,
    UpdateChannel, UpdatePayload, UpdatePlatform, UpdateTrustPolicy, VerifiedUpdatePlan,
    DEFAULT_ALLOWED_UPDATE_HOSTS, UPDATE_MANIFEST_SCHEMA_VERSION, UPDATE_SIGNING_DOMAIN_TAG,
};

use registry::{Registry, RomEntry, SignatureStatus};
use serde::{Deserialize, Serialize};
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use thiserror::Error;
use transport::{CommandSpec, TransportError};

static STAGE_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Plain-language honesty notice required wherever backup UI/reports are shown (roadmap v0.3).
pub const BACKUP_LIMITATION_NOTICE: &str =
    "Media and shared files only (/sdcard/DCIM, Pictures, Documents, Download). Android app data, system settings, accounts, and keystore secrets are NOT backed up. Bootloader unlocking erases all data on the phone.";

/// Default allowlisted HTTPS hosts for curated ROM and stock restore downloads.
pub const DEFAULT_ALLOWED_DOWNLOAD_HOSTS: &[&str] = &[
    "download.lineageos.org",
    "dl.google.com",
    "releases.rompilot.invalid",
];

/// Errors produced by Vault downloads, hash/signature checks, archive validation, or backup/restore.
#[derive(Debug, Error)]
pub enum VaultError {
    #[error("untrusted download URL: {0}")]
    UntrustedUrl(String),
    #[error("registry signature is unverified; refusing artifact download or flash")]
    UnverifiedRegistry,
    #[error("truncated download or file: expected {expected} bytes, got {actual}")]
    TruncatedFile { expected: u64, actual: u64 },
    #[error("SHA-256 mismatch: expected {expected}, got {actual}")]
    HashMismatch { expected: String, actual: String },
    #[error("unsafe archive entry: {0}")]
    UnsafeArchiveEntry(String),
    #[error("unsafe symlink or non-regular file rejected: {0}")]
    UnsafeFileType(String),
    #[error("artifact exceeds size budget ({actual} bytes > max {max_bytes} bytes)")]
    ArtifactTooLarge { max_bytes: u64, actual: u64 },
    #[error("verified stock restore image required before destructive step (S4): {0}")]
    MissingStockRestore(String),
    #[error("backup verification failed: {0}")]
    BackupVerificationFailed(String),
    #[error("download source error: {0}")]
    DownloadFailed(String),
    #[error("vault I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("transport validation error: {0}")]
    Transport(#[from] TransportError),
    #[error("update signature is unverified")]
    UpdateSignatureInvalid,
    #[error("update signing key '{0}' is revoked or untrusted by policy")]
    UpdateUntrustedKey(String),
    #[error("update manifest expired, prerelease-blocked, or downgraded: {0}")]
    UpdateReplayOrDowngrade(String),
    #[error("invalid update manifest: {0}")]
    InvalidUpdateManifest(String),
    #[error(
        "Google Android SDK License must be explicitly accepted before downloading platform-tools"
    )]
    LicenseNotAccepted,
}

/// Validated HTTPS download source bound to an allowlisted host and signed SHA-256 digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DownloadSpec {
    pub url: String,
    pub host: String,
    pub expected_sha256: String,
    pub expected_bytes: u64,
}

impl DownloadSpec {
    /// Validates `url` as HTTPS against `allowed_hosts`, plus `expected_sha256` and `expected_bytes`.
    pub fn new(
        url: impl Into<String>,
        allowed_hosts: &[&str],
        expected_sha256: impl Into<String>,
        expected_bytes: u64,
    ) -> Result<Self, VaultError> {
        Self::new_with_suffixes(url, allowed_hosts, &[], expected_sha256, expected_bytes)
    }

    /// Validates `url` as HTTPS against `allowed_hosts` and leading-dot `allowed_host_suffixes`.
    pub fn new_with_suffixes(
        url: impl Into<String>,
        allowed_hosts: &[&str],
        allowed_host_suffixes: &[&str],
        expected_sha256: impl Into<String>,
        expected_bytes: u64,
    ) -> Result<Self, VaultError> {
        let url = url.into();
        let expected_sha256 = expected_sha256.into();
        let host = validate_https_allowlisted_url_with_suffixes(
            &url,
            allowed_hosts,
            allowed_host_suffixes,
        )?;
        if !is_valid_sha256_hex(&expected_sha256) {
            return Err(VaultError::HashMismatch {
                expected: "64 lowercase hex chars".to_string(),
                actual: expected_sha256,
            });
        }
        if expected_bytes == 0 {
            return Err(VaultError::TruncatedFile {
                expected: 1,
                actual: 0,
            });
        }
        Ok(Self {
            url,
            host,
            expected_sha256,
            expected_bytes,
        })
    }

    /// Binds a download URL to a [`RomEntry`] from a signature-verified [`Registry`] (S3).
    pub fn from_verified_rom(
        registry: &Registry,
        rom: &RomEntry,
        url: impl Into<String>,
        allowed_hosts: &[&str],
        expected_bytes: u64,
    ) -> Result<Self, VaultError> {
        if registry.signature_status() != SignatureStatus::Verified {
            return Err(VaultError::UnverifiedRegistry);
        }
        Self::new(url, allowed_hosts, rom.sha256.clone(), expected_bytes)
    }
}

/// Single chunk returned by a resumable [`DownloadFetcher`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DownloadChunk {
    pub bytes: Vec<u8>,
    pub eof: bool,
}

/// Abstraction over byte-range download sources (HTTP Range client or fault-injecting simulator).
pub trait DownloadFetcher {
    fn fetch_range(&self, url: &str, offset: u64) -> Result<DownloadChunk, VaultError>;
}

/// Summary of a verified resumable download.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedArtifact {
    pub path: PathBuf,
    pub sha256: String,
    pub bytes: u64,
    pub resumed_from_bytes: u64,
}

/// Downloads into `<dest>.part` (resuming from existing `.part` length), verifies byte length and SHA-256,
/// and atomically promotes to `dest`. Corrupted or truncated `.part` files are deleted and rejected.
pub fn resumable_download_and_verify(
    fetcher: &dyn DownloadFetcher,
    spec: &DownloadSpec,
    dest: &Path,
) -> Result<VerifiedArtifact, VaultError> {
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent)?;
    }

    // If destination already exists, verify regular-file SHA-256 directly without following symlinks.
    match fs::symlink_metadata(dest) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(VaultError::UnsafeFileType(dest.display().to_string()));
            }
            let (actual_sha, actual_len) = hash_regular_file(dest)?;
            if actual_len == spec.expected_bytes && actual_sha == spec.expected_sha256 {
                return Ok(VerifiedArtifact {
                    path: dest.to_path_buf(),
                    sha256: actual_sha,
                    bytes: actual_len,
                    resumed_from_bytes: actual_len,
                });
            }
            let _ = fs::remove_file(dest);
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(VaultError::Io(err)),
    }

    let part_path = part_path_for(dest);
    let existing_part_meta = match fs::symlink_metadata(&part_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(VaultError::UnsafeFileType(part_path.display().to_string()));
            }
            if meta.len() > spec.expected_bytes {
                let _ = fs::remove_file(&part_path);
                None
            } else {
                Some(meta)
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
        Err(err) => return Err(VaultError::Io(err)),
    };
    let mut offset = existing_part_meta.as_ref().map(|m| m.len()).unwrap_or(0);
    let resumed_from_bytes = offset;

    {
        let mut opts = OpenOptions::new();
        if existing_part_meta.is_some() {
            opts.append(true);
        } else {
            opts.write(true).create_new(true);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut part_file = opts.open(&part_path)?;
        let open_meta = part_file.metadata()?;
        if !open_meta.file_type().is_file() {
            return Err(VaultError::UnsafeFileType(part_path.display().to_string()));
        }
        #[cfg(unix)]
        if let Some(ref link_meta) = existing_part_meta {
            use std::os::unix::fs::MetadataExt;
            if link_meta.dev() != open_meta.dev() || link_meta.ino() != open_meta.ino() {
                return Err(VaultError::UnsafeFileType(part_path.display().to_string()));
            }
        }

        while offset < spec.expected_bytes {
            let chunk = fetcher.fetch_range(&spec.url, offset)?;
            if !chunk.bytes.is_empty() {
                part_file.write_all(&chunk.bytes)?;
                offset = offset.saturating_add(chunk.bytes.len() as u64);
            }
            if offset > spec.expected_bytes {
                drop(part_file);
                let _ = fs::remove_file(&part_path);
                return Err(VaultError::TruncatedFile {
                    expected: spec.expected_bytes,
                    actual: offset,
                });
            }
            if chunk.eof {
                break;
            }
            if chunk.bytes.is_empty() {
                return Err(VaultError::DownloadFailed(
                    "download stalled with empty non-EOF chunk".to_string(),
                ));
            }
        }
        part_file.sync_all()?;
    }

    let (actual_sha, actual_len) = hash_regular_file(&part_path)?;
    if actual_len != spec.expected_bytes {
        if actual_len > spec.expected_bytes {
            let _ = fs::remove_file(&part_path);
        }
        return Err(VaultError::TruncatedFile {
            expected: spec.expected_bytes,
            actual: actual_len,
        });
    }

    if actual_sha != spec.expected_sha256 {
        let _ = fs::remove_file(&part_path);
        return Err(VaultError::HashMismatch {
            expected: spec.expected_sha256.clone(),
            actual: actual_sha,
        });
    }

    fs::rename(&part_path, dest)?;
    sync_parent_dir(dest);
    Ok(VerifiedArtifact {
        path: dest.to_path_buf(),
        sha256: actual_sha,
        bytes: actual_len,
        resumed_from_bytes,
    })
}

/// Private, read-only staged copy of a verified payload for external CLI consumption (`fastboot`/`adb`),
/// eliminating check-then-swap TOCTOU races on user-writable directories (P0-1).
#[derive(Debug)]
pub struct VerifiedFlashStage {
    dir: PathBuf,
    file_path: PathBuf,
    sha256: String,
    bytes: u64,
}

impl VerifiedFlashStage {
    /// Returns the staged read-only filesystem path inside an app-owned `0700` directory.
    pub fn path(&self) -> &Path {
        &self.file_path
    }

    /// Returns the verified SHA-256 digest of the staged payload.
    pub fn sha256(&self) -> &str {
        &self.sha256
    }

    /// Returns the verified byte length of the staged payload.
    pub fn bytes(&self) -> u64 {
        self.bytes
    }
}

impl Drop for VerifiedFlashStage {
    fn drop(&mut self) {
        if let Ok(mut perms) = fs::metadata(&self.file_path).map(|m| m.permissions()) {
            if perms.readonly() {
                #[allow(clippy::permissions_set_readonly_false)]
                perms.set_readonly(false);
                let _ = fs::set_permissions(&self.file_path, perms);
            }
        }
        let _ = fs::remove_file(&self.file_path);
        let _ = fs::remove_dir_all(&self.dir);
    }
}

/// Verifies `source_path` safely without following symlinks and copies bytes directly from the
/// verified file descriptor into a private read-only staging file (P0-1).
pub fn stage_verified_file_for_flash(
    source_path: &Path,
    expected_sha256: &str,
    expected_bytes: Option<u64>,
    label: &str,
) -> Result<VerifiedFlashStage, VaultError> {
    let (src_file, sha256, bytes) =
        open_verified_for_flash(source_path, expected_sha256, expected_bytes)?;
    copy_open_file_to_private_stage(src_file, Some(&sha256), Some(bytes), None, label)
}

/// Copies an untrusted local file cleanly (rejecting symlinks, special files, and sizes exceeding
/// `max_bytes`) into a private `0700` read-only staging copy while computing its SHA-256 in one pass.
/// Eliminates check-then-swap gaps between inspection and downstream consumers (Step 3 / D-011).
pub fn stage_file_for_inspection(
    source_path: &Path,
    max_bytes: u64,
    label: &str,
) -> Result<VerifiedFlashStage, VaultError> {
    let (src_file, _) = open_regular_non_symlink_bounded(source_path, Some(max_bytes))?;
    copy_open_file_to_private_stage(src_file, None, None, Some(max_bytes), label)
}

fn copy_open_file_to_private_stage(
    mut src_file: File,
    expected_sha256: Option<&str>,
    expected_bytes: Option<u64>,
    max_bytes: Option<u64>,
    label: &str,
) -> Result<VerifiedFlashStage, VaultError> {
    let safe_label: String = label
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' {
                ch
            } else {
                '_'
            }
        })
        .take(48)
        .collect();
    let leaf = if safe_label.is_empty() {
        "payload.bin".to_string()
    } else {
        format!("{safe_label}.bin")
    };

    let base_tmp = std::env::temp_dir();
    let seq = STAGE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    let stage_dir = base_tmp.join(format!(
        "rompilot-stage-{}-{nanos:09}-{seq}",
        std::process::id()
    ));
    let mut dir_builder = DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        dir_builder.mode(0o700);
    }
    dir_builder.create(&stage_dir)?;

    let staged_path = stage_dir.join(leaf);
    let write_res: Result<(String, u64), VaultError> = (|| {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut dst = opts.open(&staged_path)?;
        let mut hasher = Sha256::new();
        let mut copied: u64 = 0;
        let mut buf = [0u8; 64 * 1024];
        loop {
            let n = src_file.read(&mut buf)?;
            if n == 0 {
                break;
            }
            let next_total = copied.saturating_add(n as u64);
            if let Some(cap) = max_bytes {
                if next_total > cap {
                    return Err(VaultError::ArtifactTooLarge {
                        max_bytes: cap,
                        actual: next_total,
                    });
                }
            }
            hasher.update(&buf[..n]);
            dst.write_all(&buf[..n])?;
            copied = next_total;
        }
        let copied_sha = hasher.finalize_hex();
        if let Some(expected) = expected_bytes {
            if copied != expected {
                return Err(VaultError::TruncatedFile {
                    expected,
                    actual: copied,
                });
            }
        }
        if let Some(expected) = expected_sha256 {
            if copied_sha != expected {
                return Err(VaultError::HashMismatch {
                    expected: expected.to_string(),
                    actual: copied_sha,
                });
            }
        }
        dst.sync_all()?;
        drop(dst);
        let mut perms = fs::metadata(&staged_path)?.permissions();
        perms.set_readonly(true);
        fs::set_permissions(&staged_path, perms)?;
        Ok((copied_sha, copied))
    })();

    match write_res {
        Ok((sha256, bytes)) => Ok(VerifiedFlashStage {
            dir: stage_dir,
            file_path: staged_path,
            sha256,
            bytes,
        }),
        Err(err) => {
            let _ = fs::remove_dir_all(&stage_dir);
            Err(err)
        }
    }
}

/// Opens `path` cleanly (rejecting symlinks and non-regular files), verifies SHA-256 and
/// `expected_bytes` over the exact open [`File`] handle, and returns the rewound handle.
pub fn open_verified_for_flash(
    path: &Path,
    expected_sha256: &str,
    expected_bytes: Option<u64>,
) -> Result<(File, String, u64), VaultError> {
    if !is_valid_sha256_hex(expected_sha256) {
        return Err(VaultError::HashMismatch {
            expected: "64 lowercase hex chars".to_string(),
            actual: expected_sha256.to_string(),
        });
    }
    let (mut file, _) = open_regular_non_symlink_bounded(path, None)?;
    let (actual_sha, actual_len) = hash_open_file(&mut file)?;
    if let Some(expected) = expected_bytes {
        if actual_len != expected {
            return Err(VaultError::TruncatedFile {
                expected,
                actual: actual_len,
            });
        }
    }
    if actual_sha != expected_sha256 {
        return Err(VaultError::HashMismatch {
            expected: expected_sha256.to_string(),
            actual: actual_sha,
        });
    }
    Ok((file, actual_sha, actual_len))
}

/// Opens a regular non-symlink file, verifies `(dev, ino)` consistency, and enforces an optional size cap.
pub fn open_regular_non_symlink_bounded(
    path: &Path,
    max_bytes: Option<u64>,
) -> Result<(File, u64), VaultError> {
    let link_meta = fs::symlink_metadata(path)?;
    if link_meta.file_type().is_symlink() || !link_meta.file_type().is_file() {
        return Err(VaultError::UnsafeFileType(path.display().to_string()));
    }
    let file = File::open(path)?;
    let open_meta = file.metadata()?;
    if !open_meta.file_type().is_file() {
        return Err(VaultError::UnsafeFileType(path.display().to_string()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if link_meta.dev() != open_meta.dev() || link_meta.ino() != open_meta.ino() {
            return Err(VaultError::UnsafeFileType(path.display().to_string()));
        }
    }
    let len = open_meta.len();
    if let Some(cap) = max_bytes {
        if len > cap {
            return Err(VaultError::ArtifactTooLarge {
                max_bytes: cap,
                actual: len,
            });
        }
    }
    Ok((file, len))
}

fn hash_regular_file(path: &Path) -> Result<(String, u64), VaultError> {
    let (mut file, _) = open_regular_non_symlink_bounded(path, None)?;
    Ok(hash_open_file(&mut file)?)
}

fn sync_parent_dir(path: &Path) {
    #[cfg(unix)]
    if let Some(parent) = path.parent() {
        if let Ok(dir) = File::open(parent) {
            let _ = dir.sync_all();
        }
    }
    #[cfg(not(unix))]
    let _ = path;
}

/// Verifies a stock restore image is present on disk and matches its signed SHA-256 (S4).
pub fn verify_stock_restore_on_disk(
    path: &Path,
    expected_sha256: &str,
    expected_bytes: u64,
) -> Result<VerifiedArtifact, VaultError> {
    if !path.exists() {
        return Err(VaultError::MissingStockRestore(format!(
            "stock restore image not found at '{}'",
            path.display()
        )));
    }
    let (_file, sha256, bytes) =
        open_verified_for_flash(path, expected_sha256, Some(expected_bytes))?;
    Ok(VerifiedArtifact {
        path: path.to_path_buf(),
        sha256,
        bytes,
        resumed_from_bytes: bytes,
    })
}

/// Single media/file entry recorded inside a [`BackupManifest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupFileEntry {
    /// Safe relative path inside the backup root (never contains `..` or absolute roots).
    pub relative_path: String,
    /// Privacy-redacted identifier for logs and reports (never leaks personal file names).
    pub redacted_label: String,
    pub bytes: u64,
    pub sha256: String,
}

/// Manifest describing a media/shared-file backup set and its partial-backup limits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupManifest {
    pub schema_version: String,
    pub limitation_notice: String,
    pub includes_app_data: bool,
    pub files: Vec<BackupFileEntry>,
}

/// Source abstraction providing media/shared files to back up (simulator or ADB pull layer).
pub trait BackupSource {
    fn list_relative_files(&self) -> Result<Vec<String>, VaultError>;
    fn read_file_bytes(&self, relative_path: &str) -> Result<Vec<u8>, VaultError>;
}

/// Target abstraction accepting restored files and returning readback bytes for verification.
pub trait RestoreTarget {
    fn write_restored_file(&mut self, relative_path: &str, bytes: &[u8]) -> Result<(), VaultError>;
    fn read_restored_file(&self, relative_path: &str) -> Result<Vec<u8>, VaultError>;
}

/// Creates a verified media/file backup under `backup_root`, writing `manifest.json` with SHA-256 digests.
pub fn create_verified_backup(
    source: &dyn BackupSource,
    backup_root: &Path,
) -> Result<BackupManifest, VaultError> {
    fs::create_dir_all(backup_root)?;
    let files_dir = backup_root.join("files");
    fs::create_dir_all(&files_dir)?;

    let relative_paths = source.list_relative_files()?;
    let mut entries = Vec::with_capacity(relative_paths.len());

    for (idx, raw_rel) in relative_paths.iter().enumerate() {
        let clean_rel = validate_archive_member_path(raw_rel, ArchiveEntryKind::RegularFile)?;
        let rel_str = clean_rel.to_string_lossy().replace('\\', "/");
        let bytes = source.read_file_bytes(raw_rel)?;
        let sha256 = Sha256::digest_hex(&bytes);
        let dest_path = files_dir.join(&clean_rel);
        if let Some(parent) = dest_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut out = File::create(&dest_path)?;
        out.write_all(&bytes)?;
        out.sync_all()?;

        entries.push(BackupFileEntry {
            relative_path: rel_str,
            redacted_label: format!("media_item_{:04}", idx + 1),
            bytes: bytes.len() as u64,
            sha256,
        });
    }

    let manifest = BackupManifest {
        schema_version: "rompilot.vault.backup.v1".to_string(),
        limitation_notice: BACKUP_LIMITATION_NOTICE.to_string(),
        includes_app_data: false,
        files: entries,
    };

    let manifest_json = serde_json::to_string_pretty(&manifest)
        .map_err(|err| VaultError::BackupVerificationFailed(err.to_string()))?;
    let manifest_path = backup_root.join("manifest.json");
    let mut manifest_file = File::create(&manifest_path)?;
    manifest_file.write_all(manifest_json.as_bytes())?;
    manifest_file.sync_all()?;

    Ok(manifest)
}

/// Verifies every file listed in `backup_root/manifest.json` exists with exact size and SHA-256.
pub fn verify_backup_on_disk(backup_root: &Path) -> Result<BackupManifest, VaultError> {
    let manifest_path = backup_root.join("manifest.json");
    let raw = fs::read_to_string(&manifest_path).map_err(|err| {
        VaultError::BackupVerificationFailed(format!("failed to read backup manifest: {err}"))
    })?;
    let manifest: BackupManifest = serde_json::from_str(&raw).map_err(|err| {
        VaultError::BackupVerificationFailed(format!("invalid backup manifest JSON: {err}"))
    })?;

    if manifest.includes_app_data {
        return Err(VaultError::BackupVerificationFailed(
            "manifest falsely claims full app-data backup".to_string(),
        ));
    }

    let files_dir = backup_root.join("files");
    for entry in &manifest.files {
        let rel =
            validate_archive_member_path(&entry.relative_path, ArchiveEntryKind::RegularFile)?;
        let path = files_dir.join(rel);
        if !path.exists() {
            return Err(VaultError::BackupVerificationFailed(format!(
                "missing backed-up item {}",
                entry.redacted_label
            )));
        }
        let (_file, actual_sha, actual_len) =
            open_verified_for_flash(&path, &entry.sha256, Some(entry.bytes))?;
        if actual_len != entry.bytes || actual_sha != entry.sha256 {
            return Err(VaultError::BackupVerificationFailed(format!(
                "integrity check failed for {}",
                entry.redacted_label
            )));
        }
    }

    Ok(manifest)
}

/// Verifies a backup on disk, restores each file to `target`, and verifies readback SHA-256 matches.
pub fn restore_and_verify_backup(
    backup_root: &Path,
    target: &mut dyn RestoreTarget,
) -> Result<usize, VaultError> {
    let manifest = verify_backup_on_disk(backup_root)?;
    let files_dir = backup_root.join("files");

    for entry in &manifest.files {
        let rel =
            validate_archive_member_path(&entry.relative_path, ArchiveEntryKind::RegularFile)?;
        let path = files_dir.join(rel);
        let (mut file, _sha, _len) =
            open_verified_for_flash(&path, &entry.sha256, Some(entry.bytes))?;
        let mut bytes = Vec::with_capacity(entry.bytes as usize);
        file.read_to_end(&mut bytes)?;

        target.write_restored_file(&entry.relative_path, &bytes)?;
        let readback = target.read_restored_file(&entry.relative_path)?;
        if readback.len() as u64 != entry.bytes {
            return Err(VaultError::TruncatedFile {
                expected: entry.bytes,
                actual: readback.len() as u64,
            });
        }
        let readback_sha = Sha256::digest_hex(&readback);
        if readback_sha != entry.sha256 {
            return Err(VaultError::HashMismatch {
                expected: entry.sha256.clone(),
                actual: readback_sha,
            });
        }
    }

    Ok(manifest.files.len())
}

/// Constructs a validated Vault `adb pull` command for shared media under `/sdcard/`.
pub fn build_media_pull_spec(
    target: Option<&str>,
    relative_media_path: &str,
    local_dest: &Path,
) -> Result<CommandSpec, VaultError> {
    let rel = validate_archive_member_path(relative_media_path, ArchiveEntryKind::RegularFile)?;
    let remote = format!("/sdcard/{}", rel.to_string_lossy().replace('\\', "/"));
    let local = local_dest.to_string_lossy();
    Ok(CommandSpec::adb_pull(target, &remote, &local)?)
}

/// Constructs a validated Vault `adb push` command after verifying the local file's SHA-256.
pub fn build_verified_media_restore_spec(
    target: Option<&str>,
    local_source: &Path,
    expected_sha256: &str,
    expected_bytes: u64,
    relative_media_path: &str,
) -> Result<CommandSpec, VaultError> {
    let (_file, _sha, _len) =
        open_verified_for_flash(local_source, expected_sha256, Some(expected_bytes))?;
    let rel = validate_archive_member_path(relative_media_path, ArchiveEntryKind::RegularFile)?;
    let remote = format!("/sdcard/{}", rel.to_string_lossy().replace('\\', "/"));
    let local = local_source.to_string_lossy();
    Ok(CommandSpec::adb_push(target, &local, &remote)?)
}

fn part_path_for(dest: &Path) -> PathBuf {
    let mut os = dest.as_os_str().to_os_string();
    os.push(".part");
    PathBuf::from(os)
}

/// Validates an HTTPS URL strictly against exact `allowed_hosts` (and optional leading-dot host
/// suffixes such as `".dl.sourceforge.net"`), rejecting HTTP, credentials, custom ports, and off-list hosts.
pub fn validate_https_allowlisted_url_with_suffixes(
    url: &str,
    allowed_hosts: &[&str],
    allowed_host_suffixes: &[&str],
) -> Result<String, VaultError> {
    let rest = url
        .strip_prefix("https://")
        .ok_or_else(|| VaultError::UntrustedUrl("only https:// URLs are permitted".to_string()))?;
    if rest.is_empty() || rest.contains('@') || rest.chars().any(|c| c.is_control()) {
        return Err(VaultError::UntrustedUrl(
            "URL contains credentials, empty authority, or control characters".to_string(),
        ));
    }

    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.contains('\\') || authority.chars().any(char::is_whitespace) {
        return Err(VaultError::UntrustedUrl(
            "URL authority contains invalid backslash or whitespace".to_string(),
        ));
    }
    let host = if let Some((h, port)) = authority.split_once(':') {
        if port != "443" {
            return Err(VaultError::UntrustedUrl(format!(
                "only standard HTTPS port 443 is permitted, got ':{port}'"
            )));
        }
        h.to_ascii_lowercase()
    } else {
        authority.to_ascii_lowercase()
    };

    let exact_match = allowed_hosts
        .iter()
        .any(|allowed| allowed.eq_ignore_ascii_case(&host));
    let suffix_match = allowed_host_suffixes.iter().any(|suffix| {
        let lower = suffix.to_ascii_lowercase();
        lower.starts_with('.') && host.len() > lower.len() && host.ends_with(&lower)
    });

    if host.is_empty() || (!exact_match && !suffix_match) {
        return Err(VaultError::UntrustedUrl(format!(
            "host '{host}' is not in the download allowlist"
        )));
    }

    Ok(host)
}

pub fn validate_https_allowlisted_url(
    url: &str,
    allowed_hosts: &[&str],
) -> Result<String, VaultError> {
    validate_https_allowlisted_url_with_suffixes(url, allowed_hosts, &[])
}

pub fn is_valid_sha256_hex(digest: &str) -> bool {
    digest.len() == 64
        && digest
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

#[cfg(test)]
mod tests {
    use super::{
        create_verified_backup, open_verified_for_flash, restore_and_verify_backup,
        resumable_download_and_verify, stage_verified_file_for_flash, verify_backup_on_disk,
        verify_stock_restore_on_disk, BackupSource, DownloadChunk, DownloadFetcher, DownloadSpec,
        RestoreTarget, Sha256, VaultError, BACKUP_LIMITATION_NOTICE,
        DEFAULT_ALLOWED_DOWNLOAD_HOSTS,
    };
    use registry::{
        BootloaderUnlockMethod, DeviceFamily, DeviceRecipe, EphemeralSigningKey,
        HardwareAttestation, RecipeActionKind, Registry, RomEntry, SignedRegistryBundle,
        UnlockPolicy, VariantConstraints,
    };
    use std::cell::RefCell;
    use std::collections::BTreeMap;
    use std::fs;
    use std::path::PathBuf;

    struct ChunkedMockFetcher {
        payload: Vec<u8>,
        max_chunk: usize,
        fail_after_first_chunk: RefCell<bool>,
    }

    impl DownloadFetcher for ChunkedMockFetcher {
        fn fetch_range(&self, _url: &str, offset: u64) -> Result<DownloadChunk, VaultError> {
            let start = offset as usize;
            if start >= self.payload.len() {
                return Ok(DownloadChunk {
                    bytes: Vec::new(),
                    eof: true,
                });
            }
            if *self.fail_after_first_chunk.borrow() && start > 0 {
                *self.fail_after_first_chunk.borrow_mut() = false;
                return Err(VaultError::DownloadFailed("simulated drop".to_string()));
            }
            let end = (start + self.max_chunk).min(self.payload.len());
            Ok(DownloadChunk {
                bytes: self.payload[start..end].to_vec(),
                eof: end == self.payload.len(),
            })
        }
    }

    struct InMemoryMediaStore {
        files: BTreeMap<String, Vec<u8>>,
    }

    impl BackupSource for InMemoryMediaStore {
        fn list_relative_files(&self) -> Result<Vec<String>, VaultError> {
            Ok(self.files.keys().cloned().collect())
        }
        fn read_file_bytes(&self, relative_path: &str) -> Result<Vec<u8>, VaultError> {
            self.files
                .get(relative_path)
                .cloned()
                .ok_or_else(|| VaultError::DownloadFailed("missing".to_string()))
        }
    }

    impl RestoreTarget for InMemoryMediaStore {
        fn write_restored_file(
            &mut self,
            relative_path: &str,
            bytes: &[u8],
        ) -> Result<(), VaultError> {
            self.files.insert(relative_path.to_string(), bytes.to_vec());
            Ok(())
        }
        fn read_restored_file(&self, relative_path: &str) -> Result<Vec<u8>, VaultError> {
            self.files
                .get(relative_path)
                .cloned()
                .ok_or_else(|| VaultError::BackupVerificationFailed("missing restore".to_string()))
        }
    }

    fn test_temp_dir(label: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("rompilot-vault-{label}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn download_spec_enforces_https_host_allowlist_and_verified_registry() {
        let sha = Sha256::digest_hex(b"rom-payload");
        assert!(matches!(
            DownloadSpec::new(
                "http://download.lineageos.org/rom.zip",
                DEFAULT_ALLOWED_DOWNLOAD_HOSTS,
                &sha,
                11
            ),
            Err(VaultError::UntrustedUrl(_))
        ));
        assert!(matches!(
            DownloadSpec::new(
                "https://evil.example.org/rom.zip",
                DEFAULT_ALLOWED_DOWNLOAD_HOSTS,
                &sha,
                11
            ),
            Err(VaultError::UntrustedUrl(_))
        ));

        let rom = RomEntry {
            project: "SimOS".to_string(),
            version: "1.0".to_string(),
            sha256: sha.clone(),
            min_anti_rollback: None,
            archive_filename: None,
            archive_bytes: None,
            boot_partitions: Vec::new(),
        };
        assert!(matches!(
            DownloadSpec::from_verified_rom(
                &Registry::empty(),
                &rom,
                "https://download.lineageos.org/rom.zip",
                DEFAULT_ALLOWED_DOWNLOAD_HOSTS,
                11,
            ),
            Err(VaultError::UnverifiedRegistry)
        ));

        let recipe = DeviceRecipe {
            codename: "sim-device".to_string(),
            models: vec!["RomPilot Sim Phone".to_string()],
            skus: vec!["SIM-01".to_string()],
            roms: vec![rom.clone()],
            actions: vec![RecipeActionKind::FlashPartition],
            unlock_policy: UnlockPolicy::Allowed,
            stock_restore: None,
            family: DeviceFamily::Pixel,
            unlock_method: BootloaderUnlockMethod::FastbootFlashingUnlock,
            variant_constraints: VariantConstraints::default(),
            hardware_attestation: HardwareAttestation::default(),
            format_version: None,
        };
        let signer = EphemeralSigningKey::from_seed([0x21; 32]);
        let bundle = SignedRegistryBundle::sign_with(
            "vault-test-key",
            "2026-12-14T12:00:00Z",
            &[recipe],
            &signer,
        )
        .expect("vault test bundle should sign");
        let verified = Registry::from_signed_bundle(&bundle, &signer.verifying_key())
            .expect("vault test bundle should verify");
        assert!(DownloadSpec::from_verified_rom(
            &verified,
            &rom,
            "https://download.lineageos.org/rom.zip",
            DEFAULT_ALLOWED_DOWNLOAD_HOSTS,
            11,
        )
        .is_ok());
    }

    #[test]
    fn resumable_download_recovers_from_partial_and_rejects_corrupted_or_truncated() {
        let dir = test_temp_dir("dl");
        let dest = dir.join("lineage.zip");
        let payload = b"0123456789abcdefghijklmnopqrstuvwxyz".to_vec();
        let sha = Sha256::digest_hex(&payload);
        let spec = DownloadSpec::new(
            "https://download.lineageos.org/builds/lineage.zip",
            DEFAULT_ALLOWED_DOWNLOAD_HOSTS,
            &sha,
            payload.len() as u64,
        )
        .expect("valid spec");

        let interrupted_fetcher = ChunkedMockFetcher {
            payload: payload.clone(),
            max_chunk: 10,
            fail_after_first_chunk: RefCell::new(true),
        };

        // First attempt drops after first 10-byte chunk, leaving .part.
        assert!(matches!(
            resumable_download_and_verify(&interrupted_fetcher, &spec, &dest),
            Err(VaultError::DownloadFailed(_))
        ));
        assert!(!dest.exists());

        // Resuming finishes from byte 10 and validates SHA-256.
        let artifact = resumable_download_and_verify(&interrupted_fetcher, &spec, &dest)
            .expect("resume should finish and verify");
        assert_eq!(artifact.resumed_from_bytes, 10);
        assert_eq!(artifact.sha256, sha);
        assert!(open_verified_for_flash(&dest, &sha, Some(payload.len() as u64)).is_ok());

        // Truncated download rejected.
        let truncated_dest = dir.join("truncated.zip");
        let truncated_fetcher = ChunkedMockFetcher {
            payload: payload[..12].to_vec(),
            max_chunk: 12,
            fail_after_first_chunk: RefCell::new(false),
        };
        assert!(matches!(
            resumable_download_and_verify(&truncated_fetcher, &spec, &truncated_dest),
            Err(VaultError::TruncatedFile {
                expected: 36,
                actual: 12
            })
        ));
        assert!(!truncated_dest.exists());

        // Corrupted download rejected and .part removed.
        let corrupt_dest = dir.join("corrupt.zip");
        let mut corrupt_bytes = payload;
        corrupt_bytes[0] ^= 0xff;
        let corrupt_fetcher = ChunkedMockFetcher {
            payload: corrupt_bytes,
            max_chunk: 36,
            fail_after_first_chunk: RefCell::new(false),
        };
        assert!(matches!(
            resumable_download_and_verify(&corrupt_fetcher, &spec, &corrupt_dest),
            Err(VaultError::HashMismatch { .. })
        ));
        assert!(!corrupt_dest.exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn stock_restore_gate_and_media_backup_restore_verify_integrity() {
        let dir = test_temp_dir("backup");
        let stock_path = dir.join("stock-restore.zip");
        let stock_bytes = b"stock-factory-image-payload";
        let stock_sha = Sha256::digest_hex(stock_bytes);

        assert!(matches!(
            verify_stock_restore_on_disk(&stock_path, &stock_sha, stock_bytes.len() as u64),
            Err(VaultError::MissingStockRestore(_))
        ));
        fs::create_dir_all(&dir).expect("create dir");
        fs::write(&stock_path, stock_bytes).expect("write stock");
        assert!(
            verify_stock_restore_on_disk(&stock_path, &stock_sha, stock_bytes.len() as u64).is_ok()
        );

        let mut source_map = BTreeMap::new();
        source_map.insert("DCIM/Camera/IMG_001.jpg".to_string(), b"jpeg-data".to_vec());
        source_map.insert("Documents/notes.txt".to_string(), b"notes-data".to_vec());
        let source = InMemoryMediaStore { files: source_map };

        let backup_root = dir.join("backup-session");
        let manifest =
            create_verified_backup(&source, &backup_root).expect("backup should succeed");
        assert!(!manifest.includes_app_data);
        assert_eq!(manifest.limitation_notice, BACKUP_LIMITATION_NOTICE);
        assert_eq!(manifest.files.len(), 2);
        assert_eq!(manifest.files[0].redacted_label, "media_item_0001");

        verify_backup_on_disk(&backup_root).expect("backup verification succeeds");

        let mut restore_target = InMemoryMediaStore {
            files: BTreeMap::new(),
        };
        let restored_count =
            restore_and_verify_backup(&backup_root, &mut restore_target).expect("restore succeeds");
        assert_eq!(restored_count, 2);
        assert_eq!(
            restore_target
                .files
                .get("DCIM/Camera/IMG_001.jpg")
                .map(Vec::as_slice),
            Some(b"jpeg-data".as_slice())
        );

        // Tampering a backed-up file (same length, altered bytes) must fail SHA-256 check before restore.
        fs::write(backup_root.join("files/Documents/notes.txt"), b"corrupted!").expect("tamper");
        assert!(matches!(
            restore_and_verify_backup(&backup_root, &mut restore_target),
            Err(VaultError::HashMismatch { .. })
        ));

        // Truncating a backed-up file must fail length check before restore.
        fs::write(backup_root.join("files/Documents/notes.txt"), b"short").expect("truncate");
        assert!(matches!(
            restore_and_verify_backup(&backup_root, &mut restore_target),
            Err(VaultError::TruncatedFile { .. })
        ));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn verified_flash_stage_isolates_read_only_copy_and_rejects_symlinks() {
        let dir = test_temp_dir("stage");
        fs::create_dir_all(&dir).expect("create stage test dir");
        let src = dir.join("boot.img");
        let bytes = b"verified-boot-image-content";
        let sha = Sha256::digest_hex(bytes);
        fs::write(&src, bytes).expect("write source");

        let staged_path_copy = {
            let stage = stage_verified_file_for_flash(&src, &sha, Some(bytes.len() as u64), "boot")
                .expect("staging regular verified file succeeds");
            assert_eq!(stage.sha256(), sha);
            assert_eq!(stage.bytes(), bytes.len() as u64);
            assert_eq!(fs::read(stage.path()).expect("read staged"), bytes);
            assert!(fs::metadata(stage.path())
                .expect("staged metadata")
                .permissions()
                .readonly());
            stage.path().to_path_buf()
        };
        assert!(
            !staged_path_copy.exists(),
            "VerifiedFlashStage must remove staged file on Drop"
        );

        assert!(matches!(
            open_verified_for_flash(&dir, &sha, None),
            Err(VaultError::UnsafeFileType(_))
        ));

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let link = dir.join("boot-link.img");
            symlink(&src, &link).expect("create symlink");
            assert!(matches!(
                open_verified_for_flash(&link, &sha, Some(bytes.len() as u64)),
                Err(VaultError::UnsafeFileType(_))
            ));
            assert!(matches!(
                super::stage_file_for_inspection(&link, 1024, "link"),
                Err(VaultError::UnsafeFileType(_))
            ));
        }

        let staged_inspect = super::stage_file_for_inspection(&src, 1024, "inspect-boot")
            .expect("inspection staging succeeds");
        assert_eq!(staged_inspect.sha256(), sha);
        assert_eq!(staged_inspect.bytes(), bytes.len() as u64);
        assert!(fs::metadata(staged_inspect.path())
            .expect("staged inspect meta")
            .permissions()
            .readonly());
        let staged_inspect_path = staged_inspect.path().to_path_buf();
        drop(staged_inspect);
        assert!(!staged_inspect_path.exists());

        assert!(matches!(
            super::stage_file_for_inspection(&src, 8, "too-big"),
            Err(VaultError::ArtifactTooLarge { max_bytes: 8, .. })
        ));

        let _ = fs::remove_dir_all(&dir);
    }
}
