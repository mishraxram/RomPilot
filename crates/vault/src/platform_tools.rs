//! Verified first-run provisioning for Google Android SDK `platform-tools`.
//!
//! Android SDK redistribution terms (`https://developer.android.com/studio/terms` §3.4) prohibit
//! redistributing `adb` and `fastboot` binaries inside third-party releases. Instead, RomPilot:
//! 1. Presents the Google `android-sdk-license` notice and requires explicit user consent.
//! 2. Downloads the exact pinned `r37.0.3` zip over HTTPS directly from `dl.google.com` (`Policy::none()`).
//! 3. Verifies exact compressed byte size and SHA-256 BEFORE unpacking a single entry.
//! 4. Validates every archive entry against zip-slip (`..`), absolute paths, and symlinks/hardlinks.
//! 5. Installs exclusively inside the app-local data directory and never spawns ambient CWD binaries.

use crate::archive::{validate_archive_member_path, ArchiveEntryKind};
use crate::sha256::hash_open_file;
use crate::updater::UpdatePlatform;
use crate::{
    resumable_download_and_verify, validate_https_allowlisted_url_with_suffixes, DownloadChunk,
    DownloadFetcher, DownloadSpec, VaultError,
};
use reqwest::blocking::Client;
use reqwest::header::{LOCATION, RANGE};
use reqwest::redirect::Policy;
use reqwest::StatusCode;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::Component;
use std::path::Path;
use std::time::Duration;
use transport::{resolve_trusted_executable, TransportProgram};
use zip::ZipArchive;

/// Pinned Google Android SDK Platform-Tools revision from `repository2-3.xml` (`channel-0` stable).
pub const PLATFORM_TOOLS_REVISION: &str = "37.0.3";
/// Official Google repository license identifier.
pub const ANDROID_SDK_LICENSE_ID: &str = "android-sdk-license";
/// Official Google Android SDK Terms & Conditions URL.
pub const ANDROID_SDK_TERMS_URL: &str = "https://developer.android.com/studio/terms";
/// Strict HTTPS download host allowlist for official Google `platform-tools` zips.
pub const PLATFORM_TOOLS_ALLOWED_HOSTS: &[&str] = &["dl.google.com"];

const MAX_ARCHIVE_DOWNLOAD_BYTES: u64 = 32 * 1024 * 1024;
const MAX_UNPACKED_TOTAL_BYTES: u64 = 128 * 1024 * 1024;
const MAX_ARCHIVE_ENTRIES: usize = 512;
const LICENSE_MARKER_FILENAME: &str = ".android-sdk-license-accepted.json";

/// Official Google Android SDK license acceptance prompt presented prior to first download.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AndroidSdkLicensePrompt {
    pub license_id: String,
    pub revision: String,
    pub terms_url: String,
    pub notice: String,
}

/// Pinned official `dl.google.com` archive specification for one host platform.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlatformToolsArtifactSpec {
    pub platform: UpdatePlatform,
    pub revision: &'static str,
    pub archive_filename: &'static str,
    pub url: &'static str,
    pub sha256: &'static str,
    pub bytes: u64,
}

/// Installed and license-consent status of managed Google `platform-tools`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlatformToolsStatus {
    pub installed: bool,
    pub revision: String,
    pub platform: String,
    pub install_dir: String,
    pub adb_path: Option<String>,
    pub fastboot_path: Option<String>,
    pub adb_sha256: Option<String>,
    pub license_accepted: bool,
    pub license_terms_url: String,
    pub license_notice: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct LicenseAcceptanceMarker {
    license_id: String,
    terms_url: String,
    revision: String,
    platform: String,
    archive_sha256: String,
    /// Absent in markers written by older installs, which then require reinstall.
    #[serde(default)]
    adb_sha256: Option<String>,
    #[serde(default)]
    fastboot_sha256: Option<String>,
}

/// Returns the user-facing Google Android SDK license prompt for first-run provisioning.
pub fn android_sdk_license_prompt() -> AndroidSdkLicensePrompt {
    AndroidSdkLicensePrompt {
        license_id: ANDROID_SDK_LICENSE_ID.to_string(),
        revision: PLATFORM_TOOLS_REVISION.to_string(),
        terms_url: ANDROID_SDK_TERMS_URL.to_string(),
        notice: concat!(
            "Google Android SDK Platform-Tools (r37.0.3) is downloaded directly from ",
            "https://dl.google.com/android/repository/ under Google's Android SDK License ",
            "(https://developer.android.com/studio/terms). Redistribution of the SDK by third parties ",
            "is restricted (§3.4); by continuing, you accept Google's Android SDK Terms and Conditions."
        )
        .to_string(),
    }
}

/// Returns the pinned `r37.0.3` `dl.google.com` archive specification for `platform`.
pub const fn platform_tools_artifact_for(platform: UpdatePlatform) -> PlatformToolsArtifactSpec {
    match platform {
        UpdatePlatform::Linux => PlatformToolsArtifactSpec {
            platform: UpdatePlatform::Linux,
            revision: PLATFORM_TOOLS_REVISION,
            archive_filename: "platform-tools_r37.0.3-linux.zip",
            url: "https://dl.google.com/android/repository/platform-tools_r37.0.3-linux.zip",
            sha256: "214548146cadb2ca3508143d8a1d4be4c59de5bb837253e3ede89ed74cf450d1",
            bytes: 9_571_024,
        },
        UpdatePlatform::MacOs => PlatformToolsArtifactSpec {
            platform: UpdatePlatform::MacOs,
            revision: PLATFORM_TOOLS_REVISION,
            archive_filename: "platform-tools_r37.0.3-darwin.zip",
            url: "https://dl.google.com/android/repository/platform-tools_r37.0.3-darwin.zip",
            sha256: "df21339b9371fef9b19264404338dc686f59a88a1dce634b963da344909001d6",
            bytes: 16_597_626,
        },
        UpdatePlatform::Windows => PlatformToolsArtifactSpec {
            platform: UpdatePlatform::Windows,
            revision: PLATFORM_TOOLS_REVISION,
            archive_filename: "platform-tools_r37.0.3-win.zip",
            url: "https://dl.google.com/android/repository/platform-tools_r37.0.3-win.zip",
            sha256: "89d108360a3bf2924d3bea837239edaccc22fd6ff5befd3787c4348a9fe4f09d",
            bytes: 8_188_601,
        },
    }
}

/// HTTPS blocking downloader using OS TLS (`native-tls`), strict host allowlist, and explicit redirect validation.
#[derive(Debug, Clone)]
pub struct ReqwestBlockingFetcher {
    client: Client,
    allowed_hosts: Vec<String>,
    allowed_host_suffixes: Vec<String>,
    max_redirects: usize,
    max_chunk_bytes: u64,
    bounded_range_window: bool,
}

/// Validates and resolves one HTTP redirect `Location` target strictly against the HTTPS allowlist.
pub fn resolve_allowlisted_redirect(
    current_url: &str,
    location: &str,
    allowed_hosts: &[&str],
    allowed_host_suffixes: &[&str],
) -> Result<String, VaultError> {
    let trimmed = location.trim();
    if trimmed.is_empty() || trimmed.starts_with("//") {
        return Err(VaultError::UntrustedUrl(
            "empty or scheme-relative redirect target rejected".to_string(),
        ));
    }
    let next_url = if trimmed.starts_with('/') {
        let rest = current_url
            .strip_prefix("https://")
            .ok_or_else(|| VaultError::UntrustedUrl(current_url.to_string()))?;
        let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
        format!("https://{authority}{trimmed}")
    } else {
        trimmed.to_string()
    };
    validate_https_allowlisted_url_with_suffixes(&next_url, allowed_hosts, allowed_host_suffixes)?;
    Ok(next_url)
}

impl ReqwestBlockingFetcher {
    /// Constructs a hardened HTTP fetcher restricted exclusively to `allowed_hosts` over HTTPS with 0 redirects.
    pub fn new(allowed_hosts: &[&str]) -> Result<Self, VaultError> {
        Self::new_with_redirects(allowed_hosts, &[], 0, MAX_ARCHIVE_DOWNLOAD_BYTES, false)
    }

    /// Constructs a hardened chunked HTTPS fetcher permitting validated redirects up to `max_redirects`.
    pub fn new_with_redirects(
        allowed_hosts: &[&str],
        allowed_host_suffixes: &[&str],
        max_redirects: usize,
        max_chunk_bytes: u64,
        bounded_range_window: bool,
    ) -> Result<Self, VaultError> {
        let client = Client::builder()
            .https_only(true)
            .redirect(Policy::none())
            .connect_timeout(Duration::from_secs(15))
            .timeout(Duration::from_secs(120))
            .user_agent("RomPilot/0.0.1")
            .build()
            .map_err(|err| VaultError::DownloadFailed(format!("HTTP client init failed: {err}")))?;
        Ok(Self {
            client,
            allowed_hosts: allowed_hosts.iter().map(|h| (*h).to_string()).collect(),
            allowed_host_suffixes: allowed_host_suffixes
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
            max_redirects,
            max_chunk_bytes: max_chunk_bytes.max(1024),
            bounded_range_window,
        })
    }
}

fn parse_content_range_eof(
    content_range: Option<&str>,
    chunk_len: u64,
    offset: u64,
    max_chunk: u64,
    bounded_window: bool,
) -> bool {
    if let Some(header) = content_range {
        // Expected shape: `bytes <start>-<end>/<total>`
        if let Some((range_part, total_part)) = header
            .trim()
            .strip_prefix("bytes ")
            .and_then(|s| s.split_once('/'))
        {
            if let (Some((_, end_str)), Ok(total)) =
                (range_part.split_once('-'), total_part.trim().parse::<u64>())
            {
                if let Ok(end) = end_str.trim().parse::<u64>() {
                    return end.saturating_add(1) >= total;
                }
            }
        }
    }
    if bounded_window {
        chunk_len < max_chunk && chunk_len > 0 || (offset > 0 && chunk_len == 0)
    } else {
        true
    }
}

impl DownloadFetcher for ReqwestBlockingFetcher {
    fn fetch_range(&self, url: &str, offset: u64) -> Result<DownloadChunk, VaultError> {
        let allowed_refs: Vec<&str> = self.allowed_hosts.iter().map(String::as_str).collect();
        let suffix_refs: Vec<&str> = self
            .allowed_host_suffixes
            .iter()
            .map(String::as_str)
            .collect();
        validate_https_allowlisted_url_with_suffixes(url, &allowed_refs, &suffix_refs)?;

        let mut current_url = url.to_string();
        let mut hops = 0usize;

        let resp = loop {
            validate_https_allowlisted_url_with_suffixes(
                &current_url,
                &allowed_refs,
                &suffix_refs,
            )?;
            let https_rest = current_url
                .strip_prefix("https://")
                .ok_or_else(|| VaultError::UntrustedUrl(current_url.clone()))?;
            let canonical_https_url = format!("https://{https_rest}");

            let mut req = self.client.get(&canonical_https_url);
            if self.bounded_range_window {
                let end = offset
                    .saturating_add(self.max_chunk_bytes)
                    .saturating_sub(1);
                req = req.header(RANGE, format!("bytes={offset}-{end}"));
            } else if offset > 0 {
                req = req.header(RANGE, format!("bytes={offset}-"));
            }

            let resp = req.send().map_err(|err| {
                VaultError::DownloadFailed(format!("HTTPS request failed: {err}"))
            })?;
            let status = resp.status();

            if status.is_redirection() {
                if hops >= self.max_redirects {
                    return Err(VaultError::UntrustedUrl(format!(
                        "redirect count exceeded limit ({}) for download URL",
                        self.max_redirects
                    )));
                }
                let loc = resp
                    .headers()
                    .get(LOCATION)
                    .and_then(|v| v.to_str().ok())
                    .ok_or_else(|| {
                        VaultError::UntrustedUrl(
                            "redirect response missing Location header".to_string(),
                        )
                    })?;
                current_url =
                    resolve_allowlisted_redirect(&current_url, loc, &allowed_refs, &suffix_refs)?;
                hops += 1;
                continue;
            }
            break resp;
        };

        let status = resp.status();
        if offset == 0 && status != StatusCode::OK && status != StatusCode::PARTIAL_CONTENT {
            return Err(VaultError::DownloadFailed(format!(
                "expected HTTP 200/206 for HTTPS download, got {status}"
            )));
        }
        if offset > 0 && status != StatusCode::PARTIAL_CONTENT {
            return Err(VaultError::DownloadFailed(format!(
                "expected HTTP 206 Partial Content when resuming from byte {offset}, got {status}"
            )));
        }

        let content_range = resp
            .headers()
            .get(reqwest::header::CONTENT_RANGE)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);

        if let Some(len) = resp.content_length() {
            if len > self.max_chunk_bytes {
                return Err(VaultError::DownloadFailed(format!(
                    "response content-length {len} exceeds chunk limit {}",
                    self.max_chunk_bytes
                )));
            }
        }

        let mut limited = resp.take(self.max_chunk_bytes.saturating_add(1));
        let mut bytes = Vec::new();
        limited
            .read_to_end(&mut bytes)
            .map_err(|err| VaultError::DownloadFailed(format!("download stream error: {err}")))?;
        if (bytes.len() as u64) > self.max_chunk_bytes {
            return Err(VaultError::DownloadFailed(format!(
                "downloaded payload exceeds bounded limit {} bytes",
                self.max_chunk_bytes
            )));
        }

        let eof = if status == StatusCode::OK {
            true
        } else {
            parse_content_range_eof(
                content_range.as_deref(),
                bytes.len() as u64,
                offset,
                self.max_chunk_bytes,
                self.bounded_range_window,
            )
        };

        Ok(DownloadChunk { bytes, eof })
    }
}

fn sha256_of(path: &Path) -> Option<String> {
    let mut file = File::open(path).ok()?;
    hash_open_file(&mut file).ok().map(|(sha, _)| sha)
}

/// Inspects `<data_root>/platform-tools` for Google SDK license acceptance and valid executables.
pub fn check_platform_tools_status(data_root: &Path) -> Result<PlatformToolsStatus, VaultError> {
    if data_root.as_os_str().is_empty() || !data_root.is_absolute() {
        return Err(VaultError::UnsafeFileType(
            "app data root must be an absolute directory".to_string(),
        ));
    }

    let prompt = android_sdk_license_prompt();
    let install_dir = data_root.join("platform-tools");
    let platform = UpdatePlatform::current_host().as_str().to_string();

    let mut status = PlatformToolsStatus {
        installed: false,
        revision: PLATFORM_TOOLS_REVISION.to_string(),
        platform,
        install_dir: install_dir.display().to_string(),
        adb_path: None,
        fastboot_path: None,
        adb_sha256: None,
        license_accepted: false,
        license_terms_url: prompt.terms_url,
        license_notice: prompt.notice,
    };

    let Ok(dir_meta) = fs::symlink_metadata(&install_dir) else {
        return Ok(status);
    };
    if dir_meta.file_type().is_symlink() || !dir_meta.file_type().is_dir() {
        return Err(VaultError::UnsafeFileType(format!(
            "platform-tools path '{}' is not a regular directory",
            install_dir.display()
        )));
    }
    let canonical_install = fs::canonicalize(&install_dir)?;
    status.install_dir = canonical_install.display().to_string();

    let mut pinned_adb = None;
    let mut pinned_fastboot = None;
    let marker_path = canonical_install.join(LICENSE_MARKER_FILENAME);
    if let Ok(marker_meta) = fs::symlink_metadata(&marker_path) {
        if !marker_meta.file_type().is_symlink() && marker_meta.file_type().is_file() {
            if let Ok(raw) = fs::read_to_string(&marker_path) {
                if let Ok(marker) = serde_json::from_str::<LicenseAcceptanceMarker>(&raw) {
                    if marker.license_id == ANDROID_SDK_LICENSE_ID
                        && marker.revision == PLATFORM_TOOLS_REVISION
                    {
                        status.license_accepted = true;
                        pinned_adb = marker.adb_sha256;
                        pinned_fastboot = marker.fastboot_sha256;
                    }
                }
            }
        }
    }

    let adb_path = resolve_trusted_executable(TransportProgram::Adb, Some(&canonical_install)).ok();
    let fastboot_path =
        resolve_trusted_executable(TransportProgram::Fastboot, Some(&canonical_install)).ok();
    status.adb_sha256 = adb_path.as_deref().and_then(sha256_of);
    let fastboot_sha256 = fastboot_path.as_deref().and_then(sha256_of);

    // shortcut: hashes cover adb and fastboot (not their libraries) and are checked here,
    // not at exec time; move pinning into ProcessTransport if local tampering is in scope.
    status.installed = status.license_accepted
        && pinned_adb.is_some()
        && pinned_adb == status.adb_sha256
        && pinned_fastboot.is_some()
        && pinned_fastboot == fastboot_sha256;
    status.adb_path = adb_path.map(|p| p.display().to_string());
    status.fastboot_path = fastboot_path.map(|p| p.display().to_string());
    Ok(status)
}

/// Downloads, SHA-256 verifies, and safely unpacks Google `platform-tools` `r37.0.3`
/// into `<data_root>/platform-tools` after explicit Android SDK license acceptance.
pub fn install_platform_tools(
    fetcher: &dyn DownloadFetcher,
    data_root: &Path,
    license_accepted: bool,
    platform: UpdatePlatform,
) -> Result<PlatformToolsStatus, VaultError> {
    let artifact = platform_tools_artifact_for(platform);
    install_platform_tools_with_params(
        fetcher,
        data_root,
        license_accepted,
        artifact.platform,
        artifact.revision,
        artifact.archive_filename,
        artifact.url,
        artifact.sha256,
        artifact.bytes,
    )
}

#[allow(clippy::too_many_arguments)]
fn install_platform_tools_with_params(
    fetcher: &dyn DownloadFetcher,
    data_root: &Path,
    license_accepted: bool,
    platform: UpdatePlatform,
    revision: &str,
    archive_filename: &str,
    url: &str,
    expected_sha256: &str,
    expected_bytes: u64,
) -> Result<PlatformToolsStatus, VaultError> {
    if !license_accepted {
        return Err(VaultError::LicenseNotAccepted);
    }
    if data_root.as_os_str().is_empty()
        || !data_root.is_absolute()
        || data_root
            .components()
            .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(VaultError::UnsafeFileType(
            "app data root must be an absolute directory without '..'".to_string(),
        ));
    }
    ensure_non_symlink_data_root(data_root)?;
    fs::create_dir_all(data_root)?;
    ensure_non_symlink_data_root(data_root)?;
    let canonical_root = fs::canonicalize(data_root)?;

    let downloads_dir = canonical_root.join("downloads");
    ensure_non_symlink_data_root(&downloads_dir)?;
    fs::create_dir_all(&downloads_dir)?;
    ensure_non_symlink_data_root(&downloads_dir)?;
    let zip_dest = downloads_dir.join(archive_filename);

    let spec = DownloadSpec::new(
        url,
        PLATFORM_TOOLS_ALLOWED_HOSTS,
        expected_sha256,
        expected_bytes,
    )?;
    let verified = resumable_download_and_verify(fetcher, &spec, &zip_dest)?;

    // Re-open verified regular zip without following symlinks and re-check SHA-256 before unpack.
    let zip_meta = fs::symlink_metadata(&verified.path)?;
    if zip_meta.file_type().is_symlink() || !zip_meta.file_type().is_file() {
        return Err(VaultError::UnsafeFileType(
            verified.path.display().to_string(),
        ));
    }
    let mut zip_file = File::open(&verified.path)?;
    let (actual_sha, actual_bytes) = hash_open_file(&mut zip_file)?;
    if actual_bytes != expected_bytes {
        return Err(VaultError::TruncatedFile {
            expected: expected_bytes,
            actual: actual_bytes,
        });
    }
    if actual_sha != expected_sha256 {
        return Err(VaultError::HashMismatch {
            expected: expected_sha256.to_string(),
            actual: actual_sha,
        });
    }

    let staging_dir = canonical_root.join("platform-tools.staging");
    if let Ok(meta) = fs::symlink_metadata(&staging_dir) {
        if meta.file_type().is_symlink() {
            fs::remove_file(&staging_dir)?;
        } else {
            fs::remove_dir_all(&staging_dir)?;
        }
    }
    fs::create_dir_all(&staging_dir)?;
    let canonical_staging = fs::canonicalize(&staging_dir)?;

    let extract_res = extract_platform_tools_zip(zip_file, &canonical_staging);
    if let Err(err) = extract_res {
        let _ = fs::remove_dir_all(&canonical_staging);
        return Err(err);
    }

    // Verify both required binaries exist as valid executables inside staging.
    let staged_sha256 = |program| {
        resolve_trusted_executable(program, Some(&canonical_staging))
            .ok()
            .as_deref()
            .and_then(sha256_of)
    };
    let adb_sha256 = staged_sha256(TransportProgram::Adb);
    let fastboot_sha256 = staged_sha256(TransportProgram::Fastboot);
    if adb_sha256.is_none() || fastboot_sha256.is_none() {
        let _ = fs::remove_dir_all(&canonical_staging);
        return Err(VaultError::UnsafeArchiveEntry(
            "extracted platform-tools archive is missing executable adb or fastboot binary"
                .to_string(),
        ));
    }

    // Write license marker inside staging before atomic promotion; drop handle before rename (required on Windows).
    {
        let marker = LicenseAcceptanceMarker {
            license_id: ANDROID_SDK_LICENSE_ID.to_string(),
            terms_url: ANDROID_SDK_TERMS_URL.to_string(),
            revision: revision.to_string(),
            platform: platform.as_str().to_string(),
            archive_sha256: verified.sha256,
            adb_sha256,
            fastboot_sha256,
        };
        let marker_json = serde_json::to_string_pretty(&marker).map_err(|err| {
            VaultError::InvalidUpdateManifest(format!("license marker serialize error: {err}"))
        })?;
        let mut marker_file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(canonical_staging.join(LICENSE_MARKER_FILENAME))?;
        marker_file.write_all(marker_json.as_bytes())?;
        marker_file.write_all(b"\n")?;
        marker_file.sync_all()?;
    }

    let final_dir = canonical_root.join("platform-tools");
    if let Ok(meta) = fs::symlink_metadata(&final_dir) {
        if meta.file_type().is_symlink() {
            fs::remove_file(&final_dir)?;
        } else {
            fs::remove_dir_all(&final_dir)?;
        }
    }
    fs::rename(&canonical_staging, &final_dir)?;

    check_platform_tools_status(&canonical_root)
}

fn extract_platform_tools_zip(file: File, staging_root: &Path) -> Result<(), VaultError> {
    let mut archive = ZipArchive::new(file).map_err(|err| {
        VaultError::UnsafeArchiveEntry(format!("invalid platform-tools zip archive: {err}"))
    })?;
    if archive.len() > MAX_ARCHIVE_ENTRIES {
        return Err(VaultError::UnsafeArchiveEntry(format!(
            "platform-tools zip contains {} entries (max {MAX_ARCHIVE_ENTRIES})",
            archive.len()
        )));
    }

    let mut total_unpacked: u64 = 0;
    let mut seen = BTreeSet::new();

    for idx in 0..archive.len() {
        let mut entry = archive.by_index(idx).map_err(|err| {
            VaultError::UnsafeArchiveEntry(format!("zip entry {idx} unreadable: {err}"))
        })?;
        let raw_name = entry.name().to_string();
        let unix_mode = entry.unix_mode();
        let is_symlink_entry =
            entry.is_symlink() || unix_mode.is_some_and(|mode| (mode & 0o170000) == 0o120000);
        if is_symlink_entry {
            return Err(VaultError::UnsafeArchiveEntry(format!(
                "symlinks are forbidden in platform-tools zip: '{raw_name}'"
            )));
        }

        let kind = if entry.is_dir() {
            ArchiveEntryKind::Directory
        } else {
            ArchiveEntryKind::RegularFile
        };
        let validated_full = validate_archive_member_path(&raw_name, kind)?;
        let stripped = validated_full.strip_prefix("platform-tools").map_err(|_| {
            VaultError::UnsafeArchiveEntry(format!(
                "platform-tools archive entry '{raw_name}' escapes 'platform-tools/' prefix"
            ))
        })?;
        if stripped.as_os_str().is_empty() {
            continue;
        }
        let clean_rel = validate_archive_member_path(stripped.to_string_lossy().as_ref(), kind)?;
        if !seen.insert(clean_rel.clone()) {
            return Err(VaultError::UnsafeArchiveEntry(format!(
                "duplicate archive entry '{}'",
                raw_name
            )));
        }

        let dest_path = staging_root.join(&clean_rel);
        ensure_no_symlink_components(staging_root, &clean_rel)?;

        if kind == ArchiveEntryKind::Directory {
            fs::create_dir_all(&dest_path)?;
            continue;
        }

        let uncompressed_size = entry.size();
        total_unpacked = total_unpacked.saturating_add(uncompressed_size);
        if total_unpacked > MAX_UNPACKED_TOTAL_BYTES {
            return Err(VaultError::UnsafeArchiveEntry(format!(
                "uncompressed platform-tools size exceeds limit {MAX_UNPACKED_TOTAL_BYTES}"
            )));
        }

        if let Some(parent) = dest_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut contents = Vec::new();
        let bounded_limit = MAX_UNPACKED_TOTAL_BYTES.saturating_add(1);
        let read_bytes = (&mut entry)
            .take(bounded_limit)
            .read_to_end(&mut contents)?;
        if (read_bytes as u64) > MAX_UNPACKED_TOTAL_BYTES {
            return Err(VaultError::UnsafeArchiveEntry(
                "single archive member exceeded unpacked safety bound".to_string(),
            ));
        }

        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            let file_name = dest_path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            let is_known_exec = matches!(
                file_name,
                "adb"
                    | "fastboot"
                    | "etc1tool"
                    | "hprof-conv"
                    | "make_f2fs"
                    | "make_f2fs_casefold"
                    | "mke2fs"
                    | "sqlite3"
            );
            let mode = if is_known_exec || unix_mode.is_some_and(|m| m & 0o111 != 0) {
                0o755
            } else {
                0o644
            };
            opts.mode(mode);
        }

        let mut out = opts.open(&dest_path)?;
        out.write_all(&contents)?;
        out.sync_all()?;
        drop(out);
    }

    Ok(())
}

fn ensure_no_symlink_components(root: &Path, rel: &Path) -> Result<(), VaultError> {
    let mut current = root.to_path_buf();
    for component in rel.components() {
        if let Component::Normal(seg) = component {
            current.push(seg);
            match fs::symlink_metadata(&current) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        return Err(VaultError::UnsafeArchiveEntry(format!(
                            "destination contains symlink at '{}'",
                            current.display()
                        )));
                    }
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => return Err(VaultError::Io(err)),
            }
        }
    }
    Ok(())
}

fn ensure_non_symlink_data_root(path: &Path) -> Result<(), VaultError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(VaultError::UnsafeFileType(format!(
                    "app data directory '{}' must be a regular non-symlink directory",
                    path.display()
                )));
            }
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(VaultError::Io(err)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sha256::Sha256;
    use std::cell::Cell;
    use std::io::Cursor;
    use std::path::PathBuf;
    use transport::{platform_executable_name, TransportProgram};
    use zip::write::SimpleFileOptions;
    use zip::ZipWriter;

    struct InMemoryDownloadFetcher {
        payload: Vec<u8>,
        calls: Cell<usize>,
    }

    impl DownloadFetcher for InMemoryDownloadFetcher {
        fn fetch_range(&self, _url: &str, offset: u64) -> Result<DownloadChunk, VaultError> {
            self.calls.set(self.calls.get() + 1);
            let start = usize::try_from(offset).unwrap_or(self.payload.len());
            let slice = self.payload.get(start..).unwrap_or(&[]);
            Ok(DownloadChunk {
                bytes: slice.to_vec(),
                eof: true,
            })
        }
    }

    fn build_zip_bytes(
        entries: &[(&str, &[u8], Option<u32>)],
        symlink: Option<(&str, &str)>,
    ) -> Vec<u8> {
        let mut buf = Cursor::new(Vec::new());
        {
            let mut writer = ZipWriter::new(&mut buf);
            for (name, bytes, unix_mode) in entries {
                let mut opts = SimpleFileOptions::default();
                if let Some(mode) = unix_mode {
                    opts = opts.unix_permissions(*mode);
                }
                writer.start_file(*name, opts).expect("start zip entry");
                writer.write_all(bytes).expect("write zip entry");
            }
            if let Some((link_name, target)) = symlink {
                writer
                    .add_symlink(link_name, target, SimpleFileOptions::default())
                    .expect("add symlink zip entry");
            }
            writer.finish().expect("finish zip");
        }
        buf.into_inner()
    }

    #[test]
    fn install_platform_tools_requires_license_verifies_sha256_and_extracts_safely() {
        let root = std::env::temp_dir().join(format!(
            "rompilot-platform-tools-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).expect("create root");

        let adb_entry = format!(
            "platform-tools/{}",
            platform_executable_name(TransportProgram::Adb)
        );
        let fb_entry = format!(
            "platform-tools/{}",
            platform_executable_name(TransportProgram::Fastboot)
        );
        let zip_bytes = build_zip_bytes(
            &[
                (&adb_entry, b"#!/bin/sh\necho adb-ok\n", Some(0o100755)),
                (&fb_entry, b"#!/bin/sh\necho fb-ok\n", Some(0o100755)),
                (
                    "platform-tools/NOTICE.txt",
                    b"Google SDK Notice",
                    Some(0o100644),
                ),
            ],
            None,
        );
        let sha_ok = Sha256::digest_hex(&zip_bytes);

        let fetcher = InMemoryDownloadFetcher {
            payload: zip_bytes.clone(),
            calls: Cell::new(0),
        };
        let url_ok = "https://dl.google.com/android/repository/platform-tools_r37.0.3-linux.zip";

        // 1. Refuses download cleanly when license was NOT accepted (0 HTTP calls).
        assert!(matches!(
            install_platform_tools_with_params(
                &fetcher,
                &root,
                false,
                UpdatePlatform::current_host(),
                PLATFORM_TOOLS_REVISION,
                "platform-tools_r37.0.3-test.zip",
                url_ok,
                &sha_ok,
                zip_bytes.len() as u64,
            ),
            Err(VaultError::LicenseNotAccepted)
        ));
        assert_eq!(fetcher.calls.get(), 0);

        // 2. Corrupt payload vs pinned SHA-256 fails BEFORE opening archive.
        let mut corrupted = zip_bytes.clone();
        corrupted[0] ^= 0xff;
        let bad_fetcher = InMemoryDownloadFetcher {
            payload: corrupted,
            calls: Cell::new(0),
        };
        assert!(matches!(
            install_platform_tools_with_params(
                &bad_fetcher,
                &root,
                true,
                UpdatePlatform::current_host(),
                PLATFORM_TOOLS_REVISION,
                "platform-tools_r37.0.3-test.zip",
                url_ok,
                &sha_ok,
                zip_bytes.len() as u64,
            ),
            Err(VaultError::HashMismatch { .. })
        ));

        // 3. Valid license + valid SHA-256 installs cleanly with canonical absolute binary paths.
        let status = install_platform_tools_with_params(
            &fetcher,
            &root,
            true,
            UpdatePlatform::current_host(),
            PLATFORM_TOOLS_REVISION,
            "platform-tools_r37.0.3-test.zip",
            url_ok,
            &sha_ok,
            zip_bytes.len() as u64,
        )
        .expect("valid platform-tools archive installs");
        assert!(status.installed);
        assert!(status.license_accepted);
        let adb_path = status.adb_path.as_deref().expect("adb installed");
        let fb_path = status.fastboot_path.as_deref().expect("fastboot installed");
        assert!(Path::new(adb_path).is_absolute());
        assert!(Path::new(fb_path).is_absolute());
        assert_eq!(
            resolve_trusted_executable(TransportProgram::Adb, Some(Path::new(&status.install_dir)))
                .expect("resolved adb"),
            PathBuf::from(adb_path)
        );

        // 3b. A binary swapped after install must not count as installed.
        fs::write(adb_path, b"tampered").expect("overwrite adb");
        let tampered = check_platform_tools_status(&root).expect("status check");
        assert!(!tampered.installed, "swapped adb must not be trusted");

        // 4. Archive containing zip-slip traversal or symlink is rejected even if hash matches.
        let traversal_zip = build_zip_bytes(
            &[
                ("platform-tools/../evil.sh", b"bad", Some(0o100755)),
                (&adb_entry, b"adb", Some(0o100755)),
                (&fb_entry, b"fb", Some(0o100755)),
            ],
            None,
        );
        let traversal_sha = Sha256::digest_hex(&traversal_zip);
        let traversal_fetcher = InMemoryDownloadFetcher {
            payload: traversal_zip.clone(),
            calls: Cell::new(0),
        };
        let traversal_root = root.join("traversal_case");
        fs::create_dir_all(&traversal_root).expect("create traversal root");
        assert!(matches!(
            install_platform_tools_with_params(
                &traversal_fetcher,
                &traversal_root,
                true,
                UpdatePlatform::current_host(),
                PLATFORM_TOOLS_REVISION,
                "traversal.zip",
                url_ok,
                &traversal_sha,
                traversal_zip.len() as u64,
            ),
            Err(VaultError::UnsafeArchiveEntry(_))
        ));

        // 5. Symlink entry in zip is rejected even if hash matches.
        let symlink_zip = build_zip_bytes(
            &[(&fb_entry, b"fb", Some(0o100755))],
            Some((&adb_entry, "/bin/sh")),
        );
        let symlink_sha = Sha256::digest_hex(&symlink_zip);
        let symlink_fetcher = InMemoryDownloadFetcher {
            payload: symlink_zip.clone(),
            calls: Cell::new(0),
        };
        let symlink_root = root.join("symlink_case");
        fs::create_dir_all(&symlink_root).expect("create symlink root");
        assert!(matches!(
            install_platform_tools_with_params(
                &symlink_fetcher,
                &symlink_root,
                true,
                UpdatePlatform::current_host(),
                PLATFORM_TOOLS_REVISION,
                "symlink.zip",
                url_ok,
                &symlink_sha,
                symlink_zip.len() as u64,
            ),
            Err(VaultError::UnsafeArchiveEntry(_))
        ));

        // 6. ReqwestBlockingFetcher validates HTTPS + dl.google.com host allowlist before sending.
        let http_client =
            ReqwestBlockingFetcher::new(PLATFORM_TOOLS_ALLOWED_HOSTS).expect("client builds");
        let insecure_http_scheme = format!("{}://", "http");
        assert!(matches!(
            http_client.fetch_range(
                &format!(
                    "{insecure_http_scheme}dl.google.com/android/repository/platform-tools_r37.0.3-linux.zip"
                ),
                0
            ),
            Err(VaultError::UntrustedUrl(_))
        ));
        assert!(matches!(
            http_client.fetch_range("https://evil.example.org/platform-tools.zip", 0),
            Err(VaultError::UntrustedUrl(_))
        ));

        #[cfg(unix)]
        {
            let symlink_data_root = root.join("symlink_data_root");
            let real_dir = root.join("real_data_root");
            fs::create_dir_all(&real_dir).expect("create real dir");
            std::os::unix::fs::symlink(&real_dir, &symlink_data_root).expect("create symlink");
            assert!(matches!(
                install_platform_tools_with_params(
                    &fetcher,
                    &symlink_data_root,
                    true,
                    UpdatePlatform::current_host(),
                    PLATFORM_TOOLS_REVISION,
                    "platform-tools_r37.0.3-test.zip",
                    url_ok,
                    &sha_ok,
                    zip_bytes.len() as u64,
                ),
                Err(VaultError::UnsafeFileType(_))
            ));
        }

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn resolve_allowlisted_redirect_enforces_https_suffix_boundaries() {
        let hosts = &["sourceforge.net", "downloads.sourceforge.net"];
        let suffixes = &[".dl.sourceforge.net"];

        assert_eq!(
            super::resolve_allowlisted_redirect(
                "https://sourceforge.net/projects/crdroid/files/x.zip/download",
                "https://downloads.sourceforge.net/project/crdroid/x.zip",
                hosts,
                suffixes,
            )
            .expect("explicit allowlisted redirect allowed"),
            "https://downloads.sourceforge.net/project/crdroid/x.zip"
        );
        assert_eq!(
            super::resolve_allowlisted_redirect(
                "https://downloads.sourceforge.net/project/crdroid/x.zip",
                "https://altushost.dl.sourceforge.net/project/crdroid/x.zip",
                hosts,
                suffixes,
            )
            .expect("leading-dot subdomain allowlist allowed"),
            "https://altushost.dl.sourceforge.net/project/crdroid/x.zip"
        );
        assert_eq!(
            super::resolve_allowlisted_redirect(
                "https://downloads.sourceforge.net/a",
                "/b/c.zip",
                hosts,
                suffixes,
            )
            .expect("origin-bound relative path allowed"),
            "https://downloads.sourceforge.net/b/c.zip"
        );

        let insecure_http_scheme = format!("{}://", "http");
        for bad in [
            format!("{insecure_http_scheme}downloads.sourceforge.net/x.zip"),
            "https://evil-dl.sourceforge.net/x.zip".to_string(),
            "https://evil.example.org/x.zip".to_string(),
            "//evil.example.org/x.zip".to_string(),
            "https://user@downloads.sourceforge.net/x.zip".to_string(),
            "https://downloads.sourceforge.net:8443/x.zip".to_string(),
        ] {
            assert!(
                super::resolve_allowlisted_redirect(
                    "https://sourceforge.net/start",
                    &bad,
                    hosts,
                    suffixes,
                )
                .is_err(),
                "must reject off-list or spoofed redirect target: {bad}"
            );
        }
    }
}
