#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

//! Step 3 ("Drop and Check"): pure read-only ROM/image/add-on inspection without flashing.
//!
//! Enforces ADR `D-011` and invariant **S3**:
//! - User files are staged cleanly into a private `0700` read-only copy with single-pass SHA-256
//!   before parsing (`stage_file_for_inspection`), never trusting mutable user paths.
//! - Archives are strictly bounded against zip bombs, path traversal, symlinks, and hardlinks.
//! - Internal archive metadata or embedded certs can never escalate trust past `L1FitsUnknownOrigin`.

pub mod addon;
pub mod archive_guard;
pub mod fastboot;
pub mod image;
pub mod legacy;
pub mod ota;

pub use addon::PairedRomContext;
pub use archive_guard::InspectLimits;

use archive_guard::{inspect_zip_file, ArchiveGuardError, ArchiveInspection};
use image::inspect_bare_image_header;
use ota::evaluate_ota_metadata;
use probe::{scrub_diagnostic_text, DeviceProfile};
use serde::{Deserialize, Serialize};
use std::fs::File;
use std::path::Path;
use thiserror::Error;
use vault::{
    stage_file_for_inspection, validate_https_allowlisted_url_with_suffixes, VaultError,
    VerifiedFlashStage, DEFAULT_ALLOWED_DOWNLOAD_HOSTS,
};

/// Required plain-language honesty notice displayed on every Drop & Check result.
pub const MALWARE_DISCLAIMER: &str =
    "A file check can show that a file says it is for your phone and matches a published hash. It cannot prove an unknown ROM is free of malware.";

/// Required expert-lane warning displayed for `L1FitsUnknownOrigin` artifacts (D-011).
pub const L1_EXPERT_WARNING: &str =
    "Unknown origin (L1): Metadata appears to fit your phone, but no verified signature or official HTTPS hash vouches for these bytes. An unverified ROM can read everything on the phone. Allowed only in the Expert lane (unlocked bootloader, stock restore on disk, typed confirmation, zero bootloader/modem/EFS/persist/partition-table writes).";

/// Default maximum local artifact size accepted for private Drop & Check staging (8 GiB).
pub const DEFAULT_MAX_INSPECT_FILE_BYTES: u64 = 8 * 1024 * 1024 * 1024;

#[derive(Debug, Error)]
pub enum InspectError {
    #[error("staging failed before inspection: {0}")]
    Staging(#[from] VaultError),
    #[error("failed to open staged artifact: {0}")]
    Io(#[from] std::io::Error),
}

/// Trust tier assigned to a dropped artifact under ADR `D-011` and invariant **S3**.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TrustLevel {
    /// Matches a pinned signed registry entry or pinned project signature; allowed in guided lane.
    L3Verified,
    /// Actual staged SHA-256 matches an official HTTPS-published source hash; allowed in guided lane.
    L2SourceMatched,
    /// Metadata fits the scanned phone, but no verified signature/hash vouches for it; Expert lane only.
    L1FitsUnknownOrigin,
    /// Wrong device, incoherent add-on, bare `.img` without L2/L3 hash, zip bomb, traversal, symlink, or unreadable.
    L0Refused,
}

impl TrustLevel {
    pub fn label(self) -> &'static str {
        match self {
            Self::L3Verified => "L3 Verified",
            Self::L2SourceMatched => "L2 Source-matched",
            Self::L1FitsUnknownOrigin => "L1 Fits, unknown origin",
            Self::L0Refused => "L0 Refused",
        }
    }

    pub fn may_flash_guided(self) -> bool {
        matches!(self, Self::L3Verified | Self::L2SourceMatched)
    }

    pub fn may_flash_expert_only(self) -> bool {
        self == Self::L1FitsUnknownOrigin
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ArtifactKind {
    OtaZip,
    FastbootZip,
    LegacyZip,
    BareImage,
    AddonZip,
    Unknown,
}

impl ArtifactKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::OtaZip => "OTA ZIP",
            Self::FastbootZip => "Fastboot ZIP",
            Self::LegacyZip => "Legacy Recovery ZIP",
            Self::BareImage => "Bare .img",
            Self::AddonZip => "Add-on / GApps ZIP",
            Self::Unknown => "Unrecognized / Unsafe",
        }
    }
}

/// Caller-supplied proof that the exact staged `sha256` matched a verified signed registry entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedRegistryMatch {
    pub codename: String,
    pub project: String,
    pub version: String,
    pub sha256: String,
    pub key_id: String,
    pub signature_verified: bool,
}

/// Official build hosts and mirrors: the known origins that can earn L2 (ADR D-011).
/// shortcut: sourceforge.net and community mirrors are host-checked only, not per-project paths;
/// tighten when L2 comes only from connector-fetched hashes.
pub const KNOWN_SOURCE_HOSTS: &[&str] = &[
    "download.lineageos.org",
    "mirrorbits.lineageos.org",
    "mirrors.ocf.berkeley.edu",
    "mirror.accum.se",
    "mirror.kumi.systems",
    "lineageos.tetaneutral.net",
    "ftp.fau.de",
    "mirrors.dotsrc.org",
    "lineageos.mirror.karneval.cz",
    "mirror.selfnet.de",
    "sourceforge.net",
    "downloads.sourceforge.net",
    "images.ecloud.global",
];

/// Explicit leading-dot subdomain suffixes allowed when resolving SourceForge mirror redirects.
pub const KNOWN_SOURCE_SUFFIXES: &[&str] = &[".dl.sourceforge.net"];

/// Caller-supplied proof that the exact staged `sha256` matched an official HTTPS hash source.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OfficialSourceHashMatch {
    pub project: String,
    pub version: String,
    pub source_url: String,
    pub expected_sha256: String,
}

/// Explicit inspection inputs passed after private `0700` staging.
#[derive(Debug, Clone)]
pub struct InspectRequest {
    pub staged_sha256: String,
    pub staged_bytes: u64,
    pub file_extension_hint: Option<String>,
    pub profile: DeviceProfile,
    pub paired_rom: Option<PairedRomContext>,
    pub registry_match: Option<VerifiedRegistryMatch>,
    pub official_source_match: Option<OfficialSourceHashMatch>,
    pub limits: InspectLimits,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InspectRow {
    pub label: String,
    pub status: String,
    pub detail: String,
}

/// Complete structured verdict & evidence table returned by `crates/inspect`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InspectionReport {
    pub trust_level: TrustLevel,
    pub trust_label: String,
    pub headline: String,
    pub may_flash_guided: bool,
    pub may_flash_expert_only: bool,
    pub artifact_kind: ArtifactKind,
    pub staged_sha256: String,
    pub staged_bytes: u64,
    pub redacted_file_label: String,
    pub device_row: InspectRow,
    pub firmware_row: InspectRow,
    pub rollback_row: InspectRow,
    pub origin_row: InspectRow,
    pub not_checked_row: InspectRow,
    pub malware_notice: String,
    pub expert_warning: Option<String>,
    pub warnings: Vec<String>,
}

impl InspectionReport {
    /// Renders a shareable redacted Markdown report scrubbing host paths, serials, and LAN IPs.
    pub fn to_shareable_markdown(&self) -> String {
        let mut out = String::new();
        out.push_str("# RomPilot Drop & Check Report\n\n");
        out.push_str(&format!("- Verdict: **{}**\n", self.trust_label));
        out.push_str(&format!("- Headline: {}\n", self.headline));
        out.push_str(&format!(
            "- Artifact Type: {}\n",
            self.artifact_kind.label()
        ));
        out.push_str(&format!(
            "- Redacted File: `{}`\n",
            self.redacted_file_label
        ));
        out.push_str(&format!("- Staged Size: {} bytes\n", self.staged_bytes));
        out.push_str(&format!("- Staged SHA-256: `{}`\n\n", self.staged_sha256));

        for row in [
            &self.device_row,
            &self.firmware_row,
            &self.rollback_row,
            &self.origin_row,
            &self.not_checked_row,
        ] {
            out.push_str(&format!(
                "- **{}** ({}): {}\n",
                row.label, row.status, row.detail
            ));
        }
        out.push_str(&format!("\n> {}\n", self.malware_notice));
        if let Some(expert) = &self.expert_warning {
            out.push_str(&format!("\n> {}\n", expert));
        }
        if !self.warnings.is_empty() {
            out.push_str("\n## Warnings\n");
            for w in &self.warnings {
                out.push_str(&format!("- {w}\n"));
            }
        }
        scrub_diagnostic_text(&out, &[])
    }
}

/// Outcome of staging + inspecting a user-dropped file so downstream consumers reuse the exact staged bytes.
#[derive(Debug)]
pub struct StagedInspection {
    pub stage: VerifiedFlashStage,
    pub report: InspectionReport,
}

pub fn redacted_file_label(path: &Path) -> String {
    match path.extension().and_then(|e| e.to_str()) {
        Some(ext) if !ext.is_empty() && ext.chars().all(|c| c.is_ascii_alphanumeric()) => {
            format!("<FILE>.{}", ext.to_ascii_lowercase())
        }
        _ => "<FILE>".to_string(),
    }
}

fn looks_like_zip_magic(file: &mut File) -> bool {
    use std::io::{Read, Seek, SeekFrom};
    let mut magic = [0u8; 4];
    let _ = file.seek(SeekFrom::Start(0));
    let ok = file.read_exact(&mut magic).is_ok()
        && matches!(&magic, b"PK\x03\x04" | b"PK\x05\x06" | b"PK\x07\x08");
    let _ = file.seek(SeekFrom::Start(0));
    ok
}

fn check_verified_origin(request: &InspectRequest) -> (Option<(TrustLevel, String)>, Vec<String>) {
    let mut origin_warnings = Vec::new();
    let staged_sha = request.staged_sha256.trim().to_ascii_lowercase();

    if let Some(reg) = &request.registry_match {
        if reg.signature_verified
            && reg.sha256.eq_ignore_ascii_case(&staged_sha)
            && reg
                .codename
                .eq_ignore_ascii_case(request.profile.codename.trim())
        {
            return (
                Some((
                    TrustLevel::L3Verified,
                    format!(
                        "Verified signed registry entry: {} {} (key {}).",
                        reg.project, reg.version, reg.key_id
                    ),
                )),
                origin_warnings,
            );
        }
        origin_warnings.push(
            "Registry digest/signature check did not match staged SHA-256 (edited or different bytes); cannot grant L3."
                .to_string(),
        );
    }

    if let Some(src) = &request.official_source_match {
        let hosts = [KNOWN_SOURCE_HOSTS, DEFAULT_ALLOWED_DOWNLOAD_HOSTS].concat();
        let known_origin = validate_https_allowlisted_url_with_suffixes(
            src.source_url.trim(),
            &hosts,
            KNOWN_SOURCE_SUFFIXES,
        )
        .is_ok();
        let hash_ok = src.expected_sha256.eq_ignore_ascii_case(&staged_sha);
        if known_origin && hash_ok {
            return (
                Some((
                    TrustLevel::L2SourceMatched,
                    format!(
                        "Official HTTPS source hash matched: {} {} ({}).",
                        src.project, src.version, src.source_url
                    ),
                )),
                origin_warnings,
            );
        }
        if !known_origin {
            origin_warnings.push(
                "Source URL is not a known official origin over HTTPS; cannot grant L2."
                    .to_string(),
            );
        }
        if !hash_ok {
            origin_warnings.push(
                "Official HTTPS source hash did not match actual staged SHA-256 (edited or corrupted file); cannot grant L2."
                    .to_string(),
            );
        }
    }

    (None, origin_warnings)
}

#[derive(Debug)]
struct ParsedClassification {
    kind: ArtifactKind,
    fits_device: bool,
    rollback_ok: bool,
    requires_external_hash_only: bool,
    device_row: InspectRow,
    firmware_row: InspectRow,
    rollback_row: InspectRow,
    not_checked_items: Vec<String>,
    warnings: Vec<String>,
}

fn evaluate_zip_contents(
    profile: &DeviceProfile,
    paired_rom: Option<&PairedRomContext>,
    zip_info: &ArchiveInspection,
) -> ParsedClassification {
    let mut warnings = Vec::new();
    if zip_info.has_flash_all_script {
        warnings.push(
            "Detected vendor flash_all script inside archive; RomPilot never executes bundled flash scripts (some relock the bootloader)."
                .to_string(),
        );
    }

    if let Some(meta_text) = zip_info.metadata_files.get("meta-inf/com/android/metadata") {
        let payload_props = zip_info
            .metadata_files
            .get("payload_properties.txt")
            .map(String::as_str);
        let mut ota = evaluate_ota_metadata(
            profile,
            meta_text,
            payload_props,
            zip_info.has_payload_bin,
            zip_info.has_whole_file_cert,
        );
        warnings.append(&mut ota.warnings);

        // Guard against split-brain polyglot ZIPs containing conflicting android-info.txt or updater-script.
        let mut cross_failures = Vec::new();
        if let Some(android_info) = zip_info.metadata_files.get("android-info.txt") {
            let fb = fastboot::evaluate_android_info(profile, android_info);
            if !fb.matches_all_requirements {
                cross_failures.push(format!(
                    "Embedded android-info.txt mismatch: {}",
                    fb.device_details
                ));
            }
        }
        if let Some(script) = zip_info
            .metadata_files
            .get("meta-inf/com/google/android/updater-script")
        {
            if !script.trim().is_empty() {
                let leg = legacy::evaluate_updater_script(profile, script);
                warnings.extend(leg.warnings);
                if !leg.verified {
                    cross_failures
                        .push(format!("Embedded updater-script mismatch: {}", leg.details));
                }
            }
        }

        let fits = ota.matches_device && cross_failures.is_empty();
        let device_details = if cross_failures.is_empty() {
            ota.device_details
        } else {
            format!("{} ({})", ota.device_details, cross_failures.join("; "))
        };
        let mut not_checked = vec![
            "Cannot confirm runtime malware absence from file structure alone.".to_string(),
            "Individual payload.bin partitions inside OTA were not extracted to disk.".to_string(),
        ];
        not_checked.extend(ota.extra_not_checked);

        return ParsedClassification {
            kind: ArtifactKind::OtaZip,
            fits_device: fits,
            rollback_ok: ota.rollback_ok,
            requires_external_hash_only: false,
            device_row: InspectRow {
                label: "Device".to_string(),
                status: if fits { "Fit" } else { "Refused" }.to_string(),
                detail: device_details,
            },
            firmware_row: InspectRow {
                label: "Firmware".to_string(),
                status: "Inspected".to_string(),
                detail: ota.firmware_details,
            },
            rollback_row: InspectRow {
                label: "Rollback".to_string(),
                status: if ota.rollback_ok { "OK" } else { "Blocked" }.to_string(),
                detail: ota.rollback_details,
            },
            not_checked_items: not_checked,
            warnings,
        };
    }

    if let Some(android_info) = zip_info.metadata_files.get("android-info.txt") {
        let fb = fastboot::evaluate_android_info(profile, android_info);
        let mut not_checked = vec![
            "Cannot confirm runtime malware absence from android-info.txt alone.".to_string(),
            "Full anti-rollback index is enforced at live fastboot preflight.".to_string(),
        ];
        not_checked.extend(fb.extra_not_checked);
        return ParsedClassification {
            kind: ArtifactKind::FastbootZip,
            fits_device: fb.matches_all_requirements,
            rollback_ok: true,
            requires_external_hash_only: false,
            device_row: InspectRow {
                label: "Device".to_string(),
                status: if fb.matches_all_requirements {
                    "Fit"
                } else {
                    "Refused"
                }
                .to_string(),
                detail: fb.device_details,
            },
            firmware_row: InspectRow {
                label: "Firmware".to_string(),
                status: if fb.matches_all_requirements {
                    "Matched"
                } else {
                    "Check Failed"
                }
                .to_string(),
                detail: fb.firmware_details,
            },
            rollback_row: InspectRow {
                label: "Rollback".to_string(),
                status: "Not Checked".to_string(),
                detail: "Fastboot ZIP android-info.txt carries bootloader/baseband pins rather than OTA SPL rollback.".to_string(),
            },
            not_checked_items: not_checked,
            warnings,
        };
    }

    if let Some(script) = zip_info
        .metadata_files
        .get("meta-inf/com/google/android/updater-script")
    {
        let leg = legacy::evaluate_updater_script(profile, script);
        warnings.extend(leg.warnings);
        if zip_info.has_whole_file_cert {
            warnings.push(
                "Archive carries embedded CERT/otacert signature data; not verified against a pinned key."
                    .to_string(),
            );
        }
        return ParsedClassification {
            kind: ArtifactKind::LegacyZip,
            fits_device: leg.verified,
            rollback_ok: true,
            requires_external_hash_only: false,
            device_row: InspectRow {
                label: "Device".to_string(),
                status: if leg.verified { "Fit" } else { "Refused" }.to_string(),
                detail: leg.details,
            },
            firmware_row: InspectRow {
                label: "Firmware".to_string(),
                status: "Parsed (Read-Only)".to_string(),
                detail: format!(
                    "Static Edify parser evaluated {} device assertion(s) without script execution.",
                    leg.matched_device_asserts
                ),
            },
            rollback_row: InspectRow {
                label: "Rollback".to_string(),
                status: "Not Checked".to_string(),
                detail: "Legacy Edify updater-script archives typically do not encode anti-rollback version floors.".to_string(),
            },
            not_checked_items: vec![
                "Cannot prove runtime malware absence or safe binary partition contents.".to_string(),
                "Non-assert installer commands in updater-script were never executed.".to_string(),
            ],
            warnings,
        };
    }

    let addon_prop = [
        "g.prop",
        "etc/g.prop",
        "system/etc/g.prop",
        "prop.default",
        "default.prop",
        "etc/prop.default",
    ]
    .into_iter()
    .find_map(|k| zip_info.metadata_files.get(k));

    if let Some(prop_text) = addon_prop {
        let addon = addon::evaluate_addon_props(profile, prop_text, paired_rom);
        warnings.extend(addon.warnings);
        return ParsedClassification {
            kind: ArtifactKind::AddonZip,
            fits_device: addon.coherent,
            rollback_ok: true,
            requires_external_hash_only: false,
            device_row: InspectRow {
                label: "Device".to_string(),
                status: if addon.coherent { "Fit" } else { "Refused" }.to_string(),
                detail: addon.device_details,
            },
            firmware_row: InspectRow {
                label: "Firmware".to_string(),
                status: if addon.coherent {
                    "Coherent"
                } else {
                    "Refused"
                }
                .to_string(),
                detail: addon.firmware_details,
            },
            rollback_row: InspectRow {
                label: "Rollback".to_string(),
                status: "Not Checked".to_string(),
                detail: "Add-on packages do not carry bootloader anti-rollback floors.".to_string(),
            },
            not_checked_items: vec![
                "Add-on scripts/binaries inside ZIP were not executed or checked for malware."
                    .to_string(),
            ],
            warnings,
        };
    }

    ParsedClassification {
        kind: ArtifactKind::Unknown,
        fits_device: false,
        rollback_ok: false,
        requires_external_hash_only: false,
        device_row: InspectRow {
            label: "Device".to_string(),
            status: "Refused".to_string(),
            detail: format!(
                "ZIP archive ({} entries) lacks recognizable OTA metadata, android-info.txt, updater-script, or add-on props.",
                zip_info.entry_count
            ),
        },
        firmware_row: InspectRow {
            label: "Firmware".to_string(),
            status: "Unknown".to_string(),
            detail: "No known Android ROM manifest present.".to_string(),
        },
        rollback_row: InspectRow {
            label: "Rollback".to_string(),
            status: "Not Checked".to_string(),
            detail: "Refused because artifact format is unrecognized.".to_string(),
        },
        not_checked_items: vec![
            "Refused fail-closed: unknown archive structure cannot fit any device safely.".to_string(),
        ],
        warnings,
    }
}

/// Inspects an already privately staged read-only file cleanly (reusing the exact staged SHA-256).
pub fn inspect_staged_file(
    staged_path: &Path,
    redacted_file_label: &str,
    request: &InspectRequest,
) -> Result<InspectionReport, InspectError> {
    let mut file = File::open(staged_path)?;
    let (origin_hit, origin_warnings) = check_verified_origin(request);

    let ext_is_img = request
        .file_extension_hint
        .as_deref()
        .is_some_and(|e| e.eq_ignore_ascii_case("img"));

    let mut classification = if looks_like_zip_magic(&mut file) {
        match inspect_zip_file(&file, &request.limits) {
            Ok(zip_info) => {
                evaluate_zip_contents(&request.profile, request.paired_rom.as_ref(), &zip_info)
            }
            Err(
                ref err @ (ArchiveGuardError::CorruptArchive(_)
                | ArchiveGuardError::UnsafeEntry(_)
                | ArchiveGuardError::ResourceLimit(_)
                | ArchiveGuardError::InvalidMetadataEncoding(_)),
            ) => ParsedClassification {
                kind: ArtifactKind::Unknown,
                fits_device: false,
                rollback_ok: false,
                requires_external_hash_only: false,
                device_row: InspectRow {
                    label: "Device".to_string(),
                    status: "Refused".to_string(),
                    detail: format!("Archive safety gate refused file (L0): {err}"),
                },
                firmware_row: InspectRow {
                    label: "Firmware".to_string(),
                    status: "Refused".to_string(),
                    detail: "Corrupt, truncated, traversal, symlink, or zip-bomb container."
                        .to_string(),
                },
                rollback_row: InspectRow {
                    label: "Rollback".to_string(),
                    status: "Blocked".to_string(),
                    detail: "Inspection halted at archive safety gate.".to_string(),
                },
                not_checked_items: vec![
                    "Unchecked internal files after container safety refusal.".to_string()
                ],
                warnings: Vec::new(),
            },
        }
    } else {
        let img_info = inspect_bare_image_header(&mut file, request.staged_bytes);
        let looks_like_bare_img = ext_is_img
            || img_info.detected_format.starts_with("Android boot")
            || img_info.detected_format.starts_with("AVB vbmeta")
            || img_info.detected_format.starts_with("Android sparse");
        if looks_like_bare_img {
            let has_hash = origin_hit.is_some();
            ParsedClassification {
                kind: ArtifactKind::BareImage,
                fits_device: has_hash,
                rollback_ok: true,
                requires_external_hash_only: true,
                device_row: InspectRow {
                    label: "Device".to_string(),
                    status: if has_hash { "Hash-Bound" } else { "Refused" }.to_string(),
                    detail: if has_hash {
                        format!(
                            "Bare .img carries no internal device identity, but SHA-256 matches external verified source for '{}'.",
                            request.profile.codename
                        )
                    } else {
                        "Bare .img has no standalone device identity and lacks an L2 official HTTPS hash or L3 signed registry match (L0 Refused)."
                            .to_string()
                    },
                },
                firmware_row: InspectRow {
                    label: "Firmware".to_string(),
                    status: if img_info.has_avb_footer {
                        "AVB Header/Footer"
                    } else {
                        "Header Only"
                    }
                    .to_string(),
                    detail: format!(
                        "{}; AVB0={}",
                        img_info.detected_format, img_info.has_avb_footer
                    ),
                },
                rollback_row: InspectRow {
                    label: "Rollback".to_string(),
                    status: "Not Checked".to_string(),
                    detail: "AVB rollback index inside bare image requires live bootloader/vbmeta verification.".to_string(),
                },
                not_checked_items: vec![
                    "Bare image partition target (boot vs init_boot vs vendor_boot) relies on L2/L3 recipe metadata.".to_string(),
                ],
                warnings: Vec::new(),
            }
        } else {
            ParsedClassification {
                kind: ArtifactKind::Unknown,
                fits_device: false,
                rollback_ok: false,
                requires_external_hash_only: false,
                device_row: InspectRow {
                    label: "Device".to_string(),
                    status: "Refused".to_string(),
                    detail: format!(
                        "File is neither a valid ZIP archive nor a recognized Android image ({}).",
                        img_info.detected_format
                    ),
                },
                firmware_row: InspectRow {
                    label: "Firmware".to_string(),
                    status: "Refused".to_string(),
                    detail: "Unrecognized binary or truncated/corrupted container.".to_string(),
                },
                rollback_row: InspectRow {
                    label: "Rollback".to_string(),
                    status: "Blocked".to_string(),
                    detail: "Refused on unrecognized format.".to_string(),
                },
                not_checked_items: vec!["Unparsed arbitrary binary payload.".to_string()],
                warnings: Vec::new(),
            }
        }
    };

    classification.warnings.extend(origin_warnings);

    // Combine structural fit + rollback + external cryptographic origin (never escalating internal fits past L1!).
    let (trust_level, origin_row) = if !classification.fits_device || !classification.rollback_ok {
        (
            TrustLevel::L0Refused,
            InspectRow {
                label: "Origin".to_string(),
                status: "Refused".to_string(),
                detail: if let Some((_, ref msg)) = origin_hit {
                    format!("Structural or rollback refusal overrides hash match ({msg}).")
                } else {
                    "No verified signature or device fit; artifact refused unconditionally."
                        .to_string()
                },
            },
        )
    } else if let Some((lvl, msg)) = origin_hit {
        (
            lvl,
            InspectRow {
                label: "Origin".to_string(),
                status: lvl.label().to_string(),
                detail: msg,
            },
        )
    } else if classification.requires_external_hash_only {
        (
            TrustLevel::L0Refused,
            InspectRow {
                label: "Origin".to_string(),
                status: "Refused".to_string(),
                detail: "Bare .img requires an L2 or L3 hash match.".to_string(),
            },
        )
    } else {
        classification.not_checked_items.push(
            "No signed registry entry or official HTTPS hash verified these bytes; origin is completely unknown."
                .to_string(),
        );
        (
            TrustLevel::L1FitsUnknownOrigin,
            InspectRow {
                label: "Origin".to_string(),
                status: "Unknown Origin (L1)".to_string(),
                detail: "Metadata matches your scanned phone, but neither signed registry nor official HTTPS hash vouches for this file."
                    .to_string(),
            },
        )
    };

    let headline = match trust_level {
        TrustLevel::L3Verified => format!(
            "L3 Verified: {} matches {} ({}) via signed registry.",
            classification.kind.label(),
            request.profile.model,
            request.profile.codename
        ),
        TrustLevel::L2SourceMatched => format!(
            "L2 Source-matched: {} fits {} ({}) and matches an official HTTPS hash.",
            classification.kind.label(),
            request.profile.model,
            request.profile.codename
        ),
        TrustLevel::L1FitsUnknownOrigin => format!(
            "L1 Fits, unknown origin: {} claims to fit {} ({}) — Expert lane only.",
            classification.kind.label(),
            request.profile.model,
            request.profile.codename
        ),
        TrustLevel::L0Refused => format!(
            "L0 Refused: {} cannot be used on {} ({}).",
            classification.kind.label(),
            request.profile.model,
            request.profile.codename
        ),
    };

    Ok(InspectionReport {
        trust_level,
        trust_label: trust_level.label().to_string(),
        headline,
        may_flash_guided: trust_level.may_flash_guided(),
        may_flash_expert_only: trust_level.may_flash_expert_only(),
        artifact_kind: classification.kind,
        staged_sha256: request.staged_sha256.clone(),
        staged_bytes: request.staged_bytes,
        redacted_file_label: redacted_file_label.to_string(),
        device_row: classification.device_row,
        firmware_row: classification.firmware_row,
        rollback_row: classification.rollback_row,
        origin_row,
        not_checked_row: InspectRow {
            label: "Not Checked".to_string(),
            status: "Honest Limits".to_string(),
            detail: classification.not_checked_items.join(" "),
        },
        malware_notice: MALWARE_DISCLAIMER.to_string(),
        expert_warning: (trust_level == TrustLevel::L1FitsUnknownOrigin)
            .then(|| L1_EXPERT_WARNING.to_string()),
        warnings: classification.warnings,
    })
}

/// Stages `source_path` safely into a private `0700` read-only file, hashes it in one pass,
/// and inspects ONLY the staged copy (closing check-then-swap TOCTOU gaps).
pub fn stage_and_inspect_path(
    source_path: &Path,
    profile: DeviceProfile,
    paired_rom: Option<PairedRomContext>,
    registry_match: Option<VerifiedRegistryMatch>,
    official_source_match: Option<OfficialSourceHashMatch>,
    max_bytes: u64,
) -> Result<StagedInspection, InspectError> {
    let stage = stage_file_for_inspection(source_path, max_bytes, "drop-check")?;
    let ext = source_path
        .extension()
        .and_then(|s| s.to_str())
        .map(str::to_string);
    let redacted_label = redacted_file_label(source_path);
    let req = InspectRequest {
        staged_sha256: stage.sha256().to_string(),
        staged_bytes: stage.bytes(),
        file_extension_hint: ext,
        profile,
        paired_rom,
        registry_match,
        official_source_match,
        limits: InspectLimits::default(),
    };
    let report = inspect_staged_file(stage.path(), &redacted_label, &req)?;
    Ok(StagedInspection { stage, report })
}
