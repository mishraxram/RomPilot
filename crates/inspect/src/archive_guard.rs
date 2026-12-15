//! Bounded, non-extracting ZIP archive reader with traversal, symlink, and zip-bomb guards.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::Read;
use thiserror::Error;
use vault::{validate_archive_member_path, ArchiveEntryKind};
use zip::ZipArchive;

/// Configurable resource and ratio budgets protecting ZIP inspection against bombs and OOMs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InspectLimits {
    pub max_entries: usize,
    pub max_declared_total_bytes: u64,
    pub max_compression_ratio: u64,
    pub max_metadata_entry_bytes: u64,
    pub max_total_metadata_bytes: u64,
}

impl Default for InspectLimits {
    fn default() -> Self {
        Self {
            max_entries: 16_384,
            max_declared_total_bytes: 16 * 1024 * 1024 * 1024, // 16 GiB cap
            max_compression_ratio: 200,
            max_metadata_entry_bytes: 512 * 1024, // 512 KiB per metadata file
            max_total_metadata_bytes: 2 * 1024 * 1024, // 2 MiB total metadata text
        }
    }
}

#[derive(Debug, Error)]
pub enum ArchiveGuardError {
    #[error("archive is corrupt, truncated, or unreadable as ZIP: {0}")]
    CorruptArchive(String),
    #[error("unsafe archive entry rejected: {0}")]
    UnsafeEntry(String),
    #[error("zip bomb or resource limit exceeded: {0}")]
    ResourceLimit(String),
    #[error("metadata file '{0}' is not valid UTF-8 text")]
    InvalidMetadataEncoding(String),
}

#[derive(Debug, Clone, Default)]
pub struct ArchiveInspection {
    pub entry_count: usize,
    pub total_declared_uncompressed: u64,
    pub has_payload_bin: bool,
    pub has_metadata_pb: bool,
    pub has_flash_all_script: bool,
    pub has_whole_file_cert: bool,
    pub metadata_files: BTreeMap<String, String>,
}

const KNOWN_TEXT_METADATA_PATHS: &[&str] = &[
    "meta-inf/com/android/metadata",
    "payload_properties.txt",
    "android-info.txt",
    "meta-inf/com/google/android/updater-script",
    "g.prop",
    "etc/g.prop",
    "system/etc/g.prop",
    "prop.default",
    "default.prop",
    "etc/prop.default",
];

fn unix_mode_is_symlink(mode: Option<u32>) -> bool {
    mode.is_some_and(|m| (m & 0o17_0000) == 0o12_0000)
}

fn is_flash_all_name(normalized_lower: &str) -> bool {
    let base = normalized_lower
        .rsplit('/')
        .next()
        .unwrap_or(normalized_lower);
    base.starts_with("flash-all") || base.starts_with("flash_all")
}

/// Validates every ZIP directory entry for traversal/links/bombs and reads bounded metadata text.
pub fn inspect_zip_file(
    file: &File,
    limits: &InspectLimits,
) -> Result<ArchiveInspection, ArchiveGuardError> {
    let mut archive =
        ZipArchive::new(file).map_err(|err| ArchiveGuardError::CorruptArchive(err.to_string()))?;

    let entry_count = archive.len();
    if entry_count > limits.max_entries {
        return Err(ArchiveGuardError::ResourceLimit(format!(
            "entry count {entry_count} exceeds max {}",
            limits.max_entries
        )));
    }

    let mut result = ArchiveInspection {
        entry_count,
        ..ArchiveInspection::default()
    };
    let mut seen_paths = BTreeSet::new();
    let mut read_metadata_total: u64 = 0;

    for idx in 0..entry_count {
        let mut entry = archive
            .by_index(idx)
            .map_err(|err| ArchiveGuardError::CorruptArchive(err.to_string()))?;

        let raw_name = entry.name().to_string();
        let is_dir = entry.is_dir();
        if entry.is_symlink() || unix_mode_is_symlink(entry.unix_mode()) {
            return Err(ArchiveGuardError::UnsafeEntry(format!(
                "symlink entry '{raw_name}' rejected"
            )));
        }

        let validate_input = if is_dir {
            raw_name.strip_suffix('/').unwrap_or(&raw_name)
        } else {
            &raw_name
        };
        let kind = if is_dir {
            ArchiveEntryKind::Directory
        } else {
            ArchiveEntryKind::RegularFile
        };
        let clean_rel = validate_archive_member_path(validate_input, kind)
            .map_err(|err| ArchiveGuardError::UnsafeEntry(err.to_string()))?;

        let norm = clean_rel.to_string_lossy().replace('\\', "/");
        let norm_lower = norm.to_ascii_lowercase();
        if !seen_paths.insert(norm_lower.clone()) {
            return Err(ArchiveGuardError::UnsafeEntry(format!(
                "duplicate archive path '{raw_name}'"
            )));
        }

        let declared_size = entry.size();
        let compressed_size = entry.compressed_size();
        result.total_declared_uncompressed = result
            .total_declared_uncompressed
            .checked_add(declared_size)
            .ok_or_else(|| {
                ArchiveGuardError::ResourceLimit("declared uncompressed size overflow".to_string())
            })?;

        if result.total_declared_uncompressed > limits.max_declared_total_bytes {
            return Err(ArchiveGuardError::ResourceLimit(format!(
                "declared uncompressed size {} exceeds budget {}",
                result.total_declared_uncompressed, limits.max_declared_total_bytes
            )));
        }

        if !is_dir && declared_size > 64 * 1024 {
            if compressed_size == 0 {
                return Err(ArchiveGuardError::ResourceLimit(format!(
                    "suspicious compressed=0 uncompressed={declared_size} entry '{norm}'"
                )));
            }
            if declared_size / compressed_size > limits.max_compression_ratio {
                return Err(ArchiveGuardError::ResourceLimit(format!(
                    "excessive compression ratio for '{norm}'"
                )));
            }
        }

        if norm_lower == "payload.bin" {
            result.has_payload_bin = true;
        }
        if norm_lower == "meta-inf/com/android/metadata.pb" {
            result.has_metadata_pb = true;
        }
        if !is_dir && is_flash_all_name(&norm_lower) {
            result.has_flash_all_script = true;
        }
        if norm_lower == "meta-inf/cert.rsa"
            || norm_lower == "meta-inf/cert.dsa"
            || norm_lower == "meta-inf/cert.ec"
            || norm_lower == "meta-inf/com/android/otacert"
        {
            result.has_whole_file_cert = true;
        }

        if !is_dir && KNOWN_TEXT_METADATA_PATHS.contains(&norm_lower.as_str()) {
            let cap = limits.max_metadata_entry_bytes;
            let mut limited = (&mut entry).take(cap.saturating_add(1));
            let mut buf = Vec::new();
            limited
                .read_to_end(&mut buf)
                .map_err(|err| ArchiveGuardError::CorruptArchive(err.to_string()))?;

            let actual_len = buf.len() as u64;
            if actual_len > cap {
                return Err(ArchiveGuardError::ResourceLimit(format!(
                    "metadata file '{norm}' exceeds {cap} byte cap (possible zip bomb)"
                )));
            }
            read_metadata_total = read_metadata_total.saturating_add(actual_len);
            if read_metadata_total > limits.max_total_metadata_bytes {
                return Err(ArchiveGuardError::ResourceLimit(format!(
                    "total extracted metadata exceeds {} bytes",
                    limits.max_total_metadata_bytes
                )));
            }
            if actual_len > 4096 {
                let ratio = actual_len / compressed_size.max(1);
                if ratio > limits.max_compression_ratio {
                    return Err(ArchiveGuardError::ResourceLimit(format!(
                        "inflated metadata ratio {ratio}x exceeds {}x for '{norm}'",
                        limits.max_compression_ratio
                    )));
                }
            }

            let text = String::from_utf8(buf)
                .map_err(|_| ArchiveGuardError::InvalidMetadataEncoding(norm.clone()))?;
            result.metadata_files.insert(norm_lower, text);
        }
    }

    Ok(result)
}
