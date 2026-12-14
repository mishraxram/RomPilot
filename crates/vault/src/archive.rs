//! Safe archive member path validation and bounded extraction.
//!
//! Enforces `.github/instructions/code-review.instructions.md`:
//! archive extraction rejects `..`, absolute paths, and symlinks/hardlinks.

use crate::VaultError;
use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Component, Path, PathBuf};

/// Classification of an archive entry inspected prior to extraction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArchiveEntryKind {
    RegularFile,
    Directory,
    Symlink,
    Hardlink,
}

/// Single archive entry to validate and extract safely inside a destination root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchiveEntry<'a> {
    pub raw_path: &'a str,
    pub kind: ArchiveEntryKind,
    pub contents: &'a [u8],
}

/// Validates a relative archive entry path and rejects `..`, absolute paths, and links.
pub fn validate_archive_member_path(
    raw_path: &str,
    kind: ArchiveEntryKind,
) -> Result<PathBuf, VaultError> {
    if matches!(kind, ArchiveEntryKind::Symlink | ArchiveEntryKind::Hardlink) {
        return Err(VaultError::UnsafeArchiveEntry(format!(
            "symlinks and hardlinks are forbidden in archive extraction: '{raw_path}'"
        )));
    }

    if raw_path.is_empty()
        || raw_path.contains('\0')
        || raw_path.contains('\\')
        || raw_path.starts_with('/')
    {
        return Err(VaultError::UnsafeArchiveEntry(format!(
            "archive path is empty, absolute, or contains invalid separators: '{raw_path}'"
        )));
    }

    // Reject Windows drive prefixes even on POSIX hosts.
    if raw_path.as_bytes().get(1) == Some(&b':') {
        return Err(VaultError::UnsafeArchiveEntry(format!(
            "archive path contains drive prefix: '{raw_path}'"
        )));
    }

    let mut clean = PathBuf::new();
    for component in Path::new(raw_path).components() {
        match component {
            Component::Normal(seg) => {
                if seg.is_empty() {
                    return Err(VaultError::UnsafeArchiveEntry(format!(
                        "empty path segment in '{raw_path}'"
                    )));
                }
                clean.push(seg);
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(VaultError::UnsafeArchiveEntry(format!(
                    "archive path attempts traversal or root escape: '{raw_path}'"
                )));
            }
        }
    }

    if clean.as_os_str().is_empty() {
        return Err(VaultError::UnsafeArchiveEntry(format!(
            "archive path resolved to empty relative path: '{raw_path}'"
        )));
    }

    Ok(clean)
}

/// Safely extracts `entries` under `dest_root` after rejecting unsafe paths, links, and symlinks on disk.
pub fn extract_entries_safely(
    dest_root: &Path,
    entries: &[ArchiveEntry<'_>],
) -> Result<Vec<PathBuf>, VaultError> {
    fs::create_dir_all(dest_root)?;
    let canonical_root = fs::canonicalize(dest_root)?;
    let mut extracted = Vec::new();
    let mut seen = BTreeSet::new();

    for entry in entries {
        let rel = validate_archive_member_path(entry.raw_path, entry.kind)?;
        if !seen.insert(rel.clone()) {
            return Err(VaultError::UnsafeArchiveEntry(format!(
                "duplicate archive entry '{}'",
                entry.raw_path
            )));
        }

        let target = canonical_root.join(&rel);
        // Ensure no existing symlink exists anywhere along the destination path.
        ensure_no_symlink_components(&canonical_root, &rel)?;

        match entry.kind {
            ArchiveEntryKind::Directory => {
                fs::create_dir_all(&target)?;
            }
            ArchiveEntryKind::RegularFile => {
                if let Some(parent) = target.parent() {
                    fs::create_dir_all(parent)?;
                }
                ensure_no_symlink_components(&canonical_root, &rel)?;
                if let Ok(existing_meta) = fs::symlink_metadata(&target) {
                    if existing_meta.file_type().is_symlink()
                        || !existing_meta.file_type().is_file()
                    {
                        return Err(VaultError::UnsafeArchiveEntry(format!(
                            "destination leaf is a symlink or non-regular file '{}'",
                            target.display()
                        )));
                    }
                    fs::remove_file(&target)?;
                }
                let mut file = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&target)?;
                file.write_all(entry.contents)?;
                file.sync_all()?;
                extracted.push(target);
            }
            ArchiveEntryKind::Symlink | ArchiveEntryKind::Hardlink => {
                return Err(VaultError::UnsafeArchiveEntry(format!(
                    "forbidden link entry '{}'",
                    entry.raw_path
                )));
            }
        }
    }

    Ok(extracted)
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

#[cfg(test)]
mod tests {
    use super::{
        extract_entries_safely, validate_archive_member_path, ArchiveEntry, ArchiveEntryKind,
    };
    use crate::VaultError;

    #[test]
    fn archive_validator_rejects_traversal_absolute_paths_and_links() {
        for bad in [
            "../evil.img",
            "boot/../../etc/passwd",
            "/etc/shadow",
            "C:\\Windows\\System32\\cmd.exe",
            "dir\\file.img",
            "",
            "./",
        ] {
            assert!(matches!(
                validate_archive_member_path(bad, ArchiveEntryKind::RegularFile),
                Err(VaultError::UnsafeArchiveEntry(_))
            ));
        }

        assert!(matches!(
            validate_archive_member_path("payload.bin", ArchiveEntryKind::Symlink),
            Err(VaultError::UnsafeArchiveEntry(_))
        ));
        assert!(matches!(
            validate_archive_member_path("payload.bin", ArchiveEntryKind::Hardlink),
            Err(VaultError::UnsafeArchiveEntry(_))
        ));

        let ok = validate_archive_member_path("./images/boot.img", ArchiveEntryKind::RegularFile)
            .expect("safe relative path succeeds");
        assert_eq!(ok, std::path::PathBuf::from("images").join("boot.img"));
        assert_eq!(ok.to_string_lossy().replace('\\', "/"), "images/boot.img");
    }

    #[test]
    fn safe_extraction_writes_bounded_files_and_refuses_traversal() {
        let dir =
            std::env::temp_dir().join(format!("rompilot-vault-archive-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);

        let extracted = extract_entries_safely(
            &dir,
            &[ArchiveEntry {
                raw_path: "images/boot.img",
                kind: ArchiveEntryKind::RegularFile,
                contents: b"boot-bytes",
            }],
        )
        .expect("safe archive extracts");
        assert_eq!(extracted.len(), 1);
        assert!(extracted[0].starts_with(std::fs::canonicalize(&dir).expect("root")));

        let refused = extract_entries_safely(
            &dir,
            &[ArchiveEntry {
                raw_path: "../escape.img",
                kind: ArchiveEntryKind::RegularFile,
                contents: b"bad",
            }],
        );
        assert!(matches!(refused, Err(VaultError::UnsafeArchiveEntry(_))));

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let dangling = dir.join("images").join("dangling.img");
            let outside = dir.with_file_name("outside-target-must-not-exist.img");
            let _ = std::fs::remove_file(&outside);
            symlink(&outside, &dangling).expect("create dangling symlink");
            let symlink_refused = extract_entries_safely(
                &dir,
                &[ArchiveEntry {
                    raw_path: "images/dangling.img",
                    kind: ArchiveEntryKind::RegularFile,
                    contents: b"pwn",
                }],
            );
            assert!(matches!(
                symlink_refused,
                Err(VaultError::UnsafeArchiveEntry(_))
            ));
            assert!(
                !outside.exists(),
                "dangling symlink target outside root must never be created"
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}
