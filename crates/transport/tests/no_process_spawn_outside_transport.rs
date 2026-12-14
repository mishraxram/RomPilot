use std::fs;
use std::path::{Path, PathBuf};

const FORBIDDEN_PATTERNS: &[&str] = &[
    "std::process::Command",
    "tokio::process::Command",
    "async_process::Command",
    "process::Command",
    "Command::new",
];

fn workspace_root() -> Result<PathBuf, String> {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    manifest_dir
        .parent()
        .and_then(Path::parent)
        .map(Path::to_path_buf)
        .ok_or_else(|| {
            format!(
                "failed to resolve workspace root from {}",
                manifest_dir.display()
            )
        })
}

fn collect_rs_files(
    dir: &Path,
    excluded_dir: Option<&Path>,
    out: &mut Vec<PathBuf>,
) -> Result<(), String> {
    if let Some(excluded) = excluded_dir {
        if dir == excluded {
            return Ok(());
        }
    }
    if dir.file_name().and_then(|n| n.to_str()) == Some("target") {
        return Ok(());
    }

    let entries =
        fs::read_dir(dir).map_err(|err| format!("failed to read {}: {err}", dir.display()))?;
    let mut paths: Vec<PathBuf> = entries
        .map(|entry| {
            entry
                .map(|e| e.path())
                .map_err(|err| format!("failed to inspect entry in {}: {err}", dir.display()))
        })
        .collect::<Result<Vec<_>, _>>()?;
    paths.sort();

    for path in paths {
        if path.is_dir() {
            collect_rs_files(&path, excluded_dir, out)?;
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.push(path);
        }
    }
    Ok(())
}

fn strip_comments(source: &str) -> String {
    let bytes = source.as_bytes();
    let mut out = String::with_capacity(source.len());
    let mut i = 0;
    let mut block_depth: usize = 0;
    let mut in_string = false;

    while i < bytes.len() {
        if block_depth > 0 {
            if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                block_depth += 1;
                i += 2;
            } else if i + 1 < bytes.len() && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                block_depth -= 1;
                out.push(' ');
                i += 2;
            } else {
                if bytes[i] == b'\n' {
                    out.push('\n');
                }
                i += 1;
            }
            continue;
        }

        if in_string {
            let ch = source[i..].chars().next().unwrap_or('\0');
            out.push(ch);
            if ch == '\\' {
                i += ch.len_utf8();
                if i < bytes.len() {
                    let next = source[i..].chars().next().unwrap_or('\0');
                    out.push(next);
                    i += next.len_utf8();
                }
                continue;
            }
            if ch == '"' {
                in_string = false;
            }
            i += ch.len_utf8();
            continue;
        }

        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }

        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            block_depth = 1;
            i += 2;
            continue;
        }

        if bytes[i] == b'r' || (bytes[i] == b'b' && i + 1 < bytes.len() && bytes[i + 1] == b'r') {
            let prefix_start = i;
            let mut j = if bytes[i] == b'b' { i + 2 } else { i + 1 };
            let mut hashes = 0usize;
            while j < bytes.len() && bytes[j] == b'#' {
                hashes += 1;
                j += 1;
            }
            if j < bytes.len() && bytes[j] == b'"' {
                j += 1;
                while j < bytes.len() {
                    if bytes[j] == b'"' {
                        let mut matched = 0usize;
                        while matched < hashes
                            && j + 1 + matched < bytes.len()
                            && bytes[j + 1 + matched] == b'#'
                        {
                            matched += 1;
                        }
                        if matched == hashes {
                            j += 1 + hashes;
                            break;
                        }
                    }
                    j += 1;
                }
                out.push_str(&source[prefix_start..j]);
                i = j;
                continue;
            }
        }

        if bytes[i] == b'\'' {
            // Skip simple char literals like '"' or '/' so they do not toggle string state.
            if i + 2 < bytes.len() && bytes[i + 1] != b'\\' && bytes[i + 2] == b'\'' {
                out.push_str(&source[i..i + 3]);
                i += 3;
                continue;
            }
            if i + 3 < bytes.len() && bytes[i + 1] == b'\\' && bytes[i + 3] == b'\'' {
                out.push_str(&source[i..i + 4]);
                i += 4;
                continue;
            }
        }

        let ch = source[i..].chars().next().unwrap_or('\0');
        if ch == '"' {
            in_string = true;
        }
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

fn normalize_colons(source: &str) -> String {
    let mut normalized = String::with_capacity(source.len());
    for line in source.lines() {
        let collapsed: String = line.split_whitespace().collect::<Vec<_>>().join(" ");
        let tight = collapsed.replace(" ::", "::").replace(":: ", "::");
        normalized.push_str(&tight);
        normalized.push('\n');
    }
    normalized
}

fn contains_word_bounded(haystack: &str, needle: &str) -> bool {
    let mut offset = 0;
    while let Some(pos) = haystack[offset..].find(needle) {
        let abs = offset + pos;
        let before_ok = abs == 0
            || !haystack[..abs]
                .chars()
                .next_back()
                .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
        let after = abs + needle.len();
        let after_ok = after == haystack.len()
            || !haystack[after..]
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
        if before_ok && after_ok {
            return true;
        }
        offset = abs + needle.len();
    }
    false
}

fn contains_grouped_process_command_import(haystack: &str) -> bool {
    let mut offset = 0;
    while let Some(pos) = haystack[offset..].find("process::{") {
        let start = offset + pos + "process::{".len();
        if let Some(end_rel) = haystack[start..].find('}') {
            let inner = &haystack[start..start + end_rel];
            if contains_word_bounded(inner, "Command") {
                return true;
            }
            offset = start + end_rel + 1;
        } else {
            break;
        }
    }
    false
}

fn scan_rust_source(label: &str, source: &str) -> Result<(), String> {
    let without_comments = strip_comments(source);
    let normalized = normalize_colons(&without_comments);

    for pattern in FORBIDDEN_PATTERNS {
        if contains_word_bounded(&normalized, pattern) {
            return Err(format!(
                "forbidden process-spawning API '{pattern}' found in {label}"
            ));
        }
    }

    if contains_grouped_process_command_import(&normalized) {
        return Err(format!(
            "forbidden grouped process::{{Command}} import found in {label}"
        ));
    }

    Ok(())
}

#[test]
fn workspace_has_no_process_spawns_outside_transport() {
    let root = workspace_root().expect("workspace root should resolve");
    let crates_dir = root.join("crates");
    let transport_dir = crates_dir.join("transport");
    let tauri_dir = root.join("apps/desktop/src-tauri");

    assert!(
        crates_dir.is_dir(),
        "expected crates/ directory at {}",
        crates_dir.display()
    );
    assert!(
        tauri_dir.is_dir(),
        "expected apps/desktop/src-tauri/ directory at {}",
        tauri_dir.display()
    );

    let mut rs_files = Vec::new();
    collect_rs_files(&crates_dir, Some(&transport_dir), &mut rs_files)
        .expect("should enumerate crates/");
    collect_rs_files(&tauri_dir, None, &mut rs_files)
        .expect("should enumerate apps/desktop/src-tauri/");

    assert!(
        !rs_files.is_empty(),
        "expected Rust source files outside crates/transport"
    );

    let mut violations = Vec::new();
    for path in rs_files {
        let content = fs::read_to_string(&path)
            .unwrap_or_else(|err| panic!("failed to read {}: {err}", path.display()));
        if let Err(err) = scan_rust_source(&path.display().to_string(), &content) {
            violations.push(err);
        }
    }

    assert!(
        violations.is_empty(),
        "process spawning is allowed only inside crates/transport:\n{}",
        violations.join("\n")
    );
}

#[test]
fn scanner_rejects_synthetic_process_spawn() {
    let cases = [
        r#"fn bad() { let _ = std::process::Command::new("adb"); }"#,
        r#"use tokio::process::Command; fn bad() {}"#,
        r#"use async_process::Command; fn bad() {}"#,
        r#"fn bad() { let _ = process::Command::new("fastboot"); }"#,
        r#"fn bad() { let _ = Command::new("sh"); }"#,
        r#"use std::process::{Command, Stdio};"#,
    ];

    for sample in cases {
        let result = scan_rust_source("synthetic.rs", sample);
        assert!(
            result.is_err(),
            "scanner should reject synthetic snippet: {sample}"
        );
    }
}

#[test]
fn scanner_allows_clean_code_and_comments() {
    let clean = r#"
        // Never call std::process::Command::new("adb") here.
        /* Also forbidden: tokio::process::Command */
        use transport::{CommandSpec, Transport};

        pub struct DeviceCommand;
        impl DeviceCommand {
            pub fn new() -> Self {
                Self
            }
        }
    "#;

    assert!(scan_rust_source("clean.rs", clean).is_ok());
}
