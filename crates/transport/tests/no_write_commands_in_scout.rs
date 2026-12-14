use std::fs;
use std::path::{Path, PathBuf};
use transport::{CommandSpec, ProcessTransport, Transport, TransportError, TransportProgram};

const FORBIDDEN_WRITE_VERBS: &[&str] = &[
    "sideload",
    "flashing",
    "oem",
    "push",
    "install",
    "uninstall",
    "reboot",
    "erase",
    "format",
    "root",
    "remount",
    "flash",
    "sync",
    "restore",
    "backup",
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

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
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
            collect_rs_files(&path, out)?;
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.push(path);
        }
    }
    Ok(())
}

fn strip_comments_and_cfg_tests(source: &str) -> String {
    let no_comments = strip_comments(source);
    strip_cfg_test_blocks(&no_comments)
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

fn strip_cfg_test_blocks(source: &str) -> String {
    let mut out = String::with_capacity(source.len());
    let mut rest = source;
    while let Some(pos) = rest.find("#[cfg(test)]") {
        out.push_str(&rest[..pos]);
        let after_attr = &rest[pos + "#[cfg(test)]".len()..];
        if let Some(open_brace) = after_attr.find('{') {
            let mut depth = 0usize;
            let mut end_idx = after_attr.len();
            let mut in_str = false;
            let mut escaped = false;
            for (idx, ch) in after_attr[open_brace..].char_indices() {
                if in_str {
                    if escaped {
                        escaped = false;
                    } else if ch == '\\' {
                        escaped = true;
                    } else if ch == '"' {
                        in_str = false;
                    }
                    continue;
                }
                match ch {
                    '"' => in_str = true,
                    '{' => depth += 1,
                    '}' => {
                        depth -= 1;
                        if depth == 0 {
                            end_idx = open_brace + idx + 1;
                            break;
                        }
                    }
                    _ => {}
                }
            }
            rest = &after_attr[end_idx..];
        } else {
            rest = after_attr;
        }
    }
    out.push_str(rest);
    out
}

fn scan_non_test_source(label: &str, source: &str) -> Result<(), String> {
    let cleaned = strip_comments_and_cfg_tests(source);
    let compact: String = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
    let tight_colon = compact.replace(" :", ":").replace(": ", ":");

    if tight_colon.contains("read_only:false") {
        return Err(format!("read_only: false command found in {label}"));
    }

    for verb in FORBIDDEN_WRITE_VERBS {
        let exact_quoted = format!("\"{verb}\"");
        if compact.contains(&exact_quoted) {
            return Err(format!(
                "forbidden write command token {exact_quoted} found in {label}"
            ));
        }

        for prefix in ["adb ", "fastboot "] {
            let compound = format!("\"{prefix}{verb}");
            if compact.contains(&compound) {
                return Err(format!(
                    "forbidden compound command {compound}\" found in {label}"
                ));
            }
        }
    }

    Ok(())
}

#[test]
fn scout_rejects_all_write_and_unallowlisted_commands_without_spawning() {
    let transport = ProcessTransport::scout_readonly();

    let mut cases = vec![
        CommandSpec {
            program: TransportProgram::Adb,
            args: vec!["devices".to_string(), "-l".to_string()],
            read_only: false,
        },
        CommandSpec {
            program: TransportProgram::Adb,
            args: vec!["shell".to_string(), "rm".to_string(), "-rf".to_string()],
            read_only: true,
        },
        CommandSpec {
            program: TransportProgram::Adb,
            args: vec!["shell".to_string()],
            read_only: true,
        },
        CommandSpec {
            program: TransportProgram::Fastboot,
            args: vec!["flash".to_string(), "boot".to_string(), "img".to_string()],
            read_only: true,
        },
        CommandSpec {
            program: TransportProgram::Fastboot,
            args: vec!["flashing".to_string(), "unlock".to_string()],
            read_only: true,
        },
        CommandSpec {
            program: TransportProgram::Fastboot,
            args: vec!["oem".to_string(), "unlock".to_string()],
            read_only: true,
        },
        CommandSpec::fastboot_oem_get_unlock_data(None).expect("oem get_unlock_data spec"),
        CommandSpec::fastboot_oem_unlock(None, "ABCDEF1234567890").expect("oem unlock spec"),
    ];

    for verb in [
        "push",
        "install",
        "uninstall",
        "sideload",
        "reboot",
        "root",
        "remount",
        "sync",
        "restore",
        "backup",
    ] {
        cases.push(CommandSpec {
            program: TransportProgram::Adb,
            args: vec![verb.to_string()],
            read_only: true,
        });
    }

    for verb in ["flash", "erase", "format", "oem", "flashing", "reboot"] {
        cases.push(CommandSpec {
            program: TransportProgram::Fastboot,
            args: vec![verb.to_string(), "userdata".to_string()],
            read_only: false,
        });
    }

    for spec in cases {
        assert!(
            matches!(
                spec.validate_scout_safe(),
                Err(TransportError::WriteCommandBlocked(_))
            ),
            "validate_scout_safe must block {spec:?}"
        );
        assert!(
            matches!(
                transport.execute(&spec),
                Err(TransportError::WriteCommandBlocked(_))
            ),
            "ProcessTransport::scout_readonly must block before spawn: {spec:?}"
        );
    }
}

#[test]
fn non_test_scout_sources_never_construct_write_commands() {
    let root = workspace_root().expect("workspace root should resolve");
    let scan_dirs = [
        root.join("crates/probe/src"),
        root.join("crates/sim/src"),
        root.join("apps/desktop/src-tauri/src"),
    ];

    let mut rs_files = Vec::new();
    for dir in &scan_dirs {
        assert!(dir.is_dir(), "expected directory at {}", dir.display());
        collect_rs_files(dir, &mut rs_files).expect("should enumerate source files");
    }
    assert!(!rs_files.is_empty());

    let mut violations = Vec::new();
    for path in rs_files {
        let content = fs::read_to_string(&path)
            .unwrap_or_else(|err| panic!("failed to read {}: {err}", path.display()));
        if let Err(err) = scan_non_test_source(&path.display().to_string(), &content) {
            violations.push(err);
        }
    }

    assert!(
        violations.is_empty(),
        "Scout sources must not construct write commands:\n{}",
        violations.join("\n")
    );
}

#[test]
fn static_write_scanner_flags_synthetic_violations_and_allows_safe_code() {
    for bad in [
        r#"let _ = CommandSpec { program: TransportProgram::Adb, args: vec![], read_only: false };"#,
        r#"let _ = vec!["sideload".to_string()];"#,
        r#"let _ = vec!["flashing".to_string(), "unlock".to_string()];"#,
        r#"let _ = "fastboot oem unlock";"#,
        r#"let _ = vec!["erase".to_string(), "userdata".to_string()];"#,
    ] {
        assert!(
            scan_non_test_source("synthetic.rs", bad).is_err(),
            "scanner should reject: {bad}"
        );
    }

    let safe = r#"
        // Never run fastboot flash or adb sideload here.
        pub fn guard(read_only: bool) {
            let mut warnings = Vec::new();
            warnings.push(format!("ro.boot.flash.locked={read_only}"));
        }

        #[cfg(test)]
        mod tests {
            fn allowed_in_test() {
                let _ = vec!["flash".to_string()];
            }
        }
    "#;
    assert!(scan_non_test_source("safe.rs", safe).is_ok());
}
