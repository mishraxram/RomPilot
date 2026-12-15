//! Read-only Android `android-info.txt` parser for fastboot ROM bundles.

use probe::DeviceProfile;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FastbootEvaluation {
    pub matches_all_requirements: bool,
    pub device_details: String,
    pub firmware_details: String,
    pub extra_not_checked: Vec<String>,
}

/// Evaluates `android-info.txt` (`require board=...`, `require version-bootloader=...`, etc.).
/// Refuses cleanly (`matches_all_requirements: false`) on any mismatch or missing requirement.
pub fn evaluate_android_info(profile: &DeviceProfile, text: &str) -> FastbootEvaluation {
    let mut board_checked = false;
    let mut firmware_requirements = Vec::new();
    let mut failures = Vec::new();
    let mut extra_not_checked = Vec::new();

    for raw in text.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let Some(rest) = line.strip_prefix("require").map(str::trim_start) else {
            // Unrecognized non-empty directive cannot silently pass if malformed.
            failures.push(format!(
                "Unrecognized directive in android-info.txt: '{line}'"
            ));
            continue;
        };
        let Some((key_raw, val_raw)) = rest.split_once('=') else {
            failures.push(format!("Malformed require line: '{line}'"));
            continue;
        };
        let key = key_raw.trim().to_ascii_lowercase();
        let allowed_values: Vec<String> = val_raw
            .split('|')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        if allowed_values.is_empty() {
            failures.push(format!("Empty require value for '{key}'"));
            continue;
        }

        match key.as_str() {
            "board" | "product" => {
                board_checked = true;
                let codename = profile.codename.trim();
                let fb_prod = profile
                    .properties
                    .get("fastboot.product")
                    .map(String::as_str);
                let ok = (!codename.is_empty()
                    && allowed_values
                        .iter()
                        .any(|v| v.eq_ignore_ascii_case(codename)))
                    && fb_prod
                        .is_none_or(|fb| allowed_values.iter().any(|v| v.eq_ignore_ascii_case(fb)));
                if !ok {
                    failures.push(format!(
                        "require {key}={} does not match device '{}'",
                        allowed_values.join("|"),
                        codename
                    ));
                }
            }
            "version-bootloader" => {
                let actual = profile
                    .properties
                    .get("fastboot.version-bootloader")
                    .or_else(|| profile.properties.get("ro.bootloader"))
                    .map(String::as_str);
                match actual {
                    Some(cur) if allowed_values.iter().any(|v| v.eq_ignore_ascii_case(cur)) => {
                        firmware_requirements.push(format!("bootloader={cur} (matched)"));
                    }
                    Some(cur) => {
                        failures.push(format!(
                            "require version-bootloader={} mismatches current '{cur}'",
                            allowed_values.join("|")
                        ));
                    }
                    None => {
                        failures.push(format!(
                            "android-info.txt requires bootloader {}, but device profile did not report bootloader version",
                            allowed_values.join("|")
                        ));
                    }
                }
            }
            "version-baseband" => {
                let actual = profile
                    .properties
                    .get("fastboot.version-baseband")
                    .or_else(|| profile.properties.get("gsm.version.baseband"))
                    .map(String::as_str);
                match actual {
                    Some(cur) if allowed_values.iter().any(|v| v.eq_ignore_ascii_case(cur)) => {
                        firmware_requirements.push(format!("baseband={cur} (matched)"));
                    }
                    Some(cur) => {
                        failures.push(format!(
                            "require version-baseband={} mismatches current '{cur}'",
                            allowed_values.join("|")
                        ));
                    }
                    None => {
                        failures.push(format!(
                            "android-info.txt requires baseband {}, but device profile did not report baseband version",
                            allowed_values.join("|")
                        ));
                    }
                }
            }
            other => {
                // Unknown mandatory requirement: fail closed rather than silently skipping!
                failures.push(format!(
                    "Unsupported mandatory android-info.txt requirement 'require {other}={}'",
                    allowed_values.join("|")
                ));
            }
        }
    }

    if !board_checked {
        failures.push("android-info.txt is missing required 'require board=' or 'require product=' constraint.".to_string());
    }

    if firmware_requirements.is_empty() {
        extra_not_checked.push(
            "Fastboot archive specifies no bootloader/baseband version pin in android-info.txt."
                .to_string(),
        );
    }

    let matches_all_requirements = failures.is_empty();
    let device_details = if matches_all_requirements {
        format!(
            "All android-info.txt requirements matched device '{}'.",
            profile.codename
        )
    } else {
        failures.join("; ")
    };

    let firmware_details = if firmware_requirements.is_empty() {
        "No bootloader/baseband version constraints pinned in android-info.txt.".to_string()
    } else {
        firmware_requirements.join(", ")
    };

    FastbootEvaluation {
        matches_all_requirements,
        device_details,
        firmware_details,
        extra_not_checked,
    }
}
