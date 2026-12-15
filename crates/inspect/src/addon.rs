//! Read-only compatibility & coherence checker for add-on ZIPs (GApps, recovery packages).

use probe::DeviceProfile;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Target ROM context paired with an add-on when checking whole-set coherency.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairedRomContext {
    pub codename: String,
    pub android_version: String,
    pub arch: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddonEvaluation {
    pub coherent: bool,
    pub device_details: String,
    pub firmware_details: String,
    pub warnings: Vec<String>,
}

fn parse_prop_lines(input: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for raw in input.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().to_string();
            if !key.is_empty() && !val.is_empty() {
                map.insert(key, val);
            }
        }
    }
    map
}

pub fn normalize_arch(raw: &str) -> Option<&'static str> {
    let lower = raw.trim().to_ascii_lowercase();
    let first = lower.split(',').next().unwrap_or(&lower).trim();
    match first {
        "arm64" | "arm64-v8a" | "aarch64" => Some("arm64"),
        "arm" | "armeabi" | "armeabi-v7a" | "armv7l" => Some("arm"),
        "x86_64" | "amd64" => Some("x86_64"),
        "x86" | "i686" => Some("x86"),
        _ => None,
    }
}

pub fn normalize_android_major(raw: &str) -> Option<String> {
    let t = raw.trim();
    if t.is_empty() {
        return None;
    }
    let sdk_mapped = match t {
        "30" => Some("11"),
        "31" | "32" => Some("12"),
        "33" => Some("13"),
        "34" => Some("14"),
        "35" => Some("15"),
        "36" => Some("16"),
        _ => None,
    };
    if let Some(ver) = sdk_mapped {
        return Some(ver.to_string());
    }
    let major = t.split('.').next().unwrap_or(t).trim();
    if major.chars().all(|c| c.is_ascii_digit()) && !major.is_empty() {
        Some(major.to_string())
    } else {
        None
    }
}

/// Checks architecture, Android version, and device/paired-ROM codename coherency for add-ons.
pub fn evaluate_addon_props(
    profile: &DeviceProfile,
    prop_text: &str,
    paired_rom: Option<&PairedRomContext>,
) -> AddonEvaluation {
    let props = parse_prop_lines(prop_text);
    let mut failures = Vec::new();
    let mut matched = Vec::new();
    let warnings = Vec::new();

    if let Some(paired) = paired_rom {
        if !paired
            .codename
            .trim()
            .eq_ignore_ascii_case(profile.codename.trim())
        {
            failures.push(format!(
                "Paired ROM target '{}' conflicts with scanned phone '{}'",
                paired.codename, profile.codename
            ));
        }
    }

    if let Some(pkg_device) = props
        .get("ro.product.device")
        .or_else(|| props.get("ro.build.product"))
    {
        if !pkg_device.eq_ignore_ascii_case(profile.codename.trim()) {
            failures.push(format!(
                "Add-on/recovery targets '{}', scanned phone is '{}'",
                pkg_device, profile.codename
            ));
        } else {
            matched.push(format!("codename={pkg_device}"));
        }
        if let Some(paired) = paired_rom {
            if !pkg_device.eq_ignore_ascii_case(paired.codename.trim()) {
                failures.push(format!(
                    "Add-on targets '{pkg_device}', paired ROM is '{}'",
                    paired.codename
                ));
            }
        }
    }

    let addon_arch = props
        .get("ro.addon.platform")
        .or_else(|| props.get("ro.product.cpu.abi"))
        .or_else(|| props.get("ro.product.cpu.abilist"))
        .and_then(|s| normalize_arch(s));
    let target_arch = paired_rom
        .and_then(|r| r.arch.as_deref())
        .or_else(|| {
            profile
                .properties
                .get("ro.product.cpu.abi")
                .or_else(|| profile.properties.get("ro.product.cpu.abilist"))
                .map(String::as_str)
        })
        .and_then(normalize_arch);

    match (addon_arch, target_arch) {
        (Some(pkg), Some(dev)) if pkg == dev => matched.push(format!("arch={pkg}")),
        (Some(pkg), Some(dev)) => failures.push(format!(
            "Architecture mismatch: add-on is '{pkg}', device/ROM requires '{dev}'"
        )),
        (Some(pkg), None) => failures.push(format!(
            "Add-on declares arch '{pkg}', but target device CPU ABI is unknown"
        )),
        (None, _) => failures.push(
            "Add-on manifest missing required architecture tag (ro.addon.platform / ro.product.cpu.abi)".to_string(),
        ),
    }

    let addon_android = props
        .get("ro.addon.android")
        .or_else(|| props.get("ro.addon.sdk"))
        .or_else(|| props.get("ro.build.version.release"))
        .or_else(|| props.get("ro.build.version.sdk"))
        .and_then(|s| normalize_android_major(s));
    let target_android = paired_rom
        .map(|r| r.android_version.as_str())
        .or(profile.android_version.as_deref())
        .and_then(normalize_android_major);

    match (addon_android, target_android) {
        (Some(pkg), Some(dev)) if pkg == dev => matched.push(format!("android={pkg}")),
        (Some(pkg), Some(dev)) => failures.push(format!(
            "Android version mismatch: add-on targets Android {pkg}, phone/ROM is Android {dev}"
        )),
        (Some(pkg), None) => failures.push(format!(
            "Add-on targets Android {pkg}, but phone/ROM Android version is unknown"
        )),
        (None, _) => failures.push(
            "Add-on manifest missing required Android/SDK version tag (ro.addon.android / ro.addon.sdk)".to_string(),
        ),
    }

    let coherent = failures.is_empty();
    let device_details = if coherent {
        format!(
            "Coherent add-on package ({}) for '{}'.",
            matched.join(", "),
            profile.codename
        )
    } else {
        failures.join("; ")
    };

    AddonEvaluation {
        coherent,
        device_details,
        firmware_details: format!("Add-on metadata: {}", matched.join(", ")),
        warnings,
    }
}
