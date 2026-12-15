//! Read-only Android OTA metadata (`META-INF/com/android/metadata`, `payload_properties.txt`) parser.

use probe::DeviceProfile;
use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OtaEvaluation {
    pub matches_device: bool,
    pub rollback_ok: bool,
    pub device_details: String,
    pub firmware_details: String,
    pub rollback_details: String,
    pub extra_not_checked: Vec<String>,
    pub warnings: Vec<String>,
}

fn parse_kv_lines(input: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for raw in input.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().to_string();
            if !key.is_empty() {
                map.insert(key, val);
            }
        }
    }
    map
}

fn parse_spl_yyyymmdd(spl: &str) -> Option<(u32, u8, u8)> {
    let parts: Vec<&str> = spl.trim().split('-').collect();
    if parts.len() != 3 {
        return None;
    }
    let y: u32 = parts[0].parse().ok()?;
    let m: u8 = parts[1].parse().ok()?;
    let d: u8 = parts[2].parse().ok()?;
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
    Some((y, m, d))
}

/// Inspects parsed OTA metadata text against the scanned [`DeviceProfile`].
pub fn evaluate_ota_metadata(
    profile: &DeviceProfile,
    metadata_text: &str,
    payload_props_text: Option<&str>,
    has_payload_bin: bool,
    has_whole_file_cert: bool,
) -> OtaEvaluation {
    let meta = parse_kv_lines(metadata_text);
    let payload_props = payload_props_text.map(parse_kv_lines).unwrap_or_default();

    let mut warnings = Vec::new();
    let mut extra_not_checked = Vec::new();

    let pre_devices: Vec<String> = meta
        .get("pre-device")
        .map(|s| {
            s.split(',')
                .map(|part| part.trim().to_string())
                .filter(|p| !p.is_empty())
                .collect()
        })
        .unwrap_or_default();

    let matches_device = if pre_devices.is_empty() || profile.codename.trim().is_empty() {
        false
    } else {
        pre_devices
            .iter()
            .any(|dev| dev.eq_ignore_ascii_case(profile.codename.trim()))
    };

    let device_details = if pre_devices.is_empty() {
        "OTA metadata missing required 'pre-device' codename field.".to_string()
    } else if matches_device {
        format!(
            "OTA pre-device '{}' matches scanned device '{}'.",
            pre_devices.join(", "),
            profile.codename
        )
    } else {
        format!(
            "Device mismatch: OTA is for '{}', scanned phone is '{}'.",
            pre_devices.join(", "),
            profile.codename
        )
    };

    let ota_type = meta
        .get("ota-type")
        .map(String::as_str)
        .unwrap_or("unspecified");
    let post_build = meta
        .get("post-build")
        .map(String::as_str)
        .unwrap_or("unspecified");
    let post_spl = meta.get("post-security-patch-level").cloned();

    let mut firmware_parts = vec![
        format!("ota-type={ota_type}"),
        format!("post-build={post_build}"),
    ];
    if let Some(spl) = &post_spl {
        firmware_parts.push(format!("patch={spl}"));
    }
    if has_payload_bin {
        if let (Some(fh), Some(fs)) = (
            payload_props
                .get("FILE_HASH")
                .or_else(|| payload_props.get("file_hash")),
            payload_props
                .get("FILE_SIZE")
                .or_else(|| payload_props.get("file_size")),
        ) {
            firmware_parts.push(format!(
                "payload_properties present ({} bytes, hash len {})",
                fs,
                fh.len()
            ));
        } else if !payload_props.is_empty() {
            firmware_parts.push("payload_properties.txt present".to_string());
        } else {
            warnings.push("payload.bin found without payload_properties.txt metadata.".to_string());
        }
    }

    if let (Some(device_ab), true) = (profile.ab_slots, ota_type.eq_ignore_ascii_case("AB")) {
        if !device_ab {
            warnings.push(
                "OTA targets A/B layout while scanned device did not report A/B slots.".to_string(),
            );
        }
    }

    if has_whole_file_cert {
        warnings.push(
            "Archive contains embedded CERT/otacert signature data; not pinned, so internal signature alone cannot promote trust past L1."
                .to_string(),
        );
    }

    // Security patch monotonicity check against current device SPL (downgrade detection).
    let (rollback_ok, rollback_details) = match (
        profile
            .security_patch
            .as_deref()
            .and_then(parse_spl_yyyymmdd),
        post_spl.as_deref().and_then(parse_spl_yyyymmdd),
    ) {
        (Some(dev_spl), Some(pkg_spl)) => {
            if pkg_spl < dev_spl {
                (
                    false,
                    format!(
                        "Rollback/SPL downgrade blocked: artifact patch '{}' is older than device patch '{}'.",
                        post_spl.as_deref().unwrap_or(""),
                        profile.security_patch.as_deref().unwrap_or("")
                    ),
                )
            } else {
                (
                    true,
                    format!(
                        "Security patch '{}' >= current device patch '{}'.",
                        post_spl.as_deref().unwrap_or(""),
                        profile.security_patch.as_deref().unwrap_or("")
                    ),
                )
            }
        }
        _ => {
            extra_not_checked.push(
                "Anti-rollback bootloader index inside payload.bin was not verified against fastboot.".to_string(),
            );
            (
                true,
                "Artifact or device security patch missing; full hardware ARB check happens over fastboot.".to_string(),
            )
        }
    };

    if !meta.contains_key("post-timestamp") {
        extra_not_checked.push("OTA post-timestamp missing from metadata.".to_string());
    }

    OtaEvaluation {
        matches_device,
        rollback_ok,
        device_details,
        firmware_details: firmware_parts.join("; "),
        rollback_details,
        extra_not_checked,
        warnings,
    }
}
