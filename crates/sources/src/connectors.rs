//! Read-only ROM source discovery connectors (`04_ROM_SOURCES.md`):
//! 1. LineageOS (`/api/v2/devices/{codename}/builds`)
//! 2. crDroid (`android_vendor_crDroidOTA` + allowlisted SourceForge redirects)
//! 3. /e/OS (`images.ecloud.global` API + bounded `.sha256sum` sidecar)
//! 4. GrapheneOS & CalyxOS (Pixel official web installer links without HTML scraping)

use crate::cache::{epoch_secs_to_iso_utc, MetadataCache};
use crate::contract::{AggregatedSearchReport, AuxiliaryArtifact, ConnectorResult, RomSourceBuild};
use crate::http_client::{
    SourceHttpClient, DEFAULT_SOURCE_API_HOSTS, DEFAULT_SOURCE_DOWNLOAD_HOSTS,
    DEFAULT_SOURCE_DOWNLOAD_SUFFIXES, MAX_FEED_RESPONSE_BYTES, MAX_SOURCE_REDIRECT_HOPS,
};
use crate::SourceError;
use serde::Deserialize;
use vault::{is_valid_sha256_hex, validate_https_allowlisted_url_with_suffixes};

const PIXEL_CODENAMES: &[&str] = &[
    "oriole",
    "raven",
    "bluejay",
    "panther",
    "cheetah",
    "lynx",
    "felix",
    "tangorpro",
    "shiba",
    "husky",
    "akita",
    "tokay",
    "caiman",
    "komodo",
    "tegu",
    "redfin",
    "barbet",
    "bramble",
    "sunfish",
    "coral",
    "flame",
];

const CRDROID_BRANCHES: &[&str] = &["16.0", "15.0", "14.0", "13.0"];

pub fn sanitize_codename(raw: &str) -> Result<String, SourceError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 48
        || trimmed.contains("..")
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return Err(SourceError::InvalidCodename(raw.to_string()));
    }
    Ok(trimmed.to_ascii_lowercase())
}

fn sdk_level_to_android(sdk: u32) -> Option<String> {
    match sdk {
        30 => Some("11".to_string()),
        31 | 32 => Some("12".to_string()),
        33 => Some("13".to_string()),
        34 => Some("14".to_string()),
        35 => Some("15".to_string()),
        36 => Some("16".to_string()),
        37 => Some("17".to_string()),
        _ => None,
    }
}

fn is_valid_download_url(url: &str, allowed_hosts: &[&str], allowed_suffixes: &[&str]) -> bool {
    validate_https_allowlisted_url_with_suffixes(url, allowed_hosts, allowed_suffixes).is_ok()
}

fn cached_or_cooldown(
    cache: &MetadataCache,
    source_id: &str,
    source_name: &str,
    order: u8,
    codename: &str,
    now_secs: u64,
) -> Option<ConnectorResult> {
    if let Some(builds) = cache.get_fresh(source_id, codename, now_secs) {
        return Some(ConnectorResult::Available {
            source_id: source_id.to_string(),
            source_name: source_name.to_string(),
            order,
            cached: true,
            builds,
        });
    }
    if let Some(wait_secs) = cache.rate_limited_remaining_secs(source_id, now_secs) {
        return Some(ConnectorResult::Unavailable {
            source_id: source_id.to_string(),
            source_name: source_name.to_string(),
            order,
            reason: format!("Rate limit cooldown active ({wait_secs}s remaining)."),
            retry_after_secs: Some(wait_secs),
        });
    }
    None
}

#[derive(Debug, Deserialize)]
struct LineageBuildFile {
    filename: String,
    #[serde(default)]
    url: String,
    #[serde(default)]
    sha256: Option<String>,
    #[serde(default)]
    size: Option<u64>,
    #[serde(default)]
    os_sdk_level: Option<u32>,
    #[serde(default)]
    datetime: Option<u64>,
    #[serde(default, rename = "type")]
    build_type: Option<String>,
}

#[derive(Debug, Deserialize)]
struct LineageBuildEntry {
    #[serde(default)]
    date: String,
    #[serde(default)]
    datetime: u64,
    #[serde(default)]
    version: String,
    #[serde(default)]
    files: Vec<LineageBuildFile>,
}

/// Discovers official builds from LineageOS `/api/v2/devices/{codename}/builds`.
pub fn search_lineageos(
    codename: &str,
    client: &dyn SourceHttpClient,
    cache: &mut MetadataCache,
    now_secs: u64,
) -> ConnectorResult {
    const SOURCE_ID: &str = "lineageos";
    const SOURCE_NAME: &str = "LineageOS";
    const ORDER: u8 = 1;

    let clean = match sanitize_codename(codename) {
        Ok(c) => c,
        Err(err) => {
            return ConnectorResult::Unavailable {
                source_id: SOURCE_ID.to_string(),
                source_name: SOURCE_NAME.to_string(),
                order: ORDER,
                reason: err.to_string(),
                retry_after_secs: None,
            };
        }
    };

    if let Some(res) = cached_or_cooldown(cache, SOURCE_ID, SOURCE_NAME, ORDER, &clean, now_secs) {
        return res;
    }

    let url = format!("https://download.lineageos.org/api/v2/devices/{clean}/builds");
    let resp = match client.get_allowed(
        &url,
        DEFAULT_SOURCE_API_HOSTS,
        &[],
        0,
        MAX_FEED_RESPONSE_BYTES,
    ) {
        Ok(r) => r,
        Err(SourceError::RateLimited { retry_after_secs }) => {
            cache.record_rate_limit(SOURCE_ID, now_secs, retry_after_secs);
            return ConnectorResult::Unavailable {
                source_id: SOURCE_ID.to_string(),
                source_name: SOURCE_NAME.to_string(),
                order: ORDER,
                reason: format!("Upstream rate limited (Retry-After: {retry_after_secs}s)."),
                retry_after_secs: Some(retry_after_secs),
            };
        }
        Err(err) => {
            return ConnectorResult::Unavailable {
                source_id: SOURCE_ID.to_string(),
                source_name: SOURCE_NAME.to_string(),
                order: ORDER,
                reason: err.to_string(),
                retry_after_secs: None,
            };
        }
    };

    if resp.status == 404 {
        cache.insert(SOURCE_ID, &clean, now_secs, Vec::new());
        return ConnectorResult::Available {
            source_id: SOURCE_ID.to_string(),
            source_name: SOURCE_NAME.to_string(),
            order: ORDER,
            cached: false,
            builds: Vec::new(),
        };
    }
    if resp.status != 200 {
        return ConnectorResult::Unavailable {
            source_id: SOURCE_ID.to_string(),
            source_name: SOURCE_NAME.to_string(),
            order: ORDER,
            reason: format!("LineageOS API returned HTTP {}", resp.status),
            retry_after_secs: None,
        };
    }

    let entries: Vec<LineageBuildEntry> = match serde_json::from_slice(&resp.body) {
        Ok(parsed) => parsed,
        Err(err) => {
            return ConnectorResult::Unavailable {
                source_id: SOURCE_ID.to_string(),
                source_name: SOURCE_NAME.to_string(),
                order: ORDER,
                reason: format!("LineageOS JSON schema parse failed: {err}"),
                retry_after_secs: None,
            };
        }
    };

    let mut builds = Vec::new();
    for entry in entries {
        let Some(main_zip) = entry
            .files
            .iter()
            .find(|f| f.filename.to_ascii_lowercase().ends_with(".zip"))
        else {
            continue;
        };
        if !is_valid_download_url(
            &main_zip.url,
            DEFAULT_SOURCE_DOWNLOAD_HOSTS,
            DEFAULT_SOURCE_DOWNLOAD_SUFFIXES,
        ) {
            continue;
        }
        let sha256 = main_zip
            .sha256
            .as_deref()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| is_valid_sha256_hex(s));
        let android = main_zip.os_sdk_level.and_then(sdk_level_to_android);
        let published_at = match main_zip.datetime.unwrap_or(entry.datetime) {
            0 if !entry.date.is_empty() => entry.date.clone(),
            ts => epoch_secs_to_iso_utc(ts),
        };
        let aux = entry
            .files
            .iter()
            .filter(|f| f.filename != main_zip.filename && !f.url.is_empty())
            .filter(|f| {
                is_valid_download_url(
                    &f.url,
                    DEFAULT_SOURCE_DOWNLOAD_HOSTS,
                    DEFAULT_SOURCE_DOWNLOAD_SUFFIXES,
                )
            })
            .map(|f| AuxiliaryArtifact {
                filename: f.filename.clone(),
                url: f.url.clone(),
                sha256: f
                    .sha256
                    .as_deref()
                    .map(|s| s.trim().to_ascii_lowercase())
                    .filter(|s| is_valid_sha256_hex(s)),
                size: f.size,
            })
            .collect();

        let channel_label = main_zip
            .build_type
            .as_deref()
            .unwrap_or("official")
            .to_string();
        builds.push(RomSourceBuild {
            project: SOURCE_NAME.to_string(),
            version: format!("{} ({channel_label})", entry.version),
            android,
            url: main_zip.url.clone(),
            size: main_zip.size,
            sha256,
            signature: Some(
                "LineageOS/update_verifier whole-file OTA signature (verified by Step 3 / recovery)".to_string(),
            ),
            published_at,
            official: true,
            filename: main_zip.filename.clone(),
            auxiliary_files: aux,
            unverified_claim: None,
            provenance_note: format!("Official LineageOS v2 build feed for '{clean}'."),
        });
    }

    cache.insert(SOURCE_ID, &clean, now_secs, builds.clone());
    ConnectorResult::Available {
        source_id: SOURCE_ID.to_string(),
        source_name: SOURCE_NAME.to_string(),
        order: ORDER,
        cached: false,
        builds,
    }
}

#[derive(Debug, Deserialize)]
struct CrDroidEntry {
    #[serde(default)]
    filename: String,
    #[serde(default)]
    download: String,
    #[serde(default)]
    timestamp: u64,
    #[serde(default)]
    sha256: Option<String>,
    #[serde(default)]
    size: Option<u64>,
    #[serde(default)]
    version: String,
    #[serde(default)]
    os_sdk_level: Option<u32>,
    #[serde(default)]
    buildtype: Option<String>,
}

#[derive(Debug, Deserialize)]
struct CrDroidFeed {
    #[serde(default)]
    response: Vec<CrDroidEntry>,
}

/// Discovers official builds from crDroid official OTA JSON feeds (SourceForge HTTPS redirects allowlisted).
pub fn search_crdroid(
    codename: &str,
    client: &dyn SourceHttpClient,
    cache: &mut MetadataCache,
    now_secs: u64,
) -> ConnectorResult {
    const SOURCE_ID: &str = "crdroid";
    const SOURCE_NAME: &str = "crDroid";
    const ORDER: u8 = 2;

    let clean = match sanitize_codename(codename) {
        Ok(c) => c,
        Err(err) => {
            return ConnectorResult::Unavailable {
                source_id: SOURCE_ID.to_string(),
                source_name: SOURCE_NAME.to_string(),
                order: ORDER,
                reason: err.to_string(),
                retry_after_secs: None,
            };
        }
    };

    if let Some(res) = cached_or_cooldown(cache, SOURCE_ID, SOURCE_NAME, ORDER, &clean, now_secs) {
        return res;
    }

    let mut builds = Vec::new();
    let mut non_404_error: Option<(String, Option<u64>)> = None;

    for branch in CRDROID_BRANCHES {
        let url = format!(
            "https://raw.githubusercontent.com/crdroidandroid/android_vendor_crDroidOTA/{branch}/{clean}.json"
        );
        match client.get_allowed(
            &url,
            DEFAULT_SOURCE_API_HOSTS,
            &[],
            0,
            MAX_FEED_RESPONSE_BYTES,
        ) {
            Ok(resp) if resp.status == 404 => continue,
            Ok(resp) if resp.status != 200 => {
                non_404_error = Some((format!("crDroid feed HTTP {}", resp.status), None));
                break;
            }
            Ok(resp) => match serde_json::from_slice::<CrDroidFeed>(&resp.body) {
                Ok(feed) => {
                    let branch_android = branch.split('.').next().map(str::to_string);
                    for entry in feed.response {
                        if !is_valid_download_url(
                            &entry.download,
                            DEFAULT_SOURCE_DOWNLOAD_HOSTS,
                            DEFAULT_SOURCE_DOWNLOAD_SUFFIXES,
                        ) {
                            continue;
                        }
                        let sha256 = entry
                            .sha256
                            .as_deref()
                            .map(|s| s.trim().to_ascii_lowercase())
                            .filter(|s| is_valid_sha256_hex(s));
                        let android = entry
                            .os_sdk_level
                            .and_then(sdk_level_to_android)
                            .or_else(|| branch_android.clone());
                        let channel = entry.buildtype.as_deref().unwrap_or("Official");
                        builds.push(RomSourceBuild {
                            project: SOURCE_NAME.to_string(),
                            version: format!("crDroid {} ({channel})", entry.version),
                            android,
                            url: entry.download,
                            size: entry.size,
                            sha256,
                            signature: None,
                            published_at: epoch_secs_to_iso_utc(entry.timestamp),
                            official: true,
                            filename: entry.filename,
                            auxiliary_files: Vec::new(),
                            unverified_claim: None,
                            provenance_note: format!(
                                "Official crDroidOTA branch {branch}; SourceForge CDN redirects verified against allowlist."
                            ),
                        });
                    }
                }
                Err(err) => {
                    non_404_error = Some((format!("crDroid JSON parse failed: {err}"), None));
                    break;
                }
            },
            Err(SourceError::RateLimited { retry_after_secs }) => {
                cache.record_rate_limit(SOURCE_ID, now_secs, retry_after_secs);
                non_404_error = Some((
                    format!("Upstream rate limited (Retry-After: {retry_after_secs}s)."),
                    Some(retry_after_secs),
                ));
                break;
            }
            Err(err) => {
                non_404_error = Some((err.to_string(), None));
                break;
            }
        }
    }

    if builds.is_empty() {
        if let Some((reason, retry_after_secs)) = non_404_error {
            return ConnectorResult::Unavailable {
                source_id: SOURCE_ID.to_string(),
                source_name: SOURCE_NAME.to_string(),
                order: ORDER,
                reason,
                retry_after_secs,
            };
        }
    }

    cache.insert(SOURCE_ID, &clean, now_secs, builds.clone());
    ConnectorResult::Available {
        source_id: SOURCE_ID.to_string(),
        source_name: SOURCE_NAME.to_string(),
        order: ORDER,
        cached: false,
        builds,
    }
}

#[derive(Debug, Deserialize)]
struct EosEntry {
    #[serde(default)]
    filename: String,
    #[serde(default)]
    url: String,
    #[serde(default)]
    version: String,
    #[serde(default)]
    android_version: Option<String>,
    #[serde(default)]
    size: Option<u64>,
    #[serde(default)]
    datetime: u64,
    #[serde(default)]
    romtype: Option<String>,
}

#[derive(Debug, Deserialize)]
struct EosFeed {
    #[serde(default)]
    response: Vec<EosEntry>,
}

fn parse_sha256sum_sidecar(raw: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(raw).ok()?;
    let token = text.split_whitespace().next()?.trim().to_ascii_lowercase();
    is_valid_sha256_hex(&token).then_some(token)
}

/// Discovers builds from `/e/OS` `images.ecloud.global` official & community endpoints.
/// Never substitutes `md5sum` as SHA-256; checks `.sha256sum` sidecar over HTTPS if present.
pub fn search_eos(
    codename: &str,
    client: &dyn SourceHttpClient,
    cache: &mut MetadataCache,
    now_secs: u64,
) -> ConnectorResult {
    const SOURCE_ID: &str = "eos";
    const SOURCE_NAME: &str = "/e/OS";
    const ORDER: u8 = 3;

    let clean = match sanitize_codename(codename) {
        Ok(c) => c,
        Err(err) => {
            return ConnectorResult::Unavailable {
                source_id: SOURCE_ID.to_string(),
                source_name: SOURCE_NAME.to_string(),
                order: ORDER,
                reason: err.to_string(),
                retry_after_secs: None,
            };
        }
    };

    if let Some(res) = cached_or_cooldown(cache, SOURCE_ID, SOURCE_NAME, ORDER, &clean, now_secs) {
        return res;
    }

    let mut builds = Vec::new();
    let mut any_ok_or_404 = false;
    let mut last_err: Option<(String, Option<u64>)> = None;

    for channel in ["official", "community"] {
        let url = format!("https://images.ecloud.global/api/v1/{clean}/{channel}");
        match client.get_allowed(
            &url,
            DEFAULT_SOURCE_API_HOSTS,
            &[],
            0,
            MAX_FEED_RESPONSE_BYTES,
        ) {
            Ok(resp) if resp.status == 404 => {
                any_ok_or_404 = true;
            }
            Ok(resp) if resp.status != 200 => {
                last_err = Some((
                    format!("/e/OS {channel} API returned HTTP {}", resp.status),
                    None,
                ));
            }
            Ok(resp) => match serde_json::from_slice::<EosFeed>(&resp.body) {
                Ok(feed) => {
                    any_ok_or_404 = true;
                    for entry in feed.response.into_iter().take(4) {
                        if !is_valid_download_url(
                            &entry.url,
                            DEFAULT_SOURCE_DOWNLOAD_HOSTS,
                            DEFAULT_SOURCE_DOWNLOAD_SUFFIXES,
                        ) {
                            continue;
                        }
                        let sidecar_url = format!("{}.sha256sum", entry.url);
                        let sha256 = client
                            .get_allowed(
                                &sidecar_url,
                                DEFAULT_SOURCE_API_HOSTS,
                                &[],
                                MAX_SOURCE_REDIRECT_HOPS,
                                4096,
                            )
                            .ok()
                            .filter(|r| r.status == 200)
                            .and_then(|r| parse_sha256sum_sidecar(&r.body));

                        let romtype = entry.romtype.as_deref().unwrap_or(channel);
                        builds.push(RomSourceBuild {
                            project: SOURCE_NAME.to_string(),
                            version: format!("{} ({romtype})", entry.version),
                            android: entry.android_version,
                            url: entry.url,
                            size: entry.size,
                            sha256,
                            signature: None,
                            published_at: epoch_secs_to_iso_utc(entry.datetime),
                            official: true,
                            filename: entry.filename,
                            auxiliary_files: Vec::new(),
                            unverified_claim: None,
                            provenance_note: format!(
                                "Official /e/OS image server ({channel}); never maps md5sum to SHA-256."
                            ),
                        });
                    }
                }
                Err(err) => {
                    last_err = Some((format!("/e/OS JSON parse failed: {err}"), None));
                }
            },
            Err(SourceError::RateLimited { retry_after_secs }) => {
                cache.record_rate_limit(SOURCE_ID, now_secs, retry_after_secs);
                last_err = Some((
                    format!("Upstream rate limited (Retry-After: {retry_after_secs}s)."),
                    Some(retry_after_secs),
                ));
                break;
            }
            Err(err) => {
                last_err = Some((err.to_string(), None));
            }
        }
    }

    if builds.is_empty() {
        if let Some((reason, retry_after_secs)) = last_err {
            return ConnectorResult::Unavailable {
                source_id: SOURCE_ID.to_string(),
                source_name: SOURCE_NAME.to_string(),
                order: ORDER,
                reason,
                retry_after_secs,
            };
        }
    }
    let _ = any_ok_or_404;

    cache.insert(SOURCE_ID, &clean, now_secs, builds.clone());
    ConnectorResult::Available {
        source_id: SOURCE_ID.to_string(),
        source_name: SOURCE_NAME.to_string(),
        order: ORDER,
        cached: false,
        builds,
    }
}

pub fn is_known_pixel_codename(codename: &str) -> bool {
    let lower = codename.trim().to_ascii_lowercase();
    PIXEL_CODENAMES.contains(&lower.as_str())
}

/// Returns Pixel-focused GrapheneOS and CalyxOS official web-installer links without HTML scraping (`04_ROM_SOURCES.md`).
pub fn pixel_official_installer_links(codename: &str, is_pixel_hint: bool) -> Vec<ConnectorResult> {
    if !is_pixel_hint && !is_known_pixel_codename(codename) {
        return Vec::new();
    }
    vec![
        ConnectorResult::OfficialLinkOnly {
            source_id: "grapheneos".to_string(),
            source_name: "GrapheneOS".to_string(),
            order: 4,
            installer_url: "https://grapheneos.org/install/web".to_string(),
            signing_note: "Respect GrapheneOS verified boot & official release signing keys; RomPilot does not scrape releases or bypass its web/CLI install instructions.".to_string(),
            summary: "Official Pixel WebUSB installer & release instructions (link out; no scraping).".to_string(),
        },
        ConnectorResult::OfficialLinkOnly {
            source_id: "calyxos".to_string(),
            source_name: "CalyxOS".to_string(),
            order: 5,
            installer_url: "https://calyxos.org/install/".to_string(),
            signing_note: "Follow CalyxOS device-flasher & verified boot instructions directly from CalyxOS.".to_string(),
            summary: "Official Pixel device-flasher instructions (link out; no scraping).".to_string(),
        },
    ]
}

/// Executes Step 4 ROM discovery in official order (`1. LineageOS`, `2. crDroid`, `3. /e/OS`, `4. GrapheneOS & CalyxOS`).
pub fn search_all_sources(
    codename: &str,
    is_pixel_hint: bool,
    client: &dyn SourceHttpClient,
    cache: &mut MetadataCache,
    now_secs: u64,
) -> AggregatedSearchReport {
    let mut connectors = vec![
        search_lineageos(codename, client, cache, now_secs),
        search_crdroid(codename, client, cache, now_secs),
        search_eos(codename, client, cache, now_secs),
    ];
    connectors.extend(pixel_official_installer_links(codename, is_pixel_hint));

    let total_builds = connectors
        .iter()
        .map(|c| match c {
            ConnectorResult::Available { builds, .. } => builds.len(),
            _ => 0,
        })
        .sum();
    let unavailable_sources = connectors
        .iter()
        .filter(|c| matches!(c, ConnectorResult::Unavailable { .. }))
        .count();

    AggregatedSearchReport {
        codename: codename.trim().to_ascii_lowercase(),
        queried_at: epoch_secs_to_iso_utc(now_secs),
        connectors,
        total_builds,
        unavailable_sources,
    }
}
