//! Shared ROM source connector contracts (`docs/next/04_ROM_SOURCES.md`).
//!
//! Connectors only **discover** builds and metadata. Step 3 (`crates/inspect`) decides trust.

use inspect::OfficialSourceHashMatch;
use serde::{Deserialize, Serialize};
use vault::is_valid_sha256_hex;

/// Auxiliary partition image digest accompanying a discovered ROM build (e.g. `boot.img`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuxiliaryArtifact {
    pub filename: String,
    pub url: String,
    pub sha256: Option<String>,
    pub size: Option<u64>,
}

/// Discovered ROM release matching the Step 4 connector contract:
/// `search(codename) -> [project, version, android, url, size, sha256?, signature?, published_at, official]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RomSourceBuild {
    pub project: String,
    pub version: String,
    pub android: Option<String>,
    pub url: String,
    pub size: Option<u64>,
    pub sha256: Option<String>,
    pub signature: Option<String>,
    pub published_at: String,
    pub official: bool,
    pub filename: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub auxiliary_files: Vec<AuxiliaryArtifact>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unverified_claim: Option<String>,
    pub provenance_note: String,
}

/// Explicit per-connector outcome distinguishing healthy empty feeds from upstream failures (`04_ROM_SOURCES.md`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum ConnectorResult {
    Available {
        source_id: String,
        source_name: String,
        order: u8,
        cached: bool,
        builds: Vec<RomSourceBuild>,
    },
    OfficialLinkOnly {
        source_id: String,
        source_name: String,
        order: u8,
        installer_url: String,
        signing_note: String,
        summary: String,
    },
    /// Network timeout, 5xx, rate limit, off-list redirect, or schema failure MUST show as Unavailable, never "no ROM".
    Unavailable {
        source_id: String,
        source_name: String,
        order: u8,
        reason: String,
        retry_after_secs: Option<u64>,
    },
}

/// Ordered multi-source discovery report for one device codename.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AggregatedSearchReport {
    pub codename: String,
    pub queried_at: String,
    pub connectors: Vec<ConnectorResult>,
    pub total_builds: usize,
    pub unavailable_sources: usize,
}

/// Converts an official HTTPS discovered build carrying a verified SHA-256 into a Step 3 `OfficialSourceHashMatch`.
/// Unofficial builds, missing hashes, or non-HTTPS URLs return `None` (cannot grant `L2SourceMatched`).
pub fn to_official_inspect_hash_match(build: &RomSourceBuild) -> Option<OfficialSourceHashMatch> {
    if !build.official || !build.url.trim().starts_with("https://") {
        return None;
    }
    let sha = build.sha256.as_deref()?.trim().to_ascii_lowercase();
    if !is_valid_sha256_hex(&sha) {
        return None;
    }
    Some(OfficialSourceHashMatch {
        project: build.project.clone(),
        version: build.version.clone(),
        source_url: build.url.clone(),
        expected_sha256: sha,
    })
}
