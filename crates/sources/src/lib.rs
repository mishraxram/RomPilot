#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

//! Step 4 ("ROM sources"): official build discovery, allowlisted redirects, caching,
//! resumable SHA-256 verified downloads, and Telegram Path B signed maintainer manifests.
//!
//! Connectors strictly **discover** and fetch builds; Step 3 (`crates/inspect`) decides trust.

pub mod cache;
pub mod connectors;
pub mod contract;
pub mod http_client;
pub mod telegram_path_b;

pub use cache::{current_epoch_secs, epoch_secs_to_iso_utc, MetadataCache, DEFAULT_CACHE_TTL_SECS};
pub use connectors::{
    is_known_pixel_codename, pixel_official_installer_links, sanitize_codename, search_all_sources,
    search_crdroid, search_eos, search_lineageos,
};
pub use contract::{
    to_official_inspect_hash_match, AggregatedSearchReport, AuxiliaryArtifact, ConnectorResult,
    RomSourceBuild,
};
pub use http_client::{
    HttpResponse, ReqwestSourceHttpClient, SourceHttpClient, DEFAULT_SOURCE_API_HOSTS,
    DEFAULT_SOURCE_DOWNLOAD_HOSTS, DEFAULT_SOURCE_DOWNLOAD_SUFFIXES, MAX_FEED_RESPONSE_BYTES,
    MAX_SOURCE_REDIRECT_HOPS,
};
pub use telegram_path_b::{
    validate_no_telegram_scraping_url, validate_publisher_payload, PublisherPayload,
    PublisherTrustPolicy, SignedPublisherManifest, VerifiedPublisherManifest,
    PUBLISHER_MANIFEST_DOMAIN_TAG, PUBLISHER_MANIFEST_SCHEMA_VERSION,
};

use std::path::Path;
use thiserror::Error;
use vault::{
    resumable_download_and_verify, DownloadFetcher, DownloadSpec, VaultError, VerifiedArtifact,
};

#[derive(Debug, Error)]
pub enum SourceError {
    #[error("invalid device codename '{0}'")]
    InvalidCodename(String),
    #[error("untrusted non-HTTPS or non-allowlisted URL: {0}")]
    UntrustedUrl(String),
    #[error("off-list HTTP redirect rejected ({url}): {reason}")]
    OffListRedirect { url: String, reason: String },
    #[error("HTTP discovery error: {0}")]
    Http(String),
    #[error("upstream rate limit exceeded (retry after {retry_after_secs}s)")]
    RateLimited { retry_after_secs: u64 },
    #[error("HTML/Telegram scraping prohibited: {0}")]
    ScrapingForbidden(String),
    #[error("invalid Telegram Path B publisher manifest: {0}")]
    InvalidPublisherManifest(String),
    #[error("Telegram Path B publisher signature invalid")]
    InvalidPublisherSignature,
    #[error("publisher signing key '{0}' is untrusted or unpinned")]
    UntrustedPublisherKey(String),
    #[error("publisher signing key '{0}' has been revoked")]
    PublisherKeyRevoked(String),
    #[error("publisher manifest expired or invalid validity window: {0}")]
    PublisherManifestExpired(String),
    #[error("download verification failed: {0}")]
    Vault(#[from] VaultError),
}

/// Resumable download into `<dest>.part` rejecting HTTP downgrades, off-list redirects, and corrupted hashes.
pub fn download_verified_source_build(
    fetcher: &dyn DownloadFetcher,
    build: &RomSourceBuild,
    dest: &Path,
    allowed_hosts: &[&str],
    allowed_host_suffixes: &[&str],
) -> Result<VerifiedArtifact, SourceError> {
    let expected_sha = build.sha256.as_deref().ok_or_else(|| {
        SourceError::Vault(VaultError::HashMismatch {
            expected: "64-char SHA-256 digest from discovered source".to_string(),
            actual: "none".to_string(),
        })
    })?;
    let expected_bytes = build.size.unwrap_or(0);
    let spec = DownloadSpec::new_with_suffixes(
        build.url.clone(),
        allowed_hosts,
        allowed_host_suffixes,
        expected_sha.to_string(),
        expected_bytes,
    )?;
    Ok(resumable_download_and_verify(fetcher, &spec, dest)?)
}
