//! Hardened HTTPS client enforcing exact host allowlists, redirect allowlists, bounded reads, and rate limits.

use crate::SourceError;
use reqwest::blocking::Client;
use reqwest::header::LOCATION;
use reqwest::redirect::Policy;
use std::collections::BTreeMap;
use std::io::Read;
use std::time::Duration;
use vault::platform_tools::resolve_allowlisted_redirect;
use vault::validate_https_allowlisted_url_with_suffixes;

/// Maximum metadata JSON or checksum text response size accepted from a ROM source connector (4 MiB).
pub const MAX_FEED_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
/// Maximum HTTP redirect hops followed for allowlisted mirror downloads.
pub const MAX_SOURCE_REDIRECT_HOPS: usize = 5;

/// Allowlisted HTTPS API hosts for metadata discovery connectors.
pub const DEFAULT_SOURCE_API_HOSTS: &[&str] = &[
    "download.lineageos.org",
    "raw.githubusercontent.com",
    "images.ecloud.global",
];

/// Allowlisted HTTPS download hosts for official builds and verified CDN mirrors.
pub const DEFAULT_SOURCE_DOWNLOAD_HOSTS: &[&str] = &[
    "download.lineageos.org",
    "mirrorbits.lineageos.org",
    "mirrors.ocf.berkeley.edu",
    "mirror.accum.se",
    "mirror.kumi.systems",
    "lineageos.tetaneutral.net",
    "ftp.fau.de",
    "mirrors.dotsrc.org",
    "lineageos.mirror.karneval.cz",
    "mirror.selfnet.de",
    "sourceforge.net",
    "downloads.sourceforge.net",
    "images.ecloud.global",
];

/// Explicit leading-dot subdomain suffixes allowed when resolving SourceForge mirror redirects.
pub const DEFAULT_SOURCE_DOWNLOAD_SUFFIXES: &[&str] = &[".dl.sourceforge.net"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

/// HTTP GET abstraction allowing deterministic offline unit/redirect/tamper testing without live sockets.
pub trait SourceHttpClient {
    fn get_allowed(
        &self,
        url: &str,
        allowed_hosts: &[&str],
        allowed_host_suffixes: &[&str],
        max_redirects: usize,
        max_bytes: usize,
    ) -> Result<HttpResponse, SourceError>;
}

/// Real blocking HTTPS client with `https_only(true)`, manual redirect hop allowlisting, and timeouts.
#[derive(Debug, Clone)]
pub struct ReqwestSourceHttpClient {
    client: Client,
}

impl ReqwestSourceHttpClient {
    pub fn new() -> Result<Self, SourceError> {
        let client = Client::builder()
            .https_only(true)
            .redirect(Policy::none())
            .connect_timeout(Duration::from_secs(12))
            .timeout(Duration::from_secs(30))
            .user_agent("RomPilot/0.0.1 (Read-Only Source Connector)")
            .build()
            .map_err(|err| {
                SourceError::Http(format!("HTTP client initialization failed: {err}"))
            })?;
        Ok(Self { client })
    }
}

fn parse_retry_after_secs(headers: &BTreeMap<String, String>) -> Option<u64> {
    headers
        .get("retry-after")
        .and_then(|v| v.trim().parse::<u64>().ok())
        .map(|s| s.clamp(1, 3600))
}

impl SourceHttpClient for ReqwestSourceHttpClient {
    fn get_allowed(
        &self,
        url: &str,
        allowed_hosts: &[&str],
        allowed_host_suffixes: &[&str],
        max_redirects: usize,
        max_bytes: usize,
    ) -> Result<HttpResponse, SourceError> {
        validate_https_allowlisted_url_with_suffixes(url, allowed_hosts, allowed_host_suffixes)?;

        let mut current = url.to_string();
        let mut hops = 0usize;

        let resp = loop {
            validate_https_allowlisted_url_with_suffixes(
                &current,
                allowed_hosts,
                allowed_host_suffixes,
            )?;
            let https_rest = current
                .strip_prefix("https://")
                .ok_or_else(|| SourceError::UntrustedUrl(current.clone()))?;
            let canonical_https = format!("https://{https_rest}");

            let resp = self
                .client
                .get(&canonical_https)
                .send()
                .map_err(|err| SourceError::Http(format!("HTTPS request failed: {err}")))?;
            let status = resp.status();

            if status.is_redirection() {
                if hops >= max_redirects {
                    return Err(SourceError::OffListRedirect {
                        url: current,
                        reason: format!("exceeded max redirects ({max_redirects})"),
                    });
                }
                let loc = resp
                    .headers()
                    .get(LOCATION)
                    .and_then(|v| v.to_str().ok())
                    .ok_or_else(|| SourceError::OffListRedirect {
                        url: current.clone(),
                        reason: "redirect missing Location header".to_string(),
                    })?;
                current = resolve_allowlisted_redirect(
                    &current,
                    loc,
                    allowed_hosts,
                    allowed_host_suffixes,
                )
                .map_err(|err| SourceError::OffListRedirect {
                    url: loc.to_string(),
                    reason: err.to_string(),
                })?;
                hops += 1;
                continue;
            }
            break resp;
        };

        let status = resp.status().as_u16();
        let mut headers = BTreeMap::new();
        for (name, val) in resp.headers() {
            if let Ok(s) = val.to_str() {
                headers.insert(name.as_str().to_ascii_lowercase(), s.to_string());
            }
        }

        if status == 429 || status == 503 {
            return Err(SourceError::RateLimited {
                retry_after_secs: parse_retry_after_secs(&headers).unwrap_or(60),
            });
        }

        if let Some(len) = resp.content_length() {
            if len > max_bytes as u64 {
                return Err(SourceError::Http(format!(
                    "response content-length {len} exceeds feed cap {max_bytes}"
                )));
            }
        }

        let mut limited = resp.take((max_bytes as u64).saturating_add(1));
        let mut body = Vec::new();
        limited.read_to_end(&mut body).map_err(|err| {
            SourceError::Http(format!("failed reading HTTPS response body: {err}"))
        })?;
        if body.len() > max_bytes {
            return Err(SourceError::Http(format!(
                "response body exceeds feed cap {max_bytes} bytes"
            )));
        }

        Ok(HttpResponse {
            status,
            headers,
            body,
        })
    }
}
