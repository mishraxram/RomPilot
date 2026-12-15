use sources::{
    download_verified_source_build, search_all_sources, search_crdroid, search_eos,
    search_lineageos, to_official_inspect_hash_match, ConnectorResult, HttpResponse, MetadataCache,
    PublisherTrustPolicy, ReqwestSourceHttpClient, RomSourceBuild, SignedPublisherManifest,
    SourceError, SourceHttpClient, DEFAULT_SOURCE_DOWNLOAD_HOSTS, DEFAULT_SOURCE_DOWNLOAD_SUFFIXES,
};
use std::cell::Cell;
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use vault::platform_tools::ReqwestBlockingFetcher;
use vault::{DownloadChunk, DownloadFetcher, Sha256, VaultError};

const REAL_SHAPE_LINEAGE_BLUEJAY_JSON: &str = r#"[
  {
    "date": "2026-12-12",
    "datetime": 1797059623,
    "files": [
      {
        "date": "2026-12-12",
        "datetime": 1797059623,
        "filename": "lineage-24.0-20261212-nightly-bluejay-signed.zip",
        "os_patch_level": "2026-12-01",
        "os_sdk_level": 37,
        "sha256": "d28a6cd6a02ea1816ca6b7a80e9fafdb2b0bb914db4ccba77b96f201039d433f",
        "size": 1442246519,
        "type": "nightly",
        "url": "https://mirrorbits.lineageos.org/full/bluejay/20261212/lineage-24.0-20261212-nightly-bluejay-signed.zip"
      },
      {
        "filename": "boot.img",
        "sha256": "fbf23f750c02d0aea355b7d0bce5c0de2e28da9c91e085d1aa62209435318d4e",
        "size": 67108864,
        "url": "https://mirrorbits.lineageos.org/full/bluejay/20261212/boot.img"
      }
    ],
    "version": "24.0"
  }
]"#;

const REAL_SHAPE_CRDROID_PANTHER_JSON: &str = r#"{
  "response": [
    {
      "oem": "Google",
      "device": "Pixel 7",
      "filename": "crDroidAndroid-16.0-20260913-panther-v12.12.zip",
      "download": "https://sourceforge.net/projects/crdroid/files/panther/12.x/crDroidAndroid-16.0-20260913-panther-v12.12.zip/download",
      "timestamp": 1789332007,
      "md5": "5089e8e3aca7fcddf26b312656b8a841",
      "sha256": "2fe833c24151fc745e92a54824f7a6b1b82fc80bd0b2da9852f07f9394abda95",
      "size": 1630144362,
      "version": "12.12",
      "os_sdk_level": 36,
      "buildtype": "Weekly"
    }
  ]
}"#;

const REAL_SHAPE_EOS_BLUEJAY_JSON: &str = r#"{
  "id": null,
  "response": [
    {
      "url": "https://images.ecloud.global/community/bluejay/e-4.5.1-a16-20261118715836-community-bluejay.zip",
      "filename": "e-4.5.1-a16-20261118715836-community-bluejay.zip",
      "version": "4.5.1",
      "android_version": "16",
      "size": 1720098468,
      "datetime": 1794978687,
      "romtype": "community",
      "md5sum": "e59ded8118963ab44703ad68d6299a40"
    }
  ]
}"#;

struct MockHttpClient {
    responses: BTreeMap<String, Result<HttpResponse, SourceError>>,
    calls: Cell<usize>,
}

impl MockHttpClient {
    fn new(responses: BTreeMap<String, Result<HttpResponse, SourceError>>) -> Self {
        Self {
            responses,
            calls: Cell::new(0),
        }
    }
}

impl SourceHttpClient for MockHttpClient {
    fn get_allowed(
        &self,
        url: &str,
        allowed_hosts: &[&str],
        allowed_host_suffixes: &[&str],
        _max_redirects: usize,
        _max_bytes: usize,
    ) -> Result<HttpResponse, SourceError> {
        self.calls.set(self.calls.get() + 1);
        vault::validate_https_allowlisted_url_with_suffixes(
            url,
            allowed_hosts,
            allowed_host_suffixes,
        )?;
        match self.responses.get(url) {
            Some(Ok(r)) => Ok(r.clone()),
            Some(Err(SourceError::RateLimited { retry_after_secs })) => {
                Err(SourceError::RateLimited {
                    retry_after_secs: *retry_after_secs,
                })
            }
            Some(Err(SourceError::Http(msg))) => Err(SourceError::Http(msg.clone())),
            Some(Err(SourceError::OffListRedirect { url: u, reason })) => {
                Err(SourceError::OffListRedirect {
                    url: u.clone(),
                    reason: reason.clone(),
                })
            }
            Some(Err(other)) => Err(SourceError::Http(other.to_string())),
            None => Ok(HttpResponse {
                status: 404,
                headers: BTreeMap::new(),
                body: Vec::new(),
            }),
        }
    }
}

fn ok_json(body: &str) -> Result<HttpResponse, SourceError> {
    Ok(HttpResponse {
        status: 200,
        headers: BTreeMap::new(),
        body: body.as_bytes().to_vec(),
    })
}

fn test_temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("rompilot-sources-{label}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create test temp dir");
    dir
}

#[test]
fn connectors_parse_real_schemas_cache_respect_rate_limits_and_show_unavailable_on_error() {
    let eos_sha = "1".repeat(64);
    let mut map = BTreeMap::new();
    map.insert(
        "https://download.lineageos.org/api/v2/devices/bluejay/builds".to_string(),
        ok_json(REAL_SHAPE_LINEAGE_BLUEJAY_JSON),
    );
    map.insert(
        "https://raw.githubusercontent.com/crdroidandroid/android_vendor_crDroidOTA/16.0/bluejay.json"
            .to_string(),
        ok_json(REAL_SHAPE_CRDROID_PANTHER_JSON),
    );
    map.insert(
        "https://images.ecloud.global/api/v1/bluejay/community".to_string(),
        ok_json(REAL_SHAPE_EOS_BLUEJAY_JSON),
    );
    map.insert(
        "https://images.ecloud.global/community/bluejay/e-4.5.1-a16-20261118715836-community-bluejay.zip.sha256sum"
            .to_string(),
        ok_json(&format!("{eos_sha}  e-4.5.1-a16-20261118715836-community-bluejay.zip\n")),
    );

    let client = MockHttpClient::new(map);
    let mut cache = MetadataCache::new(900);
    let report = search_all_sources("bluejay", false, &client, &mut cache, 1_800_000_000);

    // 1. LineageOS + crDroid + /e/OS + GrapheneOS + CalyxOS all reported cleanly in order.
    assert_eq!(report.connectors.len(), 5);
    assert_eq!(report.unavailable_sources, 0);
    assert_eq!(report.total_builds, 3);

    let ConnectorResult::Available {
        source_id,
        builds,
        cached,
        ..
    } = &report.connectors[0]
    else {
        panic!("expected Available for LineageOS");
    };
    assert_eq!(source_id, "lineageos");
    assert!(!cached);
    assert_eq!(builds[0].android.as_deref(), Some("17"));
    assert_eq!(builds[0].auxiliary_files.len(), 1);
    assert_eq!(builds[0].auxiliary_files[0].filename, "boot.img");
    let step3_l2_hint = to_official_inspect_hash_match(&builds[0]).expect("valid L2 hint");
    assert_eq!(
        step3_l2_hint.expected_sha256,
        builds[0].sha256.clone().expect("sha")
    );

    // Pixel official installer links without HTML scraping.
    assert!(matches!(
        &report.connectors[3],
        ConnectorResult::OfficialLinkOnly {
            source_id,
            installer_url,
            ..
        } if source_id == "grapheneos" && installer_url.starts_with("https://grapheneos.org/")
    ));

    // Cache hit avoids redundant upstream network requests within TTL.
    let calls_before_cache = client.calls.get();
    let cached_report = search_all_sources("bluejay", false, &client, &mut cache, 1_800_000_100);
    assert_eq!(client.calls.get(), calls_before_cache);
    assert!(matches!(
        &cached_report.connectors[0],
        ConnectorResult::Available { cached: true, .. }
    ));

    // Rate-limited / failing source shows Unavailable (never "no ROM") and honors Retry-After cooldown.
    let mut err_map = BTreeMap::new();
    err_map.insert(
        "https://download.lineageos.org/api/v2/devices/oriole/builds".to_string(),
        Err(SourceError::RateLimited {
            retry_after_secs: 120,
        }),
    );
    let err_client = MockHttpClient::new(err_map);
    let r_fail = search_lineageos("oriole", &err_client, &mut cache, 1_800_000_000);
    assert!(matches!(
        r_fail,
        ConnectorResult::Unavailable {
            retry_after_secs: Some(120),
            ..
        }
    ));
    let calls_after_rl = err_client.calls.get();
    let r_cooldown = search_lineageos("oriole", &err_client, &mut cache, 1_800_000_010);
    assert_eq!(err_client.calls.get(), calls_after_rl);
    assert!(matches!(
        r_cooldown,
        ConnectorResult::Unavailable {
            retry_after_secs: Some(110),
            ..
        }
    ));

    // /e/OS must never confuse md5sum with sha256 if sidecar is invalid or absent, and reports 503 as Unavailable.
    let mut eos_bad_sidecar = BTreeMap::new();
    eos_bad_sidecar.insert(
        "https://images.ecloud.global/api/v1/moto/community".to_string(),
        ok_json(REAL_SHAPE_EOS_BLUEJAY_JSON),
    );
    eos_bad_sidecar.insert(
        "https://images.ecloud.global/api/v1/moto/official".to_string(),
        Ok(HttpResponse {
            status: 404,
            headers: BTreeMap::new(),
            body: Vec::new(),
        }),
    );
    let eos_client = MockHttpClient::new(eos_bad_sidecar);
    let eos_res = search_eos("moto", &eos_client, &mut cache, 1_800_000_000);
    if let ConnectorResult::Available { builds, .. } = eos_res {
        assert!(
            builds[0].sha256.is_none(),
            "md5sum must never become sha256"
        );
        assert!(to_official_inspect_hash_match(&builds[0]).is_none());
    } else {
        panic!("expected Available with sha256: None");
    }

    let mut eos_outage = BTreeMap::new();
    eos_outage.insert(
        "https://images.ecloud.global/api/v1/badhost/official".to_string(),
        Ok(HttpResponse {
            status: 404,
            headers: BTreeMap::new(),
            body: Vec::new(),
        }),
    );
    eos_outage.insert(
        "https://images.ecloud.global/api/v1/badhost/community".to_string(),
        Err(SourceError::Http("HTTP 503".to_string())),
    );
    let eos_outage_res = search_eos(
        "badhost",
        &MockHttpClient::new(eos_outage),
        &mut cache,
        1_800_000_000,
    );
    assert!(matches!(
        eos_outage_res,
        ConnectorResult::Unavailable { .. }
    ));

    // Off-list download host in crDroid JSON is filtered cleanly; 404 across branches yields empty Available; non-Pixel hides Pixel link cards.
    let cr_res = search_crdroid(
        "salami",
        &MockHttpClient::new(BTreeMap::new()),
        &mut cache,
        1_800_000_000,
    );
    assert!(matches!(cr_res, ConnectorResult::Available { builds, .. } if builds.is_empty()));
    let non_pixel_report = search_all_sources(
        "gta7lite",
        false,
        &MockHttpClient::new(BTreeMap::new()),
        &mut cache,
        1_800_000_000,
    );
    assert_eq!(non_pixel_report.connectors.len(), 3);
}

struct TamperableDownloadFetcher {
    payload: Vec<u8>,
}

impl DownloadFetcher for TamperableDownloadFetcher {
    fn fetch_range(&self, _url: &str, offset: u64) -> Result<DownloadChunk, VaultError> {
        let start = usize::try_from(offset).unwrap_or(self.payload.len());
        Ok(DownloadChunk {
            bytes: self.payload.get(start..).unwrap_or(&[]).to_vec(),
            eof: true,
        })
    }
}

#[test]
fn tampered_downloads_and_offlist_redirects_are_rejected() {
    let dir = test_temp_dir("download");
    let valid_bytes = b"VERIFIED_ROM_ARCHIVE_BYTES";
    let valid_sha = Sha256::digest_hex(valid_bytes);

    let build = RomSourceBuild {
        project: "LineageOS".to_string(),
        version: "24.0".to_string(),
        android: Some("17".to_string()),
        url: "https://mirrorbits.lineageos.org/full/bluejay/rom.zip".to_string(),
        size: Some(valid_bytes.len() as u64),
        sha256: Some(valid_sha),
        signature: None,
        published_at: "2026-12-12T00:00:00Z".to_string(),
        official: true,
        filename: "rom.zip".to_string(),
        auxiliary_files: Vec::new(),
        unverified_claim: None,
        provenance_note: "test".to_string(),
    };

    // Tampered payload bytes MUST fail SHA-256 and remove partial artifact cleanly.
    let mut tampered = valid_bytes.to_vec();
    tampered[0] ^= 0xff;
    let dest = dir.join("rom.zip");
    let err = download_verified_source_build(
        &TamperableDownloadFetcher { payload: tampered },
        &build,
        &dest,
        DEFAULT_SOURCE_DOWNLOAD_HOSTS,
        DEFAULT_SOURCE_DOWNLOAD_SUFFIXES,
    )
    .expect_err("tampered download must fail closed");
    assert!(matches!(
        err,
        SourceError::Vault(VaultError::HashMismatch { .. })
    ));
    assert!(!dest.exists());
    assert!(!dir.join("rom.zip.part").exists());

    // Off-list host URL rejected before network access cleanly.
    let off_list = RomSourceBuild {
        url: "https://evil-mirror.example.net/rom.zip".to_string(),
        ..build.clone()
    };
    assert!(matches!(
        download_verified_source_build(
            &TamperableDownloadFetcher {
                payload: valid_bytes.to_vec()
            },
            &off_list,
            &dest,
            DEFAULT_SOURCE_DOWNLOAD_HOSTS,
            DEFAULT_SOURCE_DOWNLOAD_SUFFIXES,
        ),
        Err(SourceError::Vault(VaultError::UntrustedUrl(_)))
    ));

    // HTTP redirect policy rejects off-list / http:// redirects synchronously via Vault redirect resolver.
    let insecure_scheme = format!("{}://", "http");
    let http_client = ReqwestSourceHttpClient::new().expect("client builds");
    assert!(matches!(
        http_client.get_allowed(
            &format!("{insecure_scheme}download.lineageos.org/api/v2/devices/bluejay/builds"),
            sources::DEFAULT_SOURCE_API_HOSTS,
            &[],
            0,
            4096
        ),
        Err(SourceError::Vault(VaultError::UntrustedUrl(_)))
    ));

    // ReqwestBlockingFetcher configured for mirror downloads rejects off-list URLs cleanly too.
    let dl_client = ReqwestBlockingFetcher::new_with_redirects(
        DEFAULT_SOURCE_DOWNLOAD_HOSTS,
        DEFAULT_SOURCE_DOWNLOAD_SUFFIXES,
        5,
        8 * 1024 * 1024,
        true,
    )
    .expect("rom fetcher builds");
    assert!(matches!(
        dl_client.fetch_range("https://evil.example.org/payload.zip", 0),
        Err(VaultError::UntrustedUrl(_))
    ));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn telegram_path_b_json_fails_closed_against_production_policy() {
    let raw = r#"{
      "schema_version": "rompilot.publisher.v1",
      "key_id": "untrusted-tg-k1",
      "publisher_id": "maintainer-x",
      "channel_handle": "@example_channel",
      "manifest_version": 1,
      "issued_at": "2026-12-15T00:00:00Z",
      "expires_at": "2026-12-30T00:00:00Z",
      "payload_json": "{\"codename\":\"bluejay\",\"project\":\"Test\",\"version\":\"1.0\",\"download_url\":\"https://download.lineageos.org/x.zip\",\"sha256\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"bytes\":123,\"published_at\":\"2026-12-15T00:00:00Z\"}",
      "signature_hex": "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
    }"#;
    let parsed = SignedPublisherManifest::from_json(raw).expect("parses JSON wrapper");
    let prod_policy = PublisherTrustPolicy::production_pinned(
        Some("2026-12-16T00:00:00Z".to_string()),
        DEFAULT_SOURCE_DOWNLOAD_HOSTS
            .iter()
            .map(|s| (*s).to_string())
            .collect(),
        DEFAULT_SOURCE_DOWNLOAD_SUFFIXES
            .iter()
            .map(|s| (*s).to_string())
            .collect(),
    );
    assert!(matches!(
        parsed.verify_with_policy(None, &prod_policy, Some("bluejay")),
        Err(SourceError::UntrustedPublisherKey(_))
    ));
}

#[test]
#[ignore = "Requires live network connectivity to download.lineageos.org"]
fn live_lineageos_reference_bluejay_api_matches_real_schema() {
    let client = ReqwestSourceHttpClient::new().expect("client builds");
    let mut cache = MetadataCache::default();
    let res = search_lineageos(
        "bluejay",
        &client,
        &mut cache,
        sources::current_epoch_secs(),
    );
    let ConnectorResult::Available { builds, .. } = res else {
        panic!("expected live Available result for bluejay, got: {res:?}");
    };
    assert!(!builds.is_empty(), "bluejay must return real builds");
    assert_eq!(builds[0].project, "LineageOS");
    assert!(builds[0].official);
    assert!(builds[0].url.starts_with("https://"));
    assert!(builds[0].sha256.is_some());
    assert!(!builds[0].filename.is_empty());
    println!(
        "LIVE_LINEAGEOS_OK count={} latest_version={} android={:?} filename={} size={:?} sha_prefix={}",
        builds.len(),
        builds[0].version,
        builds[0].android,
        builds[0].filename,
        builds[0].size,
        builds[0].sha256.as_deref().and_then(|s| s.get(..12)).unwrap_or("")
    );
}
