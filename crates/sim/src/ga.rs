use crate::{next_ephemeral_sim_seed, run_sim_public_beta_suite, SIM_TOKEN_COUNTER};
use probe::{evaluate_ga_readiness, GaReadinessInput, GaReadinessReport};
use registry::{
    parse_stable_recipe_json, BootloaderUnlockMethod, DeviceFamily, DeviceRecipe,
    EphemeralSigningKey, HardwareAttestation, PinnedVerifyingKey, RecipeActionKind, Registry,
    RegistryCompatibilityReport, RegistryError, RegistryTrustPolicy, RomEntry,
    SignedRegistryBundle, UnlockPolicy, VariantConstraints, STABLE_REGISTRY_FORMAT_VERSION,
};
use serde::Serialize;
use std::cell::RefCell;
use std::path::Path;
use std::sync::atomic::Ordering;
use vault::{
    stage_verified_update_download, verify_signed_update_manifest, DownloadChunk, DownloadFetcher,
    Sha256, SignedUpdateManifest, UpdateArtifactEntry, UpdateChannel, UpdatePayload,
    UpdatePlatform, UpdateTrustPolicy, VaultError, VerifiedUpdatePlan,
    DEFAULT_ALLOWED_UPDATE_HOSTS,
};

/// Single verification gate executed by [`run_sim_ga_readiness_suite`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SimGaCheckResult {
    pub id: String,
    pub passed: bool,
    pub detail: String,
}

/// Complete `v1.0 General Availability` simulator verification summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SimGaReadinessReport {
    pub registry_report: RegistryCompatibilityReport,
    pub verified_update_plan: VerifiedUpdatePlan,
    pub ga_report: GaReadinessReport,
    pub checks: Vec<SimGaCheckResult>,
    pub registry_v1_compat_verified: bool,
    pub signed_updater_verified: bool,
    pub updater_adversarial_gates_verified: bool,
    pub beta_zero_brick_gate_enforced: bool,
    pub staged_update_verified: bool,
    pub simulator_ga_passed: bool,
    pub hardware_tested_units: u32,
    pub external_audit_completed: bool,
    pub production_ga_ready: bool,
    pub summary: String,
}

struct SimUpdateFetcher {
    installer_bytes: Vec<u8>,
    drop_once: RefCell<bool>,
}

impl DownloadFetcher for SimUpdateFetcher {
    fn fetch_range(&self, _url: &str, offset: u64) -> Result<DownloadChunk, VaultError> {
        let start = offset as usize;
        if start >= self.installer_bytes.len() {
            return Ok(DownloadChunk {
                bytes: Vec::new(),
                eof: true,
            });
        }
        if *self.drop_once.borrow() && start > 0 {
            *self.drop_once.borrow_mut() = false;
            return Err(VaultError::DownloadFailed(
                "simulated drop during update".to_string(),
            ));
        }
        let end = (start + 32).min(self.installer_bytes.len());
        Ok(DownloadChunk {
            bytes: self.installer_bytes[start..end].to_vec(),
            eof: end == self.installer_bytes.len(),
        })
    }
}

fn sim_ga_recipe(codename: &str, format_version: Option<&str>) -> DeviceRecipe {
    DeviceRecipe {
        format_version: format_version.map(ToString::to_string),
        codename: codename.to_string(),
        models: vec![format!("RomPilot GA Sim ({codename})")],
        skus: vec!["SIM-GA".to_string()],
        roms: vec![RomEntry {
            project: "LineageOS".to_string(),
            version: "24.0-sim-ga".to_string(),
            sha256: "d".repeat(64),
            min_anti_rollback: Some(2),
            archive_filename: None,
            archive_bytes: None,
            boot_partitions: Vec::new(),
        }],
        actions: vec![
            RecipeActionKind::UnlockGuidance,
            RecipeActionKind::FlashPartition,
            RecipeActionKind::VerifyBoot,
        ],
        unlock_policy: UnlockPolicy::Allowed,
        stock_restore: None,
        family: DeviceFamily::Pixel,
        unlock_method: BootloaderUnlockMethod::FastbootFlashingUnlock,
        variant_constraints: VariantConstraints::default(),
        hardware_attestation: HardwareAttestation::default(),
    }
}

/// Exercises all `v1.0 GA` software invariants in the simulator (`crates/sim`):
/// - Stable `1.0.0` registry compatibility & `v0.x` backwards compatibility + `2.0.0` refusal
/// - Pure-Rust Ed25519 + SHA-256 signature-verified auto-update with anti-rollback,
///   prerelease blocking, HTTPS host allowlist, cross-protocol isolation, and `0700` TOCTOU staging
/// - Final beta-window zero-brick exit gate (passes on `100/100` sim runs; fails closed if a brick appears)
/// - Honest reporting: `hardware_tested_units == 0`, `external_audit_completed == false`,
///   `production_ga_ready == false` until real hardware beta runs & external audit conclude.
pub fn run_sim_ga_readiness_suite() -> Result<SimGaReadinessReport, String> {
    let seq = SIM_TOKEN_COUNTER.fetch_add(1, Ordering::Relaxed);
    let root_dir =
        std::env::temp_dir().join(format!("rompilot-sim-ga-{}-{seq}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root_dir);
    std::fs::create_dir_all(&root_dir).map_err(|e| e.to_string())?;

    let result = run_sim_ga_in_dir(&root_dir);
    let _ = std::fs::remove_dir_all(&root_dir);
    result
}

fn run_sim_ga_in_dir(root_dir: &Path) -> Result<SimGaReadinessReport, String> {
    // 1. Stable registry format 1.0.0 + v0.x backwards compatibility + breaking v2 refusal.
    let reg_signer = EphemeralSigningKey::from_seed(next_ephemeral_sim_seed());
    let v1_recipe = sim_ga_recipe("sim-ga-v1", Some(STABLE_REGISTRY_FORMAT_VERSION));
    let v0_legacy = sim_ga_recipe("sim-ga-v0", None);
    let reg_bundle = SignedRegistryBundle::sign_with_metadata(
        "sim-ga-registry-key",
        "2026-12-15T00:00:00Z",
        10,
        Some("2028-01-01T00:00:00Z".to_string()),
        &[v1_recipe, v0_legacy],
        &reg_signer,
    )
    .map_err(|e| e.to_string())?;
    let reg_json = reg_bundle.to_pretty_json().map_err(|e| e.to_string())?;
    let reg_policy = RegistryTrustPolicy {
        pinned_keys: vec![PinnedVerifyingKey {
            key_id: "sim-ga-registry-key".to_string(),
            verifying_key_hex: reg_signer.verifying_key().to_hex(),
        }],
        revoked_key_ids: Vec::new(),
        min_bundle_version: 10,
        min_issued_at_utc: Some("2026-12-14T00:00:00Z".to_string()),
        current_time_utc: Some("2026-12-15T12:00:00Z".to_string()),
        allow_unpinned_custom_key: false,
    };
    let registry_report =
        Registry::inspect_signed_bundle_compatibility(&reg_json, None, &reg_policy)
            .map_err(|e| e.to_string())?;

    let mut v2_recipe = sim_ga_recipe("sim-ga-v2", Some("1.0.0"));
    v2_recipe.format_version = Some("2.0.0".to_string());
    let v2_rejected = matches!(
        v2_recipe.validate(),
        Err(RegistryError::UnsupportedSchemaFormat(ref s)) if s == "2.0.0"
    );
    let legacy_json = "{\"codename\":\"sim-legacy\",\"models\":[\"Legacy\"],\"skus\":[],\"roms\":[],\"actions\":[\"UnlockGuidance\"]}";
    let legacy_parsed = parse_stable_recipe_json(legacy_json)
        .map(|r| r.format_version.is_none())
        .unwrap_or(false);
    let registry_v1_compat_verified = registry_report.recipes_count == 2
        && registry_report.versioned_recipes_count == 1
        && registry_report.legacy_unversioned_recipes_count == 1
        && registry_report.backwards_compatible
        && v2_rejected
        && legacy_parsed;

    // 2. Signature-verified auto-update positive path + resumable download + 0700 TOCTOU stage.
    let upd_signer = EphemeralSigningKey::from_seed(next_ephemeral_sim_seed());
    let installer_bytes = b"ROMPILOT_GA_VERIFIED_INSTALLER_1.0.0_PAYLOAD".to_vec();
    let digest = Sha256::digest_hex(&installer_bytes);
    let payload = UpdatePayload {
        release_notes_url: Some(
            "https://github.com/virtual-atharvv/RomPilot/releases/tag/v1.0.0".to_string(),
        ),
        summary: "RomPilot v1.0.0 GA with frozen registry format and signed updater.".to_string(),
        artifacts: vec![
            UpdateArtifactEntry {
                platform: UpdatePlatform::Linux,
                filename: "RomPilot_1.0.0_amd64.AppImage".to_string(),
                url: "https://github.com/virtual-atharvv/RomPilot/releases/download/v1.0.0/RomPilot_1.0.0_amd64.AppImage".to_string(),
                sha256: digest.clone(),
                bytes: installer_bytes.len() as u64,
            },
            UpdateArtifactEntry {
                platform: UpdatePlatform::MacOs,
                filename: "RomPilot_1.0.0_universal.dmg".to_string(),
                url: "https://github.com/virtual-atharvv/RomPilot/releases/download/v1.0.0/RomPilot_1.0.0_universal.dmg".to_string(),
                sha256: digest.clone(),
                bytes: installer_bytes.len() as u64,
            },
            UpdateArtifactEntry {
                platform: UpdatePlatform::Windows,
                filename: "RomPilot_1.0.0_x64-setup.exe".to_string(),
                url: "https://github.com/virtual-atharvv/RomPilot/releases/download/v1.0.0/RomPilot_1.0.0_x64-setup.exe".to_string(),
                sha256: digest,
                bytes: installer_bytes.len() as u64,
            },
        ],
    };

    let manifest = SignedUpdateManifest::sign_with(
        "sim-ga-updater-key",
        "2026-12-15T00:00:00Z",
        Some("2028-01-01T00:00:00Z".to_string()),
        5,
        UpdateChannel::Stable,
        "1.0.0",
        &payload,
        DEFAULT_ALLOWED_UPDATE_HOSTS,
        &upd_signer,
    )
    .map_err(|e| e.to_string())?;
    let manifest_json = manifest.to_pretty_json().map_err(|e| e.to_string())?;

    let upd_policy = UpdateTrustPolicy {
        pinned_keys: vec![PinnedVerifyingKey {
            key_id: "sim-ga-updater-key".to_string(),
            verifying_key_hex: upd_signer.verifying_key().to_hex(),
        }],
        revoked_key_ids: Vec::new(),
        current_app_version: "0.0.1".to_string(),
        min_manifest_version: 5,
        target_platform: UpdatePlatform::current_host(),
        allowed_hosts: DEFAULT_ALLOWED_UPDATE_HOSTS
            .iter()
            .map(|h| (*h).to_string())
            .collect(),
        allow_prerelease: false,
        current_time_utc: Some("2026-12-15T12:00:00Z".to_string()),
        allow_unpinned_custom_key: false,
    };

    let verified_update_plan = verify_signed_update_manifest(&manifest_json, None, &upd_policy)
        .map_err(|e| e.to_string())?;
    let signed_updater_verified = verified_update_plan.needs_user_confirmation
        && verified_update_plan.app_version == "1.0.0"
        && verified_update_plan.manifest_version == 5;

    let fetcher = SimUpdateFetcher {
        installer_bytes: installer_bytes.clone(),
        drop_once: RefCell::new(true),
    };
    let drop_returned_err = stage_verified_update_download(
        &fetcher,
        &verified_update_plan,
        DEFAULT_ALLOWED_UPDATE_HOSTS,
        root_dir,
    )
    .is_err();
    let staged = stage_verified_update_download(
        &fetcher,
        &verified_update_plan,
        DEFAULT_ALLOWED_UPDATE_HOSTS,
        root_dir,
    )
    .map_err(|e| e.to_string())?;
    let staged_update_verified = drop_returned_err
        && staged.resumed_from_bytes > 0
        && staged.needs_user_confirmation
        && staged.stage.bytes() == installer_bytes.len() as u64
        && std::fs::read(staged.stage.path())
            .map(|b| b == installer_bytes)
            .unwrap_or(false);

    // 3. Adversarial updater rejections (tampered, revoked, downgrade, beta-on-stable, expired, bad host, cross-domain).
    let mut tampered = manifest.clone();
    tampered.payload_json = "{}".to_string();
    let tampered_rejected = matches!(
        verify_signed_update_manifest(
            &tampered.to_pretty_json().map_err(|e| e.to_string())?,
            None,
            &upd_policy
        ),
        Err(VaultError::UpdateSignatureInvalid)
    );

    let mut revoked_policy = upd_policy.clone();
    revoked_policy.revoked_key_ids = vec!["sim-ga-updater-key".to_string()];
    let revoked_rejected = matches!(
        verify_signed_update_manifest(&manifest_json, None, &revoked_policy),
        Err(VaultError::UpdateUntrustedKey(_))
    );

    let mut downgrade_policy = upd_policy.clone();
    downgrade_policy.current_app_version = "1.0.0".to_string();
    let downgrade_rejected = matches!(
        verify_signed_update_manifest(&manifest_json, None, &downgrade_policy),
        Err(VaultError::UpdateReplayOrDowngrade(_))
    );

    let beta_manifest = SignedUpdateManifest::sign_with(
        "sim-ga-updater-key",
        "2026-12-15T00:00:00Z",
        None,
        6,
        UpdateChannel::Beta,
        "1.1.0-beta.1",
        &payload,
        DEFAULT_ALLOWED_UPDATE_HOSTS,
        &upd_signer,
    )
    .map_err(|e| e.to_string())?;
    let prerelease_rejected = matches!(
        verify_signed_update_manifest(
            &beta_manifest.to_pretty_json().map_err(|e| e.to_string())?,
            None,
            &upd_policy
        ),
        Err(VaultError::UpdateReplayOrDowngrade(_))
    );

    let mut expired_policy = upd_policy;
    expired_policy.current_time_utc = Some("2029-01-01T00:00:00Z".to_string());
    let expired_rejected = matches!(
        verify_signed_update_manifest(&manifest_json, None, &expired_policy),
        Err(VaultError::UpdateReplayOrDowngrade(_))
    );

    let mut bad_url = payload;
    bad_url.artifacts[0].url = "http://download.lineageos.org/insecure-http.AppImage".to_string();
    let insecure_url_rejected = matches!(
        SignedUpdateManifest::sign_with(
            "sim-ga-updater-key",
            "2026-12-15T00:00:00Z",
            None,
            7,
            UpdateChannel::Stable,
            "1.0.1",
            &bad_url,
            DEFAULT_ALLOWED_UPDATE_HOSTS,
            &upd_signer,
        ),
        Err(VaultError::UntrustedUrl(_))
    );

    let cross_domain_rejected = verify_signed_update_manifest(
        &reg_json,
        None,
        &UpdateTrustPolicy {
            pinned_keys: vec![PinnedVerifyingKey {
                key_id: "sim-ga-registry-key".to_string(),
                verifying_key_hex: reg_signer.verifying_key().to_hex(),
            }],
            allow_unpinned_custom_key: false,
            ..UpdateTrustPolicy::default()
        },
    )
    .is_err();

    let updater_adversarial_gates_verified = tampered_rejected
        && revoked_rejected
        && downgrade_rejected
        && prerelease_rejected
        && expired_rejected
        && insecure_url_rejected
        && cross_domain_rejected;

    // 4. Final beta window zero-brick gate (positive + adversarial injected brick).
    let beta_suite = run_sim_public_beta_suite(100)?;
    let ga_report = evaluate_ga_readiness(&GaReadinessInput {
        beta_report: beta_suite.ledger_report.clone(),
        registry_format_stable: registry_v1_compat_verified,
        registry_format_version: STABLE_REGISTRY_FORMAT_VERSION.to_string(),
        auto_update_signature_verified: signed_updater_verified
            && updater_adversarial_gates_verified
            && staged_update_verified,
        external_audit_completed: false,
        signing_secrets_configured: false,
    });

    let mut bricked_ledger = beta_suite.ledger_report;
    bricked_ledger.unrecovered_failures = 1;
    bricked_ledger.p0_incident_triggered = true;
    let brick_refusal = evaluate_ga_readiness(&GaReadinessInput {
        beta_report: bricked_ledger,
        registry_format_stable: true,
        registry_format_version: STABLE_REGISTRY_FORMAT_VERSION.to_string(),
        auto_update_signature_verified: true,
        external_audit_completed: true,
        signing_secrets_configured: true,
    });
    let beta_zero_brick_gate_enforced = ga_report.zero_unrecovered_bricks
        && ga_report.software_gates_passed
        && !ga_report.production_ga_ready
        && !brick_refusal.zero_unrecovered_bricks
        && !brick_refusal.software_gates_passed
        && !brick_refusal.production_ga_ready;

    let checks = vec![
        SimGaCheckResult {
            id: "registry-v1-compat".to_string(),
            passed: registry_v1_compat_verified,
            detail: "Verified rompilot.registry.v1 mixed 1.0.0 + legacy v0.x bundle and rejected breaking 2.0.0 schema.".to_string(),
        },
        SimGaCheckResult {
            id: "signed-updater-stage".to_string(),
            passed: signed_updater_verified && staged_update_verified,
            detail: "Verified domain-separated Ed25519 manifest, resumed chunked download, SHA-256 check, and 0700 TOCTOU stage.".to_string(),
        },
        SimGaCheckResult {
            id: "updater-adversarial".to_string(),
            passed: updater_adversarial_gates_verified,
            detail: "Rejected tampered payload, revoked key, SemVer downgrade, Beta channel leak, expired manifest, HTTP URL, and cross-domain bundle.".to_string(),
        },
        SimGaCheckResult {
            id: "beta-zero-brick-gate".to_string(),
            passed: beta_zero_brick_gate_enforced,
            detail: "Passed 100/100 simulator beta runs with 0 unrecovered bricks, failed closed on injected brick, and preserved hardware_tested_units == 0.".to_string(),
        },
    ];

    let simulator_ga_passed = registry_v1_compat_verified
        && signed_updater_verified
        && staged_update_verified
        && updater_adversarial_gates_verified
        && beta_zero_brick_gate_enforced
        && ga_report.hardware_tested_units == 0
        && !ga_report.production_ga_ready;

    let summary = format!(
        "v1.0 GA simulator checks {}/{} passed (registry 1.0.0 + updater Ed25519/SHA-256 + 100-run zero-brick gate); production_ga_ready: {} (0/100 real beta units tested, external audit pending).",
        checks.iter().filter(|c| c.passed).count(),
        checks.len(),
        ga_report.production_ga_ready,
    );

    Ok(SimGaReadinessReport {
        registry_report,
        verified_update_plan,
        ga_report,
        checks,
        registry_v1_compat_verified,
        signed_updater_verified,
        updater_adversarial_gates_verified,
        beta_zero_brick_gate_enforced,
        staged_update_verified,
        simulator_ga_passed,
        hardware_tested_units: 0,
        external_audit_completed: false,
        production_ga_ready: false,
        summary,
    })
}

#[cfg(test)]
mod tests {
    use super::run_sim_ga_readiness_suite;

    #[test]
    fn ga_readiness_suite_passes_all_software_and_adversarial_gates_honestly() {
        let report = run_sim_ga_readiness_suite().expect("v1.0 GA sim suite succeeds");
        assert!(report.simulator_ga_passed);
        assert!(report.registry_v1_compat_verified);
        assert!(report.signed_updater_verified);
        assert!(report.updater_adversarial_gates_verified);
        assert!(report.beta_zero_brick_gate_enforced);
        assert!(report.staged_update_verified);
        assert_eq!(report.checks.len(), 4);
        assert!(report.checks.iter().all(|c| c.passed));
        assert_eq!(report.hardware_tested_units, 0);
        assert!(!report.external_audit_completed);
        assert!(!report.production_ga_ready);
        assert!(!report.ga_report.production_ga_ready);
        assert_eq!(report.ga_report.beta_window_opt_in_runs, 100);
        assert_eq!(report.ga_report.beta_window_unrecovered_bricks, 0);
    }
}
