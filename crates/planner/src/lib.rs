#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

use inspect::TrustLevel;
use probe::DeviceProfile;
use registry::RecipeActionKind;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use thiserror::Error;
use verdict::{OracleAssessment, Verdict};

/// Plain-language data-erasure consent statement required before destructive planning (S12).
pub const ERASURE_CONSENT_STATEMENT: &str =
    "I understand that unlocking the bootloader and flashing a custom ROM erases all apps, settings, and user files on this phone, and that RomPilot backs up media/shared files only.";

/// Typed confirmation phrase required to opt into the Expert lane for an `L1 Fits, unknown origin` file (D-011).
pub const EXPERT_LANE_CONFIRMATION_PHRASE: &str = "I ACCEPT UNVERIFIED ROM RISK";

/// Typed action carried by a [`PlanStep`]; never contains shell commands (S11).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PlanAction {
    VerifyPreflight,
    RequireUserUnlockConfirm,
    VerifyStockRestore,
    FlashVerifiedRom,
    VerifyBoot,
}

/// Single safety-gated step inside a [`FlashPlan`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanStep {
    pub id: String,
    pub action: PlanAction,
    pub preconditions: Vec<String>,
    pub postcondition: String,
    pub on_failure: String,
    pub needs_user: bool,
    pub destructive: bool,
    pub interrupt_safe: bool,
}

/// Ordered flashing plan generated only after a `Supported` [`Verdict`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlashPlan {
    pub codename: String,
    pub steps: Vec<PlanStep>,
}

/// Errors returned when a plan cannot be safely constructed.
#[derive(Debug, Error)]
pub enum PlannerError {
    #[error("cannot build flash plan for verdict '{verdict_kind}'")]
    NotSupported { verdict_kind: String },
    #[error("cannot build flash plan without a signature-verified registry")]
    UnverifiedRegistry,
    #[error("explicit plain-language data erasure consent is required before planning (S12)")]
    ConsentRequired,
    #[error("battery below 60% minimum threshold for safe flashing (S5)")]
    InsufficientBattery,
    #[error("missing or invalid SHA-256 digest for {0}")]
    InvalidArtifactDigest(&'static str),
    #[error("trust level '{trust_label}' cannot be used in guided installs (invariant S3, D-011)")]
    TrustLevelBlocked { trust_label: String },
    #[error("plan safety invariant violated: {0}")]
    InvariantViolation(String),
}

/// Builds a safety-gated [`FlashPlan`] when `verdict` is [`Verdict::Supported`].
pub fn build_plan(profile: &DeviceProfile, verdict: &Verdict) -> Result<FlashPlan, PlannerError> {
    if !matches!(verdict, Verdict::Supported { .. }) {
        return Err(PlannerError::NotSupported {
            verdict_kind: verdict.kind_label().to_string(),
        });
    }

    let mut steps = vec![
        PlanStep {
            id: "preflight".to_string(),
            action: PlanAction::VerifyPreflight,
            preconditions: vec![
                "USB connection is active".to_string(),
                "Battery level is at least 60%".to_string(),
                "Host disk space is sufficient for stock and ROM images".to_string(),
            ],
            postcondition: "Preflight invariants and device identity confirmed".to_string(),
            on_failure: "Abort plan without altering device state".to_string(),
            needs_user: false,
            destructive: false,
            interrupt_safe: true,
        },
        PlanStep {
            id: "verify-stock-restore".to_string(),
            action: PlanAction::VerifyStockRestore,
            preconditions: vec!["Preflight checks passed".to_string()],
            postcondition: "Verified stock restore image SHA-256 confirmed on disk".to_string(),
            on_failure: "Abort before any destructive step".to_string(),
            needs_user: false,
            destructive: false,
            interrupt_safe: true,
        },
    ];

    if profile.bootloader_unlocked != Some(true) {
        steps.push(PlanStep {
            id: "unlock-confirm".to_string(),
            action: PlanAction::RequireUserUnlockConfirm,
            preconditions: vec![
                "Verified stock restore image present on disk".to_string(),
                "Explicit plain-language data erasure consent recorded".to_string(),
            ],
            postcondition: "Bootloader unlock confirmed on device by user".to_string(),
            on_failure: "Stop plan with bootloader unchanged".to_string(),
            needs_user: true,
            destructive: true,
            interrupt_safe: false,
        });
    }

    steps.push(PlanStep {
        id: "flash-verified-rom".to_string(),
        action: PlanAction::FlashVerifiedRom,
        preconditions: vec![
            "Verified stock restore image present on disk".to_string(),
            "ROM archive SHA-256 matches signed registry entry".to_string(),
            "Explicit plain-language data erasure consent recorded".to_string(),
        ],
        postcondition: "Verified ROM partitions written and checksum verified".to_string(),
        on_failure: "Recover device to verified stock restore image".to_string(),
        needs_user: true,
        destructive: true,
        interrupt_safe: false,
    });

    steps.push(PlanStep {
        id: "verify-boot".to_string(),
        action: PlanAction::VerifyBoot,
        preconditions: vec!["Verified ROM partitions flashed cleanly".to_string()],
        postcondition: "Device boots cleanly into newly installed ROM".to_string(),
        on_failure: "Return to bootloader and run stock recovery".to_string(),
        needs_user: false,
        destructive: false,
        interrupt_safe: true,
    });

    let plan = FlashPlan {
        codename: profile.codename.clone(),
        steps,
    };
    validate_plan_invariants(&plan)?;
    Ok(plan)
}

/// Enforces invariant S3 (D-011): guided installs only accept `L3Verified` or `L2SourceMatched`.
pub fn ensure_guided_trust_level(trust: TrustLevel) -> Result<(), PlannerError> {
    if trust.may_flash_guided() {
        Ok(())
    } else {
        Err(PlannerError::TrustLevelBlocked {
            trust_label: trust.label().to_string(),
        })
    }
}

/// Builds a [`FlashPlan`] after checking Oracle verification, S3/S4 digests, S5 battery, and S12 consent.
pub fn build_verified_plan(
    profile: &DeviceProfile,
    assessment: &OracleAssessment,
    stock_sha256: &str,
    rom_sha256: &str,
    erasure_consent_granted: bool,
) -> Result<FlashPlan, PlannerError> {
    build_verified_plan_for_trust(
        profile,
        assessment,
        stock_sha256,
        rom_sha256,
        TrustLevel::L3Verified,
        erasure_consent_granted,
    )
}

/// Builds a [`FlashPlan`] under amended invariant S3 (D-011), refusing `L0` and `L1` in guided mode.
pub fn build_verified_plan_for_trust(
    profile: &DeviceProfile,
    assessment: &OracleAssessment,
    stock_sha256: &str,
    rom_sha256: &str,
    artifact_trust: TrustLevel,
    erasure_consent_granted: bool,
) -> Result<FlashPlan, PlannerError> {
    ensure_guided_trust_level(artifact_trust)?;

    if !assessment.registry_verified {
        return Err(PlannerError::UnverifiedRegistry);
    }
    if !matches!(assessment.verdict, Verdict::Supported { .. }) {
        return Err(PlannerError::NotSupported {
            verdict_kind: assessment.verdict_kind.clone(),
        });
    }
    if !erasure_consent_granted {
        return Err(PlannerError::ConsentRequired);
    }
    if !matches!(profile.battery_percent, Some(pct) if pct >= 60) {
        return Err(PlannerError::InsufficientBattery);
    }
    if !is_valid_sha256(stock_sha256) {
        return Err(PlannerError::InvalidArtifactDigest("stock restore image"));
    }
    if !is_valid_sha256(rom_sha256) {
        return Err(PlannerError::InvalidArtifactDigest("ROM archive"));
    }

    let Some(recipe) = &assessment.matched_recipe else {
        return Err(PlannerError::UnverifiedRegistry);
    };

    if artifact_trust == TrustLevel::L3Verified {
        let Some(selected_rom) = recipe.roms.iter().find(|rom| rom.sha256 == rom_sha256) else {
            return Err(PlannerError::InvalidArtifactDigest(
                "ROM archive not listed in matched signed recipe",
            ));
        };
        if let Some(req_arb) = selected_rom.min_anti_rollback {
            check_min_anti_rollback(profile.anti_rollback_index, req_arb, "selected ROM (S6)")?;
        }
    }

    if let Some(stock) = &recipe.stock_restore {
        if let Some(stock_arb) = stock.min_anti_rollback {
            check_min_anti_rollback(
                profile.anti_rollback_index,
                stock_arb,
                "stock restore (S4, S6)",
            )?;
        }
    }
    if !recipe.actions.contains(&RecipeActionKind::FlashPartition) {
        return Err(PlannerError::InvariantViolation(
            "matched recipe does not permit FlashPartition action".to_string(),
        ));
    }

    build_plan(profile, &assessment.verdict)
}

fn check_min_anti_rollback(
    current_arb: Option<u64>,
    required_arb: u64,
    context: &str,
) -> Result<(), PlannerError> {
    match current_arb {
        Some(current) if current >= required_arb => Ok(()),
        Some(current) => Err(PlannerError::InvariantViolation(format!(
            "device anti-rollback index ({current}) is below {context} floor ({required_arb})"
        ))),
        None => Err(PlannerError::InvariantViolation(format!(
            "device anti-rollback index is unknown; {context} requires >= {required_arb}"
        ))),
    }
}

/// Verifies structural and ordering safety invariants (S4, S5, S7, S9) on any [`FlashPlan`].
pub fn validate_plan_invariants(plan: &FlashPlan) -> Result<(), PlannerError> {
    if plan.codename.trim().is_empty() {
        return Err(PlannerError::InvariantViolation(
            "plan codename must not be empty".to_string(),
        ));
    }
    if plan.steps.is_empty() {
        return Err(PlannerError::InvariantViolation(
            "plan must contain at least one step".to_string(),
        ));
    }

    let mut seen_ids = BTreeSet::new();
    let mut preflight_idx = None;
    let mut stock_idx = None;
    let mut first_destructive_idx = None;

    for (idx, step) in plan.steps.iter().enumerate() {
        if step.id.trim().is_empty() || !seen_ids.insert(step.id.as_str()) {
            return Err(PlannerError::InvariantViolation(format!(
                "duplicate or empty step id '{}'",
                step.id
            )));
        }
        if step.preconditions.is_empty()
            || step.preconditions.iter().any(|p| p.trim().is_empty())
            || step.postcondition.trim().is_empty()
            || step.on_failure.trim().is_empty()
        {
            return Err(PlannerError::InvariantViolation(format!(
                "step '{}' lacks complete preconditions/postcondition/recovery metadata",
                step.id
            )));
        }
        if step.action == PlanAction::VerifyPreflight && preflight_idx.is_none() {
            preflight_idx = Some(idx);
        }
        if step.action == PlanAction::VerifyStockRestore && stock_idx.is_none() {
            stock_idx = Some(idx);
        }
        if step.destructive && first_destructive_idx.is_none() {
            first_destructive_idx = Some(idx);
        }
    }

    if let Some(destructive_at) = first_destructive_idx {
        match preflight_idx {
            Some(pre) if pre < destructive_at => {}
            _ => {
                return Err(PlannerError::InvariantViolation(
                    "VerifyPreflight must precede the first destructive step (S5)".to_string(),
                ));
            }
        }
        match stock_idx {
            Some(stock) if stock < destructive_at => {}
            _ => {
                return Err(PlannerError::InvariantViolation(
                    "VerifyStockRestore must precede the first destructive step (S4)".to_string(),
                ));
            }
        }
    }

    Ok(())
}

fn is_valid_sha256(digest: &str) -> bool {
    digest.len() == 64
        && digest
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

#[cfg(test)]
mod tests {
    use super::{build_verified_plan, validate_plan_invariants, PlanAction, PlannerError};
    use probe::{DeviceProfile, TransportMode};
    use registry::{
        BootloaderUnlockMethod, DeviceFamily, DeviceRecipe, EphemeralSigningKey,
        HardwareAttestation, RecipeActionKind, Registry, RomEntry, SignedRegistryBundle,
        UnlockPolicy, VariantConstraints,
    };
    use std::collections::BTreeMap;
    use verdict::{assess, EvidenceItem, Verdict};

    fn test_profile(unlocked: Option<bool>) -> DeviceProfile {
        DeviceProfile {
            codename: "sim-device".to_string(),
            model: "RomPilot Sim Phone".to_string(),
            sku: Some("SIM-01".to_string()),
            android_version: Some("16".to_string()),
            security_patch: Some("2026-10-05".to_string()),
            bootloader_unlocked: unlocked,
            battery_percent: Some(85),
            ab_slots: Some(true),
            anti_rollback_index: Some(2),
            transport_mode: TransportMode::UsbAdb,
            properties: BTreeMap::new(),
        }
    }

    #[test]
    fn build_plan_refuses_unknown_and_non_supported_verdicts() {
        let profile = test_profile(Some(false));
        let unknown = Verdict::UnknownDevice {
            reason: "unverified registry".to_string(),
            evidence: vec![EvidenceItem {
                source: "registry".to_string(),
                key: "signature_status".to_string(),
                value: "Unverified".to_string(),
            }],
        };

        let err = super::build_plan(&profile, &unknown).expect_err("UnknownDevice must be refused");
        assert!(matches!(
            err,
            PlannerError::NotSupported { ref verdict_kind } if verdict_kind == "UnknownDevice"
        ));

        let blocked = Verdict::UnlockBlocked {
            reason: "vendor blocked".to_string(),
            evidence: Vec::new(),
        };
        assert!(matches!(
            super::build_plan(&profile, &blocked),
            Err(PlannerError::NotSupported { .. })
        ));
    }

    #[test]
    fn build_plan_creates_ordered_steps_for_supported_verdict() {
        let profile = test_profile(Some(true));
        let supported = Verdict::Supported {
            evidence: Vec::new(),
        };

        let plan =
            super::build_plan(&profile, &supported).expect("Supported verdict should yield plan");
        assert_eq!(plan.codename, "sim-device");
        assert_eq!(plan.steps.len(), 4);
        assert_eq!(plan.steps[0].action, PlanAction::VerifyPreflight);
        assert_eq!(plan.steps[1].action, PlanAction::VerifyStockRestore);
        assert_eq!(plan.steps[2].action, PlanAction::FlashVerifiedRom);
        assert_eq!(plan.steps[3].action, PlanAction::VerifyBoot);
        assert!(validate_plan_invariants(&plan).is_ok());

        let locked_plan = super::build_plan(&test_profile(Some(false)), &supported)
            .expect("locked profile gets unlock-confirm step");
        assert_eq!(locked_plan.steps.len(), 5);
        assert_eq!(
            locked_plan.steps[2].action,
            PlanAction::RequireUserUnlockConfirm
        );
    }

    #[test]
    fn build_verified_plan_enforces_consent_and_signed_rom_digest() {
        let rom_sha = "a".repeat(64);
        let stock_sha = "b".repeat(64);
        let recipe = DeviceRecipe {
            codename: "sim-device".to_string(),
            models: vec!["RomPilot Sim Phone".to_string()],
            skus: vec!["SIM-01".to_string()],
            roms: vec![RomEntry {
                project: "SimOS".to_string(),
                version: "24.0".to_string(),
                sha256: rom_sha.clone(),
                min_anti_rollback: Some(1),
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
            format_version: None,
        };
        let signer = EphemeralSigningKey::from_seed([0x41; 32]);
        let bundle = SignedRegistryBundle::sign_with(
            "planner-test-key",
            "2026-12-14T12:00:00Z",
            &[recipe],
            &signer,
        )
        .expect("planner test bundle signs");
        let registry = Registry::from_signed_bundle(&bundle, &signer.verifying_key())
            .expect("planner test bundle verifies");
        let profile = test_profile(Some(true));
        let assessment = assess(&profile, &registry);

        assert!(matches!(
            build_verified_plan(&profile, &assessment, &stock_sha, &rom_sha, false),
            Err(PlannerError::ConsentRequired)
        ));
        assert!(matches!(
            build_verified_plan(&profile, &assessment, &stock_sha, &"f".repeat(64), true),
            Err(PlannerError::InvalidArtifactDigest(_))
        ));
        assert!(build_verified_plan(&profile, &assessment, &stock_sha, &rom_sha, true).is_ok());

        let mut missing_arb = profile.clone();
        missing_arb.anti_rollback_index = None;
        assert!(matches!(
            build_verified_plan(&missing_arb, &assessment, &stock_sha, &rom_sha, true),
            Err(PlannerError::InvariantViolation(_))
        ));
        let mut low_arb = profile.clone();
        low_arb.anti_rollback_index = Some(0);
        assert!(matches!(
            build_verified_plan(&low_arb, &assessment, &stock_sha, &rom_sha, true),
            Err(PlannerError::InvariantViolation(_))
        ));

        // D-011 / amended S3: guided mode allows L3 and L2, and refuses L1 and L0 cleanly.
        let l2_sha = "c".repeat(64);
        assert!(super::build_verified_plan_for_trust(
            &profile,
            &assessment,
            &stock_sha,
            &l2_sha,
            super::TrustLevel::L2SourceMatched,
            true
        )
        .is_ok());
        assert!(matches!(
            super::build_verified_plan_for_trust(
                &profile,
                &assessment,
                &stock_sha,
                &l2_sha,
                super::TrustLevel::L1FitsUnknownOrigin,
                true
            ),
            Err(PlannerError::TrustLevelBlocked { .. })
        ));
        assert!(matches!(
            super::build_verified_plan_for_trust(
                &profile,
                &assessment,
                &stock_sha,
                &l2_sha,
                super::TrustLevel::L0Refused,
                true
            ),
            Err(PlannerError::TrustLevelBlocked { .. })
        ));
    }
}
