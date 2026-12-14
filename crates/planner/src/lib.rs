#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

use probe::DeviceProfile;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use verdict::Verdict;

/// Typed action carried by a [`PlanStep`]; never contains shell commands.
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

    Ok(FlashPlan {
        codename: profile.codename.clone(),
        steps,
    })
}

#[cfg(test)]
mod tests {
    use super::{PlanAction, PlannerError};
    use probe::{DeviceProfile, TransportMode};
    use std::collections::BTreeMap;
    use verdict::{EvidenceItem, Verdict};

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

        let stock_idx = plan
            .steps
            .iter()
            .position(|s| s.action == PlanAction::VerifyStockRestore)
            .expect("stock restore step present");
        let first_destructive_idx = plan
            .steps
            .iter()
            .position(|s| s.destructive)
            .expect("flash step is destructive");
        assert!(stock_idx < first_destructive_idx);

        for step in &plan.steps {
            assert!(!step.preconditions.is_empty());
            assert!(!step.postcondition.is_empty());
            assert!(!step.on_failure.is_empty());
        }
    }
}
