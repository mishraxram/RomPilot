#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

use planner::FlashPlan;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Lifecycle phase recorded in an [`ExecutionJournal`] for each step.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum StepPhase {
    Pending,
    PreLogged,
    Applied,
    PostVerified,
    Failed,
}

/// Append-only journal record for a single plan step transition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JournalEntry {
    pub step_id: String,
    pub phase: StepPhase,
    pub detail: String,
}

/// Errors returned when validating or guarding a [`FlashPlan`] execution.
#[derive(Debug, Error)]
pub enum ExecutorError {
    #[error("cannot validate or execute an empty flash plan")]
    EmptyPlan,
    #[error("step '{0}' cannot proceed without complete dry-run safety invariants")]
    DestructiveStepRequiresDryRun(String),
}

/// Ordered audit trail of step validations and transitions.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionJournal {
    pub entries: Vec<JournalEntry>,
}

/// Validates every step's safety invariants and records pre/post entries in dry-run mode.
///
/// No transport or flashing operation is performed.
pub fn dry_run_validate(plan: &FlashPlan) -> Result<ExecutionJournal, ExecutorError> {
    if plan.steps.is_empty() {
        return Err(ExecutorError::EmptyPlan);
    }

    let mut entries = Vec::with_capacity(plan.steps.len() * 2);

    for step in &plan.steps {
        let has_empty_precondition = step.preconditions.iter().any(|p| p.trim().is_empty());
        let missing_preconditions = step.preconditions.is_empty() || has_empty_precondition;
        let missing_postcondition = step.postcondition.trim().is_empty();
        let missing_recovery = step.on_failure.trim().is_empty();

        if step.id.trim().is_empty()
            || missing_preconditions
            || missing_postcondition
            || missing_recovery
        {
            return Err(ExecutorError::DestructiveStepRequiresDryRun(
                step.id.clone(),
            ));
        }

        entries.push(JournalEntry {
            step_id: step.id.clone(),
            phase: StepPhase::PreLogged,
            detail: format!(
                "dry-run checked {} precondition(s) (destructive={})",
                step.preconditions.len(),
                step.destructive
            ),
        });
        entries.push(JournalEntry {
            step_id: step.id.clone(),
            phase: StepPhase::PostVerified,
            detail: format!("dry-run verified postcondition: {}", step.postcondition),
        });
    }

    Ok(ExecutionJournal { entries })
}

#[cfg(test)]
mod tests {
    use super::{ExecutorError, StepPhase};
    use planner::{build_plan, FlashPlan, PlanAction, PlanStep};
    use probe::{DeviceProfile, TransportMode};
    use std::collections::BTreeMap;
    use verdict::Verdict;

    fn supported_plan() -> FlashPlan {
        let profile = DeviceProfile {
            codename: "sim-device".to_string(),
            model: "RomPilot Sim Phone".to_string(),
            sku: Some("SIM-01".to_string()),
            android_version: Some("16".to_string()),
            security_patch: Some("2026-10-05".to_string()),
            bootloader_unlocked: Some(true),
            battery_percent: Some(85),
            ab_slots: Some(true),
            anti_rollback_index: Some(1),
            transport_mode: TransportMode::UsbAdb,
            properties: BTreeMap::new(),
        };
        let verdict = Verdict::Supported {
            evidence: Vec::new(),
        };
        build_plan(&profile, &verdict).expect("supported fixture should produce plan")
    }

    #[test]
    fn dry_run_validate_rejects_empty_plan() {
        let plan = FlashPlan {
            codename: "sim-device".to_string(),
            steps: Vec::new(),
        };
        assert!(matches!(
            super::dry_run_validate(&plan),
            Err(ExecutorError::EmptyPlan)
        ));
    }

    #[test]
    fn dry_run_validate_rejects_missing_preconditions_or_postcondition() {
        let plan = FlashPlan {
            codename: "sim-device".to_string(),
            steps: vec![PlanStep {
                id: "flash-rom".to_string(),
                action: PlanAction::FlashVerifiedRom,
                preconditions: Vec::new(),
                postcondition: "ROM flashed".to_string(),
                on_failure: "Restore stock".to_string(),
                needs_user: true,
                destructive: true,
                interrupt_safe: false,
            }],
        };

        assert!(matches!(
            super::dry_run_validate(&plan),
            Err(ExecutorError::DestructiveStepRequiresDryRun(ref id)) if id == "flash-rom"
        ));
    }

    #[test]
    fn dry_run_validate_records_pre_and_post_without_executing() {
        let plan = supported_plan();
        let journal = super::dry_run_validate(&plan).expect("valid plan should pass dry-run");
        assert_eq!(journal.entries.len(), plan.steps.len() * 2);
        assert!(journal
            .entries
            .iter()
            .all(|entry| entry.phase != StepPhase::Applied));
        assert_eq!(journal.entries[0].phase, StepPhase::PreLogged);
        assert_eq!(journal.entries[1].phase, StepPhase::PostVerified);
    }
}
