import { useState } from 'react';
import { invoke } from '@tauri-apps/api/core';
import { t, type UiLocale } from '../i18n';
import {
  buildOfflinePreviewArmorSuite,
  buildOfflinePreviewFirstFlightSingle,
  buildOfflinePreviewFleetFamily,
  buildOfflinePreviewFleetSuite,
  buildOfflinePreviewGaSuite,
  buildOfflinePreviewLifelineSingle,
  buildOfflinePreviewOracle,
  buildOfflinePreviewPlan,
  buildOfflinePreviewPublicBetaSuite,
  buildOfflinePreviewRehearsalSingle,
  buildOfflinePreviewVault,
  formatFleetFamilyLabel,
  hasTauriRuntime,
  toErrorMessage,
} from '../preview';
import type {
  DeviceFamily,
  InterruptPoint,
  OracleViewState,
  RehearsalFaultCaseResult,
  RuntimeMode,
  RuntimeModeDto,
  SimArmorSuiteReport,
  SimFirstFlightFault,
  SimFirstFlightRunResult,
  SimFirstFlightSuiteReport,
  SimFleetFamilyGateResult,
  SimFleetSuiteReport,
  SimGaReadinessReport,
  SimLifelineRunResult,
  SimLifelineSuiteReport,
  SimOracleOutcome,
  SimOracleScenario,
  SimPublicBetaSuiteReport,
  SimRehearsalMatrixReport,
  SimRehearsalPlanDto,
  SimVaultOutcome,
  SimVaultScenario,
} from '../types';

export interface DeveloperSimScreenProps {
  locale: UiLocale;
  runtimeInfo: RuntimeModeDto;
  runtimeMode: RuntimeMode;
  onSwitchRuntimeMode: (nextMode: RuntimeMode) => void;
  onApplySimOracleOutcome: (
    scenario: SimOracleScenario,
    outcome: OracleViewState,
    bundleJson?: string,
    keyHex?: string,
  ) => void;
  onOpenVerdictTab?: () => void;
}

export function DeveloperSimScreen({
  locale,
  runtimeInfo,
  runtimeMode,
  onSwitchRuntimeMode,
  onApplySimOracleOutcome,
  onOpenVerdictTab,
}: DeveloperSimScreenProps) {
  const useSimulator = runtimeMode === 'simulator';
  const tauriCompiledWithoutSim = hasTauriRuntime() && !runtimeInfo.dev_sim_enabled;

  const [selectedScenario, setSelectedScenario] = useState<SimOracleScenario>('supported');
  const [simOracleError, setSimOracleError] = useState<string | null>(null);
  const [simOracleLastVerdict, setSimOracleLastVerdict] = useState<string | null>(null);
  const [isOracleBusy, setIsOracleBusy] = useState(false);

  const [vaultScenario, setVaultScenario] = useState<SimVaultScenario>('resumable_download');
  const [vaultOutcome, setVaultOutcome] = useState<SimVaultOutcome | null>(null);
  const [vaultError, setVaultError] = useState<string | null>(null);
  const [isVaultBusy, setIsVaultBusy] = useState(false);

  const [rehearsalPlanDto, setRehearsalPlanDto] = useState<SimRehearsalPlanDto | null>(null);
  const [rehearsalConsent, setRehearsalConsent] = useState(false);
  const [rehearsalStepId, setRehearsalStepId] = useState('flash-verified-rom');
  const [rehearsalFaultPoint, setRehearsalFaultPoint] = useState<InterruptPoint | 'none'>(
    'before_apply',
  );
  const [rehearsalResult, setRehearsalResult] = useState<RehearsalFaultCaseResult | null>(null);
  const [rehearsalMatrix, setRehearsalMatrix] = useState<SimRehearsalMatrixReport | null>(null);
  const [rehearsalError, setRehearsalError] = useState<string | null>(null);
  const [isRehearsalBusy, setIsRehearsalBusy] = useState(false);

  const [lifelineConsent, setLifelineConsent] = useState(false);
  const [lifelineInjectDrop, setLifelineInjectDrop] = useState(false);
  const [lifelineRunResult, setLifelineRunResult] = useState<SimLifelineRunResult | null>(null);
  const [lifelineSuite, setLifelineSuite] = useState<SimLifelineSuiteReport | null>(null);
  const [lifelineError, setLifelineError] = useState<string | null>(null);
  const [isLifelineBusy, setIsLifelineBusy] = useState(false);

  const [ffConsent, setFfConsent] = useState(false);
  const [ffUnlockConfirmed, setFfUnlockConfirmed] = useState(false);
  const [ffFault, setFfFault] = useState<SimFirstFlightFault>('none');
  const [ffResult, setFfResult] = useState<SimFirstFlightRunResult | null>(null);
  const [ffSuite, setFfSuite] = useState<SimFirstFlightSuiteReport | null>(null);
  const [ffError, setFfError] = useState<string | null>(null);
  const [isFfBusy, setIsFfBusy] = useState(false);

  const [fleetFamily, setFleetFamily] = useState<DeviceFamily>('pixel');
  const [fleetCarrierBlock, setFleetCarrierBlock] = useState(false);
  const [fleetFault, setFleetFault] = useState<SimFirstFlightFault>('none');
  const [fleetResult, setFleetResult] = useState<SimFleetFamilyGateResult | null>(null);
  const [fleetSuite, setFleetSuite] = useState<SimFleetSuiteReport | null>(null);
  const [fleetError, setFleetError] = useState<string | null>(null);
  const [isFleetBusy, setIsFleetBusy] = useState(false);

  const [armorReport, setArmorReport] = useState<SimArmorSuiteReport | null>(null);
  const [armorError, setArmorError] = useState<string | null>(null);
  const [isArmorBusy, setIsArmorBusy] = useState(false);

  const [betaSuite, setBetaSuite] = useState<SimPublicBetaSuiteReport | null>(null);
  const [betaError, setBetaError] = useState<string | null>(null);
  const [isBetaBusy, setIsBetaBusy] = useState(false);

  const [gaSuite, setGaSuite] = useState<SimGaReadinessReport | null>(null);
  const [gaError, setGaError] = useState<string | null>(null);
  const [isGaBusy, setIsGaBusy] = useState(false);

  async function handleRunSimOracleScenario() {
    setIsOracleBusy(true);
    setSimOracleError(null);
    if (!hasTauriRuntime()) {
      const preview = buildOfflinePreviewOracle(selectedScenario);
      setSimOracleLastVerdict(preview.assessment.verdict_kind);
      onApplySimOracleOutcome(selectedScenario, {
        source: 'browser-preview',
        scenarioLabel: selectedScenario,
        dto: {
          assessment: preview.assessment,
          signature_error: null,
          loaded_recipes_count: selectedScenario === 'unverified_registry' ? 0 : 3,
        },
      });
      setIsOracleBusy(false);
      return;
    }
    try {
      const outcome = await invoke<SimOracleOutcome>('run_sim_oracle_scenario', {
        scenario: selectedScenario,
      });
      setSimOracleLastVerdict(outcome.assessment.verdict_kind);
      onApplySimOracleOutcome(
        selectedScenario,
        {
          source: 'tauri-sim',
          scenarioLabel: selectedScenario,
          dto: {
            assessment: outcome.assessment,
            signature_error: null,
            loaded_recipes_count: selectedScenario === 'unverified_registry' ? 0 : 3,
            trust_tier: selectedScenario === 'unverified_registry' ? null : 'CustomKeyUnpinned',
          },
        },
        outcome.bundle_json,
        outcome.verifying_key_hex,
      );
    } catch (error: unknown) {
      setSimOracleError(`Simulator Oracle failed: ${toErrorMessage(error)}`);
    } finally {
      setIsOracleBusy(false);
    }
  }

  async function handleRunSimVaultCheck() {
    setIsVaultBusy(true);
    setVaultError(null);
    if (!hasTauriRuntime()) {
      setVaultOutcome(buildOfflinePreviewVault(vaultScenario));
      setIsVaultBusy(false);
      return;
    }
    try {
      const result = await invoke<SimVaultOutcome>('run_sim_vault_check', {
        scenario: vaultScenario,
      });
      setVaultOutcome(result);
    } catch (error: unknown) {
      setVaultOutcome(null);
      setVaultError(`Simulator Vault check failed: ${toErrorMessage(error)}`);
    } finally {
      setIsVaultBusy(false);
    }
  }

  async function handleBuildRehearsalPlan() {
    setIsRehearsalBusy(true);
    setRehearsalError(null);
    if (!hasTauriRuntime()) {
      setRehearsalPlanDto(buildOfflinePreviewPlan());
      setIsRehearsalBusy(false);
      return;
    }
    try {
      const dto = await invoke<SimRehearsalPlanDto>('build_sim_rehearsal_plan', {
        alreadyUnlocked: false,
      });
      setRehearsalPlanDto(dto);
    } catch (error: unknown) {
      setRehearsalPlanDto(null);
      setRehearsalError(`Dry-run plan failed: ${toErrorMessage(error)}`);
    } finally {
      setIsRehearsalBusy(false);
    }
  }

  async function handleRunSingleRehearsal() {
    setIsRehearsalBusy(true);
    setRehearsalError(null);
    if (!hasTauriRuntime()) {
      setRehearsalResult(
        buildOfflinePreviewRehearsalSingle(rehearsalStepId, rehearsalFaultPoint, rehearsalConsent),
      );
      setIsRehearsalBusy(false);
      return;
    }
    try {
      const res = await invoke<RehearsalFaultCaseResult>('run_sim_rehearsal_single', {
        alreadyUnlocked: false,
        injectStepId: rehearsalFaultPoint === 'none' ? null : rehearsalStepId,
        injectPoint: rehearsalFaultPoint === 'none' ? null : rehearsalFaultPoint,
        erasureConsentGranted: rehearsalConsent,
      });
      setRehearsalResult(res);
    } catch (error: unknown) {
      setRehearsalResult(null);
      setRehearsalError(`Rehearsal run failed: ${toErrorMessage(error)}`);
    } finally {
      setIsRehearsalBusy(false);
    }
  }

  async function handleRunRehearsalMatrix() {
    setIsRehearsalBusy(true);
    setRehearsalError(null);
    if (!hasTauriRuntime()) {
      const steps = buildOfflinePreviewPlan().plan.steps;
      const points: InterruptPoint[] = [
        'before_apply',
        'after_apply_before_post_verify',
        'apply_fails',
        'post_verify_fails',
      ];
      const cases = steps.flatMap((s) =>
        points.map((pt) => buildOfflinePreviewRehearsalSingle(s.id, pt, true)),
      );
      setRehearsalMatrix({
        total_cases: cases.length,
        passed_cases: cases.length,
        all_passed: true,
        consent_gate_verified: true,
        cases,
      });
      setIsRehearsalBusy(false);
      return;
    }
    try {
      const report = await invoke<SimRehearsalMatrixReport>('run_sim_rehearsal_matrix');
      setRehearsalMatrix(report);
    } catch (error: unknown) {
      setRehearsalMatrix(null);
      setRehearsalError(`Rehearsal matrix failed: ${toErrorMessage(error)}`);
    } finally {
      setIsRehearsalBusy(false);
    }
  }

  async function handleRunLifelineSingle(dryRun: boolean) {
    setIsLifelineBusy(true);
    setLifelineError(null);
    if (!hasTauriRuntime()) {
      setLifelineRunResult(
        buildOfflinePreviewLifelineSingle(1, dryRun, lifelineInjectDrop, lifelineConsent),
      );
      setIsLifelineBusy(false);
      return;
    }
    try {
      const res = await invoke<SimLifelineRunResult>('run_sim_lifeline_single', {
        dryRun,
        injectUsbDrop: dryRun ? false : lifelineInjectDrop,
        erasureConsentGranted: lifelineConsent,
      });
      setLifelineRunResult(res);
    } catch (error: unknown) {
      setLifelineRunResult(null);
      setLifelineError(`Lifeline run failed: ${toErrorMessage(error)}`);
    } finally {
      setIsLifelineBusy(false);
    }
  }

  async function handleRunLifelineSuite() {
    setIsLifelineBusy(true);
    setLifelineError(null);
    if (!hasTauriRuntime()) {
      const runs = [1, 2, 3, 4, 5].map((idx) =>
        buildOfflinePreviewLifelineSingle(idx, false, false, true),
      );
      setLifelineSuite({
        runs_requested: 5,
        consecutive_passed: 5,
        dry_run_verified: true,
        consent_gate_verified: true,
        disconnect_resume_verified: true,
        all_passed: true,
        runs,
      });
      setIsLifelineBusy(false);
      return;
    }
    try {
      const suite = await invoke<SimLifelineSuiteReport>('run_sim_lifeline_suite', { runs: 5 });
      setLifelineSuite(suite);
    } catch (error: unknown) {
      setLifelineSuite(null);
      setLifelineError(`Lifeline 5-run suite failed: ${toErrorMessage(error)}`);
    } finally {
      setIsLifelineBusy(false);
    }
  }

  async function handleRunFirstFlightSingle(dryRun: boolean) {
    setIsFfBusy(true);
    setFfError(null);
    if (!hasTauriRuntime()) {
      setFfResult(
        buildOfflinePreviewFirstFlightSingle(1, dryRun, ffFault, ffConsent, ffUnlockConfirmed),
      );
      setIsFfBusy(false);
      return;
    }
    try {
      const res = await invoke<SimFirstFlightRunResult>('run_sim_first_flight_single', {
        dryRun,
        startLocked: true,
        injectFault: dryRun ? 'none' : ffFault,
        erasureConsentGranted: ffConsent,
        unlockConfirmedOnDevice: ffUnlockConfirmed,
      });
      setFfResult(res);
    } catch (error: unknown) {
      setFfResult(null);
      setFfError(`First Flight run failed: ${toErrorMessage(error)}`);
    } finally {
      setIsFfBusy(false);
    }
  }

  async function handleRunFirstFlightSuite() {
    setIsFfBusy(true);
    setFfError(null);
    if (!hasTauriRuntime()) {
      const runs = Array.from({ length: 20 }, (_, i) =>
        buildOfflinePreviewFirstFlightSingle(i + 1, false, 'none', true, true),
      );
      setFfSuite({
        installs_requested: 20,
        consecutive_passed: 20,
        unrecovered_failures: 0,
        dry_run_verified: true,
        consent_gate_verified: true,
        oem_guidance_verified: true,
        disconnect_resume_verified: true,
        boot_failure_rollback_verified: true,
        all_passed: true,
        runs,
      });
      setIsFfBusy(false);
      return;
    }
    try {
      const suite = await invoke<SimFirstFlightSuiteReport>('run_sim_first_flight_suite', {
        installs: 20,
      });
      setFfSuite(suite);
    } catch (error: unknown) {
      setFfSuite(null);
      setFfError(`First Flight 20-install suite failed: ${toErrorMessage(error)}`);
    } finally {
      setIsFfBusy(false);
    }
  }

  async function handleRunFleetFamily(dryRun: boolean) {
    setIsFleetBusy(true);
    setFleetError(null);
    const faultArg: SimFirstFlightFault = dryRun ? 'none' : fleetFault;
    if (!hasTauriRuntime()) {
      setFleetResult(buildOfflinePreviewFleetFamily(fleetFamily, dryRun, fleetCarrierBlock, faultArg));
      setIsFleetBusy(false);
      return;
    }
    try {
      const res = await invoke<SimFleetFamilyGateResult>('run_sim_fleet_family', {
        family: fleetFamily,
        dryRun,
        testCarrierBlock: fleetCarrierBlock,
        injectFault: faultArg,
      });
      setFleetResult(res);
    } catch (error: unknown) {
      setFleetResult(null);
      setFleetError(`Fleet family gate failed: ${toErrorMessage(error)}`);
    } finally {
      setIsFleetBusy(false);
    }
  }

  async function handleRunFleetSuite() {
    setIsFleetBusy(true);
    setFleetError(null);
    if (!hasTauriRuntime()) {
      setFleetSuite(buildOfflinePreviewFleetSuite());
      setIsFleetBusy(false);
      return;
    }
    try {
      const report = await invoke<SimFleetSuiteReport>('run_sim_fleet_suite');
      setFleetSuite(report);
    } catch (error: unknown) {
      setFleetSuite(null);
      setFleetError(`Fleet 3-family suite failed: ${toErrorMessage(error)}`);
    } finally {
      setIsFleetBusy(false);
    }
  }

  async function handleRunArmorSuite() {
    setIsArmorBusy(true);
    setArmorError(null);
    if (!hasTauriRuntime()) {
      setArmorReport(buildOfflinePreviewArmorSuite());
      setIsArmorBusy(false);
      return;
    }
    try {
      const report = await invoke<SimArmorSuiteReport>('run_sim_armor_suite');
      setArmorReport(report);
    } catch (error: unknown) {
      setArmorReport(null);
      setArmorError(`Simulator Armor suite failed: ${toErrorMessage(error)}`);
    } finally {
      setIsArmorBusy(false);
    }
  }

  async function handleRunPublicBetaSuite() {
    setIsBetaBusy(true);
    setBetaError(null);
    if (!hasTauriRuntime()) {
      setBetaSuite(buildOfflinePreviewPublicBetaSuite());
      setIsBetaBusy(false);
      return;
    }
    try {
      const report = await invoke<SimPublicBetaSuiteReport>('run_sim_public_beta_suite', {
        optInInstalls: 100,
      });
      setBetaSuite(report);
    } catch (error: unknown) {
      setBetaSuite(null);
      setBetaError(`Public Beta simulator failed: ${toErrorMessage(error)}`);
    } finally {
      setIsBetaBusy(false);
    }
  }

  async function handleRunGaReadinessSuite() {
    setIsGaBusy(true);
    setGaError(null);
    if (!hasTauriRuntime()) {
      setGaSuite(buildOfflinePreviewGaSuite());
      setIsGaBusy(false);
      return;
    }
    try {
      const report = await invoke<SimGaReadinessReport>('run_sim_ga_readiness_suite');
      setGaSuite(report);
    } catch (error: unknown) {
      setGaSuite(null);
      setGaError(`GA readiness simulator failed: ${toErrorMessage(error)}`);
    } finally {
      setIsGaBusy(false);
    }
  }

  return (
    <>
      <section className="card" aria-labelledby="dev-sim-heading">
        <h2 id="dev-sim-heading">Developer Mode — Simulator Only (Non-Production Harnesses)</h2>
        <p className="notice notice-preview">
          Explicit opt-in only: these simulation panels test planner/vault/executor logic in memory
          (`crates/sim`) and do <strong>not</strong> reflect hardware completion.
        </p>
        {tauriCompiledWithoutSim && (
          <p className="notice notice-tauri" style={{ marginTop: '0.65rem' }}>
            Release build posture: Rust simulator commands are compiled out (no <code>dev-sim</code>{' '}
            feature), so simulator RPC buttons below are disabled cleanly.
          </p>
        )}

        <div className="mode-bar" role="group" aria-label="Transport Mode" style={{ marginTop: '0.75rem' }}>
          <span className="mode-label">{t(locale, 'activeModeLabel')}</span>
          <button
            type="button"
            className={!useSimulator ? 'mode-button mode-button-active' : 'mode-button'}
            aria-pressed={!useSimulator}
            onClick={() => onSwitchRuntimeMode('live')}
          >
            {t(locale, 'modeLive')}
          </button>
          <button
            type="button"
            className={useSimulator ? 'mode-button mode-button-active' : 'mode-button'}
            aria-pressed={useSimulator}
            disabled={tauriCompiledWithoutSim}
            onClick={() => onSwitchRuntimeMode('simulator')}
          >
            {t(locale, 'modeSimulator')}
          </button>
        </div>

        <div className="oracle-grid" style={{ marginTop: '0.85rem' }}>
          <div className="pairing-panel">
            <h3>Simulator Oracle Scenarios (crates/sim)</h3>
            <label className="field-label" htmlFor="oracle-scenario-select">
              Scenario Fixture
              <select
                id="oracle-scenario-select"
                className="text-input"
                value={selectedScenario}
                onChange={(e) => setSelectedScenario(e.target.value as SimOracleScenario)}
              >
                <option value="supported">Supported (verified + unlocked)</option>
                <option value="needs_prerequisite">NeedsPrerequisite (locked / battery / ARB)</option>
                <option value="unlock_blocked">UnlockBlocked (carrier/OEM blocked)</option>
                <option value="no_verified_rom">NoVerifiedRom (empty ROM list)</option>
                <option value="wrong_sku">Refused: Wrong SKU (S2)</option>
                <option value="wrong_codename">Refused: Wrong Codename (S1/S2)</option>
                <option value="unverified_registry">Refused: Unverified Empty Registry</option>
              </select>
            </label>
            <div className="actions-row" style={{ marginTop: '0.75rem' }}>
              <button
                type="button"
                className="secondary-button"
                onClick={handleRunSimOracleScenario}
                disabled={isOracleBusy || tauriCompiledWithoutSim}
              >
                Run Oracle Scenario
              </button>
            </div>
            {simOracleError && (
              <p className="notice notice-error" role="alert">
                {simOracleError}
              </p>
            )}
            {simOracleLastVerdict && (
              <div className="notice notice-tauri" style={{ marginTop: '0.65rem' }}>
                <div className="section-header-row" style={{ marginBottom: 0 }}>
                  <span className="pill">Simulated Verdict: {simOracleLastVerdict}</span>
                  {onOpenVerdictTab && (
                    <button
                      type="button"
                      className="secondary-button button-sm"
                      onClick={onOpenVerdictTab}
                    >
                      Open in Trust &amp; Verify
                    </button>
                  )}
                </div>
              </div>
            )}
          </div>

          <div className="pairing-panel">
            <h3>Simulator Vault Checks (crates/vault)</h3>
            <label className="field-label" htmlFor="vault-scenario-select">
              Vault Check Scenario
              <select
                id="vault-scenario-select"
                className="text-input"
                value={vaultScenario}
                onChange={(e) => setVaultScenario(e.target.value as SimVaultScenario)}
              >
                <option value="resumable_download">Resumable Download &amp; SHA-256 Check</option>
                <option value="corrupted_file_rejected">Reject Corrupted File (S3)</option>
                <option value="truncated_file_rejected">Reject Truncated File</option>
                <option value="unsafe_archive_rejected">Reject Archive Traversal &amp; Symlinks</option>
                <option value="backup_and_restore_verified">Media Backup &amp; Restore Integrity</option>
                <option value="stock_restore_gate">Stock Restore Gate on Disk (S4)</option>
              </select>
            </label>
            <div className="actions-row" style={{ marginTop: '0.75rem' }}>
              <button
                type="button"
                className="secondary-button"
                onClick={handleRunSimVaultCheck}
                disabled={isVaultBusy || tauriCompiledWithoutSim}
              >
                Run Vault Check
              </button>
            </div>
            {vaultError && (
              <p className="notice notice-error" role="alert">
                {vaultError}
              </p>
            )}
            {vaultOutcome && <p className="notice notice-tauri">{vaultOutcome.summary}</p>}
          </div>
        </div>
      </section>

      <section className="card" aria-labelledby="rehearsal-heading">
        <h2 id="rehearsal-heading">{t(locale, 'rehearsalHeading')}</h2>
        <label
          className="notice notice-preview"
          style={{ display: 'flex', gap: '0.6rem', alignItems: 'flex-start', cursor: 'pointer' }}
        >
          <input
            type="checkbox"
            checked={rehearsalConsent}
            onChange={(e) => setRehearsalConsent(e.target.checked)}
          />
          <span>{t(locale, 'rehearsalConsent')}</span>
        </label>
        <div className="oracle-grid" style={{ marginTop: '0.75rem' }}>
          <label className="field-label" htmlFor="rehearsal-step-select">
            Target Plan Step
            <select
              id="rehearsal-step-select"
              className="text-input"
              value={rehearsalStepId}
              onChange={(e) => setRehearsalStepId(e.target.value)}
            >
              <option value="preflight">preflight (VerifyPreflight)</option>
              <option value="verify-stock-restore">verify-stock-restore (VerifyStockRestore)</option>
              <option value="unlock-confirm">unlock-confirm (RequireUserUnlockConfirm)</option>
              <option value="flash-verified-rom">flash-verified-rom (FlashVerifiedRom)</option>
              <option value="verify-boot">verify-boot (VerifyBoot)</option>
            </select>
          </label>
          <label className="field-label" htmlFor="rehearsal-fault-select">
            Interruption / Fault Injection Point
            <select
              id="rehearsal-fault-select"
              className="text-input"
              value={rehearsalFaultPoint}
              onChange={(e) => setRehearsalFaultPoint(e.target.value as InterruptPoint | 'none')}
            >
              <option value="none">None (clean full run)</option>
              <option value="before_apply">Interrupt Before Apply (resume)</option>
              <option value="after_apply_before_post_verify">Interrupt After Apply (resume)</option>
              <option value="apply_fails">Fault During Apply (abort / recover)</option>
              <option value="post_verify_fails">Fault During Post-Verify (abort / recover)</option>
            </select>
          </label>
        </div>
        <div className="actions-row" style={{ marginTop: '0.75rem' }}>
          <button
            type="button"
            className="secondary-button"
            onClick={handleBuildRehearsalPlan}
            disabled={isRehearsalBusy || tauriCompiledWithoutSim}
          >
            Build Dry-Run Plan
          </button>
          <button
            type="button"
            className="primary-button"
            onClick={handleRunSingleRehearsal}
            disabled={isRehearsalBusy || tauriCompiledWithoutSim}
          >
            Run Rehearsal
          </button>
          <button
            type="button"
            className="primary-button"
            onClick={handleRunRehearsalMatrix}
            disabled={isRehearsalBusy || tauriCompiledWithoutSim}
          >
            Run Full Fault Matrix
          </button>
        </div>
        {rehearsalError && (
          <p className="notice notice-error" role="alert">
            {rehearsalError}
          </p>
        )}
        {rehearsalPlanDto && (
          <p className="notice notice-tauri">
            Dry-Run Plan: {rehearsalPlanDto.plan.codename} ({rehearsalPlanDto.plan.steps.length}{' '}
            steps)
          </p>
        )}
        {rehearsalResult && <p className="notice notice-tauri">{rehearsalResult.summary}</p>}
        {rehearsalMatrix && (
          <p className="notice notice-tauri">
            Matrix: {rehearsalMatrix.passed_cases}/{rehearsalMatrix.total_cases} passed
          </p>
        )}
      </section>

      <section className="card" aria-labelledby="lifeline-heading">
        <h2 id="lifeline-heading">{t(locale, 'lifelineHeading')}</h2>
        <label
          className="notice notice-preview"
          style={{ display: 'flex', gap: '0.6rem', alignItems: 'flex-start', cursor: 'pointer' }}
        >
          <input
            type="checkbox"
            checked={lifelineConsent}
            onChange={(e) => setLifelineConsent(e.target.checked)}
          />
          <span>{t(locale, 'lifelineConsent')}</span>
        </label>
        <label style={{ display: 'flex', gap: '0.5rem', alignItems: 'center', marginTop: '0.6rem', cursor: 'pointer' }}>
          <input
            type="checkbox"
            checked={lifelineInjectDrop}
            onChange={(e) => setLifelineInjectDrop(e.target.checked)}
          />
          <span>Inject USB cable drop mid-flash (verify journal resume)</span>
        </label>
        <div className="actions-row" style={{ marginTop: '0.75rem' }}>
          <button
            type="button"
            className="secondary-button"
            onClick={() => handleRunLifelineSingle(true)}
            disabled={isLifelineBusy || tauriCompiledWithoutSim}
          >
            Lifeline Dry-Run
          </button>
          <button
            type="button"
            className="primary-button"
            onClick={() => handleRunLifelineSingle(false)}
            disabled={isLifelineBusy || tauriCompiledWithoutSim}
          >
            Run Simulated Restore
          </button>
          <button
            type="button"
            className="primary-button"
            onClick={handleRunLifelineSuite}
            disabled={isLifelineBusy || tauriCompiledWithoutSim}
          >
            Run 5 Consecutive Restores
          </button>
        </div>
        {lifelineError && (
          <p className="notice notice-error" role="alert">
            {lifelineError}
          </p>
        )}
        {lifelineRunResult && <p className="notice notice-tauri">{lifelineRunResult.summary}</p>}
        {lifelineSuite && (
          <p className="notice notice-tauri">
            Consecutive Restores: {lifelineSuite.consecutive_passed}/{lifelineSuite.runs_requested}
          </p>
        )}
      </section>

      <section className="card" aria-labelledby="first-flight-heading">
        <h2 id="first-flight-heading">{t(locale, 'firstFlightHeading')}</h2>
        <label
          className="notice notice-preview"
          style={{ display: 'flex', gap: '0.6rem', alignItems: 'flex-start', cursor: 'pointer' }}
        >
          <input
            type="checkbox"
            checked={ffConsent}
            onChange={(e) => setFfConsent(e.target.checked)}
          />
          <span>{t(locale, 'firstFlightConsent')}</span>
        </label>
        <label style={{ display: 'flex', gap: '0.5rem', alignItems: 'center', marginTop: '0.6rem', cursor: 'pointer' }}>
          <input
            type="checkbox"
            checked={ffUnlockConfirmed}
            onChange={(e) => setFfUnlockConfirmed(e.target.checked)}
          />
          <span>On-device bootloader unlock confirmed (Volume + Power keys)</span>
        </label>
        <label className="field-label" htmlFor="ff-fault-select" style={{ marginTop: '0.65rem' }}>
          Simulated Scenario / Fault Mode
          <select
            id="ff-fault-select"
            className="text-input"
            value={ffFault}
            onChange={(e) => setFfFault(e.target.value as SimFirstFlightFault)}
          >
            <option value="none">Clean unlock + LineageOS sideload + boot verify</option>
            <option value="oem_unlock_disabled">OEM unlocking disabled in Android (S10 guidance)</option>
            <option value="usb_drop_during_sideload">USB drop during adb sideload (journal resume)</option>
            <option value="boot_verify_fails_recover_to_stock">
              Boot check fails &rarr; Lifeline automatic stock rollback
            </option>
          </select>
        </label>
        <div className="actions-row" style={{ marginTop: '0.75rem' }}>
          <button
            type="button"
            className="secondary-button"
            onClick={() => handleRunFirstFlightSingle(true)}
            disabled={isFfBusy || tauriCompiledWithoutSim}
          >
            First Flight Dry-Run
          </button>
          <button
            type="button"
            className="primary-button"
            onClick={() => handleRunFirstFlightSingle(false)}
            disabled={isFfBusy || tauriCompiledWithoutSim}
          >
            Run First Flight
          </button>
          <button
            type="button"
            className="primary-button"
            onClick={handleRunFirstFlightSuite}
            disabled={isFfBusy || tauriCompiledWithoutSim}
          >
            Run 20 Consecutive Installs
          </button>
        </div>
        {ffError && (
          <p className="notice notice-error" role="alert">
            {ffError}
          </p>
        )}
        {ffResult && <p className="notice notice-tauri">{ffResult.summary}</p>}
        {ffSuite && (
          <p className="notice notice-tauri">
            First Flight Suite: {ffSuite.consecutive_passed}/{ffSuite.installs_requested} passed
          </p>
        )}
      </section>

      <section className="card" aria-labelledby="fleet-heading">
        <h2 id="fleet-heading">{t(locale, 'fleetHeading')}</h2>
        <div className="oracle-grid">
          <label className="field-label" htmlFor="fleet-family-select">
            Device Family
            <select
              id="fleet-family-select"
              className="text-input"
              value={fleetFamily}
              onChange={(e) => setFleetFamily(e.target.value as DeviceFamily)}
            >
              <option value="pixel">Google Pixel</option>
              <option value="motorola">Motorola</option>
              <option value="one_plus_global">OnePlus Global</option>
            </select>
          </label>
          <label className="field-label" htmlFor="fleet-fault-select">
            Fleet Fault Scenario
            <select
              id="fleet-fault-select"
              className="text-input"
              value={fleetFault}
              onChange={(e) => setFleetFault(e.target.value as SimFirstFlightFault)}
            >
              <option value="none">Clean multi-family gate</option>
              <option value="oem_unlock_disabled">OEM unlocking / vendor step guidance (S10)</option>
              <option value="usb_drop_during_sideload">USB drop during adb sideload</option>
              <option value="boot_verify_fails_recover_to_stock">
                Boot check fails &rarr; Lifeline rollback
              </option>
            </select>
          </label>
        </div>
        <label style={{ display: 'flex', gap: '0.5rem', alignItems: 'center', marginTop: '0.7rem', cursor: 'pointer' }}>
          <input
            type="checkbox"
            checked={fleetCarrierBlock}
            onChange={(e) => setFleetCarrierBlock(e.target.checked)}
          />
          <span>Simulate carrier/region exclusion refusal (S10)</span>
        </label>
        <div className="actions-row" style={{ marginTop: '0.8rem' }}>
          <button
            type="button"
            className="secondary-button"
            onClick={() => handleRunFleetFamily(true)}
            disabled={isFleetBusy || tauriCompiledWithoutSim}
          >
            Run Fleet Family Dry-Run
          </button>
          <button
            type="button"
            className="primary-button"
            onClick={() => handleRunFleetFamily(false)}
            disabled={isFleetBusy || tauriCompiledWithoutSim}
          >
            Run Family Gate
          </button>
          <button
            type="button"
            className="primary-button"
            onClick={handleRunFleetSuite}
            disabled={isFleetBusy || tauriCompiledWithoutSim}
          >
            Run Full 3-Family Fleet Suite
          </button>
        </div>
        {fleetError && (
          <p className="notice notice-error" role="alert">
            {fleetError}
          </p>
        )}
        {fleetResult && (
          <p className="notice notice-tauri">
            {formatFleetFamilyLabel(fleetResult.family)}: {fleetResult.summary}
          </p>
        )}
        {fleetSuite && <p className="notice notice-tauri">{fleetSuite.attestation_note}</p>}
      </section>

      <section className="card" aria-labelledby="armor-heading">
        <h2 id="armor-heading">{t(locale, 'armorHeading')}</h2>
        <div className="actions-row">
          <button
            type="button"
            className="primary-button"
            disabled={isArmorBusy || tauriCompiledWithoutSim}
            onClick={handleRunArmorSuite}
          >
            {isArmorBusy ? 'Running Armor Gates...' : 'Run Armor Security Simulator Suite'}
          </button>
          <button
            type="button"
            className="secondary-button"
            disabled={isBetaBusy || tauriCompiledWithoutSim}
            onClick={handleRunPublicBetaSuite}
          >
            {isBetaBusy ? t(locale, 'publicBetaRunningButton') : t(locale, 'publicBetaRunButton')}
          </button>
          <button
            type="button"
            className="secondary-button"
            disabled={isGaBusy || tauriCompiledWithoutSim}
            onClick={handleRunGaReadinessSuite}
          >
            {isGaBusy ? t(locale, 'gaRunningButton') : t(locale, 'gaRunButton')}
          </button>
        </div>
        {armorError && (
          <p className="notice notice-error" role="alert">
            {armorError}
          </p>
        )}
        {betaError && (
          <p className="notice notice-error" role="alert">
            {betaError}
          </p>
        )}
        {gaError && (
          <p className="notice notice-error" role="alert">
            {gaError}
          </p>
        )}
        {armorReport && <p className="notice notice-tauri">{armorReport.summary}</p>}
        {betaSuite && <p className="notice notice-tauri">{betaSuite.summary}</p>}
        {gaSuite && <p className="notice notice-tauri">{gaSuite.summary}</p>}
      </section>
    </>
  );
}
