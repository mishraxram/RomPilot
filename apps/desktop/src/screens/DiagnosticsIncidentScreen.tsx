import { useState } from 'react';
import { invoke } from '@tauri-apps/api/core';
import { ActivityIcon } from '../components/Icons';
import { t, type UiLocale } from '../i18n';
import {
  buildOfflinePreviewDiagnostics,
  buildOfflinePreviewIncidentTriage,
  copyTextToClipboard,
  exportTextFile,
  hasTauriRuntime,
  toErrorMessage,
} from '../preview';
import type {
  DeviceFamily,
  DiagnosticsRequest,
  ExportTab,
  IncidentSeverity,
  IncidentTriageReport,
  IncidentTriageRequest,
  OptInDiagnosticsDto,
  OracleViewState,
  RuntimeModeDto,
  ScoutScanViewState,
} from '../types';

export interface DiagnosticsIncidentScreenProps {
  locale: UiLocale;
  runtimeInfo: RuntimeModeDto;
  scanResult: ScoutScanViewState | null;
  oracleView: OracleViewState | null;
  sensitiveTokens: string[];
}

export function DiagnosticsIncidentScreen({
  locale,
  runtimeInfo,
  scanResult,
  oracleView,
  sensitiveTokens,
}: DiagnosticsIncidentScreenProps) {
  const [diagOptInConsent, setDiagOptInConsent] = useState(false);
  const [diagTab, setDiagTab] = useState<ExportTab>('json');
  const [diagBundleDto, setDiagBundleDto] = useState<OptInDiagnosticsDto | null>(null);
  const [diagError, setDiagError] = useState<string | null>(null);
  const [diagStatus, setDiagStatus] = useState<string | null>(null);
  const [isDiagBusy, setIsDiagBusy] = useState(false);

  const [incidentOptInConsent, setIncidentOptInConsent] = useState(false);
  const [incidentSeverity, setIncidentSeverity] = useState<IncidentSeverity>('P0');
  const [incidentFamily, setIncidentFamily] = useState<DeviceFamily>('pixel');
  const [incidentCodename, setIncidentCodename] = useState('unknown-device');
  const [incidentStep, setIncidentStep] = useState('verify_boot');
  const [incidentSymptom, setIncidentSymptom] = useState('');
  const [incidentReport, setIncidentReport] = useState<IncidentTriageReport | null>(null);
  const [incidentError, setIncidentError] = useState<string | null>(null);
  const [incidentStatus, setIncidentStatus] = useState<string | null>(null);
  const [isIncidentBusy, setIsIncidentBusy] = useState(false);

  async function handlePreviewDiagnostics() {
    setDiagStatus(null);
    if (!diagOptInConsent) {
      setDiagBundleDto(null);
      setDiagError(
        'Opt-in consent is OFF by default. Enable explicit consent above before generating an offline diagnostics bundle.',
      );
      return;
    }
    setIsDiagBusy(true);
    setDiagError(null);
    const request: DiagnosticsRequest = {
      consent: { opt_in_consented: true },
      app_version: runtimeInfo.app_version,
      platform_label:
        typeof navigator !== 'undefined' && navigator.platform ? navigator.platform : 'desktop',
      device_family: 'unselected',
      codename: scanResult?.data.report.profile.codename ?? 'none',
      verdict_kind: oracleView?.dto.assessment.verdict_kind ?? 'UnknownDevice',
      posture: {
        registry_trust_anchored: runtimeInfo.release_keys_provisioned,
        toctou_staging_enforced: true,
        dry_run_replay_blocked: true,
        external_audit_completed: false,
        internal_open_p0_p1_count: runtimeInfo.release_keys_provisioned ? 0 : 1,
        hardware_tested_units: 0,
      },
      journal_entries: [],
      warnings: scanResult ? [...scanResult.data.report.warnings] : [],
      sensitive_tokens: sensitiveTokens,
    };
    if (!hasTauriRuntime()) {
      setDiagBundleDto(buildOfflinePreviewDiagnostics(request));
      setIsDiagBusy(false);
      return;
    }
    try {
      const dto = await invoke<OptInDiagnosticsDto>('export_opt_in_diagnostics', { request });
      setDiagBundleDto(dto);
    } catch (error: unknown) {
      setDiagBundleDto(null);
      setDiagError(`Diagnostics bundle failed: ${toErrorMessage(error)}`);
    } finally {
      setIsDiagBusy(false);
    }
  }

  async function handleBuildIncidentReport() {
    setIncidentStatus(null);
    if (!incidentOptInConsent) {
      setIncidentReport(null);
      setIncidentError(t(locale, 'incidentConsentRequiredError'));
      return;
    }
    setIsIncidentBusy(true);
    setIncidentError(null);
    const request: IncidentTriageRequest = {
      opt_in_consented: true,
      severity: incidentSeverity,
      app_version: runtimeInfo.app_version,
      host_os:
        typeof navigator !== 'undefined' && navigator.platform ? navigator.platform : 'desktop',
      device_family: incidentFamily,
      codename: incidentCodename.trim() || 'unknown-device',
      bootloader_unlocked: scanResult?.data.report.profile.bootloader_unlocked ?? null,
      failing_step: incidentStep.trim() || 'verify_boot',
      symptom:
        incidentSymptom.trim() ||
        'Device stopped during verification step; no writes attempted.',
      sensitive_tokens: sensitiveTokens,
    };
    if (!hasTauriRuntime()) {
      setIncidentReport(buildOfflinePreviewIncidentTriage(request));
      setIsIncidentBusy(false);
      return;
    }
    try {
      const report = await invoke<IncidentTriageReport>('generate_incident_triage_report', {
        request,
      });
      setIncidentReport(report);
    } catch (error: unknown) {
      setIncidentReport(null);
      setIncidentError(`Incident report failed: ${toErrorMessage(error)}`);
    } finally {
      setIsIncidentBusy(false);
    }
  }

  return (
    <section className="card" aria-labelledby="diagnostics-heading">
      <h2 id="diagnostics-heading">
        <ActivityIcon size={17} />
        <span>{t(locale, 'diagnosticsHeading')}</span>
      </h2>

      <div className="panel-block">
        <h3>Offline Opt-In Diagnostics Bundle (OFF by Default)</h3>
        <p className="panel-hint">
          Disabled by default and strictly offline (never uploaded automatically). Scrubs serials,
          IMEIs, MACs, IPs, unlock keys, passcodes, and OS user paths before preview or manual
          export.
        </p>
        <label
          className="notice notice-preview"
          style={{ display: 'flex', gap: '0.55rem', alignItems: 'center', cursor: 'pointer' }}
        >
          <input
            type="checkbox"
            checked={diagOptInConsent}
            onChange={(e) => {
              const checked = e.target.checked;
              setDiagOptInConsent(checked);
              if (!checked) {
                setDiagBundleDto(null);
                setDiagStatus(null);
              } else {
                setDiagError(null);
              }
            }}
          />
          <span>I opt in to generate an offline redacted diagnostics bundle (no auto-upload)</span>
        </label>

        <div className="actions-row" style={{ marginTop: '0.65rem' }}>
          <button
            type="button"
            className="secondary-button"
            disabled={isDiagBusy}
            onClick={() => void handlePreviewDiagnostics()}
          >
            {isDiagBusy ? 'Building Bundle...' : 'Preview Opt-In Diagnostics Bundle'}
          </button>
        </div>

        {diagError && (
          <p className="notice notice-error" role="alert" style={{ marginTop: '0.65rem' }}>
            {diagError}
          </p>
        )}

        {diagBundleDto && (
          <div style={{ marginTop: '0.75rem' }}>
            <div className="pills-row">
              <span className="pill">
                offline_only: {diagBundleDto.bundle.offline_only ? 'Yes' : 'No'}
              </span>
              <span className="pill">
                auto_upload: {diagBundleDto.bundle.auto_upload ? 'Yes' : 'No'}
              </span>
              <span className="pill">
                scrubbed: {diagBundleDto.bundle.scrubbed ? 'Yes' : 'Clean'}
              </span>
            </div>

            <div className="actions-row" style={{ marginTop: '0.65rem' }}>
              <button
                type="button"
                className="secondary-button"
                onClick={() =>
                  exportTextFile(
                    'rompilot-opt-in-diagnostics.json',
                    diagBundleDto.json,
                    'application/json;charset=utf-8',
                    setDiagStatus,
                  )
                }
              >
                Download Diagnostics JSON
              </button>
              <button
                type="button"
                className="secondary-button"
                onClick={() =>
                  exportTextFile(
                    'rompilot-opt-in-diagnostics.md',
                    diagBundleDto.markdown,
                    'text/markdown;charset=utf-8',
                    setDiagStatus,
                  )
                }
              >
                Download Diagnostics Markdown
              </button>
              <button
                type="button"
                className="secondary-button"
                onClick={() =>
                  void copyTextToClipboard(
                    diagTab === 'json' ? diagBundleDto.json : diagBundleDto.markdown,
                    `${diagTab.toUpperCase()} diagnostics`,
                    setDiagStatus,
                  )
                }
              >
                Copy Diagnostics
              </button>
            </div>
            {diagStatus && <p className="panel-hint">{diagStatus}</p>}

            <div
              className="mode-bar"
              role="tablist"
              aria-label="Diagnostics Bundle Preview"
              style={{ marginTop: '0.65rem' }}
            >
              <button
                type="button"
                role="tab"
                aria-selected={diagTab === 'json'}
                className={diagTab === 'json' ? 'mode-button mode-button-active' : 'mode-button'}
                onClick={() => setDiagTab('json')}
              >
                Diagnostics JSON
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={diagTab === 'markdown'}
                className={
                  diagTab === 'markdown' ? 'mode-button mode-button-active' : 'mode-button'
                }
                onClick={() => setDiagTab('markdown')}
              >
                Diagnostics Markdown
              </button>
            </div>

            <pre className="export-preview">
              {diagTab === 'json' ? diagBundleDto.json : diagBundleDto.markdown}
            </pre>
          </div>
        )}
      </div>

      <div className="panel-block" style={{ marginTop: '1rem' }}>
        <h3>{t(locale, 'incidentPlaybookHeading')}</h3>
        <p className="notice notice-live">{t(locale, 'incidentEmergencyRulesNotice')}</p>

        <div className="oracle-grid" style={{ marginTop: '0.75rem' }}>
          <label className="field-label" htmlFor="incident-severity-select">
            {t(locale, 'incidentSeverityLabel')}
            <select
              id="incident-severity-select"
              className="text-input"
              value={incidentSeverity}
              onChange={(e) => setIncidentSeverity(e.target.value as IncidentSeverity)}
            >
              <option value="P0">P0 — Critical / Boot Fail / Stock Recovery</option>
              <option value="P1">P1 — Blocked Action / Integrity Abort</option>
              <option value="P2">P2 — Non-destructive UX / Docs Clarification</option>
            </select>
          </label>

          <label className="field-label" htmlFor="incident-family-select">
            {t(locale, 'incidentFamilyLabel')}
            <select
              id="incident-family-select"
              className="text-input"
              value={incidentFamily}
              onChange={(e) => setIncidentFamily(e.target.value as DeviceFamily)}
            >
              <option value="pixel">Google Pixel</option>
              <option value="motorola">Motorola</option>
              <option value="one_plus_global">OnePlus Global</option>
            </select>
          </label>

          <label className="field-label" htmlFor="incident-codename-input">
            {t(locale, 'incidentCodenameLabel')}
            <input
              id="incident-codename-input"
              type="text"
              className="text-input"
              value={incidentCodename}
              onChange={(e) => setIncidentCodename(e.target.value)}
            />
          </label>

          <label className="field-label" htmlFor="incident-step-input">
            {t(locale, 'incidentStepLabel')}
            <input
              id="incident-step-input"
              type="text"
              className="text-input"
              value={incidentStep}
              onChange={(e) => setIncidentStep(e.target.value)}
            />
          </label>
        </div>

        <label
          className="field-label"
          htmlFor="incident-symptom-input"
          style={{ marginTop: '0.65rem' }}
        >
          {t(locale, 'incidentSymptomLabel')}
          <input
            id="incident-symptom-input"
            type="text"
            className="text-input"
            value={incidentSymptom}
            placeholder="e.g. Device stopped during verify_boot step"
            onChange={(e) => setIncidentSymptom(e.target.value)}
          />
        </label>

        <label
          className="notice notice-preview"
          style={{
            display: 'flex',
            gap: '0.55rem',
            alignItems: 'center',
            cursor: 'pointer',
            marginTop: '0.65rem',
          }}
        >
          <input
            type="checkbox"
            checked={incidentOptInConsent}
            onChange={(e) => {
              const checked = e.target.checked;
              setIncidentOptInConsent(checked);
              if (!checked) {
                setIncidentReport(null);
                setIncidentStatus(null);
              } else {
                setIncidentError(null);
              }
            }}
          />
          <span>{t(locale, 'incidentOptInLabel')}</span>
        </label>

        <div className="actions-row" style={{ marginTop: '0.65rem' }}>
          <button
            type="button"
            className="secondary-button"
            disabled={isIncidentBusy}
            onClick={() => void handleBuildIncidentReport()}
          >
            {isIncidentBusy
              ? t(locale, 'incidentBuildingButton')
              : t(locale, 'incidentBuildButton')}
          </button>
        </div>

        {incidentError && (
          <p className="notice notice-error" role="alert" style={{ marginTop: '0.65rem' }}>
            {incidentError}
          </p>
        )}

        {incidentReport && (
          <div style={{ marginTop: '0.75rem' }}>
            <p className="notice notice-tauri">{incidentReport.summary}</p>
            <div className="pills-row" style={{ marginTop: '0.5rem' }}>
              <span className="pill">Severity: {incidentReport.severity}</span>
              <span className="pill">
                Freeze Recipe Recommended:{' '}
                {incidentReport.freeze_recipe_recommended ? 'Yes (P0)' : 'No'}
              </span>
              <span className="pill">
                offline_only: {incidentReport.offline_only ? 'Yes' : 'No'}
              </span>
            </div>
            <ul className="evidence-list" style={{ marginTop: '0.6rem' }}>
              {incidentReport.safe_recovery_steps.map((step, idx) => (
                <li key={`${idx}-${step}`}>{step}</li>
              ))}
            </ul>
            <div className="actions-row" style={{ marginTop: '0.65rem' }}>
              <button
                type="button"
                className="secondary-button"
                onClick={() =>
                  exportTextFile(
                    'rompilot-incident-playbook.md',
                    incidentReport.markdown,
                    'text/markdown;charset=utf-8',
                    setIncidentStatus,
                  )
                }
              >
                {t(locale, 'incidentDownloadMarkdownButton')}
              </button>
              <button
                type="button"
                className="secondary-button"
                onClick={() =>
                  void copyTextToClipboard(
                    incidentReport.markdown,
                    'Incident Playbook Markdown',
                    setIncidentStatus,
                  )
                }
              >
                {t(locale, 'incidentCopyMarkdownButton')}
              </button>
            </div>
            {incidentStatus && <p className="panel-hint">{incidentStatus}</p>}
            <pre className="export-preview">{incidentReport.markdown}</pre>
          </div>
        )}
      </div>
    </section>
  );
}
