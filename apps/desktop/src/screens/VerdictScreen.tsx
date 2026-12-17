import { type FormEvent, useState } from 'react';
import { invoke } from '@tauri-apps/api/core';
import { CheckCircleIcon, CopyIcon, ShieldCheckIcon } from '../components/Icons';
import { t, type UiLocale } from '../i18n';
import {
  buildOfflinePreviewOracle,
  copyTextToClipboard,
  formatBytesDisplay,
  formatUnlockPolicy,
  hasTauriRuntime,
  toErrorMessage,
  VAULT_BACKUP_LIMITATION_NOTICE,
  verdictBannerClass,
} from '../preview';
import type {
  ArtifactVerifyDto,
  OracleEvaluationDto,
  OracleViewState,
  RegistryCompatibilityReport,
  RuntimeModeDto,
  ScoutScanViewState,
  VerifiedUpdatePlan,
} from '../types';

export interface VerdictScreenProps {
  locale: UiLocale;
  runtimeInfo: RuntimeModeDto;
  scanResult: ScoutScanViewState | null;
  resetCounter: number;
  bundleJsonInput: string;
  verifyingKeyInput: string;
  oracleView: OracleViewState | null;
  onBundleJsonChange: (value: string) => void;
  onVerifyingKeyChange: (value: string) => void;
  onOracleViewChange: (view: OracleViewState | null) => void;
}

export function VerdictScreen({
  locale,
  runtimeInfo,
  scanResult,
  resetCounter,
  bundleJsonInput,
  verifyingKeyInput,
  oracleView,
  onBundleJsonChange,
  onVerifyingKeyChange,
  onOracleViewChange,
}: VerdictScreenProps) {
  const [prevResetCounter, setPrevResetCounter] = useState(resetCounter);
  const [oracleError, setOracleError] = useState<string | null>(null);
  const [isOracleBusy, setIsOracleBusy] = useState(false);

  const [artifactPathInput, setArtifactPathInput] = useState('');
  const [artifactShaInput, setArtifactShaInput] = useState('');
  const [artifactVerifyResult, setArtifactVerifyResult] = useState<ArtifactVerifyDto | null>(null);
  const [vaultError, setVaultError] = useState<string | null>(null);
  const [isVaultBusy, setIsVaultBusy] = useState(false);

  const [gaManifestInput, setGaManifestInput] = useState('');
  const [gaKeyInput, setGaKeyInput] = useState('');
  const [gaUpdatePlan, setGaUpdatePlan] = useState<VerifiedUpdatePlan | null>(null);
  const [gaRegistryCompat, setGaRegistryCompat] = useState<RegistryCompatibilityReport | null>(null);
  const [gaVerifierError, setGaVerifierError] = useState<string | null>(null);
  const [isGaVerifying, setIsGaVerifying] = useState(false);
  const [copyStatus, setCopyStatus] = useState<string | null>(null);

  if (prevResetCounter !== resetCounter) {
    setPrevResetCounter(resetCounter);
    setOracleError(null);
    setCopyStatus(null);
  }

  async function handleEvaluateSignedRegistry() {
    if (!scanResult) {
      setOracleError('Run a Scout device scan first.');
      return;
    }
    setIsOracleBusy(true);
    setOracleError(null);
    if (!hasTauriRuntime()) {
      const preview = buildOfflinePreviewOracle('unverified_registry');
      onOracleViewChange({
        source: 'browser-preview',
        scenarioLabel: null,
        dto: {
          assessment: preview.assessment,
          signature_error: bundleJsonInput.trim()
            ? 'Ed25519 signature verification requires the Tauri desktop runtime.'
            : null,
          loaded_recipes_count: 0,
        },
      });
      setIsOracleBusy(false);
      return;
    }
    try {
      const dto = await invoke<OracleEvaluationDto>('evaluate_oracle_verdict', {
        profile: scanResult.data.report.profile,
        bundleJson: bundleJsonInput.trim() || null,
        verifyingKeyHex: verifyingKeyInput.trim() || null,
      });
      onOracleViewChange({
        source: scanResult.source,
        scenarioLabel: null,
        dto,
      });
    } catch (error: unknown) {
      setOracleError(`Oracle evaluation failed: ${toErrorMessage(error)}`);
    } finally {
      setIsOracleBusy(false);
    }
  }

  async function handleVerifyLocalArtifact(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const trimmedPath = artifactPathInput.trim();
    const trimmedSha = artifactShaInput.trim();
    if (!trimmedPath || !trimmedSha) {
      setVaultError('Provide both a local file path and expected 64-character SHA-256 hex digest.');
      return;
    }
    setIsVaultBusy(true);
    setVaultError(null);
    setCopyStatus(null);
    if (!hasTauriRuntime()) {
      setArtifactVerifyResult({
        verified: false,
        actual_sha256: null,
        bytes: null,
        message: 'Local file SHA-256 verification requires the Tauri desktop runtime.',
        backup_limitation_notice: VAULT_BACKUP_LIMITATION_NOTICE,
      });
      setIsVaultBusy(false);
      return;
    }
    try {
      const dto = await invoke<ArtifactVerifyDto>('verify_local_artifact_sha256', {
        filePath: trimmedPath,
        expectedSha256: trimmedSha,
      });
      setArtifactVerifyResult(dto);
    } catch (error: unknown) {
      setArtifactVerifyResult(null);
      setVaultError(`Artifact verification failed: ${toErrorMessage(error)}`);
    } finally {
      setIsVaultBusy(false);
    }
  }

  async function handleVerifyUpdateManifest() {
    setGaVerifierError(null);
    setGaUpdatePlan(null);
    setGaRegistryCompat(null);
    const manifestJson = gaManifestInput.trim();
    const keyHex = gaKeyInput.trim() || null;
    if (!manifestJson) {
      setGaVerifierError('Signed update manifest JSON is required.');
      return;
    }
    if (!hasTauriRuntime()) {
      setGaVerifierError(
        'Ed25519 update signature & SemVer verification requires the Tauri desktop runtime.',
      );
      return;
    }
    setIsGaVerifying(true);
    try {
      const plan = await invoke<VerifiedUpdatePlan>('verify_signed_update_manifest', {
        manifestJson,
        verifyingKeyHex: keyHex,
      });
      setGaUpdatePlan(plan);
    } catch (error: unknown) {
      setGaVerifierError(`Update manifest refused (fail-closed): ${toErrorMessage(error)}`);
    } finally {
      setIsGaVerifying(false);
    }
  }

  async function handleCheckRegistryCompat() {
    setGaVerifierError(null);
    setGaRegistryCompat(null);
    setGaUpdatePlan(null);
    const bundleJson = gaManifestInput.trim();
    const keyHex = gaKeyInput.trim() || null;
    if (!bundleJson) {
      setGaVerifierError('Signed registry bundle JSON is required.');
      return;
    }
    if (!hasTauriRuntime()) {
      setGaVerifierError(
        'Registry 1.0.0 compatibility verification requires the Tauri desktop runtime.',
      );
      return;
    }
    setIsGaVerifying(true);
    try {
      const compat = await invoke<RegistryCompatibilityReport>(
        'check_registry_format_compatibility',
        {
          bundleJson,
          verifyingKeyHex: keyHex,
        },
      );
      setGaRegistryCompat(compat);
    } catch (error: unknown) {
      setGaVerifierError(`Registry bundle refused (fail-closed): ${toErrorMessage(error)}`);
    } finally {
      setIsGaVerifying(false);
    }
  }

  return (
    <>
      <section className="card" aria-labelledby="oracle-heading">
        <h2 id="oracle-heading">
          <ShieldCheckIcon size={17} />
          <span>{t(locale, 'oracleHeading')}</span>
        </h2>
        <p className="panel-hint">
          Verifies an offline Ed25519-signed registry bundle exclusively against compiled-in pinned
          production public keys (invariants S1, S2, S3, S11). Unpinned keys are rejected in
          production builds; dev-key overrides can never yield <code>Supported</code>.
        </p>

        <div className="pairing-panel">
          <h3>Signed Registry Bundle Compatibility Check</h3>
          <label className="field-label" htmlFor="oracle-bundle-json">
            Signed Registry Bundle JSON
            <textarea
              id="oracle-bundle-json"
              className="textarea-input"
              value={bundleJsonInput}
              onChange={(e) => onBundleJsonChange(e.target.value)}
              placeholder='{"schema_version":"rompilot.registry.v1",...}'
            />
          </label>
          {runtimeInfo.dev_key_override_enabled && (
            <label
              className="field-label"
              htmlFor="oracle-verifying-key"
              style={{ marginTop: '0.65rem' }}
            >
              Dev-Override Verifying Key (yields Unverified, never Supported)
              <input
                id="oracle-verifying-key"
                type="text"
                className="text-input"
                value={verifyingKeyInput}
                onChange={(e) => onVerifyingKeyChange(e.target.value)}
                placeholder="64-character hex public verifying key (debug dev-key-override only)"
              />
            </label>
          )}
          <div className="actions-row" style={{ marginTop: '0.65rem' }}>
            <button
              type="button"
              className="primary-button"
              onClick={() => void handleEvaluateSignedRegistry()}
              disabled={isOracleBusy || !scanResult}
            >
              <CheckCircleIcon size={15} />
              <span>{isOracleBusy ? 'Verifying…' : 'Evaluate Scanned Device'}</span>
            </button>
          </div>
        </div>

        <div aria-live="polite">
          {oracleError && (
            <p className="notice notice-error" role="alert">
              {oracleError}
            </p>
          )}

          {oracleView && (
            <>
              {oracleView.dto.signature_error && (
                <p className="notice notice-error" role="alert">
                  Signature check failed closed (no downgrade to unsigned):{' '}
                  {oracleView.dto.signature_error}
                </p>
              )}

              <div className={verdictBannerClass(oracleView.dto.assessment.verdict_kind)}>
                <div className="pills-row" style={{ marginTop: 0 }}>
                  <span className="pill">Verdict: {oracleView.dto.assessment.verdict_kind}</span>
                  <span className={oracleView.dto.assessment.registry_verified ? 'pill pill-safe' : 'pill pill-danger'}>
                    Registry Signature:{' '}
                    {oracleView.dto.assessment.registry_verified
                      ? `Verified${oracleView.dto.assessment.registry_key_id ? ` (${oracleView.dto.assessment.registry_key_id})` : ''}`
                      : 'Unverified (Fail-Closed)'}
                  </span>
                  {oracleView.dto.trust_tier && (
                    <span className="pill">
                      Trust Tier:{' '}
                      {oracleView.dto.trust_tier === 'PinnedProductionKey'
                        ? 'Pinned Production Key'
                        : 'Custom Key (Unpinned)'}
                    </span>
                  )}
                </div>
                <h3 className="verdict-headline">{oracleView.dto.assessment.headline}</h3>
                <p className="verdict-why">
                  <strong>Why:</strong> {oracleView.dto.assessment.why_summary}
                </p>
              </div>

              {oracleView.dto.assessment.prerequisites.length > 0 && (
                <div className="subblock">
                  <h3>Prerequisites Required ({oracleView.dto.assessment.prerequisites.length})</h3>
                  <ul className="evidence-list">
                    {oracleView.dto.assessment.prerequisites.map((item, idx) => (
                      <li key={`${idx}-${item}`}>{item}</li>
                    ))}
                  </ul>
                </div>
              )}

              {oracleView.dto.assessment.matched_recipe && (
                <div className="subblock">
                  <h3>Matched Verified Recipe</h3>
                  <dl className="scan-grid">
                    <div className="scan-field">
                      <dt>Codename</dt>
                      <dd>{oracleView.dto.assessment.matched_recipe.codename}</dd>
                    </div>
                    <div className="scan-field">
                      <dt>Models</dt>
                      <dd>{oracleView.dto.assessment.matched_recipe.models.join(', ')}</dd>
                    </div>
                    <div className="scan-field">
                      <dt>SKUs</dt>
                      <dd>
                        {oracleView.dto.assessment.matched_recipe.skus.length > 0
                          ? oracleView.dto.assessment.matched_recipe.skus.join(', ')
                          : 'Any'}
                      </dd>
                    </div>
                    <div className="scan-field">
                      <dt>Unlock Policy</dt>
                      <dd>
                        {formatUnlockPolicy(oracleView.dto.assessment.matched_recipe.unlock_policy)}
                      </dd>
                    </div>
                    <div className="scan-field">
                      <dt>Typed Actions (S11)</dt>
                      <dd>{oracleView.dto.assessment.matched_recipe.actions.join(', ')}</dd>
                    </div>
                  </dl>
                </div>
              )}

              <div className="oracle-grid" style={{ marginTop: '1rem' }}>
                <div className="pairing-panel">
                  <h3>Next Steps</h3>
                  <ul className="evidence-list">
                    {oracleView.dto.assessment.next_steps.map((step, idx) => (
                      <li key={`${idx}-${step}`}>{step}</li>
                    ))}
                  </ul>
                </div>
                <div className="pairing-panel">
                  <h3>Safety Guarantees</h3>
                  <ul className="evidence-list">
                    {oracleView.dto.assessment.safety_notes.map((note, idx) => (
                      <li key={`${idx}-${note}`}>{note}</li>
                    ))}
                  </ul>
                </div>
              </div>
            </>
          )}
        </div>
      </section>

      <section className="card" aria-labelledby="vault-heading">
        <h2 id="vault-heading">
          <CheckCircleIcon size={17} />
          <span>{t(locale, 'vaultHeading')}</span>
        </h2>
        <p className="notice notice-preview">{VAULT_BACKUP_LIMITATION_NOTICE}</p>

        <div className="oracle-grid" style={{ marginTop: '0.85rem' }}>
          <div className="pairing-panel">
            <h3>Verify Local ROM / Stock Restore SHA-256</h3>
            <p className="panel-hint">
              Streams and hashes an explicit non-symlink file handle on disk (audited <code>sha2</code>
              ).
            </p>
            <form className="pairing-form" onSubmit={(e) => void handleVerifyLocalArtifact(e)}>
              <label className="field-label" htmlFor="vault-file-path">
                Local Artifact Path
                <input
                  id="vault-file-path"
                  type="text"
                  className="text-input"
                  value={artifactPathInput}
                  onChange={(e) => setArtifactPathInput(e.target.value)}
                  placeholder="/path/to/rom-or-stock-image.zip"
                />
              </label>
              <label className="field-label" htmlFor="vault-expected-sha">
                Expected Signed SHA-256 (64-char hex)
                <input
                  id="vault-expected-sha"
                  type="text"
                  className="text-input"
                  value={artifactShaInput}
                  onChange={(e) => setArtifactShaInput(e.target.value)}
                  placeholder="64 lowercase hex characters"
                />
              </label>
              <div className="actions-row">
                <button type="submit" className="primary-button" disabled={isVaultBusy}>
                  Verify Artifact SHA-256
                </button>
              </div>
            </form>
            {vaultError && (
              <p className="notice notice-error" role="alert" style={{ marginTop: '0.65rem' }}>
                {vaultError}
              </p>
            )}
            {artifactVerifyResult && (
              <div
                className={
                  artifactVerifyResult.verified ? 'notice notice-live' : 'notice notice-error'
                }
                role={artifactVerifyResult.verified ? undefined : 'alert'}
                style={{ marginTop: '0.65rem' }}
              >
                <p style={{ margin: 0 }}>{artifactVerifyResult.message}</p>
                {artifactVerifyResult.actual_sha256 && (
                  <div className="build-sha-row" style={{ marginTop: '0.4rem' }}>
                    <code className="hash-code">{artifactVerifyResult.actual_sha256}</code>
                    <button
                      type="button"
                      className="secondary-button button-sm"
                      onClick={() =>
                        void copyTextToClipboard(
                          artifactVerifyResult.actual_sha256 ?? '',
                          'Verified SHA-256',
                          setCopyStatus,
                        )
                      }
                    >
                      <CopyIcon size={12} />
                      <span>{t(locale, 'copyLabel')}</span>
                    </button>
                  </div>
                )}
              </div>
            )}
            {copyStatus && <p className="panel-hint" style={{ marginBottom: 0 }}>{copyStatus}</p>}
          </div>

          <div className="pairing-panel">
            <h3>{t(locale, 'gaUpdaterHeading')}</h3>
            <label className="field-label" htmlFor="ga-manifest-input">
              {t(locale, 'gaUpdaterManifestLabel')}
              <textarea
                id="ga-manifest-input"
                className="textarea-input"
                rows={4}
                value={gaManifestInput}
                onChange={(e) => setGaManifestInput(e.target.value)}
                placeholder='{"schema_version":"rompilot.update.v1",...}'
              />
            </label>
            {runtimeInfo.dev_key_override_enabled && (
              <label
                className="field-label"
                htmlFor="ga-key-input"
                style={{ marginTop: '0.5rem' }}
              >
                {t(locale, 'gaUpdaterKeyLabel')}
                <input
                  id="ga-key-input"
                  type="text"
                  className="text-input"
                  value={gaKeyInput}
                  onChange={(e) => setGaKeyInput(e.target.value)}
                  placeholder="64 lowercase hex characters"
                />
              </label>
            )}
            <div className="actions-row" style={{ marginTop: '0.65rem' }}>
              <button
                type="button"
                className="secondary-button"
                disabled={isGaVerifying}
                onClick={() => void handleVerifyUpdateManifest()}
              >
                {isGaVerifying
                  ? t(locale, 'gaUpdaterCheckingButton')
                  : t(locale, 'gaUpdaterCheckButton')}
              </button>
              <button
                type="button"
                className="secondary-button"
                disabled={isGaVerifying}
                onClick={() => void handleCheckRegistryCompat()}
              >
                {isGaVerifying
                  ? t(locale, 'gaRegistryCheckingButton')
                  : t(locale, 'gaRegistryCheckButton')}
              </button>
            </div>
            {gaVerifierError && (
              <p className="notice notice-error" role="alert" style={{ marginTop: '0.65rem' }}>
                {gaVerifierError}
              </p>
            )}
            {gaUpdatePlan && (
              <div style={{ marginTop: '0.7rem' }}>
                <p className="notice notice-tauri">
                  Verified Update Plan: v{gaUpdatePlan.app_version} ({gaUpdatePlan.channel}, key{' '}
                  {gaUpdatePlan.key_id}, trust tier {gaUpdatePlan.trust_tier}) — artifact{' '}
                  <code>{gaUpdatePlan.artifact.filename}</code> (
                  {formatBytesDisplay(gaUpdatePlan.artifact.bytes)}), explicit confirmation{' '}
                  {gaUpdatePlan.needs_user_confirmation ? 'required' : 'granted'}.
                </p>
              </div>
            )}
            {gaRegistryCompat && (
              <div style={{ marginTop: '0.7rem' }}>
                <p className="notice notice-tauri">{gaRegistryCompat.summary}</p>
              </div>
            )}
          </div>
        </div>
      </section>
    </>
  );
}
