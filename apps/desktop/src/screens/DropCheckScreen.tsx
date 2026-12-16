import { type FormEvent, useCallback, useEffect, useState } from 'react';
import { invoke } from '@tauri-apps/api/core';
import {
  AlertTriangleIcon,
  CheckCircleIcon,
  CopyIcon,
  ShieldCheckIcon,
  UploadDropIcon,
} from '../components/Icons';
import { t, type UiLocale } from '../i18n';
import {
  buildManualTargetProfile,
  copyTextToClipboard,
  DROP_CHECK_MALWARE_DISCLAIMER,
  formatBytesDisplay,
  hasTauriRuntime,
  toErrorMessage,
  trustLevelBannerClass,
} from '../preview';
import type { DropCheckPrefill, DropCheckResultDto, ScoutScanViewState } from '../types';

export interface DropCheckScreenProps {
  locale: UiLocale;
  scanResult: ScoutScanViewState | null;
  resetCounter: number;
  bundleJson: string;
  prefill?: DropCheckPrefill | null;
}

type TargetCheckMode = 'scanned' | 'manual';

export function DropCheckScreen({
  locale,
  scanResult,
  resetCounter,
  bundleJson,
  prefill = null,
}: DropCheckScreenProps) {
  const [prevResetCounter, setPrevResetCounter] = useState(resetCounter);
  const [prevScanCodename, setPrevScanCodename] = useState<string | null>(
    scanResult?.data.report.profile.codename ?? null,
  );
  const [prevPrefillSeq, setPrevPrefillSeq] = useState<number>(0);

  const [targetMode, setTargetMode] = useState<TargetCheckMode>('scanned');
  const [manualCodename, setManualCodename] = useState('');
  const [manualModel, setManualModel] = useState('');
  const [manualAndroid, setManualAndroid] = useState('');
  const [manualPatch, setManualPatch] = useState('');

  const [filePathInput, setFilePathInput] = useState('');
  const [sourceUrlInput, setSourceUrlInput] = useState('');
  const [expectedShaInput, setExpectedShaInput] = useState('');
  const [pairedAndroidInput, setPairedAndroidInput] = useState('');

  const [isDragOver, setIsDragOver] = useState(false);
  const [isInspecting, setIsInspecting] = useState(false);
  const [inspectError, setInspectError] = useState<string | null>(null);
  const [result, setResult] = useState<DropCheckResultDto | null>(null);
  const [usedOfflineTarget, setUsedOfflineTarget] = useState(false);
  const [showSharePreview, setShowSharePreview] = useState(false);
  const [copyStatus, setCopyStatus] = useState<string | null>(null);

  const currentCodename = scanResult?.data.report.profile.codename ?? null;
  if (prevResetCounter !== resetCounter || prevScanCodename !== currentCodename) {
    setPrevResetCounter(resetCounter);
    setPrevScanCodename(currentCodename);
    if (currentCodename !== null) {
      setTargetMode('scanned');
    }
    setResult(null);
    setInspectError(null);
    setShowSharePreview(false);
    setCopyStatus(null);
  }
  if (prefill && prefill.seq !== prevPrefillSeq) {
    setPrevPrefillSeq(prefill.seq);
    if (prefill.filePath !== undefined) setFilePathInput(prefill.filePath);
    if (prefill.sourceUrl !== undefined) setSourceUrlInput(prefill.sourceUrl);
    if (prefill.expectedSha256 !== undefined) setExpectedShaInput(prefill.expectedSha256);
    setResult(null);
    setInspectError(null);
  }

  const effectiveProfile =
    targetMode === 'scanned'
      ? scanResult?.data.report.profile ?? null
      : manualCodename.trim()
        ? buildManualTargetProfile(manualCodename, manualModel, manualAndroid, manualPatch)
        : null;

  const canRunCheck = effectiveProfile !== null;

  const runInspection = useCallback(
    async (rawPath: string) => {
      if (!effectiveProfile) {
        setInspectError(t(locale, 'dropCheckNeedsScanNotice'));
        return;
      }
      const trimmedPath = rawPath.trim();
      if (!trimmedPath) {
        setInspectError('Provide or drop a local ROM, fastboot, recovery, .img, or add-on file.');
        return;
      }

      setIsInspecting(true);
      setInspectError(null);
      setCopyStatus(null);

      if (!hasTauriRuntime()) {
        setResult(null);
        setInspectError(
          'Offline staged Drop & Check file parsing requires the Tauri desktop runtime.',
        );
        setIsInspecting(false);
        return;
      }

      const trimmedUrl = sourceUrlInput.trim();
      const trimmedSha = expectedShaInput.trim();
      const trimmedPairedAndroid = pairedAndroidInput.trim();
      const offlineTargetFlag = targetMode === 'manual';

      try {
        const dto = await invoke<DropCheckResultDto>('inspect_local_artifact', {
          filePath: trimmedPath,
          profile: effectiveProfile,
          officialSourceUrl: trimmedUrl || null,
          officialExpectedSha256: trimmedSha || null,
          pairedRom: trimmedPairedAndroid
            ? {
                codename: effectiveProfile.codename,
                android_version: trimmedPairedAndroid,
                arch:
                  effectiveProfile.properties['ro.product.cpu.abi'] ??
                  effectiveProfile.properties['ro.product.cpu.abilist'] ??
                  null,
              }
            : null,
          bundleJson: bundleJson.trim() || null,
        });
        setUsedOfflineTarget(offlineTargetFlag);
        setResult(dto);
        setShowSharePreview(false);
      } catch (error: unknown) {
        setResult(null);
        setInspectError(`Drop & Check refused file: ${toErrorMessage(error)}`);
      } finally {
        setIsInspecting(false);
      }
    },
    [
      bundleJson,
      effectiveProfile,
      expectedShaInput,
      locale,
      pairedAndroidInput,
      sourceUrlInput,
      targetMode,
    ],
  );

  useEffect(() => {
    if (!hasTauriRuntime()) {
      return;
    }
    let unlisten: (() => void) | undefined;
    let cancelled = false;
    void import('@tauri-apps/api/webview')
      .then(async ({ getCurrentWebview }) => {
        const webview = getCurrentWebview();
        if (!webview || typeof webview.onDragDropEvent !== 'function') {
          return;
        }
        const fn = await webview.onDragDropEvent((event) => {
          if (cancelled) {
            return;
          }
          if (event.payload.type === 'enter') {
            setIsDragOver(true);
          } else if (event.payload.type === 'leave') {
            setIsDragOver(false);
          } else if (event.payload.type === 'drop') {
            setIsDragOver(false);
            const droppedPath = event.payload.paths[0];
            if (droppedPath) {
              setFilePathInput(droppedPath);
              void runInspection(droppedPath);
            }
          }
        });
        if (cancelled) {
          fn();
        } else {
          unlisten = fn;
        }
      })
      .catch(() => {});

    return () => {
      cancelled = true;
      if (unlisten) {
        unlisten();
      }
    };
  }, [runInspection]);

  function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    void runInspection(filePathInput);
  }

  function handleDownloadShareReport() {
    if (!result) return;
    const blob = new Blob([result.share_markdown_export], {
      type: 'text/markdown;charset=utf-8',
    });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = 'rompilot-drop-check-redacted.md';
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
  }

  const rows = result
    ? [
        result.report.device_row,
        result.report.firmware_row,
        result.report.rollback_row,
        result.report.origin_row,
        result.report.not_checked_row,
      ]
    : [];

  return (
    <section className="card" aria-labelledby="drop-check-heading">
      <div className="section-header-row">
        <h2 id="drop-check-heading">
          <ShieldCheckIcon size={17} />
          <span>{t(locale, 'dropCheckHeading')}</span>
        </h2>

        <div className="mode-bar" role="group" aria-label="Target Profile Mode">
          <button
            type="button"
            className={targetMode === 'scanned' ? 'mode-button mode-button-active' : 'mode-button'}
            aria-pressed={targetMode === 'scanned'}
            onClick={() => setTargetMode('scanned')}
          >
            {t(locale, 'dropCheckModeScanned')}
            {scanResult ? ` (${scanResult.data.report.profile.codename})` : ''}
          </button>
          <button
            type="button"
            className={targetMode === 'manual' ? 'mode-button mode-button-active' : 'mode-button'}
            aria-pressed={targetMode === 'manual'}
            onClick={() => setTargetMode('manual')}
          >
            {t(locale, 'dropCheckModeManual')}
          </button>
        </div>
      </div>

      <p className="panel-hint">{t(locale, 'dropCheckSubtitle')}</p>
      <p className="notice notice-preview">{DROP_CHECK_MALWARE_DISCLAIMER}</p>

      {targetMode === 'scanned' && !scanResult && (
        <p className="notice notice-preview" style={{ marginTop: '0.65rem' }}>
          {t(locale, 'dropCheckNeedsScanNotice')}
        </p>
      )}

      {targetMode === 'manual' && (
        <div className="pairing-panel" style={{ marginTop: '0.8rem' }}>
          <p className="notice notice-tauri" style={{ marginTop: 0, marginBottom: '0.75rem' }}>
            {t(locale, 'dropCheckManualNotice')}
          </p>
          <div className="pairing-layout">
            <label className="field-label" htmlFor="drop-check-manual-codename">
              {t(locale, 'dropCheckManualCodenameLabel')}
              <input
                id="drop-check-manual-codename"
                type="text"
                className="text-input"
                value={manualCodename}
                onChange={(e) => setManualCodename(e.target.value)}
                placeholder="e.g. bluejay, panther, gta7lite"
              />
            </label>
            <label className="field-label" htmlFor="drop-check-manual-model">
              {t(locale, 'dropCheckManualModelLabel')}
              <input
                id="drop-check-manual-model"
                type="text"
                className="text-input"
                value={manualModel}
                onChange={(e) => setManualModel(e.target.value)}
                placeholder="e.g. Pixel 6a"
              />
            </label>
            <label className="field-label" htmlFor="drop-check-manual-android">
              {t(locale, 'dropCheckManualAndroidLabel')}
              <input
                id="drop-check-manual-android"
                type="text"
                className="text-input"
                value={manualAndroid}
                onChange={(e) => setManualAndroid(e.target.value)}
                placeholder="e.g. 15"
              />
            </label>
            <label className="field-label" htmlFor="drop-check-manual-patch">
              {t(locale, 'dropCheckManualPatchLabel')}
              <input
                id="drop-check-manual-patch"
                type="text"
                className="text-input"
                value={manualPatch}
                onChange={(e) => setManualPatch(e.target.value)}
                placeholder="e.g. 2026-05-01"
              />
            </label>
          </div>
        </div>
      )}

      <div
        role="region"
        aria-label="ROM Dropzone"
        className={isDragOver ? 'dropzone-box dropzone-box-active' : 'dropzone-box'}
        onDragOver={(e) => {
          e.preventDefault();
          setIsDragOver(true);
        }}
        onDragLeave={() => setIsDragOver(false)}
        onDrop={(e) => {
          e.preventDefault();
          setIsDragOver(false);
        }}
      >
        <div className="dropzone-hero">
          <span className="dropzone-icon">
            <UploadDropIcon size={22} />
          </span>
          <div>
            <p className="panel-hint" style={{ margin: 0, color: '#e2e8f0', fontWeight: 500 }}>
              {t(locale, 'dropCheckZonePrompt')}
            </p>
            <div className="pills-row" style={{ marginTop: '0.4rem' }}>
              <span className="pill">OTA .zip</span>
              <span className="pill">Fastboot .zip</span>
              <span className="pill">Legacy .zip</span>
              <span className="pill">Bare .img (L2/L3 Hash)</span>
              <span className="pill">GApps / Add-on</span>
            </div>
          </div>
        </div>

        <form className="pairing-form" onSubmit={handleSubmit}>
          <label className="field-label" htmlFor="drop-check-file-path">
            {t(locale, 'dropCheckFilePathLabel')}
            <input
              id="drop-check-file-path"
              type="text"
              className="text-input"
              value={filePathInput}
              onChange={(e) => setFilePathInput(e.target.value)}
              placeholder="/path/to/rom.zip or boot.img"
            />
          </label>

          <div className="pairing-layout">
            <label className="field-label" htmlFor="drop-check-source-url">
              {t(locale, 'dropCheckSourceUrlLabel')}
              <input
                id="drop-check-source-url"
                type="text"
                className="text-input"
                value={sourceUrlInput}
                onChange={(e) => setSourceUrlInput(e.target.value)}
                placeholder="https://download.lineageos.org/..."
              />
            </label>

            <label className="field-label" htmlFor="drop-check-expected-sha">
              {t(locale, 'dropCheckExpectedShaLabel')}
              <input
                id="drop-check-expected-sha"
                type="text"
                className="text-input"
                value={expectedShaInput}
                onChange={(e) => setExpectedShaInput(e.target.value)}
                placeholder="64 lowercase hex characters"
              />
            </label>
          </div>

          <label className="field-label" htmlFor="drop-check-paired-android">
            {t(locale, 'dropCheckPairedAndroidLabel')}
            <input
              id="drop-check-paired-android"
              type="text"
              className="text-input"
              value={pairedAndroidInput}
              onChange={(e) => setPairedAndroidInput(e.target.value)}
              placeholder="e.g. 15"
            />
          </label>

          <div className="actions-row">
            <button
              type="submit"
              className="primary-button"
              disabled={isInspecting || !canRunCheck}
            >
              <UploadDropIcon size={15} />
              <span>
                {isInspecting ? t(locale, 'dropCheckRunningButton') : t(locale, 'dropCheckRunButton')}
              </span>
            </button>
            {result && (
              <button
                type="button"
                className="secondary-button"
                onClick={() => {
                  setResult(null);
                  setInspectError(null);
                  setShowSharePreview(false);
                }}
              >
                {t(locale, 'dropCheckResetButton')}
              </button>
            )}
          </div>
        </form>
      </div>

      <div aria-live="polite">
        {inspectError && (
          <p className="notice notice-error" role="alert">
            {inspectError}
          </p>
        )}

        {result && (
          <div style={{ marginTop: '0.95rem' }}>
            <div className={trustLevelBannerClass(result.report.trust_level)}>
              <div className="pills-row" style={{ marginTop: 0 }}>
                <span className="pill">
                  {result.report.may_flash_guided ? (
                    <CheckCircleIcon size={12} />
                  ) : (
                    <AlertTriangleIcon size={12} />
                  )}
                  <span>{result.report.trust_label}</span>
                </span>
                <span className="pill">{result.report.artifact_kind}</span>
                <span className="pill">{result.report.redacted_file_label}</span>
                <span
                  className={
                    result.report.may_flash_guided
                      ? 'pill pill-safe'
                      : result.report.may_flash_expert_only
                        ? 'pill pill-warn'
                        : 'pill pill-danger'
                  }
                >
                  {result.report.may_flash_guided
                    ? 'Guided Lane Allowed (Step 5+)'
                    : result.report.may_flash_expert_only
                      ? 'Expert Lane Only (Unlocked + Stock Required)'
                      : 'Refused — No Override'}
                </span>
                {usedOfflineTarget && (
                  <span className="pill pill-warn">Offline Manual Codename Only</span>
                )}
              </div>

              <h3 className="verdict-headline">{result.report.headline}</h3>
              <div className="build-sha-row" style={{ marginTop: '0.4rem' }}>
                <span>Staged SHA-256:</span>
                <code className="hash-code">{result.report.staged_sha256}</code>
                <span>· {formatBytesDisplay(result.report.staged_bytes)}</span>
                <button
                  type="button"
                  className="secondary-button button-sm"
                  onClick={() =>
                    void copyTextToClipboard(
                      result.report.staged_sha256,
                      'Staged SHA-256',
                      setCopyStatus,
                    )
                  }
                >
                  <CopyIcon size={12} />
                  <span>{t(locale, 'copyLabel')}</span>
                </button>
              </div>
            </div>

            {result.report.expert_warning && (
              <p className="notice notice-error" role="alert" style={{ marginTop: '0.7rem' }}>
                {result.report.expert_warning}
              </p>
            )}

            <dl className="scorecard-grid">
              {rows.map((row) => (
                <div className="scorecard-row" key={row.label}>
                  <dt>
                    {row.label} — {row.status}
                  </dt>
                  <dd>{row.detail}</dd>
                </div>
              ))}
            </dl>

            {result.report.warnings.length > 0 && (
              <div className="subblock">
                <h3>Warnings</h3>
                <ul className="evidence-list">
                  {result.report.warnings.map((w, idx) => (
                    <li key={`${idx}-${w}`}>{w}</li>
                  ))}
                </ul>
              </div>
            )}

            <div className="actions-row" style={{ marginTop: '0.85rem' }}>
              <button
                type="button"
                className="secondary-button"
                aria-expanded={showSharePreview}
                onClick={() => setShowSharePreview((v) => !v)}
              >
                {showSharePreview
                  ? t(locale, 'dropCheckHideShareButton')
                  : t(locale, 'dropCheckShareButton')}
              </button>
              {showSharePreview && (
                <>
                  <button
                    type="button"
                    className="secondary-button"
                    onClick={() =>
                      void copyTextToClipboard(
                        result.share_markdown_export,
                        'Redacted Drop Check Report',
                        setCopyStatus,
                      )
                    }
                  >
                    <CopyIcon size={13} />
                    <span>{t(locale, 'shareRedactedCopyButton')}</span>
                  </button>
                  <button
                    type="button"
                    className="primary-button"
                    onClick={handleDownloadShareReport}
                  >
                    {t(locale, 'shareRedactedDownloadButton')}
                  </button>
                </>
              )}
              {copyStatus && <span className="pill">{copyStatus}</span>}
            </div>

            {showSharePreview && (
              <pre
                aria-label="Shareable Redacted Drop Check Preview"
                className="export-preview"
                style={{ marginTop: '0.65rem' }}
              >
                {result.share_markdown_export}
              </pre>
            )}
          </div>
        )}
      </div>
    </section>
  );
}
