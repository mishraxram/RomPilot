import { type FormEvent, useCallback, useEffect, useState } from 'react';
import { invoke } from '@tauri-apps/api/core';
import { t, type UiLocale } from '../i18n';
import {
  DROP_CHECK_MALWARE_DISCLAIMER,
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
  const [filePathInput, setFilePathInput] = useState('');
  const [sourceUrlInput, setSourceUrlInput] = useState('');
  const [expectedShaInput, setExpectedShaInput] = useState('');
  const [pairedAndroidInput, setPairedAndroidInput] = useState('');

  const [isDragOver, setIsDragOver] = useState(false);
  const [isInspecting, setIsInspecting] = useState(false);
  const [inspectError, setInspectError] = useState<string | null>(null);
  const [result, setResult] = useState<DropCheckResultDto | null>(null);
  const [showSharePreview, setShowSharePreview] = useState(false);
  const [copyStatus, setCopyStatus] = useState<string | null>(null);

  const currentCodename = scanResult?.data.report.profile.codename ?? null;
  if (prevResetCounter !== resetCounter || prevScanCodename !== currentCodename) {
    setPrevResetCounter(resetCounter);
    setPrevScanCodename(currentCodename);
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

  const runInspection = useCallback(
    async (rawPath: string) => {
      if (!scanResult) {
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
      const profile = scanResult.data.report.profile;

      try {
        const dto = await invoke<DropCheckResultDto>('inspect_local_artifact', {
          filePath: trimmedPath,
          profile,
          officialSourceUrl: trimmedUrl || null,
          officialExpectedSha256: trimmedSha || null,
          pairedRom: trimmedPairedAndroid
            ? {
                codename: profile.codename,
                android_version: trimmedPairedAndroid,
                arch:
                  profile.properties['ro.product.cpu.abi'] ??
                  profile.properties['ro.product.cpu.abilist'] ??
                  null,
              }
            : null,
          bundleJson: bundleJson.trim() || null,
        });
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
      expectedShaInput,
      locale,
      pairedAndroidInput,
      scanResult,
      sourceUrlInput,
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

  async function handleCopyShareReport() {
    if (!result) return;
    if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
      await navigator.clipboard.writeText(result.share_markdown_export);
      setCopyStatus('Copied redacted check report.');
    }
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
      <h2 id="drop-check-heading">{t(locale, 'dropCheckHeading')}</h2>
      <p className="panel-hint">{t(locale, 'dropCheckSubtitle')}</p>
      <p className="notice notice-preview">{DROP_CHECK_MALWARE_DISCLAIMER}</p>

      {!scanResult && (
        <p className="notice notice-preview" style={{ marginTop: '0.65rem' }}>
          {t(locale, 'dropCheckNeedsScanNotice')}
        </p>
      )}

      <div
        role="region"
        aria-label="ROM Dropzone"
        className="pairing-panel"
        style={{
          marginTop: '0.85rem',
          borderStyle: 'dashed',
          borderColor: isDragOver ? '#38bdf8' : '#334155',
        }}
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
        <p className="panel-hint" style={{ marginTop: 0 }}>
          {t(locale, 'dropCheckZonePrompt')}
        </p>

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
              disabled={isInspecting || !scanResult}
            >
              {isInspecting ? t(locale, 'dropCheckRunningButton') : t(locale, 'dropCheckRunButton')}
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
          <div style={{ marginTop: '0.85rem' }}>
            <div className={trustLevelBannerClass(result.report.trust_level)}>
              <div className="pills-row" style={{ marginTop: 0 }}>
                <span className="pill">{result.report.trust_label}</span>
                <span className="pill">{result.report.artifact_kind}</span>
                <span className="pill">{result.report.redacted_file_label}</span>
                <span className="pill">
                  {result.report.may_flash_guided
                    ? 'Guided Lane Allowed (Step 5+)'
                    : result.report.may_flash_expert_only
                      ? 'Expert Lane Only (Unlocked + Stock Required)'
                      : 'Refused — No Override'}
                </span>
              </div>
              <h3 className="verdict-headline">{result.report.headline}</h3>
              <p className="qr-meta">
                Staged SHA-256: <code>{result.report.staged_sha256}</code> ({result.report.staged_bytes}{' '}
                bytes)
              </p>
            </div>

            {result.report.expert_warning && (
              <p className="notice notice-error" role="alert" style={{ marginTop: '0.65rem' }}>
                {result.report.expert_warning}
              </p>
            )}

            <dl className="scan-grid" style={{ marginTop: '0.75rem' }}>
              {rows.map((row) => (
                <div className="scan-field" key={row.label}>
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

            <div className="actions-row" style={{ marginTop: '0.75rem' }}>
              <button
                type="button"
                className="secondary-button"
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
                    onClick={() => void handleCopyShareReport()}
                  >
                    {t(locale, 'shareRedactedCopyButton')}
                  </button>
                  <button
                    type="button"
                    className="secondary-button"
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
                style={{ marginTop: '0.6rem' }}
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
