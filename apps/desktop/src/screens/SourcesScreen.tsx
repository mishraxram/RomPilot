import { type FormEvent, useState } from 'react';
import { invoke } from '@tauri-apps/api/core';
import { t, type UiLocale } from '../i18n';
import { hasTauriRuntime, toErrorMessage } from '../preview';
import type {
  AggregatedSearchReport,
  RomSourceBuild,
  RuntimeModeDto,
  ScoutScanViewState,
  SourceDownloadResultDto,
  VerifiedPublisherManifestDto,
} from '../types';

export interface SourcesScreenProps {
  locale: UiLocale;
  runtimeInfo: RuntimeModeDto;
  scanResult: ScoutScanViewState | null;
  resetCounter: number;
  onPrefillDropCheck: (args: {
    filePath?: string;
    sourceUrl?: string;
    expectedSha256?: string;
  }) => void;
}

export function SourcesScreen({
  locale,
  runtimeInfo,
  scanResult,
  resetCounter,
  onPrefillDropCheck,
}: SourcesScreenProps) {
  const scannedCodename = scanResult?.data.report.profile.codename ?? '';
  const [prevResetCounter, setPrevResetCounter] = useState(resetCounter);
  const [prevScannedCodename, setPrevScannedCodename] = useState(scannedCodename);

  const [codenameInput, setCodenameInput] = useState(scannedCodename);
  const [isPixelHint, setIsPixelHint] = useState(false);
  const [isSearching, setIsSearching] = useState(false);
  const [searchError, setSearchError] = useState<string | null>(null);
  const [searchReport, setSearchReport] = useState<AggregatedSearchReport | null>(null);
  const [downloadStatus, setDownloadStatus] = useState<string | null>(null);
  const [downloadingUrl, setDownloadingUrl] = useState<string | null>(null);

  const [manifestJsonInput, setManifestJsonInput] = useState('');
  const [publisherKeyInput, setPublisherKeyInput] = useState('');
  const [isVerifyingManifest, setIsVerifyingManifest] = useState(false);
  const [manifestError, setManifestError] = useState<string | null>(null);
  const [verifiedManifest, setVerifiedManifest] =
    useState<VerifiedPublisherManifestDto | null>(null);

  if (prevResetCounter !== resetCounter || prevScannedCodename !== scannedCodename) {
    setPrevResetCounter(resetCounter);
    setPrevScannedCodename(scannedCodename);
    if (scannedCodename) {
      setCodenameInput(scannedCodename);
    }
    setSearchReport(null);
    setSearchError(null);
    setDownloadStatus(null);
    setManifestError(null);
    setVerifiedManifest(null);
  }

  async function handleSearchSources(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const targetCodename = codenameInput.trim();
    if (!targetCodename) {
      setSearchError('Enter or scan a device codename (e.g. bluejay, panther) first.');
      return;
    }

    setIsSearching(true);
    setSearchError(null);
    setDownloadStatus(null);

    if (!hasTauriRuntime()) {
      setSearchReport(null);
      setSearchError('Live HTTPS ROM source queries require the Tauri desktop runtime.');
      setIsSearching(false);
      return;
    }

    try {
      const report = await invoke<AggregatedSearchReport>('search_official_rom_sources', {
        codename: targetCodename,
        isPixelHint,
      });
      setSearchReport(report);
    } catch (error: unknown) {
      setSearchReport(null);
      setSearchError(`ROM source lookup failed: ${toErrorMessage(error)}`);
    } finally {
      setIsSearching(false);
    }
  }

  async function handleDownloadAndSendToCheck(build: RomSourceBuild) {
    if (!build.sha256 || !build.size) {
      setDownloadStatus(
        'Refusing direct download: source entry lacks both SHA-256 and exact byte size for resumable verification.',
      );
      return;
    }
    if (!hasTauriRuntime()) {
      setDownloadStatus('Verified resumable downloads require the Tauri desktop runtime.');
      return;
    }

    setDownloadingUrl(build.url);
    setDownloadStatus(null);
    try {
      const dl = await invoke<SourceDownloadResultDto>('download_verified_rom_artifact', {
        url: build.url,
        filename: build.filename,
        expectedSha256: build.sha256,
        expectedBytes: build.size,
      });
      setDownloadStatus(
        `Verified download (${dl.bytes} bytes, SHA-256 ${dl.sha256.slice(0, 12)}…) staged into Drop & Check below.`,
      );
      onPrefillDropCheck({
        filePath: dl.verified_path,
        sourceUrl: build.official ? build.url : undefined,
        expectedSha256: build.official ? dl.sha256 : undefined,
      });
    } catch (error: unknown) {
      setDownloadStatus(`Download refused: ${toErrorMessage(error)}`);
    } finally {
      setDownloadingUrl(null);
    }
  }

  async function handleVerifyPublisherManifest() {
    const raw = manifestJsonInput.trim();
    if (!raw) {
      setManifestError('Paste a signed Telegram Path B rompilot.json manifest first.');
      return;
    }
    setIsVerifyingManifest(true);
    setManifestError(null);
    setVerifiedManifest(null);

    if (!hasTauriRuntime()) {
      setManifestError(
        'Ed25519 publisher manifest verification requires the Tauri desktop runtime.',
      );
      setIsVerifyingManifest(false);
      return;
    }

    try {
      const dto = await invoke<VerifiedPublisherManifestDto>(
        'verify_telegram_publisher_manifest',
        {
          manifestJson: raw,
          expectedCodename: codenameInput.trim() || null,
          verifyingKeyHex: publisherKeyInput.trim() || null,
        },
      );
      setVerifiedManifest(dto);
    } catch (error: unknown) {
      setManifestError(`Publisher manifest refused: ${toErrorMessage(error)}`);
    } finally {
      setIsVerifyingManifest(false);
    }
  }

  return (
    <section className="card" aria-labelledby="rom-sources-heading">
      <h2 id="rom-sources-heading">{t(locale, 'sourcesHeading')}</h2>
      <p className="panel-hint">{t(locale, 'sourcesSubtitle')}</p>
      <p className="notice notice-preview">{t(locale, 'sourcesRuleNotice')}</p>

      <div className="pairing-layout" style={{ marginTop: '0.85rem' }}>
        <div className="pairing-panel">
          <h3>Official Discovery Feeds (1–4)</h3>
          <form className="pairing-form" onSubmit={(e) => void handleSearchSources(e)}>
            <label className="field-label" htmlFor="sources-codename-input">
              {t(locale, 'sourcesCodenameLabel')}
              <input
                id="sources-codename-input"
                type="text"
                className="text-input"
                value={codenameInput}
                onChange={(e) => setCodenameInput(e.target.value)}
                placeholder="e.g. bluejay, panther, gta7lite"
              />
            </label>
            <label
              className="field-label"
              style={{ flexDirection: 'row', alignItems: 'center', gap: '0.5rem' }}
            >
              <input
                type="checkbox"
                checked={isPixelHint}
                onChange={(e) => setIsPixelHint(e.target.checked)}
              />
              <span>{t(locale, 'sourcesPixelHintLabel')}</span>
            </label>
            <div className="actions-row">
              <button type="submit" className="primary-button" disabled={isSearching}>
                {isSearching ? t(locale, 'sourcesSearchingButton') : t(locale, 'sourcesSearchButton')}
              </button>
            </div>
          </form>

          {searchError && (
            <p className="notice notice-error" role="alert" style={{ marginTop: '0.65rem' }}>
              {searchError}
            </p>
          )}
          {downloadStatus && (
            <p className="notice notice-tauri" style={{ marginTop: '0.65rem' }}>
              {downloadStatus}
            </p>
          )}
        </div>

        <div className="pairing-panel">
          <h3>{t(locale, 'sourcesTelegramHeading')}</h3>
          <p className="panel-hint" style={{ marginTop: 0 }}>
            {t(locale, 'sourcesTelegramHelp')}
          </p>
          <label className="field-label" htmlFor="telegram-manifest-json">
            {t(locale, 'sourcesTelegramManifestLabel')}
            <textarea
              id="telegram-manifest-json"
              className="textarea-input"
              rows={4}
              value={manifestJsonInput}
              onChange={(e) => setManifestJsonInput(e.target.value)}
              placeholder='{"schema_version":"rompilot.publisher.v1",...}'
            />
          </label>
          {runtimeInfo.dev_key_override_enabled && (
            <label
              className="field-label"
              htmlFor="telegram-publisher-key"
              style={{ marginTop: '0.5rem' }}
            >
              Dev-Override Publisher Key (Unpinned — dev-key-override only)
              <input
                id="telegram-publisher-key"
                type="text"
                className="text-input"
                value={publisherKeyInput}
                onChange={(e) => setPublisherKeyInput(e.target.value)}
                placeholder="64 lowercase hex characters"
              />
            </label>
          )}
          <div className="actions-row" style={{ marginTop: '0.65rem' }}>
            <button
              type="button"
              className="secondary-button"
              disabled={isVerifyingManifest}
              onClick={() => void handleVerifyPublisherManifest()}
            >
              {t(locale, 'sourcesTelegramVerifyButton')}
            </button>
          </div>
          {manifestError && (
            <p className="notice notice-error" role="alert" style={{ marginTop: '0.65rem' }}>
              {manifestError}
            </p>
          )}
          {verifiedManifest && (
            <div className="notice notice-preview" style={{ marginTop: '0.65rem' }}>
              <div className="pills-row" style={{ marginTop: 0 }}>
                <span className="badge">
                  {t(locale, 'sourcesMaintainerSignedBy')}{' '}
                  {verifiedManifest.verified.publisher_id} —{' '}
                  {t(locale, 'sourcesMaintainerNotSafeSuffix')}
                </span>
                <span className="pill">{verifiedManifest.verified.channel_handle}</span>
                <span className="pill">Key: {verifiedManifest.verified.key_id}</span>
                <span className="pill">Tier: {verifiedManifest.verified.trust_tier}</span>
              </div>
              <p className="verdict-why" style={{ marginTop: '0.35rem' }}>
                <strong>
                  {verifiedManifest.verified.build.project} {verifiedManifest.verified.build.version}
                </strong>{' '}
                — {verifiedManifest.discovery_notice}
              </p>
              {verifiedManifest.verified.build.unverified_claim && (
                <p className="notice notice-error" style={{ marginTop: '0.45rem' }}>
                  {verifiedManifest.verified.build.unverified_claim}
                </p>
              )}
              <div className="actions-row" style={{ marginTop: '0.5rem' }}>
                <button
                  type="button"
                  className="secondary-button"
                  onClick={() => void handleDownloadAndSendToCheck(verifiedManifest.verified.build)}
                  disabled={downloadingUrl !== null}
                >
                  Download &amp; Verify via Step 3
                </button>
              </div>
            </div>
          )}
        </div>
      </div>

      {searchReport && (
        <div style={{ marginTop: '0.9rem' }} aria-live="polite">
          <div className="pills-row" style={{ marginTop: 0 }}>
            <span className="pill">Codename: {searchReport.codename}</span>
            <span className="pill">Discovered Builds: {searchReport.total_builds}</span>
            {searchReport.unavailable_sources > 0 && (
              <span className="pill">
                Unavailable Sources: {searchReport.unavailable_sources}
              </span>
            )}
          </div>

          <div className="oracle-grid" style={{ marginTop: '0.7rem' }}>
            {searchReport.connectors.map((conn) => {
              if (conn.status === 'unavailable') {
                return (
                  <div className="pairing-panel" key={conn.source_id}>
                    <h3>
                      {conn.source_name} — <span className="badge">Unavailable</span>
                    </h3>
                    <p className="notice notice-error" role="alert" style={{ marginTop: '0.4rem' }}>
                      Source unavailable (never shown as &ldquo;no ROM&rdquo;): {conn.reason}
                    </p>
                  </div>
                );
              }

              if (conn.status === 'official_link_only') {
                return (
                  <div className="pairing-panel" key={conn.source_id}>
                    <h3>
                      {conn.source_name} — <span className="pill">Official Installer Link</span>
                    </h3>
                    <p className="panel-hint">{conn.summary}</p>
                    <p className="qr-meta">
                      Installer URL: <code>{conn.installer_url}</code>
                    </p>
                    <p className="panel-hint" style={{ marginBottom: 0 }}>
                      {conn.signing_note}
                    </p>
                  </div>
                );
              }

              return (
                <div className="pairing-panel" key={conn.source_id}>
                  <h3>
                    {conn.source_name}{' '}
                    <span className="pill">
                      {conn.builds.length} build(s)
                      {conn.cached ? ' · cached' : ''}
                    </span>
                  </h3>
                  {conn.builds.length === 0 ? (
                    <p className="panel-hint">
                      Upstream feed responded cleanly with 0 listed builds for {searchReport.codename}.
                    </p>
                  ) : (
                    <ul className="evidence-list">
                      {conn.builds.slice(0, 3).map((b) => (
                        <li key={b.url}>
                          <div>
                            <strong>
                              {b.project} {b.version}
                            </strong>
                            {b.android ? ` (Android ${b.android})` : ''} —{' '}
                            <code>{b.filename}</code>
                          </div>
                          <div className="qr-meta">
                            SHA-256: <code>{b.sha256 ?? 'Not provided in feed'}</code>
                          </div>
                          <div className="actions-row" style={{ marginTop: '0.35rem' }}>
                            {b.sha256 && (
                              <button
                                type="button"
                                className="secondary-button"
                                onClick={() =>
                                  onPrefillDropCheck({
                                    sourceUrl: b.url,
                                    expectedSha256: b.sha256 ?? undefined,
                                  })
                                }
                              >
                                Use Hash in Drop &amp; Check
                              </button>
                            )}
                            {b.sha256 && b.size && (
                              <button
                                type="button"
                                className="secondary-button"
                                disabled={downloadingUrl !== null}
                                onClick={() => void handleDownloadAndSendToCheck(b)}
                              >
                                {downloadingUrl === b.url
                                  ? 'Downloading & Hashing...'
                                  : 'Download & Inspect'}
                              </button>
                            )}
                          </div>
                        </li>
                      ))}
                    </ul>
                  )}
                </div>
              );
            })}
          </div>
        </div>
      )}
    </section>
  );
}
