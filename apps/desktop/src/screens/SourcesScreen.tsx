import { type FormEvent, useState } from 'react';
import { invoke } from '@tauri-apps/api/core';
import {
  AlertTriangleIcon,
  CheckCircleIcon,
  CopyIcon,
  ExternalLinkIcon,
  SearchIcon,
  ShieldCheckIcon,
} from '../components/Icons';
import { t, type UiLocale } from '../i18n';
import {
  copyTextToClipboard,
  formatBytesDisplay,
  hasTauriRuntime,
  shortDigest,
  toErrorMessage,
} from '../preview';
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
  const [copyStatus, setCopyStatus] = useState<string | null>(null);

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
    setCopyStatus(null);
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
    setCopyStatus(null);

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
        `Verified download (${formatBytesDisplay(dl.bytes)}, SHA-256 ${shortDigest(dl.sha256)}) staged into Drop & Check.`,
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
      <div className="section-header-row">
        <h2 id="rom-sources-heading">
          <SearchIcon size={17} />
          <span>{t(locale, 'sourcesHeading')}</span>
        </h2>
        {scannedCodename && (
          <button
            type="button"
            className="secondary-button button-sm"
            onClick={() => setCodenameInput(scannedCodename)}
          >
            {t(locale, 'useScannedCodenameButton')} ({scannedCodename})
          </button>
        )}
      </div>
      <p className="panel-hint">{t(locale, 'sourcesSubtitle')}</p>
      <p className="notice notice-preview">{t(locale, 'sourcesRuleNotice')}</p>

      <div className="pairing-layout" style={{ marginTop: '0.9rem' }}>
        <div className="pairing-panel">
          <h3>
            <SearchIcon size={15} />
            <span>Official Discovery Feeds (1–4)</span>
          </h3>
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
              style={{ flexDirection: 'row', alignItems: 'center', gap: '0.5rem', cursor: 'pointer' }}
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
                <SearchIcon size={15} />
                <span>{isSearching ? t(locale, 'sourcesSearchingButton') : t(locale, 'sourcesSearchButton')}</span>
              </button>
            </div>
          </form>

          {searchError && (
            <p className="notice notice-error" role="alert" style={{ marginTop: '0.7rem' }}>
              {searchError}
            </p>
          )}
          {downloadStatus && (
            <p className="notice notice-tauri" style={{ marginTop: '0.7rem' }}>
              {downloadStatus}
            </p>
          )}
        </div>

        <div className="pairing-panel">
          <h3>
            <ShieldCheckIcon size={15} />
            <span>{t(locale, 'sourcesTelegramHeading')}</span>
          </h3>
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
              style={{ marginTop: '0.55rem' }}
            >
              Optional Dev-Override Publisher Key (64 hex chars; rejected in release)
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
            <div className="notice notice-preview" style={{ marginTop: '0.75rem' }}>
              <div className="pills-row" style={{ marginTop: 0 }}>
                <span className="badge badge-warn">
                  <AlertTriangleIcon size={13} />
                  <span>
                    {t(locale, 'sourcesMaintainerSignedBy')}{' '}
                    {verifiedManifest.verified.publisher_id} —{' '}
                    {t(locale, 'sourcesMaintainerNotSafeSuffix')}
                  </span>
                </span>
                <span className="pill">{verifiedManifest.verified.channel_handle}</span>
                <span className="pill">Key: {verifiedManifest.verified.key_id}</span>
                <span className="pill">Tier: {verifiedManifest.verified.trust_tier}</span>
              </div>
              <p className="verdict-why" style={{ marginTop: '0.45rem' }}>
                <strong>
                  {verifiedManifest.verified.build.project} {verifiedManifest.verified.build.version}
                </strong>{' '}
                — {verifiedManifest.discovery_notice}
              </p>
              {verifiedManifest.verified.build.unverified_claim && (
                <p className="notice notice-error" style={{ marginTop: '0.5rem' }}>
                  {verifiedManifest.verified.build.unverified_claim}
                </p>
              )}
              <div className="actions-row" style={{ marginTop: '0.6rem' }}>
                <button
                  type="button"
                  className="primary-button button-sm"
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

      {copyStatus && <p className="panel-hint" style={{ marginBottom: 0 }}>{copyStatus}</p>}

      {searchReport && (
        <div style={{ marginTop: '1rem' }} aria-live="polite">
          <div className="pills-row" style={{ marginTop: 0 }}>
            <span className="pill">Codename: {searchReport.codename}</span>
            <span className="pill pill-safe">Discovered Builds: {searchReport.total_builds}</span>
            {searchReport.unavailable_sources > 0 && (
              <span className="pill pill-warn">
                Unavailable Sources: {searchReport.unavailable_sources}
              </span>
            )}
          </div>

          <div className="oracle-grid" style={{ marginTop: '0.75rem' }}>
            {searchReport.connectors.map((conn) => {
              if (conn.status === 'unavailable') {
                return (
                  <div className="pairing-panel" key={conn.source_id}>
                    <div className="section-header-row">
                      <h3>{conn.source_name}</h3>
                      <span className="badge badge-warn">Unavailable</span>
                    </div>
                    <p className="notice notice-error" role="alert" style={{ marginTop: '0.5rem' }}>
                      Source unavailable (never shown as &ldquo;no ROM&rdquo;): {conn.reason}
                    </p>
                  </div>
                );
              }

              if (conn.status === 'official_link_only') {
                return (
                  <div className="pairing-panel" key={conn.source_id}>
                    <div className="section-header-row">
                      <h3>{conn.source_name}</h3>
                      <span className="pill">
                        <ExternalLinkIcon size={12} />
                        <span>Official Installer Link</span>
                      </span>
                    </div>
                    <p className="panel-hint">{conn.summary}</p>
                    <p className="qr-meta">
                      Installer URL:{' '}
                      <a href={conn.installer_url} target="_blank" rel="noreferrer noopener">
                        <code>{conn.installer_url}</code>
                      </a>
                    </p>
                    <p className="panel-hint" style={{ marginBottom: 0 }}>
                      {conn.signing_note}
                    </p>
                  </div>
                );
              }

              return (
                <div className="pairing-panel" key={conn.source_id}>
                  <div className="section-header-row">
                    <h3>{conn.source_name}</h3>
                    <span className={conn.builds.length > 0 ? 'pill pill-safe' : 'pill'}>
                      {conn.builds.length > 0 && <CheckCircleIcon size={12} />}
                      <span>
                        {conn.builds.length} build(s)
                        {conn.cached ? ' · cached' : ''}
                      </span>
                    </span>
                  </div>
                  {conn.builds.length === 0 ? (
                    <p className="panel-hint" style={{ marginBottom: 0 }}>
                      Upstream feed responded cleanly with 0 listed builds for {searchReport.codename}.
                    </p>
                  ) : (
                    <ul className="build-card-list">
                      {conn.builds.slice(0, 3).map((b) => (
                        <li className="build-card" key={b.url}>
                          <div className="section-header-row" style={{ marginBottom: 0 }}>
                            <strong>
                              {b.project} {b.version}
                            </strong>
                            <div className="pills-row" style={{ marginTop: 0 }}>
                              {b.android && <span className="pill">Android {b.android}</span>}
                              {b.size !== null && (
                                <span className="pill">{formatBytesDisplay(b.size)}</span>
                              )}
                            </div>
                          </div>
                          <div className="qr-meta">
                            <code>{b.filename}</code>
                          </div>
                          <div className="build-sha-row">
                            <span>SHA-256:</span>
                            <code title={b.sha256 ?? undefined}>
                              {b.sha256 ? shortDigest(b.sha256) : 'Not provided in feed'}
                            </code>
                            {b.sha256 && (
                              <button
                                type="button"
                                className="secondary-button button-sm"
                                onClick={() =>
                                  void copyTextToClipboard(
                                    b.sha256 ?? '',
                                    `${b.filename} SHA-256`,
                                    setCopyStatus,
                                  )
                                }
                              >
                                <CopyIcon size={12} />
                                <span>{t(locale, 'copyLabel')}</span>
                              </button>
                            )}
                          </div>
                          <div className="actions-row" style={{ marginTop: '0.2rem' }}>
                            {b.sha256 && (
                              <button
                                type="button"
                                className="secondary-button button-sm"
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
                                className="primary-button button-sm"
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
