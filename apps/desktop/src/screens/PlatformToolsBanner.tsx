import { useEffect, useState } from 'react';
import { invoke } from '@tauri-apps/api/core';
import { CheckCircleIcon, CopyIcon, ExternalLinkIcon, ShieldCheckIcon } from '../components/Icons';
import { t, type UiLocale } from '../i18n';
import {
  copyTextToClipboard,
  defaultPreviewPlatformToolsStatus,
  hasTauriRuntime,
  toErrorMessage,
} from '../preview';
import type { PlatformToolsStatus, RuntimeModeDto } from '../types';

export interface PlatformToolsBannerProps {
  locale: UiLocale;
  runtimeInfo: RuntimeModeDto;
  onStatusChange?: (status: PlatformToolsStatus) => void;
}

export function PlatformToolsBanner({
  locale,
  runtimeInfo,
  onStatusChange,
}: PlatformToolsBannerProps) {
  const [status, setStatus] = useState<PlatformToolsStatus>(defaultPreviewPlatformToolsStatus);
  const [licenseAccepted, setLicenseAccepted] = useState(false);
  const [isInstalling, setIsInstalling] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [copyStatus, setCopyStatus] = useState<string | null>(null);

  useEffect(() => {
    if (!hasTauriRuntime()) {
      return;
    }
    let active = true;
    void invoke<PlatformToolsStatus>('get_platform_tools_status')
      .then((nextStatus) => {
        if (active && nextStatus && typeof nextStatus.revision === 'string') {
          setStatus(nextStatus);
          onStatusChange?.(nextStatus);
          if (nextStatus.license_accepted) {
            setLicenseAccepted(true);
          }
        }
      })
      .catch(() => {});
    return () => {
      active = false;
    };
  }, [onStatusChange]);

  async function handleRefreshStatus() {
    setError(null);
    setCopyStatus(null);
    if (!hasTauriRuntime()) {
      const next = defaultPreviewPlatformToolsStatus();
      setStatus(next);
      onStatusChange?.(next);
      return;
    }
    try {
      const nextStatus = await invoke<PlatformToolsStatus>('get_platform_tools_status');
      setStatus(nextStatus);
      onStatusChange?.(nextStatus);
      if (nextStatus.license_accepted) {
        setLicenseAccepted(true);
      }
    } catch (err: unknown) {
      setError(`Platform-tools check failed: ${toErrorMessage(err)}`);
    }
  }

  async function handleInstallPlatformTools() {
    setError(null);
    if (!licenseAccepted) {
      setError('Accept Google’s Android SDK License terms first before downloading platform-tools.');
      return;
    }
    if (!hasTauriRuntime()) {
      setError(
        'Downloading and verifying Google platform-tools requires the Tauri desktop runtime.',
      );
      return;
    }
    setIsInstalling(true);
    try {
      const nextStatus = await invoke<PlatformToolsStatus>('install_platform_tools', {
        licenseAccepted: true,
      });
      setStatus(nextStatus);
      onStatusChange?.(nextStatus);
    } catch (err: unknown) {
      setError(`Platform-tools install failed: ${toErrorMessage(err)}`);
    } finally {
      setIsInstalling(false);
    }
  }

  return (
    <section className="card" aria-labelledby="platform-tools-heading">
      <div className="section-header-row">
        <h2 id="platform-tools-heading">
          <ShieldCheckIcon size={17} />
          <span>{t(locale, 'platformToolsHeading')}</span>
        </h2>

        <div className="pills-row" style={{ marginTop: 0 }}>
          <span className="pill">v{runtimeInfo.app_version}</span>
          <span className={status.installed ? 'pill pill-safe' : 'pill pill-warn'}>
            {status.installed && <CheckCircleIcon size={12} />}
            <span>
              Platform-Tools ({status.revision}):{' '}
              {status.installed ? 'Installed & Verified' : 'Not Installed'}
            </span>
          </span>
          <span className={runtimeInfo.release_keys_provisioned ? 'pill pill-safe' : 'pill'}>
            Release Keys:{' '}
            {runtimeInfo.release_keys_provisioned ? 'Pinned' : 'Unprovisioned (Fail-Closed)'}
          </span>
          <span className={runtimeInfo.dev_sim_enabled ? 'pill pill-warn' : 'pill pill-safe'}>
            Simulator:{' '}
            {runtimeInfo.dev_sim_enabled ? 'Enabled (dev-sim)' : 'Compiled Out (Release Safe)'}
          </span>
        </div>
      </div>

      {!runtimeInfo.release_keys_provisioned && (
        <details className="disclosure-card" style={{ marginTop: '0.65rem' }}>
          <summary className="disclosure-summary">
            Production signing keys not yet provisioned (bundle evaluation stays fail-closed)
          </summary>
          <p className="panel-hint" style={{ marginBottom: 0, marginTop: '0.45rem' }}>
            Production registry &amp; release update public keys await the repository owner&rsquo;s
            offline key ceremony (<code>docs/security/key-ceremony.md</code> +{' '}
            <code>crates/signer</code>). Registry bundle verification fails closed (
            <code>UnknownDevice</code>) until pinned public keys are compiled in.
          </p>
        </details>
      )}

      {status.installed ? (
        <div className="subblock" style={{ marginTop: '0.7rem' }}>
          <div className="actions-row" style={{ justifyContent: 'space-between', marginTop: 0 }}>
            <span className="pill pill-safe">
              <CheckCircleIcon size={13} />
              <span>
                Verified under <code>android-sdk-license</code> (canonical absolute paths only)
              </span>
            </span>
            <button
              type="button"
              className="secondary-button button-sm"
              onClick={() => void handleRefreshStatus()}
              disabled={isInstalling}
            >
              Re-check Local Platform-Tools
            </button>
          </div>
          <dl className="scan-grid" style={{ marginTop: '0.65rem' }}>
            <div className="scan-field">
              <dt>adb Binary</dt>
              <dd>
                <code>{status.adb_path ?? 'Unavailable'}</code>
              </dd>
            </div>
            <div className="scan-field">
              <dt>fastboot Binary</dt>
              <dd>
                <code>{status.fastboot_path ?? 'Unavailable'}</code>
              </dd>
            </div>
            <div className="scan-field">
              <dt>adb SHA-256</dt>
              <dd>
                <div className="build-sha-row">
                  <code className="hash-code">{status.adb_sha256 ?? 'Unavailable'}</code>
                  {status.adb_sha256 && (
                    <button
                      type="button"
                      className="secondary-button button-sm"
                      onClick={() =>
                        void copyTextToClipboard(
                          status.adb_sha256 ?? '',
                          'adb SHA-256',
                          setCopyStatus,
                        )
                      }
                    >
                      <CopyIcon size={12} />
                      <span>{t(locale, 'copyLabel')}</span>
                    </button>
                  )}
                </div>
              </dd>
            </div>
          </dl>
          {copyStatus && <p className="panel-hint" style={{ marginBottom: 0 }}>{copyStatus}</p>}
        </div>
      ) : (
        <div className="subblock" style={{ marginTop: '0.7rem' }}>
          <p className="panel-hint" style={{ marginTop: 0 }}>
            {status.license_notice}{' '}
            <a href={status.license_terms_url} target="_blank" rel="noreferrer noopener">
              Review Google Android SDK Terms ({status.license_terms_url}){' '}
              <ExternalLinkIcon size={12} style={{ verticalAlign: 'text-bottom' }} />
            </a>
            .
          </p>
          <label
            className="notice notice-preview"
            style={{
              display: 'flex',
              gap: '0.6rem',
              alignItems: 'flex-start',
              cursor: 'pointer',
              marginTop: '0.55rem',
            }}
          >
            <input
              type="checkbox"
              checked={licenseAccepted}
              onChange={(e) => setLicenseAccepted(e.target.checked)}
            />
            <span>{t(locale, 'platformToolsLicenseLabel')}</span>
          </label>
          <div className="actions-row" style={{ marginTop: '0.7rem' }}>
            <button
              type="button"
              className="primary-button"
              onClick={() => void handleInstallPlatformTools()}
              disabled={isInstalling || !licenseAccepted}
            >
              {isInstalling
                ? t(locale, 'platformToolsInstallingButton')
                : t(locale, 'platformToolsInstallButton')}
            </button>
            <button
              type="button"
              className="secondary-button"
              onClick={() => void handleRefreshStatus()}
              disabled={isInstalling}
            >
              Refresh Status
            </button>
          </div>
        </div>
      )}

      {error && (
        <p className="notice notice-error" role="alert" style={{ marginTop: '0.65rem' }}>
          {error}
        </p>
      )}
    </section>
  );
}
