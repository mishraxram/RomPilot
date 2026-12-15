import { useEffect, useState } from 'react';
import { invoke } from '@tauri-apps/api/core';
import { t, type UiLocale } from '../i18n';
import { defaultPreviewPlatformToolsStatus, hasTauriRuntime, toErrorMessage } from '../preview';
import type { PlatformToolsStatus, RuntimeModeDto } from '../types';

export interface PlatformToolsBannerProps {
  locale: UiLocale;
  runtimeInfo: RuntimeModeDto;
}

export function PlatformToolsBanner({ locale, runtimeInfo }: PlatformToolsBannerProps) {
  const [status, setStatus] = useState<PlatformToolsStatus>(defaultPreviewPlatformToolsStatus);
  const [licenseAccepted, setLicenseAccepted] = useState(false);
  const [isInstalling, setIsInstalling] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!hasTauriRuntime()) {
      return;
    }
    let active = true;
    void invoke<PlatformToolsStatus>('get_platform_tools_status')
      .then((nextStatus) => {
        if (active && nextStatus && typeof nextStatus.revision === 'string') {
          setStatus(nextStatus);
          if (nextStatus.license_accepted) {
            setLicenseAccepted(true);
          }
        }
      })
      .catch(() => {});
    return () => {
      active = false;
    };
  }, []);

  async function handleRefreshStatus() {
    setError(null);
    if (!hasTauriRuntime()) {
      setStatus(defaultPreviewPlatformToolsStatus());
      return;
    }
    try {
      const nextStatus = await invoke<PlatformToolsStatus>('get_platform_tools_status');
      setStatus(nextStatus);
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
    } catch (err: unknown) {
      setError(`Platform-tools install failed: ${toErrorMessage(err)}`);
    } finally {
      setIsInstalling(false);
    }
  }

  return (
    <section className="card" aria-labelledby="platform-tools-heading">
      <h2 id="platform-tools-heading">{t(locale, 'platformToolsHeading')}</h2>

      <div className="pills-row" style={{ marginTop: 0 }}>
        <span className="pill">App Version: {runtimeInfo.app_version}</span>
        <span className="pill">
          Platform-Tools ({status.revision}):{' '}
          {status.installed ? 'Installed & Verified' : 'Not Installed'}
        </span>
        <span className="pill">
          Release Keys:{' '}
          {runtimeInfo.release_keys_provisioned ? 'Pinned' : 'Unprovisioned (Fail-Closed)'}
        </span>
        <span className="pill">
          Simulator Build Feature:{' '}
          {runtimeInfo.dev_sim_enabled ? 'Enabled (dev-sim)' : 'Compiled Out (Release Safe)'}
        </span>
      </div>

      {!runtimeInfo.release_keys_provisioned && (
        <p className="notice notice-preview" style={{ marginTop: '0.65rem' }}>
          Production registry &amp; release update public keys have not been committed yet (owner
          key ceremony pending in <code>docs/security/key-ceremony.md</code>). Bundle verification
          fails closed (<code>UnknownDevice</code>) until pinned public keys are compiled in.
        </p>
      )}

      {status.installed ? (
        <div className="subblock" style={{ marginTop: '0.75rem' }}>
          <p className="notice notice-live">
            Google <code>platform-tools</code> verified locally under accepted{' '}
            <code>android-sdk-license</code>. Subprocesses execute exclusively by canonical absolute
            path.
          </p>
          <dl className="scan-grid">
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
                <code className="hash-code">{status.adb_sha256 ?? 'Unavailable'}</code>
              </dd>
            </div>
          </dl>
          <div className="actions-row" style={{ marginTop: '0.65rem' }}>
            <button
              type="button"
              className="secondary-button"
              onClick={() => void handleRefreshStatus()}
              disabled={isInstalling}
            >
              Re-check Local Platform-Tools
            </button>
          </div>
        </div>
      ) : (
        <div className="subblock" style={{ marginTop: '0.75rem' }}>
          <p className="panel-hint">
            {status.license_notice}{' '}
            <a href={status.license_terms_url} target="_blank" rel="noreferrer noopener">
              Review Google Android SDK Terms ({status.license_terms_url})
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
              marginTop: '0.6rem',
            }}
          >
            <input
              type="checkbox"
              checked={licenseAccepted}
              onChange={(e) => setLicenseAccepted(e.target.checked)}
            />
            <span>{t(locale, 'platformToolsLicenseLabel')}</span>
          </label>
          <div className="actions-row" style={{ marginTop: '0.75rem' }}>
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
