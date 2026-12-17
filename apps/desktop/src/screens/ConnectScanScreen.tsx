import { type FormEvent, useCallback, useEffect, useRef, useState } from 'react';
import { invoke } from '@tauri-apps/api/core';
import type { WorkspaceTab } from '../App';
import {
  CheckCircleIcon,
  CopyIcon,
  SearchIcon,
  ShieldCheckIcon,
  TerminalIcon,
  UploadDropIcon,
  UsbCableIcon,
  WifiIcon,
} from '../components/Icons';
import { t, type UiLocale } from '../i18n';
import {
  buildOfflinePreviewLifelineSnapshot,
  buildOfflinePreviewScan,
  connectionStateGuidance,
  copyTextToClipboard,
  exportTextFile,
  formatBoolOption,
  formatConnectionState,
  formatMdnsType,
  generateCryptoSession,
  hasTauriRuntime,
  isDeviceReadyForAndroidScan,
  PREVIEW_QR_SVG,
  resolveShareableMarkdown,
  SIM_DEFAULT_CONNECT_ENDPOINT,
  SIM_DEFAULT_PAIR_CODE,
  SIM_DEFAULT_PAIR_ENDPOINT,
  toErrorMessage,
} from '../preview';
import type {
  DiscoveredDevice,
  DiscoveryViewState,
  ExportTab,
  PairingOutcome,
  PairingQrResponse,
  PairingViewState,
  QrSessionState,
  ScanSource,
  ScoutDiscoveryResponse,
  ScoutScanResultDto,
  ScoutScanViewState,
  TransportMode,
  UsbFastbootSnapshotDto,
} from '../types';

const CONNECT_POLL_INTERVAL_MS = 2000;
const LINUX_UDEV_COMMANDS = [
  'sudo apt install -y android-sdk-platform-tools-common',
  'sudo usermod -aG plugdev "$USER"   # log out and back in',
  'adb kill-server && adb devices',
].join('\n');

function pickNextTarget(previous: string, devices: DiscoveredDevice[]): string {
  if (devices.some((device) => device.target === previous)) {
    return previous;
  }
  const ready = devices.find((device) => isDeviceReadyForAndroidScan(device.state));
  return ready?.target ?? devices[0]?.target ?? '';
}

function buildOfflinePreviewDiscovery(): DiscoveryViewState {
  return {
    source: 'browser-preview',
    data: {
      devices: [
        {
          target: SIM_DEFAULT_CONNECT_ENDPOINT,
          display_target: SIM_DEFAULT_CONNECT_ENDPOINT,
          state: 'Device',
          product: 'sim_prod',
          model: 'RomPilot_Sim_Phone',
          device: 'sim-device',
          transport_mode: 'WirelessAdb',
          is_wireless: true,
        },
      ],
      mdns_services: [
        {
          instance_name: 'rompilot-sim-pair',
          service_type: 'TlsPairing',
          endpoint: SIM_DEFAULT_PAIR_ENDPOINT,
        },
      ],
      m_dns_error_or_note:
        'Offline Browser Preview: polling preview only (launch desktop app to scan USB or Wi-Fi phones).',
      merged_duplicates_count: 0,
    },
  };
}

export interface ConnectScanScreenProps {
  locale: UiLocale;
  useSimulator: boolean;
  scanResult: ScoutScanViewState | null;
  onScanResultChange: (result: ScoutScanViewState | null) => void;
  onSensitiveTokensChange: (tokens: string[]) => void;
  onNavigateTab?: (tab: WorkspaceTab) => void;
}

function renderSourceNotice(source: ScanSource, simulatorText: string, liveText: string) {
  if (source === 'browser-preview') {
    return (
      <p className="notice notice-preview">
        Offline Preview (outside Tauri): Tauri IPC is unavailable in a standalone browser; no real
        phone was scanned.
      </p>
    );
  }
  if (source === 'tauri-sim') {
    return <p className="notice notice-tauri">{simulatorText}</p>;
  }
  return <p className="notice notice-live">{liveText}</p>;
}

export function ConnectScanScreen({
  locale,
  useSimulator,
  scanResult,
  onScanResultChange,
  onSensitiveTokensChange,
  onNavigateTab,
}: ConnectScanScreenProps) {
  const [qrSession, setQrSession] = useState<QrSessionState | null>(null);
  const [pairingEndpoint, setPairingEndpoint] = useState('');
  const [pairingCode, setPairingCode] = useState('');
  const [connectEndpoint, setConnectEndpoint] = useState('');
  const [pairingResult, setPairingResult] = useState<PairingViewState | null>(null);
  const [pairingError, setPairingError] = useState<string | null>(null);
  const [isPairingBusy, setIsPairingBusy] = useState(false);

  const [discovery, setDiscovery] = useState<DiscoveryViewState | null>(null);
  const [discoveryError, setDiscoveryError] = useState<string | null>(null);
  const [discoveryNote, setDiscoveryNote] = useState<string | null>(null);
  const pollInFlightRef = useRef(false);

  const [selectedTarget, setSelectedTarget] = useState('');
  const [lastPairingMethod, setLastPairingMethod] = useState<string | null>(null);

  const [scanError, setScanError] = useState<string | null>(null);
  const [isScanning, setIsScanning] = useState(false);
  const [activeExportTab, setActiveExportTab] = useState<ExportTab>('markdown');
  const [exportStatus, setExportStatus] = useState<string | null>(null);
  const [showSharePreview, setShowSharePreview] = useState(false);

  const [usbFastbootSnapshot, setUsbFastbootSnapshot] = useState<UsbFastbootSnapshotDto | null>(
    null,
  );
  const [usbFastbootError, setUsbFastbootError] = useState<string | null>(null);
  const [isInspectingUsb, setIsInspectingUsb] = useState(false);

  useEffect(() => {
    const tokens = Array.from(
      new Set(
        [selectedTarget, pairingEndpoint, connectEndpoint]
          .map((value) => value.trim())
          .filter((value) => value.length >= 4 && value !== '[REDACTED]'),
      ),
    );
    onSensitiveTokensChange(tokens);
  }, [selectedTarget, pairingEndpoint, connectEndpoint, onSensitiveTokensChange]);

  const pollDiscoveryOnce = useCallback(
    async (isCancelled?: () => boolean) => {
      if (!hasTauriRuntime()) {
        if (!isCancelled?.()) {
          setDiscovery(buildOfflinePreviewDiscovery());
          setDiscoveryError(null);
          setDiscoveryNote(null);
          setSelectedTarget((prev) => prev || SIM_DEFAULT_CONNECT_ENDPOINT);
        }
        return;
      }
      if (pollInFlightRef.current) {
        return;
      }
      pollInFlightRef.current = true;
      try {
        const response = await invoke<ScoutDiscoveryResponse>('discover_scout_devices', {
          useSimulator,
        });
        if (isCancelled?.()) {
          return;
        }
        setDiscovery({
          source: useSimulator ? 'tauri-sim' : 'tauri-live',
          data: response,
        });
        setDiscoveryError(null);
        setDiscoveryNote(null);
        setSelectedTarget((prev) => pickNextTarget(prev, response.devices));
      } catch (error: unknown) {
        if (isCancelled?.()) {
          return;
        }
        const msg = toErrorMessage(error);
        setDiscovery(null);
        if (msg.includes('executable not found')) {
          setDiscoveryError(null);
          setDiscoveryNote(
            'Waiting for Google platform-tools above to start automatic 2-second USB & Wi-Fi polling.',
          );
        } else {
          setDiscoveryNote(null);
          setDiscoveryError(`Device polling failed: ${msg}`);
        }
      } finally {
        pollInFlightRef.current = false;
      }
    },
    [useSimulator],
  );

  useEffect(() => {
    let cancelled = false;
    const isCancelled = () => cancelled;
    void pollDiscoveryOnce(isCancelled);
    const intervalId = window.setInterval(() => {
      void pollDiscoveryOnce(isCancelled);
    }, CONNECT_POLL_INTERVAL_MS);
    return () => {
      cancelled = true;
      window.clearInterval(intervalId);
    };
  }, [pollDiscoveryOnce]);

  async function handleGenerateQr() {
    setIsPairingBusy(true);
    setPairingError(null);
    const { serviceName, passcode } = generateCryptoSession();
    if (!hasTauriRuntime()) {
      setQrSession({
        source: 'browser-preview',
        service_name: serviceName,
        passcode,
        qr_uri: `WIFI:T:ADB;S:${serviceName};P:${passcode};;`,
        qr_svg: PREVIEW_QR_SVG,
      });
      setIsPairingBusy(false);
      return;
    }
    try {
      const response = await invoke<PairingQrResponse>('generate_pairing_qr', {
        serviceName,
        passcode,
      });
      setQrSession({
        source: useSimulator ? 'tauri-sim' : 'tauri-live',
        service_name: response.service_name,
        passcode,
        qr_uri: response.qr_uri,
        qr_svg: response.qr_svg,
      });
    } catch (error: unknown) {
      setPairingError(`QR generation failed: ${toErrorMessage(error)}`);
    } finally {
      setIsPairingBusy(false);
    }
  }

  async function handlePairWithQr() {
    if (!qrSession) {
      setPairingError('Generate a pairing QR code first.');
      return;
    }
    setIsPairingBusy(true);
    setPairingError(null);
    if (!hasTauriRuntime()) {
      setPairingResult({
        source: 'browser-preview',
        data: {
          method: 'qr_mdns',
          paired_endpoint: SIM_DEFAULT_PAIR_ENDPOINT,
          connected_endpoint: SIM_DEFAULT_CONNECT_ENDPOINT,
          device_redacted: SIM_DEFAULT_CONNECT_ENDPOINT,
        },
      });
      setSelectedTarget(SIM_DEFAULT_CONNECT_ENDPOINT);
      setLastPairingMethod('qr_mdns');
      setIsPairingBusy(false);
      return;
    }
    try {
      const outcome = await invoke<PairingOutcome>('pair_wireless_from_qr', {
        serviceName: qrSession.service_name,
        passcode: qrSession.passcode,
        useSimulator,
      });
      setPairingResult({
        source: useSimulator ? 'tauri-sim' : 'tauri-live',
        data: outcome,
      });
      setSelectedTarget(outcome.connected_endpoint ?? outcome.paired_endpoint);
      setLastPairingMethod(outcome.method);
      void pollDiscoveryOnce();
    } catch (error: unknown) {
      setPairingResult(null);
      setPairingError(`QR pairing failed: ${toErrorMessage(error)}`);
    } finally {
      setIsPairingBusy(false);
    }
  }

  async function handlePairWithCode(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setIsPairingBusy(true);
    setPairingError(null);
    const trimmedEndpoint = pairingEndpoint.trim();
    const trimmedCode = pairingCode.trim();
    const trimmedConnect = connectEndpoint.trim();
    if (!trimmedEndpoint || !trimmedCode) {
      setPairingError('Enter both a pairing IP:port and a pairing code.');
      setIsPairingBusy(false);
      return;
    }
    if (!hasTauriRuntime()) {
      const resolvedConnect = trimmedConnect || SIM_DEFAULT_CONNECT_ENDPOINT;
      setPairingResult({
        source: 'browser-preview',
        data: {
          method: 'pairing_code',
          paired_endpoint: trimmedEndpoint,
          connected_endpoint: resolvedConnect,
          device_redacted: resolvedConnect,
        },
      });
      setSelectedTarget(resolvedConnect);
      setLastPairingMethod('pairing_code');
      setIsPairingBusy(false);
      return;
    }
    try {
      const outcome = await invoke<PairingOutcome>('pair_wireless_with_code', {
        endpoint: trimmedEndpoint,
        pairingCode: trimmedCode,
        connectEndpoint: trimmedConnect || null,
        useSimulator,
      });
      setPairingResult({
        source: useSimulator ? 'tauri-sim' : 'tauri-live',
        data: outcome,
      });
      setSelectedTarget(outcome.connected_endpoint ?? outcome.paired_endpoint);
      setLastPairingMethod(outcome.method);
      void pollDiscoveryOnce();
    } catch (error: unknown) {
      setPairingResult(null);
      setPairingError(`Pairing failed: ${toErrorMessage(error)}`);
    } finally {
      setIsPairingBusy(false);
    }
  }

  const discoveredDevices = discovery?.data.devices ?? [];
  const selectedDevice =
    discoveredDevices.find((device) => device.target === selectedTarget) ?? null;
  const canScanSelected =
    selectedDevice !== null && isDeviceReadyForAndroidScan(selectedDevice.state);
  const hasLinuxNoPermissions = discoveredDevices.some(
    (device) => device.state === 'NoPermissions',
  );

  async function handleScanSelectedDevice(forceSimulator: boolean) {
    const runSim = forceSimulator || useSimulator;
    const scanTarget = forceSimulator ? null : selectedTarget.trim() || null;
    const scanMethod = forceSimulator ? null : lastPairingMethod;
    const transportMode: TransportMode | null = forceSimulator
      ? 'WirelessAdb'
      : selectedDevice?.transport_mode ?? (runSim ? 'WirelessAdb' : null);

    setIsScanning(true);
    setScanError(null);
    setExportStatus(null);
    setShowSharePreview(false);
    if (!hasTauriRuntime()) {
      onScanResultChange({
        source: 'browser-preview',
        data: buildOfflinePreviewScan(scanTarget, scanMethod),
      });
      setIsScanning(false);
      return;
    }
    try {
      const result = await invoke<ScoutScanResultDto>('run_scout_scan', {
        target: scanTarget,
        transportMode,
        pairingMethod: scanMethod,
        useSimulator: runSim,
      });
      onScanResultChange({
        source: runSim ? 'tauri-sim' : 'tauri-live',
        data: result,
      });
    } catch (error: unknown) {
      onScanResultChange(null);
      setScanError(`Scout scan failed: ${toErrorMessage(error)}`);
    } finally {
      setIsScanning(false);
    }
  }

  async function handleInspectUsbFastboot() {
    setIsInspectingUsb(true);
    setUsbFastbootError(null);
    if (!hasTauriRuntime()) {
      setUsbFastbootSnapshot(
        useSimulator
          ? buildOfflinePreviewLifelineSnapshot()
          : {
              devices: [],
              probe: null,
              note: 'Live USB fastboot inspection requires the Tauri desktop runtime.',
            },
      );
      setIsInspectingUsb(false);
      return;
    }
    try {
      const snapshot = await invoke<UsbFastbootSnapshotDto>('inspect_usb_fastboot_devices', {
        useSimulator,
      });
      setUsbFastbootSnapshot(snapshot);
    } catch (error: unknown) {
      setUsbFastbootSnapshot(null);
      setUsbFastbootError(`USB fastboot inspection failed: ${toErrorMessage(error)}`);
    } finally {
      setIsInspectingUsb(false);
    }
  }

  return (
    <>
      <section className="card" aria-labelledby="discovery-heading">
        <div className="section-header-row">
          <h2 id="discovery-heading">
            <UsbCableIcon size={17} />
            <span>{t(locale, 'discoveryHeading')}</span>
          </h2>
          <span className="pill pill-safe">
            <span className="live-dot live-dot-active" />
            <span>2s Auto-Poll</span>
          </span>
        </div>
        <p className="panel-hint">
          Automatically polling <code>adb devices -l</code> every 2 seconds while active. Dual USB
          + Wi-Fi phones merge automatically by serial (hidden), preferring USB cable.
        </p>

        <div className="actions-row">
          <button
            type="button"
            className="primary-button"
            onClick={() => void handleScanSelectedDevice(false)}
            disabled={isScanning || (!useSimulator && !canScanSelected)}
          >
            <CheckCircleIcon size={15} />
            <span>{isScanning ? 'Scanning…' : 'Scan Selected Device'}</span>
          </button>
          <button
            type="button"
            className="secondary-button"
            onClick={() => void handleInspectUsbFastboot()}
            disabled={isInspectingUsb}
          >
            <TerminalIcon size={15} />
            <span>{isInspectingUsb ? 'Inspecting USB…' : 'Inspect USB Bootloader (Read-Only)'}</span>
          </button>
          {useSimulator && (
            <button
              type="button"
              className="secondary-button"
              onClick={() => void handleScanSelectedDevice(true)}
              disabled={isScanning}
            >
              Run Simulator Scout Scan
            </button>
          )}
        </div>

        <div aria-live="polite">
          {discoveryError && (
            <p className="notice notice-error" role="alert">
              {discoveryError}
            </p>
          )}

          {discoveryNote && !discoveryError && (
            <p className="notice notice-preview">{discoveryNote}</p>
          )}

          {discovery && (
            <>
              {renderSourceNotice(
                discovery.source,
                'Tauri Simulator Polling (crates/sim): querying SimTransport::default() every 2s with zero real hardware.',
                'Live ADB Polling (Every 2s): queried local adb devices -l (USB + Wi-Fi) and adb mdns services.',
              )}
              {discovery.data.m_dns_error_or_note && (
                <p className="panel-hint">{discovery.data.m_dns_error_or_note}</p>
              )}

              {selectedDevice && (
                <p
                  className={
                    isDeviceReadyForAndroidScan(selectedDevice.state)
                      ? 'notice notice-live'
                      : 'notice notice-preview'
                  }
                  style={{ marginTop: '0.6rem' }}
                >
                  <strong>Selected Device Status:</strong>{' '}
                  <span>{connectionStateGuidance(selectedDevice.state)}</span>
                </p>
              )}

              <div className="discovery-columns">
                <div>
                  <h3>ADB Devices ({discovery.data.devices.length})</h3>
                  {discovery.data.devices.length === 0 ? (
                    <p className="panel-hint">
                      Nothing detected yet. Plug in a USB data cable and tap Allow, or pair over
                      Wi-Fi below. On Windows, install the phone maker&rsquo;s USB driver if needed.
                    </p>
                  ) : (
                    <ul className="device-list">
                      {discovery.data.devices.map((device) => {
                        const isSelected = selectedTarget === device.target;
                        const isReady = isDeviceReadyForAndroidScan(device.state);
                        return (
                          <li
                            key={device.target}
                            className={isSelected ? 'device-item device-item-selected' : 'device-item'}
                          >
                            <div>
                              <div className="pills-row" style={{ marginTop: 0 }}>
                                {device.is_wireless ? (
                                  <WifiIcon size={14} />
                                ) : (
                                  <UsbCableIcon size={14} />
                                )}
                                <strong>{device.display_target}</strong>
                                <span className={isReady ? 'pill pill-safe' : 'pill pill-warn'}>
                                  {formatConnectionState(device.state)}
                                </span>
                                <span className="pill">{device.transport_mode}</span>
                              </div>
                              <div className="panel-hint" style={{ marginBottom: 0 }}>
                                Model: {device.model ?? 'unknown'} · Product:{' '}
                                {device.product ?? 'unknown'}
                              </div>
                            </div>
                            <button
                              type="button"
                              className={isSelected ? 'primary-button button-sm' : 'secondary-button button-sm'}
                              onClick={() => setSelectedTarget(device.target)}
                            >
                              {isSelected ? 'Selected' : 'Select'}
                            </button>
                          </li>
                        );
                      })}
                    </ul>
                  )}
                </div>

                <div>
                  <h3>mDNS Services ({discovery.data.mdns_services.length})</h3>
                  {discovery.data.mdns_services.length === 0 ? (
                    <p className="panel-hint">No mDNS services listed.</p>
                  ) : (
                    <ul className="device-list">
                      {discovery.data.mdns_services.map((svc) => (
                        <li
                          key={`${svc.instance_name}-${svc.endpoint}`}
                          className="device-item"
                        >
                          <div>
                            <strong>{svc.instance_name}</strong>{' '}
                            <span className="pill">{formatMdnsType(svc.service_type)}</span>
                            <div className="panel-hint" style={{ marginBottom: 0 }}>
                              {svc.endpoint}
                            </div>
                          </div>
                        </li>
                      ))}
                    </ul>
                  )}
                </div>
              </div>
            </>
          )}

          {usbFastbootError && (
            <p className="notice notice-error" role="alert" style={{ marginTop: '0.75rem' }}>
              {usbFastbootError}
            </p>
          )}

          {usbFastbootSnapshot && (
            <div className="subblock" style={{ marginTop: '0.75rem' }}>
              <p className="notice notice-tauri">{usbFastbootSnapshot.note}</p>
              {usbFastbootSnapshot.probe && (
                <dl className="scan-grid">
                  <div className="scan-field">
                    <dt>Fastboot Product (S2)</dt>
                    <dd>{usbFastbootSnapshot.probe.codename}</dd>
                  </div>
                  <div className="scan-field">
                    <dt>Unlocked</dt>
                    <dd>{usbFastbootSnapshot.probe.unlocked ? 'Yes' : 'No'}</dd>
                  </div>
                  <div className="scan-field">
                    <dt>Current Slot</dt>
                    <dd>{usbFastbootSnapshot.probe.current_slot ?? 'N/A'}</dd>
                  </div>
                  <div className="scan-field">
                    <dt>Anti-Rollback (S6)</dt>
                    <dd>{usbFastbootSnapshot.probe.anti_rollback_index ?? 'Unavailable'}</dd>
                  </div>
                  <div className="scan-field">
                    <dt>Redacted USB Serial</dt>
                    <dd>{usbFastbootSnapshot.devices[0]?.display_target ?? '[REDACTED]'}</dd>
                  </div>
                </dl>
              )}
            </div>
          )}

          {hasLinuxNoPermissions && (
            <div className="notice notice-error" role="alert" style={{ marginTop: '0.75rem' }}>
              <div className="section-header-row" style={{ marginBottom: '0.35rem' }}>
                <strong>Linux USB permission required (no permissions)</strong>
                <button
                  type="button"
                  className="secondary-button button-sm"
                  onClick={() =>
                    void copyTextToClipboard(
                      LINUX_UDEV_COMMANDS,
                      'Linux udev setup commands',
                      setExportStatus,
                    )
                  }
                >
                  <CopyIcon size={12} />
                  <span>{t(locale, 'copyLabel')}</span>
                </button>
              </div>
              <span>
                Add udev rules &amp; <code>plugdev</code> membership, log out/in, then restart ADB:
              </span>
              <pre className="export-preview" style={{ marginTop: '0.5rem' }}>
                {LINUX_UDEV_COMMANDS}
              </pre>
            </div>
          )}

          <details className="disclosure-card" style={{ marginTop: '0.85rem' }}>
            <summary className="disclosure-summary">USB &amp; Connection Status Guide</summary>
            <div className="disclosure-body">
              <ul className="constraints-list">
                <li>
                  <strong>Nothing detected:</strong> try a data cable and another port; on Windows,
                  install the phone maker&rsquo;s USB driver (never installed silently).
                </li>
                <li>
                  <strong>unauthorized / authorizing:</strong> unlock the phone and tap Allow on the
                  USB debugging prompt.
                </li>
                <li>
                  <strong>no permissions (Linux):</strong> run{' '}
                  <code>sudo apt install -y android-sdk-platform-tools-common</code>,{' '}
                  <code>sudo usermod -aG plugdev &quot;$USER&quot;</code>, then re-login and run{' '}
                  <code>adb kill-server &amp;&amp; adb devices</code>.
                </li>
                <li>
                  <strong>offline:</strong> replug the USB cable or toggle USB debugging off and on.
                </li>
                <li>
                  <strong>recovery / sideload:</strong> mode is shown for status only and never scanned
                  as booted Android.
                </li>
              </ul>
            </div>
          </details>
        </div>
      </section>

      <section className="card" aria-labelledby="report-heading">
        <h2 id="report-heading">
          <ShieldCheckIcon size={17} />
          <span>{t(locale, 'reportHeading')}</span>
        </h2>
        <div aria-live="polite">
          {scanError && (
            <p className="notice notice-error" role="alert">
              {scanError}
            </p>
          )}

          {!scanResult && !scanError && (
            <p className="panel-hint" style={{ marginBottom: 0 }}>
              Select a connected device above and click <strong>Scan Selected Device</strong> to
              inspect the redacted compatibility summary and JSON / Markdown exports.
            </p>
          )}

          {scanResult && (
            <>
              {renderSourceNotice(
                scanResult.source,
                'Tauri Simulator Scan (crates/sim): simulated device only — hardware_verified is false.',
                'Live Hardware ADB Scan: strictly read-only commands executed and serials redacted.',
              )}

              <div className="pills-row">
                <span className="pill">
                  Hardware Verified: {scanResult.data.report.hardware_verified ? 'Yes' : 'No'}
                </span>
                <span className="pill pill-safe">
                  Read-Only Verified: {scanResult.data.report.read_only_verified ? 'Yes' : 'No'}
                </span>
                <span className="pill">
                  Commands Executed: {scanResult.data.report.commands_executed}
                </span>
                <span className="pill">
                  Redacted: {scanResult.data.report.redacted ? 'Yes' : 'No'}
                </span>
              </div>

              <dl className="scan-grid">
                <div className="scan-field">
                  <dt>Verdict</dt>
                  <dd>{scanResult.data.report.verdict_kind}</dd>
                </div>
                <div className="scan-field">
                  <dt>Verdict Reason</dt>
                  <dd>{scanResult.data.report.verdict_reason}</dd>
                </div>
                <div className="scan-field">
                  <dt>Codename</dt>
                  <dd>{scanResult.data.report.profile.codename}</dd>
                </div>
                <div className="scan-field">
                  <dt>Model</dt>
                  <dd>{scanResult.data.report.profile.model}</dd>
                </div>
                <div className="scan-field">
                  <dt>SKU</dt>
                  <dd>{scanResult.data.report.profile.sku ?? 'Unavailable'}</dd>
                </div>
                <div className="scan-field">
                  <dt>Android / Security Patch</dt>
                  <dd>
                    {scanResult.data.report.profile.android_version ?? 'Unavailable'} /{' '}
                    {scanResult.data.report.profile.security_patch ?? 'Unavailable'}
                  </dd>
                </div>
                <div className="scan-field">
                  <dt>Bootloader Unlocked</dt>
                  <dd>{formatBoolOption(scanResult.data.report.profile.bootloader_unlocked)}</dd>
                </div>
                <div className="scan-field">
                  <dt>Battery / A/B Slots</dt>
                  <dd>
                    {scanResult.data.report.profile.battery_percent !== null
                      ? `${scanResult.data.report.profile.battery_percent}%`
                      : 'Unavailable'}{' '}
                    / {formatBoolOption(scanResult.data.report.profile.ab_slots)}
                  </dd>
                </div>
                <div className="scan-field">
                  <dt>Target (Redacted)</dt>
                  <dd>{scanResult.data.report.target_display}</dd>
                </div>
                <div className="scan-field">
                  <dt>Pairing Method</dt>
                  <dd>{scanResult.data.report.pairing_method ?? 'None'}</dd>
                </div>
              </dl>

              {onNavigateTab && (
                <div className="cta-strip">
                  <span className="panel-hint" style={{ margin: 0, color: '#e2e8f0' }}>
                    Next: fetch official builds for{' '}
                    <code>{scanResult.data.report.profile.codename}</code> or verify a local ROM
                    file offline.
                  </span>
                  <div className="actions-row" style={{ marginTop: 0 }}>
                    <button
                      type="button"
                      className="secondary-button button-sm"
                      onClick={() => onNavigateTab('sources')}
                    >
                      <SearchIcon size={13} />
                      <span>{t(locale, 'openSourcesCta')}</span>
                    </button>
                    <button
                      type="button"
                      className="primary-button button-sm"
                      onClick={() => onNavigateTab('drop-check')}
                    >
                      <UploadDropIcon size={13} />
                      <span>{t(locale, 'openDropCheckCta')}</span>
                    </button>
                  </div>
                </div>
              )}

              {scanResult.data.report.evidence.length > 0 && (
                <div className="subblock">
                  <h3>Verdict Evidence ({scanResult.data.report.evidence.length})</h3>
                  <ul className="evidence-list">
                    {scanResult.data.report.evidence.map((item, idx) => (
                      <li key={`${item.source}-${item.key}-${idx}`}>
                        <code>
                          {item.source}.{item.key}
                        </code>{' '}
                        = <span>{item.value}</span>
                      </li>
                    ))}
                  </ul>
                </div>
              )}

              {scanResult.data.report.warnings.length > 0 && (
                <div className="subblock">
                  <h3>Warnings ({scanResult.data.report.warnings.length})</h3>
                  <ul className="evidence-list">
                    {scanResult.data.report.warnings.map((warning, idx) => (
                      <li key={`${idx}-${warning}`}>{warning}</li>
                    ))}
                  </ul>
                </div>
              )}

              <div className="subblock">
                <h3>Export Report</h3>
                <div className="actions-row">
                  <button
                    type="button"
                    className="primary-button button-sm"
                    onClick={() =>
                      exportTextFile(
                        'rompilot-scout-report.json',
                        scanResult.data.json_export,
                        'application/json;charset=utf-8',
                        setExportStatus,
                      )
                    }
                  >
                    Download JSON
                  </button>
                  <button
                    type="button"
                    className="primary-button button-sm"
                    onClick={() =>
                      exportTextFile(
                        'rompilot-scout-report.md',
                        scanResult.data.markdown_export,
                        'text/markdown;charset=utf-8',
                        setExportStatus,
                      )
                    }
                  >
                    Download Markdown
                  </button>
                  <button
                    type="button"
                    className="secondary-button button-sm"
                    onClick={() =>
                      void copyTextToClipboard(
                        scanResult.data.markdown_export,
                        'Markdown report',
                        setExportStatus,
                      )
                    }
                  >
                    <CopyIcon size={12} />
                    <span>Copy Markdown</span>
                  </button>
                  <button
                    type="button"
                    className="secondary-button button-sm"
                    aria-expanded={showSharePreview}
                    onClick={() => setShowSharePreview((prev) => !prev)}
                  >
                    {showSharePreview
                      ? t(locale, 'shareRedactedHideButton')
                      : t(locale, 'shareRedactedReportButton')}
                  </button>
                </div>
                {exportStatus && <p className="panel-hint">{exportStatus}</p>}

                {showSharePreview && (
                  <div className="subblock" style={{ marginTop: '0.75rem' }}>
                    <h3>{t(locale, 'shareRedactedPreviewHeading')}</h3>
                    <p className="notice notice-live">{t(locale, 'shareRedactedNotice')}</p>
                    <div className="pills-row">
                      <span className="pill">Serials &amp; IMEIs: Redacted</span>
                      <span className="pill">LAN IPs &amp; Home Paths: Scrubbed</span>
                      <span className="pill">Private Keys: None</span>
                    </div>
                    <pre className="export-preview" aria-label={t(locale, 'shareRedactedPreviewHeading')}>
                      {resolveShareableMarkdown(scanResult.data)}
                    </pre>
                    <div className="actions-row" style={{ marginTop: '0.5rem' }}>
                      <button
                        type="button"
                        className="primary-button button-sm"
                        onClick={() =>
                          void copyTextToClipboard(
                            resolveShareableMarkdown(scanResult.data),
                            'Shareable redacted report',
                            setExportStatus,
                          )
                        }
                      >
                        <CopyIcon size={12} />
                        <span>{t(locale, 'shareRedactedCopyButton')}</span>
                      </button>
                      <button
                        type="button"
                        className="secondary-button button-sm"
                        onClick={() =>
                          exportTextFile(
                            'rompilot-share-redacted-report.md',
                            resolveShareableMarkdown(scanResult.data),
                            'text/markdown;charset=utf-8',
                            setExportStatus,
                          )
                        }
                      >
                        {t(locale, 'shareRedactedDownloadButton')}
                      </button>
                    </div>
                  </div>
                )}

                <div className="mode-bar" role="tablist" aria-label="Report Export Preview" style={{ marginTop: '0.75rem' }}>
                  <button
                    type="button"
                    role="tab"
                    aria-selected={activeExportTab === 'markdown'}
                    className={
                      activeExportTab === 'markdown' ? 'mode-button mode-button-active' : 'mode-button'
                    }
                    onClick={() => setActiveExportTab('markdown')}
                  >
                    Markdown Preview
                  </button>
                  <button
                    type="button"
                    role="tab"
                    aria-selected={activeExportTab === 'json'}
                    className={
                      activeExportTab === 'json' ? 'mode-button mode-button-active' : 'mode-button'
                    }
                    onClick={() => setActiveExportTab('json')}
                  >
                    JSON Preview
                  </button>
                </div>

                <pre className="export-preview">
                  {activeExportTab === 'markdown'
                    ? scanResult.data.markdown_export
                    : scanResult.data.json_export}
                </pre>
              </div>
            </>
          )}
        </div>
      </section>

      <div className="pairing-layout">
        <section className="card" aria-labelledby="usb-connect-heading">
          <h2 id="usb-connect-heading">
            <UsbCableIcon size={17} />
            <span>{t(locale, 'usbConnectHeading')}</span>
          </h2>
          <ol className="constraints-list">
            <li>
              Open phone <strong>Settings &rarr; About phone</strong> (tap Build number 7 times), then
              enable <strong>Developer options &rarr; USB debugging</strong>.
            </li>
            <li>
              Plug the phone in with a <strong>USB data cable</strong> (charging-only cables do not
              expose ADB).
            </li>
            <li>
              Unlock your phone and tap <strong>Allow</strong> on the{' '}
              <em>Allow USB debugging?</em> prompt. If connected over both USB and Wi-Fi, Scout
              merges duplicate entries automatically and prefers USB.
            </li>
          </ol>
          <p className="notice notice-live" style={{ marginTop: '0.85rem' }}>
            {t(locale, 'usbDebuggingOffReminder')}
          </p>
        </section>

        <section className="card" aria-labelledby="scout-limits-heading">
          <h2 id="scout-limits-heading">
            <ShieldCheckIcon size={17} />
            <span>{t(locale, 'scoutLimitsHeading')}</span>
          </h2>
          <ul className="constraints-list">
            <li>
              <strong>Read-only USB cable &amp; Wi-Fi discovery work today; flashing does not:</strong>{' '}
              ADB scans over USB cable or Wi-Fi and read-only USB fastboot probes work today. Unlock,
              restore, and flashing are <strong>NOT implemented yet</strong> (flashing later requires
              USB only per ADR D-010).
            </li>
            <li>
              <strong>Zero write commands, no adb tcpip, &amp; redacted serials:</strong> Scout runs
              only allowlisted read-only <code>-s</code> queries, never switches devices to{' '}
              <code>adb tcpip</code>, and scrubs serials, IMEIs, accounts, and MACs.
            </li>
          </ul>
          <p className="notice notice-preview" style={{ marginTop: '0.75rem' }}>
            {useSimulator
              ? 'Developer Mode: Simulator transport (crates/sim) is active.'
              : t(locale, 'liveModeNoticePrefix')}
          </p>
        </section>
      </div>

      <section className="card" aria-labelledby="pairing-heading">
        <h2 id="pairing-heading">
          <WifiIcon size={17} />
          <span>{t(locale, 'pairingHeading')}</span>
        </h2>

        <div className="pairing-layout">
          <div className="pairing-panel">
            <h3>Pair by QR Code</h3>
            <p className="panel-hint">
              On Android: Developer options &rarr; Wireless debugging &rarr; Pair device with QR
              code.
            </p>
            <div className="actions-row">
              <button
                type="button"
                className="primary-button"
                onClick={() => void handleGenerateQr()}
                disabled={isPairingBusy}
              >
                Generate Pairing QR
              </button>
              <button
                type="button"
                className="secondary-button"
                onClick={() => void handlePairWithQr()}
                disabled={isPairingBusy || !qrSession}
              >
                Find &amp; Pair QR Phone
              </button>
            </div>

            {qrSession && (
              <div className="qr-box">
                {qrSession.source === 'browser-preview' && (
                  <p className="notice notice-preview">
                    Offline Preview (outside Tauri): preview QR shown without Tauri IPC.
                  </p>
                )}
                <img
                  src={`data:image/svg+xml;charset=utf-8,${encodeURIComponent(qrSession.qr_svg)}`}
                  alt={`Wireless ADB pairing QR code for ${qrSession.service_name}`}
                  className="qr-image"
                  width={184}
                  height={184}
                />
                <p className="qr-meta">
                  Service: <code>{qrSession.service_name}</code>
                </p>
                <p className="qr-meta">
                  URI: <code>{qrSession.qr_uri}</code>
                </p>
              </div>
            )}
          </div>

          <div className="pairing-panel">
            <h3>Pair with 6-Digit Code</h3>
            <p className="panel-hint">
              Developer options &rarr; Wireless debugging &rarr; Pair device with pairing code.
              {useSimulator &&
                ` Simulator fixture uses ${SIM_DEFAULT_PAIR_ENDPOINT} and code ${SIM_DEFAULT_PAIR_CODE}.`}
            </p>
            <form className="pairing-form" onSubmit={(e) => void handlePairWithCode(e)}>
              <label className="field-label" htmlFor="pairing-endpoint">
                Pairing IP:port
                <input
                  id="pairing-endpoint"
                  type="text"
                  className="text-input"
                  value={pairingEndpoint}
                  onChange={(e) => setPairingEndpoint(e.target.value)}
                  placeholder="192.168.50.10:37123"
                />
              </label>

              <label className="field-label" htmlFor="pairing-code">
                6-Digit Pairing Code
                <input
                  id="pairing-code"
                  type="text"
                  className="text-input"
                  value={pairingCode}
                  onChange={(e) => setPairingCode(e.target.value)}
                  placeholder="654321"
                />
              </label>

              <label className="field-label" htmlFor="connect-endpoint">
                Connect IP:port (optional)
                <input
                  id="connect-endpoint"
                  type="text"
                  className="text-input"
                  value={connectEndpoint}
                  onChange={(e) => setConnectEndpoint(e.target.value)}
                  placeholder="auto via mDNS"
                />
              </label>

              <div className="actions-row">
                <button type="submit" className="primary-button" disabled={isPairingBusy}>
                  Pair with Code
                </button>
                {useSimulator && (
                  <button
                    type="button"
                    className="secondary-button"
                    onClick={() => {
                      setPairingEndpoint(SIM_DEFAULT_PAIR_ENDPOINT);
                      setPairingCode(SIM_DEFAULT_PAIR_CODE);
                      setConnectEndpoint('');
                    }}
                  >
                    Fill Simulator Defaults
                  </button>
                )}
              </div>
            </form>
          </div>
        </div>

        <div aria-live="polite">
          {pairingError && (
            <p className="notice notice-error" role="alert">
              {pairingError}
            </p>
          )}
          {pairingResult && (
            <>
              {renderSourceNotice(
                pairingResult.source,
                'Tauri Simulator Pairing (crates/sim): paired against SimulatedPhone only.',
                'Live Wireless ADB Pairing: paired and connected over read-only Scout transport.',
              )}
              <dl className="scan-grid">
                <div className="scan-field">
                  <dt>Pairing Method</dt>
                  <dd>{pairingResult.data.method}</dd>
                </div>
                <div className="scan-field">
                  <dt>Paired Endpoint</dt>
                  <dd>{pairingResult.data.paired_endpoint}</dd>
                </div>
                <div className="scan-field">
                  <dt>Connected Endpoint</dt>
                  <dd>{pairingResult.data.connected_endpoint ?? 'Not connected yet'}</dd>
                </div>
                <div className="scan-field">
                  <dt>Redacted Target</dt>
                  <dd>{pairingResult.data.device_redacted}</dd>
                </div>
              </dl>
            </>
          )}
        </div>
      </section>
    </>
  );
}
