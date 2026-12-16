import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import App, {
  type AggregatedSearchReport,
  type ArtifactVerifyDto,
  type DropCheckResultDto,
  type IncidentTriageReport,
  type OptInDiagnosticsDto,
  type OracleEvaluationDto,
  type PairingOutcome,
  type PairingQrResponse,
  type PlatformToolsStatus,
  type RegistryCompatibilityReport,
  type RuntimeModeDto,
  type ScoutDiscoveryResponse,
  type ScoutScanResultDto,
  type UsbFastbootSnapshotDto,
  type VerifiedPublisherManifestDto,
  type VerifiedUpdatePlan,
} from './App';

const mockInvoke = vi.fn();
const originalCreateObjectUrl = URL.createObjectURL;
const originalRevokeObjectURL = URL.revokeObjectURL;

vi.mock('@tauri-apps/api/core', () => ({
  invoke: (...args: unknown[]) => mockInvoke(...args),
}));

function baseRuntimeMode(overrides: Partial<RuntimeModeDto> = {}): RuntimeModeDto {
  return {
    app_version: '0.0.1',
    dev_sim_enabled: false,
    dev_key_override_enabled: false,
    release_keys_provisioned: false,
    update_keys_provisioned: false,
    ...overrides,
  };
}

function unprovisionedToolsStatus(): PlatformToolsStatus {
  return {
    installed: false,
    revision: '37.0.3',
    platform: 'linux',
    install_dir: '/home/user/.local/share/io.rompilot.desktop/platform-tools',
    adb_path: null,
    fastboot_path: null,
    adb_sha256: null,
    license_accepted: false,
    license_terms_url: 'https://developer.android.com/studio/terms',
    license_notice: 'Google Android SDK Platform-Tools notice.',
  };
}

function enableMockTauriRuntime(
  handlers: Record<string, (args?: Record<string, unknown>) => unknown> = {},
) {
  Object.defineProperty(window, '__TAURI_INTERNALS__', {
    value: {},
    configurable: true,
  });
  mockInvoke.mockImplementation(async (cmd: string, args?: Record<string, unknown>) => {
    if (cmd in handlers) {
      return handlers[cmd](args);
    }
    if (cmd === 'get_runtime_mode') {
      return baseRuntimeMode();
    }
    if (cmd === 'get_platform_tools_status') {
      return unprovisionedToolsStatus();
    }
    throw new Error(`Unhandled mock Tauri command: ${cmd}`);
  });
}

describe('App (Step 1 Stabilize UI)', () => {
  beforeEach(() => {
    mockInvoke.mockReset();
    Reflect.deleteProperty(window, '__TAURI_INTERNALS__');
  });

  afterEach(() => {
    Reflect.deleteProperty(window, '__TAURI_INTERNALS__');
    Object.defineProperty(URL, 'createObjectURL', {
      value: originalCreateObjectUrl,
      configurable: true,
      writable: true,
    });
    Object.defineProperty(URL, 'revokeObjectURL', {
      value: originalRevokeObjectURL,
      configurable: true,
      writable: true,
    });
    vi.restoreAllMocks();
  });

  it('defaults to safe end-user Scout flow, states honest limits, and hides simulator panels behind Developer Mode', () => {
    render(<App />);

    expect(screen.getByRole('heading', { name: 'RomPilot' })).toBeInTheDocument();
    expect(screen.getByText('v0.0.1 Pre-Alpha')).toBeInTheDocument();
    expect(screen.getByText('Flashing Not Implemented Yet')).toBeInTheDocument();
    expect(
      screen.getByText(/Read-only USB cable & Wi-Fi discovery work today; flashing does not/i),
    ).toBeInTheDocument();
    expect(
      screen.getByText(/turn USB debugging off in Developer options/i),
    ).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Discover Devices' })).not.toBeInTheDocument();
    expect(
      screen.getByText(/Android app data, system settings, accounts, and keystore secrets are NOT backed up/i),
    ).toBeInTheDocument();
    expect(
      screen.queryByRole('tab', { name: /Simulator \(Dev\)/i }),
    ).not.toBeInTheDocument();
    expect(
      screen.queryByRole('heading', { name: /Developer Mode — Simulator Only/i }),
    ).not.toBeInTheDocument();
    expect(
      screen.queryByRole('button', { name: 'Run Simulator Scout Scan' }),
    ).not.toBeInTheDocument();
    expect(mockInvoke).not.toHaveBeenCalled();
  });

  it('gates Google platform-tools download on explicit Android SDK License acceptance and displays canonical paths', async () => {
    const installedStatus: PlatformToolsStatus = {
      ...unprovisionedToolsStatus(),
      installed: true,
      license_accepted: true,
      adb_path: '/home/user/.local/share/io.rompilot.desktop/platform-tools/adb',
      fastboot_path: '/home/user/.local/share/io.rompilot.desktop/platform-tools/fastboot',
      adb_sha256: 'a'.repeat(64),
    };

    enableMockTauriRuntime({
      install_platform_tools: (args) => {
        expect(args).toEqual({ licenseAccepted: true });
        return installedStatus;
      },
    });

    render(<App />);

    const installBtn = await screen.findByRole('button', {
      name: /Download & Verify Google Platform-Tools/i,
    });
    expect(installBtn).toBeDisabled();
    expect(
      screen.getByRole('link', { name: /developer\.android\.com\/studio\/terms/i }),
    ).toHaveAttribute('href', 'https://developer.android.com/studio/terms');

    const consentBox = screen.getByRole('checkbox', {
      name: /accept Google’s Android SDK License terms/i,
    });
    fireEvent.click(consentBox);
    expect(installBtn).toBeEnabled();

    fireEvent.click(installBtn);

    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith('install_platform_tools', {
        licenseAccepted: true,
      });
    });

    expect(await screen.findByText('Platform-Tools (37.0.3): Installed & Verified')).toBeInTheDocument();
    expect(screen.getByText(installedStatus.adb_path!)).toBeInTheDocument();
    expect(screen.getByText(installedStatus.fastboot_path!)).toBeInTheDocument();
  });

  it('runs Live QR generation, manual pairing, device discovery, scan, USB fastboot probe, and redacted exports via Tauri IPC', async () => {
    const createObjectUrlMock = vi.fn(() => 'blob:rompilot-test');
    const revokeObjectUrlMock = vi.fn();
    Object.defineProperty(URL, 'createObjectURL', {
      value: createObjectUrlMock,
      configurable: true,
      writable: true,
    });
    Object.defineProperty(URL, 'revokeObjectURL', {
      value: revokeObjectUrlMock,
      configurable: true,
      writable: true,
    });
    vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {});

    const qrResp: PairingQrResponse = {
      qr_uri: 'WIFI:T:ADB;S:rompilot-112233445566;P:ABCDEF234567;;',
      qr_svg: '<svg xmlns="http://www.w3.org/2000/svg"><rect width="10" height="10"/></svg>',
      service_name: 'rompilot-112233445566',
    };
    const pairingOutcome: PairingOutcome = {
      method: 'pairing_code',
      paired_endpoint: '192.168.1.40:37123',
      connected_endpoint: '192.168.1.40:41234',
      device_redacted: '192.168.1.40:41234',
    };
    const discoveryResp: ScoutDiscoveryResponse = {
      devices: [
        {
          target: '192.168.1.40:41234',
          display_target: '[REDACTED]',
          state: 'Device',
          product: 'bluejay',
          model: 'Pixel 6a',
          device: 'bluejay',
          transport_mode: 'WirelessAdb',
          is_wireless: true,
        },
      ],
      mdns_services: [],
      m_dns_error_or_note: null,
    };
    const scanDto: ScoutScanResultDto = {
      report: {
        schema_version: 'rompilot.scout.v1',
        generated_by: 'RomPilot v0.1 Scout',
        hardware_verified: true,
        read_only_verified: true,
        commands_executed: 14,
        pairing_method: 'pairing_code',
        target_display: '[REDACTED]',
        profile: {
          codename: 'bluejay',
          model: 'Pixel 6a',
          sku: 'GX7AS',
          android_version: '15',
          security_patch: '2026-11-05',
          bootloader_unlocked: false,
          battery_percent: 82,
          ab_slots: true,
          anti_rollback_index: null,
          transport_mode: 'WirelessAdb',
          properties: { 'ro.serialno': '[REDACTED]' },
        },
        warnings: [],
        redacted: true,
        verdict_kind: 'UnknownDevice',
        verdict_reason: 'No compiled pinned production registry provisioned yet.',
        evidence: [],
      },
      json_export: '{"schema_version":"rompilot.scout.v1","redacted":true}\n',
      markdown_export: '# RomPilot Scout Report\n',
    };
    const usbSnap: UsbFastbootSnapshotDto = {
      devices: [{ target: '[REDACTED]', display_target: '[REDACTED]', mode: 'Bootloader' }],
      probe: {
        codename: 'bluejay',
        unlocked: false,
        current_slot: 'a',
        anti_rollback_index: 2,
        is_userspace: false,
        max_download_size: '0x10000000',
        sku: 'GX7AS',
        vars: { product: 'bluejay' },
        redacted: true,
      },
      note: 'Read-only fastboot probe completed.',
    };

    enableMockTauriRuntime({
      generate_pairing_qr: () => qrResp,
      pair_wireless_with_code: () => pairingOutcome,
      discover_scout_devices: () => discoveryResp,
      run_scout_scan: () => scanDto,
      inspect_usb_fastboot_devices: () => usbSnap,
    });

    render(<App />);

    fireEvent.click(screen.getByRole('button', { name: 'Generate Pairing QR' }));
    expect(
      await screen.findByRole('img', { name: `Wireless ADB pairing QR code for ${qrResp.service_name}` }),
    ).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText('Pairing IP:port'), {
      target: { value: '192.168.1.40:37123' },
    });
    fireEvent.change(screen.getByLabelText('6-Digit Pairing Code'), {
      target: { value: '123456' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Pair with Code' }));
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith('pair_wireless_with_code', {
        endpoint: '192.168.1.40:37123',
        pairingCode: '123456',
        connectEndpoint: null,
        useSimulator: false,
      });
    });

    expect(screen.queryByRole('button', { name: 'Discover Devices' })).not.toBeInTheDocument();
    await screen.findByRole('button', { name: 'Selected' });

    fireEvent.click(screen.getByRole('button', { name: 'Scan Selected Device' }));
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith('run_scout_scan', {
        target: '192.168.1.40:41234',
        transportMode: 'WirelessAdb',
        pairingMethod: 'pairing_code',
        useSimulator: false,
      });
    });

    expect(await screen.findByText('Commands Executed: 14')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Inspect USB Bootloader (Read-Only)' }));
    expect(await screen.findByText('Read-only fastboot probe completed.')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Download JSON' }));
    fireEvent.click(screen.getByRole('button', { name: 'Download Markdown' }));
    expect(createObjectUrlMock).toHaveBeenCalledTimes(2);
    expect(revokeObjectUrlMock).toHaveBeenCalledTimes(2);

    const shareBtn = screen.getByRole('button', { name: 'Share Redacted Report' });
    expect(shareBtn).toHaveAttribute('aria-expanded', 'false');
    fireEvent.click(shareBtn);
    expect(shareBtn).toHaveAttribute('aria-expanded', 'true');
    expect(screen.getByRole('heading', { name: 'Shareable Redacted Report Preview' })).toBeInTheDocument();
    expect(screen.getByText(/Serials & IMEIs: Redacted/i)).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Download Shareable (.md)' }));
    expect(createObjectUrlMock).toHaveBeenCalledTimes(3);
  });

  it('evaluates bundles fail-closed using pinned keys and verifies local SHA-256 & signed updates without unpinned keys', async () => {
    const evalFailClosed: OracleEvaluationDto = {
      assessment: {
        verdict_kind: 'UnknownDevice',
        headline: 'Refused (Unknown / Unverified): Pixel 6a (bluejay)',
        why_summary: 'Unknown signing key rejected fail-closed.',
        prerequisites: [],
        next_steps: ['Wait for pinned production registry bundle.'],
        safety_notes: ['Invariant S1/S2 enforced.'],
        registry_verified: false,
        registry_key_id: null,
        matched_recipe: null,
        verdict: { UnknownDevice: { evidence: [] } },
      },
      signature_error: "registry signing key 'rogue-key' is revoked or untrusted by policy",
      loaded_recipes_count: 0,
      trust_tier: null,
    };
    const verifyDto: ArtifactVerifyDto = {
      verified: true,
      actual_sha256: 'b'.repeat(64),
      bytes: 1024,
      message: 'SHA-256 verified (1024 bytes).',
      backup_limitation_notice: 'Media and shared files only.',
    };
    const compatReport: RegistryCompatibilityReport = {
      bundle_schema_version: 'rompilot.registry.v1',
      bundle_version: 2,
      key_id: 'prod-reg-1',
      trust_tier: 'pinned_production_key',
      supported_format_major: 1,
      stable_format_version: '1.0.0',
      recipes_count: 1,
      versioned_recipes_count: 1,
      legacy_unversioned_recipes_count: 0,
      experimental_recipes_count: 0,
      attested_recipes_count: 1,
      backwards_compatible: true,
      summary: 'Verified rompilot.registry.v1 bundle v2.',
    };
    const updatePlan: VerifiedUpdatePlan = {
      schema_version: 'rompilot.update.v1',
      key_id: 'prod-rel-1',
      trust_tier: 'pinned_production_key',
      channel: 'stable',
      app_version: '0.1.0',
      manifest_version: 2,
      issued_at: '2026-12-15T00:00:00Z',
      summary: 'Pinned release update.',
      artifact: {
        platform: 'linux',
        filename: 'RomPilot_0.1.0.AppImage',
        url: 'https://github.com/virtual-atharvv/RomPilot/releases/download/v0.1.0/RomPilot_0.1.0.AppImage',
        sha256: 'c'.repeat(64),
        bytes: 1234,
      },
      needs_user_confirmation: true,
    };

    enableMockTauriRuntime({
      discover_scout_devices: () => ({
        devices: [
          {
            target: 'dev-1',
            display_target: '[REDACTED]',
            state: 'Device',
            product: 'bluejay',
            model: 'Pixel 6a',
            device: 'bluejay',
            transport_mode: 'WirelessAdb',
            is_wireless: true,
          },
        ],
        mdns_services: [],
        m_dns_error_or_note: null,
      }),
      run_scout_scan: () => ({
        report: {
          schema_version: 'rompilot.scout.v1',
          generated_by: 'RomPilot',
          hardware_verified: true,
          read_only_verified: true,
          commands_executed: 5,
          pairing_method: null,
          target_display: '[REDACTED]',
          profile: {
            codename: 'bluejay',
            model: 'Pixel 6a',
            sku: 'GX7AS',
            android_version: '15',
            security_patch: '2026-11-05',
            bootloader_unlocked: false,
            battery_percent: 90,
            ab_slots: true,
            anti_rollback_index: 2,
            transport_mode: 'WirelessAdb',
            properties: {},
          },
          warnings: [],
          redacted: true,
          verdict_kind: 'UnknownDevice',
          verdict_reason: 'Unverified',
          evidence: [],
        },
        json_export: '{}',
        markdown_export: '#',
      }),
      evaluate_oracle_verdict: (args) => {
        expect(args?.verifyingKeyHex).toBeNull();
        return evalFailClosed;
      },
      verify_local_artifact_sha256: () => verifyDto,
      check_registry_format_compatibility: (args) => {
        expect(args?.verifyingKeyHex).toBeNull();
        return compatReport;
      },
      verify_signed_update_manifest: (args) => {
        expect(args?.verifyingKeyHex).toBeNull();
        return updatePlan;
      },
    });

    render(<App />);

    // Notice unpinned custom verifying key input is absent unless dev_key_override_enabled === true.
    expect(screen.queryByLabelText(/Dev-Override Verifying Key/i)).not.toBeInTheDocument();

    await screen.findByRole('button', { name: 'Selected' });
    fireEvent.click(screen.getByRole('button', { name: 'Scan Selected Device' }));
    await screen.findByText('Commands Executed: 5');

    fireEvent.click(screen.getByRole('tab', { name: /4\. Trust & Verify/i }));
    fireEvent.change(screen.getByLabelText('Signed Registry Bundle JSON'), {
      target: { value: '{"schema_version":"rompilot.registry.v1"}' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Evaluate Scanned Device' }));
    expect(await screen.findByText(/rogue-key/i)).toBeInTheDocument();
    expect(screen.getByText('Verdict: UnknownDevice')).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText('Local Artifact Path'), {
      target: { value: '/tmp/image.zip' },
    });
    fireEvent.change(screen.getByLabelText('Expected Signed SHA-256 (64-char hex)'), {
      target: { value: 'b'.repeat(64) },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Verify Artifact SHA-256' }));
    expect(await screen.findByText('SHA-256 verified (1024 bytes).')).toBeInTheDocument();

    fireEvent.change(
      screen.getByLabelText(/Signed Update Manifest JSON/i),
      { target: { value: '{"schema_version":"rompilot.update.v1"}' } },
    );
    fireEvent.click(screen.getByRole('button', { name: 'Verify Signed Update Manifest' }));
    expect(await screen.findByText(/Verified Update Plan: v0\.1\.0/i)).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Check Registry 1.0.0 Compatibility' }));
    expect(await screen.findByText('Verified rompilot.registry.v1 bundle v2.')).toBeInTheDocument();
  });

  it('keeps opt-in diagnostics & incident triage OFF by default and supports Hindi locale switch', async () => {
    const diagDto: OptInDiagnosticsDto = {
      bundle: {
        schema_version: 'rompilot.diagnostics.v1',
        app_version: '0.0.1',
        opt_in_consented: true,
        offline_only: true,
        auto_upload: false,
        privacy_notice: 'Offline only.',
        platform_label: 'linux',
        device_family: 'unselected',
        codename: 'none',
        verdict_kind: 'UnknownDevice',
        posture: {
          registry_trust_anchored: false,
          toctou_staging_enforced: true,
          dry_run_replay_blocked: true,
          external_audit_completed: false,
          internal_open_p0_p1_count: 1,
          hardware_tested_units: 0,
        },
        journal_entries: [],
        warnings: [],
        scrubbed: false,
      },
      json: '{"offline_only":true}',
      markdown: '# Diagnostics',
    };
    const incidentDto: IncidentTriageReport = {
      schema_version: 'rompilot.incident_report.v1',
      opt_in_consented: true,
      offline_only: true,
      severity: 'P0',
      freeze_recipe_recommended: true,
      never_relock_bootloader_rule: 'NEVER relock bootloader (S7).',
      safe_recovery_steps: ['Stop ad-hoc writes.'],
      app_version: '0.0.1',
      host_os: 'linux',
      device_family: 'pixel',
      codename: 'bluejay',
      bootloader_unlocked: false,
      failing_step: 'verify_boot',
      symptom: '[REDACTED_PATH] error',
      scrubbed: true,
      summary: 'Incident triage (P0, freeze_recipe=true): pixel / bluejay.',
      markdown: '# Incident Playbook',
      json: '{"severity":"P0"}',
    };

    enableMockTauriRuntime({
      export_opt_in_diagnostics: () => diagDto,
      generate_incident_triage_report: () => incidentDto,
    });

    render(<App />);

    fireEvent.click(screen.getByRole('button', { name: 'हिन्दी' }));
    expect(document.documentElement.lang).toBe('hi');
    expect(
      screen.getByRole('heading', { name: /रीड-ऑनली क्षमताएँ और स्पष्ट सीमाएँ/i }),
    ).toBeInTheDocument();

    fireEvent.click(screen.getByRole('tab', { name: /5\. सहायता व लॉग/i }));
    fireEvent.click(screen.getByRole('button', { name: 'Preview Opt-In Diagnostics Bundle' }));
    expect(
      await screen.findByText(/Opt-in consent is OFF by default/i),
    ).toBeInTheDocument();

    fireEvent.click(
      screen.getByRole('checkbox', { name: /opt in to generate an offline redacted diagnostics/i }),
    );
    fireEvent.click(screen.getByRole('button', { name: 'Preview Opt-In Diagnostics Bundle' }));
    expect(await screen.findByText('offline_only: Yes')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'English' }));
    expect(document.documentElement.lang).toBe('en');

    fireEvent.click(screen.getByRole('button', { name: 'Build Scrubbed Incident Report' }));
    expect(await screen.findByText(/Incident report opt-in is OFF by default/i)).toBeInTheDocument();

    fireEvent.click(
      screen.getByRole('checkbox', { name: /opt in to build an offline, privacy-scrubbed incident/i }),
    );
    fireEvent.click(screen.getByRole('button', { name: 'Build Scrubbed Incident Report' }));
    expect(await screen.findByText(/Incident triage \(P0/i)).toBeInTheDocument();
  });

  it('exposes Simulator harnesses ONLY when Developer Mode toggle is explicitly turned ON and hides/resets on OFF', async () => {
    render(<App />);

    const devToggle = screen.getByRole('checkbox', {
      name: /Developer Mode \(Simulator Only/i,
    });
    expect(devToggle).not.toBeChecked();
    expect(screen.queryByRole('heading', { name: /Developer Mode — Simulator Only/i })).not.toBeInTheDocument();

    fireEvent.click(devToggle);
    expect(devToggle).toBeChecked();
    const simTab = screen.getByRole('tab', { name: /Simulator \(Dev\)/i });
    fireEvent.click(simTab);
    expect(
      await screen.findByRole('heading', { name: /Developer Mode — Simulator Only/i }),
    ).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Run Oracle Scenario' }));
    expect(await screen.findByText('Simulated Verdict: Supported')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Open in Trust & Verify' }));
    expect(screen.getByRole('tab', { name: /4\. Trust & Verify/i })).toHaveAttribute(
      'aria-selected',
      'true',
    );
    expect(screen.getByText('Verdict: Supported')).toBeInTheDocument();
    fireEvent.click(simTab);

    fireEvent.click(screen.getByRole('button', { name: 'Run Full Fault Matrix' }));
    expect(await screen.findByText('Matrix: 20/20 passed')).toBeInTheDocument();

    fireEvent.click(devToggle);
    expect(devToggle).not.toBeChecked();
    expect(
      screen.queryByRole('tab', { name: /Simulator \(Dev\)/i }),
    ).not.toBeInTheDocument();
    expect(
      screen.queryByRole('heading', { name: /Developer Mode — Simulator Only/i }),
    ).not.toBeInTheDocument();
  });

  it('polls adb devices every 2s, passes UsbAdb transport_mode, blocks non-booted states, and clears report on disconnect', async () => {
    let discoverCount = 0;
    let shouldFailScan = false;
    enableMockTauriRuntime({
      discover_scout_devices: () => {
        discoverCount += 1;
        if (discoverCount === 1) {
          return {
            devices: [
              {
                target: 'USB999',
                display_target: '[REDACTED]',
                state: 'NoPermissions',
                product: null,
                model: null,
                device: null,
                transport_mode: 'UsbAdb',
                is_wireless: false,
              },
              {
                target: 'REC999',
                display_target: '[REDACTED]',
                state: 'Recovery',
                product: null,
                model: null,
                device: null,
                transport_mode: 'UsbAdb',
                is_wireless: false,
              },
            ],
            mdns_services: [],
            m_dns_error_or_note: null,
            merged_duplicates_count: 0,
          };
        }
        return {
          devices: [
            {
              target: 'USB999',
              display_target: '[REDACTED]',
              state: 'Device',
              product: 'flame',
              model: 'Pixel 4',
              device: 'flame',
              transport_mode: 'UsbAdb',
              is_wireless: false,
            },
          ],
          mdns_services: [],
          m_dns_error_or_note: 'Merged 1 duplicate Wi-Fi entry(ies) by hardware serial; preferring USB cable.',
          merged_duplicates_count: 1,
        };
      },
      run_scout_scan: () => {
        if (shouldFailScan) {
          throw new Error('Device disconnected mid-scan');
        }
        return {
          report: {
            schema_version: 'rompilot.scout.v1',
            generated_by: 'RomPilot v0.1 Scout',
            hardware_verified: true,
            read_only_verified: true,
            commands_executed: 20,
            pairing_method: null,
            target_display: '[REDACTED]',
            profile: {
              codename: 'flame',
              model: 'Pixel 4',
              sku: null,
              android_version: '11',
              security_patch: '2021-10-05',
              bootloader_unlocked: false,
              battery_percent: 78,
              ab_slots: true,
              anti_rollback_index: null,
              transport_mode: 'UsbAdb',
              properties: {},
            },
            warnings: [],
            redacted: true,
            verdict_kind: 'UnknownDevice',
            verdict_reason: 'Unverified',
            evidence: [],
          },
          json_export: '{"redacted":true}',
          markdown_export:
            '# USB Report\n- **Target:** `192.168.1.40:41234`\n- **Codename:** `gta7lite`\n',
        };
      },
    });

    vi.useFakeTimers({ shouldAdvanceTime: false });
    try {
      render(<App />);

      await vi.advanceTimersByTimeAsync(0);
      expect(discoverCount).toBeGreaterThanOrEqual(1);
      expect(screen.getByText(/Linux USB permission required \(no permissions\)/i)).toBeInTheDocument();
      const scanBtn = screen.getByRole('button', { name: 'Scan Selected Device' });
      expect(scanBtn).toBeDisabled();

      // Switch selection to Recovery mode — must stay disabled and explain mode only.
      fireEvent.click(screen.getByRole('button', { name: 'Select' }));
      expect(screen.getByText(/Phone is in Recovery mode/i)).toBeInTheDocument();
      expect(scanBtn).toBeDisabled();

      // Advance 2000ms to fire the 2s interval poll returning ready USB device (merged from Wi-Fi).
      await vi.advanceTimersByTimeAsync(2000);
      expect(discoverCount).toBeGreaterThanOrEqual(2);
      expect(screen.getByText(/Pixel 4/i)).toBeInTheDocument();
      expect(scanBtn).toBeEnabled();

      // Scan passes UsbAdb transport_mode cleanly.
      fireEvent.click(scanBtn);
      await vi.advanceTimersByTimeAsync(0);
      expect(screen.getByText('Commands Executed: 20')).toBeInTheDocument();
      expect(mockInvoke).toHaveBeenCalledWith('run_scout_scan', {
        target: 'USB999',
        transportMode: 'UsbAdb',
        pairingMethod: null,
        useSimulator: false,
      });

      // Open Share Redacted Report preview and confirm LAN IPs are scrubbed before sharing.
      fireEvent.click(screen.getByRole('button', { name: 'Share Redacted Report' }));
      const sharePre = screen.getByLabelText('Shareable Redacted Report Preview');
      expect(sharePre.textContent).toContain('[IP_REDACTED]');
      expect(sharePre.textContent).not.toContain('192.168.1.40');

      // Unplugging mid-scan clears report cleanly and shows explicit error (no partial verdict).
      shouldFailScan = true;
      fireEvent.click(scanBtn);
      await vi.advanceTimersByTimeAsync(0);
      expect(screen.getByText(/Device disconnected mid-scan/i)).toBeInTheDocument();
      expect(screen.queryByText('Commands Executed: 20')).not.toBeInTheDocument();
    } finally {
      vi.useRealTimers();
    }
  });

  it('stages and inspects dropped ROMs via Drop & Check with L1/L0 boundaries, 5 summary rows, and redacted export', async () => {
    (window as unknown as { __TAURI_INTERNALS__?: Record<string, unknown> }).__TAURI_INTERNALS__ = {};
    mockInvoke.mockImplementation(async (command: string): Promise<unknown> => {
      if (command === 'get_runtime_mode') {
        return baseRuntimeMode();
      }
      if (command === 'get_platform_tools_status') {
        return {
          ...unprovisionedToolsStatus(),
          installed: true,
          license_accepted: true,
          adb_path: '/usr/bin/adb',
        };
      }
      if (command === 'discover_scout_devices') {
        return {
          devices: [
            {
              target: 'USBBLUE1',
              display_target: '[REDACTED]',
              state: 'Device',
              product: 'bluejay',
              model: 'Pixel_6a',
              device: 'bluejay',
              transport_mode: 'UsbAdb',
              is_wireless: false,
            },
          ],
          merged_duplicates_count: 0,
          mdns_services: [],
          m_dns_error_or_note: null,
        } satisfies ScoutDiscoveryResponse;
      }
      if (command === 'run_scout_scan') {
        return {
          report: {
            schema_version: 'rompilot.scout.v1',
            generated_by: 'rompilot-desktop/0.0.1',
            hardware_verified: true,
            read_only_verified: true,
            commands_executed: 20,
            pairing_method: null,
            target_display: '[REDACTED]',
            profile: {
              codename: 'bluejay',
              model: 'Pixel 6a',
              sku: 'GX7AS',
              android_version: '15',
              security_patch: '2026-05-01',
              bootloader_unlocked: true,
              battery_percent: 88,
              ab_slots: true,
              anti_rollback_index: 4,
              transport_mode: 'UsbAdb',
              properties: { 'ro.product.cpu.abi': 'arm64-v8a' },
            },
            warnings: [],
            redacted: true,
            verdict_kind: 'UnknownDevice',
            verdict_reason: 'Unverified',
            evidence: [],
          },
          json_export: '{}',
          markdown_export: '# Report\n',
        } satisfies ScoutScanResultDto;
      }
      if (command === 'inspect_local_artifact') {
        return {
          report: {
            trust_level: 'L1FitsUnknownOrigin',
            trust_label: 'L1 Fits, unknown origin',
            headline: 'L1 Fits, unknown origin: OTA ZIP claims to fit Pixel 6a (bluejay) — Expert lane only.',
            may_flash_guided: false,
            may_flash_expert_only: true,
            artifact_kind: 'OtaZip',
            staged_sha256: 'a'.repeat(64),
            staged_bytes: 2048,
            redacted_file_label: '<FILE>.zip',
            device_row: { label: 'Device', status: 'Fit', detail: 'OTA pre-device matches bluejay.' },
            firmware_row: { label: 'Firmware', status: 'Inspected', detail: 'ota-type=AB' },
            rollback_row: { label: 'Rollback', status: 'OK', detail: 'Security patch >= current' },
            origin_row: { label: 'Origin', status: 'Unknown Origin (L1)', detail: 'No official hash or pinned key verified.' },
            not_checked_row: { label: 'Not Checked', status: 'Honest Limits', detail: 'Cannot confirm malware absence.' },
            malware_notice:
              'A file check can show that a file says it is for your phone and matches a published hash. It cannot prove an unknown ROM is free of malware.',
            expert_warning:
              'Unknown origin (L1): An unverified ROM can read everything on the phone. Expert lane only.',
            warnings: ['Internal CERT signature not pinned.'],
          },
          share_markdown_export:
            '# RomPilot Drop & Check Report\n- Verdict: **L1 Fits, unknown origin**\n- Redacted File: `<FILE>.zip`\n',
        } satisfies DropCheckResultDto;
      }
      return null;
    });

    render(<App />);

    // Wait for USB device discovery first on Connect & Scan, verify Drop & Check starts disabled until scanned.
    fireEvent.click(screen.getByRole('tab', { name: /3\. Drop & Check/i }));
    const inspectBtn = screen.getByRole('button', { name: 'Stage & Inspect Local File (Read-Only)' });
    expect(inspectBtn).toBeDisabled();

    fireEvent.click(screen.getByRole('tab', { name: /1\. Connect & Scan/i }));
    await waitFor(() =>
      expect(screen.getByRole('button', { name: 'Scan Selected Device' })).toBeEnabled(),
    );
    fireEvent.click(screen.getByRole('button', { name: 'Scan Selected Device' }));
    fireEvent.click(screen.getByRole('tab', { name: /3\. Drop & Check/i }));
    await waitFor(() => expect(inspectBtn).toBeEnabled());

    fireEvent.change(screen.getByLabelText('Local ROM / .img / Add-on File Path'), {
      target: { value: '/home/alice/Downloads/my_secret_rom.zip' },
    });
    fireEvent.click(inspectBtn);

    await waitFor(() =>
      expect(
        screen.getByText(/L1 Fits, unknown origin: OTA ZIP claims to fit Pixel 6a/i),
      ).toBeInTheDocument(),
    );

    expect(screen.getByText('Expert Lane Only (Unlocked + Stock Required)')).toBeInTheDocument();
    expect(screen.getByText('Device — Fit')).toBeInTheDocument();
    expect(screen.getByText('Firmware — Inspected')).toBeInTheDocument();
    expect(screen.getByText('Rollback — OK')).toBeInTheDocument();
    expect(screen.getByText('Origin — Unknown Origin (L1)')).toBeInTheDocument();
    expect(screen.getByText('Not Checked — Honest Limits')).toBeInTheDocument();
    expect(
      screen.getByText(/An unverified ROM can read everything on the phone/i),
    ).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Share Redacted Check Report' }));
    const sharePreview = screen.getByLabelText('Shareable Redacted Drop Check Preview');
    expect(sharePreview.textContent).toContain('<FILE>.zip');
    expect(sharePreview.textContent).not.toContain('my_secret_rom');
    expect(sharePreview.textContent).not.toContain('/home/alice');
  });

  it('discovers official ROM sources, distinguishes Unavailable vs no ROM, verifies Telegram Path B claims honestly, and prefills Step 3 hashes', async () => {
    (window as unknown as { __TAURI_INTERNALS__?: Record<string, unknown> }).__TAURI_INTERNALS__ = {};
    const sampleSha = 'd'.repeat(64);
    mockInvoke.mockImplementation(async (command: string): Promise<unknown> => {
      if (command === 'get_runtime_mode') {
        return baseRuntimeMode();
      }
      if (command === 'get_platform_tools_status') {
        return {
          ...unprovisionedToolsStatus(),
          installed: true,
          license_accepted: true,
          adb_path: '/usr/bin/adb',
        };
      }
      if (command === 'discover_scout_devices') {
        return {
          devices: [],
          merged_duplicates_count: 0,
          mdns_services: [],
          m_dns_error_or_note: null,
        } satisfies ScoutDiscoveryResponse;
      }
      if (command === 'search_official_rom_sources') {
        return {
          codename: 'bluejay',
          queried_at: '2026-12-16T00:00:00Z',
          total_builds: 1,
          unavailable_sources: 1,
          connectors: [
            {
              status: 'available',
              source_id: 'lineageos',
              source_name: 'LineageOS',
              order: 1,
              cached: false,
              builds: [
                {
                  project: 'LineageOS',
                  version: '24.0 (nightly)',
                  android: '17',
                  url: 'https://mirrorbits.lineageos.org/full/bluejay/20261212/lineage-24.0-bluejay-signed.zip',
                  size: 1442246519,
                  sha256: sampleSha,
                  signature: 'LineageOS/update_verifier',
                  published_at: '2026-12-12T00:00:00Z',
                  official: true,
                  filename: 'lineage-24.0-bluejay-signed.zip',
                  auxiliary_files: [],
                  unverified_claim: null,
                  provenance_note: 'Official feed',
                },
              ],
            },
            {
              status: 'unavailable',
              source_id: 'eos',
              source_name: '/e/OS',
              order: 3,
              reason: 'Upstream rate limited (Retry-After: 60s)',
              retry_after_secs: 60,
            },
            {
              status: 'official_link_only',
              source_id: 'grapheneos',
              source_name: 'GrapheneOS',
              order: 4,
              installer_url: 'https://grapheneos.org/install/web',
              signing_note: 'Official Pixel signing keys.',
              summary: 'Link out; no scraping.',
            },
          ],
        } satisfies AggregatedSearchReport;
      }
      if (command === 'verify_telegram_publisher_manifest') {
        return {
          verified: {
            publisher_id: 'alice',
            channel_handle: '@alice_bluejay',
            key_id: 'pub-k1',
            trust_tier: 'PinnedProductionKey',
            build: {
              project: 'CustomOSS',
              version: '1.0',
              android: '16',
              url: 'https://sourceforge.net/projects/crdroid/files/bluejay/custom.zip/download',
              size: 1000000,
              sha256: sampleSha,
              signature: 'Telegram Path B signed',
              published_at: '2026-12-15T12:00:00Z',
              official: false,
              filename: 'custom.zip',
              auxiliary_files: [],
              unverified_claim: 'Claim (NOT verified by RomPilot): Booted cleanly',
              provenance_note: 'Opt-in signed manifest',
            },
          },
          discovery_notice: 'Step 3 Inspector decides trust.',
        } satisfies VerifiedPublisherManifestDto;
      }
      return null;
    });

    render(<App />);

    fireEvent.click(screen.getByRole('tab', { name: /2\. ROM Sources/i }));
    fireEvent.change(screen.getByLabelText('Source Lookup Codename'), {
      target: { value: 'bluejay' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Search Official ROM Sources' }));

    await waitFor(() =>
      expect(screen.getByText(/lineage-24\.0-bluejay-signed\.zip/i)).toBeInTheDocument(),
    );
    expect(screen.getByText(/1\.34 GB/i)).toBeInTheDocument();
    expect(screen.getByText(/Source unavailable \(never shown as .no ROM.\)/i)).toBeInTheDocument();
    expect(screen.getByText('https://grapheneos.org/install/web')).toBeInTheDocument();

    // Clicking "Use Hash in Drop & Check" populates Step 3 & switches automatically to Drop & Check tab.
    fireEvent.click(screen.getByRole('button', { name: /Use Hash in Drop & Check/i }));
    expect(screen.getByRole('tab', { name: /3\. Drop & Check/i })).toHaveAttribute(
      'aria-selected',
      'true',
    );
    expect(
      (screen.getByLabelText(/Optional Official HTTPS Source URL/i) as HTMLInputElement).value,
    ).toBe('https://mirrorbits.lineageos.org/full/bluejay/20261212/lineage-24.0-bluejay-signed.zip');
    expect(
      (screen.getByLabelText(/Optional Official Expected SHA-256/i) as HTMLInputElement).value,
    ).toBe(sampleSha);

    // Returning to ROM Sources preserves state; Telegram Path B signed manifest shows maintainer badge.
    fireEvent.click(screen.getByRole('tab', { name: /2\. ROM Sources/i }));
    fireEvent.change(
      screen.getByLabelText(/Signed Maintainer Manifest JSON/i),
      { target: { value: '{"schema_version":"rompilot.publisher.v1"}' } },
    );
    fireEvent.click(screen.getByRole('button', { name: 'Verify Signed Maintainer Manifest' }));
    await waitFor(() => expect(screen.getByText('@alice_bluejay')).toBeInTheDocument());
    expect(screen.getByText(/Signed by alice — NOT vouched safe/i)).toBeInTheDocument();
    expect(
      screen.getByText(/Claim \(NOT verified by RomPilot\): Booted cleanly/i),
    ).toBeInTheDocument();
  });

  it('allows Drop & Check offline manual codename inspection without a connected phone while preserving state labels', async () => {
    (window as unknown as { __TAURI_INTERNALS__?: Record<string, unknown> }).__TAURI_INTERNALS__ = {};
    mockInvoke.mockImplementation(async (command: string): Promise<unknown> => {
      if (command === 'get_runtime_mode') return baseRuntimeMode();
      if (command === 'get_platform_tools_status') return unprovisionedToolsStatus();
      if (command === 'discover_scout_devices') {
        return { devices: [], merged_duplicates_count: 0, mdns_services: [], m_dns_error_or_note: null };
      }
      if (command === 'inspect_local_artifact') {
        return {
          report: {
            trust_level: 'L1FitsUnknownOrigin',
            trust_label: 'L1 Fits, unknown origin',
            headline: 'L1 Fits, unknown origin: verified offline target match for pantera.',
            may_flash_guided: false,
            may_flash_expert_only: true,
            artifact_kind: 'OtaZip',
            staged_sha256: 'e'.repeat(64),
            staged_bytes: 2048,
            redacted_file_label: '<FILE>.zip',
            device_row: { label: 'Device', status: 'Fit', detail: 'Matches offline target codename.' },
            firmware_row: { label: 'Firmware', status: 'Inspected', detail: 'OTA parsed' },
            rollback_row: { label: 'Rollback', status: 'Not Checked', detail: 'No phone SPL' },
            origin_row: { label: 'Origin', status: 'Unknown Origin (L1)', detail: 'Unpinned' },
            not_checked_row: { label: 'Not Checked', status: 'Honest Limits', detail: 'Malware' },
            malware_notice: 'Malware notice',
            expert_warning: 'Expert warning',
            warnings: [],
          },
          share_markdown_export: '# Offline Target Check\n',
        } satisfies DropCheckResultDto;
      }
      return null;
    });

    render(<App />);
    fireEvent.click(screen.getByRole('tab', { name: /3\. Drop & Check/i }));
    fireEvent.click(screen.getByRole('button', { name: /Offline Target \(No Phone Attached\)/i }));
    const inspectBtn = screen.getByRole('button', { name: 'Stage & Inspect Local File (Read-Only)' });
    expect(inspectBtn).toBeDisabled();

    fireEvent.change(screen.getByLabelText(/Target Codename/i), { target: { value: 'pantera' } });
    fireEvent.change(screen.getByLabelText('Local ROM / .img / Add-on File Path'), {
      target: { value: '/tmp/rom.zip' },
    });
    expect(inspectBtn).toBeEnabled();
    fireEvent.click(inspectBtn);

    expect(await screen.findByText('Offline Manual Codename Only')).toBeInTheDocument();
  });
});
