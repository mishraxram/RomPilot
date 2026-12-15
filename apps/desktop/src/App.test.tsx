import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import App, {
  type ArtifactVerifyDto,
  type IncidentTriageReport,
  type OptInDiagnosticsDto,
  type OracleEvaluationDto,
  type PairingOutcome,
  type PairingQrResponse,
  type RegistryCompatibilityReport,
  type RehearsalFaultCaseResult,
  type ScoutDiscoveryResponse,
  type ScoutScanResultDto,
  type SimArmorSuiteReport,
  type SimFirstFlightRunResult,
  type SimFirstFlightSuiteReport,
  type SimFleetFamilyGateResult,
  type SimFleetSuiteReport,
  type SimGaReadinessReport,
  type SimLifelineRunResult,
  type SimLifelineSuiteReport,
  type SimOracleOutcome,
  type SimPublicBetaSuiteReport,
  type SimRehearsalMatrixReport,
  type SimUsbFastbootSnapshot,
  type SimVaultOutcome,
  type VerifiedUpdatePlan,
} from './App';

const mockInvoke = vi.fn();
const originalCreateObjectUrl = URL.createObjectURL;
const originalRevokeObjectUrl = URL.revokeObjectURL;

vi.mock('@tauri-apps/api/core', () => ({
  invoke: (...args: unknown[]) => mockInvoke(...args),
}));

describe('App (v0.1 Scout)', () => {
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
      value: originalRevokeObjectUrl,
      configurable: true,
      writable: true,
    });
    vi.restoreAllMocks();
  });

  it('renders honest v0.1 Scout heading, badge, and safety/privacy notices', () => {
    render(<App />);

    expect(screen.getByRole('heading', { name: 'RomPilot' })).toBeInTheDocument();
    expect(screen.getByText('v0.1 Scout — Read-Only Discovery')).toBeInTheDocument();
    expect(screen.getByText('v0.2 Oracle — Signed Registry & Why')).toBeInTheDocument();
    expect(screen.getByText('v0.3 Vault — Verified Artifacts & Backup')).toBeInTheDocument();
    expect(screen.getByText('v0.4 Rehearsal — Journal & Fault Injection')).toBeInTheDocument();
    expect(screen.getByText('v0.5 Lifeline — USB Transport & Recovery')).toBeInTheDocument();
    expect(screen.getByText('v0.6 First Flight — Guided Unlock & ROM')).toBeInTheDocument();
    expect(screen.getByText('v0.7 Fleet — Multi-Family Gates')).toBeInTheDocument();
    expect(
      screen.getByText(/Android app data, system settings, accounts, and keystore secrets are NOT backed up/i),
    ).toBeInTheDocument();
    expect(
      screen.getByText(/Wi-Fi for read-only discovery only; USB for flashing/i),
    ).toBeInTheDocument();
    expect(
      screen.getByText(/Zero write commands & redacted serials/i),
    ).toBeInTheDocument();
    expect(
      screen.getByText(/No real phone is scanned unless you explicitly click Pair, Discover, or Scan Device/i),
    ).toBeInTheDocument();
    expect(mockInvoke).not.toHaveBeenCalled();
  });

  it('generates a pairing QR safely via data URI in both browser preview and Tauri IPC', async () => {
    render(<App />);

    fireEvent.click(screen.getByRole('button', { name: 'Generate Pairing QR' }));
    expect(mockInvoke).not.toHaveBeenCalled();
    expect(
      screen.getByText(/Offline Simulator Preview \(outside Tauri\): preview QR shown/i),
    ).toBeInTheDocument();
    const previewImg = screen.getByRole('img', { name: /Wireless ADB pairing QR code/i });
    expect(previewImg).toHaveAttribute('src', expect.stringMatching(/^data:image\/svg\+xml;charset=utf-8,/));

    Object.defineProperty(window, '__TAURI_INTERNALS__', {
      value: {},
      configurable: true,
    });

    const tauriQr: PairingQrResponse = {
      qr_uri: 'WIFI:T:ADB;S:rompilot-aabbccddeeff;P:ABCDEF234567;;',
      qr_svg: '<svg xmlns="http://www.w3.org/2000/svg"><rect width="10" height="10"/></svg>',
      service_name: 'rompilot-aabbccddeeff',
    };
    mockInvoke.mockResolvedValueOnce(tauriQr);

    fireEvent.click(screen.getByRole('button', { name: 'Generate Pairing QR' }));

    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith(
        'generate_pairing_qr',
        expect.objectContaining({
          serviceName: expect.stringMatching(/^rompilot-[0-9a-f]{12}$/),
          passcode: expect.stringMatching(/^[A-Z2-9]{12}$/),
        }),
      );
    });

    const tauriImg = await screen.findByRole('img', {
      name: 'Wireless ADB pairing QR code for rompilot-aabbccddeeff',
    });
    expect(tauriImg).toHaveAttribute(
      'src',
      `data:image/svg+xml;charset=utf-8,${encodeURIComponent(tauriQr.qr_svg)}`,
    );
  });

  it('submits manual pairing code via mocked Tauri invoke', async () => {
    Object.defineProperty(window, '__TAURI_INTERNALS__', {
      value: {},
      configurable: true,
    });

    const pairingOutcome: PairingOutcome = {
      method: 'pairing_code',
      paired_endpoint: '192.168.50.10:37123',
      connected_endpoint: '192.168.50.10:41234',
      device_redacted: '192.168.50.10:41234',
    };
    mockInvoke.mockResolvedValueOnce(pairingOutcome);

    render(<App />);

    fireEvent.change(screen.getByLabelText('Pairing IP:port'), {
      target: { value: '192.168.50.10:37123' },
    });
    fireEvent.change(screen.getByLabelText('6-Digit Pairing Code'), {
      target: { value: '654321' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Pair with Code' }));

    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith('pair_wireless_with_code', {
        endpoint: '192.168.50.10:37123',
        pairingCode: '654321',
        connectEndpoint: null,
        useSimulator: true,
      });
    });

    expect(
      await screen.findByText(/Tauri Simulator Pairing \(crates\/sim\)/i),
    ).toBeInTheDocument();
    expect(screen.getByText('pairing_code')).toBeInTheDocument();
    expect(screen.getByText('192.168.50.10:37123')).toBeInTheDocument();
  });

  it('discovers and runs simulator Scout scan in browser preview and via Tauri IPC with redacted exports', async () => {
    const createObjectUrlMock = vi.fn().mockReturnValue('blob:mock-scout-url');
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
    const anchorClickSpy = vi
      .spyOn(HTMLAnchorElement.prototype, 'click')
      .mockImplementation(() => {});
    const writeTextMock = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, 'clipboard', {
      value: { writeText: writeTextMock },
      configurable: true,
    });

    render(<App />);

    // Browser preview scan outside Tauri
    fireEvent.click(screen.getByRole('button', { name: 'Run Simulator Scout Scan' }));
    expect(mockInvoke).not.toHaveBeenCalled();
    expect(
      screen.getByText(/Offline Simulator Preview \(outside Tauri\): Tauri IPC is unavailable/i),
    ).toBeInTheDocument();
    expect(screen.getByText('UnknownDevice')).toBeInTheDocument();

    // Tauri IPC discovery + scan + export
    Object.defineProperty(window, '__TAURI_INTERNALS__', {
      value: {},
      configurable: true,
    });

    const discoveryResp: ScoutDiscoveryResponse = {
      devices: [
        {
          target: '192.168.50.10:41234',
          display_target: '192.168.50.10:41234',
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
          endpoint: '192.168.50.10:37123',
        },
      ],
      m_dns_error_or_note: 'Simulator mode active.',
    };

    const scanDto: ScoutScanResultDto = {
      report: {
        schema_version: 'rompilot.scout.v1',
        generated_by: 'RomPilot v0.1 Scout',
        hardware_verified: false,
        read_only_verified: true,
        commands_executed: 18,
        pairing_method: 'qr_mdns',
        target_display: '192.168.50.10:41234',
        profile: {
          codename: 'sim-device',
          model: 'RomPilot Sim Phone',
          sku: 'SIM-01',
          android_version: '16',
          security_patch: '2026-10-05',
          bootloader_unlocked: false,
          battery_percent: 85,
          ab_slots: true,
          anti_rollback_index: null,
          transport_mode: 'WirelessAdb',
          properties: {
            'ro.serialno': '[REDACTED]',
          },
        },
        warnings: ['Anti-rollback index requires fastboot verification'],
        redacted: true,
        verdict_kind: 'UnknownDevice',
        verdict_reason: 'Device registry signature is unverified; failing closed.',
        evidence: [
          { source: 'registry', key: 'signature_status', value: 'Unverified' },
          { source: 'probe', key: 'codename', value: 'sim-device' },
        ],
      },
      json_export: '{\n  "schema_version": "rompilot.scout.v1",\n  "redacted": true\n}\n',
      markdown_export: '# RomPilot Scout Report\n\n- **Sensitive Fields Redacted:** true\n',
    };

    mockInvoke.mockResolvedValueOnce(discoveryResp).mockResolvedValueOnce(scanDto);

    fireEvent.click(screen.getByRole('button', { name: 'Discover Devices' }));
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith('discover_scout_devices', {
        useSimulator: true,
      });
    });
    expect(await screen.findByText('rompilot-sim-pair')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Scan Selected Device' }));
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith('run_scout_scan', {
        target: '192.168.50.10:41234',
        pairingMethod: null,
        useSimulator: true,
      });
    });

    expect(
      await screen.findByText(/Tauri Simulator Scan \(crates\/sim\)/i),
    ).toBeInTheDocument();
    expect(screen.getByText('Commands Executed: 18')).toBeInTheDocument();
    expect(screen.getByText('Redacted: Yes')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Download JSON' }));
    fireEvent.click(screen.getByRole('button', { name: 'Download Markdown' }));
    expect(createObjectUrlMock).toHaveBeenCalledTimes(2);
    expect(anchorClickSpy).toHaveBeenCalledTimes(2);
    expect(revokeObjectUrlMock).toHaveBeenCalledTimes(2);

    fireEvent.click(screen.getByRole('button', { name: 'Copy Markdown' }));
    await waitFor(() => {
      expect(writeTextMock).toHaveBeenCalledWith(scanDto.markdown_export);
    });
    expect(await screen.findByText('Copied Markdown report to clipboard.')).toBeInTheDocument();
  });

  it('reports an error honestly if Tauri Scout IPC rejects', async () => {
    Object.defineProperty(window, '__TAURI_INTERNALS__', {
      value: {},
      configurable: true,
    });

    mockInvoke.mockRejectedValueOnce(new Error('adb daemon unavailable'));

    render(<App />);

    fireEvent.click(screen.getByRole('button', { name: 'Run Simulator Scout Scan' }));

    expect(await screen.findByRole('alert')).toHaveTextContent(
      'Scout scan failed: adb daemon unavailable',
    );
  });

  it('clears simulator pairing/discovery state when switching to Live Wireless ADB mode', () => {
    render(<App />);

    fireEvent.click(screen.getByRole('button', { name: 'Discover Devices' }));
    expect(screen.getByText('Selected')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Live Wireless ADB (Real Hardware)' }));

    expect(
      screen.getByText(/Live Wireless ADB selected: real/i),
    ).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Scan Selected Device' })).toBeDisabled();
    expect(screen.queryByText('Selected')).not.toBeInTheDocument();
  });

  it('renders v0.2 Oracle Why screen for simulator scenarios and Tauri signed-bundle verification', async () => {
    render(<App />);

    // Browser preview scenario: UnlockBlocked
    fireEvent.change(screen.getByLabelText('Scenario Fixture'), {
      target: { value: 'unlock_blocked' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Run Oracle Scenario' }));
    expect(await screen.findByText('Verdict: UnlockBlocked')).toBeInTheDocument();
    expect(
      screen.getByText(/Bootloader unlock blocked on RomPilot Carrier Locked/i),
    ).toBeInTheDocument();

    // Browser preview scenario: Wrong SKU refusal
    fireEvent.change(screen.getByLabelText('Scenario Fixture'), {
      target: { value: 'wrong_sku' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Run Oracle Scenario' }));
    expect(await screen.findByText('Verdict: UnknownDevice')).toBeInTheDocument();
    expect(screen.getByText(/SIM-CARRIER-WRONG/i)).toBeInTheDocument();

    // Tauri IPC signed-bundle scenario & signature failure check
    Object.defineProperty(window, '__TAURI_INTERNALS__', {
      value: {},
      configurable: true,
    });

    const tauriOutcome: SimOracleOutcome = {
      scenario: 'supported',
      profile: {
        codename: 'sim-device',
        model: 'RomPilot Sim Phone',
        sku: 'SIM-01',
        android_version: '16',
        security_patch: '2026-10-05',
        bootloader_unlocked: true,
        battery_percent: 85,
        ab_slots: true,
        anti_rollback_index: 2,
        transport_mode: 'WirelessAdb',
        properties: { 'ro.serialno': '[REDACTED]' },
      },
      bundle_json: '{"schema_version":"rompilot.registry.v1"}',
      verifying_key_hex: 'a'.repeat(64),
      assessment: {
        verdict_kind: 'Supported',
        headline: 'Supported: RomPilot Sim Phone (sim-device) is eligible for verified ROM installation',
        why_summary: 'Device matches a verified recipe and satisfies all checked prerequisites.',
        prerequisites: [],
        next_steps: ['Choose a signed ROM entry from the verified recipe below.'],
        safety_notes: ['Invariants S1/S2 enforced.'],
        registry_verified: true,
        registry_key_id: 'sim-ephemeral-ed25519-01',
        matched_recipe: {
          codename: 'sim-device',
          models: ['RomPilot Sim Phone'],
          skus: ['SIM-01'],
          roms: [
            {
              project: 'SimOS',
              version: '24.0',
              sha256: 'b'.repeat(64),
              min_anti_rollback: 1,
            },
          ],
          actions: ['UnlockGuidance', 'FlashPartition', 'VerifyBoot'],
          unlock_policy: { kind: 'allowed' },
        },
        verdict: { Supported: { evidence: [] } },
      },
    };

    const scanDto: ScoutScanResultDto = {
      report: {
        schema_version: 'rompilot.scout.v1',
        generated_by: 'RomPilot v0.1 Scout',
        hardware_verified: false,
        read_only_verified: true,
        commands_executed: 18,
        pairing_method: null,
        target_display: '[REDACTED]',
        profile: tauriOutcome.profile,
        warnings: [],
        redacted: true,
        verdict_kind: 'UnknownDevice',
        verdict_reason: 'Device registry signature is unverified; failing closed.',
        evidence: [],
      },
      json_export: '{}\n',
      markdown_export: '# Report\n',
    };

    const rejectedDto: OracleEvaluationDto = {
      assessment: {
        verdict_kind: 'UnknownDevice',
        headline: 'Refused (Unknown / Unverified): RomPilot Sim Phone (sim-device)',
        why_summary: 'Device registry signature is unverified; failing closed.',
        prerequisites: [],
        next_steps: ['Load a valid signed registry bundle.'],
        safety_notes: ['Invariants S1/S2 enforced.'],
        registry_verified: false,
        registry_key_id: null,
        matched_recipe: null,
        verdict: { UnknownDevice: { evidence: [] } },
      },
      signature_error: 'registry signature is unverified',
      loaded_recipes_count: 0,
    };

    mockInvoke
      .mockResolvedValueOnce(tauriOutcome)
      .mockResolvedValueOnce(scanDto)
      .mockResolvedValueOnce(rejectedDto);

    fireEvent.change(screen.getByLabelText('Scenario Fixture'), {
      target: { value: 'supported' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Run Oracle Scenario' }));
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith('run_sim_oracle_scenario', {
        scenario: 'supported',
      });
    });
    expect(await screen.findByText('Verdict: Supported')).toBeInTheDocument();
    expect(screen.getByText('Trust Tier: Custom Key (Unpinned)')).toBeInTheDocument();
    expect(screen.getByText('Matched Verified Recipe')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Run Simulator Scout Scan' }));
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith('run_scout_scan', {
        target: null,
        pairingMethod: null,
        useSimulator: true,
      });
    });

    fireEvent.click(screen.getByRole('button', { name: 'Evaluate Scanned Device' }));
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith(
        'evaluate_oracle_verdict',
        expect.objectContaining({
          profile: tauriOutcome.profile,
        }),
      );
    });
    expect(await screen.findByRole('alert')).toHaveTextContent(
      'Signature check failed closed (no downgrade to unsigned): registry signature is unverified',
    );
    expect(screen.queryByText(/Trust Tier:/i)).not.toBeInTheDocument();
  });

  it('runs v0.3 Vault checks and fail-closed SHA-256 verification while stating app data is not backed up', async () => {
    render(<App />);

    fireEvent.change(screen.getByLabelText('Vault Check Scenario'), {
      target: { value: 'backup_and_restore_verified' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Run Vault Check' }));
    expect(await screen.findByText('Vault Scenario: backup_and_restore_verified')).toBeInTheDocument();
    expect(screen.getByText('App Data Backed Up: No (Media Only)')).toBeInTheDocument();

    Object.defineProperty(window, '__TAURI_INTERNALS__', {
      value: {},
      configurable: true,
    });

    const tauriVaultOutcome: SimVaultOutcome = {
      scenario: 'corrupted_file_rejected',
      passed: true,
      summary: 'Corrupted artifact rejected by SHA-256 check before promotion.',
      detail: 'Err(HashMismatch)',
      limitation_notice:
        'Media and shared files only. Android app data is NOT backed up.',
      backup_files_count: 0,
      includes_app_data: false,
    };
    const rejectedArtifact: ArtifactVerifyDto = {
      verified: false,
      actual_sha256: null,
      bytes: null,
      message: 'Artifact rejected (fail-closed): SHA-256 mismatch',
      backup_limitation_notice:
        'Media and shared files only. Android app data is NOT backed up.',
    };

    mockInvoke
      .mockResolvedValueOnce(tauriVaultOutcome)
      .mockResolvedValueOnce(rejectedArtifact);

    fireEvent.change(screen.getByLabelText('Vault Check Scenario'), {
      target: { value: 'corrupted_file_rejected' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Run Vault Check' }));
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith('run_sim_vault_check', {
        scenario: 'corrupted_file_rejected',
      });
    });
    expect(
      await screen.findByText('Corrupted artifact rejected by SHA-256 check before promotion.'),
    ).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText('Local Artifact Path'), {
      target: { value: '/tmp/bad.zip' },
    });
    fireEvent.change(screen.getByLabelText('Expected Signed SHA-256 (64-char hex)'), {
      target: { value: '0'.repeat(64) },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Verify Artifact SHA-256' }));
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith('verify_local_artifact_sha256', {
        filePath: '/tmp/bad.zip',
        expectedSha256: '0'.repeat(64),
      });
    });
    expect(await screen.findByRole('alert')).toHaveTextContent(
      'Artifact rejected (fail-closed): SHA-256 mismatch',
    );
  });

  it('runs v0.4 Rehearsal S12 consent gate, step fault injection, and full 20-case matrix', async () => {
    render(<App />);

    // Without S12 consent checked, Run Rehearsal stops at ConsentRequired.
    fireEvent.click(screen.getByRole('button', { name: 'Run Rehearsal' }));
    expect(await screen.findByText('Final Outcome: ConsentRequired')).toBeInTheDocument();

    // Grant S12 consent and run full browser preview matrix.
    fireEvent.click(
      screen.getByLabelText(/I understand that unlocking the bootloader and flashing a custom ROM/i),
    );
    fireEvent.click(screen.getByRole('button', { name: 'Run Full Fault Matrix' }));
    expect(await screen.findByText('Matrix Passed: 20/20')).toBeInTheDocument();
    expect(screen.getByText('S12 Consent Gate: Verified')).toBeInTheDocument();

    // Tauri IPC verification
    Object.defineProperty(window, '__TAURI_INTERNALS__', {
      value: {},
      configurable: true,
    });

    const tauriSingle: RehearsalFaultCaseResult = {
      step_id: 'flash-verified-rom',
      point: 'apply_fails',
      initial_status: 'RecoveredToStock',
      final_status: 'RecoveredToStock',
      recovered_to_stock: true,
      passed: true,
      summary: "Recovered to verified stock image at 'flash-verified-rom'.",
      journal: {
        entries: [
          { step_id: 'flash-verified-rom', phase: 'Failed', detail: 'Simulated fault' },
          { step_id: 'flash-verified-rom', phase: 'Recovered', detail: 'Stock restored' },
        ],
      },
    };
    const tauriMatrix: SimRehearsalMatrixReport = {
      total_cases: 20,
      passed_cases: 20,
      all_passed: true,
      consent_gate_verified: true,
      cases: [tauriSingle],
    };

    mockInvoke
      .mockResolvedValueOnce(tauriSingle)
      .mockResolvedValueOnce(tauriMatrix);

    fireEvent.click(screen.getByRole('button', { name: 'Run Rehearsal' }));
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith('run_sim_rehearsal_single', {
        alreadyUnlocked: false,
        injectStepId: 'flash-verified-rom',
        injectPoint: 'before_apply',
        erasureConsentGranted: true,
      });
    });
    expect(await screen.findByText('Final Outcome: RecoveredToStock')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Run Full Fault Matrix' }));
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith('run_sim_rehearsal_matrix');
    });
    expect(await screen.findByText('Matrix Passed: 20/20')).toBeInTheDocument();
  });

  it('probes USB bootloader read-only and verifies v0.5 Lifeline S12 consent & 5-run suite', async () => {
    render(<App />);

    // Read-only USB bootloader probe in offline preview
    fireEvent.click(screen.getByRole('button', { name: 'Inspect USB Bootloader (Read-Only)' }));
    expect(
      await screen.findByText(/Offline Simulator Preview: simulated Pixel 6a \(bluejay\)/i),
    ).toBeInTheDocument();

    // Without Lifeline S12 consent checked, Run Simulated Restore stops at ConsentRequired.
    fireEvent.click(screen.getByRole('button', { name: 'Run Simulated Restore' }));
    expect(await screen.findByText('Lifeline Outcome: ConsentRequired')).toBeInTheDocument();

    // Tauri IPC verification
    Object.defineProperty(window, '__TAURI_INTERNALS__', {
      value: {},
      configurable: true,
    });

    const tauriUsb: SimUsbFastbootSnapshot = {
      devices: [{ target: 'SIMBLUEJAYUSB01', display_target: '[REDACTED]', mode: 'Bootloader' }],
      probe: {
        codename: 'bluejay',
        unlocked: true,
        current_slot: 'a',
        anti_rollback_index: 2,
        is_userspace: false,
        max_download_size: '0x10000000',
        sku: 'GX7AS',
        vars: { product: 'bluejay', serialno: '[REDACTED]' },
        redacted: true,
      },
      note: 'Simulated Pixel 6a (bluejay) USB bootloader attached.',
    };
    const tauriSingle: SimLifelineRunResult = {
      run_index: 1,
      outcome_status: 'ResumedAndRestored',
      codename: 'bluejay',
      redacted_target: '[REDACTED]',
      partitions_written: ['boot', 'init_boot', 'vendor_boot'],
      active_slot: 'a',
      passed: true,
      summary: 'USB dropped mid-restore; resumed cleanly across 3 partitions.',
      journal: { entries: [] },
    };
    const tauriSuite: SimLifelineSuiteReport = {
      runs_requested: 5,
      consecutive_passed: 5,
      dry_run_verified: true,
      consent_gate_verified: true,
      disconnect_resume_verified: true,
      all_passed: true,
      runs: [tauriSingle],
    };

    mockInvoke
      .mockResolvedValueOnce(tauriUsb)
      .mockResolvedValueOnce(tauriSingle)
      .mockResolvedValueOnce(tauriSuite);

    fireEvent.click(screen.getByRole('button', { name: 'Inspect USB Bootloader (Read-Only)' }));
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith('inspect_usb_fastboot_devices', {
        useSimulator: true,
      });
    });

    fireEvent.click(
      screen.getByLabelText(/I understand that restoring factory stock images over USB/i),
    );
    fireEvent.click(
      screen.getByLabelText(/Inject USB cable drop mid-flash/i),
    );
    fireEvent.click(screen.getByRole('button', { name: 'Run Simulated Restore' }));
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith('run_sim_lifeline_single', {
        dryRun: false,
        injectUsbDrop: true,
        erasureConsentGranted: true,
      });
    });
    expect(await screen.findByText('Lifeline Outcome: ResumedAndRestored')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Run 5 Consecutive Restores' }));
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith('run_sim_lifeline_suite', { runs: 5 });
    });
    expect(await screen.findByText('Consecutive Restores: 5/5')).toBeInTheDocument();
  });

  it('verifies v0.6 First Flight S12 consent, rollback fault mode, and 20-install simulator suite', async () => {
    render(<App />);

    // Without S12 consent checked, Run First Flight stops at ConsentRequired.
    fireEvent.click(screen.getByRole('button', { name: 'Run First Flight' }));
    expect(await screen.findByText('First Flight Outcome: ConsentRequired')).toBeInTheDocument();

    // Tauri IPC verification
    Object.defineProperty(window, '__TAURI_INTERNALS__', {
      value: {},
      configurable: true,
    });

    const tauriRollback: SimFirstFlightRunResult = {
      run_index: 1,
      outcome_status: 'RecoveredToStock',
      codename: 'bluejay',
      rom_project: 'LineageOS',
      rom_version: '24.0',
      redacted_target: '[REDACTED]',
      unlocked_during_run: true,
      recovered_to_stock: true,
      passed: true,
      summary: 'Boot check failed; Lifeline restored stock (0 unrecovered failures).',
      journal: { entries: [] },
    };
    const tauriSuite: SimFirstFlightSuiteReport = {
      installs_requested: 20,
      consecutive_passed: 20,
      unrecovered_failures: 0,
      dry_run_verified: true,
      consent_gate_verified: true,
      oem_guidance_verified: true,
      disconnect_resume_verified: true,
      boot_failure_rollback_verified: true,
      all_passed: true,
      runs: [tauriRollback],
    };

    mockInvoke
      .mockResolvedValueOnce(tauriRollback)
      .mockResolvedValueOnce(tauriSuite);

    fireEvent.click(
      screen.getByLabelText(/I understand that unlocking the bootloader and installing LineageOS/i),
    );
    fireEvent.change(screen.getByLabelText('Simulated Scenario / Fault Mode'), {
      target: { value: 'boot_verify_fails_recover_to_stock' },
    });
    const unlockCheckbox = screen.getByLabelText(
      /On-device bootloader unlock confirmed \(Volume \+ Power keys\)/i,
    ) as HTMLInputElement;
    expect(unlockCheckbox.checked).toBe(false);
    fireEvent.click(unlockCheckbox);
    expect(unlockCheckbox.checked).toBe(true);
    fireEvent.click(screen.getByRole('button', { name: 'Run First Flight' }));
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith('run_sim_first_flight_single', {
        dryRun: false,
        startLocked: true,
        injectFault: 'boot_verify_fails_recover_to_stock',
        erasureConsentGranted: true,
        unlockConfirmedOnDevice: true,
      });
    });
    expect(await screen.findByText('First Flight Outcome: RecoveredToStock')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Run 20 Consecutive Installs' }));
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith('run_sim_first_flight_suite', { installs: 20 });
    });
    expect(await screen.findByText('Consecutive Clean Installs: 20/20')).toBeInTheDocument();
    expect(screen.getByText('Unrecovered Failures: 0')).toBeInTheDocument();
  });

  it('verifies v0.7 Fleet multi-family gates, honest 0-unit attestation notice, offline preview, and Tauri IPC', async () => {
    render(<App />);

    expect(
      screen.getByText(/Physical hardware attestation: 0 units tested per family \(Pixel, Motorola, OnePlus Global\)/i),
    ).toBeInTheDocument();

    // Browser preview: Motorola dry-run and full 3-family suite
    fireEvent.change(screen.getByLabelText('Device Family'), {
      target: { value: 'motorola' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Run Fleet Family Dry-Run' }));
    expect(mockInvoke).not.toHaveBeenCalled();
    expect(await screen.findByText('sim-moto-fleet')).toBeInTheDocument();
    expect(screen.getByText('motorola_oem_unlock_key')).toBeInTheDocument();
    expect(screen.getByText('hardware_attested: No (0 units)')).toBeInTheDocument();
    expect(screen.getByText('experimental: Yes')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Run Full 3-Family Fleet Suite' }));
    expect(await screen.findByText('Fleet Suite Passed: 3/3')).toBeInTheDocument();
    expect(screen.getByText('Physical Attestation: Incomplete (0 units)')).toBeInTheDocument();

    // Tauri IPC verification
    Object.defineProperty(window, '__TAURI_INTERNALS__', {
      value: {},
      configurable: true,
    });

    const motoCarrierResult: SimFleetFamilyGateResult = {
      family: 'motorola',
      codename: 'sim-moto-fleet',
      model: 'RomPilot Sim Moto',
      unlock_method: 'motorola_oem_unlock_key',
      experimental: true,
      hardware_attested: false,
      tested_units: 0,
      oracle_supported_verified: true,
      carrier_refusal_verified: true,
      anti_rollback_refusal_verified: true,
      unlock_guidance_verified: false,
      lifeline_dry_run_verified: false,
      lifeline_consent_verified: false,
      lifeline_resume_verified: false,
      lifeline_consecutive_restores: 0,
      first_flight_dry_run_verified: false,
      first_flight_consent_verified: false,
      first_flight_clean_install_verified: false,
      first_flight_resume_verified: false,
      first_flight_rollback_verified: false,
      unrecovered_failures: 0,
      all_gates_passed: true,
      summary: 'sim-moto-fleet carrier/region/ARB refusal gate passed (zero write commands).',
    };

    const fullSuite: SimFleetSuiteReport = {
      families: [
        {
          ...motoCarrierResult,
          family: 'pixel',
          codename: 'sim-pixel-fleet',
          model: 'RomPilot Sim Pixel',
          unlock_method: 'fastboot_flashing_unlock',
          unlock_guidance_verified: true,
          lifeline_dry_run_verified: true,
          lifeline_consent_verified: true,
          lifeline_resume_verified: true,
          lifeline_consecutive_restores: 5,
          first_flight_dry_run_verified: true,
          first_flight_consent_verified: true,
          first_flight_clean_install_verified: true,
          first_flight_resume_verified: true,
          first_flight_rollback_verified: true,
          summary: 'sim-pixel-fleet (FastbootFlashingUnlock): Lifeline 5/5 passed.',
        },
        {
          ...motoCarrierResult,
          unlock_guidance_verified: true,
          lifeline_dry_run_verified: true,
          lifeline_consent_verified: true,
          lifeline_resume_verified: true,
          lifeline_consecutive_restores: 5,
          first_flight_dry_run_verified: true,
          first_flight_consent_verified: true,
          first_flight_clean_install_verified: true,
          first_flight_resume_verified: true,
          first_flight_rollback_verified: true,
          summary: 'sim-moto-fleet (MotorolaOemUnlockKey): Lifeline 5/5 passed.',
        },
        {
          ...motoCarrierResult,
          family: 'one_plus_global',
          codename: 'sim-op-global',
          model: 'RomPilot Sim OnePlus Global',
          unlock_method: 'fastboot_flashing_unlock',
          unlock_guidance_verified: true,
          lifeline_dry_run_verified: true,
          lifeline_consent_verified: true,
          lifeline_resume_verified: true,
          lifeline_consecutive_restores: 5,
          first_flight_dry_run_verified: true,
          first_flight_consent_verified: true,
          first_flight_clean_install_verified: true,
          first_flight_resume_verified: true,
          first_flight_rollback_verified: true,
          summary: 'sim-op-global (FastbootFlashingUnlock): Lifeline 5/5 passed.',
        },
      ],
      all_families_passed: true,
      physical_attestation_complete: false,
      attestation_note:
        'Simulator gates passed across Pixel, Motorola, and OnePlus Global (0 physical units attested per family).',
    };

    mockInvoke
      .mockResolvedValueOnce(motoCarrierResult)
      .mockResolvedValueOnce(fullSuite);

    fireEvent.click(screen.getByLabelText(/Simulate carrier\/region exclusion refusal \(S10\)/i));
    fireEvent.click(screen.getByRole('button', { name: 'Run Family Gate' }));
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith('run_sim_fleet_family', {
        family: 'motorola',
        dryRun: false,
        testCarrierBlock: true,
        injectFault: 'none',
      });
    });
    expect(
      await screen.findByText(/sim-moto-fleet carrier\/region\/ARB refusal gate passed/i),
    ).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Run Full 3-Family Fleet Suite' }));
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith('run_sim_fleet_suite');
    });
    expect(
      await screen.findByText(/Simulator gates passed across Pixel, Motorola, and OnePlus Global/i),
    ).toBeInTheDocument();
    expect(screen.getByText(/Google Pixel \(sim-pixel-fleet\)/i)).toBeInTheDocument();
    expect(screen.getByText(/Motorola \(sim-moto-fleet\)/i)).toBeInTheDocument();
    expect(screen.getByText(/OnePlus Global \(sim-op-global\)/i)).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Live Wireless ADB (Real Hardware)' }));
    expect(
      screen.getByText(/Live Fleet execution is disabled until physical hardware attestation/i),
    ).toBeInTheDocument();
  });

  it('verifies v0.8 Armor security suite, opt-in OFF-by-default diagnostics gate, and Tauri IPC', async () => {
    render(<App />);

    expect(screen.getByText('Internal Open P0/P1: 0')).toBeInTheDocument();
    expect(screen.getByText('External Audit: Pending')).toBeInTheDocument();
    expect(screen.getByText('Hardware Tested Units: 0')).toBeInTheDocument();

    const optInCheckbox = screen.getByLabelText(
      /I opt in to generate an offline redacted diagnostics bundle/i,
    ) as HTMLInputElement;
    expect(optInCheckbox.checked).toBe(false);

    // Fail-closed when consent is OFF by default.
    fireEvent.click(screen.getByRole('button', { name: 'Preview Opt-In Diagnostics Bundle' }));
    expect(mockInvoke).not.toHaveBeenCalled();
    expect(await screen.findByText(/Opt-in consent is OFF by default/i)).toBeInTheDocument();

    // Browser preview Armor suite.
    fireEvent.click(screen.getByRole('button', { name: 'Run v0.8 Armor Security Suite' }));
    expect(await screen.findByText('registry_trust_and_curve_armor')).toBeInTheDocument();
    expect(screen.getByText('vault_toctou_private_staging')).toBeInTheDocument();
    expect(screen.getByText('executor_journal_replay_and_context_guard')).toBeInTheDocument();
    expect(screen.getByText('fail_closed_absent_region_and_arb')).toBeInTheDocument();
    expect(screen.getByText('opt_in_diagnostics_consent_and_scrub')).toBeInTheDocument();

    // Consented browser preview diagnostics bundle.
    fireEvent.click(optInCheckbox);
    expect(optInCheckbox.checked).toBe(true);
    fireEvent.click(screen.getByRole('button', { name: 'Preview Opt-In Diagnostics Bundle' }));
    expect(await screen.findByText('offline_only: Yes')).toBeInTheDocument();
    expect(screen.getByText('auto_upload: No')).toBeInTheDocument();
    expect(screen.getByText('external_audit_completed: No')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('tab', { name: 'Diagnostics Markdown' }));
    expect(
      await screen.findByText(/RomPilot Opt-In Offline Diagnostics/i),
    ).toBeInTheDocument();

    // Tauri IPC verification
    Object.defineProperty(window, '__TAURI_INTERNALS__', {
      value: {},
      configurable: true,
    });

    const tauriArmor: SimArmorSuiteReport = {
      checks: [
        {
          check_id: 'registry_trust_and_curve_armor',
          passed: true,
          summary: 'Pinned key & small-order curve check passed.',
        },
      ],
      all_passed: true,
      internal_open_p0_p1_count: 0,
      external_audit_completed: false,
      hardware_tested_units: 0,
      summary: 'v0.8 Armor security gates passed (Tauri IPC).',
    };

    const tauriDiag: OptInDiagnosticsDto = {
      bundle: {
        schema_version: 'rompilot.diagnostics.v1',
        app_version: '0.0.1',
        opt_in_consented: true,
        offline_only: true,
        auto_upload: false,
        privacy_notice: 'Offline redacted bundle only.',
        platform_label: 'linux',
        device_family: 'unselected',
        codename: 'none',
        verdict_kind: 'UnknownDevice',
        posture: {
          registry_trust_anchored: true,
          toctou_staging_enforced: true,
          dry_run_replay_blocked: true,
          external_audit_completed: false,
          internal_open_p0_p1_count: 0,
          hardware_tested_units: 0,
        },
        journal_entries: [],
        warnings: [],
        scrubbed: false,
      },
      json: '{"schema_version":"rompilot.diagnostics.v1","offline_only":true,"auto_upload":false}',
      markdown: '# Tauri Diagnostics Export',
    };

    mockInvoke
      .mockResolvedValueOnce(tauriArmor)
      .mockResolvedValueOnce(tauriDiag);

    fireEvent.click(screen.getByRole('button', { name: 'Run v0.8 Armor Security Suite' }));
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith('run_sim_armor_suite');
    });
    expect(
      await screen.findByText('v0.8 Armor security gates passed (Tauri IPC).'),
    ).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Preview Opt-In Diagnostics Bundle' }));
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith(
        'export_opt_in_diagnostics',
        expect.objectContaining({
          request: expect.objectContaining({
            consent: { opt_in_consented: true },
          }),
        }),
      );
    });
    expect(await screen.findByText('# Tauri Diagnostics Export')).toBeInTheDocument();
  });

  it('verifies v0.9 Public Beta Hindi/English toggle, 100-install simulator ledger, OFF-by-default Incident Playbook, and Tauri IPC', async () => {
    render(<App />);

    expect(document.documentElement.lang).toBe('en');
    expect(
      screen.getByText('v0.9 Public Beta — Bilingual UI (EN/हिन्दी), Success Rate & Incident Playbook'),
    ).toBeInTheDocument();

    // Switch UI cleanly to Devanagari Hindi and verify critical S12/P0 rules translate.
    fireEvent.click(screen.getByRole('button', { name: 'हिन्दी' }));
    expect(document.documentElement.lang).toBe('hi');
    expect(
      screen.getByText('v0.9 पब्लिक बीटा — द्विभाषी UI (EN/हिन्दी), सफलता दर और इन्सिडेंट प्लेबुक'),
    ).toBeInTheDocument();
    expect(screen.getByText(/P0 आपातकालीन नियम:/i)).toBeInTheDocument();
    expect(
      screen.getByText(/LineageOS इंस्टॉल करने से इस संदर्भ फ़ोन के सभी ऐप/i),
    ).toBeInTheDocument();

    // Switch back cleanly to English.
    fireEvent.click(screen.getByRole('button', { name: 'English' }));
    expect(document.documentElement.lang).toBe('en');

    // Run 100-install browser-preview simulation.
    fireEvent.click(
      screen.getByRole('button', { name: 'Run 100-Install Beta Success-Rate Simulation' }),
    );
    expect(mockInvoke).not.toHaveBeenCalled();
    expect(await screen.findByText('Opt-In Sim Records: 100')).toBeInTheDocument();
    expect(screen.getByText('Clean Success Rate: 97.00%')).toBeInTheDocument();
    expect(screen.getByText('Recovered to Stock: 3')).toBeInTheDocument();
    expect(screen.getByText('Unrecovered Failures: 0')).toBeInTheDocument();
    expect(screen.getByText('Real Hardware Beta Units: 0')).toBeInTheDocument();

    // Incident Playbook opt-in consent starts OFF by default.
    const triageConsent = screen.getByLabelText(
      /I opt in to build an offline, privacy-scrubbed incident triage report/i,
    ) as HTMLInputElement;
    expect(triageConsent.checked).toBe(false);
    fireEvent.click(screen.getByRole('button', { name: 'Build Scrubbed Incident Report' }));
    expect(mockInvoke).not.toHaveBeenCalled();
    expect(await screen.findByText(/Incident report opt-in is OFF by default/i)).toBeInTheDocument();

    // Consented P0 incident triage scrubs host paths & IPs and recommends recipe freeze.
    fireEvent.change(
      screen.getByLabelText(/Observed Symptom/i),
      { target: { value: 'Boot failed loading /home/secretuser/rom.img via 192.168.9.9:5555' } },
    );
    fireEvent.click(triageConsent);
    fireEvent.click(screen.getByRole('button', { name: 'Build Scrubbed Incident Report' }));
    expect(await screen.findByText('Freeze Recipe Recommended: Yes (P0)')).toBeInTheDocument();
    expect(screen.queryByText(/secretuser/i)).not.toBeInTheDocument();
    expect(screen.queryByText(/192\.168\.9\.9/)).not.toBeInTheDocument();

    // Tauri IPC verification
    Object.defineProperty(window, '__TAURI_INTERNALS__', {
      value: {},
      configurable: true,
    });

    const tauriBeta: SimPublicBetaSuiteReport = {
      opt_in_requested: 100,
      ledger_report: {
        schema_version: 'rompilot.beta_ledger.v1',
        privacy_notice: 'Offline redacted beta ledger.',
        opt_in_records: 100,
        clean_successes: 97,
        recovered_to_stock: 3,
        blocked_by_precondition: 0,
        unrecovered_failures: 0,
        interrupted_resumes: 5,
        success_rate_bps: 9700,
        success_rate_display: '97.00%',
        hardware_tested_units: 0,
        simulator_only_records: 100,
        p0_incident_triggered: false,
        per_family: {
          pixel: {
            opt_in_attempts: 34,
            clean_successes: 33,
            recovered_to_stock: 1,
            blocked_by_precondition: 0,
            unrecovered_failures: 0,
            interrupted_resumes: 2,
            hardware_attested_count: 0,
          },
        },
        summary: 'Tauri beta 100/100 simulator runs passed.',
      },
      unconsented_refusal_verified: true,
      incident_playbook_verified: true,
      p0_freeze_verified: true,
      all_passed: true,
      published_real_beta_count: 0,
      hardware_tested_units: 0,
      external_audit_completed: false,
      summary: 'v0.9 Public Beta Tauri IPC passed 100/100.',
    };

    const tauriTriage: IncidentTriageReport = {
      schema_version: 'rompilot.incident_report.v1',
      opt_in_consented: true,
      offline_only: true,
      severity: 'P0',
      freeze_recipe_recommended: true,
      never_relock_bootloader_rule: 'NEVER relock the bootloader (S7).',
      safe_recovery_steps: ['FREEZE RECOMMENDED (P0)', 'NEVER relock the bootloader (S7).'],
      app_version: '0.0.1',
      host_os: 'linux',
      device_family: 'pixel',
      codename: 'sim-pixel-fleet',
      bootloader_unlocked: null,
      failing_step: 'verify_boot',
      symptom: 'Boot failed loading [REDACTED_PATH]/rom.img via [REDACTED_IP]',
      scrubbed: true,
      summary: 'Tauri P0 triage generated cleanly.',
      markdown: '# Tauri P0 Incident Draft',
      json: '{"severity":"P0","freeze_recipe_recommended":true}',
    };

    mockInvoke
      .mockResolvedValueOnce(tauriBeta)
      .mockResolvedValueOnce(tauriTriage);

    fireEvent.click(
      screen.getByRole('button', { name: 'Run 100-Install Beta Success-Rate Simulation' }),
    );
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith('run_sim_public_beta_suite', {
        optInInstalls: 100,
      });
    });
    expect(await screen.findByText('v0.9 Public Beta Tauri IPC passed 100/100.')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Build Scrubbed Incident Report' }));
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith(
        'generate_incident_triage_report',
        expect.objectContaining({
          request: expect.objectContaining({
            opt_in_consented: true,
            severity: 'P0',
          }),
        }),
      );
    });
    expect(await screen.findByText('# Tauri P0 Incident Draft')).toBeInTheDocument();
  });

  it('verifies v1.0 GA stable registry 1.0.0, signed auto-update verifier, EN/HI labels, honest blockers, and Tauri IPC', async () => {
    render(<App />);

    expect(
      screen.getByText(
        'v1.0 General Availability (GA) — Stable Registry 1.0.0, Signed Updater & Exit Gate',
      ),
    ).toBeInTheDocument();

    // Hindi translation covers v1.0 GA section cleanly.
    fireEvent.click(screen.getByRole('button', { name: 'हिन्दी' }));
    expect(
      screen.getByText(
        'v1.0 सामान्य उपलब्धता (GA) — स्थिर रजिस्ट्री 1.0.0, हस्ताक्षरित अपडेटर व निकास द्वार',
      ),
    ).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'English' }));

    // Browser preview GA suite reports software gates passed while keeping production GA blocked honestly.
    fireEvent.click(screen.getByRole('button', { name: 'Run v1.0 GA Readiness Simulation' }));
    expect(mockInvoke).not.toHaveBeenCalled();
    expect(await screen.findByText('Simulator GA Suite: Passed')).toBeInTheDocument();
    expect(screen.getByText('Registry Stable: 1.0.0')).toBeInTheDocument();
    expect(screen.getByText('Beta Unrecovered Bricks: 0')).toBeInTheDocument();
    expect(
      screen.getByText('Production GA Ready: No (Hardware/Audit/Secrets Pending)'),
    ).toBeInTheDocument();

    // Browser preview refuses offline Ed25519 signature verification cleanly without Tauri IPC.
    fireEvent.change(
      screen.getByLabelText(/Signed Update Manifest JSON/i),
      { target: { value: '{"schema_version":"rompilot.update.v1"}' } },
    );
    fireEvent.change(screen.getByLabelText(/Ed25519 Verifying Public Key/i), {
      target: { value: 'a'.repeat(64) },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Verify Signed Update Manifest' }));
    expect(
      await screen.findByText(/requires the Tauri desktop runtime/i),
    ).toBeInTheDocument();

    // Tauri IPC verification for GA suite, signed updater, and registry 1.0.0 compat.
    Object.defineProperty(window, '__TAURI_INTERNALS__', {
      value: {},
      configurable: true,
    });

    const tauriGa: SimGaReadinessReport = {
      registry_report: {
        bundle_schema_version: 'rompilot.registry.v1',
        bundle_version: 10,
        key_id: 'tauri-ga-reg',
        trust_tier: 'pinned_production_key',
        supported_format_major: 1,
        stable_format_version: '1.0.0',
        recipes_count: 2,
        versioned_recipes_count: 1,
        legacy_unversioned_recipes_count: 1,
        experimental_recipes_count: 2,
        attested_recipes_count: 0,
        backwards_compatible: true,
        summary: 'Verified rompilot.registry.v1 via Tauri IPC.',
      },
      verified_update_plan: {
        schema_version: 'rompilot.update.v1',
        key_id: 'tauri-ga-upd',
        trust_tier: 'pinned_production_key',
        channel: 'stable',
        app_version: '1.0.0',
        manifest_version: 5,
        issued_at: '2026-12-15T00:00:00Z',
        expires_at: null,
        release_notes_url: 'https://github.com/virtual-atharvv/RomPilot/releases/tag/v1.0.0',
        summary: 'GA v1.0.0 signed package',
        artifact: {
          platform: 'linux',
          filename: 'RomPilot_1.0.0_amd64.AppImage',
          url: 'https://github.com/virtual-atharvv/RomPilot/releases/download/v1.0.0/RomPilot_1.0.0_amd64.AppImage',
          sha256: 'e'.repeat(64),
          bytes: 1234,
        },
        needs_user_confirmation: true,
      },
      ga_report: {
        schema_version: 'rompilot.ga_readiness.v1',
        registry_format_version: '1.0.0',
        registry_format_stable: true,
        auto_update_signature_verified: true,
        beta_window_opt_in_runs: 100,
        beta_window_unrecovered_bricks: 0,
        zero_unrecovered_bricks: true,
        software_gates_passed: true,
        hardware_tested_units: 0,
        hardware_beta_window_satisfied: false,
        external_audit_completed: false,
        signing_secrets_configured: false,
        production_ga_ready: false,
        blocking_reasons: ['Physical hardware beta gate incomplete: 0/100 real opt-in units tested.'],
        summary: 'Tauri GA simulator checks passed cleanly.',
      },
      checks: [
        {
          id: 'registry-v1-compat',
          passed: true,
          detail: 'Tauri checked 1.0.0 compat',
        },
      ],
      registry_v1_compat_verified: true,
      signed_updater_verified: true,
      updater_adversarial_gates_verified: true,
      beta_zero_brick_gate_enforced: true,
      staged_update_verified: true,
      simulator_ga_passed: true,
      hardware_tested_units: 0,
      external_audit_completed: false,
      production_ga_ready: false,
      summary: 'v1.0 GA Tauri IPC checks passed (0 real hardware units).',
    };

    const tauriPlan: VerifiedUpdatePlan = {
      ...tauriGa.verified_update_plan,
      app_version: '1.0.1',
      trust_tier: 'custom_key_unpinned',
    };

    const tauriCompat: RegistryCompatibilityReport = {
      ...tauriGa.registry_report,
      summary: 'Tauri validated rompilot.registry.v1 bundle v10 cleanly.',
    };

    mockInvoke
      .mockResolvedValueOnce(tauriGa)
      .mockResolvedValueOnce(tauriPlan)
      .mockResolvedValueOnce(tauriCompat);

    fireEvent.click(screen.getByRole('button', { name: 'Run v1.0 GA Readiness Simulation' }));
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith('run_sim_ga_readiness_suite');
    });
    expect(
      await screen.findByText('v1.0 GA Tauri IPC checks passed (0 real hardware units).'),
    ).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Verify Signed Update Manifest' }));
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith('verify_signed_update_manifest', {
        manifestJson: '{"schema_version":"rompilot.update.v1"}',
        verifyingKeyHex: 'a'.repeat(64),
      });
    });
    expect(
      await screen.findByText(/Verified Update Plan: v1\.0\.1/i),
    ).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Check Registry 1.0.0 Compatibility' }));
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith(
        'check_registry_format_compatibility',
        expect.objectContaining({
          bundleJson: '{"schema_version":"rompilot.update.v1"}',
          verifyingKeyHex: 'a'.repeat(64),
        }),
      );
    });
    expect(
      await screen.findByText('Tauri validated rompilot.registry.v1 bundle v10 cleanly.'),
    ).toBeInTheDocument();
  });
});
