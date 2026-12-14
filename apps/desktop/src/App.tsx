import { type FormEvent, useState } from 'react';
import { invoke } from '@tauri-apps/api/core';

export interface SimScanResponse {
  codename: string;
  model: string;
  verdict_kind: string;
  verdict_reason: string;
  evidence_count: number;
  redacted: boolean;
  all_commands_read_only: boolean;
  recorded_commands_count: number;
}

export interface PairingQrResponse {
  qr_uri: string;
  qr_svg: string;
  service_name: string;
}

export type DeviceConnectionState =
  | 'Device'
  | 'Offline'
  | 'Unauthorized'
  | 'Recovery'
  | 'Bootloader'
  | { Unknown: string };

export type TransportMode = 'WirelessAdb' | 'UsbAdb' | 'Fastboot' | 'Unknown';

export interface DiscoveredDevice {
  target: string;
  display_target: string;
  state: DeviceConnectionState;
  product: string | null;
  model: string | null;
  device: string | null;
  transport_mode: TransportMode;
  is_wireless: boolean;
}

export type MdnsServiceType =
  | 'TlsPairing'
  | 'TlsConnect'
  | 'Tcp'
  | { Other: string };

export interface MdnsService {
  instance_name: string;
  service_type: MdnsServiceType;
  endpoint: string;
}

export interface ScoutDiscoveryResponse {
  devices: DiscoveredDevice[];
  mdns_services: MdnsService[];
  m_dns_error_or_note: string | null;
}

export interface PairingOutcome {
  method: string;
  paired_endpoint: string;
  connected_endpoint: string | null;
  device_redacted: string;
}

export interface DeviceProfile {
  codename: string;
  model: string;
  sku: string | null;
  android_version: string | null;
  security_patch: string | null;
  bootloader_unlocked: boolean | null;
  battery_percent: number | null;
  ab_slots: boolean | null;
  anti_rollback_index: number | null;
  transport_mode: TransportMode;
  properties: Record<string, string>;
}

export interface ScoutEvidenceItem {
  source: string;
  key: string;
  value: string;
}

export interface ScoutReport {
  schema_version: string;
  generated_by: string;
  hardware_verified: boolean;
  read_only_verified: boolean;
  commands_executed: number;
  pairing_method: string | null;
  target_display: string;
  profile: DeviceProfile;
  warnings: string[];
  redacted: boolean;
  verdict_kind: string;
  verdict_reason: string;
  evidence: ScoutEvidenceItem[];
}

export interface ScoutScanResultDto {
  report: ScoutReport;
  json_export: string;
  markdown_export: string;
}

export type UnlockPolicy =
  | { kind: 'allowed' }
  | { kind: 'requires_vendor_approval'; reason: string }
  | { kind: 'blocked'; reason: string };

export interface RomEntry {
  project: string;
  version: string;
  sha256: string;
  min_anti_rollback: number | null;
}

export interface DeviceRecipe {
  codename: string;
  models: string[];
  skus: string[];
  roms: RomEntry[];
  actions: string[];
  unlock_policy: UnlockPolicy;
}

export interface OracleAssessment {
  verdict_kind: string;
  headline: string;
  why_summary: string;
  prerequisites: string[];
  next_steps: string[];
  safety_notes: string[];
  registry_verified: boolean;
  registry_key_id: string | null;
  matched_recipe: DeviceRecipe | null;
  verdict: Record<string, unknown>;
}

export interface OracleEvaluationDto {
  assessment: OracleAssessment;
  signature_error: string | null;
  loaded_recipes_count: number;
}

export type SimOracleScenario =
  | 'supported'
  | 'needs_prerequisite'
  | 'unlock_blocked'
  | 'no_verified_rom'
  | 'wrong_sku'
  | 'wrong_codename'
  | 'unverified_registry';

export interface SimOracleOutcome {
  scenario: SimOracleScenario;
  profile: DeviceProfile;
  bundle_json: string;
  verifying_key_hex: string;
  assessment: OracleAssessment;
}

export type SimVaultScenario =
  | 'resumable_download'
  | 'corrupted_file_rejected'
  | 'truncated_file_rejected'
  | 'unsafe_archive_rejected'
  | 'backup_and_restore_verified'
  | 'stock_restore_gate';

export interface SimVaultOutcome {
  scenario: SimVaultScenario;
  passed: boolean;
  summary: string;
  detail: string;
  limitation_notice: string;
  backup_files_count: number;
  includes_app_data: boolean;
}

export interface ArtifactVerifyDto {
  verified: boolean;
  actual_sha256: string | null;
  bytes: number | null;
  message: string;
  backup_limitation_notice: string;
}

type RuntimeMode = 'simulator' | 'live';
type ScanSource = 'tauri-sim' | 'tauri-live' | 'browser-preview';
type ExportTab = 'markdown' | 'json';

interface QrSessionState {
  source: ScanSource;
  service_name: string;
  passcode: string;
  qr_uri: string;
  qr_svg: string;
}

interface DiscoveryViewState {
  source: ScanSource;
  data: ScoutDiscoveryResponse;
}

interface PairingViewState {
  source: ScanSource;
  data: PairingOutcome;
}

interface ScoutScanViewState {
  source: ScanSource;
  data: ScoutScanResultDto;
}

interface OracleViewState {
  source: ScanSource;
  scenarioLabel: string | null;
  dto: OracleEvaluationDto;
}

const SIM_DEFAULT_PAIR_ENDPOINT = '192.168.50.10:37123';
const SIM_DEFAULT_PAIR_CODE = '654321';
const SIM_DEFAULT_CONNECT_ENDPOINT = '192.168.50.10:41234';
const PASSWORD_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';

const PREVIEW_QR_SVG =
  '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 29 29" width="256" height="256" shape-rendering="crispEdges"><rect width="29" height="29" fill="#ffffff"/><path d="M4 4h7v1H4zM18 4h7v1h-7zM4 5h1v5H4zM10 5h1v5h-1zM18 5h1v5h-1zM24 5h1v5h-1zM6 6h3v3H6zM20 6h3v3h-3zM4 10h7v1H4zM18 10h7v1h-7zM13 12h3v3h-3zM4 18h7v1H4zM4 19h1v5H4zM10 19h1v5h-1zM6 20h3v3H6zM15 20h4v4h-4zM4 24h7v1H4z" fill="#000000"/></svg>';

function hasTauriRuntime(): boolean {
  return typeof window !== 'undefined' && '__TAURI_INTERNALS__' in window;
}

function generateCryptoSession(): { serviceName: string; passcode: string } {
  const hexBytes = new Uint8Array(6);
  const passBytes = new Uint8Array(12);
  window.crypto.getRandomValues(hexBytes);
  window.crypto.getRandomValues(passBytes);

  const hex = Array.from(hexBytes, (b) => b.toString(16).padStart(2, '0')).join('');
  const passcode = Array.from(
    passBytes,
    (b) => PASSWORD_ALPHABET[b % PASSWORD_ALPHABET.length],
  ).join('');

  return {
    serviceName: `rompilot-${hex}`,
    passcode,
  };
}

function buildOfflinePreviewScan(
  target: string | null,
  pairingMethod: string | null,
): ScoutScanResultDto {
  const targetDisplay = target ?? '[REDACTED]';
  const report: ScoutReport = {
    schema_version: 'rompilot.scout.v1',
    generated_by: 'RomPilot v0.1 Scout',
    hardware_verified: false,
    read_only_verified: true,
    commands_executed: 0,
    pairing_method: pairingMethod,
    target_display: targetDisplay,
    profile: {
      codename: 'sim-device',
      model: 'RomPilot Sim Phone (Offline Browser Preview)',
      sku: 'SIM-01',
      android_version: '16',
      security_patch: '2026-10-05',
      bootloader_unlocked: false,
      battery_percent: 85,
      ab_slots: true,
      anti_rollback_index: null,
      transport_mode: 'WirelessAdb',
      properties: {
        'ro.product.device': 'sim-device',
        'ro.product.model': 'RomPilot Sim Phone (Offline Browser Preview)',
        'ro.serialno': '[REDACTED]',
      },
    },
    warnings: [
      'Anti-rollback index requires fastboot verification',
      'Offline browser preview: Tauri runtime unavailable; no real phone or Rust transport ran.',
    ],
    redacted: true,
    verdict_kind: 'UnknownDevice',
    verdict_reason: 'Device registry signature is unverified; failing closed.',
    evidence: [
      { source: 'registry', key: 'signature_status', value: 'Unverified' },
      { source: 'probe', key: 'codename', value: 'sim-device' },
      {
        source: 'probe',
        key: 'model',
        value: 'RomPilot Sim Phone (Offline Browser Preview)',
      },
    ],
  };

  const json_export = `${JSON.stringify(report, null, 2)}\n`;
  const markdown_export = [
    '# RomPilot Scout Report',
    '',
    `- **Schema:** \`${report.schema_version}\``,
    `- **Generator:** ${report.generated_by}`,
    `- **Target:** \`${report.target_display}\``,
    `- **Pairing Method:** ${report.pairing_method ?? 'none'}`,
    `- **Hardware Verified:** ${String(report.hardware_verified)}`,
    `- **Read-Only Verified:** ${String(report.read_only_verified)}`,
    `- **Commands Executed:** ${String(report.commands_executed)}`,
    `- **Sensitive Fields Redacted:** ${String(report.redacted)}`,
    '',
    '## Verdict',
    '',
    `- **Kind:** \`${report.verdict_kind}\``,
    `- **Reason:** ${report.verdict_reason}`,
  ].join('\n');

  return { report, json_export, markdown_export };
}

function formatConnectionState(state: DeviceConnectionState): string {
  if (typeof state === 'string') {
    return state.toLowerCase();
  }
  return `unknown (${state.Unknown})`;
}

function formatMdnsType(serviceType: MdnsServiceType): string {
  if (typeof serviceType === 'string') {
    return serviceType;
  }
  return serviceType.Other;
}

const VAULT_BACKUP_LIMITATION_NOTICE =
  'Media and shared files only (/sdcard/DCIM, Pictures, Documents, Download). Android app data, system settings, accounts, and keystore secrets are NOT backed up. Bootloader unlocking erases all data on the phone.';

function buildOfflinePreviewVault(scenario: SimVaultScenario): SimVaultOutcome {
  const summaries: Record<SimVaultScenario, { summary: string; detail: string; count: number }> = {
    resumable_download: {
      summary: 'Resumed interrupted download from 16 bytes and verified SHA-256 (43 bytes).',
      detail: 'Offline Simulator Preview: chunked .part resume + SHA-256 match.',
      count: 0,
    },
    corrupted_file_rejected: {
      summary: 'Corrupted artifact rejected by SHA-256 check before promotion.',
      detail: 'Offline Simulator Preview: corrupted .part discarded.',
      count: 0,
    },
    truncated_file_rejected: {
      summary: 'Truncated artifact (12 vs 43 bytes) rejected cleanly.',
      detail: 'Offline Simulator Preview: length mismatch refused.',
      count: 0,
    },
    unsafe_archive_rejected: {
      summary: "Archive validator rejected '..', absolute paths, and symlinks.",
      detail: 'Blocked ../escape.img, /etc/passwd, and symlink entry.',
      count: 0,
    },
    backup_and_restore_verified: {
      summary: 'Backed up and verified restore of 2 media/shared files (app data NOT included).',
      detail: 'Manifest schema: rompilot.vault.backup.v1 · Redacted labels: media_item_0001, media_item_0002',
      count: 2,
    },
    stock_restore_gate: {
      summary: 'S4 stock restore gate blocks missing image and passes once SHA-256 matches on disk.',
      detail: 'Offline Simulator Preview: stock restore verified.',
      count: 0,
    },
  };
  const info = summaries[scenario];
  return {
    scenario,
    passed: true,
    summary: info.summary,
    detail: info.detail,
    limitation_notice: VAULT_BACKUP_LIMITATION_NOTICE,
    backup_files_count: info.count,
    includes_app_data: false,
  };
}

function buildOfflinePreviewOracle(scenario: SimOracleScenario): SimOracleOutcome {
  const baseProfile: DeviceProfile = {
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
  };
  const simRecipe: DeviceRecipe = {
    codename: 'sim-device',
    models: ['RomPilot Sim Phone'],
    skus: ['SIM-01'],
    roms: [
      {
        project: 'SimOS (Synthetic)',
        version: '24.0-sim',
        sha256: 'a'.repeat(64),
        min_anti_rollback: 1,
      },
    ],
    actions: ['UnlockGuidance', 'FlashPartition', 'VerifyBoot'],
    unlock_policy: { kind: 'allowed' },
  };
  const safety_notes = [
    'Invariants S1/S2: Exact codename, model, and SKU must match a verified recipe in both Android and fastboot.',
    'Invariant S3/S11: Only SHA-256 verified ROMs and typed recipe actions are permitted; no shell commands from registry data.',
    'Invariant S7/S10: RomPilot never automatically relocks bootloaders or bypasses carrier/OEM/FRP locks.',
  ];

  const byScenario: Record<SimOracleScenario, OracleAssessment> = {
    supported: {
      verdict_kind: 'Supported',
      headline: 'Supported: RomPilot Sim Phone (sim-device) is eligible for verified ROM installation',
      why_summary: 'Device matches a verified recipe and satisfies all checked prerequisites.',
      prerequisites: [],
      next_steps: [
        'Choose a signed ROM entry from the verified recipe below.',
        'Future v0.3 Vault / v0.5 Lifeline steps will download and verify a stock restore image before flashing over USB.',
      ],
      safety_notes,
      registry_verified: true,
      registry_key_id: 'sim-preview-key',
      matched_recipe: simRecipe,
      verdict: { Supported: { evidence: [] } },
    },
    needs_prerequisite: {
      verdict_kind: 'NeedsPrerequisite',
      headline: 'Action needed before flashing RomPilot Sim Phone (sim-device)',
      why_summary:
        'Device anti-rollback index (0) is below required (1). Unlock bootloader with user confirmation. Battery at 45%; at least 60% required.',
      prerequisites: [
        'Device anti-rollback index (0) is below required (1).',
        'Unlock bootloader with user confirmation.',
        'Battery at 45%; at least 60% required.',
      ],
      next_steps: ['Resolve each prerequisite listed above, then re-scan the device.'],
      safety_notes,
      registry_verified: true,
      registry_key_id: 'sim-preview-key',
      matched_recipe: simRecipe,
      verdict: { NeedsPrerequisite: { evidence: [] } },
    },
    unlock_blocked: {
      verdict_kind: 'UnlockBlocked',
      headline: 'Bootloader unlock blocked on RomPilot Carrier Locked (sim-blocked)',
      why_summary:
        'Carrier/vendor policy permanently disables bootloader unlocking on SIM-LOCKED.',
      prerequisites: [],
      next_steps: [
        'Stop: RomPilot does not bypass carrier locks, OEM unlock restrictions, or FRP (invariant S10).',
      ],
      safety_notes,
      registry_verified: true,
      registry_key_id: 'sim-preview-key',
      matched_recipe: {
        ...simRecipe,
        codename: 'sim-blocked',
        models: ['RomPilot Carrier Locked'],
        skus: ['SIM-LOCKED'],
        unlock_policy: {
          kind: 'blocked',
          reason: 'Carrier/vendor policy permanently disables bootloader unlocking on SIM-LOCKED.',
        },
      },
      verdict: { UnlockBlocked: { evidence: [] } },
    },
    no_verified_rom: {
      verdict_kind: 'NoVerifiedRom',
      headline: 'No verified ROM build listed for RomPilot NoRom Phone (sim-norom)',
      why_summary: 'Verified recipe for sim-norom contains no verified ROM entries.',
      prerequisites: [],
      next_steps: ['Wait for a signed registry update with a SHA-256 verified build (invariant S3).'],
      safety_notes,
      registry_verified: true,
      registry_key_id: 'sim-preview-key',
      matched_recipe: {
        ...simRecipe,
        codename: 'sim-norom',
        models: ['RomPilot NoRom Phone'],
        skus: ['SIM-NOROM'],
        roms: [],
      },
      verdict: { NoVerifiedRom: { evidence: [] } },
    },
    wrong_sku: {
      verdict_kind: 'UnknownDevice',
      headline: 'Refused (Unknown / Unverified): RomPilot Sim Phone (sim-device)',
      why_summary:
        "Recipe for 'sim-device' exists, but reported SKU 'SIM-CARRIER-WRONG' does not match the verified SKU allowlist; failing closed (S2).",
      prerequisites: [],
      next_steps: [
        'Fail-closed refusal: RomPilot never flashes a device without a signature-verified exact codename, model, and SKU match (invariants S1, S2).',
      ],
      safety_notes,
      registry_verified: true,
      registry_key_id: 'sim-preview-key',
      matched_recipe: null,
      verdict: { UnknownDevice: { evidence: [] } },
    },
    wrong_codename: {
      verdict_kind: 'UnknownDevice',
      headline: 'Refused (Unknown / Unverified): RomPilot Sim Phone (sim-unknown-99)',
      why_summary: 'No verified recipe matches the reported device identity.',
      prerequisites: [],
      next_steps: [
        'Fail-closed refusal: RomPilot never flashes a device without a signature-verified exact codename, model, and SKU match (invariants S1, S2).',
      ],
      safety_notes,
      registry_verified: true,
      registry_key_id: 'sim-preview-key',
      matched_recipe: null,
      verdict: { UnknownDevice: { evidence: [] } },
    },
    unverified_registry: {
      verdict_kind: 'UnknownDevice',
      headline: 'Refused (Unknown / Unverified): RomPilot Sim Phone (sim-device)',
      why_summary: 'Device registry signature is unverified; failing closed.',
      prerequisites: [],
      next_steps: ['Load a valid signed registry bundle or check whether this device variant is supported.'],
      safety_notes,
      registry_verified: false,
      registry_key_id: null,
      matched_recipe: null,
      verdict: { UnknownDevice: { evidence: [] } },
    },
  };

  return {
    scenario,
    profile: baseProfile,
    bundle_json:
      '{"schema_version":"rompilot.registry.v1","note":"Run in Tauri desktop shell for live Ed25519 signature verification."}',
    verifying_key_hex: '',
    assessment: byScenario[scenario],
  };
}

function verdictBannerClass(verdictKind: string): string {
  switch (verdictKind) {
    case 'Supported':
      return 'verdict-banner verdict-banner--supported';
    case 'NeedsPrerequisite':
      return 'verdict-banner verdict-banner--prerequisite';
    case 'UnlockBlocked':
      return 'verdict-banner verdict-banner--blocked';
    case 'NoVerifiedRom':
      return 'verdict-banner verdict-banner--norom';
    default:
      return 'verdict-banner verdict-banner--unknown';
  }
}

function formatUnlockPolicy(policy: UnlockPolicy): string {
  if (policy.kind === 'allowed') {
    return 'Allowed (user confirmation required on device)';
  }
  if (policy.kind === 'requires_vendor_approval') {
    return `Requires Vendor Approval: ${policy.reason}`;
  }
  return `Blocked: ${policy.reason}`;
}

function formatBoolOption(value: boolean | null, trueLabel = 'Yes', falseLabel = 'No'): string {
  if (value === null) {
    return 'Unavailable';
  }
  return value ? trueLabel : falseLabel;
}

function triggerFileDownload(filename: string, contents: string, mimeType: string): void {
  const blob = new Blob([contents], { type: mimeType });
  const objectUrl = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = objectUrl;
  link.download = filename;
  link.style.display = 'none';
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  URL.revokeObjectURL(objectUrl);
}

export default function App() {
  const [runtimeMode, setRuntimeMode] = useState<RuntimeMode>('simulator');
  const useSimulator = runtimeMode === 'simulator';

  const [qrSession, setQrSession] = useState<QrSessionState | null>(null);
  const [pairingEndpoint, setPairingEndpoint] = useState('');
  const [pairingCode, setPairingCode] = useState('');
  const [connectEndpoint, setConnectEndpoint] = useState('');
  const [pairingResult, setPairingResult] = useState<PairingViewState | null>(null);
  const [pairingError, setPairingError] = useState<string | null>(null);
  const [isPairingBusy, setIsPairingBusy] = useState(false);

  const [discovery, setDiscovery] = useState<DiscoveryViewState | null>(null);
  const [discoveryError, setDiscoveryError] = useState<string | null>(null);
  const [isDiscovering, setIsDiscovering] = useState(false);

  const [selectedTarget, setSelectedTarget] = useState<string>('');
  const [lastPairingMethod, setLastPairingMethod] = useState<string | null>(null);

  const [scanResult, setScanResult] = useState<ScoutScanViewState | null>(null);
  const [scanError, setScanError] = useState<string | null>(null);
  const [isScanning, setIsScanning] = useState(false);
  const [activeExportTab, setActiveExportTab] = useState<ExportTab>('markdown');
  const [exportStatus, setExportStatus] = useState<string | null>(null);

  const [bundleJsonInput, setBundleJsonInput] = useState('');
  const [verifyingKeyInput, setVerifyingKeyInput] = useState('');
  const [selectedScenario, setSelectedScenario] = useState<SimOracleScenario>('supported');
  const [oracleView, setOracleView] = useState<OracleViewState | null>(null);
  const [oracleError, setOracleError] = useState<string | null>(null);
  const [isOracleBusy, setIsOracleBusy] = useState(false);

  const [artifactPathInput, setArtifactPathInput] = useState('');
  const [artifactShaInput, setArtifactShaInput] = useState('');
  const [artifactVerifyResult, setArtifactVerifyResult] = useState<ArtifactVerifyDto | null>(null);
  const [vaultScenario, setVaultScenario] = useState<SimVaultScenario>('resumable_download');
  const [vaultOutcome, setVaultOutcome] = useState<SimVaultOutcome | null>(null);
  const [vaultError, setVaultError] = useState<string | null>(null);
  const [isVaultBusy, setIsVaultBusy] = useState(false);

  function toErrorMessage(error: unknown): string {
    return error instanceof Error ? error.message : String(error);
  }

  function switchRuntimeMode(nextMode: RuntimeMode) {
    if (nextMode === runtimeMode) {
      return;
    }
    setRuntimeMode(nextMode);
    setQrSession(null);
    setPairingResult(null);
    setPairingError(null);
    setDiscovery(null);
    setDiscoveryError(null);
    setSelectedTarget('');
    setLastPairingMethod(null);
    setScanResult(null);
    setScanError(null);
    setExportStatus(null);
    setOracleView(null);
    setOracleError(null);
    setArtifactVerifyResult(null);
    setVaultOutcome(null);
    setVaultError(null);
  }

  async function handleGenerateQr() {
    setIsPairingBusy(true);
    setPairingError(null);
    const { serviceName, passcode } = generateCryptoSession();

    if (!hasTauriRuntime()) {
      const qr_uri = `WIFI:T:ADB;S:${serviceName};P:${passcode};;`;
      setQrSession({
        source: 'browser-preview',
        service_name: serviceName,
        passcode,
        qr_uri,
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
      const previewOutcome: PairingOutcome = {
        method: 'qr_mdns',
        paired_endpoint: SIM_DEFAULT_PAIR_ENDPOINT,
        connected_endpoint: SIM_DEFAULT_CONNECT_ENDPOINT,
        device_redacted: SIM_DEFAULT_CONNECT_ENDPOINT,
      };
      setPairingResult({ source: 'browser-preview', data: previewOutcome });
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
      if (
        useSimulator &&
        (trimmedEndpoint !== SIM_DEFAULT_PAIR_ENDPOINT || trimmedCode !== SIM_DEFAULT_PAIR_CODE)
      ) {
        setPairingResult(null);
        setPairingError(
          `Offline simulator preview refused pairing: expected ${SIM_DEFAULT_PAIR_ENDPOINT} and code ${SIM_DEFAULT_PAIR_CODE}.`,
        );
        setIsPairingBusy(false);
        return;
      }

      const resolvedConnect = trimmedConnect || SIM_DEFAULT_CONNECT_ENDPOINT;
      const previewOutcome: PairingOutcome = {
        method: 'pairing_code',
        paired_endpoint: trimmedEndpoint,
        connected_endpoint: resolvedConnect,
        device_redacted: resolvedConnect,
      };
      setPairingResult({ source: 'browser-preview', data: previewOutcome });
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
    } catch (error: unknown) {
      setPairingResult(null);
      setPairingError(`Pairing failed: ${toErrorMessage(error)}`);
    } finally {
      setIsPairingBusy(false);
    }
  }

  async function handleDiscoverDevices() {
    setIsDiscovering(true);
    setDiscoveryError(null);

    if (!hasTauriRuntime()) {
      setDiscovery({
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
            'Offline Simulator Preview (outside Tauri): showing deterministic simulated discovery.',
        },
      });
      setSelectedTarget(SIM_DEFAULT_CONNECT_ENDPOINT);
      setIsDiscovering(false);
      return;
    }

    try {
      const response = await invoke<ScoutDiscoveryResponse>('discover_scout_devices', {
        useSimulator,
      });
      setDiscovery({
        source: useSimulator ? 'tauri-sim' : 'tauri-live',
        data: response,
      });
      if (!selectedTarget && response.devices.length > 0) {
        setSelectedTarget(response.devices[0].target);
      }
    } catch (error: unknown) {
      setDiscovery(null);
      setDiscoveryError(`Device discovery failed: ${toErrorMessage(error)}`);
    } finally {
      setIsDiscovering(false);
    }
  }

  async function executeScoutScan(options: { forceSimulator: boolean }) {
    const runSim = options.forceSimulator || useSimulator;
    const scanTarget = options.forceSimulator ? null : selectedTarget.trim() || null;
    const scanMethod = options.forceSimulator ? null : lastPairingMethod;

    setIsScanning(true);
    setScanError(null);
    setExportStatus(null);

    if (!hasTauriRuntime()) {
      const previewScan = buildOfflinePreviewScan(scanTarget, scanMethod);
      setScanResult({
        source: 'browser-preview',
        data: previewScan,
      });
      setOracleView({
        source: 'browser-preview',
        scenarioLabel: null,
        dto: {
          assessment: buildOfflinePreviewOracle('unverified_registry').assessment,
          signature_error: null,
          loaded_recipes_count: 0,
        },
      });
      setIsScanning(false);
      return;
    }

    try {
      const result = await invoke<ScoutScanResultDto>('run_scout_scan', {
        target: scanTarget,
        pairingMethod: scanMethod,
        useSimulator: runSim,
      });
      setScanResult({
        source: runSim ? 'tauri-sim' : 'tauri-live',
        data: result,
      });
      setIsScanning(false);
    } catch (error: unknown) {
      setScanResult(null);
      setScanError(`Scout scan failed: ${toErrorMessage(error)}`);
      setIsScanning(false);
    }
  }

  async function handleEvaluateSignedRegistry() {
    if (!scanResult) {
      setOracleError('Run a Scout device scan first, or run a Simulator Oracle scenario.');
      return;
    }
    setIsOracleBusy(true);
    setOracleError(null);

    if (!hasTauriRuntime()) {
      const hasBundle = bundleJsonInput.trim().length > 0 || verifyingKeyInput.trim().length > 0;
      const preview = buildOfflinePreviewOracle('unverified_registry');
      setOracleView({
        source: 'browser-preview',
        scenarioLabel: null,
        dto: {
          assessment: preview.assessment,
          signature_error: hasBundle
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
      setOracleView({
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

  async function handleRunSimOracleScenario(scenarioOverride?: SimOracleScenario) {
    const scenario = scenarioOverride ?? selectedScenario;
    setSelectedScenario(scenario);
    setIsOracleBusy(true);
    setOracleError(null);

    if (!hasTauriRuntime()) {
      const preview = buildOfflinePreviewOracle(scenario);
      setOracleView({
        source: 'browser-preview',
        scenarioLabel: scenario,
        dto: {
          assessment: preview.assessment,
          signature_error: null,
          loaded_recipes_count: scenario === 'unverified_registry' ? 0 : 3,
        },
      });
      setIsOracleBusy(false);
      return;
    }

    try {
      const outcome = await invoke<SimOracleOutcome>('run_sim_oracle_scenario', {
        scenario,
      });
      setBundleJsonInput(outcome.bundle_json);
      setVerifyingKeyInput(outcome.verifying_key_hex);
      setOracleView({
        source: 'tauri-sim',
        scenarioLabel: scenario,
        dto: {
          assessment: outcome.assessment,
          signature_error: null,
          loaded_recipes_count: scenario === 'unverified_registry' ? 0 : 3,
        },
      });
    } catch (error: unknown) {
      setOracleError(`Simulator Oracle failed: ${toErrorMessage(error)}`);
    } finally {
      setIsOracleBusy(false);
    }
  }

  async function handleRunSimVaultCheck() {
    setIsVaultBusy(true);
    setVaultError(null);

    if (!hasTauriRuntime()) {
      setVaultOutcome(buildOfflinePreviewVault(vaultScenario));
      setIsVaultBusy(false);
      return;
    }

    try {
      const result = await invoke<SimVaultOutcome>('run_sim_vault_check', {
        scenario: vaultScenario,
      });
      setVaultOutcome(result);
    } catch (error: unknown) {
      setVaultOutcome(null);
      setVaultError(`Simulator Vault check failed: ${toErrorMessage(error)}`);
    } finally {
      setIsVaultBusy(false);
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

  function handleDownloadJson() {
    if (!scanResult) {
      return;
    }
    try {
      triggerFileDownload(
        'rompilot-scout-report.json',
        scanResult.data.json_export,
        'application/json;charset=utf-8',
      );
      setExportStatus('Downloaded rompilot-scout-report.json (sensitive fields redacted).');
    } catch (error: unknown) {
      setExportStatus(`JSON download failed: ${toErrorMessage(error)}`);
    }
  }

  function handleDownloadMarkdown() {
    if (!scanResult) {
      return;
    }
    try {
      triggerFileDownload(
        'rompilot-scout-report.md',
        scanResult.data.markdown_export,
        'text/markdown;charset=utf-8',
      );
      setExportStatus('Downloaded rompilot-scout-report.md (sensitive fields redacted).');
    } catch (error: unknown) {
      setExportStatus(`Markdown download failed: ${toErrorMessage(error)}`);
    }
  }

  async function handleCopyMarkdown() {
    if (!scanResult) {
      return;
    }
    if (!navigator.clipboard || typeof navigator.clipboard.writeText !== 'function') {
      setExportStatus('Clipboard access is unavailable in this environment; use Download Markdown.');
      return;
    }
    try {
      await navigator.clipboard.writeText(scanResult.data.markdown_export);
      setExportStatus('Copied Markdown report to clipboard.');
    } catch (error: unknown) {
      setExportStatus(`Copy failed: ${toErrorMessage(error)}`);
    }
  }

  function renderSourceNotice(source: ScanSource, simulatorText: string, liveText: string) {
    if (source === 'browser-preview') {
      return (
        <p className="notice notice-preview">
          Offline Simulator Preview (outside Tauri): Tauri IPC is unavailable in a standalone
          browser; no real phone was scanned.
        </p>
      );
    }
    if (source === 'tauri-sim') {
      return <p className="notice notice-tauri">{simulatorText}</p>;
    }
    return <p className="notice notice-live">{liveText}</p>;
  }

  return (
    <main className="app-shell">
      <header className="app-header">
        <div>
          <h1>RomPilot</h1>
          <p className="subtitle">
            Read-only wireless Android compatibility scout and evidence reporter
          </p>
        </div>
        <div className="header-badges">
          <span className="badge">v0.1 Scout — Read-Only Discovery</span>
          <span className="badge">v0.2 Oracle — Signed Registry &amp; Why</span>
          <span className="badge">v0.3 Vault — Verified Artifacts &amp; Backup</span>
        </div>
      </header>

      <section className="card" aria-labelledby="scout-limits-heading">
        <h2 id="scout-limits-heading">Architecture &amp; Honest Limits</h2>
        <ul className="constraints-list">
          <li>
            <strong>Wi-Fi for read-only discovery only; USB for flashing:</strong> wireless ADB is
            restricted strictly to pairing, mDNS discovery, and read-only device queries. Any
            future flashing requires a wired USB cable.
          </li>
          <li>
            <strong>Zero write commands &amp; redacted serials:</strong> Scout executes only
            allowlisted read-only commands via <code>ProcessTransport::scout_readonly()</code> or
            the in-memory simulator, and serial numbers, IMEIs, accounts, and MAC addresses are
            redacted.
          </li>
          <li>
            <strong>Explicit action &amp; fail-closed verdicts:</strong> no real phone is scanned
            unless you explicitly click Pair, Discover, or Scan Device. Unknown or unverified
            devices refuse fail-closed with evidence.
          </li>
        </ul>

        <div className="mode-bar" role="group" aria-label="Transport Mode">
          <span className="mode-label">Active Mode:</span>
          <button
            type="button"
            className={useSimulator ? 'mode-button mode-button-active' : 'mode-button'}
            aria-pressed={useSimulator}
            onClick={() => switchRuntimeMode('simulator')}
          >
            Simulator (crates/sim)
          </button>
          <button
            type="button"
            className={!useSimulator ? 'mode-button mode-button-active' : 'mode-button'}
            aria-pressed={!useSimulator}
            onClick={() => switchRuntimeMode('live')}
          >
            Live Wireless ADB (Real Hardware)
          </button>
        </div>
        {!useSimulator && (
          <p className="notice notice-preview">
            Live Wireless ADB selected: real <code>adb</code> read-only commands run only when you
            click Pair, Discover, or Scan Device.
          </p>
        )}
      </section>

      <section className="card" aria-labelledby="pairing-heading">
        <h2 id="pairing-heading">Wireless Pairing (WIFI:T:ADB QR &amp; Pairing Code)</h2>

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
                onClick={handleGenerateQr}
                disabled={isPairingBusy}
              >
                Generate Pairing QR
              </button>
              <button
                type="button"
                className="secondary-button"
                onClick={handlePairWithQr}
                disabled={isPairingBusy || !qrSession}
              >
                Find &amp; Pair QR Phone
              </button>
            </div>

            {qrSession && (
              <div className="qr-box">
                {qrSession.source === 'browser-preview' && (
                  <p className="notice notice-preview">
                    Offline Simulator Preview (outside Tauri): preview QR shown without Tauri IPC.
                  </p>
                )}
                <img
                  src={`data:image/svg+xml;charset=utf-8,${encodeURIComponent(qrSession.qr_svg)}`}
                  alt={`Wireless ADB pairing QR code for ${qrSession.service_name}`}
                  className="qr-image"
                  width={200}
                  height={200}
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
            <form className="pairing-form" onSubmit={handlePairWithCode}>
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

      <section className="card" aria-labelledby="discovery-heading">
        <h2 id="discovery-heading">Device Discovery &amp; Read-Only Scan</h2>
        <div className="actions-row">
          <button
            type="button"
            className="primary-button"
            onClick={handleDiscoverDevices}
            disabled={isDiscovering || isScanning}
          >
            {isDiscovering ? 'Discovering…' : 'Discover Devices'}
          </button>
          <button
            type="button"
            className="secondary-button"
            onClick={() => executeScoutScan({ forceSimulator: true })}
            disabled={isScanning}
          >
            {isScanning ? 'Scanning…' : 'Run Simulator Scout Scan'}
          </button>
          <button
            type="button"
            className="primary-button"
            onClick={() => executeScoutScan({ forceSimulator: false })}
            disabled={isScanning || (!useSimulator && !selectedTarget)}
          >
            Scan Selected Device
          </button>
        </div>

        <div aria-live="polite">
          {discoveryError && (
            <p className="notice notice-error" role="alert">
              {discoveryError}
            </p>
          )}

          {discovery && (
            <>
              {renderSourceNotice(
                discovery.source,
                'Tauri Simulator Discovery (crates/sim): queried SimTransport::default() with zero real hardware access.',
                'Live Wireless ADB Discovery: queried local adb devices -l and adb mdns services.',
              )}
              {discovery.data.m_dns_error_or_note && (
                <p className="panel-hint">{discovery.data.m_dns_error_or_note}</p>
              )}

              <div className="discovery-columns">
                <div>
                  <h3>ADB Devices ({discovery.data.devices.length})</h3>
                  {discovery.data.devices.length === 0 ? (
                    <p className="panel-hint">
                      No connected ADB devices reported yet. Pair wirelessly above or click Run
                      Simulator Scout Scan.
                    </p>
                  ) : (
                    <ul className="device-list">
                      {discovery.data.devices.map((device) => {
                        const isSelected = selectedTarget === device.target;
                        return (
                          <li
                            key={device.target}
                            className={isSelected ? 'device-item device-item-selected' : 'device-item'}
                          >
                            <div>
                              <strong>{device.display_target}</strong>{' '}
                              <span className="pill">{formatConnectionState(device.state)}</span>{' '}
                              <span className="pill">{device.transport_mode}</span>
                              <div className="panel-hint">
                                Model: {device.model ?? 'unknown'} · Product:{' '}
                                {device.product ?? 'unknown'}
                              </div>
                            </div>
                            <button
                              type="button"
                              className="secondary-button"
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
                            <div className="panel-hint">{svc.endpoint}</div>
                          </div>
                        </li>
                      ))}
                    </ul>
                  )}
                </div>
              </div>
            </>
          )}
        </div>
      </section>

      <section className="card" aria-labelledby="report-heading">
        <h2 id="report-heading">Scan Report, Verdict &amp; Export</h2>
        <div aria-live="polite">
          {scanError && (
            <p className="notice notice-error" role="alert">
              {scanError}
            </p>
          )}

          {!scanResult && !scanError && (
            <p className="panel-hint">
              Run a simulator or selected-device Scout scan to inspect the fail-closed verdict,
              evidence items, and redacted JSON / Markdown exports.
            </p>
          )}

          {scanResult && (
            <>
              {renderSourceNotice(
                scanResult.source,
                'Tauri Simulator Scan (crates/sim): simulated device only — hardware_verified is false.',
                'Live Hardware Wireless ADB Scan: strictly read-only commands executed and serials redacted.',
              )}

              <div className="pills-row">
                <span className="pill">
                  Hardware Verified: {scanResult.data.report.hardware_verified ? 'Yes' : 'No'}
                </span>
                <span className="pill">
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
                    className="primary-button"
                    onClick={handleDownloadJson}
                  >
                    Download JSON
                  </button>
                  <button
                    type="button"
                    className="primary-button"
                    onClick={handleDownloadMarkdown}
                  >
                    Download Markdown
                  </button>
                  <button
                    type="button"
                    className="secondary-button"
                    onClick={handleCopyMarkdown}
                  >
                    Copy Markdown
                  </button>
                </div>
                {exportStatus && <p className="panel-hint">{exportStatus}</p>}

                <div className="mode-bar" role="tablist" aria-label="Report Export Preview">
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

      <section className="card" aria-labelledby="oracle-heading">
        <h2 id="oracle-heading">v0.2 Oracle — Signed Registry &amp; &ldquo;Why&rdquo; Verdict</h2>
        <p className="panel-hint">
          Verifies an offline Ed25519-signed registry bundle before parsing any recipe (invariants
          S1, S2, S3, S11). Unverified or mismatched devices fail closed with an explanation.
        </p>

        <div className="oracle-grid">
          <div className="pairing-panel">
            <h3>Signed Registry Bundle</h3>
            <label className="field-label" htmlFor="oracle-verifying-key">
              Trusted Ed25519 Verifying Key (64-char hex)
              <input
                id="oracle-verifying-key"
                type="text"
                className="text-input"
                value={verifyingKeyInput}
                onChange={(e) => setVerifyingKeyInput(e.target.value)}
                placeholder="64-character hex public verifying key"
              />
            </label>
            <label className="field-label" htmlFor="oracle-bundle-json" style={{ marginTop: '0.65rem' }}>
              Signed Registry Bundle JSON
              <textarea
                id="oracle-bundle-json"
                className="textarea-input"
                value={bundleJsonInput}
                onChange={(e) => setBundleJsonInput(e.target.value)}
                placeholder='{"schema_version":"rompilot.registry.v1",...}'
              />
            </label>
            <div className="actions-row" style={{ marginTop: '0.65rem' }}>
              <button
                type="button"
                className="primary-button"
                onClick={handleEvaluateSignedRegistry}
                disabled={isOracleBusy || !scanResult}
              >
                {isOracleBusy ? 'Verifying…' : 'Evaluate Scanned Device'}
              </button>
            </div>
          </div>

          {useSimulator && (
            <div className="pairing-panel">
              <h3>Simulator Oracle Scenarios (crates/sim)</h3>
              <p className="panel-hint">
                Generates an ephemeral Ed25519-signed synthetic registry to inspect every verdict
                kind and refusal fixture.
              </p>
              <label className="field-label" htmlFor="oracle-scenario-select">
                Scenario Fixture
                <select
                  id="oracle-scenario-select"
                  className="text-input"
                  value={selectedScenario}
                  onChange={(e) => setSelectedScenario(e.target.value as SimOracleScenario)}
                >
                  <option value="supported">Supported (verified + unlocked)</option>
                  <option value="needs_prerequisite">NeedsPrerequisite (locked / battery / ARB)</option>
                  <option value="unlock_blocked">UnlockBlocked (carrier/OEM blocked)</option>
                  <option value="no_verified_rom">NoVerifiedRom (empty ROM list)</option>
                  <option value="wrong_sku">Refused: Wrong SKU (S2)</option>
                  <option value="wrong_codename">Refused: Wrong Codename (S1/S2)</option>
                  <option value="unverified_registry">Refused: Unverified Empty Registry</option>
                </select>
              </label>
              <div className="actions-row" style={{ marginTop: '0.75rem' }}>
                <button
                  type="button"
                  className="secondary-button"
                  onClick={() => handleRunSimOracleScenario()}
                  disabled={isOracleBusy}
                >
                  Run Oracle Scenario
                </button>
              </div>
            </div>
          )}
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
                  <span className="pill">
                    Verdict: {oracleView.dto.assessment.verdict_kind}
                  </span>
                  <span className="pill">
                    Registry Signature:{' '}
                    {oracleView.dto.assessment.registry_verified
                      ? `Verified${oracleView.dto.assessment.registry_key_id ? ` (${oracleView.dto.assessment.registry_key_id})` : ''}`
                      : 'Unverified (Fail-Closed)'}
                  </span>
                  {oracleView.scenarioLabel && (
                    <span className="pill">Sim Scenario: {oracleView.scenarioLabel}</span>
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

                  {oracleView.dto.assessment.matched_recipe.roms.length > 0 && (
                    <div className="subblock">
                      <h4>
                        Verified ROM Builds ({oracleView.dto.assessment.matched_recipe.roms.length})
                      </h4>
                      <ul className="evidence-list">
                        {oracleView.dto.assessment.matched_recipe.roms.map((rom) => (
                          <li key={`${rom.project}-${rom.version}-${rom.sha256}`}>
                            <strong>
                              {rom.project} {rom.version}
                            </strong>{' '}
                            · SHA-256: <code className="hash-code">{rom.sha256}</code>
                            {rom.min_anti_rollback !== null &&
                              ` · min anti-rollback: ${rom.min_anti_rollback}`}
                          </li>
                        ))}
                      </ul>
                    </div>
                  )}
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
        <h2 id="vault-heading">v0.3 Vault — Verified Artifacts &amp; Media Backup</h2>
        <p className="notice notice-preview">{VAULT_BACKUP_LIMITATION_NOTICE}</p>

        <div className="oracle-grid">
          <div className="pairing-panel">
            <h3>Verify Local ROM / Stock Restore SHA-256</h3>
            <p className="panel-hint">
              Streams and hashes the exact open file handle (S3/S4) so corrupted or truncated images
              are rejected before any flash step.
            </p>
            <form className="pairing-form" onSubmit={handleVerifyLocalArtifact}>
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
          </div>

          {useSimulator && (
            <div className="pairing-panel">
              <h3>Simulator Vault Checks (crates/vault)</h3>
              <p className="panel-hint">
                Exercises resumable downloads, corrupted/truncated file rejection, archive path
                safety, stock restore gating (S4), and verified media backup/restore.
              </p>
              <label className="field-label" htmlFor="vault-scenario-select">
                Vault Check Scenario
                <select
                  id="vault-scenario-select"
                  className="text-input"
                  value={vaultScenario}
                  onChange={(e) => setVaultScenario(e.target.value as SimVaultScenario)}
                >
                  <option value="resumable_download">Resumable Download &amp; SHA-256 Check</option>
                  <option value="corrupted_file_rejected">Reject Corrupted File (S3)</option>
                  <option value="truncated_file_rejected">Reject Truncated File</option>
                  <option value="unsafe_archive_rejected">
                    Reject Archive Traversal &amp; Symlinks
                  </option>
                  <option value="backup_and_restore_verified">
                    Media Backup &amp; Restore Integrity
                  </option>
                  <option value="stock_restore_gate">Stock Restore Gate on Disk (S4)</option>
                </select>
              </label>
              <div className="actions-row" style={{ marginTop: '0.75rem' }}>
                <button
                  type="button"
                  className="secondary-button"
                  onClick={handleRunSimVaultCheck}
                  disabled={isVaultBusy}
                >
                  Run Vault Check
                </button>
              </div>
            </div>
          )}
        </div>

        <div aria-live="polite">
          {vaultError && (
            <p className="notice notice-error" role="alert">
              {vaultError}
            </p>
          )}

          {artifactVerifyResult && (
            <p
              className={
                artifactVerifyResult.verified ? 'notice notice-live' : 'notice notice-error'
              }
              role={artifactVerifyResult.verified ? undefined : 'alert'}
            >
              {artifactVerifyResult.message}
            </p>
          )}

          {vaultOutcome && (
            <div
              className={
                vaultOutcome.passed
                  ? 'verdict-banner verdict-banner--supported'
                  : 'verdict-banner verdict-banner--unknown'
              }
            >
              <div className="pills-row" style={{ marginTop: 0 }}>
                <span className="pill">Vault Scenario: {vaultOutcome.scenario}</span>
                <span className="pill">
                  Check Passed: {vaultOutcome.passed ? 'Yes' : 'No'}
                </span>
                <span className="pill">
                  App Data Backed Up: {vaultOutcome.includes_app_data ? 'Yes' : 'No (Media Only)'}
                </span>
              </div>
              <h3 className="verdict-headline">{vaultOutcome.summary}</h3>
              <p className="verdict-why">{vaultOutcome.detail}</p>
            </div>
          )}
        </div>
      </section>
    </main>
  );
}
