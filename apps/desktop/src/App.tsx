import { type FormEvent, useEffect, useState } from 'react';
import { invoke } from '@tauri-apps/api/core';
import { t, type UiLocale } from './i18n';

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

export type DeviceFamily = 'pixel' | 'motorola' | 'one_plus_global';

export type BootloaderUnlockMethod = 'fastboot_flashing_unlock' | 'motorola_oem_unlock_key';

export interface RomEntry {
  project: string;
  version: string;
  sha256: string;
  min_anti_rollback: number | null;
}

export interface DeviceRecipe {
  format_version?: string | null;
  codename: string;
  models: string[];
  skus: string[];
  roms: RomEntry[];
  actions: string[];
  unlock_policy: UnlockPolicy;
  family?: DeviceFamily;
  unlock_method?: BootloaderUnlockMethod;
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
  device_family?: DeviceFamily;
  unlock_method?: BootloaderUnlockMethod;
  hardware_attested?: boolean;
  experimental?: boolean;
  verdict: Record<string, unknown>;
}

export type TrustTier = 'PinnedProductionKey' | 'CustomKeyUnpinned';

export interface OracleEvaluationDto {
  assessment: OracleAssessment;
  signature_error: string | null;
  loaded_recipes_count: number;
  trust_tier?: TrustTier | null;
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

export type InterruptPoint =
  | 'before_apply'
  | 'after_apply_before_post_verify'
  | 'apply_fails'
  | 'post_verify_fails';

export interface PlanStep {
  id: string;
  action: string;
  preconditions: string[];
  postcondition: string;
  on_failure: string;
  needs_user: boolean;
  destructive: boolean;
  interrupt_safe: boolean;
}

export interface FlashPlan {
  codename: string;
  steps: PlanStep[];
}

export interface JournalEntry {
  step_id: string;
  phase: string;
  detail: string;
}

export interface ExecutionJournal {
  entries: JournalEntry[];
}

export interface SimRehearsalPlanDto {
  plan: FlashPlan;
  dry_run_journal: ExecutionJournal;
  consent_statement: string;
}

export interface RehearsalFaultCaseResult {
  step_id: string;
  point: InterruptPoint;
  initial_status: string;
  final_status: string;
  recovered_to_stock: boolean;
  passed: boolean;
  summary: string;
  journal: ExecutionJournal;
}

export interface SimRehearsalMatrixReport {
  total_cases: number;
  passed_cases: number;
  all_passed: boolean;
  consent_gate_verified: boolean;
  cases: RehearsalFaultCaseResult[];
}

export type FastbootMode = 'Bootloader' | 'Fastbootd';

export interface FastbootDevice {
  target: string;
  display_target: string;
  mode: FastbootMode;
}

export interface FastbootProbeReport {
  codename: string;
  unlocked: boolean;
  current_slot: string | null;
  anti_rollback_index: number | null;
  is_userspace: boolean;
  max_download_size: string | null;
  sku: string | null;
  vars: Record<string, string>;
  redacted: boolean;
}

export interface SimUsbFastbootSnapshot {
  devices: FastbootDevice[];
  probe: FastbootProbeReport | null;
  note: string;
}

export interface SimLifelineRunResult {
  run_index: number;
  outcome_status: string;
  codename: string;
  redacted_target: string;
  partitions_written: string[];
  active_slot: string | null;
  passed: boolean;
  summary: string;
  journal: ExecutionJournal;
}

export interface SimLifelineSuiteReport {
  runs_requested: number;
  consecutive_passed: number;
  dry_run_verified: boolean;
  consent_gate_verified: boolean;
  disconnect_resume_verified: boolean;
  all_passed: boolean;
  runs: SimLifelineRunResult[];
}

export type SimFirstFlightFault =
  | 'none'
  | 'oem_unlock_disabled'
  | 'usb_drop_during_sideload'
  | 'boot_verify_fails_recover_to_stock';

export interface SimFirstFlightRunResult {
  run_index: number;
  outcome_status: string;
  codename: string;
  rom_project: string;
  rom_version: string;
  redacted_target: string;
  unlocked_during_run: boolean;
  recovered_to_stock: boolean;
  passed: boolean;
  summary: string;
  journal: ExecutionJournal;
}

export interface SimFirstFlightSuiteReport {
  installs_requested: number;
  consecutive_passed: number;
  unrecovered_failures: number;
  dry_run_verified: boolean;
  consent_gate_verified: boolean;
  oem_guidance_verified: boolean;
  disconnect_resume_verified: boolean;
  boot_failure_rollback_verified: boolean;
  all_passed: boolean;
  runs: SimFirstFlightRunResult[];
}

export interface SimFleetFamilyGateResult {
  family: DeviceFamily;
  codename: string;
  model: string;
  unlock_method: BootloaderUnlockMethod;
  experimental: boolean;
  hardware_attested: boolean;
  tested_units: number;
  oracle_supported_verified: boolean;
  carrier_refusal_verified: boolean;
  anti_rollback_refusal_verified: boolean;
  unlock_guidance_verified: boolean;
  lifeline_dry_run_verified: boolean;
  lifeline_consent_verified: boolean;
  lifeline_resume_verified: boolean;
  lifeline_consecutive_restores: number;
  first_flight_dry_run_verified: boolean;
  first_flight_consent_verified: boolean;
  first_flight_clean_install_verified: boolean;
  first_flight_resume_verified: boolean;
  first_flight_rollback_verified: boolean;
  unrecovered_failures: number;
  all_gates_passed: boolean;
  summary: string;
}

export interface SimFleetSuiteReport {
  families: SimFleetFamilyGateResult[];
  all_families_passed: boolean;
  physical_attestation_complete: boolean;
  attestation_note: string;
}

export interface SimArmorCheckResult {
  check_id: string;
  passed: boolean;
  summary: string;
}

export interface SimArmorSuiteReport {
  checks: SimArmorCheckResult[];
  all_passed: boolean;
  internal_open_p0_p1_count: number;
  external_audit_completed: boolean;
  hardware_tested_units: number;
  summary: string;
}

export interface DiagnosticsConsent {
  opt_in_consented: boolean;
}

export interface DiagnosticJournalEntry {
  step_id: string;
  phase: string;
  detail: string;
}

export interface DiagnosticsSecurityPosture {
  registry_trust_anchored: boolean;
  toctou_staging_enforced: boolean;
  dry_run_replay_blocked: boolean;
  external_audit_completed: boolean;
  internal_open_p0_p1_count: number;
  hardware_tested_units: number;
}

export interface DiagnosticsRequest {
  consent: DiagnosticsConsent;
  app_version: string;
  platform_label: string;
  device_family: string;
  codename: string;
  verdict_kind: string;
  posture: DiagnosticsSecurityPosture;
  journal_entries: DiagnosticJournalEntry[];
  warnings: string[];
  sensitive_tokens: string[];
}

export interface DiagnosticsBundle {
  schema_version: string;
  app_version: string;
  opt_in_consented: boolean;
  offline_only: boolean;
  auto_upload: boolean;
  privacy_notice: string;
  platform_label: string;
  device_family: string;
  codename: string;
  verdict_kind: string;
  posture: DiagnosticsSecurityPosture;
  journal_entries: DiagnosticJournalEntry[];
  warnings: string[];
  scrubbed: boolean;
}

export interface OptInDiagnosticsDto {
  bundle: DiagnosticsBundle;
  json: string;
  markdown: string;
}

export interface FamilyBetaStats {
  opt_in_attempts: number;
  clean_successes: number;
  recovered_to_stock: number;
  blocked_by_precondition: number;
  unrecovered_failures: number;
  interrupted_resumes: number;
  hardware_attested_count: number;
}

export interface BetaSuccessRateReport {
  schema_version: string;
  privacy_notice: string;
  opt_in_records: number;
  clean_successes: number;
  recovered_to_stock: number;
  blocked_by_precondition: number;
  unrecovered_failures: number;
  interrupted_resumes: number;
  success_rate_bps: number;
  success_rate_display: string;
  hardware_tested_units: number;
  simulator_only_records: number;
  p0_incident_triggered: boolean;
  per_family: Record<string, FamilyBetaStats>;
  summary: string;
}

export interface SimPublicBetaSuiteReport {
  opt_in_requested: number;
  ledger_report: BetaSuccessRateReport;
  unconsented_refusal_verified: boolean;
  incident_playbook_verified: boolean;
  p0_freeze_verified: boolean;
  all_passed: boolean;
  published_real_beta_count: number;
  hardware_tested_units: number;
  external_audit_completed: boolean;
  summary: string;
}

export type IncidentSeverity = 'P0' | 'P1' | 'P2';

export interface IncidentTriageRequest {
  opt_in_consented: boolean;
  severity: IncidentSeverity;
  app_version: string;
  host_os: string;
  device_family: string;
  codename: string;
  bootloader_unlocked: boolean | null;
  failing_step: string;
  symptom: string;
  sensitive_tokens: string[];
}

export interface IncidentTriageReport {
  schema_version: string;
  opt_in_consented: boolean;
  offline_only: boolean;
  severity: IncidentSeverity;
  freeze_recipe_recommended: boolean;
  never_relock_bootloader_rule: string;
  safe_recovery_steps: string[];
  app_version: string;
  host_os: string;
  device_family: string;
  codename: string;
  bootloader_unlocked: boolean | null;
  failing_step: string;
  symptom: string;
  scrubbed: boolean;
  summary: string;
  markdown: string;
  json: string;
}

export interface RegistryCompatibilityReport {
  bundle_schema_version: string;
  bundle_version: number;
  key_id: string;
  trust_tier: string;
  supported_format_major: number;
  stable_format_version: string;
  recipes_count: number;
  versioned_recipes_count: number;
  legacy_unversioned_recipes_count: number;
  experimental_recipes_count: number;
  attested_recipes_count: number;
  backwards_compatible: boolean;
  summary: string;
}

export interface UpdateArtifactEntry {
  platform: 'linux' | 'macos' | 'windows';
  filename: string;
  url: string;
  sha256: string;
  bytes: number;
}

export interface VerifiedUpdatePlan {
  schema_version: string;
  key_id: string;
  trust_tier: string;
  channel: 'stable' | 'beta';
  app_version: string;
  manifest_version: number;
  issued_at: string;
  expires_at?: string | null;
  release_notes_url?: string | null;
  summary: string;
  artifact: UpdateArtifactEntry;
  needs_user_confirmation: boolean;
}

export interface GaReadinessReport {
  schema_version: string;
  registry_format_version: string;
  registry_format_stable: boolean;
  auto_update_signature_verified: boolean;
  beta_window_opt_in_runs: number;
  beta_window_unrecovered_bricks: number;
  zero_unrecovered_bricks: boolean;
  software_gates_passed: boolean;
  hardware_tested_units: number;
  hardware_beta_window_satisfied: boolean;
  external_audit_completed: boolean;
  signing_secrets_configured: boolean;
  production_ga_ready: boolean;
  blocking_reasons: string[];
  summary: string;
}

export interface SimGaCheckResult {
  id: string;
  passed: boolean;
  detail: string;
}

export interface SimGaReadinessReport {
  registry_report: RegistryCompatibilityReport;
  verified_update_plan: VerifiedUpdatePlan;
  ga_report: GaReadinessReport;
  checks: SimGaCheckResult[];
  registry_v1_compat_verified: boolean;
  signed_updater_verified: boolean;
  updater_adversarial_gates_verified: boolean;
  beta_zero_brick_gate_enforced: boolean;
  staged_update_verified: boolean;
  simulator_ga_passed: boolean;
  hardware_tested_units: number;
  external_audit_completed: boolean;
  production_ga_ready: boolean;
  summary: string;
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

const REHEARSAL_CONSENT_STATEMENT =
  'I understand that unlocking the bootloader and flashing a custom ROM erases all apps, settings, and user files on this phone, and that RomPilot backs up media/shared files only.';

function formatFleetFamilyLabel(family: DeviceFamily): string {
  switch (family) {
    case 'pixel':
      return 'Google Pixel';
    case 'motorola':
      return 'Motorola';
    case 'one_plus_global':
      return 'OnePlus Global';
  }
}

function buildOfflinePreviewFleetFamily(
  family: DeviceFamily,
  dryRun: boolean,
  testCarrierBlock: boolean,
  injectFault: SimFirstFlightFault,
): SimFleetFamilyGateResult {
  const meta: Record<
    DeviceFamily,
    { codename: string; model: string; unlock_method: BootloaderUnlockMethod }
  > = {
    pixel: {
      codename: 'sim-pixel-fleet',
      model: 'RomPilot Sim Pixel',
      unlock_method: 'fastboot_flashing_unlock',
    },
    motorola: {
      codename: 'sim-moto-fleet',
      model: 'RomPilot Sim Moto',
      unlock_method: 'motorola_oem_unlock_key',
    },
    one_plus_global: {
      codename: 'sim-op-global',
      model: 'RomPilot Sim OnePlus Global',
      unlock_method: 'fastboot_flashing_unlock',
    },
  };
  const info = meta[family];

  if (testCarrierBlock) {
    return {
      family,
      codename: info.codename,
      model: info.model,
      unlock_method: info.unlock_method,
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
      summary: `${info.codename} carrier/region/ARB refusal gate passed (zero write commands).`,
    };
  }

  if (dryRun) {
    return {
      family,
      codename: info.codename,
      model: info.model,
      unlock_method: info.unlock_method,
      experimental: true,
      hardware_attested: false,
      tested_units: 0,
      oracle_supported_verified: true,
      carrier_refusal_verified: true,
      anti_rollback_refusal_verified: true,
      unlock_guidance_verified: false,
      lifeline_dry_run_verified: true,
      lifeline_consent_verified: false,
      lifeline_resume_verified: false,
      lifeline_consecutive_restores: 0,
      first_flight_dry_run_verified: true,
      first_flight_consent_verified: false,
      first_flight_clean_install_verified: false,
      first_flight_resume_verified: false,
      first_flight_rollback_verified: false,
      unrecovered_failures: 0,
      all_gates_passed: true,
      summary: `${info.codename} Lifeline + First Flight dry-run validated with 0 writes.`,
    };
  }

  if (injectFault !== 'none') {
    return {
      family,
      codename: info.codename,
      model: info.model,
      unlock_method: info.unlock_method,
      experimental: true,
      hardware_attested: false,
      tested_units: 0,
      oracle_supported_verified: true,
      carrier_refusal_verified: true,
      anti_rollback_refusal_verified: true,
      unlock_guidance_verified: injectFault === 'oem_unlock_disabled',
      lifeline_dry_run_verified: false,
      lifeline_consent_verified: false,
      lifeline_resume_verified: false,
      lifeline_consecutive_restores: 0,
      first_flight_dry_run_verified: false,
      first_flight_consent_verified: false,
      first_flight_clean_install_verified: false,
      first_flight_resume_verified: injectFault === 'usb_drop_during_sideload',
      first_flight_rollback_verified: injectFault === 'boot_verify_fails_recover_to_stock',
      unrecovered_failures: 0,
      all_gates_passed: true,
      summary: `${info.codename} fault-injection gate (${injectFault}) verified.`,
    };
  }

  return {
    family,
    codename: info.codename,
    model: info.model,
    unlock_method: info.unlock_method,
    experimental: true,
    hardware_attested: false,
    tested_units: 0,
    oracle_supported_verified: true,
    carrier_refusal_verified: true,
    anti_rollback_refusal_verified: true,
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
    unrecovered_failures: 0,
    all_gates_passed: true,
    summary: `${info.codename} (${info.unlock_method}): Lifeline 5/5 + First Flight clean/resume/rollback passed (0 physical units tested; experimental=true).`,
  };
}

function buildOfflinePreviewFleetSuite(): SimFleetSuiteReport {
  return {
    families: [
      buildOfflinePreviewFleetFamily('pixel', false, false, 'none'),
      buildOfflinePreviewFleetFamily('motorola', false, false, 'none'),
      buildOfflinePreviewFleetFamily('one_plus_global', false, false, 'none'),
    ],
    all_families_passed: true,
    physical_attestation_complete: false,
    attestation_note:
      'Offline Simulator Preview: Simulator gates passed across Pixel, Motorola, and OnePlus Global (0 physical units attested per family; hardware_attested=false, experimental=true).',
  };
}

function buildOfflinePreviewFirstFlightSingle(
  runIndex: number,
  dryRun: boolean,
  fault: SimFirstFlightFault,
  consent: boolean,
  unlockConfirmed: boolean,
): SimFirstFlightRunResult {
  if (!dryRun && !consent) {
    return {
      run_index: runIndex,
      outcome_status: 'ConsentRequired',
      codename: 'bluejay',
      rom_project: 'LineageOS',
      rom_version: '24.0',
      redacted_target: '[REDACTED]',
      unlocked_during_run: false,
      recovered_to_stock: false,
      passed: true,
      summary: 'Refused destructive First Flight workflow without explicit S12 erasure consent.',
      journal: { entries: [] },
    };
  }
  if (dryRun) {
    return {
      run_index: runIndex,
      outcome_status: 'DryRunValidated',
      codename: 'bluejay',
      rom_project: 'LineageOS',
      rom_version: '24.0',
      redacted_target: '[REDACTED]',
      unlocked_during_run: false,
      recovered_to_stock: false,
      passed: true,
      summary: 'Dry-run verified stock + LineageOS 24.0 (2 boot parts, needs_unlock=true) with 0 writes.',
      journal: {
        entries: [{ step_id: 'first-flight-verify-stock', phase: 'PostVerified', detail: 'Stock S4 images verified' }],
      },
    };
  }
  if (fault === 'oem_unlock_disabled' || !unlockConfirmed) {
    return {
      run_index: runIndex,
      outcome_status: 'UnlockGuidanceRequired',
      codename: 'bluejay',
      rom_project: 'LineageOS',
      rom_version: '24.0',
      redacted_target: '[REDACTED]',
      unlocked_during_run: false,
      recovered_to_stock: false,
      passed: true,
      summary:
        fault === 'oem_unlock_disabled'
          ? "Enable 'OEM unlocking' in Developer options (S10: RomPilot never bypasses vendor toggles)."
          : "Confirm 'Unlock the bootloader' on the phone using Volume + Power keys.",
      journal: { entries: [] },
    };
  }
  if (fault === 'boot_verify_fails_recover_to_stock') {
    return {
      run_index: runIndex,
      outcome_status: 'RecoveredToStock',
      codename: 'bluejay',
      rom_project: 'LineageOS',
      rom_version: '24.0',
      redacted_target: '[REDACTED]',
      unlocked_during_run: true,
      recovered_to_stock: true,
      passed: true,
      summary:
        "Boot check failed; Lifeline restored stock 'bluejay-sim-14.0-lifeline' (0 unrecovered failures).",
      journal: {
        entries: [{ step_id: 'first-flight-verify-boot', phase: 'Recovered', detail: 'Lifeline restored stock' }],
      },
    };
  }
  return {
    run_index: runIndex,
    outcome_status: fault === 'usb_drop_during_sideload' ? 'ResumedAndInstalled' : 'Installed',
    codename: 'bluejay',
    rom_project: 'LineageOS',
    rom_version: '24.0',
    redacted_target: '[REDACTED]',
    unlocked_during_run: true,
    recovered_to_stock: false,
    passed: true,
    summary:
      fault === 'usb_drop_during_sideload'
        ? 'USB dropped during sideload; reloaded journal and finished LineageOS 24.0.'
        : `Run #${runIndex}: unlocked=true -> LineageOS 24.0 active (2 boot partition(s), boot verified).`,
    journal: {
      entries: [{ step_id: 'first-flight-verify-boot', phase: 'PostVerified', detail: 'Boot verified' }],
    },
  };
}

function buildOfflinePreviewLifelineSnapshot(): SimUsbFastbootSnapshot {
  return {
    devices: [{ target: '[REDACTED]', display_target: '[REDACTED]', mode: 'Bootloader' }],
    probe: {
      codename: 'bluejay',
      unlocked: true,
      current_slot: 'a',
      anti_rollback_index: 2,
      is_userspace: false,
      max_download_size: '0x10000000',
      sku: 'GX7AS',
      vars: {
        product: 'bluejay',
        unlocked: 'yes',
        'current-slot': 'a',
        anti: '2',
        serialno: '[REDACTED]',
      },
      redacted: true,
    },
    note: 'Offline Simulator Preview: simulated Pixel 6a (bluejay) USB bootloader.',
  };
}

function buildOfflinePreviewLifelineSingle(
  runIndex: number,
  dryRun: boolean,
  injectUsbDrop: boolean,
  consent: boolean,
): SimLifelineRunResult {
  if (!dryRun && !consent) {
    return {
      run_index: runIndex,
      outcome_status: 'ConsentRequired',
      codename: 'bluejay',
      redacted_target: '[REDACTED]',
      partitions_written: [],
      active_slot: null,
      passed: true,
      summary: 'Refused USB Lifeline stock-recovery operation without S12 erasure consent.',
      journal: { entries: [] },
    };
  }
  const partitions = ['boot', 'init_boot', 'vendor_boot'];
  if (dryRun) {
    return {
      run_index: runIndex,
      outcome_status: 'DryRunValidated',
      codename: 'bluejay',
      redacted_target: '[REDACTED]',
      partitions_written: partitions,
      active_slot: 'b',
      passed: true,
      summary: 'Dry-run verified bluejay-sim-14.0-lifeline images & read-only fastboot state with 0 writes.',
      journal: {
        entries: [{ step_id: 'lifeline-verify-stock', phase: 'PostVerified', detail: '3 stock images SHA-256 verified' }],
      },
    };
  }
  return {
    run_index: runIndex,
    outcome_status: injectUsbDrop ? 'ResumedAndRestored' : 'RestoredToStock',
    codename: 'bluejay',
    redacted_target: '[REDACTED]',
    partitions_written: partitions,
    active_slot: 'a',
    passed: true,
    summary: injectUsbDrop
      ? 'USB dropped mid-restore; reloaded atomic journal and completed bluejay-sim-14.0-lifeline (3 partitions).'
      : `Run #${runIndex}: restored bluejay-sim-14.0-lifeline across 3 partitions (slot Some("a"), S7 bootloader kept unlocked).`,
    journal: {
      entries: [
        { step_id: 'lifeline-flash-boot', phase: 'PostVerified', detail: 'Partition boot verified' },
        { step_id: 'lifeline-flash-init_boot', phase: 'PostVerified', detail: 'Partition init_boot verified' },
        { step_id: 'lifeline-flash-vendor_boot', phase: 'PostVerified', detail: 'Partition vendor_boot verified' },
      ],
    },
  };
}

function buildOfflinePreviewPlan(): SimRehearsalPlanDto {
  const steps: PlanStep[] = [
    {
      id: 'preflight',
      action: 'VerifyPreflight',
      preconditions: ['USB connection is active', 'Battery level is at least 60%'],
      postcondition: 'Preflight invariants and device identity confirmed',
      on_failure: 'Abort plan without altering device state',
      needs_user: false,
      destructive: false,
      interrupt_safe: true,
    },
    {
      id: 'verify-stock-restore',
      action: 'VerifyStockRestore',
      preconditions: ['Preflight checks passed'],
      postcondition: 'Verified stock restore image SHA-256 confirmed on disk',
      on_failure: 'Abort before any destructive step',
      needs_user: false,
      destructive: false,
      interrupt_safe: true,
    },
    {
      id: 'unlock-confirm',
      action: 'RequireUserUnlockConfirm',
      preconditions: ['Verified stock restore image present on disk'],
      postcondition: 'Bootloader unlock confirmed on device by user',
      on_failure: 'Stop plan with bootloader unchanged',
      needs_user: true,
      destructive: true,
      interrupt_safe: false,
    },
    {
      id: 'flash-verified-rom',
      action: 'FlashVerifiedRom',
      preconditions: ['Verified stock restore image present on disk', 'ROM SHA-256 verified'],
      postcondition: 'Verified ROM partitions written and checksum verified',
      on_failure: 'Recover device to verified stock restore image',
      needs_user: true,
      destructive: true,
      interrupt_safe: false,
    },
    {
      id: 'verify-boot',
      action: 'VerifyBoot',
      preconditions: ['Verified ROM partitions flashed cleanly'],
      postcondition: 'Device boots cleanly into newly installed ROM',
      on_failure: 'Return to bootloader and run stock recovery',
      needs_user: false,
      destructive: false,
      interrupt_safe: true,
    },
  ];
  return {
    plan: { codename: 'sim-device', steps },
    dry_run_journal: {
      entries: steps.flatMap((s) => [
        { step_id: s.id, phase: 'PreLogged', detail: `dry-run checked ${s.preconditions.length} precondition(s)` },
        { step_id: s.id, phase: 'PostVerified', detail: s.postcondition },
      ]),
    },
    consent_statement: REHEARSAL_CONSENT_STATEMENT,
  };
}

function buildOfflinePreviewRehearsalSingle(
  stepId: string,
  point: InterruptPoint | 'none',
  consent: boolean,
): RehearsalFaultCaseResult {
  if (!consent) {
    return {
      step_id: stepId,
      point: point === 'none' ? 'before_apply' : point,
      initial_status: 'ConsentRequired',
      final_status: 'ConsentRequired',
      recovered_to_stock: false,
      passed: true,
      summary: 'Refused destructive rehearsal without explicit S12 erasure consent.',
      journal: { entries: [] },
    };
  }
  const recovers =
    (point === 'apply_fails' || point === 'post_verify_fails') &&
    (stepId === 'flash-verified-rom' || stepId === 'verify-boot');
  const aborts =
    (point === 'apply_fails' || point === 'post_verify_fails') && !recovers;
  return {
    step_id: stepId,
    point: point === 'none' ? 'before_apply' : point,
    initial_status: point === 'before_apply' || point === 'after_apply_before_post_verify' ? 'Interrupted' : recovers ? 'RecoveredToStock' : aborts ? 'AbortedCleanly' : 'Completed',
    final_status: recovers ? 'RecoveredToStock' : aborts ? 'AbortedCleanly' : 'Completed',
    recovered_to_stock: recovers,
    passed: true,
    summary: recovers
      ? `Recovered to verified stock image at '${stepId}'.`
      : aborts
        ? `Aborted cleanly at '${stepId}' before any ROM write.`
        : `Completed all 5 steps (resumed cleanly after '${stepId}' interruption).`,
    journal: {
      entries: [
        { step_id: stepId, phase: 'PreLogged', detail: 'Preview journal pre-log' },
        { step_id: stepId, phase: recovers ? 'Recovered' : aborts ? 'Failed' : 'PostVerified', detail: 'Preview outcome' },
      ],
    },
  };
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

function buildOfflinePreviewArmorSuite(): SimArmorSuiteReport {
  const checks: SimArmorCheckResult[] = [
    {
      check_id: 'registry_trust_and_curve_armor',
      passed: true,
      summary:
        'Pinned Ed25519 trust policy accepted v5 bundle, rejected small-order identity key, and blocked version rollback.',
    },
    {
      check_id: 'vault_toctou_private_staging',
      passed: true,
      summary:
        'Verified regular file copied from open FD into read-only private stage and cleaned up on Drop.',
    },
    {
      check_id: 'executor_journal_replay_and_context_guard',
      passed: true,
      summary:
        'DryRunValidated cannot satisfy PostVerified and unanchored or mismatched journals refuse resume.',
    },
    {
      check_id: 'fail_closed_absent_region_and_arb',
      passed: true,
      summary:
        'Absent allowed_regions metadata and missing anti-rollback index both fail closed before planning.',
    },
    {
      check_id: 'opt_in_diagnostics_consent_and_scrub',
      passed: true,
      summary:
        'Opt-in consent stays fail-closed OFF by default and scrubs serials, keys, IPs, and OS user paths.',
    },
  ];
  return {
    checks,
    all_passed: true,
    internal_open_p0_p1_count: 0,
    external_audit_completed: false,
    hardware_tested_units: 0,
    summary:
      'v0.8 Armor security gates passed: 5/5 (0 open internal P0/P1; external audit & physical hardware pending).',
  };
}

function scrubPreviewDiagnosticText(
  raw: string,
  sensitiveTokens: string[] = [],
): { text: string; changed: boolean } {
  let cleaned = raw;
  for (const token of sensitiveTokens) {
    if (token.length >= 4) {
      cleaned = cleaned.split(token).join('[REDACTED]');
    }
  }
  cleaned = cleaned
    .replace(/\/home\/[^\s/]+/g, '[REDACTED_PATH]')
    .replace(/\/Users\/[^\s/]+/g, '[REDACTED_PATH]')
    .replace(/[A-Za-z]:\\Users\\[^\s\\]+/g, '[REDACTED_PATH]')
    .replace(/\b(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?\b/g, '[REDACTED_IP]');
  return { text: cleaned, changed: cleaned !== raw };
}

function buildOfflinePreviewDiagnostics(req: DiagnosticsRequest): OptInDiagnosticsDto {
  let scrubbed = false;
  const journal_entries = req.journal_entries.map((entry) => {
    const cleanDetail = scrubPreviewDiagnosticText(entry.detail, req.sensitive_tokens);
    if (cleanDetail.changed) {
      scrubbed = true;
    }
    return {
      step_id: entry.step_id,
      phase: entry.phase,
      detail: cleanDetail.text,
    };
  });
  const warnings = req.warnings.map((w) => {
    const cleanWarning = scrubPreviewDiagnosticText(w, req.sensitive_tokens);
    if (cleanWarning.changed) {
      scrubbed = true;
    }
    return cleanWarning.text;
  });

  const bundle: DiagnosticsBundle = {
    schema_version: 'rompilot.diagnostics.v1',
    app_version: req.app_version,
    opt_in_consented: true,
    offline_only: true,
    auto_upload: false,
    privacy_notice:
      'Opt-in offline diagnostic bundle only. Disabled by default; never uploaded automatically. Serials, IMEIs, MACs, IPs, accounts, pairing passcodes, unlock keys, and OS user paths are scrubbed before preview or export.',
    platform_label: req.platform_label,
    device_family: req.device_family,
    codename: req.codename,
    verdict_kind: req.verdict_kind,
    posture: req.posture,
    journal_entries,
    warnings,
    scrubbed,
  };
  const json = JSON.stringify(bundle, null, 2);
  const markdown = [
    '# RomPilot Opt-In Offline Diagnostics (`rompilot.diagnostics.v1`)',
    '',
    `- offline_only: ${bundle.offline_only}`,
    `- auto_upload: ${bundle.auto_upload}`,
    `- codename: ${bundle.codename}`,
    `- verdict_kind: ${bundle.verdict_kind}`,
    `- internal_open_p0_p1_count: ${bundle.posture.internal_open_p0_p1_count}`,
    `- external_audit_completed: ${bundle.posture.external_audit_completed}`,
    `- hardware_tested_units: ${bundle.posture.hardware_tested_units}`,
  ].join('\n');

  return { bundle, json, markdown };
}

function buildOfflinePreviewPublicBetaSuite(): SimPublicBetaSuiteReport {
  const per_family: Record<string, FamilyBetaStats> = {
    pixel: {
      opt_in_attempts: 34,
      clean_successes: 33,
      recovered_to_stock: 1,
      blocked_by_precondition: 0,
      unrecovered_failures: 0,
      interrupted_resumes: 2,
      hardware_attested_count: 0,
    },
    motorola: {
      opt_in_attempts: 33,
      clean_successes: 32,
      recovered_to_stock: 1,
      blocked_by_precondition: 0,
      unrecovered_failures: 0,
      interrupted_resumes: 2,
      hardware_attested_count: 0,
    },
    one_plus_global: {
      opt_in_attempts: 33,
      clean_successes: 32,
      recovered_to_stock: 1,
      blocked_by_precondition: 0,
      unrecovered_failures: 0,
      interrupted_resumes: 1,
      hardware_attested_count: 0,
    },
  };
  const ledger_report: BetaSuccessRateReport = {
    schema_version: 'rompilot.beta_ledger.v1',
    privacy_notice:
      'Public beta outcome counts & incident triage drafts are opt-in and offline-only. Unconsented runs are never recorded.',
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
    per_family,
    summary:
      'Opt-in records: 100 (97 clean, 3 recovered to stock, 0 precondition blocked, 0 unrecovered; clean rate 97.00% across executed runs; 0 hardware units, 100 simulator records).',
  };
  return {
    opt_in_requested: 100,
    ledger_report,
    unconsented_refusal_verified: true,
    incident_playbook_verified: true,
    p0_freeze_verified: true,
    all_passed: true,
    published_real_beta_count: 0,
    hardware_tested_units: 0,
    external_audit_completed: false,
    summary:
      'v0.9 Public Beta simulator passed 100/100 opt-in runs (97 clean, 3 recovered to stock, 0 unrecovered; clean rate 97.00%; 0 real hardware beta installs yet).',
  };
}

function buildOfflinePreviewIncidentTriage(req: IncidentTriageRequest): IncidentTriageReport {
  const cleanAppVersion = scrubPreviewDiagnosticText(req.app_version, req.sensitive_tokens);
  const cleanHostOs = scrubPreviewDiagnosticText(req.host_os, req.sensitive_tokens);
  const cleanFamily = scrubPreviewDiagnosticText(req.device_family, req.sensitive_tokens);
  const cleanCodename = scrubPreviewDiagnosticText(req.codename, req.sensitive_tokens);
  const cleanStep = scrubPreviewDiagnosticText(req.failing_step, req.sensitive_tokens);
  const cleanSymptom = scrubPreviewDiagnosticText(req.symptom, req.sensitive_tokens);
  const scrubbed =
    cleanAppVersion.changed ||
    cleanHostOs.changed ||
    cleanFamily.changed ||
    cleanCodename.changed ||
    cleanStep.changed ||
    cleanSymptom.changed;
  const freeze_recipe_recommended = req.severity === 'P0';
  const never_relock_bootloader_rule =
    'NEVER relock the bootloader while firmware or boot state is unhealthy (Safety Invariant S7).';
  const safe_recovery_steps: string[] = [];
  if (freeze_recipe_recommended) {
    safe_recovery_steps.push(
      'FREEZE RECOMMENDED (P0): Halt public-beta rollout for this recipe and check signing key revocation / min_bundle_version before retrying.',
    );
  }
  safe_recovery_steps.push(
    never_relock_bootloader_rule,
    'Stop ad-hoc commands; keep verified partition digests untouched (Invariants S3, S8).',
    'Recover using your verified Lifeline stock image on disk (Invariant S4) or official vendor rescue guide.',
  );

  const markdown = [
    `# RomPilot Incident Playbook Report (\`${req.severity}\`)`,
    '',
    '- schema_version: `rompilot.incident_report.v1`',
    '- offline_only: true',
    `- severity: ${req.severity}`,
    `- freeze_recipe_recommended: ${freeze_recipe_recommended}`,
    `- device_family: \`${cleanFamily.text}\``,
    `- codename: \`${cleanCodename.text}\``,
    `- failing_step: \`${cleanStep.text}\``,
    `- symptom: ${cleanSymptom.text}`,
    `- scrubbed: ${scrubbed}`,
    '',
    '## Immediate Safe Playbook Actions',
    ...safe_recovery_steps.map((s) => `- ${s}`),
  ].join('\n');

  const basePayload = {
    schema_version: 'rompilot.incident_report.v1',
    opt_in_consented: true,
    offline_only: true,
    severity: req.severity,
    freeze_recipe_recommended,
    never_relock_bootloader_rule,
    safe_recovery_steps,
    app_version: cleanAppVersion.text,
    host_os: cleanHostOs.text,
    device_family: cleanFamily.text,
    codename: cleanCodename.text,
    bootloader_unlocked: req.bootloader_unlocked,
    failing_step: cleanStep.text,
    symptom: cleanSymptom.text,
    scrubbed,
  };

  return {
    ...basePayload,
    summary: `Incident triage (${req.severity}, freeze_recipe=${freeze_recipe_recommended}): ${cleanFamily.text} / ${cleanCodename.text} at step '${cleanStep.text}' (offline redacted).`,
    markdown,
    json: JSON.stringify(basePayload, null, 2),
  };
}

function buildOfflinePreviewGaSuite(): SimGaReadinessReport {
  return {
    registry_report: {
      bundle_schema_version: 'rompilot.registry.v1',
      bundle_version: 10,
      key_id: 'sim-ga-registry-key',
      trust_tier: 'pinned_production_key',
      supported_format_major: 1,
      stable_format_version: '1.0.0',
      recipes_count: 2,
      versioned_recipes_count: 1,
      legacy_unversioned_recipes_count: 1,
      experimental_recipes_count: 2,
      attested_recipes_count: 0,
      backwards_compatible: true,
      summary:
        'Verified rompilot.registry.v1 bundle v10 (2 recipes: 1 tagged v1.x, 1 legacy-compatible, 0 hardware-attested).',
    },
    verified_update_plan: {
      schema_version: 'rompilot.update.v1',
      key_id: 'sim-ga-updater-key',
      trust_tier: 'pinned_production_key',
      channel: 'stable',
      app_version: '1.0.0',
      manifest_version: 5,
      issued_at: '2026-12-15T00:00:00Z',
      expires_at: '2028-01-01T00:00:00Z',
      release_notes_url: 'https://github.com/virtual-atharvv/RomPilot/releases/tag/v1.0.0',
      summary: 'RomPilot v1.0.0 GA with frozen registry format and signed updater.',
      artifact: {
        platform: 'linux',
        filename: 'RomPilot_1.0.0_amd64.AppImage',
        url: 'https://github.com/virtual-atharvv/RomPilot/releases/download/v1.0.0/RomPilot_1.0.0_amd64.AppImage',
        sha256: 'd'.repeat(64),
        bytes: 44,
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
      blocking_reasons: [
        'Physical hardware beta gate incomplete: 0/100 real opt-in units tested.',
        'Independent external human security audit of executor & trust path is pending.',
        'Maintainer release signing & notarisation secrets (APPLE_*, WINDOWS_*, ROMPILOT_RELEASE_SIGNING_KEY) are not configured in this environment.',
      ],
      summary:
        'v1.0 GA software gates PASSED (registry 1.0.0, signed updater verified, 0 unrecovered bricks across 100 beta window runs); production GA remains BLOCKED on physical hardware (0/100 units), external audit (false), and signing secrets (false).',
    },
    checks: [
      {
        id: 'registry-v1-compat',
        passed: true,
        detail:
          'Verified rompilot.registry.v1 mixed 1.0.0 + legacy v0.x bundle and rejected breaking 2.0.0 schema.',
      },
      {
        id: 'signed-updater-stage',
        passed: true,
        detail:
          'Verified domain-separated Ed25519 manifest, resumed chunked download, SHA-256 check, and 0700 TOCTOU stage.',
      },
      {
        id: 'updater-adversarial',
        passed: true,
        detail:
          'Rejected tampered payload, revoked key, SemVer downgrade, Beta channel leak, expired manifest, HTTP URL, and cross-domain bundle.',
      },
      {
        id: 'beta-zero-brick-gate',
        passed: true,
        detail:
          'Passed 100/100 simulator beta runs with 0 unrecovered bricks, failed closed on injected brick, and preserved hardware_tested_units == 0.',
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
    summary:
      'v1.0 GA simulator checks 4/4 passed (registry 1.0.0 + updater Ed25519/SHA-256 + 100-run zero-brick gate); production_ga_ready: false (0/100 real beta units tested, external audit pending).',
  };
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

  const [rehearsalPlanDto, setRehearsalPlanDto] = useState<SimRehearsalPlanDto | null>(null);
  const [rehearsalConsent, setRehearsalConsent] = useState(false);
  const [rehearsalStepId, setRehearsalStepId] = useState('flash-verified-rom');
  const [rehearsalFaultPoint, setRehearsalFaultPoint] = useState<InterruptPoint | 'none'>('before_apply');
  const [rehearsalResult, setRehearsalResult] = useState<RehearsalFaultCaseResult | null>(null);
  const [rehearsalMatrix, setRehearsalMatrix] = useState<SimRehearsalMatrixReport | null>(null);
  const [rehearsalError, setRehearsalError] = useState<string | null>(null);
  const [isRehearsalBusy, setIsRehearsalBusy] = useState(false);

  const [lifelineUsbSnapshot, setLifelineUsbSnapshot] = useState<SimUsbFastbootSnapshot | null>(
    null,
  );
  const [lifelineConsent, setLifelineConsent] = useState(false);
  const [lifelineInjectDrop, setLifelineInjectDrop] = useState(false);
  const [lifelineRunResult, setLifelineRunResult] = useState<SimLifelineRunResult | null>(null);
  const [lifelineSuite, setLifelineSuite] = useState<SimLifelineSuiteReport | null>(null);
  const [lifelineError, setLifelineError] = useState<string | null>(null);
  const [isLifelineBusy, setIsLifelineBusy] = useState(false);

  const [ffConsent, setFfConsent] = useState(false);
  const [ffUnlockConfirmed, setFfUnlockConfirmed] = useState(false);
  const [ffFault, setFfFault] = useState<SimFirstFlightFault>('none');
  const [ffResult, setFfResult] = useState<SimFirstFlightRunResult | null>(null);
  const [ffSuite, setFfSuite] = useState<SimFirstFlightSuiteReport | null>(null);
  const [ffError, setFfError] = useState<string | null>(null);
  const [isFfBusy, setIsFfBusy] = useState(false);

  const [fleetFamily, setFleetFamily] = useState<DeviceFamily>('pixel');
  const [fleetCarrierBlock, setFleetCarrierBlock] = useState(false);
  const [fleetFault, setFleetFault] = useState<SimFirstFlightFault>('none');
  const [fleetResult, setFleetResult] = useState<SimFleetFamilyGateResult | null>(null);
  const [fleetSuite, setFleetSuite] = useState<SimFleetSuiteReport | null>(null);
  const [fleetError, setFleetError] = useState<string | null>(null);
  const [isFleetBusy, setIsFleetBusy] = useState(false);

  const [armorReport, setArmorReport] = useState<SimArmorSuiteReport | null>(null);
  const [armorError, setArmorError] = useState<string | null>(null);
  const [isArmorBusy, setIsArmorBusy] = useState(false);

  const [diagOptInConsent, setDiagOptInConsent] = useState(false);
  const [diagTab, setDiagTab] = useState<ExportTab>('json');
  const [diagBundleDto, setDiagBundleDto] = useState<OptInDiagnosticsDto | null>(null);
  const [diagError, setDiagError] = useState<string | null>(null);
  const [diagStatus, setDiagStatus] = useState<string | null>(null);
  const [isDiagBusy, setIsDiagBusy] = useState(false);

  const [locale, setLocale] = useState<UiLocale>('en');
  useEffect(() => {
    document.documentElement.lang = locale;
  }, [locale]);

  const [betaSuite, setBetaSuite] = useState<SimPublicBetaSuiteReport | null>(null);
  const [betaError, setBetaError] = useState<string | null>(null);
  const [isBetaBusy, setIsBetaBusy] = useState(false);

  const [incidentOptInConsent, setIncidentOptInConsent] = useState(false);
  const [incidentSeverity, setIncidentSeverity] = useState<IncidentSeverity>('P0');
  const [incidentFamily, setIncidentFamily] = useState<DeviceFamily>('pixel');
  const [incidentCodename, setIncidentCodename] = useState('sim-pixel-fleet');
  const [incidentStep, setIncidentStep] = useState('verify_boot');
  const [incidentSymptom, setIncidentSymptom] = useState('');
  const [incidentReport, setIncidentReport] = useState<IncidentTriageReport | null>(null);
  const [incidentError, setIncidentError] = useState<string | null>(null);
  const [incidentStatus, setIncidentStatus] = useState<string | null>(null);
  const [isIncidentBusy, setIsIncidentBusy] = useState(false);

  const [gaSuite, setGaSuite] = useState<SimGaReadinessReport | null>(null);
  const [gaError, setGaError] = useState<string | null>(null);
  const [isGaBusy, setIsGaBusy] = useState(false);

  const [gaManifestInput, setGaManifestInput] = useState('');
  const [gaKeyInput, setGaKeyInput] = useState('');
  const [gaUpdatePlan, setGaUpdatePlan] = useState<VerifiedUpdatePlan | null>(null);
  const [gaRegistryCompat, setGaRegistryCompat] = useState<RegistryCompatibilityReport | null>(null);
  const [gaVerifierError, setGaVerifierError] = useState<string | null>(null);
  const [isGaVerifying, setIsGaVerifying] = useState(false);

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
    setRehearsalPlanDto(null);
    setRehearsalResult(null);
    setRehearsalMatrix(null);
    setRehearsalError(null);
    setLifelineUsbSnapshot(null);
    setLifelineRunResult(null);
    setLifelineSuite(null);
    setLifelineError(null);
    setFfResult(null);
    setFfSuite(null);
    setFfError(null);
    setFleetResult(null);
    setFleetSuite(null);
    setFleetError(null);
    setArmorReport(null);
    setArmorError(null);
    setDiagOptInConsent(false);
    setDiagBundleDto(null);
    setDiagError(null);
    setDiagStatus(null);
    setBetaSuite(null);
    setBetaError(null);
    setIncidentOptInConsent(false);
    setIncidentReport(null);
    setIncidentError(null);
    setIncidentStatus(null);
    setGaSuite(null);
    setGaError(null);
    setGaUpdatePlan(null);
    setGaRegistryCompat(null);
    setGaVerifierError(null);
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
          trust_tier: scenario === 'unverified_registry' ? null : 'CustomKeyUnpinned',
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

  async function handleBuildRehearsalPlan() {
    setIsRehearsalBusy(true);
    setRehearsalError(null);

    if (!hasTauriRuntime()) {
      setRehearsalPlanDto(buildOfflinePreviewPlan());
      setIsRehearsalBusy(false);
      return;
    }

    try {
      const dto = await invoke<SimRehearsalPlanDto>('build_sim_rehearsal_plan', {
        alreadyUnlocked: false,
      });
      setRehearsalPlanDto(dto);
    } catch (error: unknown) {
      setRehearsalPlanDto(null);
      setRehearsalError(`Dry-run plan failed: ${toErrorMessage(error)}`);
    } finally {
      setIsRehearsalBusy(false);
    }
  }

  async function handleRunSingleRehearsal() {
    setIsRehearsalBusy(true);
    setRehearsalError(null);

    if (!hasTauriRuntime()) {
      setRehearsalResult(
        buildOfflinePreviewRehearsalSingle(rehearsalStepId, rehearsalFaultPoint, rehearsalConsent),
      );
      setIsRehearsalBusy(false);
      return;
    }

    try {
      const res = await invoke<RehearsalFaultCaseResult>('run_sim_rehearsal_single', {
        alreadyUnlocked: false,
        injectStepId: rehearsalFaultPoint === 'none' ? null : rehearsalStepId,
        injectPoint: rehearsalFaultPoint === 'none' ? null : rehearsalFaultPoint,
        erasureConsentGranted: rehearsalConsent,
      });
      setRehearsalResult(res);
    } catch (error: unknown) {
      setRehearsalResult(null);
      setRehearsalError(`Rehearsal run failed: ${toErrorMessage(error)}`);
    } finally {
      setIsRehearsalBusy(false);
    }
  }

  async function handleRunRehearsalMatrix() {
    setIsRehearsalBusy(true);
    setRehearsalError(null);

    if (!hasTauriRuntime()) {
      const steps = buildOfflinePreviewPlan().plan.steps;
      const points: InterruptPoint[] = [
        'before_apply',
        'after_apply_before_post_verify',
        'apply_fails',
        'post_verify_fails',
      ];
      const cases = steps.flatMap((s) =>
        points.map((pt) => buildOfflinePreviewRehearsalSingle(s.id, pt, true)),
      );
      setRehearsalMatrix({
        total_cases: cases.length,
        passed_cases: cases.length,
        all_passed: true,
        consent_gate_verified: true,
        cases,
      });
      setIsRehearsalBusy(false);
      return;
    }

    try {
      const report = await invoke<SimRehearsalMatrixReport>('run_sim_rehearsal_matrix');
      setRehearsalMatrix(report);
    } catch (error: unknown) {
      setRehearsalMatrix(null);
      setRehearsalError(`Rehearsal matrix failed: ${toErrorMessage(error)}`);
    } finally {
      setIsRehearsalBusy(false);
    }
  }

  async function handleInspectUsbFastboot() {
    setIsLifelineBusy(true);
    setLifelineError(null);

    if (!hasTauriRuntime()) {
      setLifelineUsbSnapshot(
        useSimulator
          ? buildOfflinePreviewLifelineSnapshot()
          : {
              devices: [],
              probe: null,
              note: 'Live USB fastboot inspection requires the Tauri desktop runtime.',
            },
      );
      setIsLifelineBusy(false);
      return;
    }

    try {
      const snapshot = await invoke<SimUsbFastbootSnapshot>('inspect_usb_fastboot_devices', {
        useSimulator,
      });
      setLifelineUsbSnapshot(snapshot);
    } catch (error: unknown) {
      setLifelineUsbSnapshot(null);
      setLifelineError(`USB fastboot inspection failed: ${toErrorMessage(error)}`);
    } finally {
      setIsLifelineBusy(false);
    }
  }

  async function handleRunLifelineSingle(dryRun: boolean) {
    setIsLifelineBusy(true);
    setLifelineError(null);

    if (!hasTauriRuntime()) {
      setLifelineRunResult(
        buildOfflinePreviewLifelineSingle(1, dryRun, lifelineInjectDrop, lifelineConsent),
      );
      setIsLifelineBusy(false);
      return;
    }

    try {
      const res = await invoke<SimLifelineRunResult>('run_sim_lifeline_single', {
        dryRun,
        injectUsbDrop: dryRun ? false : lifelineInjectDrop,
        erasureConsentGranted: lifelineConsent,
      });
      setLifelineRunResult(res);
    } catch (error: unknown) {
      setLifelineRunResult(null);
      setLifelineError(`Lifeline run failed: ${toErrorMessage(error)}`);
    } finally {
      setIsLifelineBusy(false);
    }
  }

  async function handleRunLifelineSuite() {
    setIsLifelineBusy(true);
    setLifelineError(null);

    if (!hasTauriRuntime()) {
      const runs = [1, 2, 3, 4, 5].map((idx) =>
        buildOfflinePreviewLifelineSingle(idx, false, false, true),
      );
      setLifelineSuite({
        runs_requested: 5,
        consecutive_passed: 5,
        dry_run_verified: true,
        consent_gate_verified: true,
        disconnect_resume_verified: true,
        all_passed: true,
        runs,
      });
      setIsLifelineBusy(false);
      return;
    }

    try {
      const suite = await invoke<SimLifelineSuiteReport>('run_sim_lifeline_suite', { runs: 5 });
      setLifelineSuite(suite);
    } catch (error: unknown) {
      setLifelineSuite(null);
      setLifelineError(`Lifeline 5-run suite failed: ${toErrorMessage(error)}`);
    } finally {
      setIsLifelineBusy(false);
    }
  }

  async function handleRunFirstFlightSingle(dryRun: boolean) {
    setIsFfBusy(true);
    setFfError(null);

    if (!hasTauriRuntime()) {
      setFfResult(
        buildOfflinePreviewFirstFlightSingle(1, dryRun, ffFault, ffConsent, ffUnlockConfirmed),
      );
      setIsFfBusy(false);
      return;
    }

    try {
      const res = await invoke<SimFirstFlightRunResult>('run_sim_first_flight_single', {
        dryRun,
        startLocked: true,
        injectFault: dryRun ? 'none' : ffFault,
        erasureConsentGranted: ffConsent,
        unlockConfirmedOnDevice: ffUnlockConfirmed,
      });
      setFfResult(res);
    } catch (error: unknown) {
      setFfResult(null);
      setFfError(`First Flight run failed: ${toErrorMessage(error)}`);
    } finally {
      setIsFfBusy(false);
    }
  }

  async function handleRunFirstFlightSuite() {
    setIsFfBusy(true);
    setFfError(null);

    if (!hasTauriRuntime()) {
      const runs = Array.from({ length: 20 }, (_, i) =>
        buildOfflinePreviewFirstFlightSingle(i + 1, false, 'none', true, true),
      );
      setFfSuite({
        installs_requested: 20,
        consecutive_passed: 20,
        unrecovered_failures: 0,
        dry_run_verified: true,
        consent_gate_verified: true,
        oem_guidance_verified: true,
        disconnect_resume_verified: true,
        boot_failure_rollback_verified: true,
        all_passed: true,
        runs,
      });
      setIsFfBusy(false);
      return;
    }

    try {
      const suite = await invoke<SimFirstFlightSuiteReport>('run_sim_first_flight_suite', {
        installs: 20,
      });
      setFfSuite(suite);
    } catch (error: unknown) {
      setFfSuite(null);
      setFfError(`First Flight 20-install suite failed: ${toErrorMessage(error)}`);
    } finally {
      setIsFfBusy(false);
    }
  }

  async function handleRunFleetFamily(dryRun: boolean) {
    setIsFleetBusy(true);
    setFleetError(null);

    const faultArg: SimFirstFlightFault = dryRun ? 'none' : fleetFault;

    if (!hasTauriRuntime()) {
      setFleetResult(
        buildOfflinePreviewFleetFamily(fleetFamily, dryRun, fleetCarrierBlock, faultArg),
      );
      setIsFleetBusy(false);
      return;
    }

    try {
      const res = await invoke<SimFleetFamilyGateResult>('run_sim_fleet_family', {
        family: fleetFamily,
        dryRun,
        testCarrierBlock: fleetCarrierBlock,
        injectFault: faultArg,
      });
      setFleetResult(res);
    } catch (error: unknown) {
      setFleetResult(null);
      setFleetError(`Fleet family gate failed: ${toErrorMessage(error)}`);
    } finally {
      setIsFleetBusy(false);
    }
  }

  async function handleRunFleetSuite() {
    setIsFleetBusy(true);
    setFleetError(null);

    if (!hasTauriRuntime()) {
      setFleetSuite(buildOfflinePreviewFleetSuite());
      setIsFleetBusy(false);
      return;
    }

    try {
      const report = await invoke<SimFleetSuiteReport>('run_sim_fleet_suite');
      setFleetSuite(report);
    } catch (error: unknown) {
      setFleetSuite(null);
      setFleetError(`Fleet 3-family suite failed: ${toErrorMessage(error)}`);
    } finally {
      setIsFleetBusy(false);
    }
  }

  async function handleRunArmorSuite() {
    setIsArmorBusy(true);
    setArmorError(null);

    if (!hasTauriRuntime()) {
      setArmorReport(buildOfflinePreviewArmorSuite());
      setIsArmorBusy(false);
      return;
    }

    try {
      const report = await invoke<SimArmorSuiteReport>('run_sim_armor_suite');
      setArmorReport(report);
    } catch (error: unknown) {
      setArmorReport(null);
      setArmorError(`v0.8 Armor suite failed: ${toErrorMessage(error)}`);
    } finally {
      setIsArmorBusy(false);
    }
  }

  async function handlePreviewOptInDiagnostics() {
    setDiagStatus(null);
    if (!diagOptInConsent) {
      setDiagBundleDto(null);
      setDiagError(
        'Opt-in consent is OFF by default. Enable explicit consent above before generating an offline diagnostics bundle.',
      );
      return;
    }

    setIsDiagBusy(true);
    setDiagError(null);

    const request: DiagnosticsRequest = {
      consent: { opt_in_consented: true },
      app_version: '0.0.1',
      platform_label:
        typeof navigator !== 'undefined' && navigator.platform ? navigator.platform : 'desktop',
      device_family: fleetResult ? fleetResult.family : 'unselected',
      codename: scanResult?.data.report.profile.codename ?? 'none',
      verdict_kind: oracleView?.dto.assessment.verdict_kind ?? 'UnknownDevice',
      posture: {
        registry_trust_anchored: true,
        toctou_staging_enforced: true,
        dry_run_replay_blocked: true,
        external_audit_completed: armorReport?.external_audit_completed ?? false,
        internal_open_p0_p1_count: armorReport?.internal_open_p0_p1_count ?? 0,
        hardware_tested_units: armorReport?.hardware_tested_units ?? 0,
      },
      journal_entries: (lifelineRunResult?.journal.entries ?? ffResult?.journal.entries ?? []).map(
        (entry) => ({
          step_id: entry.step_id,
          phase: entry.phase,
          detail: entry.detail,
        }),
      ),
      warnings: scanResult ? [...scanResult.data.report.warnings] : [],
      sensitive_tokens: Array.from(
        new Set(
          [selectedTarget, pairingEndpoint, connectEndpoint]
            .map((value) => value.trim())
            .filter((value) => value.length >= 4 && value !== '[REDACTED]'),
        ),
      ),
    };

    if (!hasTauriRuntime()) {
      setDiagBundleDto(buildOfflinePreviewDiagnostics(request));
      setIsDiagBusy(false);
      return;
    }

    try {
      const dto = await invoke<OptInDiagnosticsDto>('export_opt_in_diagnostics', { request });
      setDiagBundleDto(dto);
    } catch (error: unknown) {
      setDiagBundleDto(null);
      setDiagError(`Diagnostics bundle failed: ${toErrorMessage(error)}`);
    } finally {
      setIsDiagBusy(false);
    }
  }

  function handleDownloadDiagnosticsJson() {
    if (!diagBundleDto) {
      return;
    }
    try {
      triggerFileDownload(
        'rompilot-opt-in-diagnostics.json',
        diagBundleDto.json,
        'application/json;charset=utf-8',
      );
      setDiagStatus('Downloaded rompilot-opt-in-diagnostics.json (offline redacted).');
    } catch (error: unknown) {
      setDiagStatus(`Diagnostics JSON download failed: ${toErrorMessage(error)}`);
    }
  }

  function handleDownloadDiagnosticsMarkdown() {
    if (!diagBundleDto) {
      return;
    }
    try {
      triggerFileDownload(
        'rompilot-opt-in-diagnostics.md',
        diagBundleDto.markdown,
        'text/markdown;charset=utf-8',
      );
      setDiagStatus('Downloaded rompilot-opt-in-diagnostics.md (offline redacted).');
    } catch (error: unknown) {
      setDiagStatus(`Diagnostics Markdown download failed: ${toErrorMessage(error)}`);
    }
  }

  async function handleCopyDiagnostics() {
    if (!diagBundleDto) {
      return;
    }
    const content = diagTab === 'json' ? diagBundleDto.json : diagBundleDto.markdown;
    try {
      await navigator.clipboard?.writeText(content);
      setDiagStatus(`Copied ${diagTab.toUpperCase()} diagnostics bundle to clipboard (offline redacted).`);
    } catch (error: unknown) {
      setDiagStatus(`Diagnostics copy failed: ${toErrorMessage(error)}`);
    }
  }

  async function handleRunPublicBetaSuite() {
    setIsBetaBusy(true);
    setBetaError(null);

    if (!hasTauriRuntime()) {
      setBetaSuite(buildOfflinePreviewPublicBetaSuite());
      setIsBetaBusy(false);
      return;
    }

    try {
      const report = await invoke<SimPublicBetaSuiteReport>('run_sim_public_beta_suite', {
        optInInstalls: 100,
      });
      setBetaSuite(report);
    } catch (error: unknown) {
      setBetaSuite(null);
      setBetaError(`v0.9 Public Beta simulator failed: ${toErrorMessage(error)}`);
    } finally {
      setIsBetaBusy(false);
    }
  }

  async function handleBuildIncidentReport() {
    setIncidentStatus(null);
    if (!incidentOptInConsent) {
      setIncidentReport(null);
      setIncidentError(t(locale, 'incidentConsentRequiredError'));
      return;
    }

    setIsIncidentBusy(true);
    setIncidentError(null);

    const sensitiveTokens = Array.from(
      new Set(
        [selectedTarget, pairingEndpoint, connectEndpoint]
          .map((value) => value.trim())
          .filter((value) => value.length >= 4 && value !== '[REDACTED]'),
      ),
    );
    const request: IncidentTriageRequest = {
      opt_in_consented: true,
      severity: incidentSeverity,
      app_version: '0.0.1',
      host_os:
        typeof navigator !== 'undefined' && navigator.platform ? navigator.platform : 'desktop',
      device_family: incidentFamily,
      codename: incidentCodename.trim() || 'unknown-device',
      bootloader_unlocked: scanResult?.data.report.profile.bootloader_unlocked ?? null,
      failing_step: incidentStep.trim() || 'verify_boot',
      symptom:
        incidentSymptom.trim() || 'Device stopped during verification step; awaiting Lifeline recovery.',
      sensitive_tokens: sensitiveTokens,
    };

    if (!hasTauriRuntime()) {
      setIncidentReport(buildOfflinePreviewIncidentTriage(request));
      setIsIncidentBusy(false);
      return;
    }

    try {
      const report = await invoke<IncidentTriageReport>('generate_incident_triage_report', {
        request,
      });
      setIncidentReport(report);
    } catch (error: unknown) {
      setIncidentReport(null);
      setIncidentError(`Incident report failed: ${toErrorMessage(error)}`);
    } finally {
      setIsIncidentBusy(false);
    }
  }

  function handleDownloadIncidentMarkdown() {
    if (!incidentReport) {
      return;
    }
    try {
      triggerFileDownload(
        'rompilot-incident-playbook.md',
        incidentReport.markdown,
        'text/markdown;charset=utf-8',
      );
      setIncidentStatus('Downloaded rompilot-incident-playbook.md (offline redacted).');
    } catch (error: unknown) {
      setIncidentStatus(`Incident download failed: ${toErrorMessage(error)}`);
    }
  }

  async function handleCopyIncidentMarkdown() {
    if (!incidentReport) {
      return;
    }
    try {
      await navigator.clipboard?.writeText(incidentReport.markdown);
      setIncidentStatus('Copied redacted Incident Playbook Markdown to clipboard.');
    } catch (error: unknown) {
      setIncidentStatus(`Incident copy failed: ${toErrorMessage(error)}`);
    }
  }

  async function handleRunGaReadinessSuite() {
    setIsGaBusy(true);
    setGaError(null);

    if (!hasTauriRuntime()) {
      setGaSuite(buildOfflinePreviewGaSuite());
      setIsGaBusy(false);
      return;
    }

    try {
      const report = await invoke<SimGaReadinessReport>('run_sim_ga_readiness_suite');
      setGaSuite(report);
    } catch (error: unknown) {
      setGaSuite(null);
      setGaError(`v1.0 GA readiness suite failed: ${toErrorMessage(error)}`);
    } finally {
      setIsGaBusy(false);
    }
  }

  async function handleVerifyUpdateManifest() {
    setGaVerifierError(null);
    setGaUpdatePlan(null);
    setGaRegistryCompat(null);

    const manifestJson = gaManifestInput.trim();
    const keyHex = gaKeyInput.trim();
    if (!manifestJson || !keyHex) {
      setGaVerifierError('Both signed update manifest JSON and verifying key hex are required.');
      return;
    }
    if (!hasTauriRuntime()) {
      setGaVerifierError(
        'Ed25519 update signature & SemVer verification requires the Tauri desktop runtime.',
      );
      return;
    }

    setIsGaVerifying(true);
    try {
      const plan = await invoke<VerifiedUpdatePlan>('verify_signed_update_manifest', {
        manifestJson,
        verifyingKeyHex: keyHex,
      });
      setGaUpdatePlan(plan);
    } catch (error: unknown) {
      setGaVerifierError(`Update manifest refused (fail-closed): ${toErrorMessage(error)}`);
    } finally {
      setIsGaVerifying(false);
    }
  }

  async function handleCheckRegistryCompat() {
    setGaVerifierError(null);
    setGaRegistryCompat(null);
    setGaUpdatePlan(null);

    const bundleJson = gaManifestInput.trim();
    const keyHex = gaKeyInput.trim();
    if (!bundleJson || !keyHex) {
      setGaVerifierError('Both signed registry bundle JSON and verifying key hex are required.');
      return;
    }
    if (!hasTauriRuntime()) {
      setGaVerifierError(
        'Registry 1.0.0 signature & schema compatibility verification requires the Tauri desktop runtime.',
      );
      return;
    }

    setIsGaVerifying(true);
    try {
      const compat = await invoke<RegistryCompatibilityReport>(
        'check_registry_format_compatibility',
        {
          bundleJson,
          verifyingKeyHex: keyHex,
        },
      );
      setGaRegistryCompat(compat);
    } catch (error: unknown) {
      setGaVerifierError(`Registry bundle refused (fail-closed): ${toErrorMessage(error)}`);
    } finally {
      setIsGaVerifying(false);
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
          <p className="subtitle">{t(locale, 'appSubtitle')}</p>
        </div>
        <div className="header-badges">
          <span className="badge">v0.1 Scout — Read-Only Discovery</span>
          <span className="badge">v0.2 Oracle — Signed Registry &amp; Why</span>
          <span className="badge">v0.3 Vault — Verified Artifacts &amp; Backup</span>
          <span className="badge">v0.4 Rehearsal — Journal &amp; Fault Injection</span>
          <span className="badge">v0.5 Lifeline — USB Transport &amp; Recovery</span>
          <span className="badge">v0.6 First Flight — Guided Unlock &amp; ROM</span>
          <span className="badge">v0.7 Fleet — Multi-Family Gates</span>
          <span className="badge">v0.8 Armor — Threat Model &amp; Signing</span>
          <span className="badge">v0.9 Public Beta — EN / हिन्दी &amp; Playbook</span>
        </div>
        <div className="mode-bar" role="group" aria-label={t(locale, 'languageLabel')}>
          <span className="mode-label">{t(locale, 'languageLabel')}</span>
          <button
            type="button"
            className={locale === 'en' ? 'mode-button mode-button-active' : 'mode-button'}
            aria-pressed={locale === 'en'}
            onClick={() => setLocale('en')}
          >
            {t(locale, 'languageEnglish')}
          </button>
          <button
            type="button"
            className={locale === 'hi' ? 'mode-button mode-button-active' : 'mode-button'}
            aria-pressed={locale === 'hi'}
            onClick={() => setLocale('hi')}
          >
            {t(locale, 'languageHindi')}
          </button>
        </div>
      </header>

      <section className="card" aria-labelledby="scout-limits-heading">
        <h2 id="scout-limits-heading">{t(locale, 'scoutLimitsHeading')}</h2>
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
          <span className="mode-label">{t(locale, 'activeModeLabel')}</span>
          <button
            type="button"
            className={useSimulator ? 'mode-button mode-button-active' : 'mode-button'}
            aria-pressed={useSimulator}
            onClick={() => switchRuntimeMode('simulator')}
          >
            {t(locale, 'modeSimulator')}
          </button>
          <button
            type="button"
            className={!useSimulator ? 'mode-button mode-button-active' : 'mode-button'}
            aria-pressed={!useSimulator}
            onClick={() => switchRuntimeMode('live')}
          >
            {t(locale, 'modeLive')}
          </button>
        </div>
        {!useSimulator && <p className="notice notice-preview">{t(locale, 'liveModeNoticePrefix')}</p>}
      </section>

      <section className="card" aria-labelledby="pairing-heading">
        <h2 id="pairing-heading">{t(locale, 'pairingHeading')}</h2>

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
        <h2 id="discovery-heading">{t(locale, 'discoveryHeading')}</h2>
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
        <h2 id="report-heading">{t(locale, 'reportHeading')}</h2>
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
        <h2 id="oracle-heading">{t(locale, 'oracleHeading')}</h2>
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
                  {oracleView.dto.trust_tier && (
                    <span className="pill">
                      Trust Tier:{' '}
                      {oracleView.dto.trust_tier === 'PinnedProductionKey'
                        ? 'Pinned Production Key'
                        : 'Custom Key (Unpinned)'}
                    </span>
                  )}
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
        <h2 id="vault-heading">{t(locale, 'vaultHeading')}</h2>
        <p className="notice notice-preview">{t(locale, 'vaultBackupNotice')}</p>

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

      {useSimulator && (
        <section className="card" aria-labelledby="rehearsal-heading">
          <h2 id="rehearsal-heading">{t(locale, 'rehearsalHeading')}</h2>
          <p className="panel-hint">
            Simulator-only flash planning, atomic execution journaling, S12 erasure consent gating,
            and step-by-step interruption/recovery verification. Zero real hardware is touched.
          </p>

          <label className="notice notice-preview" style={{ display: 'flex', gap: '0.6rem', alignItems: 'flex-start', cursor: 'pointer' }}>
            <input
              type="checkbox"
              checked={rehearsalConsent}
              onChange={(e) => setRehearsalConsent(e.target.checked)}
            />
            <span>{t(locale, 'rehearsalConsent')}</span>
          </label>

          <div className="oracle-grid" style={{ marginTop: '0.9rem' }}>
            <div className="pairing-panel">
              <h3>Single-Step Fault Rehearsal</h3>
              <label className="field-label" htmlFor="rehearsal-step-select">
                Target Plan Step
                <select
                  id="rehearsal-step-select"
                  className="text-input"
                  value={rehearsalStepId}
                  onChange={(e) => setRehearsalStepId(e.target.value)}
                >
                  <option value="preflight">preflight (VerifyPreflight)</option>
                  <option value="verify-stock-restore">verify-stock-restore (VerifyStockRestore)</option>
                  <option value="unlock-confirm">unlock-confirm (RequireUserUnlockConfirm)</option>
                  <option value="flash-verified-rom">flash-verified-rom (FlashVerifiedRom)</option>
                  <option value="verify-boot">verify-boot (VerifyBoot)</option>
                </select>
              </label>
              <label className="field-label" htmlFor="rehearsal-fault-select" style={{ marginTop: '0.65rem' }}>
                Interruption / Fault Injection Point
                <select
                  id="rehearsal-fault-select"
                  className="text-input"
                  value={rehearsalFaultPoint}
                  onChange={(e) => setRehearsalFaultPoint(e.target.value as InterruptPoint | 'none')}
                >
                  <option value="none">None (clean full run)</option>
                  <option value="before_apply">Interrupt Before Apply (resume)</option>
                  <option value="after_apply_before_post_verify">Interrupt After Apply (resume)</option>
                  <option value="apply_fails">Fault During Apply (abort / recover)</option>
                  <option value="post_verify_fails">Fault During Post-Verify (abort / recover)</option>
                </select>
              </label>
              <div className="actions-row" style={{ marginTop: '0.75rem' }}>
                <button
                  type="button"
                  className="secondary-button"
                  onClick={handleBuildRehearsalPlan}
                  disabled={isRehearsalBusy}
                >
                  Build Dry-Run Plan
                </button>
                <button
                  type="button"
                  className="primary-button"
                  onClick={handleRunSingleRehearsal}
                  disabled={isRehearsalBusy}
                >
                  Run Rehearsal
                </button>
              </div>
            </div>

            <div className="pairing-panel">
              <h3>Exhaustive Every-Step Matrix</h3>
              <p className="panel-hint">
                Interrupts and faults every step across the 5-step plan (20 cases + S12 consent
                gate) to confirm every path resumes or lands in stock recovery.
              </p>
              <div className="actions-row">
                <button
                  type="button"
                  className="primary-button"
                  onClick={handleRunRehearsalMatrix}
                  disabled={isRehearsalBusy}
                >
                  Run Full Fault Matrix
                </button>
              </div>
            </div>
          </div>

          <div aria-live="polite">
            {rehearsalError && (
              <p className="notice notice-error" role="alert">
                {rehearsalError}
              </p>
            )}

            {rehearsalPlanDto && (
              <div className="subblock">
                <h3>
                  Dry-Run Plan for {rehearsalPlanDto.plan.codename} (
                  {rehearsalPlanDto.plan.steps.length} steps)
                </h3>
                <ul className="evidence-list">
                  {rehearsalPlanDto.plan.steps.map((step) => (
                    <li key={step.id}>
                      <strong>{step.id}</strong> ({step.action}) · destructive:{' '}
                      {step.destructive ? 'yes' : 'no'} · interrupt_safe:{' '}
                      {step.interrupt_safe ? 'yes' : 'no'} · on_failure: {step.on_failure}
                    </li>
                  ))}
                </ul>
              </div>
            )}

            {rehearsalResult && (
              <div
                className={
                  rehearsalResult.passed
                    ? 'verdict-banner verdict-banner--supported'
                    : 'verdict-banner verdict-banner--unknown'
                }
              >
                <div className="pills-row" style={{ marginTop: 0 }}>
                  <span className="pill">Step: {rehearsalResult.step_id}</span>
                  <span className="pill">Final Outcome: {rehearsalResult.final_status}</span>
                  <span className="pill">
                    Recovered to Stock: {rehearsalResult.recovered_to_stock ? 'Yes' : 'No'}
                  </span>
                </div>
                <h3 className="verdict-headline">{rehearsalResult.summary}</h3>
                {rehearsalResult.journal.entries.length > 0 && (
                  <ul className="evidence-list">
                    {rehearsalResult.journal.entries.map((entry, idx) => (
                      <li key={`${entry.step_id}-${entry.phase}-${idx}`}>
                        <code>
                          {entry.step_id} [{entry.phase}]
                        </code>{' '}
                        {entry.detail}
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            )}

            {rehearsalMatrix && (
              <div
                className={
                  rehearsalMatrix.all_passed
                    ? 'verdict-banner verdict-banner--supported'
                    : 'verdict-banner verdict-banner--unknown'
                }
              >
                <div className="pills-row" style={{ marginTop: 0 }}>
                  <span className="pill">
                    Matrix Passed: {rehearsalMatrix.passed_cases}/{rehearsalMatrix.total_cases}
                  </span>
                  <span className="pill">
                    S12 Consent Gate: {rehearsalMatrix.consent_gate_verified ? 'Verified' : 'Failed'}
                  </span>
                </div>
                <ul className="evidence-list" style={{ marginTop: '0.65rem' }}>
                  {rehearsalMatrix.cases.map((c, idx) => (
                    <li key={`${c.step_id}-${c.point}-${idx}`}>
                      <code>
                        {c.step_id} · {c.point}
                      </code>{' '}
                      &rarr; <strong>{c.final_status}</strong> ({c.summary})
                    </li>
                  ))}
                </ul>
              </div>
            )}
          </div>
        </section>
      )}

      <section className="card" aria-labelledby="lifeline-heading">
        <h2 id="lifeline-heading">{t(locale, 'lifelineHeading')}</h2>
        <p className="panel-hint">
          Build the undo before the do: verifies signed stock partition images on disk (S3/S4),
          probes fastboot codename/anti-rollback over USB (S2/S6), enforces S8 critical-partition
          guards, never relocks bootloaders (S7), and recovers to stock from any interrupted step.
        </p>
        <p className="notice notice-preview">
          Physical reference gate: 0/5 restores run on physical hardware (Pixel 6a{' '}
          <code>bluejay</code> not attached; recovery guide{' '}
          <code>docs/guides/v0.5-lifeline-recovery.md</code> awaits second-person hardware sign-off).
        </p>

        <div className="oracle-grid">
          <div className="pairing-panel">
            <h3>Read-Only USB Bootloader Probe</h3>
            <p className="panel-hint">
              Runs <code>fastboot devices -l</code> and read-only <code>fastboot getvar</code>{' '}
              checks with serial redaction. Works safely in both Simulator and Live modes.
            </p>
            <div className="actions-row">
              <button
                type="button"
                className="secondary-button"
                onClick={handleInspectUsbFastboot}
                disabled={isLifelineBusy}
              >
                Inspect USB Bootloader (Read-Only)
              </button>
            </div>
          </div>

          {useSimulator && (
            <div className="pairing-panel">
              <h3>Simulator Lifeline Restore Gate (bluejay)</h3>
              <label
                className="notice notice-preview"
                style={{ display: 'flex', gap: '0.6rem', alignItems: 'flex-start', cursor: 'pointer' }}
              >
                <input
                  type="checkbox"
                  checked={lifelineConsent}
                  onChange={(e) => setLifelineConsent(e.target.checked)}
                />
                <span>{t(locale, 'lifelineConsent')}</span>
              </label>
              <label
                style={{
                  display: 'flex',
                  gap: '0.5rem',
                  alignItems: 'center',
                  marginTop: '0.6rem',
                  cursor: 'pointer',
                }}
              >
                <input
                  type="checkbox"
                  checked={lifelineInjectDrop}
                  onChange={(e) => setLifelineInjectDrop(e.target.checked)}
                />
                <span>Inject USB cable drop mid-flash (verify journal resume)</span>
              </label>
              <div className="actions-row" style={{ marginTop: '0.75rem' }}>
                <button
                  type="button"
                  className="secondary-button"
                  onClick={() => handleRunLifelineSingle(true)}
                  disabled={isLifelineBusy}
                >
                  Lifeline Dry-Run
                </button>
                <button
                  type="button"
                  className="primary-button"
                  onClick={() => handleRunLifelineSingle(false)}
                  disabled={isLifelineBusy}
                >
                  Run Simulated Restore
                </button>
                <button
                  type="button"
                  className="primary-button"
                  onClick={handleRunLifelineSuite}
                  disabled={isLifelineBusy}
                >
                  Run 5 Consecutive Restores
                </button>
              </div>
            </div>
          )}
        </div>

        <div aria-live="polite">
          {lifelineError && (
            <p className="notice notice-error" role="alert">
              {lifelineError}
            </p>
          )}

          {lifelineUsbSnapshot && (
            <div className="subblock">
              <p className="notice notice-tauri">{lifelineUsbSnapshot.note}</p>
              {lifelineUsbSnapshot.probe && (
                <dl className="scan-grid">
                  <div className="scan-field">
                    <dt>Fastboot Product (S2)</dt>
                    <dd>{lifelineUsbSnapshot.probe.codename}</dd>
                  </div>
                  <div className="scan-field">
                    <dt>Unlocked</dt>
                    <dd>{lifelineUsbSnapshot.probe.unlocked ? 'Yes' : 'No'}</dd>
                  </div>
                  <div className="scan-field">
                    <dt>Current Slot</dt>
                    <dd>{lifelineUsbSnapshot.probe.current_slot ?? 'N/A'}</dd>
                  </div>
                  <div className="scan-field">
                    <dt>Anti-Rollback (S6)</dt>
                    <dd>{lifelineUsbSnapshot.probe.anti_rollback_index ?? 'Unavailable'}</dd>
                  </div>
                  <div className="scan-field">
                    <dt>Redacted USB Serial</dt>
                    <dd>{lifelineUsbSnapshot.devices[0]?.display_target ?? '[REDACTED]'}</dd>
                  </div>
                </dl>
              )}
            </div>
          )}

          {lifelineRunResult && (
            <div
              className={
                lifelineRunResult.passed
                  ? 'verdict-banner verdict-banner--supported'
                  : 'verdict-banner verdict-banner--unknown'
              }
            >
              <div className="pills-row" style={{ marginTop: 0 }}>
                <span className="pill">Lifeline Outcome: {lifelineRunResult.outcome_status}</span>
                <span className="pill">Target: {lifelineRunResult.codename}</span>
                <span className="pill">
                  Active Slot: {lifelineRunResult.active_slot ?? 'Unchanged'}
                </span>
              </div>
              <h3 className="verdict-headline">{lifelineRunResult.summary}</h3>
            </div>
          )}

          {lifelineSuite && (
            <div
              className={
                lifelineSuite.all_passed
                  ? 'verdict-banner verdict-banner--supported'
                  : 'verdict-banner verdict-banner--unknown'
              }
            >
              <div className="pills-row" style={{ marginTop: 0 }}>
                <span className="pill">
                  Consecutive Restores: {lifelineSuite.consecutive_passed}/
                  {lifelineSuite.runs_requested}
                </span>
                <span className="pill">
                  USB Drop Resume: {lifelineSuite.disconnect_resume_verified ? 'Verified' : 'Failed'}
                </span>
                <span className="pill">
                  S12 Consent Gate: {lifelineSuite.consent_gate_verified ? 'Verified' : 'Failed'}
                </span>
              </div>
              <ul className="evidence-list" style={{ marginTop: '0.65rem' }}>
                {lifelineSuite.runs.map((run) => (
                  <li key={run.run_index}>
                    <code>
                      Run #{run.run_index} · {run.outcome_status}
                    </code>{' '}
                    — {run.summary}
                  </li>
                ))}
              </ul>
            </div>
          )}
        </div>
      </section>

      <section className="card" aria-labelledby="first-flight-heading">
        <h2 id="first-flight-heading">{t(locale, 'firstFlightHeading')}</h2>
        <p className="panel-hint">
          Guides vendor-required OEM unlocking &amp; hardware key confirmation, flashes verified
          boot partitions (S3/S8), sideloads LineageOS over USB with journaled resume, verifies boot,
          and automatically falls back to v0.5 Lifeline stock images (S4) on any failure.
        </p>
        <p className="notice notice-preview">
          Physical reference gate: 0/20 clean installs verified on physical hardware (Pixel 6a{' '}
          <code>bluejay</code> not attached; see <code>docs/guides/v0.6-first-flight.md</code>).
        </p>

        {useSimulator ? (
          <div className="pairing-panel">
            <h3>Simulator First Flight Gate (bluejay &rarr; LineageOS 24.0)</h3>
            <label
              className="notice notice-preview"
              style={{ display: 'flex', gap: '0.6rem', alignItems: 'flex-start', cursor: 'pointer' }}
            >
              <input
                type="checkbox"
                checked={ffConsent}
                onChange={(e) => setFfConsent(e.target.checked)}
              />
              <span>{t(locale, 'firstFlightConsent')}</span>
            </label>
            <label
              style={{
                display: 'flex',
                gap: '0.5rem',
                alignItems: 'center',
                marginTop: '0.6rem',
                cursor: 'pointer',
              }}
            >
              <input
                type="checkbox"
                checked={ffUnlockConfirmed}
                onChange={(e) => setFfUnlockConfirmed(e.target.checked)}
              />
              <span>On-device bootloader unlock confirmed (Volume + Power keys)</span>
            </label>
            <label className="field-label" htmlFor="ff-fault-select" style={{ marginTop: '0.65rem' }}>
              Simulated Scenario / Fault Mode
              <select
                id="ff-fault-select"
                className="text-input"
                value={ffFault}
                onChange={(e) => setFfFault(e.target.value as SimFirstFlightFault)}
              >
                <option value="none">Clean unlock + LineageOS sideload + boot verify</option>
                <option value="oem_unlock_disabled">OEM unlocking disabled in Android (S10 guidance)</option>
                <option value="usb_drop_during_sideload">USB drop during adb sideload (journal resume)</option>
                <option value="boot_verify_fails_recover_to_stock">
                  Boot check fails &rarr; Lifeline automatic stock rollback
                </option>
              </select>
            </label>
            <div className="actions-row" style={{ marginTop: '0.75rem' }}>
              <button
                type="button"
                className="secondary-button"
                onClick={() => handleRunFirstFlightSingle(true)}
                disabled={isFfBusy}
              >
                First Flight Dry-Run
              </button>
              <button
                type="button"
                className="primary-button"
                onClick={() => handleRunFirstFlightSingle(false)}
                disabled={isFfBusy}
              >
                Run First Flight
              </button>
              <button
                type="button"
                className="primary-button"
                onClick={handleRunFirstFlightSuite}
                disabled={isFfBusy}
              >
                Run 20 Consecutive Installs
              </button>
            </div>
          </div>
        ) : (
          <p className="notice notice-tauri">
            Live First Flight execution is disabled until a physical reference unit completes v0.5
            Lifeline hardware attestation and signed registry recipe verification.
          </p>
        )}

        <div aria-live="polite" style={{ marginTop: '0.75rem' }}>
          {ffError && (
            <p className="notice notice-error" role="alert">
              {ffError}
            </p>
          )}

          {ffResult && (
            <div
              className={
                ffResult.passed
                  ? 'verdict-banner verdict-banner--supported'
                  : 'verdict-banner verdict-banner--unknown'
              }
            >
              <div className="pills-row" style={{ marginTop: 0 }}>
                <span className="pill">First Flight Outcome: {ffResult.outcome_status}</span>
                <span className="pill">
                  ROM: {ffResult.rom_project} {ffResult.rom_version}
                </span>
                <span className="pill">
                  Rolled Back to Stock: {ffResult.recovered_to_stock ? 'Yes' : 'No'}
                </span>
              </div>
              <h3 className="verdict-headline">{ffResult.summary}</h3>
            </div>
          )}

          {ffSuite && (
            <div
              className={
                ffSuite.all_passed
                  ? 'verdict-banner verdict-banner--supported'
                  : 'verdict-banner verdict-banner--unknown'
              }
            >
              <div className="pills-row" style={{ marginTop: 0 }}>
                <span className="pill">
                  Consecutive Clean Installs: {ffSuite.consecutive_passed}/
                  {ffSuite.installs_requested}
                </span>
                <span className="pill">
                  Unrecovered Failures: {ffSuite.unrecovered_failures}
                </span>
                <span className="pill">
                  Boot-Fail Stock Rollback:{' '}
                  {ffSuite.boot_failure_rollback_verified ? 'Verified' : 'Failed'}
                </span>
              </div>
              <ul className="evidence-list" style={{ marginTop: '0.65rem' }}>
                {ffSuite.runs.slice(0, 5).map((run) => (
                  <li key={run.run_index}>
                    <code>
                      Run #{run.run_index} · {run.outcome_status}
                    </code>{' '}
                    — {run.summary}
                  </li>
                ))}
              </ul>
            </div>
          )}
        </div>
      </section>

      <section className="card" aria-labelledby="fleet-heading">
        <h2 id="fleet-heading">{t(locale, 'fleetHeading')}</h2>
        <p className="panel-hint">
          Extends verified device recipes, carrier/region/project-ID exclusions (S2/S10),
          family-specific bootloader unlock guidance, Lifeline recovery, and First Flight gates
          across Google Pixel, Motorola, and OnePlus Global.
        </p>
        <p className="notice notice-preview">
          Physical hardware attestation: 0 units tested per family (Pixel, Motorola, OnePlus
          Global). All Fleet suites run against synthetic simulator fixtures (experimental=true,
          hardware_attested=false).
        </p>

        {useSimulator ? (
          <div className="pairing-panel">
            <h3>Simulator Multi-Family Gate Runner</h3>
            <div className="oracle-grid">
              <label className="field-label" htmlFor="fleet-family-select">
                Device Family
                <select
                  id="fleet-family-select"
                  className="text-input"
                  value={fleetFamily}
                  onChange={(e) => setFleetFamily(e.target.value as DeviceFamily)}
                >
                  <option value="pixel">Google Pixel</option>
                  <option value="motorola">Motorola</option>
                  <option value="one_plus_global">OnePlus Global</option>
                </select>
              </label>

              <label className="field-label" htmlFor="fleet-fault-select">
                Fleet Fault Scenario
                <select
                  id="fleet-fault-select"
                  className="text-input"
                  value={fleetFault}
                  onChange={(e) => setFleetFault(e.target.value as SimFirstFlightFault)}
                >
                  <option value="none">Clean multi-family gate (5/5 Lifeline + First Flight)</option>
                  <option value="oem_unlock_disabled">
                    OEM unlocking / vendor step guidance (S10)
                  </option>
                  <option value="usb_drop_during_sideload">
                    USB drop during adb sideload (journal resume)
                  </option>
                  <option value="boot_verify_fails_recover_to_stock">
                    Boot check fails &rarr; Lifeline automatic stock rollback
                  </option>
                </select>
              </label>
            </div>

            <label
              style={{
                display: 'flex',
                gap: '0.5rem',
                alignItems: 'center',
                marginTop: '0.7rem',
                cursor: 'pointer',
              }}
            >
              <input
                type="checkbox"
                checked={fleetCarrierBlock}
                onChange={(e) => setFleetCarrierBlock(e.target.checked)}
              />
              <span>Simulate carrier/region exclusion refusal (S10)</span>
            </label>

            <div className="actions-row" style={{ marginTop: '0.8rem' }}>
              <button
                type="button"
                className="secondary-button"
                onClick={() => handleRunFleetFamily(true)}
                disabled={isFleetBusy}
              >
                Run Fleet Family Dry-Run
              </button>
              <button
                type="button"
                className="primary-button"
                onClick={() => handleRunFleetFamily(false)}
                disabled={isFleetBusy}
              >
                Run Family Gate
              </button>
              <button
                type="button"
                className="primary-button"
                onClick={handleRunFleetSuite}
                disabled={isFleetBusy}
              >
                Run Full 3-Family Fleet Suite
              </button>
            </div>
          </div>
        ) : (
          <p className="notice notice-tauri">
            Live Fleet execution is disabled until physical hardware attestation and production
            signed registry recipes are verified for each device family.
          </p>
        )}

        <div aria-live="polite" style={{ marginTop: '0.75rem' }}>
          {fleetError && (
            <p className="notice notice-error" role="alert">
              {fleetError}
            </p>
          )}

          {fleetResult && (
            <div
              className={
                fleetResult.all_gates_passed
                  ? 'verdict-banner verdict-banner--supported'
                  : 'verdict-banner verdict-banner--unknown'
              }
            >
              <div className="pills-row" style={{ marginTop: 0 }}>
                <span className="pill">
                  Family: {formatFleetFamilyLabel(fleetResult.family)}
                </span>
                <span className="pill">
                  hardware_attested: {fleetResult.hardware_attested ? 'Yes' : `No (${fleetResult.tested_units} units)`}
                </span>
                <span className="pill">
                  experimental: {fleetResult.experimental ? 'Yes' : 'No'}
                </span>
                <span className="pill">
                  Lifeline Restores: {fleetResult.lifeline_consecutive_restores}/5
                </span>
                <span className="pill">
                  Unrecovered Failures: {fleetResult.unrecovered_failures}
                </span>
              </div>
              <h3 className="verdict-headline">{fleetResult.summary}</h3>
              <dl className="scan-grid">
                <div className="scan-field">
                  <dt>codename</dt>
                  <dd>{fleetResult.codename}</dd>
                </div>
                <div className="scan-field">
                  <dt>unlock_method</dt>
                  <dd>{fleetResult.unlock_method}</dd>
                </div>
                <div className="scan-field">
                  <dt>carrier_refusal_verified</dt>
                  <dd>{fleetResult.carrier_refusal_verified ? 'Yes' : 'No'}</dd>
                </div>
                <div className="scan-field">
                  <dt>anti_rollback_refusal_verified</dt>
                  <dd>{fleetResult.anti_rollback_refusal_verified ? 'Yes' : 'No'}</dd>
                </div>
                <div className="scan-field">
                  <dt>unlock_guidance_verified</dt>
                  <dd>{fleetResult.unlock_guidance_verified ? 'Yes' : 'No'}</dd>
                </div>
                <div className="scan-field">
                  <dt>first_flight_clean_install_verified</dt>
                  <dd>{fleetResult.first_flight_clean_install_verified ? 'Yes' : 'No'}</dd>
                </div>
                <div className="scan-field">
                  <dt>first_flight_rollback_verified</dt>
                  <dd>{fleetResult.first_flight_rollback_verified ? 'Yes' : 'No'}</dd>
                </div>
                <div className="scan-field">
                  <dt>unrecovered_failures</dt>
                  <dd>{fleetResult.unrecovered_failures}</dd>
                </div>
              </dl>
            </div>
          )}

          {fleetSuite && (
            <div
              className={
                fleetSuite.all_families_passed
                  ? 'verdict-banner verdict-banner--supported'
                  : 'verdict-banner verdict-banner--unknown'
              }
            >
              <div className="pills-row" style={{ marginTop: 0 }}>
                <span className="pill">
                  Fleet Suite Passed: {fleetSuite.families.filter((f) => f.all_gates_passed).length}/
                  {fleetSuite.families.length}
                </span>
                <span className="pill">
                  Physical Attestation:{' '}
                  {fleetSuite.physical_attestation_complete ? 'Complete' : 'Incomplete (0 units)'}
                </span>
              </div>
              <h3 className="verdict-headline">{fleetSuite.attestation_note}</h3>

              <div className="oracle-grid">
                {fleetSuite.families.map((fam) => (
                  <div key={fam.family} className="pairing-panel">
                    <h3>
                      {formatFleetFamilyLabel(fam.family)} ({fam.codename})
                    </h3>
                    <div className="pills-row" style={{ marginTop: '0.35rem' }}>
                      <span className="pill">unlock_method: {fam.unlock_method}</span>
                      <span className="pill">
                        hardware_attested: {fam.hardware_attested ? 'Yes' : `No (${fam.tested_units} units)`}
                      </span>
                      <span className="pill">experimental: {fam.experimental ? 'Yes' : 'No'}</span>
                    </div>
                    <ul className="evidence-list" style={{ marginTop: '0.55rem' }}>
                      <li>
                        Carrier/region refusal: {fam.carrier_refusal_verified ? 'Verified' : 'No'} ·
                        ARB refusal: {fam.anti_rollback_refusal_verified ? 'Verified' : 'No'}
                      </li>
                      <li>
                        Unlock guidance: {fam.unlock_guidance_verified ? 'Verified' : 'No'} ·
                        Lifeline: {fam.lifeline_consecutive_restores}/5
                      </li>
                      <li>
                        First Flight clean: {fam.first_flight_clean_install_verified ? 'Verified' : 'No'} ·
                        Rollback: {fam.first_flight_rollback_verified ? 'Verified' : 'No'} ·
                        Unrecovered failures: {fam.unrecovered_failures}
                      </li>
                    </ul>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      </section>

      <section className="card" aria-labelledby="armor-heading">
        <h2 id="armor-heading">{t(locale, 'armorHeading')}</h2>
        <p className="notice notice-preview">
          Security hardening across transport, registry trust, TOCTOU staging, and executor replay
          with 0 open internal P0/P1 findings. External third-party audit and physical hardware
          testing (0 units tested) remain pending.
        </p>

        <div className="pills-row" style={{ marginTop: '0.65rem' }}>
          <span className="pill">Internal Open P0/P1: 0</span>
          <span className="pill">External Audit: Pending</span>
          <span className="pill">Hardware Tested Units: 0</span>
        </div>

        <div className="actions-row" style={{ marginTop: '0.75rem' }}>
          <button
            type="button"
            className="primary-button"
            disabled={isArmorBusy}
            onClick={handleRunArmorSuite}
          >
            {isArmorBusy ? 'Running Armor Gates...' : 'Run v0.8 Armor Security Suite'}
          </button>
        </div>

        {armorError && (
          <p className="notice notice-error" role="alert">
            {armorError}
          </p>
        )}

        {armorReport && (
          <div className="panel-block" style={{ marginTop: '0.85rem' }}>
            <p className="notice notice-tauri">{armorReport.summary}</p>
            <div className="pills-row" style={{ marginTop: '0.5rem' }}>
              <span className="pill">
                All Gates Passed: {armorReport.all_passed ? 'Yes' : 'No'}
              </span>
              <span className="pill">
                Internal Open P0/P1: {armorReport.internal_open_p0_p1_count}
              </span>
              <span className="pill">
                External Audit Completed: {armorReport.external_audit_completed ? 'Yes' : 'No'}
              </span>
              <span className="pill">
                Hardware Tested Units: {armorReport.hardware_tested_units}
              </span>
            </div>
            <ul className="evidence-list" style={{ marginTop: '0.6rem' }}>
              {armorReport.checks.map((check) => (
                <li key={check.check_id}>
                  <strong>{check.check_id}</strong> — {check.passed ? 'PASS' : 'FAIL'}:{' '}
                  {check.summary}
                </li>
              ))}
            </ul>
          </div>
        )}

        <div className="panel-block" style={{ marginTop: '1rem' }}>
          <h3>Offline Opt-In Diagnostics Bundle (OFF by Default)</h3>
          <p className="panel-hint">
            Disabled by default and strictly offline (never uploaded automatically). Scrubs serials,
            IMEIs, MACs, IPs, unlock keys, passcodes, and OS user home paths before local preview or
            manual export.
          </p>
          <label
            className="notice notice-preview"
            style={{ display: 'flex', gap: '0.55rem', alignItems: 'center', cursor: 'pointer' }}
          >
            <input
              type="checkbox"
              checked={diagOptInConsent}
              onChange={(e) => {
                const checked = e.target.checked;
                setDiagOptInConsent(checked);
                if (!checked) {
                  setDiagBundleDto(null);
                  setDiagStatus(null);
                } else {
                  setDiagError(null);
                }
              }}
            />
            <span>
              I opt in to generate an offline redacted diagnostics bundle (no auto-upload)
            </span>
          </label>

          <div className="actions-row" style={{ marginTop: '0.65rem' }}>
            <button
              type="button"
              className="secondary-button"
              disabled={isDiagBusy}
              onClick={handlePreviewOptInDiagnostics}
            >
              {isDiagBusy ? 'Building Bundle...' : 'Preview Opt-In Diagnostics Bundle'}
            </button>
          </div>

          {diagError && (
            <p className="notice notice-error" role="alert">
              {diagError}
            </p>
          )}

          {diagBundleDto && (
            <div style={{ marginTop: '0.75rem' }}>
              <div className="pills-row">
                <span className="pill">
                  offline_only: {diagBundleDto.bundle.offline_only ? 'Yes' : 'No'}
                </span>
                <span className="pill">
                  auto_upload: {diagBundleDto.bundle.auto_upload ? 'Yes' : 'No'}
                </span>
                <span className="pill">
                  external_audit_completed:{' '}
                  {diagBundleDto.bundle.posture.external_audit_completed ? 'Yes' : 'No'}
                </span>
                <span className="pill">
                  scrubbed: {diagBundleDto.bundle.scrubbed ? 'Yes' : 'Clean'}
                </span>
              </div>

              <div className="actions-row" style={{ marginTop: '0.65rem' }}>
                <button
                  type="button"
                  className="secondary-button"
                  onClick={handleDownloadDiagnosticsJson}
                >
                  Download Diagnostics JSON
                </button>
                <button
                  type="button"
                  className="secondary-button"
                  onClick={handleDownloadDiagnosticsMarkdown}
                >
                  Download Diagnostics Markdown
                </button>
                <button
                  type="button"
                  className="secondary-button"
                  onClick={handleCopyDiagnostics}
                >
                  Copy Diagnostics
                </button>
              </div>
              {diagStatus && <p className="panel-hint">{diagStatus}</p>}

              <div
                className="mode-bar"
                role="tablist"
                aria-label="Diagnostics Bundle Preview"
                style={{ marginTop: '0.65rem' }}
              >
                <button
                  type="button"
                  role="tab"
                  aria-selected={diagTab === 'json'}
                  className={diagTab === 'json' ? 'mode-button mode-button-active' : 'mode-button'}
                  onClick={() => setDiagTab('json')}
                >
                  Diagnostics JSON
                </button>
                <button
                  type="button"
                  role="tab"
                  aria-selected={diagTab === 'markdown'}
                  className={
                    diagTab === 'markdown' ? 'mode-button mode-button-active' : 'mode-button'
                  }
                  onClick={() => setDiagTab('markdown')}
                >
                  Diagnostics Markdown
                </button>
              </div>

              <pre className="export-preview">
                {diagTab === 'json' ? diagBundleDto.json : diagBundleDto.markdown}
              </pre>
            </div>
          )}
        </div>
      </section>

      <section className="card" aria-labelledby="public-beta-heading">
        <h2 id="public-beta-heading">{t(locale, 'publicBetaHeading')}</h2>
        <p className="notice notice-preview">{t(locale, 'publicBetaHonestyNotice')}</p>

        <div className="pills-row" style={{ marginTop: '0.65rem' }}>
          <span className="pill">{t(locale, 'betaPillLedgerStatus')}</span>
          <span className="pill">{t(locale, 'betaPillLocales')}</span>
          <span className="pill">{t(locale, 'betaPillPlaybook')}</span>
        </div>

        <div className="actions-row" style={{ marginTop: '0.75rem' }}>
          <button
            type="button"
            className="primary-button"
            disabled={isBetaBusy}
            onClick={handleRunPublicBetaSuite}
          >
            {isBetaBusy ? t(locale, 'publicBetaRunningButton') : t(locale, 'publicBetaRunButton')}
          </button>
        </div>

        {betaError && (
          <p className="notice notice-error" role="alert">
            {betaError}
          </p>
        )}

        {betaSuite && (
          <div className="panel-block" style={{ marginTop: '0.85rem' }}>
            <p className="notice notice-tauri">{betaSuite.summary}</p>
            <div className="pills-row" style={{ marginTop: '0.5rem' }}>
              <span className="pill">
                Opt-In Sim Records: {betaSuite.ledger_report.opt_in_records}
              </span>
              <span className="pill">
                Clean Success Rate: {betaSuite.ledger_report.success_rate_display}
              </span>
              <span className="pill">
                Recovered to Stock: {betaSuite.ledger_report.recovered_to_stock}
              </span>
              <span className="pill">
                Unrecovered Failures: {betaSuite.ledger_report.unrecovered_failures}
              </span>
              <span className="pill">
                Real Hardware Beta Units: {betaSuite.published_real_beta_count}
              </span>
            </div>
            <ul className="evidence-list" style={{ marginTop: '0.6rem' }}>
              {Object.entries(betaSuite.ledger_report.per_family).map(([familyKey, stats]) => (
                <li key={familyKey}>
                  <strong>{familyKey}</strong> — attempts: {stats.opt_in_attempts}, clean:{' '}
                  {stats.clean_successes}, stock recovered: {stats.recovered_to_stock}, unrecovered:{' '}
                  {stats.unrecovered_failures}, hardware attested: {stats.hardware_attested_count}
                </li>
              ))}
            </ul>
          </div>
        )}

        <div className="panel-block" style={{ marginTop: '1rem' }}>
          <h3>{t(locale, 'incidentPlaybookHeading')}</h3>
          <p className="notice notice-preview">{t(locale, 'incidentEmergencyRulesNotice')}</p>

          <div className="oracle-grid" style={{ marginTop: '0.65rem' }}>
            <label className="field-label" htmlFor="incident-severity-select">
              {t(locale, 'incidentSeverityLabel')}
              <select
                id="incident-severity-select"
                className="text-input"
                value={incidentSeverity}
                onChange={(e) => setIncidentSeverity(e.target.value as IncidentSeverity)}
              >
                <option value="P0">P0 — Boot fail / unexpected loss / freeze recipe</option>
                <option value="P1">P1 — Clean rollback or repeated preflight abort</option>
                <option value="P2">P2 — UI / wording / non-destructive issue</option>
              </select>
            </label>

            <label className="field-label" htmlFor="incident-family-select">
              {t(locale, 'incidentFamilyLabel')}
              <select
                id="incident-family-select"
                className="text-input"
                value={incidentFamily}
                onChange={(e) => setIncidentFamily(e.target.value as DeviceFamily)}
              >
                <option value="pixel">Google Pixel</option>
                <option value="motorola">Motorola</option>
                <option value="one_plus_global">OnePlus Global</option>
              </select>
            </label>
          </div>

          <div className="oracle-grid" style={{ marginTop: '0.65rem' }}>
            <label className="field-label" htmlFor="incident-codename-input">
              {t(locale, 'incidentCodenameLabel')}
              <input
                id="incident-codename-input"
                type="text"
                className="text-input"
                value={incidentCodename}
                onChange={(e) => setIncidentCodename(e.target.value)}
              />
            </label>

            <label className="field-label" htmlFor="incident-step-input">
              {t(locale, 'incidentStepLabel')}
              <input
                id="incident-step-input"
                type="text"
                className="text-input"
                value={incidentStep}
                onChange={(e) => setIncidentStep(e.target.value)}
              />
            </label>
          </div>

          <label
            className="field-label"
            htmlFor="incident-symptom-input"
            style={{ marginTop: '0.65rem' }}
          >
            {t(locale, 'incidentSymptomLabel')}
            <input
              id="incident-symptom-input"
              type="text"
              className="text-input"
              value={incidentSymptom}
              placeholder="e.g. Device stopped during verify_boot step"
              onChange={(e) => setIncidentSymptom(e.target.value)}
            />
          </label>

          <label
            className="notice notice-preview"
            style={{
              display: 'flex',
              gap: '0.55rem',
              alignItems: 'center',
              cursor: 'pointer',
              marginTop: '0.65rem',
            }}
          >
            <input
              type="checkbox"
              checked={incidentOptInConsent}
              onChange={(e) => {
                const checked = e.target.checked;
                setIncidentOptInConsent(checked);
                if (!checked) {
                  setIncidentReport(null);
                  setIncidentStatus(null);
                } else {
                  setIncidentError(null);
                }
              }}
            />
            <span>{t(locale, 'incidentOptInLabel')}</span>
          </label>

          <div className="actions-row" style={{ marginTop: '0.65rem' }}>
            <button
              type="button"
              className="secondary-button"
              disabled={isIncidentBusy}
              onClick={handleBuildIncidentReport}
            >
              {isIncidentBusy
                ? t(locale, 'incidentBuildingButton')
                : t(locale, 'incidentBuildButton')}
            </button>
          </div>

          {incidentError && (
            <p className="notice notice-error" role="alert">
              {incidentError}
            </p>
          )}

          {incidentReport && (
            <div style={{ marginTop: '0.75rem' }}>
              <p className="notice notice-tauri">{incidentReport.summary}</p>
              <div className="pills-row" style={{ marginTop: '0.5rem' }}>
                <span className="pill">Severity: {incidentReport.severity}</span>
                <span className="pill">
                  Freeze Recipe Recommended:{' '}
                  {incidentReport.freeze_recipe_recommended ? 'Yes (P0)' : 'No'}
                </span>
                <span className="pill">
                  offline_only: {incidentReport.offline_only ? 'Yes' : 'No'}
                </span>
              </div>
              <ul className="evidence-list" style={{ marginTop: '0.6rem' }}>
                {incidentReport.safe_recovery_steps.map((step, idx) => (
                  <li key={`${idx}-${step}`}>{step}</li>
                ))}
              </ul>
              <div className="actions-row" style={{ marginTop: '0.65rem' }}>
                <button
                  type="button"
                  className="secondary-button"
                  onClick={handleDownloadIncidentMarkdown}
                >
                  {t(locale, 'incidentDownloadMarkdownButton')}
                </button>
                <button
                  type="button"
                  className="secondary-button"
                  onClick={handleCopyIncidentMarkdown}
                >
                  {t(locale, 'incidentCopyMarkdownButton')}
                </button>
              </div>
              {incidentStatus && <p className="panel-hint">{incidentStatus}</p>}
              <pre className="export-preview">{incidentReport.markdown}</pre>
            </div>
          )}
        </div>
      </section>

      <section className="card" aria-labelledby="ga-heading">
        <h2 id="ga-heading">{t(locale, 'gaHeading')}</h2>
        <p className="notice notice-preview">{t(locale, 'gaHonestyNotice')}</p>

        <div className="pills-row" style={{ marginTop: '0.65rem' }}>
          <span className="pill">{t(locale, 'gaPillRegistry')}</span>
          <span className="pill">{t(locale, 'gaPillUpdater')}</span>
          <span className="pill">{t(locale, 'gaPillGate')}</span>
        </div>

        <div className="actions-row" style={{ marginTop: '0.75rem' }}>
          <button
            type="button"
            className="primary-button"
            disabled={isGaBusy}
            onClick={handleRunGaReadinessSuite}
          >
            {isGaBusy ? t(locale, 'gaRunningButton') : t(locale, 'gaRunButton')}
          </button>
        </div>

        {gaError && (
          <p className="notice notice-error" role="alert">
            {gaError}
          </p>
        )}

        {gaSuite && (
          <div className="panel-block" style={{ marginTop: '0.85rem' }}>
            <p className="notice notice-tauri">{gaSuite.summary}</p>
            <div className="pills-row" style={{ marginTop: '0.5rem' }}>
              <span className="pill">
                Simulator GA Suite: {gaSuite.simulator_ga_passed ? 'Passed' : 'Failed'}
              </span>
              <span className="pill">
                Registry Stable: {gaSuite.registry_report.stable_format_version}
              </span>
              <span className="pill">
                Signed Update Plan: v{gaSuite.verified_update_plan.app_version}
              </span>
              <span className="pill">
                Beta Unrecovered Bricks: {gaSuite.ga_report.beta_window_unrecovered_bricks}
              </span>
              <span className="pill">
                Production GA Ready:{' '}
                {gaSuite.production_ga_ready ? 'Yes' : 'No (Hardware/Audit/Secrets Pending)'}
              </span>
            </div>
            <ul className="evidence-list" style={{ marginTop: '0.6rem' }}>
              {gaSuite.checks.map((chk) => (
                <li key={chk.id}>
                  <strong>{chk.id}</strong> — {chk.passed ? 'PASS' : 'FAIL'}: {chk.detail}
                </li>
              ))}
            </ul>
            {gaSuite.ga_report.blocking_reasons.length > 0 && (
              <ul className="evidence-list" style={{ marginTop: '0.5rem' }}>
                {gaSuite.ga_report.blocking_reasons.map((reason, idx) => (
                  <li key={`${idx}-${reason}`}>GA Blocker: {reason}</li>
                ))}
              </ul>
            )}
          </div>
        )}

        <div className="panel-block" style={{ marginTop: '1rem' }}>
          <h3>{t(locale, 'gaUpdaterHeading')}</h3>
          <div style={{ marginTop: '0.65rem' }}>
            <label className="field-label" htmlFor="ga-manifest-input">
              {t(locale, 'gaUpdaterManifestLabel')}
              <textarea
                id="ga-manifest-input"
                className="text-input"
                rows={4}
                value={gaManifestInput}
                onChange={(e) => setGaManifestInput(e.target.value)}
                placeholder='{"schema_version":"rompilot.update.v1",...}'
              />
            </label>
          </div>
          <div style={{ marginTop: '0.5rem' }}>
            <label className="field-label" htmlFor="ga-key-input">
              {t(locale, 'gaUpdaterKeyLabel')}
              <input
                id="ga-key-input"
                type="text"
                className="text-input"
                value={gaKeyInput}
                onChange={(e) => setGaKeyInput(e.target.value)}
                placeholder="64 lowercase hex characters"
              />
            </label>
          </div>
          <div className="actions-row" style={{ marginTop: '0.65rem' }}>
            <button
              type="button"
              className="secondary-button"
              disabled={isGaVerifying}
              onClick={handleVerifyUpdateManifest}
            >
              {isGaVerifying ? t(locale, 'gaUpdaterCheckingButton') : t(locale, 'gaUpdaterCheckButton')}
            </button>
            <button
              type="button"
              className="secondary-button"
              disabled={isGaVerifying}
              onClick={handleCheckRegistryCompat}
            >
              {isGaVerifying
                ? t(locale, 'gaRegistryCheckingButton')
                : t(locale, 'gaRegistryCheckButton')}
            </button>
          </div>

          {gaVerifierError && (
            <p className="notice notice-error" role="alert">
              {gaVerifierError}
            </p>
          )}

          {gaUpdatePlan && (
            <div style={{ marginTop: '0.7rem' }}>
              <p className="notice notice-tauri">
                Verified Update Plan: v{gaUpdatePlan.app_version} ({gaUpdatePlan.channel}, key{' '}
                {gaUpdatePlan.key_id}, trust tier {gaUpdatePlan.trust_tier}) — explicit confirmation{' '}
                {gaUpdatePlan.needs_user_confirmation ? 'required' : 'granted'}.
              </p>
              <p className="panel-hint">
                Artifact: {gaUpdatePlan.artifact.filename} ({gaUpdatePlan.artifact.bytes} bytes,
                SHA-256 {gaUpdatePlan.artifact.sha256})
              </p>
            </div>
          )}

          {gaRegistryCompat && (
            <div style={{ marginTop: '0.7rem' }}>
              <p className="notice notice-tauri">{gaRegistryCompat.summary}</p>
            </div>
          )}
        </div>
      </section>
    </main>
  );
}
