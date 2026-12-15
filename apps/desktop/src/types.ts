export interface RuntimeModeDto {
  app_version: string;
  dev_sim_enabled: boolean;
  dev_key_override_enabled: boolean;
  release_keys_provisioned: boolean;
  update_keys_provisioned: boolean;
}

export interface PlatformToolsStatus {
  installed: boolean;
  revision: string;
  platform: string;
  install_dir: string;
  adb_path: string | null;
  fastboot_path: string | null;
  adb_sha256: string | null;
  license_accepted: boolean;
  license_terms_url: string;
  license_notice: string;
}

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
  | 'Authorizing'
  | 'NoPermissions'
  | 'Recovery'
  | 'Sideload'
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
  merged_duplicates_count?: number;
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
  share_markdown_export?: string;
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

export interface UsbFastbootSnapshotDto {
  devices: FastbootDevice[];
  probe: FastbootProbeReport | null;
  note: string;
}

export type SimUsbFastbootSnapshot = UsbFastbootSnapshotDto;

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

export type RuntimeMode = 'simulator' | 'live';
export type ScanSource = 'tauri-sim' | 'tauri-live' | 'browser-preview';
export type ExportTab = 'markdown' | 'json';

export interface QrSessionState {
  source: ScanSource;
  service_name: string;
  passcode: string;
  qr_uri: string;
  qr_svg: string;
}

export interface DiscoveryViewState {
  source: ScanSource;
  data: ScoutDiscoveryResponse;
}

export interface PairingViewState {
  source: ScanSource;
  data: PairingOutcome;
}

export interface ScoutScanViewState {
  source: ScanSource;
  data: ScoutScanResultDto;
}

export interface OracleViewState {
  source: ScanSource;
  scenarioLabel: string | null;
  dto: OracleEvaluationDto;
}

export type InspectTrustLevel =
  | 'L3Verified'
  | 'L2SourceMatched'
  | 'L1FitsUnknownOrigin'
  | 'L0Refused';

export type InspectArtifactKind =
  | 'OtaZip'
  | 'FastbootZip'
  | 'LegacyZip'
  | 'BareImage'
  | 'AddonZip'
  | 'Unknown';

export interface InspectRow {
  label: string;
  status: string;
  detail: string;
}

export interface InspectionReport {
  trust_level: InspectTrustLevel;
  trust_label: string;
  headline: string;
  may_flash_guided: boolean;
  may_flash_expert_only: boolean;
  artifact_kind: InspectArtifactKind;
  staged_sha256: string;
  staged_bytes: number;
  redacted_file_label: string;
  device_row: InspectRow;
  firmware_row: InspectRow;
  rollback_row: InspectRow;
  origin_row: InspectRow;
  not_checked_row: InspectRow;
  malware_notice: string;
  expert_warning: string | null;
  warnings: string[];
}

export interface DropCheckResultDto {
  report: InspectionReport;
  share_markdown_export: string;
}

export interface DropCheckPrefill {
  seq: number;
  filePath?: string;
  sourceUrl?: string;
  expectedSha256?: string;
}

export interface AuxiliaryArtifact {
  filename: string;
  url: string;
  sha256: string | null;
  size: number | null;
}

export interface RomSourceBuild {
  project: string;
  version: string;
  android: string | null;
  url: string;
  size: number | null;
  sha256: string | null;
  signature: string | null;
  published_at: string;
  official: boolean;
  filename: string;
  auxiliary_files: AuxiliaryArtifact[];
  unverified_claim: string | null;
  provenance_note: string;
}

export type ConnectorResult =
  | {
      status: 'available';
      source_id: string;
      source_name: string;
      order: number;
      cached: boolean;
      builds: RomSourceBuild[];
    }
  | {
      status: 'official_link_only';
      source_id: string;
      source_name: string;
      order: number;
      installer_url: string;
      signing_note: string;
      summary: string;
    }
  | {
      status: 'unavailable';
      source_id: string;
      source_name: string;
      order: number;
      reason: string;
      retry_after_secs: number | null;
    };

export interface AggregatedSearchReport {
  codename: string;
  queried_at: string;
  connectors: ConnectorResult[];
  total_builds: number;
  unavailable_sources: number;
}

export interface VerifiedPublisherManifest {
  publisher_id: string;
  channel_handle: string;
  key_id: string;
  trust_tier: TrustTier;
  build: RomSourceBuild;
}

export interface VerifiedPublisherManifestDto {
  verified: VerifiedPublisherManifest;
  discovery_notice: string;
}

export interface SourceDownloadResultDto {
  verified_path: string;
  sha256: string;
  bytes: number;
  resumed_from_bytes: number;
}
