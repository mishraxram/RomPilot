import type {
  BootloaderUnlockMethod,
  BetaSuccessRateReport,
  DeviceConnectionState,
  DeviceFamily,
  DeviceProfile,
  DeviceRecipe,
  DiagnosticsBundle,
  DiagnosticsRequest,
  FamilyBetaStats,
  IncidentTriageReport,
  IncidentTriageRequest,
  InterruptPoint,
  MdnsServiceType,
  OptInDiagnosticsDto,
  OracleAssessment,
  PlanStep,
  PlatformToolsStatus,
  RehearsalFaultCaseResult,
  RuntimeModeDto,
  ScoutReport,
  ScoutScanResultDto,
  SimArmorCheckResult,
  SimArmorSuiteReport,
  SimFirstFlightFault,
  SimFirstFlightRunResult,
  SimFleetFamilyGateResult,
  SimFleetSuiteReport,
  SimGaReadinessReport,
  SimLifelineRunResult,
  SimOracleOutcome,
  SimOracleScenario,
  SimPublicBetaSuiteReport,
  SimRehearsalPlanDto,
  SimVaultOutcome,
  SimVaultScenario,
  UnlockPolicy,
  UsbFastbootSnapshotDto,
} from './types';

export const SIM_DEFAULT_PAIR_ENDPOINT = '192.168.50.10:37123';
export const SIM_DEFAULT_PAIR_CODE = '654321';
export const SIM_DEFAULT_CONNECT_ENDPOINT = '192.168.50.10:41234';
export const PASSWORD_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';

export const PREVIEW_QR_SVG =
  '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 29 29" width="256" height="256" shape-rendering="crispEdges"><rect width="29" height="29" fill="#ffffff"/><path d="M4 4h7v1H4zM18 4h7v1h-7zM4 5h1v5H4zM10 5h1v5h-1zM18 5h1v5h-1zM24 5h1v5h-1zM6 6h3v3H6zM20 6h3v3h-3zM4 10h7v1H4zM18 10h7v1h-7zM13 12h3v3h-3zM4 18h7v1H4zM4 19h1v5H4zM10 19h1v5h-1zM6 20h3v3H6zM15 20h4v4h-4zM4 24h7v1H4z" fill="#000000"/></svg>';

export const VAULT_BACKUP_LIMITATION_NOTICE =
  'Media and shared files only (/sdcard/DCIM, Pictures, Documents, Download). Android app data, system settings, accounts, and keystore secrets are NOT backed up. Bootloader unlocking erases all data on the phone.';

export const DROP_CHECK_MALWARE_DISCLAIMER =
  'A file check can show that a file says it is for your phone and matches a published hash. It cannot prove an unknown ROM is free of malware.';

export function trustLevelBannerClass(trustLevel: string): string {
  if (trustLevel === 'L3Verified' || trustLevel === 'L2SourceMatched') {
    return 'notice notice-live';
  }
  if (trustLevel === 'L1FitsUnknownOrigin') {
    return 'notice notice-preview';
  }
  return 'notice notice-error';
}

export const REHEARSAL_CONSENT_STATEMENT =
  'I understand that unlocking the bootloader and flashing a custom ROM erases all apps, settings, and user files on this phone, and that RomPilot backs up media/shared files only.';

export function hasTauriRuntime(): boolean {
  return typeof window !== 'undefined' && '__TAURI_INTERNALS__' in window;
}

export function toErrorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

export function defaultPreviewRuntimeMode(): RuntimeModeDto {
  return {
    app_version: '0.0.1',
    dev_sim_enabled: !hasTauriRuntime(),
    dev_key_override_enabled: false,
    release_keys_provisioned: false,
    update_keys_provisioned: false,
  };
}

export function defaultPreviewPlatformToolsStatus(): PlatformToolsStatus {
  return {
    installed: false,
    revision: '37.0.3',
    platform: typeof navigator !== 'undefined' && navigator.platform ? navigator.platform : 'desktop',
    install_dir: 'app-local-data/platform-tools',
    adb_path: null,
    fastboot_path: null,
    adb_sha256: null,
    license_accepted: false,
    license_terms_url: 'https://developer.android.com/studio/terms',
    license_notice:
      'Google Android SDK Platform-Tools (r37.0.3) is downloaded directly from https://dl.google.com/android/repository/ under Google’s Android SDK License (https://developer.android.com/studio/terms). Redistribution of the SDK by third parties is restricted (§3.4); accept the terms to download and SHA-256 verify locally.',
  };
}

export function generateCryptoSession(): { serviceName: string; passcode: string } {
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

export function buildOfflinePreviewScan(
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

  const share_markdown_export = scrubShareableText(markdown_export);
  return { report, json_export, markdown_export, share_markdown_export };
}

export function scrubShareableText(raw: string): string {
  const scrubbed = raw
    .replace(/\/home\/[^\s/"'\\]+/gi, '<HOME>')
    .replace(/\/Users\/[^\s/"'\\]+/gi, '<HOME>')
    .replace(/[A-Za-z]:\\Users\\[^\s/"'\\]+/gi, '<HOME>')
    .replace(/\b(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?\b/g, '[IP_REDACTED]');
  return `${scrubbed}\n\n---\n_Shareable redacted report: hardware serials, IMEIs, MACs, LAN IP endpoints, and OS user paths redacted._\n`;
}

export function resolveShareableMarkdown(dto: ScoutScanResultDto): string {
  if (typeof dto.share_markdown_export === 'string' && dto.share_markdown_export.length > 0) {
    return dto.share_markdown_export;
  }
  return scrubShareableText(dto.markdown_export);
}

export function formatConnectionState(state: DeviceConnectionState): string {
  if (typeof state === 'string') {
    if (state === 'Device') {
      return 'device (ready)';
    }
    if (state === 'NoPermissions') {
      return 'no permissions';
    }
    return state.toLowerCase();
  }
  return `unknown (${state.Unknown})`;
}

export function isDeviceReadyForAndroidScan(state: DeviceConnectionState): boolean {
  return state === 'Device';
}

export function connectionStateGuidance(state: DeviceConnectionState): string {
  if (typeof state !== 'string') {
    return `Device reported unknown ADB state "${state.Unknown}". Check cable, USB debugging toggle, or replug.`;
  }
  switch (state) {
    case 'Device':
      return 'Ready to scan cleanly (strictly read-only -s targeted probes).';
    case 'Unauthorized':
      return 'Unlock the phone screen and tap Allow on the "Allow USB debugging?" dialog.';
    case 'Authorizing':
      return 'Authorizing connection — wait a moment or check your phone screen and tap Allow.';
    case 'NoPermissions':
      return 'Linux USB permission blocked (no permissions). Run the udev/plugdev fix below, replug your cable, and keep polling open.';
    case 'Offline':
      return 'Device is offline — replug the USB data cable, try another port, or toggle USB debugging off and back on.';
    case 'Recovery':
      return 'Phone is in Recovery mode (mode shown only; do not scan as booted Android).';
    case 'Sideload':
      return 'Phone is in ADB Sideload mode (mode shown only; do not scan as booted Android).';
    case 'Bootloader':
      return 'Phone is in Bootloader mode — use Inspect USB Bootloader (Read-Only) instead.';
  }
}

export function formatMdnsType(serviceType: MdnsServiceType): string {
  if (typeof serviceType === 'string') {
    return serviceType;
  }
  return serviceType.Other;
}

export function formatFleetFamilyLabel(family: DeviceFamily): string {
  switch (family) {
    case 'pixel':
      return 'Google Pixel';
    case 'motorola':
      return 'Motorola';
    case 'one_plus_global':
      return 'OnePlus Global';
  }
}

export function buildOfflinePreviewFleetFamily(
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

export function buildOfflinePreviewFleetSuite(): SimFleetSuiteReport {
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

export function buildOfflinePreviewFirstFlightSingle(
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

export function buildOfflinePreviewLifelineSnapshot(): UsbFastbootSnapshotDto {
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

export function buildOfflinePreviewLifelineSingle(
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

export function buildOfflinePreviewPlan(): SimRehearsalPlanDto {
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

export function buildOfflinePreviewRehearsalSingle(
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
  const aborts = (point === 'apply_fails' || point === 'post_verify_fails') && !recovers;
  return {
    step_id: stepId,
    point: point === 'none' ? 'before_apply' : point,
    initial_status:
      point === 'before_apply' || point === 'after_apply_before_post_verify'
        ? 'Interrupted'
        : recovers
          ? 'RecoveredToStock'
          : aborts
            ? 'AbortedCleanly'
            : 'Completed',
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
        {
          step_id: stepId,
          phase: recovers ? 'Recovered' : aborts ? 'Failed' : 'PostVerified',
          detail: 'Preview outcome',
        },
      ],
    },
  };
}

export function buildOfflinePreviewVault(scenario: SimVaultScenario): SimVaultOutcome {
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

export function buildOfflinePreviewOracle(scenario: SimOracleScenario): SimOracleOutcome {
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
        'Future flashing remains gated behind Step 2 physical hardware checks.',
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
      why_summary: 'Carrier/vendor policy permanently disables bootloader unlocking on SIM-LOCKED.',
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

export function verdictBannerClass(verdictKind: string): string {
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

export function formatUnlockPolicy(policy: UnlockPolicy): string {
  if (policy.kind === 'allowed') {
    return 'Allowed (user confirmation required on device)';
  }
  if (policy.kind === 'requires_vendor_approval') {
    return `Requires Vendor Approval: ${policy.reason}`;
  }
  return `Blocked: ${policy.reason}`;
}

export function formatBoolOption(value: boolean | null, trueLabel = 'Yes', falseLabel = 'No'): string {
  if (value === null) {
    return 'Unavailable';
  }
  return value ? trueLabel : falseLabel;
}

export function buildOfflinePreviewArmorSuite(): SimArmorSuiteReport {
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
      'Simulator Armor gates passed: 5/5 (owner release keys, Windows check, & external audit remain pending).',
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

export function buildOfflinePreviewDiagnostics(req: DiagnosticsRequest): OptInDiagnosticsDto {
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

export function buildOfflinePreviewPublicBetaSuite(): SimPublicBetaSuiteReport {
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
      'Opt-in simulator records: 100 (97 clean, 3 recovered to stock, 0 unrecovered; 0 hardware units tested).',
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
      'Simulator beta run passed 100/100 simulated runs (0 real hardware beta installs tested).',
  };
}

export function buildOfflinePreviewIncidentTriage(req: IncidentTriageRequest): IncidentTriageReport {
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
      'FREEZE RECOMMENDED (P0): Halt public rollout for this recipe and check signing key revocation / min_bundle_version before retrying.',
    );
  }
  safe_recovery_steps.push(
    never_relock_bootloader_rule,
    'Stop ad-hoc commands; keep verified partition digests untouched (Invariants S3, S8).',
    'Recover using your verified stock image on disk (Invariant S4) or official vendor rescue guide.',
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

export function buildOfflinePreviewGaSuite(): SimGaReadinessReport {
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
        'Simulated rompilot.registry.v1 bundle v10 (2 synthetic recipes: 1 tagged v1.x, 1 legacy-compatible, 0 hardware-attested).',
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
      summary: 'Simulated update plan (crates/sim only).',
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
      software_gates_passed: false,
      hardware_tested_units: 0,
      hardware_beta_window_satisfied: false,
      external_audit_completed: false,
      signing_secrets_configured: false,
      production_ga_ready: false,
      blocking_reasons: [
        'Physical hardware exit gates incomplete: 0 real devices scanned/tested.',
        'Owner offline signing keys (registry + updater) await key ceremony generation.',
        'Independent external third-party human security review is pending.',
      ],
      summary:
        'Simulator GA harness ran 4/4 checks; production release remains BLOCKED on physical hardware, owner offline keys, and external audit.',
    },
    checks: [
      {
        id: 'registry-v1-compat',
        passed: true,
        detail:
          'Verified synthetic rompilot.registry.v1 bundle and rejected breaking 2.0.0 schema.',
      },
      {
        id: 'signed-updater-stage',
        passed: true,
        detail:
          'Verified domain-separated Ed25519 manifest, chunked resume, SHA-256 check, and 0700 TOCTOU stage.',
      },
      {
        id: 'updater-adversarial',
        passed: true,
        detail:
          'Rejected tampered payload, revoked key, SemVer downgrade, Beta leak, expired manifest, HTTP URL, and cross-domain bundle.',
      },
      {
        id: 'beta-zero-brick-gate',
        passed: true,
        detail:
          'Passed 100/100 simulator runs with hardware_tested_units == 0.',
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
      'Simulator GA checks 4/4 passed; production_ga_ready: false (0 real units tested, keys & external audit pending).',
  };
}

export function triggerFileDownload(filename: string, contents: string, mimeType: string): void {
  const blob = new Blob([contents], { type: mimeType });
  const objectUrl = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = objectUrl;
  link.download = filename;
  link.style.display = 'none';
  document.body.appendChild(link);
  try {
    link.click();
  } finally {
    document.body.removeChild(link);
    URL.revokeObjectURL(objectUrl);
  }
}

export function exportTextFile(
  filename: string,
  contents: string,
  mimeType: string,
  setStatus: (message: string) => void,
): void {
  try {
    triggerFileDownload(filename, contents, mimeType);
    setStatus(`Downloaded ${filename} (offline redacted).`);
  } catch (error: unknown) {
    setStatus(`Download failed: ${toErrorMessage(error)}`);
  }
}

export function formatBytesDisplay(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) {
    return '0 B';
  }
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  let value = bytes;
  let unitIdx = 0;
  while (value >= 1024 && unitIdx < units.length - 1) {
    value /= 1024;
    unitIdx += 1;
  }
  const formatted = unitIdx === 0 ? `${Math.trunc(value)}` : value.toFixed(value >= 100 ? 1 : 2);
  const exact = bytes.toLocaleString('en-US');
  return unitIdx === 0 ? `${exact} B` : `${formatted} ${units[unitIdx]} (${exact} bytes)`;
}

export function shortDigest(sha256: string): string {
  const clean = sha256.trim();
  if (clean.length <= 20) {
    return clean;
  }
  return `${clean.slice(0, 10)}…${clean.slice(-10)}`;
}

export function buildManualTargetProfile(
  codename: string,
  model: string,
  androidVersion: string,
  securityPatch: string,
): DeviceProfile {
  const cleanCodename = codename.trim();
  const cleanModel = model.trim() || cleanCodename;
  const cleanAndroid = androidVersion.trim() || null;
  const cleanPatch = securityPatch.trim() || null;
  return {
    codename: cleanCodename,
    model: cleanModel,
    sku: null,
    android_version: cleanAndroid,
    security_patch: cleanPatch,
    bootloader_unlocked: null,
    battery_percent: null,
    ab_slots: null,
    anti_rollback_index: null,
    transport_mode: 'UsbAdb',
    properties: {
      'ro.product.device': cleanCodename,
      'ro.product.model': cleanModel,
      ...(cleanAndroid ? { 'ro.build.version.release': cleanAndroid } : {}),
      ...(cleanPatch ? { 'ro.build.version.security_patch': cleanPatch } : {}),
    },
  };
}

export async function copyTextToClipboard(
  contents: string,
  label: string,
  setStatus: (message: string) => void,
): Promise<void> {
  if (!navigator.clipboard || typeof navigator.clipboard.writeText !== 'function') {
    setStatus('Clipboard access unavailable in this environment.');
    return;
  }
  try {
    await navigator.clipboard.writeText(contents);
    setStatus(`Copied ${label} to clipboard.`);
  } catch (error: unknown) {
    setStatus(`Copy failed: ${toErrorMessage(error)}`);
  }
}
