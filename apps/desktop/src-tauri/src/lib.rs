#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

#[cfg(all(feature = "dev-key-override", not(debug_assertions)))]
compile_error!(
    "dev-key-override cannot be enabled in release desktop builds (`not(debug_assertions)`)"
);
#[cfg(all(feature = "dev-sim", not(debug_assertions)))]
compile_error!(
    "dev-sim simulator feature cannot be enabled in release desktop builds (`not(debug_assertions)`)"
);

#[cfg(any(test, feature = "dev-sim"))]
use executor::InterruptPoint;
use inspect::{
    inspect_staged_file, redacted_file_label, InspectLimits, InspectRequest, InspectionReport,
    OfficialSourceHashMatch, PairedRomContext, VerifiedRegistryMatch,
};
use probe::{
    build_incident_triage_report, build_opt_in_diagnostics_bundle, discover_devices,
    discover_devices_dedup, discover_fastboot_devices, discover_mdns_services,
    pair_and_connect_with_code, pair_from_qr_mdns, probe_fastboot_read_only, render_qr_svg,
    scan_read_only_for, DeviceConnectionState, DeviceProfile, DiagnosticsBundle,
    DiagnosticsRequest, DiscoveredDevice, FastbootDevice, FastbootProbeReport,
    IncidentTriageReport, IncidentTriageRequest, MdnsService, PairingOutcome, PairingQrPayload,
    ProbeError, ProbeReport, ScoutEvidenceItem, ScoutReport, TransportMode,
};
#[cfg(any(test, feature = "dev-sim"))]
use registry::DeviceFamily;
use registry::{
    pinned_keys::{PRODUCTION_REGISTRY_PINNED_KEYS, PRODUCTION_UPDATE_PINNED_KEYS},
    Registry, RegistryCompatibilityReport, RegistryTrustPolicy, TrustTier,
};
use serde::Serialize;
#[cfg(any(test, feature = "dev-sim"))]
use sim::{
    build_sim_rehearsal_plan as build_sim_rehearsal_core, evaluate_sim_oracle_scenario,
    inspect_sim_lifeline_fastboot, run_exhaustive_rehearsal_fault_matrix, run_fake_scan,
    run_fake_scout_scan, run_sim_armor_suite as run_sim_armor_suite_core,
    run_sim_first_flight_single as run_sim_first_flight_single_core,
    run_sim_first_flight_suite as run_sim_first_flight_suite_core,
    run_sim_fleet_family as run_sim_fleet_family_core,
    run_sim_fleet_suite as run_sim_fleet_suite_core,
    run_sim_ga_readiness_suite as run_sim_ga_readiness_suite_core,
    run_sim_lifeline_consecutive_suite as run_sim_lifeline_suite_core,
    run_sim_lifeline_single as run_sim_lifeline_single_core,
    run_sim_public_beta_suite as run_sim_public_beta_suite_core,
    run_sim_vault_scenario as run_sim_vault_core, run_single_sim_rehearsal,
    RehearsalFaultCaseResult, SimArmorSuiteReport, SimFirstFlightFault, SimFirstFlightRunResult,
    SimFirstFlightSuiteReport, SimFleetFamilyGateResult, SimFleetSuiteReport, SimGaReadinessReport,
    SimLifelineRunResult, SimLifelineSuiteReport, SimOracleOutcome, SimOracleScenario,
    SimPublicBetaSuiteReport, SimRehearsalMatrixReport, SimRehearsalPlanDto, SimTransport,
    SimVaultOutcome, SimVaultScenario, SimulatedPhone,
};
use sources::{
    current_epoch_secs, search_all_sources, AggregatedSearchReport, MetadataCache,
    PublisherTrustPolicy, ReqwestSourceHttpClient, SignedPublisherManifest,
    VerifiedPublisherManifest, DEFAULT_SOURCE_DOWNLOAD_HOSTS, DEFAULT_SOURCE_DOWNLOAD_SUFFIXES,
    MAX_SOURCE_REDIRECT_HOPS,
};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};
use tauri::Manager;
use transport::{CommandOutput, CommandSpec, ProcessTransport, Transport, TransportError};
use vault::{
    check_platform_tools_status, install_platform_tools as install_platform_tools_core,
    open_verified_for_flash, resumable_download_and_verify, stage_file_for_inspection,
    verify_signed_update_manifest as verify_signed_update_manifest_core, DownloadFetcher,
    DownloadSpec, PlatformToolsStatus, ReqwestBlockingFetcher, UpdatePlatform, UpdateTrustPolicy,
    VerifiedUpdatePlan, BACKUP_LIMITATION_NOTICE, PLATFORM_TOOLS_ALLOWED_HOSTS,
};
use verdict::{assess, OracleAssessment};

/// Compile-time capability flags & key provisioning posture surfaced read-only to the UI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RuntimeModeDto {
    pub app_version: String,
    pub dev_sim_enabled: bool,
    pub dev_key_override_enabled: bool,
    pub release_keys_provisioned: bool,
    pub update_keys_provisioned: bool,
}

/// Read-only USB bootloader / fastboot discovery snapshot (live hardware or dev simulator).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UsbFastbootSnapshotDto {
    pub devices: Vec<FastbootDevice>,
    pub probe: Option<FastbootProbeReport>,
    pub note: String,
}

/// JSON-serializable response returned by the dev-only `run_sim_scan` command.
#[cfg(any(test, feature = "dev-sim"))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SimScanResponse {
    pub codename: String,
    pub model: String,
    pub verdict_kind: String,
    pub verdict_reason: String,
    pub evidence_count: usize,
    pub redacted: bool,
    pub all_commands_read_only: bool,
    pub recorded_commands_count: usize,
}

/// QR pairing payload SVG and URI returned by `generate_pairing_qr`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PairingQrResponse {
    pub qr_uri: String,
    pub qr_svg: String,
    pub service_name: String,
}

/// Combined device and mDNS endpoint discovery response for v0.1 Scout.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ScoutDiscoveryResponse {
    pub devices: Vec<DiscoveredDevice>,
    pub mdns_services: Vec<MdnsService>,
    pub m_dns_error_or_note: Option<String>,
    pub merged_duplicates_count: usize,
}

/// Exportable v0.1 Scout scan result containing the structured report, JSON, Markdown,
/// and scrubbed shareable Markdown for community/maintainer sharing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ScoutScanResultDto {
    pub report: ScoutReport,
    pub json_export: String,
    pub markdown_export: String,
    pub share_markdown_export: String,
}

/// Fail-closed v0.2 Oracle evaluation response including signature verification status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OracleEvaluationDto {
    pub assessment: OracleAssessment,
    pub signature_error: Option<String>,
    pub loaded_recipes_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trust_tier: Option<TrustTier>,
}

/// Exported offline, privacy-scrubbed `v0.8 Armor` opt-in diagnostics payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OptInDiagnosticsDto {
    pub bundle: DiagnosticsBundle,
    pub json: String,
    pub markdown: String,
}

/// Fail-closed v0.3 Vault artifact SHA-256 verification response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ArtifactVerifyDto {
    pub verified: bool,
    pub actual_sha256: Option<String>,
    pub bytes: Option<u64>,
    pub message: String,
    pub backup_limitation_notice: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DropCheckResultDto {
    pub report: InspectionReport,
    pub share_markdown_export: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VerifiedPublisherManifestDto {
    pub verified: VerifiedPublisherManifest,
    pub discovery_notice: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SourceDownloadResultDto {
    pub verified_path: String,
    pub sha256: String,
    pub bytes: u64,
    pub resumed_from_bytes: u64,
}

struct CountingTransport<T> {
    inner: T,
    commands_executed: AtomicUsize,
    all_read_only: AtomicBool,
}

impl<T> CountingTransport<T> {
    fn new(inner: T) -> Self {
        Self {
            inner,
            commands_executed: AtomicUsize::new(0),
            all_read_only: AtomicBool::new(true),
        }
    }

    fn count(&self) -> usize {
        self.commands_executed.load(Ordering::Relaxed)
    }

    fn all_commands_read_only(&self) -> bool {
        self.all_read_only.load(Ordering::Relaxed)
    }
}

impl<T: Transport> Transport for CountingTransport<T> {
    fn execute(&self, spec: &CommandSpec) -> Result<CommandOutput, TransportError> {
        let is_safe = spec.is_read_only() && spec.validate_scout_safe().is_ok();
        if !is_safe {
            self.all_read_only.store(false, Ordering::Relaxed);
        }
        self.commands_executed.fetch_add(1, Ordering::Relaxed);
        self.inner.execute(spec)
    }
}

fn resolve_app_data_root(app: &tauri::AppHandle) -> Result<PathBuf, String> {
    app.path()
        .app_local_data_dir()
        .map_err(|err| format!("failed to resolve app data directory: {err}"))
}

/// Falls back to PATH only when no managed install exists, never when one fails verification.
fn scout_transport_for_data_root(data_root: Option<&Path>) -> Result<ProcessTransport, String> {
    if let Some(root) = data_root {
        if std::fs::symlink_metadata(root.join("platform-tools")).is_ok() {
            let status = check_platform_tools_status(root).map_err(|err| err.to_string())?;
            if !status.installed {
                return Err(
                    "Managed platform-tools failed verification. Reinstall them from the app."
                        .to_string(),
                );
            }
            return Ok(ProcessTransport::scout_readonly_with_dir(PathBuf::from(
                status.install_dir,
            )));
        }
    }
    Ok(ProcessTransport::scout_readonly())
}

fn get_platform_tools_status_in_dir(data_root: &Path) -> Result<PlatformToolsStatus, String> {
    check_platform_tools_status(data_root).map_err(|err| err.to_string())
}

fn install_platform_tools_in_dir(
    data_root: &Path,
    license_accepted: bool,
) -> Result<PlatformToolsStatus, String> {
    let fetcher =
        ReqwestBlockingFetcher::new(PLATFORM_TOOLS_ALLOWED_HOSTS).map_err(|err| err.to_string())?;
    install_platform_tools_core(
        &fetcher,
        data_root,
        license_accepted,
        UpdatePlatform::current_host(),
    )
    .map_err(|err| err.to_string())
}

/// Returns compile-time feature posture and pinned-key provisioning state for the UI.
#[tauri::command]
fn get_runtime_mode() -> RuntimeModeDto {
    RuntimeModeDto {
        app_version: env!("CARGO_PKG_VERSION").to_string(),
        dev_sim_enabled: cfg!(feature = "dev-sim"),
        dev_key_override_enabled: cfg!(feature = "dev-key-override"),
        release_keys_provisioned: !PRODUCTION_REGISTRY_PINNED_KEYS.is_empty(),
        update_keys_provisioned: !PRODUCTION_UPDATE_PINNED_KEYS.is_empty(),
    }
}

/// Runs ADB/fastboot work off the UI thread; sync Tauri commands execute on the main thread.
async fn run_blocking<T: Send + 'static>(
    job: impl FnOnce() -> Result<T, String> + Send + 'static,
) -> Result<T, String> {
    tauri::async_runtime::spawn_blocking(job)
        .await
        .map_err(|err| format!("Device worker failed: {err}"))?
}

/// Checks whether managed Google `platform-tools` (`adb`, `fastboot`) is installed and licensed.
#[tauri::command]
async fn get_platform_tools_status(app: tauri::AppHandle) -> Result<PlatformToolsStatus, String> {
    let data_root = resolve_app_data_root(&app)?;
    run_blocking(move || get_platform_tools_status_in_dir(&data_root)).await
}

/// Downloads, SHA-256 verifies, and unpacks official Google `platform-tools` after SDK license consent.
#[tauri::command]
async fn install_platform_tools(
    app: tauri::AppHandle,
    license_accepted: bool,
) -> Result<PlatformToolsStatus, String> {
    let data_root = resolve_app_data_root(&app)?;
    tauri::async_runtime::spawn_blocking(move || {
        install_platform_tools_in_dir(&data_root, license_accepted)
    })
    .await
    .map_err(|err| format!("Platform tools installer worker failed: {err}"))?
}

/// Runs a read-only simulated device scan through `crates/sim` without touching real hardware.
#[cfg(any(test, feature = "dev-sim"))]
#[tauri::command]
fn run_sim_scan() -> Result<SimScanResponse, String> {
    let outcome = run_fake_scan(SimulatedPhone::default()).map_err(|err| err.to_string())?;

    Ok(SimScanResponse {
        codename: outcome.report.profile.codename,
        model: outcome.report.profile.model,
        verdict_kind: outcome.verdict.kind_label().to_string(),
        verdict_reason: outcome.verdict.reason().to_string(),
        evidence_count: outcome.verdict.evidence().len(),
        redacted: outcome.report.redacted,
        all_commands_read_only: outcome.all_commands_read_only,
        recorded_commands_count: outcome.recorded_commands_count,
    })
}

/// Generates a `WIFI:T:ADB` wireless pairing QR URI and SVG without echoing the raw passcode.
#[tauri::command]
fn generate_pairing_qr(
    service_name: String,
    passcode: String,
) -> Result<PairingQrResponse, String> {
    let payload = PairingQrPayload::new(service_name, passcode).map_err(|err| err.to_string())?;
    let qr_uri = payload.to_qr_uri();
    let qr_svg = render_qr_svg(&qr_uri).map_err(|err| err.to_string())?;

    Ok(PairingQrResponse {
        qr_uri,
        qr_svg,
        service_name: payload.service_name,
    })
}

/// Lists connected ADB devices and advertised mDNS endpoints in simulator or live read-only mode.
#[tauri::command]
async fn discover_scout_devices(
    app: tauri::AppHandle,
    use_simulator: bool,
) -> Result<ScoutDiscoveryResponse, String> {
    let data_root = app.path().app_local_data_dir().ok();
    run_blocking(move || discover_scout_devices_with_root(use_simulator, data_root.as_deref()))
        .await
}

fn discover_scout_devices_with_root(
    use_simulator: bool,
    data_root: Option<&Path>,
) -> Result<ScoutDiscoveryResponse, String> {
    if use_simulator {
        #[cfg(any(test, feature = "dev-sim"))]
        {
            let transport = SimTransport::default();
            return run_discovery(&transport, true);
        }
        #[cfg(not(any(test, feature = "dev-sim")))]
        {
            return Err(
                "Simulator mode is disabled in production builds (compile with --features dev-sim for simulation)."
                    .to_string(),
            );
        }
    }

    let transport = scout_transport_for_data_root(data_root)?;
    run_discovery(&transport, false)
}

fn run_discovery(
    transport: &dyn Transport,
    is_simulator: bool,
) -> Result<ScoutDiscoveryResponse, String> {
    let dedup = discover_devices_dedup(transport).map_err(|err| err.to_string())?;
    let merged_note = (dedup.merged_duplicates_count > 0).then(|| {
        format!(
            "Merged {} duplicate Wi-Fi entry(ies) by hardware serial; preferring USB cable.",
            dedup.merged_duplicates_count
        )
    });
    match discover_mdns_services(transport) {
        Ok(mdns_services) => {
            let base_note = if is_simulator {
                Some(
                    "Simulator mode: queried SimTransport::default() (no real hardware accessed)."
                        .to_string(),
                )
            } else if mdns_services.is_empty() && dedup.devices.is_empty() {
                Some("No USB devices or wireless ADB mDNS services detected yet.".to_string())
            } else {
                None
            };
            let combined_note = match (merged_note, base_note) {
                (Some(a), Some(b)) => Some(format!("{a} {b}")),
                (Some(a), None) => Some(a),
                (None, b) => b,
            };
            Ok(ScoutDiscoveryResponse {
                devices: dedup.devices,
                mdns_services,
                m_dns_error_or_note: combined_note,
                merged_duplicates_count: dedup.merged_duplicates_count,
            })
        }
        Err(err) => {
            let err_note = format!("mDNS discovery note: {err}");
            let combined_note = match merged_note {
                Some(a) => Some(format!("{a} {err_note}")),
                None => Some(err_note),
            };
            Ok(ScoutDiscoveryResponse {
                devices: dedup.devices,
                mdns_services: Vec::new(),
                m_dns_error_or_note: combined_note,
                merged_duplicates_count: dedup.merged_duplicates_count,
            })
        }
    }
}

/// Pairs with a wireless ADB endpoint using a 6-digit pairing code and connects via mDNS/endpoint.
#[tauri::command]
async fn pair_wireless_with_code(
    app: tauri::AppHandle,
    endpoint: String,
    pairing_code: String,
    connect_endpoint: Option<String>,
    use_simulator: bool,
) -> Result<PairingOutcome, String> {
    let data_root = app.path().app_local_data_dir().ok();
    run_blocking(move || {
        pair_wireless_with_code_with_root(
            endpoint,
            pairing_code,
            connect_endpoint,
            use_simulator,
            data_root.as_deref(),
        )
    })
    .await
}

fn pair_wireless_with_code_with_root(
    endpoint: String,
    pairing_code: String,
    connect_endpoint: Option<String>,
    use_simulator: bool,
    data_root: Option<&Path>,
) -> Result<PairingOutcome, String> {
    let normalized_connect = connect_endpoint
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());

    if use_simulator {
        #[cfg(any(test, feature = "dev-sim"))]
        {
            let transport = SimTransport::new(SimulatedPhone::default());
            return pair_and_connect_with_code(
                &transport,
                endpoint.trim(),
                pairing_code.trim(),
                normalized_connect,
            )
            .map_err(|err| err.to_string());
        }
        #[cfg(not(any(test, feature = "dev-sim")))]
        {
            return Err(
                "Simulator mode is disabled in production builds (compile with --features dev-sim for simulation)."
                    .to_string(),
            );
        }
    }

    let transport = scout_transport_for_data_root(data_root)?;
    pair_and_connect_with_code(
        &transport,
        endpoint.trim(),
        pairing_code.trim(),
        normalized_connect,
    )
    .map_err(|err| err.to_string())
}

/// Discovers a pairing service via mDNS matching `service_name` and pairs/connects wirelessly.
#[tauri::command]
async fn pair_wireless_from_qr(
    app: tauri::AppHandle,
    service_name: String,
    passcode: String,
    use_simulator: bool,
) -> Result<PairingOutcome, String> {
    let data_root = app.path().app_local_data_dir().ok();
    run_blocking(move || {
        pair_wireless_from_qr_with_root(service_name, passcode, use_simulator, data_root.as_deref())
    })
    .await
}

fn pair_wireless_from_qr_with_root(
    service_name: String,
    passcode: String,
    use_simulator: bool,
    data_root: Option<&Path>,
) -> Result<PairingOutcome, String> {
    let qr = PairingQrPayload::new(service_name, passcode).map_err(|err| err.to_string())?;

    if use_simulator {
        #[cfg(any(test, feature = "dev-sim"))]
        {
            let phone = SimulatedPhone {
                qr_service_name: qr.service_name.clone(),
                qr_passcode: qr.passcode.clone(),
                ..SimulatedPhone::default()
            };
            let transport = SimTransport::new(phone);
            return pair_from_qr_mdns(&transport, &qr).map_err(|err| err.to_string());
        }
        #[cfg(not(any(test, feature = "dev-sim")))]
        {
            return Err(
                "Simulator mode is disabled in production builds (compile with --features dev-sim for simulation)."
                    .to_string(),
            );
        }
    }

    let transport = scout_transport_for_data_root(data_root)?;
    pair_from_qr_mdns(&transport, &qr).map_err(|err| err.to_string())
}

/// Runs a read-only v0.1 Scout scan and returns the redacted report alongside JSON and Markdown.
#[tauri::command]
async fn run_scout_scan(
    app: tauri::AppHandle,
    target: Option<String>,
    transport_mode: Option<TransportMode>,
    pairing_method: Option<String>,
    use_simulator: bool,
) -> Result<ScoutScanResultDto, String> {
    let data_root = app.path().app_local_data_dir().ok();
    run_blocking(move || {
        run_scout_scan_with_root(
            target,
            transport_mode,
            pairing_method,
            use_simulator,
            data_root.as_deref(),
        )
    })
    .await
}

fn run_scout_scan_with_root(
    target: Option<String>,
    transport_mode: Option<TransportMode>,
    pairing_method: Option<String>,
    use_simulator: bool,
    data_root: Option<&Path>,
) -> Result<ScoutScanResultDto, String> {
    let normalized_target = target
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string);
    let normalized_method = pairing_method
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string);

    if use_simulator {
        #[cfg(any(test, feature = "dev-sim"))]
        {
            let mode = transport_mode.unwrap_or(TransportMode::WirelessAdb);
            validate_android_scan_mode(mode)?;
            let report = if normalized_target.is_none() && normalized_method.is_none() {
                let outcome = run_fake_scout_scan(SimulatedPhone::default())
                    .map_err(|err| err.to_string())?;
                outcome.scout_report
            } else {
                let transport = CountingTransport::new(SimTransport::default());
                let probe_report =
                    scan_read_only_for(&transport, normalized_target.as_deref(), mode)
                        .map_err(format_scout_scan_error)?;
                build_scout_report(
                    probe_report,
                    false,
                    transport.count(),
                    transport.all_commands_read_only(),
                    normalized_method,
                    normalized_target.as_deref(),
                )
            };

            let json_export = report.to_pretty_json().map_err(|err| err.to_string())?;
            let markdown_export = report.to_markdown();
            let share_markdown_export = report.to_shareable_markdown();
            return Ok(ScoutScanResultDto {
                report,
                json_export,
                markdown_export,
                share_markdown_export,
            });
        }
        #[cfg(not(any(test, feature = "dev-sim")))]
        {
            return Err(
                "Simulator mode is disabled in production builds (compile with --features dev-sim for simulation)."
                    .to_string(),
            );
        }
    }

    let transport = scout_transport_for_data_root(data_root)?;
    run_live_scout_scan_with_transport(
        transport,
        normalized_target,
        transport_mode,
        normalized_method,
    )
}

fn validate_android_scan_mode(mode: TransportMode) -> Result<TransportMode, String> {
    match mode {
        TransportMode::UsbAdb | TransportMode::WirelessAdb => Ok(mode),
        TransportMode::Fastboot => Err(
            "Device is in Fastboot mode; use Inspect USB Bootloader (Read-Only) rather than Android ADB scan."
                .to_string(),
        ),
        TransportMode::Unknown => Err(
            "Refusing to scan device with Unknown ADB transport mode; wait for discovery to classify USB or Wi-Fi."
                .to_string(),
        ),
    }
}

fn ensure_discovered_state_scannable(device: &DiscoveredDevice) -> Result<(), String> {
    match &device.state {
        DeviceConnectionState::Device => Ok(()),
        DeviceConnectionState::Recovery => Err(
            "Device is in Recovery mode; showing mode only and refusing booted Android scan."
                .to_string(),
        ),
        DeviceConnectionState::Sideload => Err(
            "Device is in ADB Sideload mode; showing mode only and refusing booted Android scan."
                .to_string(),
        ),
        DeviceConnectionState::Bootloader => Err(
            "Device is in Bootloader mode; use Inspect USB Bootloader (Read-Only) instead."
                .to_string(),
        ),
        DeviceConnectionState::NoPermissions => Err(
            "Device reports Linux `no permissions`; configure udev/plugdev permissions, replug USB, and retry."
                .to_string(),
        ),
        DeviceConnectionState::Unauthorized => Err(
            "Device is unauthorized; unlock the phone and tap Allow on the USB debugging dialog."
                .to_string(),
        ),
        DeviceConnectionState::Authorizing => Err(
            "Device is still authorizing; wait or confirm the USB debugging dialog until state becomes Ready."
                .to_string(),
        ),
        DeviceConnectionState::Offline => Err(
            "Device is offline; replug the USB cable or toggle USB debugging off and back on."
                .to_string(),
        ),
        DeviceConnectionState::Unknown(raw) => Err(format!(
            "Device is in '{raw}' state and cannot be scanned as booted Android."
        )),
    }
}

fn format_scout_scan_error(err: ProbeError) -> String {
    match err {
        ProbeError::Transport(TransportError::Disconnected) => {
            "Device disconnected mid-scan; check the USB cable or connection and retry (no partial scan or verdict recorded)."
                .to_string()
        }
        other => other.to_string(),
    }
}

fn run_live_scout_scan_with_transport<T: Transport>(
    inner: T,
    target: Option<String>,
    passed_mode: Option<TransportMode>,
    pairing_method: Option<String>,
) -> Result<ScoutScanResultDto, String> {
    let target = target.ok_or_else(|| {
        "Select a ready USB or Wi-Fi device first so every read-only ADB command targets one device with -s."
            .to_string()
    })?;

    let transport = CountingTransport::new(inner);
    let discovered = discover_devices(&transport).map_err(format_scout_scan_error)?;
    let matched = discovered
        .iter()
        .find(|dev| dev.target == target)
        .ok_or_else(|| {
            "Selected device is no longer connected; reconnect and wait for polling before scanning (no partial scan or verdict recorded)."
                .to_string()
        })?;
    ensure_discovered_state_scannable(matched)?;

    let mode = validate_android_scan_mode(passed_mode.unwrap_or(matched.transport_mode))?;
    let probe_report =
        scan_read_only_for(&transport, Some(&target), mode).map_err(format_scout_scan_error)?;
    let report = build_scout_report(
        probe_report,
        true,
        transport.count(),
        transport.all_commands_read_only(),
        pairing_method,
        Some(&target),
    );
    let json_export = report.to_pretty_json().map_err(|err| err.to_string())?;
    let markdown_export = report.to_markdown();
    let share_markdown_export = report.to_shareable_markdown();

    Ok(ScoutScanResultDto {
        report,
        json_export,
        markdown_export,
        share_markdown_export,
    })
}

fn build_scout_report(
    probe_report: ProbeReport,
    hardware_verified: bool,
    commands_count: usize,
    all_read_only: bool,
    pairing_method: Option<String>,
    target: Option<&str>,
) -> ScoutReport {
    let verdict = verdict::evaluate(&probe_report.profile, &Registry::empty());
    let evidence: Vec<ScoutEvidenceItem> = verdict
        .evidence()
        .iter()
        .map(|item| ScoutEvidenceItem {
            source: item.source.clone(),
            key: item.key.clone(),
            value: item.value.clone(),
        })
        .collect();

    let read_only_verified = commands_count > 0 && all_read_only;
    let target_display = target.unwrap_or("[REDACTED]");

    ScoutReport::new(
        probe_report,
        hardware_verified,
        read_only_verified,
        commands_count,
        pairing_method,
        target_display,
        verdict.kind_label(),
        verdict.reason(),
        evidence,
    )
}

/// Verifies an optional signed registry bundle offline and evaluates a v0.2 Oracle verdict.
///
/// Any missing, invalid, or untrusted signature fails closed against [`Registry::empty()`].
const MAX_SIGNED_BUNDLE_BYTES: usize = 4 * 1024 * 1024;
const MAX_LOCAL_ARTIFACT_BYTES: u64 = 16 * 1024 * 1024 * 1024;

fn unix_secs_to_rfc3339_utc(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = rem / 3_600;
    let minute = (rem % 3_600) / 60;
    let second = rem % 60;

    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}Z")
}

fn current_utc_rfc3339() -> Result<String, String> {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| {
            "System clock precedes Unix epoch; failing closed on registry expiry check.".to_string()
        })?
        .as_secs();
    Ok(unix_secs_to_rfc3339_utc(secs))
}

fn redact_local_path_in_error(msg: &str, path: &Path) -> String {
    let mut cleaned = msg.to_string();
    let label = path
        .file_name()
        .and_then(|name| name.to_str())
        .filter(|name| !name.is_empty())
        .unwrap_or("artifact");
    if let Some(full) = path.to_str().filter(|p| !p.is_empty()) {
        cleaned = cleaned.replace(full, label);
    }
    if let Some(parent) = path
        .parent()
        .and_then(|p| p.to_str())
        .filter(|p| !p.is_empty())
    {
        cleaned = cleaned.replace(parent, "[REDACTED_DIR]");
    }
    cleaned
}

#[tauri::command]
fn evaluate_oracle_verdict(
    profile: DeviceProfile,
    bundle_json: Option<String>,
    verifying_key_hex: Option<String>,
) -> Result<OracleEvaluationDto, String> {
    let raw_bundle = bundle_json
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let raw_key = verifying_key_hex
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    if let Some(bundle) = raw_bundle {
        if bundle.len() > MAX_SIGNED_BUNDLE_BYTES {
            let empty = Registry::empty();
            let assessment = assess(&profile, &empty);
            return Ok(OracleEvaluationDto {
                assessment,
                signature_error: Some(
                    "Signed registry bundle exceeds maximum allowed size of 4 MiB.".to_string(),
                ),
                loaded_recipes_count: 0,
                trust_tier: None,
            });
        }
    }

    if raw_key.is_some() && !cfg!(feature = "dev-key-override") {
        let empty = Registry::empty();
        let assessment = assess(&profile, &empty);
        return Ok(OracleEvaluationDto {
            assessment,
            signature_error: Some(
                "User-supplied verifying keys are rejected in production builds; only compiled-in pinned keys are trusted (UntrustedKey)."
                    .to_string(),
            ),
            loaded_recipes_count: 0,
            trust_tier: None,
        });
    }

    match raw_bundle {
        Some(bundle) => {
            let now_utc = current_utc_rfc3339()?;
            let mut policy = RegistryTrustPolicy::production_pinned(Some(now_utc));
            let supplied_key = if cfg!(feature = "dev-key-override") {
                policy.allow_unpinned_custom_key = raw_key.is_some();
                raw_key
            } else {
                None
            };
            match Registry::from_signed_bundle_with_policy(bundle, supplied_key, &policy) {
                Ok((verified_registry, trust_tier)) => {
                    let loaded_recipes_count = verified_registry.recipes().len();
                    let assessment = assess(&profile, &verified_registry);
                    Ok(OracleEvaluationDto {
                        assessment,
                        signature_error: None,
                        loaded_recipes_count,
                        trust_tier: Some(trust_tier),
                    })
                }
                Err(err) => {
                    let empty = Registry::empty();
                    let assessment = assess(&profile, &empty);
                    Ok(OracleEvaluationDto {
                        assessment,
                        signature_error: Some(err.to_string()),
                        loaded_recipes_count: 0,
                        trust_tier: None,
                    })
                }
            }
        }
        None => {
            let empty = Registry::empty();
            let assessment = assess(&profile, &empty);
            Ok(OracleEvaluationDto {
                assessment,
                signature_error: if raw_key.is_some() {
                    Some(
                        "Signed registry bundle JSON is required alongside verifying key override."
                            .to_string(),
                    )
                } else {
                    None
                },
                loaded_recipes_count: 0,
                trust_tier: None,
            })
        }
    }
}

/// Runs a synthetic v0.2 Oracle scenario in `crates/sim` with an ephemeral signed registry.
#[cfg(any(test, feature = "dev-sim"))]
#[tauri::command]
fn run_sim_oracle_scenario(scenario: SimOracleScenario) -> Result<SimOracleOutcome, String> {
    evaluate_sim_oracle_scenario(scenario).map_err(|err| err.to_string())
}

/// Runs a synthetic v0.3 Vault check (resumable download, corruption/truncation, archive safety, or backup/restore).
#[cfg(any(test, feature = "dev-sim"))]
#[tauri::command]
fn run_sim_vault_check(scenario: SimVaultScenario) -> Result<SimVaultOutcome, String> {
    run_sim_vault_core(scenario).map_err(|err| err.to_string())
}

/// Verifies a local ROM or stock artifact's SHA-256 over a regular, non-symlink file off the UI thread.
#[tauri::command]
async fn verify_local_artifact_sha256(
    file_path: String,
    expected_sha256: String,
) -> Result<ArtifactVerifyDto, String> {
    let trimmed_path = file_path.trim().to_string();
    let trimmed_sha = expected_sha256.trim().to_ascii_lowercase();
    if trimmed_path.is_empty() || trimmed_path.split(['/', '\\']).any(|seg| seg == "..") {
        return Err("Provide a clean file path without '..' traversal.".to_string());
    }

    tauri::async_runtime::spawn_blocking(move || {
        let path = Path::new(&trimmed_path);
        let file_label = path
            .file_name()
            .and_then(|name| name.to_str())
            .filter(|name| !name.is_empty())
            .unwrap_or("artifact")
            .to_string();

        let meta = match std::fs::symlink_metadata(path) {
            Ok(meta) => meta,
            Err(err) => {
                return ArtifactVerifyDto {
                    verified: false,
                    actual_sha256: None,
                    bytes: None,
                    message: format!(
                        "Artifact rejected (fail-closed): '{file_label}' could not be inspected ({}).",
                        err.kind()
                    ),
                    backup_limitation_notice: BACKUP_LIMITATION_NOTICE.to_string(),
                };
            }
        };

        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return ArtifactVerifyDto {
                verified: false,
                actual_sha256: None,
                bytes: None,
                message: format!(
                    "Artifact rejected (fail-closed): '{file_label}' must be a regular non-symlink file."
                ),
                backup_limitation_notice: BACKUP_LIMITATION_NOTICE.to_string(),
            };
        }

        if meta.len() > MAX_LOCAL_ARTIFACT_BYTES {
            return ArtifactVerifyDto {
                verified: false,
                actual_sha256: None,
                bytes: None,
                message: format!(
                    "Artifact rejected (fail-closed): '{file_label}' exceeds the 16 GiB local verification cap."
                ),
                backup_limitation_notice: BACKUP_LIMITATION_NOTICE.to_string(),
            };
        }

        match open_verified_for_flash(path, &trimmed_sha, None) {
            Ok((_file, sha256, bytes)) => ArtifactVerifyDto {
                verified: true,
                actual_sha256: Some(sha256),
                bytes: Some(bytes),
                message: format!("SHA-256 verified ({bytes} bytes)."),
                backup_limitation_notice: BACKUP_LIMITATION_NOTICE.to_string(),
            },
            Err(err) => {
                let redacted = redact_local_path_in_error(&err.to_string(), path);
                ArtifactVerifyDto {
                    verified: false,
                    actual_sha256: None,
                    bytes: None,
                    message: format!("Artifact rejected (fail-closed): {redacted}"),
                    backup_limitation_notice: BACKUP_LIMITATION_NOTICE.to_string(),
                }
            }
        }
    })
    .await
    .map_err(|err| format!("Verification worker failed: {err}"))
}

/// Inspects a user-dropped ROM/fastboot/legacy/image/add-on artifact purely read-only by first
/// streaming it into a private `0700` stage with single-pass SHA-256 (Step 3 / D-011).
#[tauri::command]
async fn inspect_local_artifact(
    file_path: String,
    profile: DeviceProfile,
    official_source_url: Option<String>,
    official_expected_sha256: Option<String>,
    paired_rom: Option<PairedRomContext>,
    bundle_json: Option<String>,
) -> Result<DropCheckResultDto, String> {
    let trimmed_path = file_path.trim().to_string();
    if trimmed_path.is_empty() || trimmed_path.split(['/', '\\']).any(|seg| seg == "..") {
        return Err("Provide a clean local file path without '..' traversal.".to_string());
    }

    let official_source_match = match (
        official_source_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty()),
        official_expected_sha256
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty()),
    ) {
        (Some(url), Some(sha)) => Some(OfficialSourceHashMatch {
            project: "Official HTTPS Source".to_string(),
            version: "User-Supplied Hash".to_string(),
            source_url: url.to_string(),
            expected_sha256: sha.to_ascii_lowercase(),
        }),
        (None, None) => None,
        _ => {
            return Err(
                "Provide both the official https:// source URL and expected 64-char SHA-256 hash to check L2 Source-matched trust, or leave both blank."
                    .to_string(),
            );
        }
    };

    // Only pinned production registry bundles may elevate an artifact to L3Verified.
    let verified_registry = if let Some(bundle) = bundle_json
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if bundle.len() > MAX_SIGNED_BUNDLE_BYTES {
            return Err(
                "Signed registry bundle exceeds maximum allowed size of 4 MiB.".to_string(),
            );
        }
        let now_utc = current_utc_rfc3339()?;
        let policy = RegistryTrustPolicy::production_pinned(Some(now_utc));
        match Registry::from_signed_bundle_with_policy(bundle, None, &policy) {
            Ok((reg, TrustTier::PinnedProductionKey)) => Some(reg),
            _ => None,
        }
    } else {
        None
    };

    tauri::async_runtime::spawn_blocking(move || {
        let path = Path::new(&trimmed_path);
        let stage = stage_file_for_inspection(path, MAX_LOCAL_ARTIFACT_BYTES, "drop-check")
            .map_err(|err| redact_local_path_in_error(&err.to_string(), path))?;

        let registry_match = verified_registry.as_ref().and_then(|reg| {
            let recipe =
                reg.find_matching(&profile.codename, &profile.model, profile.sku.as_deref())?;
            let rom = recipe
                .roms
                .iter()
                .find(|entry| entry.sha256.eq_ignore_ascii_case(stage.sha256()))?;
            Some(VerifiedRegistryMatch {
                codename: recipe.codename.clone(),
                project: rom.project.clone(),
                version: rom.version.clone(),
                sha256: rom.sha256.clone(),
                key_id: reg.key_id().unwrap_or("pinned").to_string(),
                signature_verified: true,
            })
        });

        let ext = path
            .extension()
            .and_then(|s| s.to_str())
            .map(str::to_string);
        let label = redacted_file_label(path);
        let report = inspect_staged_file(
            stage.path(),
            &label,
            &InspectRequest {
                staged_sha256: stage.sha256().to_string(),
                staged_bytes: stage.bytes(),
                file_extension_hint: ext,
                profile,
                paired_rom,
                registry_match,
                official_source_match,
                limits: InspectLimits::default(),
            },
        )
        .map_err(|err| redact_local_path_in_error(&err.to_string(), path))?;

        let share_markdown_export = report.to_shareable_markdown();
        Ok(DropCheckResultDto {
            report,
            share_markdown_export,
        })
    })
    .await
    .map_err(|err| format!("Drop-and-check inspection worker failed: {err}"))?
}

fn shared_source_cache() -> &'static Mutex<MetadataCache> {
    static CACHE: OnceLock<Mutex<MetadataCache>> = OnceLock::new();
    CACHE.get_or_init(Mutex::default)
}

/// Discovers ROM builds from official HTTPS feeds (LineageOS, crDroid, /e/OS) and returns
/// non-scraped web installer links for Pixel projects (Step 4 / 04_ROM_SOURCES.md).
#[tauri::command]
async fn search_official_rom_sources(
    codename: String,
    is_pixel_hint: bool,
) -> Result<AggregatedSearchReport, String> {
    let clean = sources::sanitize_codename(&codename).map_err(|err| err.to_string())?;
    tauri::async_runtime::spawn_blocking(move || {
        let client = ReqwestSourceHttpClient::new().map_err(|err| err.to_string())?;
        let now_secs = current_epoch_secs();
        let mut cache = shared_source_cache()
            .lock()
            .map_err(|_| "ROM source metadata cache lock poisoned".to_string())?;
        Ok(search_all_sources(
            &clean,
            is_pixel_hint,
            &client,
            &mut cache,
            now_secs,
        ))
    })
    .await
    .map_err(|err| format!("ROM source discovery worker failed: {err}"))?
}

/// Verifies an opt-in Telegram Path B signed `rompilot.json` maintainer manifest against revocable
/// pinned publisher keys (`PRODUCTION_PUBLISHER_PINNED_KEYS`), refusing `t.me/s/` scraping & unpinned keys.
#[tauri::command]
fn verify_telegram_publisher_manifest(
    manifest_json: String,
    expected_codename: Option<String>,
    verifying_key_hex: Option<String>,
) -> Result<VerifiedPublisherManifestDto, String> {
    let trimmed = manifest_json.trim();
    if trimmed.is_empty() {
        return Err("Signed Telegram Path B rompilot.json manifest is required.".to_string());
    }
    if trimmed.len() > MAX_SIGNED_BUNDLE_BYTES {
        return Err("Publisher manifest exceeds maximum allowed size of 4 MiB.".to_string());
    }
    let trimmed_key = verifying_key_hex
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if trimmed_key.is_some() && !cfg!(feature = "dev-key-override") {
        return Err(
            "User-supplied verifying keys are rejected in production builds; publisher manifests require a reviewed compiled-in pinned key (UntrustedPublisherKey)."
                .to_string(),
        );
    }

    let manifest = SignedPublisherManifest::from_json(trimmed).map_err(|err| err.to_string())?;
    let now_utc = current_utc_rfc3339()?;
    let mut policy = PublisherTrustPolicy::production_pinned(
        Some(now_utc),
        DEFAULT_SOURCE_DOWNLOAD_HOSTS
            .iter()
            .map(|s| (*s).to_string())
            .collect(),
        DEFAULT_SOURCE_DOWNLOAD_SUFFIXES
            .iter()
            .map(|s| (*s).to_string())
            .collect(),
    );
    let supplied = if cfg!(feature = "dev-key-override") {
        policy.allow_unpinned_custom_key = trimmed_key.is_some();
        trimmed_key
    } else {
        None
    };

    let codename_ref = expected_codename
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let verified = manifest
        .verify_with_policy(supplied, &policy, codename_ref)
        .map_err(|err| err.to_string())?;

    Ok(VerifiedPublisherManifestDto {
        verified,
        discovery_notice:
            "Telegram Path B discovery only: Step 3 Inspector evaluates trust, and maintainer claims remain unverified."
                .to_string(),
    })
}

fn sanitize_download_leaf(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed == "."
        || trimmed == ".."
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains('\0')
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        return Err(format!("Unsafe download filename '{raw}' rejected."));
    }
    Ok(trimmed.to_string())
}

fn download_verified_rom_with_fetcher_core(
    data_root: &Path,
    fetcher: &dyn DownloadFetcher,
    url: &str,
    filename: &str,
    expected_sha256: &str,
    expected_bytes: u64,
) -> Result<SourceDownloadResultDto, String> {
    if data_root.as_os_str().is_empty() || !data_root.is_absolute() {
        return Err("App data directory must be an absolute path.".to_string());
    }
    if expected_bytes == 0 || expected_bytes > MAX_LOCAL_ARTIFACT_BYTES {
        return Err(format!(
            "Artifact byte size ({expected_bytes}) outside allowed range."
        ));
    }

    let safe_leaf = sanitize_download_leaf(filename)?;
    let downloads_dir = data_root.join("downloads");
    if let Ok(meta) = std::fs::symlink_metadata(&downloads_dir) {
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return Err(
                "App downloads directory must be a real non-symlink directory.".to_string(),
            );
        }
    }
    std::fs::create_dir_all(&downloads_dir)
        .map_err(|err| format!("Failed creating downloads directory: {err}"))?;

    let canonical_downloads = std::fs::canonicalize(&downloads_dir)
        .map_err(|err| format!("Failed resolving downloads directory: {err}"))?;
    let dest = canonical_downloads.join(&safe_leaf);

    let spec = DownloadSpec::new_with_suffixes(
        url.trim(),
        DEFAULT_SOURCE_DOWNLOAD_HOSTS,
        DEFAULT_SOURCE_DOWNLOAD_SUFFIXES,
        expected_sha256.trim().to_ascii_lowercase(),
        expected_bytes,
    )
    .map_err(|err| err.to_string())?;

    let artifact = resumable_download_and_verify(fetcher, &spec, &dest)
        .map_err(|err| redact_local_path_in_error(&err.to_string(), &dest))?;

    Ok(SourceDownloadResultDto {
        verified_path: artifact.path.display().to_string(),
        sha256: artifact.sha256,
        bytes: artifact.bytes,
        resumed_from_bytes: artifact.resumed_from_bytes,
    })
}

/// Resumable HTTPS ROM download into `<app_local_data>/downloads/<filename>` rejecting
/// off-list redirects, HTTP downgrades, and tampered hashes (`04_ROM_SOURCES.md`).
#[tauri::command]
async fn download_verified_rom_artifact(
    app: tauri::AppHandle,
    url: String,
    filename: String,
    expected_sha256: String,
    expected_bytes: u64,
) -> Result<SourceDownloadResultDto, String> {
    let data_root = resolve_app_data_root(&app)?;
    tauri::async_runtime::spawn_blocking(move || {
        let fetcher = ReqwestBlockingFetcher::new_with_redirects(
            DEFAULT_SOURCE_DOWNLOAD_HOSTS,
            DEFAULT_SOURCE_DOWNLOAD_SUFFIXES,
            MAX_SOURCE_REDIRECT_HOPS,
            8 * 1024 * 1024,
            true,
        )
        .map_err(|err| err.to_string())?;
        download_verified_rom_with_fetcher_core(
            &data_root,
            &fetcher,
            &url,
            &filename,
            &expected_sha256,
            expected_bytes,
        )
    })
    .await
    .map_err(|err| format!("ROM download worker failed: {err}"))?
}

/// Runs the offline `v0.8 Armor` security gate suite across all safety pillars.
#[cfg(any(test, feature = "dev-sim"))]
#[tauri::command]
fn run_sim_armor_suite() -> Result<SimArmorSuiteReport, String> {
    run_sim_armor_suite_core()
}

/// Builds an offline, privacy-scrubbed `v0.8 Armor` diagnostic bundle only when opt-in consent is granted.
#[tauri::command]
fn export_opt_in_diagnostics(request: DiagnosticsRequest) -> Result<OptInDiagnosticsDto, String> {
    let bundle = build_opt_in_diagnostics_bundle(&request).map_err(|err| err.to_string())?;
    let json = bundle.to_pretty_json();
    let markdown = bundle.to_markdown();
    Ok(OptInDiagnosticsDto {
        bundle,
        json,
        markdown,
    })
}

/// Runs the `v0.9 Public beta` 100-run simulator suite & opt-in success-rate ledger off the UI thread.
#[cfg(any(test, feature = "dev-sim"))]
#[tauri::command]
async fn run_sim_public_beta_suite(
    opt_in_installs: Option<u16>,
) -> Result<SimPublicBetaSuiteReport, String> {
    let target = opt_in_installs.unwrap_or(100);
    if target == 0 || target > 500 {
        return Err("opt_in_installs must be between 1 and 500.".to_string());
    }
    tauri::async_runtime::spawn_blocking(move || run_sim_public_beta_suite_core(target as usize))
        .await
        .map_err(|err| format!("Beta simulation worker failed: {err}"))?
}

/// Builds an offline, privacy-scrubbed `v0.9 Public beta` incident playbook draft only when opted in.
#[tauri::command]
fn generate_incident_triage_report(
    request: IncidentTriageRequest,
) -> Result<IncidentTriageReport, String> {
    build_incident_triage_report(&request).map_err(|err| err.to_string())
}

/// Verifies a signed registry bundle against the frozen `v1.0.0` compatibility contract (`major == 1`).
#[tauri::command]
fn check_registry_format_compatibility(
    bundle_json: String,
    verifying_key_hex: Option<String>,
) -> Result<RegistryCompatibilityReport, String> {
    let trimmed_bundle = bundle_json.trim();
    let trimmed_key = verifying_key_hex
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if trimmed_bundle.is_empty() {
        return Err("Signed registry bundle JSON is required.".to_string());
    }
    if trimmed_bundle.len() > MAX_SIGNED_BUNDLE_BYTES {
        return Err("Signed registry bundle exceeds maximum allowed size of 4 MiB.".to_string());
    }
    if trimmed_key.is_some() && !cfg!(feature = "dev-key-override") {
        return Err(
            "User-supplied verifying keys are rejected in production builds; compatibility checks require compiled-in pinned registry keys (UntrustedKey)."
                .to_string(),
        );
    }

    let now_utc = current_utc_rfc3339()?;
    let mut policy = RegistryTrustPolicy::production_pinned(Some(now_utc));
    let supplied = if cfg!(feature = "dev-key-override") {
        policy.allow_unpinned_custom_key = trimmed_key.is_some();
        trimmed_key
    } else {
        None
    };
    Registry::inspect_signed_bundle_compatibility(trimmed_bundle, supplied, &policy)
        .map_err(|err| err.to_string())
}

/// Verifies a signed auto-update manifest offline (Ed25519 verify-before-parse, SemVer monotonicity, HTTPS allowlist).
///
/// Enforces compiled `env!("CARGO_PKG_VERSION")` and `allow_prerelease = false` on the Rust side so callers
/// cannot bypass downgrade or Stable-channel protections via IPC overrides.
#[tauri::command]
fn verify_signed_update_manifest(
    manifest_json: String,
    verifying_key_hex: Option<String>,
    platform: Option<String>,
) -> Result<VerifiedUpdatePlan, String> {
    if manifest_json.len() > MAX_SIGNED_BUNDLE_BYTES + 1024 {
        return Err("Signed update manifest exceeds maximum allowed size of 4 MiB.".to_string());
    }
    let trimmed_key = verifying_key_hex
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if trimmed_key.is_some_and(|k| k.len() > 256) {
        return Err("Verifying key hex exceeds maximum allowed length.".to_string());
    }
    if platform.as_ref().is_some_and(|p| p.len() > 32) {
        return Err("Platform identifier exceeds maximum allowed length.".to_string());
    }

    let trimmed_manifest = manifest_json.trim();
    if trimmed_manifest.is_empty() {
        return Err("Signed update manifest JSON is required.".to_string());
    }
    if trimmed_manifest.len() > MAX_SIGNED_BUNDLE_BYTES {
        return Err("Signed update manifest exceeds maximum allowed size of 4 MiB.".to_string());
    }
    if trimmed_key.is_some() && !cfg!(feature = "dev-key-override") {
        return Err(
            "User-supplied verifying keys are rejected in production builds; update manifests verify only against compiled-in pinned release keys (UpdateUntrustedKey)."
                .to_string(),
        );
    }

    let target_platform = match platform.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => UpdatePlatform::parse(raw).map_err(|err| err.to_string())?,
        None => UpdatePlatform::current_host(),
    };
    let now_utc = current_utc_rfc3339()?;
    let mut policy = UpdateTrustPolicy::production_pinned(
        env!("CARGO_PKG_VERSION"),
        target_platform,
        Some(now_utc),
    );
    let supplied = if cfg!(feature = "dev-key-override") {
        policy.allow_unpinned_custom_key = trimmed_key.is_some();
        trimmed_key
    } else {
        None
    };
    verify_signed_update_manifest_core(trimmed_manifest, supplied, &policy)
        .map_err(|err| err.to_string())
}

/// Runs the `v1.0 GA` simulator suite (registry 1.0.0 compat, signed updater, zero-brick beta gate) off the UI thread.
#[cfg(any(test, feature = "dev-sim"))]
#[tauri::command]
async fn run_sim_ga_readiness_suite() -> Result<SimGaReadinessReport, String> {
    tauri::async_runtime::spawn_blocking(run_sim_ga_readiness_suite_core)
        .await
        .map_err(|err| format!("GA readiness worker failed: {err}"))?
}

/// Builds and dry-run validates a synthetic v0.4 Rehearsal plan.
#[cfg(any(test, feature = "dev-sim"))]
#[tauri::command]
fn build_sim_rehearsal_plan(already_unlocked: bool) -> Result<SimRehearsalPlanDto, String> {
    build_sim_rehearsal_core(already_unlocked)
}

/// Runs a single simulated v0.4 Rehearsal (with optional fault injection and S12 consent gate).
#[cfg(any(test, feature = "dev-sim"))]
#[tauri::command]
fn run_sim_rehearsal_single(
    already_unlocked: bool,
    inject_step_id: Option<String>,
    inject_point: Option<InterruptPoint>,
    erasure_consent_granted: bool,
) -> Result<RehearsalFaultCaseResult, String> {
    run_single_sim_rehearsal(
        already_unlocked,
        inject_step_id,
        inject_point,
        erasure_consent_granted,
    )
}

/// Runs the exhaustive v0.4 Rehearsal matrix across every step and interruption/fault point.
#[cfg(any(test, feature = "dev-sim"))]
#[tauri::command]
fn run_sim_rehearsal_matrix() -> Result<SimRehearsalMatrixReport, String> {
    run_exhaustive_rehearsal_fault_matrix()
}

/// Inspects attached USB bootloader/fastboot devices strictly read-only for v0.5 Lifeline.
#[tauri::command]
async fn inspect_usb_fastboot_devices(
    app: tauri::AppHandle,
    use_simulator: bool,
) -> Result<UsbFastbootSnapshotDto, String> {
    let data_root = app.path().app_local_data_dir().ok();
    run_blocking(move || {
        inspect_usb_fastboot_devices_with_root(use_simulator, data_root.as_deref())
    })
    .await
}

fn inspect_usb_fastboot_devices_with_root(
    use_simulator: bool,
    data_root: Option<&Path>,
) -> Result<UsbFastbootSnapshotDto, String> {
    if use_simulator {
        #[cfg(any(test, feature = "dev-sim"))]
        {
            let sim_snapshot = inspect_sim_lifeline_fastboot().map_err(|err| err.to_string())?;
            return Ok(UsbFastbootSnapshotDto {
                devices: sim_snapshot.devices,
                probe: sim_snapshot.probe,
                note: sim_snapshot.note,
            });
        }
        #[cfg(not(any(test, feature = "dev-sim")))]
        {
            return Err(
                "Simulator mode is disabled in production builds (compile with --features dev-sim for simulation)."
                    .to_string(),
            );
        }
    }

    let transport = scout_transport_for_data_root(data_root)?;
    let devices = discover_fastboot_devices(&transport).map_err(|err| err.to_string())?;
    let probe = if let Some(first) = devices.first() {
        Some(
            probe_fastboot_read_only(&transport, Some(&first.target))
                .map_err(|err| err.to_string())?,
        )
    } else {
        None
    };

    let note = if devices.is_empty() {
        "No live USB bootloader device attached.".to_string()
    } else {
        format!(
            "Read-only fastboot probe completed on {} attached USB bootloader target(s).",
            devices.len()
        )
    };

    Ok(UsbFastbootSnapshotDto {
        devices,
        probe,
        note,
    })
}

/// Runs a single simulated v0.5 Lifeline stock-recovery workflow in `crates/sim`.
#[cfg(any(test, feature = "dev-sim"))]
#[tauri::command]
fn run_sim_lifeline_single(
    dry_run: bool,
    inject_usb_drop: bool,
    erasure_consent_granted: bool,
) -> Result<SimLifelineRunResult, String> {
    run_sim_lifeline_single_core(dry_run, inject_usb_drop, erasure_consent_granted)
}

/// Runs consecutive simulated v0.5 Lifeline stock-recovery runs alongside safety-gate checks.
#[cfg(any(test, feature = "dev-sim"))]
#[tauri::command]
fn run_sim_lifeline_suite(runs: usize) -> Result<SimLifelineSuiteReport, String> {
    run_sim_lifeline_suite_core(runs)
}

/// Runs a single simulated v0.6 First Flight guided unlock & LineageOS workflow in `crates/sim`.
#[cfg(any(test, feature = "dev-sim"))]
#[tauri::command]
fn run_sim_first_flight_single(
    dry_run: bool,
    start_locked: bool,
    inject_fault: SimFirstFlightFault,
    erasure_consent_granted: bool,
    unlock_confirmed_on_device: bool,
) -> Result<SimFirstFlightRunResult, String> {
    run_sim_first_flight_single_core(
        dry_run,
        start_locked,
        inject_fault,
        erasure_consent_granted,
        unlock_confirmed_on_device,
    )
}

/// Runs consecutive simulated v0.6 First Flight runs (20/20 clean + fault/rollback gates).
#[cfg(any(test, feature = "dev-sim"))]
#[tauri::command]
fn run_sim_first_flight_suite(installs: usize) -> Result<SimFirstFlightSuiteReport, String> {
    run_sim_first_flight_suite_core(installs)
}

/// Runs a simulated v0.7 Fleet per-family gate check (dry-run, carrier refusal, or fault injection).
#[cfg(any(test, feature = "dev-sim"))]
#[tauri::command]
fn run_sim_fleet_family(
    family: DeviceFamily,
    dry_run: bool,
    test_carrier_block: bool,
    inject_fault: SimFirstFlightFault,
) -> Result<SimFleetFamilyGateResult, String> {
    run_sim_fleet_family_core(family, dry_run, test_carrier_block, inject_fault)
}

/// Runs the full v0.7 Fleet simulator gate suite across Pixel, Motorola, and OnePlus Global.
#[cfg(any(test, feature = "dev-sim"))]
#[tauri::command]
fn run_sim_fleet_suite() -> Result<SimFleetSuiteReport, String> {
    run_sim_fleet_suite_core()
}

#[cfg(any(test, feature = "dev-sim"))]
fn configure_invoke_handler(builder: tauri::Builder<tauri::Wry>) -> tauri::Builder<tauri::Wry> {
    builder.invoke_handler(tauri::generate_handler![
        get_runtime_mode,
        get_platform_tools_status,
        install_platform_tools,
        run_sim_scan,
        generate_pairing_qr,
        discover_scout_devices,
        pair_wireless_with_code,
        pair_wireless_from_qr,
        run_scout_scan,
        evaluate_oracle_verdict,
        run_sim_oracle_scenario,
        run_sim_vault_check,
        verify_local_artifact_sha256,
        inspect_local_artifact,
        search_official_rom_sources,
        verify_telegram_publisher_manifest,
        download_verified_rom_artifact,
        build_sim_rehearsal_plan,
        run_sim_rehearsal_single,
        run_sim_rehearsal_matrix,
        inspect_usb_fastboot_devices,
        run_sim_lifeline_single,
        run_sim_lifeline_suite,
        run_sim_first_flight_single,
        run_sim_first_flight_suite,
        run_sim_fleet_family,
        run_sim_fleet_suite,
        run_sim_armor_suite,
        export_opt_in_diagnostics,
        run_sim_public_beta_suite,
        generate_incident_triage_report,
        check_registry_format_compatibility,
        verify_signed_update_manifest,
        run_sim_ga_readiness_suite,
    ])
}

#[cfg(not(any(test, feature = "dev-sim")))]
fn configure_invoke_handler(builder: tauri::Builder<tauri::Wry>) -> tauri::Builder<tauri::Wry> {
    builder.invoke_handler(tauri::generate_handler![
        get_runtime_mode,
        get_platform_tools_status,
        install_platform_tools,
        generate_pairing_qr,
        discover_scout_devices,
        pair_wireless_with_code,
        pair_wireless_from_qr,
        run_scout_scan,
        evaluate_oracle_verdict,
        verify_local_artifact_sha256,
        inspect_local_artifact,
        search_official_rom_sources,
        verify_telegram_publisher_manifest,
        download_verified_rom_artifact,
        inspect_usb_fastboot_devices,
        export_opt_in_diagnostics,
        generate_incident_triage_report,
        check_registry_format_compatibility,
        verify_signed_update_manifest,
    ])
}

/// Launches the RomPilot Tauri 2 desktop application.
#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    if let Err(err) =
        configure_invoke_handler(tauri::Builder::default()).run(tauri::generate_context!())
    {
        panic!("error while running RomPilot desktop shell: {err}");
    }
}

#[cfg(test)]
mod tests {
    use super::{
        build_sim_rehearsal_plan, discover_scout_devices_with_root, evaluate_oracle_verdict,
        generate_pairing_qr, get_platform_tools_status_in_dir, get_runtime_mode,
        inspect_usb_fastboot_devices_with_root, pair_wireless_from_qr_with_root,
        pair_wireless_with_code_with_root, run_scout_scan_with_root, run_sim_first_flight_single,
        run_sim_first_flight_suite, run_sim_fleet_family, run_sim_fleet_suite,
        run_sim_lifeline_single, run_sim_lifeline_suite, run_sim_oracle_scenario,
        run_sim_rehearsal_matrix, run_sim_rehearsal_single, run_sim_scan, run_sim_vault_check,
        verify_local_artifact_sha256,
    };
    #[allow(unused_imports)]
    use executor::InterruptPoint;
    use probe::TransportMode;
    use registry::{BootloaderUnlockMethod, DeviceFamily};
    use sim::{SimFirstFlightFault, SimOracleScenario, SimVaultScenario, SimulatedPhone};
    use transport::{CommandOutput, CommandSpec, Transport, TransportError};

    #[test]
    fn sim_scan_returns_fail_closed_redacted_read_only_response() {
        let response = match run_sim_scan() {
            Ok(response) => response,
            Err(err) => panic!("run_sim_scan failed unexpectedly: {err}"),
        };

        assert_eq!(response.verdict_kind, "UnknownDevice");
        assert!(response.redacted);
        assert!(response.all_commands_read_only);
        assert!(!response.codename.is_empty());
        assert!(!response.model.is_empty());
        assert!(!response.verdict_reason.is_empty());
        assert!(response.evidence_count > 0);
        assert!(response.recorded_commands_count > 0);
    }

    fn test_pairing_token(seed: u32) -> String {
        format!("TOK{seed:06}")
    }

    #[test]
    fn generate_pairing_qr_renders_svg_and_omits_password_from_top_level_fields() {
        let token = test_pairing_token(9988);
        let qr = generate_pairing_qr("rompilot-test123".to_string(), token.clone())
            .expect("valid QR credentials should generate SVG");

        assert_eq!(qr.service_name, "rompilot-test123");
        assert_eq!(
            qr.qr_uri,
            format!("WIFI:T:ADB;S:rompilot-test123;P:{token};;")
        );
        assert!(qr.qr_svg.starts_with("<svg "));
        assert!(qr.qr_svg.ends_with("</svg>"));

        let serialized = serde_json::to_string(&qr).expect("PairingQrResponse serializes");
        assert!(serialized.contains("\"qr_uri\""));
        assert!(serialized.contains("\"qr_svg\""));
        assert!(!serialized.contains("\"password\""));
        assert!(!serialized.contains("\"passcode\""));

        let bad = generate_pairing_qr("bad;svc".to_string(), token);
        assert!(bad.is_err());
    }

    #[test]
    fn simulator_discovery_returns_mdns_service_and_simulator_note() {
        let discovery = discover_scout_devices_with_root(true, None)
            .expect("simulator discovery should always succeed");
        assert!(discovery.devices.is_empty());
        assert_eq!(discovery.mdns_services.len(), 1);
        assert_eq!(
            discovery.mdns_services[0].instance_name,
            SimulatedPhone::default().qr_service_name
        );
        assert!(discovery.m_dns_error_or_note.is_some());
    }

    #[test]
    fn simulator_pairing_via_qr_and_code_succeeds_and_refuses_wrong_code() {
        let phone = SimulatedPhone::default();

        let dynamic_token = test_pairing_token(42123);
        let qr_outcome = pair_wireless_from_qr_with_root(
            "rompilot-dyn999".to_string(),
            dynamic_token,
            true,
            None,
        )
        .expect("simulator QR pairing should succeed");
        assert_eq!(qr_outcome.method, "qr_mdns");
        assert_eq!(qr_outcome.paired_endpoint, phone.pairing_endpoint);
        assert_eq!(
            qr_outcome.connected_endpoint.as_deref(),
            Some(phone.connect_endpoint.as_str())
        );

        let code_outcome = pair_wireless_with_code_with_root(
            phone.pairing_endpoint.clone(),
            phone.pairing_code.clone(),
            None,
            true,
            None,
        )
        .expect("simulator code pairing should succeed");
        assert_eq!(code_outcome.method, "pairing_code");
        assert_eq!(
            code_outcome.connected_endpoint.as_deref(),
            Some(phone.connect_endpoint.as_str())
        );

        let wrong_code = pair_wireless_with_code_with_root(
            phone.pairing_endpoint,
            "000000".to_string(),
            None,
            true,
            None,
        );
        assert!(wrong_code.is_err());
    }

    #[test]
    fn simulator_scout_scan_produces_redacted_json_and_markdown_exports() {
        let raw_serial = SimulatedPhone::default().fake_serial;

        let default_scan = run_scout_scan_with_root(None, None, None, true, None)
            .expect("default simulator scout scan should succeed");
        assert!(!default_scan.report.hardware_verified);
        assert!(default_scan.report.read_only_verified);
        assert!(default_scan.report.redacted);
        assert_eq!(default_scan.report.verdict_kind, "UnknownDevice");
        assert!(default_scan.report.commands_executed > 0);
        assert!(!default_scan.json_export.contains(&raw_serial));
        assert!(!default_scan.markdown_export.contains(&raw_serial));
        assert!(default_scan.json_export.contains("\"rompilot.scout.v1\""));
        assert!(default_scan
            .markdown_export
            .contains("# RomPilot Scout Report"));

        let targeted_scan = run_scout_scan_with_root(
            Some(SimulatedPhone::default().connect_endpoint),
            Some(TransportMode::WirelessAdb),
            Some("qr_mdns".to_string()),
            true,
            None,
        )
        .expect("targeted simulator scout scan should succeed");
        assert!(!targeted_scan.report.hardware_verified);
        assert!(targeted_scan.report.read_only_verified);
        assert_eq!(
            targeted_scan.report.pairing_method.as_deref(),
            Some("qr_mdns")
        );
        assert_eq!(
            targeted_scan.report.target_display,
            SimulatedPhone::default().connect_endpoint
        );
        assert!(!targeted_scan.json_export.contains(&raw_serial));
        assert!(!targeted_scan.markdown_export.contains(&raw_serial));
        assert!(!targeted_scan.share_markdown_export.contains(&raw_serial));
        assert!(!targeted_scan
            .share_markdown_export
            .contains(&SimulatedPhone::default().connect_endpoint));

        let unknown_target = run_scout_scan_with_root(
            Some("10.0.0.99:5555".to_string()),
            Some(TransportMode::WirelessAdb),
            None,
            true,
            None,
        );
        assert!(unknown_target.is_err());
    }

    #[test]
    fn oracle_verdict_verifies_signed_bundle_and_fails_closed_on_tampering() {
        let supported = run_sim_oracle_scenario(SimOracleScenario::Supported)
            .expect("simulator oracle supported scenario should succeed");
        assert_eq!(supported.assessment.verdict_kind, "Supported");
        assert!(supported.assessment.registry_verified);

        let evaluated = evaluate_oracle_verdict(
            supported.profile.clone(),
            Some(supported.bundle_json.clone()),
            Some(supported.verifying_key_hex.clone()),
        )
        .expect("evaluate_oracle_verdict returns dto");

        #[cfg(not(feature = "dev-key-override"))]
        {
            assert_eq!(evaluated.assessment.verdict_kind, "UnknownDevice");
            assert!(!evaluated.assessment.registry_verified);
            assert!(evaluated.signature_error.is_some());
            assert_eq!(evaluated.loaded_recipes_count, 0);
        }

        #[cfg(feature = "dev-key-override")]
        {
            // Even when dev-key-override is compiled in, unpinned custom keys yield Unverified (never Supported).
            assert_eq!(evaluated.assessment.verdict_kind, "Unverified");
            assert!(!evaluated.assessment.registry_verified);
            assert!(evaluated.signature_error.is_none());
            assert_eq!(evaluated.loaded_recipes_count, 3);
        }

        // Without custom key in production (pinned keys unprovisioned), unknown bundle still fails closed.
        let unpinned_rejected = evaluate_oracle_verdict(
            supported.profile.clone(),
            Some(supported.bundle_json.clone()),
            None,
        )
        .expect("unpinned bundle returns fail-closed dto");
        assert_eq!(unpinned_rejected.assessment.verdict_kind, "UnknownDevice");
        assert!(!unpinned_rejected.assessment.registry_verified);
        assert!(unpinned_rejected.signature_error.is_some());
        assert_eq!(unpinned_rejected.loaded_recipes_count, 0);

        let tampered_bundle = supported.bundle_json.replace("SimOS", "TamperedOS");
        let rejected = evaluate_oracle_verdict(
            supported.profile.clone(),
            Some(tampered_bundle),
            Some(supported.verifying_key_hex),
        )
        .expect("tampered bundle returns fail-closed dto");
        assert_eq!(rejected.assessment.verdict_kind, "UnknownDevice");
        assert!(!rejected.assessment.registry_verified);
        assert!(rejected.signature_error.is_some());
        assert_eq!(rejected.loaded_recipes_count, 0);

        let unverified = evaluate_oracle_verdict(supported.profile, None, None)
            .expect("empty registry returns fail-closed dto");
        assert_eq!(unverified.assessment.verdict_kind, "UnknownDevice");
        assert!(!unverified.assessment.registry_verified);
    }

    #[test]
    fn vault_sim_checks_and_local_sha256_verification_fail_closed() {
        let vault_outcome = run_sim_vault_check(SimVaultScenario::BackupAndRestoreVerified)
            .expect("sim vault check succeeds");
        assert!(vault_outcome.passed);
        assert!(!vault_outcome.includes_app_data);
        assert!(vault_outcome.limitation_notice.contains("NOT backed up"));

        let dir = std::env::temp_dir().join(format!("rompilot-tauri-vault-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let file_path = dir.join("artifact.bin");
        let bytes = b"rompilot-verified-image";
        std::fs::write(&file_path, bytes).expect("write test artifact");
        let good_sha = vault::Sha256::digest_hex(bytes);

        let ok = tauri::async_runtime::block_on(verify_local_artifact_sha256(
            file_path.to_string_lossy().to_string(),
            good_sha.clone(),
        ))
        .expect("verify returns dto");
        assert!(ok.verified);
        assert_eq!(ok.bytes, Some(bytes.len() as u64));

        let bad = tauri::async_runtime::block_on(verify_local_artifact_sha256(
            file_path.to_string_lossy().to_string(),
            "0".repeat(64),
        ))
        .expect("mismatch returns fail-closed dto");
        assert!(!bad.verified);

        #[cfg(unix)]
        {
            let link_path = file_path.with_file_name("symlink-payload.img");
            let _ = std::fs::remove_file(&link_path);
            std::os::unix::fs::symlink(&file_path, &link_path).expect("create symlink");
            let symlink_res = tauri::async_runtime::block_on(verify_local_artifact_sha256(
                link_path.to_string_lossy().to_string(),
                good_sha,
            ))
            .expect("symlink check returns fail-closed dto");
            assert!(!symlink_res.verified);
            assert!(symlink_res.message.contains("regular non-symlink"));
            let _ = std::fs::remove_file(&link_path);
        }

        assert!(tauri::async_runtime::block_on(verify_local_artifact_sha256(
            "../escape.bin".to_string(),
            "0".repeat(64),
        ))
        .is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn drop_check_inspects_private_staged_ota_and_edited_rom_drops_to_l1() {
        use super::inspect_local_artifact;
        use std::io::Write;
        use std::path::PathBuf;
        use zip::write::SimpleFileOptions;

        let dir =
            std::env::temp_dir().join(format!("rompilot-tauri-drop-check-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create drop check dir");

        let make_zip = |name: &str, device: &str, payload: &[u8]| -> (PathBuf, String) {
            let mut cur = std::io::Cursor::new(Vec::new());
            {
                let mut w = zip::ZipWriter::new(&mut cur);
                w.start_file(
                    "META-INF/com/android/metadata",
                    SimpleFileOptions::default(),
                )
                .expect("meta");
                writeln!(
                    w,
                    "pre-device={device}\npost-build=test\npost-security-patch-level=2026-06-01"
                )
                .expect("write meta");
                w.start_file("payload.bin", SimpleFileOptions::default())
                    .expect("payload");
                w.write_all(payload).expect("write payload");
                w.finish().expect("finish zip");
            }
            let bytes = cur.into_inner();
            let sha = vault::Sha256::digest_hex(&bytes);
            let p = dir.join(name);
            std::fs::write(&p, &bytes).expect("write zip");
            (p, sha)
        };

        let profile = probe::DeviceProfile {
            codename: "bluejay".to_string(),
            model: "Pixel 6a".to_string(),
            sku: Some("GX7AS".to_string()),
            android_version: Some("15".to_string()),
            security_patch: Some("2026-05-01".to_string()),
            bootloader_unlocked: Some(true),
            battery_percent: Some(90),
            ab_slots: Some(true),
            anti_rollback_index: Some(4),
            transport_mode: TransportMode::UsbAdb,
            properties: std::collections::BTreeMap::new(),
        };

        let (good_path, good_sha) =
            make_zip("private_user_rom.zip", "bluejay", b"OFFICIAL_PAYLOAD");
        let l2 = tauri::async_runtime::block_on(inspect_local_artifact(
            good_path.to_string_lossy().to_string(),
            profile.clone(),
            Some("https://download.lineageos.org/api/v2/bluejay".to_string()),
            Some(good_sha.clone()),
            None,
            None,
        ))
        .expect("L2 drop-check succeeds");
        assert_eq!(l2.report.trust_level, inspect::TrustLevel::L2SourceMatched);
        assert!(l2.report.may_flash_guided);
        assert!(!l2.share_markdown_export.contains("private_user_rom"));
        assert!(l2.share_markdown_export.contains("<FILE>.zip"));

        // Edited payload with matching metadata + original L2 hash drops cleanly to L1!
        let (edited_path, _) = make_zip("edited_rom.zip", "bluejay", b"EDITED_PAYLOAD!");
        let l1 = tauri::async_runtime::block_on(inspect_local_artifact(
            edited_path.to_string_lossy().to_string(),
            profile.clone(),
            Some("https://download.lineageos.org/api/v2/bluejay".to_string()),
            Some(good_sha),
            None,
            None,
        ))
        .expect("edited drop-check returns L1");
        assert_eq!(
            l1.report.trust_level,
            inspect::TrustLevel::L1FitsUnknownOrigin
        );
        assert!(!l1.report.may_flash_guided);

        // Wrong device refuses cleanly as L0.
        let (wrong_path, wrong_sha) = make_zip("wrong_oriole.zip", "oriole", b"ORIOLE_PAYLOAD");
        let l0 = tauri::async_runtime::block_on(inspect_local_artifact(
            wrong_path.to_string_lossy().to_string(),
            profile.clone(),
            Some("https://download.lineageos.org/wrong".to_string()),
            Some(wrong_sha),
            None,
            None,
        ))
        .expect("wrong device returns L0 report");
        assert_eq!(l0.report.trust_level, inspect::TrustLevel::L0Refused);

        #[cfg(unix)]
        {
            let sym = dir.join("sym_drop.zip");
            std::os::unix::fs::symlink(&good_path, &sym).expect("symlink");
            let err = tauri::async_runtime::block_on(inspect_local_artifact(
                sym.to_string_lossy().to_string(),
                profile,
                None,
                None,
                None,
                None,
            ))
            .expect_err("symlink drop must fail cleanly");
            assert!(!err.contains(&dir.to_string_lossy().to_string()));
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rehearsal_commands_validate_dry_run_consent_and_full_fault_matrix() {
        let plan_dto = build_sim_rehearsal_plan(false).expect("locked rehearsal plan builds");
        assert_eq!(plan_dto.plan.steps.len(), 5);
        assert_eq!(plan_dto.dry_run_journal.entries.len(), 10);

        let denied = run_sim_rehearsal_single(false, None, None, false)
            .expect("missing consent returns explicit ConsentRequired outcome");
        assert_eq!(denied.final_status, "ConsentRequired");
        assert!(denied.passed);

        let interrupted = run_sim_rehearsal_single(
            false,
            Some("flash-verified-rom".to_string()),
            Some(InterruptPoint::BeforeApply),
            true,
        )
        .expect("interrupted flash step resumes cleanly");
        assert_eq!(interrupted.final_status, "Completed");
        assert!(interrupted.passed);

        let matrix = run_sim_rehearsal_matrix().expect("rehearsal matrix succeeds");
        assert!(matrix.all_passed);
        assert!(matrix.consent_gate_verified);
        assert_eq!(matrix.total_cases, 20);
    }

    #[test]
    fn lifeline_commands_probe_usb_validate_dry_run_consent_and_five_runs() {
        let fb = inspect_usb_fastboot_devices_with_root(true, None)
            .expect("sim fastboot inspect succeeds");
        assert_eq!(fb.devices.len(), 1);
        assert_eq!(fb.devices[0].display_target, "[REDACTED]");
        assert_eq!(
            fb.probe.as_ref().map(|p| p.codename.as_str()),
            Some("bluejay")
        );

        let dry = run_sim_lifeline_single(true, false, false).expect("lifeline dry-run succeeds");
        assert_eq!(dry.outcome_status, "DryRunValidated");
        assert!(dry.passed);

        let no_consent =
            run_sim_lifeline_single(false, false, false).expect("consent denial returns dto");
        assert_eq!(no_consent.outcome_status, "ConsentRequired");
        assert!(no_consent.passed);

        let resumed = run_sim_lifeline_single(false, true, true).expect("usb drop resumes");
        assert_eq!(resumed.outcome_status, "ResumedAndRestored");
        assert!(resumed.passed);

        let suite = run_sim_lifeline_suite(5).expect("5 consecutive lifeline runs succeed");
        assert!(suite.all_passed);
        assert_eq!(suite.consecutive_passed, 5);
    }

    #[test]
    fn first_flight_commands_verify_dry_run_consent_guidance_rollback_and_twenty_runs() {
        let dry = run_sim_first_flight_single(true, true, SimFirstFlightFault::None, false, false)
            .expect("first flight dry-run succeeds");
        assert_eq!(dry.outcome_status, "DryRunValidated");
        assert!(dry.passed);

        let no_consent =
            run_sim_first_flight_single(false, true, SimFirstFlightFault::None, false, true)
                .expect("consent gate returns ConsentRequired");
        assert_eq!(no_consent.outcome_status, "ConsentRequired");
        assert!(no_consent.passed);

        let oem_guide = run_sim_first_flight_single(
            false,
            true,
            SimFirstFlightFault::OemUnlockDisabled,
            true,
            true,
        )
        .expect("OEM toggle returns guidance");
        assert_eq!(oem_guide.outcome_status, "UnlockGuidanceRequired");
        assert!(oem_guide.passed);

        let rollback = run_sim_first_flight_single(
            false,
            true,
            SimFirstFlightFault::BootVerifyFailsRecoverToStock,
            true,
            true,
        )
        .expect("boot failure rolls back to stock");
        assert_eq!(rollback.outcome_status, "RecoveredToStock");
        assert!(rollback.recovered_to_stock);
        assert!(rollback.passed);

        let suite =
            run_sim_first_flight_suite(20).expect("20 consecutive first flight runs succeed");
        assert!(suite.all_passed);
        assert_eq!(suite.consecutive_passed, 20);
        assert_eq!(suite.unrecovered_failures, 0);
    }

    #[test]
    fn fleet_commands_run_all_three_families_and_per_family_gates_without_hardware_attestation() {
        let suite = run_sim_fleet_suite().expect("fleet simulator suite should succeed");
        assert_eq!(suite.families.len(), 3);
        assert!(suite.all_families_passed);
        assert!(!suite.physical_attestation_complete);
        assert_eq!(suite.families[0].family, DeviceFamily::Pixel);
        assert_eq!(suite.families[1].family, DeviceFamily::Motorola);
        assert_eq!(suite.families[2].family, DeviceFamily::OnePlusGlobal);
        for res in &suite.families {
            assert!(res.all_gates_passed);
            assert!(res.experimental);
            assert!(!res.hardware_attested);
            assert_eq!(res.tested_units, 0);
        }

        let moto_dry = run_sim_fleet_family(
            DeviceFamily::Motorola,
            true,
            false,
            SimFirstFlightFault::None,
        )
        .expect("motorola dry-run gate should succeed");
        assert_eq!(moto_dry.family, DeviceFamily::Motorola);
        assert_eq!(
            moto_dry.unlock_method,
            BootloaderUnlockMethod::MotorolaOemUnlockKey
        );
        assert!(moto_dry.lifeline_dry_run_verified);
        assert!(moto_dry.first_flight_dry_run_verified);
        assert!(moto_dry.all_gates_passed);
        assert!(!moto_dry.hardware_attested);
        assert!(moto_dry.experimental);

        let moto_carrier = run_sim_fleet_family(
            DeviceFamily::Motorola,
            false,
            true,
            SimFirstFlightFault::None,
        )
        .expect("motorola carrier-block check should succeed");
        assert!(moto_carrier.carrier_refusal_verified);
        assert!(moto_carrier.anti_rollback_refusal_verified);
        assert!(moto_carrier.all_gates_passed);

        let op_full = run_sim_fleet_family(
            DeviceFamily::OnePlusGlobal,
            false,
            false,
            SimFirstFlightFault::None,
        )
        .expect("oneplus global full family gate should succeed");
        assert_eq!(op_full.family, DeviceFamily::OnePlusGlobal);
        assert_eq!(
            op_full.unlock_method,
            BootloaderUnlockMethod::FastbootFlashingUnlock
        );
        assert_eq!(op_full.lifeline_consecutive_restores, 5);
        assert!(op_full.first_flight_clean_install_verified);
        assert!(op_full.first_flight_rollback_verified);
        assert_eq!(op_full.unrecovered_failures, 0);
        assert!(op_full.all_gates_passed);
        assert!(!op_full.hardware_attested);
        assert!(op_full.experimental);

        let op_carrier = run_sim_fleet_family(
            DeviceFamily::OnePlusGlobal,
            false,
            true,
            SimFirstFlightFault::None,
        )
        .expect("oneplus global carrier-block check should succeed");
        assert!(op_carrier.carrier_refusal_verified);
        assert!(op_carrier.anti_rollback_refusal_verified);
        assert!(op_carrier.all_gates_passed);
    }

    #[test]
    fn armor_and_opt_in_diagnostics_commands_enforce_consent_and_gates() {
        let armor = super::run_sim_armor_suite().expect("armor suite passes");
        assert!(armor.all_passed);
        assert_eq!(armor.checks.len(), 5);
        assert_eq!(armor.internal_open_p0_p1_count, 0);
        assert!(!armor.external_audit_completed);

        let mut req = probe::DiagnosticsRequest {
            consent: probe::DiagnosticsConsent {
                opt_in_consented: false,
            },
            app_version: "0.0.1".to_string(),
            platform_label: "linux".to_string(),
            device_family: "pixel".to_string(),
            codename: "sim-armor".to_string(),
            verdict_kind: "Supported".to_string(),
            posture: probe::DiagnosticsSecurityPosture::default(),
            journal_entries: vec![probe::DiagnosticJournalEntry {
                step_id: "preflight".to_string(),
                phase: "dry_run_validated".to_string(),
                detail: "Tested /home/alice/ROMs/SERIAL7788.img".to_string(),
            }],
            warnings: Vec::new(),
            sensitive_tokens: vec!["SERIAL7788".to_string()],
        };
        assert!(super::export_opt_in_diagnostics(req.clone()).is_err());

        req.consent.opt_in_consented = true;
        let exported =
            super::export_opt_in_diagnostics(req).expect("consented export succeeds offline");
        assert!(exported.bundle.offline_only);
        assert!(!exported.bundle.auto_upload);
        assert!(!exported.json.contains("alice"));
        assert!(!exported.json.contains("SERIAL7788"));
        assert!(!exported.markdown.contains("SERIAL7788"));
    }

    #[test]
    fn oracle_verdict_enforces_expiry_timestamp_and_reports_trust_tier() {
        assert_eq!(super::unix_secs_to_rfc3339_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(
            super::unix_secs_to_rfc3339_utc(1_709_208_000),
            "2024-02-29T12:00:00Z"
        );

        let sim_outcome = sim::evaluate_sim_oracle_scenario(sim::SimOracleScenario::Supported)
            .expect("sim scenario");
        let parsed: registry::SignedRegistryBundle =
            serde_json::from_str(&sim_outcome.bundle_json).expect("parse sim bundle");
        let recipes: Vec<registry::DeviceRecipe> =
            serde_json::from_str(&parsed.recipes_json).expect("parse recipes");
        let signer = registry::EphemeralSigningKey::from_seed([0x5au8; 32]);
        let key_hex = signer.verifying_key().to_hex();

        let future_bundle = registry::SignedRegistryBundle::sign_with_metadata(
            "test-expiring-key",
            "2026-12-14T00:00:00Z",
            2,
            Some("2099-01-01T00:00:00Z".to_string()),
            &recipes,
            &signer,
        )
        .expect("sign future bundle")
        .to_pretty_json()
        .expect("serialize future bundle");

        let future_dto = evaluate_oracle_verdict(
            sim_outcome.profile.clone(),
            Some(future_bundle),
            Some(key_hex.clone()),
        )
        .expect("evaluate future bundle");

        #[cfg(not(feature = "dev-key-override"))]
        {
            assert!(future_dto.signature_error.is_some());
            assert!(future_dto.trust_tier.is_none());
            assert_eq!(future_dto.loaded_recipes_count, 0);
            assert_eq!(future_dto.assessment.verdict_kind, "UnknownDevice");
        }

        #[cfg(feature = "dev-key-override")]
        {
            assert!(future_dto.signature_error.is_none());
            assert_eq!(
                future_dto.trust_tier,
                Some(registry::TrustTier::CustomKeyUnpinned)
            );
            assert_eq!(future_dto.assessment.verdict_kind, "Unverified");
            assert!(future_dto.loaded_recipes_count > 0);
        }

        let expired_bundle = registry::SignedRegistryBundle::sign_with_metadata(
            "test-expiring-key",
            "2019-01-01T00:00:00Z",
            2,
            Some("2020-01-01T00:00:00Z".to_string()),
            &recipes,
            &signer,
        )
        .expect("sign expired bundle")
        .to_pretty_json()
        .expect("serialize expired bundle");

        let expired_dto =
            evaluate_oracle_verdict(sim_outcome.profile, Some(expired_bundle), Some(key_hex))
                .expect("evaluate returns fail-closed dto on expiry");
        assert_eq!(expired_dto.loaded_recipes_count, 0);
        assert!(expired_dto.trust_tier.is_none());
        #[cfg(feature = "dev-key-override")]
        assert!(expired_dto
            .signature_error
            .as_deref()
            .is_some_and(|msg| msg.contains("expired")));
        #[cfg(not(feature = "dev-key-override"))]
        assert!(expired_dto.signature_error.is_some());
    }

    #[test]
    fn public_beta_suite_and_incident_triage_commands_enforce_consent_and_honesty() {
        assert!(tauri::async_runtime::block_on(super::run_sim_public_beta_suite(Some(0))).is_err());
        assert!(
            tauri::async_runtime::block_on(super::run_sim_public_beta_suite(Some(501))).is_err()
        );

        let report = tauri::async_runtime::block_on(super::run_sim_public_beta_suite(None))
            .expect("default 100-run public beta suite passes");
        assert!(report.all_passed);
        assert_eq!(report.opt_in_requested, 100);
        assert_eq!(report.ledger_report.opt_in_records, 100);
        assert_eq!(report.ledger_report.unrecovered_failures, 0);
        assert_eq!(report.published_real_beta_count, 0);
        assert_eq!(report.hardware_tested_units, 0);

        let mut triage_req = probe::IncidentTriageRequest {
            opt_in_consented: false,
            severity: probe::IncidentSeverity::P0,
            app_version: "0.0.1".to_string(),
            host_os: "linux".to_string(),
            device_family: "pixel".to_string(),
            codename: "sim-pixel".to_string(),
            bootloader_unlocked: Some(true),
            failing_step: "verify_boot".to_string(),
            symptom: "Loop on /home/qa/IMG_999.img via 192.168.1.99:5555".to_string(),
            sensitive_tokens: vec!["IMG_999".to_string()],
        };
        assert!(super::generate_incident_triage_report(triage_req.clone()).is_err());

        triage_req.opt_in_consented = true;
        let triage =
            super::generate_incident_triage_report(triage_req).expect("consented triage succeeds");
        assert!(triage.freeze_recipe_recommended);
        assert!(triage.never_relock_bootloader_rule.contains("S7"));
        assert!(!triage.markdown.contains("qa"));
        assert!(!triage.markdown.contains("IMG_999"));
        assert!(!triage.json.contains("192.168.1.99"));
    }

    #[test]
    fn ga_readiness_and_signed_updater_and_registry_compat_commands_fail_closed() {
        let report = tauri::async_runtime::block_on(super::run_sim_ga_readiness_suite())
            .expect("GA readiness simulator passes");
        assert!(report.simulator_ga_passed);
        assert!(report.registry_v1_compat_verified);
        assert!(report.signed_updater_verified);
        assert!(report.updater_adversarial_gates_verified);
        assert!(report.beta_zero_brick_gate_enforced);
        assert_eq!(report.hardware_tested_units, 0);
        assert!(!report.external_audit_completed);
        assert!(!report.production_ga_ready);

        let sim_oracle = sim::evaluate_sim_oracle_scenario(sim::SimOracleScenario::Supported)
            .expect("sim scenario");
        let parsed: registry::SignedRegistryBundle =
            serde_json::from_str(&sim_oracle.bundle_json).expect("parse bundle");
        let mut recipes: Vec<registry::DeviceRecipe> =
            serde_json::from_str(&parsed.recipes_json).expect("parse recipes");
        recipes[0].format_version = Some("1.0.0".to_string());
        let signer = registry::EphemeralSigningKey::from_seed([0x6au8; 32]);
        let key_hex = signer.verifying_key().to_hex();
        let v1_bundle = registry::SignedRegistryBundle::sign_with(
            "ipc-ga-reg-key",
            "2026-12-15T00:00:00Z",
            &recipes,
            &signer,
        )
        .expect("sign v1 bundle")
        .to_pretty_json()
        .expect("serialize");
        let compat_res =
            super::check_registry_format_compatibility(v1_bundle, Some(key_hex.clone()));
        #[cfg(not(feature = "dev-key-override"))]
        assert!(compat_res.is_err());
        #[cfg(feature = "dev-key-override")]
        {
            let compat = compat_res.expect("v1 bundle compatibility passes under dev override");
            assert_eq!(compat.versioned_recipes_count, 1);
            assert!(compat.backwards_compatible);
        }

        assert!(super::check_registry_format_compatibility("{}".to_string(), None).is_err());

        let installer = b"GA_INSTALLER_TEST_PAYLOAD";
        let digest = vault::Sha256::digest_hex(installer);
        let payload = vault::UpdatePayload {
            release_notes_url: Some(
                "https://github.com/virtual-atharvv/RomPilot/releases/tag/v1.0.0".to_string(),
            ),
            summary: "GA release".to_string(),
            artifacts: vec![vault::UpdateArtifactEntry {
                platform: vault::UpdatePlatform::Linux,
                filename: "RomPilot_1.0.0_amd64.AppImage".to_string(),
                url: "https://github.com/virtual-atharvv/RomPilot/releases/download/v1.0.0/RomPilot_1.0.0_amd64.AppImage".to_string(),
                sha256: digest,
                bytes: installer.len() as u64,
            }],
        };
        let upd_manifest = vault::SignedUpdateManifest::sign_with(
            "ipc-ga-upd-key",
            "2026-12-15T00:00:00Z",
            Some("2099-01-01T00:00:00Z".to_string()),
            1,
            vault::UpdateChannel::Stable,
            "1.0.0",
            &payload,
            vault::DEFAULT_ALLOWED_UPDATE_HOSTS,
            &signer,
        )
        .expect("update manifest signs")
        .to_pretty_json()
        .expect("serialize");
        let plan_res = super::verify_signed_update_manifest(
            upd_manifest,
            Some(key_hex.clone()),
            Some("linux".to_string()),
        );
        #[cfg(not(feature = "dev-key-override"))]
        assert!(plan_res.is_err());
        #[cfg(feature = "dev-key-override")]
        {
            let plan = plan_res.expect("valid upgrade verifies under dev override");
            assert_eq!(plan.app_version, "1.0.0");
            assert!(plan.needs_user_confirmation);
        }

        // Downgrade/equal version relative to compiled CARGO_PKG_VERSION fails closed via IPC too.
        let same_ver = vault::SignedUpdateManifest::sign_with(
            "ipc-ga-upd-key",
            "2026-12-15T00:00:00Z",
            Some("2099-01-01T00:00:00Z".to_string()),
            2,
            vault::UpdateChannel::Stable,
            env!("CARGO_PKG_VERSION"),
            &payload,
            vault::DEFAULT_ALLOWED_UPDATE_HOSTS,
            &signer,
        )
        .expect("same-ver signs")
        .to_pretty_json()
        .expect("serialize");
        assert!(super::verify_signed_update_manifest(
            same_ver,
            Some(key_hex.clone()),
            Some("linux".to_string()),
        )
        .is_err());

        // Beta prerelease cannot bypass Stable channel via IPC.
        let beta_ver = vault::SignedUpdateManifest::sign_with(
            "ipc-ga-upd-key",
            "2026-12-15T00:00:00Z",
            Some("2099-01-01T00:00:00Z".to_string()),
            3,
            vault::UpdateChannel::Beta,
            "1.1.0-beta.1",
            &payload,
            vault::DEFAULT_ALLOWED_UPDATE_HOSTS,
            &signer,
        )
        .expect("beta-ver signs")
        .to_pretty_json()
        .expect("serialize");
        assert!(super::verify_signed_update_manifest(
            beta_ver,
            Some(key_hex),
            Some("linux".to_string())
        )
        .is_err());
    }

    #[test]
    fn broken_managed_platform_tools_never_fall_back_to_path() {
        let root = std::env::temp_dir().join(format!("rp-broken-tools-{}", std::process::id()));
        std::fs::create_dir_all(root.join("platform-tools")).expect("create");
        let transport = super::scout_transport_for_data_root(Some(&root));
        std::fs::remove_dir_all(&root).ok();
        assert!(transport.is_err(), "silently fell back to PATH");
    }

    #[test]
    fn runtime_mode_and_platform_tools_status_fail_closed() {
        let mode = get_runtime_mode();
        assert_eq!(mode.app_version, env!("CARGO_PKG_VERSION"));
        assert!(!mode.release_keys_provisioned);
        assert!(!mode.update_keys_provisioned);

        let dir =
            std::env::temp_dir().join(format!("rompilot-desktop-pt-status-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let status = get_platform_tools_status_in_dir(&dir).expect("status check succeeds");
        assert!(!status.installed);
        assert!(!status.license_accepted);
        assert_eq!(status.revision, vault::PLATFORM_TOOLS_REVISION);
        assert_eq!(status.license_terms_url, vault::ANDROID_SDK_TERMS_URL);
        let _ = std::fs::remove_dir_all(&dir);
    }

    struct UsbDiscoveryAndScanMock {
        adb_devices_stdout: String,
        disconnect_on_battery: bool,
        commands: std::sync::Arc<std::sync::Mutex<Vec<CommandSpec>>>,
    }

    impl Transport for UsbDiscoveryAndScanMock {
        fn execute(&self, spec: &CommandSpec) -> Result<CommandOutput, TransportError> {
            spec.validate_scout_safe()?;
            self.commands.lock().expect("lock").push(spec.clone());
            let refs: Vec<&str> = spec.args().iter().map(String::as_str).collect();
            match (spec.program(), refs.as_slice()) {
                (transport::TransportProgram::Adb, ["devices", "-l"]) => Ok(CommandOutput {
                    status_code: 0,
                    stdout: self.adb_devices_stdout.clone(),
                    stderr: String::new(),
                }),
                (transport::TransportProgram::Adb, ["mdns", "services"]) => Ok(CommandOutput {
                    status_code: 0,
                    stdout: "List of mdns services\n".to_string(),
                    stderr: String::new(),
                }),
                (transport::TransportProgram::Adb, ["-s", _, "shell", "getprop", key]) => {
                    let out = match *key {
                        "ro.product.device" => "flame\n",
                        "ro.product.model" => "Pixel 4\n",
                        "ro.serialno" => "USBOLD123\n",
                        "ro.boot.flash.locked" => "1\n",
                        "ro.build.ab_update" => "true\n",
                        _ => "",
                    };
                    Ok(CommandOutput {
                        status_code: 0,
                        stdout: out.to_string(),
                        stderr: String::new(),
                    })
                }
                (
                    transport::TransportProgram::Adb,
                    ["-s", target, "shell", "dumpsys", "battery"],
                ) => {
                    if self.disconnect_on_battery {
                        Err(TransportError::NonZeroExit {
                            program: "adb".to_string(),
                            code: 1,
                            stderr: format!("adb: device '{target}' not found"),
                        })
                    } else {
                        Ok(CommandOutput {
                            status_code: 0,
                            stdout: "level: 78\n".to_string(),
                            stderr: String::new(),
                        })
                    }
                }
                _ => Err(TransportError::Disconnected),
            }
        }
    }

    impl Clone for UsbDiscoveryAndScanMock {
        fn clone(&self) -> Self {
            Self {
                adb_devices_stdout: self.adb_devices_stdout.clone(),
                disconnect_on_battery: self.disconnect_on_battery,
                commands: std::sync::Arc::clone(&self.commands),
            }
        }
    }

    #[test]
    fn live_usb_discovery_merges_wifi_duplicate_requires_target_s_and_refuses_recovery_or_disconnect(
    ) {
        let merged_mock = UsbDiscoveryAndScanMock {
            adb_devices_stdout: concat!(
                "List of devices attached\n",
                "192.168.1.40:41234\tdevice product:flame model:Pixel_4 device:flame transport_id:2\n",
                "USBOLD123\tdevice usb:1-2 product:flame model:Pixel_4 device:flame transport_id:1\n",
                "REC999\trecovery usb:1-3 transport_id:3\n",
                "SIDE999\tsideload usb:1-4 transport_id:4\n",
                "NOPERM999\tno permissions (user in plugdev group?) usb:1-5\n",
            )
            .to_string(),
            disconnect_on_battery: false,
            commands: std::sync::Arc::new(std::sync::Mutex::new(Vec::new())),
        };

        let discovery = super::run_discovery(&merged_mock, false).expect("discovery runs");
        assert_eq!(discovery.merged_duplicates_count, 1);
        assert_eq!(discovery.devices.len(), 4);
        assert_eq!(discovery.devices[0].transport_mode, TransportMode::UsbAdb);
        assert!(!discovery.devices[0].is_wireless);

        // Missing target must fail before issuing bare getprop without -s.
        assert!(
            super::run_live_scout_scan_with_transport(merged_mock.clone(), None, None, None)
                .is_err()
        );

        // Recovery / sideload / no permissions must be refused cleanly without scanning as Android.
        for bad_target in ["REC999", "SIDE999", "NOPERM999"] {
            assert!(
                super::run_live_scout_scan_with_transport(
                    merged_mock.clone(),
                    Some(bad_target.to_string()),
                    None,
                    None,
                )
                .is_err(),
                "{bad_target} must not be scanned as booted Android"
            );
        }

        // USB scan passes transport_mode through cleanly and targets -s USBOLD123 on all queries.
        let usb_scan = super::run_live_scout_scan_with_transport(
            merged_mock.clone(),
            Some("USBOLD123".to_string()),
            Some(TransportMode::UsbAdb),
            None,
        )
        .expect("USB scan succeeds");
        assert_eq!(
            usb_scan.report.profile.transport_mode,
            TransportMode::UsbAdb
        );
        assert_eq!(usb_scan.report.target_display, "[REDACTED]");
        assert!(!usb_scan.json_export.contains("USBOLD123"));
        assert!(!usb_scan.markdown_export.contains("USBOLD123"));

        let cmds = merged_mock.commands.lock().expect("lock");
        let targeted_cmds: Vec<_> = cmds
            .iter()
            .filter(|c| {
                matches!(
                    c.action_kind(),
                    transport::TransportAction::AdbGetprop
                        | transport::TransportAction::AdbDumpsysBattery
                )
            })
            .collect();
        assert!(!targeted_cmds.is_empty());
        assert!(
            targeted_cmds
                .iter()
                .all(|c| c.args().first().map(String::as_str) == Some("-s")),
            "all getprop/dumpsys queries must pass -s <target>"
        );

        // Unplugging mid-scan returns explicit error with zero partial report and scrubbed serial.
        let unplugged_mock = UsbDiscoveryAndScanMock {
            adb_devices_stdout:
                "List of devices attached\nUSBOLD123\tdevice usb:1-2 product:flame model:Pixel_4 device:flame\n"
                    .to_string(),
            disconnect_on_battery: true,
            commands: std::sync::Arc::new(std::sync::Mutex::new(Vec::new())),
        };
        let err = super::run_live_scout_scan_with_transport(
            unplugged_mock,
            Some("USBOLD123".to_string()),
            Some(TransportMode::UsbAdb),
            None,
        )
        .expect_err("mid-scan USB disconnect must fail cleanly");
        assert!(err.contains("disconnected mid-scan"));
        assert!(!err.contains("USBOLD123"));
    }

    #[test]
    #[ignore = "Requires a physical authorized Android device attached via USB/Wi-Fi"]
    fn physical_usb_scout_readonly_smoke() {
        let transport = transport::ProcessTransport::scout_readonly();
        let discovery = super::run_discovery(&transport, false)
            .expect("live adb/mdns discovery should succeed");
        let ready = discovery
            .devices
            .iter()
            .find(|d| d.state == probe::DeviceConnectionState::Device)
            .expect("at least one authorized Android device in ready state should be attached");

        let scan = super::run_live_scout_scan_with_transport(
            transport,
            Some(ready.target.clone()),
            Some(ready.transport_mode),
            None,
        )
        .expect("read-only live scout scan should succeed");

        assert!(scan.report.hardware_verified);
        assert!(scan.report.read_only_verified);
        assert!(scan.report.redacted);
        assert!(scan.report.commands_executed > 0);
        assert!(!scan.report.profile.codename.is_empty());
        assert!(!scan.share_markdown_export.contains(&ready.target));
        assert!(
            scan.report
                .warnings
                .iter()
                .all(|w| !w.contains(&ready.target)),
            "warnings must not expose raw device target"
        );
        if ready.transport_mode == TransportMode::UsbAdb {
            assert!(!scan.json_export.contains(&ready.target));
            assert!(!scan.markdown_export.contains(&ready.target));
        }

        println!(
            "LIVE_SMOKE_OK codename={} model={} sku={:?} android={:?} patch={:?} unlocked={:?} battery={:?} ab_slots={:?} transport={:?} merged_dups={} mdns_services={} mdns_note={:?} commands_executed={} hardware_verified={} read_only_verified={} redacted={} target_display_redacted={} warnings={:?}",
            scan.report.profile.codename,
            scan.report.profile.model,
            scan.report.profile.sku,
            scan.report.profile.android_version,
            scan.report.profile.security_patch,
            scan.report.profile.bootloader_unlocked,
            scan.report.profile.battery_percent,
            scan.report.profile.ab_slots,
            scan.report.profile.transport_mode,
            discovery.merged_duplicates_count,
            discovery.mdns_services.len(),
            discovery.m_dns_error_or_note,
            scan.report.commands_executed,
            scan.report.hardware_verified,
            scan.report.read_only_verified,
            scan.report.redacted,
            scan.report.target_display == "[REDACTED]",
            scan.report.warnings,
        );
    }

    #[test]
    fn rom_sources_telegram_path_b_and_resumable_download_enforce_security_contracts() {
        use super::{
            download_verified_rom_with_fetcher_core, search_official_rom_sources,
            verify_telegram_publisher_manifest,
        };
        use vault::{DownloadChunk, DownloadFetcher, VaultError};

        assert!(tauri::async_runtime::block_on(search_official_rom_sources(
            "../evil".to_string(),
            false
        ))
        .is_err());

        // Telegram Path B: rejects unpinned / t.me/s/ / custom key without dev-key-override.
        let sample_manifest = serde_json::json!({
            "schema_version": "rompilot.publisher.v1",
            "key_id": "unpinned-k1",
            "publisher_id": "alice",
            "channel_handle": "@alice_roms",
            "manifest_version": 1,
            "issued_at": "2026-12-15T00:00:00Z",
            "expires_at": "2026-12-30T00:00:00Z",
            "payload_json": "{\"codename\":\"bluejay\",\"project\":\"Lineage\",\"version\":\"24.0\",\"download_url\":\"https://download.lineageos.org/x.zip\",\"sha256\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"bytes\":100,\"published_at\":\"2026-12-15T00:00:00Z\"}",
            "signature_hex": "00".repeat(64)
        })
        .to_string();

        assert!(verify_telegram_publisher_manifest(
            sample_manifest.clone(),
            Some("bluejay".to_string()),
            None,
        )
        .is_err());

        #[cfg(not(feature = "dev-key-override"))]
        assert!(verify_telegram_publisher_manifest(
            sample_manifest,
            Some("bluejay".to_string()),
            Some("11".repeat(32)),
        )
        .is_err());

        // Resumable ROM download rejects tampered bytes and off-list URLs cleanly.
        struct MemFetcher(Vec<u8>);
        impl DownloadFetcher for MemFetcher {
            fn fetch_range(&self, _url: &str, offset: u64) -> Result<DownloadChunk, VaultError> {
                let start = usize::try_from(offset).unwrap_or(self.0.len());
                Ok(DownloadChunk {
                    bytes: self.0.get(start..).unwrap_or(&[]).to_vec(),
                    eof: true,
                })
            }
        }

        let dir =
            std::env::temp_dir().join(format!("rompilot-tauri-sources-dl-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create dl temp dir");

        let payload = b"OFFICIAL_ROM_DOWNLOAD_PAYLOAD".to_vec();
        let good_sha = vault::Sha256::digest_hex(&payload);
        let ok = download_verified_rom_with_fetcher_core(
            &dir,
            &MemFetcher(payload.clone()),
            "https://download.lineageos.org/full/bluejay/rom.zip",
            "rom.zip",
            &good_sha,
            payload.len() as u64,
        )
        .expect("verified download succeeds");
        assert_eq!(ok.sha256, good_sha);
        assert!(std::path::Path::new(&ok.verified_path).exists());

        let tampered_err = download_verified_rom_with_fetcher_core(
            &dir,
            &MemFetcher(b"TAMPERED_ROM_DOWNLOAD_PAYLOAD".to_vec()),
            "https://download.lineageos.org/full/bluejay/rom.zip",
            "bad.zip",
            &good_sha,
            payload.len() as u64,
        )
        .expect_err("tampered download must be refused");
        assert!(tampered_err.contains("mismatch") || tampered_err.contains("SHA-256"));
        assert!(!dir.join("downloads/bad.zip").exists());

        assert!(download_verified_rom_with_fetcher_core(
            &dir,
            &MemFetcher(payload.clone()),
            "https://evil.example.org/rom.zip",
            "rom.zip",
            &good_sha,
            payload.len() as u64,
        )
        .is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
