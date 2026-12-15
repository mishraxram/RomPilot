#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

use executor::InterruptPoint;
use probe::{
    build_incident_triage_report, build_opt_in_diagnostics_bundle, discover_devices,
    discover_fastboot_devices, discover_mdns_services, pair_and_connect_with_code,
    pair_from_qr_mdns, probe_fastboot_read_only, render_qr_svg, scan_read_only_for, DeviceProfile,
    DiagnosticsBundle, DiagnosticsRequest, DiscoveredDevice, IncidentTriageReport,
    IncidentTriageRequest, MdnsService, PairingOutcome, PairingQrPayload, ProbeReport,
    ScoutEvidenceItem, ScoutReport, TransportMode,
};
use registry::{
    DeviceFamily, Registry, RegistryCompatibilityReport, RegistryTrustPolicy, TrustTier,
};
use serde::Serialize;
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
    SimUsbFastbootSnapshot, SimVaultOutcome, SimVaultScenario, SimulatedPhone,
};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use transport::{CommandOutput, CommandSpec, ProcessTransport, Transport, TransportError};
use vault::{
    open_verified_for_flash, verify_signed_update_manifest as verify_signed_update_manifest_core,
    UpdatePlatform, UpdateTrustPolicy, VerifiedUpdatePlan, BACKUP_LIMITATION_NOTICE,
    DEFAULT_ALLOWED_UPDATE_HOSTS,
};
use verdict::{assess, OracleAssessment};

/// JSON-serializable response returned by the v0.0 Bedrock `run_sim_scan` command.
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
}

/// Exportable v0.1 Scout scan result containing the structured report, JSON, and Markdown.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ScoutScanResultDto {
    pub report: ScoutReport,
    pub json_export: String,
    pub markdown_export: String,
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

/// Runs a read-only simulated device scan through `crates/sim` without touching real hardware.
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
fn discover_scout_devices(use_simulator: bool) -> Result<ScoutDiscoveryResponse, String> {
    if use_simulator {
        let transport = SimTransport::default();
        return run_discovery(&transport, true);
    }

    let transport = ProcessTransport::scout_readonly();
    run_discovery(&transport, false)
}

fn run_discovery(
    transport: &dyn Transport,
    is_simulator: bool,
) -> Result<ScoutDiscoveryResponse, String> {
    let devices = discover_devices(transport).map_err(|err| err.to_string())?;
    match discover_mdns_services(transport) {
        Ok(mdns_services) => {
            let note = if is_simulator {
                Some(
                    "Simulator mode: queried SimTransport::default() (no real hardware accessed)."
                        .to_string(),
                )
            } else if mdns_services.is_empty() {
                Some("No wireless ADB mDNS services currently advertised.".to_string())
            } else {
                None
            };
            Ok(ScoutDiscoveryResponse {
                devices,
                mdns_services,
                m_dns_error_or_note: note,
            })
        }
        Err(err) => Ok(ScoutDiscoveryResponse {
            devices,
            mdns_services: Vec::new(),
            m_dns_error_or_note: Some(format!("mDNS discovery note: {err}")),
        }),
    }
}

/// Pairs with a wireless ADB endpoint using a 6-digit pairing code and connects via mDNS/endpoint.
#[tauri::command]
fn pair_wireless_with_code(
    endpoint: String,
    pairing_code: String,
    connect_endpoint: Option<String>,
    use_simulator: bool,
) -> Result<PairingOutcome, String> {
    let normalized_connect = connect_endpoint
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());

    if use_simulator {
        let transport = SimTransport::new(SimulatedPhone::default());
        return pair_and_connect_with_code(
            &transport,
            endpoint.trim(),
            pairing_code.trim(),
            normalized_connect,
        )
        .map_err(|err| err.to_string());
    }

    let transport = ProcessTransport::scout_readonly();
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
fn pair_wireless_from_qr(
    service_name: String,
    passcode: String,
    use_simulator: bool,
) -> Result<PairingOutcome, String> {
    let qr = PairingQrPayload::new(service_name, passcode).map_err(|err| err.to_string())?;

    if use_simulator {
        let phone = SimulatedPhone {
            qr_service_name: qr.service_name.clone(),
            qr_passcode: qr.passcode.clone(),
            ..SimulatedPhone::default()
        };
        let transport = SimTransport::new(phone);
        return pair_from_qr_mdns(&transport, &qr).map_err(|err| err.to_string());
    }

    let transport = ProcessTransport::scout_readonly();
    pair_from_qr_mdns(&transport, &qr).map_err(|err| err.to_string())
}

fn detect_adb_transport_mode(target: Option<&str>) -> TransportMode {
    match target {
        None => TransportMode::WirelessAdb,
        Some(t)
            if t.contains(':')
                || t.contains("._adb-tls-connect._tcp")
                || t.contains("._adb._tcp") =>
        {
            TransportMode::WirelessAdb
        }
        Some(_) => TransportMode::UsbAdb,
    }
}

/// Runs a read-only v0.1 Scout scan and returns the redacted report alongside JSON and Markdown.
#[tauri::command]
fn run_scout_scan(
    target: Option<String>,
    pairing_method: Option<String>,
    use_simulator: bool,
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
    let mode = detect_adb_transport_mode(normalized_target.as_deref());

    if use_simulator {
        let report = if normalized_target.is_none() && normalized_method.is_none() {
            let outcome =
                run_fake_scout_scan(SimulatedPhone::default()).map_err(|err| err.to_string())?;
            outcome.scout_report
        } else {
            let transport = CountingTransport::new(SimTransport::default());
            let probe_report = scan_read_only_for(&transport, normalized_target.as_deref(), mode)
                .map_err(|err| err.to_string())?;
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
        return Ok(ScoutScanResultDto {
            report,
            json_export,
            markdown_export,
        });
    }

    let transport = CountingTransport::new(ProcessTransport::scout_readonly());
    let probe_report = scan_read_only_for(&transport, normalized_target.as_deref(), mode)
        .map_err(|err| err.to_string())?;
    let report = build_scout_report(
        probe_report,
        true,
        transport.count(),
        transport.all_commands_read_only(),
        normalized_method,
        normalized_target.as_deref(),
    );
    let json_export = report.to_pretty_json().map_err(|err| err.to_string())?;
    let markdown_export = report.to_markdown();

    Ok(ScoutScanResultDto {
        report,
        json_export,
        markdown_export,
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

    match (raw_bundle, raw_key) {
        (Some(bundle), Some(key_hex)) => {
            let now_utc = current_utc_rfc3339()?;
            let policy = RegistryTrustPolicy {
                pinned_keys: Vec::new(),
                revoked_key_ids: Vec::new(),
                min_bundle_version: 1,
                min_issued_at_utc: None,
                current_time_utc: Some(now_utc),
                allow_unpinned_custom_key: true,
            };
            match Registry::from_signed_bundle_with_policy(bundle, Some(key_hex), &policy) {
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
        (Some(_), None) | (None, Some(_)) => {
            let empty = Registry::empty();
            let assessment = assess(&profile, &empty);
            Ok(OracleEvaluationDto {
                assessment,
                signature_error: Some(
                    "Both signed registry bundle JSON and verifying public key hex are required."
                        .to_string(),
                ),
                loaded_recipes_count: 0,
                trust_tier: None,
            })
        }
        (None, None) => {
            let empty = Registry::empty();
            let assessment = assess(&profile, &empty);
            Ok(OracleEvaluationDto {
                assessment,
                signature_error: None,
                loaded_recipes_count: 0,
                trust_tier: None,
            })
        }
    }
}

/// Runs a synthetic v0.2 Oracle scenario in `crates/sim` with an ephemeral signed registry.
#[tauri::command]
fn run_sim_oracle_scenario(scenario: SimOracleScenario) -> Result<SimOracleOutcome, String> {
    evaluate_sim_oracle_scenario(scenario).map_err(|err| err.to_string())
}

/// Runs a synthetic v0.3 Vault check (resumable download, corruption/truncation, archive safety, or backup/restore).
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

/// Runs the offline `v0.8 Armor` security gate suite across all safety pillars.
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
    verifying_key_hex: String,
) -> Result<RegistryCompatibilityReport, String> {
    let trimmed_bundle = bundle_json.trim();
    let trimmed_key = verifying_key_hex.trim();
    if trimmed_bundle.is_empty() || trimmed_key.is_empty() {
        return Err(
            "Both signed registry bundle JSON and verifying public key hex are required."
                .to_string(),
        );
    }
    if trimmed_bundle.len() > MAX_SIGNED_BUNDLE_BYTES {
        return Err("Signed registry bundle exceeds maximum allowed size of 4 MiB.".to_string());
    }

    let now_utc = current_utc_rfc3339()?;
    let policy = RegistryTrustPolicy {
        pinned_keys: Vec::new(),
        revoked_key_ids: Vec::new(),
        min_bundle_version: 1,
        min_issued_at_utc: None,
        current_time_utc: Some(now_utc),
        allow_unpinned_custom_key: true,
    };
    Registry::inspect_signed_bundle_compatibility(trimmed_bundle, Some(trimmed_key), &policy)
        .map_err(|err| err.to_string())
}

/// Verifies a signed auto-update manifest offline (Ed25519 verify-before-parse, SemVer monotonicity, HTTPS allowlist).
///
/// Enforces compiled `env!("CARGO_PKG_VERSION")` and `allow_prerelease = false` on the Rust side so callers
/// cannot bypass downgrade or Stable-channel protections via IPC overrides.
#[tauri::command]
fn verify_signed_update_manifest(
    manifest_json: String,
    verifying_key_hex: String,
    platform: Option<String>,
) -> Result<VerifiedUpdatePlan, String> {
    if manifest_json.len() > MAX_SIGNED_BUNDLE_BYTES + 1024 {
        return Err("Signed update manifest exceeds maximum allowed size of 4 MiB.".to_string());
    }
    if verifying_key_hex.len() > 256 {
        return Err("Verifying key hex exceeds maximum allowed length.".to_string());
    }
    if platform.as_ref().is_some_and(|p| p.len() > 32) {
        return Err("Platform identifier exceeds maximum allowed length.".to_string());
    }

    let trimmed_manifest = manifest_json.trim();
    let trimmed_key = verifying_key_hex.trim();
    if trimmed_manifest.is_empty() || trimmed_key.is_empty() {
        return Err(
            "Both signed update manifest JSON and verifying public key hex are required."
                .to_string(),
        );
    }
    if trimmed_manifest.len() > MAX_SIGNED_BUNDLE_BYTES {
        return Err("Signed update manifest exceeds maximum allowed size of 4 MiB.".to_string());
    }

    let target_platform = match platform.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => UpdatePlatform::parse(raw).map_err(|err| err.to_string())?,
        None => UpdatePlatform::current_host(),
    };
    let now_utc = current_utc_rfc3339()?;
    let policy = UpdateTrustPolicy {
        pinned_keys: Vec::new(),
        revoked_key_ids: Vec::new(),
        current_app_version: env!("CARGO_PKG_VERSION").to_string(),
        min_manifest_version: 1,
        target_platform,
        allowed_hosts: DEFAULT_ALLOWED_UPDATE_HOSTS
            .iter()
            .map(|h| (*h).to_string())
            .collect(),
        allow_prerelease: false,
        current_time_utc: Some(now_utc),
        allow_unpinned_custom_key: true,
    };
    verify_signed_update_manifest_core(trimmed_manifest, Some(trimmed_key), &policy)
        .map_err(|err| err.to_string())
}

/// Runs the `v1.0 GA` simulator suite (registry 1.0.0 compat, signed updater, zero-brick beta gate) off the UI thread.
#[tauri::command]
async fn run_sim_ga_readiness_suite() -> Result<SimGaReadinessReport, String> {
    tauri::async_runtime::spawn_blocking(run_sim_ga_readiness_suite_core)
        .await
        .map_err(|err| format!("GA readiness worker failed: {err}"))?
}

/// Builds and dry-run validates a synthetic v0.4 Rehearsal plan.
#[tauri::command]
fn build_sim_rehearsal_plan(already_unlocked: bool) -> Result<SimRehearsalPlanDto, String> {
    build_sim_rehearsal_core(already_unlocked)
}

/// Runs a single simulated v0.4 Rehearsal (with optional fault injection and S12 consent gate).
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
#[tauri::command]
fn run_sim_rehearsal_matrix() -> Result<SimRehearsalMatrixReport, String> {
    run_exhaustive_rehearsal_fault_matrix()
}

/// Inspects attached USB bootloader/fastboot devices strictly read-only for v0.5 Lifeline.
#[tauri::command]
fn inspect_usb_fastboot_devices(use_simulator: bool) -> Result<SimUsbFastbootSnapshot, String> {
    if use_simulator {
        return inspect_sim_lifeline_fastboot().map_err(|err| err.to_string());
    }

    let transport = ProcessTransport::scout_readonly();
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

    Ok(SimUsbFastbootSnapshot {
        devices,
        probe,
        note,
    })
}

/// Runs a single simulated v0.5 Lifeline stock-recovery workflow in `crates/sim`.
#[tauri::command]
fn run_sim_lifeline_single(
    dry_run: bool,
    inject_usb_drop: bool,
    erasure_consent_granted: bool,
) -> Result<SimLifelineRunResult, String> {
    run_sim_lifeline_single_core(dry_run, inject_usb_drop, erasure_consent_granted)
}

/// Runs consecutive simulated v0.5 Lifeline stock-recovery runs alongside safety-gate checks.
#[tauri::command]
fn run_sim_lifeline_suite(runs: usize) -> Result<SimLifelineSuiteReport, String> {
    run_sim_lifeline_suite_core(runs)
}

/// Runs a single simulated v0.6 First Flight guided unlock & LineageOS workflow in `crates/sim`.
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
#[tauri::command]
fn run_sim_first_flight_suite(installs: usize) -> Result<SimFirstFlightSuiteReport, String> {
    run_sim_first_flight_suite_core(installs)
}

/// Runs a simulated v0.7 Fleet per-family gate check (dry-run, carrier refusal, or fault injection).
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
#[tauri::command]
fn run_sim_fleet_suite() -> Result<SimFleetSuiteReport, String> {
    run_sim_fleet_suite_core()
}

/// Launches the RomPilot Tauri 2 desktop application.
#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    if let Err(err) = tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![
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
        .run(tauri::generate_context!())
    {
        panic!("error while running RomPilot desktop shell: {err}");
    }
}

#[cfg(test)]
mod tests {
    use super::{
        build_sim_rehearsal_plan, discover_scout_devices, evaluate_oracle_verdict,
        generate_pairing_qr, inspect_usb_fastboot_devices, pair_wireless_from_qr,
        pair_wireless_with_code, run_scout_scan, run_sim_first_flight_single,
        run_sim_first_flight_suite, run_sim_fleet_family, run_sim_fleet_suite,
        run_sim_lifeline_single, run_sim_lifeline_suite, run_sim_oracle_scenario,
        run_sim_rehearsal_matrix, run_sim_rehearsal_single, run_sim_scan, run_sim_vault_check,
        verify_local_artifact_sha256,
    };
    use executor::InterruptPoint;
    use registry::{BootloaderUnlockMethod, DeviceFamily};
    use sim::{SimFirstFlightFault, SimOracleScenario, SimVaultScenario, SimulatedPhone};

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
        let discovery =
            discover_scout_devices(true).expect("simulator discovery should always succeed");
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
        let qr_outcome = pair_wireless_from_qr("rompilot-dyn999".to_string(), dynamic_token, true)
            .expect("simulator QR pairing should succeed");
        assert_eq!(qr_outcome.method, "qr_mdns");
        assert_eq!(qr_outcome.paired_endpoint, phone.pairing_endpoint);
        assert_eq!(
            qr_outcome.connected_endpoint.as_deref(),
            Some(phone.connect_endpoint.as_str())
        );

        let code_outcome = pair_wireless_with_code(
            phone.pairing_endpoint.clone(),
            phone.pairing_code.clone(),
            None,
            true,
        )
        .expect("simulator code pairing should succeed");
        assert_eq!(code_outcome.method, "pairing_code");
        assert_eq!(
            code_outcome.connected_endpoint.as_deref(),
            Some(phone.connect_endpoint.as_str())
        );

        let wrong_code =
            pair_wireless_with_code(phone.pairing_endpoint, "000000".to_string(), None, true);
        assert!(wrong_code.is_err());
    }

    #[test]
    fn simulator_scout_scan_produces_redacted_json_and_markdown_exports() {
        let raw_serial = SimulatedPhone::default().fake_serial;

        let default_scan =
            run_scout_scan(None, None, true).expect("default simulator scout scan should succeed");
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

        let targeted_scan = run_scout_scan(
            Some(SimulatedPhone::default().connect_endpoint),
            Some("qr_mdns".to_string()),
            true,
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

        let unknown_target = run_scout_scan(Some("10.0.0.99:5555".to_string()), None, true);
        assert!(unknown_target.is_err());
    }

    #[test]
    fn oracle_verdict_verifies_signed_bundle_and_fails_closed_on_tampering() {
        let supported = run_sim_oracle_scenario(SimOracleScenario::Supported)
            .expect("simulator oracle supported scenario should succeed");
        assert_eq!(supported.assessment.verdict_kind, "Supported");
        assert!(supported.assessment.registry_verified);

        let verified = evaluate_oracle_verdict(
            supported.profile.clone(),
            Some(supported.bundle_json.clone()),
            Some(supported.verifying_key_hex.clone()),
        )
        .expect("evaluate_oracle_verdict returns dto");
        assert_eq!(verified.assessment.verdict_kind, "Supported");
        assert!(verified.signature_error.is_none());
        assert_eq!(verified.loaded_recipes_count, 3);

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
        let fb = inspect_usb_fastboot_devices(true).expect("sim fastboot inspect succeeds");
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
        assert!(future_dto.signature_error.is_none());
        assert_eq!(
            future_dto.trust_tier,
            Some(registry::TrustTier::CustomKeyUnpinned)
        );
        assert!(future_dto.loaded_recipes_count > 0);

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
        assert!(expired_dto
            .signature_error
            .as_deref()
            .is_some_and(|msg| msg.contains("expired")));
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
        let compat = super::check_registry_format_compatibility(v1_bundle, key_hex.clone())
            .expect("v1 bundle compatibility passes");
        assert_eq!(compat.versioned_recipes_count, 1);
        assert!(compat.backwards_compatible);

        assert!(
            super::check_registry_format_compatibility("{}".to_string(), "".to_string()).is_err()
        );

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
        let plan = super::verify_signed_update_manifest(
            upd_manifest,
            key_hex.clone(),
            Some("linux".to_string()),
        )
        .expect("valid upgrade verifies");
        assert_eq!(plan.app_version, "1.0.0");
        assert!(plan.needs_user_confirmation);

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
            key_hex.clone(),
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
        assert!(
            super::verify_signed_update_manifest(beta_ver, key_hex, Some("linux".to_string()),)
                .is_err()
        );
    }
}
