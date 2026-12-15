use crate::{ProbeError, TransportMode};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fmt;
use transport::{CommandSpec, Transport, ADB_SIDELOAD_STATE_LABEL};

/// Parsed `WIFI:T:ADB;S:<service_name>;P:<passcode>;;` wireless pairing payload.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairingQrPayload {
    pub service_name: String,
    pub passcode: String,
}

impl fmt::Debug for PairingQrPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PairingQrPayload")
            .field("service_name", &self.service_name)
            .field("passcode", &"[REDACTED]")
            .finish()
    }
}

impl PairingQrPayload {
    /// Creates a validated wireless ADB QR pairing payload.
    pub fn new(
        service_name: impl Into<String>,
        passcode: impl Into<String>,
    ) -> Result<Self, ProbeError> {
        let service_name = service_name.into();
        let passcode = passcode.into();
        validate_qr_field(&service_name, "service_name", true)?;
        validate_qr_field(&passcode, "passcode", true)?;
        Ok(Self {
            service_name,
            passcode,
        })
    }

    /// Formats this payload as an Android Wireless Debugging QR URI.
    pub fn to_qr_uri(&self) -> String {
        format!(
            "WIFI:T:ADB;S:{};P:{};;",
            escape_wifi_qr_value(&self.service_name),
            escape_wifi_qr_value(&self.passcode)
        )
    }

    /// Parses a `WIFI:T:ADB;S:...;P:...;;` QR string, supporting unescaped and `\;` escaped values.
    pub fn parse_qr_uri(input: &str) -> Result<Self, ProbeError> {
        if input
            .chars()
            .any(|c| c == '\n' || c == '\r' || c.is_control())
        {
            return Err(ProbeError::UnparsableOutput(
                "QR URI contains control or newline characters".to_string(),
            ));
        }

        let trimmed = input.trim();
        let inner = trimmed
            .strip_prefix("WIFI:")
            .and_then(|rest| rest.strip_suffix(";;"))
            .ok_or_else(|| {
                ProbeError::UnparsableOutput(
                    "QR URI must start with 'WIFI:' and end with ';;'".to_string(),
                )
            })?;

        let segments = split_unescaped_semicolons(inner)?;
        let mut kind: Option<String> = None;
        let mut service_name: Option<String> = None;
        let mut passcode: Option<String> = None;

        for seg in segments {
            if seg.is_empty() {
                continue;
            }
            let (key, raw_val) = seg.split_once(':').ok_or_else(|| {
                ProbeError::UnparsableOutput(format!("malformed QR field segment: {seg}"))
            })?;
            let val = unescape_wifi_qr_value(raw_val)?;
            match key {
                "T" => kind = Some(val),
                "S" => service_name = Some(val),
                "P" => passcode = Some(val),
                _ => {}
            }
        }

        if kind.as_deref() != Some("ADB") {
            return Err(ProbeError::UnparsableOutput(
                "QR URI type must be 'T:ADB'".to_string(),
            ));
        }

        let service = service_name.ok_or_else(|| {
            ProbeError::UnparsableOutput("QR URI missing 'S:' service name".to_string())
        })?;
        let code = passcode.ok_or_else(|| {
            ProbeError::UnparsableOutput("QR URI missing 'P:' pairing passcode".to_string())
        })?;

        validate_qr_field(&service, "service_name", false)?;
        validate_qr_field(&code, "passcode", false)?;

        Ok(Self {
            service_name: service,
            passcode: code,
        })
    }
}

/// Connection state reported by `adb devices -l`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DeviceConnectionState {
    Device,
    Offline,
    Unauthorized,
    Authorizing,
    NoPermissions,
    Recovery,
    Sideload,
    Bootloader,
    Unknown(String),
}

/// Output from [`discover_devices_dedup`] including count of merged duplicate endpoints.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveryDedupOutcome {
    pub devices: Vec<DiscoveredDevice>,
    pub merged_duplicates_count: usize,
}

/// Device entry parsed from `adb devices -l` with privacy-redacted display target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveredDevice {
    pub target: String,
    pub display_target: String,
    pub state: DeviceConnectionState,
    pub product: Option<String>,
    pub model: Option<String>,
    pub device: Option<String>,
    pub transport_mode: TransportMode,
    pub is_wireless: bool,
}

/// Service classification reported by `adb mdns services`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum MdnsServiceType {
    TlsPairing,
    TlsConnect,
    Tcp,
    Other(String),
}

/// Single advertised mDNS endpoint from `adb mdns services`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MdnsService {
    pub instance_name: String,
    pub service_type: MdnsServiceType,
    pub endpoint: String,
}

/// Summary returned after wireless pairing (and optional connect).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairingOutcome {
    pub method: String,
    pub paired_endpoint: String,
    pub connected_endpoint: Option<String>,
    pub device_redacted: String,
}

/// Redacts raw hardware serials while preserving non-serial `host:port` TCP endpoints.
pub fn redact_target(target: &str) -> String {
    if target.contains("[REDACTED]") {
        return target.to_string();
    }
    if is_host_port(target) {
        return target.to_string();
    }
    if target.contains("._adb-tls-connect._tcp") {
        return "adb-[REDACTED]._adb-tls-connect._tcp".to_string();
    }
    if target.contains("._adb-tls-pairing._tcp") {
        return "adb-[REDACTED]._adb-tls-pairing._tcp".to_string();
    }
    if target.contains("._adb._tcp") {
        return "adb-[REDACTED]._adb._tcp".to_string();
    }
    "[REDACTED]".to_string()
}

/// Parses the output of `adb devices -l` into [`DiscoveredDevice`] entries.
pub fn parse_adb_devices(stdout: &str) -> Result<Vec<DiscoveredDevice>, ProbeError> {
    if stdout.contains('\u{FFFD}') {
        return Err(ProbeError::UnparsableOutput(
            "adb devices output contains invalid UTF-8 replacement characters".to_string(),
        ));
    }

    let mut devices = Vec::new();
    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty()
            || trimmed.eq_ignore_ascii_case("List of devices attached")
            || trimmed.starts_with("* daemon ")
        {
            continue;
        }

        let mut tokens = trimmed.split_whitespace();
        let target = tokens.next().ok_or_else(|| {
            ProbeError::UnparsableOutput(format!("missing device target in line: {trimmed}"))
        })?;
        let state_raw = tokens.next().ok_or_else(|| {
            ProbeError::UnparsableOutput(format!("missing device state in line: {trimmed}"))
        })?;

        let state = match state_raw {
            "device" => DeviceConnectionState::Device,
            "offline" => DeviceConnectionState::Offline,
            "unauthorized" => DeviceConnectionState::Unauthorized,
            "authorizing" => DeviceConnectionState::Authorizing,
            "no" => {
                if tokens.clone().next() == Some("permissions") {
                    let _ = tokens.next();
                    DeviceConnectionState::NoPermissions
                } else {
                    DeviceConnectionState::Unknown("no".to_string())
                }
            }
            "no permissions" => DeviceConnectionState::NoPermissions,
            "recovery" => DeviceConnectionState::Recovery,
            s if s == ADB_SIDELOAD_STATE_LABEL => DeviceConnectionState::Sideload,
            "bootloader" => DeviceConnectionState::Bootloader,
            other => DeviceConnectionState::Unknown(other.to_string()),
        };

        let mut product = None;
        let mut model = None;
        let mut device = None;
        for token in tokens {
            if let Some(val) = token.strip_prefix("product:") {
                if !val.is_empty() {
                    product = Some(val.to_string());
                }
            } else if let Some(val) = token.strip_prefix("model:") {
                if !val.is_empty() {
                    model = Some(val.to_string());
                }
            } else if let Some(val) = token.strip_prefix("device:") {
                if !val.is_empty() {
                    device = Some(val.to_string());
                }
            }
        }

        let is_wireless = is_host_port(target)
            || target.contains("._adb-tls-connect._tcp")
            || target.contains("._adb._tcp");

        let transport_mode = if matches!(state, DeviceConnectionState::Bootloader) {
            TransportMode::Fastboot
        } else if is_wireless {
            TransportMode::WirelessAdb
        } else {
            TransportMode::UsbAdb
        };

        devices.push(DiscoveredDevice {
            target: target.to_string(),
            display_target: redact_target(target),
            state,
            product,
            model,
            device,
            transport_mode,
            is_wireless,
        });
    }

    Ok(devices)
}

/// Parses the output of `adb mdns services` into [`MdnsService`] entries.
pub fn parse_mdns_services(stdout: &str) -> Result<Vec<MdnsService>, ProbeError> {
    if stdout.contains('\u{FFFD}') {
        return Err(ProbeError::UnparsableOutput(
            "adb mdns services output contains invalid UTF-8 replacement characters".to_string(),
        ));
    }

    let mut services = Vec::new();
    for line in stdout.lines() {
        let trimmed = line.trim();
        let lower = trimmed.to_ascii_lowercase();
        if trimmed.is_empty()
            || (lower.starts_with("list of ") && lower.contains("mdns services"))
            || trimmed.starts_with("* daemon ")
        {
            continue;
        }

        let parts: Vec<&str> = if trimmed.contains('\t') {
            trimmed
                .split('\t')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect()
        } else {
            trimmed.split_whitespace().collect()
        };

        if parts.len() != 3 {
            return Err(ProbeError::UnparsableOutput(format!(
                "unexpected adb mdns services line: {trimmed}"
            )));
        }

        let instance_name = parts[0].to_string();
        let raw_type = parts[1].trim_end_matches('.');
        let endpoint = parts[2];

        if !is_host_port(endpoint) {
            return Err(ProbeError::UnparsableOutput(format!(
                "invalid mDNS endpoint '{endpoint}' for service '{instance_name}'"
            )));
        }

        let service_type = match raw_type {
            "_adb-tls-pairing._tcp" => MdnsServiceType::TlsPairing,
            "_adb-tls-connect._tcp" => MdnsServiceType::TlsConnect,
            "_adb._tcp" => MdnsServiceType::Tcp,
            other => MdnsServiceType::Other(other.to_string()),
        };

        services.push(MdnsService {
            instance_name,
            service_type,
            endpoint: endpoint.to_string(),
        });
    }

    Ok(services)
}

/// Lists attached and wirelessly connected ADB devices using `adb devices -l`,
/// merging duplicate USB + Wi-Fi endpoints sharing the same hardware serial (preferring USB).
pub fn discover_devices(transport: &dyn Transport) -> Result<Vec<DiscoveredDevice>, ProbeError> {
    Ok(discover_devices_dedup(transport)?.devices)
}

/// Lists attached and wirelessly connected ADB devices with in-memory serial deduplication.
///
/// When the same hardware serial appears over both USB and Wi-Fi, keeps one entry preferring
/// USB (`!is_wireless`). Raw hardware serials are resolved transiently in memory only and never
/// placed into [`DiscoveredDevice`], display targets, or errors.
pub fn discover_devices_dedup(
    transport: &dyn Transport,
) -> Result<DiscoveryDedupOutcome, ProbeError> {
    let output = transport.execute(&CommandSpec::adb_devices())?;
    let parsed = parse_adb_devices(&output.stdout)?;
    Ok(deduplicate_devices_by_serial(transport, parsed))
}

fn deduplicate_devices_by_serial(
    transport: &dyn Transport,
    devices: Vec<DiscoveredDevice>,
) -> DiscoveryDedupOutcome {
    if devices.len() <= 1 {
        return DiscoveryDedupOutcome {
            devices,
            merged_duplicates_count: 0,
        };
    }

    let serial_keys: Vec<Option<String>> = devices
        .iter()
        .map(|dev| resolve_ephemeral_serial(transport, dev))
        .collect();

    let mut serial_to_index: HashMap<String, usize> = HashMap::new();
    let mut result: Vec<DiscoveredDevice> = Vec::with_capacity(devices.len());
    let mut merged_duplicates_count = 0usize;

    for (dev, serial_opt) in devices.into_iter().zip(serial_keys) {
        if let Some(serial) = serial_opt {
            if let Some(&existing_idx) = serial_to_index.get(&serial) {
                merged_duplicates_count += 1;
                if device_preference_rank(&dev) > device_preference_rank(&result[existing_idx]) {
                    let prev = std::mem::replace(&mut result[existing_idx], dev);
                    fill_missing_metadata(&mut result[existing_idx], &prev);
                } else {
                    fill_missing_metadata(&mut result[existing_idx], &dev);
                }
                continue;
            }
            serial_to_index.insert(serial, result.len());
        }
        result.push(dev);
    }

    DiscoveryDedupOutcome {
        devices: result,
        merged_duplicates_count,
    }
}

fn resolve_ephemeral_serial(transport: &dyn Transport, dev: &DiscoveredDevice) -> Option<String> {
    if dev.state == DeviceConnectionState::Device {
        if let Ok(spec) = CommandSpec::adb_getprop_for(Some(&dev.target), "ro.serialno") {
            if let Ok(out) = transport.execute(&spec) {
                let serial = out.stdout.trim();
                if !serial.is_empty() && !serial.chars().any(|c| c == '\u{FFFD}' || c.is_control())
                {
                    return Some(serial.to_string());
                }
            }
        }
    }

    if !dev.is_wireless
        && dev.state != DeviceConnectionState::NoPermissions
        && !dev.target.contains('?')
        && !dev.target.starts_with("emulator-")
    {
        return Some(dev.target.clone());
    }

    extract_adb_tls_serial(&dev.target)
}

fn extract_adb_tls_serial(target: &str) -> Option<String> {
    let base = target
        .strip_prefix("adb-")?
        .strip_suffix("._adb-tls-connect._tcp")?;
    let (serial, suffix) = base.rsplit_once('-')?;
    if serial.is_empty() || suffix.is_empty() {
        return None;
    }
    Some(serial.to_string())
}

fn device_preference_rank(dev: &DiscoveredDevice) -> u8 {
    match (!dev.is_wireless, dev.state == DeviceConnectionState::Device) {
        (true, true) => 4,
        (false, true) => 3,
        (true, false) => 2,
        (false, false) => 1,
    }
}

fn fill_missing_metadata(dst: &mut DiscoveredDevice, src: &DiscoveredDevice) {
    if dst.product.is_none() {
        dst.product.clone_from(&src.product);
    }
    if dst.model.is_none() {
        dst.model.clone_from(&src.model);
    }
    if dst.device.is_none() {
        dst.device.clone_from(&src.device);
    }
}

/// Lists advertised wireless ADB mDNS endpoints using `adb mdns services`.
pub fn discover_mdns_services(transport: &dyn Transport) -> Result<Vec<MdnsService>, ProbeError> {
    let output = transport.execute(&CommandSpec::adb_mdns_services())?;
    parse_mdns_services(&output.stdout)
}

/// Pairs with `pair_endpoint` using `pairing_code`, then connects to `connect_endpoint`
/// or a matching-IP `_adb-tls-connect._tcp` mDNS service if available.
pub fn pair_and_connect_with_code(
    transport: &dyn Transport,
    pair_endpoint: &str,
    pairing_code: &str,
    connect_endpoint: Option<&str>,
) -> Result<PairingOutcome, ProbeError> {
    let pair_spec = CommandSpec::adb_pair(pair_endpoint, pairing_code)?;
    let pair_out = transport.execute(&pair_spec)?;
    ensure_adb_command_succeeded(&pair_out.stdout, &pair_out.stderr, "adb pair")?;

    let resolved_connect = match connect_endpoint {
        Some(ep) => Some(ep.to_string()),
        None => {
            let pair_host = endpoint_host(pair_endpoint);
            let services = discover_mdns_services(transport)?;
            services
                .into_iter()
                .find(|svc| {
                    svc.service_type == MdnsServiceType::TlsConnect
                        && pair_host.is_some()
                        && endpoint_host(&svc.endpoint) == pair_host
                })
                .map(|svc| svc.endpoint)
        }
    };

    let connected_endpoint = match resolved_connect {
        Some(ep) => {
            let connect_spec = CommandSpec::adb_connect(&ep)?;
            let connect_out = transport.execute(&connect_spec)?;
            ensure_adb_command_succeeded(&connect_out.stdout, &connect_out.stderr, "adb connect")?;
            Some(ep)
        }
        None => None,
    };

    let device_redacted = connected_endpoint
        .as_deref()
        .map(redact_target)
        .unwrap_or_else(|| redact_target(pair_endpoint));

    Ok(PairingOutcome {
        method: "pairing_code".to_string(),
        paired_endpoint: pair_endpoint.to_string(),
        connected_endpoint,
        device_redacted,
    })
}

/// Pairs and connects wirelessly using a scanned [`PairingQrPayload`] and mDNS discovery.
pub fn pair_from_qr_mdns(
    transport: &dyn Transport,
    qr: &PairingQrPayload,
) -> Result<PairingOutcome, ProbeError> {
    let services = discover_mdns_services(transport)?;
    let pairing_svc = services
        .into_iter()
        .find(|svc| {
            svc.service_type == MdnsServiceType::TlsPairing && svc.instance_name == qr.service_name
        })
        .ok_or_else(|| {
            ProbeError::UnparsableOutput(format!(
                "no _adb-tls-pairing._tcp mDNS service matching '{}'",
                qr.service_name
            ))
        })?;

    let pair_spec = CommandSpec::adb_pair(&pairing_svc.endpoint, &qr.passcode)?;
    let pair_out = transport.execute(&pair_spec)?;
    ensure_adb_command_succeeded(&pair_out.stdout, &pair_out.stderr, "adb pair")?;

    let pair_host = endpoint_host(&pairing_svc.endpoint);
    let post_services = discover_mdns_services(transport)?;
    let connect_svc = post_services
        .into_iter()
        .find(|svc| {
            svc.service_type == MdnsServiceType::TlsConnect
                && pair_host.is_some()
                && endpoint_host(&svc.endpoint) == pair_host
        })
        .ok_or_else(|| {
            ProbeError::UnparsableOutput(
                "paired via QR, but no matching _adb-tls-connect._tcp service appeared".to_string(),
            )
        })?;

    let connect_spec = CommandSpec::adb_connect(&connect_svc.endpoint)?;
    let connect_out = transport.execute(&connect_spec)?;
    ensure_adb_command_succeeded(&connect_out.stdout, &connect_out.stderr, "adb connect")?;

    Ok(PairingOutcome {
        method: "qr_mdns".to_string(),
        paired_endpoint: pairing_svc.endpoint,
        device_redacted: redact_target(&connect_svc.endpoint),
        connected_endpoint: Some(connect_svc.endpoint),
    })
}

fn ensure_adb_command_succeeded(stdout: &str, stderr: &str, op: &str) -> Result<(), ProbeError> {
    let combined = format!("{stdout}\n{stderr}").to_ascii_lowercase();
    if combined.contains("failed:")
        || combined.contains("unable to connect")
        || combined.contains("cannot connect")
        || combined.contains("wrong password")
    {
        return Err(ProbeError::UnparsableOutput(format!(
            "{op} reported failure: {}",
            stdout.trim()
        )));
    }
    Ok(())
}

fn endpoint_host(endpoint: &str) -> Option<&str> {
    endpoint.rsplit_once(':').map(|(host, _)| host)
}

pub(crate) fn is_host_port(value: &str) -> bool {
    let Some((host, port_str)) = value.rsplit_once(':') else {
        return false;
    };
    if port_str.is_empty() || port_str.len() > 5 || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let Ok(port) = port_str.parse::<u16>() else {
        return false;
    };
    if port == 0 {
        return false;
    }
    if host.starts_with('[') && host.ends_with(']') {
        let inner = &host[1..host.len() - 1];
        return !inner.is_empty()
            && inner.contains(':')
            && inner
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, ':' | '.' | '%' | '_' | '-'));
    }
    !host.is_empty()
        && !host.starts_with('-')
        && !host.contains(':')
        && host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

fn validate_qr_field(value: &str, name: &str, reject_semicolon: bool) -> Result<(), ProbeError> {
    if value.is_empty() {
        return Err(ProbeError::UnparsableOutput(format!(
            "QR {name} must not be empty"
        )));
    }
    if value.starts_with('-') {
        return Err(ProbeError::UnparsableOutput(format!(
            "QR {name} must not start with '-'"
        )));
    }
    if (reject_semicolon && value.contains(';'))
        || value
            .chars()
            .any(|c| c == '\n' || c == '\r' || c.is_control())
    {
        return Err(ProbeError::UnparsableOutput(format!(
            "QR {name} contains invalid characters"
        )));
    }
    Ok(())
}

fn escape_wifi_qr_value(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        if matches!(ch, '\\' | ';' | ':' | ',') {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

fn split_unescaped_semicolons(input: &str) -> Result<Vec<String>, ProbeError> {
    let mut parts = Vec::new();
    let mut current = String::new();
    let mut escaped = false;

    for ch in input.chars() {
        if escaped {
            current.push('\\');
            current.push(ch);
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
            continue;
        }
        if ch == ';' {
            parts.push(std::mem::take(&mut current));
            continue;
        }
        current.push(ch);
    }

    if escaped {
        return Err(ProbeError::UnparsableOutput(
            "dangling escape sequence in QR URI".to_string(),
        ));
    }
    parts.push(current);
    Ok(parts)
}

fn unescape_wifi_qr_value(raw: &str) -> Result<String, ProbeError> {
    let mut out = String::with_capacity(raw.len());
    let mut escaped = false;
    for ch in raw.chars() {
        if escaped {
            out.push(ch);
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
            continue;
        }
        out.push(ch);
    }
    if escaped {
        return Err(ProbeError::UnparsableOutput(
            "dangling escape sequence in QR field".to_string(),
        ));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::{
        discover_devices, discover_mdns_services, pair_and_connect_with_code, pair_from_qr_mdns,
        parse_adb_devices, parse_mdns_services, redact_target, DeviceConnectionState,
        MdnsServiceType, PairingQrPayload,
    };
    use crate::{ProbeError, TransportMode};
    use std::cell::RefCell;
    use std::collections::VecDeque;
    use transport::{CommandOutput, CommandSpec, Transport, TransportError};

    struct QueuedTransport {
        responses: RefCell<VecDeque<Result<CommandOutput, TransportError>>>,
        recorded: RefCell<Vec<CommandSpec>>,
    }

    impl QueuedTransport {
        fn new(items: Vec<Result<CommandOutput, TransportError>>) -> Self {
            Self {
                responses: RefCell::new(VecDeque::from(items)),
                recorded: RefCell::new(Vec::new()),
            }
        }
    }

    impl Transport for QueuedTransport {
        fn execute(&self, spec: &CommandSpec) -> Result<CommandOutput, TransportError> {
            assert!(spec.is_read_only());
            self.recorded.borrow_mut().push(spec.clone());
            self.responses
                .borrow_mut()
                .pop_front()
                .unwrap_or(Err(TransportError::Disconnected))
        }
    }

    fn sample_qr_passcode(seed: u32) -> String {
        format!("{:06}", 100_000 + (seed % 899_999))
    }

    #[test]
    fn qr_payload_round_trip_escaping_and_fail_closed_parsing() {
        let code_a = sample_qr_passcode(554_321);
        let payload = PairingQrPayload::new("rompilot-123456", &code_a)
            .expect("valid QR payload should construct");
        assert!(
            !format!("{payload:?}").contains(&code_a),
            "PairingQrPayload Debug output must redact passcode"
        );
        let uri = payload.to_qr_uri();
        assert_eq!(uri, format!("WIFI:T:ADB;S:rompilot-123456;P:{code_a};;"));
        assert_eq!(
            PairingQrPayload::parse_qr_uri(&uri).expect("URI should round-trip"),
            payload
        );

        let escaped = PairingQrPayload::parse_qr_uri(r"WIFI:T:ADB;S:svc\;one;P:pass\:word\\2;;")
            .expect("escaped QR fields should parse");
        assert_eq!(escaped.service_name, "svc;one");
        assert_eq!(escaped.passcode, r"pass:word\2");

        for bad in [
            "WIFI:T:WPA;S:home;P:secret;;",
            "WIFI:T:ADB;S:only-service;;",
            "WIFI:T:ADB;P:only-password;;",
            "NOTWIFI:T:ADB;S:a;P:b;;",
            "WIFI:T:ADB;S:-bad;P:b;;",
            "WIFI:T:ADB;S:a;P:b\n;;",
        ] {
            assert!(matches!(
                PairingQrPayload::parse_qr_uri(bad),
                Err(ProbeError::UnparsableOutput(_))
            ));
        }

        let code_b = sample_qr_passcode(23_456);
        assert!(matches!(
            PairingQrPayload::new("bad;svc", &code_b),
            Err(ProbeError::UnparsableOutput(_))
        ));
    }

    #[test]
    fn parses_adb_devices_and_redacts_serials_in_display_target() {
        let stdout = concat!(
            "* daemon not running; starting now at tcp:5037\r\n",
            "* daemon started successfully\r\n",
            "List of devices attached\r\n",
            "R5CT99999XYZ\tdevice usb:1-2 product:sim_prod model:Sim_Phone device:sim-device transport_id:1\r\n",
            "192.168.1.42:5555\tdevice product:sim_prod model:Sim_Phone device:sim-device transport_id:2\r\n",
            "adb-R5CT99999XYZ-abc._adb-tls-connect._tcp\tdevice product:sim_prod model:Sim_Phone device:sim-device transport_id:3\r\n",
            "FAKESER002\tunauthorized transport_id:4\r\n",
        );

        let devices = parse_adb_devices(stdout).expect("valid adb devices output should parse");
        assert_eq!(devices.len(), 4);

        assert_eq!(devices[0].display_target, "[REDACTED]");
        assert!(!devices[0].is_wireless);
        assert_eq!(devices[0].transport_mode, TransportMode::UsbAdb);
        assert_eq!(devices[0].state, DeviceConnectionState::Device);
        assert_eq!(devices[0].device.as_deref(), Some("sim-device"));

        assert_eq!(devices[1].display_target, "192.168.1.42:5555");
        assert!(devices[1].is_wireless);
        assert_eq!(devices[1].transport_mode, TransportMode::WirelessAdb);

        assert_eq!(
            devices[2].display_target,
            "adb-[REDACTED]._adb-tls-connect._tcp"
        );
        assert!(!devices[2].display_target.contains("R5CT99999XYZ"));
        assert!(devices[2].is_wireless);

        assert_eq!(devices[3].display_target, "[REDACTED]");
        assert_eq!(devices[3].state, DeviceConnectionState::Unauthorized);
        assert_eq!(redact_target("USB12345"), "[REDACTED]");
    }

    #[test]
    fn parses_all_adb_connection_states_including_real_linux_no_permissions_and_authorizing() {
        let stdout = concat!(
            "List of devices attached\n",
            "0123456789ABCDEF\tdevice usb:1-2 product:flame model:Pixel_4 device:flame transport_id:1\n",
            "????????????\tno permissions (user in plugdev group?); see [http://developer.android.com/tools/device.html] usb:1-3\n",
            "USB999NOPERM\tno permissions (verify udev rules); see [http://developer.android.com/tools/device.html]\n",
            "USB999AUTH\tauthorizing usb:1-4 transport_id:4\n",
            "USB999OFFLINE\toffline usb:1-5 transport_id:5\n",
            "USB999UNAUTH\tunauthorized usb:1-6 transport_id:6\n",
            "USB999REC\trecovery usb:1-7 transport_id:7\n",
            "USB999SIDE\tsideload usb:1-8 transport_id:8\n",
            "USB999BOOT\tbootloader usb:1-9 transport_id:9\n",
        );

        let devices = parse_adb_devices(stdout).expect("every adb state line must parse");
        assert_eq!(devices.len(), 9);
        assert_eq!(devices[0].state, DeviceConnectionState::Device);
        assert_eq!(devices[0].transport_mode, TransportMode::UsbAdb);
        assert_eq!(devices[1].state, DeviceConnectionState::NoPermissions);
        assert_eq!(devices[1].display_target, "[REDACTED]");
        assert!(!devices[1].is_wireless);
        assert_eq!(devices[2].state, DeviceConnectionState::NoPermissions);
        assert_eq!(devices[2].display_target, "[REDACTED]");
        assert_eq!(devices[3].state, DeviceConnectionState::Authorizing);
        assert_eq!(devices[4].state, DeviceConnectionState::Offline);
        assert_eq!(devices[5].state, DeviceConnectionState::Unauthorized);
        assert_eq!(devices[6].state, DeviceConnectionState::Recovery);
        assert_eq!(devices[7].state, DeviceConnectionState::Sideload);
        assert_eq!(devices[8].state, DeviceConnectionState::Bootloader);
        assert_eq!(devices[8].transport_mode, TransportMode::Fastboot);
    }

    #[test]
    fn merges_usb_and_wifi_entries_by_serial_preferring_usb_without_exposing_serial() {
        let adb_stdout = concat!(
            "List of devices attached\n",
            "192.168.1.42:41234\tdevice product:bluejay model:Pixel_6a device:bluejay transport_id:2\n",
            "USBSECRET01\tdevice usb:1-2 product:bluejay model:Pixel_6a device:bluejay transport_id:1\n",
            "adb-USBSECRET01-ab12cd._adb-tls-connect._tcp\tdevice product:bluejay model:Pixel_6a device:bluejay transport_id:3\n",
            "192.168.1.99:37777\tdevice product:oriole model:Pixel_6 device:oriole transport_id:4\n",
        );
        let transport = QueuedTransport::new(vec![
            Ok(CommandOutput {
                status_code: 0,
                stdout: adb_stdout.to_string(),
                stderr: String::new(),
            }),
            // 192.168.1.42:41234 ro.serialno
            Ok(CommandOutput {
                status_code: 0,
                stdout: "USBSECRET01\n".to_string(),
                stderr: String::new(),
            }),
            // USBSECRET01 ro.serialno
            Ok(CommandOutput {
                status_code: 0,
                stdout: "USBSECRET01\n".to_string(),
                stderr: String::new(),
            }),
            // adb-USBSECRET01-ab12cd ro.serialno
            Ok(CommandOutput {
                status_code: 0,
                stdout: "USBSECRET01\n".to_string(),
                stderr: String::new(),
            }),
            // 192.168.1.99:37777 ro.serialno
            Ok(CommandOutput {
                status_code: 0,
                stdout: "USBOTHER99\n".to_string(),
                stderr: String::new(),
            }),
        ]);

        let outcome = super::discover_devices_dedup(&transport).expect("dedup discovery works");
        assert_eq!(outcome.merged_duplicates_count, 2);
        assert_eq!(outcome.devices.len(), 2);
        assert_eq!(outcome.devices[0].transport_mode, TransportMode::UsbAdb);
        assert!(!outcome.devices[0].is_wireless);
        assert_eq!(outcome.devices[0].display_target, "[REDACTED]");
        assert_eq!(outcome.devices[1].target, "192.168.1.99:37777");
        assert!(outcome.devices[1].is_wireless);
        let debug_dump = format!("{:?}", outcome.devices);
        assert!(
            !debug_dump.contains("USBOTHER99"),
            "distinct wireless phone serial must never leak"
        );
    }

    #[test]
    fn parses_mdns_services_and_executes_code_and_qr_pairing_flows() {
        let mdns_pair_only = concat!(
            "List of mdns services\n",
            "rompilot-123456\t_adb-tls-pairing._tcp.\t192.168.1.42:37123\n",
        );
        let mdns_with_connect = concat!(
            "List of mdns services\n",
            "rompilot-123456\t_adb-tls-pairing._tcp\t192.168.1.42:37123\n",
            "adb-FAKESERIAL-xyz\t_adb-tls-connect._tcp\t192.168.1.42:41234\n",
        );

        let parsed = parse_mdns_services(mdns_with_connect).expect("mdns services should parse");
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].service_type, MdnsServiceType::TlsPairing);
        assert_eq!(parsed[1].service_type, MdnsServiceType::TlsConnect);

        let transport = QueuedTransport::new(vec![
            Ok(CommandOutput {
                status_code: 0,
                stdout: mdns_pair_only.to_string(),
                stderr: String::new(),
            }),
            Ok(CommandOutput {
                status_code: 0,
                stdout: "Successfully paired to 192.168.1.42:37123\n".to_string(),
                stderr: String::new(),
            }),
            Ok(CommandOutput {
                status_code: 0,
                stdout: mdns_with_connect.to_string(),
                stderr: String::new(),
            }),
            Ok(CommandOutput {
                status_code: 0,
                stdout: "connected to 192.168.1.42:41234\n".to_string(),
                stderr: String::new(),
            }),
        ]);

        let qr_code = sample_qr_passcode(554_321);
        let qr = PairingQrPayload::new("rompilot-123456", &qr_code).expect("valid QR");
        let outcome = pair_from_qr_mdns(&transport, &qr).expect("QR pairing flow should succeed");
        assert_eq!(outcome.method, "qr_mdns");
        assert_eq!(outcome.paired_endpoint, "192.168.1.42:37123");
        assert_eq!(
            outcome.connected_endpoint.as_deref(),
            Some("192.168.1.42:41234")
        );
        assert_eq!(outcome.device_redacted, "192.168.1.42:41234");

        let code_transport = QueuedTransport::new(vec![
            Ok(CommandOutput {
                status_code: 0,
                stdout: "Successfully paired to 192.168.1.42:37123\n".to_string(),
                stderr: String::new(),
            }),
            Ok(CommandOutput {
                status_code: 0,
                stdout: mdns_with_connect.to_string(),
                stderr: String::new(),
            }),
            Ok(CommandOutput {
                status_code: 0,
                stdout: "connected to 192.168.1.42:41234\n".to_string(),
                stderr: String::new(),
            }),
            Ok(CommandOutput {
                status_code: 0,
                stdout: "List of devices attached\n192.168.1.42:41234\tdevice\n".to_string(),
                stderr: String::new(),
            }),
            Ok(CommandOutput {
                status_code: 0,
                stdout: mdns_with_connect.to_string(),
                stderr: String::new(),
            }),
        ]);

        let code_outcome =
            pair_and_connect_with_code(&code_transport, "192.168.1.42:37123", "654321", None)
                .expect("code pairing should connect via mDNS");
        assert_eq!(code_outcome.method, "pairing_code");
        assert_eq!(
            code_outcome.connected_endpoint.as_deref(),
            Some("192.168.1.42:41234")
        );

        let discovered = discover_devices(&code_transport).expect("discover_devices works");
        assert_eq!(discovered.len(), 1);
        let services = discover_mdns_services(&code_transport).expect("discover_mdns works");
        assert_eq!(services.len(), 2);
    }

    #[test]
    fn parse_mdns_services_handles_debian_discovered_header_and_empty_list() {
        let debian_empty = "List of discovered mdns services\n";
        let empty = parse_mdns_services(debian_empty).expect("Debian adb header should parse");
        assert!(empty.is_empty());

        let debian_populated = concat!(
            "List of discovered mdns services\n",
            "rompilot-654321\t_adb-tls-pairing._tcp.\t192.168.1.50:37123\n",
        );
        let parsed =
            parse_mdns_services(debian_populated).expect("Debian adb mdns entries should parse");
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].service_type, MdnsServiceType::TlsPairing);
        assert_eq!(parsed[0].endpoint, "192.168.1.50:37123");
    }
}
