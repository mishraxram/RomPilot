use serde::Serialize;

/// JSON-serializable response returned by the `run_sim_scan` Tauri command.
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

/// Runs a read-only simulated device scan through `crates/sim` without touching real hardware.
#[tauri::command]
fn run_sim_scan() -> Result<SimScanResponse, String> {
    let outcome =
        sim::run_fake_scan(sim::SimulatedPhone::default()).map_err(|err| err.to_string())?;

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

/// Launches the RomPilot Tauri 2 desktop application.
#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    if let Err(err) = tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![run_sim_scan])
        .run(tauri::generate_context!())
    {
        panic!("error while running RomPilot desktop shell: {err}");
    }
}

#[cfg(test)]
mod tests {
    use super::run_sim_scan;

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
}
