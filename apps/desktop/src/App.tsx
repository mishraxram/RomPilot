import { useState } from 'react';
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

type ScanSource = 'tauri' | 'browser-preview';

interface ScanViewState {
  source: ScanSource;
  data: SimScanResponse;
}

const OFFLINE_PREVIEW_RESPONSE: SimScanResponse = {
  codename: 'unknown-sim',
  model: 'Simulated Device (Offline Browser Preview)',
  verdict_kind: 'UnknownDevice',
  verdict_reason:
    'Tauri desktop runtime is not active in a standalone browser; previewing deterministic fail-closed UnknownDevice output without accessing any real hardware.',
  evidence_count: 1,
  redacted: true,
  all_commands_read_only: true,
  recorded_commands_count: 0,
};

function hasTauriRuntime(): boolean {
  return typeof window !== 'undefined' && '__TAURI_INTERNALS__' in window;
}

export default function App() {
  const [isScanning, setIsScanning] = useState(false);
  const [scanResult, setScanResult] = useState<ScanViewState | null>(null);
  const [scanError, setScanError] = useState<string | null>(null);

  async function handleRunSimScan() {
    setIsScanning(true);
    setScanError(null);

    if (!hasTauriRuntime()) {
      setScanResult({
        source: 'browser-preview',
        data: OFFLINE_PREVIEW_RESPONSE,
      });
      setIsScanning(false);
      return;
    }

    try {
      const response = await invoke<SimScanResponse>('run_sim_scan');
      setScanResult({
        source: 'tauri',
        data: response,
      });
    } catch (error: unknown) {
      const message = error instanceof Error ? error.message : String(error);
      setScanResult(null);
      setScanError(`Simulator scan failed: ${message}`);
    } finally {
      setIsScanning(false);
    }
  }

  return (
    <main className="app-shell">
      <header className="app-header">
        <h1>RomPilot</h1>
        <span className="badge">v0.0 Bedrock — Simulator Only</span>
      </header>

      <section className="card" aria-labelledby="bedrock-truth-heading">
        <h2 id="bedrock-truth-heading">Architecture &amp; Honest Limits</h2>
        <ul className="constraints-list">
          <li>
            <strong>Wi-Fi for read-only discovery only; USB for flashing:</strong>{' '}
            wireless ADB is used strictly for read-only device inspection, while any future
            bootloader or fastboot flashing requires a USB cable.
          </li>
          <li>
            <strong>Fail-closed verdicts carry evidence:</strong> unknown, incomplete, or
            unverified device output refuses rather than guessing compatibility.
          </li>
          <li>
            <strong>No real hardware access in v0.0:</strong> real USB, ADB, fastboot, and
            ROM downloads are disabled in Bedrock. Only the simulated device is exercised,
            and sensitive fields such as serials are redacted in reports.
          </li>
        </ul>
      </section>

      <section className="card" aria-labelledby="simulator-section-heading">
        <h2 id="simulator-section-heading">Bedrock Simulator Check</h2>
        <div className="actions-row">
          <button
            type="button"
            className="primary-button"
            onClick={handleRunSimScan}
            disabled={isScanning}
          >
            {isScanning ? 'Running Simulator Scan…' : 'Run Simulator Scan'}
          </button>
        </div>

        <div aria-live="polite">
          {scanError && (
            <p className="notice notice-error" role="alert">
              {scanError}
            </p>
          )}

          {scanResult && (
            <>
              <p
                className={
                  scanResult.source === 'tauri'
                    ? 'notice notice-tauri'
                    : 'notice notice-preview'
                }
              >
                {scanResult.source === 'tauri'
                  ? 'Tauri Simulator Result (crates/sim): simulated phone only — no real hardware was scanned.'
                  : 'Offline Simulator Preview (outside Tauri): Tauri desktop IPC is unavailable in this browser context, so this deterministic preview is shown instead. No real phone was scanned.'}
              </p>

              <dl className="scan-grid">
                <div className="scan-field">
                  <dt>Verdict</dt>
                  <dd>{scanResult.data.verdict_kind}</dd>
                </div>
                <div className="scan-field">
                  <dt>Verdict Reason</dt>
                  <dd>{scanResult.data.verdict_reason}</dd>
                </div>
                <div className="scan-field">
                  <dt>Simulated Codename</dt>
                  <dd>{scanResult.data.codename}</dd>
                </div>
                <div className="scan-field">
                  <dt>Simulated Model</dt>
                  <dd>{scanResult.data.model}</dd>
                </div>
                <div className="scan-field">
                  <dt>Evidence Items</dt>
                  <dd>{scanResult.data.evidence_count}</dd>
                </div>
                <div className="scan-field">
                  <dt>Report Redacted</dt>
                  <dd>{scanResult.data.redacted ? 'Yes' : 'No'}</dd>
                </div>
                <div className="scan-field">
                  <dt>All Commands Read-Only</dt>
                  <dd>{scanResult.data.all_commands_read_only ? 'Yes' : 'No'}</dd>
                </div>
                <div className="scan-field">
                  <dt>Recorded Simulator Commands</dt>
                  <dd>{scanResult.data.recorded_commands_count}</dd>
                </div>
              </dl>
            </>
          )}
        </div>
      </section>
    </main>
  );
}
