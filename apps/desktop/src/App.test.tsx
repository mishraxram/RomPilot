import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import App, { type SimScanResponse } from './App';

const mockInvoke = vi.fn();

vi.mock('@tauri-apps/api/core', () => ({
  invoke: (...args: unknown[]) => mockInvoke(...args),
}));

describe('App', () => {
  beforeEach(() => {
    mockInvoke.mockReset();
    Reflect.deleteProperty(window, '__TAURI_INTERNALS__');
  });

  afterEach(() => {
    Reflect.deleteProperty(window, '__TAURI_INTERNALS__');
  });

  it('renders honest v0.0 Bedrock heading, badge, and hardware/safety notices', () => {
    render(<App />);

    expect(screen.getByRole('heading', { name: 'RomPilot' })).toBeInTheDocument();
    expect(screen.getByText('v0.0 Bedrock — Simulator Only')).toBeInTheDocument();
    expect(
      screen.getByText(/Wi-Fi for read-only discovery only; USB for flashing/i),
    ).toBeInTheDocument();
    expect(
      screen.getByText(/Fail-closed verdicts carry evidence/i),
    ).toBeInTheDocument();
    expect(
      screen.getByText(/No real hardware access in v0\.0/i),
    ).toBeInTheDocument();
  });

  it('shows deterministic offline simulator preview outside Tauri without calling invoke', () => {
    render(<App />);

    fireEvent.click(screen.getByRole('button', { name: 'Run Simulator Scan' }));

    expect(mockInvoke).not.toHaveBeenCalled();
    expect(
      screen.getByText(/Offline Simulator Preview \(outside Tauri\)/i),
    ).toBeInTheDocument();
    expect(screen.getByText('UnknownDevice')).toBeInTheDocument();
    expect(screen.getByText(/No real phone was scanned/i)).toBeInTheDocument();
  });

  it('invokes run_sim_scan inside Tauri and displays the simulator verdict', async () => {
    Object.defineProperty(window, '__TAURI_INTERNALS__', {
      value: {},
      configurable: true,
    });

    const tauriResponse: SimScanResponse = {
      codename: 'sim-phone',
      model: 'SimPhone v0',
      verdict_kind: 'UnknownDevice',
      verdict_reason: 'No signed registry recipe matched simulated device',
      evidence_count: 2,
      redacted: true,
      all_commands_read_only: true,
      recorded_commands_count: 4,
    };
    mockInvoke.mockResolvedValueOnce(tauriResponse);

    render(<App />);

    fireEvent.click(screen.getByRole('button', { name: 'Run Simulator Scan' }));

    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith('run_sim_scan');
    });

    expect(
      await screen.findByText(/Tauri Simulator Result \(crates\/sim\)/i),
    ).toBeInTheDocument();
    expect(screen.getByText('UnknownDevice')).toBeInTheDocument();
    expect(screen.getByText('sim-phone')).toBeInTheDocument();
    expect(screen.getByText('SimPhone v0')).toBeInTheDocument();
    expect(screen.getByText('4')).toBeInTheDocument();
  });

  it('reports an error honestly if Tauri invoke rejects', async () => {
    Object.defineProperty(window, '__TAURI_INTERNALS__', {
      value: {},
      configurable: true,
    });

    mockInvoke.mockRejectedValueOnce(new Error('IPC error'));

    render(<App />);

    fireEvent.click(screen.getByRole('button', { name: 'Run Simulator Scan' }));

    expect(await screen.findByRole('alert')).toHaveTextContent(
      'Simulator scan failed: IPC error',
    );
  });
});
