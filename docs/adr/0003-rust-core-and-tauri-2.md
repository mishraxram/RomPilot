# D-003: Rust workspace core and Tauri 2 desktop shell

- **Status:** Proposed (adopted for v0.0 design; tracked as `proposed` in `mind.md`)
- **Date:** 2026-12-14

## Context

RomPilot must ship cross-platform desktop installers for Linux, Windows, and macOS (`roadmap.md` §3, `build.yml`, `release.yml`) while upholding strict safety guarantees (invariants S1–S12). Errors in parsing device state, validating signatures/SHA-256 digests, planning steps, or running a crash-recoverable journal can brick devices.

The codebase needs strong static typing, strict containment of OS subprocess execution, and a responsive guided desktop UI with a small distribution footprint (`mind.md` D-003, `roadmap.md` §1).

## Decision

Adopt a **Rust Cargo workspace** for all safety-critical logic paired with a **Tauri 2 + React/TypeScript** desktop shell (`apps/desktop/`):

1. **Workspace crates (`Cargo.toml`, `roadmap.md` §1):**
   - `crates/transport`: typed `adb`/`fastboot` calls; the **only** crate permitted to spawn external processes (using argument arrays, never shell strings; enforced by test in `v0.0`).
   - `crates/probe`: builds `DeviceProfile` from read-only `getprop`, `dumpsys`, and `fastboot getvar`.
   - `crates/registry`: signed device/ROM recipe loading, signature verification, and schema checks.
   - `crates/verdict`: pure compatibility logic (`(DeviceProfile, Registry) -> Verdict`).
   - `crates/planner`: converts `Verdict` + user choice into typed `PlanStep` sequences (S11: registry data selects typed actions only, never shell commands).
   - `crates/executor`: journaled state machine supporting resume and recovery (S9); alongside `transport` and `planner`, prohibits `unwrap`/`expect` (`.github/instructions/code-review.instructions.md`).
   - `crates/sim`: simulated device with fault injection so automated tests never touch physical hardware (`v0.0`–`v0.4`).
2. **Desktop UI (`apps/desktop/`):** Tauri 2 (`apps/desktop/src-tauri` in the workspace) + React/TypeScript UI with minimal Tauri capabilities—no generic shell or arbitrary filesystem access exposed to the frontend.

## Consequences

- **Positive:** Strong compile-time typing and explicit error handling in core crates; `crates/transport` forms a single auditable boundary for subprocess execution (`auto-review.yml`).
- **Positive:** Native system WebView via Tauri 2 keeps installers smaller than bundling a full browser runtime (`mind.md` D-003, `roadmap.md` §1).
- **Negative / Trade-offs:** Builds require both Rust and Node.js toolchains (plus WebKitGTK development packages on Linux), and the frontend must build before `apps/desktop/src-tauri` compiles (`build_pull_request.yml`).
- **Negative / Trade-offs:** Requires defining explicit, narrow Tauri IPC commands and capabilities between the React frontend and Rust backend.

## Alternatives considered

- **Browser-only WebUSB app:** Not selected as the primary architecture because RomPilot needs local verified stock-image storage, resumable file-backed journaling, media backup, and consistent `adb`/`fastboot` transport handling (`roadmap.md` §1, §3).
- **Electron + Node/TypeScript core:** Rejected due to larger installer size and weaker static safety boundaries than Rust workspace crates (`mind.md` D-003).
- **Python desktop application (as used by OpenAndroidInstaller):** Not selected in favor of Rust's static typing, single native binary distribution, and strict compile-time separation of `transport` from business logic (`mind.md` D-003, `roadmap.md` §1).
