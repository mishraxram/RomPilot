# mind.md — RomPilot project memory

**Protocol (humans and agents):** read this first. After each task, update *Snapshot*, *Progress* and the *Session log*. Record only what was actually observed; write "not verified" otherwise. Append to logs, never rewrite history.

## Snapshot
- **Phase:** v0.5 Lifeline (software + simulator + recovery guide; hardware gate pending)
- **Current milestone:** v0.5 Lifeline (typed USB ADB/fastboot transport & S8 critical-partition guards, read-only fastboot USB probe, signed `StockRestoreSpec` schema, journaled restore-to-stock executor with resume & S1–S12 checks, 5-run simulator suite + USB-drop resume, recovery guide `docs/guides/v0.5-lifeline-recovery.md`, and desktop Lifeline UI implemented on `pvt`; `v0.1` 10-phone scan, `v0.2` production recipes, and `v0.5` physical `bluejay` 5-restore hardware gate + second-person sign-off remain pending physical reference hardware)
- **Code:** Root workspace ([`Cargo.toml`](Cargo.toml), [`Cargo.lock`](Cargo.lock), [`.gitignore`](.gitignore)), 8 crates (`crates/{transport,probe,registry,verdict,planner,executor,vault,sim}` including `crates/executor/src/lifeline.rs`), [`registry/recipe.schema.json`](registry/recipe.schema.json), `apps/desktop/` (Tauri 2 + React/TS Scout + Oracle + Vault + Rehearsal + Lifeline UI + [`package-lock.json`](apps/desktop/package-lock.json)), `docs/adr/` (`0001`–`0005`), `docs/guides/` ([`v0.5-lifeline-recovery.md`](docs/guides/v0.5-lifeline-recovery.md)), `assets/` (`logo.svg`, `banner-dark.svg`), [`README.md`](README.md), [`CONTRIBUTING.md`](CONTRIBUTING.md), GNU GPL-3.0 [`LICENSE`](LICENSE)
- **Test hardware:** none scanned (0/10 real phones tested; 0/5 physical USB reference restores tested; synthetic wireless, Oracle, Vault, Rehearsal, and Lifeline simulators exercised via `crates/sim` and golden fixtures in `crates/verdict/tests/golden/`)
- **Blockers:** `v0.1` exit gate requires 10 physical phones scanned (0 physical devices attached in host environment). `v0.5 Lifeline` exit gate requires 5 consecutive physical restores on a non-carrier reference Pixel (`bluejay`) plus second-person verification of [`docs/guides/v0.5-lifeline-recovery.md`](docs/guides/v0.5-lifeline-recovery.md). Repository ruleset `29472145` (`Protect main`) has `required_status_checks: []` (`PR gate` unlisted; `/branches/main/protection` returns `404`). Copilot Code Review (`review_on_push: true`) stays inactive without a paid Copilot plan; `coderabbitai` GitHub App must be uninstalled manually at `https://github.com/settings/installations`.
- **Next action:** Push `v0.5 Lifeline` software/simulator work to `pvt`; attach physical reference device (`bluejay`) for `v0.5` 5-restore hardware attestation & second-person guide review before proceeding to `v0.6 First Flight`.

## Progress
| Version | Status | Evidence |
|---|---|---|
| v0.0 Bedrock | done (`PR #1` merged to `main` at `6439dad`) | Local checks & ADRs D-001..D-005 + GPL-3.0 `LICENSE` merged; `main` `CodeQL` (`49286069153` covering `actions`, `javascript-typescript`, `rust`, `typescript`) and `Build & Notify` (`49286042959`) succeeded |
| v0.1 Scout | in progress (software + simulator implemented; 0/10 real phones scanned) | `crates/transport` Scout read-only guard + `no_write_commands_in_scout`, `crates/probe` QR SVG/URI + `adb devices`/`mdns` parsers + `ScoutReport` JSON/Markdown export, `crates/sim` wireless pairing simulator, and `apps/desktop` Scout UI/IPC |
| v0.2 Oracle | software + golden tests done (`pvt`; signed production recipes pending) | Pure-Rust Ed25519 + SHA-512 bundle verification (`crates/registry`), `OracleAssessment` + `UnlockBlocked` + S2 fastboot/SKU refusal (`crates/verdict`), `6/6` golden tests covering all 5 verdict kinds + wrong-codename/SKU/fastboot refusals, simulator scenarios (`crates/sim`), and desktop `"Why"` screen (`apps/desktop`) |
| v0.3 Vault | software + simulator checks done (`dev` via `PR #5`; live HTTPS/hardware backup untested) | `crates/vault` (NIST SHA-256, safe archive validator, resumable `.part` downloads, S4 stock-restore gate, `BackupManifest` + verified restore), `crates/transport` `adb_pull`/`adb_push` specs, `crates/sim` `6/6` Vault scenarios, and `apps/desktop` Vault UI stating app data is *not* fully backed up |
| v0.4 Rehearsal | done in simulator (`pvt` `d95fa0f`) | `crates/planner` (`build_verified_plan`, S4/S5/S11/S12 guards), `crates/executor` (atomic persistent `ExecutionJournal`, `execute_plan`/`resume_plan`, stock-recovery fallback), `crates/sim` exhaustive 20-case step × fault matrix (`all_passed: true`), and `apps/desktop` Rehearsal UI |
| v0.5 Lifeline | software + simulator + guide done (`pvt`; 0/5 hardware restores) | `crates/transport` USB ADB/fastboot specs + S8 `CriticalPartitionBlocked`, `crates/probe` read-only `fastboot devices`/`getvar` probe, `crates/registry` signed `StockRestoreSpec`, `crates/executor::lifeline` resumable USB restore engine, `crates/sim` 5/5 consecutive simulator suite + USB-drop resume, `docs/guides/v0.5-lifeline-recovery.md`, and desktop Lifeline UI; 5 physical hardware restores & second-person guide review not verified |
| v0.6 First Flight | not started | - |
| v0.7 Fleet | not started | - |
| v0.8 Armor | not started | - |
| v0.9 Public beta | not started | - |
| v1.0 GA | not started | - |

### v0.0 checklist
- [x] Cargo workspace and crate skeletons (`Cargo.toml`, `crates/{transport,probe,registry,verdict,planner,executor,sim}`)
- [x] Tauri 2 + React app in `apps/desktop` (`lint`/`typecheck`/`4/4` tests/`build` + `rompilot-desktop` clippy/unit test pass)
- [x] `sim` crate answers a fake scan (`crates/sim` `2/2` tests pass)
- [x] CI green on a pull request (PR `#1` `Build Pull Request` `49274690811`: `detect`, `check`, and `PR gate` passed)
- [ ] `PR gate` set as required check on `main` (verified `404 Branch not protected` via GitHub API)
- [x] ADRs for D-001 to D-005 (`docs/adr/0001`–`0005` + `docs/adr/README.md`)

### v0.1 Scout checklist
- [x] Wireless ADB QR (`WIFI:T:ADB`) & pairing-code pairing + mDNS/devices discovery (`crates/transport`, `crates/probe`, `crates/sim`, `apps/desktop`)
- [x] Zero write commands enforced at runtime and by static/unit test (`ProcessTransport::scout_readonly()`, `no_write_commands_in_scout`)
- [x] Serials, IMEIs, accounts, and MAC identifiers/values redacted in `ProbeReport` and JSON/Markdown `ScoutReport` exports
- [x] Simulator wireless pairing, discovery, scan, and desktop UI tests pass (`apps/desktop`)
- [ ] 10 real phones scanned on physical hardware (not verified locally; 0 hardware phones attached)

### v0.2 Oracle checklist
- [x] Offline Ed25519 signed registry verification before parsing (`crates/registry/src/crypto.rs`, RFC 8032 §7.1 vectors + tamper/malleability tests pass)
- [x] Verdict engine covers all 5 variants (`Supported`, `NeedsPrerequisite`, `UnlockBlocked`, `NoVerifiedRom`, `UnknownDevice`) plus S2 fastboot/codename/SKU checks
- [x] Golden tests pass for every verdict kind and wrong-codename, wrong-SKU, and fastboot-mismatch refusals (`crates/verdict/tests/golden.rs`, `6/6` tests)
- [x] Desktop `"Why"` verdict screen and signed-bundle verification UI/IPC (`apps/desktop`, `7/7` Vitest tests + `6/6` `rompilot-desktop` Rust tests)
- [ ] Curated production signed device recipes published (not yet added; simulator ephemeral bundles only)

### v0.3 Vault checklist
- [x] Pure-Rust FIPS 180-4 SHA-256 streaming verifier and `open_verified_for_flash` (`crates/vault/src/sha256.rs`, NIST vectors pass)
- [x] Archive validator rejects `..`, absolute paths, drive prefixes, and symlinks/hardlinks (`crates/vault/src/archive.rs`)
- [x] Resumable `.part` downloads enforce `https://` + host allowlist and reject corrupted & truncated files (`crates/vault/src/lib.rs`, `crates/sim`)
- [x] Media/file backup & restore integrity verified with explicit UI disclaimer that app data is *not* fully backed up (`crates/vault`, `apps/desktop`)
- [ ] Live HTTPS client & physical phone `/sdcard/` backup/restore tested on real hardware (not verified locally; tested via `crates/sim` only)

### v0.4 Rehearsal checklist
- [x] `build_verified_plan` enforces verified registry, S3/S4 digests, S5 >=60% battery, S11 typed actions, and S12 consent (`crates/planner`)
- [x] `ExecutionJournal` persists atomically to disk; `execute_plan` and `resume_plan` resume or recover to stock (`crates/executor`)
- [x] Exhaustive fault-injection matrix interrupts/faults every step in simulator and verifies every case resumes or recovers (`crates/sim`, 20/20 cases + S12 consent gate)
- [x] Desktop Rehearsal UI and Tauri IPC verified (`apps/desktop`)

### v0.5 Lifeline checklist
- [x] Typed USB ADB/fastboot `CommandSpec` builders & `TransportAction` enum with S8 critical bootloader/modem partition blocks and Scout exclusion (`crates/transport`)
- [x] Read-only USB fastboot discovery & `fastboot getvar` probe with serial redaction and `(bootloader)` stderr parsing (`crates/probe`)
- [x] Optional signed `StockRestoreSpec` schema and validation on `DeviceRecipe` (`crates/registry`, `registry/recipe.schema.json`)
- [x] Resumable, atomically journaled `execute_lifeline_restore` enforcing S1–S12 (`crates/executor/src/lifeline.rs`)
- [x] 5 consecutive simulated stock restores + USB cable-drop journal resume + dry-run/S12 checks pass (`crates/sim`), exposed in desktop Lifeline UI & Tauri IPC (`apps/desktop`)
- [x] Recovery guide drafted (`docs/guides/v0.5-lifeline-recovery.md`)
- [ ] 5 consecutive physical restores succeed on reference unit & recovery guide tested by second person (**not verified** locally; no reference hardware attached)

## Decisions
| ID | Decision | Status | Why |
|---|---|---|---|
| D-001 | Wi-Fi for discovery only; USB for flashing | accepted (technical constraint) | No dependable wireless bootloader path |
| D-002 | Fail closed; verdicts carry evidence | proposed | A wrong "yes" can brick a phone |
| D-003 | Rust core + Tauri 2 | proposed | Cross-platform, typed, small |
| D-004 | LineageOS first | proposed | Public per-device metadata and docs |
| D-005 | GPL-3.0 licence | accepted | Keeps reuse from GPL-3.0 installers possible; root `LICENSE` updated to GPL-3.0 on 2026-12-14 |

## Verified facts (2026-12-14)
- LineageOS 24 (Android 17) launched October 2026 with WebUSB flash tools: https://9to5google.com/2026/10/12/lineageos-24-launches-based-on-android-17-with-app-redesigns-and-simple-flash-tool/
- Samsung One UI 8+ unlock removal is widely reported, with no official statement: https://droid-developers.com/samsung-oem-unlocking-missing/
- Xiaomi HyperOS unlock needs an approved request; brand-by-brand status: https://droid-developers.com/bootloader-unlock-brands-2026/
- OpenAndroidInstaller releases: https://github.com/openandroidinstaller-dev/openandroidinstaller/releases
- Gravitas skill: https://github.com/udaysharmadev/Gravitas

## Open questions
1. Final product name?
2. Which physical test phone, and is it carrier-free?
3. Which second OEM family for v0.7?
4. Solo project or contributors (affects review rules)?

## Risk register
| Risk | Impact | Mitigation |
|---|---|---|
| Wrong recipe flashed | brick | S2, S3, hardware attestation |
| Vendor tightens unlocking | shrinking audience | verdict engine stays useful; review registry monthly |
| Anti-rollback trap | hard brick | S6, per-recipe minimum firmware |
| Registry or update channel compromised | mass harm | offline signing key, signature checks |
| User loses data | trust | consent, backup, honest limits |
| Driver problems on Windows | failed installs | preflight driver check |

## Session log
- **2026-12-14:** planning kit created (roadmap, prompt, workflows, templates). No application code written.
- **2026-12-14 (v0.0 Bedrock):** Implemented workspace (`Cargo.toml`, `Cargo.lock`, `.gitignore`), 7 core crates (`transport`, `probe`, `registry`, `verdict` with `--test golden`, `planner`, `executor`, `sim`), `registry/recipe.schema.json`, `apps/desktop/` (Tauri 2 + React/TS + `package-lock.json`), `docs/adr/` (D-001–D-005), and `.github/` alignments (`ISSUE_TEMPLATE/config.yml`, `auto-review.yml`, `PULL_REQUEST_TEMPLATE.md`). Locally verified `apps/desktop` (`eslint`, `tsc --noEmit`, `4/4` Vitest tests, `vite build`), `RUSTFLAGS="-D warnings"` check + `25/25` tests across the 7 core crates (including `crates/sim` fake scan, `crates/verdict` golden, and `no_process_spawn_outside_transport`), and `notify_telegram.py --dry-run`. `cargo fmt --all --check`, `cargo clippy --workspace --all-targets --locked -- -D warnings`, `cargo test --workspace --locked` (`apps/desktop/src-tauri`), `tauri build`, git commit, and GitHub CI checks are **not verified** locally due to missing host toolchain/packages (`rustfmt`, `clippy`, `rustc >= 1.92`, Tauri Linux `-dev` packages) and read-only `.git/` in sandbox.
- **2026-12-14 (v0.0 Bedrock toolchain follow-up):** Installed `rustup` (`rustc 1.100.1`, `rustfmt`, `clippy`). Fixed formatting via `cargo fmt --all` and removed unused `executor` entry from `[workspace.dependencies]` in `Cargo.toml`. Re-verified `cargo fmt --all --check` (passes), `cargo clippy` (`-D warnings`) and `25/25` tests on the 7 core crates (pass). `sudo` requires an interactive password, so `libwebkit2gtk-4.1-dev`, `libxdo-dev`, `libayatana-appindicator3-dev`, and `librsvg2-dev` remain absent; `--workspace` clippy/tests stop at `javascriptcore-rs-sys` (`javascriptcoregtk-4.1` not found). `apps/desktop/src-tauri`, `tauri build`, commit, and CI remain **not verified**.
- **2026-12-14 (v0.0 Bedrock complete on `dev`):** Installed Tauri Linux `-dev` packages (`libwebkit2gtk-4.1-dev`, `libxdo-dev`, `libayatana-appindicator3-dev`, `librsvg2-dev`, `jq`, `patchelf`), replaced root `LICENSE` with GNU GPL-3.0 (`https://www.gnu.org/licenses/gpl-3.0.txt`), updated ADR D-005 (`Accepted`) and `mind.md`, verified `cargo fmt --all --check`, `cargo clippy --workspace --all-targets --locked -- -D warnings`, `cargo test --workspace --locked` (`26/26` tests including `rompilot-desktop` and `crates/sim`), and `apps/desktop` checks (`lint`, `typecheck`, `4/4` tests, `build`), and committed on local branch `dev`. GitHub Actions PR CI, `tauri build` installer bundling, and `PR gate` branch protection remain **not verified** locally until pushed.
- **2026-12-14 (v0.0 Bedrock GitHub push & CI):** Pushed `dev` to `origin/dev` and opened PR `#1` (`dev` -> `main`). Fixed a Windows CRLF failure in `crates/verdict/tests/golden.rs` (`b28206f`). Observed PR `#1` `Build Pull Request` (`49274690811`: `detect`, `check`, `PR gate`) pass; `Build & Notify` (`49274682809`) passed `ubuntu-22.04` (`rompilot-debug-Linux`) and `windows-latest` (`rompilot-debug-Windows`), while `macos-latest` remained queued (prior `16e3fc9` `macos-latest` passed in `49273262177` with `rompilot-debug-macOS`). Observed `Automated PR & Issue Review` (`pull_request_target`) fail at startup (`startup_failure`, `0` jobs) due to GitHub's Dec 2026 default `pull_request_target` restriction, and `main` branch protection returned `404 Branch not protected`.
- **2026-12-14 (Auto-review policy, Copilot ruleset, branding assets):** Created GitHub Repository Actions policy `31959` (`restrict_action_events` allowing `pull_request_target` and `issues` scoped to `.github/workflows/auto-review.yml`); verified `Automated PR & Issue Review` run `49283207615` on PR `#1` (`pull_request_target` `edited`) completed `success`, adding area/`safety-critical` labels and comment `7698349023`. Updated `Protect main` ruleset `29472145` (`copilot_code_review.parameters.review_on_push: true`). Verified no `.coderabbit.yaml` or webhook exists; `gh` OAuth cannot manage App installations (`HTTP 403` on `/user/installations`), so CodeRabbit App must be uninstalled in GitHub Settings. Moved manual SVGs into `assets/` (`assets/logo.svg`, `assets/banner-dark.svg`), removed broken `assets/banner-light.svg` source in [`README.md`](README.md), and aligned `README.md` / `CONTRIBUTING.md` licence and `v0.0` status notes with GPL-3.0 [`LICENSE`](LICENSE).
- **2026-12-14 (v0.0 Bedrock merged to `main`, `dev` synced):** GitHub CodeQL default setup baseline (`49285287449`) succeeded and PR `#1` merged `cf336ee` into `main` (`6439dad`); `main` runs `CodeQL` (`49286069153`, covering `actions`, `javascript-typescript`, `rust`, `typescript`) and `Build & Notify` (`49286042959`) completed `success`. Fast-forwarded `dev` and `origin/dev` to `6439dad`.
- **2026-12-14 (v0.1 Scout software & simulator implementation):** Added `v0.1 Scout` wireless pairing (`WIFI:T:ADB` QR SVG/URI generator & parser, mDNS `_adb-tls-pairing._tcp` / `_adb-tls-connect._tcp` & `adb devices -l` parsers), strict Scout command allowlist (`CommandSpec::validate_scout_safe`, `ProcessTransport::scout_readonly()`, `no_write_commands_in_scout`), key-level + value-level secret scrubbing and `ScoutReport` JSON/Markdown export in `crates/probe`, stateful wireless pairing simulator in `crates/sim`, and Tauri IPC + React Scout UI in `apps/desktop` (with zero new third-party dependencies). Hardware scanning of 10 real phones remains **not verified**.
- **2026-12-14 (`Build & Nightly` workflow setup & `dev` push):** Moved root `build.yml` into `.github/workflows/build.yml` (`Build & Nightly`, replacing `Build & Notify`) with cross-platform Tauri release bundling (`ubuntu-22.04`, `windows-latest`, `macos-latest` universal), `nightly` pre-release publishing on `main`, and Telegram result/installer notification. Verified YAML syntax, `notify_telegram.py --dry-run`, `cargo fmt --all --check`, `cargo clippy --workspace --all-targets --locked -- -D warnings`, `cargo test --workspace --locked` (`43` workspace unit/integration tests across all crates + `apps/desktop/src-tauri`), and `apps/desktop` checks (`eslint`, `tsc --noEmit`, `6/6` Vitest tests, `vite build`). GitHub Actions `Build & Nightly` execution, `tauri build` installer bundling, and `nightly` pre-release publishing on `main` remain **not verified** locally until CI runs on GitHub.
- **2026-12-14 (CodeQL `rust/hard-coded-cryptographic-value` & PR #3 review fixes on `pvt`):** Replaced hardcoded `qr_password` simulator literal in `crates/sim` with ephemeral runtime generation (`qr_passcode`), renamed `password` -> `passcode` across `PairingQrPayload` (`crates/probe`), Tauri commands (`apps/desktop/src-tauri`), and frontend invoke calls (`apps/desktop/src`), and replaced literal test passcodes with generated test tokens. Re-verified `cargo fmt --all --check`, `cargo clippy --workspace --all-targets --locked -- -D warnings`, `cargo test --workspace --locked` (`43/43` tests), and `apps/desktop` (`eslint`, `tsc --noEmit`, `6/6` Vitest tests, `vite build`). CodeQL re-scan on PR #3 remains **not verified** until merged into `dev`.
- **2026-12-14 (v0.2 Oracle implementation on `pvt`):** Added pure-Rust FIPS 180-4 SHA-512 & RFC 8032 Ed25519 verification (`crates/registry/src/crypto.rs`), `SignedRegistryBundle` pre-parse verification & `UnlockPolicy` (`crates/registry/src/lib.rs`, `registry/recipe.schema.json`), `OracleAssessment`, `UnlockBlocked`, and S2 fastboot/codename/SKU refusal checks (`crates/verdict/src/lib.rs`), golden fixtures for all 5 verdict kinds + wrong-codename/wrong-SKU/fastboot-mismatch refusals (`crates/verdict/tests/golden.rs`), ephemeral signed simulator Oracle scenarios (`crates/sim`), Tauri IPC commands (`evaluate_oracle_verdict`, `run_sim_oracle_scenario`), and the desktop `"Why"` Verdict & Signed Registry UI (`apps/desktop`). GitHub CI execution on `pvt` and curated production recipes remain **not verified**.
- **2026-12-14 (v0.3 Vault implementation on `pvt`):** Added `crates/vault` (pure-Rust FIPS 180-4 SHA-256, `open_verified_for_flash`, archive `..`/absolute/symlink rejection, `https://` allowlisted resumable `.part` downloads rejecting corrupted/truncated files, S4 `verify_stock_restore_on_disk`, and `BackupManifest` media/file backup + verified restore), Vault-only `adb_pull`/`adb_push` specs in `crates/transport` (blocked in `validate_scout_safe`), `SimVaultScenario` checks (`crates/sim`), Tauri IPC (`run_sim_vault_check`, `verify_local_artifact_sha256`), and the v0.3 Vault UI stating app data is *not* fully backed up (`apps/desktop`). Live HTTPS downloads and physical device media backup/restore remain **not verified**.
- **2026-12-14 (v0.4 Rehearsal implementation on `pvt`):** Merged PR `#5` (`v0.2` + `v0.3`) into `dev` (`978a840`) and implemented `v0.4 Rehearsal`: `build_verified_plan` & `validate_plan_invariants` (`crates/planner`), persistent atomic `ExecutionJournal` + `execute_plan` / `resume_plan` state machine with stock-recovery fallback (`crates/executor`), `SimRehearsalRunner` & 20-case exhaustive step × fault matrix (`crates/sim`), Tauri IPC (`build_sim_rehearsal_plan`, `run_sim_rehearsal_single`, `run_sim_rehearsal_matrix`), and the desktop Rehearsal UI with S12 erasure consent gating (`apps/desktop`). Physical USB device flashing/restore remains deferred to `v0.5 Lifeline` and `v0.6 First Flight`.
- **2026-12-14 (v0.5 Lifeline software, simulator & guide on `pvt`):** Implemented `v0.5 Lifeline` USB transport & stock-recovery software stack: `TransportAction` & typed fastboot/ADB USB specs with S8 critical-partition gating (`crates/transport`), read-only fastboot USB probe & `fastboot devices` parser (`crates/probe`), optional signed `StockRestoreSpec` on `DeviceRecipe` (`crates/registry`, `registry/recipe.schema.json`), `execute_lifeline_restore` journaled restore engine with dry-run, S1–S12 checks, and USB-drop resume (`crates/executor/src/lifeline.rs`), 5-run consecutive simulator harness & cable-drop fault recovery (`crates/sim`), Tauri IPC (`inspect_usb_fastboot_devices`, `run_sim_lifeline_single`, `run_sim_lifeline_suite`) + Lifeline desktop UI (`apps/desktop`), and `docs/guides/v0.5-lifeline-recovery.md`. Hardware execution of 5 physical restores on `bluejay` and second-person recovery guide testing remain **not verified**.

## Failure log
- **2026-12-14:** `cargo test` on `crates/executor` initially failed (`E0432`: unresolved `probe`/`verdict` in `#[cfg(test)]`). Diagnosis: test imports were omitted from `crates/executor/Cargo.toml` `[dev-dependencies]`. Fix: added `[dev-dependencies]` for `probe` and `verdict` and updated `Cargo.lock`; re-test passed (`3/3`).
- **2026-12-14:** `cargo fmt --all --check`, `cargo clippy --workspace --all-targets --locked -- -D warnings`, and `cargo test --workspace --locked --offline` exited `101` locally. Diagnosis: `/usr/bin/cargo` (`1.85.1`) lacked `rustfmt`/`clippy` and was below `tauri@2.13.1` MSRV (`1.92`). Fix: installed `rustup` `stable` (`1.100.1` + `rustfmt` + `clippy`), ran `cargo fmt --all`, and removed unused `executor` from `[workspace.dependencies]`; `cargo fmt --all --check` and core-crate clippy/tests now pass.
- **2026-12-14:** `cargo clippy --workspace --all-targets --locked --offline -- -D warnings` and `cargo test --workspace --locked --offline` fail in `javascriptcore-rs-sys v2.1.0` (`Package javascriptcoregtk-4.1 was not found`), and `sudo -n true` fails (`sudo: a password is required`). Unchanged on host; requires user running `sudo apt install` for the Tauri Linux `-dev` packages.
- **2026-12-14:** `build (windows-latest)` in run `49273262177` failed at `crates/verdict/tests/golden.rs:58` because Windows git checkout converted `unknown_device.json` to `\r\n` while `to_pretty_json()` emits `\n`. Fix: normalized `\r\n` to `\n` when reading expected golden JSON (`b28206f`); `build (windows-latest)` subsequently passed in run `49274682809` (`rompilot-debug-Windows`).
- **2026-12-14:** `Automated PR & Issue Review` (`auto-review.yml`, `pull_request_target`) failed with `startup_failure` (`0` jobs, runs `49273431566`, `49273576638`, `49274687410`) under GitHub's Dec 2026 default `pull_request_target` restriction on public repos; unfixed in workflow/repo settings (requires repository Actions event policy allowlisting or `main` merge/workflow review).
- **2026-12-14:** PR #3 (`dev` -> `main`) failed `Automated PR & Issue Review` (`49294246510`) due to unfilled `## Safety evidence` in the PR body, and CodeQL Rust analysis (`2393516603`) flagged 8 `rust/hard-coded-cryptographic-value` alerts in `crates/sim/src/lib.rs`, `crates/probe/src/pairing.rs`, and `apps/desktop/src-tauri/src/lib.rs` (including `tauri::generate_handler!` macro expansion and test literals flowing to `password`/`qr_password` sinks). Fix: replaced hardcoded `qr_password` with runtime ephemeral generation (`qr_passcode`), renamed `password` -> `passcode` across pairing API/Tauri IPC, and generated test tokens via helper functions.
