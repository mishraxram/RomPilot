# mind.md — RomPilot project memory

**Protocol (humans and agents):** read this first. After each task, update *Snapshot*, *Progress* and the *Session log*. Record only what was actually observed; write "not verified" otherwise. Append to logs, never rewrite history.

## Snapshot
- **Phase:** v0.0 Bedrock
- **Current milestone:** v0.0 Bedrock (local verification complete; committed on `dev`, GitHub PR CI pending)
- **Code:** Root workspace ([`Cargo.toml`](Cargo.toml), [`Cargo.lock`](Cargo.lock), [`.gitignore`](.gitignore)), 7 crates (`crates/{transport,probe,registry,verdict,planner,executor,sim}`), [`registry/recipe.schema.json`](registry/recipe.schema.json), `apps/desktop/` (Tauri 2 + React/TS + [`package-lock.json`](apps/desktop/package-lock.json)), `docs/adr/` (`0001`–`0005`), GNU GPL-3.0 [`LICENSE`](LICENSE)
- **Test hardware:** none selected (synthetic simulator only via `crates/sim`)
- **Blockers:** none locally (GitHub Actions PR CI and `PR gate` branch protection require pushing to GitHub)
- **Next action:** Push `dev` / open PR to `main` and verify `PR gate` CI passes; configure `PR gate` as a required status check on `main` before starting v0.1 Scout.

## Progress
| Version | Status | Evidence |
|---|---|---|
| v0.0 Bedrock | local verified (GitHub CI pending) | `cargo fmt --all --check`, `cargo clippy --workspace --all-targets --locked -- -D warnings`, `cargo test --workspace --locked` (`26/26`), `apps/desktop` `lint`/`typecheck`/`4/4` tests/`build`, ADRs D-001..D-005, GPL-3.0 `LICENSE`, committed on `dev` |
| v0.1 Scout | not started | - |
| v0.2 Oracle | not started | - |
| v0.3 Vault | not started | - |
| v0.4 Rehearsal | not started | - |
| v0.5 Lifeline | not started | - |
| v0.6 First Flight | not started | - |
| v0.7 Fleet | not started | - |
| v0.8 Armor | not started | - |
| v0.9 Public beta | not started | - |
| v1.0 GA | not started | - |

### v0.0 checklist
- [x] Cargo workspace and crate skeletons (`Cargo.toml`, `crates/{transport,probe,registry,verdict,planner,executor,sim}`)
- [x] Tauri 2 + React app in `apps/desktop` (`lint`/`typecheck`/`4/4` tests/`build` + `rompilot-desktop` clippy/unit test pass)
- [x] `sim` crate answers a fake scan (`crates/sim` `2/2` tests pass)
- [ ] CI green on a pull request (not verified — committed on `dev`, awaiting push/PR)
- [ ] `PR gate` set as required check on `main` (not verified)
- [x] ADRs for D-001 to D-005 (`docs/adr/0001`–`0005` + `docs/adr/README.md`)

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

## Failure log
- **2026-12-14:** `cargo test` on `crates/executor` initially failed (`E0432`: unresolved `probe`/`verdict` in `#[cfg(test)]`). Diagnosis: test imports were omitted from `crates/executor/Cargo.toml` `[dev-dependencies]`. Fix: added `[dev-dependencies]` for `probe` and `verdict` and updated `Cargo.lock`; re-test passed (`3/3`).
- **2026-12-14:** `cargo fmt --all --check`, `cargo clippy --workspace --all-targets --locked -- -D warnings`, and `cargo test --workspace --locked --offline` exited `101` locally. Diagnosis: `/usr/bin/cargo` (`1.85.1`) lacked `rustfmt`/`clippy` and was below `tauri@2.13.1` MSRV (`1.92`). Fix: installed `rustup` `stable` (`1.100.1` + `rustfmt` + `clippy`), ran `cargo fmt --all`, and removed unused `executor` from `[workspace.dependencies]`; `cargo fmt --all --check` and core-crate clippy/tests now pass.
- **2026-12-14:** `cargo clippy --workspace --all-targets --locked --offline -- -D warnings` and `cargo test --workspace --locked --offline` fail in `javascriptcore-rs-sys v2.1.0` (`Package javascriptcoregtk-4.1 was not found`), and `sudo -n true` fails (`sudo: a password is required`). Unchanged on host; requires user running `sudo apt install` for the Tauri Linux `-dev` packages.
