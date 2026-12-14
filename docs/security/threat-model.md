# RomPilot Threat Model & Trust Architecture (`v0.8 Armor`)

> **Status:** Active (`v0.8 Armor` software & CI hardening on branch `pvt`; **0 physical devices tested**; independent external third-party human review **pending**).

## 1. Security Objectives & Non-Goals

RomPilot flashes partitions and alters bootloaders on Android devices—actions that can permanently brick hardware or erase user data if corrupted, misidentified, or hijacked. Its core security promise is **fail-closed execution**: whenever identity, signatures, digests, battery, anti-rollback counters, or user consent cannot be positively verified, RomPilot stops rather than guessing.

### Primary Assets to Protect
1. **Target Android hardware integrity** (preventing wrong-device flashes, anti-rollback bricks, or critical partition corruption).
2. **Signed registry authenticity & freshness** (preventing forged recipes, unpinned keys, curve-malleability attacks, or bundle replay downgrades).
3. **ROM & stock recovery image integrity** (preventing malicious/corrupted payloads or TOCTOU file swaps between SHA-256 verification and `fastboot`/`adb` execution).
4. **Device & host privacy / secrets** (hardware serials, IMEIs, MAC addresses, accounts, Wi-Fi pairing codes, Motorola OEM unlock tokens/keys, and local OS usernames/paths).
5. **Release artifact supply chain** (build isolation, installer code signing, macOS notarisation, Windows Authenticode, `SHA256SUMS` verification, and GitHub Build Provenance).

### Explicit Non-Goals (Never Implemented)
Per [`roadmap.md`](../../roadmap.md) and Safety Invariant **S10**, RomPilot explicitly refuses to implement FRP/screen-lock/carrier-lock bypasses, bootloader unlock exploits, automatic bootloader relocking (**S7**), or unverified multi-phone batch flashing.

---

## 2. Architecture & Trust Boundaries

```text
[ Untrusted Input ]                    [ Trust Boundary ]                 [ Trusted Execution ]
  Phone props / getvar  ──T1──▶ crates/probe (strict allowlist + scrub)
  Registry bundle JSON  ──T2──▶ crates/registry (Ed25519 + Policy FIRST) ──▶ crates/verdict
  HTTPS ROM mirrors     ──T3──▶ crates/vault (HTTPS allowlist + SHA-256)
  User local stock/ROM  ──T4──▶ crates/vault (no symlink + private stage)──▶ crates/executor
  React WebView UI      ──T5──▶ apps/desktop/src-tauri IPC validation
  All external CLI I/O  ──T6──▶ crates/transport (argument arrays only)  ──▶ adb / fastboot
```

| Boundary | Transition | Security Controls |
|---|---|---|
| **T1 (Device -> `probe`)** | Raw `adb`/`fastboot` stdout & stderr | Reject NUL/control/`\u{FFFD}` chars; require exact field grammar; scrub serial/IMEI/MAC/account/unlock-data before UI or export; `Scout` mode hard-blocks write commands statically and dynamically. |
| **T2 (Bundle -> `registry`)** | Unverified JSON bytes | Verify Ed25519 signature (rejecting small-order torsion points) + pinned key/revocation/monotonic version policy **before** `serde_json` deserialization of recipes; disallow runtime `Registry` deserialization without verification. |
| **T3 (Network -> `vault`)** | Remote ROM & stock downloads | Strictly `https://` allowlisted hosts; no credentials in URL; `.part` download verification via streaming FIPS 180-4 SHA-256 + byte-length check before promotion. |
| **T4 (Host FS -> `executor`)** | Local disk files & journals | Reject symlinks and non-regular files (FIFOs/device nodes); verify SHA-256 over the open file descriptor; copy bytes directly from verified FD into a private `0700` staging directory (`VerifiedFlashStage`) before passing path args to `fastboot`/`adb`; bind `ExecutionJournal` context and forbid dry-run phase replay. |
| **T5 (WebView -> `src-tauri`)** | Tauri IPC boundary | Minimal capability (`core:default`), strict CSP, bounded JSON payload limits, async non-blocking hashing (`spawn_blocking`), explicit consent flags defaulting `false`, and disabled live destructive actions until physical hardware attestation. |
| **T6 (Core -> OS subprocess)** | Spawning external binaries | Only `crates/transport` invokes `std::process::Command::new("adb" | "fastboot")` with explicit argument arrays (`Stdio::null()` stdin, bounded timeout), enforced across the workspace by `no_process_spawn_outside_transport`. |

---

## 3. STRIDE Threat Analysis & Mitigations

| Category | Threat Scenario | Invariant | Code & Process Mitigation |
|---|---|---|---|
| **Spoofing** | Rogue or misidentified USB phone in fastboot/recovery mode receives wrong ROM or unlock command | S1, S2 | Exact codename/model/SKU match across Android & fastboot (`hw-revision`), multi-device target pinning across reboots, recovery/sideload device identity check on resume, and `is-userspace == false` bootloader gating. |
| **Tampering** | TOCTOU file swap in user-writable `Downloads/` after SHA-256 check (`P0-1`); registry bundle signature forgery (`P0-2`); journal cross-device/dry-run replay (`P0-3`) | S3, S4, S9 | Streaming FD copy into `0700` private `VerifiedFlashStage`; Ed25519 small-order checks + pinned key policy + non-deserializable `Registry`; `StepPhase::DryRunValidated` distinct from `PostVerified` + `JournalContext` validation on resume. |
| **Repudiation** | Silent destructive flashing without consent or unclear failure recovery | S9, S12 | Mandatory explicit S12 consent prior to non-dry-run unlock/flash/erase; atomic journal checkpoints (`PreLogged` -> `Applied` -> `PostVerified`); automatic Lifeline stock recovery fallback on boot failure. |
| **Info Disclosure** | Secret leakage in logs, errors, exported reports, diagnostics, or CI logs | S7, Security Policy | Custom redacted `Debug` on `CommandSpec`, `FirstFlightConfig`, `PairingQrPayload`; removal of raw args/chunks from errors; OS home-path, IP, serial, IMEI, MAC, and key scrubbing in `ScoutReport` and opt-in `diagnostics`; no secret tokens in `curl` CLI arguments in CI. |
| **Denial of Service** | Infinite hashing hang on `/dev/zero` or FIFO via local artifact verification (`P1-4`); oversized JSON bundle OOM (`P2-5`) | S1 | Symlink & `file_type().is_file()` verification prior to reading; async `spawn_blocking` IPC hashing with byte caps; bounded journal (`8 MiB`) and bundle (`4 MiB`) read caps. |
| **Elevation of Privilege** | Signing secrets exposed to `npm ci` / `build.rs` scripts during release builds (`P0-4`); shell injection via registry data | S11, Supply Chain | Typed `CommandSpec` builders only (no `Shell`, private struct fields); release workflow isolates `npm ci --ignore-scripts`, tests, and build from post-build/signing steps, pins third-party GitHub Actions to commit SHAs, and fails closed on partial signing configs. |

---

## 4. Safety Invariants S1–S12 Verification Matrix

- **S1 (Fail closed):** `crates/verdict`, `crates/probe`, `crates/registry`, `crates/executor` (refuses absent fastboot `hwc`/`region`, absent ARB when required, unpinned/unverified bundles).
- **S2 (Codename/Model/SKU across Android + Fastboot):** `crates/registry`, `crates/verdict`, `crates/executor::{lifeline, first_flight}`.
- **S3 (SHA-256 match to signed registry):** `crates/vault` (`open_verified_for_flash` + `VerifiedFlashStage`), `crates/registry`, `crates/executor`.
- **S4 (Verified stock restore on disk before unlock/flash):** `crates/vault::verify_stock_restore_on_disk`, `crates/executor::first_flight`.
- **S5 (Battery >= 60%, stable USB):** `crates/verdict`, `crates/planner`, `crates/executor`.
- **S6 (Anti-rollback floor):** `crates/verdict`, `crates/planner`, `crates/executor::{lifeline, first_flight}` (including pre-unlock stock ARB verification and `None` failure).
- **S7 (Never relock bootloader automatically):** Forbidden in `crates/transport` constructors and checked statically across tests/CI.
- **S8 (Block bootloader/modem/critical partitions unless reviewed):** `CRITICAL_PARTITIONS_S8` in `crates/transport` (`bootloader`, `modem`, `radio`, `xbl`, `abl`, `tz`, `hyp`, `keymaster`, `frp`, `persist`, `devinfo`, `efs`, `nvram`, `pvmfw`, `super`, etc.).
- **S9 (Journal pre/post every destructive step):** `crates/executor::ExecutionJournal` with unique atomic temp files, `0o600` POSIX mode, `sync_all()` + parent dir sync, context binding, and clean recovery.
- **S10 (No bypasses / carrier & region blocks):** Carrier/CID/project/region refusal in `crates/verdict` & `crates/executor`; Motorola `oem unlock <KEY>` only with vendor-issued portal key.
- **S11 (Registry selects typed actions only):** `CommandSpec` private fields, `TransportAction` enum, `no_process_spawn_outside_transport`, `no_write_commands_in_scout`.
- **S12 (Explicit plain-language data erasure consent):** Executor returns `ConsentRequired` / `Refused` unless granted; UI checkboxes default unchecked (`false`).

---

## 5. Opt-In Diagnostics Privacy Contract

RomPilot collects **zero telemetry by default** (`opt_in_consented: false` fails closed). Users may explicitly generate a **local offline** diagnostic bundle (`crates/probe/src/diagnostics.rs`, exposed in the **v0.8 Armor** panel) for manual inspection before attaching to bug reports:
- **Never transmits over the network** (`auto_upload: false`, `offline_only: true`).
- **Strictly scrubs before serialization:** serials, IMEIs, MEIDs, ICCIDs, accounts, MAC addresses, IPv4/IPv6 addresses, Wi-Fi pairing passcodes, Motorola OEM unlock data/keys, and host OS user paths (`/home/<user>`, `/Users/<user>`, `C:\Users\<user>`).
- **Never includes personal files, app data, raw ROMs, or full command argument lists.**

---

## 6. Adversarial Security Audit Findings Ledger (`v0.8 Armor`)

An internal adversarial security review identified the following findings in executor, registry trust, vault, transport, Tauri IPC, and CI release pipelines. Tracking status reflects remediation in `v0.8 Armor` on `pvt`:

| ID | Severity | Area | Summary & Remediation | Status |
|---|---|---|---|---|
| **P0-1** | P0 | `vault` / `executor` | Eliminated TOCTOU gap where raw paths were passed to `fastboot`/`adb` after hashing by copying bytes from the verified `File` descriptor into private `0700` `VerifiedFlashStage`. | Fixed & tested |
| **P0-2** | P0 | `registry` / `crypto` | Removed `Registry: Deserialize`; gated `from_verified_recipes` to `#[cfg(test)]`; rejected Ed25519 small-order torsion points; added `RegistryTrustPolicy` with pinned keys & revocation. | Fixed & tested |
| **P0-3** | P0 | `executor` | Replaced `PostVerified` in `dry_run_validate` with `StepPhase::DryRunValidated`; added `JournalContext` binding checked on resume; enforced recovery device identity check before `adb sideload`. | Fixed & tested |
| **P0-4** | P0 | `release.yml` / CI | Isolated `npm ci --ignore-scripts` & tests from signing secrets; added fail-closed partial-config/strict signing checks, macOS `codesign`/`stapler` & Windows `signtool` verification steps, `SHA256SUMS` collision check, and action SHA pinning. | Hardened in workflow; live signed run pending secrets & tag |
| **P1-1** | P1 | `probe` / `verdict` / `executor` | Probed fastboot `hwc`/`region`/`variant`; failed closed when `allowed_regions` is non-empty and region metadata is absent (ADB & fastboot); verified `fb_probe.sku` against `recipe.skus`. | Fixed & tested |
| **P1-2** | P1 | `executor` / `planner` | Failed closed when `min_anti_rollback` is `Some` and device index is `None`; checked stock ARB pre-unlock in `first_flight` and selected ROM ARB in `planner`. | Fixed & tested |
| **P1-3** | P1 | `registry` | Added strict RFC 3339 UTC timestamp validation (`issued_at`, optional `expires_at`), `bundle_version`, and monotonic anti-rollback floors in `RegistryTrustPolicy`. | Fixed & tested |
| **P1-4** | P1 | `vault` / `executor` / `src-tauri` | Replaced `.exists()` with `symlink_metadata` (catching dangling symlinks), added `dev/ino` & `is_file()` checks, unique `create_new` temp files (`0o600`), size caps, and async IPC hashing. | Fixed & tested |
| **P1-5** | P1 | `executor` (`first_flight`) | Enforced `config.target` matching or `devices.len() == 1` after `adb reboot bootloader` to prevent multi-device hijack. | Fixed & tested |
| **P1-6** | P1 | `transport` / `probe` / `executor` | Scrubbed raw args from `WriteCommandBlocked`, raw Motorola chunks from parse errors, raw serials from `find_usb_adb_target` errors/journals, and redacted secrets in `Debug`. | Fixed & tested |
| **P2-1..7** | P2 | Workspace & CI | Private `CommandSpec` fields; expanded `CRITICAL_PARTITIONS_S8`; `is_userspace == false` bootloader check; `FlashPartition` in Lifeline; `key_id` & schema regex tightening; `ffUnlockConfirmed` default `false`; safe Telegram upload without token on curl argv + provenance on nightly. | Addressed |

> **Honest verification boundary:** Internal adversarial audit & automated regression suites verify `0` open P0/P1 findings in code. Independent **external third-party human review** and **physical hardware attestation (`0` physical units tested)** remain open prerequisites before `v0.8 Armor` / `v0.9 Public beta` public shipping.
