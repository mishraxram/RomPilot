# D-006: Trust Anchoring, TOCTOU Staging, Context-Bound Journals, and Zero-Telemetry Opt-In Diagnostics (`v0.8 Armor`)

- **Status:** Accepted (`v0.8 Armor` on branch `pvt`, 2026-12-14)
- **Date:** 2026-12-14

## Context

`roadmap.md` defines `v0.8 Armor` around four security pillars: a formal threat model, signed installers & notarisation, strictly opt-in diagnostics, and passing an adversarial review of executor & registry trust with zero open P0/P1 findings.

An internal adversarial security review of `v0.0`–`v0.7` uncovered concrete P0 and P1 trust gaps:
1. External `fastboot`/`adb` processes re-opened user-directory paths after `vault::open_verified_for_flash` hashed them (`P0-1` TOCTOU).
2. `Registry` derived `serde::Deserialize` and exposed a public `from_verified_recipes` constructor unconditionally (`P0-2`), Ed25519 verification did not reject small-order torsion points, and bundles lacked monotonic anti-rollback or pinned key policies (`P1-3`).
3. `dry_run_validate` logged `StepPhase::PostVerified`, enabling dry-run journals to satisfy `resume_plan`, and `ExecutionJournal` lacked device/ROM context binding (`P0-3`).
4. Fastboot preflight omitted region (`hwc`/`region`), SKU, and absent anti-rollback checks when `allowed_regions` or `min_anti_rollback` were configured (`P1-1`, `P1-2`).
5. Release CI injected Apple secrets into `$GITHUB_ENV` before `npm ci` and silently tolerated partial signing configuration (`P0-4`).

## Decision

1. **Eliminate file-verification TOCTOU via descriptor-to-private-staging (`VerifiedFlashStage`):** `crates/vault` verifies non-symlink regular file identity (`symlink_metadata` + POSIX `dev`/`ino` check + `file_type().is_file()`), hashes while streaming from the open FD into a private `0700` staging directory (`create_new(true)` + read-only mode), and cleans up automatically on drop.
2. **Harden Registry & Crypto trust anchoring:** Remove `Registry: Deserialize`, restrict `from_verified_recipes` to `#[cfg(test)]`, reject small-order Ed25519 points (`[8]P == identity`), enforce RFC 3339 timestamps + monotonic `bundle_version` anti-rollback, and introduce `RegistryTrustPolicy` pinning key IDs/public keys and rejecting revocations.
3. **Separate Dry-Run from Executed Journal States & Bind Context:** Introduce `StepPhase::DryRunValidated` (never accepted by `resume_plan`) and `JournalContext` validation on resume, plus identity verification on post-recovery sideload resume and strict multi-device target matching across reboots.
4. **Enforce Offline-Only Opt-In Diagnostics:** Implement `probe::diagnostics` strictly offline and default-OFF (`opt_in_consented: false` fails closed), scrubbing hardware serials, IMEIs, MACs, accounts, IPs, unlock tokens/keys, and host OS user paths before rendering JSON/Markdown previews.
5. **Isolate & Fail-Close Release Signing/Notarisation:** Run `npm ci --ignore-scripts`, linters, and workspace tests before any signing env vars, fail closed on partial macOS/Windows secrets or `REQUIRE_SIGNED_RELEASE=true`, and verify `codesign`/`stapler`/`signtool` outputs + SLSA provenance.

## Consequences

- **Positive:** Eliminates all identified P0/P1 vulnerabilities across `crates/{registry,vault,executor,planner,verdict,transport,probe}` and Tauri IPC without adding any third-party Rust cryptography/network dependencies (keeping the offline-first, pure-Rust security core auditable).
- **Trade-offs / Operational Notes:** Staging verified ROM/stock payloads temporarily duplicates the image size in private host temp space during flash/sideload steps. Independent external human security review and physical multi-family device testing remain required before GA (`v1.0`).
