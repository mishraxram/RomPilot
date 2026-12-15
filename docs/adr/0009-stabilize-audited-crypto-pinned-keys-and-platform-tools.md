# ADR 0009: Audited Cryptography, Compiled-In Pinned Keys, Licensed `platform-tools`, and Release Isolation

- **ID:** D-009
- **Status:** Accepted
- **Date:** 2026-12-15
- **Supersedes / Hardens:** Custom unpinned crypto paths from `v0.2`–`v1.0 GA` software drafts (`docs/next/01_STABILIZE.md`, findings `F1`–`F8`)

## Context

An engineering audit of `cc0d657` (`docs/next/00_START_HERE.md`, `01_STABILIZE.md`) identified critical pre-hardware correctness and trust gaps:
1. Production Tauri handlers verified bundles against caller-supplied public keys (`allow_unpinned_custom_key: true`) with empty `pinned_keys`.
2. Ed25519 / SHA-512 (`crates/registry/src/crypto.rs`) and SHA-256 (`crates/vault/src/sha256.rs`) were custom implementations rather than audited RustCrypto primitives, and signing helpers were linked unconditionally into production libraries.
3. `ProcessTransport` invoked bare `"adb"` / `"fastboot"` via ambient `PATH` (and Windows `CreateProcess` CWD lookup) without first-run licensed Google `platform-tools` provisioning (`android-sdk-license`, §3.4 non-redistribution terms).
4. `apps/desktop` included `crates/sim` in default builds and exposed synthetic simulator workflows alongside read-only Scout screens.

## Decision

1. **Audited Cryptography & Feature-Gated Signing (`F3`):**
   - Replace hand-written curve/SHA-2 math with workspace dependencies pinned in [`Cargo.lock`](../../Cargo.lock):
     - `ed25519-dalek` (`2.x`, `default-features = false`, `features = ["fast", "std", "zeroize"]`; licence `BSD-3-Clause`, actively maintained Dalek cryptography): enforces RFC 8032 strict signature validation (`verify_strict`, rejecting `S >= L` malleability) and explicit `is_weak()` rejection on public keys.
     - `sha2` (`0.11.x`, licence `MIT OR Apache-2.0`, RustCrypto): replaces custom FIPS 180-4 SHA-256 compression loops across [`crates/vault/src/sha256.rs`](../../crates/vault/src/sha256.rs).
   - Move `EphemeralSigningKey`, `SignedRegistryBundle::sign_with*`, and `SignedUpdateManifest::sign_with` strictly behind `#[cfg(any(test, feature = "test-signing"))]` (`default = []`), keeping test-only `from_signed_bundle` / `from_signed_bundle_json` out of production libraries.

2. **Compiled-In Pinned Production Keys & Fail-Closed `Unverified` Override (`F1`, `F2`):**
   - Add distinct compiled-in public-key and revocation tables in [`crates/registry/src/pinned_keys.rs`](../../crates/registry/src/pinned_keys.rs) for registry bundles (`rompilot.registry.v1`) vs desktop auto-update manifests (`rompilot.update.v1`). Both remain empty (`&[]`, failing closed) until the repository owner runs [`docs/security/key-ceremony.md`](../security/key-ceremony.md) offline.
   - Lock `evaluate_oracle_verdict`, `check_registry_format_compatibility`, and `verify_signed_update_manifest` to `production_pinned` policies (`allow_unpinned_custom_key: false`), rejecting caller-supplied public keys unless debug-only `dev-key-override` is explicitly enabled.
   - Enforce a compile-time `compile_error!` blocking `dev-key-override` in release builds (`not(debug_assertions)`), and add `Verdict::Unverified` so custom-key overrides can never yield `Verdict::Supported`.

3. **First-Run Google `platform-tools` Provisioning & Absolute-Path Execution (`F4`):**
   - Add [`crates/vault/src/platform_tools.rs`](../../crates/vault/src/platform_tools.rs) prompting for explicit Google `android-sdk-license` consent (`https://developer.android.com/studio/terms`), fetching pinned `r37.0.3` zips over HTTPS exclusively from `dl.google.com`, verifying compressed byte length and SHA-256 before unpacking, and rejecting `..`, absolute paths, drive prefixes, and symlinks/hardlinks.
   - Additional dependencies pinned in [`Cargo.lock`](../../Cargo.lock):
     - `reqwest` (`0.13.x`, `default-features = false`, `features = ["blocking", "native-tls"]`; licence `MIT OR Apache-2.0`): OS TLS (`Schannel`/`Security.framework`/`OpenSSL`) with redirect `Policy::none()` and strict `dl.google.com` allowlist. Chosen over `rustls` default features to keep native C toolchain simplicity alongside Linux/macOS/Windows CI runners without bundling `aws-lc-rs`.
     - `zip` (`2.x`, `default-features = false`, `features = ["deflate"]`; licence `MIT`): bounded member inspection (`MAX_ARCHIVE_ENTRIES`, `MAX_UNPACKED_TOTAL_BYTES`, Unix `S_IFLNK` refusal) prior to writing into `app_local_data_dir()/platform-tools`.
   - Harden `ProcessTransport` in [`crates/transport/src/lib.rs`](../../crates/transport/src/lib.rs) so subprocesses only execute resolved canonical absolute non-CWD non-symlink executable paths (`Command::new(&resolved_abs)`), never bare `"adb"` / `"fastboot"`.

4. **Release Build Isolation, Screen Separation, & Truthful Docs (`F5`, `F7`, `F8`):**
   - Mark `sim` optional (`default = []`, enabled only by debug `dev-sim` or tests, blocked in release by `compile_error!`) in [`apps/desktop/src-tauri/Cargo.toml`](../../apps/desktop/src-tauri/Cargo.toml).
   - Align `v0.0.1` window/title metadata, split `apps/desktop/src/App.tsx` (`5,218` lines) into focused screen modules under `apps/desktop/src/screens/`, gate all simulator panels behind an OFF-by-default `Developer Mode` switch, and freeze new roadmap features pending Step 2 hardware Scout validation.

## Consequences

- Release desktop builds compile zero `crates/sim`, zero signing keys, and zero unpinned trust overrides (`cargo tree` verification).
- Until the owner commits offline public keys (`Task 3`) and verifies clean Windows `platform-tools` + physical phones (`Task 4`, Step 2), RomPilot strictly fails closed on external recipe/update bundles and states transparently that flashing on real hardware is not yet implemented.
