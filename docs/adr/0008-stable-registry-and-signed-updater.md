# D-008: Stable Registry 1.0.0 Schema Contract, Pure-Rust Signed Auto-Update Engine, and Zero-Brick GA Exit Gate (`v1.0 GA`)

- **Status:** Accepted (`v1.0 GA` software & simulator implementation on branch `pvt`, 2026-12-15)
- **Date:** 2026-12-15

## Context

[`roadmap.md`](../../roadmap.md#3-versions) specifies `v1.0 GA` deliverables as **Stable registry format, auto-update with signature checks**, gated on **Zero unrecovered bricks in the final beta window**.

To reach General Availability without eroding RomPilot's minimal trusted computing base or safety guarantees (`S1`–`S12`):
1. Device recipe authors and verifiers need a frozen `1.x.y` JSON schema that stays backwards-compatible with `v0.x` recipes while failing closed on unsupported breaking major schema changes (`2.0.0+`).
2. Self-updating the desktop application is equivalent to code execution on the host machine and must defeat MITM tampering, cross-protocol registry signature replay, SemVer downgrades, prerelease leakage onto the stable channel, insecure HTTP/arbitrary redirects, and check-then-swap TOCTOU attacks—without adding unreviewed third-party crypto/HTTP crates or auto-executing downloads silently.
3. Passing simulator tests must **never** masquerade as physical GA sign-off while hardware beta runs (`0/100`), external human security review, and production signing secrets remain pending.

## Decision

1. **Frozen `1.0.0` Registry Schema Contract ([`registry/recipe.schema.json`](../../registry/recipe.schema.json), `crates/registry`):**
   - Preserve wire-envelope `rompilot.registry.v1` and keep `DeviceRecipe.format_version` optional (`#[serde(default, skip_serializing_if = "Option::is_none")]`) so `v0.x` recipes remain 100% compatible without invalidating existing golden fixtures or signed bundles.
   - When `format_version` is present, validate strict `MAJOR.MINOR.PATCH` SemVer and fail closed with `RegistryError::UnsupportedSchemaFormat` whenever `major != 1`.
   - Add `Registry::inspect_signed_bundle_compatibility` (signature-first under `RegistryTrustPolicy`) and `parse_stable_recipe_json`.
2. **Domain-Separated Pure-Rust Signed Auto-Updater (`crates/vault/src/updater.rs`):**
   - Authenticate `rompilot.update.v1` manifests using `ROMPILOT_UPDATE_MANIFEST_V1` domain separation and the existing pure-Rust RFC 8032 Ed25519 (`VerifyingKey`) verifier *before* deserializing untrusted `payload_json`.
   - Enforce pinned Ed25519 keys, key revocation lists, monotonic `manifest_version`, strict SemVer `candidate > current` upgrade checks, Stable-channel rejection of `Beta` / `-prerelease` tags unless opted in, UTC expiration, HTTPS (`:443`) host allowlisting (`DEFAULT_ALLOWED_UPDATE_HOSTS`), resumable SHA-256 verification, and `0700` read-only `VerifiedFlashStage` staging (`needs_user_confirmation = true`).
3. **Final Beta-Window Zero-Brick GA Readiness Evaluator (`crates/probe::beta_ledger::evaluate_ga_readiness`, `crates/sim::ga`):**
   - Fail closed if the beta window contains `0` records or `unrecovered_failures > 0` (`CRITICAL (GA Exit Gate)`), and keep `production_ga_ready = false` unless `hardware_tested_units >= 100`, `external_audit_completed == true`, and `signing_secrets_configured == true`.

## Consequences

- **Positive:** Zero new third-party dependencies are introduced; shared timestamp/key-id metadata helpers eliminate duplicate parsers between `registry` and `vault`; and `crates/sim::ga` verifies all positive and adversarial paths cleanly (`hardware_tested_units == 0`).
- **Trade-offs / Honest Limits:** Live remote HTTPS transport fetching and desktop updater execution remain decoupled behind the `DownloadFetcher` trait with `needs_user_confirmation = true`. Production GA remains **blocked** (`production_ga_ready == false`) until `100` physical opt-in beta installs complete with zero unrecovered bricks, an external human security audit concludes, and release signing secrets are provisioned.
