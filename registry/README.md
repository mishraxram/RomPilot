# RomPilot Device Registry

This directory defines the curated, signed device recipe format consumed by [`crates/registry`](../crates/registry/src/lib.rs).

## Design & Safety Guarantees

- **No forum scraping (product truth):** Only reviewed, signed device recipes are accepted. An unsigned or empty registry fails closed (`SignatureStatus::Unverified` -> `UnknownDevice`).
- **Exact device identity (S1, S2):** Every recipe specifies exact `codename`, `models`, and optional `skus` constraints. Both Android and fastboot checks must agree before flashing.
- **Artifact integrity (S3):** Every `roms` entry carries a lowercase 64-character SHA-256 digest. No file may be flashed unless its SHA-256 matches the signed registry entry.
- **Anti-rollback protection (S6):** Optional `min_anti_rollback` guards against downgrading past the device anti-rollback floor.
- **Typed actions only (S11):** `actions` may only select variants of `RecipeActionKind` (`UnlockGuidance`, `FlashPartition`, `RebootBootloader`, `VerifyBoot`). `recipe.schema.json` sets `additionalProperties: false` so arbitrary shell commands or script fields are rejected by schema validation.

## Files

- [`recipe.schema.json`](recipe.schema.json) — JSON Schema (draft-07) describing `DeviceRecipe`.

> **v0.2 Oracle note:** Offline Ed25519 signature verification (`SignedRegistryBundle`) and `UnlockPolicy` validation are enforced in `crates/registry` before any recipe JSON is parsed as trusted. Production device recipes remain curated separately; only verified signed bundles or explicit simulator fixtures can yield non-unknown verdicts.
