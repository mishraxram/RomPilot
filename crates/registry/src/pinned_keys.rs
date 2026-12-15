use crate::PinnedVerifyingKey;

/// Compiled-in production Ed25519 public keys for signed device recipe bundles (`rompilot.registry.v1`).
///
/// UNPROVISIONED: must remain empty until the repository owner runs [`docs/security/key-ceremony.md`](../../docs/security/key-ceremony.md)
/// on an offline workstation (never on CI or an agent host) and commits ONLY the public key ID + 64-hex verifying key.
/// While empty, release builds fail closed (`UnknownDevice` / `UntrustedKey`) on every registry bundle.
pub const PRODUCTION_REGISTRY_PINNED_KEYS: &[(&str, &str)] = &[];

/// Revoked registry signing `key_id` entries compiled into the application.
pub const PRODUCTION_REGISTRY_REVOKED_KEY_IDS: &[&str] = &[];

/// Compiled-in production Ed25519 public keys for signed desktop update manifests (`rompilot.update.v1`).
///
/// MUST remain a distinct keypair from `PRODUCTION_REGISTRY_PINNED_KEYS` (`docs/next/01_STABILIZE.md`).
pub const PRODUCTION_UPDATE_PINNED_KEYS: &[(&str, &str)] = &[];

/// Revoked auto-update signing `key_id` entries compiled into the application.
pub const PRODUCTION_UPDATE_REVOKED_KEY_IDS: &[&str] = &[];

/// Compiled-in production Ed25519 public keys for Telegram Path B maintainer manifests (`rompilot.publisher.v1`).
///
/// UNPROVISIONED: must remain empty unless a consenting maintainer public key is added through
/// a reviewed registry change (`docs/next/04_ROM_SOURCES.md`). While empty, untrusted manifests fail closed.
pub const PRODUCTION_PUBLISHER_PINNED_KEYS: &[(&str, &str)] = &[];

/// Revoked maintainer publisher `key_id` entries compiled into the application.
pub const PRODUCTION_PUBLISHER_REVOKED_KEY_IDS: &[&str] = &[];

/// Returns compiled-in production Ed25519 verifying keys for device recipe bundles.
pub fn production_registry_pinned_keys() -> Vec<PinnedVerifyingKey> {
    PRODUCTION_REGISTRY_PINNED_KEYS
        .iter()
        .map(|(key_id, hex)| PinnedVerifyingKey {
            key_id: (*key_id).to_string(),
            verifying_key_hex: (*hex).to_string(),
        })
        .collect()
}

/// Returns compiled-in revoked registry signing `key_id` entries.
pub fn production_registry_revoked_key_ids() -> Vec<String> {
    PRODUCTION_REGISTRY_REVOKED_KEY_IDS
        .iter()
        .map(|id| (*id).to_string())
        .collect()
}

/// Returns compiled-in production Ed25519 verifying keys for auto-update manifests.
pub fn production_update_pinned_keys() -> Vec<PinnedVerifyingKey> {
    PRODUCTION_UPDATE_PINNED_KEYS
        .iter()
        .map(|(key_id, hex)| PinnedVerifyingKey {
            key_id: (*key_id).to_string(),
            verifying_key_hex: (*hex).to_string(),
        })
        .collect()
}

/// Returns compiled-in revoked auto-update signing `key_id` entries.
pub fn production_update_revoked_key_ids() -> Vec<String> {
    PRODUCTION_UPDATE_REVOKED_KEY_IDS
        .iter()
        .map(|id| (*id).to_string())
        .collect()
}

/// Returns compiled-in production Ed25519 verifying keys for Telegram Path B maintainer manifests.
pub fn production_publisher_pinned_keys() -> Vec<PinnedVerifyingKey> {
    PRODUCTION_PUBLISHER_PINNED_KEYS
        .iter()
        .map(|(key_id, hex)| PinnedVerifyingKey {
            key_id: (*key_id).to_string(),
            verifying_key_hex: (*hex).to_string(),
        })
        .collect()
}

/// Returns compiled-in revoked maintainer publisher `key_id` entries.
pub fn production_publisher_revoked_key_ids() -> Vec<String> {
    PRODUCTION_PUBLISHER_REVOKED_KEY_IDS
        .iter()
        .map(|id| (*id).to_string())
        .collect()
}
