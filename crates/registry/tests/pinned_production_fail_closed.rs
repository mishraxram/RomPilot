use ed25519_dalek::{Signer as _, SigningKey};
use registry::{
    Registry, RegistryError, RegistryTrustPolicy, SignedRegistryBundle,
    REGISTRY_BUNDLE_SCHEMA_VERSION,
};

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[test]
fn non_override_build_rejects_unknown_keys_even_when_policy_sets_allow_unpinned() {
    let signer = SigningKey::from_bytes(&[0x5au8; 32]);
    let vk_hex = encode_hex(signer.verifying_key().as_bytes());

    let mut bundle = SignedRegistryBundle {
        schema_version: REGISTRY_BUNDLE_SCHEMA_VERSION.to_string(),
        key_id: "adversarial-unknown-key".to_string(),
        issued_at: "2026-12-15T00:00:00Z".to_string(),
        bundle_version: 1,
        expires_at: None,
        recipes_json: "[]".to_string(),
        signature_hex: String::new(),
    };
    let sig = signer.sign(&bundle.signing_payload()).to_bytes();
    bundle.signature_hex = encode_hex(&sig);
    let json = bundle.to_pretty_json().expect("serializes test bundle");

    let prod_policy =
        RegistryTrustPolicy::production_pinned(Some("2026-12-15T12:00:00Z".to_string()));
    assert!(matches!(
        Registry::from_signed_bundle_with_policy(&json, Some(&vk_hex), &prod_policy),
        Err(RegistryError::UntrustedKey(ref kid)) if kid == "adversarial-unknown-key"
    ));

    // Even if a caller passes `allow_unpinned_custom_key: true`, production builds without
    // `dev-key-override` MUST still fail closed with `UntrustedKey`.
    let permissive_caller_policy = RegistryTrustPolicy {
        allow_unpinned_custom_key: true,
        current_time_utc: Some("2026-12-15T12:00:00Z".to_string()),
        ..RegistryTrustPolicy::default()
    };
    assert!(matches!(
        Registry::from_signed_bundle_with_policy(&json, Some(&vk_hex), &permissive_caller_policy),
        Err(RegistryError::UntrustedKey(ref kid)) if kid == "adversarial-unknown-key"
    ));
}
