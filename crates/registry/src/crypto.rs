//! Audited RFC 8032 Ed25519 signature verification backed by `ed25519-dalek`.
//!
//! Uses strict verification (`VerifyingKey::verify_strict`) plus explicit small-order
//! weak-key rejection so non-canonical `S >= L` and torsion commitments always fail closed.
//! Signing helpers exist strictly behind `#[cfg(any(test, feature = "test-signing"))]` and
//! are omitted from production binaries.

use ed25519_dalek::{Signature as DalekSignature, VerifyingKey as DalekVerifyingKey};
#[cfg(any(test, feature = "test-signing"))]
use ed25519_dalek::{Signer as _, SigningKey as DalekSigningKey};
use std::fmt;

/// Errors returned while decoding keys or strictly verifying Ed25519 signatures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CryptoError {
    InvalidEncoding,
    InvalidPublicKey,
    InvalidSignature,
}

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidEncoding => f.write_str("invalid hexadecimal or byte length"),
            Self::InvalidPublicKey => f.write_str("invalid or weak Ed25519 public key"),
            Self::InvalidSignature => f.write_str("Ed25519 signature verification failed"),
        }
    }
}

impl std::error::Error for CryptoError {}

/// Validated 32-byte Ed25519 verifying public key backed by `ed25519-dalek`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct VerifyingKey(DalekVerifyingKey);

impl fmt::Debug for VerifyingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "VerifyingKey({})", self.to_hex())
    }
}

impl VerifyingKey {
    /// Parses a 64-character hexadecimal Ed25519 public key and rejects weak/small-order keys.
    pub fn from_hex(hex: &str) -> Result<Self, CryptoError> {
        let bytes = decode_hex_fixed::<32>(hex)?;
        Self::from_bytes(&bytes)
    }

    /// Parses a 32-byte Ed25519 public key and rejects non-canonical or small-order keys.
    pub fn from_bytes(bytes: &[u8; 32]) -> Result<Self, CryptoError> {
        let inner =
            DalekVerifyingKey::from_bytes(bytes).map_err(|_| CryptoError::InvalidPublicKey)?;
        if inner.is_weak() {
            return Err(CryptoError::InvalidPublicKey);
        }
        Ok(Self(inner))
    }

    /// Encodes this verifying key as 64 lowercase hexadecimal characters.
    pub fn to_hex(&self) -> String {
        encode_hex(self.0.as_bytes())
    }

    /// Strictly verifies a 128-char hex Ed25519 signature over `message`.
    pub fn verify_hex(&self, message: &[u8], signature_hex: &str) -> Result<(), CryptoError> {
        let sig = decode_hex_fixed::<64>(signature_hex)?;
        self.verify_bytes(message, &sig)
    }

    /// Strictly verifies a 64-byte Ed25519 signature over `message` (`verify_strict`).
    pub fn verify_bytes(&self, message: &[u8], signature: &[u8; 64]) -> Result<(), CryptoError> {
        let sig = DalekSignature::from_bytes(signature);
        self.0
            .verify_strict(message, &sig)
            .map_err(|_| CryptoError::InvalidSignature)
    }
}

/// Test-only / feature-gated Ed25519 signing key (`#[cfg(any(test, feature = "test-signing"))]`).
///
/// Never compiled into release production desktop builds.
#[cfg(any(test, feature = "test-signing"))]
#[derive(Clone)]
pub struct EphemeralSigningKey(DalekSigningKey);

#[cfg(any(test, feature = "test-signing"))]
impl fmt::Debug for EphemeralSigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("EphemeralSigningKey([REDACTED])")
    }
}

#[cfg(any(test, feature = "test-signing"))]
impl EphemeralSigningKey {
    /// Constructs a test signing key from a 32-byte seed.
    pub fn from_seed(seed: [u8; 32]) -> Self {
        Self(DalekSigningKey::from_bytes(&seed))
    }

    /// Returns the public verifying key corresponding to this signing key.
    pub fn verifying_key(&self) -> VerifyingKey {
        VerifyingKey(self.0.verifying_key())
    }

    /// Signs `message` using RFC 8032 Ed25519.
    pub fn sign_bytes(&self, message: &[u8]) -> [u8; 64] {
        self.0.sign(message).to_bytes()
    }

    /// Signs `message` and returns the 128-character lowercase hex signature.
    pub fn sign_hex(&self, message: &[u8]) -> String {
        encode_hex(&self.sign_bytes(message))
    }
}

fn decode_hex_fixed<const N: usize>(raw: &str) -> Result<[u8; N], CryptoError> {
    let trimmed = raw.trim();
    if trimmed.len() != N * 2 {
        return Err(CryptoError::InvalidEncoding);
    }
    let bytes = trimmed.as_bytes();
    let mut out = [0u8; N];
    for (idx, slot) in out.iter_mut().enumerate() {
        let hi = hex_val(bytes[idx * 2]).ok_or(CryptoError::InvalidEncoding)?;
        let lo = hex_val(bytes[idx * 2 + 1]).ok_or(CryptoError::InvalidEncoding)?;
        *slot = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::{CryptoError, EphemeralSigningKey, VerifyingKey};

    fn words_to_32(words: [u64; 4]) -> [u8; 32] {
        let mut out = [0u8; 32];
        for (i, word) in words.iter().enumerate() {
            out[i * 8..(i + 1) * 8].copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    #[test]
    fn ed25519_matches_rfc8032_test_vectors() {
        // RFC 8032 §7.1 Test Vector 1 (empty message)
        let tv1 = words_to_32([
            0x9d61_b19d_effd_5a60,
            0xba84_4af4_92ec_2cc4,
            0x4449_c569_7b32_6919,
            0x703b_ac03_1cae_7f60,
        ]);
        let signer_tv1 = EphemeralSigningKey::from_seed(tv1);
        assert_eq!(
            signer_tv1.verifying_key().to_hex(),
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
        );
        let sig_tv1 = signer_tv1.sign_hex(b"");
        assert_eq!(
            sig_tv1,
            concat!(
                "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155",
                "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
            )
        );
        assert!(signer_tv1.verifying_key().verify_hex(b"", &sig_tv1).is_ok());

        // RFC 8032 §7.1 Test Vector 2 (1-byte message 0x72)
        let tv2 = words_to_32([
            0x4ccd_089b_28ff_96da,
            0x9db6_c346_ec11_4e0f,
            0x5b8a_319f_35ab_a624,
            0xda8c_f6ed_4fb8_a6fb,
        ]);
        let signer_tv2 = EphemeralSigningKey::from_seed(tv2);
        assert_eq!(
            signer_tv2.verifying_key().to_hex(),
            "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"
        );
        let sig_tv2 = signer_tv2.sign_hex(&[0x72]);
        assert_eq!(
            sig_tv2,
            concat!(
                "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da",
                "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"
            )
        );
        assert!(signer_tv2
            .verifying_key()
            .verify_hex(&[0x72], &sig_tv2)
            .is_ok());

        // RFC 8032 §7.1 Test Vector 3 (2-byte message 0xaf82)
        let tv3 = words_to_32([
            0xc5aa_8df4_3f9f_837b,
            0xedb7_442f_31dc_b7b1,
            0x66d3_8535_076f_094b,
            0x85ce_3a2e_0b44_58f7,
        ]);
        let signer_tv3 = EphemeralSigningKey::from_seed(tv3);
        assert_eq!(
            signer_tv3.verifying_key().to_hex(),
            "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025"
        );
        let sig_tv3 = signer_tv3.sign_hex(&[0xaf, 0x82]);
        assert_eq!(
            sig_tv3,
            concat!(
                "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac",
                "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"
            )
        );
        assert!(signer_tv3
            .verifying_key()
            .verify_hex(&[0xaf, 0x82], &sig_tv3)
            .is_ok());
    }

    #[test]
    fn ed25519_rejects_tampered_message_wrong_key_and_non_canonical_scalar() {
        let mut seed_a = [0u8; 32];
        let mut seed_b = [0u8; 32];
        for i in 0..32 {
            seed_a[i] = (i as u8).wrapping_mul(17).wrapping_add(3);
            seed_b[i] = (i as u8).wrapping_mul(31).wrapping_add(7);
        }
        let signer = EphemeralSigningKey::from_seed(seed_a);
        let vk = signer.verifying_key();
        let msg = b"rompilot.registry.v1\nkey-1\n2026-12-14T00:00:00Z\n[]";
        let mut sig = signer.sign_bytes(msg);

        assert!(vk.verify_bytes(msg, &sig).is_ok());
        assert_eq!(
            vk.verify_bytes(b"tampered", &sig),
            Err(CryptoError::InvalidSignature)
        );

        let wrong_vk = EphemeralSigningKey::from_seed(seed_b).verifying_key();
        assert_eq!(
            wrong_vk.verify_bytes(msg, &sig),
            Err(CryptoError::InvalidSignature)
        );

        // Non-canonical S == L must be rejected (malleability protection).
        let l_bytes: [u8; 32] = [
            0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9,
            0xde, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x10,
        ];
        sig[32..].copy_from_slice(&l_bytes);
        assert_eq!(
            vk.verify_bytes(msg, &sig),
            Err(CryptoError::InvalidSignature)
        );

        assert_eq!(
            VerifyingKey::from_hex("not-hex"),
            Err(CryptoError::InvalidEncoding)
        );

        // Small-order points (identity [1, 0..0] and order-2 point) must be rejected.
        let mut id_bytes = [0u8; 32];
        id_bytes[0] = 1;
        assert_eq!(
            VerifyingKey::from_bytes(&id_bytes),
            Err(CryptoError::InvalidPublicKey)
        );

        let mut order2 = [0xffu8; 32];
        order2[0] = 0xec;
        order2[31] = 0x7f;
        assert_eq!(
            VerifyingKey::from_bytes(&order2),
            Err(CryptoError::InvalidPublicKey)
        );
        let mut forged_r_sig = [0u8; 64];
        forged_r_sig[..32].copy_from_slice(&order2);
        assert_eq!(
            vk.verify_bytes(msg, &forged_r_sig),
            Err(CryptoError::InvalidSignature)
        );
    }
}
