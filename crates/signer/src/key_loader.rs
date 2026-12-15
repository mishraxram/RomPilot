use crate::SignerError;
use ed25519_dalek::{Signer as _, SigningKey as DalekSigningKey};
use registry::VerifyingKey;
use std::fmt;
use std::io::Read;
use std::path::Path;
use vault::open_regular_non_symlink_bounded;

/// Maximum offline Ed25519 private key file size accepted (64 KiB).
pub const MAX_PRIVATE_KEY_FILE_BYTES: usize = 64 * 1024;
const PEM_BEGIN_PRIVATE_KEY: &str = "-----BEGIN PRIVATE KEY-----";
const PEM_END_PRIVATE_KEY: &str = "-----END PRIVATE KEY-----";
const PEM_BEGIN_ENCRYPTED: &str = "-----BEGIN ENCRYPTED PRIVATE KEY-----";
/// RFC 8410 DER encoding of OID `1.3.101.112` (id-Ed25519).
const ED25519_OID_TLV: &[u8] = &[0x06, 0x03, 0x2b, 0x65, 0x70];

/// Offline Ed25519 signing key loaded strictly inside the standalone `signer` crate.
///
/// Inner [`DalekSigningKey`] enables `ed25519-dalek`'s `zeroize` drop guard.
pub struct LoadedSigningKey(DalekSigningKey);

impl fmt::Debug for LoadedSigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LoadedSigningKey([REDACTED])")
    }
}

impl LoadedSigningKey {
    /// Parses PKCS#8 PEM, PKCS#8 DER, 64-char hex seed, or raw 32-byte Ed25519 key material.
    pub fn from_bytes_auto(raw: &[u8]) -> Result<Self, SignerError> {
        if raw.is_empty() {
            return Err(SignerError::InvalidKeyFormat(
                "private key input is empty".to_string(),
            ));
        }
        if raw.len() > MAX_PRIVATE_KEY_FILE_BYTES {
            return Err(SignerError::InvalidKeyFormat(format!(
                "private key input exceeds {} bytes",
                MAX_PRIVATE_KEY_FILE_BYTES
            )));
        }

        if let Ok(text) = std::str::from_utf8(raw) {
            if text.contains("-----BEGIN ") {
                let mut der = decode_pkcs8_pem(text)?;
                let res = parse_ed25519_pkcs8_der(&der).and_then(Self::from_seed_bytes);
                wipe_bytes(&mut der);
                return res;
            }
            let trimmed = text.trim();
            if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
                let mut seed = decode_hex_32(trimmed)?;
                let res = Self::from_seed_bytes(seed);
                wipe_bytes(&mut seed);
                return res;
            }
        }

        if raw.len() == 32 {
            let mut seed = [0u8; 32];
            seed.copy_from_slice(raw);
            let res = Self::from_seed_bytes(seed);
            wipe_bytes(&mut seed);
            return res;
        }

        let seed = parse_ed25519_pkcs8_der(raw)?;
        let res = Self::from_seed_bytes(seed);
        let mut wiped = seed;
        wipe_bytes(&mut wiped);
        res
    }

    fn from_seed_bytes(mut seed: [u8; 32]) -> Result<Self, SignerError> {
        let signing = DalekSigningKey::from_bytes(&seed);
        wipe_bytes(&mut seed);
        let pub_hex = encode_lower_hex(&signing.verifying_key().to_bytes());
        // Reuse audited canonical/weak-point check from registry::VerifyingKey.
        VerifyingKey::from_hex(&pub_hex)
            .map_err(|err| SignerError::InvalidKeyFormat(format!("weak or invalid key: {err}")))?;
        Ok(Self(signing))
    }

    /// Loads an offline key from a non-symlink regular file on disk, returning optional security warnings.
    pub fn from_key_file(path: &Path) -> Result<(Self, Vec<String>), SignerError> {
        let (file, _) =
            open_regular_non_symlink_bounded(path, Some(MAX_PRIVATE_KEY_FILE_BYTES as u64))
                .map_err(|err| {
                    SignerError::Io(format!("refusing key file '{}': {err}", path.display()))
                })?;
        let mut warnings = Vec::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = file
                .metadata()
                .map_err(|err| SignerError::Io(format!("failed reading key metadata: {err}")))?
                .permissions()
                .mode();
            if (mode & 0o077) != 0 {
                warnings.push(format!(
                    "key file '{}' has permissions {:04o} accessible by group/others; restrict with chmod 600",
                    path.display(),
                    mode & 0o777
                ));
            }
        }

        let mut buf = Vec::new();
        let mut reader = file.take((MAX_PRIVATE_KEY_FILE_BYTES as u64) + 1);
        reader
            .read_to_end(&mut buf)
            .map_err(|err| SignerError::Io(format!("failed reading key file: {err}")))?;
        let res = Self::from_bytes_auto(&buf);
        wipe_bytes(&mut buf);
        Ok((res?, warnings))
    }

    /// Reads an offline key cleanly from standard input (`--key-file -`).
    pub fn from_reader<R: Read>(reader: &mut R) -> Result<Self, SignerError> {
        let mut buf = Vec::new();
        let mut limited = reader.take((MAX_PRIVATE_KEY_FILE_BYTES as u64) + 1);
        limited
            .read_to_end(&mut buf)
            .map_err(|err| SignerError::Io(format!("failed reading key input: {err}")))?;
        let res = Self::from_bytes_auto(&buf);
        wipe_bytes(&mut buf);
        res
    }

    /// Returns the canonical 32-byte verifying key validated by `crates/registry`.
    pub fn verifying_key(&self) -> Result<VerifyingKey, SignerError> {
        let hex = encode_lower_hex(&self.0.verifying_key().to_bytes());
        VerifyingKey::from_hex(&hex)
            .map_err(|err| SignerError::InvalidKeyFormat(format!("invalid public key: {err}")))
    }

    /// Returns the 64-character lowercase hex public verifying key.
    pub fn verifying_key_hex(&self) -> Result<String, SignerError> {
        Ok(self.verifying_key()?.to_hex())
    }

    /// Signs `message` with RFC 8032 Ed25519 and returns the 128-character lowercase hex signature.
    pub fn sign_hex(&self, message: &[u8]) -> String {
        encode_lower_hex(&self.0.sign(message).to_bytes())
    }
}

fn wipe_bytes(buf: &mut [u8]) {
    buf.fill(0);
    std::hint::black_box(&*buf);
}

fn decode_pkcs8_pem(pem_text: &str) -> Result<Vec<u8>, SignerError> {
    if pem_text.contains(PEM_BEGIN_ENCRYPTED) {
        return Err(SignerError::InvalidKeyFormat(
            "encrypted PKCS#8 PEM is not decoded by rompilot-signer; decrypt into an offline RAM tmpfs file first".to_string(),
        ));
    }
    let begin_idx = pem_text.find(PEM_BEGIN_PRIVATE_KEY).ok_or_else(|| {
        SignerError::InvalidKeyFormat(
            "expected PKCS#8 PEM block starting with '-----BEGIN PRIVATE KEY-----'".to_string(),
        )
    })?;
    if pem_text[begin_idx + PEM_BEGIN_PRIVATE_KEY.len()..].contains("-----BEGIN ") {
        return Err(SignerError::InvalidKeyFormat(
            "multiple PEM blocks found; provide a single private key".to_string(),
        ));
    }
    let after_begin = &pem_text[begin_idx + PEM_BEGIN_PRIVATE_KEY.len()..];
    let end_idx = after_begin.find(PEM_END_PRIVATE_KEY).ok_or_else(|| {
        SignerError::InvalidKeyFormat(
            "unterminated PKCS#8 PEM block: missing '-----END PRIVATE KEY-----'".to_string(),
        )
    })?;
    let trailing = after_begin[end_idx + PEM_END_PRIVATE_KEY.len()..].trim();
    if !trailing.is_empty() {
        return Err(SignerError::InvalidKeyFormat(
            "unexpected trailing data after PEM footer".to_string(),
        ));
    }
    let prefix = pem_text[..begin_idx].trim();
    if !prefix.is_empty() {
        return Err(SignerError::InvalidKeyFormat(
            "unexpected data before PEM header".to_string(),
        ));
    }
    decode_base64_strict(&after_begin[..end_idx])
}

fn decode_base64_strict(raw: &str) -> Result<Vec<u8>, SignerError> {
    let mut clean: Vec<u8> = Vec::with_capacity(raw.len());
    for byte in raw.bytes() {
        if !byte.is_ascii_whitespace() {
            clean.push(byte);
        }
    }
    if clean.is_empty() || !clean.len().is_multiple_of(4) {
        wipe_bytes(&mut clean);
        return Err(SignerError::InvalidKeyFormat(
            "invalid PEM base64 length".to_string(),
        ));
    }

    let mut out = Vec::with_capacity((clean.len() / 4) * 3);
    let (chunks, _) = clean.as_chunks::<4>();
    for (chunk_idx, chunk) in chunks.iter().enumerate() {
        let is_last = chunk_idx + 1 == clean.len() / 4;
        let pad_count = chunk.iter().rev().take_while(|&&b| b == b'=').count();
        if pad_count > 2 || (pad_count > 0 && !is_last) {
            wipe_bytes(&mut out);
            return Err(SignerError::InvalidKeyFormat(
                "invalid PEM base64 padding".to_string(),
            ));
        }

        let a = base64_val(chunk[0])?;
        let b = base64_val(chunk[1])?;
        let c = if pad_count == 2 {
            0
        } else {
            base64_val(chunk[2])?
        };
        let d = if pad_count >= 1 {
            0
        } else {
            base64_val(chunk[3])?
        };

        if pad_count == 2 && (b & 0x0f) != 0 {
            wipe_bytes(&mut out);
            return Err(SignerError::InvalidKeyFormat(
                "non-canonical PEM base64 trailing bits".to_string(),
            ));
        }
        if pad_count == 1 && (c & 0x03) != 0 {
            wipe_bytes(&mut out);
            return Err(SignerError::InvalidKeyFormat(
                "non-canonical PEM base64 trailing bits".to_string(),
            ));
        }

        out.push((a << 2) | (b >> 4));
        if pad_count < 2 {
            out.push((b << 4) | (c >> 2));
        }
        if pad_count == 0 {
            out.push((c << 6) | d);
        }
    }
    Ok(out)
}

fn base64_val(b: u8) -> Result<u8, SignerError> {
    match b {
        b'A'..=b'Z' => Ok(b - b'A'),
        b'a'..=b'z' => Ok(b - b'a' + 26),
        b'0'..=b'9' => Ok(b - b'0' + 52),
        b'+' => Ok(62),
        b'/' => Ok(63),
        _ => Err(SignerError::InvalidKeyFormat(
            "invalid base64 character in PEM key".to_string(),
        )),
    }
}

/// Parses strict RFC 8410 Ed25519 PKCS#8 `PrivateKeyInfo` (v1) or `OneAsymmetricKey` (v2).
fn parse_ed25519_pkcs8_der(der: &[u8]) -> Result<[u8; 32], SignerError> {
    let (seq_body, trailing) = read_der_tlv(der, 0x30)?;
    if !trailing.is_empty() {
        return Err(SignerError::InvalidKeyFormat(
            "unexpected trailing bytes after PKCS#8 PrivateKeyInfo".to_string(),
        ));
    }

    let (version_bytes, rest) = read_der_tlv(seq_body, 0x02)?;
    let is_v2 = match version_bytes {
        [0x00] => false,
        [0x01] => true,
        _ => {
            return Err(SignerError::InvalidKeyFormat(
                "unsupported PKCS#8 private key version (expected v1=0 or v2=1)".to_string(),
            ));
        }
    };

    let (alg_bytes, rest) = read_der_tlv(rest, 0x30)?;
    if alg_bytes != ED25519_OID_TLV {
        return Err(SignerError::InvalidKeyFormat(
            "PKCS#8 AlgorithmIdentifier is not Ed25519 (OID 1.3.101.112 without parameters)"
                .to_string(),
        ));
    }

    let (priv_octets, mut rest) = read_der_tlv(rest, 0x04)?;
    let (seed_slice, inner_trailing) = read_der_tlv(priv_octets, 0x04)?;
    if !inner_trailing.is_empty() || seed_slice.len() != 32 {
        return Err(SignerError::InvalidKeyFormat(
            "Ed25519 PKCS#8 privateKey must contain an exact 32-byte OCTET STRING".to_string(),
        ));
    }
    let mut seed = [0u8; 32];
    seed.copy_from_slice(seed_slice);

    if !is_v2 && !rest.is_empty() {
        wipe_bytes(&mut seed);
        return Err(SignerError::InvalidKeyFormat(
            "PKCS#8 v1 PrivateKeyInfo contains unexpected trailing fields".to_string(),
        ));
    }

    if !rest.is_empty() {
        if rest[0] == 0xA0 {
            let (_, after_attrs) = read_der_tlv(rest, 0xA0)?;
            rest = after_attrs;
        }
        if !rest.is_empty() {
            let (pub_field, after_pub) = if rest[0] == 0x81 {
                read_der_tlv(rest, 0x81)?
            } else if rest[0] == 0xA1 {
                let (inner, rem) = read_der_tlv(rest, 0xA1)?;
                let (bits, inner_rem) = read_der_tlv(inner, 0x03)?;
                if !inner_rem.is_empty() {
                    wipe_bytes(&mut seed);
                    return Err(SignerError::InvalidKeyFormat(
                        "unexpected trailing bytes in PKCS#8 v2 publicKey".to_string(),
                    ));
                }
                (bits, rem)
            } else {
                wipe_bytes(&mut seed);
                return Err(SignerError::InvalidKeyFormat(
                    "unexpected optional field in PKCS#8 v2 OneAsymmetricKey".to_string(),
                ));
            };
            if !after_pub.is_empty() {
                wipe_bytes(&mut seed);
                return Err(SignerError::InvalidKeyFormat(
                    "unexpected trailing bytes after PKCS#8 v2 publicKey".to_string(),
                ));
            }
            let pub_bytes = if pub_field.len() == 33 && pub_field[0] == 0x00 {
                &pub_field[1..]
            } else if pub_field.len() == 32 {
                pub_field
            } else {
                wipe_bytes(&mut seed);
                return Err(SignerError::InvalidKeyFormat(
                    "invalid Ed25519 public key length in PKCS#8 v2 structure".to_string(),
                ));
            };
            let derived = DalekSigningKey::from_bytes(&seed)
                .verifying_key()
                .to_bytes();
            if derived != pub_bytes {
                wipe_bytes(&mut seed);
                return Err(SignerError::InvalidKeyFormat(
                    "PKCS#8 v2 embedded public key does not match private seed".to_string(),
                ));
            }
        }
    }

    Ok(seed)
}

fn read_der_tlv(input: &[u8], expected_tag: u8) -> Result<(&[u8], &[u8]), SignerError> {
    if input.len() < 2 {
        return Err(SignerError::InvalidKeyFormat(
            "truncated ASN.1 DER structure".to_string(),
        ));
    }
    if input[0] != expected_tag {
        return Err(SignerError::InvalidKeyFormat(format!(
            "unexpected ASN.1 DER tag 0x{:02x} (expected 0x{:02x})",
            input[0], expected_tag
        )));
    }
    let len_byte = input[1];
    let (len, header_len) = if (len_byte & 0x80) == 0 {
        (len_byte as usize, 2usize)
    } else if len_byte == 0x81 {
        if input.len() < 3 {
            return Err(SignerError::InvalidKeyFormat(
                "truncated ASN.1 DER length".to_string(),
            ));
        }
        let val = input[2] as usize;
        if val < 0x80 {
            return Err(SignerError::InvalidKeyFormat(
                "non-minimal ASN.1 DER length encoding".to_string(),
            ));
        }
        (val, 3usize)
    } else if len_byte == 0x82 {
        if input.len() < 4 {
            return Err(SignerError::InvalidKeyFormat(
                "truncated ASN.1 DER length".to_string(),
            ));
        }
        let val = u16::from_be_bytes([input[2], input[3]]) as usize;
        if val < 0x100 {
            return Err(SignerError::InvalidKeyFormat(
                "non-minimal ASN.1 DER length encoding".to_string(),
            ));
        }
        (val, 4usize)
    } else {
        return Err(SignerError::InvalidKeyFormat(
            "unsupported indefinite or oversized ASN.1 DER length".to_string(),
        ));
    };

    let end = header_len
        .checked_add(len)
        .ok_or_else(|| SignerError::InvalidKeyFormat("ASN.1 DER length overflow".to_string()))?;
    if end > input.len() {
        return Err(SignerError::InvalidKeyFormat(
            "ASN.1 DER element extends past buffer".to_string(),
        ));
    }
    Ok((&input[header_len..end], &input[end..]))
}

fn decode_hex_32(trimmed: &str) -> Result<[u8; 32], SignerError> {
    if trimmed.len() != 64 {
        return Err(SignerError::InvalidKeyFormat(
            "hex Ed25519 seed must be exactly 64 hex characters".to_string(),
        ));
    }
    let mut out = [0u8; 32];
    let bytes = trimmed.as_bytes();
    for (idx, slot) in out.iter_mut().enumerate() {
        let hi = hex_nibble(bytes[idx * 2]).ok_or_else(|| {
            SignerError::InvalidKeyFormat("invalid hex digit in seed".to_string())
        })?;
        let lo = hex_nibble(bytes[idx * 2 + 1]).ok_or_else(|| {
            SignerError::InvalidKeyFormat("invalid hex digit in seed".to_string())
        })?;
        *slot = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub(crate) fn encode_lower_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}
