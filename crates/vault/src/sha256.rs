//! SHA-256 streaming hasher backed by the audited RustCrypto `sha2` crate.
//!
//! Used by `crates/vault` to verify downloaded ROM/stock images, Google `platform-tools`,
//! backup manifests, and staged updates without hand-written compression logic.

use sha2::{Digest, Sha256 as RustCryptoSha256};
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::Path;

/// Streaming FIPS 180-4 SHA-256 calculator delegating to `sha2::Sha256`.
#[derive(Clone, Default)]
pub struct Sha256(RustCryptoSha256);

impl Sha256 {
    /// Creates a fresh SHA-256 state.
    pub fn new() -> Self {
        Self(RustCryptoSha256::new())
    }

    /// Computes SHA-256 over an in-memory byte slice as 64 lowercase hex characters.
    pub fn digest_hex(data: &[u8]) -> String {
        let mut hasher = Self::new();
        hasher.update(data);
        hasher.finalize_hex()
    }

    /// Streams `data` into the digest state.
    pub fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }

    /// Finalizes and returns the 32-byte digest.
    pub fn finalize(self) -> [u8; 32] {
        self.0.finalize().into()
    }

    /// Finalizes and returns 64 lowercase hexadecimal characters.
    pub fn finalize_hex(self) -> String {
        encode_hex(&self.finalize())
    }
}

/// Computes `(sha256_hex, byte_len)` from an already-opened [`File`], rewinding before and after.
pub fn hash_open_file(file: &mut File) -> io::Result<(String, u64)> {
    file.seek(SeekFrom::Start(0))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 16 * 1024];
    let mut total = 0u64;

    loop {
        let read = file.read(&mut buf)?;
        if read == 0 {
            break;
        }
        hasher.update(&buf[..read]);
        total = total.saturating_add(read as u64);
    }

    file.seek(SeekFrom::Start(0))?;
    Ok((hasher.finalize_hex(), total))
}

/// Computes `(sha256_hex, byte_len)` for a path on disk.
pub fn hash_path(path: &Path) -> io::Result<(String, u64)> {
    let mut file = File::open(path)?;
    hash_open_file(&mut file)
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::Sha256;

    #[test]
    fn sha256_matches_nist_vectors() {
        assert_eq!(
            Sha256::digest_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            Sha256::digest_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            Sha256::digest_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );

        let mut streaming = Sha256::new();
        streaming.update(b"abcdbcdecdef");
        streaming.update(b"defgefghfghighij");
        streaming.update(b"hijkijkljklmklmnlmnomnopnopq");
        assert_eq!(
            streaming.finalize_hex(),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }
}
