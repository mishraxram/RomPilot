//! Pure-Rust FIPS 180-4 SHA-512 and RFC 8032 Ed25519 signature verification.
//!
//! Used by `crates/registry` to verify offline-signed device recipe bundles
//! without adding external cryptographic crate dependencies.

use std::fmt;

/// 32-byte Ed25519 public verifying key.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct VerifyingKey(pub [u8; 32]);

impl fmt::Debug for VerifyingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "VerifyingKey({})", encode_hex(&self.0))
    }
}

impl VerifyingKey {
    /// Parses a 64-character hexadecimal Ed25519 public key and rejects small-order keys.
    pub fn from_hex(hex: &str) -> Result<Self, CryptoError> {
        let bytes = decode_hex_fixed::<32>(hex)?;
        Self::from_bytes(&bytes)
    }

    /// Parses a 32-byte Ed25519 public key and rejects non-canonical/small-order keys.
    pub fn from_bytes(bytes: &[u8; 32]) -> Result<Self, CryptoError> {
        let point = unpack_point(bytes)?;
        if is_small_order_point(&point) {
            return Err(CryptoError::InvalidPublicKey);
        }
        Ok(Self(*bytes))
    }

    /// Encodes this verifying key as 64 lowercase hexadecimal characters.
    pub fn to_hex(&self) -> String {
        encode_hex(&self.0)
    }

    /// Verifies an RFC 8032 Ed25519 `signature_hex` (128 hex chars) over `message`.
    pub fn verify_hex(&self, message: &[u8], signature_hex: &str) -> Result<(), CryptoError> {
        let sig = decode_hex_fixed::<64>(signature_hex)?;
        self.verify_bytes(message, &sig)
    }

    /// Verifies an RFC 8032 Ed25519 64-byte `signature` over `message`.
    pub fn verify_bytes(&self, message: &[u8], signature: &[u8; 64]) -> Result<(), CryptoError> {
        let r_bytes: [u8; 32] = signature[..32]
            .try_into()
            .map_err(|_| CryptoError::InvalidEncoding)?;
        let s_bytes: [u8; 32] = signature[32..]
            .try_into()
            .map_err(|_| CryptoError::InvalidEncoding)?;

        // Reject non-canonical S >= L to prevent signature malleability.
        if !is_canonical_scalar(&s_bytes) {
            return Err(CryptoError::InvalidSignature);
        }

        let a_point = unpack_point(&self.0)?;
        if is_small_order_point(&a_point) {
            return Err(CryptoError::InvalidPublicKey);
        }
        let r_point = unpack_point(&r_bytes).map_err(|_| CryptoError::InvalidSignature)?;
        if is_small_order_point(&r_point) {
            return Err(CryptoError::InvalidSignature);
        }

        // h = SHA-512(R || A || M) mod L
        let mut hasher = Sha512::new();
        hasher.update(&r_bytes);
        hasher.update(&self.0);
        hasher.update(message);
        let h_digest = hasher.finalize();
        let h = reduce_scalar_mod_l(&h_digest);

        // Verify [S]B - [h]A == R (equivalently [S]B == R + [h]A).
        let neg_a = negate_point(&a_point);
        let h_neg_a = scalar_mult(&neg_a, &h);
        let s_b = scalar_mult_base(&s_bytes);
        let check_r = add_points(&s_b, &h_neg_a);
        let packed_r = pack_point(&check_r);

        if constant_time_eq_32(&packed_r, &r_bytes) {
            Ok(())
        } else {
            Err(CryptoError::InvalidSignature)
        }
    }
}

/// Errors returned during hexadecimal decoding or Ed25519 verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CryptoError {
    InvalidEncoding,
    InvalidPublicKey,
    InvalidSignature,
}

/// Ephemeral/offline Ed25519 signing helper for simulator fixtures and unit tests.
///
/// Production code only ships and verifies [`VerifyingKey`]s.
#[derive(Clone)]
pub struct EphemeralSigningKey {
    seed: [u8; 32],
    verifying_key: VerifyingKey,
}

impl EphemeralSigningKey {
    /// Derives an Ed25519 keypair from a 32-byte seed according to RFC 8032.
    pub fn from_seed(seed: [u8; 32]) -> Self {
        let mut h = Sha512::digest(&seed);
        h[0] &= 248;
        h[31] &= 127;
        h[31] |= 64;
        let mut scalar = [0u8; 32];
        scalar.copy_from_slice(&h[..32]);
        let a = scalar_mult_base(&scalar);
        let pk = pack_point(&a);
        Self {
            seed,
            verifying_key: VerifyingKey(pk),
        }
    }

    /// Returns the public verifying key corresponding to this signing key.
    pub fn verifying_key(&self) -> VerifyingKey {
        self.verifying_key
    }

    /// Signs `message` using RFC 8032 deterministic Ed25519 and returns 128 lowercase hex chars.
    pub fn sign_hex(&self, message: &[u8]) -> String {
        encode_hex(&self.sign_bytes(message))
    }

    /// Signs `message` using RFC 8032 deterministic Ed25519.
    pub fn sign_bytes(&self, message: &[u8]) -> [u8; 64] {
        let h = Sha512::digest(&self.seed);
        let mut a_scalar = [0u8; 32];
        a_scalar.copy_from_slice(&h[..32]);
        a_scalar[0] &= 248;
        a_scalar[31] &= 127;
        a_scalar[31] |= 64;

        let mut r_hasher = Sha512::new();
        r_hasher.update(&h[32..64]);
        r_hasher.update(message);
        let r_digest = r_hasher.finalize();
        let r_scalar = reduce_scalar_mod_l(&r_digest);

        let r_point = scalar_mult_base(&r_scalar);
        let r_bytes = pack_point(&r_point);

        let mut k_hasher = Sha512::new();
        k_hasher.update(&r_bytes);
        k_hasher.update(&self.verifying_key.0);
        k_hasher.update(message);
        let k_digest = k_hasher.finalize();
        let k_scalar = reduce_scalar_mod_l(&k_digest);

        let s_bytes = scalar_mul_add_mod_l(&k_scalar, &a_scalar, &r_scalar);

        let mut sig = [0u8; 64];
        sig[..32].copy_from_slice(&r_bytes);
        sig[32..].copy_from_slice(&s_bytes);
        sig
    }
}

/// Encodes bytes as lowercase hexadecimal.
pub fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn decode_hex_fixed<const N: usize>(hex: &str) -> Result<[u8; N], CryptoError> {
    let bytes = hex.as_bytes();
    if bytes.len() != N * 2 {
        return Err(CryptoError::InvalidEncoding);
    }
    let mut out = [0u8; N];
    for (i, &[hi_b, lo_b]) in bytes.as_chunks::<2>().0.iter().enumerate() {
        let hi = hex_nibble(hi_b)?;
        let lo = hex_nibble(lo_b)?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, CryptoError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(CryptoError::InvalidEncoding),
    }
}

fn constant_time_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

// ============================================================================
// Curve25519 / Ed25519 field and extended-coordinate group arithmetic
// ============================================================================

type Fe = [i64; 16];

const FE_ZERO: Fe = [0; 16];
const FE_ONE: Fe = [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

// d = -121665 / 121666 mod (2^255 - 19)
const ED_D: Fe = [
    0x78a3, 0x1359, 0x4dca, 0x75eb, 0xd8ab, 0x4141, 0x0a4d, 0x0070, 0xe898, 0x7779, 0x4079, 0x8cc7,
    0xfe73, 0x2b6f, 0x6cee, 0x5203,
];

// 2 * d mod (2^255 - 19)
const ED_D2: Fe = [
    0xf159, 0x26b2, 0x9b94, 0xebd6, 0xb156, 0x8283, 0x149a, 0x00e0, 0xd130, 0xeef3, 0x80f2, 0x198e,
    0xfce7, 0x56df, 0xd9dc, 0x2406,
];

// Base point B = (X, Y)
const BASE_X: Fe = [
    0xd51a, 0x8f25, 0x2d60, 0xc956, 0xa7b2, 0x9525, 0xc760, 0x692c, 0xdc5c, 0xfdd6, 0xe231, 0xc0a4,
    0x53fe, 0xcd6e, 0x36d3, 0x2169,
];
const BASE_Y: Fe = [
    0x6658, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666,
    0x6666, 0x6666, 0x6666, 0x6666,
];

// sqrt(-1) = 2^((p-1)/4) mod p
const SQRT_M1: Fe = [
    0xa0b0, 0x4a0e, 0x1b27, 0xc4ee, 0xe478, 0xad2f, 0x1806, 0x2f43, 0xd7a7, 0x3dfb, 0x0099, 0x2b4d,
    0xdf0b, 0x4fc1, 0x2480, 0x2b83,
];

// Group order L in little-endian bytes:
// 2^252 + 27742317777372353535851937790883648493
const L_BYTES: [u8; 32] = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
];

#[derive(Clone, Copy)]
struct Point {
    x: Fe,
    y: Fe,
    z: Fe,
    t: Fe,
}

fn fe_add(a: &Fe, b: &Fe) -> Fe {
    let mut o = [0i64; 16];
    for i in 0..16 {
        o[i] = a[i] + b[i];
    }
    o
}

fn fe_sub(a: &Fe, b: &Fe) -> Fe {
    let mut o = [0i64; 16];
    for i in 0..16 {
        o[i] = a[i] - b[i];
    }
    o
}

fn fe_neg(a: &Fe) -> Fe {
    fe_sub(&FE_ZERO, a)
}

fn fe_carry(o: &mut Fe) {
    for i in 0..16 {
        o[i] += 1 << 16;
        let c = o[i] >> 16;
        let carry_val = c - 1;
        if i == 15 {
            o[0] += carry_val * 38;
        } else {
            o[i + 1] += carry_val;
        }
        o[i] -= c << 16;
    }
}

fn fe_mul(a: &Fe, b: &Fe) -> Fe {
    let mut t = [0i64; 31];
    for i in 0..16 {
        for j in 0..16 {
            t[i + j] += a[i] * b[j];
        }
    }
    for i in 0..15 {
        t[i] += 38 * t[i + 16];
    }
    let mut o = [0i64; 16];
    o.copy_from_slice(&t[..16]);
    fe_carry(&mut o);
    fe_carry(&mut o);
    o
}

fn fe_sq(a: &Fe) -> Fe {
    fe_mul(a, a)
}

fn fe_cswap(p: &mut Fe, q: &mut Fe, b: i64) {
    let c = !(b - 1);
    for i in 0..16 {
        let t = c & (p[i] ^ q[i]);
        p[i] ^= t;
        q[i] ^= t;
    }
}

fn fe_pack(n: &Fe) -> [u8; 32] {
    let mut t = *n;
    fe_carry(&mut t);
    fe_carry(&mut t);
    fe_carry(&mut t);

    let mut m = [0i64; 16];
    for _ in 0..2 {
        m[0] = t[0] - 0xffed;
        for i in 1..15 {
            m[i] = t[i] - 0xffff - ((m[i - 1] >> 16) & 1);
            m[i - 1] &= 0xffff;
        }
        m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
        let b = (m[15] >> 16) & 1;
        m[14] &= 0xffff;
        fe_cswap(&mut t, &mut m, 1 - b);
    }

    let mut out = [0u8; 32];
    for i in 0..16 {
        out[2 * i] = (t[i] & 0xff) as u8;
        out[2 * i + 1] = (t[i] >> 8) as u8;
    }
    out
}

fn fe_unpack(bytes: &[u8; 32]) -> Fe {
    let mut o = [0i64; 16];
    for i in 0..16 {
        o[i] = i64::from(bytes[2 * i]) + (i64::from(bytes[2 * i + 1]) << 8);
    }
    o[15] &= 0x7fff;
    o
}

fn fe_inv(i: &Fe) -> Fe {
    let mut c = *i;
    for a in (0..=253).rev() {
        c = fe_sq(&c);
        if a != 2 && a != 4 {
            c = fe_mul(&c, i);
        }
    }
    c
}

fn fe_pow2523(i: &Fe) -> Fe {
    let mut c = *i;
    for a in (0..=250).rev() {
        c = fe_sq(&c);
        if a != 1 {
            c = fe_mul(&c, i);
        }
    }
    c
}

fn parity_bit(x: &Fe) -> u8 {
    let packed = fe_pack(x);
    packed[0] & 1
}

fn is_canonical_fe_bytes(bytes_with_sign: &[u8; 32]) -> bool {
    let mut y_bytes = *bytes_with_sign;
    y_bytes[31] &= 0x7f;
    let y = fe_unpack(&y_bytes);
    let repacked = fe_pack(&y);
    constant_time_eq_32(&y_bytes, &repacked)
}

fn unpack_point(bytes: &[u8; 32]) -> Result<Point, CryptoError> {
    if !is_canonical_fe_bytes(bytes) {
        return Err(CryptoError::InvalidPublicKey);
    }

    let y = fe_unpack(bytes);
    let mut num = fe_sq(&y);
    let mut den = fe_mul(&num, &ED_D);
    num = fe_sub(&num, &FE_ONE);
    den = fe_add(&den, &FE_ONE);

    let den2 = fe_sq(&den);
    let den3 = fe_mul(&den2, &den);
    let d3 = fe_mul(&num, &den3); // num * den^3
    let d7 = fe_mul(&d3, &fe_sq(&den2)); // num * den^7
    let mut x = fe_mul(&fe_pow2523(&d7), &d3);

    let chk = fe_mul(&fe_sq(&x), &den);
    let packed_chk = fe_pack(&chk);
    let packed_num = fe_pack(&num);
    if !constant_time_eq_32(&packed_chk, &packed_num) {
        x = fe_mul(&x, &SQRT_M1);
        let chk2 = fe_mul(&fe_sq(&x), &den);
        let packed_chk2 = fe_pack(&chk2);
        if !constant_time_eq_32(&packed_chk2, &packed_num) {
            return Err(CryptoError::InvalidPublicKey);
        }
    }

    let sign_bit = (bytes[31] >> 7) & 1;
    let packed_x = fe_pack(&x);
    if packed_x == [0u8; 32] && sign_bit == 1 {
        return Err(CryptoError::InvalidPublicKey);
    }
    if (packed_x[0] & 1) != sign_bit {
        x = fe_neg(&x);
    }

    Ok(Point {
        x,
        y,
        z: FE_ONE,
        t: fe_mul(&x, &y),
    })
}

fn pack_point(p: &Point) -> [u8; 32] {
    let zi = fe_inv(&p.z);
    let tx = fe_mul(&p.x, &zi);
    let ty = fe_mul(&p.y, &zi);
    let mut out = fe_pack(&ty);
    out[31] ^= parity_bit(&tx) << 7;
    out
}

fn point_identity() -> Point {
    Point {
        x: FE_ZERO,
        y: FE_ONE,
        z: FE_ONE,
        t: FE_ZERO,
    }
}

fn point_base() -> Point {
    Point {
        x: BASE_X,
        y: BASE_Y,
        z: FE_ONE,
        t: fe_mul(&BASE_X, &BASE_Y),
    }
}

fn negate_point(p: &Point) -> Point {
    Point {
        x: fe_neg(&p.x),
        y: p.y,
        z: p.z,
        t: fe_neg(&p.t),
    }
}

fn add_points(p: &Point, q: &Point) -> Point {
    let a = fe_mul(&fe_sub(&p.y, &p.x), &fe_sub(&q.y, &q.x));
    let b = fe_mul(&fe_add(&p.y, &p.x), &fe_add(&q.y, &q.x));
    let c = fe_mul(&fe_mul(&p.t, &q.t), &ED_D2);
    let d = fe_mul(&fe_add(&p.z, &p.z), &q.z);
    let e = fe_sub(&b, &a);
    let f = fe_sub(&d, &c);
    let g = fe_add(&d, &c);
    let h = fe_add(&b, &a);

    Point {
        x: fe_mul(&e, &f),
        y: fe_mul(&h, &g),
        z: fe_mul(&g, &f),
        t: fe_mul(&e, &h),
    }
}

fn is_small_order_point(p: &Point) -> bool {
    let p2 = add_points(p, p);
    let p4 = add_points(&p2, &p2);
    let p8 = add_points(&p4, &p4);
    let mut id_bytes = [0u8; 32];
    id_bytes[0] = 1;
    constant_time_eq_32(&pack_point(&p8), &id_bytes)
}

fn cswap_point(p: &mut Point, q: &mut Point, bit: i64) {
    fe_cswap(&mut p.x, &mut q.x, bit);
    fe_cswap(&mut p.y, &mut q.y, bit);
    fe_cswap(&mut p.z, &mut q.z, bit);
    fe_cswap(&mut p.t, &mut q.t, bit);
}

fn scalar_mult(q: &Point, s: &[u8; 32]) -> Point {
    let mut p = point_identity();
    let mut q_acc = *q;
    for i in (0..=255).rev() {
        let bit = i64::from((s[i >> 3] >> (i & 7)) & 1);
        cswap_point(&mut p, &mut q_acc, bit);
        q_acc = add_points(&p, &q_acc);
        p = add_points(&p, &p);
        cswap_point(&mut p, &mut q_acc, bit);
    }
    p
}

fn scalar_mult_base(s: &[u8; 32]) -> Point {
    scalar_mult(&point_base(), s)
}

// ============================================================================
// Group order L scalar arithmetic
// ============================================================================

fn is_canonical_scalar(s: &[u8; 32]) -> bool {
    // Compare little-endian unsigned 256-bit integer s < L_BYTES from MSB to LSB.
    for i in (0..32).rev() {
        if s[i] < L_BYTES[i] {
            return true;
        }
        if s[i] > L_BYTES[i] {
            return false;
        }
    }
    false
}

fn mod_l(x: &mut [i64; 64]) -> [u8; 32] {
    for i in (32..=63).rev() {
        let mut carry: i64 = 0;
        let xi = x[i];
        for j in (i - 32)..(i - 12) {
            x[j] += carry - 16 * xi * i64::from(L_BYTES[j - (i - 32)]);
            carry = (x[j] + 128) >> 8;
            x[j] -= carry << 8;
        }
        x[i - 12] += carry;
        x[i] = 0;
    }

    let mut carry: i64 = 0;
    let q_high = x[31] >> 4;
    for j in 0..32 {
        x[j] += carry - q_high * i64::from(L_BYTES[j]);
        carry = x[j] >> 8;
        x[j] &= 255;
    }
    for j in 0..32 {
        x[j] -= carry * i64::from(L_BYTES[j]);
    }
    let mut out = [0u8; 32];
    for j in 0..32 {
        x[j + 1] += x[j] >> 8;
        out[j] = (x[j] & 255) as u8;
    }
    out
}

fn reduce_scalar_mod_l(digest: &[u8; 64]) -> [u8; 32] {
    let mut x = [0i64; 64];
    for i in 0..64 {
        x[i] = i64::from(digest[i]);
    }
    mod_l(&mut x)
}

fn scalar_mul_add_mod_l(k: &[u8; 32], a: &[u8; 32], r: &[u8; 32]) -> [u8; 32] {
    let mut x = [0i64; 64];
    for i in 0..32 {
        x[i] = i64::from(r[i]);
    }
    for i in 0..32 {
        for j in 0..32 {
            x[i + j] += i64::from(k[i]) * i64::from(a[j]);
        }
    }
    mod_l(&mut x)
}

// ============================================================================
// FIPS 180-4 SHA-512
// ============================================================================

const SHA512_IV: [u64; 8] = [
    0x6a09_e667_f3bc_c908,
    0xbb67_ae85_84ca_a73b,
    0x3c6e_f372_fe94_f82b,
    0xa54f_f53a_5f1d_36f1,
    0x510e_527f_ade6_82d1,
    0x9b05_688c_2b3e_6c1f,
    0x1f83_d9ab_fb41_bd6b,
    0x5be0_cd19_137e_2179,
];

const SHA512_K: [u64; 80] = [
    0x428a_2f98_d728_ae22,
    0x7137_4491_23ef_65cd,
    0xb5c0_fbcf_ec4d_3b2f,
    0xe9b5_dba5_8189_dbbc,
    0x3956_c25b_f348_b538,
    0x59f1_11f1_b605_d019,
    0x923f_82a4_af19_4f9b,
    0xab1c_5ed5_da6d_8118,
    0xd807_aa98_a303_0242,
    0x1283_5b01_4570_6fbe,
    0x2431_85be_4ee4_b28c,
    0x550c_7dc3_d5ff_b4e2,
    0x72be_5d74_f27b_896f,
    0x80de_b1fe_3b16_96b1,
    0x9bdc_06a7_25c7_1235,
    0xc19b_f174_cf69_2694,
    0xe49b_69c1_9ef1_4ad2,
    0xefbe_4786_384f_25e3,
    0x0fc1_9dc6_8b8c_d5b5,
    0x240c_a1cc_77ac_9c65,
    0x2de9_2c6f_592b_0275,
    0x4a74_84aa_6ea6_e483,
    0x5cb0_a9dc_bd41_fbd4,
    0x76f9_88da_8311_53b5,
    0x983e_5152_ee66_dfab,
    0xa831_c66d_2db4_3210,
    0xb003_27c8_98fb_213f,
    0xbf59_7fc7_beef_0ee4,
    0xc6e0_0bf3_3da8_8fc2,
    0xd5a7_9147_930a_a725,
    0x06ca_6351_e003_826f,
    0x1429_2967_0a0e_6e70,
    0x27b7_0a85_46d2_2ffc,
    0x2e1b_2138_5c26_c926,
    0x4d2c_6dfc_5ac4_2aed,
    0x5338_0d13_9d95_b3df,
    0x650a_7354_8baf_63de,
    0x766a_0abb_3c77_b2a8,
    0x81c2_c92e_47ed_aee6,
    0x9272_2c85_1482_353b,
    0xa2bf_e8a1_4cf1_0364,
    0xa81a_664b_bc42_3001,
    0xc24b_8b70_d0f8_9791,
    0xc76c_51a3_0654_be30,
    0xd192_e819_d6ef_5218,
    0xd699_0624_5565_a910,
    0xf40e_3585_5771_202a,
    0x106a_a070_32bb_d1b8,
    0x19a4_c116_b8d2_d0c8,
    0x1e37_6c08_5141_ab53,
    0x2748_774c_df8e_eb99,
    0x34b0_bcb5_e19b_48a8,
    0x391c_0cb3_c5c9_5a63,
    0x4ed8_aa4a_e341_8acb,
    0x5b9c_ca4f_7763_e373,
    0x682e_6ff3_d6b2_b8a3,
    0x748f_82ee_5def_b2fc,
    0x78a5_636f_4317_2f60,
    0x84c8_7814_a1f0_ab72,
    0x8cc7_0208_1a64_39ec,
    0x90be_fffa_2363_1e28,
    0xa450_6ceb_de82_bde9,
    0xbef9_a3f7_b2c6_7915,
    0xc671_78f2_e372_532b,
    0xca27_3ece_ea26_619c,
    0xd186_b8c7_21c0_c207,
    0xeada_7dd6_cde0_eb1e,
    0xf57d_4f7f_ee6e_d178,
    0x06f0_67aa_7217_6fba,
    0x0a63_7dc5_a2c8_98a6,
    0x113f_9804_bef9_0dae,
    0x1b71_0b35_131c_471b,
    0x28db_77f5_2304_7d84,
    0x32ca_ab7b_40c7_2493,
    0x3c9e_be0a_15c9_bebc,
    0x431d_67c4_9c10_0d4c,
    0x4cc5_d4be_cb3e_42b6,
    0x597f_299c_fc65_7e2a,
    0x5fcb_6fab_3ad6_faec,
    0x6c44_198c_4a47_5817,
];

struct Sha512 {
    state: [u64; 8],
    buffer: [u8; 128],
    buf_len: usize,
    total_bytes: u128,
}

impl Sha512 {
    fn new() -> Self {
        Self {
            state: SHA512_IV,
            buffer: [0u8; 128],
            buf_len: 0,
            total_bytes: 0,
        }
    }

    fn digest(data: &[u8]) -> [u8; 64] {
        let mut hasher = Self::new();
        hasher.update(data);
        hasher.finalize()
    }

    fn update(&mut self, data: &[u8]) {
        self.total_bytes = self.total_bytes.saturating_add(data.len() as u128);
        let mut idx = 0;

        if self.buf_len > 0 {
            let take = (128 - self.buf_len).min(data.len());
            self.buffer[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            idx += take;
            if self.buf_len == 128 {
                let block = self.buffer;
                compress_sha512(&mut self.state, &block);
                self.buf_len = 0;
            }
        }

        while idx + 128 <= data.len() {
            let mut block = [0u8; 128];
            block.copy_from_slice(&data[idx..idx + 128]);
            compress_sha512(&mut self.state, &block);
            idx += 128;
        }

        if idx < data.len() {
            let rem = data.len() - idx;
            self.buffer[..rem].copy_from_slice(&data[idx..]);
            self.buf_len = rem;
        }
    }

    fn finalize(mut self) -> [u8; 64] {
        let total_bits = self.total_bytes.saturating_mul(8);
        self.buffer[self.buf_len] = 0x80;
        self.buf_len += 1;

        if self.buf_len > 112 {
            self.buffer[self.buf_len..128].fill(0);
            let block = self.buffer;
            compress_sha512(&mut self.state, &block);
            self.buffer.fill(0);
        } else {
            self.buffer[self.buf_len..112].fill(0);
        }

        self.buffer[112..128].copy_from_slice(&total_bits.to_be_bytes());
        let block = self.buffer;
        compress_sha512(&mut self.state, &block);

        let mut out = [0u8; 64];
        for (i, word) in self.state.iter().enumerate() {
            out[i * 8..(i + 1) * 8].copy_from_slice(&word.to_be_bytes());
        }
        out
    }
}

fn compress_sha512(state: &mut [u64; 8], block: &[u8; 128]) {
    let mut w = [0u64; 80];
    for (i, word) in w.iter_mut().take(16).enumerate() {
        let mut chunk = [0u8; 8];
        chunk.copy_from_slice(&block[i * 8..(i + 1) * 8]);
        *word = u64::from_be_bytes(chunk);
    }
    for i in 16..80 {
        let s0 = w[i - 15].rotate_right(1) ^ w[i - 15].rotate_right(8) ^ (w[i - 15] >> 7);
        let s1 = w[i - 2].rotate_right(19) ^ w[i - 2].rotate_right(61) ^ (w[i - 2] >> 6);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }

    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;

    for i in 0..80 {
        let s1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
        let ch = (e & f) ^ ((!e) & g);
        let temp1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(SHA512_K[i])
            .wrapping_add(w[i]);
        let s0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let temp2 = s0.wrapping_add(maj);

        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(temp1);
        d = c;
        c = b;
        b = a;
        a = temp1.wrapping_add(temp2);
    }

    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
    state[5] = state[5].wrapping_add(f);
    state[6] = state[6].wrapping_add(g);
    state[7] = state[7].wrapping_add(h);
}

#[cfg(test)]
mod tests {
    use super::{encode_hex, CryptoError, EphemeralSigningKey, Sha512, VerifyingKey, L_BYTES};

    fn words_to_32(words: [u64; 4]) -> [u8; 32] {
        let mut out = [0u8; 32];
        for (i, w) in words.iter().enumerate() {
            out[i * 8..(i + 1) * 8].copy_from_slice(&w.to_be_bytes());
        }
        out
    }

    #[test]
    fn sha512_matches_nist_abc_vector() {
        let digest = Sha512::digest(b"abc");
        let hex = encode_hex(&digest);
        assert_eq!(
            hex,
            concat!(
                "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a",
                "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
            )
        );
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
        sig[32..].copy_from_slice(&L_BYTES);
        assert_eq!(
            vk.verify_bytes(msg, &sig),
            Err(CryptoError::InvalidSignature)
        );

        assert_eq!(
            VerifyingKey::from_hex("not-hex"),
            Err(CryptoError::InvalidEncoding)
        );

        // Small-order points (identity [1, 0..0] and order-2 point) must be rejected
        // both as public keys A and as signature commitments R (cofactor-8 defense).
        let mut id_bytes = [0u8; 32];
        id_bytes[0] = 1;
        assert_eq!(
            VerifyingKey::from_bytes(&id_bytes),
            Err(CryptoError::InvalidPublicKey)
        );
        let id_vk = VerifyingKey(id_bytes);
        let mut forged_id_sig = [0u8; 64];
        forged_id_sig[..32].copy_from_slice(&id_bytes);
        assert_eq!(
            id_vk.verify_bytes(msg, &forged_id_sig),
            Err(CryptoError::InvalidPublicKey)
        );

        // Canonical order-2 torsion point: x=0, y=-1 = p-1 -> [0xec, 0xff..0xff, 0x7f]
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
