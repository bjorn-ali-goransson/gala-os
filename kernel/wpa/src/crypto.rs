//! The primitives the key hierarchy and EAPOL-Key frames are built from,
//! over the RustCrypto SHA-1, SHA-256, HMAC and AES block functions:
//! - [`pbkdf2_hmac_sha1`]: PBKDF2 (RFC 8018 section 5.2, RFC 6070's
//!   vectors) with HMAC-SHA1, the PSK of IEEE 802.11-2020 J.4.1;
//! - [`prf_sha1`]: the PRF of 802.11-2020 12.7.1.2 (PRF-384, PRF-512);
//! - [`kdf_sha256`]: the KDF of 12.7.1.7.2 with SHA-256;
//! - [`aes_cmac`]: AES-128-CMAC (RFC 4493), the MIC of descriptor
//!   version 3, and over several parts ([`aes_cmac_parts`]), BIP's;
//! - [`aes_key_wrap`] / [`aes_key_unwrap`]: RFC 3394, the Key Data of
//!   messages 3 (12.7.2 j)).

use aes::cipher::generic_array::GenericArray;
use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
use aes::{Aes128, Aes192, Aes256};
use hmac::{Hmac, Mac};
use sha1::Sha1;
use sha2::Sha256;
use zeroize::Zeroize;

/// The SHA-1 output size.
pub const SHA1_LEN: usize = 20;

/// HMAC-SHA1 (RFC 2104) of the concatenation of `parts`.
pub fn hmac_sha1(key: &[u8], parts: &[&[u8]]) -> [u8; SHA1_LEN] {
    // HMAC takes keys of any length: new_from_slice cannot fail.
    let mut m = <Hmac<Sha1> as Mac>::new_from_slice(key).expect("HMAC takes any key length");
    for p in parts {
        m.update(p);
    }
    m.finalize().into_bytes().into()
}

/// HMAC-SHA256 of the concatenation of `parts`.
pub fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut m = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("HMAC takes any key length");
    for p in parts {
        m.update(p);
    }
    m.finalize().into_bytes().into()
}

/// PBKDF2 (RFC 8018 5.2) with HMAC-SHA1 as the PRF: fills `out`.
pub fn pbkdf2_hmac_sha1(password: &[u8], salt: &[u8], iterations: u32, out: &mut [u8]) {
    for (i, chunk) in out.chunks_mut(SHA1_LEN).enumerate() {
        // T_i = U_1 ^ ... ^ U_c, U_1 = PRF(P, S || INT(i)), U_j =
        // PRF(P, U_{j-1}); i counts from 1, big-endian.
        let index = (i as u32 + 1).to_be_bytes();
        let mut u = hmac_sha1(password, &[salt, &index]);
        let mut t = u;
        for _ in 1..iterations {
            u = hmac_sha1(password, &[&u]);
            for (t, u) in t.iter_mut().zip(u.iter()) {
                *t ^= u;
            }
        }
        chunk.copy_from_slice(&t[..chunk.len()]);
        u.zeroize();
        t.zeroize();
    }
}

/// The PRF of 802.11-2020 12.7.1.2: HMAC-SHA1(K, A || 0 || B || i) for
/// i = 0, 1, ... concatenated and truncated to `out`'s length (PRF-384 for
/// a 48-octet `out`).
pub fn prf_sha1(key: &[u8], label: &[u8], data: &[u8], out: &mut [u8]) {
    for (i, chunk) in out.chunks_mut(SHA1_LEN).enumerate() {
        let h = hmac_sha1(key, &[label, &[0], data, &[i as u8]]);
        chunk.copy_from_slice(&h[..chunk.len()]);
    }
}

/// The KDF of 802.11-2020 12.7.1.7.2 with SHA-256: HMAC-SHA256(K, i ||
/// Label || Context || Length) for i = 1, 2, ..., where i and Length (in
/// bits, `out`'s length times 8) are 16-bit little-endian, concatenated
/// and truncated to `out`'s length.
pub fn kdf_sha256(key: &[u8], label: &[u8], context: &[u8], out: &mut [u8]) {
    let bits = ((out.len() * 8) as u16).to_le_bytes();
    for (i, chunk) in out.chunks_mut(32).enumerate() {
        let n = (i as u16 + 1).to_le_bytes();
        let h = hmac_sha256(key, &[&n, label, context, &bits]);
        chunk.copy_from_slice(&h[..chunk.len()]);
    }
}

/// Compares in time independent of where the inputs differ.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |d, (x, y)| d | (x ^ y)) == 0
}

/// AES with a key of 16, 24 or 32 octets.
pub(crate) enum Aes {
    A128(Aes128),
    A192(Aes192),
    A256(Aes256),
}

impl Aes {
    pub(crate) fn new(key: &[u8]) -> Option<Aes> {
        Some(match key.len() {
            16 => Aes::A128(Aes128::new(GenericArray::from_slice(key))),
            24 => Aes::A192(Aes192::new(GenericArray::from_slice(key))),
            32 => Aes::A256(Aes256::new(GenericArray::from_slice(key))),
            _ => return None,
        })
    }

    pub(crate) fn encrypt(&self, block: &mut [u8; 16]) {
        let b = GenericArray::from_mut_slice(block);
        match self {
            Aes::A128(c) => c.encrypt_block(b),
            Aes::A192(c) => c.encrypt_block(b),
            Aes::A256(c) => c.encrypt_block(b),
        }
    }

    fn decrypt(&self, block: &mut [u8; 16]) {
        let b = GenericArray::from_mut_slice(block);
        match self {
            Aes::A128(c) => c.decrypt_block(b),
            Aes::A192(c) => c.decrypt_block(b),
            Aes::A256(c) => c.decrypt_block(b),
        }
    }
}

/// AES-CMAC (RFC 4493) with a 128-bit key.
pub fn aes_cmac(key: &[u8; 16], msg: &[u8]) -> [u8; 16] {
    aes_cmac_parts(key, &[msg])
}

/// AES-CMAC (RFC 4493) with a 128-bit key over the concatenation of
/// `parts`, without copying them into one buffer (BIP's AAD, frame body
/// and zeroed MIC, 12.5.4).
pub fn aes_cmac_parts(key: &[u8; 16], parts: &[&[u8]]) -> [u8; 16] {
    let aes = Aes::A128(Aes128::new(GenericArray::from_slice(key)));
    // Subkeys (RFC 4493 2.3): L = AES(K, 0); K1 = L << 1 (xor Rb if the
    // top bit was set), K2 = K1 << 1 likewise.
    let dbl = |b: [u8; 16]| -> [u8; 16] {
        let mut out = [0u8; 16];
        for i in 0..16 {
            out[i] = b[i] << 1 | if i < 15 { b[i + 1] >> 7 } else { 0 };
        }
        if b[0] & 0x80 != 0 {
            out[15] ^= 0x87;
        }
        out
    };
    let mut l = [0u8; 16];
    aes.encrypt(&mut l);
    let k1 = dbl(l);
    let k2 = dbl(k1);
    // Every block but the last is chained as it fills: a full block is
    // processed only once another octet follows it.
    let mut x = [0u8; 16];
    let mut block = [0u8; 16];
    let mut fill = 0;
    for &b in parts.iter().flat_map(|p| p.iter()) {
        if fill == 16 {
            for (x, m) in x.iter_mut().zip(&block) {
                *x ^= m;
            }
            aes.encrypt(&mut x);
            fill = 0;
        }
        block[fill] = b;
        fill += 1;
    }
    // The last block: a complete one is xored with K1, an incomplete or
    // empty one is padded with 10* and xored with K2.
    let sub = if fill == 16 {
        k1
    } else {
        block[fill] = 0x80;
        block[fill + 1..].fill(0);
        k2
    };
    for i in 0..16 {
        x[i] ^= block[i] ^ sub[i];
    }
    aes.encrypt(&mut x);
    x
}

/// Why a key wrap or unwrap was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WrapError {
    /// The KEK is not 16, 24 or 32 octets.
    KeyLength,
    /// The data is not at least two 64-bit blocks, or the output is not
    /// its length plus (wrap) or minus (unwrap) eight octets.
    Length,
    /// The unwrapped integrity check value is not A6A6A6A6A6A6A6A6.
    Integrity,
}

/// The default initial value (RFC 3394 2.2.3.1).
const IV: [u8; 8] = [0xa6; 8];

/// RFC 3394 2.2.1: wraps `plain` (n 64-bit blocks, n >= 2) into `out`
/// (n + 1 blocks).
pub fn aes_key_wrap(kek: &[u8], plain: &[u8], out: &mut [u8]) -> Result<(), WrapError> {
    let aes = Aes::new(kek).ok_or(WrapError::KeyLength)?;
    if plain.len() < 16 || !plain.len().is_multiple_of(8) || out.len() != plain.len() + 8 {
        return Err(WrapError::Length);
    }
    let n = plain.len() / 8;
    let mut a = IV;
    out[8..].copy_from_slice(plain);
    for j in 0..6 {
        for i in 1..=n {
            let mut b = [0u8; 16];
            b[..8].copy_from_slice(&a);
            b[8..].copy_from_slice(&out[8 * i..8 * i + 8]);
            aes.encrypt(&mut b);
            let t = ((n * j + i) as u64).to_be_bytes();
            for k in 0..8 {
                a[k] = b[k] ^ t[k];
            }
            out[8 * i..8 * i + 8].copy_from_slice(&b[8..]);
        }
    }
    out[..8].copy_from_slice(&a);
    Ok(())
}

/// RFC 3394 2.2.2: unwraps `wrapped` (n + 1 blocks) into `out` (n
/// blocks), and checks the integrity value (2.2.3). On a refusal `out` is
/// zeroed: nothing unauthenticated is left behind.
pub fn aes_key_unwrap(kek: &[u8], wrapped: &[u8], out: &mut [u8]) -> Result<(), WrapError> {
    let aes = Aes::new(kek).ok_or(WrapError::KeyLength)?;
    if wrapped.len() < 24 || !wrapped.len().is_multiple_of(8) || out.len() + 8 != wrapped.len() {
        return Err(WrapError::Length);
    }
    let n = out.len() / 8;
    let mut a = [0u8; 8];
    a.copy_from_slice(&wrapped[..8]);
    out.copy_from_slice(&wrapped[8..]);
    for j in (0..6).rev() {
        for i in (1..=n).rev() {
            let t = ((n * j + i) as u64).to_be_bytes();
            let mut b = [0u8; 16];
            for k in 0..8 {
                b[k] = a[k] ^ t[k];
            }
            b[8..].copy_from_slice(&out[8 * (i - 1)..8 * i]);
            aes.decrypt(&mut b);
            a.copy_from_slice(&b[..8]);
            out[8 * (i - 1)..8 * i].copy_from_slice(&b[8..]);
        }
    }
    if !ct_eq(&a, &IV) {
        out.fill(0);
        return Err(WrapError::Integrity);
    }
    Ok(())
}
