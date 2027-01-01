//! The cipher suite's pieces: TLS 1.2's PRF with SHA-256 (RFC 5246
//! section 5), the key block (section 6.3), and AES-128-GCM records
//! (RFC 5288, RFC 6347 section 4.1.2.1).

use aes_gcm::aead::AeadInPlace;
use aes_gcm::{Aes128Gcm, KeyInit, Nonce, Tag};
use alloc::vec::Vec;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

type HmacSha256 = Hmac<Sha256>;

fn hmac(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut m = <HmacSha256 as Mac>::new_from_slice(key).expect("HMAC takes any key");
    for p in parts {
        m.update(p);
    }
    m.finalize().into_bytes().into()
}

/// PRF(secret, label, seed) = P_SHA256(secret, label + seed), `out.len()`
/// bytes.
pub fn prf(secret: &[u8], label: &[u8], seed: &[u8], out: &mut [u8]) {
    let mut a = hmac(secret, &[label, seed]);
    let mut at = 0;
    while at < out.len() {
        let block = hmac(secret, &[&a, label, seed]);
        let n = (out.len() - at).min(32);
        out[at..at + n].copy_from_slice(&block[..n]);
        at += n;
        a = hmac(secret, &[&a]);
    }
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

/// One direction's record protection: its key, its implicit nonce half
/// (the write IV, 4 bytes) and, for the sender, its next sequence number.
pub struct Direction {
    cipher: Aes128Gcm,
    salt: [u8; 4],
}

/// The keys of both directions, from the master secret (RFC 5246
/// section 6.3: client_write_key, server_write_key, client_write_IV,
/// server_write_IV, in that order, for an AEAD suite without MAC keys).
pub struct Keys {
    pub client: Direction,
    pub server: Direction,
}

impl Keys {
    pub fn derive(master: &[u8; 48], client_random: &[u8; 32], server_random: &[u8; 32]) -> Keys {
        let mut seed = [0u8; 64];
        seed[..32].copy_from_slice(server_random);
        seed[32..].copy_from_slice(client_random);
        let mut block = [0u8; 40];
        prf(master, b"key expansion", &seed, &mut block);
        let dir = |key: &[u8], iv: &[u8]| Direction {
            cipher: Aes128Gcm::new_from_slice(key).expect("16-byte key"),
            salt: iv.try_into().expect("4-byte IV"),
        };
        Keys {
            client: dir(&block[0..16], &block[32..36]),
            server: dir(&block[16..32], &block[36..40]),
        }
    }
}

/// The additional data of a record (RFC 6347 section 4.1.2.1 with RFC
/// 5246 section 6.2.3.3): epoch and sequence number, type, version,
/// the plaintext's length.
fn aad(epoch_seq: u64, content: u8, length: usize) -> [u8; 13] {
    let mut a = [0u8; 13];
    a[..8].copy_from_slice(&epoch_seq.to_be_bytes());
    a[8] = content;
    a[9] = 0xfe;
    a[10] = 0xfd;
    a[11..].copy_from_slice(&(length as u16).to_be_bytes());
    a
}

impl Direction {
    /// The record's payload for `plain`: the explicit nonce (the epoch and
    /// sequence number, unique per key), the ciphertext and the tag.
    pub fn seal(&self, epoch_seq: u64, content: u8, plain: &[u8]) -> Vec<u8> {
        let explicit = epoch_seq.to_be_bytes();
        let mut nonce = [0u8; 12];
        nonce[..4].copy_from_slice(&self.salt);
        nonce[4..].copy_from_slice(&explicit);
        let mut out = Vec::with_capacity(8 + plain.len() + 16);
        out.extend_from_slice(&explicit);
        out.extend_from_slice(plain);
        let tag = self
            .cipher
            .encrypt_in_place_detached(
                Nonce::from_slice(&nonce),
                &aad(epoch_seq, content, plain.len()),
                &mut out[8..],
            )
            .expect("a record is far below GCM's limit");
        out.extend_from_slice(&tag);
        out
    }

    /// The plaintext of a record's payload, or None if it does not
    /// authenticate.
    pub fn open(&self, epoch_seq: u64, content: u8, payload: &[u8]) -> Option<Vec<u8>> {
        if payload.len() < 8 + 16 {
            return None;
        }
        let mut nonce = [0u8; 12];
        nonce[..4].copy_from_slice(&self.salt);
        nonce[4..].copy_from_slice(&payload[..8]);
        let body = &payload[8..payload.len() - 16];
        let tag = Tag::from_slice(&payload[payload.len() - 16..]);
        let mut out = body.to_vec();
        self.cipher
            .decrypt_in_place_detached(
                Nonce::from_slice(&nonce),
                &aad(epoch_seq, content, body.len()),
                &mut out,
                tag,
            )
            .ok()?;
        Some(out)
    }
}

/// The anti-replay window (RFC 6347 section 4.1.2.6): the highest
/// sequence number authenticated and a bitmap of the 64 before it.
#[derive(Default)]
pub struct ReplayWindow {
    top: Option<u64>,
    bits: u64,
}

impl ReplayWindow {
    /// Whether `seq` may be new (checked before decrypting).
    pub fn fresh(&self, seq: u64) -> bool {
        match self.top {
            None => true,
            Some(top) if seq > top => true,
            Some(top) => {
                let back = top - seq;
                back < 64 && self.bits & (1 << back) == 0
            }
        }
    }

    /// Marks `seq` seen (after it authenticated).
    pub fn mark(&mut self, seq: u64) {
        match self.top {
            None => {
                self.top = Some(seq);
                self.bits = 1;
            }
            Some(top) if seq > top => {
                let shift = seq - top;
                self.bits = if shift >= 64 { 0 } else { self.bits << shift };
                self.bits |= 1;
                self.top = Some(seq);
            }
            Some(top) => self.bits |= 1 << (top - seq),
        }
    }
}
