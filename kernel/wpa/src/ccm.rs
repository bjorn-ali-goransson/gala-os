//! CCM (RFC 3610) with AES-128: CBC-MAC over the header and the data,
//! then counter mode, in place. The MIC length M and the length field's
//! size L are the caller's: M is the tag's length (4 to 16, even), L is
//! 15 minus the nonce's length (2 to 8). CCMP (802.11-2020 12.5.3) is
//! CCM with M = 8 and L = 2 ([`crate::ccmp`]).

use crate::crypto::{Aes, ct_eq};
use aes::Aes128;
use aes::cipher::KeyInit;
use aes::cipher::generic_array::GenericArray;

/// Why CCM refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CcmError {
    /// A nonce, tag, header or data length RFC 3610 does not allow (or a
    /// header of 0xff00 octets or more, whose longer length encodings
    /// nothing here needs).
    Parameters,
    /// The MIC does not match: the data is not decrypted.
    Mic,
}

struct Ccm<'a> {
    aes: Aes,
    nonce: &'a [u8],
    l: usize,
}

impl<'a> Ccm<'a> {
    fn new(
        key: &[u8; 16],
        nonce: &'a [u8],
        m: usize,
        data: usize,
        aad: usize,
    ) -> Result<Self, CcmError> {
        let l = 15usize.wrapping_sub(nonce.len());
        let fits = l >= 8 || (data as u64) < 1u64 << (8 * l);
        if !(2..=8).contains(&l)
            || !(4..=16).contains(&m)
            || !m.is_multiple_of(2)
            || !fits
            || aad >= 0xff00
        {
            return Err(CcmError::Parameters);
        }
        let aes = Aes::A128(Aes128::new(GenericArray::from_slice(key)));
        Ok(Ccm { aes, nonce, l })
    }

    /// The counter block A_i (RFC 3610 2.3): flags L-1, the nonce, i.
    fn counter(&self, i: u64) -> [u8; 16] {
        let mut a = [0u8; 16];
        a[0] = (self.l - 1) as u8;
        a[1..1 + self.nonce.len()].copy_from_slice(self.nonce);
        a[16 - self.l..].copy_from_slice(&i.to_be_bytes()[8 - self.l..]);
        self.aes.encrypt(&mut a);
        a
    }

    /// The CBC-MAC (RFC 3610 2.2): T is its first M octets.
    fn mac(&self, aad: &[u8], data: &[u8], m: usize) -> [u8; 16] {
        let mut x = [0u8; 16];
        x[0] = (u8::from(!aad.is_empty()) << 6) | (((m - 2) / 2) as u8) << 3 | (self.l - 1) as u8;
        x[1..1 + self.nonce.len()].copy_from_slice(self.nonce);
        x[16 - self.l..].copy_from_slice(&(data.len() as u64).to_be_bytes()[8 - self.l..]);
        self.aes.encrypt(&mut x);
        let mut absorb = |bytes: &[u8], first: &[u8]| {
            // `first` then `bytes`, zero-padded to whole blocks.
            let total = first.len() + bytes.len();
            for block in 0..total.div_ceil(16) {
                for (k, x) in x.iter_mut().enumerate() {
                    let at = 16 * block + k;
                    *x ^= if at < first.len() {
                        first[at]
                    } else {
                        bytes.get(at - first.len()).copied().unwrap_or(0)
                    };
                }
                self.aes.encrypt(&mut x);
            }
        };
        if !aad.is_empty() {
            absorb(aad, &(aad.len() as u16).to_be_bytes());
        }
        absorb(data, &[]);
        x
    }

    fn ctr(&self, data: &mut [u8]) {
        for (i, block) in data.chunks_mut(16).enumerate() {
            let s = self.counter(i as u64 + 1);
            for (d, s) in block.iter_mut().zip(s.iter()) {
                *d ^= s;
            }
        }
    }
}

/// Encrypts `data` in place and writes the MIC (`tag.len()` octets).
pub fn seal(
    key: &[u8; 16],
    nonce: &[u8],
    aad: &[u8],
    data: &mut [u8],
    tag: &mut [u8],
) -> Result<(), CcmError> {
    let ccm = Ccm::new(key, nonce, tag.len(), data.len(), aad.len())?;
    let t = ccm.mac(aad, data, tag.len());
    let s0 = ccm.counter(0);
    for (i, u) in tag.iter_mut().enumerate() {
        *u = t[i] ^ s0[i];
    }
    ccm.ctr(data);
    Ok(())
}

/// Decrypts `data` in place and checks the MIC; on [`CcmError::Mic`]
/// `data` is zeroed, so no unauthenticated plaintext is left behind.
pub fn open(
    key: &[u8; 16],
    nonce: &[u8],
    aad: &[u8],
    data: &mut [u8],
    tag: &[u8],
) -> Result<(), CcmError> {
    let ccm = Ccm::new(key, nonce, tag.len(), data.len(), aad.len())?;
    ccm.ctr(data);
    let t = ccm.mac(aad, data, tag.len());
    let s0 = ccm.counter(0);
    let mut want = [0u8; 16];
    for i in 0..tag.len() {
        want[i] = t[i] ^ s0[i];
    }
    if !ct_eq(&want[..tag.len()], tag) {
        data.fill(0);
        return Err(CcmError::Mic);
    }
    Ok(())
}
