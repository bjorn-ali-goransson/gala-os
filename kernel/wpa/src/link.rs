//! The keys of an association in use on the air: a pairwise key with its
//! transmit PN and receive replay counters, a group key likewise
//! (12.5.3), both wiped when dropped. Both ends of a link (the MLME's
//! station and the simulated access point) protect and unprotect frames
//! through these.

use crate::ccmp::{self, CcmpError, Decrypted, ReplayCounters};
use zeroize::Zeroize;

/// A CCMP-128 key in use: the temporal key, the Key ID it is used under,
/// the next PN to send with and the receive replay counters.
#[derive(Clone)]
pub struct CcmpKey {
    tk: [u8; 16],
    pub key_id: u8,
    /// The last PN sent (the next frame takes `tx_pn + 1`).
    pub tx_pn: u64,
    pub rx: ReplayCounters,
}

impl core::fmt::Debug for CcmpKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CcmpKey")
            .field("key_id", &self.key_id)
            .field("tx_pn", &self.tx_pn)
            .finish_non_exhaustive()
    }
}

impl Drop for CcmpKey {
    fn drop(&mut self) {
        self.tk.zeroize();
    }
}

impl CcmpKey {
    /// A key under `key_id` whose receive counters start at `rx` (a
    /// pairwise key's at 0, a group key's at its Key RSC).
    pub fn new(tk: &[u8], key_id: u8, rx: ReplayCounters) -> Option<CcmpKey> {
        let tk: [u8; 16] = tk.try_into().ok()?;
        Some(CcmpKey { tk, key_id, tx_pn: 0, rx })
    }

    /// The same temporal key (compared in constant time).
    pub fn same(&self, tk: &[u8]) -> bool {
        crate::crypto::ct_eq(&self.tk, tk)
    }

    /// Protects `frame` (a MAC header with Protected clear and its body)
    /// into `out` with the next PN; the protected MPDU's length.
    pub fn protect(&mut self, frame: &[u8], out: &mut [u8]) -> Result<usize, CcmpError> {
        let h = crate::frame::parse_header(frame).ok_or(CcmpError::Short)?;
        let pn = self.tx_pn + 1;
        let n = ccmp::encrypt(&self.tk, &frame[..h.len], pn, self.key_id, &frame[h.len..], out)?;
        self.tx_pn = pn;
        Ok(n)
    }

    /// Unprotects a received MPDU into `out` with the replay check
    /// (12.5.3.4.4).
    pub fn unprotect(&mut self, mpdu: &[u8], out: &mut [u8]) -> Result<Decrypted, CcmpError> {
        ccmp::decrypt_checked(&self.tk, &mut self.rx, mpdu, out)
    }
}
