//! BIP-CMAC-128 (802.11-2020 12.5.4): integrity and replay protection of
//! group-addressed robust management frames under the IGTK.
//!
//! - The MMIE (the Management MIC element), the last element of the
//!   frame body: Element ID 76, Length 16, Key ID (2 octets, 4 or 5), IPN
//!   (6 octets), MIC (8 octets), all little-endian.
//! - The AAD: Frame Control with Retry, Power Management and More Data
//!   masked to 0, then A1, A2, A3: 20 octets. Duration, Sequence Control
//!   and an HT Control field are not in it.
//! - MIC = the first 64 bits of AES-128-CMAC(IGTK, AAD || the frame body
//!   with the MMIE's MIC field zero).
//! - The receiver keeps a replay counter per IGTK, the largest IPN
//!   taken ([`ReplayCounter`]); [`verify_checked`] refuses an IPN not
//!   larger than it before the MIC is checked, and moves it only once the
//!   MIC verified. An IGTK's counter starts at the IPN of the KDE that
//!   brought it ([`crate::Igtk::rx_counter`]).
//!
//! Which frames: robust management frames ([`crate::mfp::is_robust`])
//! with a group address in A1. The protected frame is not encrypted and
//! keeps Protected Frame clear.

use crate::Igtk;
use crate::ccmp::MAX_PN;
use crate::crypto::{aes_cmac_parts, ct_eq};
use crate::mfp::management_header;

/// The MMIE's Element ID.
pub const MMIE_ID: u8 = 76;
/// The MMIE's length, its ID and Length octets included.
pub const MMIE_LEN: usize = 18;
/// The MIC's length.
pub const MIC_LEN: usize = 8;

/// Why a frame was not protected or verified.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BipError {
    /// Shorter than its MAC header.
    Short,
    /// Not a management frame.
    NotManagement,
    /// A1 is an individual address: CCMP protects those.
    NotGroupAddressed,
    /// The body does not end with an MMIE.
    NoMmie,
    /// The MMIE's Key ID is not 4 or 5.
    KeyId(u16),
    /// To protect: a Key ID not 4 or 5, or an IPN over 48 bits.
    Parameters,
    /// The output buffer is too small.
    Buffer,
    /// The MIC does not match.
    Mic,
    /// [`verify_checked`]: the MMIE names another IGTK.
    WrongKey { got: u16, want: u16 },
    /// [`verify_checked`]: the IPN is not larger than `last`, the IGTK's
    /// replay counter.
    Replay { ipn: u64, last: u64 },
}

/// What an MMIE carries besides its MIC.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Mmie {
    pub key_id: u16,
    pub ipn: u64,
}

/// An IGTK's receive replay counter (12.5.4): the largest IPN taken.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReplayCounter {
    last: u64,
}

impl ReplayCounter {
    /// A frame is taken from IPN `ipn + 1` on.
    pub const fn starting_at(ipn: u64) -> ReplayCounter {
        ReplayCounter { last: ipn & MAX_PN }
    }

    /// From an IGTK KDE's IPN (six octets, the least significant first).
    pub fn from_ipn(ipn: &[u8; 6]) -> ReplayCounter {
        ReplayCounter::starting_at(ipn_value(ipn))
    }

    pub fn last(&self) -> u64 {
        self.last
    }
}

pub(crate) fn ipn_value(ipn: &[u8; 6]) -> u64 {
    let mut b = [0u8; 8];
    b[..6].copy_from_slice(ipn);
    u64::from_le_bytes(b)
}

/// A group-addressed management frame's header length.
fn header(frame: &[u8]) -> Result<usize, BipError> {
    if frame.len() < 24 {
        return Err(BipError::Short);
    }
    let len = management_header(frame).ok_or(BipError::NotManagement)?;
    if frame[4] & 1 == 0 {
        return Err(BipError::NotGroupAddressed);
    }
    Ok(len)
}

/// The AAD of a management frame.
pub fn aad(frame: &[u8]) -> Result<[u8; 20], BipError> {
    if frame.len() < 24 {
        return Err(BipError::Short);
    }
    management_header(frame).ok_or(BipError::NotManagement)?;
    let mut aad = [0u8; 20];
    aad[0] = frame[0];
    aad[1] = frame[1] & !0x38;
    aad[2..].copy_from_slice(&frame[4..22]);
    Ok(aad)
}

/// The MIC of `frame` (header and body ending with the MMIE): the
/// MMIE's MIC field is taken as zero.
fn mic(igtk: &[u8; 16], frame: &[u8], header: usize) -> Result<[u8; MIC_LEN], BipError> {
    let aad = aad(frame)?;
    let body = &frame[header..frame.len() - MIC_LEN];
    let full = aes_cmac_parts(igtk, &[&aad, body, &[0; MIC_LEN]]);
    let mut m = [0u8; MIC_LEN];
    m.copy_from_slice(&full[..MIC_LEN]);
    Ok(m)
}

/// The MMIE of a group-addressed management frame, its MIC unchecked.
pub fn mmie(frame: &[u8]) -> Result<Mmie, BipError> {
    let h = header(frame)?;
    let body = &frame[h..];
    if body.len() < MMIE_LEN {
        return Err(BipError::NoMmie);
    }
    let m = &body[body.len() - MMIE_LEN..];
    if m[0] != MMIE_ID || m[1] as usize != MMIE_LEN - 2 {
        return Err(BipError::NoMmie);
    }
    let key_id = u16::from_le_bytes([m[2], m[3]]);
    if !matches!(key_id, 4 | 5) {
        return Err(BipError::KeyId(key_id));
    }
    let mut ipn = [0u8; 6];
    ipn.copy_from_slice(&m[4..10]);
    Ok(Mmie { key_id, ipn: ipn_value(&ipn) })
}

/// Appends an MMIE (Key ID `key_id`, IPN `ipn`, the MIC under `igtk`) to
/// `frame`, a group-addressed management frame's header and body,
/// writing the protected frame to `out`; returns its length. The caller
/// increments the IPN for each frame.
pub fn protect(
    igtk: &[u8; 16],
    key_id: u16,
    ipn: u64,
    frame: &[u8],
    out: &mut [u8],
) -> Result<usize, BipError> {
    let h = header(frame)?;
    if !matches!(key_id, 4 | 5) || ipn > MAX_PN {
        return Err(BipError::Parameters);
    }
    let total = frame.len() + MMIE_LEN;
    if out.len() < total {
        return Err(BipError::Buffer);
    }
    out[..frame.len()].copy_from_slice(frame);
    let m = &mut out[frame.len()..total];
    m[0] = MMIE_ID;
    m[1] = (MMIE_LEN - 2) as u8;
    m[2..4].copy_from_slice(&key_id.to_le_bytes());
    m[4..10].copy_from_slice(&ipn.to_le_bytes()[..6]);
    m[10..].fill(0);
    let mic = mic(igtk, &out[..total], h)?;
    out[total - MIC_LEN..total].copy_from_slice(&mic);
    Ok(total)
}

/// Checks the MMIE's MIC under `igtk` (no replay check: that is
/// [`verify_checked`]).
pub fn verify(igtk: &[u8; 16], frame: &[u8]) -> Result<Mmie, BipError> {
    let m = mmie(frame)?;
    let h = header(frame)?;
    let want = mic(igtk, frame, h)?;
    if !ct_eq(&want, &frame[frame.len() - MIC_LEN..]) {
        return Err(BipError::Mic);
    }
    Ok(m)
}

/// [`verify`] with the IGTK's Key ID and the replay check of 12.5.4:
/// an IPN not larger than the counter is refused before the MIC is
/// computed; the counter moves to the IPN once the MIC verified.
pub fn verify_checked(
    igtk: &Igtk,
    counter: &mut ReplayCounter,
    frame: &[u8],
) -> Result<Mmie, BipError> {
    let m = mmie(frame)?;
    if m.key_id != igtk.key_id {
        return Err(BipError::WrongKey { got: m.key_id, want: igtk.key_id });
    }
    if m.ipn <= counter.last {
        return Err(BipError::Replay { ipn: m.ipn, last: counter.last });
    }
    verify(igtk.key(), frame)?;
    counter.last = m.ipn;
    Ok(m)
}
