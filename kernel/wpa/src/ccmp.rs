//! CCMP-128 (802.11-2020 12.5.3): a data MPDU, or an individually
//! addressed robust management MPDU (with MFP), encrypted and
//! authenticated with CCM (M = 8, L = 2) under the temporal key.
//!
//! - The MPDU on the air is the MAC header (Protected Frame set), the
//!   8-octet CCMP header (PN0, PN1, reserved, Key ID octet with ExtIV, PN2
//!   to PN5; 12.5.3.2), the encrypted data and the 8-octet MIC.
//! - The nonce (12.5.3.3.4) is the Nonce Flags octet (the TID of a QoS
//!   data frame, else 0; the Management bit, bit 4, set for a management
//!   frame), A2 and the PN, PN5 first.
//! - The AAD (12.5.3.3.3) is the header with the fields that may change on
//!   a retransmission masked: Frame Control's subtype bits 4 to 6 in a
//!   data frame (a management frame's subtype is kept), Retry, Power
//!   Management and More Data cleared, Protected set, Order cleared in a
//!   QoS data frame; A1, A2, A3; Sequence Control with the sequence
//!   number cleared (the fragment number kept); A4 if present; QoS Control
//!   with only the TID kept. An HT Control field (in a QoS data frame, or
//!   a management frame with Order set) is not in the AAD.
//!
//! - Replay detection (12.5.3.4.4): a receiver keeps a counter per key
//!   ([`ReplayCounters`]), one per TID for QoS data frames (TIDs 0 to 15),
//!   one for non-QoS data frames and one for management frames. [`decrypt_checked`] refuses a frame
//!   whose PN is not larger than its counter before decrypting it, and
//!   moves the counter only once the frame's MIC verified, so a forged
//!   frame with a large PN cannot block the genuine ones after it. A
//!   pairwise key's counters start at 0 (its PNs start at 1), a group
//!   key's at the Key RSC the key came with.
//!
//! Data frames (type 2) and management frames (type 0); which management
//! frames are robust, and so sent under CCMP, is the caller's
//! ([`crate::mfp::is_robust`]): group-addressed ones go under BIP instead
//! (`bip`).

use crate::ccm;

/// The CCMP header's length.
pub const HEADER: usize = 8;
/// The MIC's length.
pub const MIC: usize = 8;
/// The largest PN (48 bits).
pub const MAX_PN: u64 = (1 << 48) - 1;

/// Why a frame was not encrypted or decrypted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CcmpError {
    /// Shorter than its MAC header, CCMP header and MIC.
    Short,
    /// Neither a data nor a management frame.
    FrameType,
    /// To decrypt: Protected Frame is clear.
    NotProtected,
    /// To decrypt: the Key ID octet's ExtIV bit is clear (CCMP sets it).
    NoExtIv,
    /// A Key ID over 3 or a PN over 48 bits.
    Parameters,
    /// The output buffer is too small.
    Buffer,
    /// The MIC does not match.
    Mic,
    /// [`decrypt_checked`]: the PN is not larger than `last`, the
    /// counter of its key and TID (12.5.3.4.4).
    Replay { pn: u64, last: u64 },
}

/// What [`decrypt`] found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Decrypted {
    /// The packet number, for the caller's replay check.
    pub pn: u64,
    pub key_id: u8,
    /// The TID of a QoS data frame (its QoS Control's bits 0 to 3); none
    /// for a non-QoS data frame or a management frame.
    pub tid: Option<u8>,
    /// A management frame.
    pub management: bool,
    /// The MAC header's length (the plaintext's payload starts there).
    pub header_len: usize,
    /// The plaintext MPDU's length (header and payload) in the output.
    pub len: usize,
}

/// The counters: TIDs 0 to 15, then non-QoS data frames, then
/// management frames.
const COUNTERS: usize = 18;
const NON_QOS: usize = 16;
const MANAGEMENT: usize = 17;

/// A key's receive replay counters (12.5.3.4.4): the largest PN taken
/// per TID, for non-QoS data frames and for management frames.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReplayCounters {
    last: [u64; COUNTERS],
}

impl Default for ReplayCounters {
    fn default() -> Self {
        ReplayCounters::new()
    }
}

impl ReplayCounters {
    /// A pairwise key's counters: 0, so the first PN taken is 1 or more.
    pub const fn new() -> ReplayCounters {
        ReplayCounters::starting_at(0)
    }

    /// Counters at `pn`: a frame is taken from PN `pn + 1` on.
    pub const fn starting_at(pn: u64) -> ReplayCounters {
        ReplayCounters { last: [pn & MAX_PN; COUNTERS] }
    }

    /// A group key's counters from the Key RSC it came with (12.7.2: for
    /// CCMP the PN, PN0 in the first octet, in the first six octets).
    pub fn from_rsc(rsc: &[u8; 8]) -> ReplayCounters {
        ReplayCounters::starting_at(u64::from_le_bytes(*rsc) & MAX_PN)
    }

    fn slot(tid: Option<u8>) -> usize {
        match tid {
            Some(t) => (t & 0x0f) as usize,
            None => NON_QOS,
        }
    }

    /// The counter of a TID (`None`: non-QoS data frames).
    pub fn last(&self, tid: Option<u8>) -> u64 {
        self.last[Self::slot(tid)]
    }

    /// The counter of management frames.
    pub fn last_management(&self) -> u64 {
        self.last[MANAGEMENT]
    }
}

/// A data or management frame's MAC header layout.
struct Header {
    len: usize,
    qos: bool,
    a4: bool,
    management: bool,
}

fn parse_header(h: &[u8]) -> Result<Header, CcmpError> {
    if h.len() < 24 {
        return Err(CcmpError::Short);
    }
    match (h[0] >> 2) & 3 {
        0 => {
            // Management: 24 octets, and an HT Control field if Order is
            // set.
            let len = if h[1] & 0x80 != 0 { 28 } else { 24 };
            if h.len() < len {
                return Err(CcmpError::Short);
            }
            return Ok(Header { len, qos: false, a4: false, management: true });
        }
        2 => {}
        _ => return Err(CcmpError::FrameType),
    }
    let qos = h[0] & 0x80 != 0;
    let a4 = h[1] & 3 == 3;
    let mut len = 24 + if a4 { 6 } else { 0 };
    if qos {
        len += 2;
        if h[1] & 0x80 != 0 {
            len += 4; // HT Control
        }
    }
    if h.len() < len {
        return Err(CcmpError::Short);
    }
    Ok(Header { len, qos, a4, management: false })
}

/// The AAD and the nonce of a frame with this header and PN.
fn aad_nonce(h: &[u8], hdr: &Header, pn: u64, aad: &mut [u8; 30]) -> (usize, [u8; 13]) {
    let mut fc1 = (h[1] & !0x38) | 0x40;
    if hdr.qos {
        fc1 &= !0x80;
    }
    aad[0] = if hdr.management { h[0] } else { h[0] & 0x8f };
    aad[1] = fc1;
    aad[2..20].copy_from_slice(&h[4..22]);
    aad[20] = h[22] & 0x0f;
    aad[21] = 0;
    let mut n = 22;
    if hdr.a4 {
        aad[22..28].copy_from_slice(&h[24..30]);
        n = 28;
    }
    let mut tid = 0;
    if hdr.qos {
        let qc = if hdr.a4 { 30 } else { 24 };
        tid = h[qc] & 0x0f;
        aad[n] = tid;
        aad[n + 1] = 0;
        n += 2;
    }
    let mut nonce = [0u8; 13];
    nonce[0] = if hdr.management { 0x10 } else { tid };
    nonce[1..7].copy_from_slice(&h[10..16]);
    nonce[7..].copy_from_slice(&pn.to_be_bytes()[2..]);
    (n, nonce)
}

/// Encrypts `payload` behind `header` (a data frame's MAC header) with PN
/// `pn` and key `key_id`, writing the protected MPDU to `out`; returns its
/// length.
pub fn encrypt(
    tk: &[u8; 16],
    header: &[u8],
    pn: u64,
    key_id: u8,
    payload: &[u8],
    out: &mut [u8],
) -> Result<usize, CcmpError> {
    let hdr = parse_header(header)?;
    if hdr.len != header.len() {
        return Err(CcmpError::Short);
    }
    if key_id > 3 || pn > MAX_PN {
        return Err(CcmpError::Parameters);
    }
    let total = hdr.len + HEADER + payload.len() + MIC;
    if out.len() < total {
        return Err(CcmpError::Buffer);
    }
    out[..hdr.len].copy_from_slice(header);
    out[1] |= 0x40;
    let p = pn.to_le_bytes();
    out[hdr.len..hdr.len + HEADER].copy_from_slice(&[
        p[0],
        p[1],
        0,
        0x20 | key_id << 6,
        p[2],
        p[3],
        p[4],
        p[5],
    ]);
    let mut aad = [0u8; 30];
    let (n, nonce) = aad_nonce(header, &hdr, pn, &mut aad);
    let body = hdr.len + HEADER;
    out[body..body + payload.len()].copy_from_slice(payload);
    let (data, tag) = out[body..total].split_at_mut(payload.len());
    ccm::seal(tk, &nonce, &aad[..n], data, tag).map_err(|_| CcmpError::Parameters)?;
    Ok(total)
}

/// Decrypts a protected data MPDU into `out`: its MAC header with
/// Protected Frame cleared, then the plaintext payload. Nothing of the
/// payload is left in `out` if the MIC does not match. No replay check:
/// that is [`decrypt_checked`].
pub fn decrypt(tk: &[u8; 16], mpdu: &[u8], out: &mut [u8]) -> Result<Decrypted, CcmpError> {
    unprotect(tk, mpdu, out, None)
}

/// [`decrypt`] with the replay check of 12.5.3.4.4 against the key's
/// counters: a PN not larger than its TID's counter is refused before
/// anything is decrypted (`out` is left as it was); the counter moves to
/// the PN once the MIC verified.
pub fn decrypt_checked(
    tk: &[u8; 16],
    counters: &mut ReplayCounters,
    mpdu: &[u8],
    out: &mut [u8],
) -> Result<Decrypted, CcmpError> {
    unprotect(tk, mpdu, out, Some(counters))
}

fn unprotect(
    tk: &[u8; 16],
    mpdu: &[u8],
    out: &mut [u8],
    counters: Option<&mut ReplayCounters>,
) -> Result<Decrypted, CcmpError> {
    let hdr = parse_header(mpdu)?;
    if mpdu.len() < hdr.len + HEADER + MIC {
        return Err(CcmpError::Short);
    }
    if mpdu[1] & 0x40 == 0 {
        return Err(CcmpError::NotProtected);
    }
    let c = &mpdu[hdr.len..hdr.len + HEADER];
    if c[3] & 0x20 == 0 {
        return Err(CcmpError::NoExtIv);
    }
    let pn = u64::from_le_bytes([c[0], c[1], c[4], c[5], c[6], c[7], 0, 0]);
    let tid = hdr.qos.then(|| mpdu[if hdr.a4 { 30 } else { 24 }] & 0x0f);
    let slot = if hdr.management { MANAGEMENT } else { ReplayCounters::slot(tid) };
    if let Some(r) = &counters
        && pn <= r.last[slot]
    {
        return Err(CcmpError::Replay { pn, last: r.last[slot] });
    }
    let data_len = mpdu.len() - hdr.len - HEADER - MIC;
    let len = hdr.len + data_len;
    if out.len() < len {
        return Err(CcmpError::Buffer);
    }
    let mut aad = [0u8; 30];
    let (n, nonce) = aad_nonce(mpdu, &hdr, pn, &mut aad);
    out[..hdr.len].copy_from_slice(&mpdu[..hdr.len]);
    out[1] &= !0x40;
    out[hdr.len..len].copy_from_slice(&mpdu[hdr.len + HEADER..mpdu.len() - MIC]);
    match ccm::open(tk, &nonce, &aad[..n], &mut out[hdr.len..len], &mpdu[mpdu.len() - MIC..]) {
        Ok(()) => {
            if let Some(r) = counters {
                r.last[slot] = pn;
            }
            Ok(Decrypted {
                pn,
                key_id: c[3] >> 6,
                tid,
                management: hdr.management,
                header_len: hdr.len,
                len,
            })
        }
        Err(ccm::CcmError::Mic) => Err(CcmpError::Mic),
        Err(ccm::CcmError::Parameters) => Err(CcmpError::Parameters),
    }
}
