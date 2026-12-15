//! Management frame protection (802.11w): whether the STA and the AP use
//! it, from their RSNEs, and which management frames it covers.
//!
//! - The RSN Capabilities field (9.4.2.24.4) has MFPR (Management Frame
//!   Protection Required, bit 6) and MFPC (Management Frame Protection
//!   Capable, bit 7). [`negotiate`]: MFPR without MFPC is not a valid
//!   setting; a side that requires it cannot associate with one that is
//!   not capable; it is used when both are capable. The Group Management
//!   Cipher Suite, the RSNE's last field, is BIP-CMAC-128 (00-0F-AC:6)
//!   when absent; any other is refused when MFP is used (BIP-CMAC-128 is
//!   the only one here).
//! - [`is_robust`]: the robust management frames (the Category values
//!   of 9.4.1.11), the ones MFP protects: Disassociation, Deauthentication, and
//!   Action and Action No Ack frames of a robust category. Individually
//!   addressed ones go under CCMP with the PTK (`ccmp`), group-addressed
//!   ones under BIP with the IGTK (`bip`).

/// RSN Capabilities: Management Frame Protection Required.
pub const MFPR: u16 = 1 << 6;
/// RSN Capabilities: Management Frame Protection Capable.
pub const MFPC: u16 = 1 << 7;
/// The group management cipher suite BIP-CMAC-128 (9.4.2.24.2, Table
/// 9-149): the default.
pub const BIP_CMAC_128: [u8; 4] = [0x00, 0x0f, 0xac, 6];

/// Why the STA and the AP cannot associate as their RSNEs stand.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MfpError {
    /// An RSNE is not a whole element with ID 48, or a field is cut.
    Rsne,
    /// An RSNE sets MFPR without MFPC (9.4.2.24.4).
    RequiredNotCapable,
    /// The STA requires MFP; the AP is not capable of it.
    PeerNotCapable,
    /// The AP requires MFP; the STA is not capable of it.
    PeerRequires,
    /// MFP negotiated with a group management cipher other than
    /// BIP-CMAC-128.
    GroupManagementCipher,
}

impl MfpError {
    /// A short reason, as an `events=net` entry says it.
    pub fn reason(&self) -> &'static str {
        match self {
            MfpError::Rsne => "malformed RSNE",
            MfpError::RequiredNotCapable => "MFP required but not capable",
            MfpError::PeerNotCapable => "MFP required, the AP is not capable",
            MfpError::PeerRequires => "the AP requires MFP",
            MfpError::GroupManagementCipher => "group management cipher not BIP-CMAC-128",
        }
    }
}

/// What an RSNE says about MFP.
struct Rsn {
    capabilities: u16,
    group_management: Option<[u8; 4]>,
}

/// Walks an RSNE (9.4.2.24.1): Version, Group Data Cipher Suite, Pairwise
/// Cipher Suite Count and List, AKM Suite Count and List, RSN
/// Capabilities, PMKID Count and List, Group Management Cipher Suite.
/// Every field after the Version is optional, but only whole and in
/// order: the element may end between two fields, not inside one.
/// Octets after the last field are left (later amendments' fields).
fn parse(rsne: &[u8]) -> Option<Rsn> {
    if rsne.len() < 2 || rsne[0] != 48 || rsne[1] as usize + 2 != rsne.len() {
        return None;
    }
    let mut r = Rsn { capabilities: 0, group_management: None };
    let mut f = Fields(&rsne[2..]);
    f.take(2)?; // Version
    if f.done() {
        return Some(r);
    }
    f.take(4)?; // Group Data Cipher Suite
    for _ in 0..2 {
        // The pairwise and the AKM suites: a count, 4 octets each.
        if f.done() {
            return Some(r);
        }
        let n = f.u16()?;
        f.take(4 * n as usize)?;
    }
    if f.done() {
        return Some(r);
    }
    r.capabilities = f.u16()?;
    if f.done() {
        return Some(r);
    }
    let n = f.u16()?;
    f.take(16 * n as usize)?; // PMKIDs
    if f.done() {
        return Some(r);
    }
    let s = f.take(4)?;
    r.group_management = Some([s[0], s[1], s[2], s[3]]);
    Some(r)
}

/// An element's fields read in order.
struct Fields<'a>(&'a [u8]);

impl<'a> Fields<'a> {
    fn done(&self) -> bool {
        self.0.is_empty()
    }

    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (field, rest) = self.0.split_at_checked(n)?;
        self.0 = rest;
        Some(field)
    }

    fn u16(&mut self) -> Option<u16> {
        let f = self.take(2)?;
        Some(u16::from_le_bytes([f[0], f[1]]))
    }
}

/// Whether MFP is used between a STA with RSNE `own` and an AP with RSNE
/// `ap` (9.4.2.24.4), or why they cannot associate.
pub fn negotiate(own: &[u8], ap: &[u8]) -> Result<bool, MfpError> {
    let own = parse(own).ok_or(MfpError::Rsne)?;
    let ap = parse(ap).ok_or(MfpError::Rsne)?;
    let capable = |r: &Rsn| r.capabilities & MFPC != 0;
    let required = |r: &Rsn| r.capabilities & MFPR != 0;
    if [&own, &ap].iter().any(|r| required(r) && !capable(r)) {
        return Err(MfpError::RequiredNotCapable);
    }
    if required(&own) && !capable(&ap) {
        return Err(MfpError::PeerNotCapable);
    }
    if required(&ap) && !capable(&own) {
        return Err(MfpError::PeerRequires);
    }
    if !(capable(&own) && capable(&ap)) {
        return Ok(false);
    }
    if [&own, &ap].iter().any(|r| r.group_management.is_some_and(|s| s != BIP_CMAC_128)) {
        return Err(MfpError::GroupManagementCipher);
    }
    Ok(true)
}

/// The MAC header's length of a management frame (type 0): 24 octets,
/// 28 with an HT Control field (Order set); none for another type or a
/// frame shorter than its header.
pub(crate) fn management_header(frame: &[u8]) -> Option<usize> {
    if frame.len() < 24 || (frame[0] >> 2) & 3 != 0 {
        return None;
    }
    let len = if frame[1] & 0x80 != 0 { 28 } else { 24 };
    (frame.len() >= len).then_some(len)
}

/// Whether an Action frame category is robust (the Category values of 9.4.1.11). A
/// category with bit 7 set is an Action frame returned in error and is
/// robust as its category is.
fn robust_category(category: u8) -> bool {
    matches!(
        category & 0x7f,
        0 // Spectrum Management
            | 1 // QoS
            | 2 // DLS
            | 3 // Block Ack
            | 5 // Radio Measurement
            | 6 // Fast BSS Transition
            | 8 // SA Query
            | 9 // Protected Dual of Public Action
            | 10 // WNM
            | 13 // Mesh
            | 14 // Multihop
            | 16 // DMG
            | 18 // Fast Session Transfer
            | 19 // Robust AV Streaming
            | 126 // Vendor-specific Protected
    )
}

/// Whether `frame` (a MAC header and body) is a robust management frame:
/// Disassociation, Deauthentication, or an Action or Action No Ack frame
/// of a robust category. An Action frame too short to have a category is
/// not.
pub fn is_robust(frame: &[u8]) -> bool {
    let Some(header) = management_header(frame) else { return false };
    match frame[0] >> 4 {
        10 | 12 => true,
        13 | 14 => frame.get(header).is_some_and(|&c| robust_category(c)),
        _ => false,
    }
}
