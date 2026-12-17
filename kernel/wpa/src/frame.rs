//! IEEE 802.11-2020 MAC frames (9.2, 9.3, 9.4) as the MLME and the
//! simulated access point exchange them: the MAC header, the management
//! frame bodies (Beacon, Probe Request and Response, Authentication,
//! (Re)Association Request and Response, Deauthentication,
//! Disassociation, the SA Query Action frame), data frames with the
//! LLC/SNAP header (EAPOL-Key frames, IPv4) and the elements.
//!
//! - The MAC header (9.2.3): Frame Control (protocol version 0, the type
//!   in bits 2-3, the subtype in bits 4-7, then To DS, From DS, More
//!   Fragments, Retry, Power Management, More Data, Protected Frame,
//!   +HTC/Order), Duration, Address 1 to 3, Sequence Control (the
//!   sequence number in bits 4-15), Address 4 only with To DS and From DS
//!   both set, QoS Control in a QoS data frame. Management frames and
//!   non-QoS data frames between a STA and its AP have a 24-octet header.
//! - Management frame bodies (9.3.3): the fixed fields first, little
//!   endian, then elements (ID, Length, body; 9.4.2).
//! - A data frame's body starts with the LLC/SNAP header (IEEE 802.2:
//!   AA-AA-03, OUI 00-00-00, then the EtherType, big endian): EAPOL is
//!   0x888E, IPv4 0x0800.
//!
//! Nothing here panics on a peer's bytes: a frame too short for what its
//! type needs is `None`.

/// The largest MPDU built or taken here (a data frame of 1500 octets with
/// its headers, the CCMP header and MIC fit).
pub const MAX_MPDU: usize = 1600;
/// The broadcast address.
pub const BROADCAST: [u8; 6] = [0xff; 6];
/// A management or non-QoS data frame's MAC header.
pub const HEADER: usize = 24;

/// Frame types (9.2.4.1.3).
pub const TYPE_MANAGEMENT: u8 = 0;
pub const TYPE_DATA: u8 = 2;

/// Management frame subtypes (9.2.4.1.3, Table 9-1).
pub mod subtype {
    pub const ASSOC_REQUEST: u8 = 0;
    pub const ASSOC_RESPONSE: u8 = 1;
    pub const PROBE_REQUEST: u8 = 4;
    pub const PROBE_RESPONSE: u8 = 5;
    pub const BEACON: u8 = 8;
    pub const DISASSOC: u8 = 10;
    pub const AUTH: u8 = 11;
    pub const DEAUTH: u8 = 12;
    pub const ACTION: u8 = 13;
    /// Data subtypes: Data and QoS Data.
    pub const DATA: u8 = 0;
    pub const QOS_DATA: u8 = 8;
}

/// Frame Control's second octet (9.2.4.1.1).
pub const FC_TO_DS: u8 = 0x01;
pub const FC_FROM_DS: u8 = 0x02;
pub const FC_PROTECTED: u8 = 0x40;

/// Element IDs (9.4.2.1, Table 9-92).
pub mod eid {
    pub const SSID: u8 = 0;
    pub const SUPPORTED_RATES: u8 = 1;
    pub const DS_PARAMETER_SET: u8 = 3;
    pub const RSN: u8 = 48;
}

/// Authentication algorithm numbers (9.4.1.1).
pub const AUTH_OPEN_SYSTEM: u16 = 0;
pub const AUTH_SAE: u16 = 3;

/// The Capability Information field's bits (9.4.1.4).
pub const CAP_ESS: u16 = 0x0001;
pub const CAP_PRIVACY: u16 = 0x0010;
pub const CAP_SHORT_SLOT_TIME: u16 = 0x0400;

/// The SA Query Action frame (9.6.9): category 8, action 0 (request) or
/// 1 (response), then a two-octet transaction identifier.
pub const CATEGORY_SA_QUERY: u8 = 8;
pub const SA_QUERY_REQUEST: u8 = 0;
pub const SA_QUERY_RESPONSE: u8 = 1;

/// EtherTypes after the LLC/SNAP header.
pub const ETHERTYPE_IPV4: u16 = 0x0800;
pub const ETHERTYPE_EAPOL: u16 = 0x888e;
/// The LLC/SNAP header before the EtherType (IEEE 802.2, RFC 1042).
pub const SNAP: [u8; 6] = [0xaa, 0xaa, 0x03, 0x00, 0x00, 0x00];

/// Status codes (9.4.1.9, Table 9-50) the MLME and the AP use.
pub mod status {
    pub const SUCCESS: u16 = 0;
    pub const UNSPECIFIED_FAILURE: u16 = 1;
    pub const NOT_SUPPORTED_AUTH_ALGORITHM: u16 = 13;
    pub const DENIED_NO_MORE_STAS: u16 = 17;
    pub const ROBUST_MANAGEMENT_POLICY_VIOLATION: u16 = 31;
    pub const INVALID_ELEMENT: u16 = 40;
    pub const INVALID_GROUP_CIPHER: u16 = 41;
    pub const INVALID_PAIRWISE_CIPHER: u16 = 42;
    pub const INVALID_AKMP: u16 = 43;
    pub const UNSUPPORTED_RSNE_VERSION: u16 = 44;
    pub const INVALID_RSNE_CAPABILITIES: u16 = 45;
}

/// Reason codes (9.4.1.7, Table 9-49) of Deauthentication and
/// Disassociation frames.
pub mod reason {
    pub const UNSPECIFIED: u16 = 1;
    pub const PREV_AUTH_NOT_VALID: u16 = 2;
    pub const DEAUTH_LEAVING: u16 = 3;
    pub const DISASSOC_INACTIVITY: u16 = 4;
    pub const CLASS2_FRAME_FROM_NONAUTH_STA: u16 = 6;
    pub const CLASS3_FRAME_FROM_NONASSOC_STA: u16 = 7;
    pub const DISASSOC_LEAVING: u16 = 8;
    pub const INVALID_ELEMENT: u16 = 13;
    pub const MIC_FAILURE: u16 = 14;
    pub const FOURWAY_HANDSHAKE_TIMEOUT: u16 = 15;
    pub const GROUP_KEY_HANDSHAKE_TIMEOUT: u16 = 16;
    pub const HANDSHAKE_ELEMENT_MISMATCH: u16 = 17;
    pub const INVALID_GROUP_CIPHER: u16 = 18;
    pub const INVALID_PAIRWISE_CIPHER: u16 = 19;
    pub const INVALID_AKMP: u16 = 20;
    pub const UNSUPPORTED_RSNE_VERSION: u16 = 21;
    pub const INVALID_RSNE_CAPABILITIES: u16 = 22;
}

/// What a reason code means, for the log and the events.
pub fn reason_text(code: u16) -> &'static str {
    match code {
        reason::UNSPECIFIED => "unspecified",
        reason::PREV_AUTH_NOT_VALID => "previous authentication no longer valid",
        reason::DEAUTH_LEAVING => "the sender is leaving",
        reason::DISASSOC_INACTIVITY => "inactivity",
        reason::CLASS2_FRAME_FROM_NONAUTH_STA => "class 2 frame from a station not authenticated",
        reason::CLASS3_FRAME_FROM_NONASSOC_STA => "class 3 frame from a station not associated",
        reason::DISASSOC_LEAVING => "the sender is leaving the BSS",
        reason::INVALID_ELEMENT => "invalid element",
        reason::MIC_FAILURE => "MIC failure",
        reason::FOURWAY_HANDSHAKE_TIMEOUT => "4-way handshake timeout",
        reason::GROUP_KEY_HANDSHAKE_TIMEOUT => "group key handshake timeout",
        reason::HANDSHAKE_ELEMENT_MISMATCH => "element in the 4-way handshake differs",
        reason::INVALID_GROUP_CIPHER => "invalid group cipher",
        reason::INVALID_PAIRWISE_CIPHER => "invalid pairwise cipher",
        reason::INVALID_AKMP => "invalid AKMP",
        reason::UNSUPPORTED_RSNE_VERSION => "unsupported RSNE version",
        reason::INVALID_RSNE_CAPABILITIES => "invalid RSNE capabilities",
        _ => "another reason",
    }
}

/// What a status code means, for the log and the events.
pub fn status_text(code: u16) -> &'static str {
    match code {
        status::SUCCESS => "success",
        status::UNSPECIFIED_FAILURE => "unspecified failure",
        status::NOT_SUPPORTED_AUTH_ALGORITHM => "authentication algorithm not supported",
        status::DENIED_NO_MORE_STAS => "the AP has no room for more stations",
        status::ROBUST_MANAGEMENT_POLICY_VIOLATION => "robust management frame policy violation",
        status::INVALID_ELEMENT => "invalid element",
        status::INVALID_GROUP_CIPHER => "invalid group cipher",
        status::INVALID_PAIRWISE_CIPHER => "invalid pairwise cipher",
        status::INVALID_AKMP => "invalid AKMP",
        status::UNSUPPORTED_RSNE_VERSION => "unsupported RSNE version",
        status::INVALID_RSNE_CAPABILITIES => "invalid RSNE capabilities",
        _ => "another status",
    }
}

fn le16(b: &[u8]) -> u16 {
    u16::from_le_bytes([b[0], b[1]])
}

fn addr(b: &[u8]) -> [u8; 6] {
    [b[0], b[1], b[2], b[3], b[4], b[5]]
}

/// Whether an address is a group address (its I/G bit).
pub fn is_group(a: &[u8; 6]) -> bool {
    a[0] & 1 != 0
}

/// A received frame's MAC header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    pub frame_type: u8,
    pub subtype: u8,
    /// Frame Control's second octet (To DS, From DS, ..., Protected).
    pub flags: u8,
    pub a1: [u8; 6],
    pub a2: [u8; 6],
    pub a3: [u8; 6],
    /// The sequence number (Sequence Control's bits 4-15).
    pub seq: u16,
    /// The header's length: where the body starts.
    pub len: usize,
}

impl Header {
    pub fn protected(&self) -> bool {
        self.flags & FC_PROTECTED != 0
    }

    pub fn is_management(&self) -> bool {
        self.frame_type == TYPE_MANAGEMENT
    }

    pub fn is_data(&self) -> bool {
        self.frame_type == TYPE_DATA
    }

    /// A data frame's source: Address 2 To DS (from a STA), Address 3
    /// From DS (relayed by the AP), else Address 2.
    pub fn source(&self) -> [u8; 6] {
        if self.flags & FC_FROM_DS != 0 && self.flags & FC_TO_DS == 0 { self.a3 } else { self.a2 }
    }

    /// A data frame's destination: Address 3 To DS, else Address 1.
    pub fn destination(&self) -> [u8; 6] {
        if self.flags & FC_TO_DS != 0 && self.flags & FC_FROM_DS == 0 { self.a3 } else { self.a1 }
    }
}

/// Parses the MAC header of a management or data frame (protocol version
/// 0); `None` for a control frame, another version or a frame shorter
/// than its header.
pub fn parse_header(frame: &[u8]) -> Option<Header> {
    if frame.len() < HEADER || frame[0] & 3 != 0 {
        return None;
    }
    let frame_type = (frame[0] >> 2) & 3;
    let subtype = frame[0] >> 4;
    let flags = frame[1];
    let mut len = HEADER;
    match frame_type {
        TYPE_MANAGEMENT => {
            if flags & 0x80 != 0 {
                len += 4; // HT Control
            }
        }
        TYPE_DATA => {
            if flags & (FC_TO_DS | FC_FROM_DS) == FC_TO_DS | FC_FROM_DS {
                len += 6;
            }
            if subtype & 0x8 != 0 {
                len += 2;
                if flags & 0x80 != 0 {
                    len += 4;
                }
            }
        }
        _ => return None,
    }
    if frame.len() < len {
        return None;
    }
    Some(Header {
        frame_type,
        subtype,
        flags,
        a1: addr(&frame[4..]),
        a2: addr(&frame[10..]),
        a3: addr(&frame[16..]),
        seq: le16(&frame[22..]) >> 4,
        len,
    })
}

/// Builds a frame in a fixed buffer: whatever does not fit marks the
/// writer failed rather than writing past it.
pub struct Writer<'a> {
    buf: &'a mut [u8],
    n: usize,
    ok: bool,
}

impl<'a> Writer<'a> {
    pub fn new(buf: &'a mut [u8]) -> Writer<'a> {
        Writer { buf, n: 0, ok: true }
    }

    pub fn put(&mut self, bytes: &[u8]) -> &mut Self {
        match self.buf.get_mut(self.n..self.n + bytes.len()) {
            Some(dst) if self.ok => {
                dst.copy_from_slice(bytes);
                self.n += bytes.len();
            }
            _ => self.ok = false,
        }
        self
    }

    pub fn u16(&mut self, v: u16) -> &mut Self {
        self.put(&v.to_le_bytes())
    }

    /// An element: ID, length, body (at most 255 octets).
    pub fn element(&mut self, id: u8, body: &[u8]) -> &mut Self {
        if body.len() > 255 {
            self.ok = false;
            return self;
        }
        self.put(&[id, body.len() as u8]).put(body)
    }

    /// A 24-octet MAC header.
    #[allow(clippy::too_many_arguments)]
    pub fn header(
        &mut self,
        frame_type: u8,
        subtype: u8,
        flags: u8,
        a1: &[u8; 6],
        a2: &[u8; 6],
        a3: &[u8; 6],
        seq: u16,
    ) -> &mut Self {
        self.put(&[(subtype << 4) | (frame_type << 2), flags])
            .u16(0)
            .put(a1)
            .put(a2)
            .put(a3)
            .u16((seq & 0x0fff) << 4)
    }

    /// The length written, or `None` if something did not fit.
    pub fn len(&self) -> Option<usize> {
        self.ok.then_some(self.n)
    }

    pub fn is_empty(&self) -> bool {
        self.n == 0
    }
}

/// The elements of a body, in order; stops at one that runs past the
/// end (`whole` says whether all were whole).
#[derive(Clone)]
pub struct Elements<'a>(pub &'a [u8]);

impl<'a> Iterator for Elements<'a> {
    type Item = (u8, &'a [u8]);

    fn next(&mut self) -> Option<(u8, &'a [u8])> {
        let b = self.0;
        let len = *b.get(1)? as usize;
        let body = b.get(2..2 + len)?;
        self.0 = &b[2 + len..];
        Some((b[0], body))
    }
}

/// Whether `ies` is whole elements to its end.
pub fn whole(ies: &[u8]) -> bool {
    let mut e = Elements(ies);
    while e.next().is_some() {}
    e.0.is_empty()
}

/// The body of the first element `id`.
pub fn element(ies: &[u8], id: u8) -> Option<&[u8]> {
    Elements(ies).find(|&(i, _)| i == id).map(|(_, b)| b)
}

/// The first RSNE, ID and length included (what the 4-way handshake
/// compares byte for byte).
pub fn rsne(ies: &[u8]) -> Option<&[u8]> {
    let mut rest = ies;
    while rest.len() >= 2 {
        let len = rest[1] as usize;
        let whole = rest.get(..2 + len)?;
        if rest[0] == eid::RSN {
            return Some(whole);
        }
        rest = &rest[2 + len..];
    }
    None
}

/// The suites of an RSNE (9.4.2.24) the MLME chooses by.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rsn {
    pub group: [u8; 4],
    /// Whether CCMP-128 is among the pairwise suites.
    pub pairwise_ccmp: bool,
    /// The AKM suite types under OUI 00-0F-AC, as a bit set (bit n: type
    /// n, for types below 32).
    pub akms: u32,
    pub capabilities: u16,
}

/// The cipher suite CCMP-128 (9.4.2.24.2).
pub const SUITE_CCMP: [u8; 4] = [0x00, 0x0f, 0xac, 4];

impl Rsn {
    pub fn has_akm(&self, suite_type: u8) -> bool {
        suite_type < 32 && self.akms & (1 << suite_type) != 0
    }

    /// Parses an RSNE, ID and length included: version 1, the group
    /// cipher, the pairwise suites, the AKMs and the capabilities (each
    /// optional after the version, whole if there; the defaults of
    /// 9.4.2.24.1: CCMP-128 and AKM 00-0F-AC:1).
    pub fn parse(rsne: &[u8]) -> Option<Rsn> {
        if rsne.len() < 4 || rsne[0] != eid::RSN || rsne[1] as usize + 2 != rsne.len() {
            return None;
        }
        let b = &rsne[2..];
        if le16(b) != 1 {
            return None;
        }
        let mut r = Rsn { group: SUITE_CCMP, pairwise_ccmp: true, akms: 1 << 1, capabilities: 0 };
        let mut at = 2;
        if at == b.len() {
            return Some(r);
        }
        r.group.copy_from_slice(b.get(at..at + 4)?);
        at += 4;
        for list in 0..2 {
            if at == b.len() {
                return Some(r);
            }
            let n = le16(b.get(at..at + 2)?) as usize;
            at += 2;
            let suites = b.get(at..at + 4 * n)?;
            at += 4 * n;
            if list == 0 {
                r.pairwise_ccmp = suites.chunks_exact(4).any(|s| s == SUITE_CCMP);
            } else {
                r.akms = suites
                    .chunks_exact(4)
                    .filter(|s| s[..3] == [0x00, 0x0f, 0xac] && s[3] < 32)
                    .fold(0, |m, s| m | (1 << s[3]));
            }
        }
        if at == b.len() {
            return Some(r);
        }
        r.capabilities = le16(b.get(at..at + 2)?);
        Some(r)
    }
}

/// Beacon and Probe Response bodies (9.3.3.2, 9.3.3.10): Timestamp,
/// Beacon Interval, Capability Information, then elements.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Beacon<'a> {
    pub timestamp: u64,
    pub interval: u16,
    pub capability: u16,
    pub ies: &'a [u8],
}

pub fn parse_beacon(body: &[u8]) -> Option<Beacon<'_>> {
    let t = body.get(..8)?;
    Some(Beacon {
        timestamp: u64::from_le_bytes([t[0], t[1], t[2], t[3], t[4], t[5], t[6], t[7]]),
        interval: le16(body.get(8..10)?),
        capability: le16(body.get(10..12)?),
        ies: &body[12..],
    })
}

/// An Authentication body (9.3.3.12): algorithm, transaction sequence
/// number, status code, then what the algorithm adds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Auth<'a> {
    pub algorithm: u16,
    pub seq: u16,
    pub status: u16,
    pub rest: &'a [u8],
}

pub fn parse_auth(body: &[u8]) -> Option<Auth<'_>> {
    Some(Auth {
        algorithm: le16(body.get(0..2)?),
        seq: le16(body.get(2..4)?),
        status: le16(body.get(4..6)?),
        rest: &body[6..],
    })
}

/// An Association Request body (9.3.3.5): Capability Information,
/// Listen Interval, then elements.
pub fn parse_assoc_request(body: &[u8]) -> Option<(u16, u16, &[u8])> {
    Some((le16(body.get(0..2)?), le16(body.get(2..4)?), &body[4..]))
}

/// An Association Response body (9.3.3.6): Capability Information,
/// Status Code, AID (bits 0-13), then elements.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AssocResponse<'a> {
    pub capability: u16,
    pub status: u16,
    pub aid: u16,
    pub ies: &'a [u8],
}

pub fn parse_assoc_response(body: &[u8]) -> Option<AssocResponse<'_>> {
    Some(AssocResponse {
        capability: le16(body.get(0..2)?),
        status: le16(body.get(2..4)?),
        aid: le16(body.get(4..6)?) & 0x3fff,
        ies: &body[6..],
    })
}

/// The reason code of a Deauthentication or Disassociation body (9.3.3.13,
/// 9.3.3.4).
pub fn parse_reason(body: &[u8]) -> Option<u16> {
    body.get(0..2).map(le16)
}

/// A data frame body's LLC/SNAP header: the EtherType and the payload.
pub fn parse_llc(body: &[u8]) -> Option<(u16, &[u8])> {
    if body.get(..6)? != SNAP {
        return None;
    }
    let t = body.get(6..8)?;
    Some((u16::from_be_bytes([t[0], t[1]]), &body[8..]))
}

/// An SA Query frame's action and transaction identifier.
pub fn parse_sa_query(body: &[u8]) -> Option<(u8, [u8; 2])> {
    if *body.first()? != CATEGORY_SA_QUERY {
        return None;
    }
    let action = *body.get(1)?;
    let id = body.get(2..4)?;
    (action <= SA_QUERY_RESPONSE).then_some((action, [id[0], id[1]]))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A Beacon (9.3.3.2) built octet by octet from the standard's
    /// layout: Frame Control 0x80 0x00, Duration, DA broadcast, SA and
    /// BSSID, Sequence Control, Timestamp, Beacon Interval 100 TU,
    /// Capability ESS|Privacy, SSID "gala", DS channel 6, an RSNE.
    #[test]
    fn a_beacon_parses_field_by_field() {
        let bssid = [0x02, 1, 2, 3, 4, 5];
        let mut f = alloc_vec(&[0x80, 0x00, 0, 0]);
        f.extend_from_slice(&BROADCAST);
        f.extend_from_slice(&bssid);
        f.extend_from_slice(&bssid);
        f.extend_from_slice(&[0x30, 0x01]); // sequence 19, fragment 0
        f.extend_from_slice(&0x0102_0304_0506_0708u64.to_le_bytes());
        f.extend_from_slice(&[100, 0, 0x11, 0x00]);
        f.extend_from_slice(&[0, 4, b'g', b'a', b'l', b'a', 3, 1, 6]);
        let rsne = [
            48, 20, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 8, 0xc0, 0,
        ];
        f.extend_from_slice(&rsne);
        let h = parse_header(&f).unwrap();
        assert_eq!((h.frame_type, h.subtype, h.len, h.seq), (0, subtype::BEACON, 24, 19));
        assert_eq!((h.a1, h.a2, h.a3), (BROADCAST, bssid, bssid));
        let b = parse_beacon(&f[h.len..]).unwrap();
        assert_eq!(b.timestamp, 0x0102_0304_0506_0708);
        assert_eq!((b.interval, b.capability), (100, CAP_ESS | CAP_PRIVACY));
        assert_eq!(element(b.ies, eid::SSID), Some(&b"gala"[..]));
        assert_eq!(element(b.ies, eid::DS_PARAMETER_SET), Some(&[6u8][..]));
        assert_eq!(rsne_of(b.ies), Some(&rsne[..]));
        let r = Rsn::parse(&rsne).unwrap();
        assert!(r.pairwise_ccmp && r.has_akm(8) && !r.has_akm(2));
        assert_eq!(r.capabilities, 0xc0);
        assert!(whole(b.ies));
    }

    fn rsne_of(ies: &[u8]) -> Option<&[u8]> {
        rsne(ies)
    }

    fn alloc_vec(b: &[u8]) -> std::vec::Vec<u8> {
        b.to_vec()
    }

    /// 9.4.2.24.1's defaults: an RSNE of the version alone means CCMP-128
    /// and AKM 1; a cut field is malformed; a version other than 1 is
    /// refused.
    #[test]
    fn rsne_defaults_and_cuts() {
        let r = Rsn::parse(&[48, 2, 1, 0]).unwrap();
        assert!(r.pairwise_ccmp && r.has_akm(1));
        assert!(Rsn::parse(&[48, 4, 1, 0, 0, 0x0f]).is_none());
        assert!(Rsn::parse(&[48, 2, 2, 0]).is_none());
        assert!(Rsn::parse(&[48, 3, 1, 0]).is_none());
    }

    /// Elements running past the body stop the walk and are not whole.
    #[test]
    fn elements_stop_at_a_cut() {
        let ies = [0, 2, b'a', b'b', 1, 5, 1];
        let all: std::vec::Vec<_> = Elements(&ies).collect();
        assert_eq!(all, [(0u8, &b"ab"[..])]);
        assert!(!whole(&ies));
        assert!(rsne(&[48, 9, 1]).is_none());
    }

    /// A data frame To DS (9.2.4.1.4, Table 9-4): Address 1 the BSSID,
    /// Address 2 the source, Address 3 the destination; From DS: Address
    /// 1 the destination, Address 2 the BSSID, Address 3 the source. A QoS
    /// data frame's header is 26 octets, with Address 4 32.
    #[test]
    fn data_frame_addresses_and_header_lengths() {
        let (ap, sta, host) = ([2u8, 0, 0, 0, 0, 1], [2u8, 0, 0, 0, 0, 2], [2u8, 0, 0, 0, 0, 3]);
        let mut buf = [0u8; 64];
        let mut w = Writer::new(&mut buf);
        w.header(TYPE_DATA, subtype::DATA, FC_TO_DS, &ap, &sta, &host, 7);
        w.put(&SNAP).put(&ETHERTYPE_EAPOL.to_be_bytes()).put(&[1, 3]);
        let n = w.len().unwrap();
        let h = parse_header(&buf[..n]).unwrap();
        assert_eq!((h.source(), h.destination(), h.seq), (sta, host, 7));
        assert_eq!(parse_llc(&buf[h.len..n]), Some((ETHERTYPE_EAPOL, &[1u8, 3][..])));
        let mut f = [0u8; 40];
        f[0] = 0x88; // QoS Data
        f[1] = FC_FROM_DS;
        let h = parse_header(&f[..26]).unwrap();
        assert_eq!((h.len, h.subtype), (26, subtype::QOS_DATA));
        f[1] = FC_FROM_DS | FC_TO_DS;
        assert!(parse_header(&f[..26]).is_none());
        assert_eq!(parse_header(&f[..32]).unwrap().len, 32);
        // A control frame (type 1) is not taken.
        f[0] = 0xd4;
        assert!(parse_header(&f[..32]).is_none());
    }

    /// The writer refuses what does not fit, and an element over 255.
    #[test]
    fn the_writer_never_runs_past() {
        let mut buf = [0u8; 4];
        let mut w = Writer::new(&mut buf);
        w.put(&[1, 2, 3]).put(&[4, 5]);
        assert_eq!(w.len(), None);
        let mut big = [0u8; 400];
        let mut w = Writer::new(&mut big);
        w.element(0, &[0; 256]);
        assert_eq!(w.len(), None);
    }

    /// Fixed fields of the Authentication (9.3.3.12), Association
    /// Response (9.3.3.6; the AID's top two bits are not the AID) and
    /// Deauthentication (9.3.3.13) bodies, and the SA Query frame
    /// (9.6.9).
    #[test]
    fn fixed_fields() {
        let a = parse_auth(&[3, 0, 2, 0, 0, 0, 0xaa]).unwrap();
        assert_eq!((a.algorithm, a.seq, a.status, a.rest), (3, 2, 0, &[0xaa][..]));
        assert!(parse_auth(&[0, 0, 1]).is_none());
        let r = parse_assoc_response(&[0x11, 0, 0, 0, 0x01, 0xc0]).unwrap();
        assert_eq!((r.status, r.aid), (0, 1));
        assert_eq!(parse_reason(&[15, 0]), Some(reason::FOURWAY_HANDSHAKE_TIMEOUT));
        assert_eq!(parse_sa_query(&[8, 1, 0x34, 0x12]), Some((SA_QUERY_RESPONSE, [0x34, 0x12])));
        assert_eq!(parse_sa_query(&[8, 2, 0, 0]), None);
        assert_eq!(parse_sa_query(&[4, 0, 0, 0]), None);
    }
}
