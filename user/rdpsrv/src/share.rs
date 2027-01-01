//! The slow-path PDUs after the channels are joined ([MS-RDPBCGR]
//! 2.2.1.11-2.2.1.22, 2.2.2, 2.2.8.1.1, 2.2.11): the Client Info PDU, the
//! licensing answer ("no license needed"), the capability exchange
//! (Demand Active, Confirm Active), the finalization PDUs, and the share
//! data PDUs of the active session (input, refresh, suppress output,
//! shutdown, error information, deactivation).

use alloc::vec::Vec;

use crate::mcs;
use crate::wire::{self, Error, Reader, Result};

/// The share's id (Demand Active's shareId).
pub const SHARE_ID: u32 = 0x0001_03ea;

// Share control pduType values (with the version, 0x10).
const PDUTYPE_DEMANDACTIVEPDU: u16 = 0x11;
const PDUTYPE_CONFIRMACTIVEPDU: u16 = 0x13;
const PDUTYPE_DEACTIVATEALLPDU: u16 = 0x16;
const PDUTYPE_DATAPDU: u16 = 0x17;

// Share data pduType2 values.
pub const PDUTYPE2_UPDATE: u8 = 2;
pub const PDUTYPE2_CONTROL: u8 = 20;
pub const PDUTYPE2_INPUT: u8 = 28;
pub const PDUTYPE2_SYNCHRONIZE: u8 = 31;
pub const PDUTYPE2_REFRESH_RECT: u8 = 33;
pub const PDUTYPE2_SUPPRESS_OUTPUT: u8 = 35;
pub const PDUTYPE2_SHUTDOWN_REQUEST: u8 = 36;
pub const PDUTYPE2_SHUTDOWN_DENIED: u8 = 37;
pub const PDUTYPE2_FONTLIST: u8 = 39;
pub const PDUTYPE2_FONTMAP: u8 = 40;
pub const PDUTYPE2_SET_ERROR_INFO_PDU: u8 = 47;

// Control actions.
const CTRLACTION_REQUEST_CONTROL: u16 = 1;
const CTRLACTION_GRANTED_CONTROL: u16 = 2;
const CTRLACTION_COOPERATE: u16 = 4;

/// Security header flags.
const SEC_INFO_PKT: u16 = 0x0040;
const SEC_LICENSE_PKT: u16 = 0x0080;

/// ERRINFO_* codes for the Set Error Info PDU.
pub const ERRINFO_DISCONNECTED_BY_OTHERCONNECTION: u32 = 0x0000_0005;
pub const ERRINFO_SERVER_DENIED_CONNECTION: u32 = 0x0000_0007;
pub const ERRINFO_OUT_OF_MEMORY: u32 = 0x0000_0006;

/// What the Client Info PDU says (the password is not read: the
/// credentials came through CredSSP).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ClientInfo {
    pub domain: Vec<u16>,
    pub user: Vec<u16>,
    pub flags: u32,
}

/// Parses the Client Info PDU (with its basic security header,
/// SEC_INFO_PKT; [MS-RDPBCGR] 2.2.1.11).
pub fn parse_client_info(data: &[u8]) -> Result<ClientInfo> {
    let mut r = Reader::new(data);
    let flags = r.u16()?;
    r.skip(2)?;
    if flags & SEC_INFO_PKT == 0 {
        return Err(Error("not a Client Info PDU"));
    }
    r.skip(4)?; // CodePage
    let info_flags = r.u32()?;
    const INFO_UNICODE: u32 = 0x10;
    if info_flags & INFO_UNICODE == 0 {
        return Err(Error("Client Info is not Unicode"));
    }
    // cbDomain, cbUserName, then cbPassword, cbAlternateShell,
    // cbWorkingDir (the password is the empty one of an NLA client; a
    // shell or directory is not taken).
    let (cb_domain, cb_user) = (usize::from(r.u16()?), usize::from(r.u16()?));
    r.skip(6)?;
    let domain = wire::utf16(r.bytes(cb_domain + 2)?);
    let user = wire::utf16(r.bytes(cb_user + 2)?);
    Ok(ClientInfo { domain, user, flags: info_flags })
}

/// The licensing answer: a License Error PDU saying STATUS_VALID_CLIENT
/// with ST_NO_TRANSITION ([MS-RDPBCGR] 2.2.1.12.1.1: no license is
/// needed), with its basic security header (SEC_LICENSE_PKT).
pub fn license_valid_client() -> Vec<u8> {
    let mut out = Vec::with_capacity(20);
    wire::put_u16(&mut out, SEC_LICENSE_PKT);
    wire::put_u16(&mut out, 0);
    // LICENSE_PREAMBLE: ERROR_ALERT, PREAMBLE_VERSION_3_0, 16 bytes.
    out.extend_from_slice(&[0xff, 0x03]);
    wire::put_u16(&mut out, 16);
    wire::put_u32(&mut out, 0x0000_0007); // STATUS_VALID_CLIENT
    wire::put_u32(&mut out, 0x0000_0002); // ST_NO_TRANSITION
    wire::put_u16(&mut out, 0x0004); // BB_ERROR_BLOB
    wire::put_u16(&mut out, 0);
    out
}

fn control(pdu_type: u16, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len() + 6);
    wire::put_u16(&mut out, (body.len() + 6) as u16);
    wire::put_u16(&mut out, pdu_type);
    wire::put_u16(&mut out, mcs::SERVER_CHANNEL);
    out.extend_from_slice(body);
    out
}

/// A share data PDU of `pdu_type2` around `body` ([MS-RDPBCGR]
/// 2.2.8.1.1.1.2).
pub fn data_pdu(pdu_type2: u8, body: &[u8]) -> Vec<u8> {
    let mut h = Vec::with_capacity(body.len() + 12);
    wire::put_u32(&mut h, SHARE_ID);
    h.push(0); // pad
    h.push(1); // STREAM_LOW
    wire::put_u16(&mut h, (body.len() + 4) as u16);
    h.push(pdu_type2);
    h.push(0); // not compressed
    wire::put_u16(&mut h, 0);
    h.extend_from_slice(body);
    control(PDUTYPE_DATAPDU, &h)
}

fn capability(out: &mut Vec<u8>, kind: u16, body: &[u8]) {
    wire::put_u16(out, kind);
    wire::put_u16(out, (body.len() + 4) as u16);
    out.extend_from_slice(body);
}

/// The Demand Active PDU ([MS-RDPBCGR] 2.2.1.13.1): the server's
/// capabilities for a `width` x `height` desktop of `bpp` bits.
pub fn demand_active(width: u16, height: u16, bpp: u16) -> Vec<u8> {
    let mut caps = Vec::new();
    // General: Windows NT, protocol 0x200; extraFlags FASTPATH_OUTPUT,
    // NO_BITMAP_COMPRESSION_HDR, LONG_CREDENTIALS; refresh rect and
    // suppress output supported.
    let mut g = Vec::new();
    for v in [1u16, 3, 0x200, 0, 0, 0x0001 | 0x0400 | 0x0004, 0, 0, 0] {
        wire::put_u16(&mut g, v);
    }
    g.extend_from_slice(&[1, 1]);
    capability(&mut caps, 1, &g);
    // Bitmap: the session's depth and size; resizing; compression.
    let mut b = Vec::new();
    for v in [bpp, 1, 1, 1, width, height, 0, 1, 1] {
        wire::put_u16(&mut b, v);
    }
    b.extend_from_slice(&[0, 0]); // highColorFlags, drawingFlags
    wire::put_u16(&mut b, 1); // multipleRectangleSupport
    wire::put_u16(&mut b, 0);
    capability(&mut caps, 2, &b);
    // Order: no drawing orders (bitmaps only).
    let mut o = Vec::new();
    o.extend_from_slice(&[0; 16]); // terminalDescriptor
    wire::put_u32(&mut o, 0);
    for v in [1u16, 20, 0, 1, 0, 0x0022] {
        wire::put_u16(&mut o, v);
    }
    o.extend_from_slice(&[0; 32]); // orderSupport: none
    for v in [0u16, 0] {
        wire::put_u16(&mut o, v);
    }
    wire::put_u32(&mut o, 0);
    wire::put_u32(&mut o, 480 * 480);
    for v in [0u16, 0, 0, 0] {
        wire::put_u16(&mut o, v);
    }
    capability(&mut caps, 3, &o);
    // Pointer: colour pointers, 25 cached.
    let mut p = Vec::new();
    for v in [1u16, 25, 25] {
        wire::put_u16(&mut p, v);
    }
    capability(&mut caps, 8, &p);
    // Input: scan codes, extended mouse, fast-path (both versions),
    // Unicode.
    let mut i = Vec::new();
    wire::put_u16(&mut i, 0x0001 | 0x0004 | 0x0008 | 0x0010 | 0x0020);
    wire::put_u16(&mut i, 0);
    for _ in 0..4 {
        wire::put_u32(&mut i, 0);
    }
    i.extend_from_slice(&[0; 64]);
    capability(&mut caps, 13, &i);
    // Virtual channel: no compression.
    let mut v = Vec::new();
    wire::put_u32(&mut v, 0);
    wire::put_u32(&mut v, 1600);
    capability(&mut caps, 20, &v);
    // Share: the server's node id.
    let mut s = Vec::new();
    wire::put_u16(&mut s, mcs::SERVER_CHANNEL);
    wire::put_u16(&mut s, 0);
    capability(&mut caps, 9, &s);
    // Font: FONTSUPPORT_FONTLIST.
    capability(&mut caps, 14, &[1, 0, 0, 0]);
    // Multifragment update: what one reassembled update may be.
    let mut m = Vec::new();
    wire::put_u32(&mut m, MAX_REQUEST);
    capability(&mut caps, 26, &m);
    let count = 9u16;
    let mut body = Vec::new();
    wire::put_u32(&mut body, SHARE_ID);
    wire::put_u16(&mut body, 4);
    wire::put_u16(&mut body, (caps.len() + 4) as u16);
    body.extend_from_slice(b"RDP\0");
    wire::put_u16(&mut body, count);
    wire::put_u16(&mut body, 0);
    body.extend_from_slice(&caps);
    wire::put_u32(&mut body, 0); // sessionId
    control(PDUTYPE_DEMANDACTIVEPDU, &body)
}

/// The largest update the server reassembles or sends in pieces.
const MAX_REQUEST: u32 = 0x0002_0000;

/// What the client's Confirm Active PDU says that the server uses.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ClientCaps {
    /// General: FASTPATH_OUTPUT_SUPPORTED.
    pub fastpath_output: bool,
    /// General: NO_BITMAP_COMPRESSION_HDR (compressed bitmaps without
    /// TS_CD_HEADER).
    pub no_compression_header: bool,
    /// Bitmap: the depth and size the client takes.
    pub bpp: u16,
    pub width: u16,
    pub height: u16,
    /// Bitmap: bitmapCompressionFlag (compressed bitmaps taken).
    pub compression: bool,
    /// Input: inputFlags.
    pub input_flags: u16,
    /// Multifragment update's MaxRequestSize (0: none given).
    pub max_request: u32,
    /// How many capability sets came.
    pub count: u16,
}

/// A slow-path PDU from the client on the I/O channel.
#[derive(Debug, PartialEq, Eq)]
pub enum Slow<'a> {
    ConfirmActive(ClientCaps),
    /// A share data PDU: its pduType2 and body.
    Data(u8, &'a [u8]),
    /// A share control PDU of another type (its pduType).
    Other(u16),
}

/// Parses a share control PDU ([MS-RDPBCGR] 2.2.8.1.1.1.1).
pub fn parse_slow(data: &[u8]) -> Result<Slow<'_>> {
    let mut r = Reader::new(data);
    let total = usize::from(r.u16()?);
    if total == 0x8000 {
        // A flow control PDU.
        return Ok(Slow::Other(0x8000));
    }
    let pdu_type = r.u16()? & 0x0f;
    r.skip(2)?; // pduSource
    if total > data.len() {
        return Err(Error("share control length too long"));
    }
    match pdu_type {
        t if t == PDUTYPE_CONFIRMACTIVEPDU & 0x0f => {
            r.skip(4 + 2)?; // shareId, originatorId
            let source_len = usize::from(r.u16()?);
            r.skip(2)?; // lengthCombinedCapabilities
            r.skip(source_len)?;
            let count = r.u16()?;
            r.skip(2)?;
            let mut caps = ClientCaps { count, ..ClientCaps::default() };
            for _ in 0..count {
                if r.remaining() < 4 {
                    break;
                }
                let kind = r.u16()?;
                let len = usize::from(r.u16()?);
                if len < 4 {
                    return Err(Error("capability set too short"));
                }
                let body = r.bytes((len - 4).min(r.remaining()))?;
                let mut c = Reader::new(body);
                match kind {
                    1 => {
                        c.skip(10).ok();
                        let flags = c.u16().unwrap_or(0);
                        caps.fastpath_output = flags & 0x0001 != 0;
                        caps.no_compression_header = flags & 0x0400 != 0;
                    }
                    2 => {
                        caps.bpp = c.u16().unwrap_or(0);
                        c.skip(6).ok();
                        caps.width = c.u16().unwrap_or(0);
                        caps.height = c.u16().unwrap_or(0);
                        c.skip(4).ok(); // pad2octets, desktopResizeFlag
                        caps.compression = c.u16().is_ok_and(|f| f != 0);
                    }
                    13 => caps.input_flags = c.u16().unwrap_or(0),
                    26 => caps.max_request = c.u32().unwrap_or(0),
                    _ => {}
                }
            }
            Ok(Slow::ConfirmActive(caps))
        }
        0x7 => {
            r.skip(4 + 1 + 1 + 2)?; // shareId, pad, streamId, uncompressedLength
            let pdu_type2 = r.u8()?;
            let compressed = r.u8()?;
            r.skip(2)?;
            if compressed & 0x20 != 0 {
                return Err(Error("compressed share data (not negotiated)"));
            }
            let body = &data[r.position()..total];
            Ok(Slow::Data(pdu_type2, body))
        }
        t => Ok(Slow::Other(t)),
    }
}

/// The server's half of finalization ([MS-RDPBCGR] 2.2.1.19-2.2.1.22):
/// the answer to each of the client's finalization PDUs, None for others.
pub fn finalization_answer(pdu_type2: u8, body: &[u8]) -> Option<Vec<u8>> {
    let mut r = Reader::new(body);
    match pdu_type2 {
        PDUTYPE2_SYNCHRONIZE => {
            let mut b = Vec::new();
            wire::put_u16(&mut b, 1); // SYNCMSGTYPE_SYNC
            wire::put_u16(&mut b, mcs::USER_CHANNEL);
            Some(data_pdu(PDUTYPE2_SYNCHRONIZE, &b))
        }
        PDUTYPE2_CONTROL => {
            let action = r.u16().ok()?;
            let mut b = Vec::new();
            match action {
                CTRLACTION_COOPERATE => {
                    wire::put_u16(&mut b, CTRLACTION_COOPERATE);
                    wire::put_u16(&mut b, 0);
                    wire::put_u32(&mut b, 0);
                }
                CTRLACTION_REQUEST_CONTROL => {
                    wire::put_u16(&mut b, CTRLACTION_GRANTED_CONTROL);
                    wire::put_u16(&mut b, mcs::USER_CHANNEL);
                    wire::put_u32(&mut b, u32::from(mcs::SERVER_CHANNEL));
                }
                _ => return None,
            }
            Some(data_pdu(PDUTYPE2_CONTROL, &b))
        }
        PDUTYPE2_FONTLIST => {
            let mut b = Vec::new();
            // No entries, FONTMAP_FIRST | FONTMAP_LAST, entry size 4.
            for v in [0u16, 0, 0x0003, 0x0004] {
                wire::put_u16(&mut b, v);
            }
            Some(data_pdu(PDUTYPE2_FONTMAP, &b))
        }
        _ => None,
    }
}

/// The Shutdown Request Denied PDU (the session stays; the client
/// disconnects).
pub fn shutdown_denied() -> Vec<u8> {
    data_pdu(PDUTYPE2_SHUTDOWN_DENIED, &[])
}

/// The Set Error Info PDU: why the server is ending the connection.
pub fn set_error_info(code: u32) -> Vec<u8> {
    data_pdu(PDUTYPE2_SET_ERROR_INFO_PDU, &code.to_le_bytes())
}

/// The Deactivate All PDU.
pub fn deactivate_all() -> Vec<u8> {
    let mut b = Vec::new();
    wire::put_u32(&mut b, SHARE_ID);
    wire::put_u16(&mut b, 1);
    b.push(0);
    control(PDUTYPE_DEACTIVATEALLPDU, &b)
}

/// A rectangle (inclusive right and bottom on the wire, exclusive here).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Area {
    pub x: u16,
    pub y: u16,
    pub w: u16,
    pub h: u16,
}

/// The areas of a Refresh Rect PDU ([MS-RDPBCGR] 2.2.11.2).
pub fn parse_refresh(body: &[u8]) -> Result<Vec<Area>> {
    let mut r = Reader::new(body);
    let n = r.u8()?;
    r.skip(3)?;
    let mut areas = Vec::new();
    for _ in 0..n {
        let (left, top, right, bottom) = (r.u16()?, r.u16()?, r.u16()?, r.u16()?);
        if right >= left && bottom >= top {
            areas.push(Area { x: left, y: top, w: right - left + 1, h: bottom - top + 1 });
        }
    }
    Ok(areas)
}

/// A Suppress Output PDU: whether the client wants updates (its
/// allowDisplayUpdates).
pub fn parse_suppress(body: &[u8]) -> Result<bool> {
    Ok(Reader::new(body).u8()? != 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn data_pdus_round_trip() {
        let pdu = data_pdu(PDUTYPE2_SYNCHRONIZE, &[1, 0, 0xef, 0x03]);
        assert_eq!(parse_slow(&pdu), Ok(Slow::Data(PDUTYPE2_SYNCHRONIZE, &[1, 0, 0xef, 0x03][..])));
        let font = finalization_answer(PDUTYPE2_FONTLIST, &[0; 8]).unwrap();
        assert_eq!(
            parse_slow(&font),
            Ok(Slow::Data(PDUTYPE2_FONTMAP, &[0, 0, 0, 0, 3, 0, 4, 0][..]))
        );
        let granted = finalization_answer(PDUTYPE2_CONTROL, &[1, 0, 0, 0, 0, 0, 0, 0]).unwrap();
        let Ok(Slow::Data(PDUTYPE2_CONTROL, b)) = parse_slow(&granted) else { panic!() };
        assert_eq!(b, [2, 0, 0xef, 0x03, 0xea, 0x03, 0, 0]);
        assert_eq!(finalization_answer(PDUTYPE2_CONTROL, &[9, 0]), None);
    }

    #[test]
    fn demand_active_is_well_formed() {
        let pdu = demand_active(1024, 768, 32);
        assert_eq!(usize::from(u16::from_le_bytes([pdu[0], pdu[1]])), pdu.len());
        let mut r = Reader::new(&pdu[6..]);
        assert_eq!(r.u32().unwrap(), SHARE_ID);
        assert_eq!(r.u16().unwrap(), 4);
        let caps_len = usize::from(r.u16().unwrap());
        // The headers, shareId, the two lengths, the source descriptor,
        // the count, the pad and the sets (caps_len), the session id.
        assert_eq!(6 + 4 + 4 + 4 + caps_len + 4, pdu.len());
        assert_eq!(r.bytes(4).unwrap(), b"RDP\0");
        let count = r.u16().unwrap();
        r.skip(2).unwrap();
        let mut seen = 0;
        while r.remaining() > 4 {
            r.skip(2).unwrap();
            let len = usize::from(r.u16().unwrap());
            r.skip(len - 4).unwrap();
            seen += 1;
        }
        assert_eq!(seen, count);
        assert_eq!(license_valid_client().len(), 20);
    }

    #[test]
    fn refresh_and_suppress() {
        let body = [1, 0, 0, 0, 10, 0, 20, 0, 19, 0, 29, 0];
        assert_eq!(parse_refresh(&body).unwrap(), [Area { x: 10, y: 20, w: 10, h: 10 }]);
        assert_eq!(parse_suppress(&[0]), Ok(false));
        assert_eq!(parse_suppress(&[1]), Ok(true));
    }
}
