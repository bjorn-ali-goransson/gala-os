//! The first PDUs of a connection ([MS-RDPBCGR] 2.2.1.1-2.2.1.2): TPKT
//! (RFC 1006), the X.224 Connection Request with its cookie and RDP
//! Negotiation Request, and the server's Connection Confirm with an RDP
//! Negotiation Response or Failure; the X.224 Data TPDU header the
//! slow-path PDUs that follow are carried in; and the length of the next
//! PDU on the wire, TPKT or fast-path ([MS-RDPBCGR] 2.2.8.1.2, 2.2.9.1.2).

use alloc::vec::Vec;

use crate::wire::{Error, Reader, Result};

/// Security protocols (requestedProtocols, selectedProtocol).
pub const PROTOCOL_RDP: u32 = 0;
pub const PROTOCOL_SSL: u32 = 1;
pub const PROTOCOL_HYBRID: u32 = 2;
pub const PROTOCOL_RDSTLS: u32 = 4;
pub const PROTOCOL_HYBRID_EX: u32 = 8;

/// RDP_NEG_FAILURE codes.
pub const SSL_REQUIRED_BY_SERVER: u32 = 1;
pub const HYBRID_REQUIRED_BY_SERVER: u32 = 5;

/// RDP_NEG_RSP flags: extended client data blocks are understood.
const EXTENDED_CLIENT_DATA_SUPPORTED: u8 = 0x01;

/// What a Connection Request said.
#[derive(Debug, PartialEq, Eq)]
pub struct ConnectionRequest {
    /// The `Cookie: mstshash=` value (the user name mstsc puts there), if
    /// any: for the log only.
    pub cookie: Option<Vec<u8>>,
    /// requestedProtocols of the RDP Negotiation Request; None when the
    /// request carried none (a client of Standard RDP Security only).
    pub requested: Option<u32>,
}

/// How the server answers a Connection Request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    /// Go on with this protocol (PROTOCOL_HYBRID or _HYBRID_EX; with
    /// `require_hybrid` off, as the host tests run, PROTOCOL_SSL too).
    Select(u32),
    /// Answer with an RDP Negotiation Failure of this code.
    Refuse(u32),
    /// Close the connection: the client sent no negotiation request, so
    /// no failure can be sent back ([MS-RDPBCGR] 3.3.5.3.1: negotiation
    /// data MUST NOT be sent to such a client), and only Standard RDP
    /// Security, which gala never offers, would serve it.
    Drop,
}

/// The server's choice ([MS-RDPBCGR] 5.4.2.1). Network level
/// authentication is required, as Windows requires it by default: a
/// client that does not offer CredSSP gets HYBRID_REQUIRED_BY_SERVER.
/// PROTOCOL_HYBRID_EX is taken when offered (the Early User Authorization
/// Result PDU then says whether the logon may go on). RDP's own RC4
/// security (Standard RDP Security) is never offered.
pub fn decide(requested: Option<u32>, require_hybrid: bool) -> Decision {
    let Some(r) = requested else { return Decision::Drop };
    if r & PROTOCOL_HYBRID_EX != 0 && r & PROTOCOL_HYBRID != 0 {
        Decision::Select(PROTOCOL_HYBRID_EX)
    } else if r & PROTOCOL_HYBRID != 0 {
        Decision::Select(PROTOCOL_HYBRID)
    } else if require_hybrid {
        Decision::Refuse(HYBRID_REQUIRED_BY_SERVER)
    } else if r & PROTOCOL_SSL != 0 {
        Decision::Select(PROTOCOL_SSL)
    } else {
        Decision::Refuse(SSL_REQUIRED_BY_SERVER)
    }
}

/// The length of the PDU at the start of `buf` (TPKT, or a fast-path
/// PDU's own length), once enough of its header is there; None while
/// more is needed. Err for a length that cannot be.
pub fn pdu_length(buf: &[u8]) -> Result<Option<usize>> {
    let Some(&first) = buf.first() else { return Ok(None) };
    let n = if first == 0x03 {
        if buf.len() < 4 {
            return Ok(None);
        }
        usize::from(u16::from_be_bytes([buf[2], buf[3]]))
    } else {
        // Fast-path: action 0 in the low two bits.
        if first & 0x03 != 0 {
            return Err(Error("neither TPKT nor fast-path"));
        }
        let Some(&b1) = buf.get(1) else { return Ok(None) };
        if b1 & 0x80 == 0 {
            usize::from(b1)
        } else {
            let Some(&b2) = buf.get(2) else { return Ok(None) };
            (usize::from(b1 & 0x7f) << 8) | usize::from(b2)
        }
    };
    if n < 4 && first == 0x03 || n < 2 {
        return Err(Error("PDU length too short"));
    }
    Ok(Some(n))
}

/// Parses a TPKT-framed X.224 Connection Request ([MS-RDPBCGR] 2.2.1.1).
pub fn parse_connection_request(pdu: &[u8]) -> Result<ConnectionRequest> {
    let mut r = Reader::new(pdu);
    if r.u8()? != 3 {
        return Err(Error("not TPKT"));
    }
    r.skip(1)?;
    if usize::from(r.u16_be()?) != pdu.len() || pdu.len() < 11 {
        return Err(Error("TPKT length mismatch"));
    }
    let li = usize::from(r.u8()?);
    if li + 5 != pdu.len() {
        return Err(Error("X.224 length indicator mismatch"));
    }
    if r.u8()? & 0xf0 != 0xe0 {
        return Err(Error("not an X.224 Connection Request"));
    }
    r.skip(4)?; // destination and source references
    if r.u8()? & 0xf0 != 0 {
        return Err(Error("not X.224 class 0"));
    }
    let mut data = r.rest();
    let mut cookie = None;
    if let Some(stripped) = data.strip_prefix(b"Cookie: mstshash=".as_slice()) {
        let end =
            stripped.windows(2).position(|w| w == b"\r\n").ok_or(Error("cookie not ended"))?;
        cookie = Some(stripped[..end].to_vec());
        data = &stripped[end + 2..];
    } else if data.starts_with(b"Cookie: msts=") {
        // A routing token: ignored ([MS-RDPBCGR] 3.3.5.3.1).
        let end = data.windows(2).position(|w| w == b"\r\n").ok_or(Error("token not ended"))?;
        data = &data[end + 2..];
    }
    let mut requested = None;
    if data.len() >= 8 && data[0] == 1 {
        let mut n = Reader::new(data);
        n.skip(2)?;
        if n.u16()? != 8 {
            return Err(Error("RDP_NEG_REQ length is not 8"));
        }
        requested = Some(n.u32()?);
    }
    Ok(ConnectionRequest { cookie, requested })
}

/// The X.224 Connection Confirm with RDP_NEG_RSP selecting `protocol`.
pub fn connection_confirm(protocol: u32) -> Vec<u8> {
    confirm(2, EXTENDED_CLIENT_DATA_SUPPORTED, protocol)
}

/// The X.224 Connection Confirm with RDP_NEG_FAILURE `code`.
pub fn connection_failure(code: u32) -> Vec<u8> {
    confirm(3, 0, code)
}

fn confirm(kind: u8, flags: u8, value: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(19);
    out.extend_from_slice(&[3, 0, 0, 19, 14, 0xd0, 0, 0, 0x12, 0x34, 0]);
    out.extend_from_slice(&[kind, flags, 8, 0]);
    out.extend_from_slice(&value.to_le_bytes());
    out
}

/// TPKT and X.224 Data around `payload` (a slow-path PDU).
pub fn data(payload: &[u8]) -> Vec<u8> {
    let n = payload.len() + 7;
    let mut out = Vec::with_capacity(n);
    out.extend_from_slice(&[3, 0, (n >> 8) as u8, n as u8, 2, 0xf0, 0x80]);
    out.extend_from_slice(payload);
    out
}

/// The payload of a TPKT-framed X.224 Data TPDU.
pub fn parse_data(pdu: &[u8]) -> Result<&[u8]> {
    if pdu.len() < 7 || pdu[0] != 3 || pdu[4] != 2 || pdu[5] != 0xf0 {
        return Err(Error("not an X.224 Data TPDU"));
    }
    Ok(&pdu[7..])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn freerdp_connection_request_with_cookie_and_negotiation() {
        // What FreeRDP 3.33 sends (`/u:galatest`): the cookie, then
        // SSL | HYBRID | HYBRID_EX.
        let pdu = [
            3, 0, 0, 0x2e, 0x29, 0xe0, 0, 0, 0, 0, 0, b'C', b'o', b'o', b'k', b'i', b'e', b':',
            b' ', b'm', b's', b't', b's', b'h', b'a', b's', b'h', b'=', b'g', b'a', b'l', b'a',
            b't', b'e', b's', b't', b'\r', b'\n', 1, 0, 8, 0, 0x0b, 0, 0, 0,
        ];
        let r = parse_connection_request(&pdu).unwrap();
        assert_eq!(r.cookie.as_deref(), Some(&b"galatest"[..]));
        assert_eq!(r.requested, Some(0x0b));
        assert_eq!(decide(r.requested, true), Decision::Select(PROTOCOL_HYBRID_EX));
    }

    #[test]
    fn network_level_authentication_is_required() {
        assert_eq!(
            decide(Some(PROTOCOL_HYBRID | PROTOCOL_SSL), true),
            Decision::Select(PROTOCOL_HYBRID)
        );
        assert_eq!(decide(Some(PROTOCOL_SSL), true), Decision::Refuse(HYBRID_REQUIRED_BY_SERVER));
        assert_eq!(decide(Some(PROTOCOL_RDP), true), Decision::Refuse(HYBRID_REQUIRED_BY_SERVER));
        assert_eq!(decide(None, true), Decision::Drop);
        // The host tests' TLS-only connection.
        assert_eq!(decide(Some(PROTOCOL_SSL), false), Decision::Select(PROTOCOL_SSL));
        assert_eq!(decide(Some(PROTOCOL_RDP), false), Decision::Refuse(SSL_REQUIRED_BY_SERVER));
    }

    #[test]
    fn a_request_without_negotiation_and_bad_ones() {
        let pdu = [3, 0, 0, 11, 6, 0xe0, 0, 0, 0, 0, 0];
        assert_eq!(parse_connection_request(&pdu).unwrap().requested, None);
        assert!(parse_connection_request(&[3, 0, 0, 12, 6, 0xe0, 0, 0, 0, 0, 0]).is_err());
        assert!(parse_connection_request(&[3, 0, 0, 11, 6, 0xd0, 0, 0, 0, 0, 0]).is_err());
    }

    #[test]
    fn confirm_failure_and_lengths() {
        let c = connection_confirm(PROTOCOL_HYBRID);
        assert_eq!(c, [3, 0, 0, 19, 14, 0xd0, 0, 0, 0x12, 0x34, 0, 2, 1, 8, 0, 2, 0, 0, 0]);
        assert_eq!(&connection_failure(5)[11..], [3, 0, 8, 0, 5, 0, 0, 0]);
        assert_eq!(pdu_length(&c), Ok(Some(19)));
        assert_eq!(pdu_length(&[3, 0]), Ok(None));
        assert_eq!(pdu_length(&[0x00, 0x05]), Ok(Some(5)));
        assert_eq!(pdu_length(&[0x00, 0x81, 0x02]), Ok(Some(0x102)));
        assert_eq!(pdu_length(&[0x00, 0x81]), Ok(None));
        assert!(pdu_length(&[0x01, 5]).is_err());
        assert_eq!(parse_data(&data(b"hi")).unwrap(), b"hi");
    }
}
