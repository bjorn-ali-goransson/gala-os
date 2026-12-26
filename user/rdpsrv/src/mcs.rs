//! MCS (T.125) and GCC (T.124) as RDP uses them ([MS-RDPBCGR] 2.2.1.3-
//! 2.2.1.9): the Connect Initial with the client's data blocks (core,
//! security, network, ...) and the server's Connect Response with its
//! own; Erect Domain, Attach User and Channel Join; Send Data Request and
//! Indication, the envelope of every slow-path PDU after them; and the
//! Disconnect Provider Ultimatum.

use alloc::vec::Vec;

use crate::wire::{self, Error, Reader, Result};

/// The I/O (global) channel.
pub const IO_CHANNEL: u16 = 1003;
/// The user channel the server gives the client (Attach User Confirm).
pub const USER_CHANNEL: u16 = 1007;
/// The server's own MCS id (the initiator of what it sends).
pub const SERVER_CHANNEL: u16 = 1002;
/// The first static virtual channel's id.
const FIRST_STATIC: u16 = 1004;

/// RNS_UD_* colour depth support (supportedColorDepths).
const SUPPORT_24BPP: u16 = 0x1;
const SUPPORT_16BPP: u16 = 0x2;
const SUPPORT_32BPP: u16 = 0x8;
/// earlyCapabilityFlags: RNS_UD_CS_WANT_32BPP_SESSION.
const WANT_32BPP: u16 = 0x2;

/// What the client said about itself (CS_CORE, CS_NET).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ClientData {
    /// RDP version (0x00080004 for RDP 5.0 and later, ...).
    pub version: u32,
    pub width: u16,
    pub height: u16,
    /// The colour depth the session will have: 32, 24 or 16 bits.
    pub bpp: u16,
    pub keyboard_layout: u32,
    pub build: u32,
    /// clientName (UTF-16 units).
    pub name: Vec<u16>,
    /// The serverSelectedProtocol the client echoes (it must be the one
    /// the server selected).
    pub selected_protocol: Option<u32>,
    /// The static virtual channels it asks for (names, ASCII).
    pub channels: Vec<[u8; 8]>,
}

/// Parses the BER Connect Initial ([MS-RDPBCGR] 2.2.1.3) carried in an
/// X.224 Data TPDU's payload.
pub fn parse_connect_initial(payload: &[u8]) -> Result<ClientData> {
    let mut r = Reader::new(payload);
    if r.u8()? != 0x7f || r.u8()? != 0x65 {
        return Err(Error("not an MCS Connect Initial"));
    }
    let n = r.ber_length()?;
    let mut r = Reader::new(r.bytes(n)?);
    r.ber_tlv(0x04)?; // callingDomainSelector
    r.ber_tlv(0x04)?; // calledDomainSelector
    r.ber_tlv(0x01)?; // upwardFlag
    for _ in 0..3 {
        r.ber_tlv(0x30)?; // target, minimum, maximum DomainParameters
    }
    let gcc = r.ber_tlv(0x04)?;
    // The Conference Create Request (PER): the T.124 object id, the
    // ConnectPDU's length, the request up to the H.221 key "Duca", then
    // the user data's length and the client data blocks.
    let at = gcc.windows(4).position(|w| w == b"Duca").ok_or(Error("no GCC client data"))?;
    let mut r = Reader::new(&gcc[at + 4..]);
    let n = r.per_length()?;
    let blocks = r.bytes(n.min(r.remaining()))?;
    parse_client_blocks(blocks)
}

fn parse_client_blocks(blocks: &[u8]) -> Result<ClientData> {
    let mut data = ClientData::default();
    let mut core = false;
    let mut r = Reader::new(blocks);
    while r.remaining() >= 4 {
        let kind = r.u16()?;
        let len = usize::from(r.u16()?);
        if len < 4 {
            return Err(Error("client data block too short"));
        }
        let body = r.bytes(len - 4)?;
        match kind {
            0xc001 => {
                parse_core(body, &mut data)?;
                core = true;
            }
            0xc003 => {
                let mut b = Reader::new(body);
                let count = b.u32()?;
                if count > 31 {
                    return Err(Error("more than 31 static channels"));
                }
                for _ in 0..count {
                    let mut name = [0u8; 8];
                    name.copy_from_slice(b.bytes(8)?);
                    b.skip(4)?; // options
                    data.channels.push(name);
                }
            }
            _ => {}
        }
    }
    if !core {
        return Err(Error("no client core data"));
    }
    Ok(data)
}

fn parse_core(body: &[u8], data: &mut ClientData) -> Result<()> {
    let mut b = Reader::new(body);
    data.version = b.u32()?;
    data.width = b.u16()?;
    data.height = b.u16()?;
    let color_depth = b.u16()?;
    b.skip(2)?; // SASSequence
    data.keyboard_layout = b.u32()?;
    data.build = b.u32()?;
    data.name = wire::utf16(b.bytes(32)?);
    b.skip(12 + 64)?; // keyboard type, subtype, function keys, IME file
    // RNS_UD_COLOR_8BPP 0xca01 is all a client with no more fields gives.
    data.bpp = if color_depth == 0xca01 { 8 } else { 16 };
    let optional = |b: &mut Reader<'_>| -> Option<(u16, u16, u16)> {
        b.skip(2 + 2 + 4).ok()?; // postBeta2ColorDepth, product id, serial
        let high = b.u16().ok()?;
        let supported = b.u16().ok()?;
        let early = b.u16().unwrap_or(0);
        Some((high, supported, early))
    };
    if let Some((high, supported, early)) = optional(&mut b) {
        data.bpp = if supported & SUPPORT_32BPP != 0 && (early & WANT_32BPP != 0 || high == 32) {
            32
        } else if supported & SUPPORT_24BPP != 0 && high >= 24 {
            24
        } else if supported & SUPPORT_16BPP != 0 {
            16
        } else {
            0
        };
        // clientDigProductId, connectionType, pad, serverSelectedProtocol.
        if b.skip(64 + 2).is_ok() {
            data.selected_protocol = b.u32().ok();
        }
    }
    if data.bpp != 16 && data.bpp != 24 && data.bpp != 32 {
        return Err(Error("no colour depth of 16, 24 or 32 bits"));
    }
    if data.width == 0 || data.height == 0 {
        return Err(Error("empty desktop size"));
    }
    Ok(())
}

/// The static channels' ids, in the client's order.
pub fn channel_ids(data: &ClientData) -> Vec<u16> {
    (0..data.channels.len() as u16).map(|i| FIRST_STATIC + i).collect()
}

/// The BER Connect Response ([MS-RDPBCGR] 2.2.1.4) with the GCC Conference
/// Create Response and the server's data blocks: SC_CORE (`requested`,
/// the client's requestedProtocols), SC_SECURITY (no encryption: TLS
/// protects the connection), SC_NET (the I/O channel and one id per
/// static channel).
pub fn connect_response(data: &ClientData, requested: u32) -> Vec<u8> {
    let mut blocks = Vec::new();
    // SC_CORE: RDP 10.7's version, the client's protocols, no early
    // capability flags.
    wire::put_u16(&mut blocks, 0x0c01);
    wire::put_u16(&mut blocks, 16);
    wire::put_u32(&mut blocks, 0x0008_0004);
    wire::put_u32(&mut blocks, requested);
    wire::put_u32(&mut blocks, 0);
    // SC_SECURITY: ENCRYPTION_METHOD_NONE, ENCRYPTION_LEVEL_NONE.
    wire::put_u16(&mut blocks, 0x0c02);
    wire::put_u16(&mut blocks, 12);
    wire::put_u32(&mut blocks, 0);
    wire::put_u32(&mut blocks, 0);
    // SC_NET.
    let ids = channel_ids(data);
    let pad = ids.len() % 2;
    wire::put_u16(&mut blocks, 0x0c03);
    wire::put_u16(&mut blocks, (8 + 2 * (ids.len() + pad)) as u16);
    wire::put_u16(&mut blocks, IO_CHANNEL);
    wire::put_u16(&mut blocks, ids.len() as u16);
    for id in &ids {
        wire::put_u16(&mut blocks, *id);
    }
    if pad != 0 {
        wire::put_u16(&mut blocks, 0);
    }
    // ConferenceCreateResponse (PER): node id, tag, result success, one
    // user data set keyed "McDn", its length, the blocks.
    let mut ccr = Vec::new();
    ccr.extend_from_slice(&[0x14, 0x76, 0x0a, 0x01, 0x01, 0x00, 0x01, 0xc0, 0x00]);
    ccr.extend_from_slice(b"McDn");
    wire::put_per_length(&mut ccr, blocks.len());
    ccr.extend_from_slice(&blocks);
    let mut gcc = Vec::new();
    // ConnectData: T.124's object id, then the ConnectPDU's length.
    gcc.extend_from_slice(&[0x00, 0x05, 0x00, 0x14, 0x7c, 0x00, 0x01]);
    wire::put_per_length(&mut gcc, ccr.len());
    gcc.extend_from_slice(&ccr);
    let mut body = Vec::new();
    wire::put_ber(&mut body, 0x0a, &[0]); // result: rt-successful
    wire::put_ber(&mut body, 0x02, &[0]); // calledConnectId
    // DomainParameters: 34 channels, 3 users, 0 tokens, 1 priority,
    // throughput 0, height 1, PDUs up to 65528 bytes, protocol 2.
    let mut params = Vec::new();
    for v in [&[34u8][..], &[3], &[0], &[1], &[0], &[1], &[0x00, 0xff, 0xf8], &[2]] {
        wire::put_ber(&mut params, 0x02, v);
    }
    wire::put_ber(&mut body, 0x30, &params);
    wire::put_ber(&mut body, 0x04, &gcc);
    let mut out = vec![0x7f, 0x66];
    wire::put_ber_length(&mut out, body.len());
    out.extend_from_slice(&body);
    out
}

/// The MCS domain PDUs a client sends after the Connect Initial (PER,
/// T.125's DomainMCSPDU choice in the first byte's high six bits).
#[derive(Debug, PartialEq, Eq)]
pub enum Domain<'a> {
    ErectDomain,
    AttachUser,
    ChannelJoin {
        user: u16,
        channel: u16,
    },
    /// Send Data Request: a slow-path PDU for `channel`.
    SendData {
        channel: u16,
        data: &'a [u8],
    },
    /// Disconnect Provider Ultimatum (its reason).
    Disconnect(u8),
}

pub fn parse_domain(payload: &[u8]) -> Result<Domain<'_>> {
    let mut r = Reader::new(payload);
    let first = r.u8()?;
    Ok(match first >> 2 {
        1 => Domain::ErectDomain,
        8 => {
            // DisconnectProviderUltimatum: the reason's 3 bits straddle
            // the first two bytes.
            let second = r.u8().unwrap_or(0);
            Domain::Disconnect(((first & 3) << 1) | (second >> 7))
        }
        10 => Domain::AttachUser,
        14 => {
            let user = r.u16_be()?.wrapping_add(1001);
            let channel = r.u16_be()?;
            Domain::ChannelJoin { user, channel }
        }
        25 => {
            r.skip(2)?; // initiator
            let channel = r.u16_be()?;
            r.skip(1)?; // dataPriority, segmentation
            let n = r.per_length()?;
            Domain::SendData { channel, data: r.bytes(n)? }
        }
        _ => return Err(Error("unexpected MCS domain PDU")),
    })
}

/// Attach User Confirm: success, the user channel.
pub fn attach_user_confirm() -> Vec<u8> {
    let mut out = vec![0x2e, 0x00];
    wire::put_u16_be(&mut out, USER_CHANNEL - 1001);
    out
}

/// Channel Join Confirm: success for `channel`.
pub fn channel_join_confirm(channel: u16) -> Vec<u8> {
    let mut out = vec![0x3e, 0x00];
    wire::put_u16_be(&mut out, USER_CHANNEL - 1001);
    wire::put_u16_be(&mut out, channel);
    wire::put_u16_be(&mut out, channel);
    out
}

/// Send Data Indication: `data` on `channel` from the server.
pub fn send_data_indication(channel: u16, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() + 8);
    out.push(0x68);
    wire::put_u16_be(&mut out, SERVER_CHANNEL - 1001);
    wire::put_u16_be(&mut out, channel);
    out.push(0x70);
    wire::put_per_length(&mut out, data.len());
    out.extend_from_slice(data);
    out
}

/// Disconnect Provider Ultimatum, reason rn-provider-initiated (1).
pub fn disconnect_ultimatum() -> Vec<u8> {
    vec![0x20, 0x80]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domain_pdus() {
        assert_eq!(parse_domain(&[0x04, 0x01, 0x00, 0x01, 0x00]), Ok(Domain::ErectDomain));
        assert_eq!(parse_domain(&[0x28]), Ok(Domain::AttachUser));
        assert_eq!(
            parse_domain(&[0x38, 0x00, 0x06, 0x03, 0xeb]),
            Ok(Domain::ChannelJoin { user: 1007, channel: 1003 })
        );
        assert_eq!(
            parse_domain(&[0x64, 0x00, 0x06, 0x03, 0xeb, 0x70, 0x02, 0xaa, 0xbb]),
            Ok(Domain::SendData { channel: 1003, data: &[0xaa, 0xbb] })
        );
        // rn-user-requested (3), as mstsc sends it.
        assert_eq!(parse_domain(&[0x21, 0x80]), Ok(Domain::Disconnect(3)));
        assert_eq!(parse_domain(&disconnect_ultimatum()), Ok(Domain::Disconnect(1)));
        assert_eq!(attach_user_confirm(), [0x2e, 0, 0, 6]);
        assert_eq!(channel_join_confirm(1003), [0x3e, 0, 0, 6, 0x03, 0xeb, 0x03, 0xeb]);
        let long = [0u8; 300];
        let ind = send_data_indication(1003, &long);
        assert_eq!(&ind[..7], [0x68, 0, 1, 0x03, 0xeb, 0x70, 0x81]);
        assert_eq!(ind[7], 0x2c);
    }
}
