//! Asking the router to forward a UDP port: PCP (RFC 6887) first, then
//! NAT-PMP (RFC 6886), both on the router's UDP port 5351. The messages
//! and their answers; the program sends them (and retries as the RFCs
//! say: 250 ms, doubling).
//!
//! UPnP IGD (SSDP discovery, SOAP over HTTP) is not spoken yet (ROADMAP
//! RS): a router that offers only UPnP gives no mapping, and the offer
//! says so.

use alloc::string::String;
use alloc::vec::Vec;

/// The port a PCP or NAT-PMP server listens on.
pub const SERVER_PORT: u16 = 5351;
/// UDP's protocol number.
const UDP: u8 = 17;
/// PCP's version.
const PCP_VERSION: u8 = 2;
/// PCP's MAP opcode.
const MAP: u8 = 1;

/// A mapping the router made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Mapping {
    /// The router's public address.
    pub external: [u8; 4],
    pub external_port: u16,
    pub internal_port: u16,
    /// Seconds the router keeps it; renew before half of it has passed.
    pub lifetime: u32,
}

/// What an answer says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Reply {
    Mapped(Mapping),
    /// The router answered with a refusal: its result code and what it
    /// means.
    Refused(u16, &'static str),
    /// A PCP router that speaks only NAT-PMP (or the reverse): try the
    /// other.
    OtherVersion,
    /// Not an answer to this request (another nonce, port or opcode).
    NotOurs,
}

/// The protocol a mapping was made with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Protocol {
    Pcp,
    NatPmp,
}

impl Protocol {
    pub fn name(self) -> &'static str {
        match self {
            Protocol::Pcp => "PCP",
            Protocol::NatPmp => "NAT-PMP",
        }
    }
}

fn v4_mapped(a: [u8; 4]) -> [u8; 16] {
    let mut m = [0u8; 16];
    m[10] = 0xff;
    m[11] = 0xff;
    m[12..].copy_from_slice(&a);
    m
}

/// A PCP MAP request (RFC 6887 7.1, 11.1) for UDP `port` from `client`
/// (this machine's address as the router sees it), `lifetime` seconds (0
/// deletes the mapping); `nonce` identifies it.
pub fn pcp_map(client: [u8; 4], port: u16, lifetime: u32, nonce: [u8; 12]) -> Vec<u8> {
    let mut m = Vec::with_capacity(60);
    m.extend_from_slice(&[PCP_VERSION, MAP, 0, 0]);
    m.extend_from_slice(&lifetime.to_be_bytes());
    m.extend_from_slice(&v4_mapped(client));
    m.extend_from_slice(&nonce);
    m.extend_from_slice(&[UDP, 0, 0, 0]);
    m.extend_from_slice(&port.to_be_bytes());
    // The external port suggested: the same; the address: any IPv4.
    m.extend_from_slice(&port.to_be_bytes());
    m.extend_from_slice(&v4_mapped([0; 4]));
    m
}

/// PCP's result codes (RFC 6887 7.4).
pub fn pcp_result(code: u8) -> &'static str {
    match code {
        0 => "success",
        1 => "unsupported version",
        2 => "not authorized (the router does not let this machine map ports)",
        3 => "malformed request",
        4 => "unsupported opcode",
        5 => "unsupported option",
        6 => "malformed option",
        7 => "network failure (the router has no public address yet)",
        8 => "no resources",
        9 => "unsupported protocol",
        10 => "user exceeded quota",
        11 => "cannot provide external (the port asked for is taken)",
        12 => "address mismatch (a NAT between this machine and the router)",
        13 => "excessive remote peers",
        _ => "an unknown result",
    }
}

/// The answer to [`pcp_map`] with `nonce` for `port`.
pub fn pcp_reply(b: &[u8], port: u16, nonce: [u8; 12]) -> Reply {
    // A NAT-PMP server answers a version it does not know with its own
    // version 0 and result 1 (RFC 6887 9; RFC 6886 3.5).
    if b.len() >= 4 && b[0] == 0 && b[1] == 128 + MAP {
        return Reply::OtherVersion;
    }
    if b.len() < 4 || b[1] != 0x80 | MAP {
        return Reply::NotOurs;
    }
    if b[0] != PCP_VERSION {
        return if b[3] == 1 { Reply::OtherVersion } else { Reply::NotOurs };
    }
    let result = b[3];
    if b.len() < 60 || b[24..36] != nonce || b[36] != UDP {
        // A refusal may come without the opcode's data.
        if result != 0 && b.len() >= 24 {
            return if result == 1 {
                Reply::OtherVersion
            } else {
                Reply::Refused(result.into(), pcp_result(result))
            };
        }
        return Reply::NotOurs;
    }
    if u16::from_be_bytes([b[40], b[41]]) != port {
        return Reply::NotOurs;
    }
    if result != 0 {
        return Reply::Refused(result.into(), pcp_result(result));
    }
    let lifetime = u32::from_be_bytes([b[4], b[5], b[6], b[7]]);
    let ext = &b[44..60];
    if ext[..12] != v4_mapped([0; 4])[..12] {
        return Reply::Refused(0, "the router gave an IPv6 address for an IPv4 mapping");
    }
    Reply::Mapped(Mapping {
        external: ext[12..].try_into().expect("4"),
        external_port: u16::from_be_bytes([b[42], b[43]]),
        internal_port: port,
        lifetime,
    })
}

/// NAT-PMP's request for the router's public address (RFC 6886 3.2).
pub fn natpmp_address() -> [u8; 2] {
    [0, 0]
}

/// NAT-PMP's request to map UDP `port` (RFC 6886 3.3); lifetime 0
/// deletes it.
pub fn natpmp_map(port: u16, lifetime: u32) -> [u8; 12] {
    let mut m = [0u8; 12];
    m[1] = 1;
    m[4..6].copy_from_slice(&port.to_be_bytes());
    m[6..8].copy_from_slice(&port.to_be_bytes());
    m[8..12].copy_from_slice(&lifetime.to_be_bytes());
    m
}

/// NAT-PMP's result codes (RFC 6886 3.5).
pub fn natpmp_result(code: u16) -> &'static str {
    match code {
        0 => "success",
        1 => "unsupported version",
        2 => "not authorized (mapping is turned off on the router)",
        3 => "network failure (the router has no public address yet)",
        4 => "out of resources",
        5 => "unsupported opcode",
        _ => "an unknown result",
    }
}

/// The answer to [`natpmp_address`]: the public address.
pub fn natpmp_address_reply(b: &[u8]) -> Result<[u8; 4], Reply> {
    if b.len() < 12 || b[0] != 0 || b[1] != 128 {
        return Err(Reply::NotOurs);
    }
    let result = u16::from_be_bytes([b[2], b[3]]);
    if result != 0 {
        return Err(Reply::Refused(result, natpmp_result(result)));
    }
    Ok(b[8..12].try_into().expect("4"))
}

/// The answer to [`natpmp_map`] for `port`, with the address
/// [`natpmp_address_reply`] gave.
pub fn natpmp_map_reply(b: &[u8], port: u16, external: [u8; 4]) -> Reply {
    if b.len() < 4 || b[0] != 0 || b[1] != 129 {
        return Reply::NotOurs;
    }
    let result = u16::from_be_bytes([b[2], b[3]]);
    if result != 0 {
        return Reply::Refused(result, natpmp_result(result));
    }
    if b.len() < 16 || u16::from_be_bytes([b[8], b[9]]) != port {
        return Reply::NotOurs;
    }
    Reply::Mapped(Mapping {
        external,
        external_port: u16::from_be_bytes([b[10], b[11]]),
        internal_port: port,
        lifetime: u32::from_be_bytes([b[12], b[13], b[14], b[15]]),
    })
}

/// Why a public address is not one a browser can reach, if it is not.
pub fn unreachable_reason(a: [u8; 4]) -> Option<String> {
    use alloc::format;
    let [x, y, z, w] = a;
    if remote_link::is_cgnat_v4(a) {
        return Some(format!(
            "the router's own address {x}.{y}.{z}.{w} is in your provider's shared range (100.64.0.0/10, \
             carrier-grade NAT): the router is itself behind the provider's NAT, which does not forward ports"
        ));
    }
    if !remote_link::is_public_v4(a) {
        return Some(format!(
            "the router's own address {x}.{y}.{z}.{w} is a private one: there is another router between it and \
             the internet"
        ));
    }
    None
}
