//! The remote session's link and pairing, as both ends see them (ROADMAP
//! RS; ARCHITECTURE "Remote sessions from a browser"; SECURITY "Remote
//! sessions from a browser").
//!
//! - [`Link`]: what the QR code's URL carries after `#` (the fragment,
//!   which a browser never sends to any server): gala's public address
//!   and UDP port, the SHA-256 fingerprint of gala's DTLS certificate,
//!   and the session secret, a fresh 128-bit value per offer. Encoded
//!   compactly (base64url of 56 or 68 bytes) so that the QR code stays
//!   small.
//! - The ICE credentials both ends derive from the secret
//!   ([`Link::ice_ufrag`], [`Link::ice_password`]): gala's connectivity
//!   checks verify only with the password, so only a holder of the link
//!   gets past STUN.
//! - [`answer_sdp`]: the answer the page sets as its remote description
//!   (an ICE-lite DTLS server at the link's address; the libp2p WebRTC
//!   Direct technique, without SDP munging).
//! - [`pair`]: the pairing over the data channel: a 6-digit code shown on
//!   gala's screen, typed by the remote user, run through SPAKE2 bound to
//!   both DTLS fingerprints and the secret.

#![no_std]

extern crate alloc;
#[cfg(test)]
extern crate std;

pub mod pair;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use hmac::{Hmac, Mac};
use sha2::Sha256;

/// The page the link opens (its directory URL, which GitHub Pages serves
/// without a redirect).
pub const PAGE: &str = "https://gala-os.com/connect/";
/// The link format's version (the fragment's first byte).
pub const VERSION: u8 = 1;

const URL_SAFE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const STANDARD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Base64 without padding in `alphabet`.
fn base64(data: &[u8], alphabet: &[u8; 64]) -> String {
    let mut s = String::with_capacity(data.len().div_ceil(3) * 4);
    for c in data.chunks(3) {
        let n = u32::from(c[0]) << 16
            | u32::from(*c.get(1).unwrap_or(&0)) << 8
            | u32::from(*c.get(2).unwrap_or(&0));
        let chars = c.len() + 1;
        for i in 0..chars {
            s.push(char::from(alphabet[(n >> (18 - 6 * i) & 63) as usize]));
        }
    }
    s
}

fn unbase64url(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let mut acc = 0u32;
    let mut bits = 0;
    for b in s.bytes() {
        let v = URL_SAFE.iter().position(|&a| a == b)? as u32;
        acc = acc << 6 | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Some(out)
}

/// An address: IPv4 or IPv6, and the UDP port.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Address {
    V4([u8; 4]),
    V6([u8; 16]),
}

impl core::fmt::Display for Address {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Address::V4(a) => write!(f, "{}.{}.{}.{}", a[0], a[1], a[2], a[3]),
            Address::V6(a) => {
                for i in 0..8 {
                    if i > 0 {
                        f.write_str(":")?;
                    }
                    write!(f, "{:x}", u16::from_be_bytes([a[2 * i], a[2 * i + 1]]))?;
                }
                Ok(())
            }
        }
    }
}

/// Why a fragment is not a link.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkError {
    /// Not base64url.
    Encoding,
    /// Another version of the format (a newer gala's link, an older page).
    Version(u8),
    /// The wrong length for its address family.
    Length,
}

impl LinkError {
    pub fn describe(self) -> &'static str {
        match self {
            LinkError::Encoding => "the link is damaged (not base64url)",
            LinkError::Version(_) => "the link is of another version of gala",
            LinkError::Length => "the link is cut short or too long",
        }
    }
}

/// What the QR code carries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Link {
    pub address: Address,
    pub port: u16,
    /// SHA-256 of gala's DTLS certificate.
    pub fingerprint: [u8; 32],
    /// The offer's secret: fresh per offer, never reused.
    pub secret: [u8; 16],
}

fn hmac(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut m = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("HMAC takes any key");
    for p in parts {
        m.update(p);
    }
    m.finalize().into_bytes().into()
}

impl Link {
    /// The fragment: base64url of version, family (4 or 6), address,
    /// port, fingerprint, secret.
    pub fn encode(&self) -> String {
        let mut b = Vec::with_capacity(67);
        b.push(VERSION);
        match self.address {
            Address::V4(a) => {
                b.push(4);
                b.extend_from_slice(&a);
            }
            Address::V6(a) => {
                b.push(6);
                b.extend_from_slice(&a);
            }
        }
        b.extend_from_slice(&self.port.to_be_bytes());
        b.extend_from_slice(&self.fingerprint);
        b.extend_from_slice(&self.secret);
        base64(&b, URL_SAFE)
    }

    pub fn decode(fragment: &str) -> Result<Link, LinkError> {
        let b = unbase64url(fragment.trim_start_matches('#')).ok_or(LinkError::Encoding)?;
        if b.len() < 2 {
            return Err(LinkError::Length);
        }
        if b[0] != VERSION {
            return Err(LinkError::Version(b[0]));
        }
        let (address, rest) = match b[1] {
            4 if b.len() == 2 + 4 + 50 => (Address::V4(b[2..6].try_into().expect("4")), &b[6..]),
            6 if b.len() == 2 + 16 + 50 => {
                (Address::V6(b[2..18].try_into().expect("16")), &b[18..])
            }
            _ => return Err(LinkError::Length),
        };
        Ok(Link {
            address,
            port: u16::from_be_bytes([rest[0], rest[1]]),
            fingerprint: rest[2..34].try_into().expect("32"),
            secret: rest[34..50].try_into().expect("16"),
        })
    }

    /// The whole URL the QR code shows.
    pub fn url(&self) -> String {
        format!("{PAGE}#{}", self.encode())
    }

    /// gala's ICE username fragment: 16 ice-chars from the secret.
    pub fn ice_ufrag(&self) -> String {
        let h = hmac(&self.secret, &[b"gala remote ice ufrag"]);
        let mut s = base64(&h[..12], STANDARD);
        s.truncate(16);
        s
    }

    /// gala's ICE password: 43 ice-chars from the secret (RFC 8839 wants
    /// at least 22, 128 bits of randomness).
    pub fn ice_password(&self) -> String {
        base64(&hmac(&self.secret, &[b"gala remote ice password"]), STANDARD)
    }

    /// The fingerprint as the SDP writes it (RFC 8122: upper-case hex
    /// pairs and colons).
    pub fn fingerprint_sdp(&self) -> String {
        let mut s = String::with_capacity(95);
        for (i, b) in self.fingerprint.iter().enumerate() {
            if i > 0 {
                s.push(':');
            }
            s.push_str(&format!("{b:02X}"));
        }
        s
    }
}

/// The SCTP port of both ends (the convention, RFC 8841).
pub const SCTP_PORT: u16 = 5000;
/// The largest message the page may send (the answer's
/// `a=max-message-size`); gala's association reassembles within its
/// receive window.
pub const MAX_MESSAGE: u32 = 65536;

/// The SDP answer the page sets as its remote description: an ICE-lite
/// agent (gala) at the link's address with the derived credentials, the
/// DTLS server (`setup:passive`) whose certificate has the link's
/// fingerprint, one data channel section with the offer's `mid`.
pub fn answer_sdp(link: &Link, mid: &str) -> String {
    let (family, host) = match link.address {
        Address::V4(_) => ("IP4", format!("{}", link.address)),
        Address::V6(_) => ("IP6", format!("{}", link.address)),
    };
    let port = link.port;
    format!(
        "v=0\r\n\
         o=- 0 0 IN {family} {host}\r\n\
         s=-\r\n\
         t=0 0\r\n\
         a=group:BUNDLE {mid}\r\n\
         a=ice-lite\r\n\
         m=application {port} UDP/DTLS/SCTP webrtc-datachannel\r\n\
         c=IN {family} {host}\r\n\
         a=mid:{mid}\r\n\
         a=ice-ufrag:{}\r\n\
         a=ice-pwd:{}\r\n\
         a=fingerprint:sha-256 {}\r\n\
         a=setup:passive\r\n\
         a=sctp-port:{SCTP_PORT}\r\n\
         a=max-message-size:{MAX_MESSAGE}\r\n\
         a=candidate:1 1 udp 2130706431 {host} {port} typ host\r\n\
         a=end-of-candidates\r\n",
        link.ice_ufrag(),
        link.ice_password(),
        link.fingerprint_sdp(),
    )
}

/// Whether `a` (an IPv4 address) is reachable from the internet: not
/// private (RFC 1918), shared (RFC 6598's carrier-grade NAT space),
/// loopback, link-local, multicast, reserved or "this network".
pub fn is_public_v4(a: [u8; 4]) -> bool {
    !matches!(a, [10, ..] | [127, ..] | [0, ..] | [169, 254, ..] | [192, 168, ..])
        && !(a[0] == 172 && (16..32).contains(&a[1]))
        && !(a[0] == 100 && (64..128).contains(&a[1]))
        && a[0] < 224
}

/// Whether `a` is in RFC 6598's shared space (carrier-grade NAT).
pub fn is_cgnat_v4(a: [u8; 4]) -> bool {
    a[0] == 100 && (64..128).contains(&a[1])
}

/// Whether `a` is a global unicast IPv6 address (2000::/3).
pub fn is_global_v6(a: &[u8; 16]) -> bool {
    a[0] & 0xe0 == 0x20
}

#[cfg(test)]
mod tests;
