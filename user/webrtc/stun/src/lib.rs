//! STUN as an ICE-lite agent needs it (RFC 8489, RFC 8445 section 7.3),
//! written from the RFCs: a Binding request is parsed, its
//! MESSAGE-INTEGRITY checked with the agent's own password (short-term
//! credentials: the key is the password itself) and its FINGERPRINT
//! checked; the answer is a Binding success response carrying the
//! request's source as XOR-MAPPED-ADDRESS, signed the same way.
//!
//! An ICE-lite agent never sends checks of its own (RFC 8445 section
//! 2.5): it answers the full agent's, is always the controlled agent, and
//! takes the pair the controlling agent nominates (USE-CANDIDATE).
//!
//! What a datagram is, by its first byte (RFC 7983): 0-3 STUN, 20-63
//! DTLS; [`is_stun`] tells them apart on the one port both share.

#![no_std]

extern crate alloc;
#[cfg(test)]
extern crate std;

use alloc::vec::Vec;
use hmac::{Hmac, Mac};

/// The magic cookie every RFC 5389 / 8489 message carries.
pub const MAGIC_COOKIE: u32 = 0x2112_a442;

pub const BINDING_REQUEST: u16 = 0x0001;
pub const BINDING_SUCCESS: u16 = 0x0101;
pub const BINDING_ERROR: u16 = 0x0111;
pub const BINDING_INDICATION: u16 = 0x0011;

pub const ATTR_MAPPED_ADDRESS: u16 = 0x0001;
pub const ATTR_USERNAME: u16 = 0x0006;
pub const ATTR_MESSAGE_INTEGRITY: u16 = 0x0008;
pub const ATTR_ERROR_CODE: u16 = 0x0009;
pub const ATTR_UNKNOWN_ATTRIBUTES: u16 = 0x000a;
pub const ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;
pub const ATTR_PRIORITY: u16 = 0x0024;
pub const ATTR_USE_CANDIDATE: u16 = 0x0025;
pub const ATTR_SOFTWARE: u16 = 0x8022;
pub const ATTR_FINGERPRINT: u16 = 0x8028;
pub const ATTR_ICE_CONTROLLED: u16 = 0x8029;
pub const ATTR_ICE_CONTROLLING: u16 = 0x802a;
/// RFC 8489's MESSAGE-INTEGRITY-SHA256, which an ICE agent does not use
/// (RFC 8445 keeps HMAC-SHA1); listed so that it is recognised.
pub const ATTR_MESSAGE_INTEGRITY_SHA256: u16 = 0x001c;

/// FINGERPRINT's XOR constant ("STUN").
const FINGERPRINT_XOR: u32 = 0x5354_554e;

/// Why a datagram is not a STUN message gala takes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// Shorter than its header, or its length disagrees with the datagram.
    Truncated,
    /// The top two bits are not zero, or there is no magic cookie (an RFC
    /// 3489 message, which ICE never sends).
    NotStun,
    /// An attribute runs past the message's end.
    BadAttribute,
    /// FINGERPRINT is missing (ICE requires it, RFC 8445 section 7.2.2)
    /// or wrong.
    Fingerprint,
    /// MESSAGE-INTEGRITY is missing.
    NoIntegrity,
    /// MESSAGE-INTEGRITY does not match the password.
    Integrity,
    /// No USERNAME, or one that is not `<ours>:<theirs>`.
    Username,
}

impl Error {
    /// What the log says.
    pub fn describe(self) -> &'static str {
        match self {
            Error::Truncated => "truncated",
            Error::NotStun => "not a STUN message",
            Error::BadAttribute => "an attribute runs past the message",
            Error::Fingerprint => "FINGERPRINT missing or wrong",
            Error::NoIntegrity => "no MESSAGE-INTEGRITY",
            Error::Integrity => "MESSAGE-INTEGRITY does not match (another password)",
            Error::Username => "USERNAME missing or not <server ufrag>:<client ufrag>",
        }
    }
}

/// Whether a datagram is STUN (RFC 7983: a first byte of 0 to 3) rather
/// than DTLS (20 to 63).
pub fn is_stun(datagram: &[u8]) -> bool {
    datagram.first().is_some_and(|&b| b < 4)
}

/// Whether a datagram is DTLS (RFC 7983: a first byte of 20 to 63).
pub fn is_dtls(datagram: &[u8]) -> bool {
    datagram.first().is_some_and(|&b| (20..=63).contains(&b))
}

/// A parsed message: its type, transaction id and attributes, borrowed.
#[derive(Debug)]
pub struct Message<'a> {
    pub kind: u16,
    pub transaction: [u8; 12],
    /// The whole message.
    pub raw: &'a [u8],
    /// Each attribute: type, value, and where its header starts in `raw`.
    attrs: Vec<(u16, &'a [u8], usize)>,
}

impl<'a> Message<'a> {
    /// Parses a STUN message (RFC 8489 section 5): the header, then
    /// attributes padded to four bytes. Attributes after FINGERPRINT are
    /// ignored, as the RFC says (it must be last).
    pub fn parse(data: &'a [u8]) -> Result<Message<'a>, Error> {
        if data.len() < 20 {
            return Err(Error::Truncated);
        }
        if data[0] & 0xc0 != 0 {
            return Err(Error::NotStun);
        }
        let kind = u16::from_be_bytes([data[0], data[1]]);
        let length = usize::from(u16::from_be_bytes([data[2], data[3]]));
        if u32::from_be_bytes([data[4], data[5], data[6], data[7]]) != MAGIC_COOKIE {
            return Err(Error::NotStun);
        }
        if !length.is_multiple_of(4) || 20 + length != data.len() {
            return Err(Error::Truncated);
        }
        let mut transaction = [0u8; 12];
        transaction.copy_from_slice(&data[8..20]);
        let mut attrs = Vec::new();
        let mut at = 20;
        while at < data.len() {
            if at + 4 > data.len() {
                return Err(Error::BadAttribute);
            }
            let t = u16::from_be_bytes([data[at], data[at + 1]]);
            let len = usize::from(u16::from_be_bytes([data[at + 2], data[at + 3]]));
            let end = at + 4 + len;
            if end > data.len() {
                return Err(Error::BadAttribute);
            }
            attrs.push((t, &data[at + 4..end], at));
            at = end.next_multiple_of(4);
            if t == ATTR_FINGERPRINT {
                break;
            }
        }
        Ok(Message { kind, transaction, raw: data, attrs })
    }

    /// The first value of attribute `t`.
    pub fn attr(&self, t: u16) -> Option<&'a [u8]> {
        self.attrs.iter().find(|a| a.0 == t).map(|a| a.1)
    }

    /// The attribute types present, in order.
    pub fn attr_types(&self) -> impl Iterator<Item = u16> + '_ {
        self.attrs.iter().map(|a| a.0)
    }

    /// Checks FINGERPRINT (RFC 8489 section 14.7): the CRC-32 of the
    /// message up to it, XORed with 0x5354554e. It must be the last
    /// attribute.
    pub fn check_fingerprint(&self) -> Result<(), Error> {
        let Some(&(t, value, at)) = self.attrs.last() else {
            return Err(Error::Fingerprint);
        };
        if t != ATTR_FINGERPRINT || value.len() != 4 {
            return Err(Error::Fingerprint);
        }
        let want = u32::from_be_bytes([value[0], value[1], value[2], value[3]]);
        if crc32(&self.raw[..at]) ^ FINGERPRINT_XOR == want {
            Ok(())
        } else {
            Err(Error::Fingerprint)
        }
    }

    /// Checks MESSAGE-INTEGRITY with short-term credentials (RFC 8489
    /// section 14.5 and 9.1: the key is the password): HMAC-SHA1 over the
    /// message up to the attribute, its header's length counting the
    /// message up to and including MESSAGE-INTEGRITY (what follows it,
    /// FINGERPRINT, not counted). Compared in constant time.
    pub fn check_integrity(&self, key: &[u8]) -> Result<(), Error> {
        let Some(&(_, value, at)) = self.attrs.iter().find(|a| a.0 == ATTR_MESSAGE_INTEGRITY)
        else {
            return Err(Error::NoIntegrity);
        };
        if value.len() != 20 {
            return Err(Error::Integrity);
        }
        let mac = integrity(&self.raw[..at], key);
        let mut diff = 0u8;
        for (a, b) in mac.iter().zip(value) {
            diff |= a ^ b;
        }
        if diff == 0 { Ok(()) } else { Err(Error::Integrity) }
    }

    /// USERNAME split at its first `:` into the receiver's ufrag (ours)
    /// and the sender's (RFC 8445 section 7.2.2).
    pub fn username(&self) -> Result<(&'a [u8], &'a [u8]), Error> {
        let u = self.attr(ATTR_USERNAME).ok_or(Error::Username)?;
        let colon = u.iter().position(|&b| b == b':').ok_or(Error::Username)?;
        let (ours, theirs) = (&u[..colon], &u[colon + 1..]);
        if !is_ice_chars(ours, 4, 256) || !is_ice_chars(theirs, 4, 256) {
            return Err(Error::Username);
        }
        Ok((ours, theirs))
    }
}

/// Whether `s` is `min`..=`max` ice-chars (RFC 8839 section 5.4: ALPHA,
/// DIGIT, `+`, `/`).
pub fn is_ice_chars(s: &[u8], min: usize, max: usize) -> bool {
    (min..=max).contains(&s.len())
        && s.iter().all(|&b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
}

/// HMAC-SHA1 of `prefix` (a message up to MESSAGE-INTEGRITY's header)
/// with the header's length set to count through MESSAGE-INTEGRITY.
fn integrity(prefix: &[u8], key: &[u8]) -> [u8; 20] {
    let mut header = [0u8; 20];
    header.copy_from_slice(&prefix[..20]);
    let length = (prefix.len() - 20 + 24) as u16;
    header[2..4].copy_from_slice(&length.to_be_bytes());
    let mut mac = <Hmac<sha1::Sha1> as Mac>::new_from_slice(key).expect("HMAC takes any key");
    mac.update(&header);
    mac.update(&prefix[20..]);
    mac.finalize().into_bytes().into()
}

/// CRC-32 (ISO 3309 / ITU-T V.42, the one FINGERPRINT uses), bitwise:
/// STUN messages are short.
pub fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = if crc & 1 != 0 { (crc >> 1) ^ 0xedb8_8320 } else { crc >> 1 };
        }
    }
    !crc
}

/// An address and port, IPv4 or IPv6.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Addr {
    V4([u8; 4], u16),
    V6([u8; 16], u16),
}

impl Addr {
    pub fn port(&self) -> u16 {
        match *self {
            Addr::V4(_, p) | Addr::V6(_, p) => p,
        }
    }
}

impl core::fmt::Display for Addr {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Addr::V4(a, p) => write!(f, "{}.{}.{}.{}:{p}", a[0], a[1], a[2], a[3]),
            Addr::V6(a, p) => {
                f.write_str("[")?;
                for i in 0..8 {
                    if i > 0 {
                        f.write_str(":")?;
                    }
                    write!(f, "{:x}", u16::from_be_bytes([a[2 * i], a[2 * i + 1]]))?;
                }
                write!(f, "]:{p}")
            }
        }
    }
}

/// Builds a message: attributes appended, MESSAGE-INTEGRITY and
/// FINGERPRINT computed over what precedes them.
pub struct Builder {
    out: Vec<u8>,
    /// The padding byte (any value is allowed; RFC 5769's vectors use
    /// spaces).
    pad: u8,
}

impl Builder {
    pub fn new(kind: u16, transaction: &[u8; 12]) -> Builder {
        let mut out = Vec::with_capacity(128);
        out.extend_from_slice(&kind.to_be_bytes());
        out.extend_from_slice(&[0, 0]);
        out.extend_from_slice(&MAGIC_COOKIE.to_be_bytes());
        out.extend_from_slice(transaction);
        Builder { out, pad: 0 }
    }

    /// The byte padding fills with.
    pub fn padding(mut self, pad: u8) -> Builder {
        self.pad = pad;
        self
    }

    fn set_length(&mut self) {
        let len = (self.out.len() - 20) as u16;
        self.out[2..4].copy_from_slice(&len.to_be_bytes());
    }

    pub fn attr(mut self, t: u16, value: &[u8]) -> Builder {
        self.out.extend_from_slice(&t.to_be_bytes());
        self.out.extend_from_slice(&(value.len() as u16).to_be_bytes());
        self.out.extend_from_slice(value);
        while !self.out.len().is_multiple_of(4) {
            self.out.push(self.pad);
        }
        self.set_length();
        self
    }

    /// XOR-MAPPED-ADDRESS (RFC 8489 section 14.2): the port XORed with
    /// the cookie's top half, an IPv4 address with the cookie, an IPv6
    /// address with the cookie and the transaction id.
    pub fn xor_mapped_address(self, addr: Addr) -> Builder {
        let cookie = MAGIC_COOKIE.to_be_bytes();
        let mut v = Vec::with_capacity(20);
        let port = addr.port() ^ (MAGIC_COOKIE >> 16) as u16;
        match addr {
            Addr::V4(a, _) => {
                v.extend_from_slice(&[0, 1]);
                v.extend_from_slice(&port.to_be_bytes());
                v.extend(a.iter().zip(cookie).map(|(x, c)| x ^ c));
            }
            Addr::V6(a, _) => {
                v.extend_from_slice(&[0, 2]);
                v.extend_from_slice(&port.to_be_bytes());
                let mut mask = [0u8; 16];
                mask[..4].copy_from_slice(&cookie);
                mask[4..].copy_from_slice(&self.out[8..20]);
                v.extend(a.iter().zip(mask).map(|(x, m)| x ^ m));
            }
        }
        self.attr(ATTR_XOR_MAPPED_ADDRESS, &v)
    }

    /// ERROR-CODE (RFC 8489 section 14.8).
    pub fn error_code(self, code: u16, reason: &str) -> Builder {
        let mut v = Vec::with_capacity(4 + reason.len());
        v.extend_from_slice(&[0, 0, (code / 100) as u8, (code % 100) as u8]);
        v.extend_from_slice(reason.as_bytes());
        self.attr(ATTR_ERROR_CODE, &v)
    }

    /// MESSAGE-INTEGRITY with key `key` (short-term: the password).
    pub fn integrity(mut self, key: &[u8]) -> Builder {
        let mac = integrity(&self.out, key);
        self.out.extend_from_slice(&ATTR_MESSAGE_INTEGRITY.to_be_bytes());
        self.out.extend_from_slice(&20u16.to_be_bytes());
        self.out.extend_from_slice(&mac);
        self.set_length();
        self
    }

    /// FINGERPRINT, last.
    pub fn fingerprint(mut self) -> Vec<u8> {
        self.out.extend_from_slice(&ATTR_FINGERPRINT.to_be_bytes());
        self.out.extend_from_slice(&4u16.to_be_bytes());
        let len = (self.out.len() - 20 + 4) as u16;
        self.out[2..4].copy_from_slice(&len.to_be_bytes());
        let crc = crc32(&self.out[..self.out.len() - 4]) ^ FINGERPRINT_XOR;
        self.out.extend_from_slice(&crc.to_be_bytes());
        self.out
    }

    pub fn finish(self) -> Vec<u8> {
        self.out
    }
}

/// A connectivity check an ICE-lite agent answered, for the log and for
/// the caller to choose its peer.
#[derive(Debug, PartialEq, Eq)]
pub struct Check {
    /// The sender's ufrag (the part of USERNAME after `:`).
    pub remote_ufrag: Vec<u8>,
    /// USE-CANDIDATE: the controlling agent nominates this pair.
    pub nominated: bool,
    /// The sender said it is controlling (ICE-CONTROLLING), as a full
    /// agent facing a lite one must be.
    pub controlling: bool,
}

/// What an ICE-lite agent does with a datagram that is STUN.
#[derive(Debug, PartialEq, Eq)]
pub enum Answer {
    /// A valid Binding request: send `response` back to its source.
    Checked { check: Check, response: Vec<u8> },
    /// A request refused with an error response (RFC 8489 section 6.3.4:
    /// 400 for a malformed one, 401 for one whose credentials fail),
    /// sent back unsigned since its credentials cannot be trusted; and
    /// why, for the log.
    Refused { why: Error, response: Option<Vec<u8>> },
    /// An indication (a keepalive) or a response: nothing to send.
    Ignored,
}

/// Answers a STUN datagram from `from` as an ICE-lite agent whose
/// username fragment is `ufrag` and password `password` (RFC 8445
/// section 7.3: the request's USERNAME must start with our ufrag and its
/// MESSAGE-INTEGRITY verify with our password; FINGERPRINT is required).
pub fn answer(datagram: &[u8], from: Addr, ufrag: &[u8], password: &[u8]) -> Answer {
    let m = match Message::parse(datagram) {
        Ok(m) => m,
        Err(why) => return Answer::Refused { why, response: None },
    };
    if m.kind != BINDING_REQUEST {
        return Answer::Ignored;
    }
    let refuse = |why: Error, code: u16, reason: &str| Answer::Refused {
        why,
        response: Some(
            Builder::new(BINDING_ERROR, &m.transaction).error_code(code, reason).fingerprint(),
        ),
    };
    if let Err(why) = m.check_fingerprint() {
        // A wrong FINGERPRINT is not STUN at all (it may be something
        // else multiplexed on the port): silently discarded.
        return Answer::Refused { why, response: None };
    }
    let (ours, theirs) = match m.username() {
        Ok(u) => u,
        Err(why) => return refuse(why, 400, "Bad Request"),
    };
    if ours != ufrag {
        return refuse(Error::Username, 401, "Unauthorized");
    }
    if let Err(why) = m.check_integrity(password) {
        return refuse(why, 401, "Unauthorized");
    }
    let check = Check {
        remote_ufrag: theirs.to_vec(),
        nominated: m.attr(ATTR_USE_CANDIDATE).is_some(),
        controlling: m.attr(ATTR_ICE_CONTROLLING).is_some(),
    };
    let response = Builder::new(BINDING_SUCCESS, &m.transaction)
        .xor_mapped_address(from)
        .integrity(password)
        .fingerprint();
    Answer::Checked { check, response }
}

#[cfg(test)]
mod tests;
