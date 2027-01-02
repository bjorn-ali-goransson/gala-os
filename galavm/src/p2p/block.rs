//! The two texts people pass on: the invitation galavm makes and the reply
//! the visitor's page makes. Each says all a side has to know of the other
//! (WebRTC's session description without what never varies): where it may
//! be reached, ICE's name and password, and the fingerprint of the
//! certificate it will prove to have. `web/public/share/index.html`
//! reads and writes the same.
//!
//! Base64url without padding, of: the kind (1 or 2), flags, 32 bytes of
//! fingerprint, name and password (a length byte before each), the number
//! of addresses, each 4 or 6 with 0x10 added if the outside of a NAT, the
//! address, the port; in an invitation the second it ends at (4 bytes, of
//! Unix time); last the first 4 bytes of the SHA-256 of all that,
//! so that a text cut short in a message is told from a wrong one.

use std::net::{IpAddr, SocketAddr};

use ring::digest::{SHA256, digest};

/// Addresses a text may hold: more are no use and only cost checks.
const MOST: usize = 12;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Kind {
    Invitation = 1,
    Reply = 2,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Address {
    pub at: SocketAddr,
    /// As a STUN server saw it, not the machine's own.
    pub outside: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Block {
    /// The side's NAT shows every destination another port, so a direct
    /// connection may not work.
    pub shifting: bool,
    pub fingerprint: [u8; 32],
    pub name: String,
    pub password: String,
    pub addresses: Vec<Address>,
    /// The invitation is over then (Unix time), and the page makes no reply
    /// to it. A reply has none.
    pub until: Option<u32>,
}

const LETTERS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn encode(bytes: &[u8]) -> String {
    let mut out = String::new();
    for three in bytes.chunks(3) {
        let n = three.iter().fold(0u32, |n, b| n << 8 | u32::from(*b)) << (8 * (3 - three.len()));
        for i in 0..=three.len() {
            out.push(char::from(LETTERS[(n >> (18 - 6 * i)) as usize & 63]));
        }
    }
    out
}

fn decode(text: &str) -> Option<Vec<u8>> {
    let digits: Vec<u32> = text
        .bytes()
        .map(|c| LETTERS.iter().position(|l| *l == c).map(|n| n as u32))
        .collect::<Option<_>>()?;
    let mut out = Vec::new();
    for four in digits.chunks(4) {
        let n = four.iter().fold(0, |n, d| n << 6 | d) << (6 * (4 - four.len()));
        out.extend_from_slice(&n.to_be_bytes()[1..four.len()]);
    }
    Some(out)
}

impl Block {
    pub fn text(&self, kind: Kind) -> String {
        let mut b = vec![kind as u8, u8::from(self.shifting)];
        b.extend(self.fingerprint);
        for s in [&self.name, &self.password] {
            b.push(s.len() as u8);
            b.extend(s.bytes());
        }
        let addresses = &self.addresses[..self.addresses.len().min(MOST)];
        b.push(addresses.len() as u8);
        for a in addresses {
            let outside = if a.outside { 0x10 } else { 0 };
            match a.at.ip() {
                IpAddr::V4(ip) => {
                    b.push(4 | outside);
                    b.extend(ip.octets());
                }
                IpAddr::V6(ip) => {
                    b.push(6 | outside);
                    b.extend(ip.octets());
                }
            }
            b.extend(a.at.port().to_be_bytes());
        }
        b.extend(self.until.iter().flat_map(|t| t.to_be_bytes()));
        let sum = digest(&SHA256, &b);
        b.extend(&sum.as_ref()[..4]);
        encode(&b)
    }

    /// Reads a text as people paste it: with the link before it, spaces
    /// and line ends in it.
    pub fn read(text: &str, kind: Kind) -> Result<Block, String> {
        let text: String = text.chars().filter(|c| !c.is_whitespace()).collect();
        let text = text.rsplit('#').next().unwrap_or("");
        let b = decode(text).filter(|b| b.len() > 4).ok_or("this is not a text of gala's")?;
        let (body, sum) = b.split_at(b.len() - 4);
        if digest(&SHA256, body).as_ref()[..4] != *sum {
            return Err("this text is not whole: copy all of it".into());
        }
        if body[0] != kind as u8 {
            return Err(match (kind, body[0]) {
                (Kind::Reply, 1) => "this is the invitation; the reply is what the other person's page shows once it is open there",
                (Kind::Invitation, 2) => "this is a reply, not an invitation",
                _ => "this text is of another version of gala",
            }
            .into());
        }
        parse(body).ok_or_else(|| "this text cannot be read".into())
    }
}

fn parse(mut b: &[u8]) -> Option<Block> {
    let mut take = |n: usize| {
        let (now, rest) = b.split_at_checked(n)?;
        b = rest;
        Some(now)
    };
    let shifting = take(2)?[1] & 1 != 0;
    let fingerprint = take(32)?.try_into().ok()?;
    let mut word = |least: usize| {
        let len = usize::from(take(1)?[0]);
        // What ICE's names and passwords are made of (RFC 8839).
        let ice = |c: &u8| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'/' | b'-' | b'_');
        let s = take(len).filter(|s| s.len() >= least && s.iter().all(ice))?;
        String::from_utf8(s.to_vec()).ok()
    };
    let (name, password) = (word(4)?, word(22)?);
    let mut addresses = Vec::new();
    for _ in 0..usize::from(take(1)?[0]).min(MOST) {
        let kind = take(1)?[0];
        let ip = match kind & 0xf {
            4 => IpAddr::from(<[u8; 4]>::try_from(take(4)?).ok()?),
            6 => IpAddr::from(<[u8; 16]>::try_from(take(16)?).ok()?),
            _ => return None,
        };
        let port = u16::from_be_bytes(take(2)?.try_into().ok()?);
        addresses.push(Address { at: SocketAddr::new(ip, port), outside: kind & 0x10 != 0 });
    }
    let until = take(4).and_then(|t| Some(u32::from_be_bytes(t.try_into().ok()?)));
    Some(Block { shifting, fingerprint, name, password, addresses, until })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn some() -> Block {
        Block {
            shifting: true,
            fingerprint: std::array::from_fn(|i| i as u8 * 7),
            name: "abcd1234".into(),
            password: "ABCDEFGHIJKLMNOPQRSTUV+/".into(),
            addresses: vec![
                Address { at: "192.168.1.10:50000".parse().unwrap(), outside: false },
                Address { at: "52.0.0.1:1234".parse().unwrap(), outside: true },
                Address { at: "[2001:db8::7]:443".parse().unwrap(), outside: false },
            ],
            until: Some(0x6a5b_4c3d),
        }
    }

    #[test]
    fn as_people_paste_it() {
        let b = some();
        let text = b.text(Kind::Invitation);
        assert!(text.len() < 160, "{}", text.len());
        assert_eq!(Block::read(&text, Kind::Invitation).as_ref(), Ok(&b));
        // One of a galavm that gave them no end.
        let old = Block { until: None, ..some() };
        assert_eq!(Block::read(&old.text(Kind::Invitation), Kind::Invitation), Ok(old));
        let (first, second) = text.split_at(40);
        let pasted = format!("  https://gala-os.com/share/#{first}\r\n {second}\n");
        assert_eq!(Block::read(&pasted, Kind::Invitation), Ok(b));
    }

    #[test]
    fn what_is_wrong_with_it() {
        let text = some().text(Kind::Invitation);
        let e = |t: &str, k| Block::read(t, k).unwrap_err();
        assert!(e(&text[..text.len() - 6], Kind::Invitation).contains("not whole"));
        assert!(e(&text, Kind::Reply).contains("invitation"));
        assert!(e(&some().text(Kind::Reply), Kind::Invitation).contains("reply"));
        for t in ["", "hello, how are you?", "ABC"] {
            assert!(e(t, Kind::Reply).contains("not a text"), "{t}");
        }
        // Whole, but its password is too short to be ICE's.
        let short = Block { password: "short".into(), ..some() };
        assert!(e(&short.text(Kind::Reply), Kind::Reply).contains("cannot be read"));
    }

    #[test]
    fn every_length_of_base64() {
        for n in 0..70u8 {
            let b: Vec<u8> = (0..n).map(|i| i.wrapping_mul(37) ^ 0xa5).collect();
            assert_eq!(decode(&encode(&b)), Some(b));
        }
    }
}
