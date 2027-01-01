//! STUN's one question (RFC 8489): which address does the outside see this
//! socket at? The servers are public ones; they learn that address and
//! nothing else, and nothing of the connection goes through them.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

const COOKIE: [u8; 4] = [0x21, 0x12, 0xa4, 0x42];

pub type Id = [u8; 12];

/// The question, 20 bytes.
pub fn request(id: Id) -> Vec<u8> {
    [&[0, 1, 0, 0][..], &COOKIE, &id].concat()
}

/// A server's answer: to which question, and the address it saw.
pub fn answer(packet: &[u8]) -> Option<(Id, SocketAddr)> {
    let (head, mut rest) = packet.split_at_checked(20)?;
    if head[..2] != [1, 1] || head[4..8] != COOKIE {
        return None;
    }
    let id: Id = head[8..20].try_into().ok()?;
    let mut plain = None;
    while let Some((attribute, more)) = rest.split_at_checked(4) {
        let kind = u16::from_be_bytes([attribute[0], attribute[1]]);
        let len = usize::from(u16::from_be_bytes([attribute[2], attribute[3]]));
        let value = more.get(..len)?;
        match kind {
            // XOR-MAPPED-ADDRESS; MAPPED-ADDRESS, from servers that know
            // no better.
            0x0020 => return Some((id, address(value, Some(&id))?)),
            0x0001 => plain = address(value, None),
            _ => {}
        }
        rest = more.get(len.next_multiple_of(4)..).unwrap_or_default();
    }
    Some((id, plain?))
}

fn address(value: &[u8], hidden: Option<&Id>) -> Option<SocketAddr> {
    let (head, ip) = value.split_at_checked(4)?;
    let mut mask = [0; 16];
    if let Some(id) = hidden {
        mask[..4].copy_from_slice(&COOKIE);
        mask[4..].copy_from_slice(id);
    }
    let port = u16::from_be_bytes([head[2] ^ mask[0], head[3] ^ mask[1]]);
    let ip: Vec<u8> = ip.iter().zip(mask).map(|(a, b)| a ^ b).collect();
    let ip = match head[1] {
        1 => IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(ip.get(..4)?).ok()?)),
        2 => IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(ip.get(..16)?).ok()?)),
        _ => return None,
    };
    Some(SocketAddr::new(ip, port))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 5769's sample responses (sections 2.2 and 2.3), without the
    /// attributes that sign them.
    #[test]
    fn the_rfcs_samples() {
        let id = [0xb7, 0xe7, 0xa7, 1, 0xbc, 0x34, 0xd6, 0x86, 0xfa, 0x87, 0xdf, 0xae];
        let head = |len: u8| [&[1, 1, 0, len][..], &COOKIE, &id].concat();
        let software = b"\x80\x22\x00\x0btest vector ";
        let v4 = [0, 0x20, 0, 8, 0, 1, 0xa1, 0x47, 0xe1, 0x12, 0xa6, 0x43];
        let packet = [&head(28)[..], software, &v4].concat();
        assert_eq!(answer(&packet), Some((id, "192.0.2.1:32853".parse().unwrap())));
        let v6 = [
            0, 0x20, 0, 0x14, 0, 2, 0xa1, 0x47, 1, 0x13, 0xa9, 0xfa, 0xa5, 0xd3, 0xf1, 0x79, 0xbc,
            0x25, 0xf4, 0xb5, 0xbe, 0xd2, 0xb9, 0xd9,
        ];
        let packet = [&head(40)[..], software, &v6].concat();
        let at = "[2001:db8:1234:5678:11:2233:4455:6677]:32853".parse().unwrap();
        assert_eq!(answer(&packet), Some((id, at)));
        for cut in 0..packet.len() - 1 {
            assert_eq!(answer(&packet[..cut]), None, "{cut}");
        }
        assert_eq!(answer(&request(id)), None);
    }
}
