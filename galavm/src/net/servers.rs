//! The host's DNS servers: the ones its own programs ask.

use std::net::SocketAddr;

const PORT: u16 = 53;

/// The servers, the one to ask first at the front; empty: none is known.
#[cfg(not(windows))]
pub fn servers() -> Vec<SocketAddr> {
    let text = std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default();
    from_resolv_conf(&text)
}

/// The `nameserver` lines of resolv.conf(5).
#[cfg_attr(windows, allow(dead_code))]
fn from_resolv_conf(text: &str) -> Vec<SocketAddr> {
    text.lines()
        .filter_map(|line| line.trim().strip_prefix("nameserver"))
        .filter_map(|rest| Some(SocketAddr::new(rest.trim().parse().ok()?, PORT)))
        .collect()
}

/// The servers of the network adapters that are up, those of the one
/// Windows itself prefers (the lowest metric) first.
#[cfg(windows)]
pub fn servers() -> Vec<SocketAddr> {
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV6};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_FRIENDLY_NAME, GAA_FLAG_SKIP_MULTICAST,
        GAA_FLAG_SKIP_UNICAST, GetAdaptersAddresses, IP_ADAPTER_ADDRESSES_LH,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
    use windows_sys::Win32::Networking::WinSock::{
        AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR_IN, SOCKADDR_IN6,
    };
    let flags = GAA_FLAG_SKIP_UNICAST
        | GAA_FLAG_SKIP_ANYCAST
        | GAA_FLAG_SKIP_MULTICAST
        | GAA_FLAG_SKIP_FRIENDLY_NAME;
    // Words, for the structures' alignment; grown to what Windows asks.
    let mut buffer = vec![0u64; 4096];
    let mut done = false;
    for _ in 0..4 {
        let mut size = (buffer.len() * 8) as u32;
        // SAFETY: a buffer and its size in bytes.
        let error = unsafe {
            let first = buffer.as_mut_ptr().cast();
            GetAdaptersAddresses(AF_UNSPEC.into(), flags, std::ptr::null(), first, &raw mut size)
        };
        done = error == 0;
        if done || size as usize <= buffer.len() * 8 {
            break;
        }
        buffer.resize(size as usize / 8 + 512, 0);
    }
    if !done {
        return Vec::new();
    }
    let mut found = Vec::new();
    let mut next = buffer.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
    while !next.is_null() {
        // SAFETY: an entry of the list Windows made in the buffer, which
        // is not changed any more.
        let adapter = unsafe { &*next };
        next = adapter.Next;
        if adapter.OperStatus != IfOperStatusUp {
            continue;
        }
        let mut server = adapter.FirstDnsServerAddress;
        while !server.is_null() {
            // SAFETY: as above.
            let entry = unsafe { &*server };
            server = entry.Next;
            let at = entry.Address.lpSockaddr;
            if at.is_null() {
                continue;
            }
            // SAFETY: a socket address, whose family says which it is.
            let server: SocketAddr = unsafe {
                match (*at).sa_family {
                    AF_INET => {
                        let v4 = &*at.cast::<SOCKADDR_IN>();
                        let ip = Ipv4Addr::from(v4.sin_addr.S_un.S_addr.to_ne_bytes());
                        (ip, PORT).into()
                    }
                    AF_INET6 => {
                        let v6 = &*at.cast::<SOCKADDR_IN6>();
                        let ip = Ipv6Addr::from(v6.sin6_addr.u.Byte);
                        // A link's own address (fe80:...) is one only with
                        // the link it is on.
                        SocketAddrV6::new(ip, PORT, 0, v6.Anonymous.sin6_scope_id).into()
                    }
                    _ => continue,
                }
            };
            // Not what Windows puts where nobody named one (fec0:...).
            if !matches!(server, SocketAddr::V6(v6) if v6.ip().segments()[0] == 0xfec0) {
                found.push((adapter.Ipv4Metric, server));
            }
        }
    }
    found.sort_by_key(|f| f.0);
    let mut all = Vec::new();
    for (_, server) in found {
        if !all.contains(&server) {
            all.push(server);
        }
    }
    all
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_name_servers_of_a_resolv_conf() {
        let text = "# comment\nsearch lan\nnameserver 192.168.1.1\n  nameserver\t2001:db8::1 \n\
                    nameserver nonsense\noptions edns0\n";
        let found = from_resolv_conf(text);
        assert_eq!(found, ["192.168.1.1:53", "[2001:db8::1]:53"].map(|s| s.parse().unwrap()));
    }

    /// Whatever this computer has, asking for it works.
    #[test]
    fn this_computers_servers_have_the_right_port() {
        assert!(servers().iter().all(|s| s.port() == PORT && !s.ip().is_unspecified()));
    }
}
