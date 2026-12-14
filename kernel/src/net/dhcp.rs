//! The card's address from DHCP (RFC 2131; ROADMAP WF layer 1). With
//! `net=dhcp` on the command line the card starts without an address and
//! a DHCP client (smoltcp's `dhcpv4` socket, in the card's socket set)
//! asks for one; each lease it reports is applied to the interface (the
//! address, the default route) and kept as a `Lease` for the interface
//! records (`tcp::ethernet`, ARCHITECTURE "Network interfaces"). A lease
//! lost (it expired, unrenewed) takes the address away again. Every
//! change of the card's address configuration counts in
//! `tcp::address_changes`, which programs wait on through AFD
//! (iphlpapi's NotifyAddrChange). Without `net=dhcp` the address is the
//! static one QEMU's user network expects (`net::ADDRESS`).
//!
//! Logs: `net: dhcp: lease A/P from S, gateway G, dns D, for N s` and
//! `net: dhcp: lease lost (A/P)`; events (`events=net`): `dhcp lease`
//! and `dhcp lost`.

use smoltcp::socket::dhcpv4;
use smoltcp::wire::{DhcpPacket, DhcpRepr};

/// The DNS servers a lease keeps (DHCP may name more; these are the ones
/// the interface records have room for).
pub const MAX_DNS: usize = 3;

/// A lease's lifetime when the server names none (RFC 2131 leaves it to
/// the client; smoltcp's default too).
const DEFAULT_SECONDS: u32 = 120;

/// What a DHCP server gave the card.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Lease {
    pub address: [u8; 4],
    pub prefix: u8,
    /// The default gateway (the router option), if the server named one.
    pub gateway: Option<[u8; 4]>,
    /// The server's identifier (option 54).
    pub server: [u8; 4],
    pub dns: [[u8; 4]; MAX_DNS],
    pub dns_count: usize,
    /// When it was obtained (NT system time, 100 ns units since 1601).
    pub obtained: u64,
    /// Its lifetime in seconds (option 51).
    pub seconds: u32,
}

impl Lease {
    /// The lease a configuration the client reported describes, obtained
    /// at `now` (NT system time).
    pub fn of(config: &dhcpv4::Config<'_>, now: u64) -> Lease {
        let seconds = config.packet.as_ref().map_or(DEFAULT_SECONDS, lease_seconds);
        let mut dns = [[0; 4]; MAX_DNS];
        let dns_count = config.dns_servers.len().min(MAX_DNS);
        for (slot, server) in dns.iter_mut().zip(config.dns_servers.iter()) {
            *slot = server.octets();
        }
        Lease {
            address: config.address.address().octets(),
            prefix: config.address.prefix_len(),
            gateway: config.router.map(|r| r.octets()),
            server: config.server.identifier.octets(),
            dns,
            dns_count,
            obtained: now,
            seconds,
        }
    }

    /// When it expires (NT system time).
    pub fn expires(&self) -> u64 {
        self.obtained + u64::from(self.seconds) * 10_000_000
    }

    /// Its DNS servers.
    pub fn dns(&self) -> &[[u8; 4]] {
        &self.dns[..self.dns_count]
    }
}

/// The lease time (option 51) of the server's ACK, or the default.
fn lease_seconds(packet: &DhcpPacket<&[u8]>) -> u32 {
    DhcpRepr::parse(packet).ok().and_then(|r| r.lease_duration).unwrap_or(DEFAULT_SECONDS)
}

/// The DHCP client, with the buffer it keeps the server's last packet in
/// (so the lease time can be read from it: smoltcp's configuration does
/// not carry it). None when the buffer cannot be had.
pub fn client() -> Option<dhcpv4::Socket<'static>> {
    let mut buf = alloc::vec::Vec::new();
    // An ACK with its options fits a 1500-byte frame's payload.
    buf.try_reserve_exact(1500).ok()?;
    buf.resize(1500, 0u8);
    // The card's client lives as long as the stack, which lives as long
    // as the kernel: its buffer is never given back.
    let buf: &'static mut [u8] = buf.leak();
    let mut socket = dhcpv4::Socket::new();
    socket.set_receive_packet_buffer(buf);
    Some(socket)
}

/// `a.b.c.d` for logs.
pub struct Dotted(pub [u8; 4]);

impl core::fmt::Display for Dotted {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let [a, b, c, d] = self.0;
        write!(f, "{a}.{b}.{c}.{d}")
    }
}

/// The servers as `a.b.c.d a.b.c.d` (`none` for none), for logs.
pub struct DottedList<'a>(pub &'a [[u8; 4]]);

impl core::fmt::Display for DottedList<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        if self.0.is_empty() {
            return f.write_str("none");
        }
        for (i, ip) in self.0.iter().enumerate() {
            if i > 0 {
                f.write_str(" ")?;
            }
            write!(f, "{}", Dotted(*ip))?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use smoltcp::wire::{DhcpMessageType, Ipv4Address, Ipv4Cidr};

    /// A DHCPACK as QEMU's user network sends one at 10.0.3.0/24.
    fn ack(lease: Option<u32>, buf: &mut [u8]) -> usize {
        let dns = [Ipv4Address::new(10, 0, 3, 3)];
        let repr = DhcpRepr {
            message_type: DhcpMessageType::Ack,
            transaction_id: 1,
            secs: 0,
            client_hardware_address: smoltcp::wire::EthernetAddress([2, 0, 0, 0, 0, 1]),
            client_ip: Ipv4Address::UNSPECIFIED,
            your_ip: Ipv4Address::new(10, 0, 3, 15),
            server_ip: Ipv4Address::new(10, 0, 3, 2),
            router: Some(Ipv4Address::new(10, 0, 3, 2)),
            subnet_mask: Some(Ipv4Address::new(255, 255, 255, 0)),
            relay_agent_ip: Ipv4Address::UNSPECIFIED,
            broadcast: false,
            requested_ip: None,
            client_identifier: None,
            server_identifier: Some(Ipv4Address::new(10, 0, 3, 2)),
            parameter_request_list: None,
            dns_servers: Some(heapless::Vec::from_slice(&dns).unwrap()),
            max_size: None,
            lease_duration: lease,
            renew_duration: None,
            rebind_duration: None,
            additional_options: &[],
        };
        let len = repr.buffer_len();
        repr.emit(&mut DhcpPacket::new_unchecked(&mut buf[..len])).unwrap();
        len
    }

    fn config<'a>(packet: Option<DhcpPacket<&'a [u8]>>) -> dhcpv4::Config<'a> {
        let ip = |a, b, c, d| Ipv4Address::new(a, b, c, d);
        dhcpv4::Config {
            server: dhcpv4::ServerInfo { address: ip(10, 0, 3, 2), identifier: ip(10, 0, 3, 2) },
            address: Ipv4Cidr::new(ip(10, 0, 3, 15), 24),
            router: Some(ip(10, 0, 3, 2)),
            dns_servers: heapless::Vec::from_slice(&[ip(10, 0, 3, 3)]).unwrap(),
            packet,
        }
    }

    #[test]
    fn a_lease_takes_its_time_from_the_servers_ack() {
        let mut buf = [0u8; 600];
        let len = ack(Some(86400), &mut buf);
        let packet = DhcpPacket::new_checked(&buf[..len]).unwrap();
        let lease = Lease::of(&config(Some(packet)), 1_000);
        assert_eq!(lease.address, [10, 0, 3, 15]);
        assert_eq!(lease.prefix, 24);
        assert_eq!(lease.gateway, Some([10, 0, 3, 2]));
        assert_eq!(lease.server, [10, 0, 3, 2]);
        assert_eq!(lease.dns(), &[[10, 0, 3, 3]]);
        assert_eq!(lease.seconds, 86400);
        assert_eq!(lease.expires(), 1_000 + 86400 * 10_000_000);
    }

    #[test]
    fn without_a_lease_time_or_packet_the_default_holds() {
        let mut buf = [0u8; 600];
        let len = ack(None, &mut buf);
        let packet = DhcpPacket::new_checked(&buf[..len]).unwrap();
        assert_eq!(Lease::of(&config(Some(packet)), 0).seconds, DEFAULT_SECONDS);
        assert_eq!(Lease::of(&config(None), 0).seconds, DEFAULT_SECONDS);
    }

    #[test]
    fn servers_are_written_as_a_list() {
        let list = [[10, 0, 3, 3], [8, 8, 8, 8]];
        assert_eq!(alloc::format!("{}", DottedList(&list)), "10.0.3.3 8.8.8.8");
        assert_eq!(alloc::format!("{}", DottedList(&[])), "none");
    }
}
