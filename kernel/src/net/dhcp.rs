//! The card's address from DHCP (RFC 2131; ROADMAP WF layer 1). With
//! `net=dhcp` on the command line the card starts without an address and
//! a DHCP client (smoltcp's `dhcpv4` socket, in the card's socket set)
//! asks for one; each lease it reports is applied to the interface (the
//! address, the default route) and kept as a `Lease` for the interface
//! records (`tcp::ethernets`, ARCHITECTURE "Network interfaces"). The
//! client reports every ACK, a renewal's too (it keeps the server's last
//! packet in a buffer of ours, and smoltcp reports a configuration each
//! time that buffer is refilled); one that keeps the configuration
//! (`Lease::renewed_by`) renews the lease held: its obtained time and
//! lifetime are the ACK's, and nothing else changes. A lease lost (it
//! expired, unrenewed) takes the address away again. Every
//! change of the card's address configuration (not a renewal) counts in
//! `tcp::address_changes`, which programs wait on through AFD
//! (iphlpapi's NotifyAddrChange). Without `net=dhcp` the address is the
//! static one QEMU's user network expects (`net::ADDRESS`).
//!
//! Across a kernel handover the lease goes on (`Carried`, the record's
//! LEASE section): the client's state as plain values (gala's `Lease`,
//! the server's address, the card's MAC, the client's renew, rebind and
//! expiry deadlines on the monotonic clock, which goes on across a
//! handover). The next kernel's client starts bound to it (`restore`:
//! smoltcp's `Socket::restore`, a gala patch) with the address already on
//! the interface, and renews it at T1 as the first kernel's would have:
//! no address is asked for again, none disappears. A lease that expired
//! meanwhile or was granted to another card is not kept: the client asks
//! from scratch (`NotKept`).
//!
//! `dhcp_max_lease=<s>` caps every lease at `s` seconds (`Settings`),
//! so that a test sees a renewal QEMU's server would put a day away.
//!
//! Logs: `net: dhcp: lease A/P from S, gateway G, dns D, for N s`,
//! `net: dhcp: lease A/P renewed from S, for N s`, `net: dhcp: leases
//! capped at N s (dhcp_max_lease)`, `net: dhcp: lease lost (A/P)`, `net: dhcp: lease A/P from S carried
//! from the previous kernel, N of M s left, renewing in R s` and `net:
//! dhcp: the carried lease A/P is not kept (why); asking for an
//! address`; events (`events=net`): `dhcp lease`, `dhcp renewed`,
//! `dhcp lost`, `dhcp carried` and `dhcp not kept`.

use smoltcp::socket::dhcpv4;
use smoltcp::time::Instant;
use smoltcp::wire::{DhcpPacket, DhcpRepr, Ipv4Address, Ipv4Cidr};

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
    /// at `now` (NT system time); its lifetime the server's, or `max`
    /// seconds if fewer (the client's cap, `dhcp_max_lease=`: it renews
    /// by the capped time, so that is the lease it holds).
    pub fn of(config: &dhcpv4::Config<'_>, now: u64, max: Option<u32>) -> Lease {
        let granted = config.packet.as_ref().map_or(DEFAULT_SECONDS, lease_seconds);
        let seconds = max.map_or(granted, |m| granted.min(m));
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

    /// Whether `next`, reported while this lease is held, renews it: the
    /// same address, prefix, gateway, server and DNS servers (only its
    /// times are new). Anything else is a new lease, an address change.
    pub fn renewed_by(&self, next: &Lease) -> bool {
        self.address == next.address
            && self.prefix == next.prefix
            && self.gateway == next.gateway
            && self.server == next.server
            && self.dns() == next.dns()
    }
}

/// A lease carried across a kernel handover (the record's LEASE section,
/// `handover::sockets::write_lease`): what the client holds, in gala's
/// terms.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Carried {
    pub lease: Lease,
    /// Where the server is reached (a renewal is sent there; `lease.server`
    /// is its identifier, which may differ behind a relay).
    pub server_address: [u8; 4],
    /// The card the lease was granted to (the server knows the client by
    /// its MAC).
    pub mac: [u8; 6],
    /// The client's deadlines on the monotonic clock (ns): when it renews
    /// (T1, or the next retry while renewing), rebinds (T2, or the next
    /// retry while rebinding), gives the lease up.
    pub renew_ns: u64,
    pub rebind_ns: u64,
    pub expires_ns: u64,
    /// T2 has passed: it broadcasts its renewals.
    pub rebinding: bool,
}

/// Why a carried lease is not kept (the client asks from scratch).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotKept {
    /// It expired before the next kernel took it.
    Expired,
    /// The card's MAC is not the one it was granted to.
    OtherCard,
    /// Its address is not a unicast one (a damaged record).
    Invalid,
}

impl NotKept {
    pub fn why(self) -> &'static str {
        match self {
            NotKept::Expired => "it expired during the handover",
            NotKept::OtherCard => "the card's MAC is not the one it was granted to",
            NotKept::Invalid => "its address is not a unicast address",
        }
    }
}

/// An instant of smoltcp's clock (`net::tcp`'s: the monotonic clock in
/// microseconds) in ns, and back.
fn ns_of(i: Instant) -> u64 {
    u64::try_from(i.total_micros()).unwrap_or(0).saturating_mul(1000)
}

fn instant_of(ns: u64) -> Instant {
    Instant::from_micros(i64::try_from(ns / 1000).unwrap_or(i64::MAX))
}

impl Carried {
    /// What the bound client `bound` and the lease gala applied for it
    /// carry, for the card `mac`.
    pub fn of(bound: &dhcpv4::Bound, lease: &Lease, mac: [u8; 6]) -> Carried {
        Carried {
            lease: *lease,
            server_address: bound.server.address.octets(),
            mac,
            renew_ns: ns_of(bound.renew_at),
            rebind_ns: ns_of(bound.rebind_at),
            expires_ns: ns_of(bound.expires_at),
            rebinding: bound.rebinding,
        }
    }

    /// The client's state to restore, if the lease is kept by the card
    /// `mac` at `now_ns` (monotonic).
    pub fn bound(&self, mac: [u8; 6], now_ns: u64) -> Result<dhcpv4::Bound, NotKept> {
        if mac != self.mac {
            return Err(NotKept::OtherCard);
        }
        if self.expires_ns <= now_ns {
            return Err(NotKept::Expired);
        }
        let l = &self.lease;
        if l.prefix > 32 {
            return Err(NotKept::Invalid);
        }
        let mut bound = dhcpv4::Bound {
            server: dhcpv4::ServerInfo {
                address: Ipv4Address::from(self.server_address),
                identifier: Ipv4Address::from(l.server),
            },
            address: Ipv4Cidr::new(Ipv4Address::from(l.address), l.prefix),
            router: l.gateway.map(Ipv4Address::from),
            dns_servers: Default::default(),
            renew_at: instant_of(self.renew_ns),
            rebind_at: instant_of(self.rebind_ns),
            expires_at: instant_of(self.expires_ns),
            rebinding: self.rebinding,
        };
        // smoltcp has room for as many as the lease keeps, or more.
        for d in l.dns() {
            let _ = bound.dns_servers.push(Ipv4Address::from(*d));
        }
        Ok(bound)
    }

    /// Seconds until the lease expires, from `now_ns`.
    pub fn seconds_left(&self, now_ns: u64) -> u64 {
        self.expires_ns.saturating_sub(now_ns) / 1_000_000_000
    }

    /// Seconds until the client next asks its server (renews or rebinds),
    /// from `now_ns`.
    pub fn seconds_to_renewal(&self, now_ns: u64) -> u64 {
        let next = if self.rebinding { self.rebind_ns } else { self.renew_ns.min(self.rebind_ns) };
        next.saturating_sub(now_ns) / 1_000_000_000
    }
}

/// The card's client takes `carried` over (it is bound to it, as the
/// previous kernel's was) on the card `mac` at `now_ns`; the client is
/// unchanged when the lease is not kept.
pub fn restore(
    client: &mut dhcpv4::Socket<'_>,
    carried: &Carried,
    mac: [u8; 6],
    now_ns: u64,
) -> Result<(), NotKept> {
    let bound = carried.bound(mac, now_ns)?;
    if client.restore(&bound) { Ok(()) } else { Err(NotKept::Invalid) }
}

/// The lease time (option 51) of the server's ACK, or the default.
fn lease_seconds(packet: &DhcpPacket<&[u8]>) -> u32 {
    DhcpRepr::parse(packet).ok().and_then(|r| r.lease_duration).unwrap_or(DEFAULT_SECONDS)
}

/// How the card's address is configured by DHCP (`net=dhcp`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Settings {
    /// Every lease is taken as at most this many seconds
    /// (`dhcp_max_lease=`): the client renews at half of it, whatever the
    /// server granted. For tests of a renewal, which QEMU's server would
    /// otherwise put a day away.
    pub max_lease: Option<u32>,
}

/// What the command line asks of DHCP: None without `net=dhcp`. Logs a
/// lease cap taken and a `dhcp_max_lease=` that is not used.
pub fn settings(cmdline: &crate::cmdline::Cmdline<'_>) -> Option<Settings> {
    let dhcp = cmdline.value("net") == Some("dhcp");
    let max_lease = match cmdline.value("dhcp_max_lease") {
        None => None,
        Some(_) if !dhcp => {
            crate::warn!("net: dhcp: dhcp_max_lease= without net=dhcp; ignored");
            None
        }
        Some(v) => match v.parse::<u32>() {
            Ok(n) if n > 0 => {
                crate::info!("net: dhcp: leases capped at {n} s (dhcp_max_lease)");
                Some(n)
            }
            _ => {
                crate::warn!(
                    "net: dhcp: dhcp_max_lease={v} is not a number of seconds above 0; ignored"
                );
                None
            }
        },
    };
    dhcp.then_some(Settings { max_lease })
}

/// The DHCP client, with the buffer it keeps the server's last packet in
/// (so the lease time can be read from it: smoltcp's configuration does
/// not carry it), its leases capped as `settings` say. None when the
/// buffer cannot be had.
pub fn client(settings: Settings) -> Option<dhcpv4::Socket<'static>> {
    let mut buf = alloc::vec::Vec::new();
    // An ACK with its options fits a 1500-byte frame's payload.
    buf.try_reserve_exact(1500).ok()?;
    buf.resize(1500, 0u8);
    // The card's client lives as long as the stack, which lives as long
    // as the kernel: its buffer is never given back.
    let buf: &'static mut [u8] = buf.leak();
    let mut socket = dhcpv4::Socket::new();
    socket.set_receive_packet_buffer(buf);
    socket.set_max_lease_duration(
        settings.max_lease.map(|s| smoltcp::time::Duration::from_secs(u64::from(s))),
    );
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
        let lease = Lease::of(&config(Some(packet)), 1_000, None);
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
        assert_eq!(Lease::of(&config(Some(packet)), 0, None).seconds, DEFAULT_SECONDS);
        assert_eq!(Lease::of(&config(None), 0, None).seconds, DEFAULT_SECONDS);
    }

    #[test]
    fn a_capped_client_holds_the_capped_lease() {
        let mut buf = [0u8; 600];
        let len = ack(Some(86400), &mut buf);
        let packet = DhcpPacket::new_checked(&buf[..len]).unwrap();
        let capped = Lease::of(&config(Some(packet)), 1_000, Some(20));
        assert_eq!(capped.seconds, 20);
        assert_eq!(capped.expires(), 1_000 + 20 * 10_000_000);
        // A cap above what the server granted changes nothing.
        let packet = DhcpPacket::new_checked(&buf[..len]).unwrap();
        assert_eq!(Lease::of(&config(Some(packet)), 0, Some(100_000)).seconds, 86400);
        // Nor does the default escape it.
        assert_eq!(Lease::of(&config(None), 0, Some(20)).seconds, 20);
    }

    #[test]
    fn an_ack_with_the_same_configuration_renews_the_lease() {
        let mut buf = [0u8; 600];
        let len = ack(Some(20), &mut buf);
        let first = Lease::of(&config(DhcpPacket::new_checked(&buf[..len]).ok()), 1_000, None);
        let again = Lease::of(&config(DhcpPacket::new_checked(&buf[..len]).ok()), 9_000, None);
        assert!(first.renewed_by(&again));
        // Another address, gateway, server or DNS list is a new lease.
        let moved = Lease { address: [10, 0, 3, 16], ..again };
        assert!(!first.renewed_by(&moved));
        assert!(!first.renewed_by(&Lease { gateway: None, ..again }));
        assert!(!first.renewed_by(&Lease { server: [10, 0, 3, 4], ..again }));
        assert!(!first.renewed_by(&Lease { dns_count: 0, ..again }));
        // A lease renewed is what a handover carries: the renewal's times.
        let renewed = Lease { obtained: again.obtained, seconds: again.seconds, ..first };
        let bound = dhcpv4::Bound {
            server: dhcpv4::ServerInfo {
                address: Ipv4Address::new(10, 0, 3, 2),
                identifier: Ipv4Address::new(10, 0, 3, 2),
            },
            address: Ipv4Cidr::new(Ipv4Address::new(10, 0, 3, 15), 24),
            router: Some(Ipv4Address::new(10, 0, 3, 2)),
            dns_servers: heapless::Vec::from_slice(&[Ipv4Address::new(10, 0, 3, 3)]).unwrap(),
            renew_at: Instant::from_secs(20),
            rebind_at: Instant::from_secs(27),
            expires_at: Instant::from_secs(30),
            rebinding: false,
        };
        let carried = Carried::of(&bound, &renewed, MAC);
        assert_eq!(carried.lease.obtained, 9_000);
        assert_eq!(carried.lease.expires(), 9_000 + 20 * 10_000_000);
    }

    const MAC: [u8; 6] = [0x52, 0x54, 0, 0x12, 0x34, 0x56];
    const S: u64 = 1_000_000_000;

    /// A lease of 86400 s granted at monotonic 10 s: T1 at 43210 s, T2 at
    /// 75610 s, expiry at 86410 s.
    fn carried() -> Carried {
        let mut buf = [0u8; 600];
        let len = ack(Some(86400), &mut buf);
        let packet = DhcpPacket::new_checked(&buf[..len]).unwrap();
        Carried {
            lease: Lease::of(&config(Some(packet)), 1_000, None),
            server_address: [10, 0, 3, 2],
            mac: MAC,
            renew_ns: 43_210 * S,
            rebind_ns: 75_610 * S,
            expires_ns: 86_410 * S,
            rebinding: false,
        }
    }

    #[test]
    fn a_carried_lease_binds_a_new_client_with_its_deadlines() {
        let c = carried();
        let mut client = dhcpv4::Socket::new();
        assert!(client.bound().is_none());
        restore(&mut client, &c, MAC, 20 * S).unwrap();
        let bound = client.bound().unwrap();
        assert_eq!(bound.address, Ipv4Cidr::new(Ipv4Address::new(10, 0, 3, 15), 24));
        assert_eq!(bound.router, Some(Ipv4Address::new(10, 0, 3, 2)));
        assert_eq!(bound.dns_servers.as_slice(), &[Ipv4Address::new(10, 0, 3, 3)]);
        assert_eq!(bound.renew_at, Instant::from_secs(43_210));
        assert_eq!(bound.expires_at, Instant::from_secs(86_410));
        // Nothing to report: whoever restored it applies it.
        assert!(client.poll().is_none());
        // And what the next handover carries is the same again.
        assert_eq!(Carried::of(&bound, &c.lease, MAC), c);
    }

    #[test]
    fn what_is_left_counts_from_now() {
        let c = carried();
        assert_eq!(c.seconds_left(10 * S), 86_400);
        assert_eq!(c.seconds_to_renewal(10 * S), 43_200);
        let rebinding = Carried { rebinding: true, ..c };
        assert_eq!(rebinding.seconds_to_renewal(10 * S), 75_600);
        assert_eq!(c.seconds_left(90_000 * S), 0);
    }

    #[test]
    fn an_expired_lease_or_another_cards_is_not_kept() {
        let c = carried();
        let mut client = dhcpv4::Socket::new();
        assert_eq!(restore(&mut client, &c, MAC, 86_410 * S), Err(NotKept::Expired));
        assert_eq!(restore(&mut client, &c, [2, 0, 0, 0, 0, 1], 20 * S), Err(NotKept::OtherCard));
        let mut broadcast = c;
        broadcast.lease.address = [255, 255, 255, 255];
        assert_eq!(restore(&mut client, &broadcast, MAC, 20 * S), Err(NotKept::Invalid));
        // The client still asks from scratch.
        assert!(client.bound().is_none());
    }

    #[test]
    fn servers_are_written_as_a_list() {
        let list = [[10, 0, 3, 3], [8, 8, 8, 8]];
        assert_eq!(alloc::format!("{}", DottedList(&list)), "10.0.3.3 8.8.8.8");
        assert_eq!(alloc::format!("{}", DottedList(&[])), "none");
    }
}
