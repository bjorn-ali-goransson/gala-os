//! GetAdaptersAddresses (iphlpapi.h, IP_ADAPTER_ADDRESSES_LH) over the
//! kernel's interfaces (`tables::interfaces`), as Microsoft documents it
//! and `dhcp_test` checks it against Windows: no SizePointer, or a family
//! other than AF_UNSPEC, AF_INET and AF_INET6, is
//! ERROR_INVALID_PARAMETER; a buffer too small (or none)
//! ERROR_BUFFER_OVERFLOW with the bytes needed; otherwise one entry per
//! adapter that has the family enabled (AF_INET: every adapter; AF_INET6:
//! loopback alone, gala's card has no IPv6 address yet), linked by Next,
//! everything they point at in the same buffer after them.
//!
//! Each: Length 448 (x64; 376 on x86) and IfIndex, AdapterName the GUID
//! in braces, the unicast addresses (127.0.0.1 and ::1 on loopback, the
//! card's IPv4 address once it has one) with their prefix and suffix
//! origins (well known, manual, or DHCP), lifetimes (the lease's rest
//! under DHCP, else infinite) and on-link prefix, the DNS servers (not
//! with GAA_FLAG_SKIP_DNS_SERVER), Description and FriendlyName as
//! GetIfEntry2 gives them (no FriendlyName with
//! GAA_FLAG_SKIP_FRIENDLY_NAME), the MAC, the flags
//! (IP_ADAPTER_DHCP_ENABLED for a DHCP address, IPV4_ENABLED, and
//! IPV6_ENABLED on loopback), the MTU, the type, up, the link speeds, the
//! default gateway (with GAA_FLAG_INCLUDE_GATEWAYS only), the metrics,
//! the LUID, the DHCP server (Dhcpv4Server) while a lease is held,
//! compartment 1 and a dedicated connection. No anycast, multicast,
//! prefix, WINS or DNS suffix lists.
//!
//! The structures have pointers, so their layout is the caller's width:
//! `repr(C)` with `usize` pointers and the 8-byte alignment of their
//! ULONGLONG union, held to the SDK's offsets for both (`check` below).

use crate::adapters::guid_text;
use crate::tables::{IF_TYPE_SOFTWARE_LOOPBACK, Interface, interfaces};

const NO_ERROR: u32 = 0;
const ERROR_INVALID_PARAMETER: u32 = 87;
const ERROR_BUFFER_OVERFLOW: u32 = 111;
const ERROR_NO_DATA: u32 = 232;

const AF_UNSPEC: u32 = 0;
const AF_INET: u32 = 2;
const AF_INET6: u32 = 23;

const GAA_FLAG_SKIP_UNICAST: u32 = 0x1;
const GAA_FLAG_SKIP_DNS_SERVER: u32 = 0x8;
const GAA_FLAG_SKIP_FRIENDLY_NAME: u32 = 0x20;
const GAA_FLAG_INCLUDE_GATEWAYS: u32 = 0x80;

const IP_ADAPTER_DDNS_ENABLED: u32 = 0x1;
const IP_ADAPTER_DHCP_ENABLED: u32 = 0x4;
const IP_ADAPTER_IPV4_ENABLED: u32 = 0x80;
const IP_ADAPTER_IPV6_ENABLED: u32 = 0x100;
/// IP_ADAPTER_ADDRESS_DNS_ELIGIBLE (a unicast address's flags).
const ADDRESS_DNS_ELIGIBLE: u32 = 0x1;
/// IpDadStatePreferred.
const DAD_PREFERRED: u32 = 4;

/// SOCKET_ADDRESS.
#[repr(C)]
#[derive(Clone, Copy)]
struct SocketAddress {
    sockaddr: usize,
    length: i32,
}

/// IP_ADAPTER_UNICAST_ADDRESS_LH.
#[repr(C, align(8))]
struct Unicast {
    length: u32,
    flags: u32,
    next: usize,
    address: SocketAddress,
    prefix_origin: u32,
    suffix_origin: u32,
    dad_state: u32,
    valid_lifetime: u32,
    preferred_lifetime: u32,
    lease_lifetime: u32,
    on_link_prefix_length: u8,
}

/// IP_ADAPTER_DNS_SERVER_ADDRESS_XP and IP_ADAPTER_GATEWAY_ADDRESS_LH
/// (the same layout).
#[repr(C, align(8))]
struct Server {
    length: u32,
    reserved: u32,
    next: usize,
    address: SocketAddress,
}

/// IP_ADAPTER_ADDRESSES_LH.
#[repr(C, align(8))]
struct Adapter {
    length: u32,
    if_index: u32,
    next: usize,
    adapter_name: usize,
    first_unicast: usize,
    first_anycast: usize,
    first_multicast: usize,
    first_dns_server: usize,
    dns_suffix: usize,
    description: usize,
    friendly_name: usize,
    physical_address: [u8; 8],
    physical_address_length: u32,
    flags: u32,
    mtu: u32,
    if_type: u32,
    oper_status: u32,
    ipv6_if_index: u32,
    zone_indices: [u32; 16],
    first_prefix: usize,
    transmit_link_speed: u64,
    receive_link_speed: u64,
    first_wins_server: usize,
    first_gateway: usize,
    ipv4_metric: u32,
    ipv6_metric: u32,
    luid: u64,
    dhcpv4_server: SocketAddress,
    compartment_id: u32,
    network_guid: [u8; 16],
    connection_type: u32,
    tunnel_type: u32,
    dhcpv6_server: SocketAddress,
    dhcpv6_client_duid: [u8; 130],
    dhcpv6_client_duid_length: u32,
    dhcpv6_iaid: u32,
    first_dns_suffix: usize,
}

/// The SDK's sizes and offsets (iphlpapi.h's declarations, for both
/// widths).
const _: () = {
    use core::mem::{offset_of, size_of};
    let x86 = cfg!(target_arch = "x86");
    assert!(size_of::<Unicast>() == if x86 { 48 } else { 64 });
    assert!(offset_of!(Unicast, prefix_origin) == if x86 { 20 } else { 32 });
    assert!(offset_of!(Unicast, on_link_prefix_length) == if x86 { 44 } else { 56 });
    assert!(size_of::<Server>() == if x86 { 24 } else { 32 });
    assert!(offset_of!(Adapter, adapter_name) == if x86 { 12 } else { 16 });
    assert!(offset_of!(Adapter, first_dns_server) == if x86 { 28 } else { 48 });
    assert!(offset_of!(Adapter, friendly_name) == if x86 { 40 } else { 72 });
    assert!(offset_of!(Adapter, physical_address) == if x86 { 44 } else { 80 });
    assert!(offset_of!(Adapter, flags) == if x86 { 56 } else { 92 });
    assert!(offset_of!(Adapter, if_type) == if x86 { 64 } else { 100 });
    assert!(offset_of!(Adapter, zone_indices) == if x86 { 76 } else { 112 });
    assert!(offset_of!(Adapter, first_prefix) == if x86 { 140 } else { 176 });
    assert!(offset_of!(Adapter, transmit_link_speed) == if x86 { 144 } else { 184 });
    assert!(offset_of!(Adapter, first_gateway) == if x86 { 164 } else { 208 });
    assert!(offset_of!(Adapter, luid) == if x86 { 176 } else { 224 });
    assert!(offset_of!(Adapter, dhcpv4_server) == if x86 { 184 } else { 232 });
    assert!(offset_of!(Adapter, connection_type) == if x86 { 212 } else { 268 });
    assert!(offset_of!(Adapter, dhcpv6_server) == if x86 { 220 } else { 280 });
    assert!(offset_of!(Adapter, dhcpv6_client_duid_length) == if x86 { 360 } else { 428 });
    assert!(offset_of!(Adapter, first_dns_suffix) == if x86 { 368 } else { 440 });
    assert!(size_of::<Adapter>() == if x86 { 376 } else { 448 });
};

/// Lays the list out in the caller's buffer, or (no buffer) only counts
/// the bytes it takes: each piece at its alignment after the last.
struct Writer {
    base: *mut u8,
    at: usize,
}

impl Writer {
    /// Room for `size` bytes at `align`: their offset.
    fn take(&mut self, size: usize, align: usize) -> usize {
        let at = self.at.next_multiple_of(align);
        self.at = at + size;
        at
    }

    /// The address of offset `at` in the caller's buffer (0 when counting).
    fn addr(&self, at: usize) -> usize {
        if self.base.is_null() { 0 } else { self.base as usize + at }
    }

    /// Writes `value` at `at` (nothing when counting).
    fn put<T>(&self, at: usize, value: T) {
        if !self.base.is_null() {
            // SAFETY: `at` was taken inside the caller's buffer, which
            // holds the bytes counted first.
            unsafe { self.base.add(at).cast::<T>().write_unaligned(value) };
        }
    }

    /// Bytes, placed; their address.
    fn bytes(&mut self, b: &[u8], align: usize) -> usize {
        let at = self.take(b.len(), align);
        if !self.base.is_null() {
            // SAFETY: as in `put`.
            unsafe { core::ptr::copy_nonoverlapping(b.as_ptr(), self.base.add(at), b.len()) };
        }
        self.addr(at)
    }

    /// A NUL-terminated UTF-16 string, placed; its address.
    fn wide(&mut self, s: &str) -> usize {
        let at = self.take(2 * (s.len() + 1), 2);
        for (i, c) in s.bytes().chain([0]).enumerate() {
            self.put(at + 2 * i, u16::from(c));
        }
        self.addr(at)
    }

    /// A SOCKADDR_IN, placed.
    fn sockaddr_v4(&mut self, ip: [u8; 4]) -> SocketAddress {
        let mut sa = [0u8; 16];
        sa[0..2].copy_from_slice(&(AF_INET as u16).to_le_bytes());
        sa[4..8].copy_from_slice(&ip);
        SocketAddress { sockaddr: self.bytes(&sa, 4), length: 16 }
    }

    /// A SOCKADDR_IN6, placed.
    fn sockaddr_v6(&mut self, ip: [u8; 16]) -> SocketAddress {
        let mut sa = [0u8; 28];
        sa[0..2].copy_from_slice(&(AF_INET6 as u16).to_le_bytes());
        sa[8..24].copy_from_slice(&ip);
        SocketAddress { sockaddr: self.bytes(&sa, 4), length: 28 }
    }

    /// A list of server entries for `ips`, placed; the first's address.
    fn servers(&mut self, ips: &[[u8; 4]]) -> usize {
        let mut first = 0;
        let mut last: Option<usize> = None;
        for &ip in ips {
            let at = self.take(size_of::<Server>(), 8);
            let address = self.sockaddr_v4(ip);
            self.put(
                at,
                Server { length: size_of::<Server>() as u32, reserved: 0, next: 0, address },
            );
            link(self, last, at, core::mem::offset_of!(Server, next), &mut first);
            last = Some(at);
        }
        first
    }
}

/// Links the entry at `at` after `last` (its `next` field at
/// `next_field`), or records it as the list's first.
fn link(w: &Writer, last: Option<usize>, at: usize, next_field: usize, first: &mut usize) {
    match last {
        Some(prev) => w.put(prev + next_field, w.addr(at)),
        None => *first = w.addr(at),
    }
}

/// One unicast address of `i`.
struct Address {
    v4: Option<[u8; 4]>,
    v6: Option<[u8; 16]>,
    prefix: u8,
}

/// `i`'s unicast addresses of `family`.
fn addresses(i: &Interface, family: u32) -> ([Option<Address>; 2], usize) {
    let loopback = i.if_type == IF_TYPE_SOFTWARE_LOOPBACK;
    let mut out = [None, None];
    let mut n = 0;
    if loopback && family != AF_INET {
        let mut lo6 = [0u8; 16];
        lo6[15] = 1;
        out[n] = Some(Address { v4: None, v6: Some(lo6), prefix: 128 });
        n += 1;
    }
    if family != AF_INET6 && i.has_address() {
        out[n] = Some(Address { v4: Some(i.ipv4), v6: None, prefix: i.prefix as u8 });
        n += 1;
    }
    (out, n)
}

/// Lays out one adapter's entry at `at` and what it points at.
fn adapter(w: &mut Writer, at: usize, i: &Interface, family: u32, flags: u32) {
    let loopback = i.if_type == IF_TYPE_SOFTWARE_LOOPBACK;
    let name = guid_text(i.guid());
    let adapter_name = w.bytes(&name[..39], 1);
    let dns_suffix = w.wide("");
    let description = w.wide(i.description());
    let alias = if flags & GAA_FLAG_SKIP_FRIENDLY_NAME != 0 {
        ""
    } else if loopback {
        "Loopback Pseudo-Interface 1"
    } else {
        "Ethernet"
    };
    let friendly_name = w.wide(alias);
    // The unicast addresses.
    let mut first_unicast = 0;
    if flags & GAA_FLAG_SKIP_UNICAST == 0 {
        let (list, n) = addresses(i, family);
        let origin = i.origin();
        let life = i.lease_left().unwrap_or(u32::MAX);
        let mut last = None;
        for a in list.iter().take(n).flatten() {
            let u = w.take(size_of::<Unicast>(), 8);
            let address = match (a.v4, a.v6) {
                (Some(v4), _) => w.sockaddr_v4(v4),
                (_, Some(v6)) => w.sockaddr_v6(v6),
                _ => continue,
            };
            w.put(
                u,
                Unicast {
                    length: size_of::<Unicast>() as u32,
                    flags: if loopback { 0 } else { ADDRESS_DNS_ELIGIBLE },
                    next: 0,
                    address,
                    prefix_origin: origin,
                    suffix_origin: origin,
                    dad_state: DAD_PREFERRED,
                    valid_lifetime: life,
                    preferred_lifetime: life,
                    lease_lifetime: life,
                    on_link_prefix_length: a.prefix,
                },
            );
            link(w, last, u, core::mem::offset_of!(Unicast, next), &mut first_unicast);
            last = Some(u);
        }
    }
    let v4 = family != AF_INET6;
    let first_dns_server =
        if flags & GAA_FLAG_SKIP_DNS_SERVER == 0 && v4 { w.servers(i.dns()) } else { 0 };
    let first_gateway = if flags & GAA_FLAG_INCLUDE_GATEWAYS != 0 && v4 && i.gateway != [0; 4] {
        w.servers(&[i.gateway])
    } else {
        0
    };
    let dhcpv4_server = if i.lease_left().is_some() {
        w.sockaddr_v4(i.dhcp_server)
    } else {
        SocketAddress { sockaddr: 0, length: 0 }
    };
    let mut adapter_flags = IP_ADAPTER_IPV4_ENABLED;
    if loopback {
        adapter_flags |= IP_ADAPTER_IPV6_ENABLED;
    } else {
        adapter_flags |= IP_ADAPTER_DDNS_ENABLED;
    }
    if i.dhcp() {
        adapter_flags |= IP_ADAPTER_DHCP_ENABLED;
    }
    let speed: u64 = if loopback { 1_073_741_824 } else { 1_000_000_000 };
    w.put(
        at,
        Adapter {
            length: size_of::<Adapter>() as u32,
            if_index: i.index,
            next: 0,
            adapter_name,
            first_unicast,
            first_anycast: 0,
            first_multicast: 0,
            first_dns_server,
            dns_suffix,
            description,
            friendly_name,
            physical_address: i.mac,
            physical_address_length: i.mac_len.min(8),
            flags: adapter_flags,
            mtu: i.mtu,
            if_type: i.if_type,
            oper_status: 1, // IfOperStatusUp
            ipv6_if_index: if loopback { i.index } else { 0 },
            zone_indices: [0; 16],
            first_prefix: 0,
            transmit_link_speed: speed,
            receive_link_speed: speed,
            first_wins_server: 0,
            first_gateway,
            ipv4_metric: if loopback { 75 } else { 25 },
            ipv6_metric: if loopback { 75 } else { 0 },
            luid: i.luid(),
            dhcpv4_server,
            compartment_id: 1,
            network_guid: [0; 16],
            connection_type: 1, // NET_IF_CONNECTION_DEDICATED
            tunnel_type: 0,
            dhcpv6_server: SocketAddress { sockaddr: 0, length: 0 },
            dhcpv6_client_duid: [0; 130],
            dhcpv6_client_duid_length: 0,
            dhcpv6_iaid: 0,
            first_dns_suffix: 0,
        },
    );
}

/// The whole list of `all`'s adapters, laid out by `w`: its size in
/// bytes and how many adapters.
fn list(w: &mut Writer, all: &[Option<Interface>], family: u32, flags: u32) -> (usize, usize) {
    let mut count = 0;
    let mut last: Option<usize> = None;
    let mut first = 0;
    for i in all.iter().flatten() {
        if family == AF_INET6 && i.if_type != IF_TYPE_SOFTWARE_LOOPBACK {
            continue;
        }
        let at = w.take(size_of::<Adapter>(), 8);
        adapter(w, at, i, family, flags);
        link(w, last, at, core::mem::offset_of!(Adapter, next), &mut first);
        last = Some(at);
        count += 1;
    }
    (w.at, count)
}

/// GetAdaptersAddresses(Family, Flags, Reserved, AdapterAddresses,
/// SizePointer).
#[unsafe(no_mangle)]
pub extern "system" fn GetAdaptersAddresses(
    family: u32,
    flags: u32,
    _reserved: usize,
    addresses: *mut u8,
    size: *mut u32,
) -> u32 {
    if size.is_null() || !matches!(family, AF_UNSPEC | AF_INET | AF_INET6) {
        return ERROR_INVALID_PARAMETER;
    }
    // One reading of the interfaces, counted and then laid out.
    let (all, n) = interfaces();
    let all = &all[..n];
    let (needed, count) =
        list(&mut Writer { base: core::ptr::null_mut(), at: 0 }, all, family, flags);
    if count == 0 {
        return ERROR_NO_DATA;
    }
    // SAFETY: the caller's ULONG.
    unsafe {
        if addresses.is_null() || (*size as usize) < needed {
            *size = needed as u32;
            return ERROR_BUFFER_OVERFLOW;
        }
    }
    list(&mut Writer { base: addresses, at: 0 }, all, family, flags);
    NO_ERROR
}
