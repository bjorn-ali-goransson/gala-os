//! An address from DHCP, as Windows programs see it (ROADMAP WF layer 1):
//! GetAdaptersAddresses (iphlpapi.h, IP_ADAPTER_ADDRESSES_LH) and
//! GetAdaptersInfo, with the results real Windows gives on a machine
//! whose network is configured by DHCP.
//!
//! - GetAdaptersAddresses: no SizePointer is ERROR_INVALID_PARAMETER, and
//!   so is an unknown family; no buffer is ERROR_BUFFER_OVERFLOW with the
//!   bytes needed; then a linked list whose entries have Length 448 (x64)
//!   and their IfIndex. The loopback adapter (IF_TYPE_SOFTWARE_LOOPBACK)
//!   is up with 127.0.0.1. An adapter that is up, Ethernet or Wi-Fi, has
//!   IP_ADAPTER_DHCP_ENABLED and IP_ADAPTER_IPV4_ENABLED, an IPv4 unicast
//!   address whose prefix and suffix came from DHCP with a lease
//!   (LeaseLifetime and ValidLifetime not 0) and an on-link prefix, the
//!   DHCP server in Dhcpv4Server, a default gateway in its subnet (with
//!   GAA_FLAG_INCLUDE_GATEWAYS only), DNS servers (not with
//!   GAA_FLAG_SKIP_DNS_SERVER), its GUID name in braces, a friendly name
//!   and a 6-byte MAC. AF_INET6 lists no IPv4 address.
//! - GetAdaptersInfo: the same adapter (by index) has DhcpEnabled, the
//!   same address and server, and a lease obtained before now with an
//!   expiry set (Windows keeps no order between the two: the check says
//!   why).
//! - NotifyAddrChange with an OVERLAPPED is ERROR_IO_PENDING and gives a
//!   handle; CancelIPChangeNotify ends it (TRUE). The test waits for the
//!   lease this way, as a program started before the network is up does:
//!   the notification is asked for first, then the adapters are looked
//!   at, and only if no lease is there yet is the event waited on (so no
//!   change can fall between the look and the wait). On Windows the
//!   lease is there at once.
//!
//! The same source builds `wow64_dhcp_test`, the 32-bit (x86) program,
//! which reads the structures at their x86 offsets (`layout` below):
//! pointers are 4 bytes and SOCKET_ADDRESS 8, and IP_ADAPTER_INFO's
//! lease times are 4-byte time_t, as Microsoft documents for 32-bit
//! platforms (the struct's remarks: GetAdaptersInfo writes them so).
//!
//! With the argument `handover` (gala only: the `handover_dhcp`
//! scenario), it then asks for a kernel handover (gala's test-only
//! GalaRequestHandover), waits until it runs in the next kernel
//! (GalaHandoverPause's generation) and reads GetAdaptersInfo again: the
//! next kernel kept the lease, so the adapter has the same address and
//! server and the same LeaseObtained and LeaseExpires (a fresh DHCP
//! exchange would give a later LeaseObtained, and no address while it
//! runs). Prints `dhcp_test: lease kept across the handover`.
//!
//! With the arguments `renew <s>` (gala only: the `dhcp_renew` scenario,
//! whose kernel caps every lease at `s` seconds with `dhcp_max_lease=`,
//! as QEMU's server grants a day), it then waits for the client to renew
//! the lease at T1 (half of it): GetAdaptersInfo's LeaseObtained moves
//! on, and then the adapter has the same address and server, a lease
//! obtained later than the first, and LeaseExpires `s` seconds after
//! LeaseObtained, as Windows reports a renewed lease. It also says
//! whether a NotifyAddrChange asked for before the renewal completed
//! (`address change notified: yes/no`) without checking it: what
//! Windows does there is not established. Prints `dhcp_test: lease
//! renewed`. `renew <s> handover` (`handover_dhcp_renew`) then asks for
//! the handover as above: the next kernel keeps the renewed times.
//! Off gala the renewal is skipped (no lease there can be capped).
//!
//! Prints `dhcp_test: address A/P gateway G dns D server S` and
//! `dhcp_test: ok` (`wow64_dhcp_test: ...`), or exits with the number of
//! the failing check. On gala the scenario boots it on QEMU's user
//! network moved to 10.0.3.0/24 (`net=dhcp`), so the address can only
//! have come from the DHCP server.

#![no_std]
#![no_main]

use core::ffi::c_void;

use ntrt as _;

#[cfg(not(target_arch = "x86"))]
const NAME: &[u8] = b"dhcp_test";
#[cfg(target_arch = "x86")]
const NAME: &[u8] = b"wow64_dhcp_test";

#[cfg_attr(
    target_arch = "x86",
    link(name = "kernel32", kind = "raw-dylib", import_name_type = "undecorated")
)]
#[cfg_attr(not(target_arch = "x86"), link(name = "kernel32", kind = "raw-dylib"))]
unsafe extern "system" {
    fn GetStdHandle(which: u32) -> *mut c_void;
    fn WriteFile(
        h: *mut c_void,
        buf: *const u8,
        len: u32,
        written: *mut u32,
        ov: *mut c_void,
    ) -> i32;
    fn ExitProcess(code: u32) -> !;
    fn GetProcessHeap() -> *mut c_void;
    fn HeapAlloc(heap: *mut c_void, flags: u32, bytes: usize) -> *mut u8;
    fn GetSystemTimeAsFileTime(time: *mut u64);
    fn CreateEventW(attrs: *mut c_void, manual: i32, initial: i32, name: *const u16)
    -> *mut c_void;
    fn WaitForSingleObject(h: *mut c_void, ms: u32) -> u32;
    fn GetCommandLineW() -> *const u16;
    fn Sleep(ms: u32);
    fn GetModuleHandleA(name: *const u8) -> *mut c_void;
    fn GetProcAddress(module: *mut c_void, name: *const u8) -> *mut c_void;
}

#[cfg_attr(
    target_arch = "x86",
    link(name = "iphlpapi", kind = "raw-dylib", import_name_type = "undecorated")
)]
#[cfg_attr(not(target_arch = "x86"), link(name = "iphlpapi", kind = "raw-dylib"))]
unsafe extern "system" {
    fn GetAdaptersAddresses(
        family: u32,
        flags: u32,
        reserved: *mut c_void,
        addresses: *mut u8,
        size: *mut u32,
    ) -> u32;
    fn GetAdaptersInfo(info: *mut u8, size: *mut u32) -> u32;
    fn NotifyAddrChange(handle: *mut *mut c_void, overlapped: *mut Overlapped) -> u32;
    fn CancelIPChangeNotify(overlapped: *mut Overlapped) -> i32;
}

/// OVERLAPPED.
#[repr(C)]
struct Overlapped {
    internal: usize,
    internal_high: usize,
    offset: u32,
    offset_high: u32,
    event: *mut c_void,
}

const AF_UNSPEC: u32 = 0;
const AF_INET: u32 = 2;
const AF_INET6: u32 = 23;
const NO_ERROR: u64 = 0;
const ERROR_INVALID_PARAMETER: u64 = 87;
const ERROR_BUFFER_OVERFLOW: u64 = 111;
const ERROR_IO_PENDING: u64 = 997;
const WAIT_OBJECT_0: u32 = 0;
/// How long one wait for an address change may take: a DHCP exchange
/// with QEMU's server takes milliseconds; a minute means none came.
const CHANGE_WAIT_MS: u32 = 60_000;

const GAA_FLAG_SKIP_DNS_SERVER: u32 = 0x8;
const GAA_FLAG_INCLUDE_GATEWAYS: u32 = 0x80;

const IP_ADAPTER_DHCP_ENABLED: u32 = 0x4;
const IP_ADAPTER_IPV4_ENABLED: u32 = 0x80;
const IF_TYPE_ETHERNET_CSMACD: u32 = 6;
const IF_TYPE_SOFTWARE_LOOPBACK: u32 = 24;
const IF_TYPE_IEEE80211: u32 = 71;
const IF_OPER_STATUS_UP: u32 = 1;
const IP_PREFIX_ORIGIN_DHCP: u32 = 3;
const IP_SUFFIX_ORIGIN_DHCP: u32 = 3;

/// The offsets the program reads, from the SDK's structures (iptypes.h).
/// Each structure that starts with an `Alignment` ULONGLONG union (the
/// adapter, unicast, gateway and DNS server entries) has Length at 0 and
/// Next at 8 in both widths: x86 aligns ULONGLONG to 8 as x64 does.
#[cfg(not(target_arch = "x86"))]
mod layout {
    /// IP_ADAPTER_ADDRESSES_LH: Length 0, IfIndex 4, Next 8, AdapterName
    /// 16, FirstUnicastAddress 24, FirstDnsServerAddress 48, FriendlyName
    /// 72, PhysicalAddress 80, PhysicalAddressLength 88, Flags 92, Mtu 96,
    /// IfType 100, OperStatus 104, FirstGatewayAddress 208, Dhcpv4Server
    /// 232 (SOCKET_ADDRESS); 448 bytes.
    pub const AA_SIZE: u32 = 448;
    pub const AA_NAME: usize = 16;
    pub const AA_UNICAST: usize = 24;
    pub const AA_DNS: usize = 48;
    pub const AA_FRIENDLY: usize = 72;
    pub const AA_MAC_LENGTH: usize = 88;
    pub const AA_FLAGS: usize = 92;
    pub const AA_MTU: usize = 96;
    pub const AA_TYPE: usize = 100;
    pub const AA_OPER: usize = 104;
    pub const AA_GATEWAY: usize = 208;
    pub const AA_DHCP_SERVER: usize = 232;
    /// IP_ADAPTER_UNICAST_ADDRESS_LH: Length 0, Next 8, Address 16
    /// (SOCKET_ADDRESS), PrefixOrigin 32, SuffixOrigin 36, DadState 40,
    /// ValidLifetime 44, PreferredLifetime 48, LeaseLifetime 52,
    /// OnLinkPrefixLength 56; 64 bytes. Gateway and DNS server entries:
    /// Next 8, Address 16.
    pub const UA_SIZE: u32 = 64;
    pub const ENTRY_ADDRESS: usize = 16;
    pub const UA_PREFIX_ORIGIN: usize = 32;
    pub const UA_SUFFIX_ORIGIN: usize = 36;
    pub const UA_VALID: usize = 44;
    pub const UA_LEASE: usize = 52;
    pub const UA_ON_LINK_PREFIX: usize = 56;
    /// SOCKET_ADDRESS: lpSockaddr 0, iSockaddrLength 8.
    pub const SA_LENGTH: usize = 8;
    /// IP_ADAPTER_INFO: Next 0, Index 416, DhcpEnabled 424, IpAddressList
    /// 440 (IP_ADDR_STRING: Next 0, IpAddress 8, IpMask 24), DhcpServer
    /// 536, LeaseObtained 688, LeaseExpires 696 (time_t, 8 bytes); 704
    /// bytes.
    pub const INFO_INDEX: usize = 416;
    pub const INFO_DHCP_ENABLED: usize = 424;
    pub const INFO_ADDRESS: usize = 448;
    pub const INFO_DHCP_SERVER: usize = 544;
    pub const INFO_LEASE_OBTAINED: usize = 688;
    pub const INFO_LEASE_EXPIRES: usize = 696;
    /// IP_ADAPTER_INFO's time_t.
    pub type LeaseTime = u64;
}

#[cfg(target_arch = "x86")]
mod layout {
    /// IP_ADAPTER_ADDRESSES_LH: Length 0, IfIndex 4, Next 8, AdapterName
    /// 12, FirstUnicastAddress 16, FirstDnsServerAddress 28, FriendlyName
    /// 40, PhysicalAddress 44, PhysicalAddressLength 52, Flags 56, Mtu 60,
    /// IfType 64, OperStatus 68, FirstGatewayAddress 164, Dhcpv4Server
    /// 184 (SOCKET_ADDRESS); 376 bytes.
    pub const AA_SIZE: u32 = 376;
    pub const AA_NAME: usize = 12;
    pub const AA_UNICAST: usize = 16;
    pub const AA_DNS: usize = 28;
    pub const AA_FRIENDLY: usize = 40;
    pub const AA_MAC_LENGTH: usize = 52;
    pub const AA_FLAGS: usize = 56;
    pub const AA_MTU: usize = 60;
    pub const AA_TYPE: usize = 64;
    pub const AA_OPER: usize = 68;
    pub const AA_GATEWAY: usize = 164;
    pub const AA_DHCP_SERVER: usize = 184;
    /// IP_ADAPTER_UNICAST_ADDRESS_LH: Length 0, Next 8, Address 12
    /// (SOCKET_ADDRESS), PrefixOrigin 20, SuffixOrigin 24, DadState 28,
    /// ValidLifetime 32, PreferredLifetime 36, LeaseLifetime 40,
    /// OnLinkPrefixLength 44; 48 bytes. Gateway and DNS server entries:
    /// Next 8, Address 12 (24 bytes).
    pub const UA_SIZE: u32 = 48;
    pub const ENTRY_ADDRESS: usize = 12;
    pub const UA_PREFIX_ORIGIN: usize = 20;
    pub const UA_SUFFIX_ORIGIN: usize = 24;
    pub const UA_VALID: usize = 32;
    pub const UA_LEASE: usize = 40;
    pub const UA_ON_LINK_PREFIX: usize = 44;
    /// SOCKET_ADDRESS: lpSockaddr 0, iSockaddrLength 4.
    pub const SA_LENGTH: usize = 4;
    /// IP_ADAPTER_INFO: Next 0, Index 412, DhcpEnabled 420, IpAddressList
    /// 428 (IP_ADDR_STRING: Next 0, IpAddress 4, IpMask 20), DhcpServer
    /// 508, LeaseObtained 632, LeaseExpires 636; 640 bytes. Its time_t is
    /// 4 bytes on a 32-bit platform, as the structure's remarks in
    /// Microsoft's documentation say (not the compiler's 8-byte default).
    pub const INFO_INDEX: usize = 412;
    pub const INFO_DHCP_ENABLED: usize = 420;
    pub const INFO_ADDRESS: usize = 432;
    pub const INFO_DHCP_SERVER: usize = 512;
    pub const INFO_LEASE_OBTAINED: usize = 632;
    pub const INFO_LEASE_EXPIRES: usize = 636;
    /// IP_ADAPTER_INFO's time_t.
    pub type LeaseTime = u32;
}

use layout::*;

/// Next in each linked structure but IP_ADAPTER_INFO (`layout`).
const NEXT: usize = 8;

fn out(text: &[u8]) {
    let mut written = 0;
    // SAFETY: valid buffer and output pointer.
    unsafe {
        WriteFile(
            GetStdHandle(-11i32 as u32),
            text.as_ptr(),
            text.len() as u32,
            &mut written,
            core::ptr::null_mut(),
        )
    };
}

fn hex(v: u32) -> [u8; 8] {
    let mut s = [0u8; 8];
    for (i, c) in s.iter_mut().enumerate() {
        let d = (v >> (28 - 4 * i)) & 0xf;
        *c = if d < 10 { b'0' + d as u8 } else { b'a' + d as u8 - 10 };
    }
    s
}

/// `n` in decimal.
fn dec(mut n: u32, buf: &mut [u8; 10]) -> &[u8] {
    let mut at = buf.len();
    loop {
        at -= 1;
        buf[at] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            return &buf[at..];
        }
    }
}

fn out_ip(ip: [u8; 4]) {
    for (i, b) in ip.iter().enumerate() {
        if i > 0 {
            out(b".");
        }
        out(dec(u32::from(*b), &mut [0; 10]));
    }
}

struct Checks(u32);

impl Checks {
    #[track_caller]
    fn ok(&mut self, cond: bool, got: u64) -> Result<(), u32> {
        self.0 += 1;
        if cond {
            return Ok(());
        }
        out(NAME);
        out(b": check ");
        out(&hex(self.0));
        out(b" got ");
        out(&hex(got as u32));
        out(b" (line ");
        out(dec(core::panic::Location::caller().line(), &mut [0; 10]));
        out(b")\r\n");
        Err(self.0)
    }

    #[track_caller]
    fn eq(&mut self, got: u64, want: u64) -> Result<(), u32> {
        self.ok(got == want, got)
    }
}

fn u32_at(p: *const u8, off: usize) -> u32 {
    // SAFETY: callers read inside structures the API gave them.
    unsafe { p.add(off).cast::<u32>().read_unaligned() }
}

/// IP_ADAPTER_INFO's time_t at `p + off` (`LeaseTime`: u32 on x86).
#[allow(clippy::useless_conversion)]
fn lease_at(p: *const u8, off: usize) -> u64 {
    // SAFETY: as above.
    unsafe { p.add(off).cast::<LeaseTime>().read_unaligned() }.into()
}

fn ptr_at(p: *const u8, off: usize) -> *const u8 {
    // SAFETY: as above.
    unsafe { p.add(off).cast::<*const u8>().read_unaligned() }
}

/// The IPv4 address of the SOCKET_ADDRESS at `p + off`, if it is one
/// (SOCKADDR_IN: family 0, address 4; its length 16).
fn ipv4_of(p: *const u8, off: usize) -> Option<[u8; 4]> {
    let sa = ptr_at(p, off);
    if sa.is_null() || u32_at(p, off + SA_LENGTH) != 16 || u32_at(sa, 0) & 0xffff != AF_INET {
        return None;
    }
    Some(u32_at(sa, 4).to_ne_bytes())
}

/// The first IPv4 address in the list of entries starting at `first`
/// (each: Next, Address: `layout`).
fn first_ipv4(mut e: *const u8) -> Option<[u8; 4]> {
    while !e.is_null() {
        if let Some(ip) = ipv4_of(e, ENTRY_ADDRESS) {
            return Some(ip);
        }
        e = ptr_at(e, NEXT);
    }
    None
}

/// The text of the NUL-terminated `a.b.c.d` at `p`, as an address.
fn parse_dotted(p: *const u8) -> Option<[u8; 4]> {
    let mut ip = [0u8; 4];
    let (mut part, mut value, mut digits) = (0, 0u32, 0);
    for i in 0..16 {
        // SAFETY: inside the 16-byte IP_ADDRESS_STRING.
        let c = unsafe { *p.add(i) };
        match c {
            b'0'..=b'9' => {
                value = value * 10 + u32::from(c - b'0');
                digits += 1;
            }
            b'.' | 0 if digits > 0 && value < 256 && part < 4 => {
                ip[part] = value as u8;
                part += 1;
                (value, digits) = (0, 0);
                if c == 0 {
                    break;
                }
            }
            _ => return None,
        }
    }
    (part == 4).then_some(ip)
}

fn same_subnet(a: [u8; 4], b: [u8; 4], prefix: u32) -> bool {
    let mask = if prefix == 0 { 0 } else { u32::MAX << (32 - prefix) };
    u32::from_be_bytes(a) & mask == u32::from_be_bytes(b) & mask
}

/// GetAdaptersAddresses into a buffer from the heap.
fn adapters(family: u32, flags: u32, c: &mut Checks) -> Result<*const u8, u32> {
    let mut size = 0u32;
    // SAFETY: the API's documented sizing call.
    let r = unsafe {
        GetAdaptersAddresses(family, flags, core::ptr::null_mut(), core::ptr::null_mut(), &mut size)
    };
    c.eq(r.into(), ERROR_BUFFER_OVERFLOW)?;
    c.ok(size >= AA_SIZE, size.into())?;
    // SAFETY: a heap block of `size` bytes, never freed (a test).
    let buf = unsafe { HeapAlloc(GetProcessHeap(), 0, size as usize) };
    c.ok(!buf.is_null(), 0)?;
    // SAFETY: the buffer and its size.
    let r = unsafe { GetAdaptersAddresses(family, flags, core::ptr::null_mut(), buf, &mut size) };
    c.eq(r.into(), NO_ERROR)?;
    Ok(buf)
}

/// The adapter DHCP configured in `list`: up, Ethernet or Wi-Fi, DHCP
/// on, with a gateway.
fn dhcp_adapter(list: *const u8) -> Option<*const u8> {
    each(list).find(|&a| {
        matches!(u32_at(a, AA_TYPE), IF_TYPE_ETHERNET_CSMACD | IF_TYPE_IEEE80211)
            && u32_at(a, AA_OPER) == IF_OPER_STATUS_UP
            && u32_at(a, AA_FLAGS) & IP_ADAPTER_DHCP_ENABLED != 0
            && first_ipv4(ptr_at(a, AA_GATEWAY)).is_some()
    })
}

/// Waits until an adapter has its lease: asks for the next address
/// change, then looks; waits for the change only when there is none.
fn wait_for_lease(c: &mut Checks) -> Result<(), u32> {
    // SAFETY: a manual-reset event of ours.
    let event = unsafe { CreateEventW(core::ptr::null_mut(), 1, 0, core::ptr::null()) };
    c.ok(!event.is_null(), 0)?;
    for _ in 0..4 {
        let mut ov = Overlapped { internal: 0, internal_high: 0, offset: 0, offset_high: 0, event };
        let mut handle = core::ptr::null_mut();
        // SAFETY: the OVERLAPPED lives until the request ends (cancelled
        // or completed below).
        let r = unsafe { NotifyAddrChange(&mut handle, &mut ov) };
        c.eq(r.into(), ERROR_IO_PENDING)?;
        c.ok(!handle.is_null(), 0)?;
        let list = adapters(AF_INET, GAA_FLAG_INCLUDE_GATEWAYS, c)?;
        if dhcp_adapter(list).is_some() {
            // SAFETY: the request made above.
            c.ok(unsafe { CancelIPChangeNotify(&mut ov) } != 0, 0)?;
            return Ok(());
        }
        out(NAME);
        out(b": no lease yet; waiting for an address change\r\n");
        // SAFETY: our event.
        let w = unsafe { WaitForSingleObject(event, CHANGE_WAIT_MS) };
        c.eq(w.into(), WAIT_OBJECT_0.into())?;
        c.eq(ov.internal as u64, 0)?; // STATUS_SUCCESS
    }
    // Four changes and still no lease.
    c.ok(false, 0)
}

/// Each adapter of a GetAdaptersAddresses list.
fn each(first: *const u8) -> impl Iterator<Item = *const u8> {
    core::iter::successors((!first.is_null()).then_some(first), |&a| {
        let next = ptr_at(a, NEXT);
        (!next.is_null()).then_some(next)
    })
}

fn run(handover: bool, renew: Option<u32>) -> Result<(), u32> {
    let mut c = Checks(0);
    let mut size = 0u32;
    // SAFETY: the calls' refusals, no memory written.
    unsafe {
        let r = GetAdaptersAddresses(
            AF_INET,
            0,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            core::ptr::null_mut(),
        );
        c.eq(r.into(), ERROR_INVALID_PARAMETER)?;
        let r =
            GetAdaptersAddresses(99, 0, core::ptr::null_mut(), core::ptr::null_mut(), &mut size);
        c.eq(r.into(), ERROR_INVALID_PARAMETER)?;
    }

    wait_for_lease(&mut c)?;
    let list = adapters(AF_UNSPEC, GAA_FLAG_INCLUDE_GATEWAYS, &mut c)?;
    // Loopback: up, 127.0.0.1.
    let lo = each(list).find(|&a| u32_at(a, AA_TYPE) == IF_TYPE_SOFTWARE_LOOPBACK);
    c.ok(lo.is_some(), 0)?;
    let lo = lo.unwrap_or(list);
    c.eq(u32_at(lo, 0).into(), AA_SIZE.into())?;
    c.eq(u32_at(lo, AA_OPER).into(), IF_OPER_STATUS_UP.into())?;
    c.eq(first_ipv4(ptr_at(lo, AA_UNICAST)).map_or(0, u32::from_be_bytes).into(), 0x7f00_0001)?;

    // The adapter DHCP configured: up, Ethernet or Wi-Fi, with a gateway.
    let dhcp = dhcp_adapter(list);
    c.ok(dhcp.is_some(), 0)?;
    let a = dhcp.unwrap_or(list);
    let index = u32_at(a, 4);
    c.eq(u32_at(a, 0).into(), AA_SIZE.into())?;
    c.ok(u32_at(a, AA_FLAGS) & IP_ADAPTER_IPV4_ENABLED != 0, u32_at(a, AA_FLAGS).into())?;
    // SAFETY: AdapterName is a NUL-terminated string.
    c.eq(unsafe { *ptr_at(a, AA_NAME) }.into(), u64::from(b'{'))?;
    // SAFETY: FriendlyName is a NUL-terminated wide string.
    c.ok(unsafe { *ptr_at(a, AA_FRIENDLY).cast::<u16>() } != 0, 0)?;
    c.eq(u32_at(a, AA_MAC_LENGTH).into(), 6)?;
    c.ok(u32_at(a, AA_MTU) >= 576, u32_at(a, AA_MTU).into())?;

    // Its IPv4 address: from DHCP, with a lease and an on-link prefix.
    let mut ua = ptr_at(a, AA_UNICAST);
    while !ua.is_null() && ipv4_of(ua, ENTRY_ADDRESS).is_none() {
        ua = ptr_at(ua, NEXT);
    }
    c.ok(!ua.is_null(), 0)?;
    let address = ipv4_of(ua, ENTRY_ADDRESS).unwrap_or([0; 4]);
    c.eq(u32_at(ua, 0).into(), UA_SIZE.into())?;
    c.eq(u32_at(ua, UA_PREFIX_ORIGIN).into(), IP_PREFIX_ORIGIN_DHCP.into())?;
    c.eq(u32_at(ua, UA_SUFFIX_ORIGIN).into(), IP_SUFFIX_ORIGIN_DHCP.into())?;
    c.ok(u32_at(ua, UA_VALID) != 0, 0)?; // ValidLifetime
    c.ok(u32_at(ua, UA_LEASE) != 0, 0)?; // LeaseLifetime
    let prefix = u32_at(ua, UA_ON_LINK_PREFIX) & 0xff;
    c.ok((1..=30).contains(&prefix), prefix.into())?;

    // The gateway in its subnet, DNS servers, the DHCP server.
    let gateway = first_ipv4(ptr_at(a, AA_GATEWAY)).unwrap_or([0; 4]);
    c.ok(same_subnet(gateway, address, prefix), u32::from_be_bytes(gateway).into())?;
    let dns = first_ipv4(ptr_at(a, AA_DNS));
    c.ok(dns.is_some(), 0)?;
    let server = ipv4_of(a, AA_DHCP_SERVER);
    c.ok(server.is_some(), 0)?;

    // Without GAA_FLAG_INCLUDE_GATEWAYS no gateways; with
    // GAA_FLAG_SKIP_DNS_SERVER no DNS servers.
    let bare = adapters(AF_INET, GAA_FLAG_SKIP_DNS_SERVER, &mut c)?;
    let b = each(bare).find(|&b| u32_at(b, 4) == index);
    c.ok(b.is_some(), 0)?;
    let b = b.unwrap_or(bare);
    c.ok(ptr_at(b, AA_GATEWAY).is_null(), 0)?;
    c.ok(ptr_at(b, AA_DNS).is_null(), 0)?;
    c.ok(first_ipv4(ptr_at(b, AA_UNICAST)) == Some(address), 0)?;
    // AF_INET6: no IPv4 address anywhere.
    let v6 = adapters(AF_INET6, 0, &mut c)?;
    c.ok(each(v6).all(|a| first_ipv4(ptr_at(a, AA_UNICAST)).is_none()), 0)?;

    // GetAdaptersInfo: the same adapter, DHCP on, its lease around now.
    let lease = info_lease(index, &mut c)?;
    c.ok(lease.address == address, 0)?;
    c.ok(Some(lease.server) == server, 0)?;
    let now = unix_now();
    c.ok(lease.obtained != 0 && lease.obtained <= now + 5, lease.obtained)?;
    // Set, and no more: Windows does not keep LeaseExpires after
    // LeaseObtained. On GitHub's Windows runner (Azure, whose leases run
    // 2^32 seconds) it reports an expiry just before the time obtained,
    // as a 32-bit sum would wrap, and so before now.
    c.ok(lease.expires != 0, lease.expires)?;

    out(NAME);
    out(b": address ");
    out_ip(address);
    out(b"/");
    out(dec(prefix, &mut [0; 10]));
    out(b" gateway ");
    out_ip(gateway);
    out(b" dns ");
    out_ip(dns.unwrap_or([0; 4]));
    out(b" server ");
    out_ip(server.unwrap_or([0; 4]));
    out(b"\r\n");
    let lease = match renew {
        Some(seconds) => renewal(index, lease, seconds, &mut c)?,
        None => lease,
    };
    if handover {
        across_handover(index, lease, &mut c)?;
    }
    Ok(())
}

/// How often the renewal wait looks at the lease.
const RENEW_POLL_MS: u32 = 500;

/// Waits for the client to renew adapter `index`'s lease `first` (every
/// lease capped at `seconds` by the kernel): LeaseObtained moves on, the
/// address and server stay, and the renewed lease runs `seconds` from
/// the renewal. Returns it.
fn renewal(index: u32, first: InfoLease, seconds: u32, c: &mut Checks) -> Result<InfoLease, u32> {
    // SAFETY: a manual-reset event of ours.
    let event = unsafe { CreateEventW(core::ptr::null_mut(), 1, 0, core::ptr::null()) };
    c.ok(!event.is_null(), 0)?;
    let mut ov = Overlapped { internal: 0, internal_high: 0, offset: 0, offset_high: 0, event };
    let mut handle = core::ptr::null_mut();
    // SAFETY: the OVERLAPPED lives until the request ends (completed, or
    // cancelled below).
    let r = unsafe { NotifyAddrChange(&mut handle, &mut ov) };
    c.eq(r.into(), ERROR_IO_PENDING)?;
    out(NAME);
    out(b": waiting for the renewal (lease of ");
    out(dec(seconds, &mut [0; 10]));
    out(b" s)\r\n");
    // The client renews at T1, half the lease; by the time the lease
    // has run out without one it failed (it rebinds at 7/8, and would
    // have lost the lease at its end).
    let renewed = loop {
        let now = unix_now();
        let l = info_lease(index, c)?;
        if l.obtained != first.obtained {
            break l;
        }
        c.ok(now <= first.expires, now)?;
        // SAFETY: plain call.
        unsafe { Sleep(RENEW_POLL_MS) };
    };
    // SAFETY: our event.
    let notified = unsafe { WaitForSingleObject(event, 0) } == WAIT_OBJECT_0;
    if !notified {
        // SAFETY: the request made above.
        c.ok(unsafe { CancelIPChangeNotify(&mut ov) } != 0, 0)?;
    }
    c.ok(renewed.address == first.address, u32::from_be_bytes(renewed.address).into())?;
    c.ok(renewed.server == first.server, u32::from_be_bytes(renewed.server).into())?;
    c.ok(renewed.obtained > first.obtained, renewed.obtained)?;
    c.ok(renewed.obtained <= unix_now() + 5, renewed.obtained)?;
    c.eq(renewed.expires - renewed.obtained, seconds.into())?;
    // The first lease was capped too.
    c.eq(first.expires - first.obtained, seconds.into())?;
    out(NAME);
    out(b": lease renewed after ");
    out(dec((renewed.obtained - first.obtained) as u32, &mut [0; 10]));
    out(b" s; address change notified: ");
    out(if notified { b"yes" } else { b"no" });
    out(b"\r\n");
    Ok(renewed)
}

/// Now, as time_t.
fn unix_now() -> u64 {
    let mut now = 0u64;
    // SAFETY: an output of ours.
    unsafe { GetSystemTimeAsFileTime(&mut now) };
    (now / 10_000_000).saturating_sub(11_644_473_600)
}

/// What GetAdaptersInfo says of adapter `index`'s lease.
#[derive(Clone, Copy, PartialEq, Eq)]
struct InfoLease {
    address: [u8; 4],
    server: [u8; 4],
    /// LeaseObtained and LeaseExpires (time_t).
    obtained: u64,
    expires: u64,
}

/// GetAdaptersInfo's entry for adapter `index`: DHCP on, its address,
/// server and lease times.
fn info_lease(index: u32, c: &mut Checks) -> Result<InfoLease, u32> {
    let mut size = 0u32;
    // SAFETY: the sizing call.
    let r = unsafe { GetAdaptersInfo(core::ptr::null_mut(), &mut size) };
    c.eq(r.into(), ERROR_BUFFER_OVERFLOW)?;
    // SAFETY: a heap block of `size` bytes.
    let info = unsafe { HeapAlloc(GetProcessHeap(), 0, size as usize) };
    c.ok(!info.is_null(), 0)?;
    // SAFETY: the buffer and its size.
    c.eq(unsafe { GetAdaptersInfo(info, &mut size) }.into(), NO_ERROR)?;
    let mut i = info.cast_const();
    while !i.is_null() && u32_at(i, INFO_INDEX) != index {
        i = ptr_at(i, 0);
    }
    c.ok(!i.is_null(), index.into())?;
    c.eq(u32_at(i, INFO_DHCP_ENABLED).into(), 1)?; // DhcpEnabled
    // SAFETY: inside the IP_ADAPTER_INFO.
    let (listed, listed_server) =
        unsafe { (parse_dotted(i.add(INFO_ADDRESS)), parse_dotted(i.add(INFO_DHCP_SERVER))) };
    c.ok(listed.is_some(), 0)?;
    c.ok(listed_server.is_some(), 0)?;
    Ok(InfoLease {
        address: listed.unwrap_or([0; 4]),
        server: listed_server.unwrap_or([0; 4]),
        obtained: lease_at(i, INFO_LEASE_OBTAINED),
        expires: lease_at(i, INFO_LEASE_EXPIRES),
    })
}

/// How long the program waits for the handover it asked for: one under
/// TCG takes seconds; ten minutes means none came.
const HANDOVER_WAIT_MS: u32 = 600_000;

/// Asks for a kernel handover, waits until this runs in the next kernel
/// and checks the adapter kept its lease: the same address, server and
/// lease times (a lease asked for again would be obtained later).
fn across_handover(index: u32, before: InfoLease, c: &mut Checks) -> Result<(), u32> {
    let generation = handover_pause(c)?;
    c.eq(request_handover().into(), 0)?;
    let mut waited = 0;
    while handover_pause(c)? == generation {
        c.ok(waited < HANDOVER_WAIT_MS, waited.into())?;
        // SAFETY: plain call.
        unsafe { Sleep(100) };
        waited += 100;
    }
    out(NAME);
    out(b": in the next kernel\r\n");
    let after = info_lease(index, c)?;
    c.ok(after.address == before.address, u32::from_be_bytes(after.address).into())?;
    c.ok(after.server == before.server, u32::from_be_bytes(after.server).into())?;
    c.eq(after.obtained, before.obtained)?;
    c.eq(after.expires, before.expires)?;
    out(NAME);
    out(b": lease kept across the handover\r\n");
    Ok(())
}

/// GalaRequestHandover (gala's test-only service 0x7f5a).
fn request_handover() -> u32 {
    let status: u32;
    // SAFETY: a system call with no arguments; the registers it may
    // change are declared.
    #[cfg(not(target_arch = "x86"))]
    unsafe {
        #[cfg(target_arch = "x86_64")]
        core::arch::asm!(
            "syscall",
            inout("eax") 0x7f5au32 => status,
            inout("r10") 0usize => _,
            lateout("rcx") _,
            lateout("rdx") _,
            lateout("r8") _,
            lateout("r9") _,
            lateout("r11") _,
            options(nostack),
        );
        // ARM64: the number in the SVC's immediate, the result in x0, the
        // other volatile registers the kernel's to change (ntrt's stubs).
        #[cfg(target_arch = "aarch64")]
        {
            let x0: u64;
            core::arch::asm!("svc #0x7f5a", inlateout("x0") 0u64 => x0, clobber_abi("C"));
            status = x0 as u32;
        }
    };
    // x86 (`wow64_dhcp_test`): gala's test services have no 32-bit
    // entry, and its scenario asks for no handover:
    // STATUS_NOT_IMPLEMENTED if one is asked for.
    #[cfg(target_arch = "x86")]
    {
        status = 0xc000_0002;
    }
    status
}

/// GalaHandoverPause (gala's test-only service 0x7f5b): the kernel's
/// generation.
fn handover_pause(c: &mut Checks) -> Result<u64, u32> {
    #[cfg_attr(target_arch = "x86", allow(unused_mut))]
    let mut info = [0u64; 2];
    let status: u32;
    // SAFETY: a system call writing 16 bytes to `info`; the registers it
    // may change are declared.
    #[cfg(not(target_arch = "x86"))]
    unsafe {
        #[cfg(target_arch = "x86_64")]
        core::arch::asm!(
            "syscall",
            inout("eax") 0x7f5bu32 => status,
            inout("r10") info.as_mut_ptr() => _,
            lateout("rcx") _,
            lateout("rdx") _,
            lateout("r8") _,
            lateout("r9") _,
            lateout("r11") _,
            options(nostack),
        );
        // ARM64: as `request_handover`, the buffer in x0.
        #[cfg(target_arch = "aarch64")]
        {
            let x0: u64;
            core::arch::asm!(
                "svc #0x7f5b",
                inlateout("x0") info.as_mut_ptr() as u64 => x0,
                clobber_abi("C"),
            );
            status = x0 as u32;
        }
    };
    // x86 (`wow64_dhcp_test`): gala's test services have no 32-bit
    // entry, and its scenario asks for no handover:
    // STATUS_NOT_IMPLEMENTED if one is asked for.
    #[cfg(target_arch = "x86")]
    {
        status = 0xc000_0002;
    }
    c.eq(status.into(), 0)?;
    Ok(info[0])
}

/// How many argument words `args` keeps.
const MAX_ARGS: usize = 4;

/// The command line's words after the program's name (split at
/// spaces; the test's arguments have no quotes), the first `MAX_ARGS`.
fn args() -> ([&'static [u16]; MAX_ARGS], usize) {
    // SAFETY: GetCommandLineW's string is NUL-terminated and stays.
    let cmd: &'static [u16] = unsafe {
        let p = GetCommandLineW();
        let mut len = 0;
        while *p.add(len) != 0 {
            len += 1;
        }
        core::slice::from_raw_parts(p, len)
    };
    // The program's name: up to its closing quote if quoted (a path
    // with spaces), else up to the first space.
    let quote = u16::from(b'"');
    let start = if cmd.first() == Some(&quote) {
        cmd[1..].iter().position(|&ch| ch == quote).map_or(cmd.len(), |i| i + 2)
    } else {
        cmd.iter().position(|&ch| ch == u16::from(b' ')).unwrap_or(cmd.len())
    };
    let mut words = [&cmd[..0]; MAX_ARGS];
    let mut n = 0;
    for w in cmd[start..].split(|&ch| ch == u16::from(b' ')).filter(|w| !w.is_empty()) {
        if n == MAX_ARGS {
            break;
        }
        words[n] = w;
        n += 1;
    }
    (words, n)
}

fn is(word: &[u16], text: &str) -> bool {
    word.len() == text.len() && word.iter().zip(text.bytes()).all(|(&a, b)| a == u16::from(b))
}

/// A word's decimal value.
fn number(word: &[u16]) -> Option<u32> {
    let mut v = 0u32;
    for &ch in word {
        let d = ch.checked_sub(u16::from(b'0')).filter(|&d| d < 10)?;
        v = v.checked_mul(10)?.checked_add(u32::from(d))?;
    }
    (!word.is_empty()).then_some(v)
}

/// Whether this runs on gala: no ntdll is loaded, or the loaded one is
/// gala's (it exports GalaConsoleCreate). Elsewhere gala's own services
/// are not called.
fn on_gala() -> bool {
    // SAFETY: NUL-terminated names.
    unsafe {
        let ntdll = GetModuleHandleA(c"ntdll.dll".as_ptr().cast());
        ntdll.is_null() || !GetProcAddress(ntdll, c"GalaConsoleCreate".as_ptr().cast()).is_null()
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn mainCRTStartup() -> ! {
    let (words, n) = args();
    let words = &words[..n];
    let handover = words.last().is_some_and(|w| is(w, "handover"));
    // `renew <s>`: a lease of `s` seconds to see renewed.
    let renew = words.iter().position(|w| is(w, "renew"));
    let renew_seconds = renew.and_then(|i| words.get(i + 1)).and_then(|w| number(w));
    if renew.is_some() && renew_seconds.is_none() {
        out(NAME);
        out(b": renew wants the capped lease's seconds\r\n");
        // SAFETY: ends the process.
        unsafe { ExitProcess(0xbad) }
    }
    if (handover || renew.is_some()) && !on_gala() {
        out(NAME);
        out(if handover {
            b": skipped (GalaRequestHandover is gala's own)\r\n".as_slice()
        } else {
            b": skipped (no lease can be capped off gala)\r\n".as_slice()
        });
        // SAFETY: ends the process.
        unsafe { ExitProcess(0) }
    }
    let code = match run(handover, renew_seconds) {
        Ok(()) => {
            out(NAME);
            out(b": ok\r\n");
            0
        }
        Err(id) => id,
    };
    // SAFETY: ends the process.
    unsafe { ExitProcess(code) }
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    // SAFETY: ends the process.
    unsafe { ExitProcess(0xdead) }
}
