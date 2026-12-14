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
//! Prints `dhcp_test: address A/P gateway G dns D server S` and
//! `dhcp_test: ok`, or exits with the number of the failing check. On
//! gala the scenario boots it on QEMU's user network moved to
//! 10.0.3.0/24 (`net=dhcp`), so the address can only have come from the
//! DHCP server.

#![no_std]
#![no_main]

use core::ffi::c_void;

#[link(name = "kernel32", kind = "raw-dylib")]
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
}

#[link(name = "iphlpapi", kind = "raw-dylib")]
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
    offset: u64,
    event: *mut c_void,
}

#[allow(dead_code)]
#[link(name = "ntdll", kind = "raw-dylib")]
unsafe extern "C" {
    fn memcpy(dst: *mut u8, src: *const u8, n: usize) -> *mut u8;
    fn memset(dst: *mut u8, value: i32, n: usize) -> *mut u8;
    fn memcmp(a: *const u8, b: *const u8, n: usize) -> i32;
    fn __chkstk();
}

#[unsafe(no_mangle)]
pub static _fltused: i32 = 0;

#[unsafe(no_mangle)]
pub extern "C" fn __CxxFrameHandler3() -> ! {
    // SAFETY: ends the process.
    unsafe { ExitProcess(0xdeac) }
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

/// IP_ADAPTER_ADDRESSES_LH (x64): Length 0, IfIndex 4, Next 8,
/// AdapterName 16, FirstUnicastAddress 24, FirstDnsServerAddress 48,
/// FriendlyName 72, PhysicalAddress 80, PhysicalAddressLength 88, Flags
/// 92, Mtu 96, IfType 100, OperStatus 104, FirstGatewayAddress 208,
/// Dhcpv4Server 232 (SOCKET_ADDRESS); 448 bytes.
const AA_SIZE: u32 = 448;
/// IP_ADAPTER_UNICAST_ADDRESS_LH (x64): Length 0, Next 8, Address 16
/// (lpSockaddr, iSockaddrLength), PrefixOrigin 32, SuffixOrigin 36,
/// DadState 40, ValidLifetime 44, PreferredLifetime 48, LeaseLifetime 52,
/// OnLinkPrefixLength 56; 64 bytes. Gateway and DNS server entries: Next
/// 8, Address 16.
const UA_SIZE: u32 = 64;
/// IP_ADAPTER_INFO (x64): Next 0, Index 416, DhcpEnabled 424,
/// IpAddressList 440 (IP_ADDR_STRING: Next, IpAddress 8, IpMask 24),
/// DhcpServer 536, LeaseObtained 688, LeaseExpires 696.
const INFO_INDEX: usize = 416;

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
        out(b"dhcp_test: check ");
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

fn u64_at(p: *const u8, off: usize) -> u64 {
    // SAFETY: as above.
    unsafe { p.add(off).cast::<u64>().read_unaligned() }
}

fn ptr_at(p: *const u8, off: usize) -> *const u8 {
    u64_at(p, off) as usize as *const u8
}

/// The IPv4 address of the SOCKET_ADDRESS at `p + off`, if it is one
/// (SOCKADDR_IN: family 0, address 4; its length 16).
fn ipv4_of(p: *const u8, off: usize) -> Option<[u8; 4]> {
    let sa = ptr_at(p, off);
    if sa.is_null() || u32_at(p, off + 8) != 16 || u32_at(sa, 0) & 0xffff != AF_INET {
        return None;
    }
    Some(u32_at(sa, 4).to_ne_bytes())
}

/// The first IPv4 address in the list of entries starting at `first`
/// (each: Next 8, Address 16).
fn first_ipv4(mut e: *const u8) -> Option<[u8; 4]> {
    while !e.is_null() {
        if let Some(ip) = ipv4_of(e, 16) {
            return Some(ip);
        }
        e = ptr_at(e, 8);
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
        matches!(u32_at(a, 100), IF_TYPE_ETHERNET_CSMACD | IF_TYPE_IEEE80211)
            && u32_at(a, 104) == IF_OPER_STATUS_UP
            && u32_at(a, 92) & IP_ADAPTER_DHCP_ENABLED != 0
            && first_ipv4(ptr_at(a, 208)).is_some()
    })
}

/// Waits until an adapter has its lease: asks for the next address
/// change, then looks; waits for the change only when there is none.
fn wait_for_lease(c: &mut Checks) -> Result<(), u32> {
    // SAFETY: a manual-reset event of ours.
    let event = unsafe { CreateEventW(core::ptr::null_mut(), 1, 0, core::ptr::null()) };
    c.ok(!event.is_null(), 0)?;
    for _ in 0..4 {
        let mut ov = Overlapped { internal: 0, internal_high: 0, offset: 0, event };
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
        out(b"dhcp_test: no lease yet; waiting for an address change\r\n");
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
        let next = ptr_at(a, 8);
        (!next.is_null()).then_some(next)
    })
}

fn run() -> Result<(), u32> {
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
    let lo = each(list).find(|&a| u32_at(a, 100) == IF_TYPE_SOFTWARE_LOOPBACK);
    c.ok(lo.is_some(), 0)?;
    let lo = lo.unwrap_or(list);
    c.eq(u32_at(lo, 0).into(), AA_SIZE.into())?;
    c.eq(u32_at(lo, 104).into(), IF_OPER_STATUS_UP.into())?;
    c.eq(first_ipv4(ptr_at(lo, 24)).map_or(0, u32::from_be_bytes).into(), 0x7f00_0001)?;

    // The adapter DHCP configured: up, Ethernet or Wi-Fi, with a gateway.
    let dhcp = dhcp_adapter(list);
    c.ok(dhcp.is_some(), 0)?;
    let a = dhcp.unwrap_or(list);
    let index = u32_at(a, 4);
    c.eq(u32_at(a, 0).into(), AA_SIZE.into())?;
    c.ok(u32_at(a, 92) & IP_ADAPTER_IPV4_ENABLED != 0, u32_at(a, 92).into())?;
    // SAFETY: AdapterName is a NUL-terminated string.
    c.eq(unsafe { *ptr_at(a, 16) }.into(), u64::from(b'{'))?;
    // SAFETY: FriendlyName is a NUL-terminated wide string.
    c.ok(unsafe { *ptr_at(a, 72).cast::<u16>() } != 0, 0)?;
    c.eq(u32_at(a, 88).into(), 6)?;
    c.ok(u32_at(a, 96) >= 576, u32_at(a, 96).into())?;

    // Its IPv4 address: from DHCP, with a lease and an on-link prefix.
    let mut ua = ptr_at(a, 24);
    while !ua.is_null() && ipv4_of(ua, 16).is_none() {
        ua = ptr_at(ua, 8);
    }
    c.ok(!ua.is_null(), 0)?;
    let address = ipv4_of(ua, 16).unwrap_or([0; 4]);
    c.eq(u32_at(ua, 0).into(), UA_SIZE.into())?;
    c.eq(u32_at(ua, 32).into(), IP_PREFIX_ORIGIN_DHCP.into())?;
    c.eq(u32_at(ua, 36).into(), IP_SUFFIX_ORIGIN_DHCP.into())?;
    c.ok(u32_at(ua, 44) != 0, 0)?; // ValidLifetime
    c.ok(u32_at(ua, 52) != 0, 0)?; // LeaseLifetime
    let prefix = u32_at(ua, 56) & 0xff;
    c.ok((1..=30).contains(&prefix), prefix.into())?;

    // The gateway in its subnet, DNS servers, the DHCP server.
    let gateway = first_ipv4(ptr_at(a, 208)).unwrap_or([0; 4]);
    c.ok(same_subnet(gateway, address, prefix), u32::from_be_bytes(gateway).into())?;
    let dns = first_ipv4(ptr_at(a, 48));
    c.ok(dns.is_some(), 0)?;
    let server = ipv4_of(a, 232);
    c.ok(server.is_some(), 0)?;

    // Without GAA_FLAG_INCLUDE_GATEWAYS no gateways; with
    // GAA_FLAG_SKIP_DNS_SERVER no DNS servers.
    let bare = adapters(AF_INET, GAA_FLAG_SKIP_DNS_SERVER, &mut c)?;
    let b = each(bare).find(|&b| u32_at(b, 4) == index);
    c.ok(b.is_some(), 0)?;
    let b = b.unwrap_or(bare);
    c.ok(ptr_at(b, 208).is_null(), 0)?;
    c.ok(ptr_at(b, 48).is_null(), 0)?;
    c.ok(first_ipv4(ptr_at(b, 24)) == Some(address), 0)?;
    // AF_INET6: no IPv4 address anywhere.
    let v6 = adapters(AF_INET6, 0, &mut c)?;
    c.ok(each(v6).all(|a| first_ipv4(ptr_at(a, 24)).is_none()), 0)?;

    // GetAdaptersInfo: the same adapter, DHCP on, its lease around now.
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
    c.eq(u32_at(i, 424).into(), 1)?; // DhcpEnabled
    // SAFETY: inside the IP_ADAPTER_INFO.
    let (listed, listed_server) = unsafe { (parse_dotted(i.add(448)), parse_dotted(i.add(544))) };
    c.ok(listed == Some(address), 0)?;
    c.ok(listed_server == server, 0)?;
    let mut now = 0u64;
    // SAFETY: an output of ours.
    unsafe { GetSystemTimeAsFileTime(&mut now) };
    let now = (now / 10_000_000).saturating_sub(11_644_473_600);
    let (obtained, expires) = (u64_at(i, 688), u64_at(i, 696));
    c.ok(obtained != 0 && obtained <= now + 5, obtained)?;
    // Set, and no more: Windows does not keep LeaseExpires after
    // LeaseObtained. On GitHub's Windows runner (Azure, whose leases run
    // 2^32 seconds) it reports an expiry just before the time obtained,
    // as a 32-bit sum would wrap, and so before now.
    c.ok(expires != 0, expires)?;

    out(b"dhcp_test: address ");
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
    Ok(())
}

#[unsafe(no_mangle)]
pub extern "C" fn mainCRTStartup() -> ! {
    let code = match run() {
        Ok(()) => {
            out(b"dhcp_test: ok\r\n");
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
