//! A statically configured address taken away while the card's link is
//! down, and put back when it returns, as Windows programs see it
//! (ROADMAP WF layer 1). Windows' media sense: a cable pulled leaves the
//! adapter listed as disconnected (IfOperStatusDown; since Windows Vista
//! the stack no longer hides a disconnected interface, DisableMediaSense)
//! and takes its IP configuration off it, so the address leaves the
//! address tables and NotifyAddrChange completes; with the cable back the
//! configured address returns. dhcp_link_test is the same for a DHCP
//! address.
//!
//! - Finds the card configured by hand: an Ethernet or Wi-Fi adapter, up,
//!   DHCP off, with an IPv4 address (GetAdaptersAddresses); the address
//!   is in GetIpAddrTable at the adapter's index with its mask.
//! - With a NotifyAddrChange pending, prints `static_link_test: static
//!   A/P; waiting for the link to go down`: the scenario
//!   takes the link down (QEMU's `set_link`). Requests complete with
//!   STATUS_SUCCESS until, after at most a few changes, the adapter (by
//!   its index) is IfOperStatusDown, still listed and still without
//!   DHCP, with no IPv4 unicast address and no gateway; GetIpAddrTable
//!   has no row for it or its address.
//! - With a new request pending, prints `static_link_test: link down;
//!   waiting for it to come back`: the scenario brings the link back.
//!   After at most a few changes the adapter is up again with the same
//!   address, prefix and gateway, still without DHCP, and GetIpAddrTable
//!   lists the address again.
//!
//! Prints `static_link_test: back with A/P gateway G` and
//! `static_link_test: ok`, or exits with the number of the failing check.
//! Nothing takes a link down on CI's Windows, so there it waits a minute
//! and fails (it is not in user/windows/ci-passing.txt).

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
    fn CreateEventW(attrs: *mut c_void, manual: i32, initial: i32, name: *const u16)
    -> *mut c_void;
    fn WaitForSingleObject(h: *mut c_void, ms: u32) -> u32;
    fn ResetEvent(h: *mut c_void) -> i32;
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
    fn NotifyAddrChange(handle: *mut *mut c_void, overlapped: *mut Overlapped) -> u32;
    fn CancelIPChangeNotify(overlapped: *mut Overlapped) -> i32;
    fn GetIpAddrTable(table: *mut u8, size: *mut u32, order: i32) -> u32;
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

const AF_INET: u32 = 2;
const NO_ERROR: u64 = 0;
const ERROR_BUFFER_OVERFLOW: u64 = 111;
const ERROR_INSUFFICIENT_BUFFER: u64 = 122;
const ERROR_IO_PENDING: u64 = 997;
const WAIT_OBJECT_0: u32 = 0;
/// How long one wait for an address change may take: a link change is
/// seen within milliseconds; a minute means none came.
const CHANGE_WAIT_MS: u32 = 60_000;

const GAA_FLAG_INCLUDE_GATEWAYS: u32 = 0x80;
/// Calls of GetAdaptersAddresses with a buffer before the list must
/// have fitted: it changes at most once or twice while a test looks.
const ADAPTERS_TRIES: u32 = 3;

const IP_ADAPTER_DHCP_ENABLED: u32 = 0x4;
const IF_TYPE_ETHERNET_CSMACD: u32 = 6;
const IF_TYPE_IEEE80211: u32 = 71;
const IF_OPER_STATUS_UP: u32 = 1;
const IF_OPER_STATUS_DOWN: u32 = 2;

/// IP_ADAPTER_ADDRESSES_LH (x64): Length 0, IfIndex 4, Next 8,
/// AdapterName 16, FirstUnicastAddress 24, FirstDnsServerAddress 48,
/// FriendlyName 72, PhysicalAddress 80, PhysicalAddressLength 88, Flags
/// 92, Mtu 96, IfType 100, OperStatus 104, FirstGatewayAddress 208,
/// Dhcpv4Server 232 (SOCKET_ADDRESS); 448 bytes.
const AA_SIZE: u32 = 448;
// IP_ADAPTER_UNICAST_ADDRESS_LH (x64): Next 8, Address 16,
// OnLinkPrefixLength 56; gateway entries: Next 8, Address 16.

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
        out(b"static_link_test: check ");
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

/// GetAdaptersAddresses into a buffer from the heap. The list can grow
/// between the sizing call and the next (the address coming back adds an
/// address and a gateway: ERROR_BUFFER_OVERFLOW with the
/// new size), so the next call is made with the size it gives, up to
/// `ADAPTERS_TRIES` times.
fn adapters(family: u32, flags: u32, c: &mut Checks) -> Result<*const u8, u32> {
    let mut size = 0u32;
    // SAFETY: the API's documented sizing call.
    let r = unsafe {
        GetAdaptersAddresses(family, flags, core::ptr::null_mut(), core::ptr::null_mut(), &mut size)
    };
    c.eq(r.into(), ERROR_BUFFER_OVERFLOW)?;
    let mut r = ERROR_BUFFER_OVERFLOW as u32;
    let mut buf = core::ptr::null_mut();
    for _ in 0..ADAPTERS_TRIES {
        if r != ERROR_BUFFER_OVERFLOW as u32 {
            break;
        }
        c.ok(size >= AA_SIZE, size.into())?;
        // SAFETY: a heap block of `size` bytes, never freed (a test).
        buf = unsafe { HeapAlloc(GetProcessHeap(), 0, size as usize) };
        c.ok(!buf.is_null(), 0)?;
        // SAFETY: the buffer and its size.
        r = unsafe { GetAdaptersAddresses(family, flags, core::ptr::null_mut(), buf, &mut size) };
    }
    c.eq(r.into(), NO_ERROR)?;
    Ok(buf)
}

/// Each adapter of a GetAdaptersAddresses list.
fn each(first: *const u8) -> impl Iterator<Item = *const u8> {
    core::iter::successors((!first.is_null()).then_some(first), |&a| {
        let next = ptr_at(a, 8);
        (!next.is_null()).then_some(next)
    })
}

/// The card configured by hand in `list`: Ethernet or Wi-Fi, up, DHCP
/// off, with an IPv4 address.
fn static_adapter(list: *const u8) -> Option<*const u8> {
    each(list).find(|&a| {
        matches!(u32_at(a, 100), IF_TYPE_ETHERNET_CSMACD | IF_TYPE_IEEE80211)
            && u32_at(a, 104) == IF_OPER_STATUS_UP
            && u32_at(a, 92) & IP_ADAPTER_DHCP_ENABLED == 0
            && first_ipv4(ptr_at(a, 24)).is_some()
    })
}

/// An adapter's configuration: index, address, prefix, gateway (0.0.0.0:
/// none).
#[derive(Clone, Copy, PartialEq)]
struct Config {
    index: u32,
    address: [u8; 4],
    prefix: u32,
    gateway: [u8; 4],
}

/// What GetAdaptersAddresses says of the adapter at `index`: its
/// OperStatus, its DHCP flag, its configuration if it has an address;
/// None when it is not listed.
fn adapter_at(index: u32, c: &mut Checks) -> Result<Option<(u32, bool, Option<Config>)>, u32> {
    let list = adapters(AF_INET, GAA_FLAG_INCLUDE_GATEWAYS, c)?;
    let Some(a) = each(list).find(|&a| u32_at(a, 4) == index) else { return Ok(None) };
    Ok(Some((u32_at(a, 104), u32_at(a, 92) & IP_ADAPTER_DHCP_ENABLED != 0, config_of(a))))
}

fn config_of(a: *const u8) -> Option<Config> {
    let ua = ptr_at(a, 24);
    let address = first_ipv4(ua)?;
    Some(Config {
        index: u32_at(a, 4),
        address,
        prefix: u32_at(ua, 56) & 0xff,
        gateway: first_ipv4(ptr_at(a, 208)).unwrap_or([0; 4]),
    })
}

/// A GetIpAddrTable row: address, interface index, mask.
type AddrRow = ([u8; 4], u32, u32);

/// GetIpAddrTable's rows (MIB_IPADDRROW: dwAddr 0, dwIndex 4, dwMask 8,
/// 24 bytes, after dwNumEntries), at most 16, and how many.
fn ip_addr_table(c: &mut Checks) -> Result<([AddrRow; 16], usize), u32> {
    let mut size = 0u32;
    // SAFETY: the documented sizing call (no buffer).
    let r = unsafe { GetIpAddrTable(core::ptr::null_mut(), &mut size, 0) };
    c.eq(r.into(), ERROR_INSUFFICIENT_BUFFER)?;
    let mut r = ERROR_INSUFFICIENT_BUFFER as u32;
    let mut buf = core::ptr::null_mut();
    for _ in 0..ADAPTERS_TRIES {
        if r != ERROR_INSUFFICIENT_BUFFER as u32 {
            break;
        }
        c.ok(size >= 4, size.into())?;
        // SAFETY: a heap block of `size` bytes, never freed (a test).
        buf = unsafe { HeapAlloc(GetProcessHeap(), 0, size as usize) };
        c.ok(!buf.is_null(), 0)?;
        // SAFETY: the buffer and its size.
        r = unsafe { GetIpAddrTable(buf, &mut size, 1) };
    }
    c.eq(r.into(), NO_ERROR)?;
    let n = u32_at(buf, 0) as usize;
    c.ok(4 + 24 * n <= size as usize, n as u64)?;
    let mut rows = [([0u8; 4], 0u32, 0u32); 16];
    for (i, row) in rows.iter_mut().enumerate().take(n) {
        let at = 4 + 24 * i;
        *row = (u32_at(buf, at).to_ne_bytes(), u32_at(buf, at + 4), u32_at(buf, at + 8));
    }
    Ok((rows, n.min(16)))
}

/// Whether GetIpAddrTable lists `address` at `index` with `prefix`'s
/// mask; and whether any row names the index or the address.
fn in_ip_addr_table(conf: &Config, c: &mut Checks) -> Result<(bool, bool), u32> {
    let (rows, n) = ip_addr_table(c)?;
    let mask = if conf.prefix == 0 { 0 } else { (u32::MAX << (32 - conf.prefix)).to_be() };
    let rows = &rows[..n];
    let exact = rows.iter().any(|&(a, i, m)| a == conf.address && i == conf.index && m == mask);
    let any = rows.iter().any(|&(a, i, _)| a == conf.address || i == conf.index);
    Ok((exact, any))
}

/// A pending NotifyAddrChange on `event`.
fn notify(event: *mut c_void, ov: &mut Overlapped, c: &mut Checks) -> Result<(), u32> {
    *ov = Overlapped { internal: 0, internal_high: 0, offset: 0, event };
    let mut handle = core::ptr::null_mut();
    // SAFETY: the OVERLAPPED lives until the request ends (the caller
    // waits for it or cancels it).
    let r = unsafe { NotifyAddrChange(&mut handle, ov) };
    c.eq(r.into(), ERROR_IO_PENDING)?;
    c.ok(!handle.is_null(), 0)
}

/// Waits for the pending request on `event` to complete.
fn changed(event: *mut c_void, ov: &Overlapped, c: &mut Checks) -> Result<(), u32> {
    // SAFETY: our event.
    let w = unsafe { WaitForSingleObject(event, CHANGE_WAIT_MS) };
    c.eq(w.into(), WAIT_OBJECT_0.into())?;
    c.eq(ov.internal as u64, 0) // STATUS_SUCCESS
}

/// How many address changes a link change may take before the adapter
/// is as it should be (Windows may report the link and the address
/// apart).
const ROUNDS: u32 = 4;

/// Asks for the next change (printing `said` once the first request is
/// pending: what the scenario acts on), then looks at the adapter at
/// `index`, then waits: until `done` holds of what GetAdaptersAddresses
/// says of it (OperStatus, DHCP, configuration), at most ROUNDS changes.
/// A request still pending once it holds is cancelled; one the change
/// already completed (the cancel finds nothing) is checked complete.
fn until(
    event: *mut c_void,
    index: u32,
    said: &[u8],
    done: impl Fn(u32, Option<Config>) -> bool,
    c: &mut Checks,
) -> Result<(u32, bool, Option<Config>), u32> {
    let mut ov = Overlapped { internal: 0, internal_high: 0, offset: 0, event };
    for round in 0..ROUNDS {
        // SAFETY: our event (manual-reset: each request starts clear).
        unsafe { ResetEvent(event) };
        notify(event, &mut ov, c)?;
        if round == 0 {
            out(said);
        }
        let seen = adapter_at(index, c)?;
        c.ok(seen.is_some(), index.into())?;
        let (status, dhcp, conf) = seen.unwrap_or((0, false, None));
        if done(status, conf) {
            // SAFETY: the request made above.
            if unsafe { CancelIPChangeNotify(&mut ov) } == 0 {
                changed(event, &ov, c)?;
            }
            return Ok((status, dhcp, conf));
        }
        changed(event, &ov, c)?;
    }
    // The last change's result.
    let seen = adapter_at(index, c)?;
    c.ok(seen.is_some_and(|(s, _, conf)| done(s, conf)), 0)?;
    Ok(seen.unwrap_or((0, false, None)))
}

fn out_config(conf: &Config) {
    out_ip(conf.address);
    out(b"/");
    out(dec(conf.prefix, &mut [0; 10]));
}

fn run() -> Result<(), u32> {
    let mut c = Checks(0);
    // SAFETY: a manual-reset event of ours.
    let event = unsafe { CreateEventW(core::ptr::null_mut(), 1, 0, core::ptr::null()) };
    c.ok(!event.is_null(), 0)?;

    // The card configured by hand, its address in GetIpAddrTable.
    let list = adapters(AF_INET, GAA_FLAG_INCLUDE_GATEWAYS, &mut c)?;
    let card = static_adapter(list).and_then(config_of);
    c.ok(card.is_some(), 0)?;
    let Some(conf) = card else { return Err(c.0) };
    c.ok(conf.gateway != [0; 4], 0)?;
    let (exact, _) = in_ip_addr_table(&conf, &mut c)?;
    c.ok(exact, u32::from_be_bytes(conf.address).into())?;

    // The link goes down: the adapter stays, down, without its address.
    let mut said = [0u8; 96];
    let mut len = 0;
    let mut say = |s: &[u8]| {
        said[len..len + s.len()].copy_from_slice(s);
        len += s.len();
    };
    say(b"static_link_test: static ");
    for (i, b) in conf.address.iter().enumerate() {
        if i > 0 {
            say(b".");
        }
        say(dec(u32::from(*b), &mut [0; 10]));
    }
    say(b"/");
    say(dec(conf.prefix, &mut [0; 10]));
    say(b"; waiting for the link to go down\r\n");
    let (status, dhcp, gone) = until(
        event,
        conf.index,
        &said[..len],
        |status, conf| status == IF_OPER_STATUS_DOWN && conf.is_none(),
        &mut c,
    )?;
    c.eq(status.into(), IF_OPER_STATUS_DOWN.into())?;
    c.ok(!dhcp, 0)?;
    c.ok(gone.is_none(), 0)?;
    // No gateway either (only listed with an address: checked directly).
    let list = adapters(AF_INET, GAA_FLAG_INCLUDE_GATEWAYS, &mut c)?;
    let a = each(list).find(|&a| u32_at(a, 4) == conf.index).unwrap_or(list);
    c.ok(ptr_at(a, 208).is_null(), 0)?;
    let (_, any) = in_ip_addr_table(&conf, &mut c)?;
    c.ok(!any, 0)?;

    // Back: the same configuration.
    let (status, dhcp, back) = until(
        event,
        conf.index,
        b"static_link_test: link down; waiting for it to come back\r\n",
        |status, conf| status == IF_OPER_STATUS_UP && conf.is_some(),
        &mut c,
    )?;
    c.eq(status.into(), IF_OPER_STATUS_UP.into())?;
    c.ok(!dhcp, 0)?;
    c.ok(back == Some(conf), back.map_or(0, |b| u32::from_be_bytes(b.address).into()))?;
    let (exact, _) = in_ip_addr_table(&conf, &mut c)?;
    c.ok(exact, 0)?;
    out(b"static_link_test: back with ");
    out_config(&conf);
    out(b" gateway ");
    out_ip(conf.gateway);
    out(b"\r\n");
    Ok(())
}

#[unsafe(no_mangle)]
pub extern "C" fn mainCRTStartup() -> ! {
    let code = match run() {
        Ok(()) => {
            out(b"static_link_test: ok\r\n");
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
