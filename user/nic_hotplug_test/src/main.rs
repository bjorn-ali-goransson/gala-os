//! A USB network adapter unplugged and plugged in again, as Windows
//! programs see it (ROADMAP WF layer 1, "an interface that comes and
//! goes"). On Windows an unplugged adapter's device is removed and its
//! interface with it: GetAdaptersAddresses no longer lists it (not even
//! as down, which is a cable pulled: `dhcp_link_test`), GetAdaptersInfo
//! has no adapter left (ERROR_NO_DATA on a machine with no other), and
//! NotifyAddrChange completes as its DHCP address goes. Plugged in again,
//! the same adapter keeps its interface index and LUID, and asks for a
//! lease, which a DHCP server gives the same address again for the same
//! MAC address.
//!
//! - Waits for the lease as dhcp_link_test does (the request first, then
//!   a look, then the wait) and prints `nic_hotplug_test: lease A/P on
//!   interface I`: what Windows shows without a hotplug. Without the
//!   argument `hotplug` that is all (it passes on Windows wherever a DHCP
//!   adapter is up).
//! - With `hotplug` (gala's scenario `usb_hotplug`, which unplugs and
//!   plugs QEMU's usb-net through the monitor): with a request pending
//!   prints `nic_hotplug_test: lease A/P; unplugging the adapter`; the
//!   request completes, and after at most a few more changes no adapter
//!   with that index is listed, nor any Ethernet one, loopback is, and
//!   GetAdaptersInfo says ERROR_NO_DATA.
//! - With a new request pending prints `nic_hotplug_test: adapter gone;
//!   plugging it back`; the adapter comes back with the same index, LUID
//!   and MAC address, and a lease of the same address.
//!
//! Prints `nic_hotplug_test: back with A/P on interface I` and
//! `nic_hotplug_test: ok`, or exits with the number of the failing check.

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
    fn GetCommandLineW() -> *const u16;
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
    fn GetAdaptersInfo(info: *mut u8, size: *mut u32) -> u32;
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
const ERROR_IO_PENDING: u64 = 997;
const WAIT_OBJECT_0: u32 = 0;
/// How long one wait for an address change may take: a DHCP exchange
/// with QEMU's server takes milliseconds; a minute means none came.
const CHANGE_WAIT_MS: u32 = 60_000;

const GAA_FLAG_INCLUDE_GATEWAYS: u32 = 0x80;
/// Calls of GetAdaptersAddresses with a buffer before the list must
/// have fitted: it changes at most once or twice while a test looks.
const ADAPTERS_TRIES: u32 = 3;

const IP_ADAPTER_DHCP_ENABLED: u32 = 0x4;
const IF_TYPE_ETHERNET_CSMACD: u32 = 6;
const IF_TYPE_IEEE80211: u32 = 71;
const IF_TYPE_SOFTWARE_LOOPBACK: u32 = 24;
const IF_OPER_STATUS_UP: u32 = 1;
const ERROR_NO_DATA: u64 = 232;

/// IP_ADAPTER_ADDRESSES_LH (x64): Length 0, IfIndex 4, Next 8,
/// AdapterName 16, FirstUnicastAddress 24, FirstDnsServerAddress 48,
/// FriendlyName 72, PhysicalAddress 80, PhysicalAddressLength 88, Flags
/// 92, Mtu 96, IfType 100, OperStatus 104, FirstGatewayAddress 208,
/// Luid 224, Dhcpv4Server 232 (SOCKET_ADDRESS); 448 bytes.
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
        out(b"nic_hotplug_test: check ");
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
/// between the sizing call and the next (a lease arriving adds an
/// address, a gateway and a DHCP server: ERROR_BUFFER_OVERFLOW with the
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

/// Each adapter of a GetAdaptersAddresses list.
fn each(first: *const u8) -> impl Iterator<Item = *const u8> {
    core::iter::successors((!first.is_null()).then_some(first), |&a| {
        let next = ptr_at(a, 8);
        (!next.is_null()).then_some(next)
    })
}

/// The DHCP adapter's index, address and prefix once it has a lease, or
/// None.
fn leased(c: &mut Checks) -> Result<Option<(u32, [u8; 4], u32)>, u32> {
    let list = adapters(AF_INET, GAA_FLAG_INCLUDE_GATEWAYS, c)?;
    let Some(a) = dhcp_adapter(list) else { return Ok(None) };
    let ua = ptr_at(a, 24);
    let Some(address) = first_ipv4(ua) else { return Ok(None) };
    Ok(Some((u32_at(a, 4), address, u32_at(ua, 56) & 0xff)))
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

/// Asks for the next change, then looks for a lease, then waits: until
/// one is there (at most `rounds` changes). `said` (if any) is printed
/// once the first request is pending: what the scenario acts on.
fn until_leased(
    event: *mut c_void,
    said: &[u8],
    rounds: u32,
    c: &mut Checks,
) -> Result<(u32, [u8; 4], u32), u32> {
    let mut ov = Overlapped { internal: 0, internal_high: 0, offset: 0, event };
    for round in 0..rounds {
        notify(event, &mut ov, c)?;
        if round == 0 && !said.is_empty() {
            out(said);
        }
        if let Some(lease) = leased(c)? {
            // SAFETY: the request made above.
            if unsafe { CancelIPChangeNotify(&mut ov) } == 0 {
                // Nothing left to cancel: the change that brought the
                // lease ended the request before the look, so it has
                // completed (STATUS_SUCCESS, the event set).
                changed(event, &ov, c)?;
            }
            return Ok(lease);
        }
        changed(event, &ov, c)?;
    }
    c.ok(false, 0)?;
    Ok((0, [0; 4], 0))
}

fn out_lease(address: [u8; 4], prefix: u32) {
    out_ip(address);
    out(b"/");
    out(dec(prefix, &mut [0; 10]));
}

/// Asks for the next change, then looks, then waits: until no adapter
/// with `index` is listed (at most `rounds` changes).
fn until_gone(
    event: *mut c_void,
    index: u32,
    rounds: u32,
    c: &mut Checks,
) -> Result<*const u8, u32> {
    let mut ov = Overlapped { internal: 0, internal_high: 0, offset: 0, event };
    for _ in 0..rounds {
        // SAFETY: our event (manual-reset: each request starts clear).
        unsafe { ResetEvent(event) };
        notify(event, &mut ov, c)?;
        let list = adapters(0, GAA_FLAG_INCLUDE_GATEWAYS, c)?;
        if each(list).all(|a| u32_at(a, 4) != index) {
            // SAFETY: the request made above.
            if unsafe { CancelIPChangeNotify(&mut ov) } == 0 {
                changed(event, &ov, c)?;
            }
            return Ok(list);
        }
        changed(event, &ov, c)?;
    }
    c.ok(false, index.into())?;
    Ok(core::ptr::null())
}

/// The adapter with `index` in a fresh list: its LUID and MAC address.
fn identity(index: u32, c: &mut Checks) -> Result<(u64, [u8; 8]), u32> {
    let list = adapters(2, GAA_FLAG_INCLUDE_GATEWAYS, c)?;
    let a = each(list).find(|&a| u32_at(a, 4) == index);
    c.ok(a.is_some(), index.into())?;
    let a = a.unwrap_or(list);
    c.eq(u32_at(a, 88).into(), 6)?; // PhysicalAddressLength
    Ok((u64_at(a, 224), u64_at(a, 80).to_ne_bytes()))
}

fn out_on(address: [u8; 4], prefix: u32, index: u32) {
    out_lease(address, prefix);
    out(b" on interface ");
    out(dec(index, &mut [0; 10]));
    out(b"\r\n");
}

fn run(hotplug: bool) -> Result<(), u32> {
    let mut c = Checks(0);
    // SAFETY: a manual-reset event of ours.
    let event = unsafe { CreateEventW(core::ptr::null_mut(), 1, 0, core::ptr::null()) };
    c.ok(!event.is_null(), 0)?;
    let (index, address, prefix) = until_leased(event, b"", 4, &mut c)?;
    let (luid, mac) = identity(index, &mut c)?;
    out(b"nic_hotplug_test: lease ");
    out_on(address, prefix, index);
    if !hotplug {
        return Ok(());
    }

    // Unplugged while a request is pending.
    // SAFETY: our event.
    unsafe { ResetEvent(event) };
    let mut ov = Overlapped { internal: 0, internal_high: 0, offset: 0, event };
    notify(event, &mut ov, &mut c)?;
    out(b"nic_hotplug_test: lease ");
    out_lease(address, prefix);
    out(b"; unplugging the adapter\r\n");
    changed(event, &ov, &mut c)?;
    let list = until_gone(event, index, 4, &mut c)?;
    // Loopback alone is left: no Ethernet adapter, up or down.
    c.ok(each(list).any(|a| u32_at(a, 100) == IF_TYPE_SOFTWARE_LOOPBACK), 0)?;
    for a in each(list) {
        c.ok(
            !matches!(u32_at(a, 100), IF_TYPE_ETHERNET_CSMACD | IF_TYPE_IEEE80211),
            u32_at(a, 4).into(),
        )?;
    }
    let mut size = 0u32;
    // SAFETY: the sizing call; nothing is written with no adapter.
    let r = unsafe { GetAdaptersInfo(core::ptr::null_mut(), &mut size) };
    c.eq(r.into(), ERROR_NO_DATA)?;

    // Back: the same interface, a lease of the same address.
    // SAFETY: our event.
    unsafe { ResetEvent(event) };
    let (again, back, back_prefix) =
        until_leased(event, b"nic_hotplug_test: adapter gone; plugging it back\r\n", 6, &mut c)?;
    c.eq(again.into(), index.into())?;
    let (luid_again, mac_again) = identity(again, &mut c)?;
    c.eq(luid_again, luid)?;
    c.ok(mac_again[..6] == mac[..6], u64::from_ne_bytes(mac_again))?;
    c.ok(back == address, u32::from_be_bytes(back).into())?;
    c.eq(back_prefix.into(), prefix.into())?;
    out(b"nic_hotplug_test: back with ");
    out_on(back, back_prefix, again);
    Ok(())
}

/// Whether the command line's last word is `word`.
fn last_arg_is(word: &str) -> bool {
    // SAFETY: GetCommandLineW's string is NUL-terminated and stays.
    let cmd = unsafe {
        let p = GetCommandLineW();
        let mut len = 0;
        while *p.add(len) != 0 {
            len += 1;
        }
        core::slice::from_raw_parts(p, len)
    };
    let mut end = cmd.len();
    while end > 0 && cmd[end - 1] == u16::from(b' ') {
        end -= 1;
    }
    let word = word.as_bytes();
    end > word.len()
        && cmd[end - word.len() - 1] == u16::from(b' ')
        && cmd[end - word.len()..end].iter().zip(word).all(|(&a, &b)| a == u16::from(b))
}

#[unsafe(no_mangle)]
pub extern "C" fn mainCRTStartup() -> ! {
    let code = match run(last_arg_is("hotplug")) {
        Ok(()) => {
            out(b"nic_hotplug_test: ok\r\n");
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
