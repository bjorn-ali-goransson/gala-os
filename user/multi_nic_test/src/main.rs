//! Two network adapters at once, as Windows programs see them (ROADMAP
//! WF layer 1, "a second adapter beside the first"). On Windows every
//! adapter is an interface of its own: its own index, LUID, address,
//! lease, gateway and link; GetAdaptersAddresses and GetAdaptersInfo list
//! each; an adapter plugged in completes NotifyAddrChange (its address
//! comes), one unplugged leaves the others as they were. A socket bound to
//! 0.0.0.0 accepts connections on every interface, an interface that came
//! after the bind included (Windows' wildcard bind). A connection goes out
//! of the interface whose route matches the destination best: the longest
//! prefix, then the lowest metric (interface metric plus gateway metric).
//!
//! The scenario (`multi_nic_test`) boots with a virtio-net card on QEMU's
//! user network at 10.0.3.0/24 and plugs QEMU's usb-net on a second one, at
//! 10.0.4.0/24, when the program asks. Each network forwards its
//! x.x.x.100:80 to the host's `xtask serve-page` (an HTTP page) and the
//! second its 10.0.4.100:7 to its own host-forwarded port, which comes back
//! in on the second adapter's port 7: a connection out of the second
//! adapter that arrives as one into it.
//!
//! - Waits for the first adapter's lease; listens on 0.0.0.0:7; with
//!   NotifyAddrChange pending prints `multi_nic_test: lease A/P on
//!   interface I; plugging a second adapter`. The request completes; once
//!   two DHCP adapters have leases prints `multi_nic_test: second lease
//!   A/P on interface J`: their indexes, LUIDs, MACs and addresses differ,
//!   and GetAdaptersInfo lists both.
//! - GETs `/` from 10.0.3.100 and 10.0.4.100 (each over its own adapter:
//!   each address is on one adapter's link).
//! - Connects to 10.0.4.100:7: the connection comes back in on the second
//!   adapter, and the listener made before that adapter came accepts it, at
//!   the second adapter's address. Bytes go both ways.
//! - With a request pending prints `multi_nic_test: unplugging the second
//!   adapter`; once that adapter is no longer listed, the first still has
//!   its address and a GET through it works.
//!
//! Prints `multi_nic_test: ok`, or exits with the number of the failing
//! check (`multi_nic_test: check N got V (line L)`).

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
    fn GetAdaptersInfo(info: *mut u8, size: *mut u32) -> u32;
}

type Socket = usize;
const INVALID_SOCKET: Socket = usize::MAX;

#[link(name = "ws2_32", kind = "raw-dylib")]
unsafe extern "system" {
    fn WSAStartup(version: u16, data: *mut u8) -> i32;
    fn WSAGetLastError() -> i32;
    fn socket(af: i32, kind: i32, protocol: i32) -> Socket;
    fn bind(s: Socket, addr: *const SockaddrIn, len: i32) -> i32;
    fn listen(s: Socket, backlog: i32) -> i32;
    fn accept(s: Socket, addr: *mut SockaddrIn, len: *mut i32) -> Socket;
    fn connect(s: Socket, addr: *const SockaddrIn, len: i32) -> i32;
    fn send(s: Socket, buf: *const u8, len: i32, flags: i32) -> i32;
    fn recv(s: Socket, buf: *mut u8, len: i32, flags: i32) -> i32;
    fn getsockname(s: Socket, addr: *mut SockaddrIn, len: *mut i32) -> i32;
    fn closesocket(s: Socket) -> i32;
}

/// SOCKADDR_IN.
#[repr(C)]
#[derive(Clone, Copy)]
struct SockaddrIn {
    family: u16,
    port: u16,
    addr: [u8; 4],
    zero: [u8; 8],
}

impl SockaddrIn {
    fn new(addr: [u8; 4], port: u16) -> Self {
        SockaddrIn { family: AF_INET as u16, port: port.to_be(), addr, zero: [0; 8] }
    }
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
const SOCK_STREAM: i32 = 1;
const IPPROTO_TCP: i32 = 6;
const NO_ERROR: u64 = 0;
const ERROR_BUFFER_OVERFLOW: u64 = 111;
const ERROR_IO_PENDING: u64 = 997;
const WAIT_OBJECT_0: u32 = 0;
/// How long one wait for an address change may take: a DHCP exchange
/// with QEMU's server takes milliseconds, a USB adapter's set-up a
/// second; a minute means none came.
const CHANGE_WAIT_MS: u32 = 60_000;

const GAA_FLAG_INCLUDE_GATEWAYS: u32 = 0x80;
/// Calls of GetAdaptersAddresses with a buffer before the list must
/// have fitted: it changes at most once or twice while a test looks.
const ADAPTERS_TRIES: u32 = 3;

const IP_ADAPTER_DHCP_ENABLED: u32 = 0x4;
const IF_TYPE_ETHERNET_CSMACD: u32 = 6;
const IF_OPER_STATUS_UP: u32 = 1;

/// IP_ADAPTER_ADDRESSES_LH (x64): Length 0, IfIndex 4, Next 8,
/// FirstUnicastAddress 24, PhysicalAddress 80, PhysicalAddressLength 88,
/// Flags 92, IfType 100, OperStatus 104, FirstGatewayAddress 208, Luid
/// 224; 448 bytes. IP_ADAPTER_UNICAST_ADDRESS_LH: Next 8, Address 16,
/// OnLinkPrefixLength 56; gateway entries: Next 8, Address 16.
const AA_SIZE: u32 = 448;
/// IP_ADAPTER_INFO (x64): Next 0, Index 416, IpAddressList.IpAddress 448.
const AI_INDEX: usize = 416;
const AI_ADDRESS: usize = 448;

/// The networks the scenario gives the two adapters (QEMU's user
/// networks), and the host's page and port 7 behind each.
const FIRST_NET: [u8; 3] = [10, 0, 3];
const SECOND_NET: [u8; 3] = [10, 0, 4];
const PAGE_HOST: u8 = 100;
const PORT: u16 = 7;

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
        out(b"multi_nic_test: check ");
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

/// The IPv4 address of the SOCKET_ADDRESS at `p + off`, if it is one.
fn ipv4_of(p: *const u8, off: usize) -> Option<[u8; 4]> {
    let sa = ptr_at(p, off);
    if sa.is_null() || u32_at(p, off + 8) != 16 || u32_at(sa, 0) & 0xffff != AF_INET {
        return None;
    }
    Some(u32_at(sa, 4).to_ne_bytes())
}

/// The first IPv4 address in the list of entries starting at `e`.
fn first_ipv4(mut e: *const u8) -> Option<[u8; 4]> {
    while !e.is_null() {
        if let Some(ip) = ipv4_of(e, 16) {
            return Some(ip);
        }
        e = ptr_at(e, 8);
    }
    None
}

/// GetAdaptersAddresses into a buffer from the heap (the list may grow
/// between the sizing call and the next: called again with the size it
/// gives, up to `ADAPTERS_TRIES` times).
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

/// An adapter with a DHCP lease: its index, address, prefix, LUID, MAC.
#[derive(Clone, Copy)]
struct Leased {
    index: u32,
    address: [u8; 4],
    prefix: u32,
    luid: u64,
    mac: u64,
}

/// The DHCP adapters with a lease (up, Ethernet, DHCP on, an address and
/// a gateway), at most two.
fn leased(c: &mut Checks) -> Result<([Option<Leased>; 2], usize), u32> {
    let list = adapters(AF_INET, GAA_FLAG_INCLUDE_GATEWAYS, c)?;
    let mut found = [None; 2];
    let mut n = 0;
    for a in each(list) {
        let ua = ptr_at(a, 24);
        let ok = u32_at(a, 100) == IF_TYPE_ETHERNET_CSMACD
            && u32_at(a, 104) == IF_OPER_STATUS_UP
            && u32_at(a, 92) & IP_ADAPTER_DHCP_ENABLED != 0
            && first_ipv4(ptr_at(a, 208)).is_some();
        let Some(address) = first_ipv4(ua).filter(|_| ok) else { continue };
        if n < found.len() {
            found[n] = Some(Leased {
                index: u32_at(a, 4),
                address,
                prefix: u32_at(ua, 56) & 0xff,
                luid: u64_at(a, 224),
                mac: u64_at(a, 80) & 0xffff_ffff_ffff,
            });
        }
        n += 1;
    }
    Ok((found, n))
}

/// A pending NotifyAddrChange on `event`.
fn notify(event: *mut c_void, ov: &mut Overlapped, c: &mut Checks) -> Result<(), u32> {
    // SAFETY: our event (manual-reset: each request starts clear).
    unsafe { ResetEvent(event) };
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

/// Ends the pending request on `ov`: cancelled, or (when it completed
/// already) waited for.
fn end(event: *mut c_void, ov: &mut Overlapped, c: &mut Checks) -> Result<(), u32> {
    // SAFETY: the request made with `ov`.
    if unsafe { CancelIPChangeNotify(ov) } == 0 {
        changed(event, ov, c)?;
    }
    Ok(())
}

/// Asks for the next change, then looks, then waits: until `want`
/// adapters have a lease (at most `rounds` changes).
fn until_leased(
    event: *mut c_void,
    want: usize,
    rounds: u32,
    c: &mut Checks,
) -> Result<[Option<Leased>; 2], u32> {
    let mut ov = Overlapped { internal: 0, internal_high: 0, offset: 0, event };
    for _ in 0..rounds {
        notify(event, &mut ov, c)?;
        let (found, n) = leased(c)?;
        if n == want {
            end(event, &mut ov, c)?;
            return Ok(found);
        }
        changed(event, &ov, c)?;
    }
    c.ok(false, want as u64)?;
    Ok([None; 2])
}

/// Asks for the next change, then looks, then waits: until no adapter
/// with `index` is listed (at most `rounds` changes).
fn until_gone(event: *mut c_void, index: u32, rounds: u32, c: &mut Checks) -> Result<(), u32> {
    let mut ov = Overlapped { internal: 0, internal_high: 0, offset: 0, event };
    for _ in 0..rounds {
        notify(event, &mut ov, c)?;
        let list = adapters(0, GAA_FLAG_INCLUDE_GATEWAYS, c)?;
        if each(list).all(|a| u32_at(a, 4) != index) {
            return end(event, &mut ov, c);
        }
        changed(event, &ov, c)?;
    }
    c.ok(false, index.into())
}

fn out_on(l: &Leased) {
    out_ip(l.address);
    out(b"/");
    out(dec(l.prefix, &mut [0; 10]));
    out(b" on interface ");
    out(dec(l.index, &mut [0; 10]));
}

fn in_net(ip: [u8; 4], net: [u8; 3]) -> bool {
    ip[..3] == net
}

/// The adapters GetAdaptersInfo lists: how many, and whether one has
/// index `i` and address string `a` for each pair given.
fn adapters_info(want: &[(u32, [u8; 4])], c: &mut Checks) -> Result<(), u32> {
    let mut size = 0u32;
    // SAFETY: the sizing call.
    let r = unsafe { GetAdaptersInfo(core::ptr::null_mut(), &mut size) };
    c.eq(r.into(), ERROR_BUFFER_OVERFLOW)?;
    // SAFETY: a heap block of `size` bytes, never freed (a test).
    let buf = unsafe { HeapAlloc(GetProcessHeap(), 0, size as usize) };
    c.ok(!buf.is_null(), 0)?;
    // SAFETY: the buffer and its size.
    let r = unsafe { GetAdaptersInfo(buf, &mut size) };
    c.eq(r.into(), NO_ERROR)?;
    let mut n = 0;
    let mut a = buf.cast_const();
    let mut seen = [false; 2];
    while !a.is_null() {
        n += 1;
        for (k, &(index, ip)) in want.iter().enumerate() {
            let mut s = [0u8; 16];
            // SAFETY: IpAddressList.IpAddress, inside the structure.
            unsafe { core::ptr::copy_nonoverlapping(a.add(AI_ADDRESS), s.as_mut_ptr(), 16) };
            if u32_at(a, AI_INDEX) == index && s == dotted(ip) {
                seen[k] = true;
            }
        }
        a = ptr_at(a, 0);
    }
    c.eq(n, want.len() as u64)?;
    for (k, s) in seen.iter().enumerate().take(want.len()) {
        c.ok(*s, k as u64)?;
    }
    Ok(())
}

/// `a.b.c.d` and its NUL in 16 bytes (IP_ADDRESS_STRING).
fn dotted(ip: [u8; 4]) -> [u8; 16] {
    let mut s = [0u8; 16];
    let mut n = 0;
    for (k, b) in ip.iter().enumerate() {
        if k > 0 {
            s[n] = b'.';
            n += 1;
        }
        for &d in dec(u32::from(*b), &mut [0; 10]) {
            s[n] = d;
            n += 1;
        }
    }
    s
}

/// A connected TCP socket to `to`, and its local address.
fn dial(to: [u8; 4], port: u16, c: &mut Checks) -> Result<(Socket, [u8; 4]), u32> {
    // SAFETY: plain Winsock calls on our own socket and structures.
    unsafe {
        let s = socket(AF_INET as i32, SOCK_STREAM, IPPROTO_TCP);
        c.ok(s != INVALID_SOCKET, WSAGetLastError() as u64)?;
        let sa = SockaddrIn::new(to, port);
        let r = connect(s, &sa, 16);
        c.ok(r == 0, WSAGetLastError() as u64)?;
        let mut local = SockaddrIn::new([0; 4], 0);
        let mut len = 16;
        c.eq(getsockname(s, &mut local, &mut len) as u64, 0)?;
        Ok((s, local.addr))
    }
}

/// GETs `/` from `to`:80; the local address it went out from.
fn get_page(to: [u8; 4], c: &mut Checks) -> Result<[u8; 4], u32> {
    let (s, local) = dial(to, 80, c)?;
    let request = b"GET / HTTP/1.0\r\nHost: gala\r\n\r\n";
    // SAFETY: our socket and buffers.
    unsafe {
        c.eq(send(s, request.as_ptr(), request.len() as i32, 0) as u64, request.len() as u64)?;
        let mut head = [0u8; 12];
        let mut got = 0;
        while got < head.len() {
            let n = recv(s, head.as_mut_ptr().add(got), (head.len() - got) as i32, 0);
            c.ok(n > 0, WSAGetLastError() as u64)?;
            got += n as usize;
        }
        c.ok(&head == b"HTTP/1.1 200" || &head == b"HTTP/1.0 200", u64::from(head[9]))?;
        closesocket(s);
    }
    Ok(local)
}

/// Sends `data` on `s` and reads as many bytes back on `r`.
fn exchange(s: Socket, r: Socket, data: &[u8], c: &mut Checks) -> Result<(), u32> {
    // SAFETY: our sockets and buffers.
    unsafe {
        c.eq(send(s, data.as_ptr(), data.len() as i32, 0) as u64, data.len() as u64)?;
        let mut buf = [0u8; 16];
        let mut got = 0;
        while got < data.len() {
            let n = recv(r, buf.as_mut_ptr().add(got), (data.len() - got) as i32, 0);
            c.ok(n > 0, WSAGetLastError() as u64)?;
            got += n as usize;
        }
        c.ok(buf[..data.len()] == *data, u64::from(buf[0]))
    }
}

fn host(net: [u8; 3], last: u8) -> [u8; 4] {
    [net[0], net[1], net[2], last]
}

fn run() -> Result<(), u32> {
    let mut c = Checks(0);
    let mut wsa = [0u8; 512];
    // SAFETY: WSADATA fits in our buffer.
    c.eq(unsafe { WSAStartup(0x0202, wsa.as_mut_ptr()) } as u64, 0)?;
    // SAFETY: a manual-reset event of ours.
    let event = unsafe { CreateEventW(core::ptr::null_mut(), 1, 0, core::ptr::null()) };
    c.ok(!event.is_null(), 0)?;

    // The first adapter, alone.
    let [first, _] = until_leased(event, 1, 4, &mut c)?;
    let first = first.ok_or(c.0)?;
    c.ok(in_net(first.address, FIRST_NET), u32::from_be_bytes(first.address).into())?;

    // A listener on every interface, made before the second exists.
    // SAFETY: our socket.
    let listener = unsafe { socket(AF_INET as i32, SOCK_STREAM, IPPROTO_TCP) };
    c.ok(listener != INVALID_SOCKET, 0)?;
    let any = SockaddrIn::new([0; 4], PORT);
    // SAFETY: our socket and address.
    unsafe {
        c.eq(bind(listener, &any, 16) as u64, 0)?;
        c.eq(listen(listener, 4) as u64, 0)?;
    }

    // The second adapter plugged in while a request is pending.
    let mut ov = Overlapped { internal: 0, internal_high: 0, offset: 0, event };
    notify(event, &mut ov, &mut c)?;
    out(b"multi_nic_test: lease ");
    out_on(&first);
    out(b"; plugging a second adapter\r\n");
    changed(event, &ov, &mut c)?;
    let [a, b] = until_leased(event, 2, 8, &mut c)?;
    let (a, b) = (a.ok_or(c.0)?, b.ok_or(c.0)?);
    let (one, two) = if a.index == first.index { (a, b) } else { (b, a) };
    c.eq(one.index.into(), first.index.into())?;
    c.eq(one.luid, first.luid)?;
    c.ok(one.address == first.address, u32::from_be_bytes(one.address).into())?;
    c.ok(two.index != one.index, two.index.into())?;
    c.ok(two.luid != one.luid, two.luid)?;
    c.ok(two.mac != one.mac, two.mac)?;
    c.ok(in_net(two.address, SECOND_NET), u32::from_be_bytes(two.address).into())?;
    out(b"multi_nic_test: second lease ");
    out_on(&two);
    out(b"\r\n");
    adapters_info(&[(one.index, one.address), (two.index, two.address)], &mut c)?;

    // Each network's page, over its own adapter.
    let local = get_page(host(FIRST_NET, PAGE_HOST), &mut c)?;
    c.ok(local == one.address, u32::from_be_bytes(local).into())?;
    let local = get_page(host(SECOND_NET, PAGE_HOST), &mut c)?;
    c.ok(local == two.address, u32::from_be_bytes(local).into())?;
    out(b"multi_nic_test: a page over each adapter\r\n");

    // Out of the second adapter and back in on it, to the listener that
    // was there before it.
    let (client, local) = dial(host(SECOND_NET, PAGE_HOST), PORT, &mut c)?;
    c.ok(local == two.address, u32::from_be_bytes(local).into())?;
    let mut from = SockaddrIn::new([0; 4], 0);
    let mut len = 16;
    // SAFETY: our listener and structures.
    let server = unsafe { accept(listener, &mut from, &mut len) };
    c.ok(server != INVALID_SOCKET, 0)?;
    let mut at = SockaddrIn::new([0; 4], 0);
    let mut len = 16;
    // SAFETY: our socket.
    c.eq(unsafe { getsockname(server, &mut at, &mut len) } as u64, 0)?;
    c.ok(at.addr == two.address, u32::from_be_bytes(at.addr).into())?;
    c.eq(u16::from_be(at.port).into(), PORT.into())?;
    exchange(client, server, b"there", &mut c)?;
    exchange(server, client, b"and back", &mut c)?;
    // SAFETY: our sockets.
    unsafe {
        closesocket(client);
        closesocket(server);
    }
    out(b"multi_nic_test: accepted on the second adapter at ");
    out_ip(at.addr);
    out(b"\r\n");

    // The second adapter unplugged: the first goes on.
    notify(event, &mut ov, &mut c)?;
    out(b"multi_nic_test: unplugging the second adapter\r\n");
    changed(event, &ov, &mut c)?;
    until_gone(event, two.index, 4, &mut c)?;
    let (found, n) = leased(&mut c)?;
    c.eq(n as u64, 1)?;
    let left = found[0].ok_or(c.0)?;
    c.eq(left.index.into(), one.index.into())?;
    c.ok(left.address == one.address, u32::from_be_bytes(left.address).into())?;
    adapters_info(&[(one.index, one.address)], &mut c)?;
    let local = get_page(host(FIRST_NET, PAGE_HOST), &mut c)?;
    c.ok(local == one.address, u32::from_be_bytes(local).into())?;
    out(b"multi_nic_test: the first adapter goes on with ");
    out_on(&left);
    out(b"\r\n");
    // SAFETY: our socket.
    unsafe { closesocket(listener) };
    Ok(())
}

#[unsafe(no_mangle)]
pub extern "C" fn mainCRTStartup() -> ! {
    let code = match run() {
        Ok(()) => {
            out(b"multi_nic_test: ok\r\n");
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
