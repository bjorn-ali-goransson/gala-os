//! A machine with no network adapter, as a program sees it, with the
//! results real Windows gives there: GetAdaptersAddresses (AF_UNSPEC,
//! gateways asked for) lists one adapter, the software loopback (IfType
//! 24, up, no gateway); AF_INET6 lists it too; GetAdaptersInfo, which
//! leaves loopback out, has no adapter (ERROR_NO_DATA); GetIpAddrTable
//! has one row, 127.0.0.1 on interface 1. A TCP connect off the machine
//! (192.0.2.1, TEST-NET-1, and 2001:db8::1, the documentation prefix)
//! fails at once with WSAENETUNREACH: there is no route. Loopback still
//! carries a connection (a listener on 127.0.0.1 and a client, a byte
//! each way). gala-um's machine, the web platform's and a QEMU boot with
//! no card (`-nic none`) are such machines. Prints `noroute_test: ok` or
//! exits with the number of the failing check.

#![no_std]
#![no_main]

use core::ffi::c_void;

type Bool = i32;
type Handle = *mut c_void;
type Socket = usize;

#[link(name = "kernel32", kind = "raw-dylib")]
unsafe extern "system" {
    fn GetStdHandle(which: u32) -> Handle;
    fn WriteFile(h: Handle, buf: *const u8, len: u32, written: *mut u32, ov: *mut c_void) -> Bool;
    fn ExitProcess(code: u32) -> !;
}

#[link(name = "iphlpapi", kind = "raw-dylib")]
unsafe extern "system" {
    fn GetAdaptersAddresses(
        family: u32,
        flags: u32,
        reserved: *mut c_void,
        out: *mut u8,
        size: *mut u32,
    ) -> u32;
    fn GetAdaptersInfo(out: *mut u8, size: *mut u32) -> u32;
    fn GetIpAddrTable(out: *mut u8, size: *mut u32, order: Bool) -> u32;
}

#[link(name = "ws2_32", kind = "raw-dylib")]
unsafe extern "system" {
    fn WSAStartup(version: u16, data: *mut u8) -> i32;
    fn socket(af: i32, kind: i32, protocol: i32) -> Socket;
    fn bind(s: Socket, addr: *const Sockaddr4, len: i32) -> i32;
    fn listen(s: Socket, backlog: i32) -> i32;
    fn accept(s: Socket, addr: *mut Sockaddr4, len: *mut i32) -> Socket;
    /// `const SOCKADDR *`: a SOCKADDR_IN or a SOCKADDR_IN6.
    fn connect(s: Socket, addr: *const c_void, len: i32) -> i32;
    fn send(s: Socket, buf: *const u8, len: i32, flags: i32) -> i32;
    fn recv(s: Socket, buf: *mut u8, len: i32, flags: i32) -> i32;
    fn getsockname(s: Socket, addr: *mut Sockaddr4, len: *mut i32) -> i32;
    fn WSAGetLastError() -> i32;
    fn closesocket(s: Socket) -> i32;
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

/// SOCKADDR_IN.
#[repr(C)]
#[derive(Clone, Copy)]
struct Sockaddr4 {
    family: u16,
    port: u16,
    addr: [u8; 4],
    zero: [u8; 8],
}

impl Sockaddr4 {
    fn new(addr: [u8; 4], port: u16) -> Self {
        Self { family: AF_INET as u16, port: port.to_be(), addr, zero: [0; 8] }
    }
}

/// SOCKADDR_IN6.
#[repr(C)]
struct Sockaddr6 {
    family: u16,
    port: u16,
    flowinfo: u32,
    addr: [u8; 16],
    scope_id: u32,
}

const AF_UNSPEC: u32 = 0;
const AF_INET: i32 = 2;
const AF_INET6: i32 = 23;
const SOCK_STREAM: i32 = 1;
const GAA_FLAG_INCLUDE_GATEWAYS: u32 = 0x80;
const ERROR_NO_DATA: u32 = 232;
const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
const IF_TYPE_SOFTWARE_LOOPBACK: u32 = 24;
const IF_OPER_STATUS_UP: u32 = 1;
const WSAENETUNREACH: i32 = 10051;

/// IP_ADAPTER_ADDRESSES_LH's fields read here (x64 offsets, iphlpapi.h).
const NEXT: usize = 8;
const IF_TYPE: usize = 100;
const OPER_STATUS: usize = 104;
const FIRST_GATEWAY: usize = 208;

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
        );
    }
}

/// Numbered checks: the first that fails ends the process with its number.
struct Checks(u32);

impl Checks {
    #[track_caller]
    fn ok(&mut self, cond: bool) {
        self.0 += 1;
        if !cond {
            out(b"noroute_test: check ");
            let n = self.0;
            out(&[b'0' + (n / 10 % 10) as u8, b'0' + (n % 10) as u8]);
            let (at, at_len) = line_text(core::panic::Location::caller().line());
            out(&at[..at_len]);
            out(b"\n");
            // SAFETY: ends the process.
            unsafe { ExitProcess(n) }
        }
    }
}

/// A u32 at `at` in `b`.
fn u32_at(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

/// A pointer-sized word at `at` in `b`.
fn usize_at(b: &[u8], at: usize) -> usize {
    let mut w = [0u8; 8];
    w.copy_from_slice(&b[at..at + 8]);
    usize::from_le_bytes(w)
}

/// The adapters GetAdaptersAddresses lists for `family` with `flags` into
/// `buf`: their count, and whether each is an up loopback with no
/// gateway.
fn adapters(c: &mut Checks, buf: &mut [u8; 4096], family: u32, flags: u32) -> (u32, bool) {
    let mut size = buf.len() as u32;
    // SAFETY: a buffer of `size` bytes, aligned for the list (a stack array
    // of the function's: the list's pointers point into it).
    let r = unsafe {
        GetAdaptersAddresses(family, flags, core::ptr::null_mut(), buf.as_mut_ptr(), &mut size)
    };
    c.ok(r == 0);
    let base = buf.as_ptr() as usize;
    let (mut count, mut all_loopback) = (0u32, true);
    let mut at = 0usize;
    loop {
        count += 1;
        let a = &buf[at..];
        all_loopback &= u32_at(a, IF_TYPE) == IF_TYPE_SOFTWARE_LOOPBACK
            && u32_at(a, OPER_STATUS) == IF_OPER_STATUS_UP
            && usize_at(a, FIRST_GATEWAY) == 0;
        let next = usize_at(a, NEXT);
        if next == 0 || count > 16 {
            break;
        }
        c.ok(next > base && next < base + buf.len());
        at = next - base;
    }
    (count, all_loopback)
}

#[unsafe(no_mangle)]
pub extern "C" fn mainCRTStartup() -> ! {
    let mut c = Checks(0);
    #[repr(align(8))]
    struct Buf([u8; 4096]);
    let mut buf = Buf([0; 4096]);
    // The adapters: loopback alone, with no gateway.
    let (count, loopback) = adapters(&mut c, &mut buf.0, AF_UNSPEC, GAA_FLAG_INCLUDE_GATEWAYS);
    c.ok(count == 1);
    c.ok(loopback);
    let (count, loopback) = adapters(&mut c, &mut buf.0, AF_INET6 as u32, 0);
    c.ok(count == 1 && loopback);
    // SAFETY: plain iphlpapi and Winsock calls with valid buffers.
    unsafe {
        // GetAdaptersInfo leaves loopback out: no adapter at all.
        let mut size = 0u32;
        c.ok(GetAdaptersInfo(core::ptr::null_mut(), &mut size) == ERROR_NO_DATA);
        // The address table (MIB_IPADDRTABLE: dwNumEntries, then rows of
        // dwAddr, dwIndex, ...): 127.0.0.1 on interface 1, nothing else.
        let mut size = 0u32;
        c.ok(GetIpAddrTable(core::ptr::null_mut(), &mut size, 0) == ERROR_INSUFFICIENT_BUFFER);
        c.ok(size > 0);
        let mut table = Buf([0; 4096]);
        size = table.0.len() as u32;
        c.ok(GetIpAddrTable(table.0.as_mut_ptr(), &mut size, 1) == 0);
        let t = &table.0;
        c.ok(u32_at(t, 0) == 1);
        c.ok(t[4..8] == [127, 0, 0, 1] && u32_at(t, 8) == 1);
        let mut wsa = [0u8; 512];
        c.ok(WSAStartup(0x0202, wsa.as_mut_ptr()) == 0);
        // Off the machine: no route, at once.
        let s = socket(AF_INET, SOCK_STREAM, 6);
        c.ok(s != !0);
        let off = Sockaddr4::new([192, 0, 2, 1], 80);
        c.ok(connect(s, (&raw const off).cast(), 16) == -1);
        c.ok(WSAGetLastError() == WSAENETUNREACH);
        closesocket(s);
        let s6 = socket(AF_INET6, SOCK_STREAM, 6);
        c.ok(s6 != !0);
        let mut doc = [0u8; 16];
        doc[..4].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8]);
        doc[15] = 1;
        let to6 = Sockaddr6 {
            family: AF_INET6 as u16,
            port: 80u16.to_be(),
            flowinfo: 0,
            addr: doc,
            scope_id: 0,
        };
        c.ok(connect(s6, (&raw const to6).cast(), 28) == -1);
        c.ok(WSAGetLastError() == WSAENETUNREACH);
        closesocket(s6);
        // Loopback carries a connection.
        let l = socket(AF_INET, SOCK_STREAM, 6);
        c.ok(bind(l, &Sockaddr4::new([127, 0, 0, 1], 0), 16) == 0);
        let mut name = Sockaddr4::new([0; 4], 0);
        let mut len = 16;
        c.ok(getsockname(l, &mut name, &mut len) == 0 && name.port != 0);
        c.ok(listen(l, 1) == 0);
        let client = socket(AF_INET, SOCK_STREAM, 6);
        c.ok(connect(client, (&raw const name).cast(), 16) == 0);
        let mut peer = Sockaddr4::new([0; 4], 0);
        let mut plen = 16;
        let server = accept(l, &mut peer, &mut plen);
        c.ok(server != !0 && peer.addr == [127, 0, 0, 1]);
        let mut b = [0u8; 4];
        c.ok(send(client, b"?".as_ptr(), 1, 0) == 1);
        c.ok(recv(server, b.as_mut_ptr(), 4, 0) == 1 && b[0] == b'?');
        c.ok(send(server, b"!".as_ptr(), 1, 0) == 1);
        c.ok(recv(client, b.as_mut_ptr(), 4, 0) == 1 && b[0] == b'!');
        closesocket(client);
        closesocket(server);
        closesocket(l);
    }
    out(b"noroute_test: ok\n");
    // SAFETY: ends the process.
    unsafe { ExitProcess(0) }
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    // SAFETY: ends the process.
    unsafe { ExitProcess(0xdead) }
}

/// ` (line L)` for the failing check's source line (`#[track_caller]` on
/// Checks' methods), as bytes and their length.
fn line_text(line: u32) -> ([u8; 18], usize) {
    let mut b = *b" (line 0000000000)";
    let mut digits = [0u8; 10];
    let (mut n, mut len) = (line, 0);
    loop {
        digits[len] = b'0' + (n % 10) as u8;
        len += 1;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    for i in 0..len {
        b[7 + i] = digits[len - 1 - i];
    }
    b[7 + len] = b')';
    (b, 8 + len)
}
