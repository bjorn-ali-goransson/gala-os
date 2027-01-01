//! `assist`: the part galaremote plays in a remote assistance (ARCHITECTURE
//! "Remote sessions from a browser"), without the browser: a one-use
//! ticket written for the RDP server (`C:\ProgramData\gala\remote\
//! assist.ticket`, as SYSTEM), then TCP port 7 of every address listened
//! on. The first connection (xtask's RDP client, through QEMU's forward)
//! is bridged to rdpsrv at 127.0.0.1:3389 behind the line `GALA-ASSIST
//! <secret>` (rdpsrv takes it from a loopback peer alone), so the client
//! is shown the console's own desktop, with the banner; the second is the
//! client's control line: `handover` asks for the handover, whose end is
//! answered `handed over`; `clicked` is sent once the window took the
//! helper's click, and `bye` ends it.
//!
//! Both relayed connections and rdpsrv's cross the handover as any
//! program's sockets; the relay's two threads block in recv meanwhile.

use core::ffi::c_void;
use core::sync::atomic::{AtomicUsize, Ordering};

use super::{Checks, Handle, out};

type Socket = usize;

#[link(name = "ws2_32", kind = "raw-dylib")]
unsafe extern "system" {
    fn WSAStartup(version: u16, data: *mut WsaData) -> i32;
    fn WSAGetLastError() -> i32;
    fn socket(af: i32, kind: i32, protocol: i32) -> Socket;
    fn bind(s: Socket, addr: *const SockaddrIn, len: i32) -> i32;
    fn listen(s: Socket, backlog: i32) -> i32;
    fn accept(s: Socket, addr: *mut SockaddrIn, len: *mut i32) -> Socket;
    fn connect(s: Socket, addr: *const SockaddrIn, len: i32) -> i32;
    fn send(s: Socket, buf: *const u8, len: i32, flags: i32) -> i32;
    fn recv(s: Socket, buf: *mut u8, len: i32, flags: i32) -> i32;
    fn shutdown(s: Socket, how: i32) -> i32;
    fn closesocket(s: Socket) -> i32;
}

#[link(name = "kernel32", kind = "raw-dylib")]
unsafe extern "system" {
    fn CreateDirectoryW(path: *const u16, sa: *const c_void) -> i32;
    fn CreateFileW(
        name: *const u16,
        access: u32,
        share: u32,
        sa: *const c_void,
        disposition: u32,
        flags: u32,
        template: Handle,
    ) -> Handle;
    fn WriteFile(h: Handle, buf: *const u8, len: u32, written: *mut u32, ov: *mut c_void) -> i32;
    fn GetFileAttributesW(name: *const u16) -> u32;
    fn QueryPerformanceCounter(count: *mut i64) -> i32;
}

/// WSADATA (x64 layout: the version fields, then the pointers).
#[repr(C)]
struct WsaData {
    version: u16,
    high_version: u16,
    max_sockets: u16,
    max_udp_dg: u16,
    vendor_info: *mut u8,
    description: [u8; 257],
    system_status: [u8; 129],
}

/// SOCKADDR_IN: family, port and address in network byte order.
#[repr(C)]
#[derive(Clone, Copy)]
struct SockaddrIn {
    family: u16,
    port: u16,
    addr: [u8; 4],
    zero: [u8; 8],
}

const AF_INET: i32 = 2;
const SOCK_STREAM: i32 = 1;
const IPPROTO_TCP: i32 = 6;
const INVALID_SOCKET: Socket = !0;
const SD_BOTH: i32 = 2;
const WSAECONNREFUSED: u64 = 10061;
const GENERIC_WRITE: u32 = 0x4000_0000;
const CREATE_ALWAYS: u32 = 2;
const INVALID_FILE_ATTRIBUTES: u32 = u32::MAX;
const INVALID_HANDLE_VALUE: Handle = usize::MAX as Handle;
/// Where rdpsrv looks for the ticket (rdpsrv::assist::TICKET).
const TICKET: &str = "C:\\ProgramData\\gala\\remote\\assist.ticket";

fn addr(ip: [u8; 4], port: u16) -> SockaddrIn {
    SockaddrIn { family: AF_INET as u16, port: port.to_be(), addr: ip, zero: [0; 8] }
}

fn wsa_error() -> u64 {
    // SAFETY: a plain call.
    unsafe { WSAGetLastError() as u64 }
}

fn hex(b: u8) -> [u8; 2] {
    let d = b"0123456789abcdef";
    [d[usize::from(b >> 4)], d[usize::from(b & 15)]]
}

/// A fresh secret: the counter stirred (splitmix64). Only SYSTEM and
/// Administrators can read the ticket; the test's secret need not be
/// unguessable, only fresh.
fn secret() -> [u8; 32] {
    let mut seed = 0i64;
    // SAFETY: our variable.
    unsafe { QueryPerformanceCounter(&mut seed) };
    let mut x = seed as u64 ^ 0x9e37_79b9_7f4a_7c15;
    let mut out = [0u8; 32];
    for chunk in out.chunks_exact_mut(8) {
        x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = x;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        chunk.copy_from_slice(&(z ^ (z >> 31)).to_le_bytes());
    }
    out
}

/// The ticket written as galaremote writes it: the format line, the
/// secret in hex, the console's session (1).
fn write_ticket(c: &Checks, secret: &[u8; 32]) -> Result<(), u32> {
    for dir in ["C:\\ProgramData", "C:\\ProgramData\\gala", "C:\\ProgramData\\gala\\remote"] {
        let d = super::w::<64>(dir);
        // SAFETY: a NUL-terminated path (it may exist already).
        unsafe { CreateDirectoryW(d.as_ptr(), core::ptr::null()) };
    }
    let mut text = [0u8; 96];
    let head = b"gala-assist-ticket 1\n";
    text[..head.len()].copy_from_slice(head);
    let mut n = head.len();
    for b in secret {
        text[n..n + 2].copy_from_slice(&hex(*b));
        n += 2;
    }
    text[n..n + 3].copy_from_slice(b"\n1\n");
    n += 3;
    let name = super::w::<64>(TICKET);
    // SAFETY: a NUL-terminated name; our buffer.
    unsafe {
        let f = CreateFileW(
            name.as_ptr(),
            GENERIC_WRITE,
            0,
            core::ptr::null(),
            CREATE_ALWAYS,
            0,
            core::ptr::null_mut(),
        );
        c.ok(f != INVALID_HANDLE_VALUE, super::last_error())?;
        let mut written = 0;
        c.ok(
            WriteFile(f, text.as_ptr(), n as u32, &mut written, core::ptr::null_mut()) != 0,
            super::last_error(),
        )?;
        super::CloseHandle(f);
    }
    Ok(())
}

/// Whether the ticket is still there (rdpsrv deletes it once read).
pub fn ticket_left() -> bool {
    let name = super::w::<64>(TICKET);
    // SAFETY: a NUL-terminated name.
    unsafe { GetFileAttributesW(name.as_ptr()) != INVALID_FILE_ATTRIBUTES }
}

fn send_all(s: Socket, mut b: &[u8]) -> bool {
    while !b.is_empty() {
        // SAFETY: our buffer.
        let n = unsafe { send(s, b.as_ptr(), b.len() as i32, 0) };
        if n <= 0 {
            return false;
        }
        b = &b[n as usize..];
    }
    true
}

/// Bytes relayed each way: client to server, server to client.
pub static UP: AtomicUsize = AtomicUsize::new(0);
pub static DOWN: AtomicUsize = AtomicUsize::new(0);

/// One direction of the bridge (the sockets in the parameter: from << 32
/// | to, both small): what comes from one goes to the other until either
/// ends, then both are shut.
extern "system" fn pump(param: *mut c_void) -> u32 {
    let (from, to) = ((param as usize) >> 32, (param as usize) & 0xffff_ffff);
    let tally = if from == CLIENT.load(Ordering::Relaxed) { &UP } else { &DOWN };
    let mut buf = [0u8; 16384];
    loop {
        // SAFETY: our buffer.
        let n = unsafe { recv(from, buf.as_mut_ptr(), buf.len() as i32, 0) };
        if n <= 0 || !send_all(to, &buf[..n as usize]) {
            break;
        }
        tally.fetch_add(n as usize, Ordering::Relaxed);
    }
    // SAFETY: our sockets.
    unsafe {
        shutdown(to, SD_BOTH);
        shutdown(from, SD_BOTH);
    }
    0
}

static CLIENT: AtomicUsize = AtomicUsize::new(0);

/// The bridge set up and the client's control line connected: the
/// listener, the control socket and the two pump threads.
pub struct Relay {
    control: Socket,
    threads: [Handle; 2],
    sockets: [Socket; 3],
}

/// Writes the ticket, listens, bridges the first connection to rdpsrv and
/// takes the second as the control line.
pub fn start(c: &Checks) -> Result<Relay, u32> {
    let secret = secret();
    write_ticket(c, &secret)?;
    // SAFETY: plain Winsock calls with our structures throughout.
    unsafe {
        let mut data: WsaData = core::mem::zeroed();
        c.eq(WSAStartup(0x0202, &mut data) as u64, 0)?;
        let l = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        c.ok(l != INVALID_SOCKET, wsa_error())?;
        let any = addr([0; 4], 7);
        c.eq(bind(l, &any, 16) as u64, 0)?;
        c.eq(listen(l, 2) as u64, 0)?;
        out(b"handover_desk_test: assistance relay listening on port 7\r\n");
        let mut peer = addr([0; 4], 0);
        let mut len = 16;
        let client = accept(l, &mut peer, &mut len);
        c.ok(client != INVALID_SOCKET, wsa_error())?;
        CLIENT.store(client, Ordering::Relaxed);
        // rdpsrv starts beside this program (`start=`) and listens once
        // its certificate is made: until then the connection is refused
        // (and only that is waited out).
        let rdp = addr([127, 0, 0, 1], 3389);
        let mut server = INVALID_SOCKET;
        for _ in 0..600 {
            let s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
            c.ok(s != INVALID_SOCKET, wsa_error())?;
            if connect(s, &rdp, 16) == 0 {
                server = s;
                break;
            }
            let e = wsa_error();
            closesocket(s);
            c.eq(e, WSAECONNREFUSED)?;
            super::Sleep(500);
        }
        c.ok(server != INVALID_SOCKET, WSAECONNREFUSED)?;
        let mut line = [0u8; 12 + 64 + 2];
        line[..12].copy_from_slice(b"GALA-ASSIST ");
        for (i, b) in secret.iter().enumerate() {
            line[12 + 2 * i..14 + 2 * i].copy_from_slice(&hex(*b));
        }
        line[76..].copy_from_slice(b"\r\n");
        c.ok(send_all(server, &line), wsa_error())?;
        out(b"handover_desk_test: the client bridged to the RDP server\r\n");
        let mut threads = [core::ptr::null_mut(); 2];
        for (t, (a, b)) in threads.iter_mut().zip([(client, server), (server, client)]) {
            let mut id = 0;
            *t = super::CreateThread(
                core::ptr::null(),
                0,
                pump,
                (a << 32 | b) as *mut c_void,
                0,
                &mut id,
            );
            c.ok(!t.is_null(), super::last_error())?;
        }
        let control = accept(l, &mut peer, &mut len);
        c.ok(control != INVALID_SOCKET, wsa_error())?;
        Ok(Relay { control, threads, sockets: [l, client, server] })
    }
}

impl Relay {
    /// Waits for the control line's next line, which must be `want`.
    pub fn expect(&self, c: &Checks, want: &[u8]) -> Result<(), u32> {
        let mut line = [0u8; 64];
        let mut n = 0;
        while n < line.len() {
            // SAFETY: our buffer.
            let got = unsafe { recv(self.control, line[n..].as_mut_ptr(), 1, 0) };
            c.ok(got == 1, wsa_error())?;
            if line[n] == b'\n' {
                break;
            }
            n += 1;
        }
        let text = &line[..n];
        let text = text.strip_suffix(b"\r").unwrap_or(text);
        c.ok(text == want, n as u64)
    }

    /// Sends `line` on the control line.
    pub fn say(&self, c: &Checks, line: &[u8]) -> Result<(), u32> {
        c.ok(send_all(self.control, line) && send_all(self.control, b"\n"), wsa_error())
    }

    /// Waits for the bridge to end (the client disconnected) and closes
    /// everything.
    pub fn finish(self, c: &Checks) -> Result<(), u32> {
        for t in self.threads {
            // SAFETY: our thread handle.
            c.eq(unsafe { super::WaitForSingleObject(t, 120_000) }.into(), 0)?;
        }
        // SAFETY: our sockets.
        unsafe {
            closesocket(self.control);
            for s in self.sockets {
                closesocket(s);
            }
        }
        Ok(())
    }
}
