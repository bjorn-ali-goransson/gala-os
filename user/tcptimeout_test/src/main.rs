//! TCP connection attempts that nobody answers give up, as Windows
//! documents for connect: "WSAETIMEDOUT: An attempt to connect timed out
//! without establishing a connection". With Windows' defaults
//! (TcpMaxConnectRetransmissions 2: the SYN and two retransmissions,
//! 3 s, 6 s and 12 s apart) that is after about 21 seconds:
//!
//! - a non-blocking connect is still in progress well before that
//!   (select reports nothing), then select reports it in the except set
//!   (not the write set) and SO_ERROR is WSAETIMEDOUT (10060);
//! - with WSAEventSelect, FD_CONNECT comes with the error WSAETIMEDOUT;
//! - a blocking connect returns SOCKET_ERROR with WSAETIMEDOUT.
//!
//! The addresses are on the machine's own subnet (QEMU's user network,
//! 10.0.2.0/24) where nothing answers: no ARP reply, no SYN-ACK, no RST.
//! On gala (booted with `clock=control`) the 21 seconds are passed with
//! clock control's CLOCK_ADVANCE (every view of the clock jumps, the
//! stack's timers included) instead of waited for; elsewhere the test
//! waits for them (each wait allows 30 s).
//!
//! Prints `tcptimeout_test: ok` or exits with the number of the failing
//! check (`check N got X (line L)`).

#![no_std]
#![no_main]

use core::ffi::c_void;
use core::ptr::null_mut;
use core::sync::atomic::{AtomicBool, Ordering};

type Socket = usize;
type Handle = *mut c_void;

#[link(name = "kernel32", kind = "raw-dylib")]
unsafe extern "system" {
    fn GetStdHandle(which: u32) -> Handle;
    fn WriteFile(h: Handle, buf: *const u8, len: u32, written: *mut u32, ov: *mut c_void) -> i32;
    fn ExitProcess(code: u32) -> !;
    fn Sleep(ms: u32);
    fn CreateEventW(attrs: *const c_void, manual: i32, initial: i32, name: *const u16) -> Handle;
    fn CreateThread(
        attrs: *const c_void,
        stack: usize,
        start: extern "system" fn(*mut c_void) -> u32,
        param: *mut c_void,
        flags: u32,
        id: *mut u32,
    ) -> Handle;
    fn WaitForSingleObject(h: Handle, ms: u32) -> u32;
    fn CloseHandle(h: Handle) -> i32;
}

#[link(name = "ws2_32", kind = "raw-dylib")]
unsafe extern "system" {
    fn WSAStartup(version: u16, data: *mut WsaData) -> i32;
    fn WSAGetLastError() -> i32;
    fn socket(af: i32, kind: i32, protocol: i32) -> Socket;
    fn connect(s: Socket, addr: *const SockaddrIn, len: i32) -> i32;
    fn closesocket(s: Socket) -> i32;
    fn getsockopt(s: Socket, level: i32, name: i32, value: *mut u8, len: *mut i32) -> i32;
    fn ioctlsocket(s: Socket, cmd: i32, arg: *mut u32) -> i32;
    fn select(
        n: i32,
        read: *mut FdSet,
        write: *mut FdSet,
        except: *mut FdSet,
        timeout: *const [i32; 2],
    ) -> i32;
    fn WSAEventSelect(s: Socket, event: Handle, events: i32) -> i32;
    fn WSAEnumNetworkEvents(s: Socket, event: Handle, out: *mut NetworkEvents) -> i32;
}

const AF_INET: i32 = 2;
const SOCK_STREAM: i32 = 1;
const IPPROTO_TCP: i32 = 6;
const SOCKET_ERROR: i32 = -1;
const FIONBIO: i32 = 0x8004_667eu32 as i32;
const SOL_SOCKET: i32 = 0xffff;
const SO_ERROR: i32 = 0x1007;
const FD_CONNECT: i32 = 0x10;
const FD_CONNECT_BIT: usize = 4;
const WSAEWOULDBLOCK: i32 = 10035;
const WSAETIMEDOUT: i32 = 10060;
const ADDR_LEN: i32 = 16;
/// 100 ns units.
const SECOND: i64 = 10_000_000;
/// Nothing answers these (the user network's hosts are .2 and .3).
const SILENT: [[u8; 4]; 3] = [[10, 0, 2, 77], [10, 0, 2, 78], [10, 0, 2, 79]];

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

#[repr(C)]
struct FdSet {
    count: u32,
    sockets: [Socket; 64],
}

impl FdSet {
    fn one(s: Socket) -> FdSet {
        let mut f = FdSet { count: 1, sockets: [0; 64] };
        f.sockets[0] = s;
        f
    }
}

#[repr(C)]
struct SockaddrIn {
    family: u16,
    port: u16,
    addr: [u8; 4],
    zero: [u8; 8],
}

impl SockaddrIn {
    fn new(addr: [u8; 4], port: u16) -> Self {
        Self { family: AF_INET as u16, port: port.to_be(), addr, zero: [0; 8] }
    }
}

/// WSANETWORKEVENTS.
#[repr(C)]
struct NetworkEvents {
    events: i32,
    errors: [i32; 10],
}

fn out(text: &[u8]) {
    let mut n = 0;
    // SAFETY: a valid buffer; STD_OUTPUT_HANDLE.
    unsafe {
        WriteFile(GetStdHandle(-11i32 as u32), text.as_ptr(), text.len() as u32, &mut n, null_mut())
    };
}

fn dec(mut v: u64) -> ([u8; 20], usize) {
    let mut b = [0u8; 20];
    let mut i = b.len();
    loop {
        i -= 1;
        b[i] = b'0' + (v % 10) as u8;
        v /= 10;
        if v == 0 {
            return (b, i);
        }
    }
}

fn out_dec(v: u64) {
    let (b, i) = dec(v);
    out(&b[i..]);
}

struct Checks(u32);

impl Checks {
    #[track_caller]
    fn eq(&mut self, got: i64, want: i64) -> Result<(), u32> {
        self.0 += 1;
        if got == want {
            return Ok(());
        }
        out(b"tcptimeout_test: check ");
        out_dec(self.0.into());
        out(b" got ");
        if got < 0 {
            out(b"-");
        }
        out_dec(got.unsigned_abs());
        out(b" (line ");
        out_dec(core::panic::Location::caller().line().into());
        out(b")\r\n");
        Err(self.0)
    }
}

/// Moves the clock on by `seconds` (gala's clock control), or does
/// nothing elsewhere: the waits below then take the real time.
fn advance(seconds: i64) {
    if ntrt::on_gala() {
        ntrt::clock_control(ntrt::CLOCK_ADVANCE, seconds * SECOND, 0);
    }
}

/// A non-blocking TCP socket.
fn nonblocking() -> Socket {
    // SAFETY: plain Winsock calls.
    unsafe {
        let s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        let mut on = 1u32;
        ioctlsocket(s, FIONBIO, &mut on);
        s
    }
}

/// The blocking connect has returned.
static CONNECTED: AtomicBool = AtomicBool::new(false);

/// The blocking connect's helper thread: until the connect returns, the
/// clock moves past the give-up time every half second (once the connect
/// is under way, the next move ends it).
extern "system" fn later(_: *mut c_void) -> u32 {
    while !CONNECTED.load(Ordering::Acquire) {
        // SAFETY: a plain call.
        unsafe { Sleep(500) };
        advance(22);
    }
    0
}

fn run() -> Result<(), u32> {
    let mut c = Checks(0);
    // SAFETY: plain Winsock and kernel32 calls with valid buffers.
    unsafe {
        let mut data = core::mem::zeroed::<WsaData>();
        c.eq(WSAStartup(0x0202, &mut data).into(), 0)?;

        // select: nothing for 19 s, then the except set.
        let s = nonblocking();
        let to = SockaddrIn::new(SILENT[0], 9);
        c.eq(connect(s, &to, ADDR_LEN).into(), SOCKET_ERROR.into())?;
        c.eq(WSAGetLastError().into(), WSAEWOULDBLOCK.into())?;
        advance(19);
        let (mut w, mut e) = (FdSet::one(s), FdSet::one(s));
        c.eq(select(0, null_mut(), &mut w, &mut e, &[0, 200_000]).into(), 0)?;
        advance(3);
        let (mut w, mut e) = (FdSet::one(s), FdSet::one(s));
        c.eq(select(0, null_mut(), &mut w, &mut e, &[30, 0]).into(), 1)?;
        c.eq(w.count.into(), 0)?;
        c.eq(e.count.into(), 1)?;
        let (mut error, mut len) = (0i32, 4i32);
        c.eq(getsockopt(s, SOL_SOCKET, SO_ERROR, (&raw mut error).cast(), &mut len).into(), 0)?;
        c.eq(error.into(), WSAETIMEDOUT.into())?;
        c.eq(closesocket(s).into(), 0)?;

        // WSAEventSelect: FD_CONNECT with WSAETIMEDOUT.
        let s = nonblocking();
        let event = CreateEventW(core::ptr::null(), 1, 0, core::ptr::null());
        c.eq(WSAEventSelect(s, event, FD_CONNECT).into(), 0)?;
        let to = SockaddrIn::new(SILENT[1], 9);
        c.eq(connect(s, &to, ADDR_LEN).into(), SOCKET_ERROR.into())?;
        c.eq(WSAGetLastError().into(), WSAEWOULDBLOCK.into())?;
        advance(22);
        c.eq(WaitForSingleObject(event, 30_000).into(), 0)?;
        let mut got = NetworkEvents { events: 0, errors: [0; 10] };
        c.eq(WSAEnumNetworkEvents(s, event, &mut got).into(), 0)?;
        c.eq(got.events.into(), FD_CONNECT.into())?;
        c.eq(got.errors[FD_CONNECT_BIT].into(), WSAETIMEDOUT.into())?;
        c.eq(closesocket(s).into(), 0)?;
        CloseHandle(event);

        // A blocking connect: SOCKET_ERROR, WSAETIMEDOUT.
        let s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        let helper = CreateThread(core::ptr::null(), 0, later, null_mut(), 0, null_mut());
        c.eq(helper.is_null().into(), 0)?;
        let to = SockaddrIn::new(SILENT[2], 9);
        let r = connect(s, &to, ADDR_LEN);
        let error = WSAGetLastError();
        CONNECTED.store(true, Ordering::Release);
        c.eq(r.into(), SOCKET_ERROR.into())?;
        c.eq(error.into(), WSAETIMEDOUT.into())?;
        c.eq(closesocket(s).into(), 0)?;
        c.eq(WaitForSingleObject(helper, 30_000).into(), 0)?;
        CloseHandle(helper);
    }
    Ok(())
}

#[unsafe(no_mangle)]
pub extern "C" fn mainCRTStartup() -> ! {
    let code = match run() {
        Ok(()) => {
            out(b"tcptimeout_test: ok\r\n");
            0
        }
        Err(n) => n,
    };
    // SAFETY: ends the process.
    unsafe { ExitProcess(code) }
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    // SAFETY: ends the process.
    unsafe { ExitProcess(0xc000_0409) }
}
