//! What files and the network cost a program, on Windows and on gala
//! alike: `bench: <name> ns_per_op <n>` lines as `bench.exe` prints (wall
//! time from the performance counter, over the operations), then `iobench:
//! done`. A number a check could fail on is `iobench: <what> failed:
//! <error>` instead, and the exit status 1.
//!
//! Files, below C:\Users\Public: small ones made, written and deleted;
//! opened and closed; a large one written and read again, by calls and
//! through a mapping; a write that must be on the disk; a directory of a
//! thousand listed. `iobench keep` leaves the large file, `iobench cold`
//! reads it as the first thing after a boot (C: on a disk).
//!
//! The network, with a peer's address (`iobench 10.0.2.100:80`; `xtask
//! serve-page` is one): connections made and closed; one byte there and
//! back; 64 KiB at a time in each direction, over one connection and over
//! eight at once. The first byte on a connection says what the peer does:
//! `c` closes, `e` sends back what it gets, `d` and a count (u32, MiB)
//! sends that much, `u` counts what comes and answers with it (u64).

#![no_std]
#![no_main]

use core::ffi::c_void;
use core::ptr::{null, null_mut};
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

type Handle = *mut c_void;
type Socket = usize;

#[link(name = "kernel32", kind = "raw-dylib")]
unsafe extern "system" {
    fn GetStdHandle(which: u32) -> Handle;
    fn WriteFile(h: Handle, buf: *const u8, len: u32, done: *mut u32, ov: *mut c_void) -> i32;
    fn ReadFile(h: Handle, buf: *mut u8, len: u32, done: *mut u32, ov: *mut c_void) -> i32;
    fn FlushFileBuffers(h: Handle) -> i32;
    fn SetFilePointerEx(h: Handle, to: i64, now: *mut i64, from: u32) -> i32;
    fn CreateFileW(
        name: *const u16,
        access: u32,
        share: u32,
        security: *const c_void,
        how: u32,
        flags: u32,
        template: Handle,
    ) -> Handle;
    fn DeleteFileW(name: *const u16) -> i32;
    fn CreateDirectoryW(name: *const u16, security: *const c_void) -> i32;
    fn RemoveDirectoryW(name: *const u16) -> i32;
    fn FindFirstFileW(name: *const u16, data: *mut FindData) -> Handle;
    fn FindNextFileW(h: Handle, data: *mut FindData) -> i32;
    fn FindClose(h: Handle) -> i32;
    fn CreateFileMappingW(
        file: Handle,
        security: *const c_void,
        protect: u32,
        high: u32,
        low: u32,
        name: *const u16,
    ) -> Handle;
    fn MapViewOfFile(h: Handle, access: u32, high: u32, low: u32, len: usize) -> *const u8;
    fn UnmapViewOfFile(view: *const u8) -> i32;
    fn CloseHandle(h: Handle) -> i32;
    fn CreateThread(
        security: *const c_void,
        stack: usize,
        start: extern "system" fn(usize) -> u32,
        arg: usize,
        flags: u32,
        id: *mut u32,
    ) -> Handle;
    fn WaitForSingleObject(h: Handle, ms: u32) -> u32;
    fn GetLastError() -> u32;
    fn GetCommandLineW() -> *const u16;
    fn QueryPerformanceCounter(now: *mut i64) -> i32;
    fn QueryPerformanceFrequency(per_second: *mut i64) -> i32;
    fn ExitProcess(code: u32) -> !;
}

#[link(name = "ws2_32", kind = "raw-dylib")]
unsafe extern "system" {
    fn WSAStartup(version: u16, data: *mut [u64; 64]) -> i32;
    fn WSAGetLastError() -> i32;
    fn socket(af: i32, kind: i32, protocol: i32) -> Socket;
    fn connect(s: Socket, addr: *const SockaddrIn, len: i32) -> i32;
    fn setsockopt(s: Socket, level: i32, name: i32, value: *const i32, len: i32) -> i32;
    fn send(s: Socket, buf: *const u8, len: i32, flags: i32) -> i32;
    fn recv(s: Socket, buf: *mut u8, len: i32, flags: i32) -> i32;
    fn shutdown(s: Socket, how: i32) -> i32;
    fn closesocket(s: Socket) -> i32;
}

// What the compiler calls; the DLL exports them on every Windows.
#[allow(dead_code)]
#[link(name = "ntdll", kind = "raw-dylib")]
unsafe extern "C" {
    fn memcpy(dst: *mut u8, src: *const u8, n: usize) -> *mut u8;
    fn memset(dst: *mut u8, value: i32, n: usize) -> *mut u8;
    fn memcmp(a: *const u8, b: *const u8, n: usize) -> i32;
}

/// sockaddr_in: the port and the address in network order.
#[repr(C)]
#[derive(Clone, Copy)]
struct SockaddrIn {
    family: u16,
    port: [u8; 2],
    address: [u8; 4],
    zero: [u8; 8],
}

/// WIN32_FIND_DATAW's size; nothing in it is looked at.
#[repr(C, align(4))]
struct FindData([u8; 592]);

#[unsafe(no_mangle)]
pub static _fltused: i32 = 0;

#[unsafe(no_mangle)]
pub extern "C" fn __CxxFrameHandler3() -> ! {
    // SAFETY: ends the process.
    unsafe { ExitProcess(0xdeac) }
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    // SAFETY: ends the process.
    unsafe { ExitProcess(0xdead) }
}

fn print(text: &[u8]) {
    let mut done = 0;
    // SAFETY: a buffer and its length; the standard output, whatever it is.
    unsafe {
        WriteFile(
            GetStdHandle(-11i32 as u32),
            text.as_ptr(),
            text.len() as u32,
            &mut done,
            null_mut(),
        )
    };
}

/// A line of several pieces, written at once.
struct Line([u8; 160], usize);

impl Line {
    fn new() -> Line {
        Line([0; 160], 0)
    }

    fn text(mut self, text: &[u8]) -> Line {
        let n = text.len().min(self.0.len() - self.1);
        self.0[self.1..self.1 + n].copy_from_slice(&text[..n]);
        self.1 += n;
        self
    }

    fn number(self, mut n: u64) -> Line {
        let (mut digits, mut i) = ([0u8; 20], 20);
        loop {
            i -= 1;
            digits[i] = b'0' + (n % 10) as u8;
            n /= 10;
            if n == 0 {
                return self.text(&digits[i..]);
            }
        }
    }

    fn print(self) {
        let line = self.text(b"\r\n");
        print(&line.0[..line.1]);
    }
}

static FAILED: AtomicU32 = AtomicU32::new(0);

/// Whether `ok`; if not, says so with `error`.
fn check(what: &str, ok: bool, error: impl FnOnce() -> u32) -> bool {
    if !ok {
        let error = error();
        FAILED.fetch_add(1, Ordering::Relaxed);
        let line = Line::new().text(b"iobench: ").text(what.as_bytes()).text(b" failed: ");
        line.number(error.into()).print();
    }
    ok
}

fn last_error() -> u32 {
    // SAFETY: no arguments.
    unsafe { GetLastError() }
}

fn socket_error() -> u32 {
    // SAFETY: no arguments.
    unsafe { WSAGetLastError() as u32 }
}

fn now() -> i64 {
    let mut now = 0;
    // SAFETY: an out pointer.
    unsafe { QueryPerformanceCounter(&mut now) };
    now
}

/// Runs `op` until it is false, and says what one took if it never was.
fn bench(name: &str, n: u64, mut op: impl FnMut(u64) -> bool) {
    let start = now();
    if (0..n).all(&mut op) {
        report(name, now() - start, n);
    }
}

fn report(name: &str, ticks: i64, n: u64) {
    let mut per_second = 1;
    // SAFETY: an out pointer.
    unsafe { QueryPerformanceFrequency(&mut per_second) };
    let ns = ticks as u128 * 1_000_000_000 / per_second.max(1) as u128 / u128::from(n.max(1));
    let line = Line::new().text(b"bench: ").text(name.as_bytes()).text(b" ns_per_op ");
    line.number(ns as u64).print();
}

const KIB: usize = 1 << 10;
const MIB: usize = 1 << 20;
/// The large file's size.
const LARGE: usize = 64 * MIB;
const PIECE: usize = 64 * KIB;
/// How many files the directory has.
const MANY: u64 = 1000;

const GENERIC_READ: u32 = 0x8000_0000;
const GENERIC_WRITE: u32 = 0x4000_0000;
const CREATE_ALWAYS: u32 = 2;
const OPEN_EXISTING: u32 = 3;
const INVALID: Handle = usize::MAX as Handle;

static BUFFER: Buffer = Buffer(core::cell::UnsafeCell::new([0x5a; PIECE]));

#[repr(align(4096))]
struct Buffer(core::cell::UnsafeCell<[u8; PIECE]>);

// SAFETY: what is in it does not matter: several threads receive into it at
// a time, and nobody reads what came.
unsafe impl Sync for Buffer {}

fn buffer() -> *mut u8 {
    BUFFER.0.get().cast()
}

/// C:\Users\Public\iobench<name>, with `number` in the place of a `#`.
fn path(name: &str, number: u64) -> [u16; 64] {
    let line = Line::new().text(b"C:\\Users\\Public\\iobench");
    let line = match name.split_once('#') {
        Some((a, b)) => line.text(a.as_bytes()).number(number).text(b.as_bytes()),
        None => line.text(name.as_bytes()),
    };
    let mut wide = [0; 64];
    for (w, b) in wide.iter_mut().zip(&line.0[..line.1.min(63)]) {
        *w = u16::from(*b);
    }
    wide
}

fn open(name: &[u16; 64], access: u32, how: u32) -> Handle {
    // SAFETY: a terminated name, no other pointers.
    let h = unsafe { CreateFileW(name.as_ptr(), access, 7, null(), how, 0x80, null_mut()) };
    check("opening a file", h != INVALID, last_error);
    h
}

fn close(h: Handle) -> bool {
    // SAFETY: a handle, or one that is refused.
    unsafe { CloseHandle(h) != 0 }
}

fn write(h: Handle, len: usize) -> bool {
    let mut done = 0;
    // SAFETY: at most the buffer's length.
    let ok = unsafe { WriteFile(h, buffer(), len as u32, &mut done, null_mut()) } != 0;
    check("writing", ok && done as usize == len, last_error)
}

fn read(h: Handle, len: usize) -> bool {
    let mut done = 0;
    // SAFETY: at most the buffer's length.
    let ok = unsafe { ReadFile(h, buffer(), len as u32, &mut done, null_mut()) } != 0;
    check("reading", ok && done as usize == len, last_error)
}

fn delete(name: &[u16; 64]) -> bool {
    // SAFETY: a terminated name.
    check("deleting a file", unsafe { DeleteFileW(name.as_ptr()) } != 0, last_error)
}

/// Reads the large file from its start, `len` at a time.
fn read_large(name: &str, h: Handle, len: usize) {
    // SAFETY: a handle and no pointers.
    unsafe { SetFilePointerEx(h, 0, null_mut(), 0) };
    bench(name, (LARGE / len) as u64, |_| read(h, len));
}

fn files(keep: bool) {
    bench("file_create_write_4k_delete", 500, |i| {
        let name = path("-small#.dat", i);
        let h = open(&name, GENERIC_WRITE, CREATE_ALWAYS);
        h != INVALID && write(h, 4 * KIB) && close(h) && delete(&name)
    });
    let large = path(".dat", 0);
    let h = open(&large, GENERIC_READ | GENERIC_WRITE, CREATE_ALWAYS);
    if h == INVALID {
        return;
    }
    bench("file_write_64k", (LARGE / PIECE) as u64, |_| write(h, PIECE));
    // SAFETY: a file's handle.
    let flushed = unsafe { FlushFileBuffers(h) };
    check("writing it all to the disk", flushed != 0, last_error);
    read_large("file_read_64k", h, PIECE);
    read_large("file_read_4k", h, 4 * KIB);
    // SAFETY: a handle and no pointers.
    unsafe { SetFilePointerEx(h, 0, null_mut(), 0) };
    bench("file_write_4k_flush", 100, |_| {
        // SAFETY: a file's handle.
        write(h, 4 * KIB) && unsafe { FlushFileBuffers(h) } != 0
    });
    // SAFETY: a file's handle; the view is there until it is unmapped, and
    // is of the file's length.
    unsafe {
        let section = CreateFileMappingW(h, null(), 2, 0, 0, null());
        let view = MapViewOfFile(section, 4, 0, 0, 0);
        if check("mapping a file", !view.is_null(), last_error) {
            bench("file_mapped_page", (LARGE / 4096) as u64, |i| {
                view.add(i as usize * 4096).read_volatile();
                true
            });
            UnmapViewOfFile(view);
        }
        close(section);
    }
    close(h);
    bench("file_open_close", 2000, |_| {
        let h = open(&large, GENERIC_READ, OPEN_EXISTING);
        h != INVALID && close(h)
    });
    if !keep {
        delete(&large);
    }
    let folder = path("-many", 0);
    // SAFETY: a terminated name.
    unsafe { CreateDirectoryW(folder.as_ptr(), null()) };
    let all = (0..MANY).all(|i| {
        let h = open(&path("-many\\a file with a name#.txt", i), GENERIC_WRITE, CREATE_ALWAYS);
        h != INVALID && close(h)
    });
    if all {
        bench("directory_list_1000", 20, |_| {
            let mut data = FindData([0; 592]);
            // SAFETY: a terminated name, and a structure of the documented
            // size.
            let n = unsafe {
                let h = FindFirstFileW(path("-many\\*", 0).as_ptr(), &mut data);
                let mut n = u64::from(h != INVALID);
                while h != INVALID && FindNextFileW(h, &mut data) != 0 {
                    n += 1;
                }
                FindClose(h);
                n
            };
            // `.` and `..` as well.
            check("listing a directory", n == MANY + 2, || n as u32)
        });
    }
    for i in 0..MANY {
        delete(&path("-many\\a file with a name#.txt", i));
    }
    // SAFETY: a terminated name.
    unsafe { RemoveDirectoryW(folder.as_ptr()) };
}

/// Reads what `keep` left, for the first time since the boot.
fn cold() {
    let large = path(".dat", 0);
    let h = open(&large, GENERIC_READ, OPEN_EXISTING);
    if h != INVALID {
        read_large("file_read_cold_64k", h, PIECE);
        close(h);
        delete(&large);
    }
}

static PEER: AtomicU64 = AtomicU64::new(0);

/// A connection to the peer, told `command`.
fn ask(command: &[u8]) -> Option<Socket> {
    let peer = PEER.load(Ordering::Relaxed).to_le_bytes();
    let to = SockaddrIn {
        family: 2,
        port: [peer[4], peer[5]],
        address: [peer[0], peer[1], peer[2], peer[3]],
        zero: [0; 8],
    };
    // SAFETY: TCP over IPv4; an address of its size; a buffer and its length.
    unsafe {
        let s = socket(2, 1, 6);
        check("making a socket", s != usize::MAX, socket_error).then_some(())?;
        let on = 1;
        setsockopt(s, 6, 1, &on, 4);
        check("connecting", connect(s, &to, 16) == 0, socket_error).then_some(())?;
        let sent = send(s, command.as_ptr(), command.len() as i32, 0);
        check("sending", sent == command.len() as i32, socket_error).then_some(s)
    }
}

/// Receives until the peer closes: how much came.
fn receive_all(s: Socket) -> u64 {
    let mut all = 0;
    loop {
        // SAFETY: the buffer and its length.
        let n = unsafe { recv(s, buffer(), PIECE as i32, 0) };
        if !check("receiving", n >= 0, socket_error) || n == 0 {
            // SAFETY: a socket.
            unsafe { closesocket(s) };
            return all;
        }
        all += n as u64;
    }
}

/// How much goes each way over a connection, in MiB.
const AMOUNT: usize = 64;
/// How many connections at once.
const TOGETHER: usize = 8;

fn download(mib: usize) -> bool {
    let mut command = [b'd', 0, 0, 0, 0];
    command[1..].copy_from_slice(&(mib as u32).to_le_bytes());
    let Some(s) = ask(&command) else { return false };
    let came = receive_all(s);
    check("a download", came == (mib * MIB) as u64, || (came >> 10) as u32)
}

fn upload(mib: usize) -> bool {
    let Some(s) = ask(b"u") else { return false };
    let all = (0..mib * MIB / PIECE).all(|_| {
        let mut left = PIECE;
        while left > 0 {
            // SAFETY: what is left of the buffer.
            let n = unsafe { send(s, buffer().add(PIECE - left), left as i32, 0) };
            if !check("sending", n > 0, socket_error) {
                return false;
            }
            left -= n as usize;
        }
        true
    });
    let mut got = [0; 8];
    // SAFETY: a socket; a buffer and its length.
    let n = unsafe {
        shutdown(s, 1);
        let n = recv(s, got.as_mut_ptr(), 8, 0);
        closesocket(s);
        n
    };
    let there = u64::from_le_bytes(got);
    let whole = n == 8 && there == (mib * MIB) as u64;
    all && check("an upload", whole, || (there >> 10) as u32)
}

extern "system" fn download_part(_: usize) -> u32 {
    u32::from(download(AMOUNT / TOGETHER))
}

extern "system" fn upload_part(_: usize) -> u32 {
    u32::from(upload(AMOUNT / TOGETHER))
}

/// `part` on `TOGETHER` threads at once.
fn together(name: &str, part: extern "system" fn(usize) -> u32) {
    let start = now();
    // SAFETY: a function of the kind CreateThread takes; its handles.
    unsafe {
        let all: [Handle; TOGETHER] =
            core::array::from_fn(|i| CreateThread(null(), 0, part, i, 0, null_mut()));
        for h in all {
            WaitForSingleObject(h, u32::MAX);
            close(h);
        }
    }
    report(name, now() - start, (AMOUNT * MIB / PIECE) as u64);
}

fn network() {
    let mut data = [0; 64];
    // SAFETY: a buffer larger than WSADATA.
    let started = unsafe { WSAStartup(0x0202, &mut data) };
    if !check("WSAStartup", started == 0, || started as u32) {
        return;
    }
    bench("tcp_connect_close", 200, |_| ask(b"c").is_some_and(|s| receive_all(s) == 0));
    if let Some(s) = ask(b"e") {
        let mut byte = 7u8;
        bench("tcp_round_trip", 1000, |_| {
            // SAFETY: one byte each way.
            let ok = unsafe { send(s, &byte, 1, 0) == 1 && recv(s, &mut byte, 1, 0) == 1 };
            check("a round trip", ok, socket_error)
        });
        // SAFETY: a socket.
        unsafe { closesocket(s) };
    }
    let pieces = (AMOUNT * MIB / PIECE) as u64;
    let start = now();
    if download(AMOUNT) {
        report("tcp_receive_64k", now() - start, pieces);
    }
    let start = now();
    if upload(AMOUNT) {
        report("tcp_send_64k", now() - start, pieces);
    }
    together("tcp_receive_64k_of_8", download_part);
    together("tcp_send_64k_of_8", upload_part);
}

/// `a.b.c.d:port` as `PEER` keeps it.
fn address(word: &[u8]) -> Option<u64> {
    let (mut fields, mut n) = ([0u32; 5], 0);
    for &b in word {
        match b {
            b'0'..=b'9' => fields[n] = fields[n] * 10 + u32::from(b - b'0'),
            b'.' | b':' if n < 4 => n += 1,
            _ => return None,
        }
    }
    let port = (fields[4] as u16).to_be_bytes();
    let [a, b, c, d] = [0, 1, 2, 3].map(|i| fields[i] as u8);
    (n == 4).then(|| u64::from_le_bytes([a, b, c, d, port[0], port[1], 0, 0]))
}

#[unsafe(no_mangle)]
pub extern "C" fn mainCRTStartup() -> ! {
    // SAFETY: the command line ends with a zero.
    let line = unsafe {
        let p = GetCommandLineW();
        let len = (0..).find(|&i| *p.add(i) == 0).unwrap_or(0);
        core::slice::from_raw_parts(p, len)
    };
    let mut text = [0u8; 256];
    for (t, c) in text.iter_mut().zip(line) {
        *t = *c as u8;
    }
    let mut words = text[..line.len().min(256)].split(|b| *b == b' ').filter(|w| !w.is_empty());
    words.next();
    let (mut keep, mut first, mut peer) = (false, false, None);
    for word in words {
        match word {
            b"keep" => keep = true,
            b"cold" => first = true,
            other => peer = address(other).or(peer),
        }
    }
    if first {
        cold();
    }
    if let Some(peer) = peer {
        PEER.store(peer, Ordering::Relaxed);
        network();
    }
    files(keep);
    print(b"iobench: done\r\n");
    // SAFETY: ends the process.
    unsafe { ExitProcess(u32::from(FAILED.load(Ordering::Relaxed) != 0)) }
}
