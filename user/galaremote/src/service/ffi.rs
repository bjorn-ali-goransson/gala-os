//! The Windows calls galaremote.exe makes, as their SDK headers declare
//! them.

#![allow(clippy::upper_case_acronyms, dead_code)]

use core::ffi::c_void;

pub type Bool = i32;
pub type Handle = *mut c_void;
pub type Socket = usize;

pub const INVALID_SOCKET: Socket = usize::MAX;
pub const INVALID_HANDLE: Handle = usize::MAX as Handle;

#[cfg_attr(
    target_arch = "x86",
    link(name = "kernel32", kind = "raw-dylib", import_name_type = "undecorated")
)]
#[cfg_attr(not(target_arch = "x86"), link(name = "kernel32", kind = "raw-dylib"))]
unsafe extern "system" {
    pub fn GetStdHandle(which: u32) -> Handle;
    pub fn WriteFile(
        h: Handle,
        buf: *const u8,
        len: u32,
        written: *mut u32,
        ov: *mut c_void,
    ) -> Bool;
    pub fn ReadFile(h: Handle, buf: *mut u8, len: u32, read: *mut u32, ov: *mut c_void) -> Bool;
    pub fn FlushFileBuffers(h: Handle) -> Bool;
    pub fn CreateFileW(
        name: *const u16,
        access: u32,
        share: u32,
        sa: *const SecurityAttributes,
        disposition: u32,
        flags: u32,
        template: Handle,
    ) -> Handle;
    pub fn GetFileSize(h: Handle, high: *mut u32) -> u32;
    pub fn CreateDirectoryW(path: *const u16, sa: *const SecurityAttributes) -> Bool;
    pub fn CloseHandle(h: Handle) -> Bool;
    pub fn ExitProcess(code: u32) -> !;
    pub fn GetLastError() -> u32;
    pub fn GetTickCount64() -> u64;
    pub fn GetCurrentProcessId() -> u32;
    pub fn ProcessIdToSessionId(pid: u32, session: *mut u32) -> Bool;
    pub fn GetComputerNameW(name: *mut u16, size: *mut u32) -> Bool;
    pub fn GetSystemTime(time: *mut [u16; 8]);
    pub fn LocalFree(p: *mut c_void) -> *mut c_void;
    pub fn GetCommandLineW() -> *const u16;
    pub fn GetConsoleMode(h: Handle, mode: *mut u32) -> Bool;
    pub fn SetConsoleMode(h: Handle, mode: u32) -> Bool;
    pub fn GetNumberOfConsoleInputEvents(h: Handle, count: *mut u32) -> Bool;
    pub fn ReadConsoleInputW(
        h: Handle,
        records: *mut InputRecord,
        len: u32,
        read: *mut u32,
    ) -> Bool;
    pub fn SetConsoleCtrlHandler(
        handler: Option<unsafe extern "system" fn(u32) -> Bool>,
        add: Bool,
    ) -> Bool;
    pub fn SetConsoleTitleW(title: *const u16) -> Bool;
}

#[cfg_attr(
    target_arch = "x86",
    link(name = "advapi32", kind = "raw-dylib", import_name_type = "undecorated")
)]
#[cfg_attr(not(target_arch = "x86"), link(name = "advapi32", kind = "raw-dylib"))]
unsafe extern "system" {
    pub fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
        text: *const u16,
        revision: u32,
        descriptor: *mut *mut c_void,
        size: *mut u32,
    ) -> Bool;
}

#[cfg_attr(
    target_arch = "x86",
    link(name = "bcrypt", kind = "raw-dylib", import_name_type = "undecorated")
)]
#[cfg_attr(not(target_arch = "x86"), link(name = "bcrypt", kind = "raw-dylib"))]
unsafe extern "system" {
    pub fn BCryptGenRandom(alg: usize, buf: *mut u8, len: u32, flags: u32) -> u32;
}

#[cfg_attr(
    target_arch = "x86",
    link(name = "iphlpapi", kind = "raw-dylib", import_name_type = "undecorated")
)]
#[cfg_attr(not(target_arch = "x86"), link(name = "iphlpapi", kind = "raw-dylib"))]
unsafe extern "system" {
    pub fn GetAdaptersInfo(info: *mut u8, size: *mut u32) -> u32;
}

#[cfg_attr(
    target_arch = "x86",
    link(name = "ws2_32", kind = "raw-dylib", import_name_type = "undecorated")
)]
#[cfg_attr(not(target_arch = "x86"), link(name = "ws2_32", kind = "raw-dylib"))]
unsafe extern "system" {
    pub fn WSAStartup(version: u16, data: *mut WsaData) -> i32;
    pub fn WSAGetLastError() -> i32;
    pub fn socket(af: i32, kind: i32, protocol: i32) -> Socket;
    pub fn bind(s: Socket, addr: *const SockaddrIn, len: i32) -> i32;
    pub fn connect(s: Socket, addr: *const SockaddrIn, len: i32) -> i32;
    pub fn getsockname(s: Socket, addr: *mut SockaddrIn, len: *mut i32) -> i32;
    pub fn send(s: Socket, buf: *const u8, len: i32, flags: i32) -> i32;
    pub fn recv(s: Socket, buf: *mut u8, len: i32, flags: i32) -> i32;
    pub fn sendto(
        s: Socket,
        buf: *const u8,
        len: i32,
        flags: i32,
        to: *const SockaddrIn,
        tolen: i32,
    ) -> i32;
    pub fn recvfrom(
        s: Socket,
        buf: *mut u8,
        len: i32,
        flags: i32,
        from: *mut SockaddrIn,
        fromlen: *mut i32,
    ) -> i32;
    pub fn WSAPoll(fds: *mut PollFd, count: u32, timeout: i32) -> i32;
    pub fn closesocket(s: Socket) -> i32;
    pub fn setsockopt(s: Socket, level: i32, name: i32, value: *const u8, len: i32) -> i32;
    pub fn ioctlsocket(s: Socket, cmd: i32, arg: *mut u32) -> i32;
}

// The C runtime's memory functions, which the compiler's code calls:
// ntdll's (as gala.exe and rdpsrv.exe take them).
#[allow(dead_code)]
#[cfg_attr(
    target_arch = "x86",
    link(name = "ntdll", kind = "raw-dylib", import_name_type = "undecorated")
)]
#[cfg_attr(not(target_arch = "x86"), link(name = "ntdll", kind = "raw-dylib"))]
unsafe extern "C" {
    fn memcpy(dst: *mut u8, src: *const u8, n: usize) -> *mut u8;
    fn memmove(dst: *mut u8, src: *const u8, n: usize) -> *mut u8;
    fn __chkstk();
    fn memset(dst: *mut u8, value: i32, n: usize) -> *mut u8;
    fn memcmp(a: *const u8, b: *const u8, n: usize) -> i32;
    fn strlen(s: *const u8) -> usize;
}

#[unsafe(no_mangle)]
pub static _fltused: i32 = 0;

/// The unwind tables of `alloc` name it; this program aborts on panic, so
/// nothing unwinds to it.
#[unsafe(no_mangle)]
pub extern "C" fn __CxxFrameHandler3() -> ! {
    // SAFETY: ends the process.
    unsafe { ExitProcess(0xdeac) }
}

#[repr(C)]
pub struct SecurityAttributes {
    pub length: u32,
    pub descriptor: *mut c_void,
    pub inherit: Bool,
}

#[repr(C)]
pub struct WsaData {
    pub version: u16,
    pub high_version: u16,
    pub max_sockets: u16,
    pub max_udp_dg: u16,
    pub vendor_info: *mut u8,
    pub description: [u8; 257],
    pub system_status: [u8; 129],
}

#[repr(C)]
pub struct PollFd {
    pub fd: Socket,
    pub events: i16,
    pub revents: i16,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct SockaddrIn {
    pub family: u16,
    pub port: u16,
    pub addr: [u8; 4],
    pub zero: [u8; 8],
}

impl SockaddrIn {
    pub fn new(addr: [u8; 4], port: u16) -> SockaddrIn {
        SockaddrIn { family: AF_INET as u16, port: port.to_be(), addr, zero: [0; 8] }
    }
}

/// INPUT_RECORD with its KEY_EVENT_RECORD (the only kind read).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct InputRecord {
    pub kind: u16,
    pub _pad: u16,
    pub key_down: Bool,
    pub repeat: u16,
    pub vk: u16,
    pub scan: u16,
    pub ch: u16,
    pub state: u32,
}

pub const STD_INPUT: u32 = -10i32 as u32;
pub const STD_OUTPUT: u32 = -11i32 as u32;
pub const KEY_EVENT: u16 = 1;
pub const ENABLE_PROCESSED_INPUT: u32 = 1;
pub const ENABLE_VIRTUAL_TERMINAL_PROCESSING: u32 = 4;
pub const AF_INET: i32 = 2;
pub const SOCK_STREAM: i32 = 1;
pub const SOCK_DGRAM: i32 = 2;
pub const IPPROTO_UDP: i32 = 17;
pub const IPPROTO_TCP: i32 = 6;
pub const POLLRDNORM: i16 = 0x100;
pub const POLLWRNORM: i16 = 0x10;
pub const POLLERR: i16 = 1;
pub const POLLHUP: i16 = 2;
pub const FIONBIO: i32 = 0x8004_667e_u32 as i32;
pub const WSAEWOULDBLOCK: i32 = 10035;
pub const WSAECONNRESET: i32 = 10054;
pub const SOL_SOCKET: i32 = 0xffff;
pub const SO_RCVBUF: i32 = 0x1002;
pub const SO_SNDBUF: i32 = 0x1001;
pub const TCP_NODELAY: i32 = 1;
pub const GENERIC_READ: u32 = 0x8000_0000;
pub const GENERIC_WRITE: u32 = 0x4000_0000;
pub const FILE_SHARE_READ: u32 = 1;
pub const CREATE_NEW: u32 = 1;
pub const CREATE_ALWAYS: u32 = 2;
pub const OPEN_EXISTING: u32 = 3;
pub const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 2;
pub const ERROR_BUFFER_OVERFLOW: u32 = 111;
