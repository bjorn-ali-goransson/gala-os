//! A serial port as a program reaches it through kernel32 (ROADMAP SER
//! step 1; ARCHITECTURE "Serial ports"): the ports listed in
//! `HKLM\HARDWARE\DEVICEMAP\SERIALCOMM` (what .NET's
//! SerialPort.GetPortNames reads), CreateFileW on `\\.\COMn`, the line's
//! settings (GetCommState, SetCommState), the timeouts and ReadFile and
//! WriteFile under them, SetupComm, PurgeComm, ClearCommError,
//! EscapeCommFunction, GetCommModemStatus and SetCommMask, GetCommMask and
//! WaitCommEvent.
//!
//! The arguments: the port's name (default `COM2`), `loopback` when the
//! port's transmit line is wired to its own receive line (a USB serial
//! adapter with TX and RX jumpered, to run this on a Windows PC), and
//! `hotplug` when the port is a USB adapter that is unplugged and plugged
//! in again while the test runs (ROADMAP SER steps 2 and 3). Without
//! `loopback` the far end is xtask's peer, which answers each line it
//! receives with the same line in upper case, so an answer proves both
//! directions; with it, a line comes back as it was sent. The peer is on
//! QEMU's second UART in the `serial_test` scenario and on QEMU's
//! `usb-serial` (an FTDI FT232, `COM3`) in `usb_serial`.
//!
//! With `hotplug`, once the checks below have passed with the port open,
//! the test prints `serial_test: unplugging COM3` (xtask then takes the
//! device away through the QEMU monitor) and expects, from Microsoft's
//! documentation and from what programs see on Windows when a USB
//! adapter is pulled:
//!
//! - ClearCommError on the open handle starts failing once the device is
//!   gone (gala's error is ERROR_BAD_COMMAND, see ROADMAP SER), and a
//!   ReadFile fails too; the handle still closes.
//! - The port leaves SERIALCOMM and `\\.\COM3` no longer opens
//!   (ERROR_FILE_NOT_FOUND).
//!
//! Then it prints `serial_test: COM3 gone; plugging it back` (xtask puts
//! the device back) and expects the port under the same name within 30
//! s, listed in SERIALCOMM again, and a line to go both ways through it.
//!
//! Expected results are Microsoft's documentation of each function and of
//! COMMTIMEOUTS, DCB and COMSTAT:
//!
//! - SERIALCOMM holds one REG_SZ value per port, its data the port's name
//!   (`\Device\Serial1` = `COM2` on a PC's second UART); the port named
//!   on the command line is one of them.
//! - `\\.\COM99` (no such port) fails with ERROR_FILE_NOT_FOUND.
//! - The port opens with share mode 0 (exclusive) and OPEN_EXISTING, and
//!   a second open while it is open fails with ERROR_ACCESS_DENIED
//!   ("must be opened for exclusive access"); GetFileType says
//!   FILE_TYPE_CHAR.
//! - SetupComm(4096, 4096) succeeds. Settings set with SetCommState read
//!   back with GetCommState as they were set: 9600 baud, 7 data bits, even
//!   parity, two stop bits, then 115200 8N1 with DTR and RTS on and no
//!   flow control (the DCB's defaults after open are the driver's and are
//!   only printed). SetCommTimeouts' values read back with
//!   GetCommTimeouts.
//! - A line written comes back (the peer's answer or the loopback) within
//!   the total timeout, whole.
//! - With nothing to read, a read with only ReadTotalTimeoutConstant (200
//!   ms) returns TRUE with 0 bytes once it has passed; with
//!   ReadIntervalTimeout MAXDWORD and both total values 0 ("return
//!   immediately with the bytes that have already been received") it
//!   returns TRUE with 0 bytes at once.
//! - With ReadIntervalTimeout 100 ms and a total timeout of 5 s, a read
//!   for more than arrives returns what arrived once 100 ms passed after
//!   the last byte, well before the total.
//! - ClearCommError's COMSTAT counts the bytes waiting (cbInQue) and
//!   reports no error; PurgeComm(PURGE_RXCLEAR) empties the input.
//! - EscapeCommFunction CLRDTR, SETDTR, CLRRTS, SETRTS succeed;
//!   GetCommModemStatus succeeds (its lines are the far end's, printed).
//! - SetCommMask(EV_RXCHAR) reads back with GetCommMask, and
//!   WaitCommEvent returns EV_RXCHAR once a byte arrives.
//! - Closed, the port opens again.
//!
//! Then the port opened for overlapped I/O (FILE_FLAG_OVERLAPPED), from
//! the documentation of ReadFile, WriteFile, WaitCommEvent,
//! GetOverlappedResult, SetCommMask, PurgeComm, CancelIoEx, CancelIo
//! and GetQueuedCompletionStatus:
//!
//! - A read with nothing received yet does not complete in its call:
//!   ReadFile returns FALSE with ERROR_IO_PENDING, GetOverlappedResult
//!   without waiting fails with ERROR_IO_INCOMPLETE and the OVERLAPPED's
//!   event is not signaled. Once the answer to a line written comes, it
//!   completes: GetOverlappedResult returns TRUE with its bytes, the
//!   event is signaled. A write completes at once or later (either is
//!   documented), with all its bytes.
//! - WaitCommEvent with nothing received pends (ERROR_IO_PENDING) and
//!   completes with EV_RXCHAR once a byte comes.
//! - SetCommMask while a WaitCommEvent pends: "WaitCommEvent returns
//!   immediately" with the mask set to zero.
//! - CancelIoEx ends a pending read: GetOverlappedResult fails with
//!   ERROR_OPERATION_ABORTED; a second CancelIoEx finds nothing
//!   (ERROR_NOT_FOUND).
//! - A read cancelled after it took bytes keeps them: IRP_MJ_READ
//!   (Serial) sets the Information member "to the number of bytes
//!   transferred to the client's read buffer" whatever the status, so
//!   GetOverlappedResult fails with ERROR_OPERATION_ABORTED and counts
//!   the bytes, which are in the buffer, and the queue no longer has
//!   them (a read for more than is queued takes what is there and pends
//!   for the rest).
//! - PurgeComm(PURGE_RXABORT) "terminates all outstanding overlapped
//!   read operations": ERROR_OPERATION_ABORTED.
//! - A pending read with only a 200 ms total timeout completes TRUE
//!   with 0 bytes once it has passed.
//! - With the handle on a completion port, a read that pended posts a
//!   packet with the port's key, the OVERLAPPED and its bytes; a
//!   WaitCommEvent that CancelIo ends posts one that
//!   GetQueuedCompletionStatus reports as failed with
//!   ERROR_OPERATION_ABORTED.
//!
//! Prints `serial_test: ok` and exits with 0, or prints `serial_test:
//! check N got X (line L)` and exits with N.

#![no_std]
#![no_main]

use core::ffi::c_void;
use core::ptr::null_mut;

use ntrt as _;

const NAME: &str = "serial_test";

type Handle = *mut c_void;
type Bool = i32;

#[link(name = "kernel32", kind = "raw-dylib")]
unsafe extern "system" {
    fn GetStdHandle(which: u32) -> Handle;
    fn WriteFile(h: Handle, buf: *const u8, len: u32, written: *mut u32, ov: usize) -> Bool;
    fn ReadFile(h: Handle, buf: *mut u8, len: u32, read: *mut u32, ov: usize) -> Bool;
    fn ExitProcess(code: u32) -> !;
    fn GetLastError() -> u32;
    fn SetLastError(e: u32);
    fn GetCommandLineW() -> *const u16;
    fn GetTickCount64() -> u64;
    fn Sleep(ms: u32);
    fn CloseHandle(h: Handle) -> Bool;
    fn GetFileType(h: Handle) -> u32;
    fn CreateFileW(
        name: *const u16,
        access: u32,
        share: u32,
        security: *mut c_void,
        disposition: u32,
        flags: u32,
        template: Handle,
    ) -> Handle;
    fn SetupComm(h: Handle, in_queue: u32, out_queue: u32) -> Bool;
    fn GetCommState(h: Handle, dcb: *mut Dcb) -> Bool;
    fn SetCommState(h: Handle, dcb: *const Dcb) -> Bool;
    fn GetCommTimeouts(h: Handle, t: *mut [u32; 5]) -> Bool;
    fn SetCommTimeouts(h: Handle, t: *const [u32; 5]) -> Bool;
    fn PurgeComm(h: Handle, flags: u32) -> Bool;
    fn ClearCommError(h: Handle, errors: *mut u32, stat: *mut [u32; 3]) -> Bool;
    fn EscapeCommFunction(h: Handle, function: u32) -> Bool;
    fn GetCommModemStatus(h: Handle, status: *mut u32) -> Bool;
    fn SetCommMask(h: Handle, mask: u32) -> Bool;
    fn GetCommMask(h: Handle, mask: *mut u32) -> Bool;
    fn WaitCommEvent(h: Handle, mask: *mut u32, ov: usize) -> Bool;
    fn GetOverlappedResult(h: Handle, ov: *mut Overlapped, bytes: *mut u32, wait: Bool) -> Bool;
    fn CreateEventW(attrs: *mut c_void, manual: Bool, initial: Bool, name: *const u16) -> Handle;
    fn ResetEvent(h: Handle) -> Bool;
    fn WaitForSingleObject(h: Handle, ms: u32) -> u32;
    fn CancelIoEx(h: Handle, ov: *mut Overlapped) -> Bool;
    fn CancelIo(h: Handle) -> Bool;
    fn CreateIoCompletionPort(file: Handle, port: Handle, key: usize, threads: u32) -> Handle;
    fn GetQueuedCompletionStatus(
        port: Handle,
        bytes: *mut u32,
        key: *mut usize,
        ov: *mut *mut Overlapped,
        ms: u32,
    ) -> Bool;
}

/// OVERLAPPED (minwinbase.h): Internal, InternalHigh, the offset, hEvent.
#[repr(C)]
struct Overlapped {
    internal: usize,
    internal_high: usize,
    offset: u64,
    event: Handle,
}

impl Overlapped {
    fn with(event: Handle) -> Overlapped {
        Overlapped { internal: 0, internal_high: 0, offset: 0, event }
    }
}

#[link(name = "advapi32", kind = "raw-dylib")]
unsafe extern "system" {
    fn RegOpenKeyExW(key: usize, sub: *const u16, options: u32, sam: u32, out: *mut usize) -> u32;
    fn RegEnumValueW(
        key: usize,
        index: u32,
        name: *mut u16,
        name_len: *mut u32,
        reserved: *mut u32,
        kind: *mut u32,
        data: *mut u8,
        data_len: *mut u32,
    ) -> u32;
    fn RegCloseKey(key: usize) -> u32;
    fn RegQueryValueExW(
        key: usize,
        name: *const u16,
        reserved: *mut u32,
        kind: *mut u32,
        data: *mut u8,
        len: *mut u32,
    ) -> u32;
}

/// A GUID as its sixteen bytes in memory order.
type Guid = [u8; 16];

/// SP_DEVINFO_DATA and SP_DEVICE_INTERFACE_DATA (the same shape: cbSize,
/// a GUID, a DWORD, a ULONG_PTR).
#[repr(C)]
#[derive(Clone, Copy)]
struct DevInfo {
    size: u32,
    guid: Guid,
    word: u32,
    reserved: usize,
}

impl DevInfo {
    fn new() -> DevInfo {
        DevInfo {
            size: core::mem::size_of::<DevInfo>() as u32,
            guid: [0; 16],
            word: 0,
            reserved: 0,
        }
    }
}

#[link(name = "setupapi", kind = "raw-dylib")]
unsafe extern "system" {
    fn SetupDiClassGuidsFromNameW(
        name: *const u16,
        guids: *mut Guid,
        size: u32,
        required: *mut u32,
    ) -> Bool;
    fn SetupDiGetClassDevsW(
        class: *const Guid,
        enumerator: *const u16,
        parent: usize,
        flags: u32,
    ) -> usize;
    fn SetupDiEnumDeviceInfo(set: usize, index: u32, data: *mut DevInfo) -> Bool;
    fn SetupDiEnumDeviceInterfaces(
        set: usize,
        device: *mut DevInfo,
        class: *const Guid,
        index: u32,
        data: *mut DevInfo,
    ) -> Bool;
    fn SetupDiGetDeviceInterfaceDetailW(
        set: usize,
        interface: *mut DevInfo,
        detail: *mut u8,
        size: u32,
        required: *mut u32,
        device: *mut DevInfo,
    ) -> Bool;
    fn SetupDiOpenDevRegKey(
        set: usize,
        device: *mut DevInfo,
        scope: u32,
        profile: u32,
        kind: u32,
        access: u32,
    ) -> usize;
    fn SetupDiGetDeviceRegistryPropertyW(
        set: usize,
        device: *mut DevInfo,
        property: u32,
        kind: *mut u32,
        buffer: *mut u8,
        size: u32,
        required: *mut u32,
    ) -> Bool;
    fn SetupDiGetDeviceInstanceIdW(
        set: usize,
        device: *mut DevInfo,
        id: *mut u16,
        size: u32,
        required: *mut u32,
    ) -> Bool;
    fn SetupDiDestroyDeviceInfoList(set: usize) -> Bool;
}

/// GUID_DEVCLASS_PORTS {4d36e978-e325-11ce-bfc1-08002be10318} (devguid.h)
/// and GUID_DEVINTERFACE_COMPORT {86e0d1e0-8089-11d0-9ce4-08003e301f73}
/// (ntddser.h), in memory order.
const GUID_DEVCLASS_PORTS: Guid = [
    0x78, 0xe9, 0x36, 0x4d, 0x25, 0xe3, 0xce, 0x11, 0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18,
];
const GUID_DEVINTERFACE_COMPORT: Guid = [
    0xe0, 0xd1, 0xe0, 0x86, 0x89, 0x80, 0xd0, 0x11, 0x9c, 0xe4, 0x08, 0x00, 0x3e, 0x30, 0x1f, 0x73,
];
const DIGCF_PRESENT: u32 = 0x2;
const DIGCF_DEVICEINTERFACE: u32 = 0x10;
const DICS_FLAG_GLOBAL: u32 = 1;
const DIREG_DEV: u32 = 1;
const SPDRP_HARDWAREID: u32 = 0x01;
const SPDRP_MFG: u32 = 0x0b;
const SPDRP_FRIENDLYNAME: u32 = 0x0c;
const SPDRP_LOCATION_INFORMATION: u32 = 0x0d;
const REG_MULTI_SZ: u32 = 7;

/// DCB (winbase.h): 28 bytes; `flags` holds the bit fields (fBinary bit
/// 0, fParity 1, fOutxCtsFlow 2, fOutxDsrFlow 3, fDtrControl 4-5,
/// fDsrSensitivity 6, fTXContinueOnXoff 7, fOutX 8, fInX 9, fErrorChar
/// 10, fNull 11, fRtsControl 12-13, fAbortOnError 14).
#[repr(C)]
#[derive(Clone, Copy)]
struct Dcb {
    length: u32,
    baud: u32,
    flags: u32,
    reserved: u16,
    xon_lim: u16,
    xoff_lim: u16,
    byte_size: u8,
    parity: u8,
    stop_bits: u8,
    xon_char: u8,
    xoff_char: u8,
    error_char: u8,
    eof_char: u8,
    evt_char: u8,
    reserved1: u16,
}

const _: () = assert!(core::mem::size_of::<Dcb>() == 28);

impl Dcb {
    fn field(&self, shift: u32, bits: u32) -> u32 {
        (self.flags >> shift) & ((1 << bits) - 1)
    }
}

const HKEY_LOCAL_MACHINE: usize = 0x8000_0002u32 as i32 as isize as usize;
const KEY_READ: u32 = 0x2_0019;
const REG_SZ: u32 = 1;

const GENERIC_READ: u32 = 0x8000_0000;
const GENERIC_WRITE: u32 = 0x4000_0000;
const OPEN_EXISTING: u32 = 3;
const INVALID_HANDLE_VALUE: Handle = usize::MAX as Handle;
const FILE_TYPE_CHAR: u32 = 2;

const ERROR_FILE_NOT_FOUND: u32 = 2;
const ERROR_ACCESS_DENIED: u32 = 5;
const ERROR_OPERATION_ABORTED: u32 = 995;
const ERROR_IO_INCOMPLETE: u32 = 996;
const ERROR_IO_PENDING: u32 = 997;
const ERROR_NOT_FOUND: u32 = 1168;
const FILE_FLAG_OVERLAPPED: u32 = 0x4000_0000;
const WAIT_TIMEOUT: u32 = 258;
const PURGE_RXABORT: u32 = 2;

const NOPARITY: u8 = 0;
const EVENPARITY: u8 = 2;
const ONESTOPBIT: u8 = 0;
const TWOSTOPBITS: u8 = 2;
const DTR_CONTROL_ENABLE: u32 = 1;
const RTS_CONTROL_ENABLE: u32 = 1;

const PURGE_TXCLEAR: u32 = 4;
const PURGE_RXCLEAR: u32 = 8;
const SETRTS: u32 = 3;
const CLRRTS: u32 = 4;
const SETDTR: u32 = 5;
const CLRDTR: u32 = 6;
const EV_RXCHAR: u32 = 1;
const MAXDWORD: u32 = u32::MAX;

fn print(text: &[u8]) {
    let mut written = 0;
    // SAFETY: valid arguments.
    unsafe {
        WriteFile(GetStdHandle(-11i32 as u32), text.as_ptr(), text.len() as u32, &mut written, 0)
    };
}

struct Line {
    buf: [u8; 240],
    n: usize,
}

impl Line {
    fn new() -> Self {
        Self { buf: [0; 240], n: 0 }
    }

    fn s(mut self, s: &[u8]) -> Self {
        for &b in s {
            if self.n < self.buf.len() {
                self.buf[self.n] = b;
                self.n += 1;
            }
        }
        self
    }

    /// UTF-16 text (ASCII shown, anything else as `?`).
    fn w(self, s: &[u16]) -> Self {
        let mut line = self;
        for &c in s {
            line = line.s(&[if c < 0x80 { c as u8 } else { b'?' }]);
        }
        line
    }

    /// Bytes, the unprintable ones as `\xNN`.
    fn bytes(self, s: &[u8]) -> Self {
        let mut line = self;
        for &b in s {
            if (0x20..0x7f).contains(&b) {
                line = line.s(&[b]);
            } else {
                let hex = b"0123456789abcdef";
                line = line.s(&[b'\\', b'x', hex[usize::from(b >> 4)], hex[usize::from(b & 15)]]);
            }
        }
        line
    }

    fn dec(self, v: u64) -> Self {
        let mut d = [0u8; 20];
        let mut i = d.len();
        let mut v = v;
        loop {
            i -= 1;
            d[i] = b'0' + (v % 10) as u8;
            v /= 10;
            if v == 0 {
                break;
            }
        }
        self.s(&d[i..])
    }

    fn hex(self, v: u64) -> Self {
        let mut d = [0u8; 18];
        d[0] = b'0';
        d[1] = b'x';
        for i in 0..16 {
            d[2 + i] = b"0123456789abcdef"[((v >> (60 - 4 * i)) & 0xf) as usize];
        }
        self.s(&d)
    }

    fn print(self) {
        let line = self.s(b"\r\n");
        print(&line.buf[..line.n]);
    }
}

/// An `info` line: what the machine answered, for the record.
fn info() -> Line {
    Line::new().s(NAME.as_bytes()).s(b": info ")
}

struct Checks(u32);

impl Checks {
    #[track_caller]
    fn ok(&mut self, cond: bool, got: u64) -> Result<(), u32> {
        self.0 += 1;
        if cond {
            return Ok(());
        }
        Line::new()
            .s(NAME.as_bytes())
            .s(b": check ")
            .dec(u64::from(self.0))
            .s(b" got ")
            .hex(got)
            .s(b" (line ")
            .dec(u64::from(core::panic::Location::caller().line()))
            .s(b")")
            .print();
        Err(self.0)
    }

    #[track_caller]
    fn eq(&mut self, got: u64, want: u64) -> Result<(), u32> {
        self.ok(got == want, got)
    }

    /// A call that returned TRUE (else the last error is the value).
    #[track_caller]
    fn call(&mut self, r: Bool) -> Result<(), u32> {
        // SAFETY: plain call.
        let e = unsafe { GetLastError() };
        self.ok(r != 0, u64::from(e))
    }

    /// A call that returned `ret` (0: failed) with last error `error`.
    #[track_caller]
    fn fails(&mut self, ret: u64, error: u32) -> Result<(), u32> {
        // SAFETY: plain call.
        let e = unsafe { GetLastError() };
        self.ok(ret == 0 && e == error, if ret == 0 { u64::from(e) } else { ret })
    }
}

/// An ASCII string as NUL-terminated UTF-16.
fn w(s: &[u8]) -> [u16; 64] {
    let mut out = [0u16; 64];
    for (o, &b) in out.iter_mut().zip(s) {
        *o = u16::from(b);
    }
    out
}

/// The command line's words after the program's own (at most 4, each at
/// most 31 characters).
struct Args {
    words: [[u8; 32]; 4],
    lens: [usize; 4],
    count: usize,
}

impl Args {
    fn get() -> Args {
        let mut args = Args { words: [[0; 32]; 4], lens: [0; 4], count: 0 };
        // SAFETY: the process's command line, NUL-terminated.
        let line = unsafe {
            let p = GetCommandLineW();
            let mut n = 0;
            while *p.add(n) != 0 {
                n += 1;
            }
            core::slice::from_raw_parts(p, n)
        };
        let mut word = 0usize;
        let mut in_word = false;
        let mut quoted = false;
        for &c in line {
            let separator = !quoted && (c == u16::from(b' ') || c == u16::from(b'\t'));
            if c == u16::from(b'"') {
                quoted = !quoted;
                continue;
            }
            if separator {
                if in_word {
                    word += 1;
                    in_word = false;
                }
                continue;
            }
            in_word = true;
            // Word 0 is the program.
            if (1..=4).contains(&word) && args.lens[word - 1] < 31 {
                args.words[word - 1][args.lens[word - 1]] = c as u8;
                args.lens[word - 1] += 1;
                args.count = args.count.max(word);
            }
        }
        args
    }

    fn word(&self, i: usize) -> &[u8] {
        &self.words[i][..self.lens[i]]
    }
}

/// What the command line asks: the port to open (`COMn`), whether it
/// is wired to itself (`loopback`), and whether it is a USB adapter
/// that is unplugged and plugged in again while open (`hotplug`).
struct Mode {
    port: [u8; 32],
    len: usize,
    loopback: bool,
    hotplug: bool,
}

fn mode() -> Mode {
    let args = Args::get();
    let mut m = Mode { port: [0; 32], len: 4, loopback: false, hotplug: false };
    m.port[..4].copy_from_slice(b"COM2");
    for i in 0..args.count {
        let word = args.word(i);
        if word.eq_ignore_ascii_case(b"loopback") {
            m.loopback = true;
        } else if word.eq_ignore_ascii_case(b"hotplug") {
            m.hotplug = true;
        } else if !word.is_empty() {
            m.port = [0; 32];
            m.port[..word.len()].copy_from_slice(word);
            m.len = word.len();
        }
    }
    m
}

/// `\\.\` followed by `name`, NUL-terminated.
fn device_path(name: &[u8]) -> [u16; 64] {
    let mut path = [0u8; 40];
    path[..4].copy_from_slice(b"\\\\.\\");
    let n = name.len().min(path.len() - 5);
    path[4..4 + n].copy_from_slice(&name[..n]);
    w(&path[..4 + n])
}

fn open(name: &[u8]) -> Handle {
    open_with(name, 0)
}

fn open_with(name: &[u8], flags: u32) -> Handle {
    let path = device_path(name);
    // SAFETY: a NUL-terminated path; no template.
    unsafe {
        SetLastError(0);
        CreateFileW(
            path.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            0,
            null_mut(),
            OPEN_EXISTING,
            flags,
            null_mut(),
        )
    }
}

/// SERIALCOMM's values: each printed; whether one names `port`.
fn list_ports(c: &mut Checks, port: &[u8]) -> Result<(), u32> {
    let found = serialcomm_lists(c, port)?;
    if !found {
        Line::new().s(NAME.as_bytes()).s(b": ").bytes(port).s(b" is not in SERIALCOMM").print();
    }
    c.ok(found, 0)
}

/// Whether one of SERIALCOMM's values (each printed) names `port`.
fn serialcomm_lists(c: &mut Checks, port: &[u8]) -> Result<bool, u32> {
    let path = w(b"HARDWARE\\DEVICEMAP\\SERIALCOMM");
    let mut key = 0usize;
    // SAFETY: a NUL-terminated name and an output.
    let r = unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, path.as_ptr(), 0, KEY_READ, &mut key) };
    if r != 0 {
        Line::new()
            .s(NAME.as_bytes())
            .s(b": HKLM\\HARDWARE\\DEVICEMAP\\SERIALCOMM cannot be opened: the machine has no serial port")
            .print();
    }
    c.eq(u64::from(r), 0)?;
    let mut found = false;
    let mut index = 0;
    loop {
        let (mut name, mut data) = ([0u16; 128], [0u8; 128]);
        let (mut name_len, mut data_len, mut kind) = (name.len() as u32, data.len() as u32, 0u32);
        // SAFETY: buffers of the lengths given.
        let r = unsafe {
            RegEnumValueW(
                key,
                index,
                name.as_mut_ptr(),
                &mut name_len,
                null_mut(),
                &mut kind,
                data.as_mut_ptr(),
                &mut data_len,
            )
        };
        if r != 0 {
            // ERROR_NO_MORE_ITEMS
            c.eq(u64::from(r), 259)?;
            break;
        }
        c.eq(u64::from(kind), u64::from(REG_SZ))?;
        // The data: UTF-16 with its NUL.
        let units = (data_len as usize / 2).min(64);
        let mut text = [0u16; 64];
        for (i, t) in text.iter_mut().enumerate().take(units) {
            *t = u16::from_le_bytes([data[2 * i], data[2 * i + 1]]);
        }
        let text_len = text[..units].iter().position(|&u| u == 0).unwrap_or(units);
        info()
            .s(b"SERIALCOMM ")
            .w(&name[..name_len as usize])
            .s(b" = ")
            .w(&text[..text_len])
            .print();
        if text_len == port.len()
            && text[..text_len]
                .iter()
                .zip(port)
                .all(|(&u, &b)| u < 0x80 && (u as u8).eq_ignore_ascii_case(&b))
        {
            found = true;
        }
        index += 1;
    }
    // SAFETY: the key opened above.
    unsafe { RegCloseKey(key) };
    Ok(found)
}

/// A string property of a device (SPDRP_*): its registry type and its
/// text (a REG_MULTI_SZ's first string), or None when the device has no
/// such property.
fn property(set: usize, dev: &mut DevInfo, which: u32) -> Option<(u32, [u16; 128], usize)> {
    let mut text = [0u16; 128];
    let (mut kind, mut need) = (0u32, 0u32);
    // SAFETY: the set's device and a buffer of the size given.
    let ok = unsafe {
        SetupDiGetDeviceRegistryPropertyW(
            set,
            dev,
            which,
            &mut kind,
            text.as_mut_ptr().cast(),
            (2 * text.len() - 2) as u32,
            &mut need,
        )
    };
    let len = text.iter().position(|&u| u == 0).unwrap_or(0);
    (ok != 0).then_some((kind, text, len))
}

/// The device's `PortName` (its DIREG_DEV key's value, what pyserial's
/// list_ports reads for the port's name).
fn port_name(set: usize, dev: &mut DevInfo) -> Option<([u16; 64], usize)> {
    // SAFETY: the set's device.
    let key = unsafe { SetupDiOpenDevRegKey(set, dev, DICS_FLAG_GLOBAL, 0, DIREG_DEV, KEY_READ) };
    if key == usize::MAX {
        return None;
    }
    let name = w(b"PortName");
    let mut data = [0u16; 64];
    let (mut kind, mut len) = (0u32, (2 * data.len() - 2) as u32);
    // SAFETY: a NUL-terminated name and a buffer of the length given.
    let r = unsafe {
        RegQueryValueExW(
            key,
            name.as_ptr(),
            null_mut(),
            &mut kind,
            data.as_mut_ptr().cast(),
            &mut len,
        )
    };
    // SAFETY: the key opened above.
    unsafe { RegCloseKey(key) };
    let n = data.iter().position(|&u| u == 0).unwrap_or(0);
    (r == 0 && kind == REG_SZ).then_some((data, n))
}

/// Whether wide text is the ASCII `want`, case folded.
fn same(text: &[u16], want: &[u8]) -> bool {
    text.len() == want.len()
        && text.iter().zip(want).all(|(&u, &b)| u < 0x80 && (u as u8).eq_ignore_ascii_case(&b))
}

/// The ports SetupAPI lists, as pyserial's `serial.tools.list_ports`
/// and other programs ask for them (setupapi.h, and Microsoft's
/// documentation of the Ports device setup class and of
/// GUID_DEVINTERFACE_COMPORT): SetupDiClassGuidsFromNameW("Ports") is
/// GUID_DEVCLASS_PORTS; SetupDiGetClassDevsW of that class with
/// DIGCF_PRESENT, and of GUID_DEVINTERFACE_COMPORT with DIGCF_PRESENT |
/// DIGCF_DEVICEINTERFACE, each hold the ports there, each device's
/// DIREG_DEV key holding its `PortName`; a port's SP_DEVINFO_DATA has
/// the Ports class, its FriendlyName ends with "(COMn)", its HardwareID
/// is a REG_MULTI_SZ, its Mfg a REG_SZ. Every device listed is printed
/// (its instance id, PortName, FriendlyName, first hardware id, Mfg,
/// LocationInformation). Whether `port` is listed (in both, or in
/// neither: a check fails otherwise).
fn setupapi_lists(c: &mut Checks, port: &[u8]) -> Result<bool, u32> {
    let mut guids = [[0u8; 16]; 4];
    let mut count = 0u32;
    let ports = w(b"Ports");
    // SAFETY: a NUL-terminated name, room for four GUIDs and an output.
    c.call(unsafe {
        SetupDiClassGuidsFromNameW(ports.as_ptr(), guids.as_mut_ptr(), 4, &mut count)
    })?;
    c.ok(count >= 1 && guids[0] == GUID_DEVCLASS_PORTS, u64::from(count))?;

    // The Ports class.
    // SAFETY: the class's GUID; no enumerator or window.
    let set =
        unsafe { SetupDiGetClassDevsW(&GUID_DEVCLASS_PORTS, core::ptr::null(), 0, DIGCF_PRESENT) };
    c.ok(set != usize::MAX, u64::from(unsafe { GetLastError() }))?;
    let mut in_class = false;
    for index in 0.. {
        let mut dev = DevInfo::new();
        // SAFETY: the set and a SP_DEVINFO_DATA with its size.
        if unsafe { SetupDiEnumDeviceInfo(set, index, &mut dev) } == 0 {
            // SAFETY: plain call.
            c.eq(u64::from(unsafe { GetLastError() }), 259)?; // ERROR_NO_MORE_ITEMS
            break;
        }
        c.ok(dev.guid == GUID_DEVCLASS_PORTS, u64::from(dev.guid[0]))?;
        let mut id = [0u16; 128];
        let mut need = 0;
        // SAFETY: the set's device and a buffer of the size given.
        c.call(unsafe {
            SetupDiGetDeviceInstanceIdW(set, &mut dev, id.as_mut_ptr(), id.len() as u32, &mut need)
        })?;
        let id_len = id.iter().position(|&u| u == 0).unwrap_or(0);
        let name = port_name(set, &mut dev);
        let (name_text, name_len) = name.unwrap_or(([0; 64], 0));
        let friendly = property(set, &mut dev, SPDRP_FRIENDLYNAME);
        let hardware = property(set, &mut dev, SPDRP_HARDWAREID);
        let mfg = property(set, &mut dev, SPDRP_MFG);
        let location = property(set, &mut dev, SPDRP_LOCATION_INFORMATION);
        let shown =
            |p: &Option<(u32, [u16; 128], usize)>| p.map_or(([0u16; 128], 0), |(_, t, n)| (t, n));
        let (f, fl) = shown(&friendly);
        let (hw, hl) = shown(&hardware);
        let (m, ml) = shown(&mfg);
        let (l, ll) = shown(&location);
        info()
            .s(b"SetupAPI Ports: ")
            .w(&id[..id_len])
            .s(b" PortName ")
            .w(&name_text[..name_len])
            .s(b", \"")
            .w(&f[..fl])
            .s(b"\", ")
            .w(&hw[..hl])
            .s(b", ")
            .w(&m[..ml])
            .s(if location.is_some() { b", at ".as_slice() } else { b", no location" })
            .w(&l[..ll])
            .print();
        if !same(&name_text[..name_len], port) {
            continue;
        }
        in_class = true;
        // "<description> (COMn)".
        let mut tail = [0u8; 40];
        tail[0] = b'(';
        tail[1..=port.len()].copy_from_slice(port);
        tail[port.len() + 1] = b')';
        let tail = &tail[..port.len() + 2];
        c.ok(fl > tail.len() && same(&f[fl - tail.len()..fl], tail), fl as u64)?;
        c.ok(hardware.is_some_and(|(k, _, n)| k == REG_MULTI_SZ && n > 0), 0)?;
        c.ok(mfg.is_some_and(|(k, _, n)| k == REG_SZ && n > 0), 0)?;
    }
    // SAFETY: the set made above.
    c.call(unsafe { SetupDiDestroyDeviceInfoList(set) })?;

    // The COM port interface: each interface's device and path.
    // SAFETY: the interface class's GUID.
    let set = unsafe {
        SetupDiGetClassDevsW(
            &GUID_DEVINTERFACE_COMPORT,
            core::ptr::null(),
            0,
            DIGCF_PRESENT | DIGCF_DEVICEINTERFACE,
        )
    };
    c.ok(set != usize::MAX, u64::from(unsafe { GetLastError() }))?;
    let mut in_interfaces = false;
    for index in 0.. {
        let mut iface = DevInfo::new();
        // SAFETY: the set, its interface class and a
        // SP_DEVICE_INTERFACE_DATA with its size.
        let r = unsafe {
            SetupDiEnumDeviceInterfaces(
                set,
                null_mut(),
                &GUID_DEVINTERFACE_COMPORT,
                index,
                &mut iface,
            )
        };
        if r == 0 {
            // SAFETY: plain call.
            c.eq(u64::from(unsafe { GetLastError() }), 259)?;
            break;
        }
        // SP_DEVICE_INTERFACE_DETAIL_DATA_W: cbSize (8 on 64-bit, 6 on
        // 32-bit), then the path.
        let mut detail = [0u16; 160];
        let cb: u32 = if cfg!(target_pointer_width = "64") { 8 } else { 6 };
        detail[0] = cb as u16;
        let mut dev = DevInfo::new();
        let mut need = 0;
        // SAFETY: the interface, a detail buffer of the size given whose
        // cbSize is set, and a SP_DEVINFO_DATA.
        c.call(unsafe {
            SetupDiGetDeviceInterfaceDetailW(
                set,
                &mut iface,
                detail.as_mut_ptr().cast(),
                (2 * detail.len()) as u32,
                &mut need,
                &mut dev,
            )
        })?;
        let path = &detail[2..];
        let path_len = path.iter().position(|&u| u == 0).unwrap_or(0);
        let (name_text, name_len) = port_name(set, &mut dev).unwrap_or(([0; 64], 0));
        info()
            .s(b"SetupAPI COMPORT interface ")
            .w(&path[..path_len])
            .s(b" PortName ")
            .w(&name_text[..name_len])
            .print();
        if same(&name_text[..name_len], port) {
            in_interfaces = true;
        }
    }
    // SAFETY: the set made above.
    c.call(unsafe { SetupDiDestroyDeviceInfoList(set) })?;
    c.eq(u64::from(in_class), u64::from(in_interfaces))?;
    Ok(in_class)
}

fn get_state(c: &mut Checks, h: Handle) -> Result<Dcb, u32> {
    // SAFETY: zeroes are a valid DCB.
    let mut dcb: Dcb = unsafe { core::mem::zeroed() };
    dcb.length = 28;
    // SAFETY: a DCB to fill.
    c.call(unsafe { GetCommState(h, &mut dcb) })?;
    Ok(dcb)
}

fn print_state(what: &[u8], d: &Dcb) {
    info()
        .s(what)
        .s(b" baud ")
        .dec(u64::from(d.baud))
        .s(b" bits ")
        .dec(u64::from(d.byte_size))
        .s(b" parity ")
        .dec(u64::from(d.parity))
        .s(b" stop ")
        .dec(u64::from(d.stop_bits))
        .s(b" flags ")
        .hex(u64::from(d.flags))
        .s(b" xon/xoff limits ")
        .dec(u64::from(d.xon_lim))
        .s(b"/")
        .dec(u64::from(d.xoff_lim))
        .print();
}

fn set_timeouts(c: &mut Checks, h: Handle, t: [u32; 5]) -> Result<(), u32> {
    // SAFETY: a COMMTIMEOUTS.
    c.call(unsafe { SetCommTimeouts(h, &t) })
}

fn write(c: &mut Checks, h: Handle, data: &[u8]) -> Result<(), u32> {
    let mut written = 0;
    // SAFETY: the bytes and an output.
    c.call(unsafe { WriteFile(h, data.as_ptr(), data.len() as u32, &mut written, 0) })?;
    c.eq(u64::from(written), data.len() as u64)
}

/// ReadFile of up to `buf.len()` bytes: how many came and the
/// milliseconds it took.
fn read(c: &mut Checks, h: Handle, buf: &mut [u8]) -> Result<(usize, u64), u32> {
    let mut got = 0;
    // SAFETY: plain call.
    let start = unsafe { GetTickCount64() };
    // SAFETY: the buffer and an output.
    c.call(unsafe { ReadFile(h, buf.as_mut_ptr(), buf.len() as u32, &mut got, 0) })?;
    // SAFETY: plain call.
    let took = unsafe { GetTickCount64() } - start;
    Ok((got as usize, took))
}

/// What the far end answers to `line`: the peer's upper case, or the
/// line itself over a loopback.
fn answer_to(line: &[u8], loopback: bool, out: &mut [u8; 64]) -> usize {
    for (o, &b) in out.iter_mut().zip(line) {
        *o = if loopback { b } else { b.to_ascii_uppercase() };
    }
    line.len()
}

/// Writes `line` and reads its answer whole (the timeouts in force allow
/// for it).
fn round_trip(c: &mut Checks, h: Handle, line: &[u8], loopback: bool) -> Result<(), u32> {
    write(c, h, line)?;
    let mut want = [0u8; 64];
    let n = answer_to(line, loopback, &mut want);
    let mut got = [0u8; 64];
    let (count, took) = read(c, h, &mut got[..n])?;
    info().s(b"answer ").bytes(&got[..count]).s(b" in ").dec(took).s(b" ms").print();
    c.eq(count as u64, n as u64)?;
    c.ok(got[..n] == want[..n], u64::from(got[0]))
}

/// ClearCommError until `want` bytes wait (at most 5 s): the errors and
/// the COMSTAT.
fn wait_in_queue(c: &mut Checks, h: Handle, want: u32) -> Result<(u32, [u32; 3]), u32> {
    // SAFETY: plain call.
    let start = unsafe { GetTickCount64() };
    loop {
        let (mut errors, mut stat) = (0u32, [0u32; 3]);
        // SAFETY: outputs.
        c.call(unsafe { ClearCommError(h, &mut errors, &mut stat) })?;
        // SAFETY: plain calls.
        if stat[1] >= want || unsafe { GetTickCount64() } - start > 5000 {
            return Ok((errors, stat));
        }
        // SAFETY: plain call.
        unsafe { Sleep(10) };
    }
}

fn run() -> Result<(), u32> {
    let mut c = Checks(0);
    let m = mode();
    let (port, loopback) = (&m.port[..m.len], m.loopback);
    info()
        .s(b"port ")
        .bytes(port)
        .s(if loopback { b" (loopback)" } else { b" (xtask's peer: answers in upper case)" })
        .print();

    list_ports(&mut c, port)?;
    let listed = setupapi_lists(&mut c, port)?;
    c.ok(listed, 0)?;

    // No such port.
    let h = open(b"COM99");
    c.fails(if h == INVALID_HANDLE_VALUE { 0 } else { 1 }, ERROR_FILE_NOT_FOUND)?;

    let h = open(port);
    c.ok(h != INVALID_HANDLE_VALUE, u64::from(unsafe { GetLastError() }))?;
    // Exclusive: a second open is refused while it is open.
    let second = open(port);
    c.fails(if second == INVALID_HANDLE_VALUE { 0 } else { 1 }, ERROR_ACCESS_DENIED)?;
    // SAFETY: plain call.
    c.eq(u64::from(unsafe { GetFileType(h) }), u64::from(FILE_TYPE_CHAR))?;

    // SAFETY: plain call.
    c.call(unsafe { SetupComm(h, 4096, 4096) })?;
    let initial = get_state(&mut c, h)?;
    print_state(b"after open:", &initial);

    // 9600 7E2, read back.
    let mut dcb = initial;
    dcb.length = 28;
    dcb.baud = 9600;
    dcb.byte_size = 7;
    dcb.parity = EVENPARITY;
    dcb.stop_bits = TWOSTOPBITS;
    // SAFETY: a DCB.
    c.call(unsafe { SetCommState(h, &dcb) })?;
    let back = get_state(&mut c, h)?;
    print_state(b"set 9600 7E2:", &back);
    c.eq(u64::from(back.baud), 9600)?;
    c.eq(u64::from(back.byte_size), 7)?;
    c.eq(u64::from(back.parity), u64::from(EVENPARITY))?;
    c.eq(u64::from(back.stop_bits), u64::from(TWOSTOPBITS))?;

    // 115200 8N1, DTR and RTS on, no flow control: what the rest uses.
    dcb.baud = 115_200;
    dcb.byte_size = 8;
    dcb.parity = NOPARITY;
    dcb.stop_bits = ONESTOPBIT;
    // fBinary, fDtrControl ENABLE, fRtsControl ENABLE; no CTS/DSR flow,
    // no XON/XOFF, no DSR sensitivity, no error or NUL handling.
    dcb.flags = 1 | DTR_CONTROL_ENABLE << 4 | RTS_CONTROL_ENABLE << 12;
    // SAFETY: a DCB.
    c.call(unsafe { SetCommState(h, &dcb) })?;
    let back = get_state(&mut c, h)?;
    print_state(b"set 115200 8N1:", &back);
    c.eq(u64::from(back.baud), 115_200)?;
    c.eq(u64::from(back.byte_size), 8)?;
    c.eq(u64::from(back.parity), u64::from(NOPARITY))?;
    c.eq(u64::from(back.stop_bits), u64::from(ONESTOPBIT))?;
    c.eq(u64::from(back.field(0, 1)), 1)?; // fBinary
    c.eq(u64::from(back.field(2, 1)), 0)?; // fOutxCtsFlow
    c.eq(u64::from(back.field(3, 1)), 0)?; // fOutxDsrFlow
    c.eq(u64::from(back.field(4, 2)), u64::from(DTR_CONTROL_ENABLE))?;
    c.eq(u64::from(back.field(8, 1)), 0)?; // fOutX
    c.eq(u64::from(back.field(9, 1)), 0)?; // fInX
    c.eq(u64::from(back.field(12, 2)), u64::from(RTS_CONTROL_ENABLE))?;

    // Timeouts: a read waits at most 5 s in all, a write as long.
    let t = [0, 0, 5000, 0, 5000];
    set_timeouts(&mut c, h, t)?;
    let mut back = [0u32; 5];
    // SAFETY: a COMMTIMEOUTS to fill.
    c.call(unsafe { GetCommTimeouts(h, &mut back) })?;
    c.ok(back == t, u64::from(back[2]))?;

    // SAFETY: plain call.
    c.call(unsafe { PurgeComm(h, PURGE_RXCLEAR | PURGE_TXCLEAR) })?;

    // Both directions.
    round_trip(&mut c, h, b"gala serial ping\n", loopback)?;

    // Nothing to read: the total timeout passes, TRUE with 0 bytes.
    set_timeouts(&mut c, h, [0, 0, 200, 0, 5000])?;
    let mut buf = [0u8; 64];
    let (n, took) = read(&mut c, h, &mut buf[..8])?;
    info()
        .s(b"empty read with a 200 ms timeout: ")
        .dec(n as u64)
        .s(b" bytes in ")
        .dec(took)
        .s(b" ms")
        .print();
    c.eq(n as u64, 0)?;
    c.ok((180..3000).contains(&took), took)?;

    // MAXDWORD, 0, 0: at once with what is there (nothing).
    set_timeouts(&mut c, h, [MAXDWORD, 0, 0, 0, 5000])?;
    let (n, took) = read(&mut c, h, &mut buf[..8])?;
    info()
        .s(b"read that returns at once: ")
        .dec(n as u64)
        .s(b" bytes in ")
        .dec(took)
        .s(b" ms")
        .print();
    c.eq(n as u64, 0)?;
    c.ok(took < 100, took)?;

    // The interval timeout: a read for 64 bytes ends 100 ms after the
    // last of the 4 that come, not at the 5 s total.
    set_timeouts(&mut c, h, [100, 0, 5000, 0, 5000])?;
    write(&mut c, h, b"abc\n")?;
    let (n, took) = read(&mut c, h, &mut buf)?;
    info()
        .s(b"read with a 100 ms interval: ")
        .bytes(&buf[..n])
        .s(b" in ")
        .dec(took)
        .s(b" ms")
        .print();
    let mut want = [0u8; 64];
    let len = answer_to(b"abc\n", loopback, &mut want);
    c.eq(n as u64, len as u64)?;
    c.ok(buf[..len] == want[..len], u64::from(buf[0]))?;
    c.ok(took < 4000, took)?;

    // What waits, then purged.
    set_timeouts(&mut c, h, [0, 0, 5000, 0, 5000])?;
    write(&mut c, h, b"hello\n")?;
    let (errors, stat) = wait_in_queue(&mut c, h, 6)?;
    info()
        .s(b"ClearCommError: errors ")
        .hex(u64::from(errors))
        .s(b" flags ")
        .hex(u64::from(stat[0]))
        .s(b" in ")
        .dec(u64::from(stat[1]))
        .s(b" out ")
        .dec(u64::from(stat[2]))
        .print();
    c.eq(u64::from(errors), 0)?;
    c.eq(u64::from(stat[1]), 6)?;
    // SAFETY: plain call.
    c.call(unsafe { PurgeComm(h, PURGE_RXCLEAR) })?;
    let (mut errors, mut stat) = (0u32, [0u32; 3]);
    // SAFETY: outputs.
    c.call(unsafe { ClearCommError(h, &mut errors, &mut stat) })?;
    c.eq(u64::from(stat[1]), 0)?;

    // The control lines.
    for f in [CLRDTR, SETDTR, CLRRTS, SETRTS] {
        // SAFETY: plain call.
        c.call(unsafe { EscapeCommFunction(h, f) })?;
    }
    let mut modem = 0;
    // SAFETY: an output.
    c.call(unsafe { GetCommModemStatus(h, &mut modem) })?;
    info().s(b"modem status ").hex(u64::from(modem)).print();

    // WaitCommEvent for a received byte.
    // SAFETY: plain calls and outputs.
    unsafe {
        c.call(SetCommMask(h, EV_RXCHAR))?;
        let mut mask = 0;
        c.call(GetCommMask(h, &mut mask))?;
        c.eq(u64::from(mask), u64::from(EV_RXCHAR))?;
    }
    write(&mut c, h, b"w\n")?;
    let mut events = 0;
    // SAFETY: an output; synchronous.
    c.call(unsafe { WaitCommEvent(h, &mut events, 0) })?;
    info().s(b"WaitCommEvent: ").hex(u64::from(events)).print();
    c.ok(events & EV_RXCHAR != 0, u64::from(events))?;
    let (n, _) = read(&mut c, h, &mut buf[..2])?;
    let len = answer_to(b"w\n", loopback, &mut want);
    c.eq(n as u64, len as u64)?;
    c.ok(buf[..len] == want[..len], u64::from(buf[0]))?;

    // XON/XOFF needs the peer's characters (a loopback sends back what
    // it is sent: no XOFF comes unless this end sends one).
    if loopback {
        info().s(b"XON/XOFF: skipped over a loopback").print();
    } else {
        xon_xoff(&mut c, h)?;
    }

    // Closed, it opens again; for overlapped I/O first.
    // SAFETY: the handle opened above.
    c.call(unsafe { CloseHandle(h) })?;
    overlapped(&mut c, port, loopback)?;
    let h = open(port);
    c.ok(h != INVALID_HANDLE_VALUE, u64::from(unsafe { GetLastError() }))?;
    if m.hotplug {
        return hotplug(&mut c, h, port, loopback);
    }
    // SAFETY: the handle just opened.
    c.call(unsafe { CloseHandle(h) })?;
    Ok(())
}

/// COMSTAT's fXoffHold and fXoffSent.
const COMSTAT_XOFF_HOLD: u32 = 0x08;
const COMSTAT_XOFF_SENT: u32 = 0x10;
/// EscapeCommFunction's SETXOFF and SETXON.
const SETXOFF: u32 = 1;
const SETXON: u32 = 2;
/// The DCB's fTXContinueOnXoff, fOutX and fInX.
const F_TX_CONTINUE: u32 = 1 << 7;
const F_OUTX: u32 = 1 << 8;
const F_INX: u32 = 1 << 9;

/// ClearCommError's COMSTAT flags (fCtsHold ... fTxim).
fn comstat_flags(c: &mut Checks, h: Handle) -> Result<u32, u32> {
    let (mut errors, mut stat) = (0u32, [0u32; 3]);
    // SAFETY: outputs.
    c.call(unsafe { ClearCommError(h, &mut errors, &mut stat) })?;
    Ok(stat[0])
}

/// A write with a 300 ms total timeout while sending is paused: it ends
/// at its timeout (TRUE: STATUS_TIMEOUT is a success) with nothing
/// written.
fn write_held(c: &mut Checks, h: Handle) -> Result<(), u32> {
    set_timeouts(c, h, [0, 0, 5000, 0, 300])?;
    let mut written = 0;
    // SAFETY: plain call.
    let start = unsafe { GetTickCount64() };
    // SAFETY: the bytes and an output.
    c.call(unsafe { WriteFile(h, b"held\n".as_ptr(), 5, &mut written, 0) })?;
    let took = since(start);
    info()
        .s(b"a write while paused: ")
        .dec(u64::from(written))
        .s(b" bytes in ")
        .dec(took)
        .s(b" ms")
        .print();
    c.eq(u64::from(written), 0)?;
    c.ok(took >= 250, took)?;
    set_timeouts(c, h, [0, 0, 5000, 0, 5000])
}

/// Reads `len` bytes and checks they are `want`.
fn read_exactly(c: &mut Checks, h: Handle, want: &[u8]) -> Result<(), u32> {
    let mut got = [0u8; 64];
    let (n, _) = read(c, h, &mut got[..want.len()])?;
    info().s(b"answer ").bytes(&got[..n]).print();
    c.eq(n as u64, want.len() as u64)?;
    c.ok(&got[..n] == want, u64::from(got[0]))
}

/// XON/XOFF flow control, from the DCB's documentation (fOutX:
/// "transmission stops when the XoffChar character is received and
/// starts again when the XonChar character is received"; fInX: "the
/// XoffChar character is sent when the input buffer comes within
/// XoffLim bytes of being full, and the XonChar character is sent when
/// the input buffer comes within XonLim bytes of being empty";
/// fTXContinueOnXoff FALSE: "transmission does not continue until ...
/// the driver has transmitted the XonChar"), EscapeCommFunction's
/// SETXOFF and SETXON ("transmission acts as if an XOFF (XON) character
/// has been received") and COMSTAT's fXoffHold and fXoffSent. The peer
/// answers `@xoff` with XOFF before its answer, `@xon` with XOFF and XON
/// inside its answer, and `@flow` with the XON and XOFF it has received
/// since the last `@flow`. Assumed, not documented by Microsoft: the
/// XonChar and XoffChar received with fOutX are not data (termios' IXON
/// says so of Linux's VSTART and VSTOP).
fn xon_xoff(c: &mut Checks, h: Handle) -> Result<(), u32> {
    let base = get_state(c, h)?;
    set_timeouts(c, h, [0, 0, 5000, 0, 5000])?;
    // Output flow control.
    let mut dcb = base;
    dcb.flags |= F_OUTX;
    dcb.xon_char = 0x11;
    dcb.xoff_char = 0x13;
    // SAFETY: a DCB.
    c.call(unsafe { SetCommState(h, &dcb) })?;
    let back = get_state(c, h)?;
    c.eq(u64::from(back.field(8, 1)), 1)?;
    c.eq(u64::from(back.xoff_char), 0x13)?;
    write(c, h, b"@xoff\n")?;
    read_exactly(c, h, b"@XOFF\n")?;
    let flags = comstat_flags(c, h)?;
    info().s(b"COMSTAT after an XOFF: ").hex(u64::from(flags)).print();
    c.ok(flags & COMSTAT_XOFF_HOLD != 0, u64::from(flags))?;
    write_held(c, h)?;
    // SAFETY: plain call.
    c.call(unsafe { EscapeCommFunction(h, SETXON) })?;
    let flags = comstat_flags(c, h)?;
    c.eq(u64::from(flags & COMSTAT_XOFF_HOLD), 0)?;
    round_trip(c, h, b"after setxon\n", false)?;
    // An XOFF and then an XON inside an answer: sending goes on.
    write(c, h, b"@xon\n")?;
    read_exactly(c, h, b"@XON\n")?;
    let flags = comstat_flags(c, h)?;
    c.eq(u64::from(flags & COMSTAT_XOFF_HOLD), 0)?;
    round_trip(c, h, b"after xon\n", false)?;
    // SETXOFF holds sending as a received XOFF does.
    // SAFETY: plain call.
    c.call(unsafe { EscapeCommFunction(h, SETXOFF) })?;
    let flags = comstat_flags(c, h)?;
    c.ok(flags & COMSTAT_XOFF_HOLD != 0, u64::from(flags))?;
    write_held(c, h)?;
    // SAFETY: plain call.
    c.call(unsafe { EscapeCommFunction(h, SETXON) })?;
    round_trip(c, h, b"after setxoff\n", false)?;

    // Input flow control: XOFF once fewer than XoffLim bytes of the
    // 4096-byte queue (SetupComm) are free, XON once it is empty again;
    // sending waits while the XOFF stands (no fTXContinueOnXoff).
    let mut dcb = base;
    dcb.flags = (dcb.flags | F_INX) & !(F_OUTX | F_TX_CONTINUE);
    dcb.xon_char = 0x11;
    dcb.xoff_char = 0x13;
    dcb.xon_lim = 0;
    dcb.xoff_lim = 4092;
    // SAFETY: a DCB.
    c.call(unsafe { SetCommState(h, &dcb) })?;
    write(c, h, b"@fill me\n")?;
    let (_, stat) = wait_in_queue(c, h, 9)?;
    info().s(b"COMSTAT with 9 bytes queued: ").hex(u64::from(stat[0])).print();
    c.eq(u64::from(stat[1]), 9)?;
    c.ok(stat[0] & COMSTAT_XOFF_SENT != 0, u64::from(stat[0]))?;
    read_exactly(c, h, b"@FILL ME\n")?;
    let flags = comstat_flags(c, h)?;
    c.eq(u64::from(flags & COMSTAT_XOFF_SENT), 0)?;
    // The peer saw this end's XOFF, then its XON.
    write(c, h, b"@flow\n")?;
    read_exactly(c, h, b"@FLOW XOFF XON\n")?;
    // SAFETY: a DCB.
    c.call(unsafe { SetCommState(h, &base) })?;
    info().s(b"XON/XOFF: ok").print();
    Ok(())
}

/// A manual-reset event, not signaled.
fn new_event(c: &mut Checks) -> Result<Handle, u32> {
    // SAFETY: no attributes, no name.
    let e = unsafe { CreateEventW(null_mut(), 1, 0, core::ptr::null()) };
    c.ok(!e.is_null(), u64::from(unsafe { GetLastError() }))?;
    Ok(e)
}

/// ReadFile of `buf.len()` bytes on an overlapped handle, expected to
/// pend (nothing has been received for it yet).
fn read_pends(c: &mut Checks, h: Handle, buf: &mut [u8], ov: &mut Overlapped) -> Result<(), u32> {
    // SAFETY: the buffer and the OVERLAPPED outlive the request (the
    // caller waits for it or cancels it before they go).
    let r = unsafe {
        SetLastError(0);
        ReadFile(h, buf.as_mut_ptr(), buf.len() as u32, null_mut(), ov as *mut Overlapped as usize)
    };
    c.fails(r as u64, ERROR_IO_PENDING)
}

/// GetOverlappedResult, waiting: TRUE and the bytes, or the error.
fn result(h: Handle, ov: &mut Overlapped) -> Result<u32, u32> {
    let mut n = 0;
    // SAFETY: the request's OVERLAPPED and an output.
    if unsafe { GetOverlappedResult(h, ov, &mut n, 1) } != 0 {
        Ok(n)
    } else {
        // SAFETY: plain call.
        Err(unsafe { GetLastError() })
    }
}

/// WriteFile of `data` on an overlapped handle, done at once or later:
/// all of it written.
fn write_overlapped(c: &mut Checks, h: Handle, data: &[u8]) -> Result<(), u32> {
    let event = new_event(c)?;
    let mut ov = Overlapped::with(event);
    // SAFETY: the bytes and the OVERLAPPED outlive the request (waited
    // for below).
    let r = unsafe {
        SetLastError(0);
        WriteFile(h, data.as_ptr(), data.len() as u32, null_mut(), &mut ov as *mut _ as usize)
    };
    // SAFETY: plain call.
    let e = unsafe { GetLastError() };
    c.ok(r != 0 || e == ERROR_IO_PENDING, u64::from(e))?;
    let n = result(h, &mut ov);
    info().s(b"overlapped write ").s(if r != 0 { b"done at once" } else { b"pended" }).print();
    c.ok(n == Ok(data.len() as u32), n.map_or_else(u64::from, u64::from))?;
    // SAFETY: the event made above.
    c.call(unsafe { CloseHandle(event) })
}

/// The port opened for overlapped I/O: requests that pend and complete
/// later, end through SetCommMask, CancelIoEx, PurgeComm and their
/// timeouts, and report through an event and a completion port.
fn overlapped(c: &mut Checks, port: &[u8], loopback: bool) -> Result<(), u32> {
    let h = open_with(port, FILE_FLAG_OVERLAPPED);
    c.ok(h != INVALID_HANDLE_VALUE, u64::from(unsafe { GetLastError() }))?;
    set_timeouts(c, h, [0, 0, 5000, 0, 5000])?;
    // SAFETY: plain call.
    c.call(unsafe { PurgeComm(h, PURGE_RXCLEAR | PURGE_TXCLEAR) })?;
    let event = new_event(c)?;
    let mut want = [0u8; 64];

    // A read that pends until the answer comes.
    let mut buf = [0u8; 64];
    let mut ov = Overlapped::with(event);
    let len = answer_to(
        b"ov1
", loopback, &mut want,
    );
    read_pends(c, h, &mut buf[..len], &mut ov)?;
    let mut n = 0;
    // SAFETY: the pending request's OVERLAPPED and an output.
    let r = unsafe { GetOverlappedResult(h, &mut ov, &mut n, 0) };
    c.fails(r as u64, ERROR_IO_INCOMPLETE)?;
    // SAFETY: plain call.
    c.eq(u64::from(unsafe { WaitForSingleObject(event, 0) }), u64::from(WAIT_TIMEOUT))?;
    write_overlapped(
        c, h, b"ov1
",
    )?;
    let n = result(h, &mut ov);
    info().s(b"pending read completed: ").bytes(&buf[..n.unwrap_or(0) as usize]).print();
    c.ok(n == Ok(len as u32), n.map_or_else(u64::from, u64::from))?;
    c.ok(buf[..len] == want[..len], u64::from(buf[0]))?;
    // SAFETY: plain call.
    c.eq(u64::from(unsafe { WaitForSingleObject(event, 0) }), 0)?;

    // WaitCommEvent pends until a byte comes.
    // SAFETY: plain calls; the mask and the OVERLAPPED outlive the
    // request (waited for below).
    let mut mask = 0u32;
    unsafe {
        c.call(SetCommMask(h, EV_RXCHAR))?;
        ResetEvent(event);
        SetLastError(0);
        let mut ov = Overlapped::with(event);
        let r = WaitCommEvent(h, &mut mask, &mut ov as *mut _ as usize);
        c.fails(r as u64, ERROR_IO_PENDING)?;
        write_overlapped(
            c, h, b"w2
",
        )?;
        let n = result(h, &mut ov);
        info().s(b"pending WaitCommEvent: ").hex(u64::from(mask)).print();
        c.ok(n.is_ok(), n.map_or_else(u64::from, u64::from))?;
        c.ok(mask & EV_RXCHAR != 0, u64::from(mask))?;
    }
    let len = answer_to(
        b"w2
", loopback, &mut want,
    );
    let mut ov = Overlapped::with(event);
    // SAFETY: plain call.
    unsafe { ResetEvent(event) };
    // SAFETY: the buffer and the OVERLAPPED, waited for below.
    unsafe { ReadFile(h, buf.as_mut_ptr(), len as u32, null_mut(), &mut ov as *mut _ as usize) };
    let n = result(h, &mut ov);
    c.ok(n == Ok(len as u32), n.map_or_else(u64::from, u64::from))?;
    c.ok(buf[..len] == want[..len], u64::from(buf[0]))?;

    // SetCommMask ends a pending WaitCommEvent with no events (the
    // mask set again first: the answer's bytes are events already kept).
    // SAFETY: as above.
    unsafe {
        c.call(SetCommMask(h, EV_RXCHAR))?;
        ResetEvent(event);
        SetLastError(0);
        mask = 0xffff;
        let mut ov = Overlapped::with(event);
        let r = WaitCommEvent(h, &mut mask, &mut ov as *mut _ as usize);
        c.fails(r as u64, ERROR_IO_PENDING)?;
        c.call(SetCommMask(h, EV_RXCHAR))?;
        let n = result(h, &mut ov);
        info().s(b"WaitCommEvent after SetCommMask: ").hex(u64::from(mask)).print();
        c.ok(n.is_ok(), n.map_or_else(u64::from, u64::from))?;
        c.eq(u64::from(mask), 0)?;
    }

    // CancelIoEx ends a pending read.
    // SAFETY: plain call.
    unsafe { ResetEvent(event) };
    let mut ov = Overlapped::with(event);
    read_pends(c, h, &mut buf[..8], &mut ov)?;
    // SAFETY: the pending request's OVERLAPPED.
    c.call(unsafe { CancelIoEx(h, &mut ov) })?;
    let n = result(h, &mut ov);
    info().s(b"cancelled read: ").dec(u64::from(n.err().unwrap_or(0))).print();
    c.ok(n == Err(ERROR_OPERATION_ABORTED), n.map_or_else(u64::from, u64::from))?;
    // SAFETY: as above; nothing pends now.
    let r = unsafe {
        SetLastError(0);
        CancelIoEx(h, &mut ov)
    };
    c.fails(r as u64, ERROR_NOT_FOUND)?;

    // A cancelled read keeps what it had already taken: the answer is
    // queued first, so the read takes it at once and pends for the rest;
    // CancelIoEx ends it with ERROR_OPERATION_ABORTED and the bytes it
    // had (InternalHigh, GetOverlappedResult's count) in its buffer.
    let len = answer_to(b"part\n", loopback, &mut want);
    write_overlapped(c, h, b"part\n")?;
    let (_, stat) = wait_in_queue(c, h, len as u32)?;
    c.eq(u64::from(stat[1]), len as u64)?;
    // SAFETY: plain call.
    unsafe { ResetEvent(event) };
    let mut ov = Overlapped::with(event);
    buf = [0u8; 64];
    read_pends(c, h, &mut buf[..len + 8], &mut ov)?;
    // SAFETY: the pending request's OVERLAPPED.
    c.call(unsafe { CancelIoEx(h, &mut ov) })?;
    let mut n = 0u32;
    // SAFETY: the request's OVERLAPPED and an output; waits for its end.
    let r = unsafe {
        SetLastError(0);
        GetOverlappedResult(h, &mut ov, &mut n, 1)
    };
    info()
        .s(b"cancelled read with bytes taken: ")
        .dec(u64::from(n))
        .s(b" bytes, ")
        .bytes(&buf[..n.min(64) as usize])
        .print();
    c.fails(r as u64, ERROR_OPERATION_ABORTED)?;
    c.eq(u64::from(n), len as u64)?;
    c.eq(ov.internal_high as u64, len as u64)?;
    c.ok(buf[..len] == want[..len], u64::from(buf[0]))?;
    // Taken once: nothing of it is left in the queue.
    let (mut errors, mut stat) = (0u32, [0u32; 3]);
    // SAFETY: outputs.
    c.call(unsafe { ClearCommError(h, &mut errors, &mut stat) })?;
    c.eq(u64::from(stat[1]), 0)?;

    // PurgeComm(PURGE_RXABORT) ends a pending read.
    // SAFETY: plain call.
    unsafe { ResetEvent(event) };
    let mut ov = Overlapped::with(event);
    read_pends(c, h, &mut buf[..8], &mut ov)?;
    // SAFETY: plain call.
    c.call(unsafe { PurgeComm(h, PURGE_RXABORT) })?;
    let n = result(h, &mut ov);
    c.ok(n == Err(ERROR_OPERATION_ABORTED), n.map_or_else(u64::from, u64::from))?;

    // Its total timeout ends a pending read, with nothing.
    set_timeouts(c, h, [0, 0, 200, 0, 5000])?;
    // SAFETY: plain call.
    unsafe { ResetEvent(event) };
    let mut ov = Overlapped::with(event);
    // SAFETY: plain call.
    let start = unsafe { GetTickCount64() };
    read_pends(c, h, &mut buf[..8], &mut ov)?;
    let n = result(h, &mut ov);
    let took = since(start);
    info().s(b"pending read with a 200 ms timeout: ended after ").dec(took).s(b" ms").print();
    c.ok(n == Ok(0), n.map_or_else(u64::from, u64::from))?;
    c.ok((180..3000).contains(&took), took)?;
    set_timeouts(c, h, [0, 0, 5000, 0, 5000])?;

    // A completion port.
    // SAFETY: the handle and a new port.
    let iocp = unsafe { CreateIoCompletionPort(h, null_mut(), 0x5e, 0) };
    c.ok(!iocp.is_null(), u64::from(unsafe { GetLastError() }))?;
    let len = answer_to(
        b"io
", loopback, &mut want,
    );
    // SAFETY: plain call.
    unsafe { ResetEvent(event) };
    let mut read_ov = Overlapped::with(event);
    read_pends(c, h, &mut buf[..len], &mut read_ov)?;
    write_overlapped(
        c, h, b"io
",
    )?;
    // The write's packet and the read's, in either order. Both are
    // taken: a packet left in the port would answer the next wait.
    let mut seen_read = false;
    let mut others = 0u64;
    for _ in 0..2 {
        let (mut n, mut key, mut got) = (0u32, 0usize, null_mut::<Overlapped>());
        // SAFETY: outputs; waits for a packet.
        let r = unsafe { GetQueuedCompletionStatus(iocp, &mut n, &mut key, &mut got, u32::MAX) };
        c.call(r)?;
        c.eq(key as u64, 0x5e)?;
        if core::ptr::eq(got, &read_ov) {
            info()
                .s(b"completion port: the read's packet, ")
                .dec(u64::from(n))
                .s(b" bytes")
                .print();
            c.eq(u64::from(n), len as u64)?;
            seen_read = true;
        } else {
            others += 1;
        }
    }
    c.ok(seen_read, 0)?;
    c.eq(others, 1)?;
    c.ok(buf[..len] == want[..len], u64::from(buf[0]))?;
    // CancelIo ends a pending WaitCommEvent; its packet says so.
    // SAFETY: as above.
    unsafe {
        c.call(SetCommMask(h, EV_RXCHAR))?;
        ResetEvent(event);
        SetLastError(0);
        let mut ov = Overlapped::with(event);
        let r = WaitCommEvent(h, &mut mask, &mut ov as *mut _ as usize);
        c.fails(r as u64, ERROR_IO_PENDING)?;
        c.call(CancelIo(h))?;
        let (mut n, mut key, mut got) = (0u32, 0usize, null_mut::<Overlapped>());
        SetLastError(0);
        let r = GetQueuedCompletionStatus(iocp, &mut n, &mut key, &mut got, u32::MAX);
        let e = GetLastError();
        info().s(b"completion port: the cancelled wait's packet, error ").dec(u64::from(e)).print();
        c.fails(r as u64, ERROR_OPERATION_ABORTED)?;
        c.ok(core::ptr::eq(got, &ov), got as u64)?;
        c.eq(key as u64, 0x5e)?;
    }
    // SAFETY: the handles made above.
    unsafe {
        c.call(CloseHandle(h))?;
        c.call(CloseHandle(iocp))?;
        c.call(CloseHandle(event))?;
    }
    info().s(b"overlapped: ok").print();
    Ok(())
}

/// Milliseconds since `start` (GetTickCount64's).
fn since(start: u64) -> u64 {
    // SAFETY: plain call.
    unsafe { GetTickCount64() }.saturating_sub(start)
}

/// A USB adapter unplugged under the open handle `h`, then plugged in
/// again (xtask's monitor does both when the lines below are printed).
/// Microsoft documents no error code for a request on a handle whose
/// device is gone, so the test only asks that requests fail (the codes
/// are printed); the port's name then goes from SERIALCOMM and the
/// DOS device (an open is ERROR_FILE_NOT_FOUND, as for any name that
/// is not there), and both come back when it is plugged in again, where
/// it works as before.
fn hotplug(c: &mut Checks, h: Handle, port: &[u8], loopback: bool) -> Result<(), u32> {
    set_timeouts(c, h, [MAXDWORD, 0, 0, 0, 5000])?;
    Line::new().s(NAME.as_bytes()).s(b": unplugging ").bytes(port).print();
    // ClearCommError until it fails (at most 30 s).
    // SAFETY: plain call.
    let start = unsafe { GetTickCount64() };
    let error = loop {
        let (mut errors, mut stat) = (0u32, [0u32; 3]);
        // SAFETY: outputs.
        if unsafe { ClearCommError(h, &mut errors, &mut stat) } == 0 {
            // SAFETY: plain call.
            break unsafe { GetLastError() };
        }
        if since(start) > 30_000 {
            break 0;
        }
        // SAFETY: plain call.
        unsafe { Sleep(10) };
    };
    info().s(b"after the unplug ClearCommError fails with ").dec(u64::from(error)).print();
    c.ok(error != 0, since(start))?;
    // A read fails too.
    let (mut buf, mut got) = ([0u8; 8], 0u32);
    // SAFETY: the buffer and an output.
    let r = unsafe { ReadFile(h, buf.as_mut_ptr(), buf.len() as u32, &mut got, 0) };
    // SAFETY: plain call.
    let e = unsafe { GetLastError() };
    info().s(b"a read after the unplug: ").dec(r as u64).s(b", error ").dec(u64::from(e)).print();
    c.eq(r as u64, 0)?;
    // SAFETY: the handle opened before.
    c.call(unsafe { CloseHandle(h) })?;
    let listed = serialcomm_lists(c, port)?;
    c.ok(!listed, 0)?;
    let listed = setupapi_lists(c, port)?;
    c.ok(!listed, 0)?;
    let gone = open(port);
    c.fails(if gone == INVALID_HANDLE_VALUE { 0 } else { 1 }, ERROR_FILE_NOT_FOUND)?;
    Line::new().s(NAME.as_bytes()).s(b": ").bytes(port).s(b" gone; plugging it back").print();
    // It comes back (at most 30 s).
    // SAFETY: plain call.
    let start = unsafe { GetTickCount64() };
    let h = loop {
        let h = open(port);
        if h != INVALID_HANDLE_VALUE || since(start) > 30_000 {
            break h;
        }
        // SAFETY: plain call.
        unsafe { Sleep(20) };
    };
    c.ok(h != INVALID_HANDLE_VALUE, u64::from(unsafe { GetLastError() }))?;
    info().s(b"back after ").dec(since(start)).s(b" ms").print();
    list_ports(c, port)?;
    let listed = setupapi_lists(c, port)?;
    c.ok(listed, 0)?;
    let mut dcb = get_state(c, h)?;
    dcb.baud = 115_200;
    dcb.byte_size = 8;
    dcb.parity = NOPARITY;
    dcb.stop_bits = ONESTOPBIT;
    dcb.flags = 1 | DTR_CONTROL_ENABLE << 4 | RTS_CONTROL_ENABLE << 12;
    // SAFETY: a DCB.
    c.call(unsafe { SetCommState(h, &dcb) })?;
    set_timeouts(c, h, [0, 0, 5000, 0, 5000])?;
    round_trip(c, h, b"gala serial again\n", loopback)?;
    // SAFETY: the handle just opened.
    c.call(unsafe { CloseHandle(h) })
}

#[unsafe(no_mangle)]
pub extern "C" fn mainCRTStartup() -> ! {
    let code = match run() {
        Ok(()) => {
            Line::new().s(NAME.as_bytes()).s(b": ok").print();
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
