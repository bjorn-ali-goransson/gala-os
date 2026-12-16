//! The firmware's variables (UEFI's), as a program reads and writes
//! them through kernel32: GetFirmwareType,
//! GetFirmwareEnvironmentVariableExW and SetFirmwareEnvironmentVariableExW
//! (ROADMAP IN step 3; ARCHITECTURE "UEFI runtime services"). Run as
//! SYSTEM, or as an elevated administrator: both hold
//! SeSystemEnvironmentPrivilege, disabled.
//!
//! Expected results are Microsoft's documentation of the three functions
//! and of ExGetFirmwareEnvironmentVariable (the status each failure
//! comes from) and the UEFI specification's (2.10) Boot Manager chapter
//! (BootOrder, Boot####: EFI_LOAD_OPTION), with the errors those statuses
//! become:
//!
//! - A machine booted by UEFI is FirmwareTypeUefi (2). Without the
//!   privilege enabled, reading or writing a variable fails with
//!   ERROR_PRIVILEGE_NOT_HELD (1314) ("the user account ... must have the
//!   SE_SYSTEM_ENVIRONMENT_NAME privilege"); enabled
//!   (AdjustTokenPrivileges):
//! - BootOrder in EFI_GLOBAL_VARIABLE's namespace is an array of UINT16
//!   (an even size, at least one option), non-volatile with boot-service
//!   and runtime access (7); its first option's Boot#### (four
//!   upper-case hex digits) is an EFI_LOAD_OPTION: attributes, a device
//!   path list of the length it says, after the description's NUL, that
//!   ends with an End of Entire Device Path node (0x7f, 0xff, length 4)
//!   at its length, every node at least 4 bytes long.
//! - A buffer too small for BootOrder: 0 and ERROR_INSUFFICIENT_BUFFER
//!   (122; STATUS_BUFFER_TOO_SMALL).
//! - A variable nobody set, in a private namespace: 0 and
//!   ERROR_ENVVAR_NOT_FOUND (203; STATUS_VARIABLE_NOT_FOUND).
//! - A variable set there (non-volatile, boot-service and runtime access)
//!   reads back with its bytes and attributes; written again with other
//!   bytes, it reads back with those; set with a size of 0 it is deleted
//!   ("setting this value to zero will result in the deletion of this
//!   variable") and reads as not found.
//! - The privilege disabled again: reading fails with
//!   ERROR_PRIVILEGE_NOT_HELD once more.
//!
//! On a machine booted by a BIOS (FirmwareTypeBios, 1) every call fails
//! with ERROR_INVALID_FUNCTION (1), the documented way of telling such a
//! machine (an empty name and the GUID of zeros), whether or not the
//! privilege is enabled.
//!
//! The argument `uefi` or `bios` says which firmware the machine must
//! have (xtask's scenarios); without one the program takes
//! GetFirmwareType's answer, as on Windows.
//!
//! Prints `fwenv_test: ok` and exits with 0, or prints `fwenv_test:
//! check N got X (line L)` and exits with N.

#![no_std]
#![no_main]

use core::ffi::c_void;
use core::ptr::null_mut;

use ntrt as _;

const NAME: &str = "fwenv_test";

type Handle = *mut c_void;
type Bool = i32;

#[link(name = "kernel32", kind = "raw-dylib")]
unsafe extern "system" {
    fn GetStdHandle(which: u32) -> Handle;
    fn WriteFile(h: Handle, buf: *const u8, len: u32, written: *mut u32, ov: usize) -> Bool;
    fn ExitProcess(code: u32) -> !;
    fn GetLastError() -> u32;
    fn SetLastError(e: u32);
    fn GetCurrentProcess() -> Handle;
    fn GetCommandLineW() -> *const u16;
    fn GetFirmwareType(kind: *mut u32) -> Bool;
    fn GetFirmwareEnvironmentVariableExW(
        name: *const u16,
        guid: *const u16,
        buffer: *mut u8,
        size: u32,
        attributes: *mut u32,
    ) -> u32;
    fn SetFirmwareEnvironmentVariableExW(
        name: *const u16,
        guid: *const u16,
        value: *const u8,
        size: u32,
        attributes: u32,
    ) -> Bool;
}

#[link(name = "advapi32", kind = "raw-dylib")]
unsafe extern "system" {
    fn OpenProcessToken(process: Handle, access: u32, token: *mut Handle) -> Bool;
    fn AdjustTokenPrivileges(
        token: Handle,
        disable_all: Bool,
        new: *const u32,
        length: u32,
        previous: *mut u8,
        ret: *mut u32,
    ) -> Bool;
}

const TOKEN_ADJUST_PRIVILEGES: u32 = 0x20;
const TOKEN_QUERY: u32 = 8;
const SE_SYSTEM_ENVIRONMENT: u32 = 22;
const SE_PRIVILEGE_ENABLED: u32 = 2;

const FIRMWARE_TYPE_BIOS: u32 = 1;
const FIRMWARE_TYPE_UEFI: u32 = 2;

const ERROR_INVALID_FUNCTION: u32 = 1;
const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
const ERROR_ENVVAR_NOT_FOUND: u32 = 203;
const ERROR_PRIVILEGE_NOT_HELD: u32 = 1314;
/// AdjustTokenPrivileges' answer when the token lacks the privilege.
const ERROR_NOT_ALL_ASSIGNED: u32 = 1300;

/// VARIABLE_ATTRIBUTE_NON_VOLATILE | BOOTSERVICE_ACCESS | RUNTIME_ACCESS.
const NV_BS_RT: u32 = 7;

/// EFI_GLOBAL_VARIABLE (the UEFI specification's).
const GLOBAL: &str = "{8BE4DF61-93CA-11D2-AA0D-00E098032B8C}";
/// This test's own namespace.
const PRIVATE: &str = "{5f7d6c3a-2b1e-4c9d-8a7f-67616c616677}";
const ZERO: &str = "{00000000-0000-0000-0000-000000000000}";

fn print(text: &[u8]) {
    let mut written = 0;
    // SAFETY: valid arguments.
    unsafe {
        WriteFile(GetStdHandle(-11i32 as u32), text.as_ptr(), text.len() as u32, &mut written, 0)
    };
}

struct Line {
    buf: [u8; 200],
    n: usize,
}

impl Line {
    fn new() -> Self {
        Self { buf: [0; 200], n: 0 }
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
        print(&self.buf[..self.n]);
    }
}

/// An `info` line: what the machine answered, for the record.
fn info(what: &str, v: u64) {
    Line::new()
        .s(NAME.as_bytes())
        .s(b": info ")
        .s(what.as_bytes())
        .s(b" ")
        .hex(v)
        .s(b"\r\n")
        .print();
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
            .s(b")\r\n")
            .print();
        Err(self.0)
    }

    #[track_caller]
    fn eq(&mut self, got: u64, want: u64) -> Result<(), u32> {
        self.ok(got == want, got)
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
fn w(s: &str) -> [u16; 64] {
    let mut out = [0u16; 64];
    for (o, b) in out.iter_mut().zip(s.bytes()) {
        *o = u16::from(b);
    }
    out
}

/// Reads variable `name` of namespace `guid` into `buf`: the size (0:
/// failed, GetLastError says why) and the attributes.
fn get(name: &str, guid: &str, buf: &mut [u8]) -> (u32, u32) {
    let (name, guid) = (w(name), w(guid));
    let mut attributes = 0;
    // SAFETY: NUL-terminated strings and the caller's buffer of its length.
    let n = unsafe {
        SetLastError(0);
        GetFirmwareEnvironmentVariableExW(
            name.as_ptr(),
            guid.as_ptr(),
            buf.as_mut_ptr(),
            buf.len() as u32,
            &mut attributes,
        )
    };
    (n, attributes)
}

fn set(name: &str, guid: &str, value: &[u8], attributes: u32) -> Bool {
    let (name, guid) = (w(name), w(guid));
    // SAFETY: NUL-terminated strings and the caller's bytes.
    unsafe {
        SetLastError(0);
        SetFirmwareEnvironmentVariableExW(
            name.as_ptr(),
            guid.as_ptr(),
            value.as_ptr(),
            value.len() as u32,
            attributes,
        )
    }
}

/// Enables (or disables) SeSystemEnvironmentPrivilege in this process's
/// token: AdjustTokenPrivileges' result and last error.
fn privilege(on: bool) -> (Bool, u32) {
    let mut token = null_mut();
    // SAFETY: this process's own token; TOKEN_PRIVILEGES with one entry
    // (count, LUID low and high, attributes).
    unsafe {
        if OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &mut token)
            == 0
        {
            return (0, GetLastError());
        }
        let tp = [1u32, SE_SYSTEM_ENVIRONMENT, 0, if on { SE_PRIVILEGE_ENABLED } else { 0 }];
        SetLastError(0xffff);
        let r = AdjustTokenPrivileges(token, 0, tp.as_ptr(), 16, null_mut(), null_mut());
        (r, GetLastError())
    }
}

/// The firmware the command line names (`uefi`, `bios`), if any.
fn wanted() -> Option<u32> {
    // SAFETY: the process's command line, NUL-terminated.
    let line = unsafe {
        let p = GetCommandLineW();
        let mut n = 0;
        while *p.add(n) != 0 {
            n += 1;
        }
        core::slice::from_raw_parts(p, n)
    };
    let ends = |word: &str| {
        line.len() >= word.len()
            && line[line.len() - word.len()..]
                .iter()
                .zip(word.bytes())
                .all(|(&c, b)| c == u16::from(b))
    };
    if ends(" uefi") {
        Some(FIRMWARE_TYPE_UEFI)
    } else if ends(" bios") {
        Some(FIRMWARE_TYPE_BIOS)
    } else {
        None
    }
}

/// A machine with no UEFI variables: every call is ERROR_INVALID_FUNCTION.
fn bios(c: &mut Checks) -> Result<(), u32> {
    let mut buf = [0u8; 16];
    let (n, _) = get("", ZERO, &mut buf);
    c.fails(u64::from(n), ERROR_INVALID_FUNCTION)?;
    let (n, _) = get("BootOrder", GLOBAL, &mut buf);
    c.fails(u64::from(n), ERROR_INVALID_FUNCTION)?;
    c.fails(set("GalaFwEnvTest", PRIVATE, b"x", NV_BS_RT) as u64, ERROR_INVALID_FUNCTION)?;
    let (r, e) = privilege(true);
    if e == ERROR_NOT_ALL_ASSIGNED {
        // The token does not hold the privilege at all: a prompt that is
        // not elevated. Say so, rather than leave a bare failed check.
        Line::new()
            .s(NAME.as_bytes())
            .s(b": not elevated: run as SYSTEM or from an elevated (administrator) prompt\r\n")
            .print();
    }
    c.ok(r != 0 && e == 0, u64::from(e))?;
    let (n, _) = get("BootOrder", GLOBAL, &mut buf);
    c.fails(u64::from(n), ERROR_INVALID_FUNCTION)?;
    c.fails(set("GalaFwEnvTest", PRIVATE, b"x", NV_BS_RT) as u64, ERROR_INVALID_FUNCTION)?;
    Ok(())
}

/// Boot#### for option `n`.
fn boot_name(n: u16) -> [u8; 8] {
    let mut s = *b"Boot0000";
    for i in 0..4 {
        s[4 + i] = b"0123456789ABCDEF"[usize::from((n >> (12 - 4 * i)) & 0xf)];
    }
    s
}

/// Checks an EFI_LOAD_OPTION's shape (UEFI 2.10, 3.1.3).
fn load_option(c: &mut Checks, o: &[u8]) -> Result<(), u32> {
    c.ok(o.len() >= 8, o.len() as u64)?;
    let attributes = u32::from_le_bytes([o[0], o[1], o[2], o[3]]);
    info("Boot#### attributes", u64::from(attributes));
    let list_len = usize::from(u16::from_le_bytes([o[4], o[5]]));
    // The description: UTF-16 up to its NUL.
    let mut at = 6;
    while at + 1 < o.len() && (o[at], o[at + 1]) != (0, 0) {
        at += 2;
    }
    c.ok(at + 2 <= o.len(), at as u64)?;
    let list = at + 2;
    c.ok(list + list_len <= o.len() && list_len >= 4, list_len as u64)?;
    // The nodes: each at least 4 bytes; the last the End of Entire
    // Device Path, ending exactly at the list's length.
    let mut node = list;
    loop {
        c.ok(node + 4 <= list + list_len, node as u64)?;
        let len = usize::from(u16::from_le_bytes([o[node + 2], o[node + 3]]));
        c.ok(len >= 4, len as u64)?;
        if (o[node], o[node + 1]) == (0x7f, 0xff) {
            c.eq(len as u64, 4)?;
            c.eq((node + 4) as u64, (list + list_len) as u64)?;
            break;
        }
        node += len;
    }
    Ok(())
}

fn uefi(c: &mut Checks) -> Result<(), u32> {
    let mut buf = [0u8; 4096];
    // Without the privilege enabled.
    let _ = privilege(false);
    let (n, _) = get("BootOrder", GLOBAL, &mut buf);
    c.fails(u64::from(n), ERROR_PRIVILEGE_NOT_HELD)?;
    c.fails(set("GalaFwEnvTest", PRIVATE, b"x", NV_BS_RT) as u64, ERROR_PRIVILEGE_NOT_HELD)?;

    let (r, e) = privilege(true);
    if e == ERROR_NOT_ALL_ASSIGNED {
        // The token does not hold the privilege at all: a prompt that is
        // not elevated. Say so, rather than leave a bare failed check.
        Line::new()
            .s(NAME.as_bytes())
            .s(b": not elevated: run as SYSTEM or from an elevated (administrator) prompt\r\n")
            .print();
    }
    c.ok(r != 0 && e == 0, u64::from(e))?;

    // BootOrder, and the option it names first.
    let (n, attributes) = get("BootOrder", GLOBAL, &mut buf);
    info("BootOrder size", u64::from(n));
    c.ok(n >= 2 && n % 2 == 0, u64::from(n))?;
    c.eq(u64::from(attributes), u64::from(NV_BS_RT))?;
    let first = u16::from_le_bytes([buf[0], buf[1]]);
    info("BootOrder first", u64::from(first));
    let name = boot_name(first);
    let (n, attributes) = get(core::str::from_utf8(&name).unwrap_or(""), GLOBAL, &mut buf);
    info("Boot#### size", u64::from(n));
    c.ok(n > 0, u64::from(unsafe { GetLastError() }))?;
    c.eq(u64::from(attributes), u64::from(NV_BS_RT))?;
    load_option(c, &buf[..n as usize])?;

    // Too small.
    let (n, _) = get("BootOrder", GLOBAL, &mut buf[..1]);
    c.fails(u64::from(n), ERROR_INSUFFICIENT_BUFFER)?;

    // A private variable: none yet, then written, read, rewritten,
    // deleted.
    let (n, _) = get("GalaFwEnvTest", PRIVATE, &mut buf);
    c.fails(u64::from(n), ERROR_ENVVAR_NOT_FOUND)?;
    let value = *b"gala fwenv_test 1";
    c.ok(
        set("GalaFwEnvTest", PRIVATE, &value, NV_BS_RT) != 0,
        u64::from(unsafe { GetLastError() }),
    )?;
    let (n, attributes) = get("GalaFwEnvTest", PRIVATE, &mut buf);
    c.eq(u64::from(n), value.len() as u64)?;
    c.ok(buf[..value.len()] == value, u64::from(buf[0]))?;
    c.eq(u64::from(attributes), u64::from(NV_BS_RT))?;
    let other = *b"second";
    c.ok(
        set("GalaFwEnvTest", PRIVATE, &other, NV_BS_RT) != 0,
        u64::from(unsafe { GetLastError() }),
    )?;
    let (n, _) = get("GalaFwEnvTest", PRIVATE, &mut buf);
    c.eq(u64::from(n), other.len() as u64)?;
    c.ok(buf[..other.len()] == other, u64::from(buf[0]))?;
    c.ok(set("GalaFwEnvTest", PRIVATE, &[], NV_BS_RT) != 0, u64::from(unsafe { GetLastError() }))?;
    let (n, _) = get("GalaFwEnvTest", PRIVATE, &mut buf);
    c.fails(u64::from(n), ERROR_ENVVAR_NOT_FOUND)?;

    // The privilege disabled again.
    let (r, _) = privilege(false);
    c.ok(r != 0, 0)?;
    let (n, _) = get("BootOrder", GLOBAL, &mut buf);
    c.fails(u64::from(n), ERROR_PRIVILEGE_NOT_HELD)?;
    Ok(())
}

fn run() -> Result<(), u32> {
    let mut c = Checks(0);
    let mut kind = 0;
    // SAFETY: an output of the right size.
    let r = unsafe { GetFirmwareType(&mut kind) };
    c.ok(r != 0, 0)?;
    info("firmware type", u64::from(kind));
    if let Some(want) = wanted() {
        c.eq(u64::from(kind), u64::from(want))?;
    }
    match kind {
        FIRMWARE_TYPE_UEFI => uefi(&mut c),
        _ => bios(&mut c),
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn mainCRTStartup() -> ! {
    let code = match run() {
        Ok(()) => {
            Line::new().s(NAME.as_bytes()).s(b": ok\r\n").print();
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
