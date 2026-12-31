//! Shutting the machine down and restarting it, as a program asks
//! through user32's ExitWindowsEx (ROADMAP HW step 5; ARCHITECTURE "ACPI
//! in the kernel"). Run as SYSTEM, or as any user: every token holds
//! SeShutdownPrivilege, disabled.
//!
//! Expected results are Microsoft's documentation of ExitWindowsEx ("To
//! shut down or restart the system, the calling process must use the
//! AdjustTokenPrivileges function to enable the SE_SHUTDOWN_NAME
//! privilege"; the failure assumed is ERROR_PRIVILEGE_NOT_HELD, 1314, the
//! error of a privilege not enabled) and of AdjustTokenPrivileges:
//!
//! - The privilege enabled and disabled again: both succeed with
//!   ERROR_SUCCESS (the token holds it).
//! - `refused`, `poweroff` and `reboot`: with the privilege disabled,
//!   ExitWindowsEx(EWX_SHUTDOWN | EWX_POWEROFF) and
//!   ExitWindowsEx(EWX_REBOOT) fail with ERROR_PRIVILEGE_NOT_HELD.
//! - `poweroff`: the privilege enabled, ExitWindowsEx(EWX_SHUTDOWN |
//!   EWX_POWEROFF, a planned shutdown) turns the machine off: on gala the
//!   call does not return (the machine is off); on Windows it returns
//!   TRUE and the shutdown follows. A program still running 60 seconds
//!   later fails.
//! - `reboot`: the same with EWX_REBOOT, the machine restarted.
//!
//! Without an argument it asks for nothing (run-all.ps1 runs it so on
//! Windows: neither a refusal nor a shutdown is asked of a machine that
//! might grant it).
//!
//! Prints `shutdown_test: ok` and exits with 0, or prints
//! `shutdown_test: check N got X (line L)` and exits with N.

#![no_std]
#![no_main]

use core::ffi::c_void;
use core::ptr::null_mut;

use ntrt as _;

const NAME: &str = "shutdown_test";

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
    fn Sleep(ms: u32);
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

#[link(name = "user32", kind = "raw-dylib")]
unsafe extern "system" {
    fn ExitWindowsEx(flags: u32, reason: u32) -> Bool;
}

const TOKEN_ADJUST_PRIVILEGES: u32 = 0x20;
const TOKEN_QUERY: u32 = 8;
const SE_SHUTDOWN: u32 = 19;
const SE_PRIVILEGE_ENABLED: u32 = 2;

const EWX_SHUTDOWN: u32 = 0x1;
const EWX_REBOOT: u32 = 0x2;
const EWX_POWEROFF: u32 = 0x8;
/// SHTDN_REASON_MAJOR_OTHER | SHTDN_REASON_MINOR_OTHER |
/// SHTDN_REASON_FLAG_PLANNED.
const REASON_PLANNED: u32 = 0x8000_0000;

const ERROR_PRIVILEGE_NOT_HELD: u32 = 1314;
/// AdjustTokenPrivileges' answer when the token lacks the privilege.
const ERROR_NOT_ALL_ASSIGNED: u32 = 1300;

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

    /// A call that returned `ret` (0: failed) with last error `error`.
    #[track_caller]
    fn fails(&mut self, ret: u64, error: u32) -> Result<(), u32> {
        // SAFETY: plain call.
        let e = unsafe { GetLastError() };
        self.ok(ret == 0 && e == error, if ret == 0 { u64::from(e) } else { ret })
    }
}

/// Enables (or disables) SeShutdownPrivilege in this process's token:
/// AdjustTokenPrivileges' result and last error.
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
        let tp = [1u32, SE_SHUTDOWN, 0, if on { SE_PRIVILEGE_ENABLED } else { 0 }];
        SetLastError(0xffff);
        let r = AdjustTokenPrivileges(token, 0, tp.as_ptr(), 16, null_mut(), null_mut());
        (r, GetLastError())
    }
}

/// What the command line asks: its last word.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Ask {
    Nothing,
    Refused,
    PowerOff,
    Reboot,
}

fn asked() -> Ask {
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
    if ends(" refused") {
        Ask::Refused
    } else if ends(" poweroff") {
        Ask::PowerOff
    } else if ends(" reboot") {
        Ask::Reboot
    } else {
        Ask::Nothing
    }
}

fn exit_windows(flags: u32) -> Bool {
    // SAFETY: plain calls.
    unsafe {
        SetLastError(0);
        ExitWindowsEx(flags, REASON_PLANNED)
    }
}

fn run() -> Result<(), u32> {
    let mut c = Checks(0);
    let (r, e) = privilege(true);
    if e == ERROR_NOT_ALL_ASSIGNED {
        Line::new().s(NAME.as_bytes()).s(b": the token holds no SeShutdownPrivilege\r\n").print();
    }
    c.ok(r != 0 && e == 0, u64::from(e))?;
    let (r, e) = privilege(false);
    c.ok(r != 0 && e == 0, u64::from(e))?;
    let ask = asked();
    if ask == Ask::Nothing {
        Line::new()
            .s(NAME.as_bytes())
            .s(b": info nothing asked (refused, poweroff or reboot ask it)\r\n")
            .print();
        return Ok(());
    }
    // The privilege disabled: refused, whichever the shutdown.
    c.fails(exit_windows(EWX_SHUTDOWN | EWX_POWEROFF) as u64, ERROR_PRIVILEGE_NOT_HELD)?;
    c.fails(exit_windows(EWX_REBOOT) as u64, ERROR_PRIVILEGE_NOT_HELD)?;
    if ask == Ask::Refused {
        return Ok(());
    }
    let (r, e) = privilege(true);
    c.ok(r != 0 && e == 0, u64::from(e))?;
    let (flags, what): (u32, &[u8]) = match ask {
        Ask::Reboot => (EWX_REBOOT, b": restarting the machine\r\n"),
        _ => (EWX_SHUTDOWN | EWX_POWEROFF, b": turning the machine off\r\n"),
    };
    Line::new().s(NAME.as_bytes()).s(what).print();
    let r = exit_windows(flags);
    // SAFETY: plain call.
    let e = unsafe { GetLastError() };
    c.ok(r != 0, u64::from(e))?;
    // Windows shuts down after the call returns: give it a minute.
    // SAFETY: plain call.
    unsafe { Sleep(60_000) };
    c.ok(false, 0)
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
