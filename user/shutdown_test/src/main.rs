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
//! - `sleep` (powrprof's SetSuspendState, ROADMAP HW step 5 (i)): with
//!   the privilege disabled SetSuspendState(FALSE, FALSE, FALSE) fails
//!   with ERROR_PRIVILEGE_NOT_HELD (Microsoft's documentation: "the
//!   calling process must have the SE_SHUTDOWN_NAME privilege");
//!   enabled, a thread of the program calls it while a hidden top-level
//!   window pumps its messages: the window gets WM_POWERBROADCAST with
//!   PBT_APMSUSPEND before the sleep and PBT_APMRESUMEAUTOMATIC after
//!   the wake ("delivered every time the system resumes"), the call
//!   returns TRUE once the machine is awake again, and the tick count
//!   (GetTickCount64, which counts the time asleep) says it took over a
//!   second (the host keeps the machine asleep for two).
//! - `sleep_refused`: the privilege enabled, on a machine that offers no
//!   sleep (no `\_S3`): FALSE with ERROR_NOT_SUPPORTED (assumed: the
//!   documentation names no error for it), and no broadcast.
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
use core::sync::atomic::Ordering::Relaxed;
use core::sync::atomic::{AtomicBool, AtomicUsize};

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
    fn GetTickCount64() -> u64;
    fn LoadLibraryA(name: *const u8) -> Handle;
    fn GetProcAddress(module: Handle, name: *const u8) -> *mut c_void;
    fn GetModuleHandleW(name: *const u16) -> Handle;
    fn CreateThread(
        attrs: *mut c_void,
        stack: usize,
        start: extern "system" fn(*mut c_void) -> u32,
        param: *mut c_void,
        flags: u32,
        id: *mut u32,
    ) -> Handle;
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
    fn RegisterClassW(class: *const WndClassW) -> u16;
    fn CreateWindowExW(
        ex_style: u32,
        class: *const u16,
        title: *const u16,
        style: u32,
        x: i32,
        y: i32,
        w: i32,
        h: i32,
        parent: Hwnd,
        menu: Handle,
        instance: Handle,
        param: *mut c_void,
    ) -> Hwnd;
    fn DefWindowProcW(hwnd: Hwnd, msg: u32, wparam: usize, lparam: isize) -> isize;
    fn GetMessageW(msg: *mut [u64; 6], hwnd: Hwnd, min: u32, max: u32) -> Bool;
    fn DispatchMessageW(msg: *const [u64; 6]) -> isize;
    fn PeekMessageW(msg: *mut [u64; 6], hwnd: Hwnd, min: u32, max: u32, remove: u32) -> Bool;
    fn PostMessageW(hwnd: Hwnd, msg: u32, wparam: usize, lparam: isize) -> Bool;
}

type Hwnd = usize;

#[repr(C)]
struct WndClassW {
    style: u32,
    proc_: extern "system" fn(Hwnd, u32, usize, isize) -> isize,
    cls_extra: i32,
    wnd_extra: i32,
    instance: Handle,
    icon: Handle,
    cursor: Handle,
    background: Handle,
    menu_name: *const u16,
    class_name: *const u16,
}

/// powrprof's SetSuspendState(bHibernate, bForce, bWakeupEventsDisabled).
type SetSuspendState = extern "system" fn(u8, u8, u8) -> u8;

const WM_POWERBROADCAST: u32 = 0x218;
const PBT_APMSUSPEND: usize = 0x4;
const PBT_APMRESUMEAUTOMATIC: usize = 0x12;
/// The sleeping thread's answer to the window: SetSuspendState's result
/// in wParam, its last error in lParam.
const WM_APP_SLEPT: u32 = 0x8000;
const ERROR_NOT_SUPPORTED: u32 = 50;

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
    Sleep,
    SleepRefused,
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
    } else if ends(" sleep_refused") {
        Ask::SleepRefused
    } else if ends(" sleep") {
        Ask::Sleep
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

/// powrprof's SetSuspendState, loaded (not imported: the other modes run
/// where powrprof is not installed).
fn set_suspend_state() -> Option<SetSuspendState> {
    // SAFETY: NUL-terminated names; the export has this signature.
    unsafe {
        let m = LoadLibraryA(c"powrprof.dll".as_ptr().cast());
        if m.is_null() {
            return None;
        }
        let f = GetProcAddress(m, c"SetSuspendState".as_ptr().cast());
        (!f.is_null()).then(|| core::mem::transmute::<*mut c_void, SetSuspendState>(f))
    }
}

/// The WM_POWERBROADCAST events the window got, in order.
static EVENTS: [AtomicUsize; 8] = [const { AtomicUsize::new(0) }; 8];
static EVENT_COUNT: AtomicUsize = AtomicUsize::new(0);
/// SetSuspendState's answer (the thread's WM_APP_SLEPT): result, last
/// error, milliseconds the call took; ANSWERED once it came.
static ANSWER: [AtomicUsize; 3] = [const { AtomicUsize::new(0) }; 3];
static ANSWERED: AtomicBool = AtomicBool::new(false);
static WINDOW: AtomicUsize = AtomicUsize::new(0);
static SUSPEND: AtomicUsize = AtomicUsize::new(0);

extern "system" fn window_proc(hwnd: Hwnd, msg: u32, wparam: usize, lparam: isize) -> isize {
    match msg {
        WM_POWERBROADCAST => {
            Line::new()
                .s(NAME.as_bytes())
                .s(b": WM_POWERBROADCAST ")
                .hex(wparam as u64)
                .s(b"\r\n")
                .print();
            let n = EVENT_COUNT.load(Relaxed);
            if let Some(slot) = EVENTS.get(n) {
                slot.store(wparam, Relaxed);
                EVENT_COUNT.store(n + 1, Relaxed);
            }
            1
        }
        WM_APP_SLEPT => {
            ANSWER[0].store(wparam & 0xffff_ffff, Relaxed);
            ANSWER[1].store(lparam as usize & 0xffff_ffff, Relaxed);
            ANSWER[2].store(wparam >> 32, Relaxed);
            ANSWERED.store(true, Relaxed);
            0
        }
        // SAFETY: the arguments the window procedure was given.
        _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
    }
}

/// The thread that asks to sleep: SetSuspendState(FALSE, FALSE, FALSE),
/// then its answer posted to the window.
extern "system" fn sleeper(_: *mut c_void) -> u32 {
    let f = SUSPEND.load(Relaxed);
    if f == 0 {
        return 1;
    }
    // SAFETY: SetSuspendState's address (set before the thread starts);
    // plain calls.
    unsafe {
        let f = core::mem::transmute::<usize, SetSuspendState>(f);
        Sleep(200);
        Line::new().s(NAME.as_bytes()).s(b": SetSuspendState(FALSE, FALSE, FALSE)\r\n").print();
        let before = GetTickCount64();
        SetLastError(0);
        let r = f(0, 0, 0);
        let e = GetLastError();
        let took = GetTickCount64() - before;
        PostMessageW(
            WINDOW.load(Relaxed),
            WM_APP_SLEPT,
            usize::from(r) | (took as usize) << 32,
            e as isize,
        );
    }
    0
}

/// `sleep` and `sleep_refused`: the privilege disabled then enabled.
fn sleep(c: &mut Checks, offered: bool) -> Result<(), u32> {
    let f = set_suspend_state();
    c.ok(f.is_some(), 0)?;
    let f = f.ok_or(c.0)?;
    let (r, e) = privilege(false);
    c.ok(r != 0 && e == 0, u64::from(e))?;
    // SAFETY: plain call.
    unsafe { SetLastError(0) };
    c.fails(u64::from(f(0, 0, 0)), ERROR_PRIVILEGE_NOT_HELD)?;
    let (r, e) = privilege(true);
    c.ok(r != 0 && e == 0, u64::from(e))?;
    let class: [u16; 14] = {
        let mut w = [0u16; 14];
        for (d, b) in w.iter_mut().zip(b"shutdown_test") {
            *d = u16::from(*b);
        }
        w
    };
    // SAFETY: a class and a window of this thread.
    unsafe {
        let instance = GetModuleHandleW(null_mut());
        let wc = WndClassW {
            style: 0,
            proc_: window_proc,
            cls_extra: 0,
            wnd_extra: 0,
            instance,
            icon: null_mut(),
            cursor: null_mut(),
            background: null_mut(),
            menu_name: core::ptr::null(),
            class_name: class.as_ptr(),
        };
        c.ok(RegisterClassW(&wc) != 0, 0)?;
        let w = CreateWindowExW(
            0,
            class.as_ptr(),
            class.as_ptr(),
            0,
            0,
            0,
            200,
            100,
            0,
            null_mut(),
            instance,
            null_mut(),
        );
        c.ok(w != 0, u64::from(GetLastError()))?;
        WINDOW.store(w, Relaxed);
        SUSPEND.store(f as usize, Relaxed);
        let t = CreateThread(null_mut(), 0, sleeper, null_mut(), 0, null_mut());
        c.ok(!t.is_null(), u64::from(GetLastError()))?;
        let mut msg = [0u64; 6];
        while !ANSWERED.load(Relaxed) && GetMessageW(&mut msg, 0, 0, 0) > 0 {
            DispatchMessageW(&msg);
        }
        // PBT_APMRESUMEAUTOMATIC and the call's return come in no set
        // order: the messages pumped up to 10 s more for it.
        let resumed = || {
            EVENTS[..EVENT_COUNT.load(Relaxed).min(8)]
                .iter()
                .any(|e| e.load(Relaxed) == PBT_APMRESUMEAUTOMATIC)
        };
        let until = GetTickCount64() + 10_000;
        while offered && !resumed() && GetTickCount64() < until {
            while PeekMessageW(&mut msg, 0, 0, 0, 1) != 0 {
                DispatchMessageW(&msg);
            }
            Sleep(20);
        }
        let (r, e, took) =
            (ANSWER[0].load(Relaxed), ANSWER[1].load(Relaxed), ANSWER[2].load(Relaxed) as u64);
        let mut events = [0usize; 8];
        let count = EVENT_COUNT.load(Relaxed);
        for (d, s) in events.iter_mut().zip(EVENTS.iter()) {
            *d = s.load(Relaxed);
        }
        let events = &events[..count];
        if !offered {
            c.ok(r == 0 && e as u32 == ERROR_NOT_SUPPORTED, e as u64)?;
            c.ok(events.is_empty(), events.len() as u64)?;
            Line::new()
                .s(NAME.as_bytes())
                .s(b": the sleep was refused: ERROR_NOT_SUPPORTED\r\n")
                .print();
            return Ok(());
        }
        c.ok(r != 0, e as u64)?;
        Line::new()
            .s(NAME.as_bytes())
            .s(b": SetSuspendState returned TRUE after ")
            .dec(took)
            .s(b" ms\r\n")
            .print();
        c.ok(took >= 1000, took)?;
        c.ok(events.first() == Some(&PBT_APMSUSPEND), events.len() as u64)?;
        c.ok(events.contains(&PBT_APMRESUMEAUTOMATIC), events.len() as u64)?;
    }
    Ok(())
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
    if ask == Ask::Sleep || ask == Ask::SleepRefused {
        return sleep(&mut c, ask == Ask::Sleep);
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
