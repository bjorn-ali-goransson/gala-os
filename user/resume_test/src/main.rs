//! Waking from sleep (ROADMAP HW step 5 (i); ARCHITECTURE "Sleep (S3)"):
//! what wakes the machine, and what a program is told after the wake.
//! Run as SYSTEM (SeShutdownPrivilege is enabled for the sleep).
//!
//! Expected results are Microsoft's documentation:
//! - SetWaitableTimer with fResume TRUE: "If the system does not support
//!   a restore, the function succeeds but GetLastError returns
//!   ERROR_NOT_SUPPORTED"; where it does, the timer wakes the machine
//!   from sleep when it expires (the last error untouched).
//! - WM_POWERBROADCAST: PBT_APMRESUMEAUTOMATIC "is sent with every
//!   resume"; "if the system wakes due to user activity (such as pressing
//!   the power button) or if the system detects user interaction at the
//!   physical console (such as mouse or keyboard input) after waking
//!   unattended, the system first broadcasts the PBT_APMRESUMEAUTOMATIC
//!   event, then it broadcasts the PBT_APMRESUMESUSPEND event".
//! - CallNtPowerInformation's LastSleepTime and LastWakeTime: "the
//!   interrupt-time count, in 100-nanosecond units, at the last system
//!   sleep time" and "at the last system wake time" (a ULONGLONG each).
//! - SetSuspendState's bWakeupEventsDisabled: "If this parameter is TRUE,
//!   the system disables all wake events".
//!
//! Modes (the command line's last word):
//! - `timer`: a wake timer due in 5 s, then SetSuspendState(FALSE, FALSE,
//!   FALSE) on a thread while a hidden window pumps its messages. Nobody
//!   wakes the machine: the timer does. The call returns TRUE over 4 s
//!   later, the timer is signaled, the machine slept over 2 s between
//!   LastSleepTime and LastWakeTime, the window got PBT_APMSUSPEND and
//!   PBT_APMRESUMEAUTOMATIC and, nobody being at the machine,
//!   no PBT_APMRESUMESUSPEND; then `resume_test: nobody at the machine:
//!   waiting for a key` and, once a key is pressed, PBT_APMRESUMESUSPEND.
//! - `person`: no timer; the machine is woken by a person (the host's
//!   power button, or a key): PBT_APMRESUMEAUTOMATIC then
//!   PBT_APMRESUMESUSPEND with no more input, and the machine stays on
//!   (the power button that woke it is not taken as a press).
//! - `disabled`: a wake timer due in 3 s, and SetSuspendState(FALSE,
//!   FALSE, TRUE): the timer does not wake the machine; the host wakes it
//!   8 s later (the call takes over 7 s), and the timer is signaled then.
//! - `refused`: on a machine that cannot sleep: SetWaitableTimer with
//!   fResume succeeds with ERROR_NOT_SUPPORTED, SetSuspendState fails
//!   with ERROR_NOT_SUPPORTED.
//!
//! Without an argument it asks for nothing (a machine that might sleep
//! is not put to sleep).
//!
//! Prints `resume_test: ok` and exits with 0, or prints
//! `resume_test: check N got X (line L)` and exits with N.

#![no_std]
#![no_main]

use core::ffi::c_void;
use core::ptr::null_mut;
use core::sync::atomic::Ordering::Relaxed;
use core::sync::atomic::{AtomicBool, AtomicUsize};

use ntrt as _;

const NAME: &str = "resume_test";

type Handle = *mut c_void;
type Bool = i32;
type Hwnd = usize;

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
    fn GetModuleHandleW(name: *const u16) -> Handle;
    fn CreateThread(
        attrs: *mut c_void,
        stack: usize,
        start: extern "system" fn(*mut c_void) -> u32,
        param: *mut c_void,
        flags: u32,
        id: *mut u32,
    ) -> Handle;
    fn CreateWaitableTimerW(attrs: *mut c_void, manual: Bool, name: *const u16) -> Handle;
    fn SetWaitableTimer(
        h: Handle,
        due: *const i64,
        period: i32,
        routine: usize,
        arg: usize,
        resume: Bool,
    ) -> Bool;
    fn WaitForSingleObject(h: Handle, ms: u32) -> u32;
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

#[link(name = "powrprof", kind = "raw-dylib")]
unsafe extern "system" {
    fn SetSuspendState(hibernate: u8, force: u8, wakes_disabled: u8) -> u8;
    fn CallNtPowerInformation(
        level: u32,
        input: *const c_void,
        input_length: u32,
        output: *mut c_void,
        output_length: u32,
    ) -> u32;
}

#[link(name = "user32", kind = "raw-dylib")]
unsafe extern "system" {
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

const WM_POWERBROADCAST: u32 = 0x218;
const PBT_APMSUSPEND: usize = 0x4;
const PBT_APMRESUMESUSPEND: usize = 0x7;
const PBT_APMRESUMEAUTOMATIC: usize = 0x12;
/// The sleeping thread's answer to the window: SetSuspendState's result
/// and the milliseconds it took in wParam, its last error in lParam.
const WM_APP_SLEPT: u32 = 0x8000;

/// POWER_INFORMATION_LEVEL's LastWakeTime and LastSleepTime.
const LAST_WAKE_TIME: u32 = 14;
const LAST_SLEEP_TIME: u32 = 15;

const ERROR_NOT_SUPPORTED: u32 = 50;
const TOKEN_ADJUST_PRIVILEGES: u32 = 0x20;
const TOKEN_QUERY: u32 = 8;
const SE_SHUTDOWN: u32 = 19;
const SE_PRIVILEGE_ENABLED: u32 = 2;
const WAIT_OBJECT_0: u32 = 0;
/// 100 ns units in a millisecond.
const UNITS_PER_MS: u64 = 10_000;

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
        Self { buf: [0; 200], n: 0 }.s(NAME.as_bytes()).s(b": ")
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
        print(b"\r\n");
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
            .s(b"check ")
            .dec(u64::from(self.0))
            .s(b" got ")
            .hex(got)
            .s(b" (line ")
            .dec(u64::from(core::panic::Location::caller().line()))
            .s(b")")
            .print();
        Err(self.0)
    }
}

/// Enables SeShutdownPrivilege in this process's token.
fn enable_shutdown_privilege() -> bool {
    let mut token = null_mut();
    // SAFETY: this process's own token; TOKEN_PRIVILEGES with one entry
    // (count, LUID low and high, attributes).
    unsafe {
        if OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &mut token)
            == 0
        {
            return false;
        }
        let tp = [1u32, SE_SHUTDOWN, 0, SE_PRIVILEGE_ENABLED];
        SetLastError(0xffff);
        AdjustTokenPrivileges(token, 0, tp.as_ptr(), 16, null_mut(), null_mut()) != 0
            && GetLastError() == 0
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Ask {
    Nothing,
    Timer,
    Person,
    Disabled,
    Refused,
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
    if ends(" timer") {
        Ask::Timer
    } else if ends(" person") {
        Ask::Person
    } else if ends(" disabled") {
        Ask::Disabled
    } else if ends(" refused") {
        Ask::Refused
    } else {
        Ask::Nothing
    }
}

/// CallNtPowerInformation's ULONGLONG at `level`: (status, value).
fn power_time(level: u32) -> (u32, u64) {
    let mut v = 0u64;
    // SAFETY: an 8-byte output buffer.
    let s = unsafe { CallNtPowerInformation(level, null_mut(), 0, (&raw mut v).cast(), 8) };
    (s, v)
}

/// A wake timer due `ms` from now: the timer, SetWaitableTimer's result
/// and the last error it left (set to 0 before).
fn wake_timer(ms: u64) -> (Handle, Bool, u32) {
    // SAFETY: an unnamed manual-reset timer; a relative due time.
    unsafe {
        let t = CreateWaitableTimerW(null_mut(), 1, core::ptr::null());
        let due = -((ms * UNITS_PER_MS) as i64);
        SetLastError(0);
        let r = SetWaitableTimer(t, &due, 0, 0, 0, 1);
        (t, r, GetLastError())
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
static WAKES_DISABLED: AtomicBool = AtomicBool::new(false);

extern "system" fn window_proc(hwnd: Hwnd, msg: u32, wparam: usize, lparam: isize) -> isize {
    match msg {
        WM_POWERBROADCAST => {
            Line::new().s(b"WM_POWERBROADCAST ").hex(wparam as u64).print();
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

/// The thread that asks to sleep, then posts its answer to the window.
extern "system" fn sleeper(_: *mut c_void) -> u32 {
    let disabled = WAKES_DISABLED.load(Relaxed);
    // SAFETY: plain calls.
    unsafe {
        Sleep(200);
        Line::new()
            .s(b"SetSuspendState(FALSE, FALSE, ")
            .s(if disabled { b"TRUE)" } else { b"FALSE)" })
            .print();
        let before = GetTickCount64();
        SetLastError(0);
        let r = SetSuspendState(0, 0, u8::from(disabled));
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

/// The events the window got so far.
fn events() -> ([usize; 8], usize) {
    let mut events = [0usize; 8];
    let count = EVENT_COUNT.load(Relaxed).min(8);
    for (d, s) in events.iter_mut().zip(EVENTS.iter()) {
        *d = s.load(Relaxed);
    }
    (events, count)
}

fn got(event: usize) -> bool {
    let (e, n) = events();
    e[..n].contains(&event)
}

/// Pumps the window's messages until `done` or `ms` passed.
fn pump_until(ms: u64, done: impl Fn() -> bool) {
    let mut msg = [0u64; 6];
    // SAFETY: plain calls on this thread's queue.
    unsafe {
        let until = GetTickCount64() + ms;
        while !done() && GetTickCount64() < until {
            while PeekMessageW(&mut msg, 0, 0, 0, 1) != 0 {
                DispatchMessageW(&msg);
            }
            Sleep(20);
        }
    }
}

/// The window, the sleep on its thread, and the call's answer: (result,
/// last error, milliseconds).
fn sleep_with_window(c: &mut Checks, wakes_disabled: bool) -> Result<(usize, usize, u64), u32> {
    let class: [u16; 12] = {
        let mut w = [0u16; 12];
        for (d, b) in w.iter_mut().zip(NAME.as_bytes()) {
            *d = u16::from(*b);
        }
        w
    };
    WAKES_DISABLED.store(wakes_disabled, Relaxed);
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
        let t = CreateThread(null_mut(), 0, sleeper, null_mut(), 0, null_mut());
        c.ok(!t.is_null(), u64::from(GetLastError()))?;
        let mut msg = [0u64; 6];
        while !ANSWERED.load(Relaxed) && GetMessageW(&mut msg, 0, 0, 0) > 0 {
            DispatchMessageW(&msg);
        }
    }
    // PBT_APMRESUMEAUTOMATIC and the call's return come in no set order.
    pump_until(10_000, || got(PBT_APMRESUMEAUTOMATIC));
    let (r, e, took) =
        (ANSWER[0].load(Relaxed), ANSWER[1].load(Relaxed), ANSWER[2].load(Relaxed) as u64);
    Line::new()
        .s(b"SetSuspendState returned ")
        .dec(r as u64)
        .s(b" after ")
        .dec(took)
        .s(b" ms")
        .print();
    c.ok(r != 0, e as u64)?;
    let (e, n) = events();
    c.ok(n >= 2 && e[0] == PBT_APMSUSPEND && e[1] == PBT_APMRESUMEAUTOMATIC, n as u64)?;
    Ok((r, e[0], took))
}

/// LastSleepTime and LastWakeTime: the wake after the sleep, at least
/// `asleep_ms` between them and no more than `took_ms`.
fn sleep_times(c: &mut Checks, asleep_ms: u64, took_ms: u64) -> Result<(), u32> {
    let (s, slept) = power_time(LAST_SLEEP_TIME);
    c.ok(s == 0, u64::from(s))?;
    let (s, woke) = power_time(LAST_WAKE_TIME);
    c.ok(s == 0, u64::from(s))?;
    Line::new()
        .s(b"LastSleepTime ")
        .dec(slept)
        .s(b", LastWakeTime ")
        .dec(woke)
        .s(b" (asleep ")
        .dec(woke.saturating_sub(slept) / UNITS_PER_MS)
        .s(b" ms)")
        .print();
    c.ok(slept != 0 && woke > slept, woke)?;
    let asleep = (woke - slept) / UNITS_PER_MS;
    c.ok(asleep >= asleep_ms && asleep <= took_ms, asleep)
}

fn timer(c: &mut Checks) -> Result<(), u32> {
    let (t, r, e) = wake_timer(5000);
    c.ok(r != 0 && e == 0, u64::from(e))?;
    Line::new().s(b"a wake timer due in 5000 ms").print();
    let (_, _, took) = sleep_with_window(c, false)?;
    c.ok((4000..60_000).contains(&took), took)?;
    // SAFETY: the timer made above.
    c.ok(unsafe { WaitForSingleObject(t, 0) } == WAIT_OBJECT_0, 0)?;
    sleep_times(c, 2000, took)?;
    // Nobody is at the machine: no PBT_APMRESUMESUSPEND before a key.
    pump_until(2000, || got(PBT_APMRESUMESUSPEND));
    c.ok(!got(PBT_APMRESUMESUSPEND), EVENT_COUNT.load(Relaxed) as u64)?;
    Line::new().s(b"nobody at the machine: waiting for a key").print();
    pump_until(30_000, || got(PBT_APMRESUMESUSPEND));
    c.ok(got(PBT_APMRESUMESUSPEND), EVENT_COUNT.load(Relaxed) as u64)?;
    let (e, n) = events();
    c.ok(n == 3 && e[2] == PBT_APMRESUMESUSPEND, n as u64)
}

fn person(c: &mut Checks) -> Result<(), u32> {
    let (_, _, took) = sleep_with_window(c, false)?;
    c.ok(took >= 1000, took)?;
    sleep_times(c, 1000, took)?;
    pump_until(10_000, || got(PBT_APMRESUMESUSPEND));
    let (e, n) = events();
    c.ok(n == 3 && e[2] == PBT_APMRESUMESUSPEND, n as u64)?;
    // Still on a while later: the power button that woke the machine was
    // not a press.
    // SAFETY: plain call.
    unsafe { Sleep(2000) };
    Line::new().s(b"the machine stayed on after the wake").print();
    Ok(())
}

fn disabled(c: &mut Checks) -> Result<(), u32> {
    let (t, r, e) = wake_timer(3000);
    c.ok(r != 0 && e == 0, u64::from(e))?;
    let (_, _, took) = sleep_with_window(c, true)?;
    c.ok(took >= 7000, took)?;
    // SAFETY: the timer made above.
    c.ok(unsafe { WaitForSingleObject(t, 0) } == WAIT_OBJECT_0, 0)?;
    sleep_times(c, 6000, took)
}

fn refused(c: &mut Checks) -> Result<(), u32> {
    let (_, r, e) = wake_timer(60_000);
    c.ok(r != 0 && e == ERROR_NOT_SUPPORTED, u64::from(e))?;
    Line::new().s(b"SetWaitableTimer(fResume): TRUE, ERROR_NOT_SUPPORTED").print();
    // SAFETY: plain calls.
    let (r, e) = unsafe {
        SetLastError(0);
        let r = SetSuspendState(0, 0, 0);
        (r, GetLastError())
    };
    c.ok(r == 0 && e == ERROR_NOT_SUPPORTED, u64::from(e))?;
    Line::new().s(b"the sleep was refused: ERROR_NOT_SUPPORTED").print();
    Ok(())
}

fn run() -> Result<(), u32> {
    let mut c = Checks(0);
    let ask = asked();
    if ask == Ask::Nothing {
        Line::new().s(b"info nothing asked (timer, person, disabled or refused ask it)").print();
        return Ok(());
    }
    c.ok(enable_shutdown_privilege(), 0)?;
    match ask {
        Ask::Timer => timer(&mut c),
        Ask::Person => person(&mut c),
        Ask::Disabled => disabled(&mut c),
        Ask::Refused => refused(&mut c),
        Ask::Nothing => Ok(()),
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn mainCRTStartup() -> ! {
    let code = match run() {
        Ok(()) => {
            Line::new().s(b"ok").print();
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
