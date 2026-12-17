//! Kiosk mode (ROADMAP KI): the program kiosk mode runs, as Windows'
//! Assigned Access runs one. Driven by xtask's `kiosk` and
//! `kiosk_watchdog` scenarios, which put it in the registry as the kiosk
//! program; gala's own shell, so there is no Windows run to compare with:
//! on Windows it says so and passes.
//!
//! Each start is a run, counted in HKCU\Software\gala_kiosk_test (`Runs`):
//! it prints `kiosk_test: run <n> (<mode>)`, makes an ordinary
//! overlapped window (400 x 300 at (100, 100)) painted green and shows it
//! with SW_SHOW, never maximized by itself. Then, a timer every 250 ms:
//!
//! - Kiosk mode maximizes it over the whole screen: IsZoomed, the window
//!   rectangle the monitor's, and the work area the whole monitor (no
//!   taskbar); `kiosk_test: run <n>: full screen <w>x<h>, no taskbar`.
//!   (Not within 60 s: check 2 fails.)
//! - The system keys xtask types (Alt+F4, the Windows key) reach it not:
//!   a WM_CLOSE fails check 3.
//! - Mode `watchdog`, run 1: it stops taking its messages for good
//!   (`kiosk_test: run 1: stops answering`), which kiosk mode's watchdog
//!   ends; the next run pumps.
//! - Once the work area is no longer the whole monitor, kiosk mode was
//!   left (`gala kiosk off`) and the taskbar is back: `kiosk_test: the
//!   shell is back (work area <w>x<h>)`, then `kiosk_test: ok`.
//!
//! Exits with the number of the failing check.

#![no_std]
#![no_main]

use core::ffi::c_void;
use core::sync::atomic::{AtomicU32, Ordering};

type Handle = *mut c_void;
type Hwnd = *mut c_void;
type WndProc = extern "system" fn(Hwnd, u32, usize, isize) -> isize;

#[repr(C)]
struct WndClassExW {
    size: u32,
    style: u32,
    proc_: WndProc,
    class_extra: i32,
    window_extra: i32,
    instance: Handle,
    icon: Handle,
    cursor: Handle,
    background: Handle,
    menu_name: *const u16,
    class_name: *const u16,
    icon_small: Handle,
}

#[repr(C)]
#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct Rect {
    left: i32,
    top: i32,
    right: i32,
    bottom: i32,
}

#[repr(C)]
struct PaintStruct {
    hdc: Handle,
    erase: i32,
    paint: Rect,
    restore: i32,
    inc_update: i32,
    reserved: [u8; 32],
}

#[repr(C)]
struct Msg {
    hwnd: Hwnd,
    message: u32,
    wparam: usize,
    lparam: isize,
    time: u32,
    pt: [i32; 2],
    private: u32,
}

#[repr(C)]
struct MonitorInfo {
    size: u32,
    monitor: Rect,
    work: Rect,
    flags: u32,
}

#[link(name = "user32", kind = "raw-dylib")]
unsafe extern "system" {
    fn RegisterClassExW(class: *const WndClassExW) -> u16;
    fn CreateWindowExW(
        ex_style: u32,
        class: *const u16,
        name: *const u16,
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
    fn ShowWindow(hwnd: Hwnd, cmd: i32) -> i32;
    fn UpdateWindow(hwnd: Hwnd) -> i32;
    fn GetMessageW(msg: *mut Msg, hwnd: Hwnd, min: u32, max: u32) -> i32;
    fn TranslateMessage(msg: *const Msg) -> i32;
    fn DispatchMessageW(msg: *const Msg) -> isize;
    fn SetTimer(hwnd: Hwnd, id: usize, elapse: u32, proc_: usize) -> usize;
    fn IsZoomed(hwnd: Hwnd) -> i32;
    fn GetWindowRect(hwnd: Hwnd, rect: *mut Rect) -> i32;
    fn GetClientRect(hwnd: Hwnd, rect: *mut Rect) -> i32;
    fn MonitorFromWindow(hwnd: Hwnd, flags: u32) -> Handle;
    fn GetMonitorInfoW(monitor: Handle, info: *mut MonitorInfo) -> i32;
    fn BeginPaint(hwnd: Hwnd, ps: *mut PaintStruct) -> Handle;
    fn EndPaint(hwnd: Hwnd, ps: *const PaintStruct) -> i32;
    fn FillRect(hdc: Handle, rect: *const Rect, brush: Handle) -> i32;
}

#[link(name = "gdi32", kind = "raw-dylib")]
unsafe extern "system" {
    fn CreateSolidBrush(color: u32) -> Handle;
}

#[link(name = "advapi32", kind = "raw-dylib")]
unsafe extern "system" {
    fn RegCreateKeyExW(
        key: Handle,
        sub: *const u16,
        reserved: u32,
        class: *const u16,
        options: u32,
        access: u32,
        security: *const c_void,
        result: *mut Handle,
        disposition: *mut u32,
    ) -> u32;
    fn RegQueryValueExW(
        key: Handle,
        name: *const u16,
        reserved: *mut u32,
        kind: *mut u32,
        data: *mut u8,
        len: *mut u32,
    ) -> u32;
    fn RegSetValueExW(
        key: Handle,
        name: *const u16,
        reserved: u32,
        kind: u32,
        data: *const u8,
        len: u32,
    ) -> u32;
    fn RegCloseKey(key: Handle) -> u32;
}

#[link(name = "kernel32", kind = "raw-dylib")]
unsafe extern "system" {
    fn GetModuleHandleA(name: *const u8) -> Handle;
    fn GetModuleHandleW(name: *const u16) -> Handle;
    fn GetProcAddress(module: Handle, name: *const u8) -> *mut c_void;
    fn GetStdHandle(which: u32) -> Handle;
    fn WriteFile(h: Handle, buf: *const u8, len: u32, written: *mut u32, ov: *mut c_void) -> i32;
    fn ExitProcess(code: u32) -> !;
    fn Sleep(ms: u32);
    fn GetTickCount() -> u32;
    fn GetCommandLineW() -> *const u16;
    fn GetCurrentProcessId() -> u32;
}

// The compiler's own calls (copies, stack probes) bind to these.
#[allow(dead_code)]
#[link(name = "ntdll", kind = "raw-dylib")]
unsafe extern "C" {
    fn memcpy(dst: *mut u8, src: *const u8, n: usize) -> *mut u8;
    fn __chkstk();
    fn memset(dst: *mut u8, value: i32, n: usize) -> *mut u8;
    fn memcmp(a: *const u8, b: *const u8, n: usize) -> i32;
}

#[unsafe(no_mangle)]
pub static _fltused: i32 = 0;

/// core's unwind tables name it; nothing unwinds (panics end the process).
#[unsafe(no_mangle)]
pub extern "C" fn __CxxFrameHandler3() -> ! {
    // SAFETY: ends the process.
    unsafe { ExitProcess(0xdeac) }
}

const WS_OVERLAPPEDWINDOW: u32 = 0x00cf_0000;
const SW_SHOW: i32 = 5;
const WM_DESTROY: u32 = 0x0002;
const WM_CLOSE: u32 = 0x0010;
const WM_PAINT: u32 = 0x000f;
const WM_TIMER: u32 = 0x0113;
const MONITOR_DEFAULTTONEAREST: u32 = 2;
const HKEY_CURRENT_USER: usize = 0x8000_0001;
const KEY_ALL_ACCESS: u32 = 0xf003f;
const REG_DWORD: u32 = 4;
/// The window's paint: a green xtask finds on the screen (COLORREF
/// 0x00bbggrr: RGB(0x20, 0xa0, 0x60)).
const GREEN: u32 = 0x0060_a020;
/// How long kiosk mode has to make the window full screen.
const FULL_SCREEN_MS: u32 = 60_000;

/// A small line buffer for the log.
struct Line {
    b: [u8; 160],
    n: usize,
}

impl Line {
    fn new() -> Line {
        Line { b: [0; 160], n: 0 }
    }
    fn s(&mut self, t: &str) -> &mut Line {
        for &c in t.as_bytes() {
            if self.n < self.b.len() {
                self.b[self.n] = c;
                self.n += 1;
            }
        }
        self
    }
    fn dec(&mut self, v: i64) -> &mut Line {
        if v < 0 {
            self.s("-");
        }
        let mut d = [0u8; 20];
        let (mut i, mut u) = (0, v.unsigned_abs());
        loop {
            d[i] = b'0' + (u % 10) as u8;
            i += 1;
            u /= 10;
            if u == 0 {
                break;
            }
        }
        while i > 0 {
            i -= 1;
            let c = [d[i]];
            self.s(core::str::from_utf8(&c).unwrap_or("?"));
        }
        self
    }
    fn print(&mut self) {
        self.s("\r\n");
        let mut written = 0;
        // SAFETY: our buffer and output pointer.
        unsafe {
            WriteFile(
                GetStdHandle(-11i32 as u32),
                self.b.as_ptr(),
                self.n as u32,
                &mut written,
                core::ptr::null_mut(),
            )
        };
    }
}

fn fail(check: u32, what: &str) -> ! {
    Line::new().s("kiosk_test: check ").dec(i64::from(check)).s(" failed: ").s(what).print();
    // SAFETY: ends the process.
    unsafe { ExitProcess(check) }
}

/// gala answers GalaConsoleCreate in ntdll; Windows does not.
fn on_gala() -> bool {
    // SAFETY: NUL-terminated names.
    unsafe {
        let ntdll = GetModuleHandleA(c"ntdll.dll".as_ptr().cast());
        ntdll.is_null() || !GetProcAddress(ntdll, c"GalaConsoleCreate".as_ptr().cast()).is_null()
    }
}

/// `s` as UTF-16 with a NUL.
fn wide<const N: usize>(s: &str) -> [u16; N] {
    let mut w = [0u16; N];
    for (d, c) in w.iter_mut().zip(s.encode_utf16().take(N - 1)) {
        *d = c;
    }
    w
}

/// The command line has `word` (ASCII, any case) after the program.
fn has_arg(word: &str) -> bool {
    // SAFETY: the process's NUL-terminated command line.
    let line = unsafe { GetCommandLineW() };
    let mut n = 0;
    // SAFETY: read up to the NUL.
    while unsafe { *line.add(n) } != 0 {
        n += 1;
    }
    // SAFETY: n units, read above.
    let line = unsafe { core::slice::from_raw_parts(line, n) };
    let w: [u16; 16] = wide(word);
    let w = &w[..word.len()];
    line.windows(w.len()).skip(1).any(|x| {
        x.iter().zip(w).all(|(&a, &b)| {
            let a = if (65..=90).contains(&a) { a + 32 } else { a };
            a == b
        })
    })
}

/// This start's number: HKCU\Software\gala_kiosk_test's Runs, plus one,
/// kept.
fn next_run() -> u32 {
    let sub: [u16; 32] = wide("Software\\gala_kiosk_test");
    let name: [u16; 8] = wide("Runs");
    let mut key: Handle = core::ptr::null_mut();
    let mut disposition = 0;
    // SAFETY: NUL-terminated names, our out pointers.
    let status = unsafe {
        RegCreateKeyExW(
            HKEY_CURRENT_USER as Handle,
            sub.as_ptr(),
            0,
            core::ptr::null(),
            0,
            KEY_ALL_ACCESS,
            core::ptr::null(),
            &mut key,
            &mut disposition,
        )
    };
    if status != 0 {
        fail(1, "cannot open HKCU\\Software\\gala_kiosk_test");
    }
    let mut runs = [0u8; 4];
    let (mut kind, mut len) = (0u32, 4u32);
    // SAFETY: our buffer of `len` bytes.
    let status = unsafe {
        RegQueryValueExW(
            key,
            name.as_ptr(),
            core::ptr::null_mut(),
            &mut kind,
            runs.as_mut_ptr(),
            &mut len,
        )
    };
    let run = if status == 0 && kind == REG_DWORD { u32::from_le_bytes(runs) + 1 } else { 1 };
    let data = run.to_le_bytes();
    // SAFETY: four bytes of data.
    let status = unsafe { RegSetValueExW(key, name.as_ptr(), 0, REG_DWORD, data.as_ptr(), 4) };
    // SAFETY: our key.
    unsafe { RegCloseKey(key) };
    if status != 0 {
        fail(1, "cannot keep the run count");
    }
    run
}

static RUN: AtomicU32 = AtomicU32::new(0);
static WATCHDOG: AtomicU32 = AtomicU32::new(0);
/// 0: waiting for full screen; 1: full screen; 2: done.
static PHASE: AtomicU32 = AtomicU32::new(0);
static STARTED: AtomicU32 = AtomicU32::new(0);

fn monitor_of(hwnd: Hwnd) -> MonitorInfo {
    let mut mi = MonitorInfo {
        size: core::mem::size_of::<MonitorInfo>() as u32,
        monitor: Rect::default(),
        work: Rect::default(),
        flags: 0,
    };
    // SAFETY: our window and structure.
    unsafe { GetMonitorInfoW(MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST), &mut mi) };
    mi
}

fn tick(hwnd: Hwnd) {
    let run = i64::from(RUN.load(Ordering::Relaxed));
    let mi = monitor_of(hwnd);
    let (mw, mh) = (mi.monitor.right - mi.monitor.left, mi.monitor.bottom - mi.monitor.top);
    match PHASE.load(Ordering::Relaxed) {
        0 => {
            let mut r = Rect::default();
            // SAFETY: our window and rectangle.
            let zoomed = unsafe {
                GetWindowRect(hwnd, &mut r);
                IsZoomed(hwnd) != 0
            };
            if zoomed && r == mi.monitor && mi.work == mi.monitor && mw > 0 {
                PHASE.store(1, Ordering::Relaxed);
                Line::new()
                    .s("kiosk_test: run ")
                    .dec(run)
                    .s(": full screen ")
                    .dec(i64::from(mw))
                    .s("x")
                    .dec(i64::from(mh))
                    .s(", no taskbar")
                    .print();
                if WATCHDOG.load(Ordering::Relaxed) != 0 && run == 1 {
                    Line::new().s("kiosk_test: run 1: stops answering").print();
                    loop {
                        // SAFETY: a plain sleep, its messages left untaken.
                        unsafe { Sleep(1000) };
                    }
                }
                return;
            }
            // SAFETY: a plain call.
            let waited = unsafe { GetTickCount() }.wrapping_sub(STARTED.load(Ordering::Relaxed));
            if waited > FULL_SCREEN_MS {
                let mut l = Line::new();
                l.s("kiosk_test: run ").dec(run).s(": not full screen: zoomed ");
                l.dec(i64::from(zoomed)).s(", window ").dec(i64::from(r.left)).s(",");
                l.dec(i64::from(r.top)).s(" ").dec(i64::from(r.right - r.left)).s("x");
                l.dec(i64::from(r.bottom - r.top)).s(", work area bottom ");
                l.dec(i64::from(mi.work.bottom)).s(" of ").dec(i64::from(mh)).print();
                fail(2, "kiosk mode did not make the window full screen");
            }
        }
        1 if mi.work != mi.monitor => {
            PHASE.store(2, Ordering::Relaxed);
            Line::new()
                .s("kiosk_test: the shell is back (work area ")
                .dec(i64::from(mi.work.right - mi.work.left))
                .s("x")
                .dec(i64::from(mi.work.bottom - mi.work.top))
                .s(")")
                .print();
            Line::new().s("kiosk_test: ok").print();
            // SAFETY: ends the process.
            unsafe { ExitProcess(0) }
        }
        _ => {}
    }
}

extern "system" fn wndproc(hwnd: Hwnd, msg: u32, wparam: usize, lparam: isize) -> isize {
    match msg {
        WM_PAINT => {
            let mut ps = PaintStruct {
                hdc: core::ptr::null_mut(),
                erase: 0,
                paint: Rect::default(),
                restore: 0,
                inc_update: 0,
                reserved: [0; 32],
            };
            let mut r = Rect::default();
            // SAFETY: our window, structures and brush.
            unsafe {
                let dc = BeginPaint(hwnd, &mut ps);
                GetClientRect(hwnd, &mut r);
                FillRect(dc, &r, CreateSolidBrush(GREEN));
                EndPaint(hwnd, &ps);
            }
            0
        }
        WM_TIMER => {
            tick(hwnd);
            0
        }
        // Alt+F4 (and nothing else here) would close it: kiosk mode holds
        // the system keys back.
        WM_CLOSE => fail(3, "WM_CLOSE: a system key reached the kiosk program"),
        WM_DESTROY => 0,
        // SAFETY: the default handling.
        _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn mainCRTStartup() -> ! {
    if !on_gala() {
        Line::new().s("kiosk_test: skipped (gala's kiosk mode)").print();
        // SAFETY: ends the process.
        unsafe { ExitProcess(0) }
    }
    let watchdog = has_arg("watchdog");
    WATCHDOG.store(u32::from(watchdog), Ordering::Relaxed);
    let run = next_run();
    RUN.store(run, Ordering::Relaxed);
    // SAFETY: plain calls.
    let (pid, now) = unsafe { (GetCurrentProcessId(), GetTickCount()) };
    STARTED.store(now, Ordering::Relaxed);
    Line::new()
        .s("kiosk_test: run ")
        .dec(i64::from(run))
        .s(" (")
        .s(if watchdog { "watchdog" } else { "restart" })
        .s(", pid ")
        .dec(i64::from(pid))
        .s(")")
        .print();
    let class: [u16; 16] = wide("KioskTest");
    let title: [u16; 16] = wide("Kiosk test");
    // SAFETY: our class structure, names and window procedure.
    let hwnd = unsafe {
        let instance = GetModuleHandleW(core::ptr::null());
        let wc = WndClassExW {
            size: core::mem::size_of::<WndClassExW>() as u32,
            style: 0,
            proc_: wndproc,
            class_extra: 0,
            window_extra: 0,
            instance,
            icon: core::ptr::null_mut(),
            cursor: core::ptr::null_mut(),
            background: core::ptr::null_mut(),
            menu_name: core::ptr::null(),
            class_name: class.as_ptr(),
            icon_small: core::ptr::null_mut(),
        };
        if RegisterClassExW(&wc) == 0 {
            fail(4, "RegisterClassExW");
        }
        CreateWindowExW(
            0,
            class.as_ptr(),
            title.as_ptr(),
            WS_OVERLAPPEDWINDOW,
            100,
            100,
            400,
            300,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            instance,
            core::ptr::null_mut(),
        )
    };
    if hwnd.is_null() {
        fail(4, "CreateWindowExW");
    }
    // SAFETY: our window.
    unsafe {
        ShowWindow(hwnd, SW_SHOW);
        UpdateWindow(hwnd);
        SetTimer(hwnd, 1, 250, 0);
    }
    let mut msg = Msg {
        hwnd: core::ptr::null_mut(),
        message: 0,
        wparam: 0,
        lparam: 0,
        time: 0,
        pt: [0; 2],
        private: 0,
    };
    // SAFETY: our message structure.
    while unsafe { GetMessageW(&mut msg, core::ptr::null_mut(), 0, 0) } > 0 {
        // SAFETY: the message GetMessageW gave.
        unsafe {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
    fail(5, "the message loop ended");
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    // SAFETY: ends the process.
    unsafe { ExitProcess(0xdead) }
}
