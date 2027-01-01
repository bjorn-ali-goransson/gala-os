//! Display scaling (ARCHITECTURE "Display scaling (DPI)"): what a
//! program is told of the screen's DPI, by its DPI awareness, and what
//! the screen shows of its windows. What is checked is what Windows does
//! ("High DPI Desktop Application Development on Windows", "DPI-related
//! APIs and registry settings", the functions' reference pages):
//!
//! - A process with no manifest and no call is DPI unaware: its thread's
//!   awareness is DPI_AWARENESS_UNAWARE, GetDpiForSystem and
//!   LOGPIXELSX/Y are 96, GetDpiForMonitor's effective DPI is 96, its
//!   screen (SM_CXSCREEN, HORZRES) is the physical one (DESKTOPHORZRES)
//!   at 96 over the system DPI, and a window it makes is 96 DPI's
//!   (GetDpiForWindow). GetSystemMetricsForDpi and
//!   SystemParametersInfoForDpi answer at the DPI asked, whatever the
//!   awareness: a scroll bar and the icon title font twice as big at 192
//!   as at 96.
//! - SetProcessDpiAwarenessContext(PER_MONITOR_AWARE_V2) succeeds once,
//!   and again is ERROR_ACCESS_DENIED. From then on the thread is per
//!   monitor aware: GetDpiForSystem, LOGPIXELSX/Y and the effective DPI
//!   are the system DPI, the screen is the physical one,
//!   GetScaleFactorForMonitor is the scale, and a new window is at the
//!   screen's DPI; the first window stays at 96.
//! - The screen (the scenario's screen check): the unaware window's
//!   pixels are stretched by the scale, the aware one's are not.
//! - On `d` the scale changes (`gala display scale`, as the settings page
//!   does): the per-monitor-aware window gets WM_DPICHANGED, the new DPI
//!   in both words of wParam and its rectangle at the new DPI in lParam,
//!   which SetWindowPos takes; the unaware window is stretched by the new
//!   scale. On `r` it goes back to the recommended scale, with another
//!   WM_DPICHANGED; Esc ends.
//! - With `handover` on its command line (gala's own, `dpi_handover`:
//!   nothing of Windows to compare with), once the scale changed it asks
//!   for a kernel handover (GalaRequestHandover, GalaHandoverPause says
//!   when it came) and checks the user's choice came across: the
//!   effective DPI is still the one chosen, the aware window's too, and
//!   no WM_DPICHANGED came for it. Then `r` and Esc as above.
//!
//! Prints `dpi_test: unaware ...`, `dpi_test: system DPI <dpi>
//! (<percent>%), screen <w>x<h>`, `dpi_test: painted`, then `dpi_test:
//! changed to <dpi>`, (`dpi_test: after the handover: <dpi> DPI`),
//! `dpi_test: back to <dpi>` and `dpi_test: ok`, or
//! `dpi_test: check N got X (line L)` and exits with N.

#![no_std]
#![no_main]

use core::ffi::c_void;
use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use ntrt as _;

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
#[derive(Clone, Copy, Default)]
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
    fn DestroyWindow(hwnd: Hwnd) -> i32;
    fn GetWindowRect(hwnd: Hwnd, rect: *mut Rect) -> i32;
    fn GetClientRect(hwnd: Hwnd, rect: *mut Rect) -> i32;
    fn SetWindowPos(hwnd: Hwnd, after: Hwnd, x: i32, y: i32, w: i32, h: i32, flags: u32) -> i32;
    fn BeginPaint(hwnd: Hwnd, ps: *mut PaintStruct) -> Handle;
    fn EndPaint(hwnd: Hwnd, ps: *const PaintStruct) -> i32;
    fn FillRect(hdc: Handle, rect: *const Rect, brush: Handle) -> i32;
    fn GetMessageW(msg: *mut Msg, hwnd: Hwnd, min: u32, max: u32) -> i32;
    fn TranslateMessage(msg: *const Msg) -> i32;
    fn DispatchMessageW(msg: *const Msg) -> isize;
    fn PostMessageW(hwnd: Hwnd, msg: u32, wparam: usize, lparam: isize) -> i32;
    fn PostQuitMessage(code: i32);
    fn GetDC(hwnd: Hwnd) -> Handle;
    fn ReleaseDC(hwnd: Hwnd, hdc: Handle) -> i32;
    fn GetSystemMetrics(index: i32) -> i32;
    fn GetSystemMetricsForDpi(index: i32, dpi: u32) -> i32;
    fn SystemParametersInfoForDpi(
        action: u32,
        param: u32,
        out: *mut c_void,
        ini: u32,
        dpi: u32,
    ) -> i32;
    fn GetDpiForSystem() -> u32;
    fn GetDpiForWindow(hwnd: Hwnd) -> u32;
    fn SetProcessDpiAwarenessContext(context: isize) -> i32;
    fn GetThreadDpiAwarenessContext() -> isize;
    fn GetAwarenessFromDpiAwarenessContext(context: isize) -> i32;
    fn MonitorFromWindow(hwnd: Hwnd, flags: u32) -> Handle;
    fn SetForegroundWindow(hwnd: Hwnd) -> i32;
    fn InvalidateRect(hwnd: Hwnd, rect: *const Rect, erase: i32) -> i32;
}

#[link(name = "shcore", kind = "raw-dylib")]
unsafe extern "system" {
    fn GetDpiForMonitor(monitor: Handle, kind: u32, x: *mut u32, y: *mut u32) -> i32;
    fn GetScaleFactorForMonitor(monitor: Handle, scale: *mut u32) -> i32;
}

#[link(name = "gdi32", kind = "raw-dylib")]
unsafe extern "system" {
    fn GetDeviceCaps(hdc: Handle, index: i32) -> i32;
    fn CreateSolidBrush(color: u32) -> Handle;
    fn DeleteObject(object: Handle) -> i32;
}

#[link(name = "kernel32", kind = "raw-dylib")]
unsafe extern "system" {
    fn GetStdHandle(which: u32) -> Handle;
    fn WriteFile(h: Handle, buf: *const u8, len: u32, written: *mut u32, ov: *mut c_void) -> i32;
    fn ExitProcess(code: u32) -> !;
    fn GetModuleHandleW(name: *const u16) -> Handle;
    fn GetLastError() -> u32;
    fn SetLastError(code: u32);
    fn Sleep(ms: u32);
    fn GetCommandLineW() -> *const u16;
    fn CloseHandle(h: Handle) -> i32;
    fn WaitForSingleObject(h: Handle, ms: u32) -> u32;
    fn GetExitCodeProcess(h: Handle, code: *mut u32) -> i32;
    fn CreateThread(
        sa: *const c_void,
        stack: usize,
        start: extern "system" fn(*mut c_void) -> u32,
        param: *mut c_void,
        flags: u32,
        id: *mut u32,
    ) -> Handle;
    #[allow(clippy::too_many_arguments)]
    fn CreateProcessW(
        application: *const u16,
        command_line: *mut u16,
        process_attributes: *mut c_void,
        thread_attributes: *mut c_void,
        inherit: i32,
        flags: u32,
        environment: *mut c_void,
        directory: *const u16,
        startup: *const u8,
        info: *mut [usize; 3],
    ) -> i32;
}

const WM_DESTROY: u32 = 0x0002;
const WM_PAINT: u32 = 0x000f;
const WM_CLOSE: u32 = 0x0010;
const WM_KEYDOWN: u32 = 0x0100;
const WM_DPICHANGED: u32 = 0x02e0;
const VK_ESCAPE: usize = 0x1b;
const VK_D: usize = 0x44;
const VK_R: usize = 0x52;
const WS_OVERLAPPEDWINDOW: u32 = 0x00cf_0000;
const WS_VISIBLE: u32 = 0x1000_0000;
const SWP_NOZORDER: u32 = 0x0004;
const SWP_NOACTIVATE: u32 = 0x0010;
const SM_CXSCREEN: i32 = 0;
const SM_CYSCREEN: i32 = 1;
const SM_CXVSCROLL: i32 = 2;
const HORZRES: i32 = 8;
const LOGPIXELSX: i32 = 88;
const LOGPIXELSY: i32 = 90;
const DESKTOPVERTRES: i32 = 117;
const DESKTOPHORZRES: i32 = 118;
const SPI_GETICONTITLELOGFONT: u32 = 0x001f;
const MONITOR_DEFAULTTOPRIMARY: u32 = 1;
const MDT_EFFECTIVE_DPI: u32 = 0;
const DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2: isize = -4;
const ERROR_ACCESS_DENIED: u32 = 5;
/// COLORREFs (0x00BBGGRR): the unaware window's square and the aware
/// one's.
const RED: u32 = 0x0000ff;
const BLUE: u32 = 0xff0000;
const WHITE: u32 = 0xffffff;

fn out(text: &[u8]) {
    let mut written = 0;
    // SAFETY: valid buffer and output pointer.
    unsafe {
        WriteFile(
            GetStdHandle(-11i32 as u32),
            text.as_ptr(),
            text.len() as u32,
            &mut written,
            core::ptr::null_mut(),
        )
    };
}

fn out_dec(v: i64) {
    let mut s = [0u8; 21];
    let mut n = v.unsigned_abs();
    let mut i = s.len();
    loop {
        i -= 1;
        s[i] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    if v < 0 {
        i -= 1;
        s[i] = b'-';
    }
    out(&s[i..]);
}

static CHECK: AtomicU32 = AtomicU32::new(0);
static FAILED: AtomicU32 = AtomicU32::new(0);
static PAINTED: AtomicU32 = AtomicU32::new(0);
/// 0 drawn, 1 told the new scale, 2 told the recommended one again.
static PHASE: AtomicU32 = AtomicU32::new(0);
static SYSTEM: AtomicU32 = AtomicU32::new(96);
/// The scale `d` changes to (DPI).
static OTHER: AtomicU32 = AtomicU32::new(96);
static UNAWARE: AtomicUsize = AtomicUsize::new(0);
static AWARE: AtomicUsize = AtomicUsize::new(0);
/// `handover` asked (1), and the handover done and checked (2).
static HANDOVER: AtomicU32 = AtomicU32::new(0);

#[track_caller]
fn check(cond: bool, got: i64) -> Result<(), u32> {
    let n = CHECK.fetch_add(1, Ordering::SeqCst) + 1;
    if cond {
        return Ok(());
    }
    out(b"dpi_test: check ");
    out_dec(n.into());
    out(b" got ");
    out_dec(got);
    out(b" (line ");
    out_dec(core::panic::Location::caller().line().into());
    out(b")\r\n");
    Err(n)
}

/// A check in the window procedure: a failure is kept for the end.
#[track_caller]
fn check_later(cond: bool, got: i64) {
    if let Err(n) = check(cond, got) {
        let _ = FAILED.compare_exchange(0, n, Ordering::SeqCst, Ordering::SeqCst);
    }
}

fn wide(s: &str, buf: &mut [u16; 64]) -> *mut u16 {
    for (i, b) in s.bytes().enumerate() {
        buf[i] = b.into();
    }
    buf[s.len()] = 0;
    buf.as_mut_ptr()
}

fn rect(hwnd: Hwnd) -> Rect {
    let mut r = Rect::default();
    // SAFETY: a window of ours and our output.
    unsafe { GetWindowRect(hwnd, &mut r) };
    r
}

/// `C:\gala\gala.exe display scale <scale>`: its exit code.
fn gala_scale(scale: &str) -> u32 {
    let mut exe = [0u16; 64];
    let mut line = [0u16; 64];
    let mut text = [0u8; 48];
    let head = b"gala.exe display scale ";
    text[..head.len()].copy_from_slice(head);
    text[head.len()..head.len() + scale.len()].copy_from_slice(scale.as_bytes());
    let line_text = core::str::from_utf8(&text[..head.len() + scale.len()]).unwrap_or("");
    let mut startup = [0u8; 104];
    startup[0] = 104;
    let mut info = [0usize; 3];
    // SAFETY: our buffers; the handles CreateProcessW gives are closed.
    unsafe {
        if CreateProcessW(
            wide("C:\\gala\\gala.exe", &mut exe),
            wide(line_text, &mut line),
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            0,
            0,
            core::ptr::null_mut(),
            core::ptr::null(),
            startup.as_ptr(),
            &mut info,
        ) == 0
        {
            return 0xffff_0000 | GetLastError();
        }
        WaitForSingleObject(info[0] as Handle, 60_000);
        let mut code = 0xdead;
        GetExitCodeProcess(info[0] as Handle, &mut code);
        CloseHandle(info[0] as Handle);
        CloseHandle(info[1] as Handle);
        code
    }
}

fn percent(dpi: u32) -> u32 {
    (dpi * 100 + 48) / 96
}

extern "system" fn wnd_proc(hwnd: Hwnd, msg: u32, wparam: usize, lparam: isize) -> isize {
    match msg {
        WM_PAINT => {
            // SAFETY: a zeroed PAINTSTRUCT for BeginPaint to fill.
            let mut ps: PaintStruct = unsafe { core::mem::zeroed() };
            // SAFETY: the window's own paint cycle.
            let hdc = unsafe { BeginPaint(hwnd, &mut ps) };
            let mut client = Rect::default();
            // SAFETY: valid window and output.
            unsafe { GetClientRect(hwnd, &mut client) };
            let square = if hwnd as usize == UNAWARE.load(Ordering::SeqCst) { RED } else { BLUE };
            // White, then the square at client (10, 10) to (30, 30).
            for (r, colour) in
                [(client, WHITE), (Rect { left: 10, top: 10, right: 30, bottom: 30 }, square)]
            {
                // SAFETY: a brush made and freed here, drawn with on the
                // paint DC.
                unsafe {
                    let brush = CreateSolidBrush(colour);
                    FillRect(hdc, &r, brush);
                    DeleteObject(brush);
                }
            }
            // SAFETY: as BeginPaint.
            unsafe { EndPaint(hwnd, &ps) };
            let bit = if square == RED { 1 } else { 2 };
            if PAINTED.fetch_or(bit, Ordering::SeqCst) | bit == 3
                && PHASE.compare_exchange(0, 10, Ordering::SeqCst, Ordering::SeqCst).is_ok()
            {
                out(b"dpi_test: painted\r\n");
            }
            0
        }
        WM_KEYDOWN if wparam == VK_D && PHASE.load(Ordering::SeqCst) == 10 => {
            let other = OTHER.load(Ordering::SeqCst);
            let code = gala_scale(if other == 96 { "100" } else { "200" });
            check_later(code == 0, code.into());
            0
        }
        WM_KEYDOWN if wparam == VK_R && PHASE.load(Ordering::SeqCst) == 1 => {
            let code = gala_scale("recommended");
            check_later(code == 0, code.into());
            0
        }
        WM_DPICHANGED => {
            // Only the per-monitor-aware window is told.
            check_later(hwnd as usize == AWARE.load(Ordering::SeqCst), 0);
            let dpi = (wparam & 0xffff) as u32;
            check_later(dpi == (wparam >> 16) as u32 & 0xffff, wparam as i64);
            let (expected, next, said) = match PHASE.load(Ordering::SeqCst) {
                10 => (OTHER.load(Ordering::SeqCst), 1, b"dpi_test: changed to ".as_slice()),
                _ => (SYSTEM.load(Ordering::SeqCst), 2, b"dpi_test: back to ".as_slice()),
            };
            check_later(dpi == expected, dpi.into());
            // The suggested rectangle: the window's size at the new DPI.
            // SAFETY: WM_DPICHANGED's lParam is a RECT.
            let s = unsafe { *(lparam as *const Rect) };
            let old = rect(hwnd);
            let was = if next == 1 {
                SYSTEM.load(Ordering::SeqCst)
            } else {
                OTHER.load(Ordering::SeqCst)
            };
            let scaled = |v: i32| (i64::from(v) * i64::from(dpi) / i64::from(was)) as i32;
            check_later(
                s.right - s.left == scaled(old.right - old.left),
                (s.right - s.left).into(),
            );
            check_later(
                s.bottom - s.top == scaled(old.bottom - old.top),
                (s.bottom - s.top).into(),
            );
            // SAFETY: our window, moved where Windows suggests.
            unsafe {
                SetWindowPos(
                    hwnd,
                    core::ptr::null_mut(),
                    s.left,
                    s.top,
                    s.right - s.left,
                    s.bottom - s.top,
                    SWP_NOZORDER | SWP_NOACTIVATE,
                );
                InvalidateRect(hwnd, core::ptr::null(), 1);
            }
            let now = rect(hwnd);
            check_later(now.right - now.left == s.right - s.left, (now.right - now.left).into());
            // SAFETY: a plain query of our window.
            let told = unsafe { GetDpiForWindow(hwnd) };
            check_later(told == dpi, told.into());
            PHASE.store(next, Ordering::SeqCst);
            out(said);
            out_dec(dpi.into());
            out(b"\r\n");
            if next == 1 && HANDOVER.load(Ordering::SeqCst) == 1 {
                // From a thread of its own: this one goes on reading its
                // messages across it.
                // SAFETY: a thread of this program's.
                unsafe {
                    CreateThread(
                        core::ptr::null(),
                        0,
                        handed_over,
                        core::ptr::null_mut(),
                        0,
                        core::ptr::null_mut(),
                    )
                };
            }
            0
        }
        WM_KEYDOWN if wparam == VK_ESCAPE => {
            check_later(PHASE.load(Ordering::SeqCst) == 2, PHASE.load(Ordering::SeqCst).into());
            // SAFETY: the program's own windows.
            unsafe {
                DestroyWindow(UNAWARE.load(Ordering::SeqCst) as Hwnd);
                DestroyWindow(AWARE.load(Ordering::SeqCst) as Hwnd);
            }
            0
        }
        WM_DESTROY => {
            if hwnd as usize == AWARE.load(Ordering::SeqCst) {
                // SAFETY: ends this thread's message loop.
                unsafe { PostQuitMessage(0) };
            }
            0
        }
        // SAFETY: the default handling of everything else.
        _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
    }
}

/// Closes the windows if no Esc came in 180 s.
/// GalaRequestHandover (gala's test-only service 0x7f5a).
fn request_handover() -> u32 {
    let status: u32;
    // SAFETY: a system call with no arguments; the registers it may
    // change are declared.
    unsafe {
        core::arch::asm!(
            "syscall",
            inout("eax") 0x7f5au32 => status,
            inout("r10") 0usize => _,
            lateout("rcx") _,
            lateout("rdx") _,
            lateout("r8") _,
            lateout("r9") _,
            lateout("r11") _,
            options(nostack),
        );
    }
    status
}

/// GalaHandoverPause (gala's test-only service 0x7f5b): (status, the
/// kernel's generation).
fn handover_generation() -> (u32, u64) {
    let mut info = [0u64; 2];
    let status: u32;
    // SAFETY: a system call writing 16 bytes to `info`; the registers it
    // may change are declared.
    unsafe {
        core::arch::asm!(
            "syscall",
            inout("eax") 0x7f5bu32 => status,
            inout("r10") info.as_mut_ptr() => _,
            lateout("rcx") _,
            lateout("rdx") _,
            lateout("r8") _,
            lateout("r9") _,
            lateout("r11") _,
            options(nostack),
        );
    }
    (status, info[0])
}

/// `handover`: the handover asked for once the scale changed, then the
/// user's choice checked across it.
extern "system" fn handed_over(_: *mut c_void) -> u32 {
    let st = request_handover();
    check_later(st == 0, st.into());
    let mut generation = 0;
    for _ in 0..1200 {
        let (st, g) = handover_generation();
        check_later(st == 0, st.into());
        generation = g;
        if g >= 1 {
            break;
        }
        // SAFETY: a plain call.
        unsafe { Sleep(50) };
    }
    check_later(generation >= 1, generation as i64);
    let chosen = OTHER.load(Ordering::SeqCst);
    // The screen's DPI as the aware thread is told it, and its window's.
    let effective = told().map_or(0, |t| t[8] as u32);
    check_later(effective == chosen, effective.into());
    // SAFETY: a plain query of our window.
    let window = unsafe { GetDpiForWindow(AWARE.load(Ordering::SeqCst) as Hwnd) };
    check_later(window == chosen, window.into());
    check_later(PHASE.load(Ordering::SeqCst) == 1, PHASE.load(Ordering::SeqCst).into());
    HANDOVER.store(2, Ordering::SeqCst);
    out(b"dpi_test: after the handover: ");
    out_dec(chosen.into());
    out(b" DPI\r\n");
    0
}

extern "system" fn watchdog(_: *mut c_void) -> u32 {
    // SAFETY: plain calls; the window handle is the program's.
    unsafe {
        Sleep(180_000);
        PostMessageW(AWARE.load(Ordering::SeqCst) as Hwnd, WM_CLOSE, 0, 0);
    }
    0
}

/// What the calling thread is told: (system DPI, LOGPIXELSX, LOGPIXELSY,
/// SM_CXSCREEN, SM_CYSCREEN, HORZRES, DESKTOPHORZRES, DESKTOPVERTRES,
/// the effective monitor DPI).
fn told() -> Result<[i32; 9], u32> {
    // SAFETY: the screen's DC, released below; plain queries.
    unsafe {
        let hdc = GetDC(core::ptr::null_mut());
        check(!hdc.is_null(), 0)?;
        let cap = |i| GetDeviceCaps(hdc, i);
        let caps = [
            cap(LOGPIXELSX),
            cap(LOGPIXELSY),
            cap(HORZRES),
            cap(DESKTOPHORZRES),
            cap(DESKTOPVERTRES),
        ];
        ReleaseDC(core::ptr::null_mut(), hdc);
        let monitor = MonitorFromWindow(core::ptr::null_mut(), MONITOR_DEFAULTTOPRIMARY);
        let (mut x, mut y) = (0, 0);
        check(GetDpiForMonitor(monitor, MDT_EFFECTIVE_DPI, &mut x, &mut y) == 0, 0)?;
        check(x == y, y.into())?;
        Ok([
            GetDpiForSystem() as i32,
            caps[0],
            caps[1],
            GetSystemMetrics(SM_CXSCREEN),
            GetSystemMetrics(SM_CYSCREEN),
            caps[2],
            caps[3],
            caps[4],
            x as i32,
        ])
    }
}

/// The icon title font's height at `dpi`.
fn font_at(dpi: u32) -> Result<i32, u32> {
    let mut lf = [0u8; 92];
    // SAFETY: a LOGFONTW-sized buffer.
    let ok = unsafe {
        SystemParametersInfoForDpi(SPI_GETICONTITLELOGFONT, 92, lf.as_mut_ptr().cast(), 0, dpi)
    };
    check(ok != 0, 0)?;
    Ok(i32::from_le_bytes([lf[0], lf[1], lf[2], lf[3]]))
}

fn window(class: *const u16, title: &str, x: i32, y: i32, w: i32, h: i32) -> Result<Hwnd, u32> {
    let mut t = [0u16; 64];
    // SAFETY: the class registered in `run`.
    let hwnd = unsafe {
        CreateWindowExW(
            0,
            class,
            wide(title, &mut t),
            WS_OVERLAPPEDWINDOW | WS_VISIBLE,
            x,
            y,
            w,
            h,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            GetModuleHandleW(core::ptr::null()),
            core::ptr::null_mut(),
        )
    };
    check(!hwnd.is_null(), 0)?;
    Ok(hwnd)
}

/// Whether the command line has `word`.
fn asked(word: &str) -> bool {
    // SAFETY: the process's command line, NUL-terminated.
    let line = unsafe { GetCommandLineW() };
    let mut n = 0;
    // SAFETY: within the string, up to its NUL.
    while unsafe { *line.add(n) } != 0 {
        n += 1;
    }
    // SAFETY: the `n` characters just counted.
    let text = unsafe { core::slice::from_raw_parts(line, n) };
    let w: &[u8] = word.as_bytes();
    text.windows(w.len()).any(|t| t.iter().zip(w).all(|(&c, &b)| c == u16::from(b)))
}

fn run() -> Result<(), u32> {
    if asked("handover") {
        HANDOVER.store(1, Ordering::SeqCst);
    }
    // Unaware: no manifest, no call.
    // SAFETY: plain queries.
    let awareness = unsafe { GetAwarenessFromDpiAwarenessContext(GetThreadDpiAwarenessContext()) };
    check(awareness == 0, awareness.into())?;
    let [system, lx, ly, cx, cy, horz, desk_w, desk_h, effective] = told()?;
    check(system == 96 && lx == 96 && ly == 96, system.into())?;
    check(effective == 96, effective.into())?;
    check(horz == cx, horz.into())?;
    // SAFETY: plain queries, at the DPI asked whatever the awareness.
    let (bar96, bar192, bar) = unsafe {
        (
            GetSystemMetricsForDpi(SM_CXVSCROLL, 96),
            GetSystemMetricsForDpi(SM_CXVSCROLL, 192),
            GetSystemMetrics(SM_CXVSCROLL),
        )
    };
    check(bar == bar96 && bar96 > 0, bar.into())?;
    check(bar192 == 2 * bar96, bar192.into())?;
    let (font96, font192) = (font_at(96)?, font_at(192)?);
    check(font96 < 0 && font192 == 2 * font96, font192.into())?;
    out(b"dpi_test: unaware: 96 DPI, screen ");
    out_dec(cx.into());
    out(b"x");
    out_dec(cy.into());
    out(b" of ");
    out_dec(desk_w.into());
    out(b"x");
    out_dec(desk_h.into());
    out(b"\r\n");

    let mut class_name = [0u16; 64];
    let class = WndClassExW {
        size: core::mem::size_of::<WndClassExW>() as u32,
        style: 0,
        proc_: wnd_proc,
        class_extra: 0,
        window_extra: 0,
        // SAFETY: this program's module.
        instance: unsafe { GetModuleHandleW(core::ptr::null()) },
        icon: core::ptr::null_mut(),
        cursor: core::ptr::null_mut(),
        background: core::ptr::null_mut(),
        menu_name: core::ptr::null(),
        class_name: wide("GalaDpiTest", &mut class_name),
        icon_small: core::ptr::null_mut(),
    };
    // SAFETY: a filled class.
    check(unsafe { RegisterClassExW(&class) } != 0, 0)?;
    let unaware = window(class.class_name, "96 DPI", 100, 100, 300, 200)?;
    UNAWARE.store(unaware as usize, Ordering::SeqCst);
    // SAFETY: a plain query.
    let dpi = unsafe { GetDpiForWindow(unaware) };
    check(dpi == 96, dpi.into())?;
    let r = rect(unaware);
    check(r.left == 100 && r.top == 100 && r.right == 400 && r.bottom == 300, r.right.into())?;

    // Per monitor aware (v2): once.
    // SAFETY: plain calls.
    unsafe {
        check(SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2) != 0, 0)?;
        SetLastError(0);
        let again = SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
        check(again == 0, again.into())?;
        check(GetLastError() == ERROR_ACCESS_DENIED, GetLastError().into())?;
        let awareness = GetAwarenessFromDpiAwarenessContext(GetThreadDpiAwarenessContext());
        check(awareness == 2, awareness.into())?;
    }
    let [system, lx, ly, cx, cy, horz, desk_w2, desk_h2, effective] = told()?;
    check((96..=192).contains(&system), system.into())?;
    check(lx == system && ly == system && effective == system, lx.into())?;
    check(cx == desk_w && cy == desk_h && horz == desk_w, cx.into())?;
    check(desk_w2 == desk_w && desk_h2 == desk_h, desk_w2.into())?;
    let mut scale = 0;
    // SAFETY: a plain query.
    let hr = unsafe {
        GetScaleFactorForMonitor(
            MonitorFromWindow(core::ptr::null_mut(), MONITOR_DEFAULTTOPRIMARY),
            &mut scale,
        )
    };
    check(hr == 0 && scale == percent(system as u32), scale.into())?;
    let system = system as u32;
    SYSTEM.store(system, Ordering::SeqCst);
    OTHER.store(if system == 96 { 192 } else { 96 }, Ordering::SeqCst);
    out(b"dpi_test: system DPI ");
    out_dec(system.into());
    out(b" (");
    out_dec(percent(system).into());
    out(b"%), screen ");
    out_dec(cx.into());
    out(b"x");
    out_dec(cy.into());
    out(b"\r\n");
    // The first window is still 96 DPI's.
    // SAFETY: a plain query.
    let dpi = unsafe { GetDpiForWindow(unaware) };
    check(dpi == 96, dpi.into())?;
    // The aware window: at 600, 100 at 96 DPI's, in the screen's pixels.
    let at = |v: i32| v * system as i32 / 96;
    let aware = window(class.class_name, "Per monitor", at(600), at(100), at(300), at(200))?;
    AWARE.store(aware as usize, Ordering::SeqCst);
    // SAFETY: a plain query.
    let dpi = unsafe { GetDpiForWindow(aware) };
    check(dpi == system, dpi.into())?;
    // SAFETY: our window; a thread of this program's.
    unsafe {
        SetForegroundWindow(aware);
        CreateThread(
            core::ptr::null(),
            0,
            watchdog,
            core::ptr::null_mut(),
            0,
            core::ptr::null_mut(),
        );
    }
    // SAFETY: a zeroed MSG for GetMessageW to fill.
    let mut msg: Msg = unsafe { core::mem::zeroed() };
    // SAFETY: the thread's message loop.
    while unsafe { GetMessageW(&mut msg, core::ptr::null_mut(), 0, 0) } > 0 {
        // SAFETY: a message GetMessageW gave.
        unsafe {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
    check(PHASE.load(Ordering::SeqCst) == 2, PHASE.load(Ordering::SeqCst).into())?;
    let h = HANDOVER.load(Ordering::SeqCst);
    check(h != 1, h.into())?;
    match FAILED.load(Ordering::SeqCst) {
        0 => Ok(()),
        n => Err(n),
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn mainCRTStartup() -> ! {
    let code = match run() {
        Ok(()) => {
            out(b"dpi_test: ok\r\n");
            0
        }
        Err(n) => n,
    };
    // SAFETY: ends the process.
    unsafe { ExitProcess(code) }
}

#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    ntrt::report_panic(info);
    // SAFETY: ends the process.
    unsafe { ExitProcess(0xdead) }
}
