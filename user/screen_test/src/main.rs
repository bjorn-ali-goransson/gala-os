//! The screen as a program sees it, at whatever size and in whatever
//! pixel format the machine's firmware gave gala (ROADMAP HW step 4:
//! a laptop's panel at 1920 x 1080, 2560 x 1600 or larger, a GOP or VBE
//! mode of 16, 24 or 32 bits a pixel). What Windows answers on any
//! single-screen machine at 100% scaling:
//!
//! - GetSystemMetrics' SM_CXSCREEN and SM_CYSCREEN are the screen's size,
//!   and with one monitor the virtual screen is the same rectangle
//!   (SM_XVIRTUALSCREEN, SM_YVIRTUALSCREEN 0; SM_CXVIRTUALSCREEN,
//!   SM_CYVIRTUALSCREEN the size); SM_CMONITORS is 1.
//! - The screen's DC (GetDC(NULL)) has HORZRES and VERTRES of that size,
//!   DESKTOPHORZRES and DESKTOPVERTRES too (no scaling), BITSPIXEL 32
//!   and PLANES 1 -- a Windows desktop is 32 bits a pixel whatever the
//!   panel takes -- and LOGPIXELSX = LOGPIXELSY = 96, which is
//!   GetDpiForSystem's answer (100%: what gala tells every program,
//!   ROADMAP HW).
//! - The work area (SPI_GETWORKAREA) starts at (0, 0), is the screen's
//!   width, and stops above the taskbar, which is at the screen's
//!   bottom edge.
//! - An application window (WS_OVERLAPPEDWINDOW) at (0, 0) as wide as
//!   the screen and half as high gets that rectangle (GetWindowRect) and
//!   a client area inside it; it paints eight vertical bars across the
//!   client area (red, green, blue, white, yellow, cyan, magenta, grey
//!   0x808080), which xtask's screen check finds on the screen at their
//!   places for the screen's size, and takes the keyboard (Esc ends it).
//!
//! Prints `screen_test: screen <w>x<h>, 32 bits a pixel, 96 dpi`, then
//! `screen_test: painted` once the bars are drawn (the screen check's
//! trigger), and after Esc (the check's last input) `screen_test: ok`;
//! or `screen_test: check N got X (line L)` and exits with N. A thread
//! closes the window after 120 s without Esc (a failure).

#![no_std]
#![no_main]

use core::ffi::c_void;
use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering};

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
    fn GetDpiForSystem() -> u32;
    fn SystemParametersInfoW(action: u32, param: u32, out: *mut c_void, ini: u32) -> i32;
    fn SetForegroundWindow(hwnd: Hwnd) -> i32;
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
    fn Sleep(ms: u32);
    fn CreateThread(
        sa: *const c_void,
        stack: usize,
        start: extern "system" fn(*mut c_void) -> u32,
        param: *mut c_void,
        flags: u32,
        id: *mut u32,
    ) -> Handle;
}

// What the compiler's output expects from a C runtime.
#[unsafe(no_mangle)]
pub static _fltused: i32 = 0;

#[unsafe(no_mangle)]
pub extern "C" fn __CxxFrameHandler3() -> ! {
    // SAFETY: ends the process.
    unsafe { ExitProcess(0xdeac) }
}

#[allow(dead_code)]
#[link(name = "ntdll", kind = "raw-dylib")]
unsafe extern "C" {
    fn memcpy(dst: *mut u8, src: *const u8, n: usize) -> *mut u8;
    fn memset(dst: *mut u8, value: i32, n: usize) -> *mut u8;
    fn memcmp(a: *const u8, b: *const u8, n: usize) -> i32;
}

const WM_DESTROY: u32 = 0x0002;
const WM_PAINT: u32 = 0x000f;
const WM_CLOSE: u32 = 0x0010;
const WM_KEYDOWN: u32 = 0x0100;
const VK_ESCAPE: usize = 0x1b;
const WS_OVERLAPPEDWINDOW: u32 = 0x00cf_0000;
const WS_VISIBLE: u32 = 0x1000_0000;
const SM_CXSCREEN: i32 = 0;
const SM_CYSCREEN: i32 = 1;
const SM_XVIRTUALSCREEN: i32 = 76;
const SM_YVIRTUALSCREEN: i32 = 77;
const SM_CXVIRTUALSCREEN: i32 = 78;
const SM_CYVIRTUALSCREEN: i32 = 79;
const SM_CMONITORS: i32 = 80;
const HORZRES: i32 = 8;
const VERTRES: i32 = 10;
const BITSPIXEL: i32 = 12;
const PLANES: i32 = 14;
const LOGPIXELSX: i32 = 88;
const LOGPIXELSY: i32 = 90;
const DESKTOPVERTRES: i32 = 117;
const DESKTOPHORZRES: i32 = 118;
const SPI_GETWORKAREA: u32 = 0x0030;

/// The bars, left to right, as COLORREFs (0x00BBGGRR).
const BARS: [u32; 8] =
    [0x0000ff, 0x00ff00, 0xff0000, 0xffffff, 0x00ffff, 0xffff00, 0xff00ff, 0x808080];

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

/// `v` in decimal (negative with a sign).
fn dec(v: i64) -> ([u8; 21], usize) {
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
    (s, i)
}

fn out_dec(v: i64) {
    let (s, i) = dec(v);
    out(&s[i..]);
}

static CHECK: AtomicU32 = AtomicU32::new(0);
static FAILED: AtomicU32 = AtomicU32::new(0);
static PAINTS: AtomicU32 = AtomicU32::new(0);
static ESCAPED: AtomicU32 = AtomicU32::new(0);
static WINDOW: AtomicUsize = AtomicUsize::new(0);

#[track_caller]
fn check(cond: bool, got: i64) -> Result<(), u32> {
    let n = CHECK.fetch_add(1, Ordering::SeqCst) + 1;
    if cond {
        return Ok(());
    }
    out(b"screen_test: check ");
    out_dec(n.into());
    out(b" got ");
    out_dec(got);
    out(b" (line ");
    out_dec(core::panic::Location::caller().line().into());
    out(b")\r\n");
    Err(n)
}

fn wide(s: &str, buf: &mut [u16; 32]) -> *const u16 {
    for (i, b) in s.bytes().enumerate() {
        buf[i] = b.into();
    }
    buf[s.len()] = 0;
    buf.as_ptr()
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
            let w = client.right;
            for (i, &colour) in BARS.iter().enumerate() {
                let i = i as i32;
                let bar =
                    Rect { left: w * i / 8, top: 0, right: w * (i + 1) / 8, bottom: client.bottom };
                // SAFETY: a brush made and freed here, drawn with on the
                // paint DC.
                unsafe {
                    let brush = CreateSolidBrush(colour);
                    FillRect(hdc, &bar, brush);
                    DeleteObject(brush);
                }
            }
            // SAFETY: as BeginPaint.
            unsafe { EndPaint(hwnd, &ps) };
            if PAINTS.fetch_add(1, Ordering::SeqCst) == 0 {
                out(b"screen_test: painted\r\n");
            }
            0
        }
        WM_KEYDOWN if wparam == VK_ESCAPE => {
            ESCAPED.store(1, Ordering::SeqCst);
            // SAFETY: the program's own window.
            unsafe { DestroyWindow(hwnd) };
            0
        }
        WM_DESTROY => {
            // SAFETY: ends this thread's message loop.
            unsafe { PostQuitMessage(0) };
            0
        }
        // SAFETY: the default handling of everything else.
        _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
    }
}

/// Closes the window if no Esc came in 120 s.
extern "system" fn watchdog(_: *mut c_void) -> u32 {
    // SAFETY: plain calls; the window handle is the program's.
    unsafe {
        Sleep(120_000);
        PostMessageW(WINDOW.load(Ordering::SeqCst) as Hwnd, WM_CLOSE, 0, 0);
    }
    0
}

fn metrics() -> Result<(i32, i32), u32> {
    // SAFETY: plain queries.
    let m = |i| unsafe { GetSystemMetrics(i) };
    let (w, h) = (m(SM_CXSCREEN), m(SM_CYSCREEN));
    check((640..=16384).contains(&w), w.into())?;
    check((480..=16384).contains(&h), h.into())?;
    check(m(SM_XVIRTUALSCREEN) == 0, m(SM_XVIRTUALSCREEN).into())?;
    check(m(SM_YVIRTUALSCREEN) == 0, m(SM_YVIRTUALSCREEN).into())?;
    check(m(SM_CXVIRTUALSCREEN) == w, m(SM_CXVIRTUALSCREEN).into())?;
    check(m(SM_CYVIRTUALSCREEN) == h, m(SM_CYVIRTUALSCREEN).into())?;
    check(m(SM_CMONITORS) == 1, m(SM_CMONITORS).into())?;
    // SAFETY: the screen's DC, released below.
    let hdc = unsafe { GetDC(core::ptr::null_mut()) };
    check(!hdc.is_null(), 0)?;
    // SAFETY: a DC from GetDC.
    let cap = |i| unsafe { GetDeviceCaps(hdc, i) };
    check(cap(HORZRES) == w, cap(HORZRES).into())?;
    check(cap(VERTRES) == h, cap(VERTRES).into())?;
    check(cap(DESKTOPHORZRES) == w, cap(DESKTOPHORZRES).into())?;
    check(cap(DESKTOPVERTRES) == h, cap(DESKTOPVERTRES).into())?;
    check(cap(BITSPIXEL) == 32, cap(BITSPIXEL).into())?;
    check(cap(PLANES) == 1, cap(PLANES).into())?;
    check(cap(LOGPIXELSX) == 96, cap(LOGPIXELSX).into())?;
    check(cap(LOGPIXELSY) == 96, cap(LOGPIXELSY).into())?;
    // SAFETY: the DC from GetDC; a plain query.
    let dpi = unsafe {
        ReleaseDC(core::ptr::null_mut(), hdc);
        GetDpiForSystem()
    };
    check(dpi == 96, dpi.into())?;
    let mut work = Rect::default();
    // SAFETY: SPI_GETWORKAREA writes a RECT.
    let ok = unsafe { SystemParametersInfoW(SPI_GETWORKAREA, 0, (&raw mut work).cast(), 0) };
    check(ok != 0, 0)?;
    check(work.left == 0 && work.top == 0, work.left.into())?;
    check(work.right == w, work.right.into())?;
    check(work.bottom < h && work.bottom > h / 2, work.bottom.into())?;
    out(b"screen_test: screen ");
    out_dec(w.into());
    out(b"x");
    out_dec(h.into());
    out(b", 32 bits a pixel, 96 dpi\r\n");
    Ok((w, h))
}

fn run() -> Result<(), u32> {
    let (w, h) = metrics()?;
    let mut class_name = [0u16; 32];
    let mut title = [0u16; 32];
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
        class_name: wide("GalaScreenTest", &mut class_name),
        icon_small: core::ptr::null_mut(),
    };
    // SAFETY: a filled class.
    check(unsafe { RegisterClassExW(&class) } != 0, 0)?;
    // SAFETY: the class registered above.
    let hwnd = unsafe {
        CreateWindowExW(
            0,
            class.class_name,
            wide("Screen bars", &mut title),
            WS_OVERLAPPEDWINDOW | WS_VISIBLE,
            0,
            0,
            w,
            h / 2,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            class.instance,
            core::ptr::null_mut(),
        )
    };
    check(!hwnd.is_null(), 0)?;
    WINDOW.store(hwnd as usize, Ordering::SeqCst);
    let (mut rect, mut client) = (Rect::default(), Rect::default());
    // SAFETY: the window made above; outputs valid.
    unsafe {
        GetWindowRect(hwnd, &mut rect);
        GetClientRect(hwnd, &mut client);
        SetForegroundWindow(hwnd);
    }
    check(rect.left == 0 && rect.top == 0, rect.left.into())?;
    check(rect.right == w && rect.bottom == h / 2, rect.right.into())?;
    // The frame takes a little of each side, the caption more of the top.
    check(client.right > w - 32 && client.right < w, client.right.into())?;
    check(client.bottom > h / 2 - 64 && client.bottom < h / 2, client.bottom.into())?;
    // SAFETY: a thread of this program's.
    unsafe {
        CreateThread(
            core::ptr::null(),
            0,
            watchdog,
            core::ptr::null_mut(),
            0,
            core::ptr::null_mut(),
        )
    };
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
    check(PAINTS.load(Ordering::SeqCst) > 0, 0)?;
    check(ESCAPED.load(Ordering::SeqCst) == 1, 0)?;
    match FAILED.load(Ordering::SeqCst) {
        0 => Ok(()),
        n => Err(n),
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn mainCRTStartup() -> ! {
    let code = match run() {
        Ok(()) => {
            out(b"screen_test: ok\r\n");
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
    unsafe { ExitProcess(0xdead) }
}
