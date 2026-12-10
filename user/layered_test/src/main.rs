//! UpdateLayeredWindow: what the call answers, what it does to the
//! window, and what it does not send it.
//!
//! A layered window carries its own picture. The program hands the
//! picture over as a bitmap in a DC, and the window never paints it: the
//! call places, sizes and fills the window in one step, and the window's
//! thread hears nothing of it. That is what makes the call the only way
//! an offscreen frame -- a Direct2D target, a double buffer -- reaches
//! the screen without a WM_PAINT, and why a program that uses it has an
//! idle message queue while its window is on the screen.
//!
//! Every answer below was measured on the real Windows (build 26100)
//! with a C program over the system `user32.dll`, and the numbers are
//! that program's:
//!
//! * The call returns TRUE for every argument shape that is consistent
//!   and FALSE with ERROR_GEN_FAILURE (31) for one that is not: a source
//!   DC with no size, a size with no source, a size of nothing,
//!   ULW_ALPHA with no blend function, a source DC that still carries
//!   the 1 x 1 monochrome bitmap a fresh memory DC has, a source handle
//!   that is not a DC.
//! * ERROR_INVALID_PARAMETER (87) is for what the call can read and
//!   reject: an undefined flag bit, a negative size, a window that is
//!   not WS_EX_LAYERED, and a window SetLayeredWindowAttributes has
//!   already claimed -- the two ways of making a layered window are
//!   exclusive, and the attributes win.
//! * ERROR_INVALID_WINDOW_HANDLE (1400) is for a window that is not one.
//! * pptDst moves the window, psize sizes it, and either may be left out
//!   to keep what the window has. A size larger than the source is
//!   taken. None of it sends the window a message -- not WM_MOVE, not
//!   WM_SIZE, not WM_WINDOWPOSCHANGED, not WM_PAINT -- and it does not
//!   show a hidden window either.
//! * Showing any WS_EX_LAYERED window sends no WM_PAINT, no
//!   WM_ERASEBKGND and no WM_NCPAINT, with or without a bitmap. An
//!   explicit InvalidateRect does send WM_PAINT, but still never
//!   WM_ERASEBKGND: nothing may erase the picture the program gave.
//! * The source bitmap is left alone -- still selected in its DC, its
//!   pixels untouched.
//!
//! gala's desktop copies the picture over; it does not blend, so
//! per-pixel alpha, a SourceConstantAlpha below 255 and ULW_COLORKEY are
//! each recorded as a gap and the picture shows opaque. The return
//! values, the errors, the rect and the silence are the contract above.
//!
//! The window is left on the screen with four vertical bands and a
//! darker block in its top left corner -- five colours, none of them the
//! same top to bottom, so a picture read upside down or byte-swapped is
//! a failure and not a pass -- and the thread waits for a message nobody
//! sends. The boot scenario `layered_test` lets it time out and reads the
//! picture out of a state dump, as `winshot_test` does.
//!
//! Prints `layered_test: shown 64x32` and `layered_test: waiting`, or
//! exits with the number of the failing check.

#![no_std]
#![no_main]

use core::ffi::c_void;
use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering};

type Bool = i32;
type Handle = *mut c_void;
type Hwnd = *mut c_void;
type WndProc = extern "system" fn(Hwnd, u32, usize, isize) -> isize;

/// The layered window's size, and its picture's: WS_POPUP has no frame,
/// so the window, its client area and the bitmap are all one size.
const WIDTH: i32 = 64;
const HEIGHT: i32 = 32;

/// The bands, left to right, as the pixels a 32bpp DIB holds and the
/// host reads (0x00RRGGBB). The top left corner is CORNER, not the first
/// band.
const BANDS: [u32; 4] = [0x0040_5060, 0x0070_8090, 0x00a0_b0c0, 0x00d0_e0f0];
const CORNER: u32 = 0x0011_2233;

const WM_PAINT: u32 = 0x000f;
const WM_ERASEBKGND: u32 = 0x0014;
const WM_NCPAINT: u32 = 0x0085;
const WS_POPUP: u32 = 0x8000_0000;
const WS_EX_LAYERED: u32 = 0x0008_0000;
const GWL_EXSTYLE: i32 = -20;
const SW_SHOW: i32 = 5;
const PM_REMOVE: u32 = 1;
/// GetStockObject(WHITE_BRUSH): the class gets a background brush, so
/// that a window which does erase is seen to erase.
const WHITE_BRUSH: i32 = 0;

const ULW_COLORKEY: u32 = 1;
const ULW_ALPHA: u32 = 2;
const ULW_OPAQUE: u32 = 4;

const LWA_COLORKEY: u32 = 1;
const LWA_ALPHA: u32 = 2;

const AC_SRC_OVER: u8 = 0;
const AC_SRC_ALPHA: u8 = 1;

const ERROR_GEN_FAILURE: u32 = 31;
const ERROR_INVALID_PARAMETER: u32 = 87;
const ERROR_INVALID_WINDOW_HANDLE: u32 = 1400;

const DIB_RGB_COLORS: u32 = 0;
const OBJ_BITMAP: u32 = 7;

/// The window whose messages are being counted, and the counts.
static WATCH: AtomicUsize = AtomicUsize::new(0);
static PAINTS: AtomicU32 = AtomicU32::new(0);
static ERASES: AtomicU32 = AtomicU32::new(0);
static NCPAINTS: AtomicU32 = AtomicU32::new(0);
static OTHERS: AtomicU32 = AtomicU32::new(0);

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Rect {
    left: i32,
    top: i32,
    right: i32,
    bottom: i32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Point {
    x: i32,
    y: i32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Size {
    cx: i32,
    cy: i32,
}

/// BLENDFUNCTION: four bytes, not a DWORD, however it is packed on the
/// wire.
#[repr(C)]
#[derive(Clone, Copy)]
struct Blend {
    op: u8,
    flags: u8,
    alpha: u8,
    format: u8,
}

#[repr(C)]
struct BitmapInfoHeader {
    size: u32,
    width: i32,
    height: i32,
    planes: u16,
    bit_count: u16,
    compression: u32,
    size_image: u32,
    x_ppm: i32,
    y_ppm: i32,
    clr_used: u32,
    clr_important: u32,
}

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

#[link(name = "kernel32", kind = "raw-dylib")]
unsafe extern "system" {
    fn GetStdHandle(which: u32) -> Handle;
    fn WriteFile(h: Handle, buf: *const u8, len: u32, written: *mut u32, ov: *mut c_void) -> Bool;
    fn ExitProcess(code: u32) -> !;
    fn GetModuleHandleW(name: *const u16) -> Handle;
    fn SetLastError(code: u32);
    fn GetLastError() -> u32;
}

#[link(name = "user32", kind = "raw-dylib")]
unsafe extern "system" {
    fn RegisterClassExW(class: *const WndClassExW) -> u16;
    fn CreateWindowExW(
        ex_style: u32,
        class: *const u16,
        title: *const u16,
        style: u32,
        x: i32,
        y: i32,
        w: i32,
        h: i32,
        parent: Handle,
        menu: Handle,
        instance: Handle,
        param: *mut c_void,
    ) -> Hwnd;
    fn DefWindowProcW(hwnd: Hwnd, msg: u32, wparam: usize, lparam: isize) -> isize;
    fn ShowWindow(hwnd: Hwnd, cmd: i32) -> Bool;
    fn IsWindowVisible(hwnd: Hwnd) -> Bool;
    fn GetWindowRect(hwnd: Hwnd, rect: *mut Rect) -> Bool;
    fn GetWindowLongW(hwnd: Hwnd, index: i32) -> i32;
    fn SetWindowLongW(hwnd: Hwnd, index: i32, value: i32) -> i32;
    fn InvalidateRect(hwnd: Hwnd, rect: *const Rect, erase: Bool) -> Bool;
    fn GetUpdateRect(hwnd: Hwnd, rect: *mut Rect, erase: Bool) -> Bool;
    fn GetDC(hwnd: Hwnd) -> Handle;
    fn BeginPaint(hwnd: Hwnd, ps: *mut PaintStruct) -> Handle;
    fn EndPaint(hwnd: Hwnd, ps: *const PaintStruct) -> Bool;
    fn PeekMessageW(msg: *mut Msg, hwnd: Hwnd, min: u32, max: u32, flags: u32) -> Bool;
    fn DispatchMessageW(msg: *const Msg) -> isize;
    fn GetMessageW(msg: *mut Msg, hwnd: Hwnd, min: u32, max: u32) -> Bool;
    fn SetLayeredWindowAttributes(hwnd: Hwnd, key: u32, alpha: u8, flags: u32) -> Bool;
    fn GetLayeredWindowAttributes(
        hwnd: Hwnd,
        key: *mut u32,
        alpha: *mut u8,
        flags: *mut u32,
    ) -> Bool;
    fn UpdateLayeredWindow(
        hwnd: Hwnd,
        dst: Handle,
        pos: *const Point,
        size: *const Size,
        src: Handle,
        src_pos: *const Point,
        key: u32,
        blend: *const Blend,
        flags: u32,
    ) -> Bool;
}

#[link(name = "gdi32", kind = "raw-dylib")]
unsafe extern "system" {
    fn CreateCompatibleDC(hdc: Handle) -> Handle;
    fn CreateDIBSection(
        hdc: Handle,
        info: *const BitmapInfoHeader,
        usage: u32,
        bits: *mut *mut u32,
        section: Handle,
        offset: u32,
    ) -> Handle;
    fn SelectObject(hdc: Handle, object: Handle) -> Handle;
    fn GetCurrentObject(hdc: Handle, kind: u32) -> Handle;
    fn GetStockObject(which: i32) -> Handle;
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

fn out(text: &[u8]) {
    let mut written = 0;
    // SAFETY: a buffer of ours and a place for the count.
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

/// Writes a number, so a check past nine names itself.
fn num(mut v: u32) {
    let mut digits = [0u8; 10];
    let mut n = 0;
    loop {
        digits[n] = b'0' + (v % 10) as u8;
        v /= 10;
        n += 1;
        if v == 0 {
            break;
        }
    }
    let mut text = [0u8; 10];
    for (i, d) in text[..n].iter_mut().enumerate() {
        *d = digits[n - 1 - i];
    }
    out(&text[..n]);
}

fn wide<const N: usize>(s: &str) -> [u16; N] {
    let mut w = [0u16; N];
    for (d, b) in w.iter_mut().zip(s.bytes()) {
        *d = u16::from(b);
    }
    w
}

fn check(ok: bool, n: u32) -> Result<(), u32> {
    if ok {
        return Ok(());
    }
    out(b"layered_test: check ");
    num(n);
    out(b" failed\r\n");
    Err(n)
}

/// A call that must succeed and leave the last error alone.
fn ok_call(ok: Bool, err: u32, n: u32) -> Result<(), u32> {
    if ok == 0 {
        out(b"layered_test: check ");
        num(n);
        out(b" wanted TRUE, got FALSE with error ");
        num(err);
        out(b"\r\n");
        return Err(n);
    }
    Ok(())
}

/// A call that must fail with exactly `want`.
fn fail_call(ok: Bool, err: u32, want: u32, n: u32) -> Result<(), u32> {
    if ok != 0 || err != want {
        out(b"layered_test: check ");
        num(n);
        out(b" wanted FALSE with error ");
        num(want);
        out(b", got ");
        num(ok as u32);
        out(b" with error ");
        num(err);
        out(b"\r\n");
        return Err(n);
    }
    Ok(())
}

/// UpdateLayeredWindow with the last error cleared first, and the error
/// read out afterwards -- never inside the call's own arguments, where
/// it would be read before the call runs.
#[allow(clippy::too_many_arguments)]
fn ulw(
    hwnd: Hwnd,
    dst: Handle,
    pos: *const Point,
    size: *const Size,
    src: Handle,
    src_pos: *const Point,
    key: u32,
    blend: *const Blend,
    flags: u32,
) -> (Bool, u32) {
    // SAFETY: the window and the DCs are ours, and every pointer is
    // either null or at a value that outlives the call.
    unsafe {
        SetLastError(0);
        let ok = UpdateLayeredWindow(hwnd, dst, pos, size, src, src_pos, key, blend, flags);
        let err = GetLastError();
        (ok, err)
    }
}

fn rect_of(hwnd: Hwnd) -> Rect {
    let mut r = Rect::default();
    // SAFETY: a window of ours and a rectangle of ours.
    unsafe { GetWindowRect(hwnd, &mut r) };
    r
}

fn is_rect(hwnd: Hwnd, x: i32, y: i32, w: i32, h: i32) -> bool {
    let r = rect_of(hwnd);
    r.left == x && r.top == y && r.right - r.left == w && r.bottom - r.top == h
}

/// Counts messages for `hwnd` from here on, from zero.
fn watch(hwnd: Hwnd) {
    WATCH.store(hwnd as usize, Ordering::SeqCst);
    PAINTS.store(0, Ordering::SeqCst);
    ERASES.store(0, Ordering::SeqCst);
    NCPAINTS.store(0, Ordering::SeqCst);
    OTHERS.store(0, Ordering::SeqCst);
}

/// Dispatches everything waiting, so a message the call sent is counted
/// before it is asked about.
fn pump() {
    // SAFETY: a MSG of ours, dispatched to our own windows.
    unsafe {
        let mut msg: Msg = core::mem::zeroed();
        let mut guard = 0;
        while guard < 300 && PeekMessageW(&mut msg, core::ptr::null_mut(), 0, 0, PM_REMOVE) != 0 {
            DispatchMessageW(&msg);
            guard += 1;
        }
    }
}

extern "system" fn window_proc(hwnd: Hwnd, msg: u32, wparam: usize, lparam: isize) -> isize {
    if WATCH.load(Ordering::SeqCst) == hwnd as usize {
        match msg {
            WM_PAINT => PAINTS.fetch_add(1, Ordering::SeqCst),
            WM_ERASEBKGND => ERASES.fetch_add(1, Ordering::SeqCst),
            WM_NCPAINT => NCPAINTS.fetch_add(1, Ordering::SeqCst),
            // WM_MOVE, WM_SIZE and the WM_WINDOWPOS* pair are what a
            // place or a size through any other call would send.
            0x0003 | 0x0005 | 0x0046 | 0x0047 => OTHERS.fetch_add(1, Ordering::SeqCst),
            _ => 0,
        };
    }
    if msg == WM_PAINT {
        // Answered, and nothing drawn: the picture a layered window
        // carries is the one UpdateLayeredWindow gave it, and a paint
        // that drew would cover it.
        // SAFETY: a PAINTSTRUCT of ours and a window of ours.
        unsafe {
            let mut ps: PaintStruct = core::mem::zeroed();
            BeginPaint(hwnd, &mut ps);
            EndPaint(hwnd, &ps);
        }
        return 0;
    }
    // SAFETY: a window of ours and the message as it came.
    unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
}

/// A 32bpp top-down DIB section of `w` x `h`, selected into a memory DC
/// of its own; the DC and the pixels.
fn source_dib(w: i32, h: i32, bits: u16) -> (Handle, *mut u32) {
    let info = BitmapInfoHeader {
        size: size_of::<BitmapInfoHeader>() as u32,
        width: w,
        // Top down, so row 0 is the top row of the picture.
        height: -h,
        planes: 1,
        bit_count: bits,
        compression: 0,
        size_image: 0,
        x_ppm: 0,
        y_ppm: 0,
        clr_used: 0,
        clr_important: 0,
    };
    let mut pixels: *mut u32 = core::ptr::null_mut();
    // SAFETY: a header of ours, a place for the pointer, and objects
    // this program owns for its whole run.
    unsafe {
        let dc = CreateCompatibleDC(core::ptr::null_mut());
        if dc.is_null() {
            return (core::ptr::null_mut(), core::ptr::null_mut());
        }
        let dib =
            CreateDIBSection(dc, &info, DIB_RGB_COLORS, &mut pixels, core::ptr::null_mut(), 0);
        if dib.is_null() {
            return (core::ptr::null_mut(), core::ptr::null_mut());
        }
        SelectObject(dc, dib);
        (dc, pixels)
    }
}

/// The bands and the corner block, written straight into the DIB.
fn paint_source(pixels: *mut u32) {
    let band = WIDTH / BANDS.len() as i32;
    for y in 0..HEIGHT {
        for x in 0..WIDTH {
            let mut color = BANDS[(x / band).min(BANDS.len() as i32 - 1) as usize];
            if x < band && y < HEIGHT / 4 {
                color = CORNER;
            }
            // SAFETY: inside the DIB's own w x h pixels.
            unsafe { *pixels.offset((y * WIDTH + x) as isize) = 0xff00_0000 | color };
        }
    }
}

fn run() -> Result<(), u32> {
    let class: [u16; 13] = wide("layered_test");
    let title: [u16; 8] = wide("layered");
    let plain_title: [u16; 6] = wide("plain");
    let attr_title: [u16; 6] = wide("attrs");
    let bare_title: [u16; 5] = wide("bare");
    let zero = Point { x: 0, y: 0 };
    let blend = Blend { op: AC_SRC_OVER, flags: 0, alpha: 255, format: AC_SRC_ALPHA };
    let opaque = Blend { op: AC_SRC_OVER, flags: 0, alpha: 255, format: 0 };
    let half = Blend { op: AC_SRC_OVER, flags: 0, alpha: 128, format: 0 };
    let null_blend: *const Blend = core::ptr::null();
    let null_point: *const Point = core::ptr::null();
    let null_size: *const Size = core::ptr::null();

    // SAFETY: plain window and DC calls, on values that outlive them.
    unsafe {
        let instance = GetModuleHandleW(core::ptr::null());
        let wc = WndClassExW {
            size: size_of::<WndClassExW>() as u32,
            style: 0,
            proc_: window_proc,
            class_extra: 0,
            window_extra: 0,
            instance,
            icon: core::ptr::null_mut(),
            cursor: core::ptr::null_mut(),
            background: GetStockObject(WHITE_BRUSH),
            menu_name: core::ptr::null(),
            class_name: class.as_ptr(),
            icon_small: core::ptr::null_mut(),
        };
        check(RegisterClassExW(&wc) != 0, 1)?;

        let make = |ex: u32, name: *const u16, x: i32, y: i32, w: i32, h: i32| {
            CreateWindowExW(
                ex,
                class.as_ptr(),
                name,
                WS_POPUP,
                x,
                y,
                w,
                h,
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                instance,
                core::ptr::null_mut(),
            )
        };
        // The one window that ends up 64 x 32, so the state dump's line
        // for the picture is this window's and no other's.
        let hwnd = make(WS_EX_LAYERED, title.as_ptr(), 100, 100, WIDTH, HEIGHT);
        check(!hwnd.is_null(), 2)?;
        check((GetWindowLongW(hwnd, GWL_EXSTYLE) as u32 & WS_EX_LAYERED) != 0, 3)?;
        let plain = make(0, plain_title.as_ptr(), 100, 200, 32, 16);
        check(!plain.is_null(), 4)?;
        let attrw = make(WS_EX_LAYERED, attr_title.as_ptr(), 100, 240, 24, 12);
        check(!attrw.is_null(), 5)?;

        let screen = GetDC(core::ptr::null_mut());
        check(!screen.is_null(), 6)?;
        let (mem, pixels) = source_dib(WIDTH, HEIGHT, 32);
        check(!mem.is_null() && !pixels.is_null(), 7)?;
        check(!GetCurrentObject(mem, OBJ_BITMAP).is_null(), 8)?;
        let (mem24, pixels24) = source_dib(WIDTH, HEIGHT, 24);
        check(!mem24.is_null() && !pixels24.is_null(), 9)?;
        // A memory DC that still carries the 1 x 1 monochrome bitmap: no
        // picture of its own, and the call says so.
        let stock = CreateCompatibleDC(core::ptr::null_mut());
        check(!stock.is_null(), 10)?;
        paint_source(pixels);

        let at = Point { x: 100, y: 100 };
        let full = Size { cx: WIDTH, cy: HEIGHT };

        // ---- the argument shapes ----
        let (r, e) = ulw(hwnd, screen, &at, &full, mem, &zero, 0, &blend, ULW_ALPHA);
        ok_call(r, e, 11)?;
        let (r, e) = ulw(hwnd, core::ptr::null_mut(), &at, &full, mem, &zero, 0, &blend, ULW_ALPHA);
        ok_call(r, e, 12)?;
        let (r, e) = ulw(hwnd, screen, &at, &full, mem, &zero, 0, &blend, 0);
        ok_call(r, e, 13)?;
        let (r, e) = ulw(hwnd, screen, &at, &full, mem, &zero, 0, &opaque, ULW_OPAQUE);
        ok_call(r, e, 14)?;
        let (r, e) = ulw(hwnd, screen, &at, &full, mem, &zero, 0, null_blend, ULW_OPAQUE);
        ok_call(r, e, 15)?;
        // ULW_ALPHA says to blend, and there is nothing to blend with.
        let (r, e) = ulw(hwnd, screen, &at, &full, mem, &zero, 0, null_blend, ULW_ALPHA);
        fail_call(r, e, ERROR_GEN_FAILURE, 16)?;
        let (r, e) = ulw(hwnd, screen, &at, &full, mem, &zero, 0x0040_4040, &opaque, ULW_COLORKEY);
        ok_call(r, e, 17)?;
        let (r, e) = ulw(hwnd, screen, &at, &full, mem, &zero, 0, &blend, ULW_ALPHA | ULW_OPAQUE);
        ok_call(r, e, 18)?;
        // A flag bit the call does not define.
        let (r, e) = ulw(hwnd, screen, &at, &full, mem, &zero, 0, &blend, 0x8000);
        fail_call(r, e, ERROR_INVALID_PARAMETER, 19)?;
        // A constant alpha without AC_SRC_ALPHA is a shape the call
        // takes; what it asks for is a blend, which gala records.
        let (r, e) = ulw(hwnd, screen, &at, &full, mem, &zero, 0, &half, ULW_ALPHA);
        ok_call(r, e, 20)?;
        // A size with no source to take it from.
        let (r, e) =
            ulw(hwnd, screen, &at, &full, core::ptr::null_mut(), &zero, 0, &blend, ULW_ALPHA);
        fail_call(r, e, ERROR_GEN_FAILURE, 21)?;
        // No source and no size: a move, which is consistent.
        let (r, e) = ulw(
            hwnd,
            screen,
            &at,
            null_size,
            core::ptr::null_mut(),
            null_point,
            0,
            &blend,
            ULW_ALPHA,
        );
        ok_call(r, e, 22)?;
        // A source with no size: the window keeps the size it has.
        let (r, e) = ulw(hwnd, screen, &at, null_size, mem, &zero, 0, &blend, ULW_ALPHA);
        ok_call(r, e, 23)?;
        let (r, e) = ulw(hwnd, screen, &at, &full, mem, null_point, 0, &blend, ULW_ALPHA);
        ok_call(r, e, 24)?;
        let (r, e) = ulw(hwnd, screen, null_point, &full, mem, &zero, 0, &blend, ULW_ALPHA);
        ok_call(r, e, 25)?;
        // Nothing asked for at all, with a flag that says to blend.
        let (r, e) = ulw(
            hwnd,
            core::ptr::null_mut(),
            null_point,
            null_size,
            core::ptr::null_mut(),
            null_point,
            0,
            null_blend,
            ULW_ALPHA,
        );
        fail_call(r, e, ERROR_GEN_FAILURE, 26)?;
        // A window that is not layered, and two that are not windows.
        let (r, e) = ulw(plain, screen, &at, &full, mem, &zero, 0, &blend, ULW_ALPHA);
        fail_call(r, e, ERROR_INVALID_PARAMETER, 27)?;
        let (r, e) =
            ulw(core::ptr::null_mut(), screen, &at, &full, mem, &zero, 0, &blend, ULW_ALPHA);
        fail_call(r, e, ERROR_INVALID_WINDOW_HANDLE, 28)?;
        let bogus_hwnd = 0x1234_usize as Hwnd;
        let (r, e) = ulw(bogus_hwnd, screen, &at, &full, mem, &zero, 0, &blend, ULW_ALPHA);
        fail_call(r, e, ERROR_INVALID_WINDOW_HANDLE, 29)?;
        // A size of nothing, and a size that is not one.
        let nothing = Size { cx: 0, cy: 0 };
        let (r, e) = ulw(hwnd, screen, &at, &nothing, mem, &zero, 0, &blend, ULW_ALPHA);
        fail_call(r, e, ERROR_GEN_FAILURE, 30)?;
        let negative = Size { cx: -8, cy: 8 };
        let (r, e) = ulw(hwnd, screen, &at, &negative, mem, &zero, 0, &blend, ULW_ALPHA);
        fail_call(r, e, ERROR_INVALID_PARAMETER, 31)?;
        // A DC with no picture of its own, and a handle that is not a DC.
        let (r, e) = ulw(hwnd, screen, &at, &full, stock, &zero, 0, &blend, ULW_ALPHA);
        fail_call(r, e, ERROR_GEN_FAILURE, 32)?;
        let bogus_dc = 0x1234_usize as Handle;
        let (r, e) = ulw(hwnd, screen, &at, &full, bogus_dc, &zero, 0, &blend, ULW_ALPHA);
        fail_call(r, e, ERROR_GEN_FAILURE, 33)?;
        // 24bpp, which has no alpha to blend with and is taken anyway.
        let (r, e) = ulw(hwnd, screen, &at, &full, mem24, &zero, 0, &blend, ULW_ALPHA);
        ok_call(r, e, 34)?;

        // ---- what the call does to the window ----
        let (r, e) = ulw(hwnd, screen, &at, &full, mem, &zero, 0, &blend, ULW_ALPHA);
        ok_call(r, e, 35)?;
        check(is_rect(hwnd, 100, 100, WIDTH, HEIGHT), 36)?;
        // A picture is not a reason to show the window.
        check(IsWindowVisible(hwnd) == 0, 37)?;
        let moved = Point { x: 150, y: 120 };
        let smaller = Size { cx: 48, cy: 24 };
        let (r, e) = ulw(hwnd, screen, &moved, &smaller, mem, &zero, 0, &blend, ULW_ALPHA);
        ok_call(r, e, 38)?;
        check(is_rect(hwnd, 150, 120, 48, 24), 39)?;
        // pptDst alone moves it and leaves the size.
        let again = Point { x: 200, y: 220 };
        let (r, e) = ulw(
            hwnd,
            screen,
            &again,
            null_size,
            core::ptr::null_mut(),
            null_point,
            0,
            &blend,
            ULW_ALPHA,
        );
        ok_call(r, e, 40)?;
        check(is_rect(hwnd, 200, 220, 48, 24), 41)?;
        // A size with an offset into the source sizes it to the size.
        let offset = Point { x: 16, y: 8 };
        let part = Size { cx: 32, cy: 16 };
        let (r, e) = ulw(hwnd, screen, &again, &part, mem, &offset, 0, &blend, ULW_ALPHA);
        ok_call(r, e, 42)?;
        check(is_rect(hwnd, 200, 220, 32, 16), 43)?;
        check((GetWindowLongW(hwnd, GWL_EXSTYLE) as u32 & WS_EX_LAYERED) != 0, 44)?;

        // ---- and what it does not send ----
        watch(hwnd);
        ShowWindow(hwnd, SW_SHOW);
        pump();
        check(PAINTS.load(Ordering::SeqCst) == 0, 45)?;
        check(ERASES.load(Ordering::SeqCst) == 0, 46)?;
        check(NCPAINTS.load(Ordering::SeqCst) == 0, 47)?;
        check(IsWindowVisible(hwnd) != 0, 48)?;
        // A move and a size on a shown window: no message at all.
        watch(hwnd);
        let (r, e) = ulw(hwnd, screen, &at, &full, mem, &zero, 0, &blend, ULW_ALPHA);
        ok_call(r, e, 49)?;
        pump();
        check(PAINTS.load(Ordering::SeqCst) == 0, 50)?;
        check(OTHERS.load(Ordering::SeqCst) == 0, 51)?;
        // Asked for a paint, it paints -- and never erases.
        watch(hwnd);
        InvalidateRect(hwnd, core::ptr::null(), 1);
        check(GetUpdateRect(hwnd, core::ptr::null_mut(), 0) != 0, 52)?;
        pump();
        check(PAINTS.load(Ordering::SeqCst) >= 1, 53)?;
        check(ERASES.load(Ordering::SeqCst) == 0, 54)?;
        // The same two asks on a window that is not layered, so the
        // silence above is the layering and not the pump.
        watch(plain);
        ShowWindow(plain, SW_SHOW);
        InvalidateRect(plain, core::ptr::null(), 1);
        pump();
        check(PAINTS.load(Ordering::SeqCst) >= 1, 55)?;
        check(ERASES.load(Ordering::SeqCst) >= 1, 56)?;
        WATCH.store(0, Ordering::SeqCst);

        // ---- the other way of making a layered window ----
        let mut key = 0u32;
        let mut alpha = 0u8;
        let mut flags = 0u32;
        check(GetLayeredWindowAttributes(attrw, &mut key, &mut alpha, &mut flags) == 0, 57)?;
        check(
            SetLayeredWindowAttributes(attrw, 0x0040_4040, 200, LWA_ALPHA | LWA_COLORKEY) != 0,
            58,
        )?;
        check(GetLayeredWindowAttributes(attrw, &mut key, &mut alpha, &mut flags) != 0, 59)?;
        check(key == 0x0040_4040 && alpha == 200 && flags == (LWA_ALPHA | LWA_COLORKEY), 60)?;
        // The attributes have the window; the bitmap may not have it too.
        let (r, e) = ulw(attrw, screen, &at, &full, mem, &zero, 0, &blend, ULW_ALPHA);
        fail_call(r, e, ERROR_INVALID_PARAMETER, 61)?;
        let (mut k2, mut a2, mut f2) = (0u32, 0u8, 0u32);
        check(GetLayeredWindowAttributes(attrw, &mut k2, &mut a2, &mut f2) != 0, 62)?;
        check(k2 == key && a2 == alpha && f2 == flags, 63)?;

        // ---- which layering is painted, and which is not ----
        // Measured on the host (a C program over the system user32.dll),
        // on three WS_EX_LAYERED windows shown once each:
        //   nothing chosen yet          paint=0 erase=0 ncpaint=0
        //   SetLayeredWindowAttributes  paint=1 erase=1 ncpaint=1
        //   UpdateLayeredWindow         paint=0 erase=0 ncpaint=0
        // and on the same three invalidated:
        //   nothing chosen yet          paint=1 erase=0
        //   the attributes              paint=1 erase=1
        //   a ULW bitmap                paint=1 erase=0
        // One rule covers all six: the attributes put a layered window
        // back on the ordinary paint path, and until they are given it is
        // painted by nothing the system does of its own accord -- an
        // explicit invalidate paints it, and never erases it. So whatever
        // drops the erase may not key on WS_EX_LAYERED, and whatever
        // skips the paint may not key on having a bitmap.
        let bare = make(WS_EX_LAYERED, bare_title.as_ptr(), 100, 300, 20, 10);
        check(!bare.is_null(), 64)?;
        // The attributes have claimed this one, so it paints like any
        // other window.
        watch(attrw);
        ShowWindow(attrw, SW_SHOW);
        pump();
        check(PAINTS.load(Ordering::SeqCst) >= 1, 65)?;
        check(ERASES.load(Ordering::SeqCst) >= 1, 66)?;
        // This one has neither, and showing it is as quiet as showing the
        // window that carries a bitmap.
        watch(bare);
        ShowWindow(bare, SW_SHOW);
        pump();
        check(PAINTS.load(Ordering::SeqCst) == 0, 67)?;
        check(ERASES.load(Ordering::SeqCst) == 0, 68)?;
        // Asked outright, it paints -- and, like the one with a bitmap,
        // never erases.
        watch(bare);
        InvalidateRect(bare, core::ptr::null(), 1);
        pump();
        check(PAINTS.load(Ordering::SeqCst) >= 1, 69)?;
        check(ERASES.load(Ordering::SeqCst) == 0, 70)?;
        // And the attributes do not merely claim a window: giving them to
        // a shown one paints it.
        watch(bare);
        check(SetLayeredWindowAttributes(bare, 0, 255, LWA_ALPHA) != 0, 71)?;
        pump();
        check(PAINTS.load(Ordering::SeqCst) >= 1, 72)?;
        WATCH.store(0, Ordering::SeqCst);

        // ---- WS_EX_LAYERED added after the window was made ----
        let was = GetWindowLongW(plain, GWL_EXSTYLE);
        SetWindowLongW(plain, GWL_EXSTYLE, was | WS_EX_LAYERED as i32);
        check((GetWindowLongW(plain, GWL_EXSTYLE) as u32 & WS_EX_LAYERED) != 0, 73)?;
        let small = Size { cx: 32, cy: 16 };
        let (r, e) = ulw(plain, screen, &at, &small, mem, &zero, 0, &blend, ULW_ALPHA);
        ok_call(r, e, 74)?;

        // ---- the source is the program's, and stays as it was ----
        check(!GetCurrentObject(mem, OBJ_BITMAP).is_null(), 75)?;
        check(*pixels == (0xff00_0000 | CORNER), 76)?;

        // ---- the picture the state dump reads ----
        let home = Point { x: 40, y: 40 };
        let (r, e) = ulw(hwnd, screen, &home, &full, mem, &zero, 0, &blend, ULW_ALPHA);
        ok_call(r, e, 77)?;
        check(is_rect(hwnd, 40, 40, WIDTH, HEIGHT), 78)?;
        check(IsWindowVisible(hwnd) != 0, 79)?;

        out(b"layered_test: shown 64x32\r\n");
        out(b"layered_test: waiting\r\n");
        // Where it stays: a window on the screen carrying a picture its
        // thread never painted, and the thread in the wait for a message
        // that never comes -- which is the shape Word's dialog has.
        let mut msg: Msg = core::mem::zeroed();
        while GetMessageW(&mut msg, core::ptr::null_mut(), 0, 0) > 0 {
            DispatchMessageW(&msg);
        }
    }
    // Only reached if something posted WM_QUIT, which nothing does.
    check(false, 80)
}

#[unsafe(no_mangle)]
pub extern "C" fn mainCRTStartup() -> ! {
    let code = run().err().unwrap_or(0);
    // SAFETY: ends the process.
    unsafe { ExitProcess(code) }
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    // SAFETY: ends the process.
    unsafe { ExitProcess(0xdead) }
}
