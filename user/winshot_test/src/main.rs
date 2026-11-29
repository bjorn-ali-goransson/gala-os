//! A program with one window, a pattern painted in it, and no end: the
//! test of the window pictures a state dump takes (docs/OBSERVABILITY.md,
//! "Window pictures").
//!
//! It makes a 64 x 32 WS_POPUP window -- no frame, so its client area is
//! exactly the size asked for and the dump's line is a size this test can
//! name -- paints four vertical bands with a darker block in the top left
//! corner, and then waits for messages nobody sends. Five colours, none
//! of them the same top to bottom: a picture read upside down or with its
//! bytes the wrong way round is a failure and not a pass. On Windows it
//! hangs in the same place.
//!
//! The boot scenario `winshot_test` lets it time out. xtask then asks for
//! a state dump (an NMI on the monitor), the kernel copies this window's
//! pixels where the host can read them and says where, and xtask writes
//! them out as a PNG beside the log. Nothing shows the window on the way:
//! no screen check, no screendump, no shell -- and in gala-um, where the
//! same scenario runs with a SIGQUIT for the dump, no screen at all,
//! which is the case a server boot from a USB has.
//!
//! It also makes a child window that never shows, carrying text and a
//! control id of its own: the state dump must list every window a
//! session holds and say what each hangs from, a dialog's own store
//! being blank often enough that its text is only in its children. The
//! child stays hidden so that the picture above is the parent's bands
//! and nothing else -- the dump's list is the registry's, not the
//! screen's.
//!
//! Prints `winshot_test: painted 64x32` and `winshot_test: waiting`, or
//! exits with the number of the failing check.

#![no_std]
#![no_main]

use core::ffi::c_void;
use core::sync::atomic::{AtomicU32, Ordering};

type Bool = i32;
type Handle = *mut c_void;
type Hwnd = *mut c_void;
type WndProc = extern "system" fn(Hwnd, u32, usize, isize) -> isize;

/// The window's size, which is its client area's as well (WS_POPUP has
/// no frame to take rows away).
const WIDTH: i32 = 64;
const HEIGHT: i32 = 32;

/// The bands, left to right, as COLORREFs (0x00BBGGRR). The pixels the
/// host reads are the same colours the other way round (0x00RRGGBB), so
/// the first band is 0x204060 there -- which is what a picture of this
/// window has in its top right corner, the corner block having taken
/// the left one.
const BANDS: [u32; 4] = [0x0060_4020, 0x00c0_8040, 0x00e0_c0a0, 0x00d0_e0f0];

/// A fifth colour, in the top left corner over the first band, where a
/// picture read bottom-up would have the first band's instead.
const CORNER: u32 = 0x0010_1010;

const WM_PAINT: u32 = 0x000f;
const WS_POPUP: u32 = 0x8000_0000;
const WS_CHILD: u32 = 0x4000_0000;
const SW_SHOW: i32 = 5;

/// The child's control id (CreateWindowEx's hMenu for a child): a number
/// this test names, so that the dump's line for it is one the scenario
/// can assert with no HWND in it.
const CHILD_ID: usize = 0x2b;

/// How many WM_PAINTs the window has answered.
static PAINTS: AtomicU32 = AtomicU32::new(0);

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Rect {
    left: i32,
    top: i32,
    right: i32,
    bottom: i32,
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
    fn UpdateWindow(hwnd: Hwnd) -> Bool;
    fn GetClientRect(hwnd: Hwnd, rect: *mut Rect) -> Bool;
    fn BeginPaint(hwnd: Hwnd, ps: *mut PaintStruct) -> Handle;
    fn EndPaint(hwnd: Hwnd, ps: *const PaintStruct) -> Bool;
    fn FillRect(hdc: Handle, rect: *const Rect, brush: Handle) -> i32;
    fn GetMessageW(msg: *mut Msg, hwnd: Hwnd, min: u32, max: u32) -> Bool;
    fn DispatchMessageW(msg: *const Msg) -> isize;
}

#[link(name = "gdi32", kind = "raw-dylib")]
unsafe extern "system" {
    fn CreateSolidBrush(color: u32) -> Handle;
    fn DeleteObject(object: Handle) -> Bool;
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
    out(b"winshot_test: check ");
    out(&[b'0' + (n % 10) as u8]);
    out(b" failed\r\n");
    Err(n)
}

/// Fills `rect` of `hdc` with `color`, as a program paints its client
/// area: a brush made, used and let go.
fn fill(hdc: Handle, rect: &Rect, color: u32) {
    // SAFETY: a DC from BeginPaint, a rectangle of ours, and a brush
    // this call owns from end to end.
    unsafe {
        let brush = CreateSolidBrush(color);
        if brush.is_null() {
            return;
        }
        FillRect(hdc, rect, brush);
        DeleteObject(brush);
    }
}

extern "system" fn window_proc(hwnd: Hwnd, msg: u32, wparam: usize, lparam: isize) -> isize {
    if msg != WM_PAINT {
        // SAFETY: a window of ours and the message as it came.
        return unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) };
    }
    // SAFETY: a PAINTSTRUCT of ours and the window being painted.
    unsafe {
        let mut ps: PaintStruct = core::mem::zeroed();
        let hdc = BeginPaint(hwnd, &mut ps);
        if !hdc.is_null() {
            let band = WIDTH / BANDS.len() as i32;
            for (i, &color) in BANDS.iter().enumerate() {
                let left = i as i32 * band;
                let rect = Rect { left, top: 0, right: left + band, bottom: HEIGHT };
                fill(hdc, &rect, color);
            }
            fill(hdc, &Rect { left: 0, top: 0, right: band, bottom: HEIGHT / 4 }, CORNER);
            PAINTS.fetch_add(1, Ordering::SeqCst);
        }
        EndPaint(hwnd, &ps);
    }
    0
}

fn run() -> Result<(), u32> {
    let class: [u16; 13] = wide("winshot_test");
    let title: [u16; 8] = wide("winshot");
    // SAFETY: plain window calls on buffers that outlive them.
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
            background: core::ptr::null_mut(),
            menu_name: core::ptr::null(),
            class_name: class.as_ptr(),
            icon_small: core::ptr::null_mut(),
        };
        check(RegisterClassExW(&wc) != 0, 1)?;
        let hwnd = CreateWindowExW(
            0,
            class.as_ptr(),
            title.as_ptr(),
            WS_POPUP,
            40,
            40,
            WIDTH,
            HEIGHT,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            instance,
            core::ptr::null_mut(),
        );
        check(!hwnd.is_null(), 2)?;
        ShowWindow(hwnd, SW_SHOW);
        let mut client = Rect::default();
        check(GetClientRect(hwnd, &mut client) != 0, 3)?;
        check(client.right - client.left == WIDTH && client.bottom - client.top == HEIGHT, 4)?;
        // Paints now, in this thread, so the window has its pixels
        // before the program says it does.
        check(UpdateWindow(hwnd) != 0, 5)?;
        check(PAINTS.load(Ordering::SeqCst) == 1, 6)?;
        // A child of it, with text and an id, that is never shown: the
        // dump must have it under its parent.
        let child_title: [u16; 14] = wide("winshot child");
        let child = CreateWindowExW(
            0,
            class.as_ptr(),
            child_title.as_ptr(),
            WS_CHILD,
            4,
            4,
            16,
            8,
            hwnd,
            CHILD_ID as Handle,
            instance,
            core::ptr::null_mut(),
        );
        check(!child.is_null(), 8)?;
        out(b"winshot_test: painted 64x32\r\n");
        out(b"winshot_test: waiting\r\n");
        // Where it stays: a window up and painted, and its thread in the
        // wait for a message that never comes.
        let mut msg: Msg = core::mem::zeroed();
        while GetMessageW(&mut msg, core::ptr::null_mut(), 0, 0) > 0 {
            DispatchMessageW(&msg);
        }
    }
    // Only reached if something posted WM_QUIT, which nothing does.
    check(false, 7)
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
