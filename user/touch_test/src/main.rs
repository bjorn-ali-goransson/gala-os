//! Touch, as Microsoft documents a program sees it ("Pointer Input
//! Messages and Notifications", WM_POINTERDOWN, POINTER_INFO,
//! GetPointerType, "Getting Started with Windows Touch Messages",
//! GetSystemMetrics' SM_DIGITIZER and SM_MAXIMUMTOUCHES, "Legacy User
//! Interaction Features: Mouse Input" for GetMessageExtraInfo's touch
//! signature). A WS_OVERLAPPEDWINDOW window, 400 x 300 at (100, 100),
//! painted blue, prints `touch_test: ready` once it has painted; the
//! harness (gala's `touch` scenario, QEMU's virtio-multitouch-pci) then
//! touches the screen, each step once the one before is printed:
//!
//! 1. Before any touch: SM_MAXIMUMTOUCHES is at least 2 and SM_DIGITIZER
//!    has NID_READY and NID_MULTI_INPUT; GetPointerDevices lists a touch
//!    device (POINTER_DEVICE_TYPE_TOUCH) of as many contacts.
//! 2. A tap at screen (300, 250), the window passing pointer messages to
//!    DefWindowProc: WM_POINTERDOWN (wParam: a pointer ID, NEW, INRANGE,
//!    INCONTACT, PRIMARY; lParam: the screen point), GetPointerType says
//!    PT_TOUCH, GetPointerInfo the same point, DOWN and the window;
//!    WM_POINTERUP without INCONTACT; and the primary contact as the
//!    left button, WM_LBUTTONDOWN then WM_LBUTTONUP at the client point,
//!    whose GetMessageExtraInfo has the touch signature (0xFF515780 under
//!    the mask 0xFFFFFF80) (`touch_test: tapped`).
//! 3. Two fingers, at (300, 250) then (400, 300), lifted in reverse: two
//!    pointer IDs, the second not primary, at its own point; one left
//!    button down and up only, at the first's point (`touch_test: two
//!    fingers`).
//! 4. The window handles WM_POINTERDOWN, UPDATE and UP itself (returns 0
//!    without DefWindowProc): a tap brings its pointer messages and no
//!    mouse button (`touch_test: handled`).
//! 5. RegisterTouchWindow, pointer messages to DefWindowProc again
//!    (IsTouchWindow says so): a tap is WM_TOUCH with one input each for
//!    the down and the up, GetTouchInputInfo giving the point in
//!    hundredths of a pixel, TOUCHEVENTF_DOWN then UP with PRIMARY, the
//!    handles closed with CloseTouchInputHandle (`touch_test: touch
//!    messages`). The mouse messages Windows may promote beside WM_TOUCH
//!    are not looked at.
//!
//! With the argument `tablet` (gala's `usb_tablet` scenario, QEMU's
//! usb-tablet: an absolute pointer, no touch screen): SM_MAXIMUMTOUCHES
//! and SM_DIGITIZER are 0; the harness puts the pointer at (300, 250)
//! and clicks: WM_LBUTTONDOWN and WM_LBUTTONUP at the client point,
//! GetMessageExtraInfo without the touch signature, GetCursorPos (300,
//! 250) (`touch_test: tablet click`).
//!
//! A thread posts WM_CLOSE after 60 seconds if the input does not come (a
//! failure). It prints `touch_test: ok` at the end, or exits with the
//! number of the failing check.

#![no_std]
#![no_main]

use core::ffi::c_void;
use core::sync::atomic::{AtomicI32, AtomicU32, AtomicUsize, Ordering};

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

/// winuser.h's POINTER_INFO.
#[repr(C)]
struct PointerInfo {
    pointer_type: u32,
    pointer_id: u32,
    frame_id: u32,
    pointer_flags: u32,
    source_device: Handle,
    hwnd_target: Hwnd,
    pixel: [i32; 2],
    himetric: [i32; 2],
    pixel_raw: [i32; 2],
    himetric_raw: [i32; 2],
    time: u32,
    history_count: u32,
    input_data: i32,
    key_states: u32,
    performance_count: u64,
    button_change_type: u32,
}

/// winuser.h's TOUCHINPUT.
#[repr(C)]
struct TouchInput {
    x: i32,
    y: i32,
    source: Handle,
    id: u32,
    flags: u32,
    mask: u32,
    time: u32,
    extra_info: usize,
    cx_contact: u32,
    cy_contact: u32,
}

/// winuser.h's POINTER_DEVICE_INFO.
#[repr(C)]
struct PointerDeviceInfo {
    display_orientation: u32,
    device: Handle,
    pointer_device_type: u32,
    monitor: Handle,
    starting_cursor_id: u32,
    max_active_contacts: u16,
    product_string: [u16; 520],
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
    fn GetClientRect(hwnd: Hwnd, rect: *mut Rect) -> i32;
    fn BeginPaint(hwnd: Hwnd, ps: *mut PaintStruct) -> Handle;
    fn EndPaint(hwnd: Hwnd, ps: *const PaintStruct) -> i32;
    fn FillRect(hdc: Handle, rect: *const Rect, brush: Handle) -> i32;
    fn GetMessageW(msg: *mut Msg, hwnd: Hwnd, min: u32, max: u32) -> i32;
    fn DispatchMessageW(msg: *const Msg) -> isize;
    fn PostMessageW(hwnd: Hwnd, msg: u32, wparam: usize, lparam: isize) -> i32;
    fn PostQuitMessage(code: i32);
    fn ScreenToClient(hwnd: Hwnd, point: *mut [i32; 2]) -> i32;
    fn TranslateMessage(msg: *const Msg) -> i32;
    fn LoadCursorW(instance: Handle, name: *const u16) -> Handle;
    fn GetSystemMetrics(index: i32) -> i32;
    fn GetMessageExtraInfo() -> isize;
    fn GetCursorPos(point: *mut [i32; 2]) -> i32;
    fn GetPointerType(id: u32, kind: *mut u32) -> i32;
    fn GetPointerInfo(id: u32, info: *mut PointerInfo) -> i32;
    fn GetPointerDevices(count: *mut u32, devices: *mut PointerDeviceInfo) -> i32;
    fn RegisterTouchWindow(hwnd: Hwnd, flags: u32) -> i32;
    fn IsTouchWindow(hwnd: Hwnd, flags: *mut u32) -> i32;
    fn GetTouchInputInfo(handle: Handle, n: u32, inputs: *mut TouchInput, size: i32) -> i32;
    fn CloseTouchInputHandle(handle: Handle) -> i32;
}

#[link(name = "gdi32", kind = "raw-dylib")]
unsafe extern "system" {
    fn CreateSolidBrush(color: u32) -> Handle;
    fn DeleteObject(object: Handle) -> i32;
}

#[link(name = "kernel32", kind = "raw-dylib")]
unsafe extern "system" {
    fn GetStdHandle(which: u32) -> Handle;
    fn WriteFile(h: Handle, buf: *const u8, len: u32, written: *mut u32, ov: *mut c_void) -> i32;
    fn ExitProcess(code: u32) -> !;
    fn GetModuleHandleW(name: *const u16) -> Handle;
    fn GetCommandLineA() -> *const u8;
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

// What the compiler's output expects from a C runtime: ntdll's.
#[allow(dead_code)]
#[link(name = "ntdll", kind = "raw-dylib")]
unsafe extern "C" {
    fn memcpy(dst: *mut u8, src: *const u8, n: usize) -> *mut u8;
    fn __chkstk();
    fn memset(dst: *mut u8, value: i32, n: usize) -> *mut u8;
    fn strlen(s: *const u8) -> usize;
}

#[unsafe(no_mangle)]
pub static _fltused: i32 = 0;

#[unsafe(no_mangle)]
pub extern "C" fn __CxxFrameHandler3() -> ! {
    // SAFETY: ends the process.
    unsafe { ExitProcess(0xdeac) }
}

const WM_DESTROY: u32 = 0x0002;
const WM_PAINT: u32 = 0x000f;
const WM_CLOSE: u32 = 0x0010;
const WM_TOUCH: u32 = 0x0240;
const WM_POINTERUPDATE: u32 = 0x0245;
const WM_POINTERDOWN: u32 = 0x0246;
const WM_POINTERUP: u32 = 0x0247;
const WM_LBUTTONDOWN: u32 = 0x0201;
const WM_LBUTTONUP: u32 = 0x0202;
const MK_LBUTTON: usize = 0x0001;
/// POINTER_MESSAGE_FLAG_* (a pointer message's wParam, high word).
const FLAG_NEW: u32 = 0x1;
const FLAG_INRANGE: u32 = 0x2;
const FLAG_INCONTACT: u32 = 0x4;
const FLAG_PRIMARY: u32 = 0x2000;
/// POINTER_FLAG_DOWN, _UP (POINTER_INFO's pointerFlags).
const POINTER_FLAG_DOWN: u32 = 0x1_0000;
const POINTER_FLAG_UP: u32 = 0x4_0000;
const PT_TOUCH: u32 = 2;
const POINTER_DEVICE_TYPE_TOUCH: u32 = 3;
const TOUCHEVENTF_DOWN: u32 = 0x2;
const TOUCHEVENTF_UP: u32 = 0x4;
const TOUCHEVENTF_PRIMARY: u32 = 0x10;
const SM_DIGITIZER: i32 = 94;
const SM_MAXIMUMTOUCHES: i32 = 95;
const NID_MULTI_INPUT: i32 = 0x40;
const NID_READY: i32 = 0x80;
/// GetMessageExtraInfo of a mouse message made from touch, under the
/// mask that leaves out the pointer's bits.
const SIGNATURE_MASK: usize = 0xffff_ff80;
const TOUCH_SIGNATURE: usize = 0xff51_5780;
const WS_OVERLAPPEDWINDOW: u32 = 0x00cf_0000;
const SW_SHOW: i32 = 5;
const COLOR_WINDOW: usize = 5;
const IDC_ARROW: usize = 32512;
/// The client area's blue, as a COLORREF (0x00BBGGRR): pixel 0x336699.
const BLUE: u32 = 0x0099_6633;
/// Where the harness touches and clicks, on the screen; the second
/// finger.
const TAP: [i32; 2] = [300, 250];
const SECOND: [i32; 2] = [400, 300];

/// What the program waits for next.
const TAPPED: u32 = 0;
const TWO_FINGERS: u32 = 1;
const HANDLED: u32 = 2;
const TOUCH_MESSAGES: u32 = 3;
const DONE: u32 = 4;
/// The tablet's one step.
const TABLET_CLICK: u32 = 10;
const TABLET_DONE: u32 = 11;

static WINDOW: AtomicUsize = AtomicUsize::new(0);
static STAGE: AtomicU32 = AtomicU32::new(TAPPED);
static PAINTS: AtomicU32 = AtomicU32::new(0);
static TIMED_OUT: AtomicU32 = AtomicU32::new(0);
/// What the current step has seen, as bits (`SEEN_*`).
static SEEN: AtomicU32 = AtomicU32::new(0);
/// The primary pointer's ID in this step (0: none yet), the second's.
static PRIMARY: AtomicU32 = AtomicU32::new(0);
static OTHER: AtomicU32 = AtomicU32::new(0);
/// Left button downs and ups in this step.
static DOWNS: AtomicU32 = AtomicU32::new(0);
static UPS: AtomicU32 = AtomicU32::new(0);
/// WM_TOUCH inputs taken in the last step (-1: a bad one).
static TOUCHES: AtomicI32 = AtomicI32::new(0);
/// Checks run in order; the number of the first that failed, which the
/// program exits with.
static CHECKS: AtomicU32 = AtomicU32::new(0);
static FAILED: AtomicU32 = AtomicU32::new(0);

const SEEN_DOWN: u32 = 1;
const SEEN_UP: u32 = 2;
const SEEN_SECOND_DOWN: u32 = 4;
const SEEN_SECOND_UP: u32 = 8;
const SEEN_TOUCH_DOWN: u32 = 16;
const SEEN_TOUCH_UP: u32 = 32;

fn out(s: &[u8]) {
    // SAFETY: the console's handle (STD_OUTPUT_HANDLE) and our buffer.
    unsafe {
        let mut written = 0u32;
        WriteFile(
            GetStdHandle(0xffff_fff5),
            s.as_ptr(),
            s.len() as u32,
            &mut written,
            core::ptr::null_mut(),
        );
    }
}

fn number(mut n: u32) {
    let mut buf = [0u8; 10];
    let mut i = buf.len();
    loop {
        i -= 1;
        buf[i] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    out(&buf[i..]);
}

/// A failed check `n`, with what was seen against what was expected.
fn fail_with(n: u32, got: u32, want: u32) {
    if FAILED.compare_exchange(0, n, Ordering::SeqCst, Ordering::SeqCst).is_ok() {
        out(b"touch_test: check ");
        number(n);
        out(b" failed: got ");
        number(got);
        out(b", expected ");
        number(want);
        out(b"\r\n");
    }
}

fn fail(n: u32) {
    if FAILED.compare_exchange(0, n, Ordering::SeqCst, Ordering::SeqCst).is_ok() {
        out(b"touch_test: check ");
        number(n);
        out(b" failed\r\n");
    }
}

fn check(ok: bool) -> Result<(), u32> {
    let n = CHECKS.fetch_add(1, Ordering::SeqCst) + 1;
    if ok {
        return Ok(());
    }
    fail(n);
    Err(n)
}

fn wide<const N: usize>(s: &str) -> [u16; N] {
    let mut w = [0u16; N];
    let mut i = 0;
    while i < s.len() && i + 1 < N {
        w[i] = s.as_bytes()[i] as u16;
        i += 1;
    }
    w
}

/// The client area, blue.
fn paint(hwnd: Hwnd) {
    // SAFETY: a valid window; the structures are ours.
    unsafe {
        let mut ps: PaintStruct = core::mem::zeroed();
        let hdc = BeginPaint(hwnd, &mut ps);
        let mut client = Rect::default();
        GetClientRect(hwnd, &mut client);
        let blue = CreateSolidBrush(BLUE);
        let ok = !hdc.is_null() && !blue.is_null() && FillRect(hdc, &client, blue) != 0;
        DeleteObject(blue);
        EndPaint(hwnd, &ps);
        if !ok {
            fail(80);
        }
    }
}

fn point(lparam: isize) -> [i32; 2] {
    [(lparam & 0xffff) as u16 as i16 as i32, ((lparam >> 16) & 0xffff) as u16 as i16 as i32]
}

/// Whether a mouse message's lParam is the client point of screen `at`.
fn at_client(hwnd: Hwnd, lparam: isize, at: [i32; 2]) -> bool {
    let mut p = at;
    // SAFETY: a valid window and our point.
    unsafe { ScreenToClient(hwnd, &mut p) };
    point(lparam) == p
}

/// Ends the step `from` (the next one's input may come), or the program
/// at the last.
fn advance(from: u32, note: &[u8]) {
    if STAGE.compare_exchange(from, from + 1, Ordering::SeqCst, Ordering::SeqCst).is_err() {
        return;
    }
    SEEN.store(0, Ordering::SeqCst);
    PRIMARY.store(0, Ordering::SeqCst);
    OTHER.store(0, Ordering::SeqCst);
    DOWNS.store(0, Ordering::SeqCst);
    UPS.store(0, Ordering::SeqCst);
    if from + 1 == TOUCH_MESSAGES {
        // Step 5's window is registered for touch.
        let hwnd = WINDOW.load(Ordering::SeqCst) as Hwnd;
        let mut flags = 0xffff_ffffu32;
        // SAFETY: our window and output.
        let ok =
            unsafe { RegisterTouchWindow(hwnd, 0) != 0 && IsTouchWindow(hwnd, &mut flags) != 0 };
        if !ok || flags != 0 {
            fail(60);
        }
    }
    out(note);
    if from + 1 == DONE || from + 1 == TABLET_DONE {
        // SAFETY: a plain call.
        unsafe { PostQuitMessage(0) };
    }
}

/// A step's check failed: check 70 + the step, and the program ends.
fn wrong(stage: u32, got: u32, want: u32) {
    fail_with(70 + stage, got, want);
    // SAFETY: a plain call.
    unsafe { PostQuitMessage(0) };
}

/// WM_POINTERDOWN, UPDATE and UP: what a touch step expects of them.
/// Whether the window handles the message itself.
fn on_pointer(hwnd: Hwnd, msg: u32, wparam: usize, lparam: isize) -> bool {
    let stage = STAGE.load(Ordering::SeqCst);
    if stage >= DONE {
        return false;
    }
    let id = (wparam & 0xffff) as u32;
    let flags = (wparam >> 16) as u32 & 0xffff;
    let mut kind = 0u32;
    let mut info: PointerInfo = unsafe_zeroed();
    // SAFETY: our outputs.
    let (typed, infoed) =
        unsafe { (GetPointerType(id, &mut kind) != 0, GetPointerInfo(id, &mut info) != 0) };
    if !typed || kind != PT_TOUCH {
        wrong(stage, kind, PT_TOUCH);
        return false;
    }
    if !infoed || info.pointer_id != id || info.pointer_type != PT_TOUCH {
        wrong(stage, info.pointer_id, id);
        return false;
    }
    if info.pixel != point(lparam) || info.hwnd_target != hwnd {
        wrong(stage, info.pixel[0] as u32, point(lparam)[0] as u32);
        return false;
    }
    let primary = flags & FLAG_PRIMARY != 0;
    match msg {
        WM_POINTERDOWN => {
            let want = FLAG_NEW | FLAG_INRANGE | FLAG_INCONTACT;
            if flags & want != want || info.pointer_flags & POINTER_FLAG_DOWN == 0 {
                wrong(stage, flags, want);
                return false;
            }
            if primary {
                if PRIMARY.swap(id, Ordering::SeqCst) != 0 || point(lparam) != TAP {
                    wrong(stage, point(lparam)[0] as u32, TAP[0] as u32);
                    return false;
                }
                SEEN.fetch_or(SEEN_DOWN, Ordering::SeqCst);
            } else {
                // Only step 3 has a second finger, which comes while the
                // first is down, under another ID.
                let first = PRIMARY.load(Ordering::SeqCst);
                if stage != TWO_FINGERS || first == 0 || first == id || point(lparam) != SECOND {
                    wrong(stage, id, first);
                    return false;
                }
                OTHER.store(id, Ordering::SeqCst);
                SEEN.fetch_or(SEEN_SECOND_DOWN, Ordering::SeqCst);
            }
        }
        WM_POINTERUP => {
            if flags & FLAG_INCONTACT != 0 || info.pointer_flags & POINTER_FLAG_UP == 0 {
                wrong(stage, flags, 0);
                return false;
            }
            if id == PRIMARY.load(Ordering::SeqCst) && primary {
                SEEN.fetch_or(SEEN_UP, Ordering::SeqCst);
            } else if id == OTHER.load(Ordering::SeqCst) && !primary {
                SEEN.fetch_or(SEEN_SECOND_UP, Ordering::SeqCst);
            } else {
                wrong(stage, id, PRIMARY.load(Ordering::SeqCst));
                return false;
            }
        }
        _ => {}
    }
    let handled = stage == HANDLED;
    if handled && SEEN.load(Ordering::SeqCst) & (SEEN_DOWN | SEEN_UP) == SEEN_DOWN | SEEN_UP {
        // No mouse button came for this tap: it was handled. (Late
        // promoted messages would come before the next step's input,
        // and fail it.)
        advance(HANDLED, b"touch_test: handled\r\n");
    }
    handled
}

/// The left button: in the touch steps, the primary contact's legacy
/// mouse messages; in the tablet's, the click.
fn on_button(hwnd: Hwnd, msg: u32, wparam: usize, lparam: isize) {
    // SAFETY: plain call, about the message being dispatched.
    let extra = unsafe { GetMessageExtraInfo() } as usize;
    let down = msg == WM_LBUTTONDOWN;
    let stage = STAGE.load(Ordering::SeqCst);
    match stage {
        TABLET_CLICK => {
            let keys_ok = (wparam & MK_LBUTTON != 0) == down;
            if !keys_ok
                || !at_client(hwnd, lparam, TAP)
                || extra & SIGNATURE_MASK == TOUCH_SIGNATURE
            {
                wrong(stage, extra as u32, 0);
                return;
            }
            if down {
                DOWNS.fetch_add(1, Ordering::SeqCst);
                return;
            }
            let mut at = [0i32; 2];
            // SAFETY: our output.
            unsafe { GetCursorPos(&mut at) };
            if DOWNS.load(Ordering::SeqCst) != 1 || at != TAP {
                wrong(stage, at[0] as u32, TAP[0] as u32);
                return;
            }
            advance(TABLET_CLICK, b"touch_test: tablet click\r\n");
        }
        // Windows may promote touch beside WM_TOUCH too.
        TOUCH_MESSAGES | DONE => {}
        HANDLED => wrong(stage, msg, 0),
        _ => {
            let keys_ok = (wparam & MK_LBUTTON != 0) == down;
            if !keys_ok
                || !at_client(hwnd, lparam, TAP)
                || extra & SIGNATURE_MASK != TOUCH_SIGNATURE
            {
                wrong(stage, extra as u32, TOUCH_SIGNATURE as u32);
                return;
            }
            if down {
                DOWNS.fetch_add(1, Ordering::SeqCst);
                return;
            }
            let ups = UPS.fetch_add(1, Ordering::SeqCst) + 1;
            let seen = SEEN.load(Ordering::SeqCst);
            if DOWNS.load(Ordering::SeqCst) != 1 || ups != 1 || seen & SEEN_DOWN == 0 {
                wrong(stage, DOWNS.load(Ordering::SeqCst), 1);
                return;
            }
            // The step is over once its last finger is up too (the
            // button's up may come before or after the pointer's).
            finish_touch_step(stage);
        }
    }
}

/// A tap or two-finger step whose pieces have all come ends.
fn finish_touch_step(stage: u32) {
    let seen = SEEN.load(Ordering::SeqCst);
    let want = match stage {
        TAPPED => SEEN_DOWN | SEEN_UP,
        TWO_FINGERS => SEEN_DOWN | SEEN_UP | SEEN_SECOND_DOWN | SEEN_SECOND_UP,
        _ => return,
    };
    if seen & want != want || UPS.load(Ordering::SeqCst) != 1 {
        return;
    }
    match stage {
        TAPPED => advance(TAPPED, b"touch_test: tapped\r\n"),
        _ => advance(TWO_FINGERS, b"touch_test: two fingers\r\n"),
    }
}

/// WM_TOUCH in step 5: its one input, then the handle closed.
fn on_touch(wparam: usize, lparam: isize) {
    let stage = STAGE.load(Ordering::SeqCst);
    let handle = lparam as Handle;
    let mut input: TouchInput = unsafe_zeroed();
    // SAFETY: the message's handle, our one input.
    let got = unsafe {
        GetTouchInputInfo(handle, 1, &mut input, size_of::<TouchInput>() as i32) != 0
            && CloseTouchInputHandle(handle) != 0
    };
    let n = (wparam & 0xffff) as u32;
    if stage != TOUCH_MESSAGES || !got || n != 1 {
        TOUCHES.store(-1, Ordering::SeqCst);
        wrong(stage, n, 1);
        return;
    }
    if [input.x, input.y] != [TAP[0] * 100, TAP[1] * 100] || input.flags & TOUCHEVENTF_PRIMARY == 0
    {
        wrong(stage, input.x as u32, TAP[0] as u32 * 100);
        return;
    }
    TOUCHES.fetch_add(1, Ordering::SeqCst);
    if input.flags & TOUCHEVENTF_DOWN != 0 {
        SEEN.fetch_or(SEEN_TOUCH_DOWN, Ordering::SeqCst);
    } else if input.flags & TOUCHEVENTF_UP != 0 {
        if SEEN.load(Ordering::SeqCst) & SEEN_TOUCH_DOWN == 0 {
            wrong(stage, input.flags, TOUCHEVENTF_DOWN);
            return;
        }
        SEEN.fetch_or(SEEN_TOUCH_UP, Ordering::SeqCst);
        advance(TOUCH_MESSAGES, b"touch_test: touch messages\r\n");
    }
}

fn unsafe_zeroed<T>() -> T {
    // SAFETY: only used for the plain-data structures above, whose
    // all-zero value is valid.
    unsafe { core::mem::zeroed() }
}

extern "system" fn window_proc(hwnd: Hwnd, msg: u32, wparam: usize, lparam: isize) -> isize {
    match msg {
        WM_PAINT => {
            paint(hwnd);
            if PAINTS.fetch_add(1, Ordering::SeqCst) == 0 {
                out(b"touch_test: ready\r\n");
            }
            0
        }
        WM_POINTERDOWN | WM_POINTERUPDATE | WM_POINTERUP => {
            if on_pointer(hwnd, msg, wparam, lparam) {
                return 0;
            }
            let stage = STAGE.load(Ordering::SeqCst);
            // SAFETY: the default processing: the mouse messages, WM_TOUCH.
            let r = unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) };
            if msg == WM_POINTERUP {
                finish_touch_step(stage);
            }
            r
        }
        WM_LBUTTONDOWN | WM_LBUTTONUP => {
            on_button(hwnd, msg, wparam, lparam);
            0
        }
        WM_TOUCH => {
            on_touch(wparam, lparam);
            0
        }
        WM_DESTROY => {
            // SAFETY: a plain call.
            unsafe { PostQuitMessage(0) };
            0
        }
        // SAFETY: the default processing (WM_CLOSE destroys the window).
        _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
    }
}

extern "system" fn closer(_: *mut c_void) -> u32 {
    // SAFETY: plain calls; the window is the test's.
    unsafe {
        // The harness's input comes long before.
        Sleep(60_000);
        TIMED_OUT.store(1, Ordering::SeqCst);
        PostMessageW(WINDOW.load(Ordering::SeqCst) as Hwnd, WM_CLOSE, 0, 0);
    }
    0
}

/// Whether the command line has the word `tablet`.
fn tablet() -> bool {
    // SAFETY: the process's command line, NUL-terminated.
    unsafe {
        let line = GetCommandLineA();
        let mut n = 0;
        while *line.add(n) != 0 {
            n += 1;
        }
        let line = core::slice::from_raw_parts(line, n);
        line.windows(6).any(|w| w == b"tablet")
    }
}

/// Step 1: the touch screen as GetSystemMetrics and GetPointerDevices
/// describe it.
fn describe() -> Result<(), u32> {
    // SAFETY: plain calls and our outputs.
    unsafe {
        let max = GetSystemMetrics(SM_MAXIMUMTOUCHES);
        let digitizer = GetSystemMetrics(SM_DIGITIZER);
        check(max >= 2)?;
        check(digitizer & (NID_READY | NID_MULTI_INPUT) == NID_READY | NID_MULTI_INPUT)?;
        let mut count = 0u32;
        check(GetPointerDevices(&mut count, core::ptr::null_mut()) != 0)?;
        check(count >= 1)?;
        let mut devices: [PointerDeviceInfo; 4] = unsafe_zeroed();
        let mut room = 4u32;
        check(GetPointerDevices(&mut room, devices.as_mut_ptr()) != 0)?;
        let touch = devices[..room.min(4) as usize]
            .iter()
            .find(|d| d.pointer_device_type == POINTER_DEVICE_TYPE_TOUCH);
        check(touch.is_some_and(|d| i32::from(d.max_active_contacts) >= 2))?;
    }
    Ok(())
}

fn run() -> Result<(), u32> {
    let tablet = tablet();
    if tablet {
        // No touch screen: an absolute pointer is a mouse.
        // SAFETY: plain calls.
        unsafe {
            check(GetSystemMetrics(SM_MAXIMUMTOUCHES) == 0)?;
            check(GetSystemMetrics(SM_DIGITIZER) == 0)?;
        }
        STAGE.store(TABLET_CLICK, Ordering::SeqCst);
    } else {
        describe()?;
    }
    let class: [u16; 20] = wide("GalaTouch");
    let title: [u16; 32] = wide("Touch");
    // SAFETY: valid structures, strings and handles throughout.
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
            cursor: LoadCursorW(core::ptr::null_mut(), IDC_ARROW as *const u16),
            background: (COLOR_WINDOW + 1) as Handle,
            menu_name: core::ptr::null(),
            class_name: class.as_ptr(),
            icon_small: core::ptr::null_mut(),
        };
        check(RegisterClassExW(&wc) != 0)?;
        let hwnd = CreateWindowExW(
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
        );
        check(!hwnd.is_null())?;
        WINDOW.store(hwnd as usize, Ordering::SeqCst);
        check(IsTouchWindow(hwnd, core::ptr::null_mut()) == 0)?;
        check(ShowWindow(hwnd, SW_SHOW) == 0)?; // it was hidden
        check(UpdateWindow(hwnd) != 0)?;
        check(PAINTS.load(Ordering::SeqCst) >= 1)?;
        let t = CreateThread(
            core::ptr::null(),
            0,
            closer,
            core::ptr::null_mut(),
            0,
            core::ptr::null_mut(),
        );
        check(!t.is_null())?;
        let mut msg: Msg = core::mem::zeroed();
        loop {
            let r = GetMessageW(&mut msg, core::ptr::null_mut(), 0, 0);
            if r == 0 {
                break;
            }
            check(r > 0)?;
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        // Everything came, in order, before the thread's WM_CLOSE.
        let done = if tablet { TABLET_DONE } else { DONE };
        check(STAGE.load(Ordering::SeqCst) == done)?;
        check(TIMED_OUT.load(Ordering::SeqCst) == 0)?;
        check(tablet || TOUCHES.load(Ordering::SeqCst) == 2)?;
    }
    match FAILED.load(Ordering::SeqCst) {
        0 => Ok(()),
        n => Err(n),
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn mainCRTStartup() -> ! {
    let code = match run() {
        Ok(()) => {
            out(b"touch_test: ok\r\n");
            0
        }
        Err(id) => id,
    };
    // SAFETY: ends the process.
    unsafe { ExitProcess(code) }
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    // SAFETY: ends the process.
    unsafe { ExitProcess(0xdead) }
}
