//! Pointer input: touch as Windows delivers it (Microsoft's "Pointer
//! Input Messages and Notifications", the WM_POINTER* and POINTER_INFO
//! pages, "Getting Started with Windows Touch Messages" and "Legacy User
//! Interaction Features: Mouse Input" for the touch signature).
//!
//! The desktop sends a window the WM_POINTER messages of each touch
//! contact (kernel `nt::desktop::touch`), with the pointer type and frame
//! beside them (`InputEvent::extra`). When a thread takes one from its
//! queue (`taken`), what it says is kept by pointer ID: GetPointerInfo,
//! GetPointerTouchInfo and GetPointerType answer from it, as Windows'
//! answer for "the current message". A program that does not handle
//! WM_POINTERDOWN, UPDATE or UP passes it to DefWindowProc
//! (`def_window_proc`), which makes it what a program written before
//! pointers expects: WM_TOUCH where the window was registered with
//! RegisterTouchWindow, and for the primary contact the left button's
//! mouse messages (also beside WM_TOUCH, as Windows 7 made them), queued with GetMessageExtraInfo's touch
//! signature (0xFF515700 with bit 7 set for touch, MI_WP_SIGNATURE) so a
//! program can tell them from a mouse's.
//!
//! Limits: no pen; the mouse never comes as WM_POINTER
//! (EnableMouseInPointer(TRUE) is recorded as a gap); no gestures
//! (WM_GESTURE); one frame per message (GetPointerFrameInfo is not
//! provided); a pointer's history is its current message only.

use crate::window::{Hwnd, Msg};
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, Ordering};

const WM_TOUCH: u32 = 0x0240;
pub const WM_POINTERUPDATE: u32 = 0x0245;
pub const WM_POINTERDOWN: u32 = 0x0246;
pub const WM_POINTERUP: u32 = 0x0247;
pub const WM_POINTERENTER: u32 = 0x0249;
pub const WM_POINTERLEAVE: u32 = 0x024a;
const WM_MOUSEMOVE: u32 = 0x0200;
const WM_LBUTTONDOWN: u32 = 0x0201;
const WM_LBUTTONUP: u32 = 0x0202;
const MK_LBUTTON: usize = 1;

/// POINTER_MESSAGE_FLAG_* (the high word of a pointer message's wParam)
/// and the POINTER_FLAGS that add to them.
const FLAG_INRANGE: u32 = 0x2;
const FLAG_INCONTACT: u32 = 0x4;
const FLAG_PRIMARY: u32 = 0x2000;
const POINTER_FLAG_DOWN: u32 = 0x1_0000;
const POINTER_FLAG_UPDATE: u32 = 0x2_0000;
const POINTER_FLAG_UP: u32 = 0x4_0000;
/// POINTER_INPUT_TYPE.
const PT_TOUCH: u32 = 2;
/// POINTER_BUTTON_CHANGE_TYPE: POINTER_CHANGE_FIRSTBUTTON_DOWN, _UP.
const FIRSTBUTTON_DOWN: u32 = 1;
const FIRSTBUTTON_UP: u32 = 2;
/// TOUCHEVENTF_*.
const TOUCHEVENTF_MOVE: u32 = 0x1;
const TOUCHEVENTF_DOWN: u32 = 0x2;
const TOUCHEVENTF_UP: u32 = 0x4;
const TOUCHEVENTF_INRANGE: u32 = 0x8;
const TOUCHEVENTF_PRIMARY: u32 = 0x10;
/// The touch signature of a mouse message made from touch
/// (GetMessageExtraInfo): MI_WP_SIGNATURE, bit 7 set for touch, the low
/// seven bits the pointer.
pub const MI_WP_SIGNATURE: usize = 0xff51_5700;
const SIGNATURE_TOUCH: usize = 0x80;
/// The touch screens' device handle (POINTER_INFO's sourceDevice,
/// GetPointerDevices).
const TOUCH_DEVICE: usize = 0x0007_0001;
/// POINTER_DEVICE_TYPE_TOUCH.
const DEVICE_TOUCH: u32 = 3;
/// GetSystemMetrics' SM_DIGITIZER bits: NID_INTEGRATED_TOUCH,
/// NID_MULTI_INPUT, NID_READY.
const NID_INTEGRATED_TOUCH: i32 = 0x01;
const NID_MULTI_INPUT: i32 = 0x40;
const NID_READY: i32 = 0x80;

const ERROR_INVALID_HANDLE: u32 = 6;
const ERROR_INVALID_PARAMETER: u32 = 87;
const ERROR_INVALID_WINDOW_HANDLE: u32 = 1400;

#[cfg_attr(
    target_arch = "x86",
    link(name = "ntdll", kind = "raw-dylib", import_name_type = "undecorated")
)]
#[cfg_attr(not(target_arch = "x86"), link(name = "ntdll", kind = "raw-dylib"))]
unsafe extern "system" {
    fn GalaPointerDevices(info: *mut [u32; 4]) -> u32;
}

/// A pointer as its last message taken said.
#[derive(Clone, Copy)]
struct Pointer {
    id: u32,
    hwnd: Hwnd,
    message: u32,
    /// POINTER_MESSAGE_FLAG_* from wParam.
    flags: u32,
    kind: u32,
    frame: u32,
    x: i32,
    y: i32,
    time: u32,
}

/// One WM_TOUCH's input, until CloseTouchInputHandle.
#[derive(Clone, Copy)]
struct TouchInput {
    handle: usize,
    x: i32,
    y: i32,
    id: u32,
    flags: u32,
    time: u32,
}

const POINTERS: usize = 16;
const TOUCH_WINDOWS: usize = 32;
const TOUCH_INPUTS: usize = 32;

struct State {
    pointers: [Option<Pointer>; POINTERS],
    /// Windows registered with RegisterTouchWindow, and their flags.
    touch_windows: [(Hwnd, u32); TOUCH_WINDOWS],
    inputs: [Option<TouchInput>; TOUCH_INPUTS],
    /// The next WM_TOUCH handle.
    next_handle: usize,
    mouse_in_pointer: bool,
}

struct Shared {
    lock: AtomicBool,
    state: UnsafeCell<State>,
}

// SAFETY: every access is under `lock`.
unsafe impl Sync for Shared {}

static SHARED: Shared = Shared {
    lock: AtomicBool::new(false),
    state: UnsafeCell::new(State {
        pointers: [None; POINTERS],
        touch_windows: [(0, 0); TOUCH_WINDOWS],
        inputs: [None; TOUCH_INPUTS],
        next_handle: 0,
        mouse_in_pointer: false,
    }),
};

fn with<R>(f: impl FnOnce(&mut State) -> R) -> R {
    while SHARED.lock.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed).is_err() {
        core::hint::spin_loop();
    }
    // SAFETY: under the lock.
    let r = f(unsafe { &mut *SHARED.state.get() });
    SHARED.lock.store(false, Ordering::Release);
    r
}

fn set_error(code: u32) {
    // SAFETY: plain call.
    unsafe { crate::SetLastError(code) };
}

/// Whether `message` is one of the pointer messages the desktop sends.
pub fn is_pointer(message: u32) -> bool {
    matches!(
        message,
        WM_POINTERUPDATE | WM_POINTERDOWN | WM_POINTERUP | WM_POINTERENTER | WM_POINTERLEAVE
    )
}

/// A message was taken from the queue with `extra` beside it: a pointer
/// message's state is kept for GetPointerInfo.
pub fn taken(m: &Msg, extra: u64) {
    if !is_pointer(m.message) {
        return;
    }
    let p = Pointer {
        id: (m.wparam & 0xffff) as u32,
        hwnd: m.hwnd,
        message: m.message,
        flags: (m.wparam >> 16 & 0xffff) as u32,
        kind: (extra >> 32) as u32,
        frame: extra as u32,
        x: m.lparam as i16 as i32,
        y: (m.lparam >> 16) as i16 as i32,
        time: m.time,
    };
    with(|s| {
        let slot = s
            .pointers
            .iter()
            .position(|q| q.is_some_and(|q| q.id == p.id))
            .or_else(|| s.pointers.iter().position(Option::is_none))
            // Every slot taken: the oldest frame goes.
            .or_else(|| (0..POINTERS).min_by_key(|&i| s.pointers[i].map_or(0, |q| q.frame)));
        if let Some(i) = slot {
            s.pointers[i] = Some(p);
        }
    });
}

fn pointer(id: u32) -> Option<Pointer> {
    with(|s| s.pointers.iter().flatten().find(|p| p.id == id).copied())
}

/// What DefWindowProc does with a pointer message (None for the others):
/// WM_TOUCH for a window registered for touch, and the primary contact's
/// legacy mouse messages.
pub fn def_window_proc(hwnd: Hwnd, msg: u32, wparam: usize, lparam: isize) -> Option<isize> {
    if !matches!(msg, WM_POINTERDOWN | WM_POINTERUPDATE | WM_POINTERUP) {
        return is_pointer(msg).then_some(0);
    }
    let id = (wparam & 0xffff) as u32;
    let flags = (wparam >> 16 & 0xffff) as u32;
    let (x, y) = (lparam as i16 as i32, (lparam >> 16) as i16 as i32);
    let Some(w) = crate::window::window(hwnd) else { return Some(0) };
    let registered = with(|s| s.touch_windows.iter().any(|t| t.0 == hwnd && hwnd != 0));
    if registered {
        let mut m = crate::window::message(hwnd, WM_TOUCH, 1, 0);
        let time = m.time;
        let mut tf = match msg {
            WM_POINTERDOWN => TOUCHEVENTF_DOWN,
            WM_POINTERUP => TOUCHEVENTF_UP,
            _ => TOUCHEVENTF_MOVE,
        };
        if flags & FLAG_INRANGE != 0 {
            tf |= TOUCHEVENTF_INRANGE;
        }
        if flags & FLAG_PRIMARY != 0 {
            tf |= TOUCHEVENTF_PRIMARY;
        }
        let input = TouchInput { handle: 0, x: x * 100, y: y * 100, id, flags: tf, time };
        let handle = with(|s| {
            let slot = s.inputs.iter().position(Option::is_none)?;
            s.next_handle = s.next_handle.wrapping_add(1);
            // Never 0: (sequence << 6) | slot, slot below 32.
            let handle = (s.next_handle << 6 | slot) & 0x7fff_ffff | 0x40;
            s.inputs[slot] = Some(TouchInput { handle, ..input });
            Some(handle)
        });
        match handle {
            Some(h) => {
                m.lparam = h as isize;
                crate::window::post_input_extra(w.thread, m, 0);
            }
            // Every handle open: the program never closes them.
            None => crate::window::unsupported(
                b"user32.dll!WM_TOUCH (every touch input handle open: CloseTouchInputHandle)",
                u64::from(id),
            ),
        }
        // The primary contact's mouse messages come as well: a program
        // registered for touch tells them apart by their signature.
    }
    if flags & FLAG_PRIMARY == 0 {
        return Some(0);
    }
    let mut origin = [0i32; 2];
    crate::tree::ScreenToClient(hwnd, &mut origin);
    let client =
        ((y + origin[1]) as i16 as u16 as isize) << 16 | (x + origin[0]) as i16 as u16 as isize;
    let extra = MI_WP_SIGNATURE | SIGNATURE_TOUCH | (id as usize & 0x7f);
    let post = |message: u32, keys: usize| {
        let m = crate::window::message(hwnd, message, keys, client);
        crate::window::post_input_extra(w.thread, m, extra as u64);
    };
    match msg {
        WM_POINTERDOWN => {
            post(WM_MOUSEMOVE, 0);
            post(WM_LBUTTONDOWN, MK_LBUTTON);
        }
        WM_POINTERUPDATE if flags & FLAG_INCONTACT != 0 => post(WM_MOUSEMOVE, MK_LBUTTON),
        WM_POINTERUPDATE => post(WM_MOUSEMOVE, 0),
        _ => post(WM_LBUTTONUP, 0),
    }
    Some(0)
}

const P: usize = core::mem::size_of::<usize>();

/// POINTER_INFO's size and the offsets after its handles (x64 96, x86
/// 88: winuser.h's layout).
const fn info_size() -> usize {
    let base = 16 + 2 * P;
    let perf = (base + 48).next_multiple_of(8);
    (perf + 12).next_multiple_of(8)
}

/// Writes pointer `p`'s POINTER_INFO at `out`.
///
/// # Safety
/// `out` is writable for `info_size()` bytes.
unsafe fn write_info(out: *mut u8, p: &Pointer) {
    let base = 16 + 2 * P;
    let perf = (base + 48).next_multiple_of(8);
    let flags = p.flags
        | match p.message {
            WM_POINTERDOWN => POINTER_FLAG_DOWN,
            WM_POINTERUPDATE => POINTER_FLAG_UPDATE,
            WM_POINTERUP => POINTER_FLAG_UP,
            _ => 0,
        };
    let change = match p.message {
        WM_POINTERDOWN => FIRSTBUTTON_DOWN,
        WM_POINTERUP => FIRSTBUTTON_UP,
        _ => 0,
    };
    // HIMETRIC (0.01 mm) at 96 pixels an inch.
    let hm = |v: i32| (i64::from(v) * 2540 / 96) as i32;
    // SAFETY: the caller's buffer of info_size() bytes.
    unsafe {
        core::ptr::write_bytes(out, 0, info_size());
        let u32_at = |o: usize, v: u32| out.add(o).cast::<u32>().write_unaligned(v);
        let ptr_at = |o: usize, v: usize| out.add(o).cast::<usize>().write_unaligned(v);
        u32_at(0, p.kind);
        u32_at(4, p.id);
        u32_at(8, p.frame);
        u32_at(12, flags);
        ptr_at(16, TOUCH_DEVICE);
        ptr_at(16 + P, p.hwnd);
        for (i, (x, y)) in
            [(p.x, p.y), (hm(p.x), hm(p.y)), (p.x, p.y), (hm(p.x), hm(p.y))].into_iter().enumerate()
        {
            u32_at(base + 8 * i, x as u32);
            u32_at(base + 8 * i + 4, y as u32);
        }
        u32_at(base + 32, p.time);
        u32_at(base + 36, 1); // historyCount: the current message
        u32_at(perf + 8, change);
    }
}

/// GetPointerInfo(pointerId, *POINTER_INFO): the pointer as the last
/// message about it that this process took says; ERROR_INVALID_PARAMETER
/// for a pointer no message named.
#[unsafe(no_mangle)]
pub extern "system" fn GetPointerInfo(id: u32, info: *mut u8) -> i32 {
    let Some(p) = pointer(id) else {
        set_error(ERROR_INVALID_PARAMETER);
        return 0;
    };
    if info.is_null() {
        set_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    // SAFETY: the caller's POINTER_INFO.
    unsafe { write_info(info, &p) };
    1
}

/// GetPointerTouchInfo(pointerId, *POINTER_TOUCH_INFO): GetPointerInfo's
/// record, no touch flags, no contact area, orientation or pressure
/// (touchMask 0: none of them valid).
#[unsafe(no_mangle)]
pub extern "system" fn GetPointerTouchInfo(id: u32, info: *mut u8) -> i32 {
    let Some(p) = pointer(id).filter(|p| p.kind == PT_TOUCH) else {
        set_error(ERROR_INVALID_PARAMETER);
        return 0;
    };
    if info.is_null() {
        set_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    // SAFETY: the caller's POINTER_TOUCH_INFO: POINTER_INFO, then two
    // flags, two RECTs and two UINT32s.
    unsafe {
        core::ptr::write_bytes(info.add(info_size()), 0, 48);
        write_info(info, &p);
    }
    1
}

/// GetPointerType(pointerId, *type): PT_TOUCH for the pointers the
/// desktop's messages named; ERROR_INVALID_PARAMETER for others.
#[unsafe(no_mangle)]
pub extern "system" fn GetPointerType(id: u32, kind: *mut u32) -> i32 {
    match pointer(id) {
        Some(p) if !kind.is_null() => {
            // SAFETY: the caller's output.
            unsafe { kind.write_unaligned(p.kind) };
            1
        }
        _ => {
            set_error(ERROR_INVALID_PARAMETER);
            0
        }
    }
}

/// GetPointerCursorId(pointerId, *cursorId): the pointer's own ID.
#[unsafe(no_mangle)]
pub extern "system" fn GetPointerCursorId(id: u32, cursor: *mut u32) -> i32 {
    match pointer(id) {
        Some(p) if !cursor.is_null() => {
            // SAFETY: the caller's output.
            unsafe { cursor.write_unaligned(p.id) };
            1
        }
        _ => {
            set_error(ERROR_INVALID_PARAMETER);
            0
        }
    }
}

/// EnableMouseInPointer(fEnable): the mouse as WM_POINTER messages. Only
/// the setting is kept; gala's mouse still comes as mouse messages, so a
/// TRUE is a gap in the ledger.
#[unsafe(no_mangle)]
pub extern "system" fn EnableMouseInPointer(enable: i32) -> i32 {
    if enable != 0 {
        crate::window::unsupported(b"user32.dll!EnableMouseInPointer(TRUE)", 1);
    }
    with(|s| s.mouse_in_pointer = enable != 0);
    1
}

#[unsafe(no_mangle)]
pub extern "system" fn IsMouseInPointerEnabled() -> i32 {
    i32::from(with(|s| s.mouse_in_pointer))
}

/// RegisterTouchWindow(hwnd, flags): the window gets WM_TOUCH for the
/// pointer messages it leaves to DefWindowProc.
#[unsafe(no_mangle)]
pub extern "system" fn RegisterTouchWindow(hwnd: Hwnd, flags: u32) -> i32 {
    if crate::window::window(hwnd).is_none() {
        set_error(ERROR_INVALID_WINDOW_HANDLE);
        return 0;
    }
    let done = with(|s| {
        if let Some(t) = s.touch_windows.iter_mut().find(|t| t.0 == hwnd) {
            t.1 = flags;
            return true;
        }
        match s.touch_windows.iter_mut().find(|t| t.0 == 0) {
            Some(t) => {
                *t = (hwnd, flags);
                true
            }
            None => false,
        }
    });
    if !done {
        crate::window::unsupported(
            b"user32.dll!RegisterTouchWindow(more than 32 windows)",
            hwnd as u64,
        );
    }
    i32::from(done)
}

#[unsafe(no_mangle)]
pub extern "system" fn UnregisterTouchWindow(hwnd: Hwnd) -> i32 {
    if crate::window::window(hwnd).is_none() {
        set_error(ERROR_INVALID_WINDOW_HANDLE);
        return 0;
    }
    with(|s| {
        for t in s.touch_windows.iter_mut().filter(|t| t.0 == hwnd) {
            *t = (0, 0);
        }
    });
    1
}

/// IsTouchWindow(hwnd, *flags): whether it is registered, and its flags.
#[unsafe(no_mangle)]
pub extern "system" fn IsTouchWindow(hwnd: Hwnd, flags: *mut u32) -> i32 {
    if !crate::window::exists(hwnd) {
        return 0;
    }
    match with(|s| s.touch_windows.iter().find(|t| t.0 == hwnd && hwnd != 0).copied()) {
        Some((_, f)) => {
            if !flags.is_null() {
                // SAFETY: the caller's output.
                unsafe { flags.write_unaligned(f) };
            }
            1
        }
        None => 0,
    }
}

/// TOUCHINPUT's size (x64 48, x86 40) and its fields after hSource.
const TOUCHINPUT: usize = (24 + P).next_multiple_of(P) + P + 8;

/// GetTouchInputInfo(hTouchInput, cInputs, pInputs, cbSize): a WM_TOUCH's
/// inputs (one each: gala sends one per pointer message).
#[unsafe(no_mangle)]
pub extern "system" fn GetTouchInputInfo(handle: usize, n: u32, out: *mut u8, size: i32) -> i32 {
    if size as usize != TOUCHINPUT || out.is_null() || n == 0 {
        set_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let Some(t) = with(|s| s.inputs.iter().flatten().find(|t| t.handle == handle).copied()) else {
        set_error(ERROR_INVALID_HANDLE);
        return 0;
    };
    let extra = (24 + P).next_multiple_of(P);
    // SAFETY: the caller's array of at least one TOUCHINPUT.
    unsafe {
        core::ptr::write_bytes(out, 0, TOUCHINPUT);
        let u32_at = |o: usize, v: u32| out.add(o).cast::<u32>().write_unaligned(v);
        u32_at(0, t.x as u32);
        u32_at(4, t.y as u32);
        out.add(8).cast::<usize>().write_unaligned(TOUCH_DEVICE);
        u32_at(8 + P, t.id);
        u32_at(12 + P, t.flags);
        u32_at(16 + P, 0);
        u32_at(20 + P, t.time);
        out.add(extra).cast::<usize>().write_unaligned(0);
    }
    1
}

/// CloseTouchInputHandle(hTouchInput).
#[unsafe(no_mangle)]
pub extern "system" fn CloseTouchInputHandle(handle: usize) -> i32 {
    let closed =
        with(|s| match s.inputs.iter_mut().find(|t| t.is_some_and(|t| t.handle == handle)) {
            Some(t) => {
                *t = None;
                true
            }
            None => false,
        });
    if !closed {
        set_error(ERROR_INVALID_HANDLE);
    }
    i32::from(closed)
}

/// The touch screens attached and the most contacts any follows
/// (GalaPointerDevices; none when it fails).
fn devices() -> (u32, u32) {
    let mut info = [0u32; 4];
    // SAFETY: our record of four u32.
    if unsafe { GalaPointerDevices(&mut info) } != 0 {
        return (0, 0);
    }
    (info[0], info[1])
}

/// GetSystemMetrics' SM_DIGITIZER (94) and SM_MAXIMUMTOUCHES (95).
pub fn metric(index: i32) -> i32 {
    let (n, max) = devices();
    match index {
        94 if n > 0 => NID_READY | NID_INTEGRATED_TOUCH | if max > 1 { NID_MULTI_INPUT } else { 0 },
        95 if n > 0 => max as i32,
        _ => 0,
    }
}

/// POINTER_DEVICE_INFO's size (x64 1080, x86 1064).
const DEVICE_INFO: usize = (4 * P + 6 + 1040).next_multiple_of(P);

/// GetPointerDevices(*count, devices): the touch screens, as one device
/// (Windows lists each; gala's desktop takes them as one).
#[unsafe(no_mangle)]
pub extern "system" fn GetPointerDevices(count: *mut u32, out: *mut u8) -> i32 {
    if count.is_null() {
        set_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let (n, max) = devices();
    let n = u32::from(n > 0);
    // SAFETY: the caller's count.
    let room = unsafe { count.read_unaligned() };
    // SAFETY: as above.
    unsafe { count.write_unaligned(n) };
    if out.is_null() || n == 0 {
        return 1;
    }
    if room < n {
        set_error(122); // ERROR_INSUFFICIENT_BUFFER
        return 0;
    }
    // SAFETY: the caller's array of `room` POINTER_DEVICE_INFO.
    unsafe {
        core::ptr::write_bytes(out, 0, DEVICE_INFO);
        out.add(P).cast::<usize>().write_unaligned(TOUCH_DEVICE);
        out.add(2 * P).cast::<u32>().write_unaligned(DEVICE_TOUCH);
        out.add(3 * P).cast::<usize>().write_unaligned(crate::monitor::HMONITOR);
        out.add(4 * P).cast::<u32>().write_unaligned(2);
        out.add(4 * P + 4).cast::<u16>().write_unaligned(max as u16);
        for (i, c) in "gala touch screen".encode_utf16().enumerate() {
            out.add(4 * P + 6 + 2 * i).cast::<u16>().write_unaligned(c);
        }
    }
    1
}
