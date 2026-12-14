//! What a program asks about a window it did not make, and the command
//! for an iconic one. Office's `WWLIB.DLL` and `OART.DLL` delay-load
//! every user32 import they have, so a name gala does not export at all
//! is an 0xc06d007f the first time one of them reaches it; these were
//! among the 28 such names (ROADMAP, the OF row).
//!
//! Measured on Windows (`user32_test`, the window information section):
//!
//! - `GetWindowInfo` answers the window's and the client area's
//!   rectangles in screen coordinates, the styles, whether its caption
//!   is the active one, the thickness of its border (the caption is not
//!   part of that), its class's atom, and the version of Windows its
//!   class was made for -- 0x0500, which is what Windows itself answers
//!   for a class registered today. It refuses only a handle that is no
//!   window (ERROR_INVALID_WINDOW_HANDLE); a `cbSize` that is not the
//!   structure's size leaves ERROR_INVALID_PARAMETER behind and the
//!   call still answers TRUE, which is what Windows does.
//! - `RealGetWindowClassW` answers the class a window was made with,
//!   which is `GetClassNameW`'s answer for every class gala has: gala
//!   has no control that registers itself over another's class, which is
//!   the one case where Windows' two answers differ.
//! - `OpenIcon` restores an iconic window and answers TRUE either way.
//! - `ArrangeIconicWindows` arranges a window's iconic children and
//!   answers the height of the row it put them in. gala has no iconic
//!   child window -- a child is never iconic in gala -- so it arranges
//!   none and answers 0 with the last error left alone, which is what
//!   Windows answers for a window without any.

use crate::window::{Hwnd, index_of, set_last_error, window, with};

const ERROR_INVALID_WINDOW_HANDLE: u32 = 1400;
const ERROR_INVALID_PARAMETER: u32 = 87;

/// WS_ACTIVECAPTION, the one `dwWindowStatus` value there is.
const WS_ACTIVECAPTION: u32 = 0x0001;

/// The Windows version a class is made for: every class registered since
/// Windows 2000 carries 0x0500, which is what Windows answers.
const CREATOR_VERSION: u16 = 0x0500;

/// SW_RESTORE.
const SW_RESTORE: i32 = 9;

/// WINDOWINFO.
#[repr(C)]
pub struct WindowInfo {
    pub size: u32,
    pub window: [i32; 4],
    pub client: [i32; 4],
    pub style: u32,
    pub ex_style: u32,
    pub status: u32,
    pub cx_borders: u32,
    pub cy_borders: u32,
    pub atom: u16,
    pub creator: u16,
}

/// GetWindowInfo(hwnd, info): a window's frame in one answer.
#[unsafe(no_mangle)]
pub extern "system" fn GetWindowInfo(hwnd: Hwnd, info: *mut WindowInfo) -> i32 {
    let Some(i) = index_of(hwnd) else {
        set_last_error(ERROR_INVALID_WINDOW_HANDLE);
        return 0;
    };
    if info.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    // SAFETY: the caller's WINDOWINFO; its first field only.
    let size = unsafe { (*info).size };
    if size as usize != core::mem::size_of::<WindowInfo>() {
        // Windows leaves this behind and answers all the same.
        set_last_error(ERROR_INVALID_PARAMETER);
    }
    let mut window_rect = [0i32; 4];
    if crate::tree::GetWindowRect(hwnd, &mut window_rect) == 0 {
        set_last_error(ERROR_INVALID_WINDOW_HANDLE);
        return 0;
    }
    let mut client_rect = [0i32; 4];
    crate::tree::GetClientRect(hwnd, &mut client_rect);
    let mut origin = [client_rect[0], client_rect[1]];
    crate::tree::ClientToScreen(hwnd, &mut origin);
    let (cw, ch) = (client_rect[2] - client_rect[0], client_rect[3] - client_rect[1]);
    let Some((style, ex_style, atom, border)) = with(|s| {
        let w = s.windows[i];
        if !w.used {
            return None;
        }
        Some((w.style, w.ex_style, s.classes[w.class].atom, crate::window::frame(&w).0))
    }) else {
        set_last_error(ERROR_INVALID_WINDOW_HANDLE);
        return 0;
    };
    let filled = WindowInfo {
        size,
        window: window_rect,
        client: [origin[0], origin[1], origin[0] + cw, origin[1] + ch],
        style,
        ex_style,
        status: if crate::window::GetActiveWindow() == hwnd { WS_ACTIVECAPTION } else { 0 },
        cx_borders: border as u32,
        cy_borders: border as u32,
        atom,
        creator: CREATOR_VERSION,
    };
    // SAFETY: the caller's WINDOWINFO.
    unsafe { *info = filled };
    1
}

/// RealGetWindowClassW(hwnd, buffer, max): the class a window was made
/// with, truncated to the buffer, answering how much it wrote.
#[unsafe(no_mangle)]
pub extern "system" fn RealGetWindowClassW(hwnd: Hwnd, buf: *mut u16, n: u32) -> u32 {
    if n == 0 || n > i32::MAX as u32 {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    crate::window::GetClassNameW(hwnd, buf, n as i32).max(0) as u32
}

/// OpenIcon(hwnd): restore an iconic window, TRUE either way.
#[unsafe(no_mangle)]
pub extern "system" fn OpenIcon(hwnd: Hwnd) -> i32 {
    if window(hwnd).is_none() {
        set_last_error(ERROR_INVALID_WINDOW_HANDLE);
        return 0;
    }
    if crate::tree::IsIconic(hwnd) != 0 {
        crate::window::ShowWindow(hwnd, SW_RESTORE);
    }
    1
}

/// ArrangeIconicWindows(hwnd): the height of the row of iconic children
/// it arranged, of which gala has none.
#[unsafe(no_mangle)]
pub extern "system" fn ArrangeIconicWindows(hwnd: Hwnd) -> u32 {
    if window(hwnd).is_none() {
        set_last_error(ERROR_INVALID_WINDOW_HANDLE);
        return 0;
    }
    0
}

// ---- ShowWindowAsync ----
//
// Measured on Windows: it answers TRUE with the window not yet changed,
// and the change follows when the window's thread next looks at its
// queue. So gala keeps the command here and `window::pump` applies it,
// which is the same moment a posted message would arrive.

/// Threads do not share these: a command waits for the one thread that
/// may show the window.
#[derive(Clone, Copy)]
struct Pending {
    hwnd: Hwnd,
    thread: u32,
    cmd: i32,
}

const NOTHING: Pending = Pending { hwnd: 0, thread: 0, cmd: 0 };

/// As many windows as may have a command waiting at once. A window that
/// asks for another before the first is applied keeps the first slot
/// (`ShowWindow` is idempotent for the same command, and the last one
/// asked for is the one that matters).
const MAX_PENDING: usize = 16;

struct Table {
    lock: core::sync::atomic::AtomicBool,
    pending: core::cell::UnsafeCell<[Pending; MAX_PENDING]>,
}

// SAFETY: every access is under `lock`.
unsafe impl Sync for Table {}

static TABLE: Table = Table {
    lock: core::sync::atomic::AtomicBool::new(false),
    pending: core::cell::UnsafeCell::new([NOTHING; MAX_PENDING]),
};

fn with_pending<R>(f: impl FnOnce(&mut [Pending; MAX_PENDING]) -> R) -> R {
    use core::sync::atomic::Ordering;
    while TABLE.lock.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed).is_err() {
        core::hint::spin_loop();
    }
    // SAFETY: under the lock.
    let r = f(unsafe { &mut *TABLE.pending.get() });
    TABLE.lock.store(false, Ordering::Release);
    r
}

/// ShowWindowAsync(hwnd, cmd): `ShowWindow` left for the window's own
/// thread to do. TRUE once the command is waiting -- the window has not
/// changed yet -- and FALSE with ERROR_INVALID_WINDOW_HANDLE for a
/// handle that is no window of ours.
#[unsafe(no_mangle)]
pub extern "system" fn ShowWindowAsync(hwnd: Hwnd, cmd: i32) -> i32 {
    let Some(thread) = window(hwnd).map(|w| w.thread) else {
        set_last_error(ERROR_INVALID_WINDOW_HANDLE);
        return 0;
    };
    let room = with_pending(|pending| {
        if let Some(p) = pending.iter_mut().find(|p| p.hwnd == hwnd) {
            p.cmd = cmd;
            return true;
        }
        match pending.iter_mut().find(|p| p.hwnd == 0) {
            Some(p) => {
                *p = Pending { hwnd, thread, cmd };
                true
            }
            None => false,
        }
    });
    if !room {
        // Nothing is lost silently: the window is shown now instead,
        // which is the same answer a moment later.
        crate::window::unsupported(b"user32.dll!ShowWindowAsync(no room to wait)", hwnd as u64);
        crate::window::ShowWindow(hwnd, cmd);
    }
    1
}

/// The commands waiting for this thread, applied where a posted message
/// would have arrived (`window::pump`). The table is emptied first, so
/// a window procedure `ShowWindow` reaches finds no lock held.
pub(crate) fn apply_pending(thread: u32) {
    let mut mine = [NOTHING; MAX_PENDING];
    let any = with_pending(|pending| {
        let mut any = false;
        for (i, p) in pending.iter_mut().enumerate() {
            if p.hwnd != 0 && p.thread == thread {
                mine[i] = *p;
                *p = NOTHING;
                any = true;
            }
        }
        any
    });
    if !any {
        return;
    }
    for p in mine.iter().filter(|p| p.hwnd != 0) {
        crate::window::ShowWindow(p.hwnd, p.cmd);
    }
}
