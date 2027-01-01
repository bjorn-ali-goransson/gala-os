//! The caret: the mark a program puts where typing goes.
//!
//! A thread has one caret, and only its own thread asks about it --
//! every call but `GetCaretPos` answers ERROR_ACCESS_DENIED for a thread
//! that has not got one -- so the carets live in a table of this DLL's,
//! keyed by thread. A caret belongs to a window: `CreateCaret` takes it
//! from whatever window of the thread had it, keeping the position where
//! it was, and only its owner can show it. Destroying it leaves the
//! position behind: `GetCaretPos` still answers with it, while
//! `SetCaretPos` no longer moves it.
//!
//! Measured on Windows (`user32_test`, the caret section): a thread with
//! no caret answers (0, 0) with the last error left alone;
//! `GetCaretPos` refuses only a NULL point (ERROR_NOACCESS);
//! `CreateCaret` wants a real window (ERROR_INVALID_WINDOW_HANDLE, NULL
//! among them) and takes a width and height of zero; `ShowCaret` and
//! `HideCaret` take NULL for "the window that owns it", and a window
//! that does not own the caret cannot show it -- Windows fails that call
//! without touching the last error, so gala leaves it alone too.
//!
//! What gala does not do yet, recorded when a caret is first shown
//! (`user32.dll!ShowCaret(nothing is drawn yet)`): the caret is not
//! drawn or blinked. Its state is kept and answered for, which is what a
//! program reads back; what is missing is the inverted rectangle on the
//! window and the blink `GetCaretBlinkTime` already reports (ROADMAP).
//! Word asks for `GetCaretPos` as it builds its window, through OART's
//! delay-loaded imports, and a caret that is answered for but not drawn
//! is a line that is not there rather than a program that stops.

use core::sync::atomic::{AtomicBool, Ordering};

use crate::window::{Hwnd, me, set_last_error, unsupported, window};

const ERROR_ACCESS_DENIED: u32 = 5;
const ERROR_INVALID_WINDOW_HANDLE: u32 = 1400;
const ERROR_NOACCESS: u32 = 998;

/// Threads with a caret at a time. A thread keeps its slot after the
/// caret is destroyed, because the position outlives it.
const MAX_CARETS: usize = 64;

#[derive(Clone, Copy)]
struct Caret {
    /// The thread it belongs to, 0 for a free slot.
    thread: u32,
    /// The window that owns it, 0 once it is destroyed.
    window: Hwnd,
    /// Whether there is a caret, as against the position one left.
    exists: bool,
    width: i32,
    height: i32,
    x: i32,
    y: i32,
    /// How many times it has been shown without being hidden (Windows
    /// keeps the same count: a hide must be matched by a show). Nothing
    /// in the API reads it back, and nothing is drawn from it yet.
    shown: i32,
}

const NO_CARET: Caret =
    Caret { thread: 0, window: 0, exists: false, width: 0, height: 0, x: 0, y: 0, shown: 0 };

struct Table {
    lock: AtomicBool,
    carets: core::cell::UnsafeCell<[Caret; MAX_CARETS]>,
}

// SAFETY: every access is under `lock`.
unsafe impl Sync for Table {}

static TABLE: Table = Table {
    lock: AtomicBool::new(false),
    carets: core::cell::UnsafeCell::new([NO_CARET; MAX_CARETS]),
};

fn with<R>(f: impl FnOnce(&mut [Caret; MAX_CARETS]) -> R) -> R {
    while TABLE.lock.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed).is_err() {
        core::hint::spin_loop();
    }
    // SAFETY: under the lock.
    let r = f(unsafe { &mut *TABLE.carets.get() });
    TABLE.lock.store(false, Ordering::Release);
    r
}

/// What a show or hide came to.
enum Answer {
    Done,
    NotTheOwner,
    NoCaret,
}

/// CreateCaret(hwnd, bitmap, width, height): gives the calling thread a
/// caret owned by `hwnd`, at the position the thread's last caret was
/// (0, 0 for its first). A width or height of zero is allowed. The
/// bitmap a caret can be drawn with is not kept -- there is nothing
/// drawn to put it in, which the ledger says when the caret is shown.
/// FALSE with ERROR_INVALID_WINDOW_HANDLE for a handle that is no window
/// of this process, NULL among them.
#[unsafe(no_mangle)]
pub extern "system" fn CreateCaret(hwnd: Hwnd, bitmap: usize, width: i32, height: i32) -> i32 {
    if window(hwnd).is_none() {
        // A real window of another process would be a caret gala cannot
        // keep for the thread that asked; it has not been seen, so it is
        // recorded rather than guessed at.
        if crate::window::IsWindow(hwnd) != 0 {
            unsupported(b"user32.dll!CreateCaret(another process's window)", hwnd as u64);
        }
        set_last_error(ERROR_INVALID_WINDOW_HANDLE);
        return 0;
    }
    if bitmap != 0 {
        unsupported(b"user32.dll!CreateCaret(a bitmap caret)", bitmap as u64);
    }
    let thread = me();
    with(|carets| {
        let i = match carets.iter().position(|c| c.thread == thread) {
            Some(i) => i,
            None => match carets.iter().position(|c| c.thread == 0) {
                Some(i) => {
                    carets[i] = Caret { thread, ..NO_CARET };
                    i
                }
                None => {
                    unsupported(b"user32.dll!CreateCaret(no room for another thread's caret)", 0);
                    return 0;
                }
            },
        };
        // The position carries over; the caret itself is new.
        let c = &mut carets[i];
        c.window = hwnd;
        c.exists = true;
        c.width = width;
        c.height = height;
        c.shown = 0;
        1
    })
}

/// DestroyCaret: takes the caret away, leaving its position behind.
/// FALSE with ERROR_ACCESS_DENIED for a thread that has not got one.
#[unsafe(no_mangle)]
pub extern "system" fn DestroyCaret() -> i32 {
    let thread = me();
    let ok = with(|carets| match carets.iter_mut().find(|c| c.thread == thread && c.exists) {
        Some(c) => {
            c.exists = false;
            c.window = 0;
            c.shown = 0;
            true
        }
        None => false,
    });
    if !ok {
        set_last_error(ERROR_ACCESS_DENIED);
        return 0;
    }
    1
}

/// SetCaretPos(x, y): moves the caret, in the client coordinates of the
/// window that owns it. FALSE with ERROR_ACCESS_DENIED without a caret.
#[unsafe(no_mangle)]
pub extern "system" fn SetCaretPos(x: i32, y: i32) -> i32 {
    let thread = me();
    let ok = with(|carets| match carets.iter_mut().find(|c| c.thread == thread && c.exists) {
        Some(c) => {
            c.x = x;
            c.y = y;
            true
        }
        None => false,
    });
    if !ok {
        set_last_error(ERROR_ACCESS_DENIED);
        return 0;
    }
    1
}

/// GetCaretPos(point): where the caret is, or where the thread's last
/// one was; (0, 0) for a thread that has never had one, with the last
/// error left alone. FALSE with ERROR_NOACCESS for a NULL point, which
/// is the only way it fails -- a thread without a caret is answered for.
#[unsafe(no_mangle)]
pub extern "system" fn GetCaretPos(point: *mut [i32; 2]) -> i32 {
    if point.is_null() {
        set_last_error(ERROR_NOACCESS);
        return 0;
    }
    let thread = me();
    let (x, y) = with(|carets| match carets.iter().find(|c| c.thread == thread) {
        Some(c) => (c.x, c.y),
        None => (0, 0),
    });
    // SAFETY: the caller's POINT.
    unsafe { *point = [x, y] };
    1
}

/// A NULL window means the one that owns the caret; a window that is not
/// its owner fails without touching the last error (Windows leaves it as
/// it was), and a thread with no caret fails with ERROR_ACCESS_DENIED.
fn show_or_hide(hwnd: Hwnd, show: bool) -> i32 {
    if hwnd != 0 && !crate::window::exists(hwnd) {
        return 0;
    }
    let thread = me();
    let answer = with(|carets| match carets.iter_mut().find(|c| c.thread == thread && c.exists) {
        Some(c) => {
            if hwnd != 0 && hwnd != c.window {
                return Answer::NotTheOwner;
            }
            c.shown += if show { 1 } else { -1 };
            Answer::Done
        }
        None => Answer::NoCaret,
    });
    match answer {
        Answer::Done => {
            if show {
                unsupported(b"user32.dll!ShowCaret(nothing is drawn yet)", 0);
            }
            1
        }
        Answer::NotTheOwner => 0,
        Answer::NoCaret => {
            set_last_error(ERROR_ACCESS_DENIED);
            0
        }
    }
}

/// ShowCaret(hwnd): the caret is to be drawn from now on. gala keeps the
/// count and draws nothing yet, which the ledger records.
#[unsafe(no_mangle)]
pub extern "system" fn ShowCaret(hwnd: Hwnd) -> i32 {
    show_or_hide(hwnd, true)
}

/// HideCaret(hwnd): one show's worth of drawing taken back.
#[unsafe(no_mangle)]
pub extern "system" fn HideCaret(hwnd: Hwnd) -> i32 {
    show_or_hide(hwnd, false)
}
