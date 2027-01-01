//! DPI awareness (winuser.h, Windows 10's per-monitor forms): gala's
//! screen is 96 DPI and never changes scale, so every DPI asked for is 96
//! and the *ForDpi forms are the plain ones. The awareness a process or
//! thread sets is kept and read back (Chromium sets per-monitor v2), and
//! so is the DPI hosting behaviour a thread chooses, which every window
//! it then makes keeps for life (Office's shared runtime).

use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, AtomicIsize, Ordering};

const DPI: u32 = 96;
const UNAWARE: isize = -1;
const SYSTEM_AWARE: isize = -2;
const PER_MONITOR_AWARE: isize = -3;
const PER_MONITOR_AWARE_V2: isize = -4;
const UNAWARE_GDISCALED: isize = -5;

/// The process's awareness context (a DPI_AWARENESS_CONTEXT value).
static PROCESS: AtomicIsize = AtomicIsize::new(UNAWARE);
/// Set once a process awareness has been chosen (it cannot change then).
static PROCESS_SET: AtomicIsize = AtomicIsize::new(0);

fn valid(context: isize) -> bool {
    (UNAWARE_GDISCALED..=UNAWARE).contains(&context)
}

/// SetProcessDpiAwarenessContext(value): once per process; then
/// ERROR_ACCESS_DENIED, as on Windows.
#[unsafe(no_mangle)]
pub extern "system" fn SetProcessDpiAwarenessContext(context: isize) -> i32 {
    if !valid(context) {
        set_error(87); // ERROR_INVALID_PARAMETER
        return 0;
    }
    if PROCESS_SET.swap(1, Ordering::AcqRel) != 0 {
        set_error(5); // ERROR_ACCESS_DENIED
        return 0;
    }
    PROCESS.store(context, Ordering::Release);
    1
}

/// SetProcessDPIAware: system awareness (if none was set yet).
#[unsafe(no_mangle)]
pub extern "system" fn SetProcessDPIAware() -> i32 {
    if PROCESS_SET.swap(1, Ordering::AcqRel) == 0 {
        PROCESS.store(SYSTEM_AWARE, Ordering::Release);
    }
    1
}

#[unsafe(no_mangle)]
pub extern "system" fn IsProcessDPIAware() -> i32 {
    i32::from(PROCESS.load(Ordering::Acquire) != UNAWARE)
}

/// GetThreadDpiAwarenessContext: the process's (gala keeps no per-thread
/// override beyond what SetThreadDpiAwarenessContext returns).
#[unsafe(no_mangle)]
pub extern "system" fn GetThreadDpiAwarenessContext() -> isize {
    PROCESS.load(Ordering::Acquire)
}

/// SetThreadDpiAwarenessContext(context): the previous context; the
/// thread goes on with the process's (every DPI is 96 anyway).
#[unsafe(no_mangle)]
pub extern "system" fn SetThreadDpiAwarenessContext(context: isize) -> isize {
    if !valid(context) {
        set_error(87);
        return 0;
    }
    PROCESS.load(Ordering::Acquire)
}

#[unsafe(no_mangle)]
pub extern "system" fn GetWindowDpiAwarenessContext(_hwnd: usize) -> isize {
    PROCESS.load(Ordering::Acquire)
}

#[unsafe(no_mangle)]
pub extern "system" fn IsValidDpiAwarenessContext(context: isize) -> i32 {
    i32::from(valid(context))
}

#[unsafe(no_mangle)]
pub extern "system" fn AreDpiAwarenessContextsEqual(a: isize, b: isize) -> i32 {
    i32::from(a == b)
}

/// GetAwarenessFromDpiAwarenessContext: DPI_AWARENESS (0 unaware, 1
/// system, 2 per monitor; -1 invalid).
#[unsafe(no_mangle)]
pub extern "system" fn GetAwarenessFromDpiAwarenessContext(context: isize) -> i32 {
    match context {
        UNAWARE | UNAWARE_GDISCALED => 0,
        SYSTEM_AWARE => 1,
        PER_MONITOR_AWARE | PER_MONITOR_AWARE_V2 => 2,
        _ => -1,
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn GetDpiFromDpiAwarenessContext(_context: isize) -> u32 {
    DPI
}

#[unsafe(no_mangle)]
pub extern "system" fn GetDpiForSystem() -> u32 {
    DPI
}

#[unsafe(no_mangle)]
pub extern "system" fn GetDpiForWindow(hwnd: usize) -> u32 {
    if crate::window::IsWindow(hwnd) == 0 {
        set_error(87); // ERROR_INVALID_PARAMETER, here
        return 0;
    }
    DPI
}

#[unsafe(no_mangle)]
pub extern "system" fn GetSystemDpiForProcess(_process: usize) -> u32 {
    DPI
}

#[unsafe(no_mangle)]
pub extern "system" fn EnableNonClientDpiScaling(_hwnd: usize) -> i32 {
    1
}

#[unsafe(no_mangle)]
pub extern "system" fn GetSystemMetricsForDpi(index: i32, _dpi: u32) -> i32 {
    super::window::GetSystemMetrics(index)
}

#[unsafe(no_mangle)]
pub extern "system" fn SystemParametersInfoForDpi(
    action: u32,
    param: u32,
    data: *mut core::ffi::c_void,
    ini: u32,
    _dpi: u32,
) -> i32 {
    super::spi::SystemParametersInfoW(action, param, data.cast(), ini)
}

fn set_error(code: u32) {
    // SAFETY: plain call.
    unsafe { super::SetLastError(code) };
}

/// AdjustWindowRectExForDpi: the plain form (every DPI is 96 here).
#[unsafe(no_mangle)]
pub extern "system" fn AdjustWindowRectExForDpi(
    rect: *mut [i32; 4],
    style: u32,
    menu: i32,
    ex: u32,
    _dpi: u32,
) -> i32 {
    crate::window::AdjustWindowRectEx(rect, style, menu, ex)
}

/// PhysicalToLogicalPoint: no DPI virtualization (gala never scales a
/// window), so the point is unchanged; FALSE for a null window.
#[unsafe(no_mangle)]
pub extern "system" fn PhysicalToLogicalPoint(hwnd: usize, point: *mut [i32; 2]) -> i32 {
    if hwnd == 0 || point.is_null() {
        set_error(87); // ERROR_INVALID_PARAMETER
        return 0;
    }
    1
}

// ---- The DPI hosting behaviour: a thread's choice, a window's for life ----

/// DPI_HOSTING_BEHAVIOR.
const INVALID: i32 = -1;
const DEFAULT: i32 = 0;
const MIXED: i32 = 1;

/// As many threads that chose a behaviour as a program has GUI threads;
/// one past the table stays at DEFAULT with a row to say so.
const MAX_THREADS: usize = 32;

/// A thread that has set a behaviour. `id` is 0 in a free slot (thread
/// ids are never 0).
#[derive(Clone, Copy)]
struct Entry {
    id: u32,
    behaviour: i32,
}

struct Shared {
    lock: AtomicBool,
    table: UnsafeCell<[Entry; MAX_THREADS]>,
}

// SAFETY: every access is under `lock`.
unsafe impl Sync for Shared {}

static HOSTING: Shared = Shared {
    lock: AtomicBool::new(false),
    table: UnsafeCell::new([Entry { id: 0, behaviour: DEFAULT }; MAX_THREADS]),
};

/// The window table is never read under this lock: a window is stamped
/// with `thread_hosting()` read *before* the window lock is taken
/// (`window::create_window`, `tree::create_child`), and
/// GetWindowDpiHostingBehavior reads the stamp instead of asking here.
fn with_hosting<R>(f: impl FnOnce(&mut [Entry; MAX_THREADS]) -> R) -> R {
    while HOSTING.lock.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed).is_err()
    {
        core::hint::spin_loop();
    }
    // SAFETY: under the lock.
    let r = f(unsafe { &mut *HOSTING.table.get() });
    HOSTING.lock.store(false, Ordering::Release);
    r
}

/// The calling thread's hosting behaviour, which a window it makes keeps
/// (`Window::dpi_hosting`).
pub(crate) fn thread_hosting() -> i32 {
    let id = crate::window::me();
    with_hosting(|t| t.iter().find(|e| e.id == id).map_or(DEFAULT, |e| e.behaviour))
}

/// GetThreadDpiHostingBehavior: DEFAULT until the thread asks for MIXED.
#[unsafe(no_mangle)]
pub extern "system" fn GetThreadDpiHostingBehavior() -> i32 {
    thread_hosting()
}

/// SetThreadDpiHostingBehavior(behaviour): the behaviour that was in
/// force; INVALID with ERROR_INVALID_PARAMETER for anything that is
/// neither DEFAULT nor MIXED, the thread left as it was (user32_test
/// `dpi_hosting`, measured over the system user32).
///
/// It changes nothing of what a window is shown at -- gala's screen is
/// one scale, so there is no mixing to allow -- but Office's shared
/// runtime asks for MIXED before it makes its windows and reads back
/// what each window got.
#[unsafe(no_mangle)]
pub extern "system" fn SetThreadDpiHostingBehavior(behaviour: i32) -> i32 {
    if behaviour != DEFAULT && behaviour != MIXED {
        set_error(87); // ERROR_INVALID_PARAMETER
        return INVALID;
    }
    let id = crate::window::me();
    let (previous, full) = with_hosting(|t| {
        if let Some(e) = t.iter_mut().find(|e| e.id == id) {
            return (core::mem::replace(&mut e.behaviour, behaviour), false);
        }
        match t.iter_mut().find(|e| e.id == 0) {
            Some(e) => {
                *e = Entry { id, behaviour };
                (DEFAULT, false)
            }
            None => (DEFAULT, true),
        }
    });
    if full {
        // The thread stays at DEFAULT, and so do the windows it makes:
        // an ARCHITECTURE "user32" limit, and this row names the thread
        // that found the table full.
        crate::window::unsupported(
            b"user32.dll: thread DPI hosting behaviours full",
            u64::from(id),
        );
    }
    previous
}

/// GetWindowDpiHostingBehavior(hwnd): the behaviour the window's thread
/// had when the window was made, which never changes afterwards;
/// INVALID with ERROR_INVALID_PARAMETER for a handle that is no window.
/// The desktop, and another process's window, answer DEFAULT (gala keeps
/// no behaviour for a window it did not make).
#[unsafe(no_mangle)]
pub extern "system" fn GetWindowDpiHostingBehavior(hwnd: crate::window::Hwnd) -> i32 {
    if let Some(w) = crate::window::window(hwnd) {
        return w.dpi_hosting;
    }
    if crate::window::IsWindow(hwnd) == 0 {
        set_error(87);
        return INVALID;
    }
    DEFAULT
}
