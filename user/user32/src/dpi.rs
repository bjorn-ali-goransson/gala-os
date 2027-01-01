//! DPI awareness and scaling (winuser.h, Windows 10's per-monitor forms;
//! ARCHITECTURE "Display scaling (DPI)"). The screen's DPI is the
//! kernel's (GalaDisplayDpi: the user's choice, else the panel's
//! recommended scale); what a program is told depends on its awareness,
//! as on Windows: a DPI-unaware one is told 96 everywhere and its windows
//! are stretched by the compositor; a system-aware one the system DPI
//! (the screen's when the session began), its windows stretched only if
//! the screen changed since; a per-monitor-aware one the screen's DPI
//! itself, its windows never stretched, and WM_DPICHANGED when it
//! changes.
//!
//! The awareness: the process's, from SetProcessDpiAwarenessContext (or
//! SetProcessDPIAware, shcore's SetProcessDpiAwareness), else its
//! manifest's `<dpiAwareness>` or `<dpiAware>`, else unaware; a thread's
//! own from SetThreadDpiAwarenessContext, which every window it then
//! makes keeps for life (Windows 10 1607's mixed mode). The DPI hosting
//! behaviour a thread chooses is kept and read back (Office's shared
//! runtime).
//!
//! The frame gala's desktop draws (caption, border, caption buttons) is
//! one size on the screen, so its metrics are not scaled for an aware
//! program; the rest (scroll bars, icons, menus, edges, the fonts) are.

use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, AtomicIsize, AtomicU32, Ordering};

const BASE: u32 = 96;
const UNAWARE: isize = -1;
const SYSTEM_AWARE: isize = -2;
const PER_MONITOR_AWARE: isize = -3;
const PER_MONITOR_AWARE_V2: isize = -4;
const UNAWARE_GDISCALED: isize = -5;

#[cfg_attr(
    target_arch = "x86",
    link(name = "ntdll", kind = "raw-dylib", import_name_type = "undecorated")
)]
#[cfg_attr(not(target_arch = "x86"), link(name = "ntdll", kind = "raw-dylib"))]
unsafe extern "system" {
    fn GalaDisplayDpi(info: *mut [u32; 8], set: u32) -> u32;
}

#[cfg_attr(
    target_arch = "x86",
    link(name = "kernel32", kind = "raw-dylib", import_name_type = "undecorated")
)]
#[cfg_attr(not(target_arch = "x86"), link(name = "kernel32", kind = "raw-dylib"))]
unsafe extern "system" {
    fn GetModuleHandleW(name: *const u16) -> crate::window::Handle;
    fn FindResourceW(module: usize, name: usize, kind: usize) -> usize;
    fn LoadResource(module: usize, res: usize) -> *const u16;
    fn SizeofResource(module: usize, res: usize) -> u32;
}

/// The process's awareness context (a DPI_AWARENESS_CONTEXT value).
static PROCESS: AtomicIsize = AtomicIsize::new(UNAWARE);
/// 0 nothing chosen yet, 1 chosen by a call, 2 the manifest read and
/// naming none, 3 the manifest's (a call cannot change 1 or 3).
static PROCESS_SET: AtomicIsize = AtomicIsize::new(0);

/// The screen's DPI and the system DPI as the kernel last said (0: not
/// asked yet).
static SCREEN: AtomicU32 = AtomicU32::new(0);
static SYSTEM: AtomicU32 = AtomicU32::new(0);

fn valid(context: isize) -> bool {
    (UNAWARE_GDISCALED..=UNAWARE).contains(&context)
}

/// What the kernel says: (screen, system, recommended, density x10,
/// source); 96s without a screen (a desktop nothing shows).
pub(crate) fn kernel_info(set: u32) -> [u32; 8] {
    let mut info = [0u32; 8];
    // SAFETY: our buffer of eight u32.
    if unsafe { GalaDisplayDpi(&mut info, set) } != 0 || info[0] == 0 {
        info[0] = BASE;
        info[1] = BASE;
        info[2] = BASE;
    }
    SCREEN.store(info[0], Ordering::Relaxed);
    SYSTEM.store(info[1], Ordering::Relaxed);
    info
}

/// The screen's DPI.
pub(crate) fn screen_dpi() -> u32 {
    match SCREEN.load(Ordering::Relaxed) {
        0 => kernel_info(0)[0],
        d => d,
    }
}

/// The session's system DPI.
pub(crate) fn system_dpi() -> u32 {
    match SYSTEM.load(Ordering::Relaxed) {
        0 => kernel_info(0)[1],
        d => d,
    }
}

/// The screen's DPI changed (GALA_WM_DPICHANGED came, `gala display`).
pub(crate) fn screen_changed(dpi: u32) {
    SCREEN.store(dpi, Ordering::Relaxed);
}

/// The awareness the executable's manifest asks for, if any:
/// `<dpiAwareness>` (a list, the first gala knows wins) over
/// `<dpiAware>` ("true" system, "true/pm" or "per monitor" per monitor),
/// as the application manifest documentation reads them.
fn manifest_context() -> Option<isize> {
    // SAFETY: plain calls on our own executable's resources; the bytes
    // are the mapped image's, SizeofResource of them.
    let text = unsafe {
        let module = GetModuleHandleW(core::ptr::null()) as usize;
        let res = FindResourceW(module, 1, 24); // CREATEPROCESS_MANIFEST, RT_MANIFEST
        if res == 0 {
            return None;
        }
        // LoadResource's answer is the data itself (LockResource's).
        let data = LoadResource(module, res).cast::<u8>();
        if data.is_null() {
            return None;
        }
        core::slice::from_raw_parts(data, SizeofResource(module, res) as usize)
    };
    manifest_awareness(text)
}

/// The awareness in a manifest's text (host-testable).
pub(crate) fn manifest_awareness(text: &[u8]) -> Option<isize> {
    let value = |tag: &[u8]| -> Option<&[u8]> {
        let at = find(text, tag)?;
        let rest = &text[at + tag.len()..];
        let open = rest.iter().position(|&b| b == b'>')?;
        let rest = &rest[open + 1..];
        let end = rest.iter().position(|&b| b == b'<')?;
        Some(&rest[..end])
    };
    if let Some(list) = value(b"<dpiAwareness") {
        for item in list.split(|&b| b == b',') {
            let item = item.trim_ascii();
            let is = |s: &[u8]| item.eq_ignore_ascii_case(s);
            if is(b"permonitorv2") {
                return Some(PER_MONITOR_AWARE_V2);
            }
            if is(b"permonitor") {
                return Some(PER_MONITOR_AWARE);
            }
            if is(b"system") {
                return Some(SYSTEM_AWARE);
            }
            if is(b"unaware") {
                return Some(UNAWARE);
            }
        }
    }
    let aware = value(b"<dpiAware")?.trim_ascii();
    let is = |s: &[u8]| aware.eq_ignore_ascii_case(s);
    if is(b"true/pm") || is(b"per monitor") {
        Some(PER_MONITOR_AWARE)
    } else if is(b"true") {
        Some(SYSTEM_AWARE)
    } else {
        None
    }
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w.eq_ignore_ascii_case(needle))
}

/// The process's awareness: the one a call chose, else the manifest's
/// (read once), else unaware.
fn process_context() -> isize {
    if PROCESS_SET.load(Ordering::Acquire) == 0 {
        let from = manifest_context();
        let state = if from.is_some() { 3 } else { 2 };
        if PROCESS_SET.compare_exchange(0, state, Ordering::AcqRel, Ordering::Acquire).is_ok()
            && let Some(c) = from
        {
            PROCESS.store(c, Ordering::Release);
        }
    }
    PROCESS.load(Ordering::Acquire)
}

/// The awareness of the calling thread: its own, else the process's.
pub(crate) fn thread_context() -> isize {
    let id = crate::window::me();
    match with_hosting(|t| t.iter().find(|e| e.id == id).map(|e| e.context)) {
        Some(c) if c != 0 => c,
        _ => process_context(),
    }
}

/// The DPI a context draws at: 96 unaware, the system DPI system-aware,
/// the screen's per monitor.
pub(crate) fn dpi_of(context: isize) -> u32 {
    match context {
        SYSTEM_AWARE => system_dpi(),
        PER_MONITOR_AWARE | PER_MONITOR_AWARE_V2 => screen_dpi(),
        _ => BASE,
    }
}

/// The DPI the calling thread draws at.
pub(crate) fn thread_dpi() -> u32 {
    dpi_of(thread_context())
}

/// GalaWindowCreate's style bits for a window of `context` (the kernel's
/// STYLE_DPI_SHIFT): the DPI it is drawn at, or per monitor (0xffff).
pub(crate) fn desktop_style(context: isize) -> u32 {
    let dpi = match context {
        PER_MONITOR_AWARE | PER_MONITOR_AWARE_V2 => 0xffff,
        SYSTEM_AWARE => system_dpi(),
        _ => BASE,
    };
    dpi << 16
}

/// A screen length (the kernel's) as a thread drawing at `dpi` has it.
pub(crate) fn to_logical(v: i32, dpi: u32) -> i32 {
    let screen = screen_dpi();
    if dpi == screen { v } else { (i64::from(v) * i64::from(dpi) / i64::from(screen)) as i32 }
}

/// A 96-DPI length at `dpi` (MulDiv's rounding).
pub(crate) fn scale(v: i32, dpi: u32) -> i32 {
    if dpi == BASE {
        return v;
    }
    ((i64::from(v) * i64::from(dpi) + i64::from(BASE / 2)).div_euclid(i64::from(BASE))) as i32
}

/// Makes `context` the process's if neither a call nor the manifest
/// chose one yet.
fn choose_process(context: isize) -> bool {
    process_context();
    if PROCESS_SET.compare_exchange(2, 1, Ordering::AcqRel, Ordering::Acquire).is_err() {
        return false;
    }
    PROCESS.store(context, Ordering::Release);
    true
}

/// SetProcessDpiAwarenessContext(value): once per process, and not over
/// the manifest's; then ERROR_ACCESS_DENIED, as on Windows.
#[unsafe(no_mangle)]
pub extern "system" fn SetProcessDpiAwarenessContext(context: isize) -> i32 {
    if !valid(context) {
        set_error(87); // ERROR_INVALID_PARAMETER
        return 0;
    }
    if !choose_process(context) {
        set_error(5); // ERROR_ACCESS_DENIED
        return 0;
    }
    1
}

/// SetProcessDPIAware: system awareness (if none was set yet); TRUE
/// either way.
#[unsafe(no_mangle)]
pub extern "system" fn SetProcessDPIAware() -> i32 {
    choose_process(SYSTEM_AWARE);
    1
}

#[unsafe(no_mangle)]
pub extern "system" fn IsProcessDPIAware() -> i32 {
    i32::from(process_context() != UNAWARE)
}

/// GetThreadDpiAwarenessContext: the thread's own, else the process's.
#[unsafe(no_mangle)]
pub extern "system" fn GetThreadDpiAwarenessContext() -> isize {
    thread_context()
}

/// SetThreadDpiAwarenessContext(context): the thread's previous context;
/// the windows it makes from now on are of the new one (and its calls
/// answer by it).
#[unsafe(no_mangle)]
pub extern "system" fn SetThreadDpiAwarenessContext(context: isize) -> isize {
    if !valid(context) {
        set_error(87);
        return 0;
    }
    let previous = thread_context();
    let id = crate::window::me();
    let full = with_hosting(|t| {
        if let Some(e) = t.iter_mut().find(|e| e.id == id) {
            e.context = context;
            return false;
        }
        match t.iter_mut().find(|e| e.id == 0) {
            Some(e) => {
                *e = Entry { id, behaviour: DEFAULT, context };
                false
            }
            None => true,
        }
    });
    if full {
        crate::window::unsupported(b"user32.dll: thread DPI contexts full", u64::from(id));
    }
    previous
}

/// GetWindowDpiAwarenessContext: the context its thread had when it
/// was made; another process's window answers unaware.
#[unsafe(no_mangle)]
pub extern "system" fn GetWindowDpiAwarenessContext(hwnd: usize) -> isize {
    match crate::window::window(hwnd) {
        Some(w) => w.dpi_context,
        None if crate::window::IsWindow(hwnd) != 0 => UNAWARE,
        None => {
            set_error(1400); // ERROR_INVALID_WINDOW_HANDLE
            0
        }
    }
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

/// GetDpiFromDpiAwarenessContext: 96 unaware, the system DPI
/// system-aware, 0 per monitor (no one DPI), as Windows answers.
#[unsafe(no_mangle)]
pub extern "system" fn GetDpiFromDpiAwarenessContext(context: isize) -> u32 {
    match context {
        SYSTEM_AWARE => system_dpi(),
        PER_MONITOR_AWARE | PER_MONITOR_AWARE_V2 => 0,
        _ => BASE,
    }
}

/// GetDpiForSystem: the system DPI, 96 to a DPI-unaware thread.
#[unsafe(no_mangle)]
pub extern "system" fn GetDpiForSystem() -> u32 {
    match thread_context() {
        UNAWARE | UNAWARE_GDISCALED => BASE,
        _ => system_dpi(),
    }
}

/// GetDpiForWindow: the DPI its context draws at (the screen's for a
/// per-monitor-aware one); 0 and ERROR_INVALID_PARAMETER for no window.
#[unsafe(no_mangle)]
pub extern "system" fn GetDpiForWindow(hwnd: usize) -> u32 {
    if crate::window::IsWindow(hwnd) == 0 {
        set_error(87); // ERROR_INVALID_PARAMETER, here
        return 0;
    }
    crate::window::window(hwnd).map_or(BASE, |w| dpi_of(w.dpi_context))
}

#[unsafe(no_mangle)]
pub extern "system" fn GetSystemDpiForProcess(_process: usize) -> u32 {
    system_dpi()
}

#[unsafe(no_mangle)]
pub extern "system" fn EnableNonClientDpiScaling(_hwnd: usize) -> i32 {
    1
}

/// Whether a metric is one Windows gives at each DPI (the sizes of
/// what user32 draws), as against the screen's, the switches and the
/// frame gala's desktop draws at one size.
fn scales(index: i32) -> bool {
    matches!(
        index,
        2 | 3 | 9 | 10 | 11..=15 | 20 | 21 | 36..=39 | 45..=50 | 54 | 55 | 57 | 58 | 71 | 72 | 83 | 84
    )
}

/// A metric at `dpi`.
pub(crate) fn metric_at(index: i32, dpi: u32) -> i32 {
    let v = crate::window::base_metric(index);
    if scales(index) { scale(v, dpi) } else { v }
}

/// GetSystemMetricsForDpi(index, dpi): the metric at that DPI.
#[unsafe(no_mangle)]
pub extern "system" fn GetSystemMetricsForDpi(index: i32, dpi: u32) -> i32 {
    if dpi == 0 {
        set_error(87);
        return 0;
    }
    metric_at(index, dpi)
}

/// SystemParametersInfoForDpi: the sizes and fonts at that DPI.
#[unsafe(no_mangle)]
pub extern "system" fn SystemParametersInfoForDpi(
    action: u32,
    param: u32,
    data: *mut core::ffi::c_void,
    ini: u32,
    dpi: u32,
) -> i32 {
    super::spi::info_at(action, param, data.cast(), ini, dpi)
}

fn set_error(code: u32) {
    // SAFETY: plain call.
    unsafe { super::SetLastError(code) };
}

/// AdjustWindowRectExForDpi: the plain form (gala's frame is one size on
/// the screen whatever the DPI).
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

/// PhysicalToLogicalPoint and LogicalToPhysicalPoint: gala's windows'
/// coordinates are their programs' already (the kernel stretches a
/// window, not its program's numbers), so the point is unchanged; FALSE
/// for a null window.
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
    /// Its DPI awareness context (SetThreadDpiAwarenessContext; 0: the
    /// process's).
    context: isize,
}

struct Shared {
    lock: AtomicBool,
    table: UnsafeCell<[Entry; MAX_THREADS]>,
}

// SAFETY: every access is under `lock`.
unsafe impl Sync for Shared {}

static HOSTING: Shared = Shared {
    lock: AtomicBool::new(false),
    table: UnsafeCell::new([Entry { id: 0, behaviour: DEFAULT, context: 0 }; MAX_THREADS]),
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
                *e = Entry { id, behaviour, context: 0 };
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
