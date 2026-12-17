//! The console. gala's standard handles are the serial line: a character
//! device that is not a console (as redirected output on Windows; GetFileType
//! is FILE_TYPE_CHAR, GetConsoleMode fails). The console itself is reached
//! as CONOUT$ and CONIN$ (CreateFileW), as a program whose output is
//! redirected reaches it on Windows. Its screen buffer has no cells: what
//! is written goes to the serial line (UTF-8), and kernel32 keeps what the
//! console functions report - the modes, a 120-column buffer with a 30-line
//! window that follows the cursor, the cursor (moved by what WriteConsole*
//! and WriteFile write through these handles), text attributes, the title.
//! There is no keyboard: input has no events.
//!
//! Console handles are the ones opened as CONOUT$/CONIN$ (a table here;
//! duplicates of them are not recognized yet, TODO).

use core::sync::atomic::{AtomicBool, Ordering};

use super::*;

const CP_UTF8: u32 = 65001;

/// The width and height of the screen buffer and of its window.
const WIDTH: i16 = 120;
const HEIGHT: i16 = 9001;
const WINDOW_HEIGHT: i16 = 30;

const MAX_HANDLES: usize = 32;

struct State {
    /// Console handles: (handle, is input).
    handles: [(usize, bool); MAX_HANDLES],
    output_mode: u32,
    input_mode: u32,
    cursor: (i16, i16),
    attributes: u16,
    cursor_size: u32,
    cursor_visible: bool,
    title: [u16; 256],
    title_len: usize,
}

struct Shared {
    lock: AtomicBool,
    state: core::cell::UnsafeCell<State>,
}

// SAFETY: `state` is only touched with `lock` held.
unsafe impl Sync for Shared {}

static CONSOLE: Shared = Shared {
    lock: AtomicBool::new(false),
    state: core::cell::UnsafeCell::new(State {
        handles: [(0, false); MAX_HANDLES],
        // ENABLE_PROCESSED_OUTPUT | ENABLE_WRAP_AT_EOL_OUTPUT.
        output_mode: 0x3,
        // PROCESSED_INPUT | LINE_INPUT | ECHO_INPUT | INSERT_MODE |
        // QUICK_EDIT_MODE | EXTENDED_FLAGS | AUTO_POSITION.
        input_mode: 0x1f7,
        cursor: (0, 0),
        attributes: 0x07,
        cursor_size: 25,
        cursor_visible: true,
        title: [0; 256],
        title_len: 0,
    }),
};

fn with_state<R>(f: impl FnOnce(&mut State) -> R) -> R {
    while CONSOLE
        .lock
        .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        core::hint::spin_loop();
    }
    // SAFETY: the lock is held.
    let r = f(unsafe { &mut *CONSOLE.state.get() });
    CONSOLE.lock.store(false, Ordering::Release);
    r
}

/// Whether `name` is CONOUT$ (Some(false)) or CONIN$ (Some(true)), any case.
pub(crate) fn console_name(name: &[u16]) -> Option<bool> {
    let is = |text: &[u8]| {
        name.len() == text.len()
            && name
                .iter()
                .zip(text)
                .all(|(&c, &t)| u8::try_from(c).is_ok_and(|c| c.eq_ignore_ascii_case(&t)))
    };
    if is(b"CONOUT$") {
        Some(false)
    } else if is(b"CONIN$") {
        Some(true)
    } else {
        None
    }
}

/// Remembers a console handle.
pub(crate) fn register(h: Handle, input: bool) {
    let full = with_state(|s| match s.handles.iter_mut().find(|e| e.0 == 0) {
        Some(slot) => {
            *slot = (h as usize, input);
            false
        }
        None => true,
    });
    if full {
        unsupported(b"kernel32.dll!CreateFileW(too many console handles)", MAX_HANDLES as u64);
    }
}

/// Forgets a closed handle.
pub(crate) fn forget(h: Handle) {
    with_state(|s| {
        if let Some(slot) = s.handles.iter_mut().find(|e| e.0 == h as usize) {
            *slot = (0, false);
        }
    });
}

/// Whether `h` is a console handle, and if so whether it is the input.
/// For GetConsoleMode/SetConsoleMode: a handle opened here, or, in a
/// process with a console window (a session), a standard handle the
/// kernel reports as a console: whether it is input.
fn mode_kind(h: Handle) -> Option<bool> {
    // Without a console (FreeConsole) no handle is one.
    if FREED.load(Ordering::Acquire) {
        return None;
    }
    // SAFETY: a plain call (asks only whether there is a session).
    kind(h).or_else(|| (unsafe { GalaConsoleMode(0, 0) } == 0).then(|| console_device(h)).flatten())
}

pub(crate) fn kind(h: Handle) -> Option<bool> {
    if h.is_null() {
        return None;
    }
    with_state(|s| s.handles.iter().find(|e| e.0 == h as usize).map(|e| e.1))
}

/// For a handle not opened as CONIN$/CONOUT$ here (a standard or inherited
/// handle): whether the kernel says it is a console (FILE_DEVICE_CONSOLE),
/// and then whether it is input (a zero-length write fails). The console
/// functions that write accept such handles; GetConsoleMode keeps saying
/// gala's standard handles are not consoles (redirected output, which the
/// JDK and the Go runtime then treat as such).
fn console_device(h: Handle) -> Option<bool> {
    #[cfg_attr(
        target_arch = "x86",
        link(name = "ntdll", kind = "raw-dylib", import_name_type = "undecorated")
    )]
    #[cfg_attr(not(target_arch = "x86"), link(name = "ntdll", kind = "raw-dylib"))]
    unsafe extern "system" {
        fn NtQueryVolumeInformationFile(
            h: Handle,
            iosb: *mut [usize; 2],
            buf: *mut u8,
            len: u32,
            class: u32,
        ) -> u32;
    }
    let mut iosb = [0usize; 2];
    let mut device = [0u32; 2];
    // SAFETY: our buffers (FileFsDeviceInformation, 4).
    let status =
        unsafe { NtQueryVolumeInformationFile(h, &mut iosb, device.as_mut_ptr().cast(), 8, 4) };
    if status != 0 || device[0] != 0x50 {
        return None;
    }
    // SAFETY: a zero-length write from our (unused) buffer.
    let written = unsafe {
        super::NtWriteFile(
            h,
            0,
            0,
            0,
            &mut iosb,
            [0u8; 1].as_ptr(),
            0,
            core::ptr::null(),
            core::ptr::null(),
        )
    };
    Some(written != 0)
}

/// `Some(())` for a console output handle, else the error is set.
/// WriteConsoleW/A on a handle that is no console: FALSE, with
/// ERROR_INVALID_FUNCTION on a pipe and ERROR_INVALID_HANDLE otherwise
/// (Windows: the error follows the handle's type, not the A/W variant).
fn not_console(h: Handle) -> Bool {
    const FILE_TYPE_PIPE: u32 = 3;
    const ERROR_INVALID_FUNCTION: u32 = 1;
    let pipe = crate::GetFileType(h) == FILE_TYPE_PIPE;
    SetLastError(if pipe { ERROR_INVALID_FUNCTION } else { ERROR_INVALID_HANDLE });
    FALSE
}

fn output(h: Handle) -> Option<()> {
    match kind(h).or_else(|| console_device(h)) {
        Some(false) => Some(()),
        _ => {
            SetLastError(ERROR_INVALID_HANDLE);
            None
        }
    }
}

/// Moves the cursor over `text` (UTF-16 or bytes as code units).
fn advance(units: impl Iterator<Item = u32>) {
    with_state(|s| {
        let newline_returns = s.output_mode & 0x8 == 0; // DISABLE_NEWLINE_AUTO_RETURN
        let (mut x, mut y) = s.cursor;
        for c in units {
            match c {
                0x0d => x = 0,
                0x0a => {
                    y += 1;
                    if newline_returns {
                        x = 0;
                    }
                }
                0x08 => x = (x - 1).max(0),
                0x09 => x = ((x / 8 + 1) * 8).min(WIDTH - 1),
                0x80..=0xbf if c < 0x100 => {} // UTF-8 continuation bytes
                _ => {
                    x += 1;
                    if x >= WIDTH {
                        x = 0;
                        y += 1;
                    }
                }
            }
        }
        s.cursor = (x, y.min(HEIGHT - 1));
    });
}

/// WriteFile through a console output handle moves the cursor too.
pub(crate) fn wrote(h: Handle, bytes: &[u8]) {
    if kind(h) == Some(false) {
        advance(bytes.iter().map(|&b| u32::from(b)));
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn GetConsoleMode(h: Handle, mode: *mut u32) -> Bool {
    let Some(input) = mode_kind(h) else { return fail_with(ERROR_INVALID_HANDLE, FALSE) };
    if mode.is_null() {
        return fail_with(ERROR_INVALID_PARAMETER, FALSE);
    }
    let m = with_state(|s| if input { s.input_mode } else { s.output_mode });
    // SAFETY: the caller's output.
    unsafe { *mode = m };
    TRUE
}

/// SetConsoleMode: output modes 0x1f (processed, wrap, virtual terminal,
/// no auto return, LVB grid), input modes 0x3ff.
#[unsafe(no_mangle)]
pub extern "system" fn SetConsoleMode(h: Handle, mode: u32) -> Bool {
    let Some(input) = mode_kind(h) else { return fail_with(ERROR_INVALID_HANDLE, FALSE) };
    let valid = if input { 0x3ff } else { 0x1f };
    if mode & !valid != 0 {
        return fail_with(ERROR_INVALID_PARAMETER, FALSE);
    }
    with_state(|s| {
        if input {
            s.input_mode = mode;
        } else {
            s.output_mode = mode;
        }
    });
    // The console window's session edits and echoes by the input mode
    // (and queues resizes with ENABLE_WINDOW_INPUT); a pseudo console
    // returns at LF by the output mode (none without a session).
    // SAFETY: plain calls.
    unsafe {
        if input {
            GalaConsoleMode(mode & 0xf, 1);
        } else {
            GalaConsoleMode(mode, 2);
        }
    }
    TRUE
}

// ---- Control events (Ctrl+C) ----

/// A HandlerRoutine: TRUE when it handled the event.
type HandlerRoutine = extern "system" fn(u32) -> Bool;

const MAX_CTRL_HANDLERS: usize = 32;

/// The handlers SetConsoleCtrlHandler added (the last added is called
/// first), and whether Ctrl+C is ignored (a NULL handler added).
struct CtrlHandlers {
    lock: AtomicBool,
    list: core::cell::UnsafeCell<([Option<HandlerRoutine>; MAX_CTRL_HANDLERS], usize, bool)>,
}

// SAFETY: `list` is only touched with `lock` held.
unsafe impl Sync for CtrlHandlers {}

static CTRL: CtrlHandlers = CtrlHandlers {
    lock: AtomicBool::new(false),
    list: core::cell::UnsafeCell::new(([None; MAX_CTRL_HANDLERS], 0, false)),
};

fn with_ctrl<R>(
    f: impl FnOnce(&mut ([Option<HandlerRoutine>; MAX_CTRL_HANDLERS], usize, bool)) -> R,
) -> R {
    while CTRL
        .lock
        .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        core::hint::spin_loop();
    }
    // SAFETY: the lock is held.
    let r = f(unsafe { &mut *CTRL.list.get() });
    CTRL.lock.store(false, Ordering::Release);
    r
}

/// SetConsoleCtrlHandler: adds or removes a handler; with NULL, Ctrl+C is
/// ignored (TRUE) or handled again (FALSE).
#[unsafe(no_mangle)]
pub extern "system" fn SetConsoleCtrlHandler(handler: Option<HandlerRoutine>, add: Bool) -> Bool {
    let ok = with_ctrl(|(list, n, ignore)| {
        let Some(h) = handler else {
            *ignore = add != FALSE;
            return true;
        };
        if add != FALSE {
            if *n == MAX_CTRL_HANDLERS {
                return false;
            }
            list[*n] = Some(h);
            *n += 1;
            return true;
        }
        // The most recently added copy goes.
        let Some(at) = list[..*n].iter().rposition(|&x| x.map(|f| f as usize) == Some(h as usize))
        else {
            return false;
        };
        list.copy_within(at + 1..*n, at);
        *n -= 1;
        list[*n] = None;
        true
    });
    if ok { TRUE } else { fail_with(ERROR_INVALID_PARAMETER, FALSE) }
}

/// The control-event thread of a process with a console window: waits
/// for Ctrl+C in the window (GalaConsoleCtrl) and calls the handlers, the
/// last added first, until one returns TRUE; when none does (and Ctrl+C
/// isn't ignored), the default handler ends the process with
/// STATUS_CONTROL_C_EXIT.
extern "system" fn ctrl_thread(_: *mut c_void) -> u32 {
    const CTRL_C_EVENT: u32 = 0;
    const STATUS_CONTROL_C_EXIT: u32 = 0xc000_013a;
    // From the events so far (u32::MAX asks for the count at once).
    let mut seen = u32::MAX;
    // SAFETY: our counter.
    if unsafe { GalaConsoleCtrl(&mut seen) } != 0 {
        return 0;
    }
    loop {
        let before = seen;
        // SAFETY: our counter.
        if unsafe { GalaConsoleCtrl(&mut seen) } != 0 {
            return 0;
        }
        for _ in 0..seen.wrapping_sub(before) {
            let (handlers, n, ignore) = with_ctrl(|(list, n, ignore)| (*list, *n, *ignore));
            let handled = handlers[..n].iter().rev().flatten().any(|h| h(CTRL_C_EVENT) != FALSE);
            if !handled && !ignore {
                ExitProcess(STATUS_CONTROL_C_EXIT);
            }
        }
    }
}

/// Starts `ctrl_thread` when the process has a console window.
pub(crate) fn start_ctrl_thread() {
    // SAFETY: a plain call (asks only whether there is a session).
    if unsafe { GalaConsoleMode(0, 0) } != 0 {
        return;
    }
    let h = CreateThread(
        core::ptr::null_mut(),
        64 * 1024,
        ctrl_thread,
        core::ptr::null_mut(),
        0,
        core::ptr::null_mut(),
    );
    if !h.is_null() {
        CloseHandle(h);
    }
}

/// Writes UTF-8 to the console's device (the serial line).
fn write_utf8(h: Handle, bytes: &[u8]) -> bool {
    let mut iosb = [0usize; 2];
    // SAFETY: our buffer; the handle is a console output handle.
    let status = unsafe {
        NtWriteFile(
            h,
            0,
            0,
            0,
            &mut iosb,
            bytes.as_ptr(),
            bytes.len() as u32,
            core::ptr::null(),
            core::ptr::null(),
        )
    };
    status == STATUS_SUCCESS
}

#[unsafe(no_mangle)]
pub extern "system" fn WriteConsoleW(
    h: Handle,
    buffer: *const u16,
    length: u32,
    written: *mut u32,
    _reserved: *mut c_void,
) -> Bool {
    if output(h).is_none() {
        return not_console(h);
    }
    if buffer.is_null() && length > 0 {
        return fail_with(ERROR_INVALID_PARAMETER, FALSE);
    }
    // SAFETY: the caller's `length` characters.
    let text = if length == 0 {
        &[][..]
    } else {
        unsafe { core::slice::from_raw_parts(buffer, length as usize) }
    };
    let mut chunk = [0u8; 512];
    let mut n = 0;
    for c in char::decode_utf16(text.iter().copied()) {
        let c = c.unwrap_or(char::REPLACEMENT_CHARACTER);
        if n + 4 > chunk.len() {
            if !write_utf8(h, &chunk[..n]) {
                return fail_with(ERROR_INVALID_HANDLE, FALSE);
            }
            n = 0;
        }
        n += c.encode_utf8(&mut chunk[n..]).len();
    }
    if n > 0 && !write_utf8(h, &chunk[..n]) {
        return fail_with(ERROR_INVALID_HANDLE, FALSE);
    }
    advance(text.iter().map(|&c| u32::from(c)));
    if !written.is_null() {
        // SAFETY: the caller's output.
        unsafe { *written = length };
    }
    TRUE
}

/// WriteConsoleA: the text is in the console's code page (UTF-8).
#[unsafe(no_mangle)]
pub extern "system" fn WriteConsoleA(
    h: Handle,
    buffer: *const u8,
    length: u32,
    written: *mut u32,
    _reserved: *mut c_void,
) -> Bool {
    if output(h).is_none() {
        return not_console(h);
    }
    // SAFETY: the caller's `length` bytes.
    let text = if length == 0 {
        &[][..]
    } else {
        unsafe { core::slice::from_raw_parts(buffer, length as usize) }
    };
    if !write_utf8(h, text) {
        return fail_with(ERROR_INVALID_HANDLE, FALSE);
    }
    advance(text.iter().map(|&b| u32::from(b)));
    if !written.is_null() {
        // SAFETY: the caller's output.
        unsafe { *written = length };
    }
    TRUE
}

/// The window: 30 lines ending at the cursor's line (or the top 30).
fn window(cursor_y: i16) -> [i16; 4] {
    let top = (cursor_y - (WINDOW_HEIGHT - 1)).max(0);
    [0, top, WIDTH - 1, top + WINDOW_HEIGHT - 1]
}

/// The size (columns, rows) of the caller's console session (a window's
/// or a pseudo console's), if it has one.
fn session_size() -> Option<(i16, i16)> {
    let mut size = 0u32;
    // SAFETY: our output.
    let status = unsafe { GalaConsoleSize(0, &mut size, 0) };
    (status == 0).then_some((size as u16 as i16, (size >> 16) as u16 as i16))
}

/// CONSOLE_SCREEN_BUFFER_INFO (22 bytes) at `out`. A console session's
/// buffer is its window (a pseudo console has no scrollback): its size,
/// the cursor kept inside it.
fn screen_info(out: *mut u8) {
    let (cursor, attributes) = with_state(|s| (s.cursor, s.attributes));
    let words: [i16; 11] = match session_size() {
        Some((w, h)) => {
            let (x, y) = (cursor.0.min(w - 1), cursor.1.min(h - 1));
            [w, h, x, y, attributes as i16, 0, 0, w - 1, h - 1, w, h]
        }
        None => {
            let w = window(cursor.1);
            [
                WIDTH,
                HEIGHT,
                cursor.0,
                cursor.1,
                attributes as i16,
                w[0],
                w[1],
                w[2],
                w[3],
                WIDTH,
                60,
            ]
        }
    };
    for (i, v) in words.iter().enumerate() {
        // SAFETY: the caller's 22-byte structure.
        unsafe { (out.add(2 * i) as *mut i16).write_unaligned(*v) };
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn GetConsoleScreenBufferInfo(h: Handle, info: *mut u8) -> Bool {
    if output(h).is_none() {
        return FALSE;
    }
    if info.is_null() {
        return fail_with(ERROR_INVALID_PARAMETER, FALSE);
    }
    screen_info(info);
    TRUE
}

/// The standard 16-color console palette (COLORREF 0x00BBGGRR).
const PALETTE: [u32; 16] = [
    0x000000, 0x800000, 0x008000, 0x808000, 0x000080, 0x800080, 0x008080, 0xc0c0c0, 0x808080,
    0xff0000, 0x00ff00, 0xffff00, 0x0000ff, 0xff00ff, 0x00ffff, 0xffffff,
];

/// GetConsoleScreenBufferInfoEx: CONSOLE_SCREEN_BUFFER_INFOEX (cbSize 96):
/// the same, the popup attributes, not full screen, the palette.
#[unsafe(no_mangle)]
pub extern "system" fn GetConsoleScreenBufferInfoEx(h: Handle, info: *mut u8) -> Bool {
    if output(h).is_none() {
        return FALSE;
    }
    // SAFETY: the caller's structure: cbSize first.
    if info.is_null() || unsafe { (info as *const u32).read_unaligned() } != 96 {
        return fail_with(ERROR_INVALID_PARAMETER, FALSE);
    }
    // SAFETY: the caller's 96-byte structure.
    unsafe {
        screen_info(info.add(4));
        (info.add(26) as *mut u16).write_unaligned(0xf5); // wPopupAttributes
        (info.add(28) as *mut u32).write_unaligned(0); // bFullscreenSupported
        for (i, c) in PALETTE.iter().enumerate() {
            (info.add(32 + 4 * i) as *mut u32).write_unaligned(*c);
        }
    }
    TRUE
}

/// SetConsoleScreenBufferInfoEx: the attributes are kept; the size, the
/// window and the palette are fixed here.
#[unsafe(no_mangle)]
pub extern "system" fn SetConsoleScreenBufferInfoEx(h: Handle, info: *const u8) -> Bool {
    if output(h).is_none() {
        return FALSE;
    }
    if info.is_null() {
        return fail_with(ERROR_INVALID_PARAMETER, FALSE);
    }
    // SAFETY: the caller's structure (wAttributes at +12).
    let attributes = unsafe { (info.add(12) as *const u16).read_unaligned() };
    with_state(|s| s.attributes = attributes);
    TRUE
}

/// SetConsoleCursorPosition: COORD (X low, Y high) inside the buffer.
#[unsafe(no_mangle)]
pub extern "system" fn SetConsoleCursorPosition(h: Handle, at: u32) -> Bool {
    if output(h).is_none() {
        return FALSE;
    }
    let (x, y) = (at as u16 as i16, (at >> 16) as u16 as i16);
    if !(0..WIDTH).contains(&x) || !(0..HEIGHT).contains(&y) {
        return fail_with(ERROR_INVALID_PARAMETER, FALSE);
    }
    with_state(|s| s.cursor = (x, y));
    TRUE
}

#[unsafe(no_mangle)]
pub extern "system" fn SetConsoleTextAttribute(h: Handle, attributes: u16) -> Bool {
    if output(h).is_none() {
        return FALSE;
    }
    with_state(|s| s.attributes = attributes);
    TRUE
}

/// CONSOLE_CURSOR_INFO { dwSize, bVisible }.
#[unsafe(no_mangle)]
pub extern "system" fn GetConsoleCursorInfo(h: Handle, info: *mut u32) -> Bool {
    if output(h).is_none() {
        return FALSE;
    }
    let (size, visible) = with_state(|s| (s.cursor_size, s.cursor_visible));
    // SAFETY: the caller's 8-byte structure.
    unsafe {
        *info = size;
        *info.add(1) = u32::from(visible);
    }
    TRUE
}

#[unsafe(no_mangle)]
pub extern "system" fn SetConsoleCursorInfo(h: Handle, info: *const u32) -> Bool {
    if output(h).is_none() {
        return FALSE;
    }
    // SAFETY: the caller's 8-byte structure.
    let (size, visible) = unsafe { (*info, *info.add(1)) };
    if !(1..=100).contains(&size) {
        return fail_with(ERROR_INVALID_PARAMETER, FALSE);
    }
    with_state(|s| {
        s.cursor_size = size;
        s.cursor_visible = visible != 0;
    });
    TRUE
}

/// The buffer keeps no cells: filling reports the cells as written.
fn filled(h: Handle, length: u32, written: *mut u32) -> Bool {
    if output(h).is_none() {
        return FALSE;
    }
    if !written.is_null() {
        // SAFETY: the caller's output.
        unsafe { *written = length };
    }
    TRUE
}

#[unsafe(no_mangle)]
pub extern "system" fn FillConsoleOutputCharacterW(
    h: Handle,
    _c: u16,
    length: u32,
    _at: u32,
    written: *mut u32,
) -> Bool {
    filled(h, length, written)
}

#[unsafe(no_mangle)]
pub extern "system" fn FillConsoleOutputCharacterA(
    h: Handle,
    _c: u8,
    length: u32,
    _at: u32,
    written: *mut u32,
) -> Bool {
    filled(h, length, written)
}

#[unsafe(no_mangle)]
pub extern "system" fn FillConsoleOutputAttribute(
    h: Handle,
    _a: u16,
    length: u32,
    _at: u32,
    written: *mut u32,
) -> Bool {
    filled(h, length, written)
}

/// The buffer's size and window are fixed: requests are accepted as long
/// as they are valid shapes.
#[unsafe(no_mangle)]
pub extern "system" fn SetConsoleScreenBufferSize(h: Handle, _size: u32) -> Bool {
    if output(h).is_none() { FALSE } else { TRUE }
}

#[unsafe(no_mangle)]
pub extern "system" fn SetConsoleWindowInfo(
    h: Handle,
    _absolute: Bool,
    _window: *const i16,
) -> Bool {
    if output(h).is_none() { FALSE } else { TRUE }
}

#[unsafe(no_mangle)]
pub extern "system" fn SetConsoleActiveScreenBuffer(h: Handle) -> Bool {
    if output(h).is_none() { FALSE } else { TRUE }
}

/// GetLargestConsoleWindowSize: COORD (columns low, rows high).
#[unsafe(no_mangle)]
pub extern "system" fn GetLargestConsoleWindowSize(h: Handle) -> u32 {
    if output(h).is_none() {
        return 0;
    }
    match session_size() {
        Some((w, h)) => (w as u16 as u32) | ((h as u16 as u32) << 16),
        None => (WIDTH as u32) | (60 << 16),
    }
}

#[cfg_attr(
    target_arch = "x86",
    link(name = "ntdll", kind = "raw-dylib", import_name_type = "undecorated")
)]
#[cfg_attr(not(target_arch = "x86"), link(name = "ntdll", kind = "raw-dylib"))]
unsafe extern "system" {
    fn GalaConsoleMode(mode: u32, set: u32) -> u32;
    fn GalaConsoleCtrl(seen: *mut u32) -> u32;
    fn GalaConsoleInputEvents(records: *mut u8, max: u32, count: *mut u32, flags: u32) -> u32;
    fn GalaConsoleSize(id: u32, size: *mut u32, set: u32) -> u32;
    fn GalaConsoleAttach(op: u32, pid: u32, flags: u32, out: *mut [u32; 2]) -> u32;
}

// GalaConsoleAttach's operations (kernel/src/nt/conattach_calls.rs).
const CONSOLE_FREE: u32 = 0;
const CONSOLE_ALLOC: u32 = 1;
const CONSOLE_ATTACH_TO: u32 = 2;

/// The process has no console (FreeConsole, and no AllocConsole or
/// AttachConsole since): GetConsoleMode and SetConsoleMode then fail on
/// every handle, as Windows' do on the old console's handles.
static FREED: AtomicBool = AtomicBool::new(false);

/// The standard handles AllocConsole or AttachConsole opened (bit 0
/// input, 1 output, 2 error): FreeConsole closes them.
static OPENED: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

const STD_HANDLES: [u32; 3] = [-10i32 as u32, -11i32 as u32, -12i32 as u32];

/// After AllocConsole or AttachConsole: each standard handle that is NULL
/// or a console handle (the old console's) gets a new handle to the
/// console (CONIN$, CONOUT$), as Windows' does for a process started
/// without STARTF_USESTDHANDLES; a pipe or file a creator gave stays (as
/// with STARTF_USESTDHANDLES: gala does not keep the flag, so a process
/// started without it whose standard handle was later set to a pipe
/// keeps the pipe, where Windows replaces it). Then the control-handler
/// thread, for a console window.
fn console_std_handles() {
    let mut opened = 0;
    let mut output: Handle = core::ptr::null_mut();
    for (i, &which) in STD_HANDLES.iter().enumerate() {
        let h = super::GetStdHandle(which);
        let replace = h.is_null() || kind(h).is_some() || console_device(h).is_some();
        if !replace {
            continue;
        }
        let name: &[u16] = if i == 0 {
            &[b'C' as u16, b'O' as u16, b'N' as u16, b'I' as u16, b'N' as u16, b'$' as u16, 0]
        } else {
            &[
                b'C' as u16,
                b'O' as u16,
                b'N' as u16,
                b'O' as u16,
                b'U' as u16,
                b'T' as u16,
                b'$' as u16,
                0,
            ]
        };
        // The error stream shares the output's handle when both are new,
        // as Windows' AllocConsole gives them.
        let new = if i == 2 && !output.is_null() {
            output
        } else {
            // GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | WRITE,
            // OPEN_EXISTING.
            super::CreateFileW(
                name.as_ptr(),
                0xc000_0000,
                3,
                core::ptr::null_mut(),
                3,
                0,
                core::ptr::null_mut(),
            )
        };
        if new == INVALID_HANDLE_VALUE {
            unsupported(
                b"kernel32.dll!AllocConsole(standard handle not opened)",
                u64::from(GetLastError()),
            );
            continue;
        }
        if i == 1 {
            output = new;
        }
        super::mapping::SetStdHandle(which, new);
        opened |= 1 << i;
    }
    OPENED.store(opened, Ordering::Release);
    start_ctrl_thread();
}

/// FreeConsole: the process leaves its console (a console window, a
/// pseudo console or the serial line) and has none; the standard
/// handles AllocConsole or AttachConsole opened are closed, the others
/// stay. TRUE, also without a console (as Windows answers).
#[unsafe(no_mangle)]
pub extern "system" fn FreeConsole() -> Bool {
    // SAFETY: a plain call.
    unsafe { GalaConsoleAttach(CONSOLE_FREE, 0, 0, core::ptr::null_mut()) };
    FREED.store(true, Ordering::Release);
    let opened = OPENED.swap(0, Ordering::AcqRel);
    let output = super::GetStdHandle(STD_HANDLES[1]);
    for (i, &which) in STD_HANDLES.iter().enumerate() {
        if opened & (1 << i) == 0 {
            continue;
        }
        let h = super::GetStdHandle(which);
        // One handle for output and error is closed once.
        if i == 2 && h == output && opened & 2 != 0 {
            continue;
        }
        forget(h);
        CloseHandle(h);
    }
    TRUE
}

/// AllocConsole: a console window for a process without a console
/// (after FreeConsole): gala's conhost.exe, or without a screen the
/// serial line. FALSE with ERROR_ACCESS_DENIED for a process that has
/// one, as on Windows.
#[unsafe(no_mangle)]
pub extern "system" fn AllocConsole() -> Bool {
    // SAFETY: a plain call.
    let status = unsafe { GalaConsoleAttach(CONSOLE_ALLOC, 0, 0, core::ptr::null_mut()) };
    if status != 0 {
        return fail(status, FALSE);
    }
    FREED.store(false, Ordering::Release);
    console_std_handles();
    TRUE
}

/// AttachConsole(pid): a process without a console joins process pid's
/// (ATTACH_PARENT_PROCESS, u32::MAX: its parent's). As Microsoft
/// documents: ERROR_ACCESS_DENIED when the caller has a console,
/// ERROR_INVALID_PARAMETER when there is no such process,
/// ERROR_INVALID_HANDLE when it has no console.
#[unsafe(no_mangle)]
pub extern "system" fn AttachConsole(pid: u32) -> Bool {
    // SAFETY: a plain call.
    let status = unsafe { GalaConsoleAttach(CONSOLE_ATTACH_TO, pid, 0, core::ptr::null_mut()) };
    if status != 0 {
        return fail(status, FALSE);
    }
    FREED.store(false, Ordering::Release);
    console_std_handles();
    TRUE
}

/// A console input handle: one opened here, or one the kernel reports as
/// console input (the standard input of a console window's program).
fn input_any(h: Handle) -> bool {
    kind(h) == Some(true) || (kind(h).is_none() && console_device(h) == Some(true))
}

/// The calling process's console session's key records (16 bytes each)
/// into `out`: taken, peeked (flag 1), waited for (flag 2); how many, or
/// None without a session (a console with no keyboard).
fn session_keys(out: &mut [u8], flags: u32) -> Option<usize> {
    let mut n = 0u32;
    let max = (out.len() / 16) as u32;
    // SAFETY: our buffer of `max` records.
    let status = unsafe { GalaConsoleInputEvents(out.as_mut_ptr(), max, &mut n, flags) };
    (status == 0).then_some(n as usize)
}

/// GetNumberOfConsoleInputEvents: the keys queued in the console window
/// (none without one).
#[unsafe(no_mangle)]
pub extern "system" fn GetNumberOfConsoleInputEvents(h: Handle, count: *mut u32) -> Bool {
    if !input_any(h) {
        SetLastError(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    let mut n = 0u32;
    // SAFETY: Max 0 asks for the count.
    let queued = unsafe { GalaConsoleInputEvents(core::ptr::null_mut(), 0, &mut n, 0) } == 0;
    // SAFETY: the caller's output.
    unsafe { *count = if queued { n } else { 0 } };
    TRUE
}

/// INPUT_RECORDs (20 bytes: EventType KEY_EVENT, then KEY_EVENT_RECORD)
/// from the session's key records: taken (`flags` 2: waiting for one) or
/// peeked (1). `ansi`: the character as one byte ('?' beyond ASCII).
fn key_events(
    h: Handle,
    buffer: *mut u8,
    length: u32,
    read: *mut u32,
    flags: u32,
    ansi: bool,
) -> Bool {
    if !input_any(h) {
        SetLastError(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    let mut keys = [0u8; 16 * 32];
    let want = (length as usize).min(32);
    let n = if want == 0 { Some(0) } else { session_keys(&mut keys[..16 * want], flags) };
    let Some(n) = n else {
        // No console window: no keyboard (recorded for the reads).
        if flags & 2 != 0 {
            unsupported(b"kernel32.dll!ReadConsoleInput(no keyboard)", 0);
        }
        if !read.is_null() {
            // SAFETY: the caller's output.
            unsafe { *read = 0 };
        }
        return TRUE;
    };
    for (i, k) in keys.chunks_exact(16).take(n).enumerate() {
        let mut record = [0u8; 20];
        if k[0..4] == 0x8000_0004u32.to_le_bytes() {
            // The kernel's WINDOW_BUFFER_SIZE_EVENT (nt::conhost::Key):
            // EventType 4, dwSize.
            record[0] = 4;
            record[4..8].copy_from_slice(&k[4..8]);
            // SAFETY: the caller's array of `length` INPUT_RECORDs.
            unsafe { core::ptr::copy_nonoverlapping(record.as_ptr(), buffer.add(20 * i), 20) };
            continue;
        }
        record[0] = 1; // KEY_EVENT
        record[4..20].copy_from_slice(k);
        if ansi {
            let ch = u16::from_le_bytes([k[10], k[11]]);
            record[14] = if ch < 0x80 { ch as u8 } else { b'?' };
            record[15] = 0;
        }
        // SAFETY: the caller's array of `length` INPUT_RECORDs.
        unsafe { core::ptr::copy_nonoverlapping(record.as_ptr(), buffer.add(20 * i), 20) };
    }
    if !read.is_null() {
        // SAFETY: the caller's output.
        unsafe { *read = n as u32 };
    }
    TRUE
}

#[unsafe(no_mangle)]
pub extern "system" fn PeekConsoleInputW(
    h: Handle,
    buffer: *mut u8,
    length: u32,
    read: *mut u32,
) -> Bool {
    key_events(h, buffer, length, read, 1, false)
}

#[unsafe(no_mangle)]
pub extern "system" fn PeekConsoleInputA(
    h: Handle,
    buffer: *mut u8,
    length: u32,
    read: *mut u32,
) -> Bool {
    key_events(h, buffer, length, read, 1, true)
}

/// ReadConsoleInput: waits for a key typed in the console window and takes
/// the records queued; without a window (no keyboard) none at once.
#[unsafe(no_mangle)]
pub extern "system" fn ReadConsoleInputW(
    h: Handle,
    buffer: *mut u8,
    length: u32,
    read: *mut u32,
) -> Bool {
    key_events(h, buffer, length, read, 2, false)
}

#[unsafe(no_mangle)]
pub extern "system" fn ReadConsoleInputA(
    h: Handle,
    buffer: *mut u8,
    length: u32,
    read: *mut u32,
) -> Bool {
    key_events(h, buffer, length, read, 2, true)
}

/// Whether the caller has a console window (a session); without one the
/// reads return nothing (recorded as `what`).
fn has_session(what: &[u8], read: *mut u32) -> bool {
    if session_keys(&mut [], 1).is_some() {
        return true;
    }
    unsupported(what, 0);
    if !read.is_null() {
        // SAFETY: the caller's output.
        unsafe { *read = 0 };
    }
    false
}

/// ReadConsoleW: a line typed in the console window (the console's cooked
/// input, as ReadFile gets it) in UTF-16, CR LF included; `len` and `read`
/// count characters. Without a window nothing (recorded).
#[unsafe(no_mangle)]
pub extern "system" fn ReadConsoleW(
    h: Handle,
    buf: *mut c_void,
    len: u32,
    read: *mut u32,
    _control: *mut c_void,
) -> Bool {
    if !input_any(h) {
        SetLastError(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    if !has_session(b"kernel32.dll!ReadConsoleW(no keyboard)", read) {
        return TRUE;
    }
    // At most `len` characters: a UTF-8 line of up to 3 bytes each.
    let mut bytes = [0u8; 1024];
    let take = ((len as usize) * 3).min(bytes.len()) as u32;
    let mut got = 0u32;
    if super::ReadFile(h, bytes.as_mut_ptr().cast(), take, &mut got, core::ptr::null_mut()) == FALSE
    {
        return FALSE;
    }
    let text = core::str::from_utf8(&bytes[..got as usize]).unwrap_or("");
    let out = buf.cast::<u16>();
    let mut n = 0usize;
    for u in text.encode_utf16() {
        if n == len as usize {
            break;
        }
        // SAFETY: the caller's buffer of `len` characters.
        unsafe { *out.add(n) = u };
        n += 1;
    }
    if !read.is_null() {
        // SAFETY: the caller's output.
        unsafe { *read = n as u32 };
    }
    TRUE
}

/// ReadConsoleA: as ReadConsoleW, in the ANSI code page (UTF-8 here).
#[unsafe(no_mangle)]
pub extern "system" fn ReadConsoleA(
    h: Handle,
    buf: *mut c_void,
    len: u32,
    read: *mut u32,
    _control: *mut c_void,
) -> Bool {
    if !input_any(h) {
        SetLastError(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    if !has_session(b"kernel32.dll!ReadConsoleA(no keyboard)", read) {
        return TRUE;
    }
    super::ReadFile(h, buf.cast(), len, read, core::ptr::null_mut())
}

/// FlushConsoleInputBuffer: the queued keys are dropped.
#[unsafe(no_mangle)]
pub extern "system" fn FlushConsoleInputBuffer(h: Handle) -> Bool {
    if !input_any(h) {
        SetLastError(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    let mut keys = [0u8; 16 * 32];
    while session_keys(&mut keys, 0).is_some_and(|n| n > 0) {}
    TRUE
}

/// GenerateConsoleCtrlEvent: no console process groups to signal.
#[unsafe(no_mangle)]
pub extern "system" fn GenerateConsoleCtrlEvent(event: u32, _group: u32) -> Bool {
    unsupported(b"kernel32.dll!GenerateConsoleCtrlEvent", event.into());
    fail_with(ERROR_INVALID_HANDLE, FALSE)
}

#[unsafe(no_mangle)]
pub extern "system" fn GetConsoleCP() -> u32 {
    CP_UTF8
}

#[unsafe(no_mangle)]
pub extern "system" fn GetConsoleOutputCP() -> u32 {
    CP_UTF8
}

/// SetConsoleCP/SetConsoleOutputCP: UTF-8 is the only code page.
#[unsafe(no_mangle)]
pub extern "system" fn SetConsoleCP(code_page: u32) -> Bool {
    if code_page == CP_UTF8 { TRUE } else { fail_with(ERROR_INVALID_PARAMETER, FALSE) }
}

#[unsafe(no_mangle)]
pub extern "system" fn SetConsoleOutputCP(code_page: u32) -> Bool {
    SetConsoleCP(code_page)
}

/// No console window.
#[unsafe(no_mangle)]
pub extern "system" fn GetConsoleWindow() -> Handle {
    core::ptr::null_mut()
}

/// GetConsoleTitleW: the title (length without the NUL; truncated).
#[unsafe(no_mangle)]
pub extern "system" fn GetConsoleTitleW(title: *mut u16, size: u32) -> u32 {
    with_state(|s| {
        if title.is_null() || size == 0 {
            return s.title_len as u32;
        }
        let n = s.title_len.min(size as usize - 1);
        // SAFETY: the caller's buffer of `size` characters.
        unsafe {
            core::ptr::copy_nonoverlapping(s.title.as_ptr(), title, n);
            *title.add(n) = 0;
        }
        n as u32
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn GetConsoleTitleA(title: *mut u8, size: u32) -> u32 {
    let mut wide = [0u16; 256];
    let n = GetConsoleTitleW(wide.as_mut_ptr(), 256) as usize;
    let mut k = 0;
    for c in char::decode_utf16(wide[..n].iter().copied()) {
        let c = c.unwrap_or('?');
        let mut b = [0u8; 4];
        let bytes = c.encode_utf8(&mut b).as_bytes();
        if title.is_null() || k + bytes.len() + 1 > size as usize {
            break;
        }
        // SAFETY: the caller's buffer of `size` bytes.
        unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), title.add(k), bytes.len()) };
        k += bytes.len();
    }
    if !title.is_null() && size > 0 {
        // SAFETY: as above.
        unsafe { *title.add(k) = 0 };
    }
    k as u32
}

#[unsafe(no_mangle)]
pub extern "system" fn SetConsoleTitleW(title: *const u16) -> Bool {
    if title.is_null() {
        return fail_with(ERROR_INVALID_PARAMETER, FALSE);
    }
    with_state(|s| {
        let mut n = 0;
        // SAFETY: the caller's NUL-terminated string (up to 255 kept).
        unsafe {
            while n < 255 && *title.add(n) != 0 {
                s.title[n] = *title.add(n);
                n += 1;
            }
        }
        s.title_len = n;
    });
    TRUE
}

#[unsafe(no_mangle)]
pub extern "system" fn SetConsoleTitleA(title: *const u8) -> Bool {
    if title.is_null() {
        return fail_with(ERROR_INVALID_PARAMETER, FALSE);
    }
    let mut wide = [0u16; 256];
    let mut n = 0;
    // SAFETY: the caller's NUL-terminated string (ASCII kept as is).
    unsafe {
        while n < 255 && *title.add(n) != 0 {
            wide[n] = u16::from(*title.add(n));
            n += 1;
        }
    }
    SetConsoleTitleW(wide.as_ptr())
}

/// CreateConsoleScreenBuffer: one screen buffer only.
#[unsafe(no_mangle)]
pub extern "system" fn CreateConsoleScreenBuffer(
    _access: u32,
    _share: u32,
    _attributes: *const c_void,
    _flags: u32,
    _data: *mut c_void,
) -> Handle {
    unsupported(b"kernel32.dll!CreateConsoleScreenBuffer", 0);
    fail_with(ERROR_NOT_SUPPORTED, INVALID_HANDLE_VALUE)
}
