//! A desktop session carried across a kernel handover (ROADMAP R9 "Next"
//! 2, RS B5; ARCHITECTURE "Desktops across a handover"): the windows, the
//! messages in flight between programs, the timers, the input queued and
//! the picture of the desktop come across, and input after it reaches the
//! right window.
//!
//! The handover is gala's own (GalaRequestHandover, GalaHandoverPause and
//! GalaSession are gala's services), so the expected results are gala's
//! spec, not Windows': on Windows the first call is an unknown system
//! service and the test reports itself skipped (exit 0).
//!
//! gala starts it as SYSTEM in session 0 (`as=system`, `presenter=test`:
//! the console session's desktop is a frame in memory, which GalaSession
//! reads back and takes input for; `wallpaper=night`). It checks:
//!
//! - A child in session 1 (the console's) makes a 400 x 300 window at
//!   (100, 100), paints it red and starts a 50 ms timer; once three
//!   ticks came it says so and then waits without reading its messages.
//! - The frame shows the red window; its rows above the taskbar (whose
//!   clock may move on) are summed (FNV-1a).
//! - A second child in session 1 finds the window (FindWindowW), posts it
//!   WM_APP+1 (42, 7) and, from a thread of its own, sends it WM_APP+2
//!   (5): the send waits, since the window's thread reads nothing.
//! - The key B goes down on the desktop (SESSION_INPUT) and is not
//!   released.
//! - The handover (GalaRequestHandover; GalaHandoverPause says when it is
//!   done): the frame's rows above the taskbar are the same as before.
//! - The window's thread reads its messages again: WM_KEYDOWN B, then
//!   WM_KEYUP B (the kernel released the held key at the handover),
//!   WM_APP+1 exactly once with its parameters, WM_APP+2 (its reply,
//!   10, reaches the sender, whose thread waited across the handover),
//!   and its timer goes on ticking.
//! - Input after the handover reaches the window: B's release (taken by
//!   the kernel: the window gets no second WM_KEYUP), then A down and up
//!   and a left click at client (200, 100), which the window marks in
//!   magenta; the frame shows the mark.
//! - The children end with exit code 0.
//!
//! With `refused` after its name (the downgrade scenario: the next kernel
//! cannot read this one's desktop) the handover is refused: after it the
//! generation is still 0, B's release comes from the keyboard, and the
//! rest is the same, in the same kernel.
//!
//! With `console` a Command Prompt is opened from the start menu over the
//! window: a command typed in full and one half typed before the
//! handover, the rest after it, then `cls` (seen in the window) and
//! `exit`; its output is in the log (`handover_desk_console`). No keys or clicks for the window then.
//!
//! With `assist` (on the machine's screen, as `screen`) it plays
//! galaremote's part (`relay`): a one-use ticket for the RDP server and
//! xtask's RDP client bridged to rdpsrv, which shows the client the
//! console's own desktop (remote assistance, the banner on the screen).
//! The client asks for the handover on its control line once it sees the
//! window; after it the helper's view goes on: the client's click at
//! client (200, 100) reaches the window, whose mark the client sees in
//! the frames rdpsrv sends it (`handover_desk_assist`). The ticket is
//! used up (gone) by then.
//!
//! With `altdesk` the parent holds window stations and desktops of its
//! own across the handover, as Chromium's sandbox makes them
//! (`handover_desk_altdesk`): a desktop `handover-desk` on its station
//! with a window on it (made by a thread of its own, set there with
//! SetThreadDesktop), and a window station `GalaHandoverSta` with a
//! desktop `sandbox` on it. After the handover, with Windows' results:
//! OpenDesktopW finds `handover-desk` and EnumDesktopWindows the window
//! on it; the station's handle names it (UOI_NAME), OpenWindowStationW
//! finds it with the same descriptor (GetUserObjectSecurity); on it
//! (SetProcessWindowStation) OpenDesktopW finds `sandbox`.
//!
//! With `registry` the parent holds registry keys across the handover
//! as Task Manager and Explorer do (`handover_desk_registry`), with
//! Windows' results for each: `HKLM\SOFTWARE\GalaHandover` made with a
//! value, a volatile subkey with a value, a subkey deleted while open
//! (its handle reads ERROR_KEY_DELETED), an asynchronous
//! RegNotifyChangeKeyValue waiting on the first (not signaled) and one
//! on a second key that fired, whose key then changed with no request
//! waiting (the change is kept). After the handover: the value and the
//! volatile key's read the same through their handles, the volatile key
//! opens by name, the deleted key's handle still reads
//! ERROR_KEY_DELETED, the waiting notification fires at a value set, and
//! a new request on the second key completes at once.
//!
//! With `clipboard` a third child in the console's session (`clip`)
//! holds the clipboard of its window station (WinSta0) across the
//! handover (`handover_desk_clipboard`): a hidden window of its own is a
//! format listener (AddClipboardFormatListener) and the clipboard's
//! owner, with "gala handover" as CF_UNICODETEXT and five bytes in a
//! registered format of its own. After the handover, with Windows'
//! results: its sequence number and owner are the same; a new process
//! (`clipget`) finds the same formats in the same order (the two set,
//! then CF_LOCALE and the synthesized CF_TEXT and CF_OEMTEXT), reads the
//! same bytes from the kernel, CF_TEXT made from the text, and the owner
//! is the first child's window; it then puts text of its own there, and
//! the listener gets WM_CLIPBOARDUPDATE, the sequence number grown.
//!
//! With `layers` the window has a composition layer across the handover
//! (`handover_desk_layers`), given as dcomp.dll gives one
//! (GalaWindowCompose, gala's own service): a 200 x 150 picture over its
//! client area, transparent but for a green 40 x 30 square at (120, 20).
//! The frame shows the square over the red window before the handover
//! and the same after it; then the window's program gives the square
//! blue (a part of the same picture), which shows, and once its click
//! came takes the layer away: the red it painted under it shows again
//! (what it painted was carried beside the blend).
//!
//! With `screen` (the desktop on the machine's framebuffer, the Console
//! presenter) the frame is not read here: xtask's screen check reads the
//! screen before and during the handover (`handover_desk_screen`). No
//! keys or clicks are injected there (only a Test or Remote presenter's
//! desktop takes injected input): the window, its messages and timer.
//!
//! Prints `handover_desk_test: ok` or exits with the number of the
//! failing check (the children's failures are 0x100 + their check, seen
//! as their exit codes).

#![no_std]
#![no_main]

mod relay;

use core::ffi::c_void;
use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering};

use ntrt::{NtStatus, session_frame, session_input, session_query};

type Bool = i32;
type Handle = *mut c_void;
type Hwnd = *mut c_void;
type WndProc = extern "system" fn(Hwnd, u32, usize, isize) -> isize;

#[repr(C)]
struct SecurityAttributes {
    length: u32,
    descriptor: *mut c_void,
    inherit: Bool,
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

#[link(name = "kernel32", kind = "raw-dylib")]
unsafe extern "system" {
    fn GetLastError() -> u32;
    fn CloseHandle(h: Handle) -> Bool;
    fn GetCurrentProcess() -> Handle;
    fn GetCommandLineW() -> *const u16;
    fn GetModuleFileNameW(module: Handle, name: *mut u16, size: u32) -> u32;
    fn GetModuleHandleW(name: *const u16) -> Handle;
    fn WaitForSingleObject(h: Handle, ms: u32) -> u32;
    fn GlobalAlloc(flags: u32, bytes: usize) -> Handle;
    fn GlobalLock(mem: Handle) -> *mut c_void;
    fn GlobalUnlock(mem: Handle) -> Bool;
    fn GlobalSize(mem: Handle) -> usize;
    fn WaitForMultipleObjects(n: u32, handles: *const Handle, all: Bool, ms: u32) -> u32;
    fn GetExitCodeProcess(h: Handle, code: *mut u32) -> Bool;
    fn GetExitCodeThread(h: Handle, code: *mut u32) -> Bool;
    fn CreateEventW(
        sa: *const SecurityAttributes,
        manual: Bool,
        initial: Bool,
        name: *const u16,
    ) -> Handle;
    fn SetEvent(h: Handle) -> Bool;
    fn ResetEvent(h: Handle) -> Bool;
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

#[link(name = "advapi32", kind = "raw-dylib")]
unsafe extern "system" {
    fn OpenProcessToken(process: Handle, access: u32, token: *mut Handle) -> Bool;
    fn SetTokenInformation(token: Handle, class: u32, info: *const u8, len: u32) -> Bool;
    fn DuplicateTokenEx(
        token: Handle,
        access: u32,
        sa: *const SecurityAttributes,
        level: u32,
        kind: u32,
        new: *mut Handle,
    ) -> Bool;
    #[allow(clippy::too_many_arguments)]
    fn CreateProcessAsUserW(
        token: Handle,
        application: *const u16,
        command_line: *mut u16,
        process_attributes: *mut c_void,
        thread_attributes: *mut c_void,
        inherit: Bool,
        flags: u32,
        environment: *mut c_void,
        directory: *const u16,
        startup: *const u8,
        info: *mut [usize; 3],
    ) -> Bool;
}

#[link(name = "advapi32", kind = "raw-dylib")]
unsafe extern "system" {
    #[allow(clippy::too_many_arguments)]
    fn RegCreateKeyExW(
        key: usize,
        sub: *const u16,
        reserved: u32,
        class: *const u16,
        options: u32,
        access: u32,
        sa: *const c_void,
        result: *mut usize,
        disposition: *mut u32,
    ) -> i32;
    fn RegOpenKeyExW(
        key: usize,
        sub: *const u16,
        options: u32,
        access: u32,
        result: *mut usize,
    ) -> i32;
    fn RegSetValueExW(
        key: usize,
        name: *const u16,
        reserved: u32,
        kind: u32,
        data: *const u8,
        len: u32,
    ) -> i32;
    fn RegQueryValueExW(
        key: usize,
        name: *const u16,
        reserved: *mut u32,
        kind: *mut u32,
        data: *mut u8,
        len: *mut u32,
    ) -> i32;
    fn RegDeleteKeyW(key: usize, sub: *const u16) -> i32;
    fn RegCloseKey(key: usize) -> i32;
    fn RegNotifyChangeKeyValue(
        key: usize,
        subtree: Bool,
        filter: u32,
        event: Handle,
        asynchronous: Bool,
    ) -> i32;
}

#[link(name = "user32", kind = "raw-dylib")]
unsafe extern "system" {
    fn CreateDesktopW(
        name: *const u16,
        device: *const u16,
        mode: *const c_void,
        flags: u32,
        access: u32,
        security: *const SecurityAttributes,
    ) -> Handle;
    fn CloseDesktop(desktop: Handle) -> Bool;
    fn OpenDesktopW(name: *const u16, flags: u32, inherit: Bool, access: u32) -> Handle;
    fn CreateWindowStationW(
        name: *const u16,
        flags: u32,
        access: u32,
        security: *const SecurityAttributes,
    ) -> Handle;
    fn OpenWindowStationW(name: *const u16, inherit: Bool, access: u32) -> Handle;
    fn CloseWindowStation(station: Handle) -> Bool;
    fn GetProcessWindowStation() -> Handle;
    fn SetProcessWindowStation(station: Handle) -> Bool;
    fn SetThreadDesktop(desktop: Handle) -> Bool;
    fn EnumDesktopWindows(
        desktop: Handle,
        callback: extern "system" fn(Hwnd, isize) -> Bool,
        param: isize,
    ) -> Bool;
    fn GetUserObjectInformationW(
        object: Handle,
        index: i32,
        info: *mut u8,
        length: u32,
        needed: *mut u32,
    ) -> Bool;
    fn GetUserObjectSecurity(
        object: Handle,
        asked: *const u32,
        descriptor: *mut u8,
        length: u32,
        needed: *mut u32,
    ) -> Bool;
    fn RegisterClassExW(class: *const WndClassExW) -> u16;
    #[allow(clippy::too_many_arguments)]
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
    fn InvalidateRect(hwnd: Hwnd, rect: *const Rect, erase: Bool) -> Bool;
    fn DestroyWindow(hwnd: Hwnd) -> Bool;
    fn BeginPaint(hwnd: Hwnd, ps: *mut PaintStruct) -> Handle;
    fn EndPaint(hwnd: Hwnd, ps: *const PaintStruct) -> i32;
    fn FillRect(hdc: Handle, rect: *const Rect, brush: Handle) -> i32;
    fn PeekMessageW(msg: *mut [u64; 6], hwnd: Hwnd, min: u32, max: u32, remove: u32) -> Bool;
    fn MsgWaitForMultipleObjects(
        n: u32,
        handles: *const Handle,
        all: Bool,
        ms: u32,
        wake: u32,
    ) -> u32;
    fn DispatchMessageW(msg: *const [u64; 6]) -> isize;
    fn SetTimer(hwnd: Hwnd, id: usize, elapse: u32, proc_: *const c_void) -> usize;
    fn FindWindowW(class: *const u16, name: *const u16) -> Hwnd;
    fn PostMessageW(hwnd: Hwnd, msg: u32, wparam: usize, lparam: isize) -> Bool;
    fn SendMessageW(hwnd: Hwnd, msg: u32, wparam: usize, lparam: isize) -> isize;
    fn OpenClipboard(owner: Hwnd) -> Bool;
    fn CloseClipboard() -> Bool;
    fn EmptyClipboard() -> Bool;
    fn SetClipboardData(format: u32, mem: Handle) -> Handle;
    fn GetClipboardData(format: u32) -> Handle;
    fn EnumClipboardFormats(format: u32) -> u32;
    fn GetClipboardSequenceNumber() -> u32;
    fn GetClipboardOwner() -> Hwnd;
    fn AddClipboardFormatListener(hwnd: Hwnd) -> Bool;
    fn RegisterClipboardFormatW(name: *const u16) -> u32;
}

#[link(name = "ntdll", kind = "raw-dylib")]
unsafe extern "system" {
    fn GalaWindowCompose(hwnd: u64, request: *const u32, pixels: *const u8, stride: usize) -> u32;
}

#[link(name = "gdi32", kind = "raw-dylib")]
unsafe extern "system" {
    fn CreateSolidBrush(color: u32) -> Handle;
    fn DeleteObject(object: Handle) -> Bool;
}

const STATUS_SUCCESS: NtStatus = 0;
const STATUS_INVALID_SYSTEM_SERVICE: NtStatus = 0xc000_001c;
const TOKEN_SESSION_ID: u32 = 12;
const TOKEN_ALL_ACCESS: u32 = 0xf01ff;
const SECURITY_IMPERSONATION: u32 = 2;
const TOKEN_PRIMARY: u32 = 1;
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const WS_OVERLAPPEDWINDOW: u32 = 0x00cf_0000;
const WM_PAINT: u32 = 0x000f;
const WM_TIMER: u32 = 0x0113;
const WM_KEYDOWN: u32 = 0x0100;
const WM_KEYUP: u32 = 0x0101;
const WM_LBUTTONDOWN: u32 = 0x0201;
const WM_LBUTTONUP: u32 = 0x0202;
const WM_APP: u32 = 0x8000;
const QS_ALLINPUT: u32 = 0x04ff;
const SW_SHOW: i32 = 5;
const PM_REMOVE: u32 = 1;
const VK_A: u32 = 0x41;
const VK_B: u32 = 0x42;
/// Set 1 scan codes of A and B.
const SCAN_A: u32 = 0x1e;
const SCAN_B: u32 = 0x30;
/// SESSION_INPUT's kinds and its key flag.
const INPUT_POINTER: u32 = 0;
const INPUT_KEY: u32 = 1;
const KEY_UP: u32 = 2;

/// The console's session, where the children run.
const SESSION: u32 = 1;
/// What the waits that span a remote helper's logon allow (`assist`: the
/// RDP client's network level authentication takes minutes under TCG;
/// the scenario's own timeout bounds the run).
const HELPER_MS: u32 = 900_000;
/// The window: 400 x 300 at (100, 100); its client area starts at
/// (101, 133) (a 1-pixel outline, a 32-pixel caption).
const CLIENT: (u32, u32) = (101, 133);
const RED: (u32, u32) = (0x0000_00ff, 0x00ff_0000);
/// `layers`: the layer's picture (width, height) over the client area,
/// its square (x, y, width, height) and the square's colours before and
/// after the handover (premultiplied 0xAARRGGBB, opaque).
const LAYER: (u32, u32) = (200, 150);
const SQUARE: (u32, u32, u32, u32) = (120, 20, 40, 30);
const GREEN: u32 = 0xff00_ff00;
const BLUE: u32 = 0xff00_00ff;
/// A click's mark: a 12 x 12 magenta square centred on it.
const MARK: u32 = 0x00ff_00ff;
/// Where the click goes: client (200, 100).
const CLICK: (u32, u32) = (200, 100);
/// The frame's rows above the taskbar (48 rows at the bottom of 800).
const ROWS: u32 = 800 - 48;
const WIDTH: u32 = 1280;

fn out(text: &[u8]) {
    ntrt::write_file(ntrt::stdout(), text);
}

/// Numbered checks; the children's numbers start at 0x100 and they do not
/// print (their exit codes say which failed).
struct Checks {
    n: core::cell::Cell<u32>,
    quiet: bool,
}

impl Checks {
    fn new(first: u32, quiet: bool) -> Self {
        Checks { n: core::cell::Cell::new(first), quiet }
    }

    #[track_caller]
    fn ok(&self, cond: bool, got: u64) -> Result<(), u32> {
        self.n.set(self.n.get() + 1);
        if cond {
            return Ok(());
        }
        if !self.quiet {
            // One line, one WriteFile (WORKFLOW).
            let mut line = [0u8; 72];
            line[..47].copy_from_slice(b"handover_desk_test: check 00000000 got 00000000");
            line[26..34].copy_from_slice(&ntrt::hex32(self.n.get()));
            line[39..47].copy_from_slice(&ntrt::hex32(got as u32));
            let (at, at_len) = line_text(core::panic::Location::caller().line());
            line[47..47 + at_len].copy_from_slice(&at[..at_len]);
            line[47 + at_len..47 + at_len + 2].copy_from_slice(b"\r\n");
            out(&line[..47 + at_len + 2]);
        }
        Err(self.n.get())
    }

    #[track_caller]
    fn eq(&self, got: u64, want: u64) -> Result<(), u32> {
        self.ok(got == want, got)
    }
}

fn last_error() -> u64 {
    // SAFETY: a plain call.
    u64::from(unsafe { GetLastError() })
}

fn w<const N: usize>(s: &str) -> [u16; N] {
    let mut b = [0u16; N];
    for (slot, c) in b.iter_mut().zip(s.encode_utf16()) {
        *slot = c;
    }
    b
}

/// Appends `v` in decimal to `line` at `*n`.
fn put_number(line: &mut [u16], n: &mut usize, v: usize) {
    let mut digits = [0u16; 20];
    let (mut k, mut v) = (0, v);
    loop {
        digits[k] = u16::from(b'0') + (v % 10) as u16;
        k += 1;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    for d in digits[..k].iter().rev() {
        line[*n] = *d;
        *n += 1;
    }
}

/// "handover_desk_test: <what> <n>\r\n" in one write.
fn say_number(what: &str, n: u64) {
    let mut line = [0u8; 96];
    let mut at = 0;
    for b in b"handover_desk_test: ".iter().chain(what.as_bytes()).chain(b" ") {
        line[at] = *b;
        at += 1;
    }
    let mut digits = [0u8; 20];
    let (mut k, mut v) = (0, n);
    loop {
        digits[k] = b'0' + (v % 10) as u8;
        k += 1;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    for d in digits[..k].iter().rev() {
        line[at] = *d;
        at += 1;
    }
    line[at..at + 2].copy_from_slice(b"\r\n");
    out(&line[..at + 2]);
}

/// The children, by the word after the program's name.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Child {
    Window,
    Poster,
    Clip,
    ClipGet,
}

/// The word after the program's name and the numbers after it, if this
/// is a child (`win`, `post`, `clip` or `clipget`).
fn child_args() -> Option<(Child, [usize; 6])> {
    // SAFETY: the process's command line, NUL-terminated.
    let line = unsafe {
        let p = GetCommandLineW();
        core::slice::from_raw_parts(p, (0..).take_while(|&i| *p.add(i) != 0).count())
    };
    // After the quoted program name.
    let rest = line.iter().skip(1).position(|&c| c == u16::from(b'"')).map(|i| &line[i + 2..])?;
    let mut words = rest.split(|&c| c == u16::from(b' ')).filter(|w| !w.is_empty());
    let first = words.next()?;
    let is = |word: &str| first.iter().copied().eq(word.encode_utf16());
    let child = if is("win") {
        Child::Window
    } else if is("post") {
        Child::Poster
    } else if is("clip") {
        Child::Clip
    } else if is("clipget") {
        Child::ClipGet
    } else {
        return None;
    };
    let mut numbers = [0usize; 6];
    for slot in numbers.iter_mut() {
        *slot = words.next()?.iter().try_fold(0usize, |v, &d| {
            let d = d.checked_sub(u16::from(b'0')).filter(|&d| d < 10)?;
            Some(v * 10 + usize::from(d))
        })?;
    }
    Some((child, numbers))
}

/// Whether the parent was started with `word` after its name: `refused`
/// (the downgrade scenario: the handover is refused and the desktop goes
/// on in this kernel), `screen` (the desktop is on the machine's screen,
/// whose pixels xtask's screen check reads: no Test frame to read here).
fn asked(word: &str) -> bool {
    // SAFETY: the process's command line, NUL-terminated.
    let line = unsafe {
        let p = GetCommandLineW();
        core::slice::from_raw_parts(p, (0..).take_while(|&i| *p.add(i) != 0).count())
    };
    let rest = if line.first() == Some(&u16::from(b'"')) {
        line.iter().skip(1).position(|&c| c == u16::from(b'"')).map_or(&[][..], |i| &line[i + 2..])
    } else {
        line.iter().position(|&c| c == u16::from(b' ')).map_or(&[][..], |i| &line[i..])
    };
    rest.split(|&c| c == u16::from(b' '))
        .filter(|w| !w.is_empty())
        .any(|w| w.iter().copied().eq(word.encode_utf16()))
}

const CLASS: &str = "GalaHandoverDesk";

// The window child's tallies (its window procedure's).
static TICKS: AtomicU32 = AtomicU32::new(0);
static POSTED: AtomicU32 = AtomicU32::new(0);
static POSTED_BAD: AtomicU32 = AtomicU32::new(0);
static SENT: AtomicU32 = AtomicU32::new(0);
/// Keys as they came: (message << 8 | vk) each, in order.
static KEYS: [AtomicU32; 16] = [const { AtomicU32::new(0) }; 16];
static KEY_COUNT: AtomicUsize = AtomicUsize::new(0);
/// The click (lParam: client y << 16 | x), u32::MAX: none yet; and whether
/// its button came up.
static CLICKED_AT: AtomicU32 = AtomicU32::new(u32::MAX);
static RELEASED: AtomicU32 = AtomicU32::new(0);

fn mark_rect(at: u32) -> Rect {
    let (x, y) = ((at & 0xffff) as i32, (at >> 16) as i32);
    Rect { left: x - 6, top: y - 6, right: x + 6, bottom: y + 6 }
}

/// `layers`: the square of `hwnd`'s layer in `colour` (flags 1: the
/// layer above the window's children), or, with None, the layer gone
/// (flags 1 | 2). GalaWindowCompose's status.
fn compose_square(hwnd: Hwnd, colour: Option<u32>) -> u32 {
    let (x, y, w, h) = SQUARE;
    let flags = if colour.is_some() { 1 } else { 3 };
    let request = [40, flags, LAYER.0, LAYER.1, x, y, w, h, 0, 0];
    let pixels = [colour.unwrap_or(0); (SQUARE.2 * SQUARE.3) as usize];
    // SAFETY: our request and pixels, rows 4 * w bytes apart.
    unsafe {
        GalaWindowCompose(hwnd as u64, request.as_ptr(), pixels.as_ptr().cast(), 4 * w as usize)
    }
}

extern "system" fn window_proc(hwnd: Hwnd, msg: u32, wparam: usize, lparam: isize) -> isize {
    match msg {
        WM_TIMER if wparam == 1 => {
            TICKS.fetch_add(1, Ordering::Relaxed);
            return 0;
        }
        m if m == WM_APP + 1 => {
            if wparam == 42 && lparam == 7 {
                POSTED.fetch_add(1, Ordering::Relaxed);
            } else {
                POSTED_BAD.fetch_add(1, Ordering::Relaxed);
            }
            return 0;
        }
        m if m == WM_APP + 2 => {
            SENT.fetch_add(1, Ordering::Relaxed);
            return (wparam * 2) as isize;
        }
        WM_KEYDOWN | WM_KEYUP => {
            let i = KEY_COUNT.fetch_add(1, Ordering::Relaxed);
            if let Some(slot) = KEYS.get(i) {
                slot.store(msg << 8 | (wparam as u32 & 0xff), Ordering::Relaxed);
            }
            return 0;
        }
        WM_LBUTTONDOWN => {
            CLICKED_AT.store(lparam as u32, Ordering::Relaxed);
            // SAFETY: our window and rectangle.
            unsafe { InvalidateRect(hwnd, &mark_rect(lparam as u32), 0) };
            return 0;
        }
        WM_LBUTTONUP => {
            RELEASED.store(1, Ordering::Relaxed);
            return 0;
        }
        WM_PAINT => {
            // SAFETY: plain calls with our paint structure.
            unsafe {
                let mut ps = PaintStruct {
                    hdc: core::ptr::null_mut(),
                    erase: 0,
                    paint: Rect::default(),
                    restore: 0,
                    inc_update: 0,
                    reserved: [0; 32],
                };
                let dc = BeginPaint(hwnd, &mut ps);
                let brush = CreateSolidBrush(RED.0);
                FillRect(dc, &ps.paint, brush);
                DeleteObject(brush);
                let at = CLICKED_AT.load(Ordering::Relaxed);
                if at != u32::MAX {
                    let magenta = CreateSolidBrush(MARK);
                    FillRect(dc, &mark_rect(at), magenta);
                    DeleteObject(magenta);
                }
                EndPaint(hwnd, &ps);
            }
            return 0;
        }
        _ => {}
    }
    // SAFETY: the arguments user32 gave us.
    unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
}

/// Handles the messages waiting.
fn pump() {
    let mut msg = [0u64; 6];
    // SAFETY: our message buffer.
    unsafe {
        while PeekMessageW(&mut msg, core::ptr::null_mut(), 0, 0, PM_REMOVE) != 0 {
            DispatchMessageW(&msg);
        }
    }
}

/// Pumps until `done` holds or `ms` pass (false then).
fn pump_until(ms: u32, done: impl Fn() -> bool) -> bool {
    for _ in 0..ms / 20 {
        pump();
        if done() {
            return true;
        }
        // SAFETY: a plain call (no handles: a 20 ms message wait).
        unsafe { MsgWaitForMultipleObjects(0, core::ptr::null(), 0, 20, QS_ALLINPUT) };
    }
    pump();
    done()
}

fn keys() -> ([u32; 16], usize) {
    let n = KEY_COUNT.load(Ordering::Relaxed).min(16);
    let mut k = [0u32; 16];
    for (slot, key) in k.iter_mut().zip(&KEYS).take(n) {
        *slot = key.load(Ordering::Relaxed);
    }
    (k, n)
}

/// The window child (`win ready go pumped clicked quit _`): see the module
/// comment.
/// `screen` (the sixth number, 1): no keys or clicks come (the parent
/// injects none: only a Test or Remote presenter's desktop takes injected
/// input), so none are expected.
fn child_window([ready, go, pumped, clicked, quit, screen]: [usize; 6]) -> u32 {
    let c = Checks::new(0x100, true);
    let run = || -> Result<(), u32> {
        let class = w::<32>(CLASS);
        let null = core::ptr::null_mut();
        // SAFETY: plain calls with our structures, names and inherited
        // handles throughout.
        unsafe {
            let instance = GetModuleHandleW(core::ptr::null());
            let wc = WndClassExW {
                size: core::mem::size_of::<WndClassExW>() as u32,
                style: 0,
                proc_: window_proc,
                class_extra: 0,
                window_extra: 0,
                instance,
                icon: null,
                cursor: null,
                background: null,
                menu_name: core::ptr::null(),
                class_name: class.as_ptr(),
                icon_small: null,
            };
            c.ok(RegisterClassExW(&wc) != 0, last_error())?;
            let hwnd = CreateWindowExW(
                0,
                class.as_ptr(),
                class.as_ptr(),
                WS_OVERLAPPEDWINDOW,
                100,
                100,
                400,
                300,
                null,
                null,
                instance,
                null,
            );
            c.ok(!hwnd.is_null(), last_error())?;
            ShowWindow(hwnd, SW_SHOW);
            UpdateWindow(hwnd);
            c.ok(SetTimer(hwnd, 1, 50, core::ptr::null()) == 1, last_error())?;
            c.ok(pump_until(10_000, || TICKS.load(Ordering::Relaxed) >= 3), 0)?;
            // `layers` (mode 3): the layer's green square over the red.
            let layered = screen == 3;
            if layered {
                c.eq(compose_square(hwnd, Some(GREEN)).into(), 0)?;
            }
            c.ok(SetEvent(ready as Handle) != 0, last_error())?;
            // Nothing is read until the parent says so (after the
            // handover): what comes meanwhile waits in the kernel.
            let span = if screen == 2 { HELPER_MS } else { 120_000 };
            c.eq(WaitForSingleObject(go as Handle, span).into(), 0)?;
            // After the handover: the same layer takes a new part.
            if layered {
                c.eq(compose_square(hwnd, Some(BLUE)).into(), 0)?;
            }
            let before = TICKS.load(Ordering::Relaxed);
            let arrived = || {
                SENT.load(Ordering::Relaxed) == 1
                    && POSTED.load(Ordering::Relaxed) == 1
                    && (matches!(screen, 1 | 2 | 4) || KEY_COUNT.load(Ordering::Relaxed) >= 2)
                    && TICKS.load(Ordering::Relaxed) >= before + 3
            };
            c.ok(pump_until(10_000, arrived), u64::from(SENT.load(Ordering::Relaxed)))?;
            c.eq(POSTED.load(Ordering::Relaxed).into(), 1)?;
            c.eq(POSTED_BAD.load(Ordering::Relaxed).into(), 0)?;
            if screen == 2 {
                // The helper's click, from the RDP client after the
                // handover; no keys.
                c.eq(KEY_COUNT.load(Ordering::Relaxed) as u64, 0)?;
                c.ok(SetEvent(pumped as Handle) != 0, last_error())?;
                c.ok(pump_until(180_000, || RELEASED.load(Ordering::Relaxed) == 1), 0)?;
                c.eq(CLICKED_AT.load(Ordering::Relaxed).into(), (CLICK.1 << 16 | CLICK.0).into())?;
                UpdateWindow(hwnd);
                pump();
                c.ok(SetEvent(clicked as Handle) != 0, last_error())?;
                c.eq(WaitForSingleObject(quit as Handle, 180_000).into(), 0)?;
                c.ok(DestroyWindow(hwnd) != 0, last_error())?;
                return Ok(());
            }
            if matches!(screen, 1 | 4) {
                c.eq(KEY_COUNT.load(Ordering::Relaxed) as u64, 0)?;
                c.ok(SetEvent(pumped as Handle) != 0, last_error())?;
                if screen == 4 {
                    // The host reads the screen after the handover too:
                    // the window stays until the host's key says it has,
                    // or the program, and QEMU with it, could end before
                    // the host's last picture is taken.
                    out(b"handover_desk_test: the window stays until the host's key\r\n");
                    c.ok(pump_until(60_000, || KEY_COUNT.load(Ordering::Relaxed) >= 1), 0)?;
                }
                c.eq(WaitForSingleObject(quit as Handle, 60_000).into(), 0)?;
                c.ok(DestroyWindow(hwnd) != 0, last_error())?;
                return Ok(());
            }
            let (k, n) = keys();
            c.eq(n as u64, 2)?;
            c.eq(k[0].into(), (WM_KEYDOWN << 8 | VK_B).into())?;
            c.eq(k[1].into(), (WM_KEYUP << 8 | VK_B).into())?;
            c.ok(SetEvent(pumped as Handle) != 0, last_error())?;
            // B's release (the kernel's to swallow), A down and up, a click.
            c.ok(
                pump_until(30_000, || RELEASED.load(Ordering::Relaxed) == 1),
                KEY_COUNT.load(Ordering::Relaxed) as u64,
            )?;
            let (k, n) = keys();
            c.eq(n as u64, 4)?;
            c.eq(k[2].into(), (WM_KEYDOWN << 8 | VK_A).into())?;
            c.eq(k[3].into(), (WM_KEYUP << 8 | VK_A).into())?;
            c.eq(CLICKED_AT.load(Ordering::Relaxed).into(), (CLICK.1 << 16 | CLICK.0).into())?;
            // The mark painted and shown before the parent looks; the
            // layer gone (`layers`).
            UpdateWindow(hwnd);
            pump();
            if layered {
                c.eq(compose_square(hwnd, None).into(), 0)?;
            }
            c.eq(POSTED.load(Ordering::Relaxed).into(), 1)?;
            c.ok(SetEvent(clicked as Handle) != 0, last_error())?;
            loop {
                let woke = MsgWaitForMultipleObjects(1, &(quit as Handle), 0, 60_000, QS_ALLINPUT);
                if woke == 1 {
                    pump();
                    continue;
                }
                c.eq(woke.into(), 0)?;
                break;
            }
            c.ok(DestroyWindow(hwnd) != 0, last_error())?;
        }
        Ok(())
    };
    run().err().unwrap_or(0)
}

/// The window the poster posts and sends to.
static TARGET: AtomicUsize = AtomicUsize::new(0);
static REPLY: AtomicUsize = AtomicUsize::new(0);

extern "system" fn sender(_: *mut c_void) -> u32 {
    // SAFETY: a plain call; the window's thread replies after the
    // handover.
    let r = unsafe { SendMessageW(TARGET.load(Ordering::Relaxed) as Hwnd, WM_APP + 2, 5, 0) };
    REPLY.store(r as usize, Ordering::Relaxed);
    0
}

/// The poster (`post posted _ _ _ _ _`): see the module comment.
fn child_poster([posted, helper, ..]: [usize; 6]) -> u32 {
    let c = Checks::new(0x180, true);
    let run = || -> Result<(), u32> {
        let class = w::<32>(CLASS);
        // SAFETY: plain calls with our names and handles.
        unsafe {
            let hwnd = FindWindowW(class.as_ptr(), core::ptr::null());
            c.ok(!hwnd.is_null(), last_error())?;
            TARGET.store(hwnd as usize, Ordering::Relaxed);
            c.ok(PostMessageW(hwnd, WM_APP + 1, 42, 7) != 0, last_error())?;
            let mut id = 0;
            let thread =
                CreateThread(core::ptr::null(), 0, sender, core::ptr::null_mut(), 0, &mut id);
            c.ok(!thread.is_null(), last_error())?;
            // The send is under way (it waits for the window's thread).
            Sleep(200);
            c.ok(SetEvent(posted as Handle) != 0, last_error())?;
            let span = if helper == 1 { HELPER_MS } else { 180_000 };
            c.eq(WaitForSingleObject(thread, span).into(), 0)?;
            c.eq(REPLY.load(Ordering::Relaxed) as u64, 10)?;
        }
        Ok(())
    };
    run().err().unwrap_or(0)
}

/// GalaRequestHandover (gala's test-only service 0x7f5a).
fn request_handover() -> u32 {
    let status: u32;
    // SAFETY: a system call with no arguments; the registers it may
    // change are declared.
    unsafe {
        core::arch::asm!(
            "syscall",
            inout("eax") 0x7f5au32 => status,
            inout("r10") 0usize => _,
            lateout("rcx") _,
            lateout("rdx") _,
            lateout("r8") _,
            lateout("r9") _,
            lateout("r11") _,
            options(nostack),
        );
    }
    status
}

/// GalaHandoverPause (gala's test-only service 0x7f5b): (status, the
/// kernel's generation, how long the last handover stopped the programs).
fn handover_pause() -> (u32, u64, u64) {
    let mut info = [0u64; 2];
    let status: u32;
    // SAFETY: a system call writing 16 bytes to `info`; the registers it
    // may change are declared.
    unsafe {
        core::arch::asm!(
            "syscall",
            inout("eax") 0x7f5bu32 => status,
            inout("r10") info.as_mut_ptr() => _,
            lateout("rcx") _,
            lateout("rdx") _,
            lateout("r8") _,
            lateout("r9") _,
            lateout("r11") _,
            options(nostack),
        );
    }
    (status, info[0], info[1])
}

/// The frame's pixel at (x, y).
fn pixel(c: &Checks, x: u32, y: u32) -> Result<u32, u32> {
    let mut p = [0u32; 1];
    let (st, fw, fh, _) = session_frame(SESSION, [x, y, 1, 1], &mut p);
    c.eq(st.into(), STATUS_SUCCESS.into())?;
    c.eq(u64::from(fw) << 32 | u64::from(fh), u64::from(WIDTH) << 32 | 800)?;
    Ok(p[0])
}

/// `layers`: waits until the layer's square shows `colour` (opaque
/// 0xAARRGGBB) over the window in the frame.
fn shows(c: &Checks, colour: u32) -> Result<(), u32> {
    let at = (CLIENT.0 + SQUARE.0 + SQUARE.2 / 2, CLIENT.1 + SQUARE.1 + SQUARE.3 / 2);
    for _ in 0..100 {
        if pixel(c, at.0, at.1)? == colour & 0x00ff_ffff {
            return Ok(());
        }
        // SAFETY: a plain call.
        unsafe { Sleep(50) };
    }
    c.eq(pixel(c, at.0, at.1)?.into(), (colour & 0x00ff_ffff).into())
}

/// FNV-1a over the frame's rows above the taskbar.
fn frame_sum(c: &Checks) -> Result<u64, u32> {
    let mut row = [0u32; WIDTH as usize];
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for y in 0..ROWS {
        let (st, ..) = session_frame(SESSION, [0, y, WIDTH, 1], &mut row);
        c.eq(st.into(), STATUS_SUCCESS.into())?;
        for p in row {
            for b in p.to_le_bytes() {
                h = (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3);
            }
        }
    }
    Ok(h)
}

/// Waits for `event` (a child's), failing with the child's exit code if
/// `process` ends first.
fn wait_for(c: &Checks, event: Handle, process: Handle, ms: u32) -> Result<(), u32> {
    // SAFETY: our handles.
    unsafe {
        let either = [event, process];
        let woke = WaitForMultipleObjects(2, either.as_ptr(), 0, ms);
        let mut code = 0;
        GetExitCodeProcess(process, &mut code);
        c.ok(woke == 0, if woke == 1 { code.into() } else { woke.into() })
    }
}

/// Waits for `process` to end with exit code 0.
fn ends_well(c: &Checks, process: Handle) -> Result<(), u32> {
    // SAFETY: our handle.
    unsafe {
        c.eq(WaitForSingleObject(process, 60_000).into(), 0)?;
        let mut code = 0;
        c.ok(GetExitCodeProcess(process, &mut code) != 0, last_error())?;
        c.eq(code.into(), 0)
    }
}

/// A point in the Command Prompt's window (conhost's, at (60, 60), 914 x
/// 578) clear of the window below it and of the text, and Campbell's
/// background there.
const PROMPT_AT: (u32, u32) = (900, 600);
const CAMPBELL: u32 = 0x000c_0c0c;

/// Whether the Command Prompt's window shows at PROMPT_AT, within `ms`.
fn prompt_shown(c: &Checks, shown: bool, ms: u32) -> Result<bool, u32> {
    for _ in 0..ms / 100 {
        if (pixel(c, PROMPT_AT.0, PROMPT_AT.1)? == CAMPBELL) == shown {
            return Ok(true);
        }
        // SAFETY: a plain call.
        unsafe { Sleep(100) };
    }
    Ok(false)
}

/// Types `text` (lower case letters, digits, space, `\`, `\n` for Enter)
/// on the desktop, as the keyboard would.
fn type_text(c: &Checks, text: &str) -> Result<(), u32> {
    const LETTERS: &[u8; 26] = &[
        0x1e, 0x30, 0x2e, 0x20, 0x12, 0x21, 0x22, 0x23, 0x17, 0x24, 0x25, 0x26, 0x32, 0x31, 0x18,
        0x19, 0x10, 0x13, 0x1f, 0x14, 0x16, 0x2f, 0x11, 0x2d, 0x15, 0x2c,
    ];
    for b in text.bytes() {
        let (vk, scan) = match b {
            b'a'..=b'z' => (u32::from(b - 32), u32::from(LETTERS[usize::from(b - b'a')])),
            b' ' => (0x20, 0x39),
            b'\\' => (0xdc, 0x2b),
            b'\n' => (0x0d, 0x1c),
            _ => return Err(0xee),
        };
        key(c, vk, scan, false)?;
        key(c, vk, scan, true)?;
        // SAFETY: a plain call: the console's host takes each key.
        unsafe { Sleep(30) };
    }
    Ok(())
}

/// The Command Prompt from the start menu, as a user starts it (the
/// Windows key, a click on its tile at (414, 242)); once its window shows,
/// a command typed in full (`cd \users`: its prompt `C:\users>` follows)
/// and one half typed (`cd \win`), left in the console's line across the
/// handover.
fn open_prompt(c: &Checks) -> Result<(), u32> {
    for up in [0, KEY_UP] {
        c.eq(
            session_input(SESSION, [INPUT_KEY, 0x5b, 0x5b, 1 | up]).into(),
            STATUS_SUCCESS.into(),
        )?;
    }
    // SAFETY: a plain call: time for the menu to open.
    unsafe { Sleep(1000) };
    for buttons in [0, 1, 0] {
        c.eq(session_input(SESSION, [INPUT_POINTER, 414, 242, buttons]).into(), 0)?;
    }
    c.ok(prompt_shown(c, true, 30_000)?, u64::from(pixel(c, PROMPT_AT.0, PROMPT_AT.1)?))?;
    out(b"handover_desk_test: Command Prompt open\r\n");
    type_text(c, "cd \\users\n")?;
    type_text(c, "cd \\win")?;
    out(b"handover_desk_test: typed before the handover\r\n");
    Ok(())
}

/// Whether the prompt's first text row (cmd's banner line until `cls`;
/// the prompt after it is on the second) shows any text: the band of the
/// console's client area (from (61, 93),
/// rows of 19 pixels) it is drawn in.
fn first_row_has_text(c: &Checks) -> Result<bool, u32> {
    let mut row = [0u32; 524];
    for y in 97..114 {
        let (st, ..) = session_frame(SESSION, [67, y, 524, 1], &mut row);
        c.eq(st.into(), STATUS_SUCCESS.into())?;
        if row.iter().any(|&p| p != CAMPBELL) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// After the handover: the Command Prompt still shows, with what it
/// showed; the half-typed command finished (`dows`, Enter: `C:\windows>`
/// follows), then `cls` (the window is cleared: its banner row empties,
/// which says cmd has run both) and `exit`.
fn finish_prompt(c: &Checks) -> Result<(), u32> {
    c.ok(prompt_shown(c, true, 5_000)?, u64::from(pixel(c, PROMPT_AT.0, PROMPT_AT.1)?))?;
    c.ok(first_row_has_text(c)?, 0)?;
    type_text(c, "dows\n")?;
    type_text(c, "cls\n")?;
    let mut cleared = false;
    for _ in 0..300 {
        if !first_row_has_text(c)? {
            cleared = true;
            break;
        }
        // SAFETY: a plain call.
        unsafe { Sleep(100) };
    }
    c.ok(cleared, 0)?;
    type_text(c, "exit\n")?;
    out(b"handover_desk_test: typed after the handover and seen in the window\r\n");
    Ok(())
}

/// Starts this program as a child (`word`, then `numbers`) in the console
/// session (SYSTEM's own token moved there): its process handle.
fn spawn(c: &Checks, word: &str, numbers: [usize; 6]) -> Result<Handle, u32> {
    let null = core::ptr::null_mut();
    // SAFETY: plain calls with our buffers and handles throughout.
    unsafe {
        let (mut own, mut token) = (null, null);
        c.ok(OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &mut own) != 0, last_error())?;
        c.ok(
            DuplicateTokenEx(
                own,
                TOKEN_ALL_ACCESS,
                core::ptr::null(),
                SECURITY_IMPERSONATION,
                TOKEN_PRIMARY,
                &mut token,
            ) != 0,
            last_error(),
        )?;
        let session = SESSION;
        c.ok(
            SetTokenInformation(token, TOKEN_SESSION_ID, (&raw const session).cast(), 4) != 0,
            last_error(),
        )?;
        let mut exe = [0u16; 260];
        let n = GetModuleFileNameW(null, exe.as_mut_ptr(), 260) as usize;
        c.ok(n > 0 && n < 200, 0)?;
        let mut line = [0u16; 400];
        line[0] = u16::from(b'"');
        line[1..=n].copy_from_slice(&exe[..n]);
        let mut at = n + 1;
        for ch in "\" ".encode_utf16().chain(word.encode_utf16()) {
            line[at] = ch;
            at += 1;
        }
        for v in numbers {
            line[at] = u16::from(b' ');
            at += 1;
            put_number(&mut line, &mut at, v);
        }
        // STARTUPINFOW: cb, then lpDesktop at 16.
        let desktop = w::<32>("winsta0\\default");
        let mut startup = [0usize; 13];
        startup[0] = 104;
        startup[2] = desktop.as_ptr() as usize;
        let mut info = [0usize; 3];
        let r = CreateProcessAsUserW(
            token,
            exe.as_ptr(),
            line.as_mut_ptr(),
            null,
            null,
            1,
            CREATE_NO_WINDOW,
            null,
            core::ptr::null(),
            startup.as_ptr().cast(),
            &mut info,
        );
        c.ok(r != 0, last_error())?;
        CloseHandle(token);
        CloseHandle(own);
        CloseHandle(info[1] as Handle);
        Ok(info[0] as Handle)
    }
}

fn key(c: &Checks, vk: u32, scan: u32, up: bool) -> Result<(), u32> {
    let flags = if up { KEY_UP } else { 0 };
    c.eq(session_input(SESSION, [INPUT_KEY, vk, scan, flags]).into(), STATUS_SUCCESS.into())
}

fn run() -> Result<bool, u32> {
    let c = Checks::new(0, false);
    // Not gala: skipped.
    let (st, _) = session_query(SESSION);
    if st == STATUS_INVALID_SYSTEM_SERVICE {
        return Ok(false);
    }
    c.eq(st.into(), STATUS_SUCCESS.into())?;
    let inherit = SecurityAttributes { length: 24, descriptor: core::ptr::null_mut(), inherit: 1 };
    // SAFETY: plain calls.
    let [ready, go, pumped, clicked, quit, posted] =
        unsafe { [(); 6].map(|_| CreateEventW(&inherit, 1, 0, core::ptr::null())) };
    c.ok(![ready, go, pumped, clicked, quit, posted].iter().any(|h| h.is_null()), last_error())?;
    let handles = [ready, go, pumped, clicked, quit, posted].map(|h| h as usize);
    // `console`: a Command Prompt over the window, typed at before and
    // after the handover; no keys or clicks for the window then (they
    // would go to the prompt), as with `screen`.
    let console = asked("console");
    let assist = asked("assist");
    let screen = asked("screen") || console || assist;
    let mut numbers = handles;
    let layers = asked("layers");
    // The window child's mode: 1 on the screen, 2 with a helper's click,
    // 3 with a composition layer, 4 on the screen the host reads after
    // the handover too (`screen`: kept until the host's key).
    numbers[5] = if assist {
        2
    } else if layers {
        3
    } else if asked("screen") {
        4
    } else {
        usize::from(screen)
    };
    let window = spawn(&c, "win", numbers)?;
    wait_for(&c, ready, window, 30_000)?;
    out(b"handover_desk_test: window shown\r\n");
    // The frame shows it (once composed). On the machine's screen
    // (`screen`) xtask's screen check reads the pixels instead.
    let red_at = (CLIENT.0 + 20, CLIENT.1 + 20);
    let before = if screen {
        0
    } else {
        let mut shown = false;
        for _ in 0..100 {
            if pixel(&c, red_at.0, red_at.1)? == RED.1 {
                shown = true;
                break;
            }
            // SAFETY: a plain call.
            unsafe { Sleep(50) };
        }
        c.ok(shown, u64::from(pixel(&c, red_at.0, red_at.1)?))?;
        if layers {
            shows(&c, GREEN)?;
            out(b"handover_desk_test: the composition layer shows over the window\r\n");
        }
        frame_sum(&c)?
    };
    if console {
        open_prompt(&c)?;
    }
    let poster = spawn(&c, "post", [handles[5], usize::from(assist), 0, 0, 0, 0])?;
    wait_for(&c, posted, poster, 30_000)?;
    out(b"handover_desk_test: message posted and sent\r\n");
    // B goes down on the desktop and stays down.
    if !screen {
        key(&c, VK_B, SCAN_B, false)?;
    }
    // SAFETY: a plain call: the desktop routes the key.
    unsafe { Sleep(200) };

    // `assist`: the helper connected and looking; the handover when
    // the client asks for it.
    let relay = if assist {
        let r = relay::start(&c)?;
        r.expect(&c, b"handover")?;
        out(b"handover_desk_test: the helper sees the desktop; handing over\r\n");
        Some(r)
    } else {
        None
    };
    let alt = if asked("altdesk") { Some(altdesk_made(&c)?) } else { None };
    let keys = if asked("registry") { Some(open_keys(&c)?) } else { None };
    let clip = if asked("clipboard") { Some(clipboard_set(&c)?) } else { None };
    c.eq(request_handover().into(), STATUS_SUCCESS.into())?;
    let refused = asked("refused");
    if refused {
        // The kernel stops the programs, finds the next one cannot read
        // the desktop and lets them go on: this sleep spans the attempt
        // (as handover_k32_test's does), then nothing has changed.
        // SAFETY: a plain call.
        unsafe { Sleep(5000) };
        let (st, generation, _) = handover_pause();
        c.eq(st.into(), STATUS_SUCCESS.into())?;
        c.eq(generation, 0)?;
        out(b"handover_desk_test: not handed over (refused)\r\n");
        // B was never released for it: the window gets B's release from
        // the keyboard, as it would without any handover.
        key(&c, VK_B, SCAN_B, true)?;
    } else {
        let mut done = false;
        for _ in 0..1200 {
            let (st, generation, _) = handover_pause();
            c.eq(st.into(), STATUS_SUCCESS.into())?;
            if generation >= 1 {
                done = true;
                break;
            }
            // SAFETY: a plain call.
            unsafe { Sleep(100) };
        }
        c.ok(done, 0)?;
        let (_, generation, pause) = handover_pause();
        say_number("handed over, generation", generation);
        say_number("the programs stopped for (ms)", pause);
    }
    if console {
        finish_prompt(&c)?;
    }
    if let Some(k) = keys {
        keys_came_across(&c, k)?;
    }
    if let Some(clip) = clip {
        clipboard_came_across(&c, clip)?;
    }
    if let Some(alt) = alt {
        altdesk_came_across(&c, alt)?;
    }
    if !screen {
        c.eq(u64::from(pixel(&c, red_at.0, red_at.1)?), RED.1.into())?;
        let after = frame_sum(&c)?;
        c.eq(after, before)?;
        out(b"handover_desk_test: the desktop looks the same\r\n");
    }

    // SAFETY: our event.
    c.ok(unsafe { SetEvent(go) } != 0, last_error())?;
    wait_for(&c, pumped, window, 30_000)?;
    out(b"handover_desk_test: messages, timer and held key came across\r\n");
    if layers {
        shows(&c, BLUE)?;
        out(b"handover_desk_test: the layer came across and takes new pictures\r\n");
    }
    ends_well(&c, poster)?;
    if let Some(r) = relay {
        assisted_after(&c, r, clicked, window)?;
    }
    if screen {
        // SAFETY: our event.
        c.ok(unsafe { SetEvent(quit) } != 0, last_error())?;
        ends_well(&c, window)?;
        return Ok(true);
    }
    // B's release (swallowed: the handover sent it), A, a click.
    if !refused {
        key(&c, VK_B, SCAN_B, true)?;
    }
    key(&c, VK_A, SCAN_A, false)?;
    key(&c, VK_A, SCAN_A, true)?;
    let at = (CLIENT.0 + CLICK.0, CLIENT.1 + CLICK.1);
    for buttons in [0, 1, 0] {
        c.eq(session_input(SESSION, [INPUT_POINTER, at.0, at.1, buttons]).into(), 0)?;
    }
    wait_for(&c, clicked, window, 30_000)?;
    // Above and left of the click: the pointer's arrow is drawn down and
    // right of its hot spot.
    let mark_at = (at.0 - 4, at.1 - 4);
    let mut marked = false;
    for _ in 0..100 {
        if pixel(&c, mark_at.0, mark_at.1)? == MARK {
            marked = true;
            break;
        }
        // SAFETY: a plain call.
        unsafe { Sleep(50) };
    }
    c.ok(marked, u64::from(pixel(&c, mark_at.0, mark_at.1)?))?;
    out(b"handover_desk_test: input after the handover reached the window\r\n");
    if layers {
        shows(&c, RED.1 | 0xff00_0000)?;
        out(b"handover_desk_test: the layer gone, the window's own picture shows again\r\n");
    }
    // SAFETY: our event.
    c.ok(unsafe { SetEvent(quit) } != 0, last_error())?;
    ends_well(&c, window)?;
    Ok(true)
}

/// `assist`, after the handover: the helper's view goes on. The client
/// is told; its click reaches the window (which marks it, then says so),
/// the client sees the mark in the frames it gets and says `bye`, and
/// disconnects, which ends the bridge (and, in rdpsrv, the assistance).
/// The ticket was used up by rdpsrv.
fn assisted_after(c: &Checks, r: relay::Relay, clicked: Handle, window: Handle) -> Result<(), u32> {
    r.say(c, b"handed over")?;
    wait_for(c, clicked, window, 180_000)?;
    out(b"handover_desk_test: the helper's click after the handover reached the window\r\n");
    r.say(c, b"clicked")?;
    r.expect(c, b"bye")?;
    r.finish(c)?;
    say_number("bytes relayed to the RDP server", relay::UP.load(Ordering::Relaxed) as u64);
    say_number("bytes relayed to the helper", relay::DOWN.load(Ordering::Relaxed) as u64);
    c.ok(!relay::ticket_left(), 0)?;
    out(b"handover_desk_test: the helper disconnected\r\n");
    Ok(())
}

/// GENERIC_ALL: every right, READ_CONTROL (GetUserObjectSecurity) included
/// (a maker gets what it asks for).
const GENERIC_ALL: u32 = 0x1000_0000;
/// What opening them again asks for: what their descriptors (inherited
/// from the stations', a logon session's) grant their maker's user.
const DESKTOP_LOOK: u32 = 0x0041; // DESKTOP_ENUMERATE | DESKTOP_READOBJECTS
const WINSTA_LOOK: u32 = 0x0002_0103; // READ_CONTROL | ENUMDESKTOPS | READATTRIBUTES | ENUMERATE
const UOI_NAME: i32 = 2;
/// OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION.
const OWNER_AND_DACL: u32 = 5;
const ALT_DESKTOP: &str = "handover-desk";
const ALT_STATION: &str = "GalaHandoverSta";
const SANDBOX: &str = "sandbox";
const ALT_CLASS: &str = "GalaHandoverAlt";

/// The window on `handover-desk`, and whether EnumDesktopWindows met it.
static ALT_HWND: AtomicUsize = AtomicUsize::new(0);
static ALT_FOUND: AtomicU32 = AtomicU32::new(0);

/// What `altdesk` holds across the handover.
struct Alt {
    /// The process's own station (the system's, its logon session's).
    own: Handle,
    desk: Handle,
    station: Handle,
    sandbox: Handle,
    /// The thread whose window is on `desk`, and what ends it.
    thread: Handle,
    quit: Handle,
    descriptor: [u8; 512],
    descriptor_len: usize,
}

/// The thread on `handover-desk` (its parameter: the desktop handle, the
/// ready and quit events): a window there, kept until quit.
extern "system" fn alt_window(param: *mut c_void) -> u32 {
    // SAFETY: the parent's array, alive while this thread runs.
    let [desk, ready, quit] = unsafe { *param.cast::<[usize; 3]>() };
    let class = w::<32>(ALT_CLASS);
    let null = core::ptr::null_mut();
    // SAFETY: plain calls with our structures and handles.
    unsafe {
        if SetThreadDesktop(desk as Handle) == 0 {
            return 1;
        }
        let instance = GetModuleHandleW(core::ptr::null());
        let wc = WndClassExW {
            size: core::mem::size_of::<WndClassExW>() as u32,
            style: 0,
            proc_: clip_proc,
            class_extra: 0,
            window_extra: 0,
            instance,
            icon: null,
            cursor: null,
            background: null,
            menu_name: core::ptr::null(),
            class_name: class.as_ptr(),
            icon_small: null,
        };
        if RegisterClassExW(&wc) == 0 {
            return 2;
        }
        let hwnd = CreateWindowExW(
            0,
            class.as_ptr(),
            class.as_ptr(),
            WS_OVERLAPPEDWINDOW,
            0,
            0,
            200,
            100,
            null,
            null,
            instance,
            null,
        );
        if hwnd.is_null() {
            return 3;
        }
        ALT_HWND.store(hwnd as usize, Ordering::Relaxed);
        SetEvent(ready as Handle);
        WaitForSingleObject(quit as Handle, 180_000);
        DestroyWindow(hwnd);
    }
    0
}

extern "system" fn alt_seen(hwnd: Hwnd, _: isize) -> Bool {
    if hwnd as usize == ALT_HWND.load(Ordering::Relaxed) {
        ALT_FOUND.store(1, Ordering::Relaxed);
    }
    1
}

/// `station`'s owner and DACL (GetUserObjectSecurity) into `out`: its
/// length.
fn descriptor_of(c: &Checks, station: Handle, out: &mut [u8; 512]) -> Result<usize, u32> {
    let mut needed = 0;
    // SAFETY: our buffer of its size and output.
    let ok = unsafe {
        GetUserObjectSecurity(station, &OWNER_AND_DACL, out.as_mut_ptr(), 512, &mut needed)
    };
    c.ok(ok != 0, last_error())?;
    c.ok(needed > 0 && needed <= 512, u64::from(needed))?;
    Ok(needed as usize)
}

/// `altdesk`, before the handover: its desktops, window station and the
/// window on `handover-desk` (see the module comment).
fn altdesk_made(c: &Checks) -> Result<Alt, u32> {
    use core::ptr::null;
    let (desk_name, station_name, sandbox_name) =
        (w::<16>(ALT_DESKTOP), w::<16>(ALT_STATION), w::<16>(SANDBOX));
    // SAFETY: plain calls with NUL-terminated names and our handles.
    unsafe {
        let own = GetProcessWindowStation();
        c.ok(!own.is_null(), last_error())?;
        let desk = CreateDesktopW(desk_name.as_ptr(), null(), null(), 0, GENERIC_ALL, null());
        c.ok(!desk.is_null(), last_error())?;
        let station = CreateWindowStationW(station_name.as_ptr(), 0, GENERIC_ALL, null());
        c.ok(!station.is_null(), last_error())?;
        // A desktop of the new station: made while it is the process's.
        c.ok(SetProcessWindowStation(station) != 0, last_error())?;
        let sandbox = CreateDesktopW(sandbox_name.as_ptr(), null(), null(), 0, GENERIC_ALL, null());
        c.ok(!sandbox.is_null(), last_error())?;
        c.ok(SetProcessWindowStation(own) != 0, last_error())?;
        let mut descriptor = [0u8; 512];
        let descriptor_len = descriptor_of(c, station, &mut descriptor)?;
        let inherit =
            SecurityAttributes { length: 24, descriptor: core::ptr::null_mut(), inherit: 0 };
        let [ready, quit] = [(); 2].map(|_| CreateEventW(&inherit, 1, 0, null()));
        c.ok(!ready.is_null() && !quit.is_null(), last_error())?;
        static PARAM: [AtomicUsize; 3] = [const { AtomicUsize::new(0) }; 3];
        for (slot, v) in PARAM.iter().zip([desk as usize, ready as usize, quit as usize]) {
            slot.store(v, Ordering::Relaxed);
        }
        let mut id = 0;
        let thread = CreateThread(null(), 0, alt_window, PARAM.as_ptr() as *mut c_void, 0, &mut id);
        c.ok(!thread.is_null(), last_error())?;
        wait_for(c, ready, thread, 30_000)?;
        CloseHandle(ready);
        out(b"handover_desk_test: desktops and a window station of its own made\r\n");
        Ok(Alt { own, desk, station, sandbox, thread, quit, descriptor, descriptor_len })
    }
}

/// `altdesk`, after the handover: they are all there (see the module
/// comment); then closed.
fn altdesk_came_across(c: &Checks, a: Alt) -> Result<(), u32> {
    let (desk_name, station_name, sandbox_name) =
        (w::<16>(ALT_DESKTOP), w::<16>(ALT_STATION), w::<16>(SANDBOX));
    // SAFETY: plain calls with NUL-terminated names, our buffers and
    // handles.
    unsafe {
        let desk = OpenDesktopW(desk_name.as_ptr(), 0, 0, DESKTOP_LOOK);
        c.ok(!desk.is_null(), last_error())?;
        EnumDesktopWindows(desk, alt_seen, 0);
        c.eq(ALT_FOUND.load(Ordering::Relaxed).into(), 1)?;
        c.ok(CloseDesktop(desk) != 0, last_error())?;
        let mut name = [0u16; 32];
        let mut needed = 0;
        c.ok(
            GetUserObjectInformationW(
                a.station,
                UOI_NAME,
                name.as_mut_ptr().cast(),
                64,
                &mut needed,
            ) != 0,
            last_error(),
        )?;
        c.ok(name[..ALT_STATION.len() + 1] == station_name[..ALT_STATION.len() + 1], 1)?;
        let station = OpenWindowStationW(station_name.as_ptr(), 0, WINSTA_LOOK);
        c.ok(!station.is_null(), last_error())?;
        let mut descriptor = [0u8; 512];
        let len = descriptor_of(c, station, &mut descriptor)?;
        c.eq(len as u64, a.descriptor_len as u64)?;
        c.ok(descriptor[..len] == a.descriptor[..len], 2)?;
        c.ok(SetProcessWindowStation(station) != 0, last_error())?;
        let sandbox = OpenDesktopW(sandbox_name.as_ptr(), 0, 0, DESKTOP_LOOK);
        c.ok(!sandbox.is_null(), last_error())?;
        c.ok(CloseDesktop(sandbox) != 0, last_error())?;
        c.ok(SetProcessWindowStation(a.own) != 0, last_error())?;
        out(b"handover_desk_test: its desktops and window station came across\r\n");
        c.ok(SetEvent(a.quit) != 0, last_error())?;
        c.eq(WaitForSingleObject(a.thread, 30_000).into(), 0)?;
        let mut code = 0;
        c.ok(GetExitCodeThread(a.thread, &mut code) != 0, last_error())?;
        c.eq(code.into(), 0)?;
        CloseHandle(a.thread);
        CloseHandle(a.quit);
        c.ok(CloseDesktop(a.desk) != 0, last_error())?;
        c.ok(CloseDesktop(a.sandbox) != 0, last_error())?;
        c.ok(CloseWindowStation(station) != 0, last_error())?;
        c.ok(CloseWindowStation(a.station) != 0, last_error())?;
    }
    Ok(())
}

/// HKEY_LOCAL_MACHINE, sign-extended as winreg.h's x64 value is.
const HKLM: usize = 0xffff_ffff_8000_0002;
const KEY_ALL_ACCESS: u32 = 0xf003f;
const KEY_READ: u32 = 0x20019;
const REG_OPTION_VOLATILE: u32 = 1;
const REG_CREATED_NEW_KEY: u32 = 1;
const REG_SZ: u32 = 1;
const REG_DWORD: u32 = 4;
const REG_NOTIFY_CHANGE_LAST_SET: u32 = 4;
const ERROR_KEY_DELETED: u64 = 1018;
const WAIT_TIMEOUT: u64 = 0x102;
/// The value kept across: "before" with its NUL, in UTF-16.
const KEPT: [u16; 7] = [98, 101, 102, 111, 114, 101, 0];

/// The keys `open_keys` leaves open across the handover.
struct Keys {
    /// HKLM\SOFTWARE\GalaHandover.
    key: usize,
    /// Its volatile subkey `Volatile`.
    volatile: usize,
    /// Its subkey `Doomed`, deleted while open.
    doomed: usize,
    /// HKLM\SOFTWARE\GalaHandover2, whose notification fired and then
    /// changed again with no request waiting.
    second: usize,
    /// The waiting notification's event (on `key`), and the second's.
    waiting: Handle,
    fired: Handle,
}

fn set_sz(key: usize, name: &str, value: &[u16]) -> i32 {
    let name = w::<16>(name);
    // SAFETY: our key, name and data.
    unsafe {
        RegSetValueExW(key, name.as_ptr(), 0, REG_SZ, value.as_ptr().cast(), 2 * value.len() as u32)
    }
}

fn set_dword(key: usize, name: &str, v: u32) -> i32 {
    let name = w::<16>(name);
    // SAFETY: our key, name and data.
    unsafe { RegSetValueExW(key, name.as_ptr(), 0, REG_DWORD, (&raw const v).cast(), 4) }
}

/// RegQueryValueExW of `name` into `data`: (error, type, length).
fn query(key: usize, name: &str, data: &mut [u8]) -> (i32, u32, u32) {
    let name = w::<16>(name);
    let (mut kind, mut len) = (0, data.len() as u32);
    // SAFETY: our key, name and buffer.
    let e = unsafe {
        RegQueryValueExW(
            key,
            name.as_ptr(),
            core::ptr::null_mut(),
            &mut kind,
            data.as_mut_ptr(),
            &mut len,
        )
    };
    (e, kind, len)
}

fn create_key(c: &Checks, at: usize, sub: &str, options: u32) -> Result<usize, u32> {
    let sub = w::<40>(sub);
    let (mut key, mut disposition) = (0, 0);
    // SAFETY: our names and out-parameters.
    let e = unsafe {
        RegCreateKeyExW(
            at,
            sub.as_ptr(),
            0,
            core::ptr::null(),
            options,
            KEY_ALL_ACCESS,
            core::ptr::null(),
            &mut key,
            &mut disposition,
        )
    };
    c.eq(e as u64, 0)?;
    c.eq(disposition.into(), REG_CREATED_NEW_KEY.into())?;
    Ok(key)
}

/// `registry`: the keys held across the handover (the module comment).
fn open_keys(c: &Checks) -> Result<Keys, u32> {
    let key = create_key(c, HKLM, "SOFTWARE\\GalaHandover", 0)?;
    c.eq(set_sz(key, "Kept", &KEPT) as u64, 0)?;
    let volatile = create_key(c, key, "Volatile", REG_OPTION_VOLATILE)?;
    c.eq(set_dword(volatile, "V", 7) as u64, 0)?;
    let doomed = create_key(c, key, "Doomed", 0)?;
    let name = w::<8>("Doomed");
    // SAFETY: our key and name.
    c.eq(unsafe { RegDeleteKeyW(key, name.as_ptr()) } as u64, 0)?;
    let mut b = [0u8; 16];
    c.eq(query(doomed, "", &mut b).0 as u64, ERROR_KEY_DELETED)?;
    let second = create_key(c, HKLM, "SOFTWARE\\GalaHandover2", 0)?;
    // SAFETY: plain calls with our keys and events.
    unsafe {
        let [waiting, fired] =
            [(); 2].map(|_| CreateEventW(core::ptr::null(), 1, 0, core::ptr::null()));
        c.ok(!waiting.is_null() && !fired.is_null(), last_error())?;
        let notify = |k, e| RegNotifyChangeKeyValue(k, 0, REG_NOTIFY_CHANGE_LAST_SET, e, 1);
        c.eq(notify(key, waiting) as u64, 0)?;
        c.eq(notify(second, fired) as u64, 0)?;
        c.eq(set_dword(second, "One", 1) as u64, 0)?;
        c.eq(WaitForSingleObject(fired, 5000).into(), 0)?;
        // A change with no request waiting: kept for the next one.
        c.eq(set_dword(second, "Two", 2) as u64, 0)?;
        c.eq(WaitForSingleObject(waiting, 0).into(), WAIT_TIMEOUT)?;
        out(b"handover_desk_test: registry keys open\r\n");
        Ok(Keys { key, volatile, doomed, second, waiting, fired })
    }
}

/// `registry` after the handover: the keys read as before, the waiting
/// notification fires at a change, the kept change completes a new
/// request at once.
fn keys_came_across(c: &Checks, k: Keys) -> Result<(), u32> {
    let mut b = [0u8; 32];
    let (e, kind, len) = query(k.key, "Kept", &mut b);
    c.eq(e as u64, 0)?;
    c.eq(kind.into(), REG_SZ.into())?;
    c.eq(len.into(), 14)?;
    c.ok(b[..14].chunks(2).zip(KEPT).all(|(p, u)| u16::from_le_bytes([p[0], p[1]]) == u), 0)?;
    let (e, kind, len) = query(k.volatile, "V", &mut b);
    c.eq(e as u64, 0)?;
    c.eq(u64::from(kind) << 32 | u64::from(len), u64::from(REG_DWORD) << 32 | 4)?;
    c.eq(u32::from_le_bytes([b[0], b[1], b[2], b[3]]).into(), 7)?;
    let sub = w::<40>("SOFTWARE\\GalaHandover\\Volatile");
    let mut by_name = 0;
    // SAFETY: our name and out-parameter.
    c.eq(unsafe { RegOpenKeyExW(HKLM, sub.as_ptr(), 0, KEY_READ, &mut by_name) } as u64, 0)?;
    c.eq(query(by_name, "V", &mut b).0 as u64, 0)?;
    c.eq(u32::from_le_bytes([b[0], b[1], b[2], b[3]]).into(), 7)?;
    c.eq(query(k.doomed, "", &mut b).0 as u64, ERROR_KEY_DELETED)?;
    // SAFETY: plain calls with our keys and events.
    unsafe {
        c.eq(WaitForSingleObject(k.waiting, 0).into(), WAIT_TIMEOUT)?;
        c.eq(set_dword(k.key, "After", 1) as u64, 0)?;
        c.eq(WaitForSingleObject(k.waiting, 5000).into(), 0)?;
        c.ok(reset_event(k.fired), last_error())?;
        let again = RegNotifyChangeKeyValue(k.second, 0, REG_NOTIFY_CHANGE_LAST_SET, k.fired, 1);
        c.eq(again as u64, 0)?;
        c.eq(WaitForSingleObject(k.fired, 0).into(), 0)?;
        for key in [by_name, k.doomed, k.volatile] {
            c.eq(RegCloseKey(key) as u64, 0)?;
        }
        let names = [w::<40>("Volatile")];
        c.eq(RegDeleteKeyW(k.key, names[0].as_ptr()) as u64, 0)?;
        c.eq(RegCloseKey(k.key) as u64, 0)?;
        c.eq(RegCloseKey(k.second) as u64, 0)?;
        for name in ["SOFTWARE\\GalaHandover", "SOFTWARE\\GalaHandover2"] {
            let name = w::<40>(name);
            c.eq(RegDeleteKeyW(HKLM, name.as_ptr()) as u64, 0)?;
        }
        CloseHandle(k.waiting);
        CloseHandle(k.fired);
    }
    out(b"handover_desk_test: the registry keys came across\r\n");
    Ok(())
}

fn reset_event(event: Handle) -> bool {
    // SAFETY: our event.
    unsafe { ResetEvent(event) != 0 }
}

fn main() -> u32 {
    if let Some((child, args)) = child_args() {
        return match child {
            Child::Window => child_window(args),
            Child::Poster => child_poster(args),
            Child::Clip => child_clip(args),
            Child::ClipGet => child_clipget(args),
        };
    }
    match run() {
        Ok(true) => {
            out(b"handover_desk_test: ok\r\n");
            0
        }
        Ok(false) => {
            out(b"handover_desk_test: skipped (the handover is gala's own)\r\n");
            0
        }
        Err(n) => n,
    }
}

ntrt::entry!(main);

/// ` (line L)` for the failing check's source line (`#[track_caller]` on
/// Checks' methods), as bytes and their length.
fn line_text(line: u32) -> ([u8; 18], usize) {
    let mut b = *b" (line 0000000000)";
    let mut digits = [0u8; 10];
    let (mut n, mut len) = (line, 0);
    loop {
        digits[len] = b'0' + (n % 10) as u8;
        len += 1;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    for i in 0..len {
        b[7 + i] = digits[len - 1 - i];
    }
    b[7 + len] = b')';
    (b, 8 + len)
}

const CLIP_CLASS: &str = "GalaHandoverClip";
const CF_TEXT: u32 = 1;
const CF_OEMTEXT: u32 = 7;
const CF_UNICODETEXT: u32 = 13;
const CF_LOCALE: u32 = 16;
const GMEM_MOVEABLE: u32 = 2;
const WM_CLIPBOARDUPDATE: u32 = 0x031d;
/// "gala handover" with its NUL.
const CLIP_TEXT: &str = "gala handover\0";
/// The registered format's bytes.
const CLIP_BYTES: [u8; 5] = [1, 2, 3, 4, 5];
const CLIP_FORMAT: &str = "GalaHandoverBytes";
/// What `clipget` puts there after the handover.
const CLIP_AFTER: &str = "after\0";

/// WM_CLIPBOARDUPDATE's count at the clipboard child's window.
static CLIP_UPDATES: AtomicU32 = AtomicU32::new(0);

extern "system" fn clip_proc(hwnd: Hwnd, msg: u32, wparam: usize, lparam: isize) -> isize {
    if msg == WM_CLIPBOARDUPDATE {
        CLIP_UPDATES.fetch_add(1, Ordering::Relaxed);
        return 0;
    }
    // SAFETY: the default for the rest.
    unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
}

/// A movable HGLOBAL holding `bytes`.
fn global(c: &Checks, bytes: &[u8]) -> Result<Handle, u32> {
    // SAFETY: a fresh block of its size, written within it.
    unsafe {
        let mem = GlobalAlloc(GMEM_MOVEABLE, bytes.len());
        c.ok(!mem.is_null(), last_error())?;
        let at = GlobalLock(mem).cast::<u8>();
        c.ok(!at.is_null(), last_error())?;
        core::ptr::copy_nonoverlapping(bytes.as_ptr(), at, bytes.len());
        GlobalUnlock(mem);
        Ok(mem)
    }
}

/// `text` as UTF-16 bytes.
fn wide_bytes<const N: usize>(text: &str) -> ([u8; N], usize) {
    let mut out = [0u8; N];
    let mut n = 0;
    for u in text.encode_utf16() {
        out[n..n + 2].copy_from_slice(&u.to_le_bytes());
        n += 2;
    }
    (out, n)
}

/// Whether `format`'s data on the (open) clipboard begins with `want`.
fn data_is(c: &Checks, format: u32, want: &[u8]) -> Result<(), u32> {
    // SAFETY: the clipboard's handle, read within its size.
    unsafe {
        let mem = GetClipboardData(format);
        c.ok(!mem.is_null(), u64::from(format))?;
        c.ok(GlobalSize(mem) >= want.len(), GlobalSize(mem) as u64)?;
        let at = GlobalLock(mem).cast::<u8>();
        c.ok(!at.is_null(), last_error())?;
        let got = core::slice::from_raw_parts(at, want.len());
        let same = got == want;
        GlobalUnlock(mem);
        c.ok(same, u64::from(got[0]))
    }
}

/// Pumps the clipboard child's messages until `n` updates came.
fn clip_updates(n: u32, ms: u32) -> bool {
    pump_until(ms, || CLIP_UPDATES.load(Ordering::Relaxed) >= n)
}

/// The clipboard child (`clip set check checked _ _ _`): see the module
/// comment.
fn child_clip([set, check, checked, ..]: [usize; 6]) -> u32 {
    let c = Checks::new(0x200, true);
    let run = || -> Result<(), u32> {
        let class = w::<32>(CLIP_CLASS);
        let null = core::ptr::null_mut();
        // SAFETY: plain calls with our structures, names and inherited
        // handles throughout.
        unsafe {
            let instance = GetModuleHandleW(core::ptr::null());
            let wc = WndClassExW {
                size: core::mem::size_of::<WndClassExW>() as u32,
                style: 0,
                proc_: clip_proc,
                class_extra: 0,
                window_extra: 0,
                instance,
                icon: null,
                cursor: null,
                background: null,
                menu_name: core::ptr::null(),
                class_name: class.as_ptr(),
                icon_small: null,
            };
            c.ok(RegisterClassExW(&wc) != 0, last_error())?;
            // Hidden: nothing on the screen changes.
            let hwnd = CreateWindowExW(
                0,
                class.as_ptr(),
                class.as_ptr(),
                WS_OVERLAPPEDWINDOW,
                0,
                0,
                100,
                100,
                null,
                null,
                instance,
                null,
            );
            c.ok(!hwnd.is_null(), last_error())?;
            c.ok(AddClipboardFormatListener(hwnd) != 0, last_error())?;
            let name = w::<32>(CLIP_FORMAT);
            let mine = RegisterClipboardFormatW(name.as_ptr());
            c.ok(mine >= 0xc000, last_error())?;
            let (text, n) = wide_bytes::<64>(CLIP_TEXT);
            c.ok(OpenClipboard(hwnd) != 0, last_error())?;
            c.ok(EmptyClipboard() != 0, last_error())?;
            c.ok(!SetClipboardData(CF_UNICODETEXT, global(&c, &text[..n])?).is_null(), 1)?;
            c.ok(!SetClipboardData(mine, global(&c, &CLIP_BYTES)?).is_null(), 2)?;
            c.ok(CloseClipboard() != 0, last_error())?;
            c.ok(clip_updates(1, 10_000), 3)?;
            let before = GetClipboardSequenceNumber();
            c.ok(SetEvent(set as Handle) != 0, last_error())?;
            // Across the handover.
            c.eq(WaitForSingleObject(check as Handle, 180_000).into(), 0)?;
            c.eq(GetClipboardSequenceNumber().into(), before.into())?;
            c.eq(GetClipboardOwner() as u64, hwnd as u64)?;
            c.eq(CLIP_UPDATES.load(Ordering::Relaxed).into(), 1)?;
            c.ok(SetEvent(checked as Handle) != 0, last_error())?;
            // `clipget` puts its text there: the listener is told.
            c.ok(clip_updates(2, 30_000), u64::from(CLIP_UPDATES.load(Ordering::Relaxed)))?;
            c.ok(GetClipboardSequenceNumber() > before, u64::from(GetClipboardSequenceNumber()))?;
            c.ok(GetClipboardOwner() != hwnd, 4)?;
            c.ok(DestroyWindow(hwnd) != 0, last_error())?;
        }
        Ok(())
    };
    run().err().unwrap_or(0)
}

/// The reader after the handover (`clipget _ _ _ _ _ _`): see the module
/// comment.
fn child_clipget(_: [usize; 6]) -> u32 {
    let c = Checks::new(0x280, true);
    let run = || -> Result<(), u32> {
        let class = w::<32>(CLIP_CLASS);
        let name = w::<32>(CLIP_FORMAT);
        // SAFETY: plain calls with our names and buffers.
        unsafe {
            let owner = FindWindowW(class.as_ptr(), core::ptr::null());
            c.ok(!owner.is_null(), last_error())?;
            c.eq(GetClipboardOwner() as u64, owner as u64)?;
            // The format's number is the other process's: the name is
            // registered again here, and is asked for by its place.
            RegisterClipboardFormatW(name.as_ptr());
            c.ok(OpenClipboard(core::ptr::null_mut()) != 0, last_error())?;
            let mut formats = [0u32; 8];
            let mut n = 0;
            let mut f = EnumClipboardFormats(0);
            while f != 0 && n < formats.len() {
                formats[n] = f;
                n += 1;
                f = EnumClipboardFormats(f);
            }
            // The two set, then CF_LOCALE and the text formats made at
            // the close (Windows' order).
            c.eq(n as u64, 5)?;
            c.eq(formats[0].into(), CF_UNICODETEXT.into())?;
            c.ok(formats[1] >= 0xc000, u64::from(formats[1]))?;
            c.eq(formats[2].into(), CF_LOCALE.into())?;
            c.eq(formats[3].into(), CF_TEXT.into())?;
            c.eq(formats[4].into(), CF_OEMTEXT.into())?;
            let (text, len) = wide_bytes::<64>(CLIP_TEXT);
            data_is(&c, CF_UNICODETEXT, &text[..len])?;
            data_is(&c, formats[1], &CLIP_BYTES)?;
            data_is(&c, CF_TEXT, CLIP_TEXT.as_bytes())?;
            c.ok(CloseClipboard() != 0, last_error())?;
            // Text of its own: the first child's listener is told.
            let (after, len) = wide_bytes::<16>(CLIP_AFTER);
            c.ok(OpenClipboard(core::ptr::null_mut()) != 0, last_error())?;
            c.ok(EmptyClipboard() != 0, last_error())?;
            c.ok(!SetClipboardData(CF_UNICODETEXT, global(&c, &after[..len])?).is_null(), 1)?;
            c.ok(CloseClipboard() != 0, last_error())?;
        }
        Ok(())
    };
    run().err().unwrap_or(0)
}

/// `clipboard`, before the handover: the clipboard child sets its
/// clipboard (the events: set, check, checked). Its process handle and
/// events.
fn clipboard_set(c: &Checks) -> Result<(Handle, [Handle; 3]), u32> {
    let inherit = SecurityAttributes { length: 24, descriptor: core::ptr::null_mut(), inherit: 1 };
    // SAFETY: plain calls.
    let events = unsafe { [(); 3].map(|_| CreateEventW(&inherit, 1, 0, core::ptr::null())) };
    c.ok(!events.iter().any(|h| h.is_null()), last_error())?;
    let numbers = [events[0] as usize, events[1] as usize, events[2] as usize, 0, 0, 0];
    let child = spawn(c, "clip", numbers)?;
    wait_for(c, events[0], child, 30_000)?;
    out(b"handover_desk_test: the clipboard holds text and bytes\r\n");
    Ok((child, events))
}

/// `clipboard`, after the handover: the child finds its clipboard as it
/// was, a new process reads it, and the child's listener hears of the
/// new process's change.
fn clipboard_came_across(c: &Checks, (child, events): (Handle, [Handle; 3])) -> Result<(), u32> {
    // SAFETY: our event.
    c.ok(unsafe { SetEvent(events[1]) } != 0, last_error())?;
    wait_for(c, events[2], child, 30_000)?;
    let reader = spawn(c, "clipget", [0; 6])?;
    ends_well(c, reader)?;
    ends_well(c, child)?;
    out(b"handover_desk_test: the clipboard came across\r\n");
    Ok(())
}
