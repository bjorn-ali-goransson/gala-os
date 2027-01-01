//! `gala`: shasha (the graphical shell) and the machine from a terminal
//! (ROADMAP SD "CLI parity", ARCHITECTURE "The gala command"). Everything
//! shasha does with the mouse and keys is a named action of the kernel's
//! GalaDesktopAction (kernel/src/nt/action.rs); this program asks for
//! them.
//!
//! The commands are described once, in the library's table
//! (`gala::commands::COMMANDS`: words, arguments, category, effect): the
//! command line is parsed against it, `gala help` is made from it, and
//! `gala mcp` offers it as an MCP server's tools (`gala::mcp`), whose
//! calls run here through the same parser and code as a command line,
//! with the output kept instead of printed ([`capture`]). This file is
//! what each command does.
//!
//! The package commands (ROADMAP PK, ARCHITECTURE "Installing software")
//! install winget packages the way winget does: module `pkg` over the
//! `galapkg` library; installers not in the source's mirror are
//! downloaded over winhttp (module `fetch`: http and https, redirects
//! followed). gala.exe copied into WinGet\Links under a command's name is
//! that command's shim (`pkg::shim_main`).
//!
//! A window is its HWND (`0x20010`, as `gala windows` prints it) or its
//! title (whole, or a part only one window's title has; any case). The
//! exit codes are `gala::commands::EXIT_CODES`; for the window commands
//! 3 is "no graphical shell" (the server kernel or `profile=server`) and
//! 4 a failed action (the status is printed; "access denied" for a window
//! of a process of higher integrity level than gala's, as UIPI rules for
//! messages). `gala start` runs the program as gala's caller (a copy of
//! its token, as CreateProcess).

#![no_std]
#![no_main]

extern crate alloc;

// The process heap as Rust's allocator (galapkg uses `alloc`).
use gala_heap as _;

mod display;
mod fetch;
mod gaps;
mod linux;
mod pkg;
mod remote;
mod setup;
mod updater;
mod wlan;

use core::ffi::c_void;
use gala::commands::{Error, Id, Parsed};

type Bool = i32;
type Handle = *mut c_void;

#[link(name = "kernel32", kind = "raw-dylib")]
unsafe extern "system" {
    fn GetStdHandle(which: u32) -> Handle;
    fn WriteFile(h: Handle, buf: *const u8, len: u32, written: *mut u32, ov: *mut c_void) -> Bool;
    fn ExitProcess(code: u32) -> !;
    fn CloseHandle(h: Handle) -> Bool;
    fn GetCommandLineW() -> *const u16;
    fn OpenProcess(access: u32, inherit: Bool, id: u32) -> Handle;
    fn TerminateProcess(h: Handle, code: u32) -> Bool;
    fn WaitForSingleObject(h: Handle, ms: u32) -> u32;
    fn GetLastError() -> u32;
    fn GetCurrentProcessId() -> u32;
    fn Sleep(ms: u32);
    fn GetTickCount() -> u32;
    fn SetStdHandle(which: u32, h: Handle) -> Bool;
    fn ReadFile(h: Handle, buf: *mut u8, len: u32, read: *mut u32, ov: *mut c_void) -> Bool;
}

#[link(name = "ntdll", kind = "raw-dylib")]
unsafe extern "system" {
    fn GalaDesktopAction(
        request: *const u8,
        len: u32,
        out: *mut u8,
        out_len: u32,
        returned: *mut u32,
    ) -> u32;
    fn GalaSession(op: u64, session: u32, arg: u64, buffer: u64, length: u64) -> u32;
    fn NtQuerySystemInformation(class: u32, buf: *mut u8, len: u32, ret: *mut u32) -> u32;
    fn GalaTasks(op: u32, arg: usize, buffer: *mut u8, length: u32, returned: *mut u32) -> u32;
    fn GalaConsoleAttach(op: u32, pid: u32, flags: u32, out: *mut [u32; 2]) -> u32;
    fn NtOpenProcessToken(process: Handle, access: u32, token: *mut Handle) -> u32;
    fn NtAdjustPrivilegesToken(
        token: Handle,
        disable_all: u8,
        new: *const u32,
        length: u32,
        previous: *mut c_void,
        returned: *mut u32,
    ) -> u32;
}

#[allow(dead_code)]
#[link(name = "ntdll", kind = "raw-dylib")]
unsafe extern "C" {
    fn memcpy(dst: *mut u8, src: *const u8, n: usize) -> *mut u8;
    fn memmove(dst: *mut u8, src: *const u8, n: usize) -> *mut u8;
    fn strlen(s: *const u8) -> usize;
    fn __chkstk();
    fn memset(dst: *mut u8, value: i32, n: usize) -> *mut u8;
    fn memcmp(a: *const u8, b: *const u8, n: usize) -> i32;
}

#[unsafe(no_mangle)]
pub static _fltused: i32 = 0;

#[unsafe(no_mangle)]
pub extern "C" fn __CxxFrameHandler3() -> ! {
    // SAFETY: ends the process.
    unsafe { ExitProcess(0xdeac) }
}

const EXIT_USAGE: u32 = 1;
const EXIT_NOT_FOUND: u32 = 2;
const EXIT_NOT_SUPPORTED: u32 = 3;
const EXIT_FAILED: u32 = 4;
const EXIT_NEEDS_ADMIN: u32 = 6;

// GalaDesktopAction (kernel/src/nt/action.rs).
const REQUEST_VERSION: u32 = 1;
const REQUEST_HEADER: usize = 40;
const MAX_TEXT: usize = 520;
const ACTION_START: u32 = 1;
const ACTION_WINDOWS: u32 = 2;
const ACTION_ACTIVATE: u32 = 3;
const ACTION_MINIMIZE: u32 = 4;
const ACTION_MAXIMIZE: u32 = 5;
const ACTION_RESTORE: u32 = 6;
const ACTION_CLOSE: u32 = 7;
const ACTION_SNAP: u32 = 8;
const ACTION_MOVE: u32 = 9;
const ACTION_WALLPAPER: u32 = 10;
const ACTION_PROGRAMS: u32 = 11;
const ACTION_TRAY: u32 = 12;
const ACTION_TRAY_CLICK: u32 = 13;
const ACTION_LINUX_PROGRESS: u32 = 14;
const ACTION_INSTALL_PROGRESS: u32 = 15;
const ACTION_KIOSK: u32 = 21;
const KIOSK_STATE: i32 = 0;
const KIOSK_SET: i32 = 1;
const KIOSK_OFF: i32 = 2;
/// A notification-area icon's entry (kernel/src/nt/action.rs TRAY_ENTRY).
const TRAY_ENTRY: usize = 44 + 2 * 128;
const MAX_TRAY: usize = 64;
const LIST_HEADER: usize = 8;
const TITLE: usize = 128;
const WINDOW_ENTRY: usize = 40 + 2 * TITLE;
const PROGRAM_ENTRY: usize = 8 + 2 * 32 + 2 * 128;
const MAX_WINDOWS: usize = 64;

const STATUS_SUCCESS: u32 = 0;
const STATUS_BUFFER_TOO_SMALL: u32 = 0xc000_0023;
const STATUS_INVALID_HANDLE: u32 = 0xc000_0008;
const STATUS_OBJECT_NAME_NOT_FOUND: u32 = 0xc000_0034;
const STATUS_NOT_SUPPORTED: u32 = 0xc000_00bb;
const STATUS_ACCESS_DENIED: u32 = 0xc000_0022;
const STATUS_INFO_LENGTH_MISMATCH: u32 = 0xc000_0004;
const STATUS_INVALID_PARAMETER: u32 = 0xc000_000d;

// ---- Output ----------------------------------------------------------

/// A line being built (ASCII), written to stdout or stderr.
struct Line {
    b: [u8; 512],
    n: usize,
}

impl Line {
    fn new() -> Line {
        Line { b: [0; 512], n: 0 }
    }

    fn s(&mut self, text: &str) -> &mut Line {
        self.bytes(text.as_bytes())
    }

    fn bytes(&mut self, text: &[u8]) -> &mut Line {
        for &c in text {
            if self.n < self.b.len() {
                self.b[self.n] = c;
                self.n += 1;
            }
        }
        self
    }

    /// UTF-16 text, other than ASCII as '?'.
    fn w(&mut self, text: &[u16]) -> &mut Line {
        for &c in text {
            let c = if (0x20..0x7f).contains(&c) { c as u8 } else { b'?' };
            self.bytes(&[c]);
        }
        self
    }

    fn dec(&mut self, v: i64) -> &mut Line {
        let mut digits = [0u8; 20];
        let mut n = 0;
        let mut u = v.unsigned_abs();
        loop {
            digits[n] = b'0' + (u % 10) as u8;
            n += 1;
            u /= 10;
            if u == 0 {
                break;
            }
        }
        if v < 0 {
            self.bytes(b"-");
        }
        for i in (0..n).rev() {
            self.bytes(&[digits[i]]);
        }
        self
    }

    fn hex(&mut self, v: u64, width: usize) -> &mut Line {
        self.bytes(b"0x");
        let mut started = false;
        for i in (0..16).rev() {
            let d = ((v >> (4 * i)) & 0xf) as u8;
            if d != 0 || started || i < width {
                started = true;
                self.bytes(&[if d < 10 { b'0' + d } else { b'a' + d - 10 }]);
            }
        }
        self
    }

    /// Spaces up to column `col`.
    fn to(&mut self, col: usize) -> &mut Line {
        while self.n < col {
            self.bytes(b" ");
        }
        self.bytes(b" ")
    }

    fn print(&mut self) {
        self.bytes(b"\r\n");
        write_to(-11i32 as u32, &self.b[..self.n]);
        self.n = 0;
    }
}

/// Output kept instead of written: a command run for an MCP tool call
/// (`gala mcp`), whose standard output is the protocol's.
struct Capture {
    out: alloc::vec::Vec<u8>,
    err: alloc::vec::Vec<u8>,
}

/// The most a capture keeps of each stream (the tool's text is cut
/// shorter, and says so: `gala::mcp::MAX_OUTPUT`).
const CAPTURE_MAX: usize = 1024 * 1024;

static mut CAPTURE: Option<Capture> = None;

/// Starts keeping what the commands write (None: stops, and gives it).
fn capture(on: bool) -> Option<Capture> {
    // SAFETY: gala is single-threaded where it writes (winhttp's own
    // threads call no output function), and this is the only reference to
    // CAPTURE while it runs.
    let c = unsafe { &mut *core::ptr::addr_of_mut!(CAPTURE) };
    if on {
        *c = Some(Capture { out: alloc::vec::Vec::new(), err: alloc::vec::Vec::new() });
        None
    } else {
        c.take()
    }
}

fn write_to(which: u32, text: &[u8]) {
    // SAFETY: as in `capture`.
    if let Some(c) = unsafe { &mut *core::ptr::addr_of_mut!(CAPTURE) } {
        let into = if which == -12i32 as u32 { &mut c.err } else { &mut c.out };
        let room = CAPTURE_MAX.saturating_sub(into.len());
        into.extend_from_slice(&text[..text.len().min(room)]);
        return;
    }
    let mut written = 0;
    // SAFETY: valid buffer and output pointer.
    unsafe {
        WriteFile(
            GetStdHandle(which),
            text.as_ptr(),
            text.len() as u32,
            &mut written,
            core::ptr::null_mut(),
        )
    };
}

fn out(text: &str) {
    write_to(-11i32 as u32, text.as_bytes());
}

/// An error on stderr ("gala: ..."); the exit code.
fn fail(code: u32, parts: &[&str]) -> u32 {
    let mut l = Line::new();
    l.s("gala: ");
    for p in parts {
        l.s(p);
    }
    l.bytes(b"\r\n");
    write_to(-12i32 as u32, &l.b[..l.n]);
    code
}

/// A failed action's status: the exit code (and the message).
fn status_error(status: u32, what: &str) -> u32 {
    match status {
        STATUS_NOT_SUPPORTED => fail(
            EXIT_NOT_SUPPORTED,
            &["no graphical shell here (a server: windows cannot be ", what, ")"],
        ),
        STATUS_INVALID_HANDLE => fail(EXIT_NOT_FOUND, &["no such window on the screen"]),
        STATUS_OBJECT_NAME_NOT_FOUND => fail(EXIT_NOT_FOUND, &["not found: ", what]),
        STATUS_INVALID_PARAMETER => fail(EXIT_USAGE, &["not a valid request: ", what]),
        // UIPI: the window's process has a higher integrity level.
        STATUS_ACCESS_DENIED => fail(
            EXIT_FAILED,
            &["access denied (the window's program runs at a higher integrity level): not ", what],
        ),
        _ => {
            let mut l = Line::new();
            l.s("gala: ").s(what).s(" failed with status ").hex(u64::from(status), 8);
            l.bytes(b"\r\n");
            write_to(-12i32 as u32, &l.b[..l.n]);
            EXIT_FAILED
        }
    }
}

// ---- The command line ------------------------------------------------

const MAX_ARGS: usize = 16;
const MAX_CHARS: usize = 1024;

/// The arguments (CommandLineToArgvW's rules), UTF-16, back to back.
struct Args {
    chars: [u16; MAX_CHARS],
    len: usize,
    ends: [usize; MAX_ARGS],
    count: usize,
    /// More words or characters than fit: refused, never cut silently.
    overflow: bool,
}

impl Args {
    fn empty() -> Args {
        Args { chars: [0; MAX_CHARS], len: 0, ends: [0; MAX_ARGS], count: 0, overflow: false }
    }

    fn push(&mut self, c: u16) {
        if self.len < MAX_CHARS {
            self.chars[self.len] = c;
            self.len += 1;
        } else {
            self.overflow = true;
        }
    }

    /// `gala <words>`, as an MCP tool call gives them.
    fn from_words(words: &[alloc::string::String]) -> Args {
        let mut a = Args::empty();
        for w in core::iter::once("gala").chain(words.iter().map(|w| w.as_str())) {
            if a.count == MAX_ARGS {
                a.overflow = true;
                break;
            }
            for c in w.encode_utf16() {
                a.push(c);
            }
            a.ends[a.count] = a.len;
            a.count += 1;
        }
        a
    }

    /// The words as slices, for the parser.
    fn words(&self) -> alloc::vec::Vec<&[u16]> {
        (0..self.count).map(|i| self.get(i)).collect()
    }

    fn get(&self, i: usize) -> &[u16] {
        if i >= self.count {
            return &[];
        }
        let start = if i == 0 { 0 } else { self.ends[i - 1] };
        &self.chars[start..self.ends[i]]
    }

    fn is(&self, i: usize, word: &str) -> bool {
        eq_ignore_case(self.get(i), word)
    }
}

fn eq_ignore_case(a: &[u16], b: &str) -> bool {
    a.len() == b.len() && a.iter().zip(b.bytes()).all(|(&x, y)| lower(x) == u16::from(lower8(y)))
}

fn lower(c: u16) -> u16 {
    if (u16::from(b'A')..=u16::from(b'Z')).contains(&c) { c + 32 } else { c }
}

fn lower8(c: u8) -> u8 {
    c.to_ascii_lowercase()
}

fn args() -> Args {
    let mut a = Args::empty();
    // SAFETY: the process's NUL-terminated command line.
    let cmd = unsafe {
        let p = GetCommandLineW();
        let mut n = 0;
        while *p.add(n) != 0 {
            n += 1;
        }
        core::slice::from_raw_parts(p, n)
    };
    let (space, tab, quote, backslash) = (32u16, 9u16, 34u16, 92u16);
    let mut i = 0;
    // argv[0]: to the next space, or quoted.
    if cmd.first() == Some(&quote) {
        i = 1;
        while i < cmd.len() && cmd[i] != quote {
            a.push(cmd[i]);
            i += 1;
        }
        i += 1;
    } else {
        while i < cmd.len() && cmd[i] != space && cmd[i] != tab {
            a.push(cmd[i]);
            i += 1;
        }
    }
    a.ends[0] = a.len;
    a.count = 1;
    loop {
        while i < cmd.len() && (cmd[i] == space || cmd[i] == tab) {
            i += 1;
        }
        if i >= cmd.len() {
            return a;
        }
        if a.count == MAX_ARGS {
            a.overflow = true;
            return a;
        }
        let mut quoted = false;
        while i < cmd.len() && (quoted || (cmd[i] != space && cmd[i] != tab)) {
            if cmd[i] == backslash {
                let mut n = 0;
                while i < cmd.len() && cmd[i] == backslash {
                    n += 1;
                    i += 1;
                }
                if i < cmd.len() && cmd[i] == quote {
                    for _ in 0..n / 2 {
                        a.push(backslash);
                    }
                    if n % 2 == 1 {
                        a.push(quote);
                        i += 1;
                    }
                } else {
                    for _ in 0..n {
                        a.push(backslash);
                    }
                }
            } else if cmd[i] == quote {
                if quoted && i + 1 < cmd.len() && cmd[i + 1] == quote {
                    a.push(quote);
                    i += 2;
                } else {
                    quoted = !quoted;
                    i += 1;
                }
            } else {
                a.push(cmd[i]);
                i += 1;
            }
        }
        a.ends[a.count] = a.len;
        a.count += 1;
    }
}

/// A number: decimal (with a sign) or 0x hexadecimal.
fn number(s: &[u16]) -> Option<i64> {
    gala::commands::number(s)
}

// ---- GalaDesktopAction ------------------------------------------------

/// A request: the action, a window, four numbers, a text.
fn request(
    action: u32,
    hwnd: u64,
    numbers: [i32; 4],
    text: &[u16],
    out: &mut [u8],
) -> (u32, usize) {
    let mut b = [0u8; REQUEST_HEADER + 2 * MAX_TEXT];
    let len = text.len().min(MAX_TEXT);
    b[0..4].copy_from_slice(&REQUEST_VERSION.to_le_bytes());
    b[4..8].copy_from_slice(&action.to_le_bytes());
    b[8..16].copy_from_slice(&hwnd.to_le_bytes());
    for (i, v) in numbers.iter().enumerate() {
        b[16 + 4 * i..20 + 4 * i].copy_from_slice(&v.to_le_bytes());
    }
    b[32..36].copy_from_slice(&(len as u32).to_le_bytes());
    for (i, c) in text[..len].iter().enumerate() {
        b[REQUEST_HEADER + 2 * i..REQUEST_HEADER + 2 + 2 * i].copy_from_slice(&c.to_le_bytes());
    }
    let mut returned = 0u32;
    // SAFETY: our buffers, with their lengths.
    let status = unsafe {
        GalaDesktopAction(
            b.as_ptr(),
            (REQUEST_HEADER + 2 * len) as u32,
            out.as_mut_ptr(),
            out.len() as u32,
            &mut returned,
        )
    };
    (status, returned as usize)
}

/// A window as listed.
#[derive(Clone, Copy)]
struct Window {
    hwnd: u64,
    pid: u32,
    flags: u32,
    rect: [i32; 4],
    title: [u16; TITLE],
    title_len: usize,
}

impl Window {
    fn title(&self) -> &[u16] {
        &self.title[..self.title_len]
    }
}

fn u32_at(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

/// The taskbar's windows (at most MAX_WINDOWS); how many, or the status.
fn windows(list: &mut [Option<Window>; MAX_WINDOWS]) -> Result<usize, u32> {
    let mut b = [0u8; LIST_HEADER + MAX_WINDOWS * WINDOW_ENTRY];
    let (status, n) = request(ACTION_WINDOWS, 0, [0; 4], &[], &mut b);
    if status != STATUS_SUCCESS {
        return Err(status);
    }
    let count = ((n.saturating_sub(LIST_HEADER)) / WINDOW_ENTRY).min(MAX_WINDOWS);
    for (i, slot) in list.iter_mut().enumerate().take(count) {
        let e = &b[LIST_HEADER + i * WINDOW_ENTRY..];
        let mut w = Window {
            hwnd: u64::from(u32_at(e, 0)) | u64::from(u32_at(e, 4)) << 32,
            pid: u32_at(e, 8),
            flags: u32_at(e, 16),
            rect: [
                u32_at(e, 20) as i32,
                u32_at(e, 24) as i32,
                u32_at(e, 28) as i32,
                u32_at(e, 32) as i32,
            ],
            title: [0; TITLE],
            title_len: (u32_at(e, 36) as usize).min(TITLE),
        };
        for (k, c) in w.title.iter_mut().enumerate() {
            *c = u16::from_le_bytes([e[40 + 2 * k], e[41 + 2 * k]]);
        }
        *slot = Some(w);
    }
    Ok(count)
}

/// The window `name` names: an HWND, or a title (whole, or a part only
/// one title has; any case).
fn find_window(name: &[u16]) -> Result<u64, u32> {
    if let Some(hwnd) = number(name).filter(|&v| v > 0) {
        return Ok(hwnd as u64);
    }
    let mut list = [None; MAX_WINDOWS];
    let n = windows(&mut list).map_err(|s| status_error(s, "listed"))?;
    let same = |w: &Window| {
        w.title_len == name.len() && w.title().iter().zip(name).all(|(&a, &b)| lower(a) == lower(b))
    };
    let contains = |w: &Window| {
        name.len() <= w.title_len
            && w.title()
                .windows(name.len())
                .any(|part| part.iter().zip(name).all(|(&a, &b)| lower(a) == lower(b)))
    };
    let all = || list[..n].iter().flatten();
    if let Some(w) = all().find(|w| same(w)) {
        return Ok(w.hwnd);
    }
    let mut found = all().filter(|w| contains(w));
    match (found.next(), found.next()) {
        (Some(w), None) => Ok(w.hwnd),
        (Some(_), Some(_)) => {
            let mut l = Line::new();
            l.s("several windows have \"").w(name).s("\" in their title; name one by its HWND");
            Err(fail(EXIT_NOT_FOUND, &[core::str::from_utf8(&l.b[..l.n]).unwrap_or("")]))
        }
        _ => {
            let mut l = Line::new();
            l.s("no window titled \"").w(name).s("\"");
            Err(fail(EXIT_NOT_FOUND, &[core::str::from_utf8(&l.b[..l.n]).unwrap_or("")]))
        }
    }
}

/// Arguments `from..to` joined by spaces (a title given unquoted).
fn joined(a: &Args, from: usize, to: usize, buf: &mut [u16; 256]) -> usize {
    let mut n = 0;
    for i in from..to {
        if i > from && n < buf.len() {
            buf[n] = 32;
            n += 1;
        }
        for &c in a.get(i) {
            if n < buf.len() {
                buf[n] = c;
                n += 1;
            }
        }
    }
    n
}

/// A window action on the window named by the command's `window`.
fn window_action(a: &Args, p: &Parsed, action: u32, numbers: [i32; 4], what: &str) -> u32 {
    let Some((from, to)) = p.span("window") else {
        return fail(EXIT_USAGE, &["which window? (gala help)"]);
    };
    let mut name = [0u16; 256];
    let n = joined(a, from, to, &mut name);
    let hwnd = match find_window(&name[..n]) {
        Ok(h) => h,
        Err(code) => return code,
    };
    let (status, _) = request(action, hwnd, numbers, &[], &mut []);
    if status != STATUS_SUCCESS {
        return status_error(status, what);
    }
    0
}

// ---- Commands ----------------------------------------------------------

/// `gala start <program> [arguments]`.
fn start(a: &Args, p: &Parsed) -> u32 {
    let Some(first) = p.at("program") else {
        return fail(EXIT_USAGE, &["start what? (gala start <program> [arguments])"]);
    };
    // The program and its arguments, quoted again where they have spaces.
    let mut text = [0u16; MAX_TEXT];
    let mut n = 0;
    for i in first..a.count {
        let arg = a.get(i);
        let quote = arg.contains(&32) || arg.is_empty();
        let parts: [&[u16]; 4] = [
            if i > first { &[32] } else { &[] },
            if quote { &[34] } else { &[] },
            arg,
            if quote { &[34] } else { &[] },
        ];
        for p in parts {
            for &c in p {
                if n < text.len() {
                    text[n] = c;
                    n += 1;
                }
            }
        }
    }
    let mut b = [0u8; 8];
    let (status, got) = request(ACTION_START, 0, [0; 4], &text[..n], &mut b);
    if status == STATUS_OBJECT_NAME_NOT_FOUND {
        let mut l = Line::new();
        l.s("no program \"").w(a.get(first)).s("\"");
        return fail(EXIT_NOT_FOUND, &[core::str::from_utf8(&l.b[..l.n]).unwrap_or("")]);
    }
    if status != STATUS_SUCCESS || got < 8 {
        return status_error(status, "started");
    }
    let pid = u64::from_le_bytes(b);
    Line::new().s("started ").w(a.get(first)).s(" (pid ").dec(pid as i64).s(")").print();
    0
}

fn list_windows() -> u32 {
    let mut list = [None; MAX_WINDOWS];
    let n = match windows(&mut list) {
        Ok(n) => n,
        Err(s) => return status_error(s, "listed"),
    };
    Line::new()
        .s("HWND")
        .to(10)
        .s("PID")
        .to(17)
        .s("STATE")
        .to(37)
        .s("X")
        .to(43)
        .s("Y")
        .to(49)
        .s("WIDTH")
        .to(55)
        .s("HEIGHT")
        .to(62)
        .s("TITLE")
        .print();
    for w in list[..n].iter().flatten() {
        let mut l = Line::new();
        l.hex(w.hwnd, 5).to(10).dec(i64::from(w.pid)).to(17);
        let mut first = true;
        for (bit, name) in [(4, "active"), (1, "minimized"), (2, "maximized"), (8, "snapped")] {
            if w.flags & bit != 0 {
                if !first {
                    l.s(",");
                }
                l.s(name);
                first = false;
            }
        }
        if first {
            l.s("normal");
        }
        l.to(37).dec(i64::from(w.rect[0])).to(43).dec(i64::from(w.rect[1])).to(49);
        l.dec(i64::from(w.rect[2])).to(55).dec(i64::from(w.rect[3])).to(62).w(w.title()).print();
    }
    0
}

fn list_programs() -> u32 {
    let mut b = [0u8; LIST_HEADER + 16 * PROGRAM_ENTRY];
    let (status, n) = request(ACTION_PROGRAMS, 0, [0; 4], &[], &mut b);
    if status != STATUS_SUCCESS {
        return status_error(status, "listed");
    }
    let count = n.saturating_sub(LIST_HEADER) / PROGRAM_ENTRY;
    Line::new().s("NAME").to(20).s("PATH").print();
    for i in 0..count {
        let e = &b[LIST_HEADER + i * PROGRAM_ENTRY..];
        let (name_len, path_len) = (u32_at(e, 0) as usize, u32_at(e, 4) as usize);
        let mut l = Line::new();
        for k in 0..name_len.min(32) {
            l.bytes(&[e[8 + 2 * k]]);
        }
        l.to(20);
        for k in 0..path_len.min(128) {
            l.bytes(&[e[8 + 64 + 2 * k]]);
        }
        l.print();
    }
    0
}

/// `gala tray`: the notification area's icons.
fn list_tray() -> u32 {
    static mut BUF: [u8; LIST_HEADER + MAX_TRAY * TRAY_ENTRY] =
        [0; LIST_HEADER + MAX_TRAY * TRAY_ENTRY];
    // SAFETY: the only reference to BUF while this runs (one thread).
    let b = unsafe { &mut *core::ptr::addr_of_mut!(BUF) };
    let (status, n) = request(ACTION_TRAY, 0, [0; 4], &[], b);
    if status != STATUS_SUCCESS {
        return status_error(status, "listed");
    }
    let count = n.saturating_sub(LIST_HEADER) / TRAY_ENTRY;
    Line::new()
        .s("HWND")
        .to(10)
        .s("ID")
        .to(16)
        .s("PID")
        .to(23)
        .s("VERSION")
        .to(31)
        .s("X")
        .to(37)
        .s("Y")
        .to(43)
        .s("TIP")
        .print();
    for i in 0..count {
        let e = &b[LIST_HEADER + i * TRAY_ENTRY..];
        let hwnd = u64::from(u32_at(e, 0)) | u64::from(u32_at(e, 4)) << 32;
        let mut l = Line::new();
        l.hex(hwnd, 5).to(10).dec(i64::from(u32_at(e, 8))).to(16);
        l.dec(i64::from(u32_at(e, 12))).to(23).dec(i64::from(u32_at(e, 16))).to(31);
        if u32_at(e, 20) & 1 != 0 {
            l.s("hidden").to(43);
        } else {
            l.dec(i64::from(u32_at(e, 24) as i32)).to(37).dec(i64::from(u32_at(e, 28) as i32));
            l.to(43);
        }
        let len = (u32_at(e, 40) as usize).min(128);
        let mut tip = [0u16; 128];
        for (k, c) in tip.iter_mut().enumerate().take(len) {
            *c = u16::from_le_bytes([e[44 + 2 * k], e[45 + 2 * k]]);
        }
        l.w(&tip[..len]).print();
    }
    0
}

/// `gala tray click <hwnd> <id> [right]`.
fn tray_click(a: &Args, p: &Parsed) -> u32 {
    let value = |name| p.at(name).and_then(|i| number(a.get(i)));
    let (Some(hwnd), Some(id)) = (value("hwnd"), value("id")) else {
        return fail(EXIT_USAGE, &["gala tray click <hwnd> <id> [right]"]);
    };
    let button = i32::from(p.has("button"));
    let (status, _) =
        request(ACTION_TRAY_CLICK, hwnd as u64, [id as i32, button, 0, 0], &[], &mut []);
    if status == STATUS_OBJECT_NAME_NOT_FOUND {
        return fail(EXIT_NOT_FOUND, &["no such icon in the notification area"]);
    }
    if status != STATUS_SUCCESS {
        return status_error(status, "clicked");
    }
    0
}

/// A process from SystemProcessInformation: (pid, parent, threads, name).
fn for_each_process(mut f: impl FnMut(u32, u32, u32, &[u16])) -> Result<(), u32> {
    // A 256 KiB buffer from the stack would be large; the process heap is
    // not linked: a static one (this program is single-threaded).
    static mut BUF: [u8; 256 * 1024] = [0; 256 * 1024];
    // SAFETY: the only reference to BUF while this runs (one thread).
    let buf = unsafe { &mut *core::ptr::addr_of_mut!(BUF) };
    let mut ret = 0u32;
    // SAFETY: our buffer with its length.
    let status =
        unsafe { NtQuerySystemInformation(5, buf.as_mut_ptr(), buf.len() as u32, &mut ret) };
    if status == STATUS_INFO_LENGTH_MISMATCH {
        return Err(fail(EXIT_FAILED, &["too many processes to list"]));
    }
    if status != STATUS_SUCCESS {
        return Err(status_error(status, "listed"));
    }
    let mut at = 0usize;
    loop {
        let e = &buf[at..];
        let threads = u32_at(e, 4);
        let name_len = usize::from(u16::from_le_bytes([e[0x38], e[0x39]])) / 2;
        let name_ptr = u64::from(u32_at(e, 0x40)) | u64::from(u32_at(e, 0x44)) << 32;
        let pid = u32_at(e, 0x50);
        let parent = u32_at(e, 0x58);
        let name: &[u16] = if name_ptr == 0 || name_len == 0 {
            &[]
        } else {
            // SAFETY: ImageName.Buffer points into our buffer (the kernel
            // wrote it so), name_len units long.
            unsafe { core::slice::from_raw_parts(name_ptr as *const u16, name_len) }
        };
        f(pid, parent, threads, name);
        let next = u32_at(e, 0) as usize;
        if next == 0 || at + next >= buf.len() {
            return Ok(());
        }
        at += next;
    }
}

/// Every process of both personalities (GalaTasks op 0: ARCHITECTURE
/// "The task manager"), or the error code once said.
fn all_processes() -> Result<alloc::vec::Vec<taskmgr::Proc>, u32> {
    let mut size = 64 * 1024;
    loop {
        let mut buf = alloc::vec![0u8; size];
        let mut needed = 0u32;
        // SAFETY: a buffer of its stated size and an out pointer.
        let status = unsafe { GalaTasks(0, 0, buf.as_mut_ptr(), size as u32, &mut needed) };
        if status == STATUS_BUFFER_TOO_SMALL && (needed as usize) >= size {
            size = needed as usize + 4096;
            continue;
        }
        if status != STATUS_SUCCESS {
            return Err(status_error(status, "listed"));
        }
        buf.truncate(needed as usize);
        return taskmgr::parse_processes(&buf)
            .map(|(_, _, p)| p)
            .ok_or_else(|| fail(EXIT_FAILED, &["the kernel's process list has another layout"]));
    }
}

/// The columns `gala ps --copy` writes, which are the ones its table has.
const PS_COLUMNS: &[taskmgr::Column] = &[
    taskmgr::Column::Pid,
    taskmgr::Column::Name,
    taskmgr::Column::Threads,
    taskmgr::Column::Platform,
    taskmgr::Column::CpuTime,
    taskmgr::Column::Memory,
    taskmgr::Column::CommandLine,
];

/// `gala ps [--copy]`: every process, Windows and Linux (a WSL
/// distribution's named after its platform), as Task Manager's Details
/// view lists them; `--copy` prints the view's text instead of the
/// table (the same text its Copy button puts on the clipboard).
fn ps(copy: bool) -> u32 {
    let procs = match all_processes() {
        Ok(p) => p,
        Err(code) => return code,
    };
    if copy {
        let columns: alloc::vec::Vec<(&str, &str)> =
            PS_COLUMNS.iter().map(|c| (c.title(), "")).collect();
        let cells: alloc::vec::Vec<alloc::vec::Vec<alloc::string::String>> = procs
            .iter()
            .map(|p| PS_COLUMNS.iter().map(|&c| taskmgr::cell(p, 0, c, false)).collect())
            .collect();
        let sort_text = taskmgr::sort_text("(the kernel's order)", false);
        let head = taskmgr::CopyHead {
            view: "Details",
            build: &build_string(),
            at_ns: 0,
            span_ns: 0,
            sort: &sort_text,
            filter: "",
            selected_only: false,
        };
        print_text(&taskmgr::copy_text(&head, &columns, &cells));
        return 0;
    }
    Line::new()
        .s("PID")
        .to(7)
        .s("PARENT")
        .to(15)
        .s("THREADS")
        .to(24)
        .s("PLATFORM")
        .to(42)
        .s("NAME")
        .print();
    for p in &procs {
        let mut l = Line::new();
        l.dec(p.pid as i64).to(7).dec(p.parent as i64).to(15).dec(i64::from(p.threads)).to(24);
        l.s(&taskmgr::cell(p, 0, taskmgr::Column::Platform, false)).s(" ").to(42);
        l.s(if p.image.is_empty() { "?" } else { &p.image });
        l.print();
    }
    0
}

/// Every thread with its scheduling statistics (GalaTasks op 4:
/// ARCHITECTURE "The task manager", Statistics), or the error code once
/// said.
fn all_threads() -> Result<alloc::vec::Vec<taskmgr::Thread>, u32> {
    let mut size = 256 * 1024;
    loop {
        let mut buf = alloc::vec![0u8; size];
        let mut needed = 0u32;
        // SAFETY: a buffer of its stated size and an out pointer.
        let status = unsafe { GalaTasks(4, 0, buf.as_mut_ptr(), size as u32, &mut needed) };
        if status == STATUS_BUFFER_TOO_SMALL && (needed as usize) >= size {
            size = needed as usize + 4096;
            continue;
        }
        if status != STATUS_SUCCESS {
            return Err(status_error(status, "listed"));
        }
        buf.truncate(needed as usize);
        return taskmgr::parse_threads(&buf)
            .map(|(_, _, t)| t)
            .ok_or_else(|| fail(EXIT_FAILED, &["the kernel's thread list has another layout"]));
    }
}

/// `gala gpu`: the kernel's GPU report (GalaTasks op 5), as it is.
fn gpu() -> u32 {
    let mut buf = alloc::vec![0u8; 64 * 1024];
    let mut needed = 0u32;
    // SAFETY: a buffer of its stated size and an out pointer.
    let status = unsafe { GalaTasks(5, 0, buf.as_mut_ptr(), buf.len() as u32, &mut needed) };
    if status != STATUS_SUCCESS {
        return status_error(status, "read");
    }
    buf.truncate(needed as usize);
    out(&alloc::string::String::from_utf8_lossy(&buf));
    0
}

/// The kernel's build, from the load answer's header (`nt::tasks`:
/// PERF_BUILD); empty when the answer cannot be read.
fn build_string() -> alloc::string::String {
    let mut buf = alloc::vec![0u8; 4096];
    let mut needed = 0u32;
    // SAFETY: a buffer of its stated size and an out pointer.
    let status = unsafe { GalaTasks(1, 0, buf.as_mut_ptr(), buf.len() as u32, &mut needed) };
    if status != STATUS_SUCCESS {
        return alloc::string::String::new();
    }
    let bytes = buf.get(88..120).unwrap_or(&[]);
    let n = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    alloc::string::String::from_utf8_lossy(&bytes[..n]).into_owned()
}

/// How many processors the load answer says there are (1 when it cannot
/// be read: a CPU share is then of one processor, not of none).
fn processors() -> u32 {
    let mut buf = alloc::vec![0u8; 4096];
    let mut needed = 0u32;
    // SAFETY: a buffer of its stated size and an out pointer.
    let status = unsafe { GalaTasks(1, 0, buf.as_mut_ptr(), buf.len() as u32, &mut needed) };
    if status != STATUS_SUCCESS {
        return 1;
    }
    taskmgr::parse_perf(&buf).map_or(1, |p| p.cpus.len().max(1) as u32)
}

/// How long `gala stats` watches before it says anything: the window its
/// numbers cover (Task Manager's shortest).
const STATS_WINDOW_MS: u32 = 1000;
/// How many threads it lists.
const STATS_ROWS: usize = 15;

/// The columns `gala stats` shows, which are the Statistics view's
/// without the ones a terminal has no room for.
const STATS_COLUMNS: &[taskmgr::StatColumn] = &[
    taskmgr::StatColumn::Thread,
    taskmgr::StatColumn::Pid,
    taskmgr::StatColumn::Cpu,
    taskmgr::StatColumn::Switches,
    taskmgr::StatColumn::LatencyP50,
    taskmgr::StatColumn::LatencyP99,
    taskmgr::StatColumn::BlockedP50,
    taskmgr::StatColumn::BlockedP99,
    taskmgr::StatColumn::Wait,
    taskmgr::StatColumn::Waiting,
    taskmgr::StatColumn::Site,
];

/// `gala stats [--copy]`: the busiest threads over a one-second window
/// with their percentiles and what they wait on, as Task Manager's
/// Statistics view shows them; `--copy` prints the view's text instead
/// of the table (the same text its Copy button puts on the clipboard),
/// ready to paste to a person or an agent.
fn stats(copy: bool) -> u32 {
    let cpus = processors();
    let mut samples = taskmgr::Stats::default();
    // Two samples a window apart: the kernel's counters are cumulative,
    // so the window is the difference between them.
    for step in 0..2 {
        let threads = match all_threads() {
            Ok(t) => t,
            Err(code) => return code,
        };
        // The monotonic time the threads were read at is the answer's
        // own (op 4's header), which `all_threads` drops; a tick count
        // in nanoseconds is the same span and needs no second call.
        // SAFETY: a plain call.
        let now_ns = u64::from(unsafe { GetTickCount() }) * 1_000_000;
        samples.update(now_ns, threads);
        if step == 0 {
            // SAFETY: a plain call.
            unsafe { Sleep(STATS_WINDOW_MS) };
        }
    }
    let window = taskmgr::Window::Second;
    let sort = taskmgr::StatSort::default();
    let rows = samples.rows(window, cpus, sort, "");
    let shown: alloc::vec::Vec<&taskmgr::StatRow> = rows.iter().take(STATS_ROWS).collect();
    if copy {
        let columns: alloc::vec::Vec<(&str, &str)> =
            STATS_COLUMNS.iter().map(|c| (c.title(), c.unit())).collect();
        let cells: alloc::vec::Vec<alloc::vec::Vec<alloc::string::String>> = shown
            .iter()
            .map(|r| STATS_COLUMNS.iter().map(|&c| taskmgr::stat_cell(r, c)).collect())
            .collect();
        let sort_text = taskmgr::sort_text(sort.column.title(), sort.descending);
        let head = taskmgr::CopyHead {
            view: "Statistics",
            build: &build_string(),
            at_ns: samples.now_ns(),
            span_ns: samples.span_ns(window),
            sort: &sort_text,
            filter: "",
            selected_only: false,
        };
        print_text(&taskmgr::copy_text(&head, &columns, &cells));
        print_waits(&samples, window, &rows, true);
        return 0;
    }
    let mut head = Line::new();
    head.s("THREAD").to(22).s("PID").to(29).s("CPU").to(36).s("SW/S").to(43);
    head.s("LAT50").to(52).s("LAT99").to(61).s("BLK50").to(70).s("BLK99").to(79);
    head.s("WAIT").to(87).s("WAITING").to(96).s("WHERE");
    head.print();
    for r in &shown {
        let mut l = Line::new();
        let cell = |c: taskmgr::StatColumn| taskmgr::stat_cell(r, c);
        l.s(&cell(taskmgr::StatColumn::Thread)).to(22);
        l.dec(r.pid as i64).to(29);
        l.s(&cell(taskmgr::StatColumn::Cpu)).to(36);
        l.dec(i64::from(r.switches)).to(43);
        l.s(&cell(taskmgr::StatColumn::LatencyP50)).to(52);
        l.s(&cell(taskmgr::StatColumn::LatencyP99)).to(61);
        l.s(&cell(taskmgr::StatColumn::BlockedP50)).to(70);
        l.s(&cell(taskmgr::StatColumn::BlockedP99)).to(79);
        l.s(taskmgr::wait_name(r.wait)).to(87);
        l.s(&cell(taskmgr::StatColumn::Waiting)).to(96);
        l.s(&r.site);
        l.print();
    }
    print_waits(&samples, window, &rows, false);
    0
}

/// The window's blocked time split by what was waited on, under the
/// list: as a table for `--copy`, else as lines.
fn print_waits(
    samples: &taskmgr::Stats,
    window: taskmgr::Window,
    rows: &[taskmgr::StatRow],
    copy: bool,
) {
    let waits = samples.waits(window, rows);
    if copy {
        print_text("\nWhere they wait (the window's blocked time):\n\n");
        print_text("| Wait | Blocked | Share (%) | Waiting now |\n| --- | --- | --- | --- |\n");
    } else {
        Line::new().print();
        Line::new().s("WHERE THEY WAIT").print();
    }
    for w in &waits {
        let mut l = Line::new();
        if copy {
            l.s("| ").s(taskmgr::wait_name(w.class)).s(" | ").s(&taskmgr::span(w.ns));
            l.s(" | ").s(&taskmgr::percent(w.share)).s(" | ").dec(i64::from(w.waiting)).s(" |");
        } else {
            l.s(taskmgr::wait_name(w.class)).to(10).s(&taskmgr::span(w.ns)).to(22);
            l.s(&taskmgr::percent(w.share)).to(30).dec(i64::from(w.waiting)).s(" waiting now");
        }
        l.print();
    }
    if waits.is_empty() {
        Line::new().s(if copy { "| - | - | - | 0 |" } else { "nothing waited" }).print();
    }
}

/// Text to standard output as it is (a Copy text is longer than a
/// `Line`'s buffer and carries its own newlines).
fn print_text(text: &str) {
    write_to(-11i32 as u32, text.as_bytes());
}

/// Ends Linux process `pid` as Task Manager does: SIGTERM, then SIGKILL
/// if it is still there after the grace time.
fn kill_linux(pid: u64) -> u32 {
    let alive = || all_processes().is_ok_and(|v| v.iter().any(|p| p.pid == pid));
    for sig in [15u32, 9] {
        // SAFETY: no buffers.
        let status = unsafe {
            GalaTasks(2, pid as usize, core::ptr::null_mut(), sig, core::ptr::null_mut())
        };
        if status != STATUS_SUCCESS {
            return status_error(status, "signalled");
        }
        for _ in 0..taskmgr::SIGTERM_GRACE_MS / 100 {
            if !alive() {
                Line::new().s("ended Linux process ").dec(pid as i64).print();
                return 0;
            }
            // SAFETY: a plain call.
            unsafe { Sleep(100) };
        }
    }
    fail(EXIT_FAILED, &["the Linux process did not end"])
}

/// Whether process image `name` is `want` (any case; ".exe" optional).
fn same_program(name: &[u16], want: &[u16]) -> bool {
    let eq = |a: &[u16], b: &[u16]| {
        a.len() == b.len() && a.iter().zip(b).all(|(&x, &y)| lower(x) == lower(y))
    };
    if eq(name, want) {
        return true;
    }
    name.len() == want.len() + 4
        && eq(&name[..want.len()], want)
        && eq(&name[want.len()..], &[46, 101, 120, 101])
}

/// `gala kill <pid|name>`.
/// Enables SeDebugPrivilege in this process's token if the token holds
/// it ("Enabling and Disabling Privileges"); a token without it is left
/// as it is (STATUS_NOT_ALL_ASSIGNED), and opens what its DACLs allow.
fn enable_debug_privilege() {
    const TOKEN_ADJUST_PRIVILEGES: u32 = 0x0020;
    const SE_DEBUG_PRIVILEGE: u32 = 20;
    const SE_PRIVILEGE_ENABLED: u32 = 2;
    let mut token: Handle = core::ptr::null_mut();
    // SAFETY: our own process's pseudo handle, our TOKEN_PRIVILEGES; the
    // token handle is closed.
    unsafe {
        if NtOpenProcessToken(-1isize as Handle, TOKEN_ADJUST_PRIVILEGES, &mut token) != 0 {
            return;
        }
        let enable = [1u32, SE_DEBUG_PRIVILEGE, 0, SE_PRIVILEGE_ENABLED];
        NtAdjustPrivilegesToken(
            token,
            0,
            enable.as_ptr(),
            0,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
        );
        CloseHandle(token);
    }
}

fn kill(a: &Args, p: &Parsed) -> u32 {
    let Some(at) = p.at("target") else {
        return fail(EXIT_USAGE, &["kill what? (gala kill <pid|name>)"]);
    };
    let target = a.get(at);
    // SAFETY: a plain call.
    let me = unsafe { GetCurrentProcessId() };
    let mut pids = [0u32; 64];
    let mut n = 0;
    match number(target) {
        Some(pid)
            if all_processes()
                .is_ok_and(|v| v.iter().any(|p| p.pid == pid as u64 && p.is_linux())) =>
        {
            return kill_linux(pid as u64);
        }
        Some(pid) if pid > 0 && pid <= i64::from(u32::MAX) => {
            pids[0] = pid as u32;
            n = 1;
        }
        _ => {
            let result = for_each_process(|pid, _, _, name| {
                if pid != me && pid != 0 && n < pids.len() && same_program(name, target) {
                    pids[n] = pid;
                    n += 1;
                }
            });
            if let Err(code) = result {
                return code;
            }
            if n == 0 {
                let mut l = Line::new();
                l.s("no process named \"").w(target).s("\"");
                return fail(EXIT_NOT_FOUND, &[core::str::from_utf8(&l.b[..l.n]).unwrap_or("")]);
            }
        }
    }
    // Another user's process opens only with SeDebugPrivilege enabled
    // (an administrator's elevated token holds it, disabled), as Windows'
    // own tools enable it to end any process.
    enable_debug_privilege();
    let mut code = 0;
    for &pid in &pids[..n] {
        // SAFETY: plain calls; the handle is closed.
        unsafe {
            // PROCESS_TERMINATE | SYNCHRONIZE: it is ended and waited for,
            // so `gala kill` returns once the process is gone
            // (TerminateProcess itself does not wait).
            let h = OpenProcess(0x0010_0001, 0, pid);
            if h.is_null() {
                let error = GetLastError();
                let mut l = Line::new();
                l.s("cannot open process ").dec(i64::from(pid));
                if error == 87 {
                    l.s(": there is none");
                    code = EXIT_NOT_FOUND;
                } else {
                    l.s(": error ").dec(i64::from(error));
                    code = EXIT_FAILED;
                }
                fail(code, &[core::str::from_utf8(&l.b[..l.n]).unwrap_or("")]);
                continue;
            }
            if TerminateProcess(h, 1) == 0 {
                let mut l = Line::new();
                l.s("cannot end process ")
                    .dec(i64::from(pid))
                    .s(": error ")
                    .dec(i64::from(GetLastError()));
                code = fail(EXIT_FAILED, &[core::str::from_utf8(&l.b[..l.n]).unwrap_or("")]);
            } else {
                WaitForSingleObject(h, 10_000);
                Line::new().s("ended process ").dec(i64::from(pid)).print();
            }
            CloseHandle(h);
        }
    }
    code
}

/// GalaSession's SESSION_PRESENT and its Console presenter
/// (kernel/src/nt/session_calls.rs).
const SESSION_PRESENT: u64 = 1;
const PRESENTER_CONSOLE: u64 = 1;
const STATUS_NOT_FOUND: u32 = 0xc000_0225;
const STATUS_PRIVILEGE_NOT_HELD: u32 = 0xc000_0061;

/// `gala attach <session>`: the console switch (fast user switching;
/// ARCHITECTURE "Presenters (B3a)"): the screen shows that session's
/// desktop and the keyboard and mouse go to it; the session it showed
/// keeps its windows, shown by nothing. Needs SeTcbPrivilege (SYSTEM)
/// until RS B4's session manager checks who may attach where.
fn attach(a: &Args, p: &Parsed) -> u32 {
    let id =
        match p.at("session").and_then(|i| number(a.get(i))).and_then(|n| u32::try_from(n).ok()) {
            Some(id) => id,
            None => return fail(EXIT_USAGE, &["which session? (gala attach <session number>)"]),
        };
    let mut name = Line::new();
    name.s("session ").dec(i64::from(id));
    let name = core::str::from_utf8(&name.b[..name.n]).unwrap_or("the session");
    // SAFETY: no buffers (SESSION_PRESENT of the Console takes none).
    let status = unsafe { GalaSession(SESSION_PRESENT, id, PRESENTER_CONSOLE, 0, 0) };
    match status {
        STATUS_SUCCESS => {
            Line::new().s("the console shows ").s(name).print();
            0
        }
        STATUS_NOT_FOUND => fail(EXIT_NOT_FOUND, &["there is no ", name]),
        STATUS_PRIVILEGE_NOT_HELD => {
            fail(EXIT_FAILED, &["attaching the console needs SeTcbPrivilege (run as SYSTEM)"])
        }
        STATUS_NOT_SUPPORTED => fail(
            EXIT_NOT_SUPPORTED,
            &["the console cannot show ", name, " (no screen here, or session 0)"],
        ),
        _ => status_error(status, "attached"),
    }
}

const STATUS_INVALID_DEVICE_STATE: u32 = 0xc000_0184;

/// GalaConsoleAttach's operations (kernel/src/nt/conattach_calls.rs).
const CONSOLE_ATTACH: u32 = 3;
const CONSOLE_DETACH: u32 = 4;
const STATUS_INVALID_CID: u32 = 0xc000_000b;

/// `gala console attach <pid> [--children]` and `gala console detach
/// <pid>` (ROADMAP CA, kernel/src/nt/conattach.rs): a console window for
/// a running process, or its leaving one. The kernel logs each move
/// (`console:` lines, `console attach` / `console detach` events).
fn console_move(a: &Args, p: &Parsed, op: u32) -> u32 {
    let attach = op == CONSOLE_ATTACH;
    let Some(pid) = p.at("pid").and_then(|i| number(a.get(i))).and_then(|n| u32::try_from(n).ok())
    else {
        return fail(
            EXIT_USAGE,
            &[if attach {
                "attach which process? (gala console attach <pid>)"
            } else {
                "detach which process? (gala console detach <pid>)"
            }],
        );
    };
    let flags = u32::from(attach && p.has("children"));
    let mut out = [0u32; 2];
    // SAFETY: our output.
    let status = unsafe { GalaConsoleAttach(op, pid, flags, &mut out) };
    let mut name = Line::new();
    name.s("process ").dec(i64::from(pid));
    let name = core::str::from_utf8(&name.b[..name.n]).unwrap_or("the process");
    match status {
        STATUS_SUCCESS if attach => {
            Line::new()
                .s(name)
                .s(" is in console ")
                .dec(i64::from(out[0]))
                .s(" (its window: conhost.exe, pid ")
                .dec(i64::from(out[1]))
                .s(")")
                .print();
            0
        }
        STATUS_SUCCESS => {
            Line::new().s(name).s(" left console ").dec(i64::from(out[0])).print();
            0
        }
        STATUS_INVALID_CID => fail(EXIT_NOT_FOUND, &["there is no ", name]),
        STATUS_NOT_FOUND => fail(EXIT_NOT_FOUND, &[name, " is in no console window"]),
        STATUS_INVALID_DEVICE_STATE => {
            fail(EXIT_FAILED, &[name, " is in a console window already"])
        }
        STATUS_ACCESS_DENIED => {
            fail(EXIT_FAILED, &["access denied: ", name, " runs at a higher integrity level"])
        }
        STATUS_NOT_SUPPORTED => fail(EXIT_NOT_SUPPORTED, &["no screen here for a console window"]),
        STATUS_OBJECT_NAME_NOT_FOUND => {
            fail(EXIT_NOT_SUPPORTED, &["no conhost.exe here to draw a console window"])
        }
        _ => status_error(status, if attach { "attached" } else { "detached" }),
    }
}

/// `gala kiosk [--watchdog <s>] [<program> [arguments]]`: kiosk mode
/// with that program (nt::kiosk, ACTION_KIOSK), or its state.
fn kiosk(a: &Args, p: &Parsed) -> u32 {
    let Some(first) = p.at("program") else {
        let mut b = [0u8; 1024];
        let (status, got) = request(ACTION_KIOSK, 0, [KIOSK_STATE, 0, 0, 0], &[], &mut b);
        if status != STATUS_SUCCESS {
            return status_error(status, "read");
        }
        out("kiosk mode: ");
        write_to(-11i32 as u32, &b[..got.min(b.len())]);
        out("\r\n");
        return 0;
    };
    let watchdog = match p.at("watchdog") {
        None => -1,
        Some(i) => match number(a.get(i)).and_then(|n| i32::try_from(n).ok()) {
            Some(s) if s >= 0 => s,
            _ => return fail(EXIT_USAGE, &["--watchdog is a number of seconds"]),
        },
    };
    // The program and its arguments, quoted again where they have spaces.
    let mut text = [0u16; MAX_TEXT];
    let mut n = 0;
    for i in first..a.count {
        let arg = a.get(i);
        let quote = arg.contains(&32) || arg.is_empty();
        let parts: [&[u16]; 4] = [
            if i > first { &[32] } else { &[] },
            if quote { &[34] } else { &[] },
            arg,
            if quote { &[34] } else { &[] },
        ];
        for p in parts {
            for &c in p {
                if n < text.len() {
                    text[n] = c;
                    n += 1;
                }
            }
        }
    }
    let (status, _) = request(ACTION_KIOSK, 0, [KIOSK_SET, watchdog, 0, 0], &text[..n], &mut []);
    match status {
        STATUS_SUCCESS => {
            Line::new().s("kiosk mode: ").w(a.get(first)).s(", now and at every boot").print();
            0
        }
        STATUS_OBJECT_NAME_NOT_FOUND => {
            let mut l = Line::new();
            l.s("no program \"").w(a.get(first)).s("\"");
            fail(EXIT_NOT_FOUND, &[core::str::from_utf8(&l.b[..l.n]).unwrap_or("")])
        }
        STATUS_PRIVILEGE_NOT_HELD => fail(
            EXIT_NEEDS_ADMIN,
            &["kiosk mode needs an administrator (over SSH, or an elevated prompt)"],
        ),
        STATUS_INVALID_DEVICE_STATE => {
            fail(EXIT_FAILED, &["kiosk mode is on already (gala kiosk off first)"])
        }
        STATUS_INVALID_PARAMETER => fail(
            EXIT_USAGE,
            &["the watchdog is 0 (off) or 5 to 3600 seconds, the program and arguments ASCII"],
        ),
        _ => status_error(status, "set"),
    }
}

/// `gala kiosk off`: the shell comes back (an administrator only).
fn kiosk_off() -> u32 {
    let (status, _) = request(ACTION_KIOSK, 0, [KIOSK_OFF, 0, 0, 0], &[], &mut []);
    match status {
        STATUS_SUCCESS => {
            out("kiosk mode left: the shell is back (the program keeps running)\r\n");
            0
        }
        STATUS_NOT_FOUND => fail(EXIT_NOT_FOUND, &["kiosk mode is off"]),
        STATUS_PRIVILEGE_NOT_HELD => fail(
            EXIT_NEEDS_ADMIN,
            &["leaving kiosk mode needs an administrator (over SSH, or an elevated prompt)"],
        ),
        _ => status_error(status, "left"),
    }
}

/// `gala help [<command>]`.
fn help(a: &Args, p: &Parsed) -> u32 {
    let Some((from, to)) = p.span("command") else {
        out(&gala::commands::help());
        return 0;
    };
    let name: alloc::vec::Vec<alloc::string::String> =
        (from..to).map(|i| alloc::string::String::from_utf16_lossy(a.get(i))).collect();
    let name = name.join(" ");
    match gala::commands::by_name(&name) {
        Some(k) => {
            out(&gala::commands::command_help(k));
            0
        }
        None => fail(EXIT_NOT_FOUND, &["no command \"", &name, "\" (gala help)"]),
    }
}

/// `gala <command> ...`: read against the table, then done. A tool call
/// of `gala mcp` comes here too.
fn run_args(a: &Args) -> u32 {
    if a.overflow {
        let mut l = Line::new();
        l.s("too many arguments (at most ").dec(MAX_ARGS as i64 - 1);
        l.s(" words, ").dec(MAX_CHARS as i64).s(" characters in all)");
        return fail(EXIT_USAGE, &[core::str::from_utf8(&l.b[..l.n]).unwrap_or("")]);
    }
    let p = match gala::commands::parse(&a.words()) {
        Ok(p) => p,
        Err(Error::Empty) => {
            write_to(-12i32 as u32, gala::commands::help().as_bytes());
            return EXIT_USAGE;
        }
        Err(Error::Unknown(word)) => {
            return fail(EXIT_USAGE, &["unknown command \"", &word, "\" (gala help)"]);
        }
        Err(Error::Usage(message)) => return fail(EXIT_USAGE, &[&message]),
    };
    let text = |name| p.at(name).map_or(&[][..], |i| a.get(i));
    match p.command.id {
        Id::Help => help(a, &p),
        Id::Start => start(a, &p),
        Id::Windows => list_windows(),
        Id::Programs => list_programs(),
        Id::Activate => window_action(a, &p, ACTION_ACTIVATE, [0; 4], "activated"),
        Id::Minimize => window_action(a, &p, ACTION_MINIMIZE, [0; 4], "minimized"),
        Id::Maximize => window_action(a, &p, ACTION_MAXIMIZE, [0; 4], "maximized"),
        Id::Restore => window_action(a, &p, ACTION_RESTORE, [0; 4], "restored"),
        Id::Close => window_action(a, &p, ACTION_CLOSE, [0; 4], "closed"),
        Id::Snap => {
            let side = ["left", "right", "up", "down"]
                .iter()
                .position(|s| eq_ignore_case(text("side"), s));
            let Some(side) = side else {
                return fail(EXIT_USAGE, &["snap where? (gala snap left|right|up|down <window>)"]);
            };
            window_action(a, &p, ACTION_SNAP, [side as i32, 0, 0, 0], "snapped")
        }
        Id::Move => {
            let mut v = [0i32; 4];
            for (slot, name) in v.iter_mut().zip(["x", "y", "width", "height"]) {
                match number(text(name)).and_then(|n| i32::try_from(n).ok()) {
                    Some(n) => *slot = n,
                    None => return fail(EXIT_USAGE, &["x, y, width and height are numbers"]),
                }
            }
            if v[2] <= 0 || v[3] <= 0 {
                return fail(EXIT_USAGE, &["the width and height must be more than 0"]);
            }
            window_action(a, &p, ACTION_MOVE, v, "moved")
        }
        Id::Wallpaper => {
            let (status, _) = request(ACTION_WALLPAPER, 0, [0; 4], text("name"), &mut []);
            if status == STATUS_OBJECT_NAME_NOT_FOUND {
                return fail(
                    EXIT_NOT_FOUND,
                    &["no such wallpaper (dunes, ribbons, najdi, night, drawn)"],
                );
            }
            if status != STATUS_SUCCESS {
                return status_error(status, "changed");
            }
            0
        }
        Id::Display => display::show(),
        Id::DisplayScale => display::scale(
            &alloc::string::String::from_utf16_lossy(text("scale")).to_ascii_lowercase(),
        ),
        Id::Tray => list_tray(),
        Id::TrayClick => tray_click(a, &p),
        Id::WifiStatus
        | Id::WifiScan
        | Id::WifiConnect
        | Id::WifiDisconnect
        | Id::WifiForget
        | Id::WifiAgent => wlan::run(a, &p),
        Id::Ps => ps(p.has("copy")),
        Id::Stats => stats(p.has("copy")),
        Id::Gpu => gpu(),
        Id::Kill => kill(a, &p),
        Id::Attach => attach(a, &p),
        Id::ConsoleAttach => console_move(a, &p, CONSOLE_ATTACH),
        Id::ConsoleDetach => console_move(a, &p, CONSOLE_DETACH),
        Id::Install | Id::Search | Id::List | Id::Upgrade | Id::Uninstall => pkg::run(a),
        Id::LinuxInstall => {
            let name = alloc::string::String::from_utf16_lossy(text("name"));
            let url = alloc::string::String::from_utf16_lossy(text("url"));
            linux::install(&name, &url)
        }
        Id::Gaps | Id::GapsShow | Id::GapsRm => gaps::run(a),
        Id::Setup => setup::run(a),
        Id::Kiosk => kiosk(a, &p),
        Id::KioskOff => kiosk_off(),
        Id::Update => updater::run(a, &p),
        Id::RemoteAllow => remote::allow(a),
        Id::Mcp => mcp(),
    }
}

fn run() -> u32 {
    run_args(&args())
}

// ---- gala mcp ------------------------------------------------------------

/// The longest message `gala mcp` reads; a longer line is answered with a
/// parse error and skipped.
const MCP_MAX_LINE: usize = 4 * 1024 * 1024;

/// A line on standard error (the server's log), never captured.
fn log_line(parts: &[&str]) {
    let mut text = alloc::string::String::from("gala mcp: ");
    for p in parts {
        text.push_str(p);
    }
    text.push_str("\r\n");
    let mut written = 0;
    // SAFETY: valid buffer and output pointer.
    unsafe {
        WriteFile(
            GetStdHandle(-12i32 as u32),
            text.as_ptr(),
            text.len() as u32,
            &mut written,
            core::ptr::null_mut(),
        )
    };
}

/// What `gala::mcp::Server` needs of this program.
struct McpHost;

impl gala::mcp::Host for McpHost {
    fn run(&mut self, words: &[alloc::string::String]) -> gala::mcp::Outcome {
        // SAFETY: a plain call.
        let began = unsafe { GetTickCount() };
        capture(true);
        let code = run_args(&Args::from_words(words));
        let kept = capture(false)
            .unwrap_or(Capture { out: alloc::vec::Vec::new(), err: alloc::vec::Vec::new() });
        // SAFETY: a plain call.
        let ms = unsafe { GetTickCount() }.wrapping_sub(began);
        let mut l = Line::new();
        l.s("ran gala ").s(&words.join(" ")).s(": exit ").dec(i64::from(code));
        l.s(", ").dec(kept.out.len() as i64).s(" bytes out, ").dec(kept.err.len() as i64);
        l.s(" bytes err, ").dec(i64::from(ms)).s(" ms");
        log_line(&[core::str::from_utf8(&l.b[..l.n]).unwrap_or("ran a command")]);
        gala::mcp::Outcome {
            code,
            out: alloc::string::String::from_utf8_lossy(&kept.out).into_owned(),
            err: alloc::string::String::from_utf8_lossy(&kept.err).into_owned(),
        }
    }

    fn log(&mut self, line: &str) {
        log_line(&[line]);
    }
}

/// `gala mcp`: an MCP server on standard input and output (ROADMAP MCP
/// step 2). Standard output is the protocol's alone: it is kept aside and
/// standard error put in its place, so nothing else (a command's stray
/// write, a child it starts) can ever write into the protocol.
fn mcp() -> u32 {
    // SAFETY: plain calls on the process's own standard handles.
    let (input, protocol) = unsafe {
        let protocol = GetStdHandle(-11i32 as u32);
        SetStdHandle(-11i32 as u32, GetStdHandle(-12i32 as u32));
        (GetStdHandle(-10i32 as u32), protocol)
    };
    log_line(&["serving the gala commands that read as tools on standard input and output"]);
    let mut server = gala::mcp::Server::new();
    let mut host = McpHost;
    let mut pending: alloc::vec::Vec<u8> = alloc::vec::Vec::new();
    let mut skipping = false;
    let mut messages = 0u64;
    let mut chunk = [0u8; 4096];
    let send = |line: &str| -> bool {
        let mut text = alloc::string::String::from(line);
        text.push('\n');
        let mut written = 0;
        // SAFETY: our buffer, the protocol's handle.
        let ok = unsafe {
            WriteFile(
                protocol,
                text.as_ptr(),
                text.len() as u32,
                &mut written,
                core::ptr::null_mut(),
            )
        };
        ok != 0 && written as usize == text.len()
    };
    loop {
        let mut got = 0u32;
        // SAFETY: our buffer with its length.
        let ok = unsafe {
            ReadFile(input, chunk.as_mut_ptr(), chunk.len() as u32, &mut got, core::ptr::null_mut())
        };
        if ok == 0 || got == 0 {
            let mut l = Line::new();
            l.s("input ended after ").dec(messages as i64).s(" messages");
            if ok == 0 {
                // SAFETY: a plain call.
                l.s(" (ReadFile error ").dec(i64::from(unsafe { GetLastError() })).s(")");
            }
            log_line(&[core::str::from_utf8(&l.b[..l.n]).unwrap_or("input ended")]);
            return 0;
        }
        for &b in &chunk[..got as usize] {
            if b != b'\n' {
                if skipping {
                    continue;
                }
                if pending.len() == MCP_MAX_LINE {
                    log_line(&["a message longer than the limit: skipped to its end"]);
                    let answer = r#"{"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"Parse error: the message is longer than gala mcp reads (4 MiB)"}}"#;
                    if !send(answer) {
                        log_line(&["the client stopped reading"]);
                        return EXIT_FAILED;
                    }
                    pending.clear();
                    skipping = true;
                    continue;
                }
                pending.push(b);
                continue;
            }
            if skipping {
                skipping = false;
                continue;
            }
            messages += 1;
            let line = alloc::string::String::from_utf8_lossy(&pending).into_owned();
            pending.clear();
            if let Some(answer) = server.handle(&line, &mut host)
                && !send(&answer)
            {
                log_line(&["the client stopped reading"]);
                return EXIT_FAILED;
            }
        }
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn mainCRTStartup() -> ! {
    // A command shim (gala.exe copied into WinGet\Links), else gala.
    let code = pkg::shim_main().unwrap_or_else(run);
    // SAFETY: ends the process.
    unsafe { ExitProcess(code) }
}

#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    // Said on standard error even while a tool call's output is kept: a
    // `gala mcp` client sees the server end, and its log says where.
    let mut l = Line::new();
    l.s("gala: internal error (a panic)");
    if let Some(at) = info.location() {
        l.s(" at ").s(at.file()).s(":").dec(i64::from(at.line()));
    }
    l.bytes(b"\r\n");
    let mut written = 0;
    // SAFETY: valid buffer and output pointer; then the process ends.
    unsafe {
        WriteFile(
            GetStdHandle(-12i32 as u32),
            l.b.as_ptr(),
            l.n as u32,
            &mut written,
            core::ptr::null_mut(),
        );
        ExitProcess(0xdead)
    }
}
