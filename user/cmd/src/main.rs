//! gala's cmd.exe: the command processor, from the behaviour `cmd /?`,
//! `help <command>` and Microsoft's command reference document and that
//! Windows shows (clean room: no Microsoft code read).
//!
//! - Switches before `/c` or `/k`: `/s`, `/q`, `/d`, `/a`, `/u`, `/e:..`,
//!   `/f:..`, `/v:..` are accepted (and change nothing here).
//! - `/c <line>` runs the line and ends with its result; `/k <line>` runs
//!   it and then enters the prompt; neither prints the banner.
//! - The quote rules of `/c` and `/k`: the rest of the line keeps its
//!   quotes if there is no `/s`, exactly two quotes, no special character
//!   (`&<>()@^|`) between them, whitespace between them, and they enclose
//!   an executable's name; else a leading quote and the last quote are
//!   removed.
//! - **The prompt** (no `/c`): the banner (`Microsoft Windows [Version
//!   M.m.B.R]`, the version RtlGetVersion gives and the registry's UBR,
//!   then a line of gala's own), then: a blank line after a command, the
//!   prompt (`%PROMPT%` with its `$` codes, `$P$G` without one), a line
//!   read, run, again. The line comes from the console in its cooked mode
//!   (ReadConsoleW: the console echoes and edits it) or, when standard
//!   input is not a console (a pipe, a file), from it a line at a time,
//!   echoed as read (`@` and all, after `echo off` too) as Windows' cmd
//!   does. The end of the input or `exit` ends cmd; `@echo off` stops the
//!   prompt and the blank line before it.
//!   Ctrl+C does not end it (a control handler that says it handled it).
//! - A line: `%NAME%` expanded (and the dynamic `%CD%`, `%ERRORLEVEL%`,
//!   `%DATE%`, `%TIME%`, `%RANDOM%`), split into commands at `&`, `&&`
//!   and `||` (outside quotes, not after `^`; `&&` runs the next if the
//!   last one run succeeded, `||` if it failed), each command with its
//!   redirections `<`, `>`, `>>`, `n>`, `n>>`, `n>&m` (stdin 0, stdout 1,
//!   stderr 2) and `^` escaping a character, `@` not echoing it.
//! - Internal commands: `echo` (`echo.`, `echo on|off`), `exit [/b] [n]`,
//!   `rem`, `cd`/`chdir` (`/d`, `..`, a drive's own directory), `X:`,
//!   `set` (list, `set N=v`, `set N` by prefix, `"N=v"`), `prompt`,
//!   `dir` (`/b`, `/a[:]attributes`), `type`, `ver`, `title`, `cls`,
//!   `pause`.
//! - Programs: found with the extensions .COM and .EXE in the current
//!   directory and then the PATH, started with the command as written
//!   (without the redirections), waited for (at the prompt, not a GUI
//!   program); the exit code is `%ERRORLEVEL%`. Not found: "'name' is not
//!   recognized as an internal or external command," / "operable program
//!   or batch file." on stderr, `%ERRORLEVEL%` 9009, and `/c`'s exit code
//!   1 (Windows 11 25H2 measured).
//! - Pipelines, `a | b | c`: the stages run at once, each one's standard
//!   output a pipe into the next one's standard input (a stage's own
//!   redirections over those); a program runs as itself, an internal
//!   command in a child `cmd.exe /S /D /c" <stage>"` (as Windows' cmd:
//!   `echo hi | wc -c` counts "hi ", the space before `|` included, and
//!   CR LF); `%ERRORLEVEL%` is the last stage's exit code.
//! - Not yet: `( )`, batch files, `if`/`for`/`goto`/`call`, `set /a`
//!   and `/p`, the file commands (`copy`, `del`, `md`, ...), several of
//!   `dir`'s switches. Each says so on stderr, is reported to the
//!   missing-features ledger (`cmd.exe!...`), fails (`%ERRORLEVEL%` 1),
//!   and the prompt goes on.

#![no_std]
#![no_main]

use core::ffi::c_void;

type Bool = i32;
type Handle = *mut c_void;

#[repr(C)]
struct SecurityAttributes {
    length: u32,
    descriptor: *mut c_void,
    inherit: Bool,
}

/// WIN32_FIND_DATAW.
#[repr(C)]
struct FindData {
    attributes: u32,
    created: [u32; 2],
    accessed: [u32; 2],
    written: [u32; 2],
    size_high: u32,
    size_low: u32,
    reserved: [u32; 2],
    name: [u16; 260],
    short_name: [u16; 14],
}

/// SYSTEMTIME.
#[repr(C)]
#[derive(Default)]
struct SystemTime {
    year: u16,
    month: u16,
    day_of_week: u16,
    day: u16,
    hour: u16,
    minute: u16,
    second: u16,
    milliseconds: u16,
}

#[link(name = "kernel32", kind = "raw-dylib")]
unsafe extern "system" {
    fn GetStdHandle(which: u32) -> Handle;
    fn WriteFile(h: Handle, buf: *const u8, len: u32, written: *mut u32, ov: *mut c_void) -> Bool;
    fn ReadFile(h: Handle, buf: *mut u8, len: u32, read: *mut u32, ov: *mut c_void) -> Bool;
    fn ExitProcess(code: u32) -> !;
    fn CloseHandle(h: Handle) -> Bool;
    fn GetCommandLineW() -> *const u16;
    fn WaitForSingleObject(h: Handle, ms: u32) -> u32;
    fn GetExitCodeProcess(h: Handle, code: *mut u32) -> Bool;
    fn GetEnvironmentVariableW(name: *const u16, buf: *mut u16, size: u32) -> u32;
    fn SetEnvironmentVariableW(name: *const u16, value: *const u16) -> Bool;
    fn GetEnvironmentStringsW() -> *mut u16;
    fn FreeEnvironmentStringsW(block: *mut u16) -> Bool;
    fn GetFileAttributesW(path: *const u16) -> u32;
    fn GetCurrentDirectoryW(size: u32, buf: *mut u16) -> u32;
    fn SetCurrentDirectoryW(path: *const u16) -> Bool;
    fn GetFullPathNameW(name: *const u16, size: u32, buf: *mut u16, file: *mut *mut u16) -> u32;
    fn SetFilePointerEx(h: Handle, distance: i64, new: *mut i64, method: u32) -> Bool;
    fn GetCurrentProcess() -> Handle;
    fn GetModuleFileNameW(module: Handle, name: *mut u16, size: u32) -> u32;
    fn CreatePipe(
        read: *mut Handle,
        write: *mut Handle,
        sa: *const SecurityAttributes,
        size: u32,
    ) -> Bool;
    fn SetHandleInformation(h: Handle, mask: u32, flags: u32) -> Bool;
    fn FindFirstFileW(pattern: *const u16, data: *mut FindData) -> Handle;
    fn FindNextFileW(h: Handle, data: *mut FindData) -> Bool;
    fn FindClose(h: Handle) -> Bool;
    fn GetVolumeInformationW(
        root: *const u16,
        label: *mut u16,
        label_size: u32,
        serial: *mut u32,
        max_component: *mut u32,
        flags: *mut u32,
        fs_name: *mut u16,
        fs_name_size: u32,
    ) -> Bool;
    fn GetDiskFreeSpaceExW(
        dir: *const u16,
        avail: *mut u64,
        total: *mut u64,
        free: *mut u64,
    ) -> Bool;
    fn FileTimeToLocalFileTime(utc: *const [u32; 2], local: *mut [u32; 2]) -> Bool;
    fn FileTimeToSystemTime(time: *const [u32; 2], st: *mut SystemTime) -> Bool;
    fn GetLocalTime(st: *mut SystemTime);
    fn GetTickCount() -> u32;
    fn GetConsoleMode(h: Handle, mode: *mut u32) -> Bool;
    fn SetConsoleMode(h: Handle, mode: u32) -> Bool;
    fn ReadConsoleW(h: Handle, buf: *mut u16, n: u32, read: *mut u32, control: *mut c_void)
    -> Bool;
    fn SetConsoleTitleW(title: *const u16) -> Bool;
    fn SetConsoleCtrlHandler(handler: Option<extern "system" fn(u32) -> Bool>, add: Bool) -> Bool;
    fn DuplicateHandle(
        source_process: Handle,
        source: Handle,
        target_process: Handle,
        target: *mut Handle,
        access: u32,
        inherit: Bool,
        options: u32,
    ) -> Bool;
    fn CreateFileW(
        name: *const u16,
        access: u32,
        share: u32,
        sa: *const SecurityAttributes,
        disposition: u32,
        flags: u32,
        template: Handle,
    ) -> Handle;
    #[allow(clippy::too_many_arguments)]
    fn CreateProcessW(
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

/// UNICODE_STRING.
#[repr(C)]
struct UnicodeString {
    length: u16,
    maximum: u16,
    buffer: *const u16,
}

/// OBJECT_ATTRIBUTES.
#[repr(C)]
struct ObjectAttributes {
    length: u32,
    root: usize,
    name: *const UnicodeString,
    attributes: u32,
    descriptor: usize,
    qos: usize,
}

#[link(name = "ntdll", kind = "raw-dylib")]
unsafe extern "system" {
    fn GalaRecordMissing(name: *const u8, length: usize, what: u32, detail: u64) -> u32;
    fn RtlGetVersion(info: *mut u32) -> u32;
    fn NtOpenKey(handle: *mut usize, access: u32, attributes: *const ObjectAttributes) -> u32;
    fn NtQueryValueKey(
        h: usize,
        name: *const UnicodeString,
        class: u32,
        buf: *mut u8,
        len: u32,
        ret: *mut u32,
    ) -> u32;
    fn NtClose(h: usize) -> u32;
}

#[allow(dead_code)]
#[link(name = "ntdll", kind = "raw-dylib")]
unsafe extern "C" {
    fn memcpy(dst: *mut u8, src: *const u8, n: usize) -> *mut u8;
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

const GENERIC_READ: u32 = 0x8000_0000;
const GENERIC_WRITE: u32 = 0x4000_0000;
const OPEN_EXISTING: u32 = 3;
const OPEN_ALWAYS: u32 = 4;
const CREATE_ALWAYS: u32 = 2;
const STARTF_USESTDHANDLES: u32 = 0x100;
const INVALID_FILE_ATTRIBUTES: u32 = u32::MAX;
const FILE_ATTRIBUTE_READONLY: u32 = 0x1;
const FILE_ATTRIBUTE_HIDDEN: u32 = 0x2;
const FILE_ATTRIBUTE_SYSTEM: u32 = 0x4;
const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;
const FILE_ATTRIBUTE_ARCHIVE: u32 = 0x20;
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
const FILE_ATTRIBUTE_OFFLINE: u32 = 0x1000;
const FILE_ATTRIBUTE_NOT_CONTENT_INDEXED: u32 = 0x2000;
const DUPLICATE_SAME_ACCESS: u32 = 2;
const HANDLE_FLAG_INHERIT: u32 = 1;
const ENABLE_LINE_INPUT: u32 = 0x2;
const ENABLE_ECHO_INPUT: u32 = 0x4;
const IMAGE_SUBSYSTEM_WINDOWS_GUI: u16 = 2;
/// `%ERRORLEVEL%` after a command cmd cannot find.
const NOT_FOUND_LEVEL: u32 = 9009;
/// The exit code of `/c` with a command cmd cannot find: 1, with a
/// redirection on the line or without (Windows 11 25H2 measured `2> f`,
/// `> f`, `< f` and none).
const NOT_FOUND_EXIT: u32 = 1;
/// The longest command line handled (as Windows' cmd: 8191 characters).
const MAX: usize = 8192;
/// The most commands on one line (`a & b && c ...`).
const MAX_COMMANDS: usize = 64;

/// A UTF-16 buffer with its length.
struct Buf<const N: usize> {
    b: [u16; N],
    n: usize,
}

type Text = Buf<MAX>;
/// A path, a line of `dir`'s output.
type Short = Buf<600>;

impl<const N: usize> Buf<N> {
    fn new() -> Buf<N> {
        Buf { b: [0; N], n: 0 }
    }

    fn push(&mut self, c: u16) -> bool {
        if self.n + 1 >= N {
            return false;
        }
        self.b[self.n] = c;
        self.n += 1;
        true
    }

    fn push_all(&mut self, s: &[u16]) -> bool {
        s.iter().all(|&c| self.push(c))
    }

    fn push_str(&mut self, s: &str) -> bool {
        s.encode_utf16().all(|c| self.push(c))
    }

    fn as_slice(&self) -> &[u16] {
        &self.b[..self.n]
    }

    /// The text, NUL-terminated.
    fn ptr(&mut self) -> *mut u16 {
        self.b[self.n] = 0;
        self.b.as_mut_ptr()
    }

    /// A number in decimal, right-aligned in `width` characters, with
    /// thousands separators if `commas`.
    fn push_number(&mut self, value: u64, width: usize, commas: bool) {
        let mut digits = [0u8; 32];
        let mut len = 0;
        let mut v = value;
        let mut group = 0;
        loop {
            if commas && group == 3 {
                digits[len] = b',';
                len += 1;
                group = 0;
            }
            digits[len] = b'0' + (v % 10) as u8;
            len += 1;
            group += 1;
            v /= 10;
            if v == 0 {
                break;
            }
        }
        for _ in len..width {
            self.push(u16::from(b' '));
        }
        for i in (0..len).rev() {
            self.push(u16::from(digits[i]));
        }
    }

    /// `value` in decimal with at least `width` digits (zeros first).
    fn push_padded(&mut self, value: u32, width: usize) {
        let mut digits = [0u8; 10];
        let (mut v, mut len) = (value, 0);
        loop {
            digits[len] = b'0' + (v % 10) as u8;
            len += 1;
            v /= 10;
            if v == 0 {
                break;
            }
        }
        for _ in len..width {
            self.push(u16::from(b'0'));
        }
        for i in (0..len).rev() {
            self.push(u16::from(digits[i]));
        }
    }
}

fn is_space(c: u16) -> bool {
    c == u16::from(b' ') || c == u16::from(b'\t')
}

fn lower(c: u16) -> u16 {
    if (u16::from(b'A')..=u16::from(b'Z')).contains(&c) { c + 32 } else { c }
}

fn upper(c: u16) -> u16 {
    if (u16::from(b'a')..=u16::from(b'z')).contains(&c) { c - 32 } else { c }
}

fn same_ascii(a: &[u16], b: &str) -> bool {
    a.len() == b.len() && a.iter().zip(b.bytes()).all(|(&x, y)| lower(x) == u16::from(y))
}

fn same_nocase(a: &[u16], b: &[u16]) -> bool {
    a.len() == b.len() && a.iter().zip(b).all(|(&x, &y)| lower(x) == lower(y))
}

fn trim(s: &[u16]) -> &[u16] {
    let start = s.iter().position(|&c| !is_space(c)).unwrap_or(s.len());
    let end = s.iter().rposition(|&c| !is_space(c)).map_or(start, |e| e + 1);
    &s[start..end.max(start)]
}

fn trim_start(s: &[u16]) -> &[u16] {
    &s[s.iter().position(|&c| !is_space(c)).unwrap_or(s.len())..]
}

/// Writes UTF-16 text to `h` in the ANSI code page (UTF-8 on gala).
fn write_text(h: Handle, s: &[u16]) {
    let mut out = [0u8; 4 * 256];
    for chunk in s.chunks(256) {
        let mut n = 0;
        for c in char::decode_utf16(chunk.iter().copied()) {
            let mut b = [0u8; 4];
            let e = c.unwrap_or(char::REPLACEMENT_CHARACTER).encode_utf8(&mut b);
            out[n..n + e.len()].copy_from_slice(e.as_bytes());
            n += e.len();
        }
        let mut written = 0;
        // SAFETY: our buffer.
        unsafe { WriteFile(h, out.as_ptr(), n as u32, &mut written, core::ptr::null_mut()) };
    }
}

fn write_ascii(h: Handle, s: &[u8]) {
    let mut written = 0;
    // SAFETY: our buffer.
    unsafe { WriteFile(h, s.as_ptr(), s.len() as u32, &mut written, core::ptr::null_mut()) };
}

fn std_handle(which: u32) -> Handle {
    // SAFETY: a plain call.
    unsafe { GetStdHandle(which) }
}

fn stdin() -> Handle {
    std_handle(-10i32 as u32)
}

fn stdout() -> Handle {
    std_handle(-11i32 as u32)
}

fn stderr() -> Handle {
    std_handle(-12i32 as u32)
}

/// Whether `h` is a console handle.
fn is_console(h: Handle) -> bool {
    let mut mode = 0;
    // SAFETY: a plain call with our output.
    unsafe { GetConsoleMode(h, &mut mode) != 0 }
}

/// What a command did: `%ERRORLEVEL%`'s new value (None: unchanged), and
/// whether it succeeded (for `&&` and `||`).
#[derive(Clone, Copy)]
struct Outcome {
    level: Option<u32>,
    ok: bool,
}

const DONE: Outcome = Outcome { level: None, ok: true };

fn failed(level: u32) -> Outcome {
    Outcome { level: Some(level), ok: false }
}

/// A feature cmd lacks: said on stderr, recorded in the
/// missing-features ledger as `cmd.exe!<what>`; the command fails with
/// `%ERRORLEVEL%` 1 (and the prompt goes on).
fn unsupported(what: &[u8]) -> Outcome {
    let mut name = [0u8; 96];
    let prefix = b"cmd.exe!";
    let n = (prefix.len() + what.len()).min(name.len());
    name[..prefix.len()].copy_from_slice(prefix);
    name[prefix.len()..n].copy_from_slice(&what[..n - prefix.len()]);
    // SAFETY: a valid buffer.
    unsafe { GalaRecordMissing(name.as_ptr(), n, 2, 0) };
    let err = stderr();
    write_ascii(err, b"gala's cmd.exe cannot do this yet: ");
    write_ascii(err, what);
    write_ascii(err, b" (recorded in the missing-features ledger).\r\n");
    failed(1)
}

/// This process's command line.
fn command_line() -> &'static [u16] {
    // SAFETY: the process's NUL-terminated command line, kept for its life.
    unsafe {
        let p = GetCommandLineW();
        let mut n = 0;
        while *p.add(n) != 0 {
            n += 1;
        }
        core::slice::from_raw_parts(p, n)
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    /// No `/c` or `/k`: the prompt.
    Prompt,
    /// `/c`: the line, then the end.
    Run,
    /// `/k`: the line, then the prompt.
    RunThenPrompt,
}

/// The command line after cmd's own name and switches: (the command,
/// /s given, the mode).
fn after_switches(line: &[u16]) -> (&[u16], bool, Mode) {
    let mut i = 0;
    // The program's name: quoted, or up to whitespace.
    if line.first() == Some(&u16::from(b'"')) {
        i = 1;
        while i < line.len() && line[i] != u16::from(b'"') {
            i += 1;
        }
        i = (i + 1).min(line.len());
    } else {
        while i < line.len() && !is_space(line[i]) {
            i += 1;
        }
    }
    let mut s_switch = false;
    loop {
        while i < line.len() && is_space(line[i]) {
            i += 1;
        }
        if i + 1 >= line.len() || line[i] != u16::from(b'/') {
            return (&line[i..], s_switch, Mode::Prompt);
        }
        let switch = lower(line[i + 1]);
        if switch == u16::from(b'c') || switch == u16::from(b'k') {
            let mode = if switch == u16::from(b'c') { Mode::Run } else { Mode::RunThenPrompt };
            return (trim_start(&line[i + 2..]), s_switch, mode);
        }
        if switch == u16::from(b's') {
            s_switch = true;
        }
        // /q /d /a /u /e:x /f:x /v:x: skip the switch.
        i += 2;
        while i < line.len() && !is_space(line[i]) && line[i] != u16::from(b'/') {
            i += 1;
        }
    }
}

/// `/c`'s quote rule (cmd /?): keep the quotes when the command has
/// exactly two, no special characters between them, whitespace between
/// them, and they enclose an executable's name; else strip a leading
/// quote and the last quote.
fn apply_quote_rule(command: &[u16], s_switch: bool, out: &mut Text) {
    let quotes: usize = command.iter().filter(|&&c| c == u16::from(b'"')).count();
    let first_is_quote = command.first() == Some(&u16::from(b'"'));
    let keep = !s_switch && quotes == 2 && first_is_quote && {
        let close = command[1..].iter().position(|&c| c == u16::from(b'"')).map_or(0, |p| p + 1);
        let inner = &command[1..close];
        let special = inner.iter().any(|&c| b"&<>()@^|".iter().any(|&s| u16::from(s) == c));
        let has_space = inner.iter().any(|&c| is_space(c));
        !special && has_space && resolve(inner).is_some()
    };
    if keep || !first_is_quote {
        out.push_all(command);
        return;
    }
    let last = command.iter().rposition(|&c| c == u16::from(b'"')).unwrap_or(0);
    out.push_all(&command[1..last.max(1)]);
    if last > 0 {
        out.push_all(&command[last + 1..]);
    }
}

/// Environment variable `name`'s value into `out`; false if it has none.
fn get_var(name: &[u16], out: &mut Text) -> bool {
    let mut n = Short::new();
    if !n.push_all(name) {
        return false;
    }
    // SAFETY: our buffers.
    let len = unsafe { GetEnvironmentVariableW(n.ptr(), out.b.as_mut_ptr(), MAX as u32) } as usize;
    if len == 0 || len >= MAX {
        return false;
    }
    out.n = len;
    true
}

fn set_var(name: &[u16], value: Option<&[u16]>) -> bool {
    let mut n = Short::new();
    let mut v = Text::new();
    if !n.push_all(name) || !v.push_all(value.unwrap_or(&[])) {
        return false;
    }
    let value_ptr = if value.is_some() { v.ptr() as *const u16 } else { core::ptr::null() };
    // SAFETY: NUL-terminated strings (or no value: deleted).
    unsafe { SetEnvironmentVariableW(n.ptr(), value_ptr) != 0 }
}

/// The current directory.
fn current_dir(out: &mut Short) {
    // SAFETY: our buffer.
    let n = unsafe { GetCurrentDirectoryW(600, out.b.as_mut_ptr()) } as usize;
    out.n = if n < 600 { n } else { 0 };
}

fn local_time() -> SystemTime {
    let mut st = SystemTime::default();
    // SAFETY: our structure.
    unsafe { GetLocalTime(&mut st) };
    st
}

/// `%DATE%`: `Thu 12/10/2026` (the United States' short date, which
/// gala's locale is).
fn push_date(out: &mut Text) {
    let st = local_time();
    const DAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    out.push_str(DAYS[usize::from(st.day_of_week % 7)]);
    out.push(u16::from(b' '));
    out.push_padded(st.month.into(), 2);
    out.push(u16::from(b'/'));
    out.push_padded(st.day.into(), 2);
    out.push(u16::from(b'/'));
    out.push_padded(st.year.into(), 4);
}

/// `%TIME%`: ` 9:05:03.12` (the hour space-padded, hundredths).
fn push_time(out: &mut Text) {
    let st = local_time();
    out.push_number(st.hour.into(), 2, false);
    out.push(u16::from(b':'));
    out.push_padded(st.minute.into(), 2);
    out.push(u16::from(b':'));
    out.push_padded(st.second.into(), 2);
    out.push(u16::from(b'.'));
    out.push_padded(u32::from(st.milliseconds / 10), 2);
}

/// The registry's update build revision (UBR) of this Windows.
fn update_revision() -> u32 {
    let key: Short = {
        let mut k = Short::new();
        k.push_str("\\Registry\\Machine\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion");
        k
    };
    let key_name = UnicodeString {
        length: (key.n * 2) as u16,
        maximum: (key.n * 2) as u16,
        buffer: key.b.as_ptr(),
    };
    let attributes = ObjectAttributes {
        length: core::mem::size_of::<ObjectAttributes>() as u32,
        root: 0,
        name: &key_name,
        attributes: 0x40,
        descriptor: 0,
        qos: 0,
    };
    let value = [u16::from(b'U'), u16::from(b'B'), u16::from(b'R')];
    let value_name = UnicodeString { length: 6, maximum: 6, buffer: value.as_ptr() };
    let mut h = 0usize;
    // SAFETY: our structures; KEY_QUERY_VALUE.
    if unsafe { NtOpenKey(&mut h, 1, &attributes) } != 0 {
        return 0;
    }
    // KEY_VALUE_PARTIAL_INFORMATION: index, type, length, then the data.
    let mut info = [0u8; 32];
    let mut len = 0;
    // SAFETY: our buffers; KeyValuePartialInformation (2).
    let status = unsafe { NtQueryValueKey(h, &value_name, 2, info.as_mut_ptr(), 32, &mut len) };
    // SAFETY: our handle.
    unsafe { NtClose(h) };
    if status != 0 || u32::from_le_bytes([info[4], info[5], info[6], info[7]]) != 4 {
        return 0;
    }
    u32::from_le_bytes([info[12], info[13], info[14], info[15]])
}

/// `Microsoft Windows [Version M.m.B.R]`, as `ver` and the banner say it.
fn push_version(out: &mut Text) {
    let mut info = [0u32; 70];
    info[0] = 276;
    // SAFETY: an OSVERSIONINFOW-sized buffer with its size.
    unsafe { RtlGetVersion(info.as_mut_ptr()) };
    out.push_str("Microsoft Windows [Version ");
    for v in [info[1], info[2], info[3]] {
        out.push_number(v.into(), 0, false);
        out.push(u16::from(b'.'));
    }
    out.push_number(update_revision().into(), 0, false);
    out.push(u16::from(b']'));
}

/// Standard input, read a line at a time: the console's cooked mode, or
/// the bytes of a pipe or file.
struct Input {
    console: bool,
    bytes: [u8; 4096],
    start: usize,
    end: usize,
    eof: bool,
}

impl Input {
    fn new() -> Input {
        Input { console: is_console(stdin()), bytes: [0; 4096], start: 0, end: 0, eof: false }
    }

    /// The next byte of a pipe or file; None at its end.
    fn byte(&mut self) -> Option<u8> {
        if self.start == self.end {
            if self.eof {
                return None;
            }
            let mut got = 0;
            // SAFETY: our buffer.
            let ok = unsafe {
                ReadFile(stdin(), self.bytes.as_mut_ptr(), 4096, &mut got, core::ptr::null_mut())
            };
            if ok == 0 || got == 0 {
                self.eof = true;
                return None;
            }
            self.start = 0;
            self.end = got as usize;
        }
        self.start += 1;
        Some(self.bytes[self.start - 1])
    }

    /// The next line, without its line end, into `out`; false at the end
    /// of the input.
    fn line(&mut self, out: &mut Text) -> bool {
        out.n = 0;
        if self.console {
            let mut got = 0;
            // SAFETY: our buffer.
            let ok = unsafe {
                ReadConsoleW(
                    stdin(),
                    out.b.as_mut_ptr(),
                    (MAX - 1) as u32,
                    &mut got,
                    core::ptr::null_mut(),
                )
            };
            if ok == 0 || got == 0 {
                return false;
            }
            out.n = (got as usize).min(MAX - 1);
        } else {
            // UTF-8 bytes up to a line feed.
            let mut line = [0u8; 4 * 1024];
            let mut n = 0;
            let mut any = false;
            while let Some(b) = self.byte() {
                any = true;
                if b == b'\n' {
                    break;
                }
                if n < line.len() {
                    line[n] = b;
                    n += 1;
                }
            }
            if !any {
                return false;
            }
            let text = match core::str::from_utf8(&line[..n]) {
                Ok(t) => t,
                Err(e) => core::str::from_utf8(&line[..e.valid_up_to()]).unwrap_or(""),
            };
            out.push_str(text);
        }
        while out.n > 0 && (out.b[out.n - 1] == u16::from(b'\n') || out.b[out.n - 1] == 13) {
            out.n -= 1;
        }
        true
    }

    /// One key (`pause`): from the console without line input, or a byte.
    fn key(&mut self) {
        if !self.console {
            self.byte();
            return;
        }
        let h = stdin();
        let mut mode = 0;
        let mut c = [0u16; 4];
        let mut got = 0;
        // SAFETY: plain calls with our buffers; the mode is put back.
        unsafe {
            GetConsoleMode(h, &mut mode);
            SetConsoleMode(h, mode & !(ENABLE_LINE_INPUT | ENABLE_ECHO_INPUT));
            ReadConsoleW(h, c.as_mut_ptr(), 1, &mut got, core::ptr::null_mut());
            SetConsoleMode(h, mode);
        }
    }
}

/// The command processor's state.
struct Shell {
    errorlevel: u32,
    echo: bool,
    /// At the prompt (not `/c`): GUI programs are not waited for.
    prompt: bool,
    /// The last command run was a program cmd did not find (`/c`'s exit
    /// code is then 1).
    not_found: bool,
    input: Input,
}

/// Where the line goes after a command: on, or cmd ends with this code.
type Flow = Result<(), u32>;

/// How a command joins the one before it.
#[derive(Clone, Copy, PartialEq)]
enum Join {
    /// The first, or after `&`: always run.
    Always,
    /// After `&&`: run if the last one run succeeded.
    IfOk,
    /// After `||`: run if it failed.
    IfFailed,
    /// After `|`: the next stage of a pipeline (its standard input the
    /// standard output of the one before, both running at once).
    Pipe,
}

/// The commands of a line: `&`, `&&`, `||` outside quotes and not after
/// `^` (nor the `&` of `>&`); a `|` alone joins a pipeline's stages.
fn split(line: &[u16], out: &mut [(usize, usize, Join); MAX_COMMANDS]) -> Result<usize, Outcome> {
    let (amp, bar) = (u16::from(b'&'), u16::from(b'|'));
    let mut count = 0;
    let mut start = 0;
    let mut join = Join::Always;
    let mut quoted = false;
    let mut i = 0;
    while i < line.len() {
        let c = line[i];
        if c == u16::from(b'"') {
            quoted = !quoted;
        } else if !quoted && c == u16::from(b'^') {
            i += 2;
            continue;
        } else if !quoted && (c == amp || c == bar) {
            let redirect = c == amp
                && i > 0
                && (line[i - 1] == u16::from(b'>') || line[i - 1] == u16::from(b'<'));
            if !redirect {
                let double = line.get(i + 1) == Some(&c);
                if count == MAX_COMMANDS {
                    return Err(unsupported(b"more than 64 commands on a line"));
                }
                out[count] = (start, i, join);
                count += 1;
                join = match (c == amp, double) {
                    (true, false) => Join::Always,
                    (true, true) => Join::IfOk,
                    (false, true) => Join::IfFailed,
                    (false, false) => Join::Pipe,
                };
                i += if double { 2 } else { 1 };
                start = i;
                continue;
            }
        }
        i += 1;
    }
    if count == MAX_COMMANDS {
        return Err(unsupported(b"more than 64 commands on a line"));
    }
    out[count] = (start, line.len(), join);
    Ok(count + 1)
}

/// `%NAME%` replaced by the variable's value, or by a dynamic one's
/// (`CD`, `ERRORLEVEL`, `DATE`, `TIME`, `RANDOM` when no variable has the
/// name); left as written otherwise.
fn expand(command: &[u16], errorlevel: u32, out: &mut Text) {
    let mut i = 0;
    while i < command.len() {
        let c = command[i];
        if c == u16::from(b'%')
            && let Some(len) = command[i + 1..].iter().position(|&x| x == u16::from(b'%'))
            && len > 0
        {
            let name = &command[i + 1..i + 1 + len];
            let mut value = Text::new();
            if get_var(name, &mut value) || dynamic(name, errorlevel, &mut value) {
                out.push_all(value.as_slice());
                i += len + 2;
                continue;
            }
        }
        out.push(c);
        i += 1;
    }
}

/// The dynamic variables' values.
fn dynamic(name: &[u16], errorlevel: u32, out: &mut Text) -> bool {
    if same_ascii(name, "cd") {
        let mut d = Short::new();
        current_dir(&mut d);
        out.push_all(d.as_slice());
    } else if same_ascii(name, "errorlevel") {
        out.push_number(u64::from(errorlevel as i32 as i64 as u64 as u32), 0, false);
        if (errorlevel as i32) < 0 {
            out.n = 0;
            out.push(u16::from(b'-'));
            out.push_number(u64::from((errorlevel as i32).unsigned_abs()), 0, false);
        }
    } else if same_ascii(name, "date") {
        push_date(out);
    } else if same_ascii(name, "time") {
        push_time(out);
    } else if same_ascii(name, "random") {
        // 0 to 32767, as cmd's.
        // SAFETY: a plain call.
        let t = unsafe { GetTickCount() };
        out.push_number(
            u64::from(t.wrapping_mul(1_103_515_245).wrapping_add(12345) >> 16 & 0x7fff),
            0,
            false,
        );
    } else {
        return false;
    }
    true
}

/// A redirection: the standard handle (0, 1, 2) and where it goes.
#[derive(Clone, Copy)]
enum Target {
    /// A file: (start, end) of its name in the command, appending.
    File(usize, usize, bool),
    /// Another standard handle (`2>&1`).
    Handle(usize),
}

/// One command, parsed: its text without the redirections, and them.
struct Command {
    text: Text,
    redirects: [(usize, Option<Target>); 3],
}

/// Splits the redirections off `command` (outside quotes; `^` escapes).
fn parse(command: &[u16], names: &mut Text) -> Result<Command, Outcome> {
    let mut c = Command { text: Text::new(), redirects: [(0, None), (1, None), (2, None)] };
    let mut i = 0;
    let mut quoted = false;
    while i < command.len() {
        let ch = command[i];
        if ch == u16::from(b'"') {
            quoted = !quoted;
            c.text.push(ch);
            i += 1;
            continue;
        }
        if quoted {
            c.text.push(ch);
            i += 1;
            continue;
        }
        if ch == u16::from(b'^') && i + 1 < command.len() {
            c.text.push(command[i + 1]);
            i += 2;
            continue;
        }
        // A redirection: [n]< [n]> [n]>> [n]>&m.
        let digit = ch >= u16::from(b'0') && ch <= u16::from(b'2');
        let op_at = if digit
            && i + 1 < command.len()
            && (command[i + 1] == u16::from(b'>') || command[i + 1] == u16::from(b'<'))
        {
            // A handle number only right before the operator, after a
            // space (or at the start).
            if i == 0 || is_space(command[i - 1]) { Some(i + 1) } else { None }
        } else if ch == u16::from(b'>') || ch == u16::from(b'<') {
            Some(i)
        } else {
            None
        };
        let Some(op) = op_at else {
            c.text.push(ch);
            i += 1;
            continue;
        };
        let input = command[op] == u16::from(b'<');
        let handle = if op > i {
            usize::from(command[i] - u16::from(b'0'))
        } else if input {
            0
        } else {
            1
        };
        let mut j = op + 1;
        let append = !input && j < command.len() && command[j] == u16::from(b'>');
        if append {
            j += 1;
        }
        if j < command.len() && command[j] == u16::from(b'&') {
            let to =
                command.get(j + 1).map_or(1, |&d| usize::from(d.wrapping_sub(u16::from(b'0'))));
            if to > 2 {
                return Err(unsupported(b"redirection to a handle above 2"));
            }
            c.redirects[handle] = (handle, Some(Target::Handle(to)));
            i = j + 2;
            continue;
        }
        while j < command.len() && is_space(command[j]) {
            j += 1;
        }
        // The file name: quoted, or up to whitespace or another operator.
        let start = names.n;
        if j < command.len() && command[j] == u16::from(b'"') {
            j += 1;
            while j < command.len() && command[j] != u16::from(b'"') {
                names.push(command[j]);
                j += 1;
            }
            j += 1;
        } else {
            while j < command.len()
                && !is_space(command[j])
                && command[j] != u16::from(b'>')
                && command[j] != u16::from(b'<')
            {
                names.push(command[j]);
                j += 1;
            }
        }
        let end = names.n;
        names.push(0);
        c.redirects[handle] = (handle, Some(Target::File(start, end, append)));
        i = j;
    }
    // The text stays as written, the spaces before a removed redirection
    // included: a program's command line ends with them and `echo x > f`
    // writes "x " (Windows 11 25H2: cmd_test's `"prog" tail > f`).
    Ok(c)
}

/// The command's first word (the program), unquoted, and where it ends.
fn first_word(text: &[u16]) -> (&[u16], usize) {
    let start = text.iter().position(|&c| !is_space(c)).unwrap_or(text.len());
    let t = &text[start..];
    if t.first() == Some(&u16::from(b'"')) {
        let end = t[1..].iter().position(|&c| c == u16::from(b'"')).map_or(t.len(), |p| p + 1);
        return (&t[1..end], start + (end + 1).min(t.len()));
    }
    let end = t.iter().position(|&c| is_space(c) || c == u16::from(b'/')).unwrap_or(t.len());
    (&t[..end], start + end)
}

/// Whether `path` names a file (not a directory).
fn is_file(path: &mut Text) -> bool {
    // SAFETY: a NUL-terminated path.
    let a = unsafe { GetFileAttributesW(path.ptr()) };
    a != INVALID_FILE_ATTRIBUTES && a & FILE_ATTRIBUTE_DIRECTORY == 0
}

/// `path`'s attributes (INVALID_FILE_ATTRIBUTES: it does not exist).
fn attributes(path: &[u16]) -> u32 {
    let mut p = Short::new();
    if !p.push_all(path) {
        return INVALID_FILE_ATTRIBUTES;
    }
    // SAFETY: a NUL-terminated path.
    unsafe { GetFileAttributesW(p.ptr()) }
}

/// `dir\name` (or `name`) with each of the extensions tried: the path
/// found.
fn try_with_extensions(dir: &[u16], name: &[u16]) -> Option<Text> {
    let has_ext = name.iter().rposition(|&c| c == u16::from(b'.')).is_some_and(|dot| {
        !name[dot..].iter().any(|&c| c == u16::from(b'\\') || c == u16::from(b'/'))
    });
    for ext in ["", ".com", ".exe"] {
        if has_ext != ext.is_empty() {
            continue;
        }
        let mut p = Text::new();
        if !dir.is_empty() {
            p.push_all(dir);
            if dir.last() != Some(&u16::from(b'\\')) && dir.last() != Some(&u16::from(b'/')) {
                p.push(u16::from(b'\\'));
            }
        }
        p.push_all(name);
        p.push_str(ext);
        if is_file(&mut p) {
            return Some(p);
        }
    }
    None
}

/// The program `name` names: a path as given, else searched in the
/// current directory and then each PATH directory.
fn resolve(name: &[u16]) -> Option<Text> {
    if name.is_empty() {
        return None;
    }
    let has_dir =
        name.iter().any(|&c| c == u16::from(b'\\') || c == u16::from(b'/') || c == u16::from(b':'));
    if has_dir {
        return try_with_extensions(&[], name);
    }
    let mut cwd = Short::new();
    current_dir(&mut cwd);
    if cwd.n > 0
        && let Some(p) = try_with_extensions(cwd.as_slice(), name)
    {
        return Some(p);
    }
    let mut path = Text::new();
    if !get_var(&[u16::from(b'P'), u16::from(b'A'), u16::from(b'T'), u16::from(b'H')], &mut path) {
        return None;
    }
    path.as_slice()
        .split(|&c| c == u16::from(b';'))
        .filter(|d| !d.is_empty())
        .find_map(|dir| try_with_extensions(dir, name))
}

/// Whether the program file at `path` is a GUI program (its PE header's
/// subsystem).
fn is_gui(path: &mut Text) -> bool {
    let mut head = [0u8; 1024];
    let mut got = 0;
    // SAFETY: a NUL-terminated path; our buffer.
    unsafe {
        let h = CreateFileW(
            path.ptr(),
            GENERIC_READ,
            7,
            core::ptr::null(),
            OPEN_EXISTING,
            0,
            core::ptr::null_mut(),
        );
        if h as isize == -1 {
            return false;
        }
        ReadFile(h, head.as_mut_ptr(), 1024, &mut got, core::ptr::null_mut());
        CloseHandle(h);
    }
    let pe = u32::from_le_bytes([head[0x3c], head[0x3d], head[0x3e], head[0x3f]]) as usize;
    // The optional header follows the signature and the file header; its
    // Subsystem is at 68 in both PE32 and PE32+.
    let at = pe + 4 + 20 + 68;
    if at + 2 > got as usize || head[pe..pe + 4] != *b"PE\0\0" {
        return false;
    }
    u16::from_le_bytes([head[at], head[at + 1]]) == IMAGE_SUBSYSTEM_WINDOWS_GUI
}

/// Opens a redirection's file: for reading (stdin) or writing; an
/// inheritable handle.
fn open_redirect(name: &[u16], input: bool, append: bool) -> Option<Handle> {
    let mut p = Text::new();
    p.push_all(name);
    let sa = SecurityAttributes { length: 24, descriptor: core::ptr::null_mut(), inherit: 1 };
    let (access, disposition) = if input {
        (GENERIC_READ, OPEN_EXISTING)
    } else if append {
        (GENERIC_WRITE, OPEN_ALWAYS)
    } else {
        (GENERIC_WRITE, CREATE_ALWAYS)
    };
    // SAFETY: a NUL-terminated name; our attributes.
    let h = unsafe { CreateFileW(p.ptr(), access, 3, &sa, disposition, 0, core::ptr::null_mut()) };
    if h as isize == -1 {
        return None;
    }
    if append {
        // SAFETY: our handle.
        unsafe { SetFilePointerEx(h, 0, core::ptr::null_mut(), 2) };
    }
    Some(h)
}

/// The three standard handles the command gets, `base` (cmd's own, or a
/// pipeline stage's) after its redirections (inheritable copies where
/// they change), and which of them cmd opened (closed after the
/// command); None if a file cannot be opened (reported on stderr).
fn standard_handles(
    c: &Command,
    names: &Text,
    base: [Handle; 3],
) -> Option<([Handle; 3], [bool; 3])> {
    let mut std = base;
    let mut opened = [false; 3];
    // Files first, then handle copies (2>&1 after > file).
    for &(handle, target) in &c.redirects {
        if let Some(Target::File(start, end, append)) = target {
            let name = &names.b[start..end];
            match open_redirect(name, handle == 0, append) {
                Some(h) => {
                    std[handle] = h;
                    opened[handle] = true;
                }
                None => {
                    write_ascii(stderr(), b"The system cannot find the file specified.\r\n");
                    close_opened(&std, &opened);
                    return None;
                }
            }
        }
    }
    for &(handle, target) in &c.redirects {
        if let Some(Target::Handle(to)) = target {
            let mut copy = core::ptr::null_mut();
            // SAFETY: plain calls with our handles.
            unsafe {
                let me = GetCurrentProcess();
                if DuplicateHandle(me, std[to], me, &mut copy, 0, 1, DUPLICATE_SAME_ACCESS) != 0 {
                    std[handle] = copy;
                    opened[handle] = true;
                }
            }
        }
    }
    Some((std, opened))
}

fn close_opened(std: &[Handle; 3], opened: &[bool; 3]) {
    for (h, &o) in std.iter().zip(opened) {
        if o {
            // SAFETY: a handle cmd opened for one command.
            unsafe { CloseHandle(*h) };
        }
    }
}

/// The internal commands gala's cmd does not have yet (each reported by
/// name when used).
const NOT_YET: &[&str] = &[
    "if", "for", "goto", "call", "copy", "xcopy", "del", "erase", "md", "mkdir", "rd", "rmdir",
    "ren", "rename", "move", "pushd", "popd", "setlocal", "endlocal", "shift", "start", "path",
    "date", "time", "vol", "verify", "assoc", "ftype", "mklink", "color", "break", "dpath",
];

/// A command of a line as it runs: leading whitespace and `@` (not
/// echoed, which only a batch file or an echoed input line shows) off.
fn command_text(text: &[u16]) -> &[u16] {
    let text = trim_start(text);
    &text[text.iter().position(|&c| c != u16::from(b'@')).unwrap_or(text.len())..]
}

/// "'name' is not recognized ..." on `err`.
fn not_found(err: Handle, word: &[u16]) {
    write_ascii(err, b"'");
    write_text(err, word);
    write_ascii(err, b"' is not recognized as an internal or external command,\r\noperable program or batch file.\r\n");
}

/// Whether `word` names one of cmd's internal commands (those `execute`
/// runs itself, and NOT_YET's): what a pipeline runs in a child cmd.
fn is_internal(word: &[u16]) -> bool {
    const INTERNAL: &[&str] = &[
        "echo", "echo.", "rem", "exit", "cd", "chdir", "set", "prompt", "ver", "cls", "title",
        "pause", "type", "dir",
    ];
    let cd_form = |name: &str| {
        word.len() > name.len()
            && same_ascii(&word[..name.len()], name)
            && (word[name.len()] == u16::from(b'.') || word[name.len()] == u16::from(b'\\'))
    };
    INTERNAL.iter().chain(NOT_YET).any(|n| same_ascii(word, n))
        || cd_form("cd")
        || cd_form("chdir")
        || word.first() == Some(&u16::from(b':'))
        || (word.len() == 2 && word[1] == u16::from(b':'))
}

/// Starts `program` with command line `line` and standard handles `std`
/// (inherited); its process handle, None if it did not start.
fn start(program: &mut Text, line: &mut Text, std: &[Handle; 3]) -> Option<Handle> {
    let mut startup = [0u8; 104];
    startup[0] = 104;
    startup[60..64].copy_from_slice(&STARTF_USESTDHANDLES.to_le_bytes());
    for (k, h) in std.iter().enumerate() {
        startup[80 + 8 * k..88 + 8 * k].copy_from_slice(&(*h as u64).to_le_bytes());
    }
    let mut info = [0usize; 3];
    let null = core::ptr::null_mut();
    // SAFETY: NUL-terminated strings; our structures.
    unsafe {
        if CreateProcessW(
            program.ptr(),
            line.ptr(),
            null,
            null,
            1,
            0,
            null,
            core::ptr::null(),
            startup.as_ptr(),
            &mut info,
        ) == 0
        {
            return None;
        }
        CloseHandle(info[1] as Handle);
    }
    Some(info[0] as Handle)
}

impl Shell {
    fn new(prompt: bool) -> Shell {
        Shell { errorlevel: 0, echo: true, prompt, not_found: false, input: Input::new() }
    }

    /// Runs one line: expanded, split into its commands, each run.
    fn run_line(&mut self, line: &[u16]) -> Flow {
        let mut expanded = Text::new();
        expand(line, self.errorlevel, &mut expanded);
        let mut commands = [(0, 0, Join::Always); MAX_COMMANDS];
        let count = match split(expanded.as_slice(), &mut commands) {
            Ok(n) => n,
            Err(o) => {
                self.record(o);
                return Ok(());
            }
        };
        let mut last_ok = true;
        let mut k = 0;
        while k < count {
            let (start, end, join) = commands[k];
            // A pipeline: this command and the stages `|` joins to it.
            let stages =
                1 + commands[k + 1..count].iter().take_while(|c| c.2 == Join::Pipe).count();
            k += stages;
            let run = match join {
                Join::Always | Join::Pipe => true,
                Join::IfOk => last_ok,
                Join::IfFailed => !last_ok,
            };
            if !run {
                continue;
            }
            if stages > 1 {
                let mut texts: [&[u16]; MAX_COMMANDS] = [&[]; MAX_COMMANDS];
                for (t, &(s, e, _)) in texts.iter_mut().zip(&commands[k - stages..k]) {
                    *t = command_text(&expanded.as_slice()[s..e]);
                }
                let outcome = self.run_pipeline(&texts[..stages]);
                self.record(outcome);
                last_ok = outcome.ok;
                continue;
            }
            let text = command_text(&expanded.as_slice()[start..end]);
            if text.iter().all(|&c| is_space(c)) {
                continue;
            }
            let outcome = self.run_command(text)?;
            self.record(outcome);
            last_ok = outcome.ok;
        }
        Ok(())
    }

    /// A pipeline (`a | b | c`): every stage started at once, each one's
    /// standard output a pipe that is the next one's standard input (a
    /// stage's own redirections over those), then all waited for; its
    /// result is the last stage's exit code. A program runs as itself; an
    /// internal command (`echo`, `dir`, `type`, ...) in a child cmd,
    /// `cmd.exe /S /D /c" <stage>"`, as Windows' cmd runs one (so `echo
    /// hi | wc -c` counts "hi " and CR LF: the space before `|` is the
    /// stage's). A stage cmd cannot find says so and gets no process; the
    /// stage after it reads the end of its input at once.
    fn run_pipeline(&mut self, stages: &[&[u16]]) -> Outcome {
        let null = core::ptr::null_mut();
        let mut processes: [Handle; MAX_COMMANDS] = [null; MAX_COMMANDS];
        let mut last = failed(1);
        // The read end of the pipe the stage before wrote to.
        let mut input: Handle = null;
        for (i, &stage) in stages.iter().enumerate() {
            let (mut read, mut write) = (null, null);
            if i + 1 < stages.len() {
                // Not inheritable: only the stage it is for gets an end.
                let sa = SecurityAttributes { length: 24, descriptor: null, inherit: 0 };
                // SAFETY: our handles and attributes.
                if unsafe { CreatePipe(&mut read, &mut write, &sa, 0) } == 0 {
                    write_ascii(stderr(), b"The pipe could not be created.\r\n");
                    read = null;
                    write = null;
                }
            }
            let base = [
                if input.is_null() { stdin() } else { input },
                if write.is_null() { stdout() } else { write },
                stderr(),
            ];
            for h in [input, write].into_iter().filter(|h| !h.is_null()) {
                // SAFETY: our pipe's handle.
                unsafe { SetHandleInformation(h, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) };
            }
            let (process, outcome) = self.start_stage(stage, base);
            processes[i] = process;
            last = outcome;
            // cmd keeps no end a stage has: the reader sees the end of
            // its input when the writer ends.
            for h in [input, write].into_iter().filter(|h| !h.is_null()) {
                // SAFETY: our pipe's handle, now the stage's.
                unsafe { CloseHandle(h) };
            }
            input = read;
        }
        for p in processes[..stages.len()].iter().filter(|p| !p.is_null()) {
            let mut code = 0;
            // SAFETY: a process cmd started.
            unsafe {
                WaitForSingleObject(*p, u32::MAX);
                GetExitCodeProcess(*p, &mut code);
                CloseHandle(*p);
            }
            if core::ptr::eq(*p, processes[stages.len() - 1]) {
                last = Outcome { level: Some(code), ok: code == 0 };
            }
        }
        last
    }

    /// Starts one stage of a pipeline with standard handles `base`: its
    /// process (null when none started) and, when none did, why.
    fn start_stage(&mut self, stage: &[u16], base: [Handle; 3]) -> (Handle, Outcome) {
        let null = core::ptr::null_mut();
        let (word, _) = first_word(stage);
        if is_internal(word) {
            // `cmd.exe /S /D /c" <stage>"`, its redirections its own.
            let mut me = Text::new();
            // SAFETY: our buffer.
            let n = unsafe { GetModuleFileNameW(null, me.b.as_mut_ptr(), MAX as u32) } as usize;
            me.n = n.min(MAX - 1);
            let mut line = Text::new();
            line.push(u16::from(b'"'));
            line.push_all(me.as_slice());
            line.push_str("\" /S /D /c\" ");
            line.push_all(stage);
            line.push(u16::from(b'"'));
            return match start(&mut me, &mut line, &base) {
                Some(p) => (p, DONE),
                None => {
                    write_ascii(stderr(), b"The system cannot execute the specified program.\r\n");
                    (null, failed(1))
                }
            };
        }
        let mut names = Text::new();
        let mut c = match parse(stage, &mut names) {
            Ok(c) => c,
            Err(o) => return (null, o),
        };
        let Some((std, opened)) = standard_handles(&c, &names, base) else {
            return (null, failed(1));
        };
        let (word, _) = first_word(c.text.as_slice());
        let mut word_buf = Short::new();
        word_buf.push_all(word);
        let result = match resolve(word_buf.as_slice()) {
            None => {
                not_found(std[2], word_buf.as_slice());
                (null, failed(NOT_FOUND_LEVEL))
            }
            Some(mut program) => match start(&mut program, &mut c.text, &std) {
                Some(p) => (p, DONE),
                None => {
                    write_ascii(std[2], b"The system cannot execute the specified program.\r\n");
                    (null, failed(1))
                }
            },
        };
        close_opened(&std, &opened);
        result
    }

    fn record(&mut self, o: Outcome) {
        if let Some(level) = o.level {
            self.errorlevel = level;
            self.not_found = false;
        }
    }

    /// One command: its redirections, then the internal command or the
    /// program.
    fn run_command(&mut self, command: &[u16]) -> Result<Outcome, u32> {
        if command.first() == Some(&u16::from(b'(')) {
            return Ok(unsupported(b"command blocks ( )"));
        }
        let mut names = Text::new();
        let mut c = match parse(command, &mut names) {
            Ok(c) => c,
            Err(o) => return Ok(o),
        };
        if c.text.as_slice().iter().all(|&ch| is_space(ch)) {
            return Ok(DONE);
        }
        let Some((std, opened)) = standard_handles(&c, &names, [stdin(), stdout(), stderr()])
        else {
            return Ok(failed(1));
        };
        let result = self.execute(&mut c, &std);
        close_opened(&std, &opened);
        if let Ok(o) = result
            && o.level == Some(NOT_FOUND_LEVEL)
            && !o.ok
        {
            self.errorlevel = NOT_FOUND_LEVEL;
            self.not_found = true;
            return Ok(Outcome { level: None, ok: false });
        }
        result
    }

    /// Runs one parsed command with its standard handles.
    fn execute(&mut self, c: &mut Command, std: &[Handle; 3]) -> Result<Outcome, u32> {
        let (word, word_end) = first_word(c.text.as_slice());
        let mut word_buf = [0u16; 260];
        let wl = word.len().min(259);
        word_buf[..wl].copy_from_slice(&word[..wl]);
        let word = &word_buf[..wl];
        let rest = &c.text.as_slice()[word_end.min(c.text.n)..];
        // Labels (`:name`) do nothing outside a batch file.
        if word.first() == Some(&u16::from(b':')) {
            return Ok(DONE);
        }
        // echo, echo. (an empty line)
        let echo_dot =
            word.len() == 5 && same_ascii(&word[..4], "echo") && word[4] == u16::from(b'.');
        if same_ascii(word, "echo") || echo_dot {
            // One separator after `echo` is dropped; the rest is printed.
            let text = if !echo_dot && rest.first().is_some_and(|&ch| is_space(ch)) {
                &rest[1..]
            } else {
                rest
            };
            if !echo_dot && same_ascii(trim(text), "on") {
                self.echo = true;
            } else if !echo_dot && same_ascii(trim(text), "off") {
                self.echo = false;
            } else if !echo_dot && trim(text).is_empty() {
                write_ascii(
                    std[1],
                    if self.echo { b"ECHO is on.\r\n" } else { b"ECHO is off.\r\n" },
                );
            } else {
                write_text(std[1], text);
                write_ascii(std[1], b"\r\n");
            }
            return Ok(DONE);
        }
        if same_ascii(word, "rem") {
            return Ok(DONE);
        }
        if same_ascii(word, "exit") {
            return Err(self.exit_code(rest));
        }
        // cd, chdir, and `cd..`, `cd\` written without a space.
        for name in ["cd", "chdir"] {
            let n = name.len();
            if same_ascii(word, name) {
                return Ok(self.cd(rest, std));
            }
            if word.len() > n
                && same_ascii(&word[..n], name)
                && (word[n] == u16::from(b'.') || word[n] == u16::from(b'\\'))
            {
                let mut arg = Text::new();
                arg.push_all(&word[n..]);
                arg.push_all(rest);
                return Ok(self.cd(arg.as_slice(), std));
            }
        }
        // `X:`: that drive's own current directory.
        if word.len() == 2 && word[1] == u16::from(b':') && trim(rest).is_empty() {
            return Ok(switch_drive(upper(word[0])));
        }
        if same_ascii(word, "set") {
            return Ok(set(rest, std));
        }
        if same_ascii(word, "prompt") {
            let text = if rest.first().is_some_and(|&ch| is_space(ch)) { &rest[1..] } else { rest };
            let name = [
                u16::from(b'P'),
                u16::from(b'R'),
                u16::from(b'O'),
                u16::from(b'M'),
                u16::from(b'P'),
                u16::from(b'T'),
            ];
            set_var(&name, if text.is_empty() { None } else { Some(text) });
            return Ok(DONE);
        }
        if same_ascii(word, "ver") {
            let mut v = Text::new();
            v.push_str("\r\n");
            push_version(&mut v);
            v.push_str("\r\n");
            write_text(std[1], v.as_slice());
            return Ok(DONE);
        }
        if same_ascii(word, "cls") {
            // A console clears through the VT sequences gala's console
            // host draws; elsewhere a form feed, as Windows' cmd writes.
            if is_console(std[1]) {
                write_ascii(std[1], b"\x1b[2J\x1b[3J\x1b[H");
            } else {
                write_ascii(std[1], b"\x0c");
            }
            return Ok(DONE);
        }
        if same_ascii(word, "title") {
            let mut t = Text::new();
            t.push_all(trim(rest));
            // SAFETY: a NUL-terminated string.
            unsafe { SetConsoleTitleW(t.ptr()) };
            return Ok(DONE);
        }
        if same_ascii(word, "pause") {
            write_ascii(std[1], b"Press any key to continue . . . ");
            self.input.key();
            write_ascii(std[1], b"\r\n");
            return Ok(DONE);
        }
        if same_ascii(word, "type") {
            return Ok(type_file(rest, std));
        }
        if same_ascii(word, "dir") {
            return Ok(dir(rest, std));
        }
        for &name in NOT_YET {
            if same_ascii(word, name) {
                let mut what = [0u8; 40];
                let prefix = b"internal command ";
                what[..prefix.len()].copy_from_slice(prefix);
                what[prefix.len()..prefix.len() + name.len()].copy_from_slice(name.as_bytes());
                return Ok(unsupported(&what[..prefix.len() + name.len()]));
            }
        }
        Ok(self.program(c, word, std))
    }

    /// `exit [/b] [n]`: the code cmd ends with.
    fn exit_code(&self, rest: &[u16]) -> u32 {
        let mut code: Option<u32> = None;
        for token in rest.split(|&ch| is_space(ch)).filter(|t| !t.is_empty()) {
            // `/b` outside a batch file ends cmd as `exit` does.
            if same_ascii(token, "/b") {
                continue;
            }
            let mut v: u32 = 0;
            for &d in token {
                if !(u16::from(b'0')..=u16::from(b'9')).contains(&d) {
                    break;
                }
                v = v.wrapping_mul(10).wrapping_add(u32::from(d - u16::from(b'0')));
            }
            code = Some(v);
            break;
        }
        // Without a number, cmd ends with %ERRORLEVEL% (Windows' cmd: `dir
        // nosuchfile` then `exit` exits with 1).
        code.unwrap_or(self.errorlevel)
    }

    /// `cd [/d] [path]`: prints the current directory (or a drive's), or
    /// changes it.
    fn cd(&mut self, rest: &[u16], std: &[Handle; 3]) -> Outcome {
        let mut arg = trim(rest);
        let mut switch_drive_too = false;
        if arg.len() >= 2 && arg[0] == u16::from(b'/') && lower(arg[1]) == u16::from(b'd') {
            switch_drive_too = true;
            arg = trim(&arg[2..]);
        }
        // Spaces are no separators: the path is the rest, quotes removed.
        let mut path = Short::new();
        for &ch in arg {
            if ch != u16::from(b'"') {
                path.push(ch);
            }
        }
        let mut cwd = Short::new();
        current_dir(&mut cwd);
        if path.n == 0 {
            cwd.push_str("\r\n");
            write_text(std[1], cwd.as_slice());
            return DONE;
        }
        // `cd X:`: drive X's current directory.
        if path.n == 2 && path.b[1] == u16::from(b':') && !switch_drive_too {
            let mut d = Short::new();
            drive_dir(upper(path.b[0]), &mut d);
            d.push_str("\r\n");
            write_text(std[1], d.as_slice());
            return DONE;
        }
        let mut full = Short::new();
        // SAFETY: NUL-terminated input; our buffer.
        let n = unsafe {
            GetFullPathNameW(path.ptr(), 600, full.b.as_mut_ptr(), core::ptr::null_mut())
        } as usize;
        if n == 0 || n >= 600 {
            write_ascii(std[2], b"The system cannot find the path specified.\r\n");
            return failed(1);
        }
        full.n = n;
        // No trailing backslash but at a drive's root.
        if full.n > 3 && full.b[full.n - 1] == u16::from(b'\\') {
            full.n -= 1;
        }
        let a = attributes(full.as_slice());
        if a == INVALID_FILE_ATTRIBUTES || a & FILE_ATTRIBUTE_DIRECTORY == 0 {
            write_ascii(
                std[2],
                if a == INVALID_FILE_ATTRIBUTES {
                    b"The system cannot find the path specified.\r\n"
                } else {
                    b"The directory name is invalid.\r\n"
                },
            );
            return failed(1);
        }
        let drive = upper(full.b[0]);
        remember_drive_dir(drive, full.as_slice());
        let same_drive = cwd.n > 0 && upper(cwd.b[0]) == drive;
        if same_drive || switch_drive_too {
            // SAFETY: a NUL-terminated path.
            if unsafe { SetCurrentDirectoryW(full.ptr()) } == 0 {
                write_ascii(std[2], b"The system cannot find the path specified.\r\n");
                return failed(1);
            }
        }
        DONE
    }

    /// A program: found, started with the command as written, waited
    /// for.
    fn program(&mut self, c: &mut Command, word: &[u16], std: &[Handle; 3]) -> Outcome {
        let Some(mut program) = resolve(word) else {
            not_found(std[2], word);
            return failed(NOT_FOUND_LEVEL);
        };
        let ext_at = program.as_slice().iter().rposition(|&ch| ch == u16::from(b'.')).unwrap_or(0);
        if same_ascii(&program.as_slice()[ext_at..], ".bat")
            || same_ascii(&program.as_slice()[ext_at..], ".cmd")
        {
            return unsupported(b"batch files");
        }
        let gui = self.prompt && is_gui(&mut program);
        let Some(process) = start(&mut program, &mut c.text, std) else {
            write_ascii(std[2], b"The system cannot execute the specified program.\r\n");
            return failed(1);
        };
        // At the prompt a GUI program runs on its own.
        let mut code = 0;
        // SAFETY: the process cmd started.
        unsafe {
            if !gui {
                WaitForSingleObject(process, u32::MAX);
                GetExitCodeProcess(process, &mut code);
            }
            CloseHandle(process);
        }
        if gui {
            return DONE;
        }
        Outcome { level: Some(code), ok: code == 0 }
    }

    /// The prompt, from `%PROMPT%` (`$P$G` without one), its `$` codes
    /// as `prompt /?` lists them.
    fn print_prompt(&self) {
        let mut p = Text::new();
        if !get_var(
            &[
                u16::from(b'P'),
                u16::from(b'R'),
                u16::from(b'O'),
                u16::from(b'M'),
                u16::from(b'P'),
                u16::from(b'T'),
            ],
            &mut p,
        ) {
            p.n = 0;
            p.push_str("$P$G");
        }
        let mut out = Text::new();
        let mut i = 0;
        let s = p.as_slice();
        while i < s.len() {
            if s[i] != u16::from(b'$') || i + 1 == s.len() {
                out.push(s[i]);
                i += 1;
                continue;
            }
            let code = upper(s[i + 1]);
            i += 2;
            let ch = |c: u8| u16::from(c);
            match code {
                c if c == ch(b'A') => {
                    out.push(ch(b'&'));
                }
                c if c == ch(b'B') => {
                    out.push(ch(b'|'));
                }
                c if c == ch(b'C') => {
                    out.push(ch(b'('));
                }
                c if c == ch(b'F') => {
                    out.push(ch(b')'));
                }
                c if c == ch(b'G') => {
                    out.push(ch(b'>'));
                }
                c if c == ch(b'L') => {
                    out.push(ch(b'<'));
                }
                c if c == ch(b'Q') => {
                    out.push(ch(b'='));
                }
                c if c == ch(b'S') => {
                    out.push(ch(b' '));
                }
                c if c == ch(b'$') => {
                    out.push(ch(b'$'));
                }
                c if c == ch(b'_') => {
                    out.push_str("\r\n");
                }
                c if c == ch(b'E') => {
                    out.push(27);
                }
                c if c == ch(b'H') => {
                    out.push_str("\u{8} \u{8}");
                }
                c if c == ch(b'P') || c == ch(b'N') => {
                    let mut d = Short::new();
                    current_dir(&mut d);
                    if code == ch(b'P') {
                        out.push_all(d.as_slice());
                    } else if d.n > 0 {
                        out.push(d.b[0]);
                    }
                }
                c if c == ch(b'D') => push_date(&mut out),
                c if c == ch(b'T') => push_time(&mut out),
                c if c == ch(b'V') => push_version(&mut out),
                // $+ (PUSHD's depth: no PUSHD yet), $M (a network drive's
                // remote name: none), and codes prompt /? does not list.
                _ => {}
            }
        }
        write_text(stdout(), out.as_slice());
    }

    /// The prompt's loop: a blank line after a command, the prompt, a
    /// line read and run; the end of the input or `exit` ends it.
    fn interact(&mut self, mut blank: bool) -> u32 {
        let mut line = Text::new();
        loop {
            if self.echo {
                if blank {
                    write_ascii(stdout(), b"\r\n");
                }
                self.print_prompt();
            }
            if !self.input.line(&mut line) {
                return self.errorlevel;
            }
            let text = trim_start(line.as_slice());
            // A line from a pipe or file is echoed as read, as the console
            // would have: with its `@`, and after `echo off` too (only the
            // prompt goes), as Windows' cmd does.
            if !self.input.console {
                write_text(stdout(), line.as_slice());
                write_ascii(stdout(), b"\r\n");
            }
            blank = !text.is_empty();
            if let Err(code) = self.run_line(line.as_slice()) {
                return code;
            }
        }
    }
}

/// Drive `drive`'s current directory: cmd's `=X:` variable, else its
/// root.
fn drive_dir(drive: u16, out: &mut Short) {
    let mut cwd = Short::new();
    current_dir(&mut cwd);
    if cwd.n > 0 && upper(cwd.b[0]) == drive {
        out.push_all(cwd.as_slice());
        return;
    }
    let name = [u16::from(b'='), drive, u16::from(b':')];
    let mut v = Text::new();
    if get_var(&name, &mut v) && v.n < 590 {
        out.push_all(v.as_slice());
        return;
    }
    out.push_all(&[drive, u16::from(b':'), u16::from(b'\\')]);
}

/// Keeps `dir` as drive `drive`'s current directory (`=X:`).
fn remember_drive_dir(drive: u16, dir: &[u16]) {
    set_var(&[u16::from(b'='), drive, u16::from(b':')], Some(dir));
}

/// `X:`: the current directory becomes drive X's own.
fn switch_drive(drive: u16) -> Outcome {
    let mut cwd = Short::new();
    current_dir(&mut cwd);
    if cwd.n > 0 {
        remember_drive_dir(upper(cwd.b[0]), cwd.as_slice());
    }
    let mut d = Short::new();
    drive_dir(drive, &mut d);
    // SAFETY: a NUL-terminated path.
    if unsafe { SetCurrentDirectoryW(d.ptr()) } == 0 {
        // The drive's remembered directory may be gone: its root.
        let mut root = Short::new();
        root.push_all(&[drive, u16::from(b':'), u16::from(b'\\')]);
        // SAFETY: a NUL-terminated path.
        if unsafe { SetCurrentDirectoryW(root.ptr()) } == 0 {
            write_ascii(stderr(), b"The system cannot find the drive specified.\r\n");
            return failed(1);
        }
    }
    DONE
}

/// `set`: lists the variables, those whose names start with the text,
/// or sets (`N=v`) or deletes (`N=`) one.
fn set(rest: &[u16], std: &[Handle; 3]) -> Outcome {
    let mut arg = trim_start(rest);
    if arg.len() >= 2 && arg[0] == u16::from(b'/') {
        return match lower(arg[1]) {
            c if c == u16::from(b'a') => unsupported(b"set /a"),
            c if c == u16::from(b'p') => unsupported(b"set /p"),
            _ => unsupported(b"set with a switch"),
        };
    }
    // `set "N=v"`: the text between the first and the last quote.
    if arg.first() == Some(&u16::from(b'"')) {
        let last = arg.iter().rposition(|&c| c == u16::from(b'"')).unwrap_or(0);
        arg = if last > 0 { &arg[1..last] } else { &arg[1..] };
    }
    if let Some(eq) = arg.iter().position(|&c| c == u16::from(b'=')) {
        let name = &arg[..eq];
        let value = &arg[eq + 1..];
        if name.is_empty() {
            write_ascii(std[2], b"The syntax of the command is incorrect.\r\n");
            return failed(1);
        }
        set_var(name, if value.is_empty() { None } else { Some(value) });
        return DONE;
    }
    let prefix = trim(arg);
    if !list_vars(prefix, std[1]) {
        write_ascii(std[2], b"Environment variable ");
        write_text(std[2], prefix);
        write_ascii(std[2], b" not defined\r\n");
        return failed(1);
    }
    DONE
}

/// The environment's variables whose names start with `prefix` (all for
/// none), sorted by name as cmd shows them, without the `=X:` ones;
/// whether there was any.
fn list_vars(prefix: &[u16], out: Handle) -> bool {
    // SAFETY: the process's environment block, freed below.
    let block = unsafe { GetEnvironmentStringsW() };
    if block.is_null() {
        return false;
    }
    let mut entries = [(0usize, 0usize); 512];
    let mut count = 0;
    let mut at = 0;
    // SAFETY: the block is a run of NUL-terminated strings ended by an
    // empty one.
    let all = unsafe {
        let mut n = 0;
        while *block.add(n) != 0 || *block.add(n + 1) != 0 {
            n += 1;
        }
        core::slice::from_raw_parts(block, n + 1)
    };
    while at < all.len() && all[at] != 0 {
        let len = all[at..].iter().position(|&c| c == 0).unwrap_or(all.len() - at);
        let e = &all[at..at + len];
        let named = e.first() != Some(&u16::from(b'='));
        if named
            && e.len() >= prefix.len()
            && same_nocase(&e[..prefix.len()], prefix)
            && count < 512
        {
            entries[count] = (at, len);
            count += 1;
        }
        at += len + 1;
    }
    // Sorted without regard to case (insertion sort: a few hundred).
    let key = |(s, l): (usize, usize)| &all[s..s + l];
    for i in 1..count {
        let mut j = i;
        while j > 0 && {
            let (a, b) = (key(entries[j - 1]), key(entries[j]));
            a.iter().map(|&c| upper(c)).cmp(b.iter().map(|&c| upper(c)))
                == core::cmp::Ordering::Greater
        } {
            entries.swap(j - 1, j);
            j -= 1;
        }
    }
    for &e in &entries[..count] {
        write_text(out, key(e));
        write_ascii(out, b"\r\n");
    }
    // SAFETY: the block GetEnvironmentStringsW gave.
    unsafe { FreeEnvironmentStringsW(block) };
    count > 0
}

/// `type <file>`: its bytes, as they are, on standard output.
fn type_file(rest: &[u16], std: &[Handle; 3]) -> Outcome {
    let arg = trim(rest);
    if arg.is_empty() {
        write_ascii(std[2], b"The syntax of the command is incorrect.\r\n");
        return failed(1);
    }
    let mut path = Short::new();
    let quoted = arg[0] == u16::from(b'"');
    let mut spaces = false;
    for &c in arg {
        if c == u16::from(b'"') {
            continue;
        }
        spaces |= is_space(c);
        path.push(c);
    }
    if (spaces && !quoted)
        || path.as_slice().iter().any(|&c| c == u16::from(b'*') || c == u16::from(b'?'))
    {
        return unsupported(b"type of several files");
    }
    // SAFETY: a NUL-terminated path; our buffer.
    unsafe {
        let h = CreateFileW(
            path.ptr(),
            GENERIC_READ,
            7,
            core::ptr::null(),
            OPEN_EXISTING,
            0,
            core::ptr::null_mut(),
        );
        if h as isize == -1 {
            write_ascii(std[2], b"The system cannot find the file specified.\r\n");
            return failed(1);
        }
        let mut buf = [0u8; 4096];
        let mut got = 0;
        while ReadFile(h, buf.as_mut_ptr(), 4096, &mut got, core::ptr::null_mut()) != 0 && got > 0 {
            let mut written = 0;
            WriteFile(std[1], buf.as_ptr(), got, &mut written, core::ptr::null_mut());
        }
        CloseHandle(h);
    }
    DONE
}

/// `dir`'s attribute letters (`help dir`).
fn attribute_bit(letter: u16) -> u32 {
    match upper(letter) {
        c if c == u16::from(b'D') => FILE_ATTRIBUTE_DIRECTORY,
        c if c == u16::from(b'R') => FILE_ATTRIBUTE_READONLY,
        c if c == u16::from(b'H') => FILE_ATTRIBUTE_HIDDEN,
        c if c == u16::from(b'A') => FILE_ATTRIBUTE_ARCHIVE,
        c if c == u16::from(b'S') => FILE_ATTRIBUTE_SYSTEM,
        c if c == u16::from(b'L') => FILE_ATTRIBUTE_REPARSE_POINT,
        c if c == u16::from(b'O') => FILE_ATTRIBUTE_OFFLINE,
        c if c == u16::from(b'I') => FILE_ATTRIBUTE_NOT_CONTENT_INDEXED,
        _ => 0,
    }
}

/// `dir [path] [/b] [/a[[:]attributes]]`, in the default format: the
/// volume's label and serial number, ` Directory of <dir>`, a line per
/// entry (date and time of the last write, `<DIR>` or the size, the
/// name in column 40), the count of files and their bytes and the count
/// of directories and the bytes free.
fn dir(rest: &[u16], std: &[Handle; 3]) -> Outcome {
    let mut bare = false;
    // Attributes required set and required clear; hidden and system
    // files are left out unless /a is given.
    let mut want = 0u32;
    let mut not = FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM;
    let mut path = Short::new();
    let mut i = 0;
    while i < rest.len() {
        if is_space(rest[i]) {
            i += 1;
            continue;
        }
        if rest[i] == u16::from(b'/') {
            let end = rest[i + 1..]
                .iter()
                .position(|&c| is_space(c) || c == u16::from(b'/'))
                .map_or(rest.len(), |p| i + 1 + p);
            let sw = &rest[i + 1..end];
            i = end;
            match sw.first().map(|&c| upper(c)) {
                Some(c) if c == u16::from(b'B') && sw.len() == 1 => bare = true,
                Some(c) if c == u16::from(b'A') => {
                    not = 0;
                    want = 0;
                    let mut letters = &sw[1..];
                    if letters.first() == Some(&u16::from(b':')) {
                        letters = &letters[1..];
                    }
                    let mut negate = false;
                    for &l in letters {
                        if l == u16::from(b'-') {
                            negate = true;
                            continue;
                        }
                        let bit = attribute_bit(l);
                        if bit == 0 {
                            write_ascii(std[2], b"Parameter format not correct - \"");
                            write_text(std[2], letters);
                            write_ascii(std[2], b"\".\r\n");
                            return failed(1);
                        }
                        if negate {
                            not |= bit
                        } else {
                            want |= bit
                        }
                        negate = false;
                    }
                }
                _ => {
                    let mut what = [0u8; 24];
                    let prefix = b"dir /";
                    what[..prefix.len()].copy_from_slice(prefix);
                    let mut n = prefix.len();
                    for &c in sw.iter().take(8) {
                        what[n] = if c < 128 { c as u8 } else { b'?' };
                        n += 1;
                    }
                    return unsupported(&what[..n]);
                }
            }
            continue;
        }
        if path.n > 0 {
            return unsupported(b"dir of several paths");
        }
        // A path: quoted, or up to whitespace.
        if rest[i] == u16::from(b'"') {
            i += 1;
            while i < rest.len() && rest[i] != u16::from(b'"') {
                path.push(rest[i]);
                i += 1;
            }
            i += 1;
        } else {
            while i < rest.len() && !is_space(rest[i]) && rest[i] != u16::from(b'/') {
                path.push(rest[i]);
                i += 1;
            }
        }
    }
    if path.n == 0 {
        path.push(u16::from(b'.'));
    }
    let mut full = Short::new();
    // SAFETY: a NUL-terminated path; our buffer.
    let n = unsafe { GetFullPathNameW(path.ptr(), 590, full.b.as_mut_ptr(), core::ptr::null_mut()) }
        as usize;
    if n == 0 || n >= 590 {
        write_ascii(
            std[2],
            b"The filename, directory name, or volume label syntax is incorrect.\r\n",
        );
        return failed(1);
    }
    full.n = n;
    // A directory: its entries; else a name or pattern in its directory.
    let wild = full.as_slice().iter().any(|&c| c == u16::from(b'*') || c == u16::from(b'?'));
    let a = attributes(full.as_slice());
    let mut pattern = Short::new();
    pattern.push_all(full.as_slice());
    let mut shown = Short::new();
    if !wild && a != INVALID_FILE_ATTRIBUTES && a & FILE_ATTRIBUTE_DIRECTORY != 0 {
        if full.n > 3 && full.b[full.n - 1] == u16::from(b'\\') {
            full.n -= 1;
            pattern.n -= 1;
        }
        shown.push_all(full.as_slice());
        if pattern.b[pattern.n - 1] != u16::from(b'\\') {
            pattern.push(u16::from(b'\\'));
        }
        pattern.push(u16::from(b'*'));
    } else {
        let slash = full.as_slice().iter().rposition(|&c| c == u16::from(b'\\')).unwrap_or(0);
        shown.push_all(&full.as_slice()[..slash.max(2)]);
        if shown.n == 2 {
            shown.push(u16::from(b'\\'));
        }
    }
    let out = std[1];
    if !bare {
        volume_header(full.b[0], out);
        let mut l = Short::new();
        l.push_str(" Directory of ");
        l.push_all(shown.as_slice());
        l.push_str("\r\n\r\n");
        write_text(out, l.as_slice());
    }
    let mut data: FindData = FindData {
        attributes: 0,
        created: [0; 2],
        accessed: [0; 2],
        written: [0; 2],
        size_high: 0,
        size_low: 0,
        reserved: [0; 2],
        name: [0; 260],
        short_name: [0; 14],
    };
    // SAFETY: a NUL-terminated pattern; our structure.
    let find = unsafe { FindFirstFileW(pattern.ptr(), &mut data) };
    let (mut files, mut dirs, mut bytes) = (0u64, 0u64, 0u64);
    if find as isize != -1 {
        loop {
            let attrs = data.attributes;
            let name_len = data.name.iter().position(|&c| c == 0).unwrap_or(260);
            let name = &data.name[..name_len];
            let dot = same_ascii(name, ".") || same_ascii(name, "..");
            if attrs & want == want && attrs & not == 0 && !(bare && dot) {
                let is_dir = attrs & FILE_ATTRIBUTE_DIRECTORY != 0;
                let size = u64::from(data.size_high) << 32 | u64::from(data.size_low);
                if is_dir {
                    dirs += 1;
                } else {
                    files += 1;
                    bytes += size;
                }
                let mut l = Short::new();
                if !bare {
                    push_file_time(&mut l, &data.written);
                    if is_dir {
                        l.push_str("    <DIR>          ");
                    } else {
                        l.push_number(size, 18, true);
                        l.push(u16::from(b' '));
                    }
                }
                l.push_all(name);
                l.push_str("\r\n");
                write_text(out, l.as_slice());
            }
            // SAFETY: our search handle and structure.
            if unsafe { FindNextFileW(find, &mut data) } == 0 {
                break;
            }
        }
        // SAFETY: our search handle.
        unsafe { FindClose(find) };
    }
    if files + dirs == 0 {
        write_ascii(std[2], b"File Not Found\r\n");
        return failed(1);
    }
    if !bare {
        let mut l = Short::new();
        l.push_number(files, 16, true);
        l.push_str(" File(s) ");
        l.push_number(bytes, 14, true);
        l.push_str(" bytes\r\n");
        let mut free = 0u64;
        let (mut total, mut all_free) = (0u64, 0u64);
        // SAFETY: a NUL-terminated directory; our outputs.
        unsafe { GetDiskFreeSpaceExW(shown.ptr(), &mut free, &mut total, &mut all_free) };
        l.push_number(dirs, 16, true);
        l.push_str(" Dir(s) ");
        l.push_number(free, 15, true);
        l.push_str(" bytes free\r\n");
        write_text(out, l.as_slice());
    }
    DONE
}

/// ` Volume in drive C is LABEL` (or `has no label.`), ` Volume Serial
/// Number is XXXX-XXXX` and a blank line.
fn volume_header(drive: u16, out: Handle) {
    let mut root = Short::new();
    root.push_all(&[upper(drive), u16::from(b':'), u16::from(b'\\')]);
    let mut label = [0u16; 261];
    let mut serial = 0u32;
    // SAFETY: a NUL-terminated root; our buffers.
    let ok = unsafe {
        GetVolumeInformationW(
            root.ptr(),
            label.as_mut_ptr(),
            261,
            &mut serial,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            0,
        )
    } != 0;
    let label_len = label.iter().position(|&c| c == 0).unwrap_or(0);
    let mut l = Short::new();
    l.push_str(" Volume in drive ");
    l.push(upper(drive));
    if ok && label_len > 0 {
        l.push_str(" is ");
        l.push_all(&label[..label_len]);
    } else {
        l.push_str(" has no label.");
    }
    l.push_str("\r\n Volume Serial Number is ");
    for (k, shift) in [28u32, 24, 20, 16, 12, 8, 4, 0].into_iter().enumerate() {
        if k == 4 {
            l.push(u16::from(b'-'));
        }
        l.push(u16::from(b"0123456789ABCDEF"[(serial >> shift & 0xf) as usize]));
    }
    l.push_str("\r\n\r\n");
    write_text(out, l.as_slice());
}

/// `MM/DD/YYYY  hh:mm AM`: a file time in local time, as `dir` shows it
/// (the United States' format, which gala's locale is).
fn push_file_time(l: &mut Short, utc: &[u32; 2]) {
    let mut local = [0u32; 2];
    let mut st = SystemTime::default();
    // SAFETY: our structures.
    unsafe {
        FileTimeToLocalFileTime(utc, &mut local);
        FileTimeToSystemTime(&local, &mut st);
    }
    l.push_padded(st.month.into(), 2);
    l.push(u16::from(b'/'));
    l.push_padded(st.day.into(), 2);
    l.push(u16::from(b'/'));
    l.push_padded(st.year.into(), 4);
    l.push_str("  ");
    let hour12 = match st.hour % 12 {
        0 => 12,
        h => h,
    };
    l.push_padded(hour12.into(), 2);
    l.push(u16::from(b':'));
    l.push_padded(st.minute.into(), 2);
    l.push_str(if st.hour < 12 { " AM" } else { " PM" });
}

/// Ctrl+C and Ctrl+Break: handled (the program running gets them; the
/// prompt stays).
extern "system" fn on_ctrl(event: u32) -> Bool {
    Bool::from(event <= 1)
}

fn main() -> u32 {
    let (command, s_switch, mode) = after_switches(command_line());
    let mut sh = Shell::new(mode != Mode::Run);
    if mode == Mode::Run {
        let mut unquoted = Text::new();
        apply_quote_rule(command, s_switch, &mut unquoted);
        if let Err(code) = sh.run_line(unquoted.as_slice()) {
            return code;
        }
        return if sh.not_found { NOT_FOUND_EXIT } else { sh.errorlevel };
    }
    // SAFETY: a handler that lives as long as the process.
    unsafe { SetConsoleCtrlHandler(Some(on_ctrl), 1) };
    if mode == Mode::RunThenPrompt {
        let mut unquoted = Text::new();
        apply_quote_rule(command, s_switch, &mut unquoted);
        if let Err(code) = sh.run_line(unquoted.as_slice()) {
            return code;
        }
        return sh.interact(true);
    }
    let mut banner = Text::new();
    push_version(&mut banner);
    banner.push_str("\r\ngala's own cmd.exe, written from Microsoft's documentation.\r\n");
    write_text(stdout(), banner.as_slice());
    sh.interact(true)
}

#[unsafe(no_mangle)]
pub extern "C" fn mainCRTStartup() -> ! {
    let code = main();
    // SAFETY: ends the process.
    unsafe { ExitProcess(code) }
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    // SAFETY: ends the process.
    unsafe { ExitProcess(255) }
}
