//! cmd.exe's `/c` as programs use it (the UCRT's `_popen` and `system` run
//! `cmd.exe /c <command>`; PostgreSQL's initdb does), with the results
//! documented in `cmd /?` and Windows' observable behaviour:
//!
//! - `cmd /c exit 3`: exit code 3.
//! - The quote rules of `/c`: `"prog" child 7` keeps its quotes (exactly
//!   two, around an executable's name); `""prog" child 5"` has its first
//!   and last quote removed. The command's exit code is cmd's.
//! - Redirections: `> file` (stdout), `>> file` (appended), `< file`
//!   (stdin), `2>&1` (stderr where stdout goes).
//! - `echo text> file`: the text and CRLF.
//! - Through a pipe (`_popen`'s way): the command's output arrives at the
//!   pipe's read end, then end of file.
//! - An unknown command: exit code 1 (with `2> f`, `> f`, `< f` or no
//!   redirection: Windows 11 25H2), and on stderr "'name' is not recognized as an internal or external
//!   command," then "operable program or batch file.".
//!
//! - The program's command line is passed as written: the space before a
//!   removed redirection stays (`"prog" tail > f` ends with one space).
//!
//! The interactive prompt, its standard input a file (cmd reads its lines
//! from it as from the console, and echoes each after the prompt since no
//! console did), in a directory of its own (`a.txt`, 6 bytes, and `sub`):
//!
//! - The banner's first line `Microsoft Windows [Version M.m.B.R]` (the
//!   version RtlGetVersion gives), then a blank line before each prompt
//!   that follows a command; the prompt `$P$G` (the directory and `>`).
//! - `cd sub`, `cd` (prints it), `cd ..`; `type a.txt`; `set N=v`, `set
//!   N` (lists `N=v`), `%N%`; a program's exit code in `%ERRORLEVEL%`,
//!   9009 for a command not found; `&`, `&&`, `||`; `ver` (a blank line,
//!   then the version line); `exit 3` (exit code 3).
//! - `@echo off`: no prompt, but each line read from the file is still
//!   echoed as read (`@echo off` itself too, after the prompt before it);
//!   `echo` says `ECHO is off.`; the end of the input ends cmd.
//! - `dir`: the volume lines, ` Directory of <dir>`, `.`, `..` and `sub`
//!   as `<DIR>`, a.txt's size right-aligned so names start in column 40,
//!   the `File(s)` and `Dir(s)` lines; `dir /b` the names alone; a name
//!   that matches nothing `File Not Found`.
//! - `prompt` with the `$` codes `$P$G$_$Q$S$L$B$A$F$C$$`.
//! - `cmd /k echo kk`: no banner, the command, then the prompt.
//! - Pipelines: `echo piped | prog cat` (the space before `|` is echo's
//!   text), `prog print | prog cat`, three stages, `%ERRORLEVEL%` the
//!   last stage's exit code, `type a.txt | prog cat > f` (a stage's own
//!   redirection).
//!
//! The child modes of this program: `child N` (exit N), `print` ("hello"
//! on stdout), `cat` (stdin to stdout), `both` ("out" on stdout, "err" on
//! stderr), `tail` (exit with the number of spaces its command line ends
//! with); other arguments exit 99.
//!
//! Prints `cmd_test: ok` or exits with the number of the failing check.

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

#[link(name = "kernel32", kind = "raw-dylib")]
unsafe extern "system" {
    fn GetTempPathW(size: u32, buf: *mut u16) -> u32;
    fn GetLastError() -> u32;
    fn GetStdHandle(which: u32) -> Handle;
    fn WriteFile(h: Handle, buf: *const u8, len: u32, written: *mut u32, ov: *mut c_void) -> Bool;
    fn ReadFile(h: Handle, buf: *mut u8, len: u32, read: *mut u32, ov: *mut c_void) -> Bool;
    fn ExitProcess(code: u32) -> !;
    fn CloseHandle(h: Handle) -> Bool;
    fn GetCommandLineW() -> *const u16;
    fn GetModuleFileNameW(module: Handle, name: *mut u16, size: u32) -> u32;
    fn WaitForSingleObject(h: Handle, ms: u32) -> u32;
    fn GetExitCodeProcess(h: Handle, code: *mut u32) -> Bool;
    fn CreatePipe(
        read: *mut Handle,
        write: *mut Handle,
        sa: *const SecurityAttributes,
        size: u32,
    ) -> Bool;
    fn SetHandleInformation(h: Handle, mask: u32, flags: u32) -> Bool;
    fn CreateFileW(
        name: *const u16,
        access: u32,
        share: u32,
        sa: *const SecurityAttributes,
        disposition: u32,
        flags: u32,
        template: Handle,
    ) -> Handle;
    fn DeleteFileW(name: *const u16) -> Bool;
    fn CreateDirectoryW(name: *const u16, sa: *const SecurityAttributes) -> Bool;
    fn RemoveDirectoryW(name: *const u16) -> Bool;
    fn GetLongPathNameW(short: *const u16, long: *mut u16, size: u32) -> u32;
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

#[link(name = "ntdll", kind = "raw-dylib")]
unsafe extern "system" {
    fn RtlGetVersion(info: *mut u32) -> u32;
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
const CREATE_ALWAYS: u32 = 2;
const OPEN_EXISTING: u32 = 3;
const STARTF_USESTDHANDLES: u32 = 0x100;

fn out(text: &[u8]) {
    write_to(-11i32 as u32, text);
}

fn write_to(which: u32, text: &[u8]) {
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

fn hex(v: u32) -> [u8; 8] {
    let mut s = [0u8; 8];
    for (i, c) in s.iter_mut().enumerate() {
        let d = (v >> (28 - 4 * i)) & 0xf;
        *c = if d < 10 { b'0' + d as u8 } else { b'a' + d as u8 - 10 };
    }
    s
}

/// The checks' count, and the output of the cmd the checks are looking
/// at (`context`), printed when one of them fails: what cmd printed is
/// the answer to why.
struct Checks(core::cell::Cell<u32>, core::cell::RefCell<B>);

impl Checks {
    #[track_caller]
    fn ok(&self, cond: bool, got: u64) -> Result<(), u32> {
        self.0.set(self.0.get() + 1);
        if cond {
            return Ok(());
        }
        let text = self.1.borrow();
        if text.n > 0 {
            out(b"cmd_test: cmd's output (the failed check below): \"");
            for &b in text.get() {
                match b {
                    b'\r' => out(b"\\r"),
                    b'\n' => out(b"\\n"),
                    _ => out(&[b]),
                }
            }
            out(b"\"\r\n");
        }
        out(b"cmd_test: check ");
        out(&hex(self.0.get()));
        out(b" got ");
        out(&hex(got as u32));
        check_line(core::panic::Location::caller().line());
        out(b"\r\n");
        Err(self.0.get())
    }

    /// The output the next checks look at.
    fn context(&self, text: &[u8]) {
        let mut b = self.1.borrow_mut();
        b.b[..text.len()].copy_from_slice(text);
        b.n = text.len();
    }

    #[track_caller]
    fn eq(&self, got: u64, want: u64) -> Result<(), u32> {
        self.ok(got == want, got)
    }
}

/// A UTF-16 string being built, NUL-terminated.
struct W {
    b: [u16; 1024],
    n: usize,
}

impl W {
    fn new() -> W {
        W { b: [0; 1024], n: 0 }
    }

    fn s(mut self, text: &str) -> W {
        for c in text.encode_utf16() {
            self.b[self.n] = c;
            self.n += 1;
        }
        self
    }

    fn w(mut self, text: &[u16]) -> W {
        self.b[self.n..self.n + text.len()].copy_from_slice(text);
        self.n += text.len();
        self
    }

    fn ptr(&mut self) -> *mut u16 {
        self.b[self.n] = 0;
        self.b.as_mut_ptr()
    }
}

/// This program's path.
fn exe() -> ([u16; 260], usize) {
    let mut b = [0u16; 260];
    // SAFETY: our buffer.
    let n = unsafe { GetModuleFileNameW(core::ptr::null_mut(), b.as_mut_ptr(), 260) } as usize;
    (b, n)
}

/// The user's temporary directory, with its trailing backslash.
fn temp() -> ([u16; 260], usize) {
    let mut b = [0u16; 260];
    // SAFETY: our buffer.
    let n = unsafe { GetTempPathW(260, b.as_mut_ptr()) } as usize;
    (b, n)
}

/// Runs `line` (cmd's command line) with the given standard handles (null:
/// the inherited ones); its exit code.
fn run(line: &mut W, stdout: Handle, stderr: Handle) -> Option<u32> {
    run_in(line, core::ptr::null(), core::ptr::null_mut(), stdout, stderr)
}

/// `run` in directory `dir` (null: this one's) with standard input `stdin`
/// (null: the inherited one).
fn run_in(
    line: &mut W,
    dir: *const u16,
    stdin: Handle,
    stdout: Handle,
    stderr: Handle,
) -> Option<u32> {
    let mut cmd = W::new().s("C:\\Windows\\System32\\cmd.exe");
    let mut startup = [0u8; 104];
    startup[0] = 104;
    // SAFETY: plain calls; STARTUPINFOW's dwFlags at 60, handles at 80.
    unsafe {
        let std_in = if stdin.is_null() { GetStdHandle(-10i32 as u32) } else { stdin };
        let std_out = if stdout.is_null() { GetStdHandle(-11i32 as u32) } else { stdout };
        let std_err = if stderr.is_null() { GetStdHandle(-12i32 as u32) } else { stderr };
        startup[60..64].copy_from_slice(&STARTF_USESTDHANDLES.to_le_bytes());
        startup[80..88].copy_from_slice(&(std_in as u64).to_le_bytes());
        startup[88..96].copy_from_slice(&(std_out as u64).to_le_bytes());
        startup[96..104].copy_from_slice(&(std_err as u64).to_le_bytes());
        let mut info = [0usize; 3];
        let null = core::ptr::null_mut();
        if CreateProcessW(
            cmd.ptr(),
            line.ptr(),
            null,
            null,
            1,
            0,
            null,
            dir,
            startup.as_ptr(),
            &mut info,
        ) == 0
        {
            return None;
        }
        WaitForSingleObject(info[0] as Handle, 30_000);
        let mut code = 0;
        GetExitCodeProcess(info[0] as Handle, &mut code);
        CloseHandle(info[0] as Handle);
        CloseHandle(info[1] as Handle);
        Some(code)
    }
}

/// The contents of file `path` (up to 256 bytes).
fn read_file(path: &mut W, buf: &mut [u8; 256]) -> usize {
    // SAFETY: plain calls with our buffers.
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
            return 0;
        }
        let mut n = 0;
        ReadFile(h, buf.as_mut_ptr(), 256, &mut n, core::ptr::null_mut());
        CloseHandle(h);
        n as usize
    }
}

fn write_file(path: &mut W, data: &[u8]) {
    // SAFETY: plain calls with our buffers.
    unsafe {
        let h = CreateFileW(
            path.ptr(),
            GENERIC_WRITE,
            0,
            core::ptr::null(),
            CREATE_ALWAYS,
            0,
            core::ptr::null_mut(),
        );
        let mut n = 0;
        WriteFile(h, data.as_ptr(), data.len() as u32, &mut n, core::ptr::null_mut());
        CloseHandle(h);
    }
}

/// Bytes being built (a script, an expected piece of output).
struct B {
    b: [u8; 8192],
    n: usize,
}

impl B {
    fn new() -> B {
        B { b: [0; 8192], n: 0 }
    }

    fn s(mut self, text: &str) -> B {
        self.b[self.n..self.n + text.len()].copy_from_slice(text.as_bytes());
        self.n += text.len();
        self
    }

    /// UTF-16 text, as UTF-8.
    fn w(mut self, text: &[u16]) -> B {
        for c in char::decode_utf16(text.iter().copied()) {
            let mut e = [0u8; 4];
            let e = c.unwrap_or('?').encode_utf8(&mut e);
            self.b[self.n..self.n + e.len()].copy_from_slice(e.as_bytes());
            self.n += e.len();
        }
        self
    }

    fn get(&self) -> &[u8] {
        &self.b[..self.n]
    }
}

/// Where `needle` is in `hay`.
fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    hay.windows(needle.len()).position(|w| w == needle)
}

fn has(hay: &[u8], needle: &B) -> bool {
    find(hay, needle.get()).is_some()
}

/// The line of `hay` that ends with `end` (without its CR LF).
fn line_ending(hay: &[u8], end: &[u8]) -> Option<(usize, usize)> {
    let mut start = 0;
    for line in hay.split(|&b| b == b'\n') {
        let l = line.strip_suffix(b"\r").unwrap_or(line);
        if l.ends_with(end) {
            return Some((start, start + l.len()));
        }
        start += line.len() + 1;
    }
    None
}

/// The interactive prompt: `script` written to a file that is cmd's
/// standard input, cmd (command line `line`) started in `dir` with its
/// standard output and error to another file; (its exit code, that
/// file's contents) in `out`.
fn run_prompt(line: &str, script: &B, dir: &[u16], tmp: &[u16], out: &mut B) -> u32 {
    let null = core::ptr::null_mut();
    let sa = SecurityAttributes { length: 24, descriptor: null, inherit: 1 };
    let mut in_path = W::new().w(tmp).s("cmd_test_script.txt");
    let mut out_path = W::new().w(tmp).s("cmd_test_prompt.txt");
    write_file(&mut in_path, script.get());
    // SAFETY: plain calls with our paths, attributes and buffers.
    unsafe {
        let input = CreateFileW(in_path.ptr(), GENERIC_READ, 7, &sa, OPEN_EXISTING, 0, null);
        let output = CreateFileW(out_path.ptr(), GENERIC_WRITE, 7, &sa, CREATE_ALWAYS, 0, null);
        let mut d = W::new().w(dir);
        let code = run_in(&mut W::new().s(line), d.ptr(), input, output, output).unwrap_or(99);
        CloseHandle(input);
        CloseHandle(output);
        let h =
            CreateFileW(out_path.ptr(), GENERIC_READ, 7, core::ptr::null(), OPEN_EXISTING, 0, null);
        out.n = 0;
        let mut got = 0;
        while out.n < out.b.len()
            && ReadFile(
                h,
                out.b.as_mut_ptr().add(out.n),
                (out.b.len() - out.n) as u32,
                &mut got,
                null,
            ) != 0
            && got > 0
        {
            out.n += got as usize;
        }
        CloseHandle(h);
        DeleteFileW(in_path.ptr());
        DeleteFileW(out_path.ptr());
        code
    }
}

/// The version line cmd prints: `Microsoft Windows [Version M.m.B.` (the
/// revision after it is the registry's UBR).
fn version_line() -> B {
    let mut info = [0u32; 70];
    info[0] = 276;
    // SAFETY: an OSVERSIONINFOW-sized buffer with its size.
    unsafe { RtlGetVersion(info.as_mut_ptr()) };
    let mut b = B::new().s("Microsoft Windows [Version ");
    for (i, v) in [info[1], info[2], info[3]].into_iter().enumerate() {
        let mut digits = [0u8; 10];
        let (mut n, mut len) = (v, 0);
        loop {
            digits[9 - len] = b'0' + (n % 10) as u8;
            len += 1;
            n /= 10;
            if n == 0 {
                break;
            }
        }
        b.b[b.n..b.n + len].copy_from_slice(&digits[10 - len..]);
        b.n += len;
        if i < 3 {
            b = b.s(".");
        }
    }
    b
}

/// The interactive prompt's checks (the module comment), in a directory
/// of their own under `tmp`.
fn prompt_tests(c: &Checks, me: &[u16], tmp: &[u16]) -> Result<(), u32> {
    // The long form of the temporary directory: the prompt shows the
    // directory as cmd was given it, and %TEMP% may be a short name.
    let mut long = [0u16; 260];
    let mut t = W::new().w(tmp);
    // SAFETY: our buffers.
    let ln = unsafe { GetLongPathNameW(t.ptr(), long.as_mut_ptr(), 260) } as usize;
    c.ok(ln > 0 && ln < 260, ln as u64)?;
    let dir_w = W::new().w(&long[..ln]).s("cmd_test_dir");
    let dir = &dir_w.b[..dir_w.n];
    // SAFETY: our paths.
    unsafe {
        CreateDirectoryW(W::new().w(dir).ptr(), core::ptr::null());
        write_file(&mut W::new().w(dir).s("\\a.txt"), b"text\r\n");
        CreateDirectoryW(W::new().w(dir).s("\\sub").ptr(), core::ptr::null());
    }
    let d = || B::new().s("\r\n\r\n").w(dir);
    let mut out = B::new();

    // Commands, a program, errorlevels, command lists, ver, exit N.
    let script = B::new()
        .s("echo hi\r\ncd sub\r\ncd\r\ncd ..\r\ntype a.txt\r\nset CMDTEST_X=abc\r\nset CMDTEST_X\r\n")
        .s("echo [%CMDTEST_X%]\r\n\"")
        .w(me)
        .s("\" child 4\r\necho [%ERRORLEVEL%]\r\nnosuchprogram\r\necho [%ERRORLEVEL%]\r\n")
        .s("echo one& echo two\r\n\"")
        .w(me)
        .s("\" child 0 && echo and-ran\r\n\"")
        .w(me)
        .s("\" child 1 && echo and-skipped\r\n\"")
        .w(me)
        .s("\" child 1 || echo or-ran\r\nver\r\nexit 3\r\n");
    let code = run_prompt("cmd.exe", &script, dir, tmp, &mut out);
    let o = out.get();
    c.context(o);
    c.eq(code.into(), 3)?;
    c.ok(o.starts_with(version_line().get()), o.len() as u64)?;
    let want = d()
        .s(">echo hi\r\nhi\r\n")
        .s("\r\n")
        .w(dir)
        .s(">cd sub\r\n")
        .s("\r\n")
        .w(dir)
        .s("\\sub>cd\r\n")
        .w(dir)
        .s("\\sub\r\n\r\n")
        .w(dir)
        .s("\\sub>cd ..\r\n\r\n")
        .w(dir)
        .s(">type a.txt\r\ntext\r\n\r\n")
        .w(dir)
        .s(">set CMDTEST_X=abc\r\n\r\n")
        .w(dir)
        .s(">set CMDTEST_X\r\nCMDTEST_X=abc\r\n\r\n");
    c.ok(has(o, &want), o.len() as u64)?;
    c.ok(has(o, &B::new().s("\r\n[abc]\r\n")), 0)?;
    c.ok(has(o, &B::new().s("\r\n[4]\r\n")), 0)?;
    c.ok(
        has(
            o,
            &B::new()
                .s("'nosuchprogram' is not recognized as an internal or external command,\r\n"),
        ),
        0,
    )?;
    c.ok(has(o, &B::new().s("\r\n[9009]\r\n")), 0)?;
    c.ok(has(o, &B::new().s("\r\none\r\ntwo\r\n")), 0)?;
    c.ok(has(o, &B::new().s("\r\nand-ran\r\n")), 0)?;
    c.ok(!has(o, &B::new().s("\r\nand-skipped\r\n")), 0)?;
    c.ok(has(o, &B::new().s("\r\nor-ran\r\n")), 0)?;
    let ver = B::new().w(dir).s(">ver\r\n\r\n");
    let at = find(o, ver.get()).unwrap_or(0);
    c.ok(at > 0 && o[at + ver.n..].starts_with(version_line().get()), at as u64)?;
    c.ok(has(o, &d().s(">exit 3")), 0)?;

    // echo off: no prompt; the end of the input ends cmd.
    let script = B::new().s("@echo off\r\necho one\r\necho\r\ncd\r\n");
    let code = run_prompt("cmd.exe", &script, dir, tmp, &mut out);
    let o = out.get();
    c.context(o);
    c.ok(code != 259 && code != 99, code.into())?;
    // A line read from a file is echoed as read, `@` and all, after
    // `echo off` too: only the prompt (and the blank line before it) goes.
    let want = B::new()
        .w(dir)
        .s(">@echo off\r\necho one\r\none\r\necho\r\nECHO is off.\r\ncd\r\n")
        .w(dir)
        .s("\r\n");
    c.ok(o.ends_with(want.get()), o.len() as u64)?;
    c.ok(!has(o, &B::new().s(">echo one")), 0)?;

    // dir.
    let script = B::new().s("dir\r\ndir /b\r\ndir nosuchfile\r\nexit\r\n");
    let code = run_prompt("cmd.exe", &script, dir, tmp, &mut out);
    let o = out.get();
    c.context(o);
    // `exit` without a number: %ERRORLEVEL%, which File Not Found set to 1.
    c.eq(code.into(), 1)?;
    c.ok(has(o, &B::new().s(">dir\r\n Volume in drive ")), o.len() as u64)?;
    c.ok(has(o, &B::new().s("\r\n Volume Serial Number is ")), 0)?;
    c.ok(has(o, &B::new().s("\r\n\r\n Directory of ").w(dir).s("\r\n\r\n")), 0)?;
    c.ok(has(o, &B::new().s("    <DIR>          .\r\n")), 0)?;
    c.ok(has(o, &B::new().s("    <DIR>          ..\r\n")), 0)?;
    c.ok(has(o, &B::new().s("    <DIR>          sub\r\n")), 0)?;
    // a.txt: the date (MM/DD/YYYY), two spaces, the time, its size
    // right-aligned before column 39, its name from column 40.
    let (start, end) = line_ending(o, b" a.txt").unwrap_or((0, 0));
    let l = &o[start..end];
    c.eq(l.len() as u64, 44)?;
    c.ok(l[2] == b'/' && l[5] == b'/' && &l[10..12] == b"  " && l[14] == b':', 0)?;
    c.ok(l[20..37].iter().all(|&b| b == b' ') && l[37] == b'6', 0)?;
    c.ok(has(o, &B::new().s("\r\n               1 File(s)              6 bytes\r\n")), 0)?;
    c.ok(has(o, &B::new().s("\r\n               3 Dir(s) ")), 0)?;
    c.ok(has(o, &B::new().s(" bytes free\r\n")), 0)?;
    c.ok(
        has(o, &B::new().s(">dir /b\r\na.txt\r\nsub\r\n"))
            || has(o, &B::new().s(">dir /b\r\nsub\r\na.txt\r\n")),
        0,
    )?;
    c.ok(has(o, &B::new().s("\r\nFile Not Found\r\n")), 0)?;

    // PROMPT's $ codes.
    let script = B::new().s("prompt $P$G$_[$Q$S$L$B$A$F$C$$]\r\necho x\r\nexit\r\n");
    run_prompt("cmd.exe", &script, dir, tmp, &mut out);
    let o = out.get();
    c.context(o);
    c.ok(has(o, &d().s(">\r\n[= <|&)($]echo x\r\nx\r\n")), o.len() as u64)?;

    // /k: the command first, no banner.
    let script = B::new().s("exit 7\r\n");
    let code = run_prompt("cmd.exe /k echo kk", &script, dir, tmp, &mut out);
    let o = out.get();
    c.context(o);
    c.eq(code.into(), 7)?;
    c.ok(o.starts_with(b"kk\r\n"), o.len() as u64)?;
    c.ok(has(o, &B::new().s("kk\r\n\r\n").w(dir).s(">exit 7")), 0)?;

    // Pipelines: an internal command's output (the space before `|` is
    // echo's: "piped "), a program's, three stages, the last stage's exit
    // code in %ERRORLEVEL%, and a stage's own redirection.
    let script = B::new()
        .s("echo piped | \"")
        .w(me)
        .s("\" cat\r\n\"")
        .w(me)
        .s("\" print | \"")
        .w(me)
        .s("\" cat\r\necho three| \"")
        .w(me)
        .s("\" cat | \"")
        .w(me)
        .s("\" cat\r\n\"")
        .w(me)
        .s("\" child 0 | \"")
        .w(me)
        .s("\" child 6\r\necho [%ERRORLEVEL%]\r\ntype a.txt | \"")
        .w(me)
        .s("\" cat > piped.txt\r\ntype piped.txt\r\nexit\r\n");
    let code = run_prompt("cmd.exe", &script, dir, tmp, &mut out);
    let o = out.get();
    c.context(o);
    c.eq(code.into(), 0)?;
    c.ok(has(o, &B::new().s("\r\npiped \r\n\r\n")), o.len() as u64)?;
    c.ok(has(o, &B::new().s(" cat\r\nhello\r\n")), 0)?;
    c.ok(has(o, &B::new().s(" cat\r\nthree\r\n\r\n")), 0)?;
    c.ok(has(o, &B::new().s("\r\n[6]\r\n")), 0)?;
    c.ok(has(o, &B::new().s(">type piped.txt\r\ntext\r\n")), 0)?;

    // SAFETY: our paths.
    unsafe {
        DeleteFileW(W::new().w(dir).s("\\piped.txt").ptr());
        DeleteFileW(W::new().w(dir).s("\\a.txt").ptr());
        RemoveDirectoryW(W::new().w(dir).s("\\sub").ptr());
        RemoveDirectoryW(W::new().w(dir).ptr());
    }
    Ok(())
}

fn run_tests() -> Result<(), u32> {
    let c = Checks(core::cell::Cell::new(0), core::cell::RefCell::new(B::new()));
    let (path, n) = exe();
    let me = &path[..n];
    let null = core::ptr::null_mut();
    let mut buf = [0u8; 256];

    // exit N.
    c.eq(run(&mut W::new().s("cmd.exe /c exit 3"), null, null).unwrap_or(99).into(), 3)?;
    // Quotes kept: exactly two, around the program's name.
    let mut line = W::new().s("cmd.exe /c \"").w(me).s("\" child 7");
    c.eq(run(&mut line, null, null).unwrap_or(99).into(), 7)?;
    // Quotes stripped: the first and the last.
    let mut line = W::new().s("cmd.exe /c \"\"").w(me).s("\" child 5\"");
    c.eq(run(&mut line, null, null).unwrap_or(99).into(), 5)?;

    // Redirections.
    // In %TEMP% (C:\gala is gala's layout), quoted in the command lines
    // since the user's profile path may hold spaces; a line with more than
    // two quotes is wrapped in one more pair, which cmd strips.
    let (tmp, tn) = temp();
    let tmp = &tmp[..tn];
    let out_file = || W::new().w(tmp).s("cmd_test_out.txt");
    let in_file = || W::new().w(tmp).s("cmd_test_in.txt");
    // The space before a redirection stays on the program's command line
    // (Windows 11 25H2).
    let mut line =
        W::new().s("cmd.exe /c \"\"").w(me).s("\" tail > \"").w(tmp).s("cmd_test_out.txt\"\"");
    c.eq(run(&mut line, null, null).unwrap_or(99).into(), 1)?;
    let mut line =
        W::new().s("cmd.exe /c \"\"").w(me).s("\" print > \"").w(tmp).s("cmd_test_out.txt\"\"");
    c.eq(run(&mut line, null, null).unwrap_or(99).into(), 0)?;
    let got = read_file(&mut out_file(), &mut buf);
    c.ok(&buf[..got] == b"hello", got as u64)?;
    let mut line =
        W::new().s("cmd.exe /c \"\"").w(me).s("\" print >> \"").w(tmp).s("cmd_test_out.txt\"\"");
    c.eq(run(&mut line, null, null).unwrap_or(99).into(), 0)?;
    let got = read_file(&mut out_file(), &mut buf);
    c.ok(&buf[..got] == b"hellohello", got as u64)?;
    write_file(&mut in_file(), b"from a file");
    let mut line = W::new()
        .s("cmd.exe /c \"\"")
        .w(me)
        .s("\" cat < \"")
        .w(tmp)
        .s("cmd_test_in.txt\" > \"")
        .w(tmp)
        .s("cmd_test_out.txt\"\"");
    c.eq(run(&mut line, null, null).unwrap_or(99).into(), 0)?;
    let got = read_file(&mut out_file(), &mut buf);
    c.ok(&buf[..got] == b"from a file", got as u64)?;
    let mut line =
        W::new().s("cmd.exe /c \"\"").w(me).s("\" both > \"").w(tmp).s("cmd_test_out.txt\" 2>&1\"");
    c.eq(run(&mut line, null, null).unwrap_or(99).into(), 0)?;
    let got = read_file(&mut out_file(), &mut buf);
    c.ok(&buf[..got] == b"outerr", got as u64)?;

    // echo.
    let mut line = W::new().s("cmd.exe /c echo hello world> \"").w(tmp).s("cmd_test_out.txt\"");
    c.eq(run(&mut line, null, null).unwrap_or(99).into(), 0)?;
    let got = read_file(&mut out_file(), &mut buf);
    c.ok(&buf[..got] == b"hello world\r\n", got as u64)?;

    // Through a pipe, as _popen does.
    let sa = SecurityAttributes { length: 24, descriptor: null, inherit: 1 };
    let (mut r, mut w) = (null, null);
    // SAFETY: plain calls with our handles.
    unsafe {
        c.ok(CreatePipe(&mut r, &mut w, &sa, 0) != 0, GetLastError().into())?;
        SetHandleInformation(r, 1, 0);
        let mut line = W::new().s("cmd.exe /c \"").w(me).s("\" print");
        c.eq(run(&mut line, w, null).unwrap_or(99).into(), 0)?;
        CloseHandle(w);
        let mut got = 0;
        let mut total = 0;
        while ReadFile(r, buf.as_mut_ptr().add(total), (256 - total) as u32, &mut got, null) != 0
            && got > 0
        {
            total += got as usize;
        }
        c.ok(&buf[..total] == b"hello", total as u64)?;
        CloseHandle(r);
    }

    // An unknown command: the message on stderr, and exit code 1 whatever
    // the line redirects (Windows 11 25H2 measured 1 with `2>`, `>`, `<`
    // and none).
    let want: &[u8] = b"'nosuchprogram' is not recognized as an internal or external command,\r\noperable program or batch file.\r\n";
    let mut line = W::new().s("cmd.exe /c nosuchprogram 2> \"").w(tmp).s("cmd_test_out.txt\"");
    c.eq(run(&mut line, null, null).unwrap_or(99).into(), 1)?;
    let got = read_file(&mut out_file(), &mut buf);
    c.ok(&buf[..got] == want, got as u64)?;
    // `< f` (the input file written above) and `> f`, stderr to the file
    // given as cmd's.
    let sa = SecurityAttributes { length: 24, descriptor: null, inherit: 1 };
    let err_file = || W::new().w(tmp).s("cmd_test_err.txt");
    // SAFETY: our path and attributes.
    let err =
        unsafe { CreateFileW(err_file().ptr(), GENERIC_WRITE, 7, &sa, CREATE_ALWAYS, 0, null) };
    c.ok(err as isize != -1, 0)?;
    let mut line = W::new().s("cmd.exe /c nosuchprogram < \"").w(tmp).s("cmd_test_in.txt\"");
    c.eq(run(&mut line, null, err).unwrap_or(99).into(), 1)?;
    let mut line = W::new().s("cmd.exe /c nosuchprogram > \"").w(tmp).s("cmd_test_out.txt\"");
    c.eq(run(&mut line, null, err).unwrap_or(99).into(), 1)?;
    // SAFETY: our handle.
    unsafe { CloseHandle(err) };
    let got = read_file(&mut err_file(), &mut buf);
    c.ok(got == 2 * want.len() && buf[..want.len()] == *want, got as u64)?;
    // The same with stderr handed to cmd (no redirection on the line).
    // SAFETY: our path and attributes.
    let err =
        unsafe { CreateFileW(out_file().ptr(), GENERIC_WRITE, 7, &sa, CREATE_ALWAYS, 0, null) };
    c.ok(err as isize != -1, 0)?;
    let mut line = W::new().s("cmd.exe /c nosuchprogram");
    c.eq(run(&mut line, null, err).unwrap_or(99).into(), 1)?;
    // SAFETY: our handle.
    unsafe { CloseHandle(err) };
    let got = read_file(&mut out_file(), &mut buf);
    c.ok(&buf[..got] == want, got as u64)?;

    // SAFETY: our paths.
    unsafe {
        DeleteFileW(out_file().ptr());
        DeleteFileW(in_file().ptr());
        DeleteFileW(err_file().ptr());
    }
    prompt_tests(&c, me, tmp)
}

/// The child modes; None if this is not a child.
fn child() -> Option<u32> {
    // SAFETY: the process's command line.
    let line = unsafe { GetCommandLineW() };
    let mut n = 0;
    // SAFETY: a NUL-terminated string.
    while unsafe { *line.add(n) } != 0 {
        n += 1;
    }
    // SAFETY: `n` units.
    let whole = unsafe { core::slice::from_raw_parts(line, n) };
    // cmd passes a command line as written, the spaces before a removed
    // redirection included (`"prog" print > f` gives `"prog" print `, as
    // `echo x > f` writes "x "): the modes are matched without them.
    let s = &whole[..whole.iter().rposition(|&c| c != u16::from(b' ')).map_or(0, |l| l + 1)];
    let trailing = (whole.len() - s.len()) as u32;
    let ends = |t: &str| {
        let t: [u16; 16] = core::array::from_fn(|i| t.encode_utf16().nth(i).unwrap_or(0));
        let len = t.iter().position(|&c| c == 0).unwrap_or(16);
        s.ends_with(&t[..len])
    };
    if ends(" print") {
        out(b"hello");
        return Some(0);
    }
    // "tail": exits with the number of spaces its command line ends with.
    if ends(" tail") {
        return Some(trailing);
    }
    if ends(" both") {
        out(b"out");
        write_to(-12i32 as u32, b"err");
        return Some(0);
    }
    if ends(" cat") {
        let mut b = [0u8; 256];
        let mut got = 0;
        // SAFETY: plain calls with our buffer.
        unsafe {
            while ReadFile(
                GetStdHandle(-10i32 as u32),
                b.as_mut_ptr(),
                256,
                &mut got,
                core::ptr::null_mut(),
            ) != 0
                && got > 0
            {
                out(&b[..got as usize]);
            }
        }
        return Some(0);
    }
    // "child N": the last character is the digit.
    let len = s.len();
    if len >= 8
        && s[..len - 1].ends_with(&[
            u16::from(b'c'),
            u16::from(b'h'),
            u16::from(b'i'),
            u16::from(b'l'),
            u16::from(b'd'),
            u16::from(b' '),
        ])
    {
        return Some(u32::from(s[len - 1]).wrapping_sub(u32::from(b'0')));
    }
    // Arguments that name no mode: 99, never a second run of the tests
    // (whose output would go where the caller redirected the child's).
    let program_end = if s.first() == Some(&u16::from(b'"')) {
        s[1..].iter().position(|&c| c == u16::from(b'"')).map_or(s.len(), |p| p + 2)
    } else {
        s.iter().position(|&c| c == u16::from(b' ')).unwrap_or(s.len())
    };
    if s[program_end.min(s.len())..].iter().any(|&c| c != u16::from(b' ')) {
        return Some(99);
    }
    None
}

#[unsafe(no_mangle)]
pub extern "C" fn mainCRTStartup() -> ! {
    if let Some(code) = child() {
        // SAFETY: ends the process.
        unsafe { ExitProcess(code) }
    }
    let code = match run_tests() {
        Ok(()) => {
            out(b"cmd_test: ok\r\n");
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

/// ` (line L)`: the source line of the failing check, from
/// `#[track_caller]` on Checks' methods (so a report names the line
/// without anyone counting checks).
fn check_line(line: u32) {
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
    out(&b[..8 + len]);
}
