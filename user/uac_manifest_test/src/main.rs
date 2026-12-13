//! Programs whose manifest asks for a run level (UAC's
//! requestedExecutionLevel), with the results of Windows.
//!
//! Expected values come from Microsoft's documentation ("How User Account
//! Control works", "Create and embed an application manifest with your
//! application", CreateProcessW, ShellExecuteExW, TOKEN_ELEVATION,
//! TOKEN_ELEVATION_TYPE, "System Error Codes"):
//!
//! - A manifest's `<trustInfo>` asks for `asInvoker`, `highestAvailable`
//!   or `requireAdministrator`. An executable with no embedded manifest
//!   reads `<name>.exe.manifest` beside it. This program has none, so it
//!   copies itself to `%TEMP%` as `uacm_<level>.exe` with a manifest file
//!   beside each copy, and starts the copies with ` child`. A child exits
//!   with 100 + 10 * TokenElevation + TokenElevationType.
//! - CreateProcessW cannot elevate. A program that needs more than the
//!   caller's token is not started: FALSE with ERROR_ELEVATION_REQUIRED
//!   (740). `requireAdministrator` needs an elevated token;
//!   `highestAvailable` needs one when the caller is an administrator
//!   running filtered (TokenElevationType 3; a standard user's highest is
//!   what they have, so it runs). `asInvoker` and no manifest at all run
//!   as the caller.
//! - ShellExecuteExW can: on a `requireAdministrator` program, a caller
//!   that is not elevated gets UAC's consent prompt, as for "runas". The
//!   argument says which answer the run gives (as in user/runas_test):
//!   - `yes`: the program starts with the full token (the child's exit
//!     112);
//!   - none: on gala, a machine with no screen to show the prompt on,
//!     which declines as a cancelled prompt does (FALSE with
//!     ERROR_CANCELLED, hInstApp SE_ERR_ACCESSDENIED); on Windows the run
//!     would wait for someone to answer, so it says "skipped".
//!
//!   An elevated caller gets no prompt: the program starts with its
//!   token.
//!
//! Prints what it saw, then `uac_manifest_test: ok` and exits with 0, or
//! prints `uac_manifest_test: check N got X (line L)` and exits with N.

#![no_std]
#![no_main]

use core::ffi::c_void;
use core::ptr::null;

use ntrt as _;

const NAME: &str = "uac_manifest_test";

type Handle = usize;

#[cfg_attr(
    target_arch = "x86",
    link(name = "kernel32", kind = "raw-dylib", import_name_type = "undecorated")
)]
#[cfg_attr(not(target_arch = "x86"), link(name = "kernel32", kind = "raw-dylib"))]
unsafe extern "system" {
    fn GetStdHandle(which: u32) -> Handle;
    fn WriteFile(h: Handle, buf: *const u8, len: u32, written: *mut u32, overlapped: usize) -> i32;
    fn ExitProcess(code: u32) -> !;
    fn CloseHandle(h: Handle) -> i32;
    fn GetLastError() -> u32;
    fn SetLastError(e: u32);
    fn GetCurrentProcess() -> Handle;
    fn GetModuleFileNameW(module: usize, buf: *mut u16, len: u32) -> u32;
    fn GetCommandLineW() -> *const u16;
    fn GetTempPathW(len: u32, buf: *mut u16) -> u32;
    fn CopyFileW(from: *const u16, to: *const u16, fail_if_exists: i32) -> i32;
    fn CreateFileW(
        name: *const u16,
        access: u32,
        share: u32,
        security: usize,
        disposition: u32,
        flags: u32,
        template: usize,
    ) -> Handle;
    fn FindResourceW(module: usize, name: *const u16, kind: *const u16) -> usize;
    fn CreateProcessW(
        application: *const u16,
        command_line: *mut u16,
        process_attributes: *const c_void,
        thread_attributes: *const c_void,
        inherit: i32,
        flags: u32,
        environment: *const c_void,
        directory: *const u16,
        startup: *const StartupInfo,
        info: *mut ProcessInformation,
    ) -> i32;
    fn WaitForSingleObject(h: Handle, ms: u32) -> u32;
    fn GetExitCodeProcess(h: Handle, code: *mut u32) -> i32;
}

#[cfg_attr(
    target_arch = "x86",
    link(name = "advapi32", kind = "raw-dylib", import_name_type = "undecorated")
)]
#[cfg_attr(not(target_arch = "x86"), link(name = "advapi32", kind = "raw-dylib"))]
unsafe extern "system" {
    fn OpenProcessToken(process: Handle, access: u32, token: *mut Handle) -> i32;
    fn GetTokenInformation(
        token: Handle,
        class: u32,
        info: *mut c_void,
        length: u32,
        returned: *mut u32,
    ) -> i32;
}

#[cfg_attr(
    target_arch = "x86",
    link(name = "shell32", kind = "raw-dylib", import_name_type = "undecorated")
)]
#[cfg_attr(not(target_arch = "x86"), link(name = "shell32", kind = "raw-dylib"))]
unsafe extern "system" {
    fn ShellExecuteExW(info: *mut ShellExecuteInfo) -> i32;
}

/// STARTUPINFOW (processthreadsapi.h).
#[repr(C)]
struct StartupInfo {
    cb: u32,
    reserved: *const u16,
    desktop: *const u16,
    title: *const u16,
    x: u32,
    y: u32,
    x_size: u32,
    y_size: u32,
    x_chars: u32,
    y_chars: u32,
    fill: u32,
    flags: u32,
    show: u16,
    reserved2: u16,
    reserved3: *const u8,
    stdin: Handle,
    stdout: Handle,
    stderr: Handle,
}

/// PROCESS_INFORMATION.
#[repr(C)]
struct ProcessInformation {
    process: Handle,
    thread: Handle,
    pid: u32,
    tid: u32,
}

/// SHELLEXECUTEINFOW (shellapi.h).
#[repr(C)]
struct ShellExecuteInfo {
    size: u32,
    mask: u32,
    window: usize,
    verb: *const u16,
    file: *const u16,
    params: *const u16,
    dir: *const u16,
    show: i32,
    instance: usize,
    id_list: *const c_void,
    class: *const u16,
    class_key: usize,
    hot_key: u32,
    icon: usize,
    process: Handle,
}

const TOKEN_QUERY: u32 = 8;
const TOKEN_ELEVATION_TYPE: u32 = 18;
const TOKEN_ELEVATION: u32 = 20;
const SEE_MASK_NOCLOSEPROCESS: u32 = 0x40;
const SEE_MASK_FLAG_NO_UI: u32 = 0x400;
const SW_HIDE: i32 = 0;
const WAIT_OBJECT_0: u32 = 0;
const ERROR_CANCELLED: u32 = 1223;
const ERROR_ELEVATION_REQUIRED: u32 = 740;
const SE_ERR_ACCESSDENIED: usize = 5;
const GENERIC_WRITE: u32 = 0x4000_0000;
const CREATE_ALWAYS: u32 = 2;
const FILE_ATTRIBUTE_NORMAL: u32 = 0x80;
const INVALID_HANDLE_VALUE: Handle = usize::MAX;
/// RT_MANIFEST and CREATEPROCESS_MANIFEST_RESOURCE_ID, as MAKEINTRESOURCE.
const RT_MANIFEST: usize = 24;
const MANIFEST_ID: usize = 1;

// ---- Output and checks ---------------------------------------------------

fn print(text: &[u8]) {
    let mut written = 0;
    // SAFETY: valid arguments.
    unsafe {
        WriteFile(GetStdHandle(-11i32 as u32), text.as_ptr(), text.len() as u32, &mut written, 0)
    };
}

struct Line {
    buf: [u8; 200],
    n: usize,
}

impl Line {
    fn new() -> Self {
        Self { buf: [0; 200], n: 0 }
    }

    fn s(mut self, s: &[u8]) -> Self {
        for &b in s {
            if self.n < self.buf.len() {
                self.buf[self.n] = b;
                self.n += 1;
            }
        }
        self
    }

    fn dec(self, v: u64) -> Self {
        let mut d = [0u8; 20];
        let mut i = d.len();
        let mut v = v;
        loop {
            i -= 1;
            d[i] = b'0' + (v % 10) as u8;
            v /= 10;
            if v == 0 {
                break;
            }
        }
        self.s(&d[i..])
    }

    fn hex(self, v: u64) -> Self {
        let mut d = [0u8; 18];
        d[0] = b'0';
        d[1] = b'x';
        for i in 0..16 {
            d[2 + i] = b"0123456789abcdef"[((v >> (60 - 4 * i)) & 0xf) as usize];
        }
        self.s(&d)
    }

    fn print(self) {
        print(&self.buf[..self.n]);
    }
}

struct Checks(u32);

impl Checks {
    #[track_caller]
    fn ok(&mut self, cond: bool, got: u64) -> Result<(), u32> {
        self.0 += 1;
        if cond {
            return Ok(());
        }
        Line::new()
            .s(NAME.as_bytes())
            .s(b": check ")
            .dec(u64::from(self.0))
            .s(b" got ")
            .hex(got)
            .s(b" (line ")
            .dec(u64::from(core::panic::Location::caller().line()))
            .s(b")\r\n")
            .print();
        Err(self.0)
    }

    #[track_caller]
    fn eq(&mut self, got: u64, want: u64) -> Result<(), u32> {
        self.ok(got == want, got)
    }
}

/// A NUL-terminated UTF-16 path being put together.
struct Path {
    w: [u16; 300],
    n: usize,
}

impl Path {
    fn new() -> Self {
        Self { w: [0; 300], n: 0 }
    }

    fn units(mut self, s: &[u16]) -> Self {
        for &c in s {
            if self.n + 1 < self.w.len() {
                self.w[self.n] = c;
                self.n += 1;
            }
        }
        self
    }

    fn s(self, s: &str) -> Self {
        let mut w = [0u16; 64];
        let mut n = 0;
        for c in s.encode_utf16().take(64) {
            w[n] = c;
            n += 1;
        }
        self.units(&w[..n])
    }

    fn as_slice(&self) -> &[u16] {
        &self.w[..self.n]
    }

    fn p(&self) -> *const u16 {
        self.w.as_ptr()
    }
}

/// The process's TokenElevation and TokenElevationType (None if they
/// cannot be read).
fn elevation() -> Option<(u32, u32)> {
    // SAFETY: a token handle of ours, closed; 4-byte results.
    unsafe {
        let mut token = 0;
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return None;
        }
        let (mut elevated, mut kind, mut n) = (0u32, 0u32, 0u32);
        let ok = GetTokenInformation(token, TOKEN_ELEVATION, (&raw mut elevated).cast(), 4, &mut n)
            != 0
            && GetTokenInformation(token, TOKEN_ELEVATION_TYPE, (&raw mut kind).cast(), 4, &mut n)
                != 0;
        CloseHandle(token);
        ok.then_some((elevated, kind))
    }
}

/// The process's command line.
fn command_line() -> &'static [u16] {
    // SAFETY: the process's NUL-terminated command line, which lives as
    // long as the process.
    unsafe {
        let p = GetCommandLineW();
        let mut n = 0;
        while *p.add(n) != 0 {
            n += 1;
        }
        core::slice::from_raw_parts(p, n)
    }
}

fn ends_with(s: &str) -> bool {
    let line = command_line();
    let n = s.encode_utf16().count();
    line.len() >= n && line[line.len() - n..].iter().copied().eq(s.encode_utf16())
}

/// The child's exit code: 100 + 10 * TokenElevation + TokenElevationType
/// (1 if they cannot be read).
fn child() -> u32 {
    elevation().map_or(1, |(elevated, kind)| 100 + 10 * elevated + kind)
}

/// A run level a copy's manifest asks for.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Level {
    Invoker,
    Highest,
    Admin,
}

impl Level {
    fn name(self) -> &'static str {
        match self {
            Level::Invoker => "asInvoker",
            Level::Highest => "highestAvailable",
            Level::Admin => "requireAdministrator",
        }
    }

    /// CreateProcess starts it for a caller with this elevation.
    fn runs(self, elevated: u32, kind: u32) -> bool {
        match self {
            Level::Invoker => true,
            Level::Highest => kind != 3,
            Level::Admin => elevated == 1,
        }
    }
}

/// The manifest of a copy that asks for `level`.
fn manifest(level: Level, out: &mut [u8; 640]) -> usize {
    let parts: [&[u8]; 3] = [
        b"<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\r\n\
<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">\r\n\
  <assemblyIdentity type=\"win32\" name=\"gala.uac.manifest.test\" version=\"1.0.0.0\"/>\r\n\
  <trustInfo xmlns=\"urn:schemas-microsoft-com:asm.v3\">\r\n\
    <security>\r\n\
      <requestedPrivileges>\r\n\
        <requestedExecutionLevel level=\"",
        level.name().as_bytes(),
        b"\" uiAccess=\"false\"/>\r\n\
      </requestedPrivileges>\r\n\
    </security>\r\n\
  </trustInfo>\r\n\
</assembly>\r\n",
    ];
    let mut n = 0;
    for part in parts {
        out[n..n + part.len()].copy_from_slice(part);
        n += part.len();
    }
    n
}

/// Copies this program to `%TEMP%\uacm_<level>.exe` with a manifest file
/// asking for `level` beside it: the copy's path.
fn make_copy(c: &mut Checks, me: &[u16], level: Level) -> Result<Path, u32> {
    let mut temp = [0u16; 260];
    // SAFETY: our buffer and its size.
    let n = unsafe { GetTempPathW(260, temp.as_mut_ptr()) } as usize;
    c.ok(n > 0 && n < 260, n as u64)?;
    let exe = Path::new().units(&temp[..n]).s("uacm_").s(level.name()).s(".exe");
    let from = Path::new().units(me);
    // SAFETY: NUL-terminated paths.
    let copied = unsafe { CopyFileW(from.p(), exe.p(), 0) };
    // SAFETY: plain call.
    c.ok(copied != 0, unsafe { GetLastError() }.into())?;
    let file = Path::new().units(exe.as_slice()).s(".manifest");
    let mut text = [0u8; 640];
    let len = manifest(level, &mut text);
    // SAFETY: a NUL-terminated path; our buffer; the handle is closed.
    unsafe {
        let h = CreateFileW(file.p(), GENERIC_WRITE, 0, 0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
        c.ok(h != INVALID_HANDLE_VALUE, GetLastError().into())?;
        let mut written = 0;
        let ok = WriteFile(h, text.as_ptr(), len as u32, &mut written, 0);
        CloseHandle(h);
        c.ok(ok != 0 && written as usize == len, written.into())?;
    }
    Ok(exe)
}

/// CreateProcessW of `exe` with ` child`: Ok(exit code), or Err(the
/// error) when it was not started.
fn create(c: &mut Checks, exe: &[u16]) -> Result<Result<u32, u32>, u32> {
    let mut line = Path::new().s("\"").units(exe).s("\" child");
    let startup = StartupInfo {
        cb: size_of::<StartupInfo>() as u32,
        reserved: null(),
        desktop: null(),
        title: null(),
        x: 0,
        y: 0,
        x_size: 0,
        y_size: 0,
        x_chars: 0,
        y_chars: 0,
        fill: 0,
        flags: 0,
        show: 0,
        reserved2: 0,
        reserved3: null(),
        stdin: 0,
        stdout: 0,
        stderr: 0,
    };
    let mut info = ProcessInformation { process: 0, thread: 0, pid: 0, tid: 0 };
    let app = Path::new().units(exe);
    // SAFETY: NUL-terminated strings (the command line writable); our
    // structures.
    let ok = unsafe {
        SetLastError(0);
        CreateProcessW(
            app.p(),
            line.w.as_mut_ptr(),
            null(),
            null(),
            0,
            0,
            null(),
            null(),
            &startup,
            &mut info,
        )
    };
    if ok == 0 {
        // SAFETY: plain call.
        let e = unsafe { GetLastError() };
        c.eq(info.process as u64, 0)?;
        return Ok(Err(e));
    }
    // SAFETY: the child's handles, ours; closed.
    unsafe {
        CloseHandle(info.thread);
        c.eq(WaitForSingleObject(info.process, 60_000).into(), WAIT_OBJECT_0.into())?;
        let mut code = 0u32;
        c.ok(GetExitCodeProcess(info.process, &mut code) != 0, GetLastError().into())?;
        CloseHandle(info.process);
        Ok(Ok(code))
    }
}

/// What `create` saw as one value for a check: the exit code, or
/// NOT_STARTED with the error.
fn tag(got: Result<u32, u32>) -> u64 {
    got.map_or_else(|e| NOT_STARTED | u64::from(e), u64::from)
}

const NOT_STARTED: u64 = 1 << 32;

/// ShellExecuteExW "open" on `exe` with ` child`.
fn shell_open(exe: &[u16]) -> (i32, u32, ShellExecuteInfo) {
    let file = Path::new().units(exe);
    let verb = Path::new().s("open");
    let params = Path::new().s("child");
    let mut info = ShellExecuteInfo {
        size: size_of::<ShellExecuteInfo>() as u32,
        mask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_FLAG_NO_UI,
        window: 0,
        verb: verb.p(),
        file: file.p(),
        params: params.p(),
        dir: null(),
        show: SW_HIDE,
        instance: 0,
        id_list: null(),
        class: null(),
        class_key: 0,
        hot_key: 0,
        icon: 0,
        process: 0,
    };
    // SAFETY: our structure and strings, which outlive the call.
    let (ok, error) = unsafe {
        SetLastError(0);
        let ok = ShellExecuteExW(&mut info);
        (ok, GetLastError())
    };
    (ok, error, info)
}

fn run() -> Result<(), u32> {
    let mut c = Checks(0);
    let (elevated, kind) = elevation().ok_or(1u32)?;
    c.ok(elevated <= 1, elevated.into())?;
    c.ok((1..=3).contains(&kind), kind.into())?;
    let own = 100 + 10 * elevated + kind;
    // No manifest of its own: the copies' manifest files are theirs.
    // SAFETY: MAKEINTRESOURCE values.
    let resource = unsafe {
        FindResourceW(
            0,
            core::ptr::without_provenance(MANIFEST_ID),
            core::ptr::without_provenance(RT_MANIFEST),
        )
    };
    c.eq(resource as u64, 0)?;
    let mut me = [0u16; 300];
    // SAFETY: our buffer and its size.
    let n = unsafe { GetModuleFileNameW(0, me.as_mut_ptr(), 300) } as usize;
    c.ok(n > 0 && n < 300, n as u64)?;
    let me = &me[..n];
    // No manifest: as the caller.
    let got = create(&mut c, me)?;
    c.eq(tag(got), own.into())?;
    let mut admin = Path::new();
    for level in [Level::Invoker, Level::Highest, Level::Admin] {
        let exe = make_copy(&mut c, me, level)?;
        let got = create(&mut c, exe.as_slice())?;
        let want = if level.runs(elevated, kind) {
            u64::from(own)
        } else {
            NOT_STARTED | u64::from(ERROR_ELEVATION_REQUIRED)
        };
        c.eq(tag(got), want)?;
        Line::new()
            .s(NAME.as_bytes())
            .s(b": ")
            .s(level.name().as_bytes())
            .s(b": ")
            .s(match got {
                Ok(_) => b"started".as_slice(),
                Err(_) => b"ERROR_ELEVATION_REQUIRED".as_slice(),
            })
            .s(b"\r\n")
            .print();
        if level == Level::Admin {
            admin = exe;
        }
    }
    // ShellExecute on the program that needs an administrator.
    let yes = ends_with(" yes");
    if elevated == 0 && !yes && !ntrt::on_gala() {
        Line::new()
            .s(NAME.as_bytes())
            .s(b": ShellExecute skipped (needs an elevated administrator: it would prompt)\r\n")
            .print();
        return Ok(());
    }
    let (ok, error, info) = shell_open(admin.as_slice());
    if elevated == 0 && !yes {
        // No screen for the prompt: declined, as a cancelled one is.
        c.eq(ok as u64, 0)?;
        c.eq(error.into(), ERROR_CANCELLED.into())?;
        c.eq(info.instance as u64, SE_ERR_ACCESSDENIED as u64)?;
        c.eq(info.process as u64, 0)?;
        Line::new().s(NAME.as_bytes()).s(b": ShellExecute: the prompt was declined\r\n").print();
        return Ok(());
    }
    c.ok(ok != 0, error.into())?;
    c.ok(info.instance > 32, info.instance as u64)?;
    c.ok(info.process != 0, 0)?;
    // SAFETY: the child's handle, ours; closed.
    let code = unsafe {
        c.eq(WaitForSingleObject(info.process, 60_000).into(), WAIT_OBJECT_0.into())?;
        let mut code = 0u32;
        c.ok(GetExitCodeProcess(info.process, &mut code) != 0, GetLastError().into())?;
        CloseHandle(info.process);
        code
    };
    // Elevated already: the caller's token. Asked and allowed: the full
    // token (TokenElevation 1, TokenElevationType 2).
    c.eq(code.into(), if elevated == 1 { own.into() } else { 112 })?;
    Line::new()
        .s(NAME.as_bytes())
        .s(b": ShellExecute: requireAdministrator started (child ")
        .dec(code.into())
        .s(b")\r\n")
        .print();
    Ok(())
}

#[unsafe(no_mangle)]
pub extern "C" fn mainCRTStartup() -> ! {
    if ends_with(" child") {
        // SAFETY: ends the process.
        unsafe { ExitProcess(child()) }
    }
    let code = match run() {
        Ok(()) => {
            Line::new().s(NAME.as_bytes()).s(b": ok\r\n").print();
            0
        }
        Err(n) => n,
    };
    // SAFETY: ends the process.
    unsafe { ExitProcess(code) }
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    // SAFETY: ends the process.
    unsafe { ExitProcess(0xc000_0409) }
}
