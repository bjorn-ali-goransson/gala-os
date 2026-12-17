//! Attaching processes to consoles (ROADMAP CA, ARCHITECTURE "Attaching
//! a console"). Two parts.
//!
//! **kernel32** (expected results are Windows'): a process that has a
//! console is refused AttachConsole and AllocConsole with
//! ERROR_ACCESS_DENIED; a child (started without STARTF_USESTDHANDLES,
//! so it shares this process's console) then checks FreeConsole and what
//! follows it:
//! - FreeConsole succeeds and leaves the standard handles as they were;
//!   CONOUT$ then cannot be opened (ERROR_INVALID_HANDLE);
//! - AttachConsole of a process that does not exist fails with
//!   ERROR_INVALID_PARAMETER, of one without a console (itself, now) with
//!   ERROR_INVALID_HANDLE;
//! - AttachConsole(ATTACH_PARENT_PROCESS) attaches it to this process's
//!   console (CONOUT$ opens, GetConsoleMode answers); a second one is
//!   refused with ERROR_ACCESS_DENIED;
//! - FreeConsole, the standard output and error set to NULL, then
//!   AllocConsole: a new console whose handles fill the NULL standard
//!   handles (GetConsoleMode answers on them); AllocConsole again is
//!   refused; FreeConsole.
//!
//! Sources: Wine's conformance tests (dlls/kernel32/tests/console.c,
//! which run on Windows: test_AttachConsole_child, test_AllocConsole_child,
//! the CONOUT$ open after FreeConsole) for everything but the two
//! AttachConsole errors for a bad process, which are Microsoft's
//! AttachConsole page ("If the specified process does not have a console,
//! the error code returned is ERROR_INVALID_HANDLE. If the specified
//! process does not exist, the error code returned is
//! ERROR_INVALID_PARAMETER."): not measured. AllocConsole's
//! ERROR_ACCESS_DENIED in a process with a console is office_api_test's
//! expectation too.
//!
//! **gala console attach** (on gala only; on Windows `skipped`): a
//! child, the *writer*, started without a console window (its output on
//! the serial line), prints `tick N` every 300 ms on one thread and on
//! another tries ReadFile on its standard input (failing without a
//! console window, it tries again 100 ms later). This process runs
//! `gala console attach <writer>`: a console window comes up for it and
//! its later ticks appear there (xtask looks), and xtask types "hi" and
//! Enter in the window, which reaches the writer's ReadFile
//! (`console_attach_test: writer read hi`). Then `gala console detach
//! <writer>` (the window goes; the ticks are on the serial line only),
//! and `gala console attach <writer>` again: a new window, where xtask
//! types "ok", which the writer reads and ends. Markers for xtask:
//! `console_attach_test: attached`, `... attached again`, `... ok`.

#![no_std]
#![no_main]

use core::ffi::c_void;

type Handle = *mut c_void;

#[link(name = "kernel32", kind = "raw-dylib")]
unsafe extern "system" {
    fn GetStdHandle(which: u32) -> Handle;
    fn SetStdHandle(which: u32, h: Handle) -> i32;
    fn WriteFile(h: Handle, buf: *const u8, len: u32, written: *mut u32, ov: *mut c_void) -> i32;
    fn ReadFile(h: Handle, buf: *mut u8, len: u32, read: *mut u32, ov: *mut c_void) -> i32;
    fn ExitProcess(code: u32) -> !;
    fn Sleep(ms: u32);
    fn GetLastError() -> u32;
    fn SetLastError(code: u32);
    fn GetConsoleMode(h: Handle, mode: *mut u32) -> i32;
    fn AttachConsole(pid: u32) -> i32;
    fn AllocConsole() -> i32;
    fn FreeConsole() -> i32;
    fn CloseHandle(h: Handle) -> i32;
    fn GetCurrentProcessId() -> u32;
    fn GetCommandLineW() -> *const u16;
    fn GetModuleFileNameW(module: Handle, buf: *mut u16, len: u32) -> u32;
    fn WaitForSingleObject(h: Handle, ms: u32) -> u32;
    fn GetExitCodeProcess(h: Handle, code: *mut u32) -> i32;
    fn TerminateProcess(h: Handle, code: u32) -> i32;
    fn CreateEventW(attrs: *mut c_void, manual: i32, initial: i32, name: *const u16) -> Handle;
    fn SetEvent(h: Handle) -> i32;
    fn CreateThread(
        attrs: *mut c_void,
        stack: usize,
        start: extern "system" fn(*mut c_void) -> u32,
        param: *mut c_void,
        flags: u32,
        id: *mut u32,
    ) -> Handle;
    fn CreateFileW(
        name: *const u16,
        access: u32,
        share: u32,
        sa: *mut c_void,
        disposition: u32,
        flags: u32,
        template: Handle,
    ) -> Handle;
    fn CreateProcessW(
        app: *const u16,
        cmd: *mut u16,
        pa: *mut c_void,
        ta: *mut c_void,
        inherit: i32,
        flags: u32,
        env: *mut c_void,
        dir: *const u16,
        si: *const u8,
        pi: *mut [usize; 3],
    ) -> i32;
    fn GetModuleHandleA(name: *const u8) -> Handle;
    fn GetProcAddress(module: Handle, name: *const u8) -> *mut c_void;
}

#[unsafe(no_mangle)]
pub static _fltused: i32 = 0;

#[unsafe(no_mangle)]
pub extern "C" fn __CxxFrameHandler3() -> ! {
    // SAFETY: ends the process.
    unsafe { ExitProcess(0xdeac) }
}

#[allow(dead_code)]
#[link(name = "ntdll", kind = "raw-dylib")]
unsafe extern "C" {
    fn memcpy(dst: *mut u8, src: *const u8, n: usize) -> *mut u8;
    fn memset(dst: *mut u8, value: i32, n: usize) -> *mut u8;
    fn memcmp(a: *const u8, b: *const u8, n: usize) -> i32;
}

const STD_INPUT: u32 = -10i32 as u32;
const STD_OUTPUT: u32 = -11i32 as u32;
const STD_ERROR: u32 = -12i32 as u32;
const ATTACH_PARENT_PROCESS: u32 = u32::MAX;
const ERROR_INVALID_HANDLE: u64 = 6;
const ERROR_ACCESS_DENIED: u64 = 5;
const ERROR_INVALID_PARAMETER: u64 = 87;
const GENERIC_READ: u32 = 0x8000_0000;
const GENERIC_WRITE: u32 = 0x4000_0000;
const OPEN_EXISTING: u32 = 3;
const INVALID_HANDLE_VALUE: Handle = usize::MAX as Handle;
/// A process id no process has (ids are multiples of 4, and small).
const NO_SUCH_PROCESS: u32 = 0x7fff_fff8;

fn out(text: &[u8]) {
    let mut written = 0;
    // SAFETY: valid buffer and output pointer.
    unsafe {
        WriteFile(
            GetStdHandle(STD_OUTPUT),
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

/// `n` in decimal into `b`; the digits.
fn dec(b: &mut [u8; 10], mut n: u32) -> &[u8] {
    let mut at = b.len();
    loop {
        at -= 1;
        b[at] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    &b[at..]
}

struct Checks {
    /// The program's name in its lines (the parent's or the child's).
    who: &'static [u8],
    n: u32,
}

impl Checks {
    #[track_caller]
    fn ok(&mut self, cond: bool, got: u64) -> Result<(), u32> {
        self.n += 1;
        if cond {
            return Ok(());
        }
        let mut line = [0u8; 10];
        out(self.who);
        out(b": check ");
        out(&hex(self.n));
        out(b" got ");
        out(&hex(got as u32));
        out(b" (line ");
        out(dec(&mut line, core::panic::Location::caller().line()));
        out(b")\r\n");
        Err(self.n)
    }

    #[track_caller]
    fn eq(&mut self, got: u64, want: u64) -> Result<(), u32> {
        self.ok(got == want, got)
    }

    /// A call that must fail (`ok` false) with last error `error`.
    #[track_caller]
    fn fails(&mut self, ok: bool, error: u64) -> Result<(), u32> {
        // SAFETY: a plain call.
        let last = u64::from(unsafe { GetLastError() });
        self.ok(!ok && last == error, if ok { 0xffff_ffff } else { last })
    }
}

fn wide<const N: usize>(s: &str) -> [u16; N] {
    let mut b = [0u16; N];
    for (d, ch) in b.iter_mut().zip(s.bytes()) {
        *d = ch.into();
    }
    b
}

fn open_console(name: &str) -> Handle {
    let n: [u16; 16] = wide(name);
    // SAFETY: a NUL-terminated name; FILE_SHARE_READ | FILE_SHARE_WRITE.
    unsafe {
        CreateFileW(
            n.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            3,
            core::ptr::null_mut(),
            OPEN_EXISTING,
            0,
            core::ptr::null_mut(),
        )
    }
}

fn is_console(h: Handle) -> bool {
    let mut mode = 0;
    // SAFETY: our output.
    unsafe { GetConsoleMode(h, &mut mode) != 0 }
}

/// The last word of the command line (the mode: `k32`, `writer`).
fn mode() -> [u8; 8] {
    let mut m = [0u8; 8];
    // SAFETY: the process's NUL-terminated command line.
    unsafe {
        let p = GetCommandLineW();
        let mut n = 0;
        while *p.add(n) != 0 {
            n += 1;
        }
        let line = core::slice::from_raw_parts(p, n);
        let end = line.iter().rposition(|&c| c != 32).map_or(0, |e| e + 1);
        let start = line[..end].iter().rposition(|&c| c == 32 || c == 34).map_or(0, |s| s + 1);
        for (d, &s) in m.iter_mut().zip(&line[start..end]) {
            *d = s as u8;
        }
    }
    m
}

/// Whether this runs on gala (its ntdll exports GalaConsoleCreate).
fn on_gala() -> bool {
    // SAFETY: NUL-terminated names.
    unsafe {
        let ntdll = GetModuleHandleA(c"ntdll.dll".as_ptr().cast());
        ntdll.is_null() || !GetProcAddress(ntdll, c"GalaConsoleCreate".as_ptr().cast()).is_null()
    }
}

/// Starts `exe` (NUL-terminated, or null: the command line's first word)
/// with command line `line`: (process handle, pid), standard handles and
/// console inherited (no STARTF_USESTDHANDLES).
fn start(exe: *const u16, line: &[u8]) -> Option<(Handle, u32)> {
    let mut cmd = [0u16; 400];
    for (d, &s) in cmd.iter_mut().zip(line) {
        *d = s.into();
    }
    let mut startup = [0u8; 104];
    startup[0] = 104;
    let mut info = [0usize; 3];
    let null = core::ptr::null_mut();
    // SAFETY: our buffers; a NUL-terminated command line.
    let ok = unsafe {
        CreateProcessW(
            exe,
            cmd.as_mut_ptr(),
            null,
            null,
            0,
            0,
            null,
            core::ptr::null(),
            startup.as_ptr(),
            &mut info,
        )
    };
    if ok == 0 {
        return None;
    }
    // SAFETY: the thread handle is ours.
    unsafe { CloseHandle(info[1] as Handle) };
    Some((info[0] as Handle, info[2] as u32))
}

/// This program's own path (NUL-terminated).
fn own_path() -> [u16; 260] {
    let mut b = [0u16; 260];
    // SAFETY: our buffer of 259 characters (the last stays NUL).
    unsafe { GetModuleFileNameW(core::ptr::null_mut(), b.as_mut_ptr(), 259) };
    b
}

/// Waits for process `h` (at most `ms`) and gives its exit code.
fn wait_exit(h: Handle, ms: u32) -> u32 {
    let mut code = 0x1_0000;
    // SAFETY: our handle and output.
    unsafe {
        if WaitForSingleObject(h, ms) != 0 {
            TerminateProcess(h, 0xdead);
            return 0xdead;
        }
        GetExitCodeProcess(h, &mut code);
        CloseHandle(h);
    }
    code
}

/// The parent: refused while it has a console, then the child's checks.
fn kernel32(c: &mut Checks) -> Result<(), u32> {
    // SAFETY: plain calls.
    unsafe {
        SetLastError(0);
        c.fails(AttachConsole(ATTACH_PARENT_PROCESS) != 0, ERROR_ACCESS_DENIED)?;
        SetLastError(0);
        c.fails(AttachConsole(GetCurrentProcessId()) != 0, ERROR_ACCESS_DENIED)?;
        SetLastError(0);
        c.fails(AllocConsole() != 0, ERROR_ACCESS_DENIED)?;
    }
    let exe = own_path();
    let child = start(exe.as_ptr(), b"console_attach_test.exe k32");
    c.ok(child.is_some(), 0)?;
    let (h, _) = child.unwrap_or((core::ptr::null_mut(), 0));
    // The child's exit code: 0, or the number of its failed check.
    c.eq(u64::from(wait_exit(h, 60_000)), 0)
}

/// The child: FreeConsole, AttachConsole, AllocConsole.
fn kernel32_child(c: &mut Checks) -> Result<(), u32> {
    // SAFETY: plain calls; handles are ours.
    unsafe {
        let stdout = GetStdHandle(STD_OUTPUT);
        c.ok(FreeConsole() != 0, 0)?;
        // The standard handles stay as they were.
        c.eq(GetStdHandle(STD_OUTPUT) as u64, stdout as u64)?;
        // No console: CONOUT$ is not there.
        SetLastError(0);
        let h = open_console("CONOUT$");
        c.fails(h != INVALID_HANDLE_VALUE, ERROR_INVALID_HANDLE)?;
        // A process that does not exist; one without a console (itself).
        SetLastError(0);
        c.fails(AttachConsole(NO_SUCH_PROCESS) != 0, ERROR_INVALID_PARAMETER)?;
        SetLastError(0);
        c.fails(AttachConsole(GetCurrentProcessId()) != 0, ERROR_INVALID_HANDLE)?;
        // The parent's console.
        c.ok(AttachConsole(ATTACH_PARENT_PROCESS) != 0, u64::from(GetLastError()))?;
        SetLastError(0);
        c.fails(AttachConsole(ATTACH_PARENT_PROCESS) != 0, ERROR_ACCESS_DENIED)?;
        let h = open_console("CONOUT$");
        c.ok(h != INVALID_HANDLE_VALUE, u64::from(GetLastError()))?;
        c.ok(is_console(h), u64::from(GetLastError()))?;
        CloseHandle(h);
        c.ok(is_console(GetStdHandle(STD_OUTPUT)), u64::from(GetLastError()))?;
        out(b"console_attach_test: child attached to its parent's console\r\n");
        // A console of its own: the NULL standard handles get its handles.
        c.ok(FreeConsole() != 0, 0)?;
        SetStdHandle(STD_OUTPUT, core::ptr::null_mut());
        SetStdHandle(STD_ERROR, core::ptr::null_mut());
        c.ok(AllocConsole() != 0, u64::from(GetLastError()))?;
        c.ok(!GetStdHandle(STD_OUTPUT).is_null(), 0)?;
        c.ok(!GetStdHandle(STD_ERROR).is_null(), 0)?;
        c.ok(is_console(GetStdHandle(STD_OUTPUT)), u64::from(GetLastError()))?;
        c.ok(is_console(GetStdHandle(STD_ERROR)), u64::from(GetLastError()))?;
        out(b"console_attach_test: child in a console of its own\r\n");
        SetLastError(0);
        c.fails(AllocConsole() != 0, ERROR_ACCESS_DENIED)?;
        c.ok(FreeConsole() != 0, 0)?;
    }
    Ok(())
}

/// Runs `gala.exe <args>` (its output on our standard output): its exit
/// code.
fn gala(args: &[u8]) -> u32 {
    let mut line = [0u8; 96];
    let prefix = b"gala.exe ";
    line[..prefix.len()].copy_from_slice(prefix);
    let n = args.len().min(line.len() - prefix.len() - 1);
    line[prefix.len()..prefix.len() + n].copy_from_slice(&args[..n]);
    let exe: [u16; 32] = wide("C:\\gala\\gala.exe");
    match start(exe.as_ptr(), &line[..prefix.len() + n]) {
        Some((h, _)) => wait_exit(h, 60_000),
        None => 0xffff,
    }
}

/// `console attach|detach <pid>`.
fn console_command(verb: &[u8], pid: u32) -> u32 {
    let mut digits = [0u8; 10];
    let pid = dec(&mut digits, pid);
    let mut args = [0u8; 40];
    let mut n = 0;
    for part in [b"console ".as_slice(), verb, b" ", pid] {
        args[n..n + part.len()].copy_from_slice(part);
        n += part.len();
    }
    gala(&args[..n])
}

/// The name of the event the writer sets when it has read its first line.
const LINE_EVENT: &str = "Local\\console_attach_test_line";

/// The attach part: a window for the writer, detached, attached again.
fn attach(c: &mut Checks) -> Result<(), u32> {
    let exe = own_path();
    let name: [u16; 40] = wide(LINE_EVENT);
    // SAFETY: a NUL-terminated name.
    let line_read = unsafe { CreateEventW(core::ptr::null_mut(), 1, 0, name.as_ptr()) };
    c.ok(!line_read.is_null(), 0)?;
    let writer = start(exe.as_ptr(), b"console_attach_test.exe writer");
    c.ok(writer.is_some(), 0)?;
    let (h, pid) = writer.unwrap_or((core::ptr::null_mut(), 0));
    // Ticks on the serial line first.
    // SAFETY: a plain call.
    unsafe { Sleep(1000) };
    c.eq(u64::from(console_command(b"attach", pid)), 0)?;
    out(b"console_attach_test: attached\r\n");
    // xtask types "hi" and Enter in the window.
    // SAFETY: our event.
    c.eq(u64::from(unsafe { WaitForSingleObject(line_read, 120_000) }), 0)?;
    c.eq(u64::from(console_command(b"detach", pid)), 0)?;
    out(b"console_attach_test: detached\r\n");
    // SAFETY: a plain call.
    unsafe { Sleep(1000) };
    c.eq(u64::from(console_command(b"attach", pid)), 0)?;
    out(b"console_attach_test: attached again\r\n");
    // xtask types "ok" and Enter: the writer reads it and ends.
    c.eq(u64::from(wait_exit(h, 120_000)), 0)?;
    // A process that is gone has nothing to detach.
    c.ok(console_command(b"detach", pid) != 0, 0)?;
    Ok(())
}

static TICKING: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(true);

extern "system" fn ticks(_: *mut c_void) -> u32 {
    let mut n = 0u32;
    while TICKING.load(core::sync::atomic::Ordering::Relaxed) {
        let mut digits = [0u8; 10];
        let mut line = [0u8; 40];
        let head = b"console_attach_test: tick ";
        let d = dec(&mut digits, n);
        line[..head.len()].copy_from_slice(head);
        line[head.len()..head.len() + d.len()].copy_from_slice(d);
        line[head.len() + d.len()] = b'\n';
        out(&line[..head.len() + d.len() + 1]);
        n += 1;
        // SAFETY: a plain call.
        unsafe { Sleep(300) };
    }
    0
}

/// The writer: ticks, and the lines typed in its console window once it
/// has one (two of them, then it ends).
fn writer() -> u32 {
    let name: [u16; 40] = wide(LINE_EVENT);
    // SAFETY: plain calls; our buffers.
    unsafe {
        let line_read = CreateEventW(core::ptr::null_mut(), 1, 0, name.as_ptr());
        let t = CreateThread(
            core::ptr::null_mut(),
            0,
            ticks,
            core::ptr::null_mut(),
            0,
            core::ptr::null_mut(),
        );
        if t.is_null() || line_read.is_null() {
            return 1;
        }
        let mut lines = 0;
        let mut failures = 0u32;
        while lines < 2 {
            let mut buf = [0u8; 64];
            let mut got = 0u32;
            let ok = ReadFile(
                GetStdHandle(STD_INPUT),
                buf.as_mut_ptr(),
                60,
                &mut got,
                core::ptr::null_mut(),
            );
            if ok == 0 || got == 0 {
                // No console window (yet): its standard input is not one.
                failures += 1;
                if failures == 1 {
                    let mut e = [0u8; 10];
                    out(b"console_attach_test: writer cannot read yet (error ");
                    out(dec(&mut e, GetLastError()));
                    out(b")\n");
                }
                Sleep(100);
                continue;
            }
            let mut n = got as usize;
            while n > 0 && (buf[n - 1] == b'\n' || buf[n - 1] == b'\r') {
                n -= 1;
            }
            out(b"console_attach_test: writer read ");
            out(&buf[..n]);
            out(b"\n");
            lines += 1;
            if lines == 1 {
                SetEvent(line_read);
            }
        }
        TICKING.store(false, core::sync::atomic::Ordering::Relaxed);
        WaitForSingleObject(t, 5000);
    }
    0
}

fn run() -> u32 {
    let m = mode();
    if m.starts_with(b"k32\0") {
        let mut c = Checks { who: b"console_attach_test child", n: 0 };
        return match kernel32_child(&mut c) {
            Ok(()) => 0,
            Err(n) => n,
        };
    }
    if m.starts_with(b"writer\0") {
        return writer();
    }
    let mut c = Checks { who: b"console_attach_test", n: 0 };
    if let Err(n) = kernel32(&mut c) {
        return n;
    }
    out(b"console_attach_test: kernel32 ok\r\n");
    if !on_gala() {
        out(b"console_attach_test: ok (skipped gala console attach: gala.exe is gala's own)\r\n");
        return 0;
    }
    if let Err(n) = attach(&mut c) {
        return n;
    }
    out(b"console_attach_test: ok\r\n");
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn mainCRTStartup() -> ! {
    let code = run();
    // SAFETY: ends the process.
    unsafe { ExitProcess(code) }
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    // SAFETY: ends the process.
    unsafe { ExitProcess(0xdead) }
}
