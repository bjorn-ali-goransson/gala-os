//! `gala mcp` as an MCP client sees it (ROADMAP MCP step 2): this program
//! starts `C:\gala\gala.exe mcp` with pipes for its standard input,
//! output and error, and speaks the Model Context Protocol to it (JSON-RPC
//! 2.0, one message a line: modelcontextprotocol.io's specification,
//! "Lifecycle", "Tools" and the stdio transport). gala's own command, so
//! there is no Windows run to compare with; what is expected is what the
//! specification and JSON-RPC 2.0 say a server answers:
//!
//! - `initialize` with version 2025-06-18: that version back, the server
//!   named `gala`, a `tools` capability; `notifications/initialized` gets
//!   no answer (the next line is the next request's), `ping` an empty
//!   result.
//! - `tools/list`: `gala_tools` and the tools that only read (`gala_ps`),
//!   with input schemas; not the ones that change the machine
//!   (`gala_kill`).
//! - `tools/call` of `gala_ps`: the processes, this one among them, not an
//!   error; of `gala_tools`: the categories; with an argument of the wrong
//!   type: a tool error (`isError`), and no command run.
//! - A command that fails (`gala_gaps_show` of a report there is not): a
//!   tool error naming the exit code.
//! - Refused with JSON-RPC errors: an unknown tool and one not offered
//!   (-32602; asking to kill this process leaves it running), an unknown
//!   method (-32601), a line that is not JSON (-32700, id null).
//! - Every line on gala's standard output is a JSON-RPC message (nothing
//!   else ever reaches the protocol's stream); when its input ends gala
//!   exits with 0, and its log (standard error) says how many messages it
//!   read.
//!
//! Prints `mcp_test: ok` or exits with the number of the failing check
//! (and gala's log). On Windows (no gala.exe there): skipped.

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
    fn GetModuleHandleA(name: *const u8) -> Handle;
    fn GetProcAddress(module: Handle, name: *const u8) -> *mut c_void;
    fn GetLastError() -> u32;
    fn GetStdHandle(which: u32) -> Handle;
    fn WriteFile(h: Handle, buf: *const u8, len: u32, written: *mut u32, ov: *mut c_void) -> Bool;
    fn ReadFile(h: Handle, buf: *mut u8, len: u32, read: *mut u32, ov: *mut c_void) -> Bool;
    fn ExitProcess(code: u32) -> !;
    fn CloseHandle(h: Handle) -> Bool;
    fn WaitForSingleObject(h: Handle, ms: u32) -> u32;
    fn GetExitCodeProcess(h: Handle, code: *mut u32) -> Bool;
    fn CreatePipe(
        read: *mut Handle,
        write: *mut Handle,
        sa: *const SecurityAttributes,
        size: u32,
    ) -> Bool;
    fn SetHandleInformation(h: Handle, mask: u32, flags: u32) -> Bool;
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

#[allow(dead_code)]
#[link(name = "ntdll", kind = "raw-dylib")]
unsafe extern "C" {
    fn memcpy(dst: *mut u8, src: *const u8, n: usize) -> *mut u8;
    fn memmove(dst: *mut u8, src: *const u8, n: usize) -> *mut u8;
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

const STARTF_USESTDHANDLES: u32 = 0x100;
const HANDLE_FLAG_INHERIT: u32 = 1;
const WAIT_OBJECT_0: u32 = 0;

fn out(text: &[u8]) {
    let mut written = 0;
    // SAFETY: valid buffer and output pointer.
    unsafe {
        WriteFile(
            GetStdHandle(-11i32 as u32),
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

fn contains(hay: &[u8], what: &[u8]) -> bool {
    what.is_empty() || hay.windows(what.len()).any(|w| w == what)
}

/// A pipe end read a line at a time.
struct Reader {
    h: Handle,
    /// What was read and not yet handed out.
    b: [u8; 64 * 1024],
    n: usize,
    /// The line handed out last.
    line: [u8; 64 * 1024],
}

impl Reader {
    fn new(h: Handle) -> Reader {
        Reader { h, b: [0; 64 * 1024], n: 0, line: [0; 64 * 1024] }
    }

    /// Reads more; false when the pipe ended or the buffer is full.
    fn more(&mut self) -> bool {
        let room = self.b.len() - self.n;
        let mut got = 0;
        // SAFETY: our buffer, `room` bytes past what it holds.
        let ok = room > 0
            && unsafe {
                ReadFile(
                    self.h,
                    self.b.as_mut_ptr().add(self.n),
                    room as u32,
                    &mut got,
                    core::ptr::null_mut(),
                )
            } != 0;
        self.n += got as usize;
        ok && got > 0
    }

    /// The next line (without its newline), or None when the pipe ends
    /// first or the line does not fit.
    fn line(&mut self) -> Option<&[u8]> {
        loop {
            if let Some(end) = self.b[..self.n].iter().position(|&c| c == b'\n') {
                self.line[..end].copy_from_slice(&self.b[..end]);
                self.b.copy_within(end + 1..self.n, 0);
                self.n -= end + 1;
                return Some(&self.line[..end]);
            }
            if !self.more() {
                return None;
            }
        }
    }

    /// Everything left until the pipe ends (gala's log), as far as it fits.
    fn rest(&mut self) -> &[u8] {
        while self.more() {}
        &self.b[..self.n]
    }
}

/// `gala mcp`, running, and our ends of its pipes.
struct Server {
    process: Handle,
    input: Handle,
    output: Reader,
    log: Reader,
}

/// Starts `C:\gala\gala.exe mcp`.
fn start() -> Result<Server, u32> {
    let null = core::ptr::null_mut();
    let sa = SecurityAttributes { length: 24, descriptor: null, inherit: 1 };
    let mut exe: [u16; 17] = [0; 17];
    for (d, c) in exe.iter_mut().zip(b"C:\\gala\\gala.exe") {
        *d = u16::from(*c);
    }
    let mut line: [u16; 13] = [0; 13];
    for (d, c) in line.iter_mut().zip(b"gala.exe mcp") {
        *d = u16::from(*c);
    }
    // Their pipes: [read, write] each; ours are the ends not inherited.
    let mut pipes = [[null; 2]; 3];
    // SAFETY: plain calls with our buffers and handles.
    unsafe {
        for (i, p) in pipes.iter_mut().enumerate() {
            if CreatePipe(&mut p[0], &mut p[1], &sa, 1 << 20) == 0 {
                return Err(0xffff_0000 | GetLastError());
            }
            // stdin: we write; stdout and stderr: we read.
            let ours = if i == 0 { p[1] } else { p[0] };
            SetHandleInformation(ours, HANDLE_FLAG_INHERIT, 0);
        }
        let mut startup = [0u8; 104];
        startup[0] = 104;
        startup[60..64].copy_from_slice(&STARTF_USESTDHANDLES.to_le_bytes());
        startup[80..88].copy_from_slice(&(pipes[0][0] as u64).to_le_bytes());
        startup[88..96].copy_from_slice(&(pipes[1][1] as u64).to_le_bytes());
        startup[96..104].copy_from_slice(&(pipes[2][1] as u64).to_le_bytes());
        let mut info = [0usize; 3];
        let ok = CreateProcessW(
            exe.as_ptr(),
            line.as_mut_ptr(),
            null,
            null,
            1,
            0,
            null,
            core::ptr::null(),
            startup.as_ptr(),
            &mut info,
        );
        let error = GetLastError();
        // Its ends are its own now.
        CloseHandle(pipes[0][0]);
        CloseHandle(pipes[1][1]);
        CloseHandle(pipes[2][1]);
        if ok == 0 {
            return Err(0xfffe_0000 | error);
        }
        CloseHandle(info[1] as Handle);
        Ok(Server {
            process: info[0] as Handle,
            input: pipes[0][1],
            output: Reader::new(pipes[1][0]),
            log: Reader::new(pipes[2][0]),
        })
    }
}

impl Server {
    fn send(&mut self, message: &[u8]) -> bool {
        let mut written = 0;
        // SAFETY: our buffers and handle.
        unsafe {
            WriteFile(
                self.input,
                message.as_ptr(),
                message.len() as u32,
                &mut written,
                core::ptr::null_mut(),
            ) != 0
                && WriteFile(self.input, b"\n".as_ptr(), 1, &mut written, core::ptr::null_mut())
                    != 0
        }
    }
}

struct Checks(core::cell::Cell<u32>);

impl Checks {
    #[track_caller]
    fn ok(&self, cond: bool, got: u64) -> Result<(), u32> {
        self.0.set(self.0.get() + 1);
        if cond {
            return Ok(());
        }
        out(b"mcp_test: check ");
        out(&hex(self.0.get()));
        out(b" got ");
        out(&hex(got as u32));
        check_line(core::panic::Location::caller().line());
        out(b"\r\n");
        Err(self.0.get())
    }

    /// Sends `request` and checks its answer: one JSON-RPC line with
    /// every one of `has` in it. A failure prints the request and answer.
    #[track_caller]
    fn ask(&self, s: &mut Server, request: &[u8], has: &[&[u8]]) -> Result<(), u32> {
        let sent = s.send(request);
        let line = s.output.line();
        let good = sent
            && line.is_some_and(|l| {
                l.starts_with(b"{\"jsonrpc\":\"2.0\",\"id\":") && has.iter().all(|h| contains(l, h))
            });
        if !good {
            out(b"mcp_test: sent ");
            out(request);
            out(b"\r\nmcp_test: got ");
            out(line.unwrap_or(b"(nothing: the pipe ended)"));
            out(b"\r\n");
        }
        self.ok(good, u64::from(sent))
    }
}

fn run(c: &Checks) -> Result<(), u32> {
    let mut s = match start() {
        Ok(s) => s,
        Err(e) => return c.ok(false, e.into()),
    };
    let result = talk(c, &mut s);
    // Its input ends: it ends, with 0, and says so in its log.
    // SAFETY: our handles.
    let (waited, code) = unsafe {
        CloseHandle(s.input);
        let waited = WaitForSingleObject(s.process, 30_000);
        let mut code = 0xdead_0000;
        GetExitCodeProcess(s.process, &mut code);
        CloseHandle(s.process);
        (waited, code)
    };
    let log = s.log.rest();
    if result.is_err() || waited != WAIT_OBJECT_0 || code != 0 {
        out(b"mcp_test: gala's log:\r\n");
        out(log);
    }
    result?;
    c.ok(waited == WAIT_OBJECT_0, waited.into())?;
    c.ok(code == 0, code.into())?;
    c.ok(contains(log, b"gala mcp: input ended after 16 messages"), log.len() as u64)?;
    c.ok(contains(log, b"gala mcp: ran gala ps: exit 0"), log.len() as u64)
}

fn talk(c: &Checks, s: &mut Server) -> Result<(), u32> {
    out(b"mcp_test: initialize\r\n");
    c.ask(
        s,
        br#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"mcp_test","version":"1"}}}"#,
        &[b"\"id\":1,", b"\"protocolVersion\":\"2025-06-18\"", b"\"name\":\"gala\"", b"\"tools\":{"],
    )?;
    // A notification is not answered: the next line is the ping's.
    c.ok(s.send(br#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#), 0)?;
    c.ask(s, br#"{"jsonrpc":"2.0","id":2,"method":"ping"}"#, &[b"\"id\":2,\"result\":{}"])?;

    out(b"mcp_test: tools/list\r\n");
    c.ask(
        s,
        br#"{"jsonrpc":"2.0","id":"list","method":"tools/list"}"#,
        &[
            b"\"id\":\"list\"",
            b"\"name\":\"gala_tools\"",
            b"\"name\":\"gala_ps\"",
            b"\"inputSchema\":{\"type\":\"object\"",
            b"\"readOnlyHint\":true",
        ],
    )?;
    let listed = s.send(br#"{"jsonrpc":"2.0","id":3,"method":"tools/list"}"#);
    let line = s.output.line();
    c.ok(
        listed
            && line.is_some_and(|l| {
                !contains(l, b"gala_kill") && !contains(l, b"\"readOnlyHint\":false")
            }),
        0,
    )?;

    out(b"mcp_test: tools/call\r\n");
    c.ask(
        s,
        br#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"gala_ps","arguments":{}}}"#,
        &[b"\"id\":4,", b"mcp_test.exe", b"gala.exe", b"\"isError\":false"],
    )?;
    c.ask(
        s,
        br#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"gala_tools","arguments":{}}}"#,
        &[b"\"id\":5,", b"categories", b"processes", b"\"isError\":false"],
    )?;
    c.ask(
        s,
        br#"{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"gala_ps","arguments":{"copy":"yes"}}}"#,
        &[b"\"id\":6,", b"true or false", b"\"isError\":true"],
    )?;
    c.ask(
        s,
        br#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"gala_gaps_show","arguments":{"id":999999}}}"#,
        &[b"\"id\":7,", b"no such gap report", b"exited with code 2", b"\"isError\":true"],
    )?;

    out(b"mcp_test: refusals\r\n");
    c.ask(
        s,
        br#"{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"gala_frobnicate","arguments":{}}}"#,
        &[b"\"id\":8,", b"\"code\":-32602", b"Unknown tool"],
    )?;
    c.ask(
        s,
        br#"{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"gala_kill","arguments":{"target":"mcp_test"}}}"#,
        &[b"\"id\":9,", b"\"code\":-32602", b"changes the machine"],
    )?;
    c.ask(
        s,
        br#"{"jsonrpc":"2.0","id":10,"method":"resources/list"}"#,
        &[b"\"id\":10,", b"\"code\":-32601"],
    )?;
    c.ask(s, b"{this is not json", &[b"\"id\":null", b"\"code\":-32700"])?;
    c.ask(s, b"[1,2]", &[b"\"id\":null", b"\"code\":-32600"])?;
    c.ask(
        s,
        br#"{"jsonrpc":"1.0","id":11,"method":"ping"}"#,
        &[b"\"id\":11,", b"\"code\":-32600"],
    )?;
    // Still serving after all that, and still here to be asked.
    c.ask(s, br#"{"jsonrpc":"2.0","id":12,"method":"ping"}"#, &[b"\"id\":12,\"result\":{}"])
}

fn on_gala() -> bool {
    // SAFETY: NUL-terminated names.
    unsafe {
        let ntdll = GetModuleHandleA(c"ntdll.dll".as_ptr().cast());
        ntdll.is_null() || !GetProcAddress(ntdll, c"GalaConsoleCreate".as_ptr().cast()).is_null()
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn mainCRTStartup() -> ! {
    if !on_gala() {
        out(b"mcp_test: skipped (gala.exe is gala's own)\r\n");
        // SAFETY: ends the process.
        unsafe { ExitProcess(0) }
    }
    let c = Checks(core::cell::Cell::new(0));
    let code = match run(&c) {
        Ok(()) => {
            out(b"mcp_test: ok\r\n");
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
