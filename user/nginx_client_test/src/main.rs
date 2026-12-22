//! A web server on this machine through WinHTTP: Nginx (user/bin/nginx.exe
//! with user/nginx/conf/nginx.conf, started beside this program) on
//! 127.0.0.1 at the port the command line ends with (7). On the web
//! platform a loopback host is reached over gala's own sockets, not the
//! page's fetch (ARCHITECTURE "HTTP carried by the host"); elsewhere the
//! same sockets as any program's. Expected values: Microsoft's
//! WinHttpSendRequest, WinHttpQueryHeaders and WinHttpReadData pages, as
//! Windows answers them against this Nginx and its configuration:
//!
//! 1. GET / (sent again every 100 ms while it fails with
//!    ERROR_WINHTTP_CANNOT_CONNECT, or ERROR_WINHTTP_CONNECTION_ERROR when
//!    the master's listening socket closed under a connection before its
//!    worker opened its own: Nginx is starting; at most 120 s):
//!    status 200, `Content-Type: text/html`, a `Server` header starting
//!    `nginx/`, Content-Length as a number equal to the body's length, the
//!    body holding `<title>Welcome to nginx!</title>`.
//! 2. GET /old (the configuration's PCRE2 rewrite to /index.html): status
//!    200, the same body.
//! 3. GET /nope: status 404.
//! 4. HEAD /: status 200, the same Content-Length, no body
//!    (WinHttpReadData reads 0).
//!
//! Prints how many tries the first request took and the page's title,
//! then `nginx_client_test: ok`, or `nginx_client_test: check N got X
//! (line L)` and exits with N.

#![no_std]
#![no_main]

use core::ffi::c_void;
use core::ptr::{null, null_mut};

use ntrt as _;

const NAME: &str = "nginx_client_test";

type Handle = usize;

#[link(name = "kernel32", kind = "raw-dylib")]
unsafe extern "system" {
    fn GetStdHandle(which: u32) -> Handle;
    fn WriteFile(h: Handle, buf: *const u8, len: u32, written: *mut u32, overlapped: usize) -> i32;
    fn ExitProcess(code: u32) -> !;
    fn GetLastError() -> u32;
    fn GetCommandLineW() -> *const u16;
    fn Sleep(ms: u32);
}

#[link(name = "winhttp", kind = "raw-dylib")]
unsafe extern "system" {
    fn WinHttpOpen(
        agent: *const u16,
        access: u32,
        proxy: *const u16,
        bypass: *const u16,
        flags: u32,
    ) -> Handle;
    fn WinHttpConnect(session: Handle, server: *const u16, port: u16, reserved: u32) -> Handle;
    fn WinHttpOpenRequest(
        connect: Handle,
        verb: *const u16,
        object: *const u16,
        version: *const u16,
        referrer: *const u16,
        accept: *const *const u16,
        flags: u32,
    ) -> Handle;
    fn WinHttpSendRequest(
        request: Handle,
        headers: *const u16,
        headers_length: u32,
        optional: *const c_void,
        optional_length: u32,
        total_length: u32,
        context: usize,
    ) -> i32;
    fn WinHttpReceiveResponse(request: Handle, reserved: usize) -> i32;
    fn WinHttpQueryHeaders(
        request: Handle,
        level: u32,
        name: *const u16,
        buffer: *mut c_void,
        length: *mut u32,
        index: *mut u32,
    ) -> i32;
    fn WinHttpReadData(request: Handle, buffer: *mut c_void, size: u32, read: *mut u32) -> i32;
    fn WinHttpCloseHandle(h: Handle) -> i32;
}

const ERROR_WINHTTP_CANNOT_CONNECT: u32 = 12029;
const ERROR_WINHTTP_CONNECTION_ERROR: u32 = 12030;
const WINHTTP_ACCESS_TYPE_NO_PROXY: u32 = 1;
const QUERY_CONTENT_LENGTH: u32 = 5;
const QUERY_CONTENT_TYPE: u32 = 1;
const QUERY_SERVER: u32 = 37;
const QUERY_STATUS_CODE: u32 = 19;
const QUERY_FLAG_NUMBER: u32 = 0x2000_0000;

const TITLE: &[u8] = b"<title>Welcome to nginx!</title>";

/// A NUL-terminated UTF-16 string of ASCII `s` (at most 127 units).
struct W([u16; 128]);

impl W {
    fn new(parts: &[&[u8]]) -> W {
        let mut w = [0u16; 128];
        let mut n = 0;
        for &b in parts.iter().flat_map(|p| p.iter()) {
            if n < 127 {
                w[n] = u16::from(b);
                n += 1;
            }
        }
        W(w)
    }

    fn p(&self) -> *const u16 {
        self.0.as_ptr()
    }
}

struct Line {
    buf: [u8; 160],
    n: usize,
}

impl Line {
    fn new() -> Self {
        Self { buf: [0; 160], n: 0 }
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

    fn print(self) {
        let mut written = 0;
        // SAFETY: our buffer; the standard output handle.
        unsafe {
            WriteFile(
                GetStdHandle(-11i32 as u32),
                self.buf.as_ptr(),
                self.n as u32,
                &mut written,
                0,
            )
        };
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
            .dec(got)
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

/// The port the command line ends with, as ASCII digits.
fn port() -> ([u8; 5], usize, u16) {
    // SAFETY: the process's command line, NUL-terminated.
    let line = unsafe { GetCommandLineW() };
    let mut n = 0;
    // SAFETY: up to its NUL.
    while unsafe { *line.add(n) } != 0 {
        n += 1;
    }
    // SAFETY: n units.
    let line = unsafe { core::slice::from_raw_parts(line, n) };
    let mut end = line.len();
    while end > 0 && line[end - 1] == u16::from(b' ') {
        end -= 1;
    }
    let mut start = end;
    while start > 0 && (u16::from(b'0')..=u16::from(b'9')).contains(&line[start - 1]) {
        start -= 1;
    }
    let mut digits = [0u8; 5];
    let mut value = 0u32;
    let k = (end - start).min(5);
    for (i, &c) in line[start..start + k].iter().enumerate() {
        digits[i] = c as u8;
        value = value * 10 + u32::from(c - u16::from(b'0'));
    }
    (digits, k, value.min(65535) as u16)
}

/// A request's status as a number.
fn status(c: &mut Checks, r: Handle) -> Result<u32, u32> {
    let (mut v, mut len) = (0u32, 4u32);
    // SAFETY: a DWORD.
    let ok = unsafe {
        WinHttpQueryHeaders(
            r,
            QUERY_STATUS_CODE | QUERY_FLAG_NUMBER,
            null(),
            (&raw mut v).cast(),
            &mut len,
            null_mut(),
        )
    };
    c.ok(ok != 0, u64::from(unsafe { GetLastError() }))?;
    Ok(v)
}

/// A header's value as ASCII into `out` (its length).
fn header(c: &mut Checks, r: Handle, level: u32, out: &mut [u8; 64]) -> Result<usize, u32> {
    let mut w = [0u16; 64];
    let mut len = core::mem::size_of_val(&w) as u32;
    // SAFETY: room for the value.
    let ok = unsafe {
        WinHttpQueryHeaders(r, level, null(), w.as_mut_ptr().cast(), &mut len, null_mut())
    };
    c.ok(ok != 0, u64::from(unsafe { GetLastError() }))?;
    let n = (len as usize / 2).min(out.len());
    for (o, &u) in out.iter_mut().zip(&w[..n]) {
        *o = if u < 0x80 { u as u8 } else { b'?' };
    }
    Ok(n)
}

/// Content-Length as a number.
fn content_length(c: &mut Checks, r: Handle) -> Result<u32, u32> {
    let (mut v, mut len) = (0u32, 4u32);
    // SAFETY: a DWORD.
    let ok = unsafe {
        WinHttpQueryHeaders(
            r,
            QUERY_CONTENT_LENGTH | QUERY_FLAG_NUMBER,
            null(),
            (&raw mut v).cast(),
            &mut len,
            null_mut(),
        )
    };
    c.ok(ok != 0, u64::from(unsafe { GetLastError() }))?;
    Ok(v)
}

/// The whole body into `buf`: its length.
fn body(c: &mut Checks, r: Handle, buf: &mut [u8; 4096]) -> Result<usize, u32> {
    let mut at = 0;
    loop {
        let mut got = 0u32;
        // SAFETY: the rest of `buf`.
        let ok = unsafe {
            WinHttpReadData(r, buf[at..].as_mut_ptr().cast(), (buf.len() - at) as u32, &mut got)
        };
        c.ok(ok != 0, u64::from(unsafe { GetLastError() }))?;
        if got == 0 {
            return Ok(at);
        }
        at += got as usize;
        c.ok(at < buf.len(), at as u64)?;
    }
}

/// Sends `verb` `path` on `connect`: the request, or the error
/// WinHttpSendRequest failed with.
fn send(connect: Handle, verb: &[u8], path: &[u8]) -> Result<Handle, u32> {
    let (verb, path) = (W::new(&[verb]), W::new(&[path]));
    // SAFETY: NUL-terminated strings.
    let r = unsafe { WinHttpOpenRequest(connect, verb.p(), path.p(), null(), null(), null(), 0) };
    if r == 0 {
        return Err(unsafe { GetLastError() });
    }
    // SAFETY: no headers, no body.
    if unsafe { WinHttpSendRequest(r, null(), 0, null(), 0, 0, 0) } == 0 {
        let e = unsafe { GetLastError() };
        // SAFETY: ours.
        unsafe { WinHttpCloseHandle(r) };
        return Err(e);
    }
    Ok(r)
}

/// `send`, then the response received.
fn request(c: &mut Checks, connect: Handle, verb: &[u8], path: &[u8]) -> Result<Handle, u32> {
    let r = match send(connect, verb, path) {
        Ok(r) => r,
        Err(e) => {
            c.eq(e.into(), 0)?;
            return Err(c.0);
        }
    };
    // SAFETY: our request.
    let got = unsafe { WinHttpReceiveResponse(r, 0) };
    c.ok(got != 0, u64::from(unsafe { GetLastError() }))?;
    Ok(r)
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

fn run() -> Result<(), u32> {
    let mut c = Checks(0);
    let (_, _, port) = port();
    c.ok(port != 0, 0)?;
    let agent = W::new(&[NAME.as_bytes()]);
    // SAFETY: a NUL-terminated agent.
    let session =
        unsafe { WinHttpOpen(agent.p(), WINHTTP_ACCESS_TYPE_NO_PROXY, null(), null(), 0) };
    c.ok(session != 0, u64::from(unsafe { GetLastError() }))?;
    let host = W::new(&[b"127.0.0.1"]);
    // SAFETY: our session.
    let connect = unsafe { WinHttpConnect(session, host.p(), port, 0) };
    c.ok(connect != 0, u64::from(unsafe { GetLastError() }))?;
    let mut buf = [0u8; 4096];
    let mut text = [0u8; 64];

    // 1. GET /, while Nginx starts. Nginx counts as up once a response
    // arrives, not once a connection is accepted: on Windows the master
    // opens its listening sockets while it reads the configuration and
    // closes them just before it starts its worker, which opens its own
    // (os/win32/ngx_process_cycle.c). A connection accepted in that gap is
    // reset, ERROR_WINHTTP_CONNECTION_ERROR, as on Windows.
    let (mut tries, mut refused, mut reset) = (1u64, 0u64, 0u64);
    let r = loop {
        let e = match send(connect, b"GET", b"/") {
            // SAFETY: our request.
            Ok(r) if unsafe { WinHttpReceiveResponse(r, 0) } != 0 => break r,
            Ok(r) => {
                // SAFETY: a plain call.
                let e = unsafe { GetLastError() };
                // SAFETY: ours.
                unsafe { WinHttpCloseHandle(r) };
                e
            }
            Err(e) => e,
        };
        match e {
            ERROR_WINHTTP_CANNOT_CONNECT if tries < 1200 => refused += 1,
            ERROR_WINHTTP_CONNECTION_ERROR if tries < 1200 => reset += 1,
            e => c.eq(e.into(), 0)?,
        };
        tries += 1;
        // SAFETY: a plain wait.
        unsafe { Sleep(100) };
    };
    Line::new()
        .s(NAME.as_bytes())
        .s(b": Nginx answered at try ")
        .dec(tries)
        .s(b" (")
        .dec(refused)
        .s(b" refused, ")
        .dec(reset)
        .s(b" reset while it started its worker)\r\n")
        .print();
    let code = status(&mut c, r)?;
    c.eq(code.into(), 200)?;
    let n = header(&mut c, r, QUERY_CONTENT_TYPE, &mut text)?;
    c.ok(text[..n].starts_with(b"text/html"), n as u64)?;
    let n = header(&mut c, r, QUERY_SERVER, &mut text)?;
    c.ok(text[..n].starts_with(b"nginx/"), n as u64)?;
    Line::new().s(NAME.as_bytes()).s(b": Server: ").s(&text[..n]).s(b"\r\n").print();
    let length = content_length(&mut c, r)?;
    let page = body(&mut c, r, &mut buf)?;
    c.eq(page as u64, length.into())?;
    c.ok(contains(&buf[..page], TITLE), page as u64)?;
    Line::new()
        .s(NAME.as_bytes())
        .s(b": GET / 200, ")
        .dec(page as u64)
        .s(b" bytes, ")
        .s(TITLE)
        .s(b"\r\n")
        .print();
    // SAFETY: ours.
    unsafe { WinHttpCloseHandle(r) };

    // 2. GET /old, rewritten.
    let r = request(&mut c, connect, b"GET", b"/old")?;
    let code = status(&mut c, r)?;
    c.eq(code.into(), 200)?;
    let n = body(&mut c, r, &mut buf)?;
    c.eq(n as u64, page as u64)?;
    c.ok(contains(&buf[..n], TITLE), n as u64)?;
    // SAFETY: ours.
    unsafe { WinHttpCloseHandle(r) };

    // 3. GET /nope.
    let r = request(&mut c, connect, b"GET", b"/nope")?;
    let code = status(&mut c, r)?;
    c.eq(code.into(), 404)?;
    body(&mut c, r, &mut buf)?;
    // SAFETY: ours.
    unsafe { WinHttpCloseHandle(r) };

    // 4. HEAD /.
    let r = request(&mut c, connect, b"HEAD", b"/")?;
    let code = status(&mut c, r)?;
    c.eq(code.into(), 200)?;
    let length = content_length(&mut c, r)?;
    c.eq(length.into(), page as u64)?;
    let n = body(&mut c, r, &mut buf)?;
    c.eq(n as u64, 0)?;
    // SAFETY: ours.
    unsafe {
        WinHttpCloseHandle(r);
        WinHttpCloseHandle(connect);
        WinHttpCloseHandle(session);
    }
    Ok(())
}

#[unsafe(no_mangle)]
pub extern "C" fn mainCRTStartup() -> ! {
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
