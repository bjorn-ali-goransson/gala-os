//! HTTP through WinHTTP and WinINet where the host carries the requests
//! (ARCHITECTURE "HTTP carried by the host": gala in a browser, whose
//! requests are the page's fetch; under Node, wasm-test's). The server is
//! node-run's (`{http_port}`, wasm/js/node-run.mjs), named `hosthttp.test`
//! (which node-run's fetch reaches at 127.0.0.1; a loopback name would be
//! gala's own machine, whose requests go to gala's sockets instead), at
//! the port this program's command line ends with:
//!
//! - `GET /hello`: 200, `Content-Type: text/plain`, `Content-Length: 20`,
//!   "hello from the host\n"; `HEAD /hello` the same without the body;
//! - `GET /missing`: 404, "no such file\n";
//! - `POST /echo`: 200, the request's body back, and its `X-Test` header
//!   back as `X-Echo`;
//! - `GET /redirect`: 302 to /hello.
//!
//! Expected values: Microsoft's WinHttpSendRequest, WinHttpQueryHeaders,
//! WinHttpReadData, InternetOpenUrlW, HttpQueryInfoW and InternetReadFile
//! pages, as Windows answers them against such a server:
//!
//! 1. GET /hello: status 200, Content-Length 20 as a number, the body,
//!    then WinHttpReadData reads 0 bytes (the end).
//! 2. GET /missing: status 404 and its body (a status is no failure).
//! 3. POST /echo with `X-Test: gala` and the body "ping": status 200,
//!    `X-Echo: gala`, the body "ping".
//! 4. GET /redirect: followed (WinHTTP's default policy): status 200, the
//!    body of /hello.
//! 5. HEAD /hello: status 200, no body (WinHttpReadData reads 0).
//! 6. GET to hosthttp.test:1, where nothing listens: WinHttpSendRequest
//!    fails with ERROR_WINHTTP_CANNOT_CONNECT.
//! 7. WinINet: InternetOpenUrlW of http://hosthttp.test:<port>/hello:
//!    HttpQueryInfoW's status "200", InternetReadFile reads the body.
//!
//! Prints `hosthttp_test: ok`, or `hosthttp_test: check N got X (line
//! L)` and exits with N.

#![no_std]
#![no_main]

use core::ffi::c_void;
use core::ptr::{null, null_mut};

use ntrt as _;

const NAME: &str = "hosthttp_test";

type Handle = usize;

#[link(name = "kernel32", kind = "raw-dylib")]
unsafe extern "system" {
    fn GetStdHandle(which: u32) -> Handle;
    fn WriteFile(h: Handle, buf: *const u8, len: u32, written: *mut u32, overlapped: usize) -> i32;
    fn ExitProcess(code: u32) -> !;
    fn GetLastError() -> u32;
    fn GetCommandLineW() -> *const u16;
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

#[link(name = "wininet", kind = "raw-dylib")]
unsafe extern "system" {
    fn InternetOpenW(
        agent: *const u16,
        access: u32,
        proxy: *const u16,
        bypass: *const u16,
        flags: u32,
    ) -> Handle;
    fn InternetOpenUrlW(
        session: Handle,
        url: *const u16,
        headers: *const u16,
        headers_length: u32,
        flags: u32,
        context: usize,
    ) -> Handle;
    fn HttpQueryInfoW(
        request: Handle,
        level: u32,
        buffer: *mut c_void,
        length: *mut u32,
        index: *mut u32,
    ) -> i32;
    fn InternetReadFile(file: Handle, buffer: *mut c_void, size: u32, read: *mut u32) -> i32;
    fn InternetCloseHandle(h: Handle) -> i32;
}

const ERROR_WINHTTP_CANNOT_CONNECT: u32 = 12029;
const WINHTTP_ACCESS_TYPE_NO_PROXY: u32 = 1;
const INTERNET_OPEN_TYPE_DIRECT: u32 = 1;
const INTERNET_FLAG_RELOAD: u32 = 0x8000_0000;
const QUERY_CONTENT_LENGTH: u32 = 5;
const QUERY_STATUS_CODE: u32 = 19;
const QUERY_CUSTOM: u32 = 65535;
const QUERY_FLAG_NUMBER: u32 = 0x2000_0000;

const HELLO: &[u8] = b"hello from the host\n";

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

/// The whole body (at most 256 bytes) and the count of reads it took.
fn body(c: &mut Checks, r: Handle, buf: &mut [u8; 256]) -> Result<usize, u32> {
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

/// Sends `verb` `path` on `connect` (with `headers` and `data`) and
/// receives the response.
fn request(
    c: &mut Checks,
    connect: Handle,
    verb: &[u8],
    path: &[u8],
    headers: &[u8],
    data: &[u8],
) -> Result<Handle, u32> {
    let (verb, path, headers_w) = (W::new(&[verb]), W::new(&[path]), W::new(&[headers]));
    // SAFETY: NUL-terminated strings.
    let r = unsafe { WinHttpOpenRequest(connect, verb.p(), path.p(), null(), null(), null(), 0) };
    c.ok(r != 0, u64::from(unsafe { GetLastError() }))?;
    let (h, hl) =
        if headers.is_empty() { (null(), 0) } else { (headers_w.p(), headers.len() as u32) };
    // SAFETY: the headers and the body.
    let sent = unsafe {
        WinHttpSendRequest(r, h, hl, data.as_ptr().cast(), data.len() as u32, data.len() as u32, 0)
    };
    c.ok(sent != 0, u64::from(unsafe { GetLastError() }))?;
    // SAFETY: our request.
    let got = unsafe { WinHttpReceiveResponse(r, 0) };
    c.ok(got != 0, u64::from(unsafe { GetLastError() }))?;
    Ok(r)
}

/// The test server's name (node-run's).
const HOST: &[u8] = b"hosthttp.test";

fn run() -> Result<(), u32> {
    let mut c = Checks(0);
    let (digits, k, port) = port();
    c.ok(port != 0, 0)?;
    let agent = W::new(&[b"hosthttp_test"]);
    // SAFETY: a NUL-terminated agent.
    let session =
        unsafe { WinHttpOpen(agent.p(), WINHTTP_ACCESS_TYPE_NO_PROXY, null(), null(), 0) };
    c.ok(session != 0, u64::from(unsafe { GetLastError() }))?;
    let host = W::new(&[HOST]);
    // SAFETY: our session.
    let connect = unsafe { WinHttpConnect(session, host.p(), port, 0) };
    c.ok(connect != 0, u64::from(unsafe { GetLastError() }))?;
    let mut buf = [0u8; 256];

    // 1. GET /hello.
    let r = request(&mut c, connect, b"GET", b"/hello", b"", b"")?;
    let code = status(&mut c, r)?;
    c.eq(code.into(), 200)?;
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
    c.eq(v.into(), HELLO.len() as u64)?;
    let n = body(&mut c, r, &mut buf)?;
    c.ok(&buf[..n] == HELLO, n as u64)?;
    // SAFETY: ours.
    unsafe { WinHttpCloseHandle(r) };

    // 2. GET /missing.
    let r = request(&mut c, connect, b"GET", b"/missing", b"", b"")?;
    let code = status(&mut c, r)?;
    c.eq(code.into(), 404)?;
    let n = body(&mut c, r, &mut buf)?;
    c.ok(&buf[..n] == b"no such file\n", n as u64)?;
    // SAFETY: ours.
    unsafe { WinHttpCloseHandle(r) };

    // 3. POST /echo.
    let r = request(&mut c, connect, b"POST", b"/echo", b"X-Test: gala\r\n", b"ping")?;
    let code = status(&mut c, r)?;
    c.eq(code.into(), 200)?;
    let mut echo = [0u16; 32];
    let name = W::new(&[b"X-Echo"]);
    let mut len = core::mem::size_of_val(&echo) as u32;
    // SAFETY: the header's name and room for its value.
    let ok = unsafe {
        WinHttpQueryHeaders(
            r,
            QUERY_CUSTOM,
            name.p(),
            echo.as_mut_ptr().cast(),
            &mut len,
            null_mut(),
        )
    };
    c.ok(ok != 0, u64::from(unsafe { GetLastError() }))?;
    let gala: [u16; 4] = b"gala".map(u16::from);
    c.ok(len == 8 && echo[..4] == gala, u64::from(len))?;
    let n = body(&mut c, r, &mut buf)?;
    c.ok(&buf[..n] == b"ping", n as u64)?;
    // SAFETY: ours.
    unsafe { WinHttpCloseHandle(r) };

    // 4. GET /redirect, followed.
    let r = request(&mut c, connect, b"GET", b"/redirect", b"", b"")?;
    let code = status(&mut c, r)?;
    c.eq(code.into(), 200)?;
    let n = body(&mut c, r, &mut buf)?;
    c.ok(&buf[..n] == HELLO, n as u64)?;
    // SAFETY: ours.
    unsafe { WinHttpCloseHandle(r) };

    // 5. HEAD /hello.
    let r = request(&mut c, connect, b"HEAD", b"/hello", b"", b"")?;
    let code = status(&mut c, r)?;
    c.eq(code.into(), 200)?;
    let n = body(&mut c, r, &mut buf)?;
    c.eq(n as u64, 0)?;
    // SAFETY: ours.
    unsafe { WinHttpCloseHandle(r) };

    // 6. Nothing listens on port 1.
    // SAFETY: our session.
    let closed = unsafe { WinHttpConnect(session, host.p(), 1, 0) };
    c.ok(closed != 0, u64::from(unsafe { GetLastError() }))?;
    let (verb, path) = (W::new(&[b"GET"]), W::new(&[b"/"]));
    // SAFETY: NUL-terminated strings.
    let r = unsafe { WinHttpOpenRequest(closed, verb.p(), path.p(), null(), null(), null(), 0) };
    c.ok(r != 0, u64::from(unsafe { GetLastError() }))?;
    // SAFETY: no headers, no body.
    let sent = unsafe { WinHttpSendRequest(r, null(), 0, null(), 0, 0, 0) };
    c.eq(sent as u64, 0)?;
    c.eq(unsafe { GetLastError() }.into(), ERROR_WINHTTP_CANNOT_CONNECT.into())?;
    // SAFETY: ours.
    unsafe {
        WinHttpCloseHandle(r);
        WinHttpCloseHandle(closed);
        WinHttpCloseHandle(connect);
        WinHttpCloseHandle(session);
    }

    // 7. WinINet.
    // SAFETY: a NUL-terminated agent.
    let inet = unsafe { InternetOpenW(agent.p(), INTERNET_OPEN_TYPE_DIRECT, null(), null(), 0) };
    c.ok(inet != 0, u64::from(unsafe { GetLastError() }))?;
    let url = W::new(&[b"http://", HOST, b":", &digits[..k], b"/hello"]);
    // SAFETY: our session and URL.
    let r = unsafe { InternetOpenUrlW(inet, url.p(), null(), 0, INTERNET_FLAG_RELOAD, 0) };
    c.ok(r != 0, u64::from(unsafe { GetLastError() }))?;
    let mut text = [0u16; 8];
    let mut len = core::mem::size_of_val(&text) as u32;
    // SAFETY: room for the status's text.
    let ok = unsafe {
        HttpQueryInfoW(r, QUERY_STATUS_CODE, text.as_mut_ptr().cast(), &mut len, null_mut())
    };
    c.ok(ok != 0, u64::from(unsafe { GetLastError() }))?;
    let ok200: [u16; 3] = b"200".map(u16::from);
    c.ok(len == 6 && text[..3] == ok200, u64::from(len))?;
    let mut at = 0;
    loop {
        let mut got = 0u32;
        // SAFETY: the rest of `buf`.
        let ok = unsafe {
            InternetReadFile(r, buf[at..].as_mut_ptr().cast(), (buf.len() - at) as u32, &mut got)
        };
        c.ok(ok != 0, u64::from(unsafe { GetLastError() }))?;
        if got == 0 {
            break;
        }
        at += got as usize;
    }
    c.ok(&buf[..at] == HELLO, at as u64)?;
    // SAFETY: ours.
    unsafe {
        InternetCloseHandle(r);
        InternetCloseHandle(inet);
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
