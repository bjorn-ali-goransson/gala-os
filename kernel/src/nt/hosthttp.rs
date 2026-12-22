//! HTTP requests carried by the host (ARCHITECTURE "HTTP carried by the
//! host"): where the platform has no network of its own but its host can
//! make requests (the browser's `fetch`: `web`), the HTTP engine behind
//! WinHTTP, WinINet and urlmon (`user/http_client`) hands this module the
//! HTTP/1.1 message it would have written to a socket, with the origin it
//! was for, and reads an HTTP/1.1 response back, as it would from the
//! socket. The host makes the request itself: its own name lookup, TLS,
//! redirects, HTTP version and content decoding.
//!
//! GalaHttpOpen(*Handle, Origin, OriginLength, Message, MessageLength,
//! TimeoutMs) parses the message, starts the request and waits for the
//! response's head; GalaHttpRead(Handle, Buffer, Length, *Count,
//! TimeoutMs) gives the response as HTTP/1.1 bytes (its head, then the body
//! chunked: the host's body is decoded, so its length is no longer the
//! server's Content-Length, which is kept for what the program shows);
//! NtClose ends it. GalaHttpOpen with no message asks whether the host
//! carries requests at all (no origin) or those for an origin
//! (`carries`): STATUS_SUCCESS, else STATUS_NOT_SUPPORTED, and the engine
//! then uses its sockets. A loopback host (127.0.0.0/8, ::1, localhost)
//! is this machine, whose sockets are gala's own (the web platform's
//! loopback stack: a program's own server), never the host's: the host's
//! loopback is the visitor's computer.
//!
//! A browser refuses what a server does not allow this page to read
//! (CORS) and what a secure page may not ask (plain http); the first it
//! does not tell apart from no answer at all. The host tells what it
//! could find out (`Failure`), the kernel's log names the request and the
//! reason, and the page shows it to the person in front of it, who can
//! act on it (a CORS proxy, https).

use alloc::vec::Vec;

use super::platform;
use super::status::NtStatus;
use crate::mm::heap::TryVec;
use crate::sync::IrqMutex;

/// Why the host could not carry a request.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Failure {
    /// The host carries no requests (no network here at all).
    NotOffered,
    /// The browser does not make a plain http request from a secure page
    /// (mixed content).
    Insecure,
    /// No answer the page may read: the server does not allow this page
    /// to read its answers (CORS: no `Access-Control-Allow-Origin` for
    /// it), or there was none (no network, no such host, a refused or
    /// reset connection, a certificate the host rejects). A browser does
    /// not tell these apart.
    Refused,
    /// No answer within the time-out.
    TimedOut,
    NoMemory,
}

impl Failure {
    pub fn status(self) -> NtStatus {
        match self {
            Failure::NotOffered => NtStatus::NOT_SUPPORTED,
            Failure::Insecure | Failure::Refused => NtStatus::CONNECTION_REFUSED,
            Failure::TimedOut => IO_TIMEOUT,
            Failure::NoMemory => NtStatus::NO_MEMORY,
        }
    }

    /// For the log: what happened and what the person can do about it.
    pub fn explain(self) -> &'static str {
        match self {
            Failure::NotOffered => "this machine has no network",
            Failure::Insecure => {
                "a secure page's browser does not make plain http requests; the same URL \
                 over https can be fetched"
            }
            Failure::Refused => {
                "the browser gave no answer this page may read: the server does not allow \
                 other sites' pages to read its answers (CORS: no Access-Control-Allow-Origin; \
                 a CORS proxy can serve it), or there was none (no network, no such server, a \
                 certificate the browser rejects)"
            }
            Failure::TimedOut => "no answer within the time-out",
            Failure::NoMemory => "out of memory",
        }
    }
}

/// STATUS_IO_TIMEOUT.
pub const IO_TIMEOUT: NtStatus = NtStatus(0xc000_00b5);
/// STATUS_INVALID_NETWORK_RESPONSE.
pub const INVALID_NETWORK_RESPONSE: NtStatus = NtStatus(0xc000_00c3);

/// The most a request's message may be (its body included).
pub const MAX_MESSAGE: usize = 64 << 20;
/// The most of the body one GalaHttpRead asks the host for.
const READ_CHUNK: usize = 64 << 10;

/// Request headers the host sets itself or does not let a page set:
/// left out of what it is given.
const HOST_SETS: &[&[u8]] = &[
    b"Host",
    b"Connection",
    b"Content-Length",
    b"Transfer-Encoding",
    b"Keep-Alive",
    b"Expect",
    b"Upgrade",
    b"TE",
    b"Trailer",
    b"Proxy-Connection",
];

/// Response headers that describe the host's connection or the encoding
/// the host already undid: left out of the response the program reads.
const HOST_UNDID: &[&[u8]] =
    &[b"Connection", b"Keep-Alive", b"Transfer-Encoding", b"Content-Encoding"];

fn same(a: &[u8], b: &[u8]) -> bool {
    a.eq_ignore_ascii_case(b)
}

fn trim(mut s: &[u8]) -> &[u8] {
    while let [b' ' | b'\t', rest @ ..] = s {
        s = rest;
    }
    while let [rest @ .., b' ' | b'\t' | b'\r'] = s {
        s = rest;
    }
    s
}

fn put(v: &mut Vec<u8>, s: &[u8]) -> Result<(), NtStatus> {
    v.try_extend_from_slice(s).map_err(|_| NtStatus::NO_MEMORY)
}

/// Whether the host carries requests for `origin` (`scheme://host[:port]`,
/// an IPv6 host in brackets): not for a loopback host, which is this
/// machine (`loopback_origin`). Logs the choice for a loopback one, which
/// the engine then makes over gala's own sockets.
pub fn carries(origin: &[u8]) -> bool {
    if !loopback_origin(origin) {
        return true;
    }
    crate::info!(
        "http: {} is this machine (a loopback host): its requests go to gala's own sockets, \
         not the host's",
        core::str::from_utf8(origin).unwrap_or("?")
    );
    false
}

/// The host of `origin` (`http://host:port`, `https://[::1]:8443`).
fn origin_host(origin: &[u8]) -> &[u8] {
    let rest = match origin.windows(3).position(|w| w == b"://") {
        Some(i) => &origin[i + 3..],
        None => origin,
    };
    let rest = rest.split(|&b| b == b'/').next().unwrap_or(b"");
    if let Some(inner) = rest.strip_prefix(b"[") {
        return inner.split(|&b| b == b']').next().unwrap_or(b"");
    }
    match rest.iter().filter(|&&b| b == b':').count() {
        // An IPv6 host without brackets (no port can follow it).
        2.. => rest,
        _ => rest.split(|&b| b == b':').next().unwrap_or(b""),
    }
}

/// Whether `origin`'s host is a loopback one: `localhost` (with or without
/// its final dot, any case), an IPv4 address in 127.0.0.0/8 (dotted
/// decimal), `::1` or an IPv4-mapped 127.0.0.0/8 address.
pub fn loopback_origin(origin: &[u8]) -> bool {
    let host = origin_host(origin);
    let host = host.strip_suffix(b".").unwrap_or(host);
    same(host, b"localhost") || ipv4(host).is_some_and(|a| a[0] == 127) || ipv6_loopback(host)
}

/// A dotted-decimal IPv4 address (four parts of 0 to 255).
fn ipv4(s: &[u8]) -> Option<[u8; 4]> {
    let mut out = [0u8; 4];
    let mut parts = s.split(|&b| b == b'.');
    for o in &mut out {
        let p = parts.next()?;
        if p.is_empty() || p.len() > 3 || !p.iter().all(u8::is_ascii_digit) {
            return None;
        }
        *o = core::str::from_utf8(p).ok()?.parse().ok()?;
    }
    parts.next().is_none().then_some(out)
}

/// Whether `s` is an IPv6 loopback address: `::1` in any of its spellings,
/// or `::ffff:127.x.y.z`.
fn ipv6_loopback(s: &[u8]) -> bool {
    let Some(words) = ipv6(s) else { return false };
    words == [0, 0, 0, 0, 0, 0, 0, 1]
        || (words[..6] == [0, 0, 0, 0, 0, 0xffff] && words[6] >> 8 == 127)
}

/// The eight words of an IPv6 address (`::` for a run of zeros, an IPv4
/// address in the last 32 bits).
fn ipv6(s: &[u8]) -> Option<[u16; 8]> {
    if !s.contains(&b':') {
        return None;
    }
    let mut head = [0u16; 8];
    let mut tail = [0u16; 8];
    let (mut nh, mut nt) = (0usize, 0usize);
    let (front, back) = match s.windows(2).position(|w| w == b"::") {
        Some(i) => (&s[..i], Some(&s[i + 2..])),
        None => (s, None),
    };
    fn fill(part: &[u8], into: &mut [u16; 8], n: &mut usize) -> Option<()> {
        if part.is_empty() {
            return Some(());
        }
        let mut groups = part.split(|&b| b == b':').peekable();
        while let Some(g) = groups.next() {
            if groups.peek().is_none() && g.contains(&b'.') {
                let a = ipv4(g)?;
                for pair in [[a[0], a[1]], [a[2], a[3]]] {
                    *into.get_mut(*n)? = u16::from_be_bytes(pair);
                    *n += 1;
                }
                continue;
            }
            if g.is_empty() || g.len() > 4 {
                return None;
            }
            *into.get_mut(*n)? = u16::from_str_radix(core::str::from_utf8(g).ok()?, 16).ok()?;
            *n += 1;
        }
        Some(())
    }
    fill(front, &mut head, &mut nh)?;
    match back {
        Some(back) => {
            fill(back, &mut tail, &mut nt)?;
            if nh + nt > 7 {
                return None;
            }
        }
        None if nh != 8 => return None,
        None => {}
    }
    let mut words = head;
    words[8 - nt..].copy_from_slice(&tail[..nt]);
    Some(words)
}

/// A request as the host makes it.
#[derive(Debug, PartialEq, Eq)]
pub struct Request<'a> {
    pub method: &'a [u8],
    /// The target as the message has it (a path, or a whole URL).
    pub target: &'a [u8],
    pub headers: Vec<(&'a [u8], &'a [u8])>,
    pub body: &'a [u8],
}

impl Request<'_> {
    /// Whether a response to it has no body whatever its headers say.
    fn bodiless(&self, status: u16) -> bool {
        same(self.method, b"HEAD") || status == 204 || status == 304 || (100..200).contains(&status)
    }
}

/// Parses an HTTP/1.1 request message: the request line, the headers and
/// the body (Content-Length's bytes; none without one). A chunked body is
/// not taken (the engine sends its bodies with a length).
pub fn parse(message: &[u8]) -> Result<Request<'_>, &'static str> {
    let end = message.windows(4).position(|w| w == b"\r\n\r\n").ok_or("no end of headers")?;
    let (head, body) = (&message[..end], &message[end + 4..]);
    let mut lines = head.split(|&b| b == b'\n').map(trim);
    let line = lines.next().ok_or("no request line")?;
    let mut parts = line.split(|&b| b == b' ').filter(|p| !p.is_empty());
    let method = parts.next().ok_or("no method")?;
    let target = parts.next().ok_or("no request target")?;
    if !parts.next().is_some_and(|v| v.starts_with(b"HTTP/")) {
        return Err("no HTTP version");
    }
    let mut headers = Vec::new();
    let mut length = None;
    for line in lines {
        let colon = line.iter().position(|&b| b == b':').ok_or("a header line without a colon")?;
        let (name, value) = (trim(&line[..colon]), trim(&line[colon + 1..]));
        if same(name, b"Transfer-Encoding") && !same(value, b"identity") {
            return Err("a chunked request body");
        }
        if same(name, b"Content-Length") {
            let n = core::str::from_utf8(value)
                .ok()
                .and_then(|v| v.parse::<usize>().ok())
                .ok_or("an invalid Content-Length")?;
            length = Some(n);
        }
        if HOST_SETS.iter().any(|h| same(h, name)) {
            continue;
        }
        headers.try_push((name, value)).map_err(|_| "out of memory")?;
    }
    let length = length.unwrap_or(0);
    if body.len() < length {
        return Err("a body shorter than its Content-Length");
    }
    Ok(Request { method, target, headers, body: &body[..length] })
}

/// The request's URL: the target if it is one (absolute form), else the
/// origin (`https://host:port`) and the target.
pub fn url(origin: &[u8], target: &[u8]) -> Result<Vec<u8>, NtStatus> {
    let mut v = Vec::new();
    if !(target.starts_with(b"http://") || target.starts_with(b"https://")) {
        put(&mut v, origin)?;
    }
    put(&mut v, target)?;
    Ok(v)
}

/// What the host is given (`platform::http_start`): `METHOD URL`, a line
/// per header (`name: value`), an empty line, then the body.
pub fn for_host(r: &Request, url: &[u8]) -> Result<Vec<u8>, NtStatus> {
    let mut v = Vec::new();
    for part in [r.method, b" ", url, b"\n"] {
        put(&mut v, part)?;
    }
    for (name, value) in &r.headers {
        for part in [*name, b": ", value, b"\n"] {
            put(&mut v, part)?;
        }
    }
    put(&mut v, b"\n")?;
    put(&mut v, r.body)?;
    Ok(v)
}

/// The reason phrase HTTP/2 and later no longer send, for a status line.
fn reason(status: u16) -> &'static [u8] {
    match status {
        200 => b"OK",
        201 => b"Created",
        202 => b"Accepted",
        204 => b"No Content",
        206 => b"Partial Content",
        301 => b"Moved Permanently",
        302 => b"Found",
        303 => b"See Other",
        304 => b"Not Modified",
        307 => b"Temporary Redirect",
        308 => b"Permanent Redirect",
        400 => b"Bad Request",
        401 => b"Unauthorized",
        403 => b"Forbidden",
        404 => b"Not Found",
        405 => b"Method Not Allowed",
        408 => b"Request Timeout",
        410 => b"Gone",
        429 => b"Too Many Requests",
        500 => b"Internal Server Error",
        502 => b"Bad Gateway",
        503 => b"Service Unavailable",
        504 => b"Gateway Timeout",
        _ => b"",
    }
}

/// The response's head as the program reads it, from the host's
/// (`STATUS statusText`, then a line per header): an HTTP/1.1 status line,
/// the headers but those of the host's connection and the encoding it
/// undid, and the framing of the body that follows (chunked, unless it
/// has none), on a connection that closes after it. The status.
pub fn response_head(host: &[u8], bodiless_request: &Request) -> Result<(Vec<u8>, u16), NtStatus> {
    let bad = INVALID_NETWORK_RESPONSE;
    let mut lines = host.split(|&b| b == b'\n').map(trim);
    let first = lines.next().ok_or(bad)?;
    let (code, text) = match first.iter().position(|&b| b == b' ') {
        Some(i) => (&first[..i], trim(&first[i + 1..])),
        None => (first, &b""[..]),
    };
    let status = core::str::from_utf8(code).ok().and_then(|c| c.parse::<u16>().ok()).ok_or(bad)?;
    if !(100..1000).contains(&status) {
        return Err(bad);
    }
    let text = if text.is_empty() { reason(status) } else { text };
    let mut v = Vec::new();
    put(&mut v, b"HTTP/1.1 ")?;
    put(&mut v, code)?;
    put(&mut v, b" ")?;
    put(&mut v, text)?;
    put(&mut v, b"\r\n")?;
    for line in lines.filter(|l| !l.is_empty()) {
        let Some(colon) = line.iter().position(|&b| b == b':') else { continue };
        let name = trim(&line[..colon]);
        if HOST_UNDID.iter().any(|h| same(h, name)) {
            continue;
        }
        put(&mut v, name)?;
        put(&mut v, b": ")?;
        put(&mut v, trim(&line[colon + 1..]))?;
        put(&mut v, b"\r\n")?;
    }
    if !bodiless_request.bodiless(status) {
        put(&mut v, b"Transfer-Encoding: chunked\r\n")?;
    }
    put(&mut v, b"Connection: close\r\n\r\n")?;
    Ok((v, status))
}

/// `data` as one chunk of a chunked body (the last one when empty).
pub fn chunk(data: &[u8], out: &mut Vec<u8>) -> Result<(), NtStatus> {
    let mut size = [0u8; 16];
    let mut i = size.len();
    let mut n = data.len();
    loop {
        i -= 1;
        size[i] = b"0123456789abcdef"[n & 15];
        n >>= 4;
        if n == 0 {
            break;
        }
    }
    put(out, &size[i..])?;
    put(out, b"\r\n")?;
    put(out, data)?;
    // The last chunk has no trailers after it.
    put(out, b"\r\n")
}

/// A request the host carries (the object behind GalaHttpOpen's handle).
pub struct Exchange {
    id: usize,
    state: IrqMutex<Stream>,
}

struct Stream {
    /// Bytes for the program not yet read: the head, then chunks.
    out: Vec<u8>,
    at: usize,
    /// The host has no more body (the last chunk is in `out`).
    ended: bool,
    /// A GalaHttpRead is waiting on the host (another one fails at once).
    busy: bool,
    /// For the log at the end.
    what: Vec<u8>,
    status: u16,
    body: u64,
}

impl Drop for Exchange {
    fn drop(&mut self) {
        let s = self.state.lock();
        crate::info!(
            "http: {} (host): {} {}, {} body bytes{}",
            core::str::from_utf8(&s.what).unwrap_or("?"),
            s.status,
            core::str::from_utf8(reason(s.status)).unwrap_or(""),
            s.body,
            if s.ended { "" } else { " (closed before its end)" }
        );
        drop(s);
        platform::http_close(self.id);
    }
}

/// Starts carrying `message` (for `origin`), waiting at most `timeout_ms`
/// for the response's head.
pub fn open(origin: &[u8], message: &[u8], timeout_ms: u32) -> Result<Exchange, NtStatus> {
    let request = parse(message).map_err(|why| {
        crate::warn!(
            "http: a request the host cannot carry ({why}): {}",
            core::str::from_utf8(message.split(|&b| b == b'\r').next().unwrap_or(b""))
                .unwrap_or("?")
        );
        NtStatus::NOT_SUPPORTED
    })?;
    let url = url(origin, request.target)?;
    let mut what = Vec::new();
    put(&mut what, request.method)?;
    put(&mut what, b" ")?;
    put(&mut what, &url)?;
    let shown = core::str::from_utf8(&what).unwrap_or("?");
    let given = for_host(&request, &url)?;
    let (id, host_head) = platform::http_start(&given, timeout_ms).map_err(|f| {
        crate::warn!("http: {shown}: {}", f.explain());
        f.status()
    })?;
    let (out, status) = match response_head(&host_head, &request) {
        Ok(h) => h,
        Err(e) => {
            crate::warn!("http: {shown}: the host's response head is not one: {:?}", host_head);
            platform::http_close(id);
            return Err(e);
        }
    };
    let ended = request.bodiless(status);
    let stream = Stream { out, at: 0, ended, busy: false, what, status, body: 0 };
    Ok(Exchange { id, state: IrqMutex::new(stream) })
}

impl Exchange {
    /// The next bytes of the response into `buf` (0: its end), waiting at
    /// most `timeout_ms` for the host's next part of the body.
    pub fn read(&self, buf: &mut [u8], timeout_ms: u32) -> Result<usize, NtStatus> {
        if buf.is_empty() {
            return Ok(0);
        }
        {
            let mut s = self.state.lock();
            if s.at < s.out.len() || s.ended {
                return Ok(s.take(buf));
            }
            if s.busy {
                return Err(NtStatus::INVALID_DEVICE_STATE);
            }
            s.busy = true;
        }
        // The host's part outside the lock (it waits).
        let mut data = Vec::new();
        let got =
            data.try_reserve_exact(READ_CHUNK).map_err(|_| Failure::NoMemory).and_then(|()| {
                data.resize(READ_CHUNK, 0);
                platform::http_read(self.id, &mut data, timeout_ms)
            });
        let mut s = self.state.lock();
        s.busy = false;
        let n = match got {
            Ok(n) => n,
            Err(f) => {
                crate::warn!(
                    "http: {} (host): its body stopped after {} bytes: {}",
                    core::str::from_utf8(&s.what).unwrap_or("?"),
                    s.body,
                    f.explain()
                );
                return Err(f.status());
            }
        };
        s.out.clear();
        s.at = 0;
        chunk(&data[..n], &mut s.out)?;
        s.body += n as u64;
        s.ended = n == 0;
        Ok(s.take(buf))
    }
}

impl Stream {
    fn take(&mut self, buf: &mut [u8]) -> usize {
        let n = (self.out.len() - self.at).min(buf.len());
        buf[..n].copy_from_slice(&self.out[self.at..self.at + n]);
        self.at += n;
        n
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GET: &[u8] = b"GET /a/b?c=1 HTTP/1.1\r\nUser-Agent: t\r\nHost: example.org\r\n\
        Connection: keep-alive\r\nAccept: */*\r\n\r\n";

    #[test]
    fn a_request_is_its_method_target_headers_and_body() {
        let r = parse(GET).unwrap();
        assert_eq!(r.method, b"GET");
        assert_eq!(r.target, b"/a/b?c=1");
        // Host and Connection are the host's own.
        assert_eq!(r.headers, [(&b"User-Agent"[..], &b"t"[..]), (b"Accept", b"*/*")]);
        assert_eq!(r.body, b"");
        let post = b"POST /p HTTP/1.1\r\nContent-Length: 3\r\nContent-Type: text/plain\r\n\r\nabc";
        let r = parse(post).unwrap();
        assert_eq!((r.body, r.headers.len()), (&b"abc"[..], 1));
        assert_eq!(parse(b"GET / HTTP/1.1\r\n").unwrap_err(), "no end of headers");
        assert_eq!(
            parse(b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n").unwrap_err(),
            "a chunked request body"
        );
        assert_eq!(
            parse(b"POST / HTTP/1.1\r\nContent-Length: 9\r\n\r\nab").unwrap_err(),
            "a body shorter than its Content-Length"
        );
    }

    #[test]
    fn the_host_gets_the_url_and_the_headers_as_lines() {
        let r = parse(GET).unwrap();
        let u = url(b"https://example.org", r.target).unwrap();
        assert_eq!(u, b"https://example.org/a/b?c=1");
        assert_eq!(url(b"http://x:81", b"http://y/z").unwrap(), b"http://y/z");
        assert_eq!(
            for_host(&r, &u).unwrap(),
            b"GET https://example.org/a/b?c=1\nUser-Agent: t\nAccept: */*\n\n"
        );
    }

    #[test]
    fn the_response_is_http_1_1_chunked_on_a_closing_connection() {
        let r = parse(GET).unwrap();
        let host = b"200 \ncontent-type: text/plain\ncontent-encoding: gzip\ncontent-length: 10\n";
        let (head, status) = response_head(host, &r).unwrap();
        assert_eq!(status, 200);
        assert_eq!(
            core::str::from_utf8(&head).unwrap(),
            "HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\ncontent-length: 10\r\n\
             Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
        );
        // No body for HEAD, 204 and 304: no framing.
        let head_request = parse(b"HEAD / HTTP/1.1\r\n\r\n").unwrap();
        let (head, _) = response_head(b"200 OK\n", &head_request).unwrap();
        assert_eq!(head, b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n");
        let (head, _) = response_head(b"304 Not Modified\n", &r).unwrap();
        assert!(!head.windows(7).any(|w| w == b"chunked"));
        assert!(response_head(b"abc\n", &r).is_err());
    }

    #[test]
    fn loopback_hosts_are_this_machines() {
        for o in [
            &b"http://127.0.0.1:8460"[..],
            b"http://127.1.2.3",
            b"https://localhost:8443",
            b"http://LocalHost.",
            b"http://[::1]:80",
            b"http://[0:0:0:0:0:0:0:1]",
            b"http://[::ffff:127.0.0.1]:7",
            b"http://::1",
        ] {
            assert!(loopback_origin(o), "{}", core::str::from_utf8(o).unwrap());
        }
        for o in [
            &b"http://hosthttp.test:8080"[..],
            b"https://example.org",
            b"http://128.0.0.1",
            b"http://127.0.0.1.example.org",
            b"http://localhost.example.org",
            b"http://[::2]",
            b"http://[::ffff:10.0.0.1]",
            b"http://127.0.0.256",
            b"http://[1:2:3:4:5:6:7:8:9]",
        ] {
            assert!(!loopback_origin(o), "{}", core::str::from_utf8(o).unwrap());
        }
    }

    #[test]
    fn chunks_carry_their_size_in_hex() {
        let mut v = Vec::new();
        chunk(&[7u8; 26], &mut v).unwrap();
        assert_eq!(&v[..4], b"1a\r\n");
        assert_eq!(&v[v.len() - 2..], b"\r\n");
        v.clear();
        chunk(&[], &mut v).unwrap();
        assert_eq!(v, b"0\r\n\r\n");
    }
}
