//! An HTTP/1.1 client's wire format, for the kernel's own requests to a
//! server on this machine's loopback (the web platform's bridge from the
//! page's service worker to gala's servers: kernel/src/web/bridge.rs,
//! ARCHITECTURE "The web platform", the bridge). What is asked is checked
//! here (`Ask::parse`): a GET or HEAD of a path on a loopback port, a few
//! of the browser's headers, nothing else; the answer is read with
//! `Head::parse` and its body undone from its framing (`Body`).
//!
//! Pure (no sockets), so the host tests hold it.

use alloc::vec::Vec;

use crate::mm::heap::TryVec;

/// The longest request target taken (path and query).
pub const MAX_TARGET: usize = 4096;
/// The longest header value taken.
pub const MAX_VALUE: usize = 1024;
/// The longest response head read (status line and headers).
pub const MAX_HEAD: usize = 16 << 10;

/// The browser's request headers a bridged request carries (any other is
/// left out): what a page's loads say of what they accept and what they
/// have cached.
const FORWARDED: &[&[u8]] = &[
    b"Accept",
    b"Accept-Language",
    b"If-None-Match",
    b"If-Modified-Since",
    b"Range",
    b"Cache-Control",
];

/// Response headers of the connection or of the framing, which the
/// bridge undoes: not given to the page.
const HOP: &[&[u8]] = &[
    b"Connection",
    b"Keep-Alive",
    b"Transfer-Encoding",
    b"TE",
    b"Trailer",
    b"Upgrade",
    b"Proxy-Connection",
];

fn same(a: &[u8], b: &[u8]) -> bool {
    a.eq_ignore_ascii_case(b)
}

fn trim(s: &[u8]) -> &[u8] {
    let s = match s.iter().position(|b| !matches!(b, b' ' | b'\t')) {
        Some(i) => &s[i..],
        None => return &[],
    };
    let end = s.iter().rposition(|b| !matches!(b, b' ' | b'\t' | b'\r')).map_or(0, |i| i + 1);
    &s[..end]
}

fn put(v: &mut Vec<u8>, s: &[u8]) -> Result<(), &'static str> {
    v.try_extend_from_slice(s).map_err(|_| "out of memory")
}

fn number<T: core::str::FromStr>(s: &[u8]) -> Option<T> {
    if s.is_empty() || !s.iter().all(u8::is_ascii_digit) {
        return None;
    }
    core::str::from_utf8(s).ok()?.parse().ok()
}

/// A request to a server on this machine, as the page asks for it:
/// `METHOD PORT TARGET`, then a line per header (`name: value`).
#[derive(Debug, PartialEq, Eq)]
pub struct Ask<'a> {
    /// GET or HEAD.
    pub head_only: bool,
    pub port: u16,
    pub target: &'a [u8],
    pub headers: Vec<(&'a [u8], &'a [u8])>,
    /// Headers left out (not FORWARDED).
    pub dropped: usize,
}

impl<'a> Ask<'a> {
    /// Checks the page's request: Err says why it is refused. A target is
    /// a path (`/`, then visible ASCII: the browser percent-encodes the
    /// rest), never a URL, so nothing but the port of this machine's
    /// loopback is named.
    pub fn parse(bytes: &'a [u8]) -> Result<Ask<'a>, &'static str> {
        let mut lines = bytes.split(|&b| b == b'\n');
        let first = lines.next().unwrap_or(b"");
        let mut parts = first.split(|&b| b == b' ');
        let method = parts.next().unwrap_or(b"");
        let head_only = match method {
            b"GET" => false,
            b"HEAD" => true,
            _ => return Err("only GET and HEAD are bridged"),
        };
        let port = parts.next().and_then(number::<u16>).filter(|&p| p != 0);
        let port = port.ok_or("no port (1 to 65535)")?;
        let target = parts.next().unwrap_or(b"");
        if parts.next().is_some() {
            return Err("more than a method, a port and a path");
        }
        if !target.starts_with(b"/") || target.starts_with(b"//") {
            return Err("the target is not a path");
        }
        if target.len() > MAX_TARGET {
            return Err("the path is longer than 4096 bytes");
        }
        if !target.iter().all(|&b| (0x21..0x7f).contains(&b)) {
            return Err("the path has a byte that is not visible ASCII");
        }
        let mut headers = Vec::new();
        let mut dropped = 0;
        for line in lines.filter(|l| !l.is_empty()) {
            let colon = line.iter().position(|&b| b == b':').ok_or("a header without a colon")?;
            let (name, value) = (trim(&line[..colon]), trim(&line[colon + 1..]));
            if value.len() > MAX_VALUE
                || !value.iter().all(|&b| b == b'\t' || (0x20..0x7f).contains(&b))
            {
                return Err("a header value that is too long or not visible ASCII");
            }
            match FORWARDED.iter().find(|f| same(f, name)) {
                Some(&f) => headers.try_push((f, value)).map_err(|_| "out of memory")?,
                None => dropped += 1,
            }
        }
        Ok(Ask { head_only, port, target, headers, dropped })
    }

    /// The request as it goes on the connection: HTTP/1.1 to
    /// `localhost:PORT`, closing after the answer.
    pub fn message(&self) -> Result<Vec<u8>, &'static str> {
        let mut v = Vec::new();
        put(&mut v, if self.head_only { b"HEAD " } else { b"GET " })?;
        put(&mut v, self.target)?;
        put(&mut v, b" HTTP/1.1\r\nHost: localhost:")?;
        let mut digits = [0u8; 5];
        let mut i = digits.len();
        let mut p = self.port;
        loop {
            i -= 1;
            digits[i] = b'0' + (p % 10) as u8;
            p /= 10;
            if p == 0 {
                break;
            }
        }
        put(&mut v, &digits[i..])?;
        put(&mut v, b"\r\nConnection: close\r\n")?;
        for (name, value) in &self.headers {
            for part in [*name, b": ", value, b"\r\n"] {
                put(&mut v, part)?;
            }
        }
        put(&mut v, b"\r\n")?;
        Ok(v)
    }
}

/// The length of a response's head in `buf` (through its empty line), if
/// it is all there.
pub fn head_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4)
}

/// How the body after the head is framed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Framing {
    /// No body (HEAD, 1xx, 204, 304).
    None,
    Length(u64),
    Chunked,
    /// Until the server closes.
    Close,
}

/// A response's head.
#[derive(Debug, PartialEq, Eq)]
pub struct Head<'a> {
    pub status: u16,
    pub reason: &'a [u8],
    pub headers: Vec<(&'a [u8], &'a [u8])>,
    pub framing: Framing,
}

impl<'a> Head<'a> {
    /// Parses `head` (`head_end`'s bytes) of the answer to a GET, or to a
    /// HEAD (`head_only`).
    pub fn parse(head: &'a [u8], head_only: bool) -> Result<Head<'a>, &'static str> {
        let mut lines = head.split(|&b| b == b'\n').map(trim);
        let first = lines.next().unwrap_or(b"");
        let rest = first.strip_prefix(b"HTTP/1.").ok_or("no HTTP/1.x status line")?;
        let rest = rest.get(2..).ok_or("no status")?;
        let (code, reason) = match rest.iter().position(|&b| b == b' ') {
            Some(i) => (&rest[..i], trim(&rest[i + 1..])),
            None => (rest, &b""[..]),
        };
        let status = number::<u16>(code).filter(|s| (100..1000).contains(s)).ok_or("no status")?;
        let mut headers = Vec::new();
        let (mut length, mut chunked) = (None, false);
        for line in lines.filter(|l| !l.is_empty()) {
            let colon = line.iter().position(|&b| b == b':').ok_or("a header without a colon")?;
            let (name, value) = (trim(&line[..colon]), trim(&line[colon + 1..]));
            if same(name, b"Content-Length") {
                length = Some(number::<u64>(value).ok_or("an invalid Content-Length")?);
            }
            if same(name, b"Transfer-Encoding") {
                chunked = value.split(|&b| b == b',').any(|c| same(trim(c), b"chunked"));
            }
            headers.try_push((name, value)).map_err(|_| "out of memory")?;
        }
        let framing = if head_only || status < 200 || status == 204 || status == 304 {
            Framing::None
        } else if chunked {
            Framing::Chunked
        } else if let Some(n) = length {
            Framing::Length(n)
        } else {
            Framing::Close
        };
        Ok(Head { status, reason, headers, framing })
    }

    /// The head as the page takes it: `STATUS REASON`, then a line per
    /// header (`name: value`) but the connection's and the framing's.
    pub fn for_page(&self) -> Result<Vec<u8>, &'static str> {
        let mut v = Vec::new();
        let mut code = [0u8; 3];
        for (i, c) in code.iter_mut().enumerate() {
            *c = b'0' + (self.status / [100, 10, 1][i] % 10) as u8;
        }
        for part in [&code[..], b" ", self.reason, b"\n"] {
            put(&mut v, part)?;
        }
        for (name, value) in &self.headers {
            if HOP.iter().any(|h| same(h, name)) {
                continue;
            }
            for part in [*name, b": ", value, b"\n"] {
                put(&mut v, part)?;
            }
        }
        Ok(v)
    }
}

/// A body undone from its framing as its bytes come (`feed`).
#[derive(Debug)]
pub struct Body {
    framing: Framing,
    /// Of a Length body, what is left; of a chunk, what is left of it.
    left: u64,
    chunk: Chunk,
    /// A chunk-size line being read.
    line: [u8; 32],
    line_len: usize,
    done: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Chunk {
    /// Reading a chunk-size line.
    Size,
    /// In a chunk's data (`left` bytes to go).
    Data,
    /// The CRLF after a chunk's data.
    DataEnd,
    /// After the last chunk: trailers, up to an empty line.
    Trailer,
}

impl Body {
    pub fn new(framing: Framing) -> Body {
        let left = if let Framing::Length(n) = framing { n } else { 0 };
        let done = framing == Framing::None || framing == Framing::Length(0);
        Body { framing, left, chunk: Chunk::Size, line: [0; 32], line_len: 0, done }
    }

    /// Whether the body is complete (a Close body ends with the
    /// connection: `end`).
    pub fn done(&self) -> bool {
        self.done
    }

    /// The connection ended: Ok if that ends the body.
    pub fn end(&mut self) -> Result<(), &'static str> {
        if self.done || self.framing == Framing::Close {
            self.done = true;
            Ok(())
        } else {
            Err("the server closed the connection before the body's end")
        }
    }

    /// Takes `data` from the connection, giving the body's bytes to
    /// `out`; bytes after the body's end are ignored.
    pub fn feed(
        &mut self,
        mut data: &[u8],
        out: &mut dyn FnMut(&[u8]),
    ) -> Result<(), &'static str> {
        while !data.is_empty() && !self.done {
            match self.framing {
                Framing::None => self.done = true,
                Framing::Close => {
                    out(data);
                    data = &[];
                }
                Framing::Length(_) => {
                    let n = data.len().min(usize::try_from(self.left).unwrap_or(usize::MAX));
                    out(&data[..n]);
                    self.left -= n as u64;
                    data = &data[n..];
                    self.done = self.left == 0;
                }
                Framing::Chunked => data = self.feed_chunked(data, out)?,
            }
        }
        Ok(())
    }

    fn feed_chunked<'d>(
        &mut self,
        data: &'d [u8],
        out: &mut dyn FnMut(&[u8]),
    ) -> Result<&'d [u8], &'static str> {
        match self.chunk {
            Chunk::Data => {
                let n = data.len().min(usize::try_from(self.left).unwrap_or(usize::MAX));
                out(&data[..n]);
                self.left -= n as u64;
                if self.left == 0 {
                    self.chunk = Chunk::DataEnd;
                }
                Ok(&data[n..])
            }
            Chunk::Size | Chunk::DataEnd | Chunk::Trailer => {
                let Some(nl) = data.iter().position(|&b| b == b'\n') else {
                    self.take_line(data)?;
                    return Ok(&[]);
                };
                self.take_line(&data[..nl])?;
                let line = trim(&self.line[..self.line_len]);
                match self.chunk {
                    Chunk::Size => {
                        let size = line.split(|&b| b == b';').next().map(trim).unwrap_or(b"");
                        let text = core::str::from_utf8(size).map_err(|_| "a bad chunk size")?;
                        let n = u64::from_str_radix(text, 16).map_err(|_| "a bad chunk size")?;
                        self.left = n;
                        self.chunk = if n == 0 { Chunk::Trailer } else { Chunk::Data };
                    }
                    Chunk::DataEnd if line.is_empty() => self.chunk = Chunk::Size,
                    Chunk::DataEnd => return Err("no line end after a chunk"),
                    _ if line.is_empty() => self.done = true,
                    // A trailer line: not given.
                    _ => {}
                }
                self.line_len = 0;
                Ok(&data[nl + 1..])
            }
        }
    }

    fn take_line(&mut self, part: &[u8]) -> Result<(), &'static str> {
        let room = self.line.len() - self.line_len;
        // A trailer may be long: only its emptiness matters.
        let keep = if self.chunk == Chunk::Trailer { part.len().min(room) } else { part.len() };
        if keep > room {
            return Err("a chunk-size line longer than 32 bytes");
        }
        self.line[self.line_len..self.line_len + keep].copy_from_slice(&part[..keep]);
        self.line_len += keep;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_bridged_request_is_a_get_or_head_of_a_path() {
        let a =
            Ask::parse(b"GET 80 /a/b?c=1\nAccept: text/html\nCookie: x\nRange: bytes=0-1").unwrap();
        assert_eq!((a.head_only, a.port, a.target), (false, 80, &b"/a/b?c=1"[..]));
        assert_eq!(a.headers, [(&b"Accept"[..], &b"text/html"[..]), (b"Range", b"bytes=0-1")]);
        assert_eq!(a.dropped, 1);
        assert_eq!(
            a.message().unwrap(),
            b"GET /a/b?c=1 HTTP/1.1\r\nHost: localhost:80\r\nConnection: close\r\n\
              Accept: text/html\r\nRange: bytes=0-1\r\n\r\n"
        );
        assert!(Ask::parse(b"HEAD 65535 /").unwrap().head_only);
        for (bad, why) in [
            (&b"POST 80 /"[..], "only GET and HEAD are bridged"),
            (b"GET 0 /", "no port (1 to 65535)"),
            (b"GET 65536 /", "no port (1 to 65535)"),
            (b"GET x /", "no port (1 to 65535)"),
            (b"GET 80 http://example.org/", "the target is not a path"),
            (b"GET 80 //example.org/", "the target is not a path"),
            (b"GET 80 /a b", "more than a method, a port and a path"),
            (b"GET 80 /\x01", "the path has a byte that is not visible ASCII"),
            (b"GET 80 /\nAccept: a\rb", "a header value that is too long or not visible ASCII"),
            (b"GET 80 /\nAccept", "a header without a colon"),
        ] {
            assert_eq!(Ask::parse(bad).unwrap_err(), why);
        }
        let mut long = Vec::new();
        long.try_extend_from_slice(b"GET 80 /").unwrap();
        long.resize(8 + MAX_TARGET, b'a');
        assert_eq!(Ask::parse(&long).unwrap_err(), "the path is longer than 4096 bytes");
    }

    #[test]
    fn a_response_head_says_how_its_body_is_framed() {
        let raw = b"HTTP/1.1 200 OK\r\nServer: nginx/1.30.6\r\nContent-Length: 5\r\n\
                    Connection: close\r\n\r\nhello";
        let end = head_end(raw).unwrap();
        let h = Head::parse(&raw[..end], false).unwrap();
        assert_eq!((h.status, h.reason, h.framing), (200, &b"OK"[..], Framing::Length(5)));
        assert_eq!(h.for_page().unwrap(), b"200 OK\nServer: nginx/1.30.6\nContent-Length: 5\n");
        let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
        assert_eq!(Head::parse(chunked, false).unwrap().framing, Framing::Chunked);
        assert_eq!(Head::parse(chunked, true).unwrap().framing, Framing::None);
        assert_eq!(Head::parse(b"HTTP/1.0 404 Not Found\r\n\r\n", false).unwrap().framing, {
            Framing::Close
        });
        assert_eq!(Head::parse(b"HTTP/1.1 304 \r\n\r\n", false).unwrap().framing, Framing::None);
        assert!(Head::parse(b"SSH-2.0\r\n\r\n", false).is_err());
        assert!(Head::parse(b"HTTP/1.1 2000 x\r\n\r\n", false).is_err());
    }

    /// The body of `framing` from `pieces` (each `step` bytes at a time):
    /// its bytes and whether it is complete.
    fn undo(
        framing: Framing,
        pieces: &[&[u8]],
        step: usize,
    ) -> Result<(Vec<u8>, bool), &'static str> {
        let mut b = Body::new(framing);
        let mut got = Vec::new();
        for p in pieces {
            for part in p.chunks(step) {
                b.feed(part, &mut |d| got.try_extend_from_slice(d).unwrap())?;
            }
        }
        Ok((got, b.done()))
    }

    #[test]
    fn a_body_is_undone_from_its_framing_however_it_comes() {
        let whole: &[u8] = b"5;x=y\r\nhello\r\n6\r\n world\r\n0\r\nTrailer: t\r\n\r\nEXTRA";
        for step in [usize::MAX, 1, 3] {
            let (got, done) = undo(Framing::Chunked, &[whole], step).unwrap();
            assert_eq!((&got[..], done), (&b"hello world"[..], true));
        }
        assert_eq!(undo(Framing::Chunked, &[b"zz\r\n"], 9).unwrap_err(), "a bad chunk size");
        assert_eq!(
            undo(Framing::Chunked, &[b"1\r\nab\r\n"], 9).unwrap_err(),
            "no line end after a chunk"
        );
        let (got, done) = undo(Framing::Length(3), &[b"ab", b"cd"], 9).unwrap();
        assert_eq!((&got[..], done), (&b"abc"[..], true));
        let (got, done) = undo(Framing::Close, &[b"ab", b"cd"], 9).unwrap();
        assert_eq!((&got[..], done), (&b"abcd"[..], false));
        let mut b = Body::new(Framing::Close);
        assert!(b.end().is_ok() && b.done());
        let mut b = Body::new(Framing::Length(3));
        assert!(b.end().is_err());
        assert!(Body::new(Framing::None).done());
    }
}
