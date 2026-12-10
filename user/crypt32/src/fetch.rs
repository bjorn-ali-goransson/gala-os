//! Fetching CRLs from the distribution points a certificate names, over
//! winhttp (loaded on first use, so crypt32 keeps no import on it), for
//! the revocation decision in `crl`. Tests: `user/revocation_test`.
//!
//! - **Where**: the CRL distribution points extension (2.5.29.31, RFC
//!   5280 4.2.1.13), every distributionPoint's fullName URI in the order
//!   they are encoded: one point's names, then the next point's. The
//!   first URL that answers a CRL the cache takes ends the search; a URL
//!   that fails is passed over for the next, as Windows does
//!   (`revocation_test` cases 15-17).
//! - **What**: `http://` only, with `GET` and the User-Agent Windows
//!   sends (`Microsoft-CryptoAPI/10.0`, measured), the body taken as DER
//!   or as PEM `X509 CRL` blocks (Windows accepts either: measured).
//!   `https://` is not fetched: a TLS handshake inside a revocation
//!   decision would re-enter Schannel and crypt32, and distribution
//!   points are http by convention. `ldap://` and any other scheme is
//!   not fetched either. Each is recorded and passed over (ROADMAP TLS).
//! - **The cache**: one memory store per process, made on first use,
//!   holding every CRL fetched, and a table of the URLs already asked
//!   for, so neither a CRL nor a failure is fetched twice in one process.
//!   (Windows caches both per user on disk, so a second process does not
//!   ask again either; gala's cache goes with the process: ROADMAP TLS.)
//!   A CRL in the cache decides for every certificate of its issuer, as
//!   on Windows.
//! - **Who may fetch**: `crl::check`'s caller. The chain engine does not
//!   with CERT_CHAIN_REVOCATION_CHECK_CACHE_ONLY_URL_RETRIEVAL, and
//!   CertVerifyRevocation does not with
//!   CERT_VERIFY_CACHE_ONLY_BASED_REVOCATION; both then answer from the
//!   stores and the cache alone, which for a certificate that names a
//!   distribution point is offline, not "no check" (measured).

use core::ffi::c_void;
use core::ptr::{null, null_mut};
use core::sync::atomic::{AtomicPtr, AtomicU64, Ordering};

use crate::cert::{CertContext, Der, SEQUENCE, extension_value};
use crate::crl::note;
use crate::store::{CertCloseStore, CertOpenStore, unsupported};

#[cfg_attr(
    target_arch = "x86",
    link(name = "kernel32", kind = "raw-dylib", import_name_type = "undecorated")
)]
#[cfg_attr(not(target_arch = "x86"), link(name = "kernel32", kind = "raw-dylib"))]
unsafe extern "system" {
    fn LoadLibraryA(name: *const u8) -> usize;
    fn GetProcAddress(module: usize, name: *const u8) -> usize;
    fn GetProcessHeap() -> usize;
    fn HeapAlloc(heap: usize, flags: u32, size: usize) -> *mut u8;
    fn HeapReAlloc(heap: usize, flags: u32, p: *mut u8, size: usize) -> *mut u8;
    fn HeapFree(heap: usize, flags: u32, p: *mut u8) -> i32;
    fn GetLastError() -> u32;
}

const CERT_STORE_PROV_MEMORY: usize = 2;

/// The largest answer that is read; more than this is not a CRL gala can
/// use (recorded). Windows' own limit is not documented.
const MAX_ANSWER: usize = 4 << 20;
/// What one URL is given when the caller asks for no timeout
/// (CERT_CHAIN_ENGINE_CONFIG's dwUrlRetrievalTimeout 0), as Microsoft
/// documents the default.
pub(crate) const DEFAULT_TIMEOUT: u32 = 15_000;

fn last_error() -> u32 {
    // SAFETY: plain call.
    unsafe { GetLastError() }
}

// ---- winhttp, loaded on first use ----

type Open = unsafe extern "system" fn(*const u16, u32, *const u16, *const u16, u32) -> usize;
type Connect = unsafe extern "system" fn(usize, *const u16, u16, u32) -> usize;
type OpenRequest = unsafe extern "system" fn(
    usize,
    *const u16,
    *const u16,
    *const u16,
    *const u16,
    *const *const u16,
    u32,
) -> usize;
type SendRequest =
    unsafe extern "system" fn(usize, *const u16, u32, *const u8, u32, u32, usize) -> i32;
type ReceiveResponse = unsafe extern "system" fn(usize, usize) -> i32;
type QueryHeaders =
    unsafe extern "system" fn(usize, u32, *const u16, *mut u8, *mut u32, *mut u32) -> i32;
type ReadData = unsafe extern "system" fn(usize, *mut u8, u32, *mut u32) -> i32;
type CloseHandle = unsafe extern "system" fn(usize) -> i32;
type SetTimeouts = unsafe extern "system" fn(usize, i32, i32, i32, i32) -> i32;

struct Api {
    open: Open,
    connect: Connect,
    request: OpenRequest,
    send: SendRequest,
    receive: ReceiveResponse,
    headers: QueryHeaders,
    read: ReadData,
    close: CloseHandle,
    timeouts: SetTimeouts,
}

fn api() -> Option<Api> {
    // SAFETY: loading winhttp.dll and resolving its documented functions
    // with the types they have.
    unsafe {
        let m = LoadLibraryA(c"winhttp.dll".as_ptr().cast());
        if m == 0 {
            unsupported(b"crypt32.dll!revocation: winhttp.dll did not load", last_error().into());
            return None;
        }
        let f = |name: &core::ffi::CStr| {
            let p = GetProcAddress(m, name.as_ptr().cast());
            if p == 0 {
                unsupported(b"crypt32.dll!revocation: winhttp.dll lacks a function", 0);
            }
            (p != 0).then_some(p)
        };
        Some(Api {
            open: core::mem::transmute::<usize, Open>(f(c"WinHttpOpen")?),
            connect: core::mem::transmute::<usize, Connect>(f(c"WinHttpConnect")?),
            request: core::mem::transmute::<usize, OpenRequest>(f(c"WinHttpOpenRequest")?),
            send: core::mem::transmute::<usize, SendRequest>(f(c"WinHttpSendRequest")?),
            receive: core::mem::transmute::<usize, ReceiveResponse>(f(c"WinHttpReceiveResponse")?),
            headers: core::mem::transmute::<usize, QueryHeaders>(f(c"WinHttpQueryHeaders")?),
            read: core::mem::transmute::<usize, ReadData>(f(c"WinHttpReadData")?),
            close: core::mem::transmute::<usize, CloseHandle>(f(c"WinHttpCloseHandle")?),
            timeouts: core::mem::transmute::<usize, SetTimeouts>(f(c"WinHttpSetTimeouts")?),
        })
    }
}

/// A NUL-terminated UTF-16 string of ASCII text, as a constant.
const fn wide<const N: usize>(text: &str) -> [u16; N] {
    let b = text.as_bytes();
    let mut out = [0u16; N];
    let mut i = 0;
    while i < b.len() {
        out[i] = b[i] as u16;
        i += 1;
    }
    out
}

/// The User-Agent Windows' own CRL retrieval sends (measured on build
/// 26300), which the CAs' endpoints see.
const AGENT: [u16; 25] = wide("Microsoft-CryptoAPI/10.0");
const VERB: [u16; 4] = wide("GET");

const WINHTTP_ACCESS_TYPE_NO_PROXY: u32 = 1;
const WINHTTP_QUERY_STATUS_CODE: u32 = 19;
const WINHTTP_QUERY_FLAG_NUMBER: u32 = 0x2000_0000;

// ---- the URLs a certificate names ----

/// What a distribution point's URL points at.
enum Point<'a> {
    /// An http URL: host, port, the path with its query.
    Http(&'a [u8], u16, &'a [u8]),
    /// One gala does not fetch (the row that says why).
    Other(&'static [u8]),
}

fn starts_with_ignoring_case(text: &[u8], prefix: &[u8]) -> bool {
    text.len() >= prefix.len()
        && text[..prefix.len()].iter().zip(prefix).all(|(a, b)| a.eq_ignore_ascii_case(b))
}

/// `http://host[:port][/path]` split into host, port and path (the host
/// possibly a bracketed IPv6 literal), or why it is not fetched.
fn split(url: &[u8]) -> Point<'_> {
    const HTTP: &[u8] = b"http://";
    const BAD_PORT: &[u8] = b"crypt32.dll!revocation: a distribution point whose port is not one";
    if !starts_with_ignoring_case(url, HTTP) {
        return Point::Other(if starts_with_ignoring_case(url, b"https://") {
            b"crypt32.dll!revocation: an https distribution point (not fetched)"
        } else if starts_with_ignoring_case(url, b"ldap:") {
            b"crypt32.dll!revocation: an ldap distribution point (not fetched)"
        } else {
            b"crypt32.dll!revocation: a distribution point of an unknown scheme"
        });
    }
    let rest = &url[HTTP.len()..];
    let end = rest.iter().position(|&b| b == b'/').unwrap_or(rest.len());
    let (authority, path) = rest.split_at(end);
    // A v6 literal's colons are inside its brackets; the port's follows them.
    let colon = if authority.first() == Some(&b'[') {
        authority
            .iter()
            .position(|&b| b == b']')
            .filter(|&close| authority.get(close + 1) == Some(&b':'))
            .map(|close| close + 1)
    } else {
        authority.iter().position(|&b| b == b':')
    };
    let (host, port) = match colon {
        Some(at) => {
            let digits = &authority[at + 1..];
            let mut port = 0u32;
            for &b in digits {
                if !b.is_ascii_digit() {
                    return Point::Other(BAD_PORT);
                }
                port = port * 10 + u32::from(b - b'0');
                if port > 0xffff {
                    return Point::Other(BAD_PORT);
                }
            }
            if digits.is_empty() || port == 0 {
                return Point::Other(BAD_PORT);
            }
            (&authority[..at], port as u16)
        }
        None => (authority, 80u16),
    };
    if host.is_empty() {
        return Point::Other(b"crypt32.dll!revocation: a distribution point with no host");
    }
    Point::Http(host, port, if path.is_empty() { b"/" } else { path })
}

/// Calls `f` with each URL the certificate's CRL distribution points
/// name, in the order they are encoded, until it returns true.
///
/// CRLDistributionPoints ::= SEQUENCE OF DistributionPoint;
/// DistributionPoint ::= SEQUENCE { distributionPoint [0] OPTIONAL,
/// reasons [1] OPTIONAL, cRLIssuer [2] OPTIONAL }, the name being
/// `fullName [0] GeneralNames` whose URIs are
/// `uniformResourceIdentifier [6]` (tag 0x86). A point named only
/// relative to its CRL issuer has no URL of its own and is passed over.
fn for_each_url(cert: *const CertContext, f: &mut impl FnMut(&[u8]) -> bool) {
    // SAFETY: a context of ours.
    let info = unsafe { &*(*cert).info };
    let Some(value) = extension_value(info, c"2.5.29.31") else { return };
    let Ok(outer) = Der::new(value).expect(SEQUENCE) else {
        unsupported(b"crypt32.dll!revocation: a distribution point that does not decode", 0);
        return;
    };
    let mut points = Der::new(outer.content);
    while let Ok(point) = points.expect(SEQUENCE) {
        let mut fields = Der::new(point.content);
        while let Ok(field) = fields.next() {
            // distributionPoint [0] DistributionPointName.
            if field.tag != 0xa0 {
                continue;
            }
            let mut choice = Der::new(field.content);
            while let Ok(name) = choice.next() {
                // fullName [0] GeneralNames.
                if name.tag != 0xa0 {
                    continue;
                }
                let mut names = Der::new(name.content);
                while let Ok(general) = names.next() {
                    if general.tag == 0x86 && f(general.content) {
                        return;
                    }
                }
            }
        }
    }
}

// ---- the cache ----

/// The store the CRLs fetched in this process are kept in, made on first
/// use; null when it could not be made.
static CACHE: AtomicPtr<c_void> = AtomicPtr::new(null_mut());

/// The cache store, which `crl::check` scans like any other store (null
/// when it could not be made).
pub(crate) fn cache() -> *mut c_void {
    let have = CACHE.load(Ordering::Acquire);
    if !have.is_null() {
        return have;
    }
    let made = CertOpenStore(CERT_STORE_PROV_MEMORY as *const u8, 0, 0, 0, null());
    if made.is_null() {
        return null_mut();
    }
    match CACHE.compare_exchange(null_mut(), made, Ordering::AcqRel, Ordering::Acquire) {
        Ok(_) => made,
        Err(other) => {
            CertCloseStore(made, 0);
            other
        }
    }
}

/// The URLs already asked for in this process, by hash: each is asked
/// once, whether it answered a CRL or not (Windows remembers a failure
/// too: measured).
static ASKED: [AtomicU64; 64] = [const { AtomicU64::new(0) }; 64];

/// FNV-1a of the URL, never 0 (0 marks a free slot).
fn hash(url: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in url {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x100_0000_01b3);
    }
    h | 1
}

/// Whether this URL has not been asked for in this process yet, marking
/// it asked. A full table forgets, so a URL may be asked again
/// (recorded).
fn first_time(url: &[u8]) -> bool {
    let h = hash(url);
    for slot in &ASKED {
        match slot.compare_exchange(0, h, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return true,
            Err(other) if other == h => return false,
            Err(_) => {}
        }
    }
    note(b"crypt32.dll!revocation: the asked-URL table is full", 0);
    true
}

// ---- the fetch ----

/// A growing heap block holding what one URL answered.
struct Body {
    data: *mut u8,
    len: usize,
    capacity: usize,
}

impl Body {
    fn bytes(&self) -> &[u8] {
        if self.data.is_null() {
            return &[];
        }
        // SAFETY: our own block, `len` of whose bytes are written.
        unsafe { core::slice::from_raw_parts(self.data, self.len) }
    }

    /// Makes room for at least one more byte; false when out of memory or
    /// past MAX_ANSWER.
    fn grow(&mut self) -> bool {
        let want = if self.capacity == 0 { 16 << 10 } else { self.capacity * 2 };
        if want > MAX_ANSWER {
            note(
                b"crypt32.dll!revocation: a distribution point answered more than gala reads",
                self.len as u64,
            );
            return false;
        }
        // SAFETY: taking or growing our own block on the process heap.
        let grown = unsafe {
            if self.data.is_null() {
                HeapAlloc(GetProcessHeap(), 0, want)
            } else {
                HeapReAlloc(GetProcessHeap(), 0, self.data, want)
            }
        };
        if grown.is_null() {
            return false;
        }
        self.data = grown;
        self.capacity = want;
        true
    }
}

impl Drop for Body {
    fn drop(&mut self) {
        if !self.data.is_null() {
            // SAFETY: our own block from the process heap.
            unsafe { HeapFree(GetProcessHeap(), 0, self.data) };
        }
    }
}

/// `text` as a NUL-terminated UTF-16 string in `buf` (ASCII, as a URL
/// encoded as an IA5String is); false when it does not fit.
fn to_wide(text: &[u8], buf: &mut [u16]) -> bool {
    if text.len() + 1 > buf.len() {
        return false;
    }
    for (slot, &b) in buf.iter_mut().zip(text) {
        *slot = u16::from(b);
    }
    buf[text.len()] = 0;
    true
}

/// Reads the whole response body, at most MAX_ANSWER.
fn read_body(api: &Api, request: usize) -> Option<Body> {
    let mut body = Body { data: null_mut(), len: 0, capacity: 0 };
    loop {
        if body.len == body.capacity && !body.grow() {
            return None;
        }
        let mut read = 0u32;
        let room = body.capacity - body.len;
        // SAFETY: winhttp writes at most `room` bytes at the end of our
        // own block, and reports how many in `read`.
        let ok = unsafe { (api.read)(request, body.data.add(body.len), room as u32, &mut read) };
        if ok == 0 {
            return None;
        }
        if read == 0 {
            return Some(body);
        }
        body.len += (read as usize).min(room);
    }
}

/// Asks one http URL for a CRL: its HTTP status and what it answered.
fn get(host: &[u8], port: u16, path: &[u8], timeout: u32) -> Option<(u32, Body)> {
    let api = api()?;
    let mut host_w = [0u16; 264];
    let mut path_w = [0u16; 1032];
    if !to_wide(host, &mut host_w) || !to_wide(path, &mut path_w) {
        note(b"crypt32.dll!revocation: a distribution point URL too long to fetch", 0);
        return None;
    }
    let ms = if timeout == 0 { DEFAULT_TIMEOUT } else { timeout } as i32;
    let mut answer = None;
    // SAFETY: winhttp's documented functions with our own NUL-terminated
    // strings and outputs; every handle opened here is closed here.
    unsafe {
        let session = (api.open)(AGENT.as_ptr(), WINHTTP_ACCESS_TYPE_NO_PROXY, null(), null(), 0);
        if session != 0 {
            (api.timeouts)(session, ms, ms, ms, ms);
            let connection = (api.connect)(session, host_w.as_ptr(), port, 0);
            if connection != 0 {
                let request = (api.request)(
                    connection,
                    VERB.as_ptr(),
                    path_w.as_ptr(),
                    null(),
                    null(),
                    null(),
                    0,
                );
                if request != 0 {
                    if (api.send)(request, null(), 0, null(), 0, 0, 0) != 0
                        && (api.receive)(request, 0) != 0
                    {
                        let mut status = 0u32;
                        let mut size = 4u32;
                        (api.headers)(
                            request,
                            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                            null(),
                            (&raw mut status).cast(),
                            &mut size,
                            null_mut(),
                        );
                        answer = read_body(&api, request).map(|body| (status, body));
                    }
                    (api.close)(request);
                }
                (api.close)(connection);
            }
            (api.close)(session);
        }
    }
    answer
}

/// Records `what` with the URL it is about, so a revocation decision can
/// be read back from the ledger afterwards: `<what> <url>`, at most 160
/// bytes.
fn row(what: &[u8], url: &[u8], detail: u64) {
    let mut line = [0u8; 160];
    let mut end = 0;
    for &b in what.iter().chain(b" ").chain(url) {
        if end == line.len() {
            break;
        }
        line[end] = b;
        end += 1;
    }
    note(&line[..end], detail);
}

/// Fetches from `cert`'s distribution points into the cache: true when
/// one of them answered a CRL the cache took. Asks each URL in turn
/// (module comment), passing over those already asked for in this
/// process and the schemes gala does not fetch.
pub(crate) fn crls(cert: *const CertContext, timeout: u32) -> bool {
    let cache = cache();
    if cache.is_null() {
        return false;
    }
    let mut got = false;
    for_each_url(cert, &mut |url| {
        let (host, port, path) = match split(url) {
            Point::Http(host, port, path) => (host, port, path),
            Point::Other(why) => {
                unsupported(why, 0);
                return false;
            }
        };
        if !first_time(url) {
            // Asked already in this process: whatever it answered is in
            // the cache, which the caller scanned before asking us.
            row(b"crypt32.dll!revocation: asked already, not asked again:", url, 0);
            return false;
        }
        let Some((status, body)) = get(host, port, path, timeout) else {
            row(b"crypt32.dll!revocation: no answer from", url, last_error().into());
            return false;
        };
        if status != 200 {
            row(b"crypt32.dll!revocation: refused by", url, status.into());
            return false;
        }
        if crate::roots::add_crls(cache, body.bytes()) == 0 {
            row(b"crypt32.dll!revocation: no CRL in the answer from", url, body.len as u64);
            return false;
        }
        row(b"crypt32.dll!revocation: CRL fetched from", url, body.len as u64);
        got = true;
        true
    });
    got
}
