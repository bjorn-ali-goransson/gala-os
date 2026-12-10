//! Revocation when the CRL has to be fetched: crypt32's chain engine and
//! CertVerifyRevocation against the CRL distribution points a
//! certificate names, served by this program's own HTTP server on
//! 127.0.0.1:8460 (nothing listens on 8461). The certificates and CRLs
//! are `certs/` (`certs/make.sh`), four CAs because a fetched CRL is
//! cached per issuer; the trusted roots are the four CA certificates in
//! a memory store, which the test's own chain engine trusts as its
//! hExclusiveRoot, so the checks hold on Windows without changing its
//! root store.
//!
//! Every expected value was measured on real Windows (build 26300) with
//! a C# probe running the same sequence against the same certificates,
//! the CRLs served by the probe's own listener. The order of the cases
//! matters: a CRL fetched for one certificate decides for every other
//! certificate of the same issuer afterwards, so the cases that must see
//! a cold cache come first. What was measured:
//!
//!  1. No CERT_CHAIN_REVOCATION_CHECK_* flag: no error bit, no fetch.
//!  2. A certificate with no distribution point and no CRL anywhere:
//!     CERT_TRUST_REVOCATION_STATUS_UNKNOWN alone (no
//!     CERT_TRUST_IS_OFFLINE_REVOCATION), the base and SSL policies
//!     CRYPT_E_NO_REVOCATION_CHECK at element 0, no fetch;
//!     CertVerifyRevocation FALSE with the same error.
//!  3. A certificate with no distribution point that the CRL in
//!     hAdditionalStore lists: CERT_TRUST_IS_REVOKED, CRYPT_E_REVOKED,
//!     no fetch. A distribution point says where a CRL is fetched from,
//!     not whether a CRL that is there decides. CertVerifyRevocation
//!     FALSE, CRYPT_E_REVOKED, the entry's reason (5,
//!     CRL_REASON_CESSATION_OF_OPERATION).
//!  4. The same certificate when that CRL does not list it: no error
//!     bit.
//!  5. With only an out-of-date CRL in the store:
//!     REVOCATION_STATUS_UNKNOWN | IS_OFFLINE_REVOCATION,
//!     CRYPT_E_REVOCATION_OFFLINE.
//!  6. CERT_CHAIN_REVOCATION_CHECK_CACHE_ONLY_URL_RETRIEVAL with nothing
//!     cached: the same two bits and no fetch (not "no check").
//!  7. A distribution point nothing listens on: the same two bits;
//!     CertVerifyRevocation CRYPT_E_REVOCATION_OFFLINE.
//!  8. A distribution point that answers 404: asked once, the same bits.
//!  9. A distribution point that serves a CRL whose nextUpdate has
//!     passed: the same bits (Windows asks twice, the second time with
//!     Cache-Control: no-cache; gala asks once).
//! 10. A distribution point that serves a current CRL not listing the
//!     certificate: no error bit, asked once.
//! 11. The same certificate again: not asked again (the CRL is cached).
//! 12. Another certificate of that issuer, which the cached CRL lists:
//!     CERT_TRUST_IS_REVOKED, no fetch.
//! 13. CACHE_ONLY_URL_RETRIEVAL now: no error bit, no fetch.
//! 14. CERT_CHAIN_REVOCATION_CHECK_CHAIN: the self-signed root is never
//!     checked, so no error bit on either element.
//! 15. Two distribution points, the first answering 404: both are asked,
//!     in that order, and the second decides.
//! 16. One distribution point naming two URLs, the first answering 404:
//!     the same.
//! 17. One distribution point naming an ldap:// URL and then an http
//!     one: only the http one reaches the server (gala does not fetch
//!     over ldap; Windows tries it first and takes four seconds to fail).
//! 18. CertVerifyRevocation of a good certificate: TRUE.
//! 19. CertVerifyRevocation with the CRL in hCrlStore of a certificate it
//!     lists: FALSE, CRYPT_E_REVOKED, reason 1
//!     (CRL_REASON_KEY_COMPROMISE).
//!
//! Prints a line per case (the chain's error bits, the base policy, the
//! requests the server answered) and then `revocation_test: ok`, or exits
//! with the number of the failing check.

#![no_std]
#![no_main]

use core::ffi::c_void;
use core::ptr::{null, null_mut};
use core::sync::atomic::{AtomicU32, Ordering};

type Bool = i32;
type Handle = *mut c_void;
type Socket = usize;

// ---- the test data ----

const CA: &[u8] = include_bytes!("../certs/ca.cer");
const CA2: &[u8] = include_bytes!("../certs/ca2.cer");
const CA3: &[u8] = include_bytes!("../certs/ca3.cer");
const CA4: &[u8] = include_bytes!("../certs/ca4.cer");
const GOOD: &[u8] = include_bytes!("../certs/good.cer");
const REVOKED: &[u8] = include_bytes!("../certs/revoked.cer");
const MISSING: &[u8] = include_bytes!("../certs/missing.cer");
const DEAD: &[u8] = include_bytes!("../certs/dead.cer");
const STALE: &[u8] = include_bytes!("../certs/stale.cer");
const NOCDP: &[u8] = include_bytes!("../certs/nocdp.cer");
const NOLISTED: &[u8] = include_bytes!("../certs/nolisted.cer");
const TWODP: &[u8] = include_bytes!("../certs/twodp.cer");
const TWOURI: &[u8] = include_bytes!("../certs/twouri.cer");
const LDAP: &[u8] = include_bytes!("../certs/ldap.cer");
const CA_CRL: &[u8] = include_bytes!("../certs/ca.crl");
const CA2_CRL: &[u8] = include_bytes!("../certs/ca2.crl");
const CA3_CRL: &[u8] = include_bytes!("../certs/ca3.crl");
const CA4_CRL: &[u8] = include_bytes!("../certs/ca4.crl");
const STALE_CRL: &[u8] = include_bytes!("../certs/stale.crl");

/// The port the test's HTTP server listens on, which the distribution
/// points name; 8461 is the port nothing listens on.
const PORT: u16 = 8460;

// ---- the structures (wincrypt.h) ----

#[repr(C)]
struct CertContext {
    encoding: u32,
    encoded: *const u8,
    encoded_len: u32,
    info: *const c_void,
    store: Handle,
}

#[repr(C)]
struct TrustStatus {
    error: u32,
    info: u32,
}

/// CERT_CHAIN_ELEMENT.
#[repr(C)]
struct Element {
    size: u32,
    cert: *const CertContext,
    status: TrustStatus,
    revocation: *const c_void,
    issuance: *const c_void,
    application: *const c_void,
    extended: *const u16,
}

/// CERT_SIMPLE_CHAIN.
#[repr(C)]
struct SimpleChain {
    size: u32,
    status: TrustStatus,
    count: u32,
    elements: *const *const Element,
    trust_list: *const c_void,
    has_freshness: Bool,
    freshness: u32,
}

/// CERT_CHAIN_CONTEXT.
#[repr(C)]
struct ChainContext {
    size: u32,
    status: TrustStatus,
    count: u32,
    chains: *const *const SimpleChain,
    lower_count: u32,
    lower: *const c_void,
    has_freshness: Bool,
    freshness: u32,
    create_flags: u32,
    id: [u8; 16],
}

/// CERT_ENHKEY_USAGE.
#[repr(C)]
struct EnhKeyUsage {
    count: u32,
    ids: *const *const u8,
}

/// CERT_USAGE_MATCH.
#[repr(C)]
struct UsageMatch {
    kind: u32,
    usage: EnhKeyUsage,
}

/// CERT_CHAIN_PARA (the full structure).
#[repr(C)]
struct ChainPara {
    size: u32,
    usage: UsageMatch,
    issuance: UsageMatch,
    url_timeout: u32,
    check_freshness: Bool,
    freshness: u32,
    cache_resync: *const u64,
    strong_sign: *const c_void,
    strong_sign_flags: u32,
}

/// CERT_CHAIN_ENGINE_CONFIG.
#[repr(C)]
struct EngineConfig {
    size: u32,
    restricted_root: Handle,
    restricted_trust: Handle,
    restricted_other: Handle,
    additional_count: u32,
    additional: *const Handle,
    flags: u32,
    url_timeout: u32,
    max_cached: u32,
    cycle_modulus: u32,
    exclusive_root: Handle,
    exclusive_people: Handle,
    exclusive_flags: u32,
}

/// CERT_CHAIN_POLICY_PARA.
#[repr(C)]
struct PolicyPara {
    size: u32,
    flags: u32,
    extra: *const c_void,
}

/// CERT_CHAIN_POLICY_STATUS.
#[repr(C)]
struct PolicyStatus {
    size: u32,
    error: u32,
    chain_index: i32,
    element_index: i32,
    extra: *mut c_void,
}

/// CERT_REVOCATION_PARA.
#[repr(C)]
struct RevocationPara {
    size: u32,
    issuer: *const CertContext,
    store_count: u32,
    stores: *const Handle,
    crl_store: Handle,
    time: *const u64,
}

/// CERT_REVOCATION_STATUS.
#[repr(C)]
struct RevocationStatus {
    size: u32,
    index: u32,
    error: u32,
    reason: u32,
    has_freshness: Bool,
    freshness: u32,
}

#[repr(C)]
struct SockaddrIn {
    family: u16,
    port: u16,
    addr: [u8; 4],
    zero: [u8; 8],
}

#[repr(C)]
struct WsaData {
    version: u16,
    high: u16,
    description: [u8; 257],
    system_status: [u8; 129],
    max_sockets: u16,
    max_udp: u16,
    vendor: *mut u8,
}

// ---- imports ----

#[cfg_attr(
    target_arch = "x86",
    link(name = "kernel32", kind = "raw-dylib", import_name_type = "undecorated")
)]
#[cfg_attr(not(target_arch = "x86"), link(name = "kernel32", kind = "raw-dylib"))]
unsafe extern "system" {
    fn GetStdHandle(which: u32) -> Handle;
    fn WriteFile(h: Handle, buf: *const u8, len: u32, written: *mut u32, ov: *mut c_void) -> i32;
    fn ExitProcess(code: u32) -> !;
    fn GetLastError() -> u32;
    fn Sleep(ms: u32);
    fn CreateThread(
        attributes: *const c_void,
        stack: usize,
        start: extern "system" fn(*mut c_void) -> u32,
        arg: *mut c_void,
        flags: u32,
        id: *mut u32,
    ) -> Handle;
}

#[cfg_attr(
    target_arch = "x86",
    link(name = "crypt32", kind = "raw-dylib", import_name_type = "undecorated")
)]
#[cfg_attr(not(target_arch = "x86"), link(name = "crypt32", kind = "raw-dylib"))]
unsafe extern "system" {
    fn CertCreateCertificateContext(encoding: u32, data: *const u8, len: u32)
    -> *const CertContext;
    fn CertFreeCertificateContext(cert: *const CertContext) -> Bool;
    fn CertOpenStore(
        provider: *const u8,
        encoding: u32,
        prov: usize,
        flags: u32,
        para: *const c_void,
    ) -> Handle;
    fn CertCloseStore(store: Handle, flags: u32) -> Bool;
    fn CertAddEncodedCertificateToStore(
        store: Handle,
        encoding: u32,
        data: *const u8,
        len: u32,
        disposition: u32,
        out: *mut *const CertContext,
    ) -> Bool;
    fn CertAddEncodedCRLToStore(
        store: Handle,
        encoding: u32,
        data: *const u8,
        len: u32,
        disposition: u32,
        out: *mut *const c_void,
    ) -> Bool;
    fn CertCreateCertificateChainEngine(config: *const EngineConfig, engine: *mut Handle) -> Bool;
    fn CertFreeCertificateChainEngine(engine: Handle);
    fn CertGetCertificateChain(
        engine: Handle,
        cert: *const CertContext,
        time: *const u64,
        additional: Handle,
        para: *const ChainPara,
        flags: u32,
        reserved: *const c_void,
        chain: *mut *const ChainContext,
    ) -> Bool;
    fn CertFreeCertificateChain(chain: *const ChainContext);
    fn CertVerifyCertificateChainPolicy(
        policy: usize,
        chain: *const ChainContext,
        para: *const PolicyPara,
        status: *mut PolicyStatus,
    ) -> Bool;
    fn CertVerifyRevocation(
        encoding: u32,
        kind: u32,
        count: u32,
        contexts: *const *const CertContext,
        flags: u32,
        para: *const RevocationPara,
        status: *mut RevocationStatus,
    ) -> Bool;
}

#[cfg_attr(
    target_arch = "x86",
    link(name = "ws2_32", kind = "raw-dylib", import_name_type = "undecorated")
)]
#[cfg_attr(not(target_arch = "x86"), link(name = "ws2_32", kind = "raw-dylib"))]
unsafe extern "system" {
    fn WSAStartup(version: u16, data: *mut WsaData) -> i32;
    fn socket(af: i32, kind: i32, protocol: i32) -> Socket;
    fn bind(s: Socket, addr: *const SockaddrIn, len: i32) -> i32;
    fn listen(s: Socket, backlog: i32) -> i32;
    fn accept(s: Socket, addr: *mut SockaddrIn, len: *mut i32) -> Socket;
    fn send(s: Socket, buf: *const u8, len: i32, flags: i32) -> i32;
    fn recv(s: Socket, buf: *mut u8, len: i32, flags: i32) -> i32;
    fn closesocket(s: Socket) -> i32;
    fn setsockopt(s: Socket, level: i32, name: i32, value: *const u8, len: i32) -> i32;
}

// On x86 the compiler's runtime symbols come from ntrt's x86 runtime; on
// x64 and ARM64 the memory ones from ntdll.
#[cfg(target_arch = "x86")]
use ntrt as _;

#[cfg(not(target_arch = "x86"))]
#[allow(dead_code)]
#[link(name = "ntdll", kind = "raw-dylib")]
unsafe extern "C" {
    fn memcpy(dst: *mut u8, src: *const u8, n: usize) -> *mut u8;
    fn memset(dst: *mut u8, value: i32, n: usize) -> *mut u8;
    fn memcmp(a: *const u8, b: *const u8, n: usize) -> i32;
}

#[cfg(not(target_arch = "x86"))]
#[unsafe(no_mangle)]
pub static _fltused: i32 = 0;

#[cfg(not(target_arch = "x86"))]
#[unsafe(no_mangle)]
pub extern "C" fn __CxxFrameHandler3() -> ! {
    // SAFETY: ends the process.
    unsafe { ExitProcess(0xdeac) }
}

const NAME: &[u8] = b"revocation_test";

fn say(text: &[u8]) {
    out(NAME);
    out(b": ");
    out(text);
}

fn out(text: &[u8]) {
    let mut written = 0;
    // SAFETY: a valid buffer and output pointer.
    unsafe {
        WriteFile(
            GetStdHandle(-11i32 as u32),
            text.as_ptr(),
            text.len() as u32,
            &mut written,
            null_mut(),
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

/// `v` in decimal, at the end of `buf`.
fn dec(v: u32, buf: &mut [u8; 12]) -> &[u8] {
    let mut i = buf.len();
    let mut n = v;
    loop {
        i -= 1;
        buf[i] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    &buf[i..]
}

fn last_error() -> u32 {
    // SAFETY: plain call.
    unsafe { GetLastError() }
}

struct Checks(u32);

impl Checks {
    #[track_caller]
    fn ok(&mut self, cond: bool, got: u64) -> Result<(), u32> {
        self.0 += 1;
        if cond {
            return Ok(());
        }
        say(b"check ");
        out(&hex(self.0));
        out(b" got ");
        out(&hex((got >> 32) as u32));
        out(&hex(got as u32));
        out(b" line ");
        let mut b = [0u8; 12];
        out(dec(core::panic::Location::caller().line(), &mut b));
        out(b"\r\n");
        Err(self.0)
    }

    #[track_caller]
    fn eq(&mut self, got: u64, want: u64) -> Result<(), u32> {
        self.ok(got == want, got)
    }
}

// ---- the test's HTTP server ----

/// The paths the server answers with a CRL, and the code it records for
/// each.
const SERVED: [(&[u8], &[u8], u32); 5] = [
    (b"/ca.crl", CA_CRL, 1),
    (b"/ca2.crl", CA2_CRL, 2),
    (b"/ca3.crl", CA3_CRL, 3),
    (b"/ca4.crl", CA4_CRL, 4),
    (b"/stale.crl", STALE_CRL, 5),
];

/// The paths the server has no CRL for, so it answers 404: the codes it
/// records for them.
const NOT_FOUND: [(&[u8], u32); 3] =
    [(b"/missing.crl", 6), (b"/first.crl", 7), (b"/second.crl", 8)];

/// The requests the server has answered, in order (each the code of its
/// path), and how many: the test reads them to see which distribution
/// points were asked, in what order, and whether a fetch happened at all.
static REQUESTS: [AtomicU32; 64] = [const { AtomicU32::new(0) }; 64];
static COUNT: AtomicU32 = AtomicU32::new(0);
/// The listening socket's state: 0 not ready, 1 listening, 2 failed.
static READY: AtomicU32 = AtomicU32::new(0);

/// The code the server records for `path` (9: one it does not know).
fn code_for(path: &[u8]) -> u32 {
    for (name, _, code) in SERVED {
        if path == name {
            return code;
        }
    }
    for (name, code) in NOT_FOUND {
        if path == name {
            return code;
        }
    }
    9
}

/// The CRL for `path`, or None (404).
fn body_for(path: &[u8]) -> Option<&'static [u8]> {
    for (name, body, _) in SERVED {
        if path == name {
            return Some(body);
        }
    }
    None
}

/// One connection: read the request, record its path, answer the CRL or
/// 404, close.
fn answer(s: Socket) {
    let mut buf = [0u8; 2048];
    let mut n = 0usize;
    while n < buf.len() {
        // SAFETY: our buffer, with room left.
        let r = unsafe { recv(s, buf[n..].as_mut_ptr(), (buf.len() - n) as i32, 0) };
        if r <= 0 {
            break;
        }
        n += r as usize;
        if buf[..n].windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }
    // "GET <path> HTTP/1.1": the second word of the first line.
    let line = buf[..n].split(|&b| b == b'\r' || b == b'\n').next().unwrap_or(b"");
    let path = line.split(|&b| b == b' ').nth(1).unwrap_or(b"");
    let at = COUNT.fetch_add(1, Ordering::AcqRel) as usize;
    if at < REQUESTS.len() {
        REQUESTS[at].store(code_for(path), Ordering::Release);
    }
    let body = body_for(path);
    let mut head = [0u8; 160];
    let mut end = 0usize;
    {
        let mut put = |text: &[u8]| {
            let room = head.len() - end;
            let take = if text.len() < room { text.len() } else { room };
            head[end..end + take].copy_from_slice(&text[..take]);
            end += take;
        };
        put(if body.is_some() {
            b"HTTP/1.1 200 OK\r\nContent-Type: application/pkix-crl\r\nContent-Length: "
        } else {
            b"HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\nContent-Length: "
        });
        let mut b = [0u8; 12];
        put(dec(body.map_or(0, <[u8]>::len) as u32, &mut b));
        put(b"\r\nConnection: close\r\n\r\n");
    }
    // SAFETY: our buffers on a connected socket, which we then close.
    unsafe {
        send(s, head.as_ptr(), end as i32, 0);
        if let Some(body) = body {
            send(s, body.as_ptr(), body.len() as i32, 0);
        }
        closesocket(s);
    }
}

extern "system" fn serve(_arg: *mut c_void) -> u32 {
    const AF_INET: i32 = 2;
    const SOCK_STREAM: i32 = 1;
    const IPPROTO_TCP: i32 = 6;
    const SOL_SOCKET: i32 = 0xffff;
    const SO_REUSEADDR: i32 = 4;
    const INVALID_SOCKET: Socket = usize::MAX;
    let on = 1u32;
    let addr = SockaddrIn {
        family: AF_INET as u16,
        port: PORT.to_be(),
        addr: [127, 0, 0, 1],
        zero: [0; 8],
    };
    // SAFETY: Winsock calls with our own address and option buffers.
    unsafe {
        let s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if s == INVALID_SOCKET {
            READY.store(2, Ordering::Release);
            return 1;
        }
        setsockopt(s, SOL_SOCKET, SO_REUSEADDR, (&raw const on).cast(), 4);
        if bind(s, &addr, core::mem::size_of::<SockaddrIn>() as i32) != 0 || listen(s, 8) != 0 {
            READY.store(2, Ordering::Release);
            return 1;
        }
        READY.store(1, Ordering::Release);
        loop {
            let c = accept(s, null_mut(), null_mut());
            if c == INVALID_SOCKET {
                return 1;
            }
            answer(c);
        }
    }
}

// ---- constants ----

const X509_ASN_ENCODING: u32 = 1;
const CERT_STORE_PROV_MEMORY: usize = 2;
const CERT_STORE_CREATE_NEW_FLAG: u32 = 0x2000;
const CERT_STORE_ADD_ALWAYS: u32 = 4;

const REVOCATION_CHECK_END_CERT: u32 = 0x1000_0000;
const REVOCATION_CHECK_CHAIN: u32 = 0x2000_0000;
const REVOCATION_CHECK_CACHE_ONLY_URL: u32 = 0x8000_0000;

const IS_REVOKED: u32 = 0x4;
const REVOCATION_STATUS_UNKNOWN: u32 = 0x40;
const IS_OFFLINE_REVOCATION: u32 = 0x100_0000;
const OFFLINE: u32 = REVOCATION_STATUS_UNKNOWN | IS_OFFLINE_REVOCATION;

const CERT_CHAIN_POLICY_BASE: usize = 1;
const CERT_CHAIN_POLICY_SSL: usize = 4;

const CRYPT_E_REVOKED: u64 = 0x8009_2010;
const CRYPT_E_NO_REVOCATION_CHECK: u64 = 0x8009_2012;
const CRYPT_E_REVOCATION_OFFLINE: u64 = 0x8009_2013;

const CERT_CONTEXT_REVOCATION_TYPE: u32 = 1;

/// One chain built: the chain's error bits, element 0's and element 1's,
/// the base policy's error and element index, the SSL policy's error, and
/// the requests the server answered while it ran.
struct Built {
    chain: u32,
    element0: u32,
    element1: u32,
    base: u32,
    base_element: i32,
    ssl: u32,
    requests: [u32; 4],
    fetches: u32,
}

/// Builds a chain for `cert` with `flags` and `additional` as
/// hAdditionalStore, printing a line of its own so a failing case says
/// what every other case answered.
fn build(engine: Handle, cert: &[u8], flags: u32, additional: Handle, label: &[u8]) -> Built {
    let mark = COUNT.load(Ordering::Acquire);
    let para = ChainPara {
        size: core::mem::size_of::<ChainPara>() as u32,
        usage: UsageMatch { kind: 0, usage: EnhKeyUsage { count: 0, ids: null() } },
        issuance: UsageMatch { kind: 0, usage: EnhKeyUsage { count: 0, ids: null() } },
        url_timeout: 0,
        check_freshness: 0,
        freshness: 0,
        cache_resync: null(),
        strong_sign: null(),
        strong_sign_flags: 0,
    };
    let mut chain: *const ChainContext = null();
    let mut status = (u32::MAX, u32::MAX, u32::MAX);
    // SAFETY: our own encoded certificate and structures; every context
    // and chain taken here is freed here.
    unsafe {
        let ctx = CertCreateCertificateContext(X509_ASN_ENCODING, cert.as_ptr(), cert.len() as u32);
        if !ctx.is_null() {
            CertGetCertificateChain(
                engine,
                ctx,
                null(),
                additional,
                &para,
                flags,
                null(),
                &mut chain,
            );
            CertFreeCertificateContext(ctx);
        }
        if !chain.is_null() {
            let c = &*chain;
            let simple = &**c.chains;
            let e0 = (**simple.elements).status.error;
            let e1 =
                if simple.count > 1 { (**simple.elements.add(1)).status.error } else { u32::MAX };
            status = (c.status.error, e0, e1);
        }
    }
    let policy = |which: usize| {
        let para =
            PolicyPara { size: core::mem::size_of::<PolicyPara>() as u32, flags: 0, extra: null() };
        let mut st = PolicyStatus {
            size: core::mem::size_of::<PolicyStatus>() as u32,
            error: 0,
            chain_index: -2,
            element_index: -2,
            extra: null_mut(),
        };
        if chain.is_null() {
            return (u32::MAX, -2);
        }
        // SAFETY: our structures and a chain crypt32 built.
        unsafe { CertVerifyCertificateChainPolicy(which, chain, &para, &mut st) };
        (st.error, st.element_index)
    };
    let (base, base_element) = policy(CERT_CHAIN_POLICY_BASE);
    let (ssl, _) = policy(CERT_CHAIN_POLICY_SSL);
    if !chain.is_null() {
        // SAFETY: the chain we built.
        unsafe { CertFreeCertificateChain(chain) };
    }
    let fetches = COUNT.load(Ordering::Acquire) - mark;
    let mut requests = [u32::MAX; 4];
    for (i, r) in requests.iter_mut().enumerate() {
        let at = mark as usize + i;
        if (i as u32) < fetches && at < REQUESTS.len() {
            *r = REQUESTS[at].load(Ordering::Acquire);
        }
    }
    say(label);
    out(b" chain=");
    out(&hex(status.0));
    out(b" e0=");
    out(&hex(status.1));
    out(b" e1=");
    out(&hex(status.2));
    out(b" base=");
    out(&hex(base));
    out(b" fetches=");
    let mut b = [0u8; 12];
    out(dec(fetches, &mut b));
    out(b" first=");
    out(dec(requests[0], &mut b));
    out(b" then=");
    out(dec(requests[1], &mut b));
    out(b"\r\n");
    Built {
        chain: status.0,
        element0: status.1,
        element1: status.2,
        base,
        base_element,
        ssl,
        requests,
        fetches,
    }
}

/// CertVerifyRevocation of one certificate: what it returned, the
/// status' error and reason, and how many requests the server answered.
fn verify(cert: &[u8], crl_store: Handle, roots: Handle, label: &[u8]) -> (Bool, u32, u32, u32) {
    let mark = COUNT.load(Ordering::Acquire);
    let stores = [roots];
    let para = RevocationPara {
        size: core::mem::size_of::<RevocationPara>() as u32,
        issuer: null(),
        store_count: 1,
        stores: stores.as_ptr(),
        crl_store,
        time: null(),
    };
    let mut status = RevocationStatus {
        size: core::mem::size_of::<RevocationStatus>() as u32,
        index: 0,
        error: 0,
        reason: 0,
        has_freshness: 0,
        freshness: 0,
    };
    // SAFETY: our own encoded certificate and structures; the context is
    // freed here.
    let ret = unsafe {
        let ctx = CertCreateCertificateContext(X509_ASN_ENCODING, cert.as_ptr(), cert.len() as u32);
        let contexts = [ctx];
        let ret = CertVerifyRevocation(
            X509_ASN_ENCODING,
            CERT_CONTEXT_REVOCATION_TYPE,
            1,
            contexts.as_ptr(),
            0,
            &para,
            &mut status,
        );
        CertFreeCertificateContext(ctx);
        ret
    };
    let fetches = COUNT.load(Ordering::Acquire) - mark;
    let mut b = [0u8; 12];
    say(label);
    out(b" ret=");
    out(dec(ret as u32, &mut b));
    out(b" error=");
    out(&hex(status.error));
    out(b" reason=");
    out(dec(status.reason, &mut b));
    out(b" fetches=");
    out(dec(fetches, &mut b));
    out(b"\r\n");
    (ret, status.error, status.reason, fetches)
}

/// A memory store holding `items`: certificates when `certs`, else CRLs.
fn store(items: &[&[u8]], certs: bool) -> Handle {
    // SAFETY: plain calls with our own encodings.
    unsafe {
        let s = CertOpenStore(
            CERT_STORE_PROV_MEMORY as *const u8,
            0,
            0,
            CERT_STORE_CREATE_NEW_FLAG,
            null(),
        );
        for item in items {
            if certs {
                CertAddEncodedCertificateToStore(
                    s,
                    X509_ASN_ENCODING,
                    item.as_ptr(),
                    item.len() as u32,
                    CERT_STORE_ADD_ALWAYS,
                    null_mut(),
                );
            } else {
                CertAddEncodedCRLToStore(
                    s,
                    X509_ASN_ENCODING,
                    item.as_ptr(),
                    item.len() as u32,
                    CERT_STORE_ADD_ALWAYS,
                    null_mut(),
                );
            }
        }
        s
    }
}

fn run() -> Result<(), u32> {
    let c = &mut Checks(0);
    let mut data = WsaData {
        version: 0,
        high: 0,
        description: [0; 257],
        system_status: [0; 129],
        max_sockets: 0,
        max_udp: 0,
        vendor: null_mut(),
    };
    // SAFETY: our own structure.
    c.eq(unsafe { WSAStartup(0x202, &mut data) } as u64, 0)?;
    // The server, on a thread of its own: every fetch below goes to it.
    // SAFETY: a thread of our own, with no argument.
    let thread = unsafe { CreateThread(null(), 0, serve, null_mut(), 0, null_mut()) };
    c.ok(!thread.is_null(), last_error().into())?;
    let mut waited = 0;
    while READY.load(Ordering::Acquire) == 0 && waited < 5_000 {
        // SAFETY: plain call.
        unsafe { Sleep(10) };
        waited += 10;
    }
    c.eq(READY.load(Ordering::Acquire).into(), 1)?;

    // The four test CAs as the only trusted roots, and an engine that
    // trusts them (hExclusiveRoot), so nothing of the machine's own root
    // store takes part.
    let roots = store(&[CA, CA2, CA3, CA4], true);
    c.ok(!roots.is_null(), 0)?;
    let config = EngineConfig {
        size: core::mem::size_of::<EngineConfig>() as u32,
        restricted_root: null_mut(),
        restricted_trust: null_mut(),
        restricted_other: null_mut(),
        additional_count: 0,
        additional: null(),
        flags: 0,
        url_timeout: 0,
        max_cached: 0,
        cycle_modulus: 0,
        exclusive_root: roots,
        exclusive_people: null_mut(),
        exclusive_flags: 0,
    };
    let mut engine: Handle = null_mut();
    // SAFETY: our configuration and output.
    c.eq(unsafe { CertCreateCertificateChainEngine(&config, &mut engine) } as u64, 1)?;

    // The CRLs a caller may hand in: the CA's current one and its
    // out-of-date one.
    let ca_crl = store(&[CA_CRL], false);
    let stale_crl = store(&[STALE_CRL], false);

    // 1. No revocation flag: nothing is checked and nothing is fetched.
    let b = build(engine, GOOD, 0, null_mut(), b"1 good, no flag");
    c.eq(b.chain.into(), 0)?;
    c.eq(b.fetches.into(), 0)?;
    c.eq(b.base.into(), 0)?;

    // 2. No distribution point and no CRL anywhere: the status is
    // unknown, with no offline bit, and nothing is fetched.
    let b = build(engine, NOCDP, REVOCATION_CHECK_END_CERT, null_mut(), b"2 nocdp");
    c.eq(b.chain.into(), REVOCATION_STATUS_UNKNOWN.into())?;
    c.eq(b.element0.into(), REVOCATION_STATUS_UNKNOWN.into())?;
    c.eq(b.fetches.into(), 0)?;
    c.eq(b.base.into(), CRYPT_E_NO_REVOCATION_CHECK)?;
    c.eq(b.base_element as u64, 0)?;
    c.eq(b.ssl.into(), CRYPT_E_NO_REVOCATION_CHECK)?;
    let (ret, error, _, fetches) = verify(NOCDP, null_mut(), roots, b"2b nocdp");
    c.eq(ret as u64, 0)?;
    c.eq(error.into(), CRYPT_E_NO_REVOCATION_CHECK)?;
    c.eq(fetches.into(), 0)?;

    // 3. No distribution point, but the CRL in hAdditionalStore lists it:
    // revoked. A distribution point says where a CRL is fetched from, not
    // whether a CRL that is already there decides.
    let b = build(engine, NOLISTED, REVOCATION_CHECK_END_CERT, ca_crl, b"3 nolisted+store");
    c.eq(b.chain.into(), IS_REVOKED.into())?;
    c.eq(b.element0.into(), IS_REVOKED.into())?;
    c.eq(b.fetches.into(), 0)?;
    c.eq(b.base.into(), CRYPT_E_REVOKED)?;
    c.eq(b.base_element as u64, 0)?;
    let (ret, error, reason, _) = verify(NOLISTED, ca_crl, roots, b"3b nolisted+store");
    c.eq(ret as u64, 0)?;
    c.eq(error.into(), CRYPT_E_REVOKED)?;
    // CRL_REASON_CESSATION_OF_OPERATION.
    c.eq(reason.into(), 5)?;

    // 4. That store's CRL does not list this one: good.
    let b = build(engine, NOCDP, REVOCATION_CHECK_END_CERT, ca_crl, b"4 nocdp+store");
    c.eq(b.chain.into(), 0)?;
    c.eq(b.fetches.into(), 0)?;

    // 5. Only an out-of-date CRL: offline, neither good nor unknown alone.
    let b = build(engine, NOCDP, REVOCATION_CHECK_END_CERT, stale_crl, b"5 nocdp+stale");
    c.eq(b.chain.into(), OFFLINE.into())?;
    c.eq(b.base.into(), CRYPT_E_REVOCATION_OFFLINE)?;
    c.eq(b.fetches.into(), 0)?;

    // 6. CACHE_ONLY_URL_RETRIEVAL with nothing cached: offline, no fetch.
    let b = build(
        engine,
        GOOD,
        REVOCATION_CHECK_END_CERT | REVOCATION_CHECK_CACHE_ONLY_URL,
        null_mut(),
        b"6 good, cache only",
    );
    c.eq(b.chain.into(), OFFLINE.into())?;
    c.eq(b.base.into(), CRYPT_E_REVOCATION_OFFLINE)?;
    c.eq(b.fetches.into(), 0)?;

    // 7. A distribution point nothing listens on: offline.
    let b = build(engine, DEAD, REVOCATION_CHECK_END_CERT, null_mut(), b"7 dead port");
    c.eq(b.chain.into(), OFFLINE.into())?;
    c.eq(b.base.into(), CRYPT_E_REVOCATION_OFFLINE)?;
    c.eq(b.fetches.into(), 0)?;
    let (ret, error, _, _) = verify(DEAD, null_mut(), roots, b"7b dead port");
    c.eq(ret as u64, 0)?;
    c.eq(error.into(), CRYPT_E_REVOCATION_OFFLINE)?;

    // 8. One that answers 404: asked once, offline.
    let b = build(engine, MISSING, REVOCATION_CHECK_END_CERT, null_mut(), b"8 404");
    c.eq(b.chain.into(), OFFLINE.into())?;
    c.eq(b.base.into(), CRYPT_E_REVOCATION_OFFLINE)?;
    c.eq(b.fetches.into(), 1)?;
    c.eq(b.requests[0].into(), 6)?;

    // 9. One that serves a CRL whose nextUpdate has passed: offline.
    // (Windows asks twice, the second time with Cache-Control: no-cache.)
    let b = build(engine, STALE, REVOCATION_CHECK_END_CERT, null_mut(), b"9 out of date");
    c.eq(b.chain.into(), OFFLINE.into())?;
    c.eq(b.base.into(), CRYPT_E_REVOCATION_OFFLINE)?;
    c.ok(b.fetches >= 1, b.fetches.into())?;
    c.eq(b.requests[0].into(), 5)?;

    // 10. One that serves a current CRL: fetched once, good.
    let b = build(engine, GOOD, REVOCATION_CHECK_END_CERT, null_mut(), b"10 good");
    c.eq(b.chain.into(), 0)?;
    c.eq(b.base.into(), 0)?;
    c.eq(b.fetches.into(), 1)?;
    c.eq(b.requests[0].into(), 1)?;

    // 11. Again: the CRL is cached, so nothing is fetched.
    let b = build(engine, GOOD, REVOCATION_CHECK_END_CERT, null_mut(), b"11 good again");
    c.eq(b.chain.into(), 0)?;
    c.eq(b.fetches.into(), 0)?;

    // 12. Another certificate of that issuer, which the cached CRL lists.
    let b = build(engine, REVOKED, REVOCATION_CHECK_END_CERT, null_mut(), b"12 revoked");
    c.eq(b.chain.into(), IS_REVOKED.into())?;
    c.eq(b.base.into(), CRYPT_E_REVOKED)?;
    c.eq(b.base_element as u64, 0)?;
    c.eq(b.fetches.into(), 0)?;

    // 13. CACHE_ONLY_URL_RETRIEVAL now answers from the cache.
    let b = build(
        engine,
        GOOD,
        REVOCATION_CHECK_END_CERT | REVOCATION_CHECK_CACHE_ONLY_URL,
        null_mut(),
        b"13 cache only, warm",
    );
    c.eq(b.chain.into(), 0)?;
    c.eq(b.fetches.into(), 0)?;

    // 14. The whole chain: the self-signed root is never checked.
    let b = build(engine, GOOD, REVOCATION_CHECK_CHAIN, null_mut(), b"14 good, whole chain");
    c.eq(b.chain.into(), 0)?;
    c.eq(b.element1.into(), 0)?;

    // 15. Two distribution points, the first answering 404: both are
    // asked, in that order, and the second decides.
    let b = build(engine, TWODP, REVOCATION_CHECK_END_CERT, null_mut(), b"15 two points");
    c.eq(b.chain.into(), 0)?;
    c.eq(b.fetches.into(), 2)?;
    c.eq(b.requests[0].into(), 7)?;
    c.eq(b.requests[1].into(), 2)?;

    // 16. One distribution point naming two URLs: the same.
    let b = build(engine, TWOURI, REVOCATION_CHECK_END_CERT, null_mut(), b"16 two urls");
    c.eq(b.chain.into(), 0)?;
    c.eq(b.fetches.into(), 2)?;
    c.eq(b.requests[0].into(), 8)?;
    c.eq(b.requests[1].into(), 3)?;

    // 17. An ldap:// URL first: gala does not fetch over ldap, so only
    // the http URL reaches the server (Windows asks ldap first and fails).
    let b = build(engine, LDAP, REVOCATION_CHECK_END_CERT, null_mut(), b"17 ldap then http");
    c.eq(b.chain.into(), 0)?;
    c.eq(b.fetches.into(), 1)?;
    c.eq(b.requests[0].into(), 4)?;

    // 18. CertVerifyRevocation of a good certificate.
    let (ret, error, _, _) = verify(GOOD, null_mut(), roots, b"18 good");
    c.eq(ret as u64, 1)?;
    c.eq(error.into(), 0)?;

    // 19. CertVerifyRevocation with the CRL in hCrlStore: the reason is
    // the entry's (CRL_REASON_KEY_COMPROMISE).
    let (ret, error, reason, _) = verify(REVOKED, ca_crl, roots, b"19 revoked+store");
    c.eq(ret as u64, 0)?;
    c.eq(error.into(), CRYPT_E_REVOKED)?;
    c.eq(reason.into(), 1)?;

    // SAFETY: handles of ours.
    unsafe {
        CertCloseStore(ca_crl, 0);
        CertCloseStore(stale_crl, 0);
        CertFreeCertificateChainEngine(engine);
        CertCloseStore(roots, 0);
    }
    Ok(())
}

#[unsafe(no_mangle)]
pub extern "C" fn mainCRTStartup() -> ! {
    let code = match run() {
        Ok(()) => {
            say(b"ok\r\n");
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
