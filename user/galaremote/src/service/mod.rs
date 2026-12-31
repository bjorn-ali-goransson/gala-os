//! galaremote.exe (`gala remote allow`; ARCHITECTURE "Remote sessions
//! from a browser"): one offer of a remote session, in the console of
//! the owner who asked for it.
//!
//! 1. The address: this machine's toward its router (the default
//!    gateway, or `--router`). A public one needs nothing more; behind a
//!    router, one UDP port is mapped there (`map`: PCP, then NAT-PMP).
//!    No mapping, or a router whose own address is not public
//!    (carrier-grade NAT), and the offer stops with the reason: no relay
//!    yet (ROADMAP RS).
//! 2. The link (`remote_link::Link`: the public address and port, the
//!    certificate's fingerprint, a fresh secret) as a QR code and as
//!    text.
//! 3. The offer (`galaremote::offer`): the browser's ICE, DTLS and data
//!    channel, the pairing code shown here, the owner's Y or N, then the
//!    session bridged to the RDP server (TCP 127.0.0.1:3389, rdpsrv.exe:
//!    its own TLS and network level authentication, end to end with the
//!    page) as remote assistance: a one-use ticket and the line before
//!    the RDP bytes (`rdpsrv::assist`) have rdpsrv show this console
//!    session, the owner's screen, with a banner on it and its End.
//! 4. The end - the session's, the offer's time, Esc or Ctrl+C - removes
//!    the mapping (and the router drops it by itself two minutes after a
//!    galaremote that could not) and closes the port.
//!
//! One thread, its sockets non-blocking under WSAPoll, the console's
//! keys read between. Its log (`remote:` lines) goes to standard output.

pub mod ffi;
mod store;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;
use core::ptr::null_mut;
use core::sync::atomic::{AtomicBool, Ordering};

use galaremote::offer::{Notice, Offer};
use galaremote::{portmap, qr};
use remote_link::{Address, Link};
use webrtc_direct::{Addr, Identity};

use ffi::*;

/// The UDP port offered by default.
const DEFAULT_PORT: u16 = 3390;
/// The offer's lifetime by default, and its bounds (seconds).
const DEFAULT_EXPIRES: u64 = 600;
const MIN_EXPIRES: u64 = 10;
const MAX_EXPIRES: u64 = 3600;
/// The mapping's lifetime asked of the router: short, so that a
/// galaremote ended without removing it leaves nothing open for long;
/// renewed at half of what the router granted.
const MAPPING_LIFETIME: u32 = 120;
/// The RDP server galaremote bridges to.
const RDP_PORT: u16 = 3389;
/// A wait in the loop at most (the console's keys).
const TICK_MS: u64 = 50;
/// Exit codes: gala's (`gala help`'s list).
const EXIT_OK: u32 = 0;
const EXIT_USAGE: u32 = 1;
/// The network accepts no incoming connections.
const EXIT_UNREACHABLE: u32 = 3;
const EXIT_FAILED: u32 = 4;
const EXIT_NEEDS_ADMIN: u32 = 6;

static STOP: AtomicBool = AtomicBool::new(false);

pub fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(core::iter::once(0)).collect()
}

pub fn write_line(args: core::fmt::Arguments) {
    let mut line = String::new();
    let _ = line.write_fmt(args);
    line.push_str("\r\n");
    write_raw(&line);
}

fn write_raw(s: &str) {
    // SAFETY: kernel32 with our buffer.
    unsafe {
        let mut written = 0;
        let out = GetStdHandle(STD_OUTPUT);
        if !out.is_null() && out != INVALID_HANDLE {
            WriteFile(out, s.as_ptr(), s.len() as u32, &mut written, null_mut());
        }
    }
}

macro_rules! log {
    ($($a:tt)*) => { $crate::service::write_line(format_args!($($a)*)) };
}
pub(crate) use log;

fn now() -> u64 {
    // SAFETY: no arguments.
    unsafe { GetTickCount64() }
}

pub fn random<const N: usize>() -> [u8; N] {
    let mut out = [0u8; N];
    fill_random(&mut out);
    out
}

fn fill_random(b: &mut [u8]) {
    // SAFETY: bcrypt with our buffer.
    unsafe { BCryptGenRandom(0, b.as_mut_ptr(), b.len() as u32, BCRYPT_USE_SYSTEM_PREFERRED_RNG) };
}

fn computer_name() -> String {
    let mut name = [0u16; 32];
    let mut n = name.len() as u32;
    // SAFETY: kernel32 with our buffer.
    if unsafe { GetComputerNameW(name.as_mut_ptr(), &mut n) } == 0 {
        return String::from("GALA");
    }
    String::from_utf16_lossy(&name[..n as usize])
}

fn dotted(a: [u8; 4]) -> String {
    format!("{}.{}.{}.{}", a[0], a[1], a[2], a[3])
}

fn parse_v4(s: &str) -> Option<[u8; 4]> {
    let mut out = [0u8; 4];
    let mut parts = s.split('.');
    for b in &mut out {
        *b = parts.next()?.parse().ok()?;
    }
    parts.next().is_none().then_some(out)
}

struct Options {
    port: u16,
    router: Option<([u8; 4], u16)>,
    expires: u64,
    rdp: u16,
}

const USAGE: &str = "usage: gala remote allow [--port <udp port>] [--router <address>[:<port>]] [--expires <seconds>] [--rdp <port>]";

/// The command line after the program's name.
fn arguments() -> Vec<String> {
    // SAFETY: the process's command line, NUL-terminated.
    let line = unsafe {
        let p = GetCommandLineW();
        let mut n = 0;
        while *p.add(n) != 0 {
            n += 1;
        }
        String::from_utf16_lossy(core::slice::from_raw_parts(p, n))
    };
    let mut words = Vec::new();
    let mut word = String::new();
    let (mut quoted, mut any) = (false, false);
    for c in line.chars() {
        match c {
            '"' => {
                quoted = !quoted;
                any = true;
            }
            ' ' | '\t' if !quoted => {
                if any {
                    words.push(core::mem::take(&mut word));
                    any = false;
                }
            }
            _ => {
                word.push(c);
                any = true;
            }
        }
    }
    if any {
        words.push(word);
    }
    words.into_iter().skip(1).collect()
}

fn options() -> Result<Options, String> {
    let mut o =
        Options { port: DEFAULT_PORT, router: None, expires: DEFAULT_EXPIRES, rdp: RDP_PORT };
    let args = arguments();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let mut value = || it.next().ok_or_else(|| format!("{a} needs a value"));
        match a.as_str() {
            "--port" => {
                o.port = value()?
                    .parse()
                    .ok()
                    .filter(|&p| p != 0)
                    .ok_or("--port: a UDP port, 1 to 65535")?
            }
            "--rdp" => {
                o.rdp = value()?.parse().ok().filter(|&p| p != 0).ok_or("--rdp: a TCP port")?
            }
            "--expires" => {
                o.expires = value()?
                    .parse()
                    .ok()
                    .filter(|s| (MIN_EXPIRES..=MAX_EXPIRES).contains(s))
                    .ok_or_else(|| format!("--expires: seconds, {MIN_EXPIRES} to {MAX_EXPIRES}"))?
            }
            "--router" => {
                let v = value()?;
                let (ip, port) = match v.split_once(':') {
                    Some((ip, port)) => {
                        (ip, port.parse().ok().ok_or("--router: <address>[:<port>]")?)
                    }
                    None => (v.as_str(), portmap::SERVER_PORT),
                };
                o.router = Some((parse_v4(ip).ok_or("--router: an IPv4 address")?, port));
            }
            _ => return Err(format!("unknown argument {a}")),
        }
    }
    Ok(o)
}

/// The first adapter's default gateway (GetAdaptersInfo).
fn default_gateway() -> Option<[u8; 4]> {
    let mut size = 0u32;
    // SAFETY: iphlpapi asked for the size, then given a buffer of it.
    unsafe {
        if GetAdaptersInfo(null_mut(), &mut size) != ERROR_BUFFER_OVERFLOW || size == 0 {
            return None;
        }
        let mut buf = alloc::vec![0u8; size as usize];
        if GetAdaptersInfo(buf.as_mut_ptr(), &mut size) != 0 {
            return None;
        }
        // IP_ADAPTER_INFO, 704 bytes on x64: its gateway list's first
        // IP_ADDRESS_STRING at 488 + 8.
        let (stride, at) = if cfg!(target_arch = "x86") { (640, 468 + 4) } else { (704, 488 + 8) };
        for a in buf.chunks_exact(stride) {
            let s = &a[at..at + 16];
            let n = s.iter().position(|&c| c == 0).unwrap_or(16);
            if let Some(ip) = core::str::from_utf8(&s[..n]).ok().and_then(parse_v4)
                && ip != [0; 4]
            {
                return Some(ip);
            }
        }
    }
    None
}

fn udp_socket(port: u16) -> Result<Socket, String> {
    // SAFETY: Winsock with our address.
    unsafe {
        let s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        if s == INVALID_SOCKET {
            return Err(format!("socket: {}", WSAGetLastError()));
        }
        let a = SockaddrIn::new([0; 4], port);
        if bind(s, &a, size_of::<SockaddrIn>() as i32) != 0 {
            let e = WSAGetLastError();
            closesocket(s);
            return Err(if e == 10048 {
                format!(
                    "UDP port {port} is in use (another offer, or another program): --port chooses another"
                )
            } else {
                format!("bind UDP port {port}: {e}")
            });
        }
        let mut one = 1u32;
        ioctlsocket(s, FIONBIO, &mut one);
        let big = 1i32 << 20;
        setsockopt(s, SOL_SOCKET, SO_RCVBUF, (&raw const big).cast(), 4);
        Ok(s)
    }
}

/// This machine's address toward `to` (the route's source).
fn local_address(to: [u8; 4]) -> Result<[u8; 4], String> {
    // SAFETY: Winsock with our addresses.
    unsafe {
        let s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        if s == INVALID_SOCKET {
            return Err(format!("no UDP socket (Winsock error {})", WSAGetLastError()));
        }
        let a = SockaddrIn::new(to, portmap::SERVER_PORT);
        let mut me = SockaddrIn::new([0; 4], 0);
        let mut len = size_of::<SockaddrIn>() as i32;
        let r = if connect(s, &a, size_of::<SockaddrIn>() as i32) != 0 {
            Err(format!("connect: Winsock error {}", WSAGetLastError()))
        } else if getsockname(s, &mut me, &mut len) != 0 {
            Err(format!("getsockname: Winsock error {}", WSAGetLastError()))
        } else if me.addr == [0; 4] {
            Err("the socket has no local address toward it".into())
        } else {
            Ok(me.addr)
        };
        closesocket(s);
        r
    }
}

/// Whether `s` is readable within `ms`.
fn readable(s: Socket, ms: u64) -> bool {
    let mut fd = PollFd { fd: s, events: POLLRDNORM, revents: 0 };
    // SAFETY: Winsock with our descriptor.
    unsafe { WSAPoll(&mut fd, 1, ms as i32) > 0 }
}

/// One request to the router and its answer: sent at 250 ms, 500 ms,
/// 1 s, 2 s (RFC 6887 8.1.1's doubling, cut short: a router that speaks
/// PCP answers at once).
fn ask_router(
    s: Socket,
    router: ([u8; 4], u16),
    request: &[u8],
    mut take: impl FnMut(&[u8]) -> Option<portmap::Reply>,
) -> Option<portmap::Reply> {
    let to = SockaddrIn::new(router.0, router.1);
    let mut wait = 250;
    for _ in 0..4 {
        // SAFETY: Winsock with our buffer and address.
        unsafe {
            sendto(
                s,
                request.as_ptr(),
                request.len() as i32,
                0,
                &to,
                size_of::<SockaddrIn>() as i32,
            )
        };
        let deadline = now() + wait;
        while now() < deadline {
            if !readable(s, deadline.saturating_sub(now())) {
                continue;
            }
            let mut buf = [0u8; 1100];
            let mut from = SockaddrIn::new([0; 4], 0);
            let mut len = size_of::<SockaddrIn>() as i32;
            // SAFETY: Winsock with our buffer.
            let n =
                unsafe { recvfrom(s, buf.as_mut_ptr(), buf.len() as i32, 0, &mut from, &mut len) };
            if n <= 0 || from.addr != router.0 || u16::from_be(from.port) != router.1 {
                continue;
            }
            if let Some(r) = take(&buf[..n as usize]) {
                return Some(r);
            }
        }
        wait *= 2;
    }
    None
}

/// A mapping made and how to renew or remove it.
struct Mapped {
    protocol: portmap::Protocol,
    mapping: portmap::Mapping,
    router: ([u8; 4], u16),
    local: [u8; 4],
    nonce: [u8; 12],
    /// When to renew it.
    renew_at: u64,
}

/// Asks the router for `port`: PCP, then NAT-PMP. Err: why nothing was
/// mapped.
fn map(
    s: Socket,
    router: ([u8; 4], u16),
    local: [u8; 4],
    port: u16,
    lifetime: u32,
    nonce: [u8; 12],
) -> Result<(portmap::Protocol, portmap::Mapping), String> {
    let r = dotted(router.0);
    log!("remote: mapping: asking the router {r}:{} for UDP port {port} (PCP)", router.1);
    let pcp = ask_router(s, router, &portmap::pcp_map(local, port, lifetime, nonce), |b| {
        match portmap::pcp_reply(b, port, nonce) {
            portmap::Reply::NotOurs => None,
            other => Some(other),
        }
    });
    let pcp_said = match pcp {
        Some(portmap::Reply::Mapped(m)) => return Ok((portmap::Protocol::Pcp, m)),
        Some(portmap::Reply::Refused(code, why)) => {
            format!("PCP refused it (result {code}: {why})")
        }
        Some(portmap::Reply::OtherVersion) => "it speaks NAT-PMP, not PCP".into(),
        Some(portmap::Reply::NotOurs) | None => "no answer to PCP".into(),
    };
    log!("remote: mapping: {pcp_said}; asking with NAT-PMP");
    let external =
        ask_router(
            s,
            router,
            &portmap::natpmp_address(),
            |b| match portmap::natpmp_address_reply(b) {
                Ok(a) => Some(portmap::Reply::Mapped(portmap::Mapping {
                    external: a,
                    external_port: 0,
                    internal_port: 0,
                    lifetime: 0,
                })),
                Err(portmap::Reply::NotOurs) => None,
                Err(e) => Some(e),
            },
        );
    let external = match external {
        Some(portmap::Reply::Mapped(m)) => m.external,
        Some(portmap::Reply::Refused(code, why)) => {
            return Err(format!(
                "the router refused to map a port: {pcp_said}; NAT-PMP refused it (result {code}: {why})"
            ));
        }
        _ => {
            return Err(format!(
                "the router {r} maps no ports: {pcp_said}, and no answer to NAT-PMP (port mapping is off, or it offers \
                 only UPnP, which gala does not speak yet)"
            ));
        }
    };
    match ask_router(s, router, &portmap::natpmp_map(port, lifetime), |b| {
        match portmap::natpmp_map_reply(b, port, external) {
            portmap::Reply::NotOurs => None,
            other => Some(other),
        }
    }) {
        Some(portmap::Reply::Mapped(m)) => Ok((portmap::Protocol::NatPmp, m)),
        Some(portmap::Reply::Refused(code, why)) => Err(format!(
            "the router refused to map a port: {pcp_said}; NAT-PMP refused it (result {code}: {why})"
        )),
        _ => Err(format!(
            "the router {r} gave its address over NAT-PMP but did not answer the mapping"
        )),
    }
}

impl Mapped {
    fn request(&self, lifetime: u32) -> Vec<u8> {
        match self.protocol {
            portmap::Protocol::Pcp => {
                portmap::pcp_map(self.local, self.mapping.internal_port, lifetime, self.nonce)
            }
            portmap::Protocol::NatPmp => {
                portmap::natpmp_map(self.mapping.internal_port, lifetime).to_vec()
            }
        }
    }

    fn reply(&self, b: &[u8]) -> portmap::Reply {
        match self.protocol {
            portmap::Protocol::Pcp => portmap::pcp_reply(b, self.mapping.internal_port, self.nonce),
            portmap::Protocol::NatPmp => {
                portmap::natpmp_map_reply(b, self.mapping.internal_port, self.mapping.external)
            }
        }
    }

    /// Removes it (lifetime 0) and says how that went.
    fn remove(&self, s: Socket) {
        let req = self.request(0);
        let r = ask_router(s, self.router, &req, |b| match self.reply(b) {
            portmap::Reply::NotOurs => None,
            other => Some(other),
        });
        match r {
            Some(portmap::Reply::Mapped(_)) => log!(
                "remote: mapping: removed ({} {}:{} -> port {})",
                self.protocol.name(),
                dotted(self.mapping.external),
                self.mapping.external_port,
                self.mapping.internal_port
            ),
            Some(portmap::Reply::Refused(code, why)) => {
                log!(
                    "remote: mapping: the router refused to remove it (result {code}: {why}); it expires by itself"
                )
            }
            _ => log!(
                "remote: mapping: no answer to its removal; the router drops it within {} s",
                self.mapping.lifetime
            ),
        }
    }
}

/// The console's keys since the last call: Y, N, Esc (as 'y', 'n', 'x').
fn keys() -> Vec<char> {
    let mut out = Vec::new();
    // SAFETY: kernel32 with our records.
    unsafe {
        let h = GetStdHandle(STD_INPUT);
        let mut n = 0u32;
        if h.is_null()
            || h == INVALID_HANDLE
            || GetNumberOfConsoleInputEvents(h, &mut n) == 0
            || n == 0
        {
            return out;
        }
        let mut records = [InputRecord {
            kind: 0,
            _pad: 0,
            key_down: 0,
            repeat: 0,
            vk: 0,
            scan: 0,
            ch: 0,
            state: 0,
        }; 16];
        let mut got = 0u32;
        if ReadConsoleInputW(h, records.as_mut_ptr(), records.len() as u32, &mut got) == 0 {
            return out;
        }
        for r in &records[..got as usize] {
            if r.kind != KEY_EVENT || r.key_down == 0 {
                continue;
            }
            match (r.vk, r.ch) {
                // Esc: its virtual key, or its character (a console
                // that records typed characters alone, as gala's
                // conhost does for WM_CHAR, gives no key code).
                (0x1b, _) | (_, 0x1b) => out.push('x'),
                (_, c) if c == u16::from(b'y') || c == u16::from(b'Y') => out.push('y'),
                (_, c) if c == u16::from(b'n') || c == u16::from(b'N') => out.push('n'),
                _ => {}
            }
        }
    }
    out
}

unsafe extern "system" fn on_ctrl(_kind: u32) -> Bool {
    STOP.store(true, Ordering::Relaxed);
    1
}

fn addr_of(a: &SockaddrIn) -> Addr {
    Addr::V4(a.addr, u16::from_be(a.port))
}

/// Remote assistance's ticket (`rdpsrv::assist`) for this console
/// session: written, and the line that names it.
fn assist_ticket() -> Result<String, String> {
    let mut session = 0;
    // SAFETY: kernel32 with our output.
    if unsafe { ProcessIdToSessionId(GetCurrentProcessId(), &mut session) } == 0 {
        // SAFETY: an error code, read at once.
        return Err(format!("this program's session is unknown: error {}", unsafe {
            GetLastError()
        }));
    }
    let secret = random::<{ rdpsrv::assist::SECRET }>();
    store::write_ticket(&rdpsrv::assist::ticket(&secret, session)).map_err(|e| {
        format!("the remote assistance ticket could not be written in {}: error {e}", store::DIR)
    })?;
    log!(
        "remote: assistance: a one-use ticket for session {session} (this console's) written for the RDP server"
    );
    Ok(rdpsrv::assist::preamble(&secret))
}

/// The TCP connection to the RDP server.
fn connect_rdp(port: u16) -> Result<Socket, String> {
    // SAFETY: Winsock with our address.
    unsafe {
        let s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if s == INVALID_SOCKET {
            return Err(format!("socket: {}", WSAGetLastError()));
        }
        let a = SockaddrIn::new([127, 0, 0, 1], port);
        if connect(s, &a, size_of::<SockaddrIn>() as i32) != 0 {
            let e = WSAGetLastError();
            closesocket(s);
            return Err(if e == 10061 {
                format!(
                    "nothing listens on 127.0.0.1:{port}: the RDP server (rdpsrv.exe) is not running"
                )
            } else {
                format!("connect 127.0.0.1:{port}: error {e}")
            });
        }
        let one = 1i32;
        setsockopt(s, IPPROTO_TCP, TCP_NODELAY, (&raw const one).cast(), 4);
        let mut nb = 1u32;
        ioctlsocket(s, FIONBIO, &mut nb);
        Ok(s)
    }
}

fn show_offer(link: &Link, expires: u64) {
    let url = link.url();
    // The log's line first; then the screen cleared, so that the code
    // starts at the window's top and nothing scrolls it out of view
    // (a 32-line window holds it and the lines under it).
    log!("remote: link: {url}");
    write_raw("\x1b[2J\x1b[H");
    match qr::lines(&url) {
        Some(lines) => {
            for l in lines {
                write_raw("  ");
                write_raw(&l);
                write_raw("\r\n");
            }
        }
        None => log!("remote: the link is too long for a QR code"),
    }
    write_raw("\r\n  Scan the code, or open this link in a browser on the other computer:\r\n  ");
    write_raw(&url);
    write_raw(&format!(
        "\r\n  The offer is open for {} min {} s. Esc or Ctrl+C withdraws it.\r\n",
        expires / 60,
        expires % 60
    ));
}

pub fn run() -> u32 {
    // SAFETY: kernel32: the console's modes and our handler.
    unsafe {
        let out = GetStdHandle(STD_OUTPUT);
        let mut mode = 0;
        if GetConsoleMode(out, &mut mode) != 0 {
            SetConsoleMode(out, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
        }
        SetConsoleCtrlHandler(Some(on_ctrl), 1);
        SetConsoleTitleW(wide("gala: remote session").as_ptr());
    }
    let o = match options() {
        Ok(o) => o,
        Err(e) => {
            log!("remote: {e}");
            log!("{USAGE}");
            return EXIT_USAGE;
        }
    };
    let mut wsa = WsaData {
        version: 0,
        high_version: 0,
        max_sockets: 0,
        max_udp_dg: 0,
        vendor_info: null_mut(),
        description: [0; 257],
        system_status: [0; 129],
    };
    // SAFETY: Winsock's start with our structure.
    if unsafe { WSAStartup(0x0202, &mut wsa) } != 0 {
        log!("remote: Winsock did not start");
        return EXIT_FAILED;
    }
    let name = computer_name();
    log!(
        "remote: allowing a remote session to {name}: UDP port {}, open for {} s, sessions to the RDP server on port {}",
        o.port,
        o.expires,
        o.rdp
    );
    let router = match o.router {
        Some(r) => r,
        None => match default_gateway() {
            Some(g) => (g, portmap::SERVER_PORT),
            None => {
                log!(
                    "remote: your network does not accept incoming connections: this machine has no default gateway (no network?)"
                );
                return EXIT_UNREACHABLE;
            }
        },
    };
    let local = match local_address(router.0) {
        Ok(l) => l,
        Err(why) => {
            log!(
                "remote: your network does not accept incoming connections: no route to the router {} ({why})",
                dotted(router.0)
            );
            return EXIT_UNREACHABLE;
        }
    };
    let udp = match udp_socket(o.port) {
        Ok(s) => s,
        Err(e) => {
            log!("remote: {e}");
            return EXIT_FAILED;
        }
    };
    log!(
        "remote: address: this machine is {} toward its router {}",
        dotted(local),
        dotted(router.0)
    );
    let (public, public_port, mut mapped) = if remote_link::is_public_v4(local) {
        log!("remote: address: {} is public: no mapping needed", dotted(local));
        (local, o.port, None)
    } else {
        // Its own socket: the router's answers must not reach the
        // endpoint's.
        let pm = match udp_socket(0) {
            Ok(s) => s,
            Err(e) => {
                log!("remote: {e}");
                return EXIT_FAILED;
            }
        };
        let nonce = random::<12>();
        match map(pm, router, local, o.port, MAPPING_LIFETIME, nonce) {
            Ok((protocol, m)) => {
                log!(
                    "remote: mapping: made with {}: {}:{} -> {}:{} for {} s",
                    protocol.name(),
                    dotted(m.external),
                    m.external_port,
                    dotted(local),
                    m.internal_port,
                    m.lifetime
                );
                let renew_at = now() + u64::from(m.lifetime.max(2)) * 500;
                let mp = Mapped { protocol, mapping: m, router, local, nonce, renew_at };
                if let Some(why) = portmap::unreachable_reason(m.external) {
                    log!("remote: your network does not accept incoming connections: {why}");
                    mp.remove(pm);
                    return EXIT_UNREACHABLE;
                }
                (m.external, m.external_port, Some((mp, pm)))
            }
            Err(why) => {
                log!("remote: your network does not accept incoming connections: {why}");
                return EXIT_UNREACHABLE;
            }
        }
    };
    let (cert, secret) = match store::certificate(&name) {
        Ok(c) => c,
        Err((e, admin)) => {
            log!("remote: {e}");
            if let Some((m, pm)) = &mapped {
                m.remove(*pm);
            }
            return if admin { EXIT_NEEDS_ADMIN } else { EXIT_FAILED };
        }
    };
    let Some(identity) = Identity::new(cert, &secret) else {
        log!(
            "remote: the certificate in {} does not match its key: delete both to make a new one",
            store::DIR
        );
        return EXIT_FAILED;
    };
    let link = Link {
        address: Address::V4(public),
        port: public_port,
        fingerprint: identity.fingerprint,
        secret: random::<16>(),
    };
    log!(
        "remote: offer: {}:{} certificate {} (the link's secret is fresh, and only in the link)",
        dotted(public),
        public_port,
        link.fingerprint_sdp()
    );
    show_offer(&link, o.expires);
    let mut offer = Offer::new(link, identity, &name, fill_random);
    let expires_at = now() + o.expires * 1000;
    let mut rdp: Option<Socket> = None;
    let mut to_rdp: Vec<u8> = Vec::new();
    let mut why_over = String::new();
    let mut buf = alloc::vec![0u8; 65536];
    while !offer.is_over() {
        let t = now();
        let mut notices = Vec::new();
        if STOP.load(Ordering::Relaxed) {
            notices.extend(offer.withdraw());
        }
        for k in keys() {
            match k {
                'y' | 'n' if offer.is_asking() => notices.extend(offer.owner(k == 'y', t)),
                'x' => notices.extend(offer.withdraw()),
                _ => {}
            }
        }
        if t >= expires_at {
            notices.extend(offer.expire());
        }
        if offer.timeout().is_some_and(|d| d <= t) {
            notices.extend(offer.on_timeout(t));
        }
        // The mapping's renewal.
        if let Some((m, pm)) = &mut mapped
            && t >= m.renew_at
        {
            let req = m.request(MAPPING_LIFETIME);
            let r = ask_router(*pm, m.router, &req, |b| match m.reply(b) {
                portmap::Reply::NotOurs => None,
                other => Some(other),
            });
            match r {
                Some(portmap::Reply::Mapped(n))
                    if n.external_port == m.mapping.external_port
                        && n.external == m.mapping.external =>
                {
                    m.renew_at = now() + u64::from(n.lifetime.max(2)) * 500;
                }
                Some(portmap::Reply::Mapped(n)) => {
                    log!(
                        "remote: mapping: the router moved it to {}:{}: the link no longer reaches this machine",
                        dotted(n.external),
                        n.external_port
                    );
                    notices.extend(offer.withdraw());
                }
                other => {
                    log!("remote: mapping: its renewal failed ({other:?}); retrying in 10 s");
                    m.renew_at = now() + 10_000;
                }
            }
        }
        // Datagrams.
        loop {
            let mut from = SockaddrIn::new([0; 4], 0);
            let mut len = size_of::<SockaddrIn>() as i32;
            // SAFETY: Winsock with our buffer.
            let n = unsafe {
                recvfrom(udp, buf.as_mut_ptr(), buf.len() as i32, 0, &mut from, &mut len)
            };
            if n <= 0 {
                break;
            }
            notices.extend(offer.handle(addr_of(&from), &buf[..n as usize], now()));
        }
        // The RDP server's bytes.
        if let Some(s) = rdp {
            while offer.wants_rdp() {
                // SAFETY: Winsock with our buffer.
                let n = unsafe { recv(s, buf.as_mut_ptr(), 16384, 0) };
                if n > 0 {
                    offer.from_rdp(&buf[..n as usize]);
                    continue;
                }
                // SAFETY: no arguments.
                let e = unsafe { WSAGetLastError() };
                if n == 0 || e != WSAEWOULDBLOCK {
                    notices.extend(offer.rdp_ended(
                        if n == 0 {
                            "the RDP server ended the session"
                        } else {
                            "the RDP server's connection failed"
                        },
                        now(),
                    ));
                }
                break;
            }
        }
        // Act on what the offer says.
        for n in notices {
            match n {
                Notice::Log(l) => log!("{l}"),
                Notice::Code { code, .. } => {
                    let d: String = code.iter().map(|&c| char::from(c)).collect();
                    write_raw(&format!(
                        "\r\n  A remote user wants to connect. Tell them this code:  \x1b[1m{} {}\x1b[0m\r\n\r\n",
                        &d[..3],
                        &d[3..]
                    ));
                }
                Notice::Ask { from } => {
                    write_raw(&format!(
                        "\r\n  The remote user at {from} typed the right code.\r\n  Let them see and control this screen, everything on it? They log on\r\n  with an account of this computer. Press Y to allow, N to refuse.\r\n\r\n"
                    ));
                }
                Notice::Connect => match assist_ticket()
                    .and_then(|line| Ok((line, connect_rdp(o.rdp)?)))
                {
                    Ok((line, s)) => {
                        rdp = Some(s);
                        // The line first, then what the page sent.
                        to_rdp.splice(0..0, line.into_bytes());
                        for m in offer.connected(now()) {
                            if let Notice::Log(l) = m {
                                log!("{l}");
                            }
                        }
                    }
                    Err(e) => {
                        for m in offer
                            .rdp_ended(&format!("the RDP server could not be reached: {e}"), now())
                        {
                            if let Notice::Over(w) = m {
                                why_over = w;
                            }
                        }
                    }
                },
                Notice::ToRdp(d) => to_rdp.extend_from_slice(&d),
                Notice::Over(w) => why_over = w,
            }
        }
        // To the RDP server.
        if let Some(s) = rdp {
            while !to_rdp.is_empty() {
                // SAFETY: Winsock with our buffer.
                let n = unsafe { send(s, to_rdp.as_ptr(), to_rdp.len().min(65536) as i32, 0) };
                if n <= 0 {
                    break;
                }
                to_rdp.drain(..n as usize);
            }
        }
        // Out.
        for (to, d) in offer.transmit(now()) {
            if let Addr::V4(ip, port) = to {
                let a = SockaddrIn::new(ip, port);
                // SAFETY: Winsock with our buffer and address.
                unsafe {
                    sendto(udp, d.as_ptr(), d.len() as i32, 0, &a, size_of::<SockaddrIn>() as i32)
                };
            }
        }
        if offer.is_over() {
            break;
        }
        // Wait: a datagram, the RDP server, a timer, the next tick.
        let t = now();
        let mut wait = TICK_MS;
        if let Some(d) = offer.timeout() {
            wait = wait.min(d.saturating_sub(t));
        }
        let mut fds = [
            PollFd { fd: udp, events: POLLRDNORM, revents: 0 },
            PollFd { fd: rdp.unwrap_or(INVALID_SOCKET), events: POLLRDNORM, revents: 0 },
        ];
        let count = if rdp.is_some() && offer.wants_rdp() { 2 } else { 1 };
        if wait > 0 {
            // SAFETY: Winsock with our descriptors.
            unsafe { WSAPoll(fds.as_mut_ptr(), count, wait as i32) };
        }
    }
    // The end: the last datagrams (a DENIED, an ABORT), the RDP
    // connection, the mapping, the port.
    for (to, d) in offer.transmit(now()) {
        if let Addr::V4(ip, port) = to {
            let a = SockaddrIn::new(ip, port);
            // SAFETY: Winsock with our buffer and address.
            unsafe {
                sendto(udp, d.as_ptr(), d.len() as i32, 0, &a, size_of::<SockaddrIn>() as i32)
            };
        }
    }
    if let Some(s) = rdp {
        // SAFETY: our socket.
        unsafe { closesocket(s) };
    }
    if let Some(stats) = offer.stats() {
        log!(
            "remote: sctp: {} packets in, {} out, {} retransmitted, {} with bad checksums",
            stats.packets_in,
            stats.packets_out,
            stats.retransmits,
            stats.bad_checksums
        );
    }
    log!("remote: offer over: {why_over}");
    if let Some((m, pm)) = &mapped {
        m.remove(*pm);
    }
    // SAFETY: our socket.
    unsafe { closesocket(udp) };
    log!("remote: UDP port {} closed", o.port);
    write_raw("\r\n  The remote session offer is over.\r\n");
    EXIT_OK
}
