//! rdpsrv.exe, gala's RDP server (ROADMAP RS step B3b; ARCHITECTURE
//! "The RDP server"): a session-0 service on TCP 3389 that shows a
//! user's session to an unchanged RDP client (mstsc, Windows App,
//! FreeRDP). One thread, asleep until a socket's network event
//! (WSAEventSelect) or a shown session's damage (the event GalaSession's
//! SESSION_DAMAGE sets) wakes it, its sockets non-blocking:
//!
//! 1. X.224: the client's protocols; network level authentication
//!    (CredSSP) is required, as Windows requires it by default: a client
//!    offering only TLS gets RDP_NEG_FAILURE HYBRID_REQUIRED_BY_SERVER,
//!    one with no negotiation request (Standard RDP Security) is dropped.
//! 2. TLS through Schannel with the server's certificate (`store`).
//! 3. CredSSP (`nla`): NTLM (its own tokens, or inside SPNEGO through
//!    Negotiate: mstsc) against gala's accounts, the client's
//!    password delegated, then LogonUserW: the token the session runs
//!    under. HYBRID_EX clients hear the result (Early User Authorization
//!    Result PDU).
//! 4. The rest of the connection sequence and the active session: the
//!    library's `Connection`. When it is active the user's session is
//!    found (a reconnect) or made (`session::start` of the RDP-Tcp
//!    WinStation's InitialProgram) and shown by a Remote presenter at
//!    the client's size; when the desktop changes, the presenter's
//!    damage is read and sent as bitmaps (compressed where the client
//!    takes them: `rdpsrv::bitmap`), at most once a frame period
//!    (33 ms), and the client's input goes to the session's desktop.
//!
//! A connection galaremote bridges for remote assistance (`gala remote
//! allow`, the owner's Y: `rdpsrv::assist`'s ticket and line before the
//! X.224 request) shows the owner's console session instead, as it is on
//! the machine's screen and at its size, through GalaSession's
//! SESSION_ASSIST; the owner's End on the screen's banner ends it.
//!
//! Its log (`rdpsrv:` the service, `rdp:` each connection) goes to
//! standard output and %ProgramData%\gala\rdp\rdpsrv.log; keys typed are
//! never logged, only counted.

mod ffi;
mod nla;
mod session;
mod store;
mod tls;

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;
use core::ptr::null_mut;

use rdpsrv::connection::{Connection, Event};
use rdpsrv::input::{Button, Event as Input};
use rdpsrv::{assist, credssp, share, x224};

use ffi::*;

/// A frame period: the damage is read at most this often (a desktop
/// that changes all the time is sent at about 30 frames a second).
const FRAME_MS: i32 = 33;
/// The longest the loop sleeps with nothing to wake it: the sessions
/// whose program ended are looked for this often (`kept`).
const HOUSEKEEPING_MS: u64 = 1000;
/// A connection that has not shown a desktop by then is ended.
const CONNECT_LIMIT_MS: u64 = 60_000;
/// Output waiting to be sent above which no new frame is read (a slow
/// client gets fewer frames, each newer).
const OUTPUT_HIGH: usize = 2 << 20;
const MAX_CONNECTIONS: usize = 16;
/// STATUS_ACCOUNT_RESTRICTION: a blank password over the network.
const STATUS_ACCOUNT_RESTRICTION: u32 = 0xc000_006e;
/// The Early User Authorization Result PDU's values ([MS-RDPBCGR]
/// 2.2.10.2).
const AUTHZ_SUCCESS: u32 = 0;
const AUTHZ_ACCESS_DENIED: u32 = 5;

const WINSTATION: &str =
    "SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp";
const TERMINAL_SERVER: &str = "SYSTEM\\CurrentControlSet\\Control\\Terminal Server";
const DEFAULT_PROGRAM: &str = "C:\\Windows\\explorer.exe";

static mut LOG_FILE: Handle = null_mut();

/// A NUL-terminated UTF-16 copy of `s`.
pub fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(core::iter::once(0)).collect()
}

pub fn write_log(args: core::fmt::Arguments) {
    let mut line = String::new();
    let _ = line.write_fmt(args);
    line.push('\n');
    // SAFETY: kernel32 with our buffer; LOG_FILE is set once, before the
    // connections, on this one thread.
    unsafe {
        let mut written = 0;
        let out = GetStdHandle(-11i32 as u32);
        if !out.is_null() && out != INVALID_HANDLE {
            WriteFile(out, line.as_ptr(), line.len() as u32, &mut written, null_mut());
        }
        let file = LOG_FILE;
        if !file.is_null() {
            WriteFile(file, line.as_ptr(), line.len() as u32, &mut written, null_mut());
        }
    }
}

macro_rules! log {
    ($($a:tt)*) => { $crate::service::write_log(format_args!($($a)*)) };
}
pub(crate) use log;

fn now() -> u64 {
    // SAFETY: no arguments.
    unsafe { GetTickCount64() }
}

/// `part` of `whole` in percent (100 for nothing).
fn percent(part: u64, whole: u64) -> u64 {
    (part * 100).checked_div(whole).unwrap_or(100)
}

/// Has `s` set `event` on `events` (WSAEventSelect), logging a refusal.
fn select(s: Socket, event: Handle, events: i32, what: &str) {
    // SAFETY: our socket and event.
    if unsafe { WSAEventSelect(s, event, events) } != 0 {
        // SAFETY: no arguments.
        let e = unsafe { WSAGetLastError() };
        log!("rdpsrv: WSAEventSelect on {what} failed: {e} (its events will not wake the server)");
    }
}

fn open_key(path: &str) -> Option<usize> {
    let mut key = 0;
    // SAFETY: advapi32 with our name and output.
    let r =
        unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, wide(path).as_ptr(), 0, KEY_READ, &mut key) };
    (r == 0).then_some(key)
}

fn reg_dword(path: &str, name: &str) -> Option<u32> {
    let key = open_key(path)?;
    let (mut kind, mut v, mut n) = (0u32, 0u32, 4u32);
    // SAFETY: a DWORD's buffer.
    let r = unsafe {
        RegQueryValueExW(
            key,
            wide(name).as_ptr(),
            null_mut(),
            &mut kind,
            (&raw mut v).cast(),
            &mut n,
        )
    };
    // SAFETY: our key.
    unsafe { RegCloseKey(key) };
    (r == 0 && kind == REG_DWORD).then_some(v)
}

fn reg_string(path: &str, name: &str) -> Option<String> {
    let key = open_key(path)?;
    let mut buf = [0u16; 520];
    let (mut kind, mut n) = (0u32, 2 * buf.len() as u32 - 2);
    // SAFETY: our buffer, one unit kept for the NUL.
    let r = unsafe {
        RegQueryValueExW(
            key,
            wide(name).as_ptr(),
            null_mut(),
            &mut kind,
            buf.as_mut_ptr().cast(),
            &mut n,
        )
    };
    // SAFETY: our key.
    unsafe { RegCloseKey(key) };
    if r != 0 || (kind != REG_SZ && kind != REG_EXPAND_SZ) {
        return None;
    }
    let units = &buf[..n as usize / 2];
    let end = units.iter().position(|&c| c == 0).unwrap_or(units.len());
    let s = String::from_utf16_lossy(&units[..end]);
    (!s.is_empty()).then_some(s)
}

fn protocols(p: u32) -> String {
    let mut s = String::new();
    for (bit, name) in [
        (x224::PROTOCOL_SSL, "SSL"),
        (x224::PROTOCOL_HYBRID, "HYBRID"),
        (x224::PROTOCOL_RDSTLS, "RDSTLS"),
        (x224::PROTOCOL_HYBRID_EX, "HYBRID_EX"),
    ] {
        if p & bit != 0 {
            if !s.is_empty() {
                s.push('|');
            }
            s.push_str(name);
        }
    }
    if s.is_empty() { String::from("RDP (Standard RDP Security only)") } else { s }
}

fn tls_version(p: u32) -> &'static str {
    match p {
        SP_PROT_TLS1_3_SERVER => "TLS 1.3",
        SP_PROT_TLS1_2_SERVER => "TLS 1.2",
        _ => "TLS",
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Phase {
    X224,
    Tls,
    Nla,
    Rdp,
    /// Flushing what is left, then closing.
    Closing,
}

/// The session a user has here.
struct Kept {
    user: String,
    session: u32,
    process: Handle,
}

struct Conn {
    id: u32,
    sock: Socket,
    peer: String,
    phase: Phase,
    raw: Vec<u8>,
    plain: Vec<u8>,
    out: Vec<u8>,
    tls: tls::Tls,
    nla: Option<nla::Nla>,
    rdp: Option<Connection>,
    requested: u32,
    selected: u32,
    started: u64,
    user: String,
    token: Handle,
    session: Option<u32>,
    /// Waiting for the session to take the Remote presenter (since).
    attaching: Option<u64>,
    shown: bool,
    suppressed: bool,
    buttons: u32,
    wheel: i32,
    inputs: u64,
    frames: u64,
    bytes: u64,
    /// The bitmap data of the frames: uncompressed, and as sent.
    bitmap_raw: u64,
    bitmap_sent: u64,
    /// FD_WRITE is selected (while output waits).
    write_selected: bool,
    /// The server's wakes when the connection began (`Server::wakes`).
    wakes: Wakes,
    noted: u32,
    why: String,
    /// When the first frame was queued, until it is on the wire.
    first_frame: Option<u64>,
    /// Remote assistance (`rdpsrv::assist`): the console session the
    /// owner lets the helper see and control.
    assist: Option<u32>,
}

/// What was noted once for a connection (bits of `Conn::noted`).
const NOTED_UNICODE: u32 = 1;
const NOTED_BUTTON: u32 = 2;
const NOTED_INPUT_FAIL: u32 = 4;
const NOTED_FIRST_INPUT: u32 = 8;
const NOTED_HWHEEL: u32 = 16;
const NOTED_SIZE: u32 = 32;

impl Conn {
    fn close(&mut self, why: &str, error_info: Option<u32>) {
        if self.phase == Phase::Closing {
            return;
        }
        if let Some(rdp) = self.rdp.as_mut() {
            rdp.close(error_info);
            let bytes = rdp.take_output();
            let _ = self.tls.encrypt(&bytes, &mut self.out);
        }
        self.why = String::from(why);
        self.phase = Phase::Closing;
    }

    fn send_tls(&mut self, data: &[u8]) {
        if let Err(e) = self.tls.encrypt(data, &mut self.out) {
            log!("rdp: connection {}: TLS EncryptMessage failed: 0x{e:08x}", self.id);
            self.close("TLS failed", None);
        }
    }

    fn flush_rdp(&mut self) {
        if let Some(rdp) = self.rdp.as_mut() {
            let bytes = rdp.take_output();
            if !bytes.is_empty() {
                self.bytes += bytes.len() as u64;
                self.send_tls(&bytes);
            }
        }
    }
}

struct Server {
    cred: tls::Credential,
    server_key: Vec<u8>,
    program: String,
    conns: Vec<Conn>,
    kept: Vec<Kept>,
    next_id: u32,
    pixels: Vec<u32>,
    /// The sockets' event (WSAEventSelect) and the sessions' damage
    /// event (SESSION_DAMAGE), both auto-reset.
    net: Handle,
    damage: Handle,
    /// A shown session may have damage not read yet: the next frame
    /// period reads it (a session just shown, one whose client's output
    /// was backed up).
    dirty: bool,
    /// Why the loop woke, so far.
    wakes: Wakes,
}

/// What woke the server's loop: a session's damage, a socket, the time
/// (a frame period, a session being attached, a time limit, the
/// housekeeping second).
#[derive(Clone, Copy, Default)]
struct Wakes {
    damage: u64,
    net: u64,
    time: u64,
}

impl Server {
    /// galaremote's line before the X.224 request (remote assistance):
    /// false while more is needed or when the connection is refused.
    fn assist_line(c: &mut Conn) -> bool {
        let (n, secret) = match assist::start(&c.raw) {
            assist::Start::Rdp => return true,
            assist::Start::More => return false,
            assist::Start::Line(n, secret) => (n, secret),
            assist::Start::Bad => {
                log!("rdp: connection {} refused: a malformed remote assistance line", c.id);
                c.close("bad assistance line", None);
                return false;
            }
        };
        c.raw.drain(..n);
        if !c.peer.starts_with("127.0.0.1:") {
            log!(
                "rdp: connection {} from {} refused: remote assistance is asked for by galaremote on this machine only",
                c.id,
                c.peer
            );
            c.close("assistance from afar", None);
            return false;
        }
        let ticket = store::take(assist::TICKET);
        match ticket.as_deref().and_then(assist::parse_ticket) {
            Some((kept, session)) if assist::same(&kept, &secret) => {
                log!(
                    "rdp: connection {}: remote assistance of session {session} (galaremote's ticket, written when the owner allowed it; used up)",
                    c.id
                );
                c.assist = Some(session);
                true
            }
            other => {
                log!(
                    "rdp: connection {} refused: its remote assistance line matches no ticket ({})",
                    c.id,
                    match (ticket.is_some(), other) {
                        (false, _) =>
                            "none was written: only galaremote, run by an administrator, writes one",
                        (true, None) => "the ticket is not one",
                        (true, Some(_)) => "another secret",
                    }
                );
                c.close("no ticket", None);
                false
            }
        }
    }

    fn x224(&mut self, i: usize) {
        let c = &mut self.conns[i];
        if c.assist.is_none() && !Self::assist_line(c) {
            return;
        }
        let n = match x224::pdu_length(&c.raw) {
            Ok(Some(n)) if c.raw.len() >= n => n,
            Ok(_) => return,
            Err(e) => {
                log!("rdp: connection {} refused: not an RDP connection request ({})", c.id, e.0);
                return c.close("not RDP", None);
            }
        };
        let pdu: Vec<u8> = c.raw.drain(..n).collect();
        let req = match x224::parse_connection_request(&pdu) {
            Ok(r) => r,
            Err(e) => {
                log!("rdp: connection {} refused: bad X.224 connection request ({})", c.id, e.0);
                return c.close("bad X.224", None);
            }
        };
        let cookie = req
            .cookie
            .as_deref()
            .map(|b| String::from_utf8_lossy(b).into_owned())
            .unwrap_or_default();
        let requested = req.requested.unwrap_or(0);
        log!(
            "rdp: connection {} from {}: X.224 request{}{}, protocols {}",
            c.id,
            c.peer,
            if cookie.is_empty() { "" } else { ", cookie " },
            cookie.trim_end(),
            if req.requested.is_some() {
                protocols(requested)
            } else {
                String::from("none (no negotiation request)")
            }
        );
        match x224::decide(req.requested, true) {
            x224::Decision::Select(p) => {
                c.out.extend_from_slice(&x224::connection_confirm(p));
                c.requested = requested;
                c.selected = p;
                c.phase = Phase::Tls;
                log!(
                    "rdp: connection {}: selected {} (network level authentication)",
                    c.id,
                    protocols(p)
                );
                // The TLS ClientHello may be behind it already.
                self.tls_step(i);
            }
            x224::Decision::Refuse(code) => {
                log!(
                    "rdp: connection {} refused: the client offers {} without network level authentication; \
                     answered HYBRID_REQUIRED_BY_SERVER, as Windows' default (NLA required)",
                    c.id,
                    protocols(requested)
                );
                c.out.extend_from_slice(&x224::connection_failure(code));
                c.close("NLA required", None);
            }
            x224::Decision::Drop => {
                log!(
                    "rdp: connection {} refused: no negotiation request (Standard RDP Security only); \
                     dropped, as a server requiring NLA does ([MS-RDPBCGR] 3.3.5.3.1)",
                    c.id
                );
                c.close("Standard RDP Security", None);
            }
        }
    }

    fn tls_step(&mut self, i: usize) {
        let c = &mut self.conns[i];
        match c.tls.handshake(&mut self.cred, &mut c.raw, &mut c.out) {
            Ok(tls::Step::More) => {}
            Ok(tls::Step::Done) => {
                log!(
                    "rdp: connection {}: {} up (+{} ms)",
                    c.id,
                    tls_version(c.tls.protocol),
                    now() - c.started
                );
                c.nla = Some(nla::Nla::new(self.server_key.clone()));
                c.phase = Phase::Nla;
                self.nla_step(i);
            }
            Err(e) => {
                log!("rdp: connection {} refused: TLS handshake failed: 0x{e:08x}", c.id);
                c.close("TLS handshake failed", None);
            }
        }
    }

    fn decrypt(c: &mut Conn) -> bool {
        if let Err(e) = c.tls.decrypt(&mut c.raw, &mut c.plain) {
            log!("rdp: connection {}: TLS DecryptMessage failed: 0x{e:08x}", c.id);
            c.close("TLS failed", None);
            return false;
        }
        if c.tls.closed {
            log!("rdp: connection {}: the client closed TLS", c.id);
            c.close("the client closed TLS", None);
            return false;
        }
        true
    }

    fn nla_step(&mut self, i: usize) {
        if !Self::decrypt(&mut self.conns[i]) {
            return;
        }
        loop {
            let c = &mut self.conns[i];
            if c.phase != Phase::Nla {
                return;
            }
            let n = match credssp::request_length(&c.plain) {
                Ok(Some(n)) if c.plain.len() >= n => n,
                Ok(_) => return,
                Err(e) => {
                    log!("rdp: connection {} refused: NLA: not a TSRequest ({})", c.id, e.0);
                    return c.close("bad CredSSP", None);
                }
            };
            let der: Vec<u8> = c.plain.drain(..n).collect();
            let req = match credssp::parse_request(&der) {
                Ok(r) => r,
                Err(e) => {
                    log!("rdp: connection {} refused: NLA: bad TSRequest ({})", c.id, e.0);
                    return c.close("bad CredSSP", None);
                }
            };
            let Some(nla) = c.nla.as_mut() else { return };
            let outcome = nla.receive(req);
            if let Some(note) = nla.take_note() {
                log!("rdp: connection {}: {note}", c.id);
            }
            match outcome {
                nla::Outcome::Reply(bytes) => c.send_tls(&bytes),
                nla::Outcome::Refused(why, status, reply) => {
                    log!(
                        "rdp: connection {} refused: NLA: {why} (0x{status:08x}); nothing was shown",
                        c.id
                    );
                    if let Some(r) = reply {
                        c.send_tls(&r);
                    }
                    c.close("NLA refused", None);
                }
                nla::Outcome::Authenticated(identity, creds) => self.logon(i, identity, creds),
            }
        }
    }

    fn early_result(c: &mut Conn, result: u32) {
        if c.selected == x224::PROTOCOL_HYBRID_EX {
            c.send_tls(&result.to_le_bytes());
        }
    }

    fn logon(&mut self, i: usize, identity: String, creds: credssp::PasswordCreds) {
        let c = &mut self.conns[i];
        let version = c.nla.as_ref().map_or(0, |n| n.version());
        let package = c.nla.as_ref().map_or("NTLM", |n| n.package());
        c.nla = None;
        let user = String::from_utf16_lossy(&creds.user);
        let domain = String::from_utf16_lossy(&creds.domain);
        // The NTLM identity is DOMAIN\user: the delegated user must be it.
        let ntlm_user = identity.rsplit('\\').next().unwrap_or("");
        let refuse = |c: &mut Conn, why: &str, status: u32| {
            log!(
                "rdp: connection {} refused: logon of {}: {why} (0x{status:08x}); nothing was shown",
                c.id,
                if user.is_empty() { "(no user)" } else { user.as_str() }
            );
            Self::early_result(c, AUTHZ_ACCESS_DENIED);
            c.close("logon refused", None);
        };
        if !ntlm_user.eq_ignore_ascii_case(&user) {
            return refuse(
                c,
                "the delegated user is not the one NTLM authenticated",
                nla::STATUS_LOGON_FAILURE,
            );
        }
        if creds.password.is_empty() {
            // Windows' LimitBlankPasswordUse (on by default): an account
            // with a blank password logs on at the console only.
            return refuse(
                c,
                "a blank password logs on at the console only (Windows' LimitBlankPasswordUse); \
                 give the account a password",
                STATUS_ACCOUNT_RESTRICTION,
            );
        }
        let mut token = null_mut();
        let (wu, wd) = (wide(&user), wide(if domain.is_empty() { "." } else { &domain }));
        let mut password: Vec<u16> = creds.password.clone();
        password.push(0);
        // SAFETY: advapi32 with our strings and output.
        let ok = unsafe {
            LogonUserW(
                wu.as_ptr(),
                wd.as_ptr(),
                password.as_ptr(),
                LOGON32_LOGON_INTERACTIVE,
                0,
                &mut token,
            )
        };
        // SAFETY: an error code, read at once.
        let error = unsafe { GetLastError() };
        for u in password.iter_mut() {
            // SAFETY: a valid element; volatile so the clearing stays.
            unsafe { core::ptr::write_volatile(u, 0) };
        }
        if ok == 0 {
            return refuse(c, "LogonUserW refused it", error);
        }
        log!(
            "rdp: connection {}: NLA ok: {identity} (CredSSP version {version}, {package}); logged on interactively \
             (+{} ms)",
            c.id,
            now() - c.started
        );
        let mut rdp = Connection::new(c.requested, c.selected);
        if let Some(s) = c.assist {
            // The helper sees the console's screen as it is: its size.
            match session::query(s) {
                Ok(q) if q[0] == session::PRESENTER_CONSOLE as u32 && q[2] > 0 => {
                    log!(
                        "rdp: connection {}: {user} will see and control session {s}, the console's ({}x{}), \
                         as its owner allowed",
                        c.id,
                        q[2],
                        q[3]
                    );
                    rdp.fix_desktop(q[2] as u16, q[3] as u16);
                }
                other => {
                    // SAFETY: our token.
                    unsafe { CloseHandle(token) };
                    log!(
                        "rdp: connection {} refused: session {s} is not on the console ({other:?}): no screen to share",
                        c.id
                    );
                    Self::early_result(c, AUTHZ_ACCESS_DENIED);
                    return c.close("not on the console", None);
                }
            }
        }
        Self::early_result(c, AUTHZ_SUCCESS);
        c.user = user;
        c.token = token;
        c.rdp = Some(rdp);
        c.phase = Phase::Rdp;
        self.rdp_step(i);
    }

    fn rdp_step(&mut self, i: usize) {
        if !Self::decrypt(&mut self.conns[i]) {
            return;
        }
        loop {
            let c = &mut self.conns[i];
            if c.phase != Phase::Rdp {
                return;
            }
            let n = match x224::pdu_length(&c.plain) {
                Ok(Some(n)) if c.plain.len() >= n => n,
                Ok(_) => return,
                Err(e) => {
                    log!("rdp: connection {}: not an RDP PDU ({}); ended", c.id, e.0);
                    return c.close("bad PDU", None);
                }
            };
            let pdu: Vec<u8> = c.plain.drain(..n).collect();
            let Some(rdp) = c.rdp.as_mut() else { return };
            let event = match rdp.receive(&pdu) {
                Ok(e) => e,
                Err(e) => {
                    log!("rdp: connection {}: protocol error: {}; ended", c.id, e.0);
                    c.flush_rdp();
                    return c.close("protocol error", None);
                }
            };
            c.flush_rdp();
            if let Some(e) = event {
                self.event(i, e);
            }
        }
    }

    fn event(&mut self, i: usize, e: Event) {
        let c = &mut self.conns[i];
        match e {
            Event::Connected(d) => log!(
                "rdp: connection {}: client \"{}\" (build {}, RDP version 0x{:x}): {}x{} at {} bpp, keyboard layout \
                 0x{:x}, {} static channels asked (none served)",
                c.id,
                String::from_utf16_lossy(&d.name),
                d.build,
                d.version,
                d.width,
                d.height,
                d.bpp,
                d.keyboard_layout,
                d.channels.len()
            ),
            Event::ClientInfo(info) => log!(
                "rdp: connection {}: Client Info: user \"{}\", flags 0x{:x}",
                c.id,
                String::from_utf16_lossy(&info.user),
                info.flags
            ),
            Event::Capabilities(caps) => {
                let (w, h, bpp) = c.rdp.as_ref().map_or((0, 0, 0), |r| r.desktop());
                let compression = c.rdp.as_ref().map(|r| r.compression());
                let bitmaps = match compression.and_then(|k| k.name(bpp).map(|n| (k, n))) {
                    Some((rdpsrv::bitmap::Compression::Compressed { header }, name)) => {
                        alloc::format!(
                            "{name} bitmaps (where smaller than uncompressed; {})",
                            if header { "with TS_CD_HEADER" } else { "no TS_CD_HEADER" }
                        )
                    }
                    _ => String::from("uncompressed bitmaps (the client takes no compressed ones)"),
                };
                log!(
                    "rdp: connection {}: capabilities: {}x{} at {bpp} bpp, {bitmaps}, {} output, \
                     input flags 0x{:x}, {} sets confirmed",
                    c.id,
                    w,
                    h,
                    if caps.fastpath_output { "fast-path" } else { "slow-path" },
                    caps.input_flags,
                    caps.count
                );
            }
            Event::Active => self.activate(i),
            Event::Input(events) => self.input(i, &events),
            Event::Refresh(areas) => {
                for a in areas {
                    self.send_area(
                        i,
                        (u32::from(a.x), u32::from(a.y), u32::from(a.w), u32::from(a.h)),
                    );
                }
            }
            Event::Output(on) => {
                c.suppressed = !on;
                log!(
                    "rdp: connection {}: the client {} updates",
                    c.id,
                    if on { "wants" } else { "suspends" }
                );
                if on && let Some((w, h, _)) = c.rdp.as_ref().map(|r| r.desktop()) {
                    self.send_area(i, (0, 0, u32::from(w), u32::from(h)));
                }
            }
            Event::Disconnected(reason) => {
                log!("rdp: connection {}: the client disconnected (reason {reason})", c.id);
                c.close("the client disconnected", None);
            }
        }
    }

    /// Remote assistance begins: the console session's frame is the
    /// helper's (SESSION_ASSIST), its banner on the owner's screen.
    fn begin_assist(&mut self, i: usize, s: u32) {
        self.close_token(i);
        let c = &mut self.conns[i];
        log!(
            "rdp: connection {}: active (+{} ms); remote assistance of session {s} begins",
            c.id,
            now() - c.started
        );
        let st = session::assist(s, true, &c.user);
        if st != 0 {
            log!(
                "rdp: connection {} refused: remote assistance of session {s} did not begin: 0x{st:08x}{}",
                c.id,
                match st {
                    0x8000_0011 => " (someone else is helping already)",
                    0xc000_0184 => " (the console no longer shows it)",
                    _ => "",
                }
            );
            return c.close("no assistance", Some(share::ERRINFO_SERVER_DENIED_CONNECTION));
        }
        c.session = Some(s);
        c.shown = true;
        self.dirty = true;
        log!(
            "rdp: connection {}: remote assistance: {} sees and controls session {s}, the console's; its banner on the \
             screen says so (+{} ms)",
            c.id,
            c.user,
            now() - c.started
        );
    }

    fn activate(&mut self, i: usize) {
        if let Some(s) = self.conns[i].assist {
            return self.begin_assist(i, s);
        }
        let user = self.conns[i].user.to_ascii_lowercase();
        let id = self.conns[i].id;
        // The user's session, if it is still there.
        if let Some(k) = self.kept.iter().position(|k| k.user == user) {
            let s = self.kept[k].session;
            if session::query(s).is_ok() {
                // Another connection showing it loses it, as on Windows.
                for other in self.conns.iter_mut().filter(|o| o.id != id && o.session == Some(s)) {
                    log!(
                        "rdp: connection {}: session {s} goes to connection {id} (the same user connected again)",
                        other.id
                    );
                    other.session = None;
                    other.close(
                        "another connection took the session",
                        Some(share::ERRINFO_DISCONNECTED_BY_OTHERCONNECTION),
                    );
                }
                let c = &mut self.conns[i];
                log!("rdp: connection {id}: reconnected to {}'s session {s}", c.user);
                c.session = Some(s);
                c.attaching = Some(now());
                self.close_token(i);
                return self.attach(i);
            }
            log!("rdp: connection {id}: {}'s session {s} has ended; a new one", self.conns[i].user);
            // SAFETY: our process handle.
            unsafe { CloseHandle(self.kept[k].process) };
            self.kept.remove(k);
        }
        let Some(s) = session::free_id() else {
            log!("rdp: connection {id} refused: no free session id");
            return self.conns[i]
                .close("no session id", Some(share::ERRINFO_SERVER_DENIED_CONNECTION));
        };
        let c = &mut self.conns[i];
        match session::start(c.token, s, &self.program) {
            Ok(process) => {
                log!(
                    "rdp: connection {id}: session {s} made for {}: {} started",
                    c.user,
                    self.program
                );
                self.kept.push(Kept { user, session: s, process });
                c.session = Some(s);
                c.attaching = Some(now());
                self.close_token(i);
                self.attach(i);
            }
            Err((what, e)) => {
                log!(
                    "rdp: connection {id} refused: the session's program did not start: {what}: {e}"
                );
                self.close_token(i);
                self.conns[i].close("no session", Some(share::ERRINFO_SERVER_DENIED_CONNECTION));
            }
        }
    }

    fn close_token(&mut self, i: usize) {
        let c = &mut self.conns[i];
        if !c.token.is_null() {
            // SAFETY: our token.
            unsafe { CloseHandle(c.token) };
            c.token = null_mut();
        }
    }

    /// Has the session take the Remote presenter (a session just made may
    /// not be there yet: tried each frame period for 10 s).
    fn attach(&mut self, i: usize) {
        let c = &mut self.conns[i];
        let (Some(s), Some(since), Some(rdp)) = (c.session, c.attaching, c.rdp.as_ref()) else {
            return;
        };
        let (w, h, _) = rdp.desktop();
        let st = session::present(s, session::PRESENTER_REMOTE, w, h);
        if st == 0 {
            c.attaching = None;
            c.shown = true;
            self.dirty = true;
            log!(
                "rdp: connection {}: session {s} shown by a remote presenter at {w}x{h} (+{} ms)",
                c.id,
                now() - c.started
            );
            return;
        }
        if st == 0xc000_00bb {
            log!(
                "rdp: connection {} refused: this machine shows no desktops (the server profile, or no screen and no \
                 presenter=; boot with presenter=none for a headless one): 0x{st:08x}",
                c.id
            );
            return c.close("desktops are bare", Some(share::ERRINFO_SERVER_DENIED_CONNECTION));
        }
        if now() - since > 10_000 {
            log!(
                "rdp: connection {}: session {s} did not take the remote presenter: 0x{st:08x}",
                c.id
            );
            c.close("no presenter", Some(share::ERRINFO_SERVER_DENIED_CONNECTION));
        }
    }

    fn send_area(&mut self, i: usize, area: (u32, u32, u32, u32)) {
        let c = &mut self.conns[i];
        let (Some(s), true, Some(rdp)) = (c.session, c.shown, c.rdp.as_mut()) else { return };
        let (w, h, _) = rdp.desktop();
        let (x, y) = (area.0.min(u32::from(w)), area.1.min(u32::from(h)));
        let area = (x, y, area.2.min(u32::from(w) - x), area.3.min(u32::from(h) - y));
        if area.2 == 0 || area.3 == 0 {
            return;
        }
        let st = session::frame(s, area, &mut self.pixels);
        if st != 0 {
            log!("rdp: connection {}: reading session {s}'s frame failed: 0x{st:08x}", c.id);
            return;
        }
        let sent = rdp.send_area(area.0, area.1, area.2, area.3, &self.pixels);
        let before = c.bytes;
        c.flush_rdp();
        c.frames += 1;
        c.bitmap_raw += sent.raw as u64;
        c.bitmap_sent += sent.sent as u64;
        if c.frames == 1 {
            log!(
                "rdp: connection {}: first frame sent: ({}, {}) {}x{}, {} bytes of bitmap updates ({} of bitmap data, \
                 {} uncompressed: {}%) (+{} ms)",
                c.id,
                area.0,
                area.1,
                area.2,
                area.3,
                c.bytes - before,
                sent.sent,
                sent.raw,
                percent(sent.sent as u64, sent.raw as u64),
                now() - c.started
            );
            c.first_frame = Some(now());
        }
    }

    /// The frame period's work: the damage of each shown session sent
    /// (`dirty` again when a client's output held one back).
    fn frames(&mut self) {
        self.dirty = false;
        for i in 0..self.conns.len() {
            let c = &mut self.conns[i];
            if c.phase != Phase::Rdp {
                continue;
            }
            if c.attaching.is_some() {
                self.attach(i);
                continue;
            }
            let c = &mut self.conns[i];
            let Some(s) = c.session else { continue };
            if !c.shown || c.suppressed {
                continue;
            }
            if c.out.len() > OUTPUT_HIGH {
                // Read when the output drains (its FD_WRITE wakes the
                // loop).
                self.dirty = true;
                continue;
            }
            match session::damage(s, self.damage) {
                Ok(d) => {
                    let (w, h, _) = c.rdp.as_ref().map_or((0, 0, 0), |r| r.desktop());
                    if d.size != (u32::from(w), u32::from(h)) && c.noted & NOTED_SIZE == 0 {
                        c.noted |= NOTED_SIZE;
                        log!(
                            "rdp: connection {}: session {s}'s frame is {}x{}, the client's desktop {w}x{h}: \
                             only their common part is sent",
                            c.id,
                            d.size.0,
                            d.size.1
                        );
                    }
                    if let Some(area) = d.area {
                        self.send_area(i, area);
                    }
                }
                Err(st) if c.assist.is_some() => {
                    log!(
                        "rdp: connection {}: the remote assistance of session {s} ended on this machine (the owner's \
                         End, or the console left the session: 0x{st:08x}); ended",
                        c.id
                    );
                    c.shown = false;
                    c.close(
                        "the owner ended the assistance",
                        Some(share::ERRINFO_DISCONNECTED_BY_OTHERCONNECTION),
                    );
                }
                Err(st) => {
                    log!(
                        "rdp: connection {}: session {s} is no longer shown by its remote presenter (0x{st:08x}); ended",
                        c.id
                    );
                    c.shown = false;
                    c.close(
                        "the presenter went",
                        Some(share::ERRINFO_DISCONNECTED_BY_OTHERCONNECTION),
                    );
                }
            }
        }
    }

    fn input(&mut self, i: usize, events: &[Input]) {
        let c = &mut self.conns[i];
        let Some(s) = c.session.filter(|_| c.shown) else { return };
        for e in events {
            let record = match *e {
                Input::Key { scan, extended, down } => {
                    Some([1, 0, u32::from(scan), u32::from(extended) | u32::from(!down) << 1])
                }
                Input::Pointer { x, y, button } => {
                    match button {
                        Some((Button::Left, d)) => c.buttons = (c.buttons & !1) | u32::from(d),
                        Some((Button::Right, d)) => {
                            c.buttons = (c.buttons & !2) | u32::from(d) << 1
                        }
                        Some((b, _)) if c.noted & NOTED_BUTTON == 0 => {
                            c.noted |= NOTED_BUTTON;
                            log!(
                                "rdp: connection {}: the {b:?} button is not taken yet (ignored)",
                                c.id
                            );
                        }
                        Some(_) | None => {}
                    }
                    Some([0, u32::from(x), u32::from(y), c.buttons])
                }
                Input::Wheel { x, y, delta } => {
                    let _ = session::input(s, [0, u32::from(x), u32::from(y), c.buttons]);
                    c.wheel += i32::from(delta);
                    let notches = c.wheel / 120;
                    c.wheel %= 120;
                    (notches != 0).then_some([2, notches as u32, 0, 0])
                }
                Input::HorizontalWheel => {
                    if c.noted & NOTED_HWHEEL == 0 {
                        c.noted |= NOTED_HWHEEL;
                        log!(
                            "rdp: connection {}: the horizontal wheel is not taken yet (ignored)",
                            c.id
                        );
                    }
                    None
                }
                Input::Unicode { .. } => {
                    if c.noted & NOTED_UNICODE == 0 {
                        c.noted |= NOTED_UNICODE;
                        log!(
                            "rdp: connection {}: Unicode keyboard input is not taken yet (ignored)",
                            c.id
                        );
                    }
                    None
                }
                // The toggle keys' state: the session keeps its own.
                Input::Sync(_) => None,
            };
            let Some(record) = record else { continue };
            c.inputs += 1;
            if c.noted & NOTED_FIRST_INPUT == 0 {
                c.noted |= NOTED_FIRST_INPUT;
                let what = if record[0] == 1 { "a key" } else { "the pointer" };
                log!(
                    "rdp: connection {}: first input to session {s}: {what} (+{} ms)",
                    c.id,
                    now() - c.started
                );
            }
            let st = session::input(s, record);
            if st != 0 && c.noted & NOTED_INPUT_FAIL == 0 {
                c.noted |= NOTED_INPUT_FAIL;
                log!("rdp: connection {}: input to session {s} refused: 0x{st:08x}", c.id);
            }
        }
    }

    /// A connection's end: its session goes back to none (kept,
    /// disconnected).
    fn finish(&mut self, i: usize) {
        let c = self.conns.remove(i);
        if let (Some(s), true, true) = (c.session, c.shown, c.assist.is_some()) {
            let st = session::assist(s, false, "");
            log!(
                "rdp: connection {}: remote assistance of session {s} ended (the banner goes){}",
                c.id,
                if st == 0 { String::new() } else { alloc::format!("; ending it: 0x{st:08x}") }
            );
        } else if let (Some(s), true) = (c.session, c.shown) {
            let st = session::present(s, session::PRESENTER_NONE, 0, 0);
            log!(
                "rdp: connection {}: session {s} disconnected (kept: its programs run on){}",
                c.id,
                if st == 0 {
                    String::new()
                } else {
                    alloc::format!("; detaching failed: 0x{st:08x}")
                }
            );
        }
        if !c.token.is_null() {
            // SAFETY: our token.
            unsafe { CloseHandle(c.token) };
        }
        let frames = c.frames.max(1);
        log!(
            "rdp: connection {} closed: {} ({} s; {} frames, {} bytes of updates, {} input events; bitmap data \
             {} bytes for {} uncompressed: {}%, {} bytes a frame for {})",
            c.id,
            if c.why.is_empty() { "ended" } else { &c.why },
            (now() - c.started) / 1000,
            c.frames,
            c.bytes,
            c.inputs,
            c.bitmap_sent,
            c.bitmap_raw,
            percent(c.bitmap_sent, c.bitmap_raw),
            c.bitmap_sent / frames,
            c.bitmap_raw / frames
        );
        let w = self.wakes;
        log!(
            "rdp: connection {}: the server woke {} times meanwhile: {} for a session's damage, {} for the network, \
             {} on time",
            c.id,
            (w.damage + w.net + w.time) - (c.wakes.damage + c.wakes.net + c.wakes.time),
            w.damage - c.wakes.damage,
            w.net - c.wakes.net,
            w.time - c.wakes.time
        );
        // SAFETY: our socket.
        unsafe { closesocket(c.sock) };
    }

    fn received(&mut self, i: usize) {
        match self.conns[i].phase {
            Phase::X224 => self.x224(i),
            Phase::Tls => self.tls_step(i),
            Phase::Nla => self.nla_step(i),
            Phase::Rdp => self.rdp_step(i),
            Phase::Closing => self.conns[i].raw.clear(),
        }
    }
}

/// Sends what it can of `c.out`; false when the socket failed.
fn send_out(c: &mut Conn) -> bool {
    while !c.out.is_empty() {
        let n = c.out.len().min(1 << 20);
        // SAFETY: our socket and buffer.
        let r = unsafe { send(c.sock, c.out.as_ptr(), n as i32, 0) };
        if r < 0 {
            // SAFETY: no arguments.
            return unsafe { WSAGetLastError() } == WSAEWOULDBLOCK;
        }
        c.out.drain(..r as usize);
    }
    true
}

pub fn run() -> u32 {
    store::prepare_dir();
    // SAFETY: kernel32 with our name; LOG_FILE is set here, before
    // anything else logs.
    unsafe {
        let path = wide("C:\\ProgramData\\gala\\rdp\\rdpsrv.log");
        let h = CreateFileW(
            path.as_ptr(),
            FILE_APPEND_DATA,
            FILE_SHARE_READ,
            core::ptr::null(),
            OPEN_ALWAYS,
            0,
            null_mut(),
        );
        if h != INVALID_HANDLE {
            LOG_FILE = h;
        }
    }
    if reg_dword(TERMINAL_SERVER, "fDenyTSConnections") == Some(1) {
        log!(
            "rdpsrv: Remote Desktop is off (fDenyTSConnections is 1 in HKLM\\{TERMINAL_SERVER}); not listening"
        );
        return 1;
    }
    let port =
        reg_dword(WINSTATION, "PortNumber").filter(|&p| p > 0 && p < 65536).unwrap_or(3389) as u16;
    let program =
        reg_string(WINSTATION, "InitialProgram").unwrap_or_else(|| String::from(DEFAULT_PROGRAM));
    let (cert, der) = match store::certificate() {
        Ok(c) => c,
        Err(e) => {
            log!("rdpsrv: no certificate: {e}");
            return 1;
        }
    };
    let (cred, server_key) = match (tls::Credential::new(cert), credssp::subject_public_key(&der)) {
        (Ok(c), Ok(k)) => (c, k),
        (Err(e), _) => {
            log!("rdpsrv: Schannel refused the certificate: 0x{e:08x}");
            return 1;
        }
        (_, Err(e)) => {
            log!("rdpsrv: the certificate has no public key: {}", e.0);
            return 1;
        }
    };
    // SAFETY: Winsock with our structures.
    let listener = unsafe {
        let mut data: WsaData = core::mem::zeroed();
        WSAStartup(0x202, &mut data);
        let s = socket(2, 1, 6);
        if s == INVALID_SOCKET {
            log!("rdpsrv: socket failed: {}", WSAGetLastError());
            return 1;
        }
        let one = 1u32;
        setsockopt(s, 0xffff, 4, (&raw const one).cast(), 4); // SO_REUSEADDR
        let addr = SockaddrIn { family: 2, port: port.to_be(), addr: [0; 4], zero: [0; 8] };
        if bind(s, &addr, 16) != 0 || listen(s, 8) != 0 {
            log!("rdpsrv: port {port} is not available: {}", WSAGetLastError());
            return 1;
        }
        let mut nb = 1u32;
        ioctlsocket(s, FIONBIO, &mut nb);
        s
    };
    log!(
        "rdpsrv: listening on port {port} (network level authentication required; sessions start {program})"
    );
    let mut server = Server {
        cred,
        server_key,
        program,
        conns: Vec::new(),
        kept: Vec::new(),
        next_id: 1,
        pixels: Vec::new(),
        // SAFETY: two unnamed auto-reset events.
        net: unsafe { CreateEventW(core::ptr::null(), 0, 0, core::ptr::null()) },
        // SAFETY: as above.
        damage: unsafe { CreateEventW(core::ptr::null(), 0, 0, core::ptr::null()) },
        dirty: false,
        wakes: Wakes::default(),
    };
    if server.net.is_null() || server.damage.is_null() {
        // SAFETY: no arguments.
        log!("rdpsrv: CreateEventW failed: {}", unsafe { GetLastError() });
        return 1;
    }
    select(listener, server.net, FD_ACCEPT, "the listener");
    let mut next_frame = now();
    loop {
        // Asleep until a socket's event, a session's damage, the next
        // frame period when damage waits or a session is being attached
        // (it may not be there yet: tried each period), a connection's
        // time limit, or the housekeeping's second.
        let attaching = server.conns.iter().any(|c| c.attaching.is_some());
        let mut until = now() + HOUSEKEEPING_MS;
        if server.dirty || attaching {
            until = until.min(next_frame);
        }
        for c in server.conns.iter().filter(|c| c.phase != Phase::Rdp && c.phase != Phase::Closing)
        {
            until = until.min(c.started + CONNECT_LIMIT_MS + 1);
        }
        let events = [server.net, server.damage];
        let wait = until.saturating_sub(now()) as u32;
        // SAFETY: our two events.
        let woke = unsafe { WSAWaitForMultipleEvents(2, events.as_ptr(), 0, wait, 0) };
        match woke {
            0 => server.wakes.net += 1,
            1 => server.wakes.damage += 1,
            _ => server.wakes.time += 1,
        }
        // SAFETY: our event, not waited on (auto-reset: this takes it).
        if woke == 1 || unsafe { WaitForSingleObject(server.damage, 0) } == 0 {
            server.dirty = true;
        }
        let mut fds = Vec::with_capacity(server.conns.len() + 1);
        fds.push(PollFd { fd: listener, events: POLLRDNORM, revents: 0 });
        for c in &server.conns {
            let mut events = POLLRDNORM;
            if !c.out.is_empty() {
                events |= POLLWRNORM;
            }
            fds.push(PollFd { fd: c.sock, events, revents: 0 });
        }
        // Which sockets the wake was for (no wait: the events waited).
        // SAFETY: our poll array.
        unsafe { WSAPoll(fds.as_mut_ptr(), fds.len() as u32, 0) };
        if fds[0].revents & POLLRDNORM != 0 {
            let mut addr = SockaddrIn { family: 0, port: 0, addr: [0; 4], zero: [0; 8] };
            let mut len = 16;
            // SAFETY: our listener and address buffer.
            let s = unsafe { accept(listener, &mut addr, &mut len) };
            if s != INVALID_SOCKET {
                let peer = alloc::format!(
                    "{}.{}.{}.{}:{}",
                    addr.addr[0],
                    addr.addr[1],
                    addr.addr[2],
                    addr.addr[3],
                    u16::from_be(addr.port)
                );
                if server.conns.len() >= MAX_CONNECTIONS {
                    log!(
                        "rdp: connection from {peer} refused: {MAX_CONNECTIONS} connections already"
                    );
                    // SAFETY: the socket just accepted.
                    unsafe { closesocket(s) };
                } else {
                    let mut nb = 1u32;
                    let one = 1u32;
                    // SAFETY: our socket; TCP_NODELAY (input and small
                    // updates go at once).
                    unsafe {
                        ioctlsocket(s, FIONBIO, &mut nb);
                        setsockopt(s, 6, 1, (&raw const one).cast(), 4);
                    }
                    select(s, server.net, FD_READ | FD_CLOSE, "a connection");
                    let id = server.next_id;
                    server.next_id += 1;
                    server.conns.push(Conn {
                        id,
                        sock: s,
                        peer,
                        phase: Phase::X224,
                        raw: Vec::new(),
                        plain: Vec::new(),
                        out: Vec::new(),
                        tls: tls::Tls::new(),
                        nla: None,
                        rdp: None,
                        requested: 0,
                        selected: 0,
                        started: now(),
                        user: String::new(),
                        token: null_mut(),
                        session: None,
                        assist: None,
                        attaching: None,
                        shown: false,
                        suppressed: false,
                        buttons: 0,
                        wheel: 0,
                        inputs: 0,
                        frames: 0,
                        bytes: 0,
                        bitmap_raw: 0,
                        bitmap_sent: 0,
                        write_selected: false,
                        wakes: server.wakes,
                        noted: 0,
                        why: String::new(),
                        first_frame: None,
                    });
                }
            }
        }
        // What each connection received.
        let mut i = 0;
        let mut buf = alloc::vec![0u8; 65536];
        while i < server.conns.len() {
            let c = &mut server.conns[i];
            let mut gone = false;
            loop {
                // SAFETY: our socket and buffer.
                let r = unsafe { recv(c.sock, buf.as_mut_ptr(), buf.len() as i32, 0) };
                if r > 0 {
                    c.raw.extend_from_slice(&buf[..r as usize]);
                    continue;
                }
                // SAFETY: no arguments.
                if r == 0 || unsafe { WSAGetLastError() } != WSAEWOULDBLOCK {
                    gone = true;
                }
                break;
            }
            if !server.conns[i].raw.is_empty() {
                server.received(i);
            }
            let c = &mut server.conns[i];
            if gone && c.phase != Phase::Closing {
                c.why = String::from("the connection went (TCP)");
                c.phase = Phase::Closing;
                c.out.clear();
            }
            if c.phase != Phase::Rdp
                && c.phase != Phase::Closing
                && now() - c.started > CONNECT_LIMIT_MS
            {
                log!(
                    "rdp: connection {} did not finish connecting in {} s; ended",
                    c.id,
                    CONNECT_LIMIT_MS / 1000
                );
                c.close("too slow to connect", None);
            }
            let ok = send_out(&mut server.conns[i]);
            let c = &mut server.conns[i];
            if let Some(at) = c.first_frame.filter(|_| c.out.is_empty()) {
                c.first_frame = None;
                log!(
                    "rdp: connection {}: the first frame was on the wire {} ms after it was queued",
                    c.id,
                    now() - at
                );
            }
            let c = &server.conns[i];
            if !ok || (c.phase == Phase::Closing && (c.out.is_empty() || gone)) {
                server.finish(i);
                continue;
            }
            i += 1;
        }
        if (server.dirty || attaching) && now() >= next_frame {
            next_frame = now() + FRAME_MS as u64;
            server.frames();
            for c in server.conns.iter_mut() {
                send_out(c);
            }
        }
        // Output that waits wakes the loop when the socket takes more.
        for c in server.conns.iter_mut() {
            let waiting = !c.out.is_empty();
            if waiting != c.write_selected {
                c.write_selected = waiting;
                let events = FD_READ | FD_CLOSE | if waiting { FD_WRITE } else { 0 };
                select(c.sock, server.net, events, "a connection");
            }
        }
        // Sessions whose program ended are forgotten when they are gone.
        server.kept.retain(|k| {
            // SAFETY: our process handle.
            let ended = unsafe { WaitForSingleObject(k.process, 0) } == 0;
            if ended && session::query(k.session).is_err() {
                log!("rdpsrv: {}'s session {} has ended", k.user, k.session);
                // SAFETY: our process handle.
                unsafe { CloseHandle(k.process) };
                return false;
            }
            true
        });
    }
}

/// Ends the process with `code`.
///
/// # Safety
/// Ends the process: nothing after it runs.
pub unsafe fn exit(code: u32) -> ! {
    // SAFETY: the caller's.
    unsafe { ExitProcess(code) }
}
