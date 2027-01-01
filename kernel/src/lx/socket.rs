//! TCP sockets for the Linux personality (ROADMAP LX, H11; user/lx/
//! socket_test is the spec, recorded on Linux) on the kernel's own TCP
//! stack (`net::tcp`, which NT's AFD uses too), and what UDP sockets
//! (`lx::datagram`) share with them: socket, bind, listen,
//! accept/accept4, connect, the data calls (read/write and readv/writev
//! through `lx::dispatch`, send/recv/sendto/recvfrom here), shutdown,
//! getsockname/getpeername, setsockopt/getsockopt, and readiness for
//! poll and select.
//!
//! - AF_INET and AF_INET6 stream sockets; an AF_INET6 one takes IPv4
//!   peers too unless IPV6_V6ONLY is set (Linux's default: dual stack;
//!   `net::Scope`), and sees them as IPv4-mapped addresses. Raw and other
//!   sockets are refused and ledgered (`linux option missing`).
//! - Waiting (accept, a blocking connect, recv, send while the send
//!   buffer is full) polls every millisecond, as pipes do (no wait queue
//!   on the stack's notify hook yet: it is AFD's); it ends with EINTR when
//!   a signal is to be delivered (restarted by `sigcalls::deliver` for
//!   read/write after SA_RESTART).
//! - A connect that is refused leaves the socket unconnected (it can
//!   connect again); its error is SO_ERROR's once for a non-blocking one.
//!   A connect on a socket whose non-blocking connect has completed since
//!   returns 0 once, then EISCONN (socket_test: Linux's).
//! - Options are kept and read back (SO_REUSEADDR, SO_KEEPALIVE,
//!   SO_REUSEPORT, SO_BROADCAST, buffer sizes, SO_LINGER, the timeouts,
//!   TCP_NODELAY, IPV6_V6ONLY) but change nothing on the stack yet except
//!   IPV6_V6ONLY, SO_RCVTIMEO on a datagram socket and the buffer sizes
//!   (SO_RCVBUF, SO_SNDBUF: the doubled
//!   value Linux reports is the size of the buffers the socket's
//!   connections get, `tcp::Owner`, set before connect or listen); others
//!   are ENOPROTOOPT, ledgered. SO_BINDTODEVICE keeps the socket to one
//!   interface (`tcp::Owner::interface`), set before or after bind.
//! - A socket's buffers are charged to its process's nonpaged pool quota
//!   (`nt::quota`, as AFD's are): over it, the call that would make one
//!   (bind, listen, connect, accept) fails with ENOBUFS.
//!
//! Observability: the stack's own `tcp accept`/`tcp connect`/`tcp close`
//! events (`events=net`) name each connection; refused or unsupported
//! cases are in the ledger; a socket the stack cannot make logs nothing
//! more than its errno in the flight recorder.

use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use super::dispatch::{Call, Result};
use super::errno::{
    EADDRINUSE, EADDRNOTAVAIL, EAFNOSUPPORT, EAGAIN, EALREADY, EBADF, ECONNREFUSED, ECONNRESET,
    EFAULT, EINPROGRESS, EINVAL, EISCONN, ENETUNREACH, ENOBUFS, ENOMEM, ENOPROTOOPT, ENOTCONN,
    ENOTSOCK, EOPNOTSUPP, EPIPE, EPROTONOSUPPORT,
};
use super::sigcalls;
use super::state::{Fd, Object};
use crate::mm::heap::KArc;
use crate::net::tcp::{self, Addr, NetError, SocketId};
use crate::net::{Ip, Scope};
use crate::nt::ledger;
use crate::sync::IrqMutex;

pub const AF_INET: u16 = 2;
pub const AF_INET6: u16 = 10;
const SOCK_STREAM: u64 = 1;
const SOCK_DGRAM: u64 = 2;
const SOCK_NONBLOCK: u64 = 0o4000;
const SOCK_CLOEXEC: u64 = 0o2000000;
const IPPROTO_TCP: u64 = 6;
const IPPROTO_UDP: u64 = 17;
const IPPROTO_IPV6: u64 = 41;
const SOL_SOCKET: u64 = 1;
const SO_REUSEADDR: u64 = 2;
const SO_TYPE: u64 = 3;
const SO_ERROR: u64 = 4;
const SO_BROADCAST: u64 = 6;
const SO_SNDBUF: u64 = 7;
const SO_RCVBUF: u64 = 8;
const SO_KEEPALIVE: u64 = 9;
const SO_LINGER: u64 = 13;
const SO_REUSEPORT: u64 = 15;
const SO_RCVTIMEO: u64 = 20;
const SO_SNDTIMEO: u64 = 21;
const SO_BINDTODEVICE: u64 = 25;
const SO_ACCEPTCONN: u64 = 30;
/// ioctl: the bytes to read (TCP), the next datagram's length (UDP).
const FIONREAD: u32 = 0x541b;
const TCP_NODELAY: u64 = 1;
const IPV6_V6ONLY: u64 = 26;
pub const MSG_PEEK: u64 = 2;
pub const MSG_DONTWAIT: u64 = 0x40;
const MSG_WAITALL: u64 = 0x100;
pub const MSG_NOSIGNAL: u64 = 0x4000;
/// The token the stack's notify hook gets for Linux sockets: none of
/// AFD's (it ignores tokens it does not know); Linux sockets poll.
const TOKEN: u64 = 1 << 63;
/// The most bytes one call moves through the kernel at a time.
const CHUNK: usize = 64 * 1024;
/// The buffer sizes SO_SNDBUF/SO_RCVBUF report until set (the stack's
/// 64 KiB per direction).
const BUFFER: u32 = 64 * 1024;

/// Where a socket is in its life.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SockState {
    Fresh,
    Bound(SocketId),
    Listening(SocketId),
    /// A non-blocking connect under way (or an interrupted blocking one).
    Connecting(SocketId),
    Connected(SocketId),
}

impl SockState {
    pub fn id(self) -> Option<SocketId> {
        match self {
            SockState::Fresh => None,
            SockState::Bound(id)
            | SockState::Listening(id)
            | SockState::Connecting(id)
            | SockState::Connected(id) => Some(id),
        }
    }
}

/// The options kept for getsockopt (see the module doc).
#[derive(Clone, Copy, Default)]
struct Options {
    reuseaddr: u32,
    keepalive: u32,
    reuseport: u32,
    broadcast: u32,
    nodelay: u32,
    v6only: u32,
    sndbuf: Option<u32>,
    rcvbuf: Option<u32>,
    linger: [u8; 8],
    rcvtimeo: [u8; 16],
    sndtimeo: [u8; 16],
    /// SO_BINDTODEVICE: an interface's number.
    interface: Option<u32>,
}

/// A Linux socket (one open file description: dup'ed and inherited fds
/// share it; the connection closes with the last).
pub struct Socket {
    pub family: u16,
    /// SOCK_DGRAM: UDP (`lx::datagram`); else SOCK_STREAM: TCP.
    pub datagram: bool,
    pub state: IrqMutex<SockState>,
    options: IrqMutex<Options>,
    /// SO_ERROR: a non-blocking connect's failure, reported once.
    error: IrqMutex<u16>,
    pub shut_read: AtomicBool,
    pub shut_write: AtomicBool,
    /// Bytes received and taken (not peeked) from a connection,
    /// datagrams taken, connections accepted from a listener: with what is
    /// queued, the
    /// count of arrivals (`arrivals`).
    pub taken: AtomicU64,
}

impl Socket {
    fn new(family: u16, datagram: bool, state: SockState, options: Options) -> Socket {
        Socket {
            family,
            datagram,
            state: IrqMutex::new(state),
            options: IrqMutex::new(options),
            error: IrqMutex::new(0),
            shut_read: AtomicBool::new(false),
            shut_write: AtomicBool::new(false),
            taken: AtomicU64::new(0),
        }
    }

    /// SO_RCVTIMEO in ns; None: for ever.
    pub fn receive_timeout(&self) -> Option<u64> {
        let t = self.options.lock().rcvtimeo;
        let word = |at: usize| {
            t.get(at..at + 8)
                .and_then(|b| b.first_chunk::<8>())
                .map_or(0, |b| u64::from_le_bytes(*b))
        };
        let (sec, usec) = (word(0), word(8));
        (sec != 0 || usec != 0)
            .then(|| sec.saturating_mul(1_000_000_000).saturating_add(usec.saturating_mul(1000)))
    }
}

impl Drop for Socket {
    fn drop(&mut self) {
        if let Some(id) = self.state.lock().id() {
            tcp::close(id, false);
            tcp::kick();
        }
    }
}

pub fn errno_of(e: NetError) -> u16 {
    match e {
        NetError::WouldBlock => EAGAIN,
        NetError::InvalidState => EINVAL,
        NetError::AddressInUse => EADDRINUSE,
        NetError::AddressNotAvailable => EADDRNOTAVAIL,
        NetError::Refused => ECONNREFUSED,
        NetError::Reset => ECONNRESET,
        NetError::NotConnected | NetError::NoSocket => ENOTCONN,
        NetError::Unreachable => ENETUNREACH,
        NetError::NoMemory => ENOMEM,
        // Over the process's quota (socket(7)'s "no buffer space").
        NetError::OverQuota => ENOBUFS,
        NetError::TooLarge => super::errno::EMSGSIZE,
        // tcp(7): the peer did not answer (a connect, or data unacknowledged).
        NetError::TimedOut => super::errno::ETIMEDOUT,
    }
}

/// The socket's owner for the stack: Linux sockets' token, the process's
/// quota, the buffer sizes set (`Options::rcvbuf`, `sndbuf`).
pub fn owner(call: &Call<'_>, sock: &Socket) -> tcp::Owner {
    let o = *sock.options.lock();
    tcp::Owner {
        token: TOKEN,
        purse: Some(call.process.quota.clone()),
        rx: o.rcvbuf.unwrap_or(0) as usize,
        tx: o.sndbuf.unwrap_or(0) as usize,
        interface: o.interface,
        unchecked: false,
    }
}

/// The socket behind `fd`: EBADF if it is not open, ENOTSOCK if it is
/// not a socket.
pub fn socket_of(call: &Call<'_>, fd: u64) -> core::result::Result<(KArc<Fd>, KArc<Socket>), u16> {
    let f = call.lx.fd(fd).ok_or(EBADF)?;
    let s = match &f.object {
        Object::Socket(s) => s.clone(),
        _ => return Err(ENOTSOCK),
    };
    Ok((f, s))
}

/// socket(2).
pub fn socket(call: &Call<'_>, domain: u64, kind: u64, protocol: u64) -> Result {
    let flags = kind & (SOCK_NONBLOCK | SOCK_CLOEXEC);
    let base = kind & !(SOCK_NONBLOCK | SOCK_CLOEXEC);
    let family = match domain {
        2 => AF_INET,
        10 => AF_INET6,
        super::unix::AF_UNIX => return super::unix::socket(call, kind, protocol),
        _ => {
            if domain == 16 {
                // AF_NETLINK: Linux has it; gala not yet.
                ledger::record("socket", "linux option missing", domain);
            }
            return Err(EAFNOSUPPORT);
        }
    };
    // SOCK_RAW, SOCK_RDM, SOCK_SEQPACKET, SOCK_DCCP, SOCK_PACKET.
    if base != SOCK_STREAM && base != SOCK_DGRAM {
        if matches!(base, 3 | 4 | 5 | 6 | 10) {
            ledger::record("socket", "linux option missing", domain << 8 | base);
            return Err(EPROTONOSUPPORT);
        }
        return Err(EINVAL);
    }
    let datagram = base == SOCK_DGRAM;
    if protocol != 0 && protocol != if datagram { IPPROTO_UDP } else { IPPROTO_TCP } {
        return Err(EPROTONOSUPPORT);
    }
    let sock = Socket::new(family, datagram, SockState::Fresh, Options::default());
    let sock = KArc::try_new(sock).map_err(|_| ENOMEM)?;
    let fd = KArc::try_new(Fd::new(Object::Socket(sock), flags & SOCK_NONBLOCK != 0))
        .map_err(|_| ENOMEM)?;
    call.lx.install_from(fd, flags & SOCK_CLOEXEC != 0, 0)
}

/// A `sockaddr_in`/`sockaddr_in6` from user memory, for a socket of
/// `family`: EINVAL if too short, EAFNOSUPPORT for another family (bind
/// and connect alike; user/lx/socket_test).
pub fn read_addr(
    call: &Call<'_>,
    family: u16,
    addr: u64,
    len: u64,
) -> core::result::Result<Addr, u16> {
    let len = u64::from(len as u32);
    let need = if family == AF_INET { 16 } else { 24 };
    if len < need {
        return Err(EINVAL);
    }
    let mut b = [0u8; 24];
    call.process.read(addr, &mut b[..need as usize]).map_err(|_| EFAULT)?;
    if u16::from_le_bytes([b[0], b[1]]) != family {
        return Err(EAFNOSUPPORT);
    }
    let port = u16::from_be_bytes([b[2], b[3]]);
    let ip = if family == AF_INET {
        Ip::V4([b[4], b[5], b[6], b[7]])
    } else {
        let mut a = [0u8; 16];
        a.copy_from_slice(&b[8..24]);
        Ip::V6(a).unmapped()
    };
    Ok(Addr { ip, port })
}

/// Writes `a` as a `sockaddr` of `family` at `addr` (at most `*len`
/// bytes; `*len` set to its whole size), if `addr` is not NULL.
pub fn write_addr(
    call: &Call<'_>,
    family: u16,
    a: Addr,
    addr: u64,
    len: u64,
) -> core::result::Result<(), u16> {
    if addr == 0 {
        return Ok(());
    }
    let mut lb = [0u8; 4];
    call.process.read(len, &mut lb).map_err(|_| EFAULT)?;
    let room = u32::from_le_bytes(lb) as i32;
    if room < 0 {
        return Err(EINVAL);
    }
    let mut b = [0u8; 28];
    b[..2].copy_from_slice(&family.to_le_bytes());
    b[2..4].copy_from_slice(&a.port.to_be_bytes());
    let size = if family == AF_INET {
        if let Ip::V4(ip) = a.ip.unmapped() {
            b[4..8].copy_from_slice(&ip);
        }
        16
    } else {
        if let Ip::V6(ip) = a.ip.mapped() {
            b[8..24].copy_from_slice(&ip);
        }
        28
    };
    let n = (room as usize).min(size);
    call.process.write(addr, &b[..n]).map_err(|_| EFAULT)?;
    call.process.write(len, &(size as u32).to_le_bytes()).map_err(|_| EFAULT)?;
    Ok(())
}

/// The families a socket of `family` takes.
pub fn scope(sock: &Socket) -> Scope {
    match sock.family {
        AF_INET => Scope::V4,
        _ if sock.options.lock().v6only != 0 => Scope::V6,
        _ => Scope::Dual,
    }
}

pub fn bind(call: &Call<'_>, fd: u64, addr: u64, len: u64) -> Result {
    let (_, sock) = socket_of(call, fd)?;
    let local = read_addr(call, sock.family, addr, len)?;
    let mut state = sock.state.lock();
    if *state != SockState::Fresh {
        return Err(EINVAL);
    }
    let (scope, owner) = (scope(&sock), owner(call, &sock));
    let id = if sock.datagram {
        crate::net::udp::bind_scoped(local, scope, owner)
    } else {
        tcp::bind_scoped(local, scope, owner)
    }
    .map_err(errno_of)?;
    *state = SockState::Bound(id);
    Ok(0)
}

/// /proc/sys/net/core/somaxconn's default (listen(2)): the most a backlog
/// asks for.
const SOMAXCONN: i32 = 4096;

pub fn listen(call: &Call<'_>, fd: u64, backlog: u64) -> Result {
    let (_, sock) = socket_of(call, fd)?;
    if sock.datagram {
        return Err(EOPNOTSUPP);
    }
    let mut state = sock.state.lock();
    let id = match *state {
        // Not bound yet: an ephemeral port on every address.
        SockState::Fresh => {
            let any = if sock.family == AF_INET { Ip::V4([0; 4]) } else { Ip::V6([0; 16]) };
            tcp::bind_scoped(Addr { ip: any, port: 0 }, scope(&sock), owner(call, &sock))
                .map_err(errno_of)?
        }
        SockState::Bound(id) | SockState::Listening(id) => id,
        SockState::Connecting(_) | SockState::Connected(_) => return Err(EINVAL),
    };
    // An int, as Linux takes it (observed): negative or above somaxconn
    // (4096, listen(2)'s default since Linux 5.4) is somaxconn, and
    // backlog + 1 connections are completed before the SYNs beyond are
    // ignored (listen(0) completes one).
    let backlog = match backlog as i32 {
        b @ 0..=SOMAXCONN => b as usize,
        _ => SOMAXCONN as usize,
    };
    if let Err(e) = tcp::listen(id, backlog + 1, tcp::WhenFull::Ignore) {
        if *state == SockState::Fresh {
            tcp::close(id, false);
        }
        return Err(errno_of(e));
    }
    *state = SockState::Listening(id);
    tcp::kick();
    Ok(0)
}

use super::dispatch::pause;

/// accept and accept4.
pub fn accept4(call: &Call<'_>, fd: u64, addr: u64, len: u64, flags: u64) -> Result {
    if flags & !(SOCK_NONBLOCK | SOCK_CLOEXEC) != 0 {
        return Err(EINVAL);
    }
    let (f, sock) = socket_of(call, fd)?;
    if sock.datagram {
        return Err(EOPNOTSUPP);
    }
    let SockState::Listening(id) = *sock.state.lock() else { return Err(EINVAL) };
    let (sequence, remote) = loop {
        match tcp::pending(id) {
            Ok(p) => break p,
            Err(NetError::WouldBlock) if f.nonblock() => return Err(EAGAIN),
            Err(NetError::WouldBlock) => pause(call)?,
            Err(e) => return Err(errno_of(e)),
        }
    };
    let new = tcp::accept(id, sequence, owner(call, &sock)).map_err(errno_of)?;
    sock.taken.fetch_add(1, Ordering::Relaxed);
    let options = *sock.options.lock();
    let accepted =
        KArc::try_new(Socket::new(sock.family, false, SockState::Connected(new), options));
    let Ok(accepted) = accepted else {
        tcp::close(new, true);
        return Err(ENOMEM);
    };
    // From here on dropping `accepted` closes the connection.
    let fd = KArc::try_new(Fd::new(Object::Socket(accepted), flags & SOCK_NONBLOCK != 0))
        .map_err(|_| ENOMEM)?;
    let newfd = call.lx.install_from(fd, flags & SOCK_CLOEXEC != 0, 0)?;
    if let Err(e) = write_addr(call, sock.family, remote, addr, len) {
        call.lx.close(newfd);
        return Err(e);
    }
    Ok(newfd)
}

/// A connecting socket's progress: Ok(true) once established, Ok(false)
/// while under way, the error (and the socket unconnected again) if
/// refused. Only connect itself makes it Connected (`promote`): until
/// then the next connect returns 0 once (socket_test: Linux's socket
/// state moves on in connect, the connection's own earlier).
fn progress(
    sock: &Socket,
    state: &mut SockState,
    promote: bool,
) -> core::result::Result<bool, u16> {
    let SockState::Connecting(id) = *state else { return Ok(true) };
    match tcp::connected(id) {
        Ok(()) => {
            if promote {
                *state = SockState::Connected(id);
            }
            Ok(true)
        }
        Err(NetError::WouldBlock) => Ok(false),
        Err(e) => {
            tcp::close(id, true);
            *state = SockState::Fresh;
            let errno = errno_of(e);
            *sock.error.lock() = errno;
            Err(errno)
        }
    }
}

pub fn connect(call: &Call<'_>, fd: u64, addr: u64, len: u64) -> Result {
    let (f, sock) = socket_of(call, fd)?;
    if sock.datagram {
        return super::datagram::connect(call, &sock, addr, len);
    }
    let mut remote = read_addr(call, sock.family, addr, len)?;
    if remote.ip.is_unspecified() {
        // Linux connects to the local host.
        remote.ip = remote.ip.loopback_like();
    }
    {
        let mut state = sock.state.lock();
        match *state {
            SockState::Connected(_) => return Err(EISCONN),
            SockState::Listening(_) => return Err(EINVAL),
            SockState::Connecting(_) => {
                return match progress(&sock, &mut state, true) {
                    // Completed since: 0 this once (then EISCONN).
                    Ok(true) => {
                        *sock.error.lock() = 0;
                        Ok(0)
                    }
                    Ok(false) => Err(EALREADY),
                    Err(e) => {
                        *sock.error.lock() = 0;
                        Err(e)
                    }
                };
            }
            SockState::Fresh | SockState::Bound(_) => {}
        }
        if sock.family == AF_INET6 && scope(&sock) == Scope::V6 && !remote.ip.is_v6() {
            return Err(ENETUNREACH);
        }
        let id = tcp::connect(state.id(), remote, owner(call, &sock)).map_err(errno_of)?;
        *state = SockState::Connecting(id);
        tcp::kick();
    }
    if f.nonblock() {
        // The handshake goes on without the caller, even on loopback
        // (socket_test: Linux always answers EINPROGRESS here; the result
        // comes through poll and SO_ERROR, or the next connect).
        return Err(EINPROGRESS);
    }
    loop {
        {
            let mut state = sock.state.lock();
            match progress(&sock, &mut state, true) {
                Ok(true) => return Ok(0),
                Ok(false) => {}
                Err(e) => {
                    *sock.error.lock() = 0;
                    return Err(e);
                }
            }
        }
        // Interrupted, the connect goes on (EINTR; the next connect is
        // EALREADY until it finishes).
        pause(call)?;
    }
}

/// The connection of a socket that should have one (a non-blocking
/// connect's once it is established).
fn connection(sock: &Socket) -> core::result::Result<SocketId, u16> {
    let mut state = sock.state.lock();
    let now = *state;
    match now {
        SockState::Connected(id) => Ok(id),
        SockState::Connecting(id) if progress(sock, &mut state, false)? => Ok(id),
        _ => Err(ENOTCONN),
    }
}

/// Receives up to `count` bytes into user memory at `buf` (read, recv,
/// recvfrom).
pub fn recv(call: &Call<'_>, f: &Fd, sock: &Socket, buf: u64, count: u64, flags: u64) -> Result {
    if sock.datagram {
        return super::datagram::recv(call, f, sock, buf, count, flags, (0, 0));
    }
    let data = recv_bytes(call, f, sock, count, flags)?;
    call.process.write(buf, &data).map_err(|_| EFAULT)?;
    Ok(data.len() as u64)
}

/// Receives up to `count` bytes into a kernel buffer (recv, recvmsg).
pub fn recv_bytes(
    call: &Call<'_>,
    f: &Fd,
    sock: &Socket,
    count: u64,
    flags: u64,
) -> core::result::Result<Vec<u8>, u16> {
    let id = connection(sock)?;
    if sock.shut_read.load(Ordering::Relaxed) || count == 0 {
        return Ok(Vec::new());
    }
    let nonblock = f.nonblock() || flags & MSG_DONTWAIT != 0;
    let want = count.min(CHUNK as u64) as usize;
    let mut data = Vec::new();
    data.try_reserve_exact(want).map_err(|_| ENOMEM)?;
    data.resize(want, 0);
    let mut done = 0usize;
    loop {
        let got = if flags & MSG_PEEK != 0 {
            tcp::peek(id, &mut data[done..])
        } else {
            tcp::recv(id, &mut data[done..])
        };
        match got {
            Ok(n) => {
                if n > 0 {
                    tcp::kick();
                    if flags & MSG_PEEK == 0 {
                        sock.taken.fetch_add(n as u64, Ordering::Relaxed);
                    }
                }
                let more = n > 0 && flags & MSG_WAITALL != 0 && flags & MSG_PEEK == 0;
                done += n;
                if !more || done == want {
                    break;
                }
            }
            Err(NetError::WouldBlock) if done > 0 => break,
            Err(NetError::WouldBlock) if nonblock => return Err(EAGAIN),
            Err(NetError::WouldBlock) => pause(call)?,
            Err(e) if done > 0 => {
                let _ = e;
                break;
            }
            Err(e) => return Err(errno_of(e)),
        }
    }
    data.truncate(done);
    Ok(data)
}

/// Sends `count` bytes, fetched by `fetch(offset, out)` (user memory or
/// a kernel buffer); blocking, all of them (a signal ends it with what
/// was sent, or EINTR). A connection that cannot send any more is EPIPE
/// with SIGPIPE (unless MSG_NOSIGNAL).
pub fn send(
    call: &Call<'_>,
    f: &Fd,
    sock: &Socket,
    count: usize,
    flags: u64,
    mut fetch: impl FnMut(usize, &mut [u8]) -> core::result::Result<(), u16>,
) -> Result {
    if sock.datagram {
        return super::datagram::send(call, f, sock, None, count, flags, fetch);
    }
    let id = connection(sock)?;
    let nonblock = f.nonblock() || flags & MSG_DONTWAIT != 0;
    let partial = |done: usize, e: u16| if done > 0 { Ok(done as u64) } else { Err(e) };
    let broken = |done: usize| {
        if flags & MSG_NOSIGNAL == 0 {
            sigcalls::sigpipe(call);
        }
        partial(done, EPIPE)
    };
    if sock.shut_write.load(Ordering::Relaxed) {
        return broken(0);
    }
    let mut done = 0usize;
    let mut chunk = Vec::new();
    while done < count {
        let n = (count - done).min(CHUNK);
        chunk.clear();
        if chunk.try_reserve_exact(n).is_err() {
            return partial(done, ENOMEM);
        }
        chunk.resize(n, 0);
        if let Err(e) = fetch(done, &mut chunk) {
            return partial(done, e);
        }
        let mut at = 0;
        while at < n {
            match tcp::send(id, &chunk[at..]) {
                Ok(k) => {
                    at += k;
                    done += k;
                    tcp::kick();
                }
                Err(NetError::WouldBlock) if nonblock => return partial(done, EAGAIN),
                Err(NetError::WouldBlock) => {
                    if let Err(e) = pause(call) {
                        return partial(done, e);
                    }
                }
                Err(NetError::Reset | NetError::InvalidState) => return broken(done),
                Err(e) => return partial(done, errno_of(e)),
            }
        }
    }
    Ok(done as u64)
}

/// sendto (and send): the address is ignored on a connected stream.
pub fn sendto(
    call: &Call<'_>,
    fd: u64,
    buf: u64,
    len: u64,
    flags: u64,
    addr: u64,
    addrlen: u64,
) -> Result {
    let (f, sock) = socket_of(call, fd)?;
    let len = len.min(0x7fff_f000) as usize;
    let fetch =
        |at: usize, out: &mut [u8]| call.process.read(buf + at as u64, out).map_err(|_| EFAULT);
    if sock.datagram {
        let to = super::datagram::destination(call, &sock, addr, addrlen)?;
        return super::datagram::send(call, &f, &sock, to, len, flags, fetch);
    }
    send(call, &f, &sock, len, flags, fetch)
}

/// recvfrom (and recv): the peer's address too if asked.
pub fn recvfrom(
    call: &Call<'_>,
    fd: u64,
    buf: u64,
    len: u64,
    flags: u64,
    addr: u64,
    addrlen: u64,
) -> Result {
    let (f, sock) = socket_of(call, fd)?;
    if sock.datagram {
        return super::datagram::recv(call, &f, &sock, buf, len, flags, (addr, addrlen));
    }
    let n = recv(call, &f, &sock, buf, len, flags)?;
    if addr != 0 {
        let id = connection(&sock)?;
        let remote = tcp::remote(id).map_err(errno_of)?;
        write_addr(call, sock.family, remote, addr, addrlen)?;
    }
    Ok(n)
}

pub fn shutdown(call: &Call<'_>, fd: u64, how: u64) -> Result {
    let (_, sock) = socket_of(call, fd)?;
    if how > 2 {
        return Err(EINVAL);
    }
    let connected = connection(&sock);
    // A datagram socket is shut without a peer too, and says ENOTCONN.
    let id = if sock.datagram { None } else { Some(connected?) };
    if how != 1 {
        sock.shut_read.store(true, Ordering::Relaxed);
    }
    if how != 0
        && !sock.shut_write.swap(true, Ordering::Relaxed)
        && let Some(id) = id
    {
        tcp::shutdown_send(id).map_err(errno_of)?;
        tcp::kick();
    }
    connected?;
    Ok(0)
}

pub fn getsockname(call: &Call<'_>, fd: u64, addr: u64, len: u64) -> Result {
    let (_, sock) = socket_of(call, fd)?;
    let id = sock.state.lock().id();
    let local = match id {
        Some(id) if sock.datagram => super::datagram::name(id)?,
        Some(id) => tcp::local(id).map_err(errno_of)?,
        None => {
            let ip = if sock.family == AF_INET { Ip::V4([0; 4]) } else { Ip::V6([0; 16]) };
            Addr { ip, port: 0 }
        }
    };
    write_addr(call, sock.family, local, addr, len)?;
    Ok(0)
}

pub fn getpeername(call: &Call<'_>, fd: u64, addr: u64, len: u64) -> Result {
    let (_, sock) = socket_of(call, fd)?;
    let id = connection(&sock)?;
    let remote = tcp::remote(id).map_err(errno_of)?;
    write_addr(call, sock.family, remote, addr, len)?;
    Ok(0)
}

pub fn setsockopt(call: &Call<'_>, fd: u64, level: u64, name: u64, val: u64, len: u64) -> Result {
    let (_, sock) = socket_of(call, fd)?;
    let len = u64::from(len as u32) as usize;
    if (level, name) == (SOL_SOCKET, SO_BINDTODEVICE) {
        return keep_to(call, &sock, val, len);
    }
    let mut b = [0u8; 16];
    let int = |b: &[u8; 16]| u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
    let need = match (level, name) {
        (SOL_SOCKET, SO_LINGER) => 8,
        (SOL_SOCKET, SO_RCVTIMEO | SO_SNDTIMEO) => 16,
        _ => 4,
    };
    if len < need {
        return Err(EINVAL);
    }
    call.process.read(val, &mut b[..need]).map_err(|_| EFAULT)?;
    let mut o = sock.options.lock();
    let flag = u32::from(int(&b) != 0);
    match (level, name) {
        (SOL_SOCKET, SO_REUSEADDR) => o.reuseaddr = flag,
        (SOL_SOCKET, SO_KEEPALIVE) => o.keepalive = flag,
        (SOL_SOCKET, SO_REUSEPORT) => o.reuseport = flag,
        (SOL_SOCKET, SO_BROADCAST) => o.broadcast = flag,
        // Linux doubles the size asked for (socket(7)).
        (SOL_SOCKET, SO_SNDBUF | SO_RCVBUF) => {
            let size = Some(int(&b).saturating_mul(2));
            if name == SO_SNDBUF {
                o.sndbuf = size;
            } else {
                o.rcvbuf = size;
            }
            drop(o);
            // A bound or listening socket's next connections get them
            // (a connection's buffers stay: they were made whole).
            if let Some(id) = sock.state.lock().id()
                && !sock.datagram
            {
                let _ = tcp::set_owner(id, owner(call, &sock));
            }
            return Ok(0);
        }
        (SOL_SOCKET, SO_LINGER) => o.linger.copy_from_slice(&b[..8]),
        (SOL_SOCKET, SO_RCVTIMEO) => o.rcvtimeo = b,
        (SOL_SOCKET, SO_SNDTIMEO) => o.sndtimeo = b,
        (IPPROTO_TCP, TCP_NODELAY) => o.nodelay = flag,
        (IPPROTO_IPV6, IPV6_V6ONLY) if sock.family == AF_INET6 => {
            if *sock.state.lock() != SockState::Fresh {
                return Err(EINVAL);
            }
            o.v6only = flag;
        }
        _ => {
            ledger::record("setsockopt", "linux option missing", level << 32 | name);
            return Err(ENOPROTOOPT);
        }
    }
    Ok(0)
}

/// SO_BINDTODEVICE: the socket keeps to the interface named in the `len`
/// bytes at `val` (an empty name: to none).
fn keep_to(call: &Call<'_>, sock: &Socket, val: u64, len: usize) -> Result {
    use crate::net::tun::{self, Name};
    let mut b = [0u8; 16];
    let n = len.min(15);
    call.process.read(val, &mut b[..n]).map_err(|_| EFAULT)?;
    let interface = match b[0] {
        0 => None,
        _ => {
            let found = Name::of(&b).and_then(|name| tun::named(&name));
            Some(found.ok_or(super::errno::ENODEV)?.index)
        }
    };
    sock.options.lock().interface = interface;
    if let Some(id) = sock.state.lock().id() {
        let owner = owner(call, sock);
        if sock.datagram {
            crate::net::udp::set_owner(id, owner).map_err(errno_of)?;
        } else {
            // A connection stays where it is.
            let _ = tcp::set_owner(id, owner);
        }
    }
    Ok(0)
}

/// ioctl on a socket: what waits to be read, and the interfaces
/// (`lx::netif`).
pub fn ioctl(call: &Call<'_>, sock: &Socket, request: u32, arg: u64) -> Result {
    if request == FIONREAD {
        let n = if sock.datagram {
            super::datagram::next_length(sock)
        } else {
            match *sock.state.lock() {
                SockState::Listening(_) => return Err(EINVAL),
                SockState::Connected(id) | SockState::Connecting(id) => {
                    tcp::readiness(id).map_or(0, |r| r.queued)
                }
                SockState::Fresh | SockState::Bound(_) => 0,
            }
        };
        call.process.write(arg, &(n as i32).to_le_bytes()).map_err(|_| EFAULT)?;
        return Ok(0);
    }
    super::netif::ioctl(call, request, arg).unwrap_or_else(|| {
        ledger::record("ioctl", "linux syscall stub", u64::from(request));
        Err(super::errno::ENOTTY)
    })
}

/// A UDP socket's line in the state dump (TCP's are the stack's events').
pub fn describe(pid: u64, fd: usize, sock: &Socket) {
    if !sock.datagram {
        return;
    }
    let id = sock.state.lock().id();
    let Some(name) = id.and_then(|id| super::datagram::name(id).ok()) else {
        crate::info!("lx: pid {pid} fd {fd}: udp socket, not bound");
        return;
    };
    let waiting = id.and_then(|id| tcp::readiness(id).ok()).map_or(0, |r| r.queued);
    let taken = sock.taken.load(Ordering::Relaxed);
    crate::info!(
        "lx: pid {pid} fd {fd}: udp socket at {} port {}, {waiting} datagrams to read, {taken} taken",
        name.ip,
        name.port
    );
}

pub fn getsockopt(call: &Call<'_>, fd: u64, level: u64, name: u64, val: u64, len: u64) -> Result {
    let (_, sock) = socket_of(call, fd)?;
    let mut lb = [0u8; 4];
    call.process.read(len, &mut lb).map_err(|_| EFAULT)?;
    let room = u32::from_le_bytes(lb) as i32;
    if room < 0 {
        return Err(EINVAL);
    }
    let o = *sock.options.lock();
    let int = |v: u32| {
        let mut b = [0u8; 16];
        b[..4].copy_from_slice(&v.to_le_bytes());
        (b, 4usize)
    };
    let (bytes, size) = match (level, name) {
        (SOL_SOCKET, SO_TYPE) => int(if sock.datagram { SOCK_DGRAM } else { SOCK_STREAM } as u32),
        (SOL_SOCKET, SO_BINDTODEVICE) => match o.interface.and_then(crate::net::tun::numbered) {
            // With the NUL at its end.
            Some(_) if (room as usize) < 16 => return Err(EINVAL),
            Some(i) => (i.name.padded(), i.name.as_bytes().len() + 1),
            None => ([0; 16], 0),
        },
        (SOL_SOCKET, SO_ERROR) => {
            {
                let mut state = sock.state.lock();
                let _ = progress(&sock, &mut state, false);
            }
            int(u32::from(core::mem::take(&mut *sock.error.lock())))
        }
        (SOL_SOCKET, SO_ACCEPTCONN) => {
            int(u32::from(matches!(*sock.state.lock(), SockState::Listening(_))))
        }
        (SOL_SOCKET, SO_REUSEADDR) => int(o.reuseaddr),
        (SOL_SOCKET, SO_KEEPALIVE) => int(o.keepalive),
        (SOL_SOCKET, SO_REUSEPORT) => int(o.reuseport),
        (SOL_SOCKET, SO_BROADCAST) => int(o.broadcast),
        (SOL_SOCKET, SO_SNDBUF) => int(o.sndbuf.unwrap_or(BUFFER)),
        (SOL_SOCKET, SO_RCVBUF) => int(o.rcvbuf.unwrap_or(BUFFER)),
        (SOL_SOCKET, SO_LINGER) => {
            let mut b = [0u8; 16];
            b[..8].copy_from_slice(&o.linger);
            (b, 8)
        }
        (SOL_SOCKET, SO_RCVTIMEO) => (o.rcvtimeo, 16),
        (SOL_SOCKET, SO_SNDTIMEO) => (o.sndtimeo, 16),
        (IPPROTO_TCP, TCP_NODELAY) => int(o.nodelay),
        (IPPROTO_IPV6, IPV6_V6ONLY) if sock.family == AF_INET6 => int(o.v6only),
        _ => {
            ledger::record("getsockopt", "linux option missing", level << 32 | name);
            return Err(ENOPROTOOPT);
        }
    };
    let n = (room as usize).min(size);
    call.process.write(val, &bytes[..n]).map_err(|_| EFAULT)?;
    call.process.write(len, &(n as u32).to_le_bytes()).map_err(|_| EFAULT)?;
    Ok(0)
}

/// How many things have arrived: bytes on a connection, connections on a
/// listener, the end of the stream, a refusal. It grows with each
/// arrival and stays while nothing new comes (reading moves bytes from
/// queued to taken), so epoll's EPOLLET reports a ready socket again
/// only after something new came (epoll_test on Linux).
pub fn arrivals(sock: &Socket) -> u64 {
    let taken = sock.taken.load(Ordering::Relaxed);
    let id = match *sock.state.lock() {
        SockState::Bound(id) if sock.datagram => id,
        SockState::Listening(id) | SockState::Connected(id) | SockState::Connecting(id) => id,
        SockState::Fresh | SockState::Bound(_) => return taken,
    };
    match tcp::readiness(id) {
        Ok(r) => {
            taken + r.queued as u64 + (u64::from(r.hangup) << 40) + (u64::from(r.refused) << 41)
        }
        Err(_) => taken | 1 << 42,
    }
}

// poll(2)'s event bits.
pub const POLLIN: u16 = 0x1;
pub const POLLOUT: u16 = 0x4;
pub const POLLERR: u16 = 0x8;
pub const POLLHUP: u16 = 0x10;
pub const POLLRDNORM: u16 = 0x40;
pub const POLLWRNORM: u16 = 0x100;
pub const POLLRDHUP: u16 = 0x2000;

/// What poll would report for the socket now (socket_test and
/// epoll_test on Linux: a listener is readable with a connection to
/// accept; a connection readable with bytes or at the end of the stream
/// (RDHUP too then), writable with room or once shut down for writing,
/// HUP once both directions are done; a refused connect ERR|HUP).
pub fn readiness(sock: &Socket) -> u16 {
    let mut state = sock.state.lock();
    if sock.datagram {
        let readable =
            state.id().and_then(|id| tcp::readiness(id).ok()).is_some_and(|r| r.readable)
                || sock.shut_read.load(Ordering::Relaxed);
        let ev = POLLOUT | POLLWRNORM;
        return if readable { ev | POLLIN | POLLRDNORM } else { ev };
    }
    let established = match *state {
        SockState::Connecting(_) => match progress(sock, &mut state, false) {
            Ok(done) => done,
            // Refused (the error is kept for SO_ERROR).
            Err(_) => return POLLOUT | POLLERR | POLLHUP,
        },
        _ => true,
    };
    let state = match *state {
        SockState::Connecting(id) if established => SockState::Connected(id),
        s => s,
    };
    match state {
        SockState::Fresh => POLLOUT | POLLHUP,
        SockState::Bound(_) => POLLOUT | POLLHUP,
        SockState::Listening(id) => match tcp::readiness(id) {
            Ok(r) if r.acceptable => POLLIN | POLLRDNORM,
            _ => 0,
        },
        SockState::Connecting(_) => 0,
        SockState::Connected(id) => {
            let Ok(r) = tcp::readiness(id) else { return POLLERR | POLLHUP };
            let shut_read = sock.shut_read.load(Ordering::Relaxed);
            let shut_write = sock.shut_write.load(Ordering::Relaxed);
            let mut ev = 0;
            if r.readable || r.hangup || shut_read {
                ev |= POLLIN | POLLRDNORM;
            }
            if r.hangup {
                ev |= POLLRDHUP;
            }
            // Shut down for writing, it reports writable (a write fails
            // at once: epoll_test on Linux).
            if r.writable || shut_write {
                ev |= POLLOUT | POLLWRNORM;
            }
            if r.hangup && shut_write {
                ev |= POLLHUP;
            }
            if r.refused {
                ev |= POLLERR | POLLHUP;
            }
            ev
        }
    }
}
