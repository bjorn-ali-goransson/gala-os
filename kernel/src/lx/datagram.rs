//! UDP sockets for the Linux personality (user/lx/udp_test, recorded on
//! Linux, is the spec): SOCK_DGRAM sockets of AF_INET and AF_INET6 on the
//! kernel's `net::udp`. `lx::socket` holds the socket and what the two
//! kinds share (names, options, shutdown); here is what a datagram is:
//! sent whole or refused, received with its sender, cut off at the
//! buffer's end.
//!
//! A socket is `Bound` from its bind or its first send (an ephemeral
//! port), and `Connected` with a default peer, whose datagrams alone come
//! then. Waiting looks every millisecond, as TCP's (`dispatch::pause`);
//! SO_RCVTIMEO ends it with EAGAIN.
//!
//! Not as on Linux: a datagram larger than the interface's MTU is
//! EMSGSIZE (no fragmentation), one to a port nobody has is lost without
//! a word (no ECONNREFUSED), and SO_REUSEADDR lets nobody share a port.

use super::dispatch::{Call, Result, pause};
use super::errno::{EAGAIN, EDESTADDRREQ, EFAULT, EINVAL, EMSGSIZE, ENETUNREACH, ENOMEM, EPIPE};
use super::socket::{self, AF_INET, AF_INET6, MSG_DONTWAIT, MSG_PEEK, SockState, Socket, errno_of};
use super::state::Fd;
use crate::net::tcp::{self, Addr, NetError, SocketId};
use crate::net::{Ip, Scope, udp};
use crate::nt::platform;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

pub const MSG_TRUNC: u64 = 0x20;
/// The most one UDP datagram carries over IPv4.
const LONGEST: usize = 65507;

/// The socket's kernel half, bound to an ephemeral port if it has none.
fn bound(call: &Call<'_>, sock: &Socket) -> core::result::Result<SocketId, u16> {
    let mut state = sock.state.lock();
    if let Some(id) = state.id() {
        return Ok(id);
    }
    let any = if sock.family == AF_INET { Ip::V4([0; 4]) } else { Ip::V6([0; 16]) };
    let local = Addr { ip: any, port: 0 };
    let id = udp::bind_scoped(local, socket::scope(sock), socket::owner(call, sock))
        .map_err(errno_of)?;
    *state = SockState::Bound(id);
    Ok(id)
}

/// A peer's address as a send or a connect takes it: the local host for
/// the unspecified one, ENETUNREACH for an IPv4 one an IPv6-only socket
/// cannot reach.
fn peer(sock: &Socket, mut to: Addr) -> core::result::Result<Addr, u16> {
    if to.port == 0 {
        return Err(EINVAL);
    }
    if to.ip.is_unspecified() {
        to.ip = to.ip.loopback_like();
    }
    if sock.family == AF_INET6 && socket::scope(sock) == Scope::V6 && !to.ip.is_v6() {
        return Err(ENETUNREACH);
    }
    Ok(to)
}

/// connect: a default peer, or with AF_UNSPEC none any more.
pub fn connect(call: &Call<'_>, sock: &Socket, addr: u64, len: u64) -> Result {
    let mut family = [0u8; 2];
    if u64::from(len as u32) < 2 {
        return Err(EINVAL);
    }
    call.process.read(addr, &mut family).map_err(|_| EFAULT)?;
    if family == [0, 0] {
        let mut state = sock.state.lock();
        if let SockState::Connected(id) = *state {
            udp::connect(id, None).map_err(errno_of)?;
            *state = SockState::Bound(id);
        }
        return Ok(0);
    }
    let mut to = socket::read_addr(call, sock.family, addr, len)?;
    if to.ip.is_unspecified() {
        to.ip = to.ip.loopback_like();
    }
    let id = bound(call, sock)?;
    // Whether it is to be reached, as Linux says it here.
    udp::name_towards(id, Some(to)).map_err(errno_of)?;
    udp::connect(id, Some(to)).map_err(errno_of)?;
    *sock.state.lock() = SockState::Connected(id);
    Ok(0)
}

/// The socket's own address: towards its peer once it is connected.
pub fn name(id: SocketId) -> core::result::Result<Addr, u16> {
    let own = udp::name_towards(id, None).map_err(errno_of)?;
    Ok(udp::name_towards(id, tcp::remote(id).ok()).unwrap_or(own))
}

/// Sends one datagram of `count` bytes, fetched by `fetch(offset, out)`,
/// to `to` or the default peer.
pub fn send(
    call: &Call<'_>,
    f: &Fd,
    sock: &Socket,
    to: Option<Addr>,
    count: usize,
    flags: u64,
    mut fetch: impl FnMut(usize, &mut [u8]) -> core::result::Result<(), u16>,
) -> Result {
    if count > LONGEST {
        return Err(EMSGSIZE);
    }
    let to = match to {
        Some(to) => Some(peer(sock, to)?),
        None if matches!(*sock.state.lock(), SockState::Connected(_)) => None,
        None => return Err(EDESTADDRREQ),
    };
    // (No SIGPIPE: that is a stream's.)
    if sock.shut_write.load(Ordering::Relaxed) {
        return Err(EPIPE);
    }
    let mut data = Vec::new();
    data.try_reserve_exact(count).map_err(|_| ENOMEM)?;
    data.resize(count, 0);
    if count > 0 {
        fetch(0, &mut data)?;
    }
    let id = bound(call, sock)?;
    loop {
        match udp::send_to(id, to, &data) {
            Ok(n) => return Ok(n as u64),
            Err(NetError::WouldBlock) if f.nonblock() || flags & MSG_DONTWAIT != 0 => {
                return Err(EAGAIN);
            }
            Err(NetError::WouldBlock) => pause(call)?,
            Err(e) => return Err(errno_of(e)),
        }
    }
}

/// A datagram taken: at most as many bytes as asked for, its whole
/// length, its sender.
pub struct Taken {
    pub data: Vec<u8>,
    pub length: usize,
    /// None: the socket is shut down for reading.
    pub from: Option<Addr>,
}

/// Takes the next datagram (or looks at it: MSG_PEEK), its first `count`
/// bytes.
pub fn take(
    call: &Call<'_>,
    f: &Fd,
    sock: &Socket,
    count: u64,
    flags: u64,
) -> core::result::Result<Taken, u16> {
    let mut data = Vec::new();
    let room = count.min(LONGEST as u64) as usize;
    data.try_reserve_exact(room).map_err(|_| ENOMEM)?;
    data.resize(room, 0);
    let nonblock = f.nonblock() || flags & MSG_DONTWAIT != 0;
    let until = sock.receive_timeout().map(|ns| platform::monotonic_ns().saturating_add(ns));
    loop {
        // (Not bound yet, nothing can come: another thread may bind it.)
        let id = sock.state.lock().id();
        let got = id.map_or(Err(NetError::WouldBlock), |id| {
            udp::recv_from(id, &mut data, flags & MSG_PEEK != 0)
        });
        match got {
            Ok(r) => {
                if flags & MSG_PEEK == 0 {
                    sock.taken.fetch_add(1, Ordering::Relaxed);
                }
                data.truncate(r.copied);
                return Ok(Taken { data, length: r.length, from: Some(r.from) });
            }
            Err(NetError::WouldBlock) if sock.shut_read.load(Ordering::Relaxed) => {
                data.clear();
                return Ok(Taken { data, length: 0, from: None });
            }
            Err(NetError::WouldBlock) if nonblock => return Err(EAGAIN),
            Err(NetError::WouldBlock) => {
                if until.is_some_and(|t| platform::monotonic_ns() >= t) {
                    return Err(EAGAIN);
                }
                pause(call)?;
            }
            Err(e) => return Err(errno_of(e)),
        }
    }
}

/// recvfrom, recv and read: MSG_TRUNC asks for the whole length.
pub fn recv(
    call: &Call<'_>,
    f: &Fd,
    sock: &Socket,
    buf: u64,
    count: u64,
    flags: u64,
    (addr, addrlen): (u64, u64),
) -> Result {
    let t = take(call, f, sock, count, flags)?;
    call.process.write(buf, &t.data).map_err(|_| EFAULT)?;
    if let Some(from) = t.from {
        socket::write_addr(call, sock.family, from, addr, addrlen)?;
    }
    Ok(if flags & MSG_TRUNC != 0 { t.length } else { t.data.len() } as u64)
}

/// FIONREAD: the next datagram's length.
pub fn next_length(sock: &Socket) -> usize {
    let Some(id) = sock.state.lock().id() else { return 0 };
    udp::recv_from(id, &mut [], true).map_or(0, |r| r.length)
}

/// The address a sendto or sendmsg names, if it names one.
pub fn destination(
    call: &Call<'_>,
    sock: &Socket,
    addr: u64,
    len: u64,
) -> core::result::Result<Option<Addr>, u16> {
    if addr == 0 || len == 0 {
        return Ok(None);
    }
    socket::read_addr(call, sock.family, addr, len).map(Some)
}
