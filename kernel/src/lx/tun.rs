//! `/dev/net/tun` for the Linux personality (user/lx/tun_test, recorded on
//! Linux, is the spec): a network interface (`net::tun`) whose packets the
//! program reads and writes.
//!
//! - **open** gives a descriptor without an interface (`Object::Tun`):
//!   reads and writes are EBADFD, poll says ERR.
//! - **TUNSETIFF** (IFF_TUN, with or without IFF_NO_PI) makes the
//!   interface and ties it to the descriptor; the name may hold `%d`. Only
//!   uid 0 may (CAP_NET_ADMIN). Its address, mask, MTU and flags are set
//!   with netdevice(7)'s requests on any socket (`lx::netif`).
//! - **read** takes one packet, cut off at the buffer's end; it waits for
//!   one, or is EAGAIN with O_NONBLOCK. **write** is one packet to the
//!   system. Without IFF_NO_PI four bytes stand before each: flags (1: the
//!   packet was cut off; little endian) and the protocol's Ethernet
//!   number (big endian).
//! - **poll**: readable with a packet waiting, writable while the
//!   interface is up.
//! - The **last close** of the description ends the interface.
//!
//! Not built, each EINVAL and in the ledger: TAP (Ethernet frames),
//! several queues, the virtio header, offloads, an interface that stays
//! after the close (TUNSETPERSIST), its owner and group.
//!
//! Observability: the interface's making, each change and its end are log
//! lines and `events=net` events (`net::tun`), with the packets each way
//! at the end; each descriptor and interface is in the state dump.

use super::dispatch::{Call, Result};
use super::errno::{
    EAGAIN, EBADFD, EBUSY, EEXIST, EFAULT, EINVAL, EIO, ENODEV, ENOMEM, ENOSPC, EPERM,
};
use super::netif::IfReq;
use super::state::{Fd, Object};
use crate::mm::heap::KArc;
use crate::net::tun::{self, Fail, Link, Name};
use crate::nt::{ledger, platform};
use crate::sync::IrqMutex;
use crate::unix::Waiters;
use alloc::vec::Vec;

// linux/if_tun.h.
const TUNSETNOCSUM: u32 = 0x4004_54c8;
const TUNSETIFF: u32 = 0x4004_54ca;
const TUNGETFEATURES: u32 = 0x8004_54cf;
const TUNSETOFFLOAD: u32 = 0x4004_54d0;
const TUNGETIFF: u32 = 0x8004_54d2;
const IFF_TUN: u16 = 0x0001;
const IFF_NO_PI: u16 = 0x1000;
/// IFF_ONE_QUEUE: accepted, and nothing since Linux 3.8.
const IFF_ONE_QUEUE: u16 = 0x2000;
/// The bytes before a packet without IFF_NO_PI, and their flag for one
/// that was cut off.
const HEAD: usize = 4;
const TUN_PKT_STRIP: u16 = 1;
/// The longest packet, with its four bytes.
const LONGEST: usize = HEAD + 65535;

/// An open `/dev/net/tun`.
pub struct Tun {
    attached: IrqMutex<Option<Attached>>,
    /// Who waits for a packet (and for the interface itself).
    pub waiters: KArc<Waiters>,
}

#[derive(Clone)]
struct Attached {
    link: KArc<Link>,
    name: Name,
    flags: u16,
}

impl Tun {
    fn attached(&self) -> core::result::Result<Attached, u16> {
        self.attached.lock().clone().ok_or(EBADFD)
    }
}

/// open(2) of `/dev/net/tun`.
pub fn open(call: &Call<'_>, nonblock: bool, cloexec: bool) -> Result {
    let waiters = KArc::try_new(Waiters::default()).map_err(|_| ENOMEM)?;
    let tun = KArc::try_new(Tun { attached: IrqMutex::new(None), waiters }).map_err(|_| ENOMEM)?;
    let f = KArc::try_new(Fd::new(Object::Tun(tun), nonblock)).map_err(|_| ENOMEM)?;
    call.lx.install_from(f, cloexec, 0)
}

/// The description's last descriptor closed (`state`'s `Fd`): its
/// interface goes.
pub fn closed(t: &Tun) {
    let attached = t.attached.lock().take();
    if let Some(a) = attached {
        tun::gone(&a.link);
    }
}

pub fn ioctl(call: &Call<'_>, t: &Tun, request: u32, arg: u64) -> Result {
    match request {
        TUNSETIFF => attach(call, t, arg),
        TUNGETIFF => {
            let a = t.attached()?;
            let mut r = IfReq::named(&a.name);
            r.set_u16(a.flags);
            r.write(call, arg)
        }
        TUNGETFEATURES => {
            let features = u32::from(IFF_TUN | IFF_NO_PI | IFF_ONE_QUEUE);
            call.process.write(arg, &features.to_le_bytes()).map_err(|_| EFAULT)?;
            Ok(0)
        }
        // Checksums are always made and checked; no offload is ever on.
        TUNSETNOCSUM => t.attached().map(|_| 0),
        TUNSETOFFLOAD if arg == 0 => t.attached().map(|_| 0),
        _ => {
            ledger::record("ioctl", "linux option missing", u64::from(request));
            Err(EINVAL)
        }
    }
}

fn attach(call: &Call<'_>, t: &Tun, arg: u64) -> Result {
    let mut r = IfReq::read(call, arg)?;
    if t.attached.lock().is_some() {
        return Err(EEXIST);
    }
    let flags = r.u16();
    if flags & !(IFF_NO_PI | IFF_ONE_QUEUE) != IFF_TUN {
        ledger::record(
            "ioctl",
            "linux option missing",
            u64::from(TUNSETIFF) << 16 | u64::from(flags),
        );
        return Err(EINVAL);
    }
    if super::identity::of_process(&call.process).uid != 0 {
        return Err(EPERM);
    }
    let flags = flags & (IFF_TUN | IFF_NO_PI);
    let (link, name) = tun::make(&r.name(), super::netif::TUN_FLAGS, &t.waiters, call.process.id)
        .map_err(|e| match e {
        Fail::InUse if is_tun(&r.name()) => EBUSY,
        Fail::NoMemory => ENOMEM,
        Fail::NoSlot => ENOSPC,
        _ => EINVAL,
    })?;
    {
        let mut attached = t.attached.lock();
        if attached.is_some() {
            // Another thread was first.
            drop(attached);
            tun::gone(&link);
            return Err(EEXIST);
        }
        *attached = Some(Attached { link, name, flags });
    }
    t.waiters.wake_all();
    r.set_name(&name);
    r.set_u16(flags);
    r.write(call, arg)
}

/// Whether the interface named `name` is a TUN one.
fn is_tun(name: &[u8]) -> bool {
    Name::of(name).and_then(|n| tun::named(&n)).is_some_and(|i| i.kind == tun::Kind::Tun)
}

/// Waits until a packet may be there; EAGAIN for a non-blocking
/// descriptor. Ok(()) to look again.
fn wait_for(call: &Call<'_>, f: &Fd, t: &Tun, link: &Link) -> core::result::Result<(), u16> {
    if f.nonblock() {
        return Err(EAGAIN);
    }
    let me = platform::current();
    t.waiters.add(me).map_err(|_| ENOMEM)?;
    super::wait::prepare(call, None);
    if link.counts().0 > 0 {
        // It came between the first look and joining the queue.
        t.waiters.remove(me);
        super::wait::abandon();
        return Ok(());
    }
    let r = super::wait::block(call);
    t.waiters.remove(me);
    r
}

/// The next packet as a read of `count` bytes gives it: with its four
/// bytes unless IFF_NO_PI, cut off at `count`.
pub fn take(call: &Call<'_>, f: &Fd, t: &Tun, count: u64) -> core::result::Result<Vec<u8>, u16> {
    let a = t.attached()?;
    let head = if a.flags & IFF_NO_PI == 0 { HEAD } else { 0 };
    let count = count.min(LONGEST as u64) as usize;
    if count < head {
        return Err(EINVAL);
    }
    let mut packet = loop {
        match a.link.take() {
            Some(packet) => break packet,
            None => wait_for(call, f, t, &a.link)?,
        }
    };
    let room = count - head;
    if head > 0 {
        let flags = if packet.len() > room { TUN_PKT_STRIP } else { 0 };
        let protocol = ethernet_number(&packet).unwrap_or(0);
        if packet.try_reserve(HEAD).is_err() {
            return Err(ENOMEM);
        }
        // Room was reserved.
        let len = packet.len();
        packet.resize(len + HEAD, 0);
        packet.copy_within(..len, HEAD);
        packet[..2].copy_from_slice(&flags.to_le_bytes());
        packet[2..HEAD].copy_from_slice(&protocol.to_be_bytes());
    }
    packet.truncate(count);
    Ok(packet)
}

pub fn read(call: &Call<'_>, f: &Fd, t: &Tun, buf: u64, count: u64) -> Result {
    let packet = take(call, f, t, count)?;
    call.process.write(buf, &packet).map_err(|_| EFAULT)?;
    Ok(packet.len() as u64)
}

/// The protocol's number in an Ethernet frame, by the packet's version.
fn ethernet_number(packet: &[u8]) -> Option<u16> {
    match packet.first()? >> 4 {
        4 => Some(0x0800),
        6 => Some(0x86dd),
        _ => None,
    }
}

pub fn write(call: &Call<'_>, t: &Tun, buf: u64, count: u64) -> Result {
    let a = t.attached()?;
    if count > LONGEST as u64 {
        return Err(EINVAL);
    }
    let mut data = Vec::new();
    data.try_reserve_exact(count as usize).map_err(|_| ENOMEM)?;
    data.resize(count as usize, 0);
    call.process.read(buf, &mut data).map_err(|_| EFAULT)?;
    send(&a, data)
}

/// A write whose bytes are in the kernel already (writev's pieces
/// together are one packet).
pub fn write_bytes(t: &Tun, data: &[u8]) -> Result {
    use crate::mm::heap::TryVec;
    let a = t.attached()?;
    if data.len() > LONGEST {
        return Err(EINVAL);
    }
    let mut copy = Vec::new();
    copy.try_extend_from_slice(data).map_err(|_| ENOMEM)?;
    send(&a, copy)
}

fn send(a: &Attached, mut packet: Vec<u8>) -> Result {
    let count = packet.len() as u64;
    if a.flags & IFF_NO_PI == 0 {
        if packet.len() < HEAD {
            return Err(EINVAL);
        }
        packet.copy_within(HEAD.., 0);
        packet.truncate(packet.len() - HEAD);
    } else if ethernet_number(&packet).is_none() {
        return Err(EINVAL);
    }
    tun::write(&a.link, packet).map_err(|e| match e {
        Fail::Down => EIO,
        Fail::NoMemory => ENOMEM,
        _ => ENODEV,
    })?;
    Ok(count)
}

/// What poll reports now.
pub fn readiness(t: &Tun) -> u16 {
    use super::socket::{POLLERR, POLLIN, POLLOUT, POLLRDNORM, POLLWRNORM};
    let Ok(a) = t.attached() else { return POLLERR };
    let readable = if a.link.counts().0 > 0 { POLLIN | POLLRDNORM } else { 0 };
    readable | if a.link.is_up() { POLLOUT | POLLWRNORM } else { 0 }
}

/// Packets that came so far (epoll's EPOLLET).
pub fn changes(t: &Tun) -> u64 {
    t.attached().map_or(0, |a| a.link.counts().1)
}

/// The descriptor's line in the state dump.
pub fn describe(pid: u64, fd: usize, t: &Tun) {
    match t.attached() {
        Ok(a) => {
            let (waiting, _, _) = a.link.counts();
            crate::info!(
                "lx: pid {pid} fd {fd}: /dev/net/tun as {}, {waiting} packets to read, {} waiting",
                a.name,
                t.waiters.len()
            );
        }
        Err(_) => crate::info!("lx: pid {pid} fd {fd}: /dev/net/tun without an interface"),
    }
}
