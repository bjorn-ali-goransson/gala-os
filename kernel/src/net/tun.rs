//! TUN interfaces: network interfaces whose packets a program reads and
//! writes (Linux's `/dev/net/tun`, `lx::tun`), and the interfaces by name
//! with their addresses, masks, MTUs and up and down (netdevice(7)'s
//! requests, `lx::netif`). Design: docs/ARCHITECTURE.md, "Networking",
//! "TUN interfaces".
//!
//! A TUN interface is a card (`card::Card::Tun`) in a slot of the stack's,
//! without an Ethernet: what the stack sends on it waits in the program's
//! queue (`Link`), what the program writes is the stack's next received
//! packet. The queue holds `QUEUE` packets; with the program not reading,
//! what comes after is dropped, as Linux drops it. A packet the program
//! writes is answered before its write returns (a ping's reply is there to
//! read at once), because the write polls the interface itself.
//!
//! It is there from `make` until the program's last descriptor closes
//! (`gone`). Its slot then stays, absent, as an unplugged USB adapter's
//! does: sockets that were on it keep valid handles.
//!
//! Locks: the stack's, then a `Link`'s, then its waiters'.

use super::card::Card;
use super::tcp::{
    MAX_CARDS, NetError, Nic, SIDES, Side, Stack, slot_for, with_stack, with_stack_quiet,
};
use crate::mm::heap::KArc;
use crate::sync::IrqMutex;
use crate::unix::Waiters;
use alloc::collections::VecDeque;
use alloc::vec::Vec;
use core::fmt;
use core::sync::atomic::{AtomicBool, Ordering};
use smoltcp::phy::{DeviceCapabilities, Medium};

/// As `tcp::log`: the host tests drive these paths, and have no console.
macro_rules! log {
    ($level:ident, $($arg:tt)*) => {
        if cfg!(not(test)) {
            $level!($($arg)*);
        }
    };
}

/// Packets that wait for the program (Linux's txqueuelen for TUN).
pub const QUEUE: usize = 500;
/// The most interfaces at once, loopback among them.
pub const MOST: usize = SIDES;
pub const DEFAULT_MTU: usize = 1500;
/// The MTUs it may have: an IPv4 packet's least (RFC 791) and most.
pub const MTUS: core::ops::RangeInclusive<usize> = 68..=65535;

/// An interface's name: 1 to 15 bytes.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Name([u8; 16]);

impl Name {
    /// The name in `bytes` (up to a NUL), if it can be one: not empty,
    /// "." or "..", no slash, colon or white space.
    pub fn of(bytes: &[u8]) -> Option<Name> {
        let n = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
        let bytes = &bytes[..n];
        let bad = |b: &u8| matches!(b, b'/' | b':') || b.is_ascii_whitespace();
        if n == 0 || n > 15 || bytes == b"." || bytes == b".." || bytes.iter().any(bad) {
            return None;
        }
        let mut name = [0; 16];
        name[..n].copy_from_slice(bytes);
        Some(Name(name))
    }

    /// `prefix`, `number` and `rest` together.
    pub(super) fn numbered(prefix: &[u8], number: usize, rest: &[u8]) -> Option<Name> {
        let mut digits = [0u8; 20];
        let mut at = digits.len();
        let mut left = number;
        loop {
            at -= 1;
            digits[at] = b'0' + (left % 10) as u8;
            left /= 10;
            if left == 0 {
                break;
            }
        }
        let mut name = [0u8; 16];
        for (at, &b) in prefix.iter().chain(&digits[at..]).chain(rest).enumerate() {
            *name.get_mut(at).filter(|_| at < 15)? = b;
        }
        Name::of(&name)
    }

    /// Its bytes, the rest of the 16 zero.
    pub fn padded(&self) -> [u8; 16] {
        self.0
    }

    pub fn as_bytes(&self) -> &[u8] {
        let n = self.0.iter().position(|&b| b == 0).unwrap_or(16);
        &self.0[..n]
    }
}

impl fmt::Display for Name {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for chunk in self.as_bytes().utf8_chunks() {
            f.write_str(chunk.valid())?;
            if !chunk.invalid().is_empty() {
                f.write_str("\u{fffd}")?;
            }
        }
        Ok(())
    }
}

/// Why an interface could not be made, changed or written to.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Fail {
    /// No interface has the name.
    NoDevice,
    /// Another interface has it.
    InUse,
    /// Not a name, a mask, an MTU.
    Invalid,
    /// It has no address.
    NoAddress,
    /// The interface is down.
    Down,
    /// Every slot is taken.
    NoSlot,
    NoMemory,
    /// gala changes TUN interfaces only.
    NotATun,
    /// There is no network stack.
    NoStack,
}

impl From<NetError> for Fail {
    fn from(_: NetError) -> Fail {
        Fail::NoStack
    }
}

/// What the program's descriptor and the stack's card share: the packets
/// that wait for the program.
pub struct Link {
    queue: IrqMutex<Waiting>,
    /// As the card's `Nic::link`: whether the interface is set up.
    up: AtomicBool,
    /// Who waits for a packet (the descriptor's).
    waiters: KArc<Waiters>,
}

#[derive(Default)]
struct Waiting {
    packets: VecDeque<Vec<u8>>,
    /// Packets put in since it was made, and dropped with it full.
    arrived: u64,
    dropped: u64,
}

impl Link {
    fn new(waiters: KArc<Waiters>) -> Link {
        Link { queue: IrqMutex::new(Waiting::default()), up: AtomicBool::new(false), waiters }
    }

    /// The next packet for the program.
    pub fn take(&self) -> Option<Vec<u8>> {
        self.queue.lock().packets.pop_front()
    }

    pub fn is_up(&self) -> bool {
        self.up.load(Ordering::Relaxed)
    }

    /// Packets waiting now, put in since it was made, and dropped.
    pub fn counts(&self) -> (usize, u64, u64) {
        let q = self.queue.lock();
        (q.packets.len(), q.arrived, q.dropped)
    }

    /// Puts a packet in the program's queue, or drops it with the queue
    /// full or no memory for its place.
    fn put(&self, packet: Vec<u8>) {
        {
            let mut q = self.queue.lock();
            if q.packets.len() >= QUEUE || q.packets.try_reserve(1).is_err() {
                q.dropped += 1;
                return;
            }
            // Room was reserved.
            q.packets.push_back(packet);
            q.arrived += 1;
        }
        self.waiters.wake_all();
    }
}

/// The card of a TUN interface: the stack's end.
pub struct Tun {
    pub name: Name,
    /// None once the last descriptor closed: the slot is free.
    link: Option<KArc<Link>>,
    mtu: usize,
    /// What `set_up` was given besides up and down (`lx::netif`'s bits).
    flags: u16,
    /// The interface's own address: what is sent to it comes back.
    own: Option<[u8; 4]>,
    /// For the stack: what the program wrote, what was sent to `own`.
    arrived: VecDeque<Vec<u8>>,
    /// Packets the program wrote, and packets too long or without memory.
    written: u64,
    lost: u64,
}

impl Tun {
    pub fn present(&self) -> bool {
        self.link.is_some()
    }

    pub(super) fn set_own(&mut self, own: Option<[u8; 4]>) {
        self.own = own;
    }

    pub fn mtu(&self) -> usize {
        self.mtu
    }

    /// The next packet for the stack, and room for what it answers.
    pub(super) fn receive(&mut self) -> Option<(Vec<u8>, Vec<u8>)> {
        self.arrived.front()?;
        let answer = self.room()?;
        Some((self.arrived.pop_front()?, answer))
    }

    /// The next packet for the stack.
    pub(super) fn take(&mut self) -> Option<Vec<u8>> {
        self.arrived.pop_front()
    }

    /// Room for a packet to send; None without memory (the stack tries
    /// again at its next poll).
    pub(super) fn room(&self) -> Option<Vec<u8>> {
        let mut packet = Vec::new();
        packet.try_reserve_exact(self.mtu).ok()?;
        Some(packet)
    }

    /// Sends the `len` bytes `fill` writes, in `packet` (from `room`).
    pub(super) fn send<R>(
        &mut self,
        mut packet: Vec<u8>,
        len: usize,
        fill: impl FnOnce(&mut [u8]) -> R,
    ) -> R {
        // Within the reserved capacity: the stack keeps to the MTU.
        packet.resize(len.min(self.mtu), 0);
        let result = fill(&mut packet);
        // Fault injection: the packet is lost.
        if crate::failpoint::hit(crate::failpoint::Point::NetTx) {
            self.lost += 1;
            return result;
        }
        let to = packet.get(16..20).filter(|_| packet[0] >> 4 == 4);
        if self.own.is_some_and(|own| to == Some(&own)) {
            if self.arrived.len() < QUEUE && self.arrived.try_reserve(1).is_ok() {
                self.arrived.push_back(packet);
            } else {
                self.lost += 1;
            }
        } else if let Some(link) = &self.link {
            link.put(packet);
        }
        result
    }

    pub(super) fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps
    }
}

/// How the state dump and `gone` say what passed.
impl fmt::Display for Tun {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (waiting, read, dropped) = self.link.as_ref().map_or((0, 0, 0), |l| l.counts());
        write!(
            f,
            "{} packets to the program ({waiting} waiting, {dropped} dropped with its queue full), {} from it, {} lost",
            read, self.written, self.lost
        )
    }
}

/// What kind of interface it is.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Loopback,
    Ethernet,
    Tun,
}

/// An interface, as netdevice(7)'s requests show it.
#[derive(Clone, Copy, Debug)]
pub struct Interface {
    pub name: Name,
    /// Its number: loopback 1, a card 2 and its slot.
    pub index: u32,
    pub kind: Kind,
    /// Set up (loopback and real cards always are), and its link there.
    pub up: bool,
    pub running: bool,
    pub address: Option<[u8; 4]>,
    pub prefix: u8,
    pub mtu: usize,
    pub mac: [u8; 6],
    /// A TUN interface's further flags, as it was made or `set_up` with.
    pub flags: u16,
}

impl Side {
    /// Its number as an interface.
    pub(super) fn number(self) -> u32 {
        match self {
            Side::Lo => 1,
            Side::Card(n) => 2 + u32::from(n),
        }
    }
}

fn tun_in(s: &mut Stack, n: usize) -> Option<&mut Tun> {
    match &mut s.card_mut(n)?.iface.dev {
        Card::Tun(t) => Some(t),
        _ => None,
    }
}

fn describe(s: &Stack, side: Side) -> Option<Interface> {
    use smoltcp::phy::Device;
    let Side::Card(n) = side else {
        return Some(Interface {
            name: Name::of(b"lo")?,
            index: side.number(),
            kind: Kind::Loopback,
            up: true,
            running: true,
            address: Some([127, 0, 0, 1]),
            prefix: 8,
            mtu: super::loopback::MTU,
            mac: [0; 6],
            flags: 0,
        });
    };
    let c = s.card(usize::from(n)).filter(|c| c.present())?;
    let (name, kind, up) = match &c.iface.dev {
        Card::Tun(t) => (t.name, Kind::Tun, c.link),
        _ => (Name::numbered(b"eth", usize::from(n), b"")?, Kind::Ethernet, true),
    };
    Some(Interface {
        name,
        index: side.number(),
        kind,
        up,
        running: c.link,
        address: c.ip,
        prefix: c.prefix,
        mtu: c.iface.dev.capabilities().ip_mtu(),
        mac: c.mac,
        flags: if let Card::Tun(t) = &c.iface.dev { t.flags } else { 0 },
    })
}

fn sides() -> impl Iterator<Item = Side> {
    core::iter::once(Side::Lo).chain((0..MAX_CARDS).map(|n| Side::Card(n as u8)))
}

/// The interface called `name`.
pub(super) fn name_in(s: &Stack, name: &Name) -> Option<Side> {
    sides().find(|&side| describe(s, side).is_some_and(|i| i.name == *name))
}

/// The interfaces there now, in the order of their numbers, into `out`;
/// how many.
pub fn interfaces(out: &mut [Option<Interface>; MOST]) -> usize {
    with_stack_quiet(|s| {
        let mut len = 0;
        for i in sides().filter_map(|side| describe(s, side)) {
            out[len] = Some(i);
            len += 1;
        }
        Ok(len)
    })
    .unwrap_or(0)
}

/// The interface named `name`.
pub fn named(name: &Name) -> Option<Interface> {
    with_stack_quiet(|s| Ok(sides().filter_map(|side| describe(s, side)).find(|i| i.name == *name)))
        .ok()
        .flatten()
}

/// The interface with number `index`.
pub fn numbered(index: u32) -> Option<Interface> {
    with_stack_quiet(|s| {
        Ok(sides().find(|side| side.number() == index).and_then(|d| describe(s, d)))
    })
    .ok()
    .flatten()
}

/// Makes a TUN interface called `wanted` (with `%d` in it, the first
/// number that gives a free name; empty: `tun%d`), down, without an
/// address, with the further `flags`; `waiters` are woken by its packets. `pid` is the program's,
/// for the log.
pub fn make(
    wanted: &[u8],
    flags: u16,
    waiters: &KArc<Waiters>,
    pid: u64,
) -> Result<(KArc<Link>, Name), Fail> {
    let end = wanted.iter().position(|&b| b == 0).unwrap_or(wanted.len());
    let wanted = if end == 0 { b"tun%d" } else { &wanted[..end] };
    let link = KArc::try_new(Link::new(waiters.clone())).map_err(|_| Fail::NoMemory)?;
    let made = with_stack(|s| Ok(place(s, wanted, flags, &link)))??;
    let (name, index) = made;
    log!(
        info,
        "net: {name} made by pid {pid} (a TUN interface, interface {index}): down, no address"
    );
    event("tun made", &name, index, format_args!(r#","pid":{pid}"#));
    Ok((link, name))
}

fn event(what: &str, name: &Name, index: u32, rest: fmt::Arguments<'_>) {
    struct Quoted<'a>(&'a Name);
    impl fmt::Display for Quoted<'_> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            let text = core::str::from_utf8(self.0.as_bytes()).unwrap_or("?");
            write!(f, "{}", crate::events::Str(text))
        }
    }
    crate::events::emit(
        crate::events::Category::Net,
        what,
        format_args!(r#""name":{},"index":{index}{rest}"#, Quoted(name)),
    );
}

/// `make` in the stack: the name chosen, the slot taken.
fn place(s: &mut Stack, wanted: &[u8], flags: u16, link: &KArc<Link>) -> Result<(Name, u32), Fail> {
    let taken =
        |s: &Stack, name: &Name| sides().filter_map(|d| describe(s, d)).any(|i| i.name == *name);
    let name = match wanted.windows(2).position(|w| w == b"%d") {
        None => {
            let name = Name::of(wanted).ok_or(Fail::Invalid)?;
            if taken(s, &name) {
                return Err(Fail::InUse);
            }
            name
        }
        // One of the first SIDES + 1 numbers is free.
        Some(at) => (0..=SIDES)
            .map(|n| Name::numbered(&wanted[..at], n, &wanted[at + 2..]).ok_or(Fail::Invalid))
            .find(|name| name.is_err() || name.is_ok_and(|name| !taken(s, &name)))
            .ok_or(Fail::NoSlot)??,
    };
    // A slot a TUN interface left first, then a new one, and an unplugged
    // adapter's (its number is kept for it) last.
    let mut slots = [(None, false); MAX_CARDS];
    for (n, slot) in slots.iter_mut().enumerate() {
        if let Some(c) = s.card(n) {
            *slot = (Some(c.mac), c.present());
        }
    }
    let Some(n) = slot_for(&slots, [0; 6]) else {
        log!(warn, "net: {name} is not made: {MAX_CARDS} cards are in use");
        return Err(Fail::NoSlot);
    };
    let tun = Card::Tun(Tun {
        name,
        link: Some(link.clone()),
        mtu: DEFAULT_MTU,
        flags,
        own: None,
        arrived: VecDeque::new(),
        written: 0,
        lost: 0,
    });
    match s.card_mut(n) {
        Some(c) => {
            c.iface.renew(tun);
            c.mac = [0; 6];
            c.metric = super::route::interface_metric(super::route::TUN_SPEED);
            c.link = false;
            c.held = None;
        }
        None => s.cards[n] = Some(Nic::tun(tun).ok_or(Fail::NoMemory)?),
    }
    s.switch_new(n, &name);
    // The sockets bound to every address take its packets too.
    super::udp::extend(s, Side::Card(n as u8));
    Ok((name, Side::Card(n as u8).number()))
}

/// The slot of `link`'s interface.
fn slot_of(s: &Stack, link: &KArc<Link>) -> Option<usize> {
    (0..MAX_CARDS).find(|&n| {
        s.card(n).is_some_and(|c| match &c.iface.dev {
            Card::Tun(t) => t.link.as_ref().is_some_and(|l| KArc::ptr_eq(l, link)),
            _ => false,
        })
    })
}

/// The last descriptor of `link`'s interface closed: it goes, with its
/// address and its packets.
pub fn gone(link: &KArc<Link>) {
    let _ = with_stack(|s| {
        let Some(n) = slot_of(s, link) else { return Ok(()) };
        let index = Side::Card(n as u8).number();
        let Some(c) = s.card_mut(n) else { return Ok(()) };
        c.configure(None, 0, None);
        c.link = false;
        (c.forwards, c.shares) = (false, false);
        let Card::Tun(t) = &mut c.iface.dev else { return Ok(()) };
        log!(info, "net: {} is gone (interface {index}): {t}", t.name);
        let (_, read, dropped) = link.counts();
        event(
            "tun gone",
            &t.name,
            index,
            format_args!(
                r#","to_program":{read},"from_program":{},"dropped":{dropped}"#,
                t.written
            ),
        );
        t.link = None;
        t.arrived = VecDeque::new();
        Ok(())
    });
}

/// A packet the program wrote: the stack has dealt with it, and what it
/// answers is in the queue, when this returns.
pub fn write(link: &KArc<Link>, packet: Vec<u8>) -> Result<(), Fail> {
    let more = with_stack_quiet(|s| {
        let Some(n) = slot_of(s, link) else { return Ok(Err(Fail::NoDevice)) };
        if !s.card(n).is_some_and(|c| c.link) {
            return Ok(Err(Fail::Down));
        }
        let Some(t) = tun_in(s, n) else { return Ok(Err(Fail::NoDevice)) };
        if t.arrived.try_reserve(1).is_err() {
            return Ok(Err(Fail::NoMemory));
        }
        // Room was reserved.
        t.arrived.push_back(packet);
        t.written += 1;
        Ok(Ok(s.ingress_written(n)))
    })??;
    if more {
        super::tcp::kick();
    }
    Ok(())
}

/// Changes the TUN interface `name` by `change`.
fn change<R>(
    name: &Name,
    change: impl FnOnce(&mut Nic, u32) -> Result<R, Fail>,
) -> Result<R, Fail> {
    with_stack(|s| {
        let Some(i) = sides().filter_map(|d| describe(s, d)).find(|i| i.name == *name) else {
            return Ok(Err(Fail::NoDevice));
        };
        if i.kind != Kind::Tun {
            return Ok(Err(Fail::NotATun));
        }
        let Some(c) = s.card_mut(i.index as usize - 2) else { return Ok(Err(Fail::NoDevice)) };
        Ok(change(c, i.index))
    })?
}

/// Gives the interface an address with a prefix of 32 (None: takes it
/// away). Its packets go there alone until `set_prefix`.
pub fn set_address(name: &Name, address: Option<[u8; 4]>) -> Result<(), Fail> {
    change(name, |c, index| {
        c.configure(address, 32, None);
        log_address(name, c, index);
        Ok(())
    })
}

pub fn set_prefix(name: &Name, prefix: u8) -> Result<(), Fail> {
    change(name, |c, index| {
        let address = c.ip.ok_or(Fail::NoAddress)?;
        c.configure(Some(address), prefix, None);
        log_address(name, c, index);
        Ok(())
    })
}

fn log_address(name: &Name, c: &Nic, index: u32) {
    use super::dhcp::Dotted;
    match c.ip {
        Some(ip) => log!(info, "net: {name}: address {}/{}", Dotted(ip), c.prefix),
        None => log!(info, "net: {name}: no address"),
    }
    event(
        "tun address",
        name,
        index,
        format_args!(r#","address":"{}","prefix":{}"#, Dotted(c.ip.unwrap_or_default()), c.prefix),
    );
}

/// Sets how long its packets may be.
pub fn set_mtu(name: &Name, mtu: usize) -> Result<(), Fail> {
    if !MTUS.contains(&mtu) {
        // No such interface comes first.
        named(name).ok_or(Fail::NoDevice)?;
        return Err(Fail::Invalid);
    }
    change(name, |c, _| {
        let Card::Tun(t) = &mut c.iface.dev else { return Err(Fail::NotATun) };
        t.mtu = mtu;
        // smoltcp reads a device's MTU when its interface is made.
        c.iface.remake();
        c.configure(c.ip, c.prefix, c.gateway);
        log!(info, "net: {name}: MTU {mtu}");
        Ok(())
    })
}

/// Sets the interface up (packets pass) or down, and its further `flags`.
/// Its address stays.
pub fn set_up(name: &Name, up: bool, flags: u16) -> Result<(), Fail> {
    change(name, |c, index| {
        let Card::Tun(t) = &mut c.iface.dev else { return Err(Fail::NotATun) };
        t.flags = flags;
        if let Some(link) = &t.link {
            link.up.store(up, Ordering::Relaxed);
            // It can be written to now, or no more.
            link.waiters.wake_all();
        }
        if c.link != up {
            c.link = up;
            let what = if up { "up" } else { "down" };
            log!(info, "net: {name}: {what}");
            event(if up { "link up" } else { "link down" }, name, index, format_args!(""));
        }
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::super::tcp::testing::{adapter, end, loopback_stack, plugged, poll, turn};
    use super::super::tcp::{Addr, Owner};
    use super::super::{Ip, udp};
    use super::*;

    fn tun(name: &[u8]) -> (KArc<Link>, Name) {
        make(name, 0, &KArc::try_new(Waiters::default()).unwrap(), 1).unwrap()
    }

    /// An IPv4 UDP packet without a checksum (0: none made).
    fn datagram(from: ([u8; 4], u16), to: ([u8; 4], u16), data: &[u8]) -> Vec<u8> {
        let len = 28 + data.len();
        let mut p = vec![0u8; len];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&(len as u16).to_be_bytes());
        p[8] = 64;
        p[9] = 17;
        p[12..16].copy_from_slice(&from.0);
        p[16..20].copy_from_slice(&to.0);
        let mut sum: u32 =
            p[..20].chunks(2).map(|c| u32::from(u16::from_be_bytes([c[0], c[1]]))).sum();
        sum = (sum & 0xffff) + (sum >> 16);
        sum = (sum & 0xffff) + (sum >> 16);
        p[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
        p[20..22].copy_from_slice(&from.1.to_be_bytes());
        p[22..24].copy_from_slice(&to.1.to_be_bytes());
        p[24..26].copy_from_slice(&((8 + data.len()) as u16).to_be_bytes());
        p[28..].copy_from_slice(data);
        p
    }

    const OWN: [u8; 4] = [10, 9, 0, 1];
    const FAR: [u8; 4] = [10, 9, 0, 2];

    fn addr(ip: [u8; 4], port: u16) -> Addr {
        Addr { ip: Ip::V4(ip), port }
    }

    #[test]
    fn names() {
        assert_eq!(Name::of(b"tun0\0rest").unwrap().as_bytes(), b"tun0");
        for bad in [&b""[..], b".", b"..", b"a/b", b"a b", b"a:b", b"sixteen-letters-"] {
            assert_eq!(Name::of(bad), None);
        }
        assert_eq!(Name::numbered(b"t", 120, b"x").unwrap().as_bytes(), b"t120x");
        assert_eq!(Name::numbered(b"fifteen-letters", 1, b""), None);
    }

    /// Names with a number take the first free one; a name is free again
    /// once its interface is gone, and so is its slot.
    #[test]
    fn made_and_gone() {
        let _turn = turn();
        loopback_stack();
        let (a, name) = tun(b"");
        assert_eq!(name.as_bytes(), b"tun0");
        let (_b, name) = tun(b"tun%d");
        assert_eq!(name.as_bytes(), b"tun1");
        let waiters = KArc::try_new(Waiters::default()).unwrap();
        assert_eq!(make(b"tun1", 0, &waiters, 1).err(), Some(Fail::InUse));
        assert_eq!(make(b"lo", 0, &waiters, 1).err(), Some(Fail::InUse));
        assert_eq!(make(b"a/b", 0, &waiters, 1).err(), Some(Fail::Invalid));
        let index = named(&Name::of(b"tun0").unwrap()).unwrap().index;
        gone(&a);
        assert!(named(&Name::of(b"tun0").unwrap()).is_none());
        assert_eq!(write(&a, vec![0x45; 20]), Err(Fail::NoDevice));
        let (_c, name) = tun(b"");
        let i = named(&name).unwrap();
        assert_eq!((name.as_bytes(), i.index), (&b"tun0"[..], index));
        assert_eq!((i.up, i.address, i.mtu), (false, None, DEFAULT_MTU));
        end();
    }

    /// Datagrams both ways through a socket bound to every address before
    /// the interface came; the queue's limit; nothing passes while it is
    /// down.
    #[test]
    fn packets_pass_and_the_queue_is_limited() {
        let _turn = turn();
        loopback_stack();
        let socket = udp::bind(addr([0; 4], 5000), Owner::default()).unwrap();
        let (link, name) = tun(b"t");
        set_address(&name, Some(OWN)).unwrap();
        set_prefix(&name, 24).unwrap();
        assert_eq!(udp::send_to(socket, Some(addr(FAR, 7)), b"x"), Err(NetError::Unreachable));
        assert_eq!(write(&link, datagram((FAR, 7), (OWN, 5000), b"early")), Err(Fail::Down));
        set_up(&name, true, 0).unwrap();
        write(&link, datagram((FAR, 7), (OWN, 5000), b"hello")).unwrap();
        let mut buf = [0; 16];
        let got = udp::recv_from(socket, &mut buf, false).unwrap();
        assert_eq!((&buf[..got.copied], got.from), (&b"hello"[..], addr(FAR, 7)));
        for n in 0..QUEUE + 10 {
            assert_eq!(udp::send_to(socket, Some(addr(FAR, 7)), &[n as u8]), Ok(1));
        }
        assert_eq!(link.counts(), (QUEUE, QUEUE as u64, 10));
        let packet = link.take().unwrap();
        assert_eq!((&packet[12..16], &packet[16..20], packet[28]), (&OWN[..], &FAR[..], 0));
        gone(&link);
        assert_eq!(udp::send_to(socket, Some(addr(FAR, 7)), b"x"), Err(NetError::Unreachable));
        end();
    }

    /// What is sent to the interface's own address comes back, and not to
    /// the program; a smaller MTU keeps the address and the sockets.
    #[test]
    fn its_own_address_and_mtu() {
        let _turn = turn();
        loopback_stack();
        let socket = udp::bind(addr([0; 4], 5001), Owner::default()).unwrap();
        let (link, name) = tun(b"t");
        set_address(&name, Some(OWN)).unwrap();
        set_up(&name, true, 0).unwrap();
        assert_eq!(set_mtu(&name, 67), Err(Fail::Invalid));
        set_mtu(&name, 600).unwrap();
        udp::send_to(socket, Some(addr(OWN, 5001)), b"me").unwrap();
        poll();
        let mut buf = [0; 16];
        assert_eq!(udp::recv_from(socket, &mut buf, false).unwrap().copied, 2);
        assert_eq!(link.counts().0, 0);
        assert_eq!(named(&name).unwrap().mtu, 600);
        gone(&link);
        end();
    }

    /// A USB adapter takes the slot of an interface that is gone when no
    /// other is left: the slot gets an Ethernet again.
    #[test]
    fn a_card_after_an_interface() {
        let _turn = turn();
        loopback_stack();
        let mut links = [const { None }; MAX_CARDS];
        for link in &mut links {
            *link = Some(tun(b"").0);
        }
        let waiters = KArc::try_new(Waiters::default()).unwrap();
        assert_eq!(make(b"", 0, &waiters, 1).err(), Some(Fail::NoSlot));
        gone(links[0].as_ref().unwrap());
        plugged(&[adapter(1, [2, 0, 0, 0, 0, 9])]);
        let i = numbered(2).unwrap();
        assert_eq!((i.kind, i.mac), (Kind::Ethernet, [2, 0, 0, 0, 0, 9]));
        links.iter().skip(1).flatten().for_each(gone);
        end();
    }

    /// A socket kept to one interface does not use another.
    #[test]
    fn kept_to_one_interface() {
        let _turn = turn();
        loopback_stack();
        let (a, name) = tun(b"a");
        set_address(&name, Some(OWN)).unwrap();
        set_prefix(&name, 24).unwrap();
        set_up(&name, true, 0).unwrap();
        let only = |n| Owner { interface: Some(n), ..Owner::default() };
        let socket = udp::bind(addr([0; 4], 5002), only(1)).unwrap();
        assert_eq!(udp::send_to(socket, Some(addr(FAR, 7)), b"x"), Err(NetError::Unreachable));
        write(&a, datagram((FAR, 7), (OWN, 5002), b"x")).unwrap();
        assert!(udp::recv_from(socket, &mut [0; 4], false).is_err());
        udp::set_owner(socket, only(named(&name).unwrap().index)).unwrap();
        assert_eq!(udp::send_to(socket, Some(addr(FAR, 7)), b"x"), Ok(1));
        write(&a, datagram((FAR, 7), (OWN, 5002), b"x")).unwrap();
        assert_eq!(udp::recv_from(socket, &mut [0; 4], false).unwrap().copied, 1);
        gone(&a);
        end();
    }
}
