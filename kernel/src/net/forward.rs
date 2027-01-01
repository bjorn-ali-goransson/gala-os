//! Forwarding: packets that come in by one interface and leave by another,
//! and an interface that shares its address with what stands behind the
//! others (source NAT). Design: docs/ARCHITECTURE.md, "Networking",
//! "Forwarding".
//!
//! Two switches per interface, both off at first (`lx::sysctl`, the boot
//! option `share=`):
//! - **forwards**: a packet that comes in by it for an address that is not
//!   gala's goes on by the interface the routes say (`route::choose`).
//! - **shares its address**: what is forwarded out by it leaves under its
//!   address, and only answers to that come back in: nothing else that
//!   comes in by it is forwarded.
//!
//! This module decides and rewrites and has no stack in it: a packet and
//! the interfaces (`Way`) go in, a `Verdict` and the packets to send come
//! out (the host tests run it so). `net::tcp` hands it every packet before
//! the stack's own sockets see it, and sends (`net::neighbour` finds the
//! Ethernet addresses).
//!
//! A packet is read from a stranger: every length is checked before use,
//! a bad one is dropped and counted (`Counts`), and nothing here can panic
//! or take memory without bound. The connections of a shared address are in
//! a table of at most `MOST` (`Table`); with it full, one that nobody
//! answered yet makes room, and with none such the new one is refused (its
//! packet dropped): a connection that lives is never ended for a new one.
//!
//! IPv4 only, and through a shared address TCP, UDP and ICMP only.

use super::route::{Candidate, choose};
use super::tcp::MAX_CARDS;
use crate::mm::heap::TryVec;
use alloc::vec::Vec;
use core::fmt;

/// The most connections through shared addresses at once.
pub const MOST: usize = 16384;
/// The ports a shared address gives away, below the stack's own ephemeral
/// ones (49152 and up). One its sockets use is left out.
const PORTS: core::ops::RangeInclusive<u16> = 1024..=49151;
/// The ports tried for a new connection before it is refused.
const PORT_TRIES: u32 = 128;

const SECOND: u64 = 1_000_000_000;
/// How long a connection is kept without a packet: RFC 5382 REQ-5 (TCP that
/// stands: 2 h 4 min; that opens or closes: 4 min), RFC 4787 REQ-5 (UDP:
/// 2 min), RFC 5508 REQ-2 (ICMP: 60 s).
pub const TCP_STANDS: u64 = 7440 * SECOND;
pub const TCP_PASSES: u64 = 240 * SECOND;
pub const UDP_KEPT: u64 = 120 * SECOND;
pub const ICMP_KEPT: u64 = 60 * SECOND;
/// How long the rest of a packet in pieces is waited for.
const PIECES_KEPT: u64 = 30 * SECOND;
/// The packets in pieces known at once.
const PIECES: usize = 64;
/// ICMP errors made in a second, at most, and at once.
const ERRORS_A_SECOND: u64 = 1000;
const ERRORS_AT_ONCE: u64 = 50;
/// The longest ICMP error (RFC 1812 4.3.2.3).
const ERROR: usize = 576;
/// The longest piece a packet is cut in (a longer MTU is not used up).
const PIECE: usize = 1500;

const ICMP: u8 = 1;
const TCP: u8 = 6;
const UDP: u8 = 17;
const FIN: u8 = 1;
const SYN: u8 = 2;
const RST: u8 = 4;
const ACK: u8 = 16;

const UNREACHABLE: u8 = 3;
const TIME_EXCEEDED: u8 = 11;
/// ICMP's unreachable codes used here.
const NO_NET: u8 = 0;
const TOO_LONG: u8 = 4;

type Ip4 = [u8; 4];

/// An interface, as forwarding sees it (its place in `Ways` is its slot).
#[derive(Clone, Copy, Debug, Default)]
pub struct Way {
    pub route: Candidate,
    /// The longest IP packet it carries.
    pub mtu: usize,
    pub forwards: bool,
    pub shares: bool,
}

pub type Ways = [Option<Way>; MAX_CARDS];

/// What becomes of a packet.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Verdict {
    /// The stack's own: unchanged, for its sockets.
    Local,
    /// Sent on, answered or dropped.
    Done,
}

/// Where packets go: the interface's slot, the next hop, the packet.
pub type Send<'a> = &'a mut dyn FnMut(usize, Ip4, &[u8]);

/// What passed and what was dropped, for the state dump.
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct Counts {
    pub forwarded: u64,
    pub bytes: u64,
    /// ICMP errors sent.
    pub errors: u64,
    /// Dropped: not a whole, sound packet.
    pub broken: u64,
    /// From an address that is not behind the interface it came by.
    pub strange: u64,
    /// From outside a shared address, and no answer to anything.
    pub unasked: u64,
    pub no_route: u64,
    /// Its time to live ran out.
    pub expired: u64,
    /// Longer than the next interface carries, and not to be cut.
    pub too_long: u64,
    /// A protocol or a piece that has no connection.
    pub untranslated: u64,
    /// A new connection with the table full, without memory or a port.
    pub refused: u64,
    /// Connections nobody had answered that made room for new ones.
    pub displaced: u64,
}

impl fmt::Display for Counts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} packets forwarded ({} bytes), {} errors sent; dropped: {} broken, {} from a strange address, {} unasked, {} without a route, {} expired, {} too long, {} untranslated, {} refused; {} connections displaced",
            self.forwarded,
            self.bytes,
            self.errors,
            self.broken,
            self.strange,
            self.unasked,
            self.no_route,
            self.expired,
            self.too_long,
            self.untranslated,
            self.refused,
            self.displaced
        )
    }
}

fn be16(p: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes(*p.get(at..)?.first_chunk()?))
}

fn ip4(p: &[u8], at: usize) -> Option<Ip4> {
    p.get(at..)?.first_chunk().copied()
}

fn put(p: &mut [u8], at: usize, bytes: &[u8]) {
    if let Some(to) = p.get_mut(at..at + bytes.len()) {
        to.copy_from_slice(bytes);
    }
}

/// RFC 1071's sum, not folded to the end.
fn sum(p: &[u8]) -> u32 {
    let mut s = 0u64;
    let mut words = p.chunks_exact(2);
    for w in &mut words {
        s += u64::from(u16::from_be_bytes([w[0], w[1]]));
    }
    if let [b] = words.remainder() {
        s += u64::from(*b) << 8;
    }
    u32::from(fold(s))
}

fn fold(mut s: u64) -> u16 {
    while s > 0xffff {
        s = (s & 0xffff) + (s >> 16);
    }
    s as u16
}

/// What a checksum changes by when bytes under it do (RFC 1624).
#[derive(Clone, Copy, Default)]
struct Change(u64);

impl Change {
    fn of(mut self, old: &[u8], new: &[u8]) -> Change {
        for w in old.chunks_exact(2) {
            self.0 += u64::from(!u16::from_be_bytes([w[0], w[1]]));
        }
        self.0 += u64::from(sum(new));
        self
    }

    /// Brings the checksum at `at` up to date.
    fn apply(self, p: &mut [u8], at: usize) {
        if let Some(old) = be16(p, at) {
            let new = !fold(u64::from(!old) + self.0);
            put(p, at, &new.to_be_bytes());
        }
    }
}

/// An IPv4 header that was checked.
#[derive(Clone, Copy, Debug)]
struct Header {
    /// The header's length and the packet's.
    len: usize,
    total: usize,
    proto: u8,
    src: Ip4,
    dst: Ip4,
    id: u16,
    whole_only: bool,
    more: bool,
    /// Where this piece begins, in bytes.
    offset: usize,
    ttl: u8,
}

impl Header {
    /// The header of `p`, if `p` holds it whole. `inner`: a packet quoted in
    /// an ICMP error, which is cut off and may be changed on the way.
    fn read(p: &[u8], inner: bool) -> Option<Header> {
        let first = *p.first()?;
        let len = usize::from(first & 0xf) * 4;
        let total = usize::from(be16(p, 2)?);
        if first >> 4 != 4 || len < 20 || p.len() < len || total < len {
            return None;
        }
        if !inner && (total > p.len() || sum(&p[..len]) != 0xffff) {
            return None;
        }
        let pieces = be16(p, 6)?;
        let offset = usize::from(pieces & 0x1fff) * 8;
        if offset + (total - len) > 65535 {
            return None;
        }
        Some(Header {
            len,
            total,
            proto: p[9],
            src: ip4(p, 12)?,
            dst: ip4(p, 16)?,
            id: be16(p, 4)?,
            whole_only: pieces & 0x4000 != 0,
            more: pieces & 0x2000 != 0,
            offset,
            ttl: p[8],
        })
    }

    fn in_pieces(&self) -> bool {
        self.more || self.offset != 0
    }

    /// Whether the sender chose the way (a source route option), or the
    /// options are broken.
    fn steered(&self, p: &[u8]) -> bool {
        let mut rest = p.get(20..self.len).unwrap_or(&[]);
        while let [kind, more @ ..] = rest {
            match (kind, more) {
                (0, _) => return false,
                (1, _) => rest = more,
                (131 | 137, _) | (_, [] | [0 | 1, ..]) => return true,
                (_, [n, ..]) => match rest.get(usize::from(*n)..) {
                    Some(r) => rest = r,
                    None => return true,
                },
            }
        }
        false
    }
}

/// An address that is nobody's in particular: this net, loopback,
/// multicast, reserved, broadcast.
fn nobodys(a: Ip4) -> bool {
    a[0] == 0 || a[0] == 127 || a[0] >= 224
}

/// Link-local addresses stay on their link (RFC 3927 7).
fn stays(a: Ip4) -> bool {
    a[0] == 169 && a[1] == 254
}

fn all_ones(way: &Way, a: Ip4) -> bool {
    let (Some(own), 1..=30) = (way.route.address, way.route.prefix) else { return false };
    let hosts = u32::MAX >> way.route.prefix;
    let (own, a) = (u32::from_be_bytes(own), u32::from_be_bytes(a));
    own & !hosts == a & !hosts && a & hosts == hosts
}

/// The ports of TCP and UDP, or an ICMP question's number (in both).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct Ends {
    from: u16,
    to: u16,
}

/// What a whole packet (or the first piece of one) is above IP.
enum Above {
    /// Ends, and TCP's flags.
    Talk(Ends, u8),
    /// An ICMP error.
    Error,
    Other,
}

/// Reads what is above IP; None: too short for what it says it is.
fn above(proto: u8, body: &[u8], quoted: bool) -> Option<Above> {
    let ends = || Some(Ends { from: be16(body, 0)?, to: be16(body, 2)? });
    Some(match proto {
        TCP if quoted => Above::Talk(ends()?, 0),
        TCP => {
            let head = usize::from(body.get(12)? >> 4) * 4;
            if head < 20 || body.len() < head {
                return None;
            }
            Above::Talk(ends()?, body[13])
        }
        UDP => {
            body.get(7)?;
            Above::Talk(ends()?, 0)
        }
        ICMP => {
            let number = be16(body, 4)?;
            body.get(7)?;
            match (body[0], body[1]) {
                // A question (8) has its number as its port, an answer (0)
                // comes back to it.
                (8, 0) => Above::Talk(Ends { from: number, to: 0 }, 0),
                (0, 0) => Above::Talk(Ends { from: 0, to: number }, 0),
                (UNREACHABLE | TIME_EXCEEDED | 12, _) => Above::Error,
                _ => Above::Other,
            }
        }
        _ => Above::Other,
    })
}

/// A connection through a shared address: who asked from inside, the
/// address and port it has outside, and whom it talks to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Names {
    proto: u8,
    inside: (Ip4, u16),
    outside: (Ip4, u16),
    far: (Ip4, u16),
}

#[derive(Clone, Copy, Debug)]
struct Conn {
    names: Names,
    /// The sharing interface's slot.
    side: u8,
    live: bool,
    answered: bool,
    /// TCP: reset, or ended from inside (1) and outside (2).
    reset: bool,
    ended: u8,
    /// When it goes without another packet.
    until: u64,
    /// When its last packet passed.
    last: u64,
    /// The next in its chain, by inside and by outside names (`NONE`: the
    /// last); `next[0]` of one not live: the next free.
    next: [u32; 2],
}

const NONE: u32 = u32::MAX;
/// The chains of each kind.
const CHAINS: usize = MOST;

/// The connections, found by either of their names.
#[derive(Default)]
struct Table {
    conns: Vec<Conn>,
    /// The chains' firsts: by inside names, then by outside names.
    firsts: Vec<u32>,
    free: u32,
    live: usize,
    /// Where the search for old ones goes on.
    hand: usize,
    seed: u64,
}

/// Which names a lookup goes by.
#[derive(Clone, Copy, PartialEq, Eq)]
enum By {
    Inside = 0,
    Outside = 1,
}

impl Table {
    fn chain(&self, by: By, proto: u8, near: (Ip4, u16), far: (Ip4, u16)) -> usize {
        // Keyed by the seed: a stranger cannot choose ports that share a
        // chain.
        let a = u64::from(u32::from_be_bytes(near.0)) << 32 | u64::from(u32::from_be_bytes(far.0));
        let b =
            u64::from(near.1) << 32 | u64::from(far.1) << 16 | u64::from(proto) << 8 | by as u64;
        let mix = |x: u64, y: u64| {
            let m = u128::from(x) * u128::from(y);
            (m >> 64) as u64 ^ m as u64
        };
        let h = mix(a ^ self.seed, 0x9e37_79b9_7f4a_7c15 ^ self.seed.rotate_left(32));
        let h = mix(h ^ b, 0xd6e8_feb8_6659_fd93 ^ self.seed);
        by as usize * CHAINS + (h ^ h >> 32) as usize % CHAINS
    }

    fn near(names: &Names, by: By) -> (Ip4, u16) {
        if by == By::Inside { names.inside } else { names.outside }
    }

    fn find(
        &self,
        by: By,
        proto: u8,
        near: (Ip4, u16),
        far: (Ip4, u16),
        now: u64,
    ) -> Option<usize> {
        let mut at = *self.firsts.get(self.chain(by, proto, near, far))?;
        while let Some(c) = self.conns.get(at as usize) {
            let n = &c.names;
            if n.proto == proto && n.far == far && Self::near(n, by) == near {
                return (c.until > now).then_some(at as usize);
            }
            at = c.next[by as usize];
        }
        None
    }

    fn remove(&mut self, i: usize) {
        let Some(c) = self.conns.get(i).copied().filter(|c| c.live) else { return };
        for by in [By::Inside, By::Outside] {
            let k = by as usize;
            let chain = self.chain(by, c.names.proto, Self::near(&c.names, by), c.names.far);
            let mut at = self.firsts[chain];
            if at as usize == i {
                self.firsts[chain] = c.next[k];
                continue;
            }
            while let Some(before) = self.conns.get_mut(at as usize) {
                if before.next[k] as usize == i {
                    before.next[k] = c.next[k];
                    break;
                }
                at = before.next[k];
            }
        }
        let c = &mut self.conns[i];
        c.live = false;
        c.next = [self.free, NONE];
        self.free = i as u32;
        self.live -= 1;
    }

    /// Looks at the next `n` places: what has run out goes. The one that
    /// was quiet longest of those nobody answered.
    fn sweep(&mut self, n: usize, now: u64) -> Option<usize> {
        let mut oldest: Option<(u64, usize)> = None;
        for _ in 0..n.min(self.conns.len()) {
            self.hand = (self.hand + 1) % self.conns.len();
            let c = self.conns[self.hand];
            if c.live && c.until <= now {
                self.remove(self.hand);
            } else if c.live && !c.answered && oldest.is_none_or(|(last, _)| c.last < last) {
                oldest = Some((c.last, self.hand));
            }
        }
        oldest.map(|(_, i)| i)
    }

    /// Puts a new connection in; None with no room or memory for it. Also
    /// whether one that nobody answered went for it.
    fn add(&mut self, names: Names, side: u8, now: u64) -> (Option<usize>, bool) {
        if self.firsts.is_empty() {
            if self.firsts.try_reserve_exact(2 * CHAINS).is_err() {
                return (None, false);
            }
            self.firsts.resize(2 * CHAINS, NONE);
            self.free = NONE;
        }
        // Each new one clears away up to eight old ones, so the table does
        // not fill with what has run out.
        let full = self.free == NONE && self.conns.len() >= MOST;
        let oldest = self.sweep(if full { 256 } else { 8 }, now);
        let mut displaced = false;
        if full
            && self.free == NONE
            && let Some(i) = oldest
        {
            self.remove(i);
            // Where one such was, the next may be.
            self.hand = i;
            displaced = true;
        }
        let conn = Conn {
            names,
            side,
            live: true,
            answered: false,
            reset: false,
            ended: 0,
            until: now + TCP_PASSES,
            last: now,
            next: [NONE; 2],
        };
        let i = if let Some(c) = self.conns.get_mut(self.free as usize) {
            let i = self.free as usize;
            self.free = c.next[0];
            *c = conn;
            i
        } else if self.conns.len() < MOST && self.conns.try_push(conn).is_ok() {
            self.conns.len() - 1
        } else {
            return (None, displaced);
        };
        for by in [By::Inside, By::Outside] {
            let chain = self.chain(by, names.proto, Self::near(&names, by), names.far);
            self.conns[i].next[by as usize] = self.firsts[chain];
            self.firsts[chain] = i as u32;
        }
        self.live += 1;
        (Some(i), displaced)
    }

    /// A packet of connection `i` passes: how long it is kept from now on.
    fn touch(&mut self, i: usize, outward: bool, flags: u8, now: u64) {
        let c = &mut self.conns[i];
        c.last = now;
        c.answered |= !outward && flags & RST == 0;
        let kept = match c.names.proto {
            TCP => {
                if outward && flags & (SYN | ACK) == SYN {
                    // The same ends again: a new connection.
                    (c.answered, c.reset, c.ended) = (false, false, 0);
                }
                if flags & RST != 0 {
                    c.reset = true;
                } else if outward {
                    // It goes on: the reset was not its peer's.
                    c.reset = false;
                }
                if flags & FIN != 0 {
                    c.ended |= if outward { 1 } else { 2 };
                }
                if c.answered && !c.reset && c.ended != 3 { TCP_STANDS } else { TCP_PASSES }
            }
            UDP => UDP_KEPT,
            _ => ICMP_KEPT,
        };
        c.until = now + kept;
    }
}

/// A packet in pieces that passed a shared address: only its first piece
/// has ports, so the others go by this.
#[derive(Clone, Copy)]
struct Pieces {
    src: Ip4,
    dst: Ip4,
    id: u16,
    proto: u8,
    /// The addresses they get.
    to: (Ip4, Ip4),
    until: u64,
}

/// How a packet through a shared address is rewritten.
#[derive(Clone, Copy)]
enum Rewrite {
    No,
    /// The addresses it gets and, in its first piece, the ends.
    Talk {
        src: Ip4,
        dst: Ip4,
        ends: Option<Ends>,
    },
    /// An ICMP error: the addresses it gets, and the quoted packet's.
    Error {
        src: Ip4,
        dst: Ip4,
        quoted: (Ip4, Ip4, Ends),
    },
}

impl Rewrite {
    fn to(&self, h: &Header) -> Ip4 {
        match self {
            Rewrite::No => h.dst,
            Rewrite::Talk { dst, .. } | Rewrite::Error { dst, .. } => *dst,
        }
    }
}

/// The state of forwarding while any interface forwards.
pub struct Forwarder {
    table: Table,
    pieces: [Option<Pieces>; PIECES],
    /// ICMP errors that may be sent, and when that was counted.
    allowed: u64,
    counted: u64,
    pub counts: Counts,
    /// The table was full at the last new connection (said once per
    /// stretch).
    full: bool,
}

/// Why a packet is dropped.
enum Why {
    Broken,
    Strange,
    Unasked,
    Untranslated,
    Refused,
}

impl Forwarder {
    /// `seed`: a random number nobody outside knows.
    pub fn new(seed: u64) -> Forwarder {
        Forwarder {
            table: Table { seed, free: NONE, ..Table::default() },
            pieces: [None; PIECES],
            allowed: ERRORS_AT_ONCE,
            counted: 0,
            counts: Counts::default(),
            full: false,
        }
    }

    /// The connections through shared addresses now.
    pub fn connections(&self) -> usize {
        self.table.live
    }

    /// Whether the table is full, once per stretch of it.
    pub fn newly_full(&mut self) -> bool {
        let full = self.table.live >= MOST;
        let newly = full && !self.full;
        self.full = full || self.full && self.table.live > MOST - MOST / 8;
        newly
    }

    /// Deals with the IP packet `p` that came in by `ways[from]`.
    /// `in_use`: whether gala's own socket has the port. `p` is unchanged
    /// if it is `Local`.
    pub fn take(
        &mut self,
        ways: &Ways,
        from: usize,
        p: &mut [u8],
        now: u64,
        in_use: &dyn Fn(u8, u16) -> bool,
        send: Send<'_>,
    ) -> Verdict {
        let Some(Some(way)) = ways.get(from).copied() else { return Verdict::Local };
        if !(way.forwards || way.shares) || p.first().is_none_or(|b| b >> 4 != 4) {
            return Verdict::Local;
        }
        let Some(h) = Header::read(p, false) else {
            self.counts.broken += 1;
            return Verdict::Done;
        };
        // An Ethernet frame may be longer than its packet.
        let p = &mut p[..h.total];
        if nobodys(h.dst) || stays(h.dst) || all_ones(&way, h.dst) {
            return Verdict::Local;
        }
        let own = way.route.address == Some(h.dst);
        let back = if way.shares && own { self.comes_back(from, p, &h, now) } else { Ok(None) };
        let rewrite = match back {
            Ok(Some(rewrite)) => rewrite,
            Ok(None) => {
                let gala = |w: &Way| w.route.address == Some(h.dst);
                if ways.iter().flatten().any(gala) {
                    return Verdict::Local;
                }
                if way.shares {
                    return self.drop(Why::Unasked);
                }
                Rewrite::No
            }
            Err(why) => return self.drop(why),
        };
        if h.steered(p) {
            return self.drop(Why::Broken);
        }
        // Who sends from an address must stand where the answers would go.
        let routes = ways.map(|w| w.map_or(Candidate::default(), |w| w.route));
        let gala = |w: &Way| w.route.address == Some(h.src);
        if nobodys(h.src)
            || stays(h.src)
            || ways.iter().flatten().any(gala)
            || choose(&routes, h.src).is_none_or(|(at, _)| at != from)
        {
            return self.drop(Why::Strange);
        }
        let to = rewrite.to(&h);
        let Some((at, by_gateway)) = choose(&routes, to) else {
            self.counts.no_route += 1;
            self.error(&way, from, &routes, p, &h, (UNREACHABLE, NO_NET, 0), now, send);
            return Verdict::Done;
        };
        let Some(Some(out)) = ways.get(at).copied() else { return Verdict::Done };
        // To everybody on a far link: an amplifier for a stranger.
        if all_ones(&out, to) {
            self.counts.no_route += 1;
            return Verdict::Done;
        }
        if h.ttl <= 1 {
            self.counts.expired += 1;
            self.error(&way, from, &routes, p, &h, (TIME_EXCEEDED, 0, 0), now, send);
            return Verdict::Done;
        }
        if h.total > out.mtu && h.whole_only {
            self.counts.too_long += 1;
            let mtu = out.mtu.min(65535) as u16;
            self.error(&way, from, &routes, p, &h, (UNREACHABLE, TOO_LONG, mtu), now, send);
            return Verdict::Done;
        }
        let shared = !matches!(rewrite, Rewrite::No) || out.shares;
        let rewrite = match (rewrite, out.shares && at != from) {
            (Rewrite::No, true) => match self.goes_out(at, &out, p, &h, now, in_use) {
                Ok(rewrite) => rewrite,
                Err(why) => return self.drop(why),
            },
            (rewrite, _) => rewrite,
        };
        if shared && h.proto == TCP && h.offset == 0 {
            clamp(&mut p[h.len..], way.mtu.min(out.mtu));
        }
        apply(p, &h, &rewrite);
        p[8] = h.ttl - 1;
        seal(&mut p[..h.len]);
        let next = if by_gateway { out.route.gateway.unwrap_or(to) } else { to };
        self.counts.forwarded += 1;
        self.counts.bytes += h.total as u64;
        if h.total <= out.mtu {
            send(at, next, p);
        } else {
            cut(p, &h, out.mtu.min(PIECE), &mut |piece| send(at, next, piece));
        }
        Verdict::Done
    }

    fn drop(&mut self, why: Why) -> Verdict {
        let c = &mut self.counts;
        *match why {
            Why::Broken => &mut c.broken,
            Why::Strange => &mut c.strange,
            Why::Unasked => &mut c.unasked,
            Why::Untranslated => &mut c.untranslated,
            Why::Refused => &mut c.refused,
        } += 1;
        Verdict::Done
    }

    /// A packet to the shared address of `ways[side]`: how it goes on if it
    /// answers a connection; None: it is gala's own.
    fn comes_back(
        &mut self,
        side: usize,
        p: &[u8],
        h: &Header,
        now: u64,
    ) -> Result<Option<Rewrite>, Why> {
        if h.offset != 0 {
            return Ok(self.later_piece(h, now));
        }
        let body = &p[h.len..];
        let Some(above) = above(h.proto, body, false) else { return Ok(None) };
        let (ends, flags) = match above {
            Above::Talk(ends, flags) => (ends, flags),
            Above::Error if !h.more => return self.error_about(By::Outside, body, h, now),
            _ => return Ok(None),
        };
        let found =
            self.table.find(By::Outside, h.proto, (h.dst, ends.to), (h.src, ends.from), now);
        let Some(i) = found.filter(|&i| usize::from(self.table.conns[i].side) == side) else {
            return Ok(None);
        };
        self.table.touch(i, false, flags, now);
        let inside = self.table.conns[i].names.inside;
        self.first_piece(h, (h.src, inside.0), now);
        let ends = Some(Ends { to: inside.1, ..ends });
        Ok(Some(Rewrite::Talk { src: h.src, dst: inside.0, ends }))
    }

    /// A packet that leaves by `ways[side]`, which shares its address.
    fn goes_out(
        &mut self,
        side: usize,
        way: &Way,
        p: &[u8],
        h: &Header,
        now: u64,
        in_use: &dyn Fn(u8, u16) -> bool,
    ) -> Result<Rewrite, Why> {
        let address = way.route.address.ok_or(Why::Untranslated)?;
        if h.offset != 0 {
            return self.later_piece(h, now).ok_or(Why::Untranslated);
        }
        let body = &p[h.len..];
        let (ends, flags) = match above(h.proto, body, false).ok_or(Why::Broken)? {
            Above::Talk(ends, flags) => (ends, flags),
            Above::Error if !h.more => {
                let about = self.error_about(By::Inside, body, h, now)?;
                return about.ok_or(Why::Untranslated);
            }
            _ => return Err(Why::Untranslated),
        };
        // An answer to a ping has no question here.
        if h.proto == ICMP && body[0] != 8 {
            return Err(Why::Untranslated);
        }
        let (inside, far) = ((h.src, ends.from), (h.dst, ends.to));
        let known = self.table.find(By::Inside, h.proto, inside, far, now);
        let i = match known {
            // The address it was under may be another by now.
            Some(i)
                if self.table.conns[i].names.outside.0 == address
                    && usize::from(self.table.conns[i].side) == side =>
            {
                i
            }
            old => {
                if flags & RST != 0 {
                    return Err(Why::Untranslated);
                }
                // One that ran out is still in its chains.
                if let Some(i) =
                    old.or_else(|| self.table.find(By::Inside, h.proto, inside, far, 0))
                {
                    self.table.remove(i);
                }
                let port = self.port(h.proto, ends.from, address, far, now, in_use);
                let outside = (address, port.ok_or(Why::Refused)?);
                let names = Names { proto: h.proto, inside, outside, far };
                let (i, displaced) = self.table.add(names, side as u8, now);
                self.counts.displaced += u64::from(displaced);
                i.ok_or(Why::Refused)?
            }
        };
        self.table.touch(i, true, flags, now);
        let outside = self.table.conns[i].names.outside;
        self.first_piece(h, (outside.0, h.dst), now);
        let ends = Some(Ends { from: outside.1, ..ends });
        Ok(Rewrite::Talk { src: outside.0, dst: h.dst, ends })
    }

    /// The port outside for a new connection: its own if it can have it.
    fn port(
        &mut self,
        proto: u8,
        wanted: u16,
        address: Ip4,
        far: (Ip4, u16),
        now: u64,
        in_use: &dyn Fn(u8, u16) -> bool,
    ) -> Option<u16> {
        let first = *PORTS.start();
        let count = u32::from(*PORTS.end() - first) + 1;
        let other = self.table.chain(By::Inside, proto, (address, wanted), far) as u64
            ^ now.wrapping_mul(self.table.seed | 1) >> 32;
        let others = (0..PORT_TRIES).map(|k| {
            first + ((other % u64::from(count)) as u32 + k * 7919).rem_euclid(count) as u16
        });
        for port in PORTS.contains(&wanted).then_some(wanted).into_iter().chain(others) {
            match self.table.find(By::Outside, proto, (address, port), far, 0) {
                Some(i) if self.table.conns[i].until > now => continue,
                Some(i) => self.table.remove(i),
                None => {}
            }
            if !in_use(proto, port) {
                return Some(port);
            }
        }
        None
    }

    /// An ICMP error about a packet of a connection: how it goes on. `by`:
    /// which names the quoted packet has.
    fn error_about(
        &mut self,
        by: By,
        body: &[u8],
        h: &Header,
        now: u64,
    ) -> Result<Option<Rewrite>, Why> {
        if sum(body) != 0xffff {
            return Err(Why::Broken);
        }
        let quoted = body.get(8..).ok_or(Why::Broken)?;
        let Some(q) = Header::read(quoted, true).filter(|q| q.offset == 0) else {
            return Ok(None);
        };
        let Some(Above::Talk(ends, _)) = above(q.proto, &quoted[q.len..], true) else {
            return Ok(None);
        };
        // An error from outside quotes what went out, one from inside what
        // came in.
        let (near, far) = match by {
            By::Outside => ((q.src, ends.from), (q.dst, ends.to)),
            By::Inside => ((q.dst, ends.to), (q.src, ends.from)),
        };
        let addressee = if by == By::Outside { h.dst == near.0 } else { h.dst == far.0 };
        let Some(i) = self.table.find(by, q.proto, near, far, now).filter(|_| addressee) else {
            return Ok(None);
        };
        let n = self.table.conns[i].names;
        Ok(Some(match by {
            By::Outside => Rewrite::Error {
                src: h.src,
                dst: n.inside.0,
                quoted: (n.inside.0, q.dst, Ends { from: n.inside.1, ..ends }),
            },
            By::Inside => Rewrite::Error {
                src: n.outside.0,
                dst: h.dst,
                quoted: (q.src, n.outside.0, Ends { to: n.outside.1, ..ends }),
            },
        }))
    }

    /// Notes the addresses a packet in pieces gets, if this is its first.
    fn first_piece(&mut self, h: &Header, to: (Ip4, Ip4), now: u64) {
        if !h.in_pieces() {
            return;
        }
        let new = Pieces {
            src: h.src,
            dst: h.dst,
            id: h.id,
            proto: h.proto,
            to,
            until: now + PIECES_KEPT,
        };
        // The same one's place, a free one, else the one nearest its end.
        let same = |p: &Pieces| (p.src, p.dst, p.id, p.proto) == (h.src, h.dst, h.id, h.proto);
        let at = (0..PIECES).min_by_key(|&i| match &self.pieces[i] {
            Some(p) if same(p) => (0, 0),
            Some(p) if p.until > now => (2, p.until),
            _ => (1, 0),
        });
        if let Some(at) = at {
            self.pieces[at] = Some(new);
        }
    }

    fn later_piece(&self, h: &Header, now: u64) -> Option<Rewrite> {
        // RFC 3128: a second piece that writes over TCP's flags.
        if h.proto == TCP && h.offset < 20 {
            return None;
        }
        let same = |p: &&Pieces| {
            p.until > now && (p.src, p.dst, p.id, p.proto) == (h.src, h.dst, h.id, h.proto)
        };
        let (src, dst) = self.pieces.iter().flatten().find(same)?.to;
        Some(Rewrite::Talk { src, dst, ends: None })
    }

    /// Tells the sender of `p` what became of it: an ICMP error (kind, code,
    /// MTU) from the interface it came in by. Never about an ICMP error or
    /// a later piece, and only so many a second.
    #[allow(clippy::too_many_arguments)]
    fn error(
        &mut self,
        way: &Way,
        from: usize,
        routes: &[Candidate; MAX_CARDS],
        p: &[u8],
        h: &Header,
        (kind, code, mtu): (u8, u8, u16),
        now: u64,
        send: Send<'_>,
    ) {
        let body = &p[h.len..];
        if h.offset != 0 || h.proto == ICMP && !matches!(body.first(), Some(0 | 8)) {
            return;
        }
        let Some(own) = way.route.address else { return };
        let more = now.saturating_sub(self.counted).saturating_mul(ERRORS_A_SECOND) / SECOND;
        if more > 0 {
            self.allowed = (self.allowed + more).min(ERRORS_AT_ONCE);
            self.counted = now;
        }
        if self.allowed == 0 {
            return;
        }
        self.allowed -= 1;
        let mut e = [0u8; ERROR];
        let quoted = p.len().min(ERROR - 28);
        let total = 28 + quoted;
        e[0] = 0x45;
        // Precedence "internetwork control", as RFC 1812 4.3.2.5 asks.
        e[1] = 0xc0;
        put(&mut e, 2, &(total as u16).to_be_bytes());
        put(&mut e, 4, &(self.counts.errors as u16).to_be_bytes());
        (e[8], e[9]) = (64, ICMP);
        put(&mut e, 12, &own);
        put(&mut e, 16, &h.src);
        seal(&mut e[..20]);
        (e[20], e[21]) = (kind, code);
        put(&mut e, 26, &mtu.to_be_bytes());
        put(&mut e, 28, &p[..quoted]);
        let check = !(sum(&e[20..total]) as u16);
        put(&mut e, 22, &check.to_be_bytes());
        self.counts.errors += 1;
        // The sender stands behind the interface its packet came by.
        let by_gateway = choose(routes, h.src).is_some_and(|(_, by_gateway)| by_gateway);
        let next = if by_gateway { way.route.gateway.unwrap_or(h.src) } else { h.src };
        send(from, next, &e[..total]);
    }
}

/// Makes the header's checksum.
pub(super) fn seal(header: &mut [u8]) {
    put(header, 10, &[0, 0]);
    let check = !(sum(header) as u16);
    put(header, 10, &check.to_be_bytes());
}

/// Where a protocol's checksum is, if the segment has one.
fn checksum_at(proto: u8, body: &[u8]) -> Option<usize> {
    let at = match proto {
        TCP => 16,
        UDP => 6,
        _ => 2,
    };
    // A UDP datagram may go without.
    (be16(body, at)? != 0 || proto != UDP).then_some(at)
}

/// Gives a segment other ends; `change`: what its addresses changed.
fn rename(proto: u8, body: &mut [u8], ends: Ends, addresses: Change) {
    let Some(check) = checksum_at(proto, body) else {
        // UDP without a checksum, or a quoted segment cut off before it.
        if proto != ICMP {
            put(body, 0, &ends.from.to_be_bytes());
            put(body, 2, &ends.to.to_be_bytes());
        }
        return;
    };
    let (at, new, change) = if proto == ICMP {
        // Its number, whichever end that is; no addresses under its sum.
        let number = if body[0] == 8 { ends.from } else { ends.to };
        (4, [number.to_be_bytes(), [0; 2]], Change::default())
    } else {
        (0, [ends.from.to_be_bytes(), ends.to.to_be_bytes()], addresses)
    };
    let new = &new.as_flattened()[..if proto == ICMP { 2 } else { 4 }];
    let change = change.of(&body[at..at + new.len()], new);
    put(body, at, new);
    change.apply(body, check);
    // 0 would say that there is none.
    if proto == UDP && be16(body, check) == Some(0) {
        put(body, check, &[0xff, 0xff]);
    }
}

/// Rewrites `p` (all but its header's time to live and checksum).
fn apply(p: &mut [u8], h: &Header, rewrite: &Rewrite) {
    let (src, dst) = match rewrite {
        Rewrite::No => return,
        Rewrite::Talk { src, dst, .. } | Rewrite::Error { src, dst, .. } => (src, dst),
    };
    let addresses = Change::default().of(&h.src, src).of(&h.dst, dst);
    put(p, 12, src);
    put(p, 16, dst);
    let body = &mut p[h.len..];
    match rewrite {
        Rewrite::Talk { ends: Some(ends), .. } => rename(h.proto, body, *ends, addresses),
        Rewrite::Error { quoted: (src, dst, ends), .. } => {
            let inner = &mut body[8..];
            if let Some(q) = Header::read(inner, true) {
                let addresses = Change::default().of(&q.src, src).of(&q.dst, dst);
                put(inner, 12, src);
                put(inner, 16, dst);
                addresses.apply(inner, 10);
                rename(q.proto, &mut inner[q.len..], *ends, addresses);
            }
            put(body, 2, &[0, 0]);
            let check = !(sum(body) as u16);
            put(body, 2, &check.to_be_bytes());
        }
        _ => {}
    }
}

/// Lowers the segment size a TCP SYN asks for to what fits `mtu` whole: a
/// far end that hears no "too long" (many firewalls drop it) still sends
/// what fits.
fn clamp(t: &mut [u8], mtu: usize) {
    let most = mtu.saturating_sub(40).clamp(536, 65495) as u16;
    let head = t.get(12).map_or(0, |b| usize::from(b >> 4) * 4);
    if t.get(13).is_none_or(|f| f & SYN == 0) || t.len() < head {
        return;
    }
    let mut at = 20;
    while at < head {
        match t[at] {
            0 => return,
            1 => at += 1,
            kind => {
                let Some(n) = t[..head].get(at + 1).map(|&n| usize::from(n)) else { return };
                if n < 2 || at + n > head {
                    return;
                }
                if kind == 2 && n == 4 {
                    let old = [t[at + 2], t[at + 3]];
                    if u16::from_be_bytes(old) > most {
                        // The option may begin at an odd place: the words
                        // it touches (the header's length is even).
                        let words = (at + 2) & !1..(at + 5) & !1;
                        let mut was = [0; 4];
                        let was = &mut was[..words.len()];
                        was.copy_from_slice(&t[words.clone()]);
                        put(t, at + 2, &most.to_be_bytes());
                        let change = Change::default().of(was, &t[words]);
                        change.apply(t, 16);
                    }
                    return;
                }
                at += n;
            }
        }
    }
}

/// Cuts a sealed packet into pieces of at most `mtu` bytes.
fn cut(p: &[u8], h: &Header, mtu: usize, send: &mut dyn FnMut(&[u8])) {
    let body = &p[h.len..];
    let mut piece = [0u8; PIECE];
    let mut at = 0;
    while at < body.len() {
        // The options go with the first piece alone.
        let head = if at == 0 { h.len } else { 20 };
        let room = mtu.min(PIECE).saturating_sub(head) & !7;
        if room == 0 {
            return;
        }
        let n = room.min(body.len() - at);
        piece[..head].copy_from_slice(&p[..head]);
        piece[0] = 0x40 | (head / 4) as u8;
        put(&mut piece, 2, &((head + n) as u16).to_be_bytes());
        let more = h.more || at + n < body.len();
        let place = ((h.offset + at) / 8) as u16 | if more { 0x2000 } else { 0 };
        put(&mut piece, 6, &place.to_be_bytes());
        seal(&mut piece[..head]);
        piece[head..head + n].copy_from_slice(&body[at..at + n]);
        send(&piece[..head + n]);
        at += n;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec;

    const PHONE: Ip4 = [10, 1, 0, 2];
    const OTHER: Ip4 = [10, 1, 0, 3];
    const IN: Ip4 = [10, 1, 0, 1];
    const OUT: Ip4 = [192, 0, 2, 2];
    const WEB: Ip4 = [198, 51, 100, 1];
    const GATEWAY: Ip4 = [192, 0, 2, 1];
    const NOW: u64 = 1000 * SECOND;
    const INSIDE: usize = 1;
    const OUTSIDE: usize = 0;

    fn way(
        index: u32,
        address: Ip4,
        gateway: Option<Ip4>,
        mtu: usize,
        shares: bool,
    ) -> Option<Way> {
        let route =
            Candidate { index, up: true, address: Some(address), prefix: 24, gateway, metric: 25 };
        Some(Way { route, mtu, forwards: true, shares })
    }

    fn ways() -> Ways {
        let mut ways = Ways::default();
        ways[OUTSIDE] = way(2, OUT, Some(GATEWAY), 1500, true);
        ways[INSIDE] = way(3, IN, None, 1400, false);
        ways
    }

    fn packet(proto: u8, src: Ip4, dst: Ip4, body: &[u8]) -> Vec<u8> {
        let mut p = vec![0x45, 0, 0, 0, 0, 7, 0, 0, 64, proto, 0, 0];
        p.extend_from_slice(&src);
        p.extend_from_slice(&dst);
        p.extend_from_slice(body);
        let n = p.len() as u16;
        put(&mut p, 2, &n.to_be_bytes());
        seal(&mut p[..20]);
        if let (TCP | UDP | ICMP, Some(at)) = (proto, checksum_at(proto, body).or(Some(6))) {
            let at = if proto == UDP { 6 } else { at };
            put(&mut p, 20 + at, &[0, 0]);
            let mut s = u64::from(sum(&p[20..]));
            if proto != ICMP {
                s += u64::from(sum(&p[12..20])) + u64::from(proto) + body.len() as u64;
            }
            let check = !fold(s);
            put(&mut p, 20 + at, &check.to_be_bytes());
        }
        p
    }

    fn udp(src: Ip4, from: u16, dst: Ip4, to: u16, data: &[u8]) -> Vec<u8> {
        let mut b = [from.to_be_bytes(), to.to_be_bytes()].as_flattened().to_vec();
        b.extend_from_slice(&(8 + data.len() as u16).to_be_bytes());
        b.extend_from_slice(&[0, 0]);
        b.extend_from_slice(data);
        packet(UDP, src, dst, &b)
    }

    fn tcp(src: Ip4, from: u16, dst: Ip4, to: u16, flags: u8, options: &[u8]) -> Vec<u8> {
        let mut b = [from.to_be_bytes(), to.to_be_bytes()].as_flattened().to_vec();
        b.extend_from_slice(&[0; 8]);
        b.extend_from_slice(&[(5 + options.len() as u8 / 4) << 4, flags, 32, 0, 1, 1, 0, 0]);
        b.extend_from_slice(options);
        packet(TCP, src, dst, &b)
    }

    /// Whether every checksum of a whole packet is right.
    fn sound(p: &[u8]) -> bool {
        let Some(h) = Header::read(p, false) else { return false };
        let body = &p[h.len..h.total];
        if h.in_pieces() || checksum_at(h.proto, body).is_none() {
            return true;
        }
        let pseudo = u64::from(sum(&p[12..20])) + u64::from(h.proto) + body.len() as u64;
        match h.proto {
            ICMP => sum(body) == 0xffff,
            TCP | UDP => fold(u64::from(sum(body)) + pseudo) == 0xffff,
            _ => true,
        }
    }

    type Sent = Vec<(usize, Ip4, Vec<u8>)>;

    fn give(f: &mut Forwarder, from: usize, p: &[u8], now: u64) -> (Verdict, Sent) {
        let mut sent = Vec::new();
        let mut p = p.to_vec();
        let ways = ways();
        let v = f.take(&ways, from, &mut p, now, &|_, port| port == 5000, &mut |n, next, p| {
            assert!(sound(p), "{p:x?}");
            assert!(p.len() <= ways[n].unwrap().mtu);
            sent.push((n, next, p.to_vec()));
        });
        (v, sent)
    }

    fn one(f: &mut Forwarder, from: usize, p: &[u8], now: u64) -> (usize, Ip4, Vec<u8>) {
        let (v, mut sent) = give(f, from, p, now);
        assert_eq!((v, sent.len()), (Verdict::Done, 1), "{}", f.counts);
        sent.remove(0)
    }

    fn port(p: &[u8], at: usize) -> u16 {
        be16(p, at).unwrap()
    }

    #[test]
    fn there_and_back() {
        let mut f = Forwarder::new(1);
        let (n, next, p) = one(&mut f, INSIDE, &udp(PHONE, 4000, WEB, 53, b"abc"), NOW);
        assert_eq!((n, next), (OUTSIDE, GATEWAY));
        assert_eq!((ip4(&p, 12), port(&p, 20), p[8]), (Some(OUT), 4000, 63));
        let (n, next, p) = one(&mut f, OUTSIDE, &udp(WEB, 53, OUT, 4000, b"abcd"), NOW);
        assert_eq!((n, next), (INSIDE, PHONE));
        assert_eq!((ip4(&p, 16), port(&p, 22)), (Some(PHONE), 4000));
        // Another inside with the same port; gala's own port; one below
        // the pool's.
        for (who, from) in [(OTHER, 4000), (PHONE, 5000), (PHONE, 53), (PHONE, 50000)] {
            let (_, _, p) = one(&mut f, INSIDE, &udp(who, from, WEB, 53, b""), NOW);
            let outside = port(&p, 20);
            assert!(outside != from && PORTS.contains(&outside));
            let (_, next, p) = one(&mut f, OUTSIDE, &udp(WEB, 53, OUT, outside, b""), NOW);
            assert_eq!((next, port(&p, 22)), (who, from));
        }
        assert_eq!(f.connections(), 5);
    }

    #[test]
    fn what_nobody_asked_for() {
        let mut f = Forwarder::new(1);
        one(&mut f, INSIDE, &udp(PHONE, 4000, WEB, 53, b""), NOW);
        // To everybody on the inside link or the far one.
        for to in [[10, 1, 0, 255], [192, 0, 2, 255]] {
            assert_eq!(give(&mut f, INSIDE, &udp(PHONE, 4000, to, 53, b""), NOW).1, vec![]);
        }
        // To the address inside: dropped. To the shared one, from another
        // port or another host or for another protocol: gala's own.
        assert_eq!(give(&mut f, OUTSIDE, &udp(WEB, 53, PHONE, 4000, b""), NOW).0, Verdict::Done);
        assert_eq!(f.counts.unasked, 1);
        for p in [
            udp(WEB, 54, OUT, 4000, b""),
            udp(GATEWAY, 53, OUT, 4000, b""),
            tcp(WEB, 53, OUT, 4000, SYN, &[]),
        ] {
            assert_eq!(give(&mut f, OUTSIDE, &p, NOW), (Verdict::Local, vec![]));
        }
        // Too late.
        let p = udp(WEB, 53, OUT, 4000, b"");
        assert_eq!(give(&mut f, OUTSIDE, &p, NOW + UDP_KEPT).0, Verdict::Local);
        assert_eq!(f.counts.forwarded, 1);
    }

    #[test]
    fn a_tcp_connection_is_kept_while_it_stands() {
        let mut f = Forwarder::new(1);
        let mut at = NOW;
        let out = |f: &mut Forwarder, flags, at| {
            one(f, INSIDE, &tcp(PHONE, 4000, WEB, 80, flags, &[]), at);
        };
        let back = |f: &mut Forwarder, flags, at| {
            give(f, OUTSIDE, &tcp(WEB, 80, OUT, 4000, flags, &[]), at).0 == Verdict::Done
        };
        out(&mut f, SYN, at);
        assert!(back(&mut f, SYN | ACK, at + TCP_PASSES - 1));
        out(&mut f, ACK, at);
        at += TCP_STANDS - 1;
        assert!(back(&mut f, ACK, at), "an hour without a word");
        // A reset from outside alone does not end it while it goes on.
        assert!(back(&mut f, RST, at));
        out(&mut f, ACK, at + TCP_PASSES - 1);
        at += TCP_PASSES + TCP_STANDS / 2;
        assert!(back(&mut f, FIN | ACK, at));
        out(&mut f, FIN | ACK, at);
        assert!(back(&mut f, ACK, at + TCP_PASSES - 1));
        assert!(!back(&mut f, ACK, at + 2 * TCP_PASSES));
        // The same ends again; a reset for nothing makes none.
        out(&mut f, SYN, at + 2 * TCP_PASSES);
        assert!(back(&mut f, SYN | ACK, at + 2 * TCP_PASSES));
        let p = tcp(PHONE, 4001, WEB, 80, RST, &[]);
        assert_eq!(give(&mut f, INSIDE, &p, at), (Verdict::Done, vec![]));
        assert_eq!(f.connections(), 1);
    }

    #[test]
    fn the_segment_size_fits() {
        let mut f = Forwarder::new(1);
        // Where the option stands at an even and at an odd place.
        for (options, at) in [
            (&[2, 4, 5, 180][..], 42),
            (&[1, 2, 4, 5, 180, 1, 1, 0], 43),
            (&[1, 1, 1, 2, 4, 5, 180, 0], 45),
        ] {
            let (_, _, p) = one(&mut f, INSIDE, &tcp(PHONE, 4000, WEB, 80, SYN, options), NOW);
            assert_eq!(port(&p, at), 1360);
        }
        // A small one stays; broken options stay.
        for options in [&[2, 4, 2, 24][..], &[2, 40, 5, 180], &[9, 0, 0, 0], &[1, 1, 1, 2]] {
            let (_, _, p) = one(&mut f, INSIDE, &tcp(PHONE, 4000, WEB, 80, SYN, options), NOW);
            assert_eq!(&p[40..], options);
        }
    }

    #[test]
    fn errors_are_about_the_packets_as_they_were() {
        let mut f = Forwarder::new(1);
        one(&mut f, INSIDE, &udp(OTHER, 4000, WEB, 53, b""), NOW);
        let (_, _, sent) = one(&mut f, INSIDE, &udp(PHONE, 4000, WEB, 53, b"abc"), NOW);
        let outside = port(&sent, 20);
        let mut body = vec![3, 1, 0, 0, 0, 0, 0, 0];
        body.extend_from_slice(&sent);
        let (_, next, p) = one(&mut f, OUTSIDE, &packet(ICMP, GATEWAY, OUT, &body), NOW);
        assert_eq!((next, ip4(&p, 12)), (PHONE, Some(GATEWAY)));
        assert_ne!(outside, 4000);
        assert_eq!((ip4(&p, 40), port(&p, 48), port(&p, 50)), (Some(PHONE), 4000, 53));
        assert!(sound(&p[28..]));
        // Cut off after the ports, or before: dropped or gala's, no panic.
        for n in 0..body.len() {
            let (_, sent) = give(&mut f, OUTSIDE, &packet(ICMP, GATEWAY, OUT, &body[..n]), NOW);
            assert_eq!(sent.len(), usize::from(n >= 8 + 28), "{n}");
        }
        // The ping's number.
        let ping = packet(ICMP, PHONE, WEB, &[8, 0, 0, 0, 78, 32, 0, 1]);
        let (_, _, sent) = one(&mut f, INSIDE, &ping, NOW);
        body.truncate(8);
        body.extend_from_slice(&sent);
        let (_, _, p) = one(&mut f, OUTSIDE, &packet(ICMP, GATEWAY, OUT, &body), NOW);
        assert_eq!(p[28 + 20..][..8], ping[20..]);
    }

    #[test]
    fn errors_sent_are_few_and_never_about_errors() {
        let mut f = Forwarder::new(1);
        let mut p = udp(PHONE, 4000, WEB, 53, b"abc");
        p[8] = 1;
        seal(&mut p[..20]);
        let mut errors = 0;
        for _ in 0..1000 {
            errors += give(&mut f, INSIDE, &p, NOW).1.len();
        }
        assert_eq!(errors as u64, ERRORS_AT_ONCE);
        let (_, next, e) = one(&mut f, INSIDE, &p, NOW + SECOND);
        assert_eq!((next, ip4(&e, 12), e[20], &e[28..]), (PHONE, Some(IN), 11, &p[..]));
        let mut about = packet(ICMP, PHONE, WEB, &[3, 1, 0, 0, 0, 0, 0, 0]);
        about[8] = 1;
        seal(&mut about[..20]);
        assert_eq!(give(&mut f, INSIDE, &about, NOW + 2 * SECOND).1.len(), 0);
    }

    #[test]
    fn a_full_table() {
        let mut f = Forwarder::new(1);
        let from = |i: usize| [10, 1, 0, 2 + (i / 40000) as u8];
        let ask = |i: usize| udp(from(i), 2000 + (i % 40000) as u16, WEB, 53, b"");
        for i in 0..MOST {
            let (_, _, p) = one(&mut f, INSIDE, &ask(i), NOW);
            // All but the first 100 are answered.
            if i >= 100 {
                one(&mut f, OUTSIDE, &udp(WEB, 53, OUT, port(&p, 20), b""), NOW + 1);
            }
        }
        assert_eq!(f.connections(), MOST);
        assert!(f.newly_full() && !f.newly_full());
        // The unanswered make room as they are met, then none does.
        let (mut more, mut refused) = (0, 0);
        for i in MOST..MOST + 400 {
            let (_, sent) = give(&mut f, INSIDE, &ask(i), NOW + 2);
            if let Some((_, _, p)) = sent.first() {
                one(&mut f, OUTSIDE, &udp(WEB, 53, OUT, port(p, 20), b""), NOW + 2);
                more += 1;
            } else {
                refused += 1;
            }
        }
        assert_eq!((more, refused), (100, 300));
        assert_eq!((f.counts.displaced, f.counts.refused), (100, 300));
        // Those that are there go on.
        one(&mut f, INSIDE, &ask(200), NOW + 2);
        // And with time there is room again.
        one(&mut f, INSIDE, &ask(MOST + 399), NOW + 2 * UDP_KEPT);
        assert!(f.connections() < MOST);
    }

    #[test]
    fn pieces_follow_the_first() {
        let mut f = Forwarder::new(1);
        let whole = udp(PHONE, 4000, WEB, 53, &[7; 600]);
        let piece = |from: usize, to: usize| {
            let mut p = whole[..20].to_vec();
            p.extend_from_slice(&whole[20 + from..20 + to]);
            let n = p.len() as u16;
            put(&mut p, 2, &n.to_be_bytes());
            let more = if to == 608 { 0 } else { 0x2000 };
            put(&mut p, 6, &((from / 8) as u16 | more).to_be_bytes());
            seal(&mut p[..20]);
            p
        };
        // Before the first: nothing says whose it is.
        assert_eq!(give(&mut f, INSIDE, &piece(400, 608), NOW), (Verdict::Done, vec![]));
        one(&mut f, INSIDE, &piece(0, 400), NOW);
        let (_, next, p) = one(&mut f, INSIDE, &piece(400, 608), NOW);
        assert_eq!((next, ip4(&p, 12)), (GATEWAY, Some(OUT)));
        assert_eq!(give(&mut f, INSIDE, &piece(400, 608), NOW + PIECES_KEPT).1.len(), 0);
    }

    /// Repeatable random numbers.
    struct Dice(u64);

    impl Dice {
        fn roll(&mut self, below: usize) -> usize {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            (self.0 >> 11) as usize % below
        }
    }

    #[test]
    fn hostile_packets() {
        let mut d = Dice(0x1234_5678_9abc_def1);
        let mut f = Forwarder::new(9);
        let addresses =
            [PHONE, OTHER, IN, OUT, WEB, GATEWAY, [10, 1, 0, 255], [0; 4], [224, 0, 0, 1]];
        let mut seen = Vec::new();
        for round in 0..300_000u64 {
            let (src, dst) = (addresses[d.roll(9)], addresses[d.roll(9)]);
            let mut p = match d.roll(6) {
                // Noise.
                0 => (0..d.roll(120)).map(|_| d.roll(256) as u8).collect::<Vec<u8>>(),
                1 => udp(src, d.roll(65536) as u16, dst, d.roll(4) as u16, &vec![1; d.roll(1600)]),
                2 => {
                    let options: Vec<u8> = (0..4 * d.roll(10)).map(|_| d.roll(12) as u8).collect();
                    tcp(src, 2000 + d.roll(9) as u16, dst, 80, d.roll(64) as u8, &options)
                }
                // An error about something that went by.
                3 if !seen.is_empty() => {
                    let about: &Vec<u8> = &seen[d.roll(seen.len())];
                    let mut body = vec![[3, 11, 12][d.roll(3)], 0, 0, 0, 0, 0, 0, 0];
                    body.extend_from_slice(&about[..d.roll(about.len() + 1)]);
                    packet(ICMP, src, if d.roll(2) == 0 { OUT } else { dst }, &body)
                }
                4 => {
                    packet(ICMP, src, dst, &[[8, 0][d.roll(2)], 0, 0, 0, 0, d.roll(3) as u8, 0, 0])
                }
                _ => packet(d.roll(256) as u8, src, dst, &vec![0; d.roll(40)]),
            };
            // A few bytes changed, the header's sum made right again half
            // the times; cut off.
            for _ in 0..d.roll(4) {
                let n = p.len();
                if n > 0 {
                    p[d.roll(n.min(60))] = d.roll(256) as u8;
                }
            }
            if d.roll(2) == 0 && p.len() >= 20 {
                let head = (usize::from(p[0] & 15) * 4).clamp(20, p.len());
                seal(&mut p[..head]);
            }
            if d.roll(8) == 0 {
                p.truncate(d.roll(p.len() + 1));
            }
            let ways = ways();
            let before = p.clone();
            let side = d.roll(2);
            let v = f.take(
                &ways,
                side,
                &mut p,
                NOW + round * 1_000_000,
                &|_, _| false,
                &mut |n, _, p| {
                    assert!(p.len() <= ways[n].unwrap().mtu);
                    assert!(Header::read(p, false).is_some_and(|h| h.total == p.len()));
                    if seen.len() < 500 {
                        seen.push(p.to_vec());
                    }
                },
            );
            if v == Verdict::Local {
                assert_eq!(p, before);
            }
        }
        assert!(f.counts.forwarded > 1000 && f.connections() <= MOST, "{}", f.counts);
        // The table holds together: every live one is found by both names.
        let t = &f.table;
        assert_eq!(t.conns.iter().filter(|c| c.live).count(), t.live);
        for (i, c) in t.conns.iter().enumerate().filter(|(_, c)| c.live) {
            let n = c.names;
            for (by, near) in [(By::Inside, n.inside), (By::Outside, n.outside)] {
                assert!(c.until == 0 || t.find(by, n.proto, near, n.far, 0) == Some(i));
            }
        }
    }
}
