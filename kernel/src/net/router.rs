//! Forwarding in the stack: the switches of the interfaces, every packet
//! that comes in shown to `net::forward` before the sockets see it, and
//! what that sends put on its card (`net::neighbour` finds the Ethernet
//! address). Design: docs/ARCHITECTURE.md, "Networking", "Forwarding".
//!
//! With every switch off there is no `Router` and packets take their old
//! way. The switches belong to an interface (`Nic::forwards`,
//! `Nic::shares`) and go with a TUN interface; a card keeps its own while
//! it is unplugged.

use super::card::RxToken;
use super::forward::{Forwarder, Verdict, Way, Ways};
use super::neighbour::{self, Neighbours};
use super::tcp::{MAX_CARDS, Nic, Side, Stack, now, with_stack, with_stack_quiet};
use super::tun::{Fail, Name, name_in};
use crate::runtime as time;
use alloc::boxed::Box;

/// As `tcp::log`: the host tests drive these paths, and have no console.
macro_rules! log {
    ($level:ident, $($arg:tt)*) => {
        if cfg!(not(test)) {
            $level!($($arg)*);
        }
    };
}

/// What forwarding keeps while any interface's switch is on.
pub(super) struct Router {
    pub(super) engine: Forwarder,
    neighbours: Neighbours,
}

/// The switches beyond the interfaces' own.
#[derive(Default)]
pub(super) struct Switches {
    /// What `set_all` was last given.
    all: bool,
    /// What a new interface gets.
    new: bool,
    /// Loopback's, which forwards nothing: as it was set.
    lo: bool,
    /// The interface that shares its address as soon as it is there
    /// (`share=`).
    share: Option<Name>,
    /// A random number for the connections' table.
    seed: u64,
}

/// An interface's switches.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Switch {
    /// Packets that come in by it are forwarded.
    Forwards,
    /// What is forwarded out by it leaves under its address; only answers
    /// come back in.
    Shares,
}

type Cards = [Option<Box<Nic>>; MAX_CARDS];

/// The most packets of a card's in one turn of its.
const TURN: usize = 64;

/// What a card's turn came to.
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub(super) struct Turn {
    /// A packet came.
    pub(super) busy: bool,
    /// One was the sockets'.
    sockets: bool,
    /// The turn ended with the card perhaps not empty, or with the
    /// connections' table full (`tend_router` says so).
    more: bool,
}

/// An Ethernet frame's header, and IPv4's and ARP's types.
const HEAD: usize = 14;
const IPV4: [u8; 2] = [8, 0];
const ARP: [u8; 2] = [8, 6];

/// Puts `packet` on card `n` in a frame to `mac` (a TUN interface: as it
/// is).
fn put(cards: &mut Cards, n: usize, mac: [u8; 6], packet: &[u8]) {
    let Some(c) = cards.get_mut(n).and_then(|c| c.as_deref_mut()) else { return };
    let from = c.mac;
    if c.is_tun() {
        c.iface.dev.send(now(), packet.len(), |room| {
            let n = room.len().min(packet.len());
            room[..n].copy_from_slice(&packet[..n]);
        });
        return;
    }
    c.iface.dev.send(now(), HEAD + packet.len(), |room| {
        if let Some((head, rest)) = room.split_at_mut_checked(HEAD) {
            head[..6].copy_from_slice(&mac);
            head[6..12].copy_from_slice(&from);
            head[12..].copy_from_slice(&IPV4);
            let n = rest.len().min(packet.len());
            rest[..n].copy_from_slice(&packet[..n]);
        }
    });
}

fn ask(cards: &mut Cards, n: usize, ip: [u8; 4]) {
    let Some(c) = cards.get_mut(n).and_then(|c| c.as_deref_mut()) else { return };
    let Some(own) = c.ip else { return };
    let question = neighbour::question(c.mac, own, ip);
    c.iface.dev.send(now(), question.len(), |room| {
        let n = room.len().min(question.len());
        room[..n].copy_from_slice(&question[..n]);
    });
}

/// Sends a forwarded packet by card `n` to `next`, or has it wait for
/// `next`'s Ethernet address.
fn pass(
    cards: &mut Cards,
    neighbours: &mut Neighbours,
    n: usize,
    next: [u8; 4],
    packet: &[u8],
    at: u64,
) {
    if cards.get(n).and_then(|c| c.as_deref()).is_some_and(Nic::is_tun) {
        return put(cards, n, [0; 6], packet);
    }
    let found = neighbours.find(n, next, packet, at);
    if found.ask {
        ask(cards, n, next);
    }
    if let Some(mac) = found.mac {
        put(cards, n, mac, packet);
    }
}

impl Stack {
    fn ways(&self) -> Ways {
        core::array::from_fn(|n| {
            self.card(n).filter(|c| c.present()).map(|c| Way {
                route: c.candidate(n),
                mtu: c.iface.ip_mtu(),
                forwards: c.forwards,
                shares: c.shares,
            })
        })
    }

    /// Every packet that came in by card `n`, each forwarded or given to
    /// the sockets.
    pub(super) fn ingress_routed(&mut self, n: usize) -> Turn {
        let mut turn = Turn::default();
        let Some(mut router) = self.router.take() else { return turn };
        let ways = self.ways();
        let at = time::monotonic_ns();
        // A flood has to let the others have the stack.
        for left in (0..TURN).rev() {
            let Some(mut rx) = self.card_mut(n).and_then(|c| c.iface.dev.take(now())) else {
                break;
            };
            turn.busy = true;
            turn.more = left == 0;
            if self.route(&mut router, &ways, n, &mut rx, at) == Verdict::Local {
                turn.sockets = true;
                if let Some(c) = self.card_mut(n) {
                    c.iface.ingress_taken(rx);
                }
                self.tend_all();
            }
        }
        turn.more |= router.engine.connections() >= super::forward::MOST;
        self.router = Some(router);
        turn
    }

    /// A program wrote a packet to its interface `n`. Whether the net
    /// thread has something left to do: not for a packet that was only
    /// sent on, which changed no socket and no timer. (Waking it for each
    /// would cost more than the forwarding, and have it contend for the
    /// stack with the program.)
    pub(super) fn ingress_written(&mut self, n: usize) -> bool {
        if self.router.is_some() {
            let turn = self.ingress_routed(n);
            if !turn.sockets {
                return turn.more;
            }
        }
        self.poll_side(Side::Card(n as u8));
        true
    }

    fn route(
        &mut self,
        router: &mut Router,
        ways: &Ways,
        n: usize,
        rx: &mut RxToken,
        at: u64,
    ) -> Verdict {
        let Stack { cards, entries, .. } = self;
        let Some(c) = cards.get(n).and_then(|c| c.as_deref()) else { return Verdict::Local };
        let Router { engine, neighbours } = router;
        let bytes = rx.bytes_mut();
        let packet = if c.is_tun() {
            bytes
        } else {
            let mac = c.mac;
            let Some((head, rest)) = bytes.split_at_mut_checked(HEAD) else {
                return Verdict::Local;
            };
            if head[12..] == ARP {
                if neighbours.learn(n, bytes, at) {
                    while let Some((n, mac, packet)) = neighbours.next_ready() {
                        put(cards, n, mac, &packet);
                    }
                }
                return Verdict::Local;
            }
            // What is for everybody stays on its link.
            if head[12..] != IPV4 || head[..6] != mac {
                return Verdict::Local;
            }
            rest
        };
        let in_use = |proto: u8, port: u16| {
            entries.iter().flatten().any(|e| {
                e.local.port == port && e.kind.is_udp() == (proto == 17) && matches!(proto, 6 | 17)
            })
        };
        engine.take(ways, n, packet, at, &in_use, &mut |n, next, packet| {
            pass(cards, neighbours, n, next, packet, at);
        })
    }

    /// The questions for neighbours that are due; once a poll.
    pub(super) fn tend_router(&mut self) {
        let Some(mut router) = self.router.take() else { return };
        let there = core::array::from_fn(|n| self.card(n).is_some_and(|c| c.present() && c.link));
        router.neighbours.keep(there);
        router.neighbours.tend(time::monotonic_ns(), |n, ip| ask(&mut self.cards, n, ip));
        if router.engine.newly_full() {
            log!(
                warn,
                "net: {} connections through shared addresses, the most there can be: new ones take the place of unanswered ones, or are refused",
                super::forward::MOST
            );
            crate::events::emit(
                crate::events::Category::Net,
                "forwarding full",
                format_args!(r#""connections":{}"#, super::forward::MOST),
            );
        }
        self.router = Some(router);
    }

    /// The new interface in slot `n`, named `name`, gets its switches.
    pub(super) fn switch_new(&mut self, n: usize, name: &Name) {
        let (forwards, shares) = (self.switches.new, self.switches.share == Some(*name));
        if let Some(c) = self.card_mut(n) {
            (c.forwards, c.shares) = (forwards, shares);
        }
        if let Err(e) = self.keep_router() {
            log!(warn, "net: {name}: no forwarding ({e:?})");
        }
        if shares {
            self.say_shares(name, true);
        }
    }

    fn say_shares(&self, name: &Name, on: bool) {
        log!(
            info,
            "net: {name} {}",
            if on {
                "shares its address: what is forwarded out by it leaves under it, and only answers come back"
            } else {
                "no longer shares its address"
            }
        );
    }

    /// A `Router` while a switch is on, none with all off.
    fn keep_router(&mut self) -> Result<(), Fail> {
        let wanted = self.cards.iter().flatten().any(|c| c.forwards || c.shares);
        if wanted && self.router.is_none() {
            let router = Router {
                engine: Forwarder::new(self.switches.seed),
                neighbours: Neighbours::default(),
            };
            self.router = Some(crate::mm::heap::try_box(router).map_err(|_| Fail::NoMemory)?);
        } else if !wanted && let Some(router) = self.router.take() {
            log!(info, "net: forwarding is off: {}", router.engine.counts);
        }
        Ok(())
    }

    /// For the state dump.
    pub(super) fn dump_router(&self) {
        let Some(r) = &self.router else { return };
        info!(
            "statedump: net: forwarding: {}; {} connections through shared addresses; {} neighbours, {} packets dropped waiting for one",
            r.engine.counts,
            r.engine.connections(),
            r.neighbours.known(),
            r.neighbours.dropped
        );
    }
}

fn say(what: &str, switch: Switch, on: bool) {
    let switch = if switch == Switch::Forwards { "forwards" } else { "shares address" };
    crate::events::emit(
        crate::events::Category::Net,
        "forwarding",
        format_args!(r#""interface":{},"{switch}":{on}"#, crate::events::Str(what)),
    );
}

/// Turns a switch of the interface `name`. `seed`: a random number.
pub fn set(name: &Name, switch: Switch, on: bool, seed: u64) -> Result<(), Fail> {
    with_stack(|s| {
        let Some(side) = name_in(s, name) else { return Ok(Err(Fail::NoDevice)) };
        let Side::Card(n) = side else {
            s.switches.lo = on && switch == Switch::Forwards;
            return Ok(Ok(()));
        };
        s.switches.seed = seed;
        let Some(c) = s.card_mut(usize::from(n)) else { return Ok(Err(Fail::NoDevice)) };
        let was = match switch {
            Switch::Forwards => core::mem::replace(&mut c.forwards, on),
            Switch::Shares => core::mem::replace(&mut c.shares, on),
        };
        let kept = s.keep_router();
        if kept.is_ok() && was != on {
            match switch {
                Switch::Forwards if on => log!(info, "net: {name} forwards"),
                Switch::Forwards => log!(info, "net: {name} no longer forwards"),
                Switch::Shares => s.say_shares(name, on),
            }
            say(core::str::from_utf8(name.as_bytes()).unwrap_or("?"), switch, on);
        }
        Ok(kept)
    })?
}

/// Whether a switch of `name` is on; None: no such interface.
pub fn get(name: &Name, switch: Switch) -> Option<bool> {
    with_stack_quiet(|s| {
        Ok(name_in(s, name).map(|side| match (s.card_at(side), switch) {
            (Some(c), Switch::Forwards) => c.forwards,
            (Some(c), Switch::Shares) => c.shares,
            (None, Switch::Forwards) => s.switches.lo,
            (None, Switch::Shares) => false,
        }))
    })
    .ok()
    .flatten()
}

/// Has every interface forward, those to come too, or none. Nothing if that
/// was the last word already (an interface turned since keeps its own).
pub fn set_all(on: bool, seed: u64) -> Result<(), Fail> {
    with_stack(|s| {
        s.switches.seed = seed;
        if s.switches.all == on {
            return Ok(Ok(()));
        }
        (s.switches.all, s.switches.new, s.switches.lo) = (on, on, on);
        s.cards.iter_mut().flatten().for_each(|c| c.forwards = on);
        log!(info, "net: every interface {}", if on { "forwards" } else { "stops forwarding" });
        say("all", Switch::Forwards, on);
        Ok(s.keep_router())
    })?
}

/// What `set_all` was last given.
pub fn all() -> bool {
    with_stack_quiet(|s| Ok(s.switches.all)).unwrap_or(false)
}

/// Whether interfaces to come forward.
pub fn set_new(on: bool, seed: u64) {
    let _ = with_stack_quiet(|s| {
        s.switches.seed = seed;
        s.switches.new = on;
        Ok(())
    });
}

pub fn new() -> bool {
    with_stack_quiet(|s| Ok(s.switches.new)).unwrap_or(false)
}

/// The boot option `share=<interface>`: every interface forwards, and that
/// one shares its address, now or as soon as it is there. What stands
/// behind the others reaches its network by it.
pub fn share(interface: &str, seed: u64) -> Result<(), Fail> {
    let name = Name::of(interface.as_bytes()).ok_or(Fail::Invalid)?;
    set_all(true, seed)?;
    with_stack_quiet(|s| {
        s.switches.share = Some(name);
        Ok(())
    })?;
    match set(&name, Switch::Shares, true, seed) {
        Err(Fail::NoDevice) => {
            log!(info, "net: {name} is not there yet: it shares its address when it comes");
            Ok(())
        }
        done => done,
    }
}

#[cfg(test)]
mod tests {
    use super::super::tcp::testing::{end, kicked, loopback_stack, turn};
    use super::super::tcp::{Addr, Owner};
    use super::super::tun::{self, Link, write};
    use super::super::{Ip, udp};
    use super::*;
    use crate::mm::heap::KArc;
    use crate::unix::Waiters;

    const PHONE: [u8; 4] = [10, 1, 0, 2];
    const FAR: [u8; 4] = [10, 2, 0, 2];
    const OWN: [u8; 4] = [10, 1, 0, 1];

    fn side(name: &[u8], address: [u8; 4]) -> KArc<Link> {
        let (link, name) =
            tun::make(name, 0, &KArc::try_new(Waiters::default()).unwrap(), 1).unwrap();
        tun::set_address(&name, Some(address)).unwrap();
        tun::set_prefix(&name, 24).unwrap();
        tun::set_up(&name, true, 0).unwrap();
        link
    }

    /// A UDP packet without a checksum (0: none made).
    fn datagram(to: [u8; 4]) -> Vec<u8> {
        let mut p = vec![0x45, 0, 0, 32, 0, 1, 0, 0, 64, 17, 0, 0];
        p.extend_from_slice(&PHONE);
        p.extend_from_slice(&to);
        p.extend_from_slice(&[0, 7, 0x13, 0x88, 0, 12, 0, 0, 1, 2, 3, 4]);
        super::super::forward::seal(&mut p[..20]);
        p
    }

    /// The net thread is woken for what the sockets got, and not for a
    /// packet that was only sent on; either is dealt with when the write
    /// returns.
    #[test]
    fn a_forwarded_packet_wakes_nobody_else() {
        let _turn = turn();
        loopback_stack();
        let socket = udp::bind(Addr { ip: Ip::V4([0; 4]), port: 5000 }, Owner::default()).unwrap();
        let (phone, far) = (side(b"in0", OWN), side(b"out0", [10, 2, 0, 1]));
        // Off: every packet is the sockets' interface's affair.
        kicked();
        write(&phone, datagram(FAR)).unwrap();
        assert!(kicked());
        assert_eq!(far.counts().1, 0);
        set_all(true, 1).unwrap();
        kicked();
        for _ in 0..3 {
            write(&phone, datagram(FAR)).unwrap();
        }
        assert!(!kicked());
        assert_eq!(far.counts().1, 3);
        let sent_on = far.take().unwrap();
        assert_eq!((sent_on[8], &sent_on[16..20]), (63, &FAR[..]));
        write(&phone, datagram(OWN)).unwrap();
        assert!(kicked());
        let mut buf = [0; 16];
        assert_eq!(udp::recv_from(socket, &mut buf, false).unwrap().copied, 4);
        end();
    }
}
