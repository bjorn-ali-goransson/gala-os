//! Ethernet addresses of the next hops packets are forwarded to (ARP,
//! RFC 826), and the packets that wait for one. The stack's own sockets
//! have smoltcp's table, which does not show itself; this one learns from
//! the same ARP frames (`net::tcp` shows it every one that comes in), only
//! about addresses it asked for.
//!
//! An address is kept for `KEPT`, and asked for again while it is still
//! used from `FRESH` on. One that nobody answers for is asked `TRIES`
//! times, a second apart; its packets are then dropped. At most `MOST`
//! addresses and `WAITING` packets.

use super::tcp::MAX_CARDS;
use crate::mm::heap::TryVec;
use alloc::collections::VecDeque;
use alloc::vec::Vec;

const SECOND: u64 = 1_000_000_000;
pub const MOST: usize = 64;
pub const WAITING: usize = 64;
const KEPT: u64 = 60 * SECOND;
const FRESH: u64 = 45 * SECOND;
const TRIES: u8 = 3;
/// An ARP packet for IPv4 over Ethernet, in its frame.
pub const ASKS: usize = 42;

type Ip4 = [u8; 4];
type Mac = [u8; 6];

#[derive(Clone, Copy)]
struct Neighbour {
    card: u8,
    ip: Ip4,
    /// None: not answered yet.
    mac: Option<Mac>,
    /// When it was learned or, unanswered, first asked.
    since: u64,
    /// Questions since it was learned, and when the last went out.
    tries: u8,
    asked: u64,
}

struct Waits {
    card: u8,
    next: Ip4,
    packet: Vec<u8>,
}

/// What to do with a packet for a next hop.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Found {
    /// Where to send it; None: it waits, or is dropped.
    pub mac: Option<Mac>,
    /// An ARP question goes out.
    pub ask: bool,
}

#[derive(Default)]
pub struct Neighbours {
    known: Vec<Neighbour>,
    waiting: VecDeque<Waits>,
    /// Packets dropped: nobody answered, or no room or memory to wait.
    pub dropped: u64,
}

impl Neighbours {
    /// Where `packet` for `next` on `card` goes; kept if that is not known.
    pub fn find(&mut self, card: usize, next: Ip4, packet: &[u8], now: u64) -> Found {
        let card = card as u8;
        let at = self.known.iter().position(|n| n.card == card && n.ip == next);
        if let Some(i) = at {
            let n = &mut self.known[i];
            let age = now.saturating_sub(n.since);
            if n.mac.is_some() && age < KEPT {
                let ask = age >= FRESH && now.saturating_sub(n.asked) >= SECOND;
                if ask {
                    n.asked = now;
                }
                return Found { mac: n.mac, ask };
            }
            if n.mac.take().is_some() {
                (n.since, n.tries, n.asked) = (now, 1, now);
                self.wait(card, next, packet);
                return Found { mac: None, ask: true };
            }
            self.wait(card, next, packet);
            return Found { mac: None, ask: false };
        }
        let new = Neighbour { card, ip: next, mac: None, since: now, tries: 1, asked: now };
        if self.known.len() < MOST && self.known.try_push(new).is_ok() {
            // It has a place of its own.
        } else if let Some(i) = (0..self.known.len()).min_by_key(|&i| self.known[i].since) {
            let old = core::mem::replace(&mut self.known[i], new);
            self.forget(old.card, old.ip);
        } else {
            self.dropped += 1;
            return Found { mac: None, ask: false };
        }
        self.wait(card, next, packet);
        Found { mac: None, ask: true }
    }

    fn wait(&mut self, card: u8, next: Ip4, packet: &[u8]) {
        let mut copy = Vec::new();
        if self.waiting.len() >= WAITING
            || self.waiting.try_reserve(1).is_err()
            || copy.try_extend_from_slice(packet).is_err()
        {
            self.dropped += 1;
            return;
        }
        // Room was reserved.
        self.waiting.push_back(Waits { card, next, packet: copy });
    }

    /// The packets that wait for a neighbour are dropped.
    fn forget(&mut self, card: u8, ip: Ip4) {
        let before = self.waiting.len();
        self.waiting.retain(|w| w.card != card || w.next != ip);
        self.dropped += (before - self.waiting.len()) as u64;
    }

    /// An ARP frame came in by `card`: whether it says an address that was
    /// asked for (`next_ready` then has what waited).
    pub fn learn(&mut self, card: usize, frame: &[u8], now: u64) -> bool {
        // Ethernet, IPv4, their lengths.
        if frame.len() < ASKS || frame[12..20] != [8, 6, 0, 1, 8, 0, 6, 4] {
            return false;
        }
        let (mut mac, mut ip) = ([0; 6], [0; 4]);
        mac.copy_from_slice(&frame[22..28]);
        ip.copy_from_slice(&frame[28..32]);
        // Not a group's address (RFC 1812 3.3.2).
        if mac[0] & 1 != 0 || mac == [0; 6] {
            return false;
        }
        let Some(n) = self.known.iter_mut().find(|n| usize::from(n.card) == card && n.ip == ip)
        else {
            return false;
        };
        (n.mac, n.since, n.tries) = (Some(mac), now, 0);
        true
    }

    /// A packet whose next hop is known now: its card, where to and itself.
    pub fn next_ready(&mut self) -> Option<(usize, Mac, Vec<u8>)> {
        let mut mac = None;
        let at = self.waiting.iter().position(|w| {
            mac =
                self.known.iter().find(|n| n.card == w.card && n.ip == w.next).and_then(|n| n.mac);
            mac.is_some()
        })?;
        let w = self.waiting.remove(at)?;
        Some((usize::from(w.card), mac?, w.packet))
    }

    /// Asks again for what was not answered (`ask`: the card and the
    /// address), and gives up on what never is.
    pub fn tend(&mut self, now: u64, mut ask: impl FnMut(usize, Ip4)) {
        let mut i = 0;
        while let Some(n) = self.known.get_mut(i) {
            if n.mac.is_none() && now.saturating_sub(n.asked) >= SECOND {
                if n.tries >= TRIES {
                    let (card, ip) = (n.card, n.ip);
                    self.known.swap_remove(i);
                    self.forget(card, ip);
                    continue;
                }
                n.tries += 1;
                n.asked = now;
                ask(usize::from(n.card), n.ip);
            }
            i += 1;
        }
    }

    /// What is known about the cards not in `there` goes.
    pub fn keep(&mut self, there: [bool; MAX_CARDS]) {
        let stays = |card: u8| there.get(usize::from(card)).copied().unwrap_or(false);
        self.known.retain(|n| stays(n.card));
        self.waiting.retain(|w| stays(w.card));
    }

    pub fn known(&self) -> usize {
        self.known.iter().filter(|n| n.mac.is_some()).count()
    }
}

/// The frame that asks everybody for `ip`'s Ethernet address.
pub fn question(mac: Mac, own: Ip4, ip: Ip4) -> [u8; ASKS] {
    let mut f = [0; ASKS];
    f[..6].fill(0xff);
    f[6..12].copy_from_slice(&mac);
    f[12..22].copy_from_slice(&[8, 6, 0, 1, 8, 0, 6, 4, 0, 1]);
    f[22..28].copy_from_slice(&mac);
    f[28..32].copy_from_slice(&own);
    f[38..42].copy_from_slice(&ip);
    f
}

#[cfg(test)]
mod tests {
    use super::*;

    const ME: Mac = [2, 0, 0, 0, 0, 1];
    const IT: Mac = [2, 0, 0, 0, 0, 2];
    const A: Ip4 = [10, 0, 2, 2];
    const NOW: u64 = 1000 * SECOND;

    fn answer(mac: Mac, ip: Ip4) -> [u8; ASKS] {
        let mut f = question(mac, ip, [10, 0, 2, 15]);
        f[21] = 2;
        f
    }

    #[test]
    fn a_packet_waits_for_its_address() {
        let mut n = Neighbours::default();
        assert_eq!(n.find(1, A, b"one", NOW), Found { mac: None, ask: true });
        assert_eq!(n.find(1, A, b"two", NOW), Found { mac: None, ask: false });
        assert!(n.next_ready().is_none());
        // Another's answer, one on another card, a group's address, a
        // short frame.
        assert!(!n.learn(1, &answer(IT, [10, 0, 2, 3]), NOW));
        assert!(!n.learn(0, &answer(IT, A), NOW));
        assert!(!n.learn(1, &answer([1; 6], A), NOW));
        assert!(!n.learn(1, &answer(IT, A)[..41], NOW));
        assert!(n.learn(1, &answer(IT, A), NOW));
        assert_eq!(n.next_ready(), Some((1, IT, b"one".to_vec())));
        assert_eq!(n.next_ready(), Some((1, IT, b"two".to_vec())));
        assert!(n.next_ready().is_none());
        assert_eq!(n.find(1, A, b"x", NOW), Found { mac: Some(IT), ask: false });
        // Old: asked again, once a second, and used meanwhile.
        let old = NOW + FRESH;
        assert_eq!(n.find(1, A, b"x", old), Found { mac: Some(IT), ask: true });
        assert_eq!(n.find(1, A, b"x", old), Found { mac: Some(IT), ask: false });
        assert_eq!(n.find(1, A, b"x", NOW + KEPT), Found { mac: None, ask: true });
        assert_eq!(n.dropped, 0);
    }

    #[test]
    fn nobody_answers() {
        let mut n = Neighbours::default();
        for _ in 0..WAITING + 3 {
            n.find(0, A, b"x", NOW);
        }
        assert_eq!(n.dropped, 3);
        let mut asked = 0;
        for s in 0..10 {
            n.tend(NOW + s * SECOND, |card, ip| {
                assert_eq!((card, ip), (0, A));
                asked += 1;
            });
        }
        // The first question went out with the packet.
        assert_eq!((asked, n.dropped), (2, 3 + WAITING as u64));
        assert_eq!(n.find(0, A, b"x", NOW), Found { mac: None, ask: true });
    }

    #[test]
    fn many_addresses_take_turns() {
        let mut n = Neighbours::default();
        for i in 0..=MOST as u8 {
            assert!(n.find(0, [10, 0, 2, i], b"x", NOW + u64::from(i)).ask);
        }
        assert_eq!((n.known.len(), n.dropped), (MOST, 1));
        n.keep([false; MAX_CARDS]);
        assert_eq!((n.known.len(), n.waiting.len()), (0, 0));
    }

    #[test]
    fn the_question() {
        let q = question(ME, [10, 0, 2, 15], A);
        assert_eq!(q[..6], [0xff; 6]);
        assert_eq!(q[20..22], [0, 1]);
        assert_eq!((&q[28..32], &q[32..38], &q[38..]), (&[10, 0, 2, 15][..], &[0; 6][..], &A[..]));
    }
}
