//! L2CAP's fixed channels over the controller's ACL packets (Core
//! Specification Vol 3, Part A): whole messages out of fragments, and
//! fragments out of whole messages.

use super::Code;
use super::hci::Hci;

pub const ATT: u16 = 4;
pub const SIGNALS: u16 = 5;
pub const SMP: u16 = 6;

/// The longest message either way: what pairing's public key needs. It is
/// also the ATT_MTU.
pub const MTU: usize = 65;
const WHOLE: usize = 4 + MTU;

/// A message in the making.
pub struct Inbox {
    bytes: [u8; WHOLE],
    have: usize,
    /// Bytes still to come of a message that does not fit.
    skip: usize,
    /// A message was cut short by the next one.
    pub cut: bool,
}

/// What a fragment made.
#[derive(PartialEq, Eq, Debug)]
pub enum Got {
    More,
    Message,
    /// A message longer than `MTU`, its channel and length: it is dropped.
    TooLong(u16, u16),
}

impl Inbox {
    pub const fn new() -> Self {
        Inbox { bytes: [0; WHOLE], have: 0, skip: 0, cut: false }
    }

    /// Takes a fragment. After `Message`, `message` has it.
    pub fn add(&mut self, first: bool, data: &[u8]) -> Result<Got, Code> {
        if first {
            let cut = self.have != 0 || self.skip != 0;
            *self = Inbox { cut, ..Inbox::new() };
        } else if self.skip > 0 {
            let over = data.len() > self.skip;
            self.skip = self.skip.saturating_sub(data.len());
            return if over { Err(Code::Malformed) } else { Ok(Got::More) };
        } else if self.have == 0 {
            return Err(Code::Malformed);
        }
        let had = self.have;
        for (to, from) in self.bytes[had..].iter_mut().zip(data) {
            *to = *from;
            self.have += 1;
        }
        if self.have < 4 {
            return Ok(Got::More);
        }
        let (whole, now) = (4 + usize::from(self.half(0)), had + data.len());
        if now > whole {
            self.have = 0;
            return Err(Code::Malformed);
        }
        if whole > WHOLE {
            (self.have, self.skip) = (0, whole - now);
            return Ok(Got::TooLong(self.half(2), self.half(0)));
        }
        Ok(if now == whole { Got::Message } else { Got::More })
    }

    fn half(&self, at: usize) -> u16 {
        u16::from_le_bytes([self.bytes[at], self.bytes[at + 1]])
    }

    /// Takes the whole message out: its channel, itself and its length.
    pub fn message(&mut self) -> (u16, [u8; MTU], usize) {
        let mut message = [0; MTU];
        message.copy_from_slice(&self.bytes[4..]);
        (self.half(2), message, core::mem::take(&mut self.have).saturating_sub(4))
    }
}

/// The longest reply to what a peer asks.
const REPLY: usize = 14;
const REPLIES: usize = 4;

/// What is to be sent: one request of ours, and short replies.
pub struct Outbox {
    request: [u8; WHOLE],
    len: usize,
    sent: usize,
    replies: [([u8; REPLY], u8); REPLIES],
    waiting: usize,
}

fn fill(to: &mut [u8], channel: u16, parts: &[&[u8]]) -> Option<usize> {
    let len = parts.iter().map(|p| p.len()).sum::<usize>();
    let [l0, l1] = u16::try_from(len).ok()?.to_le_bytes();
    let [c0, c1] = channel.to_le_bytes();
    let to = to.get_mut(..4 + len)?;
    let header = [l0, l1, c0, c1];
    let from = header.iter().chain(parts.iter().flat_map(|p| p.iter()));
    to.iter_mut().zip(from).for_each(|(to, from)| *to = *from);
    Some(4 + len)
}

impl Outbox {
    pub const fn new() -> Self {
        Outbox {
            request: [0; WHOLE],
            len: 0,
            sent: 0,
            replies: [([0; REPLY], 0); REPLIES],
            waiting: 0,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0 && self.waiting == 0
    }

    /// Our next request, whole or not at all. The one before is out unless
    /// the peer answered what it cannot have got yet.
    pub fn put(&mut self, channel: u16, parts: &[&[u8]]) -> Result<(), Code> {
        if self.len != 0 {
            return Err(Code::Malformed);
        }
        self.len = fill(&mut self.request, channel, parts).ok_or(Code::Malformed)?;
        self.sent = 0;
        Ok(())
    }

    /// A reply; false when a peer asks faster than it lets us answer.
    pub fn reply(&mut self, channel: u16, parts: &[&[u8]]) -> bool {
        let Some((to, len)) = self.replies.get_mut(self.waiting) else { return false };
        let Some(n) = fill(to, channel, parts) else { return false };
        *len = n as u8;
        self.waiting += 1;
        true
    }

    /// Hands the controller what it has room for. False: the driver
    /// refused a packet.
    pub fn flush(&mut self, handle: u16, most: usize, room: &mut u16, hci: &mut impl Hci) -> bool {
        while *room > 0 && !self.is_empty() {
            // A reply never comes between the fragments of a request.
            let replying = self.waiting > 0 && self.sent == 0;
            let (from, sent) = if replying {
                (&self.replies[0].0[..usize::from(self.replies[0].1)], 0)
            } else {
                (&self.request[..self.len], self.sent)
            };
            let left = &from[sent..];
            let part = &left[..left.len().min(most)];
            let mut packet = [0; 5 + WHOLE];
            let [h0, h1] = (handle & 0xfff | if sent > 0 { 0x1000 } else { 0 }).to_le_bytes();
            packet[..5].copy_from_slice(&[2, h0, h1, part.len() as u8, 0]);
            packet[5..5 + part.len()].copy_from_slice(part);
            if !hci.send(&packet[..5 + part.len()]) {
                return false;
            }
            *room -= 1;
            if replying {
                // A reply is shorter than the shortest fragment (27).
                self.replies.copy_within(1.., 0);
                self.waiting -= 1;
            } else {
                self.sent += part.len();
                if self.sent == self.len {
                    (self.len, self.sent) = (0, 0);
                }
            }
        }
        true
    }
}
