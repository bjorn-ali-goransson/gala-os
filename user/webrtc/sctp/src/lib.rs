//! SCTP over DTLS for WebRTC data channels, written from the RFCs: the
//! responder's side of one association (RFC 9260, the subset RFC 8831
//! asks of a data channel endpoint; RFC 8261's encapsulation: SCTP
//! packets as DTLS application data, no IP below them), and the Data
//! Channel Establishment Protocol on top (RFC 8832).
//!
//! - **Setup**: the browser sends INIT (both WebRTC peers initiate; this
//!   one only answers), gets INIT ACK with a state cookie, echoes it,
//!   gets COOKIE ACK. One association per DTLS connection.
//! - **Receiving**: DATA chunks by TSN; whatever is contiguous from the
//!   cumulative TSN is reassembled (a message's fragments have
//!   consecutive TSNs, RFC 9260 section 6.9) and delivered in TSN order,
//!   which keeps every stream's order; a SACK (with gap blocks and
//!   duplicates) answers every packet that carried DATA. FORWARD TSN
//!   (RFC 3758) moves the cumulative TSN on.
//! - **Sending**: messages are fragmented to the packet size and sent
//!   reliably and in order on their stream: a TSN at first transmission,
//!   the retransmission timer T3 (RTO from RFC 6298's estimator, Karn's
//!   rule), fast retransmit at three miss indications, and RFC 9260
//!   section 7.2's congestion control (slow start, congestion avoidance,
//!   the peer's receive window).
//! - **Streams**: a stream reset (RE-CONFIG, RFC 6525's Outgoing SSN Reset
//!   Request: how a browser closes a data channel) is answered as
//!   performed, with this side's own reset of the stream, and reported.
//! - Liveness: HEARTBEAT answered; no heartbeats of its own (ICE's
//!   consent checks are the browser's, RFC 7675). ABORT and SHUTDOWN end
//!   it.
//!
//! Sans-IO: [`Association::handle`] takes a packet (a DTLS record's
//! plaintext), [`Association::transmit`] gives the packets due, with
//! [`Association::timeout`] / [`Association::on_timeout`] for T3.

#![no_std]

extern crate alloc;
#[cfg(test)]
extern crate std;

pub mod crc32c;

use alloc::collections::{BTreeMap, VecDeque};
use alloc::string::String;
use alloc::vec::Vec;

const DATA: u8 = 0;
const INIT: u8 = 1;
const INIT_ACK: u8 = 2;
const SACK: u8 = 3;
const HEARTBEAT: u8 = 4;
const HEARTBEAT_ACK: u8 = 5;
const ABORT: u8 = 6;
const SHUTDOWN: u8 = 7;
const SHUTDOWN_ACK: u8 = 8;
const ERROR: u8 = 9;
const COOKIE_ECHO: u8 = 10;
const COOKIE_ACK: u8 = 11;
const SHUTDOWN_COMPLETE: u8 = 14;
const RE_CONFIG: u8 = 130;
const FORWARD_TSN: u8 = 192;

const PARAM_STATE_COOKIE: u16 = 7;
const PARAM_OUTGOING_RESET: u16 = 13;
const PARAM_RECONFIG_RESPONSE: u16 = 16;
const PARAM_SUPPORTED_EXTENSIONS: u16 = 0x8008;
const PARAM_FORWARD_TSN_SUPPORTED: u16 = 0xc000;

/// Payload protocol identifiers (RFC 8831 section 8, RFC 8832).
pub mod ppid {
    pub const DCEP: u32 = 50;
    pub const STRING: u32 = 51;
    pub const BINARY: u32 = 53;
    pub const STRING_EMPTY: u32 = 56;
    pub const BINARY_EMPTY: u32 = 57;
}

const DCEP_OPEN: u8 = 0x03;
const DCEP_ACK: u8 = 0x02;

/// What the association reports.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// The handshake's COOKIE ECHO arrived: the association is up.
    Established { peer_window: u32, peer_streams: u16 },
    /// A DATA_CHANNEL_OPEN, acknowledged.
    ChannelOpen { stream: u16, label: String, protocol: String, kind: u8 },
    /// A message on an open channel (binary or text).
    Message { stream: u16, binary: bool, data: Vec<u8> },
    /// The peer reset its outgoing stream (closed the channel).
    ChannelClosed { stream: u16 },
    /// ABORT, SHUTDOWN, or this side's give-up after its retransmissions.
    Ended(End),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum End {
    Abort,
    Shutdown,
    /// T3 expired this many times in a row with nothing acknowledged.
    Unanswered(u32),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Listen,
    Established,
    Ended,
}

/// A DATA chunk queued or in flight.
struct Out {
    flags: u8,
    stream: u16,
    ssn: u16,
    ppid: u32,
    data: Vec<u8>,
}

struct Sent {
    tsn: u64,
    chunk: Out,
    sent_at: u64,
    retransmitted: bool,
    /// To be sent again (T3, fast retransmit).
    resend: bool,
    /// Gap-acknowledged.
    gap_acked: bool,
    misses: u32,
}

struct In {
    flags: u8,
    stream: u16,
    ppid: u32,
    data: Vec<u8>,
}

/// Counts for the log.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    pub packets_in: u64,
    pub packets_out: u64,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub retransmits: u64,
    pub bad_checksums: u64,
}

pub struct Association {
    state: State,
    port: u16,
    peer_port: u16,
    max_packet: usize,
    window: u32,
    my_tag: u32,
    peer_tag: u32,
    cookie: [u8; 16],
    initial_tsn: u32,
    // Sending.
    next_tsn: u64,
    acked: u64,
    queue: VecDeque<Out>,
    queued_bytes: usize,
    flight: VecDeque<Sent>,
    flight_bytes: usize,
    peer_rwnd: u32,
    cwnd: usize,
    ssthresh: usize,
    partial_acked: usize,
    srtt: Option<u64>,
    rttvar: u64,
    rto: u64,
    t3: Option<u64>,
    timeouts: u32,
    fast_recovery: Option<u64>,
    ssn: BTreeMap<u16, u16>,
    reconfig_seq: u32,
    // Receiving.
    cum: u64,
    received: BTreeMap<u64, In>,
    received_bytes: usize,
    assembling: Option<(u16, u32, Vec<u8>)>,
    dups: Vec<u32>,
    sack_due: bool,
    control: Vec<Vec<u8>>,
    channels: BTreeMap<u16, bool>,
    pub stats: Stats,
}

fn put16(v: &mut Vec<u8>, x: u16) {
    v.extend_from_slice(&x.to_be_bytes());
}
fn put32(v: &mut Vec<u8>, x: u32) {
    v.extend_from_slice(&x.to_be_bytes());
}
fn be16(b: &[u8]) -> u16 {
    u16::from_be_bytes([b[0], b[1]])
}
fn be32(b: &[u8]) -> u32 {
    u32::from_be_bytes([b[0], b[1], b[2], b[3]])
}

fn chunk(kind: u8, flags: u8, body: &[u8]) -> Vec<u8> {
    let mut c = Vec::with_capacity(4 + body.len() + 3);
    c.push(kind);
    c.push(flags);
    put16(&mut c, (4 + body.len()) as u16);
    c.extend_from_slice(body);
    while !c.len().is_multiple_of(4) {
        c.push(0);
    }
    c
}

fn param(v: &mut Vec<u8>, kind: u16, body: &[u8]) {
    put16(v, kind);
    put16(v, (4 + body.len()) as u16);
    v.extend_from_slice(body);
    while !v.len().is_multiple_of(4) {
        v.push(0);
    }
}

/// Initial RTO and its bounds (RFC 9260 section 16 has 1 s, 1 s and 60
/// s; the minimum is lower here, as WebRTC stacks have it, since the
/// path is the browser's and round trips are short).
const RTO_INITIAL: u64 = 1000;
const RTO_MIN: u64 = 200;
const RTO_MAX: u64 = 10_000;
/// Consecutive T3 expiries before the peer is taken for gone.
const MAX_TIMEOUTS: u32 = 8;

impl Association {
    /// The responder for one association: `random` gives the
    /// verification tag, the initial TSN and the cookie (the caller's
    /// randomness); the ports are the SDP's `a=sctp-port` (5000 both by
    /// convention); `max_packet` is the largest SCTP packet (DTLS's
    /// application payload within the path MTU).
    pub fn new(random: &[u8; 24], port: u16, peer_port: u16, max_packet: usize) -> Association {
        let mut my_tag = be32(&random[..4]);
        if my_tag == 0 {
            my_tag = 1;
        }
        let initial_tsn = be32(&random[4..8]);
        let mut cookie = [0u8; 16];
        cookie.copy_from_slice(&random[8..24]);
        let max_packet = max_packet.max(256);
        Association {
            state: State::Listen,
            port,
            peer_port,
            max_packet,
            window: 1 << 20,
            my_tag,
            peer_tag: 0,
            cookie,
            initial_tsn,
            next_tsn: (1u64 << 32) + u64::from(initial_tsn),
            acked: (1u64 << 32) + u64::from(initial_tsn) - 1,
            queue: VecDeque::new(),
            queued_bytes: 0,
            flight: VecDeque::new(),
            flight_bytes: 0,
            peer_rwnd: 0,
            cwnd: (4 * max_packet).min((2 * max_packet).max(4380)),
            ssthresh: usize::MAX,
            partial_acked: 0,
            srtt: None,
            rttvar: 0,
            rto: RTO_INITIAL,
            t3: None,
            timeouts: 0,
            fast_recovery: None,
            ssn: BTreeMap::new(),
            reconfig_seq: initial_tsn,
            cum: 0,
            received: BTreeMap::new(),
            received_bytes: 0,
            assembling: None,
            dups: Vec::new(),
            sack_due: false,
            control: Vec::new(),
            channels: BTreeMap::new(),
            stats: Stats::default(),
        }
    }

    pub fn is_established(&self) -> bool {
        self.state == State::Established
    }

    pub fn is_ended(&self) -> bool {
        self.state == State::Ended
    }

    /// Bytes given to [`Association::send`] and not yet acknowledged.
    pub fn buffered(&self) -> usize {
        self.queued_bytes + self.flight_bytes
    }

    /// The congestion window, for the log.
    pub fn cwnd(&self) -> usize {
        self.cwnd
    }

    /// The largest user data a DATA chunk carries.
    fn max_data(&self) -> usize {
        self.max_packet - 12 - 16
    }

    /// Queues message `data` on `stream` (reliable, ordered), fragmented.
    /// False before the association is up, or after its end.
    pub fn send(&mut self, stream: u16, binary: bool, data: &[u8]) -> bool {
        if self.state != State::Established {
            return false;
        }
        let (ppid, data) = match (binary, data.is_empty()) {
            (true, false) => (ppid::BINARY, data),
            (false, false) => (ppid::STRING, data),
            // An empty message is one byte with the "empty" PPID (RFC
            // 8831 section 6.6).
            (true, true) => (ppid::BINARY_EMPTY, &[0u8][..]),
            (false, true) => (ppid::STRING_EMPTY, &[0u8][..]),
        };
        self.queue_message(stream, ppid, data);
        true
    }

    fn queue_message(&mut self, stream: u16, ppid: u32, data: &[u8]) {
        let ssn = self.ssn.entry(stream).or_insert(0);
        let this = *ssn;
        *ssn = ssn.wrapping_add(1);
        let max = self.max_data();
        let pieces = data.len().div_ceil(max).max(1);
        for (i, piece) in data.chunks(max).enumerate() {
            let mut flags = 0;
            if i == 0 {
                flags |= 2; // B
            }
            if i + 1 == pieces {
                flags |= 1; // E
            }
            self.queued_bytes += piece.len();
            self.queue.push_back(Out { flags, stream, ssn: this, ppid, data: piece.to_vec() });
        }
    }

    /// Ends the association with ABORT (sent by the next transmit).
    pub fn abort(&mut self) {
        if self.state == State::Ended {
            return;
        }
        let a = chunk(ABORT, 0, &[]);
        let p = self.packet(&[a]);
        self.control.push(p);
        self.state = State::Ended;
        self.t3 = None;
    }

    fn packet(&mut self, chunks: &[Vec<u8>]) -> Vec<u8> {
        let mut p = Vec::with_capacity(12 + chunks.iter().map(Vec::len).sum::<usize>());
        put16(&mut p, self.port);
        put16(&mut p, self.peer_port);
        put32(&mut p, self.peer_tag);
        put32(&mut p, 0);
        for c in chunks {
            p.extend_from_slice(c);
        }
        let crc = crc32c::crc32c(&p);
        p[8..12].copy_from_slice(&crc.to_le_bytes());
        self.stats.packets_out += 1;
        self.stats.bytes_out += p.len() as u64;
        p
    }

    /// When [`Association::on_timeout`] is due.
    pub fn timeout(&self) -> Option<u64> {
        self.t3
    }

    /// T3: the oldest unacknowledged data is sent again, the window
    /// collapses, the RTO doubles (RFC 9260 sections 6.3.3 and 7.2.3).
    pub fn on_timeout(&mut self, now: u64) -> Vec<Event> {
        let mut events = Vec::new();
        let Some(at) = self.t3 else { return events };
        if now < at || self.state != State::Established {
            return events;
        }
        self.timeouts += 1;
        if self.timeouts >= MAX_TIMEOUTS {
            self.abort();
            events.push(Event::Ended(End::Unanswered(self.timeouts)));
            return events;
        }
        self.ssthresh = (self.cwnd / 2).max(4 * self.max_packet);
        self.cwnd = self.max_packet;
        self.partial_acked = 0;
        self.rto = (self.rto * 2).min(RTO_MAX);
        self.fast_recovery = None;
        for s in self.flight.iter_mut().filter(|s| !s.gap_acked) {
            s.resend = true;
        }
        self.t3 = Some(now + self.rto);
        events
    }

    /// The packets to send now: control chunks, a SACK, retransmissions,
    /// then new data as the windows allow.
    pub fn transmit(&mut self, now: u64) -> Vec<Vec<u8>> {
        let mut out = core::mem::take(&mut self.control);
        if self.state != State::Established {
            return out;
        }
        let mut chunks: Vec<Vec<u8>> = Vec::new();
        let mut size = 12;
        if self.sack_due {
            let s = self.sack();
            size += s.len();
            chunks.push(s);
            self.sack_due = false;
        }
        let max = self.max_packet;
        // Retransmissions: the first packet regardless of cwnd (RFC 9260
        // section 7.2.3), the rest within it.
        let mut first = true;
        let mut i = 0;
        while i < self.flight.len() {
            if !self.flight[i].resend {
                i += 1;
                continue;
            }
            let c = data_chunk(self.flight[i].tsn as u32, &self.flight[i].chunk);
            if size + c.len() > max {
                let p = self.packet(&core::mem::take(&mut chunks));
                out.push(p);
                size = 12;
                first = false;
            }
            if !first && self.outstanding() >= self.cwnd {
                break;
            }
            let s = &mut self.flight[i];
            s.resend = false;
            s.retransmitted = true;
            s.sent_at = now;
            s.misses = 0;
            self.stats.retransmits += 1;
            size += c.len();
            chunks.push(c);
            i += 1;
        }
        // New data.
        while let Some(next) = self.queue.front() {
            let outstanding = self.outstanding();
            let rwnd = self.peer_rwnd as usize;
            if outstanding > 0
                && (outstanding + next.data.len() > self.cwnd || next.data.len() > rwnd)
            {
                break;
            }
            let o = self.queue.pop_front().expect("front");
            self.queued_bytes -= o.data.len();
            let tsn = self.next_tsn;
            self.next_tsn += 1;
            let c = data_chunk(tsn as u32, &o);
            if size + c.len() > max {
                let p = self.packet(&core::mem::take(&mut chunks));
                out.push(p);
                size = 12;
            }
            size += c.len();
            chunks.push(c);
            self.flight_bytes += o.data.len();
            self.peer_rwnd = self.peer_rwnd.saturating_sub(o.data.len() as u32);
            self.flight.push_back(Sent {
                tsn,
                chunk: o,
                sent_at: now,
                retransmitted: false,
                resend: false,
                gap_acked: false,
                misses: 0,
            });
        }
        if !chunks.is_empty() {
            let p = self.packet(&chunks);
            out.push(p);
        }
        if self.t3.is_none() && !self.flight.is_empty() {
            self.t3 = Some(now + self.rto);
        }
        out
    }

    /// Bytes in flight not yet acknowledged (gap-acked ones excluded).
    fn outstanding(&self) -> usize {
        self.flight.iter().filter(|s| !s.gap_acked && !s.resend).map(|s| s.chunk.data.len()).sum()
    }

    fn our_window(&self) -> u32 {
        let held = self.received_bytes + self.assembling.as_ref().map_or(0, |a| a.2.len());
        self.window.saturating_sub(held as u32)
    }

    fn sack(&mut self) -> Vec<u8> {
        let mut b = Vec::new();
        put32(&mut b, self.cum as u32);
        put32(&mut b, self.our_window());
        // Gap blocks: runs of received TSNs above the cumulative one, as
        // offsets from it.
        let mut gaps: Vec<(u16, u16)> = Vec::new();
        for &tsn in self.received.keys() {
            let off = tsn - self.cum;
            if off > 0xffff {
                break;
            }
            let off = off as u16;
            match gaps.last_mut() {
                Some(g) if g.1 + 1 == off => g.1 = off,
                _ => gaps.push((off, off)),
            }
            if gaps.len() >= 64 {
                break;
            }
        }
        let dups = core::mem::take(&mut self.dups);
        put16(&mut b, gaps.len() as u16);
        put16(&mut b, dups.len() as u16);
        for (s, e) in gaps {
            put16(&mut b, s);
            put16(&mut b, e);
        }
        for d in dups {
            put32(&mut b, d);
        }
        chunk(SACK, 0, &b)
    }

    /// Takes one SCTP packet (a DTLS record's plaintext).
    pub fn handle(&mut self, packet: &[u8], now: u64) -> Vec<Event> {
        let mut events = Vec::new();
        if packet.len() < 12 || self.state == State::Ended {
            return events;
        }
        let mut zeroed = packet.to_vec();
        zeroed[8..12].fill(0);
        if crc32c::crc32c(&zeroed).to_le_bytes() != packet[8..12] {
            self.stats.bad_checksums += 1;
            return events;
        }
        self.stats.packets_in += 1;
        self.stats.bytes_in += packet.len() as u64;
        let vtag = be32(&packet[4..8]);
        let mut rest = &packet[12..];
        let first_is_init = rest.first() == Some(&INIT);
        if first_is_init {
            if vtag != 0 {
                return events;
            }
        } else if vtag != self.my_tag {
            return events;
        }
        let mut had_data = false;
        while rest.len() >= 4 {
            let kind = rest[0];
            let flags = rest[1];
            let len = usize::from(be16(&rest[2..4]));
            if len < 4 || len > rest.len() {
                break;
            }
            let body = &rest[4..len];
            rest = &rest[len.next_multiple_of(4).min(rest.len())..];
            match kind {
                INIT => self.on_init(body),
                COOKIE_ECHO => {
                    if body == self.cookie {
                        let ack = chunk(COOKIE_ACK, 0, &[]);
                        let p = self.packet(&[ack]);
                        self.control.push(p);
                        if self.state == State::Listen {
                            self.state = State::Established;
                            events.push(Event::Established {
                                peer_window: self.peer_rwnd,
                                peer_streams: 0,
                            });
                        }
                    }
                }
                DATA if self.state == State::Established => {
                    had_data = true;
                    self.on_data(flags, body, &mut events);
                }
                SACK if self.state == State::Established => self.on_sack(body, now),
                HEARTBEAT => {
                    let a = chunk(HEARTBEAT_ACK, 0, body);
                    let p = self.packet(&[a]);
                    self.control.push(p);
                }
                ABORT => {
                    self.state = State::Ended;
                    self.t3 = None;
                    events.push(Event::Ended(End::Abort));
                    return events;
                }
                SHUTDOWN => {
                    let a = chunk(SHUTDOWN_ACK, 0, &[]);
                    let p = self.packet(&[a]);
                    self.control.push(p);
                    self.state = State::Ended;
                    self.t3 = None;
                    events.push(Event::Ended(End::Shutdown));
                    return events;
                }
                FORWARD_TSN if self.state == State::Established && body.len() >= 4 => {
                    let new = self.unwrap_peer(be32(body));
                    if new > self.cum {
                        self.received.retain(|&t, c| {
                            if t <= new {
                                self.received_bytes -= c.data.len();
                                false
                            } else {
                                true
                            }
                        });
                        self.cum = new;
                        self.assembling = None;
                        self.advance(&mut events);
                    }
                    self.sack_due = true;
                }
                RE_CONFIG if self.state == State::Established => {
                    self.on_reconfig(body, &mut events)
                }
                HEARTBEAT_ACK | SHUTDOWN_ACK | SHUTDOWN_COMPLETE | COOKIE_ACK | ERROR => {}
                _ => {
                    // RFC 9260 section 3.2: the type's top bit says skip
                    // and go on (1) or stop processing the packet (0).
                    if kind & 0x80 == 0 {
                        break;
                    }
                }
            }
        }
        if had_data {
            self.sack_due = true;
        }
        events
    }

    fn on_init(&mut self, body: &[u8]) {
        if body.len() < 16 {
            return;
        }
        let tag = be32(&body[0..4]);
        if tag == 0 {
            return;
        }
        if self.state == State::Listen || tag == self.peer_tag {
            self.peer_tag = tag;
            self.peer_rwnd = be32(&body[4..8]);
            let peer_inbound = be16(&body[10..12]);
            let initial = be32(&body[12..16]);
            self.cum = (1u64 << 32) + u64::from(initial) - 1;
            let mut a = Vec::new();
            put32(&mut a, self.my_tag);
            put32(&mut a, self.window);
            put16(&mut a, peer_inbound.min(1024));
            put16(&mut a, 1024);
            put32(&mut a, self.initial_tsn);
            let cookie = self.cookie;
            param(&mut a, PARAM_STATE_COOKIE, &cookie);
            param(&mut a, PARAM_SUPPORTED_EXTENSIONS, &[RE_CONFIG, FORWARD_TSN]);
            param(&mut a, PARAM_FORWARD_TSN_SUPPORTED, &[]);
            let c = chunk(INIT_ACK, 0, &a);
            let p = self.packet(&[c]);
            self.control.push(p);
        }
    }

    /// A peer's 32-bit TSN as a number near the cumulative one.
    fn unwrap_peer(&self, tsn: u32) -> u64 {
        let d = tsn.wrapping_sub(self.cum as u32) as i32;
        (self.cum as i64 + i64::from(d)) as u64
    }

    fn on_data(&mut self, flags: u8, body: &[u8], events: &mut Vec<Event>) {
        if body.len() < 12 {
            return;
        }
        let raw = be32(&body[0..4]);
        let tsn = self.unwrap_peer(raw);
        if tsn <= self.cum || self.received.contains_key(&tsn) {
            if self.dups.len() < 16 {
                self.dups.push(raw);
            }
            return;
        }
        let data = &body[12..];
        if data.is_empty() || data.len() as u32 > self.our_window() {
            return;
        }
        self.received_bytes += data.len();
        self.received.insert(
            tsn,
            In { flags, stream: be16(&body[4..6]), ppid: be32(&body[8..12]), data: data.to_vec() },
        );
        self.advance(events);
    }

    /// Moves the cumulative TSN over what arrived in order, assembling
    /// and delivering messages.
    fn advance(&mut self, events: &mut Vec<Event>) {
        while let Some(c) = self.received.remove(&(self.cum + 1)) {
            self.cum += 1;
            self.received_bytes -= c.data.len();
            let begin = c.flags & 2 != 0;
            let end = c.flags & 1 != 0;
            if begin {
                self.assembling = Some((c.stream, c.ppid, c.data));
            } else if let Some(a) = &mut self.assembling {
                a.2.extend_from_slice(&c.data);
            } else {
                continue; // a middle without its beginning (after FORWARD TSN)
            }
            if end && let Some((stream, ppid, data)) = self.assembling.take() {
                self.deliver(stream, ppid, data, events);
            }
        }
    }

    fn deliver(&mut self, stream: u16, ppid: u32, data: Vec<u8>, events: &mut Vec<Event>) {
        match ppid {
            ppid::DCEP => {
                if data.first() == Some(&DCEP_OPEN) && data.len() >= 12 {
                    let kind = data[1];
                    let label_len = usize::from(be16(&data[8..10]));
                    let proto_len = usize::from(be16(&data[10..12]));
                    if data.len() < 12 + label_len + proto_len {
                        return;
                    }
                    let label = String::from_utf8_lossy(&data[12..12 + label_len]).into_owned();
                    let protocol =
                        String::from_utf8_lossy(&data[12 + label_len..12 + label_len + proto_len])
                            .into_owned();
                    self.channels.insert(stream, true);
                    self.queue_message(stream, ppid::DCEP, &[DCEP_ACK]);
                    events.push(Event::ChannelOpen { stream, label, protocol, kind });
                }
            }
            ppid::STRING | ppid::BINARY | ppid::STRING_EMPTY | ppid::BINARY_EMPTY => {
                if self.channels.get(&stream) != Some(&true) {
                    return;
                }
                let binary = matches!(ppid, ppid::BINARY | ppid::BINARY_EMPTY);
                let data = if matches!(ppid, ppid::STRING_EMPTY | ppid::BINARY_EMPTY) {
                    Vec::new()
                } else {
                    data
                };
                events.push(Event::Message { stream, binary, data });
            }
            _ => {}
        }
    }

    fn on_sack(&mut self, body: &[u8], now: u64) {
        if body.len() < 12 {
            return;
        }
        let cum_raw = be32(&body[0..4]);
        let d = cum_raw.wrapping_sub(self.acked as u32) as i32;
        if d < 0 {
            return; // an old SACK
        }
        let cum = self.acked + d as u64;
        if cum >= self.next_tsn {
            return; // acknowledges what was never sent
        }
        let a_rwnd = be32(&body[4..8]);
        let ngaps = usize::from(be16(&body[8..10]));
        let mut acked_bytes = 0usize;
        let advanced = cum > self.acked;
        // Newly acknowledged by the cumulative TSN.
        while let Some(s) = self.flight.front() {
            if s.tsn > cum {
                break;
            }
            let s = self.flight.pop_front().expect("front");
            self.flight_bytes -= s.chunk.data.len();
            if !s.gap_acked {
                acked_bytes += s.chunk.data.len();
            }
            if !s.retransmitted && advanced && s.tsn == cum {
                self.rtt(now.saturating_sub(s.sent_at));
            }
        }
        self.acked = cum;
        // Gap blocks.
        let mut highest = cum;
        for g in 0..ngaps {
            let at = 12 + 4 * g;
            if body.len() < at + 4 {
                break;
            }
            let start = cum + u64::from(be16(&body[at..at + 2]));
            let end = cum + u64::from(be16(&body[at + 2..at + 4]));
            for s in self.flight.iter_mut() {
                if s.tsn >= start && s.tsn <= end && !s.gap_acked {
                    s.gap_acked = true;
                    s.resend = false;
                    acked_bytes += s.chunk.data.len();
                }
            }
            highest = highest.max(end);
        }
        // Miss indications (RFC 9260 section 7.2.4).
        let mut fast = false;
        for s in self.flight.iter_mut() {
            if s.tsn < highest && !s.gap_acked && !s.resend {
                s.misses += 1;
                if s.misses == 3 {
                    s.resend = true;
                    fast = true;
                }
            }
        }
        if fast && self.fast_recovery.is_none_or(|exit| cum >= exit) {
            self.ssthresh = (self.cwnd / 2).max(4 * self.max_packet);
            self.cwnd = self.ssthresh;
            self.partial_acked = 0;
            self.fast_recovery = Some(self.next_tsn - 1);
        }
        if advanced {
            self.timeouts = 0;
            if self.fast_recovery.is_some_and(|exit| cum >= exit) {
                self.fast_recovery = None;
            }
            if self.fast_recovery.is_none() {
                if self.cwnd <= self.ssthresh {
                    self.cwnd += acked_bytes.min(self.max_packet);
                } else {
                    self.partial_acked += acked_bytes;
                    if self.partial_acked >= self.cwnd {
                        self.partial_acked -= self.cwnd;
                        self.cwnd += self.max_packet;
                    }
                }
            }
        }
        let outstanding = self.outstanding() as u32;
        self.peer_rwnd = a_rwnd.saturating_sub(outstanding);
        if self.flight.is_empty() {
            self.t3 = None;
        } else if advanced {
            self.t3 = Some(now + self.rto);
        }
    }

    /// RFC 6298's estimator.
    fn rtt(&mut self, r: u64) {
        match self.srtt {
            None => {
                self.srtt = Some(r);
                self.rttvar = r / 2;
            }
            Some(s) => {
                self.rttvar = (3 * self.rttvar + s.abs_diff(r)) / 4;
                self.srtt = Some((7 * s + r) / 8);
            }
        }
        self.rto = (self.srtt.unwrap_or(r) + 4 * self.rttvar).clamp(RTO_MIN, RTO_MAX);
    }

    fn on_reconfig(&mut self, mut body: &[u8], events: &mut Vec<Event>) {
        let mut answer = Vec::new();
        while body.len() >= 4 {
            let kind = be16(&body[0..2]);
            let len = usize::from(be16(&body[2..4]));
            if len < 4 || len > body.len() {
                break;
            }
            let p = &body[4..len];
            body = &body[len.next_multiple_of(4).min(body.len())..];
            if kind == PARAM_OUTGOING_RESET && p.len() >= 12 {
                let request = be32(&p[0..4]);
                let mut r = Vec::new();
                put32(&mut r, request);
                put32(&mut r, 1); // Success - Performed
                param(&mut answer, PARAM_RECONFIG_RESPONSE, &r);
                let streams: Vec<u16> = p[12..].chunks_exact(2).map(be16).collect();
                // This side's outgoing half of the same streams, reset too
                // (a data channel closes in both directions).
                let mut ours = Vec::new();
                put32(&mut ours, self.reconfig_seq);
                put32(&mut ours, request);
                put32(&mut ours, (self.next_tsn - 1) as u32);
                for &s in &streams {
                    put16(&mut ours, s);
                }
                self.reconfig_seq = self.reconfig_seq.wrapping_add(1);
                param(&mut answer, PARAM_OUTGOING_RESET, &ours);
                for s in streams {
                    self.ssn.remove(&s);
                    if self.channels.remove(&s).is_some() {
                        events.push(Event::ChannelClosed { stream: s });
                    }
                }
            }
        }
        if !answer.is_empty() {
            let c = chunk(RE_CONFIG, 0, &answer);
            let p = self.packet(&[c]);
            self.control.push(p);
        }
    }
}

fn data_chunk(tsn: u32, o: &Out) -> Vec<u8> {
    let mut b = Vec::with_capacity(12 + o.data.len());
    put32(&mut b, tsn);
    put16(&mut b, o.stream);
    put16(&mut b, o.ssn);
    put32(&mut b, o.ppid);
    b.extend_from_slice(&o.data);
    chunk(DATA, o.flags, &b)
}

#[cfg(test)]
mod tests;
