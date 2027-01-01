//! CRC32c's vectors and associations against a peer written here.

use super::*;
use alloc::vec;

#[test]
fn crc32c_matches_its_vectors() {
    // The check value of CRC-32C (RFC 3720 B.4's parameters).
    assert_eq!(crc32c::crc32c(b"123456789"), 0xe306_9283);
    // RFC 3720 B.4: 32 bytes of zeros, of ones.
    assert_eq!(crc32c::crc32c(&[0u8; 32]), 0x8a91_36aa);
    assert_eq!(crc32c::crc32c(&[0xffu8; 32]), 0x62a8_ab43);
}

/// The browser's side, enough to drive the association.
struct Peer {
    tag: u32,
    their_tag: u32,
    tsn: u32,
    cookie: Vec<u8>,
    /// DATA chunks received: (tsn, flags, stream, ppid, data).
    got: Vec<(u32, u8, u16, u32, Vec<u8>)>,
}

fn packet(vtag: u32, chunks: &[Vec<u8>]) -> Vec<u8> {
    let mut p = Vec::new();
    put16(&mut p, 5000);
    put16(&mut p, 5000);
    put32(&mut p, vtag);
    put32(&mut p, 0);
    for c in chunks {
        p.extend_from_slice(c);
    }
    let crc = crc32c::crc32c(&p);
    p[8..12].copy_from_slice(&crc.to_le_bytes());
    p
}

fn chunks_of(p: &[u8]) -> Vec<(u8, u8, Vec<u8>)> {
    let mut out = Vec::new();
    let mut rest = &p[12..];
    while rest.len() >= 4 {
        let len = usize::from(be16(&rest[2..4]));
        out.push((rest[0], rest[1], rest[4..len].to_vec()));
        rest = &rest[len.next_multiple_of(4).min(rest.len())..];
    }
    out
}

impl Peer {
    fn new() -> Peer {
        Peer {
            tag: 0x1234_5678,
            their_tag: 0,
            tsn: 0xffff_fff0,
            cookie: Vec::new(),
            got: Vec::new(),
        }
    }

    fn init(&self) -> Vec<u8> {
        let mut b = Vec::new();
        put32(&mut b, self.tag);
        put32(&mut b, 131072);
        put16(&mut b, 1024);
        put16(&mut b, 1024);
        put32(&mut b, self.tsn);
        param(&mut b, PARAM_SUPPORTED_EXTENSIONS, &[RE_CONFIG, FORWARD_TSN]);
        packet(0, &[chunk(INIT, 0, &b)])
    }

    fn take_init_ack(&mut self, p: &[u8]) {
        let c = chunks_of(p);
        assert_eq!(c[0].0, INIT_ACK);
        let b = &c[0].2;
        self.their_tag = be32(&b[0..4]);
        let mut params = &b[16..];
        while params.len() >= 4 {
            let kind = be16(&params[0..2]);
            let len = usize::from(be16(&params[2..4]));
            if kind == PARAM_STATE_COOKIE {
                self.cookie = params[4..len].to_vec();
            }
            params = &params[len.next_multiple_of(4).min(params.len())..];
        }
    }

    fn data(&mut self, stream: u16, ssn: u16, ppid: u32, flags: u8, data: &[u8]) -> (u32, Vec<u8>) {
        let tsn = self.tsn;
        self.tsn = self.tsn.wrapping_add(1);
        let mut b = Vec::new();
        put32(&mut b, tsn);
        put16(&mut b, stream);
        put16(&mut b, ssn);
        put32(&mut b, ppid);
        b.extend_from_slice(data);
        (tsn, chunk(DATA, flags, &b))
    }

    fn open(&mut self, stream: u16, label: &str) -> Vec<u8> {
        let mut m = vec![DCEP_OPEN, 0];
        put16(&mut m, 0);
        put32(&mut m, 0);
        put16(&mut m, label.len() as u16);
        put16(&mut m, 0);
        m.extend_from_slice(label.as_bytes());
        let (_, c) = self.data(stream, 0, ppid::DCEP, 3, &m);
        packet(self.their_tag, &[c])
    }

    /// Reads the association's packets; answers with a SACK of what it
    /// got (cumulative only).
    fn read(&mut self, packets: &[Vec<u8>]) -> Vec<(u8, Vec<u8>)> {
        let mut other = Vec::new();
        for p in packets {
            let mut z = p.clone();
            z[8..12].fill(0);
            assert_eq!(crc32c::crc32c(&z).to_le_bytes(), p[8..12], "checksum");
            assert_eq!(be32(&p[4..8]), self.tag, "verification tag");
            for (kind, flags, b) in chunks_of(p) {
                if kind == DATA {
                    let tsn = be32(&b[0..4]);
                    if !self.got.iter().any(|g| g.0 == tsn) {
                        self.got.push((
                            tsn,
                            flags,
                            be16(&b[4..6]),
                            be32(&b[8..12]),
                            b[12..].to_vec(),
                        ));
                    }
                } else {
                    other.push((kind, b));
                }
            }
        }
        other
    }

    fn sack(&self, cum: u32, gaps: &[(u16, u16)]) -> Vec<u8> {
        let mut b = Vec::new();
        put32(&mut b, cum);
        put32(&mut b, 1 << 20);
        put16(&mut b, gaps.len() as u16);
        put16(&mut b, 0);
        for &(s, e) in gaps {
            put16(&mut b, s);
            put16(&mut b, e);
        }
        packet(self.their_tag, &[chunk(SACK, 0, &b)])
    }
}

fn established() -> (Association, Peer) {
    let mut a = Association::new(&[7; 24], 5000, 5000, 1200);
    let mut peer = Peer::new();
    assert!(a.handle(&peer.init(), 0).is_empty());
    let out = a.transmit(0);
    assert_eq!(out.len(), 1);
    peer.take_init_ack(&out[0]);
    assert_eq!(peer.cookie, [7; 16]);
    let echo = packet(peer.their_tag, &[chunk(COOKIE_ECHO, 0, &peer.cookie.clone())]);
    let ev = a.handle(&echo, 1);
    assert!(matches!(ev[..], [Event::Established { .. }]));
    let out = a.transmit(1);
    assert_eq!(peer.read(&out)[0].0, COOKIE_ACK);
    (a, peer)
}

#[test]
fn an_association_opens_a_channel_and_carries_messages_both_ways() {
    let (mut a, mut peer) = established();
    let ev = a.handle(&peer.open(0, "gala"), 2);
    assert_eq!(
        ev,
        vec![Event::ChannelOpen { stream: 0, label: "gala".into(), protocol: "".into(), kind: 0 }]
    );
    // The SACK and the DATA_CHANNEL_ACK.
    let out = a.transmit(2);
    let other = peer.read(&out);
    assert_eq!(other[0].0, SACK);
    assert_eq!(be32(&other[0].1[0..4]), peer.tsn.wrapping_sub(1));
    assert_eq!(peer.got.last().unwrap().4, vec![DCEP_ACK]);
    // A message from the peer, in three fragments sent out of order.
    let (_, c1) = peer.data(0, 1, ppid::BINARY, 2, b"hel");
    let (_, c2) = peer.data(0, 1, ppid::BINARY, 0, b"lo ");
    let (_, c3) = peer.data(0, 1, ppid::BINARY, 1, b"gala");
    assert!(a.handle(&packet(peer.their_tag, &[c3]), 3).is_empty());
    assert!(a.handle(&packet(peer.their_tag, &[c1]), 3).is_empty());
    // A SACK with a gap block for the third.
    let other = peer.read(&a.transmit(3));
    assert_eq!(be16(&other[0].1[8..10]), 1);
    let ev = a.handle(&packet(peer.their_tag, &[c2]), 4);
    assert_eq!(ev, vec![Event::Message { stream: 0, binary: true, data: b"hello gala".to_vec() }]);
    // A large message the other way: fragmented, B and E marked.
    let big: Vec<u8> = (0..5000u32).map(|i| i as u8).collect();
    assert!(a.send(0, true, &big));
    peer.got.clear();
    // The initial congestion window (4380 bytes) holds less than the
    // message: the rest goes as the SACKs come.
    let out = a.transmit(5);
    peer.read(&out);
    assert!(peer.got.iter().map(|g| g.4.len()).sum::<usize>() < 5000);
    for t in 6..20 {
        let last = peer.got.iter().map(|g| g.0).max().unwrap();
        a.handle(&peer.sack(last, &[]), t);
        let out = a.transmit(t);
        peer.read(&out);
    }
    let data: Vec<u8> = peer.got.iter().flat_map(|g| g.4.clone()).collect();
    assert_eq!(data, big);
    assert_eq!(peer.got.first().unwrap().1 & 2, 2);
    assert_eq!(peer.got.last().unwrap().1 & 1, 1);
    assert!(peer.got.iter().all(|g| g.3 == ppid::BINARY && g.2 == 0));
    assert_eq!(a.buffered(), 0);
    assert!(a.cwnd() > 4380, "slow start grew the window");
    assert_eq!(a.timeout(), None);
}

#[test]
fn lost_data_is_sent_again_by_the_timer_and_by_fast_retransmit() {
    let (mut a, mut peer) = established();
    a.handle(&peer.open(0, "gala"), 2);
    peer.read(&a.transmit(2));
    let dcep = peer.got.last().unwrap().0;
    a.handle(&peer.sack(dcep, &[]), 3);
    // Ten messages; the first is "lost".
    for i in 0..10u8 {
        a.send(0, true, &[i; 100]);
    }
    peer.got.clear();
    let out = a.transmit(10);
    peer.read(&out);
    let tsns: Vec<u32> = peer.got.iter().map(|g| g.0).collect();
    assert_eq!(tsns.len(), 10);
    // Three SACKs reporting the others: fast retransmit of the first.
    for k in 1..=3u16 {
        a.handle(&peer.sack(dcep, &[(2, 1 + k)]), 20);
    }
    peer.got.clear();
    peer.read(&a.transmit(21));
    assert_eq!(peer.got.iter().map(|g| g.0).collect::<Vec<_>>(), vec![tsns[0]]);
    assert_eq!(a.stats.retransmits, 1);
    // Unacknowledged: T3 sends the oldest again.
    let t3 = a.timeout().unwrap();
    a.on_timeout(t3);
    peer.got.clear();
    peer.read(&a.transmit(t3));
    assert_eq!(peer.got.first().unwrap().0, tsns[0]);
    a.handle(&peer.sack(*tsns.last().unwrap(), &[]), t3 + 1);
    assert_eq!(a.buffered(), 0);
}

#[test]
fn an_unanswered_peer_ends_the_association() {
    let (mut a, mut peer) = established();
    a.handle(&peer.open(0, "gala"), 2);
    a.transmit(2);
    let mut ended = Vec::new();
    for _ in 0..20 {
        let Some(t) = a.timeout() else { break };
        ended.extend(a.on_timeout(t));
        a.transmit(t);
    }
    assert_eq!(ended, vec![Event::Ended(End::Unanswered(MAX_TIMEOUTS))]);
}

#[test]
fn a_stream_reset_closes_the_channel_both_ways() {
    let (mut a, mut peer) = established();
    a.handle(&peer.open(0, "gala"), 2);
    a.transmit(2);
    let mut r = Vec::new();
    put32(&mut r, 77);
    put32(&mut r, 0);
    put32(&mut r, peer.tsn.wrapping_sub(1));
    put16(&mut r, 0);
    let mut params = Vec::new();
    param(&mut params, PARAM_OUTGOING_RESET, &r);
    let ev = a.handle(&packet(peer.their_tag, &[chunk(RE_CONFIG, 0, &params)]), 3);
    assert_eq!(ev, vec![Event::ChannelClosed { stream: 0 }]);
    let other = peer.read(&a.transmit(3));
    let rc = other.iter().find(|c| c.0 == RE_CONFIG).unwrap();
    // The response (performed) to request 77, then this side's request.
    assert_eq!(be16(&rc.1[0..2]), PARAM_RECONFIG_RESPONSE);
    assert_eq!(be32(&rc.1[4..8]), 77);
    assert_eq!(be32(&rc.1[8..12]), 1);
    assert_eq!(be16(&rc.1[12..14]), PARAM_OUTGOING_RESET);
}

#[test]
fn packets_with_a_bad_checksum_or_tag_are_dropped_and_abort_ends() {
    let (mut a, peer) = established();
    let mut bad = peer.sack(0, &[]);
    bad[13] ^= 1;
    assert!(a.handle(&bad, 2).is_empty());
    assert_eq!(a.stats.bad_checksums, 1);
    let wrong_tag = packet(peer.their_tag ^ 1, &[chunk(ABORT, 0, &[])]);
    assert!(a.handle(&wrong_tag, 2).is_empty());
    let abort = packet(peer.their_tag, &[chunk(ABORT, 0, &[])]);
    assert_eq!(a.handle(&abort, 3), vec![Event::Ended(End::Abort)]);
    assert!(a.is_ended());
}

#[test]
fn heartbeats_are_answered_with_their_information() {
    let (mut a, mut peer) = established();
    let hb = packet(peer.their_tag, &[chunk(HEARTBEAT, 0, &[0, 1, 0, 8, 1, 2, 3, 4])]);
    a.handle(&hb, 2);
    let other = peer.read(&a.transmit(2));
    assert_eq!(other, vec![(HEARTBEAT_ACK, vec![0, 1, 0, 8, 1, 2, 3, 4])]);
}
