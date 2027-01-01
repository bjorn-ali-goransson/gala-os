//! A WebRTC Direct endpoint: what a browser reaches with an
//! RTCPeerConnection whose remote description it made itself from a
//! link (the libp2p WebRTC Direct technique, "Browser to public Server
//! v2": github.com/libp2p/specs webrtc/webrtc-direct.md), with no
//! signalling server.
//!
//! The endpoint has a known address, an ICE username fragment and
//! password (both known to the link), and a long-lived DTLS certificate
//! whose fingerprint the link carries. It is an ICE-lite agent
//! ([`webrtc_stun`]): it answers the browser's connectivity checks,
//! signed with its password, and learns the browser's address and ufrag
//! from the first that verifies; DTLS ([`webrtc_dtls`], the server)
//! comes from an address a check validated; SCTP ([`webrtc_sctp`]) runs
//! inside it, and the browser opens a data channel.
//!
//! One browser at a time (its ufrag): checks with another ufrag while
//! one is set up or connected are refused unanswered (and reported), so
//! a copied link cannot take over a session; [`Endpoint::reset`] lets
//! the next one in.

#![no_std]

extern crate alloc;
#[cfg(test)]
extern crate std;

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;

pub use webrtc_dtls::alert::name as dtls_alert_name;
pub use webrtc_dtls::{Closed as DtlsClosed, Identity};
pub use webrtc_sctp::{End as SctpEnd, Stats as SctpStats};
pub use webrtc_stun::Addr;

/// The datagram size sent: within any path's MTU (WebRTC stacks use
/// about 1200 bytes so that nothing fragments).
pub const MTU: usize = 1200;
/// The SCTP port both sides use (the SDP's `a=sctp-port:5000`).
pub const SCTP_PORT: u16 = 5000;
/// Silence after which the browser is taken for gone (it sends a consent
/// check every 5 s or so, RFC 7675; consent expires after 30 s).
pub const SILENCE_MS: u64 = 30_000;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// A connectivity check answered (the first of a browser's, and each
    /// nomination).
    Checked {
        from: Addr,
        remote_ufrag: String,
        nominated: bool,
        first: bool,
    },
    /// A check refused: why.
    CheckRefused {
        from: Addr,
        why: &'static str,
    },
    /// A check with another browser's ufrag while one is served.
    Busy {
        from: Addr,
        remote_ufrag: String,
    },
    /// DTLS from an address no check validated (dropped).
    Unvalidated {
        from: Addr,
    },
    /// The ClientHello answered.
    DtlsHello {
        from: Addr,
        offered_dtls13: bool,
        suites: usize,
    },
    /// The handshake completed: the browser's certificate fingerprint.
    DtlsConnected {
        from: Addr,
        client_fingerprint: [u8; 32],
        extended_master_secret: bool,
        srtp_profile: Option<u16>,
    },
    /// The handshake failed or the association ended.
    DtlsEnded {
        from: Addr,
        how: DtlsClosed,
    },
    SctpEstablished,
    ChannelOpen {
        stream: u16,
        label: String,
        protocol: String,
    },
    Message {
        binary: bool,
        data: Vec<u8>,
    },
    ChannelClosed {
        stream: u16,
    },
    SctpEnded(SctpEnd),
    /// Nothing from the browser for [`SILENCE_MS`].
    Silent {
        from: Addr,
    },
}

struct Peer {
    ufrag: String,
    validated: Vec<Addr>,
    addr: Addr,
    dtls: webrtc_dtls::Server,
    sctp: webrtc_sctp::Association,
    channel: Option<u16>,
    heard: u64,
    ended: bool,
}

/// The caller's source of cryptographic randomness.
pub type Random = Box<dyn FnMut(&mut [u8])>;

pub struct Endpoint {
    ufrag: Vec<u8>,
    password: Vec<u8>,
    identity: Identity,
    random: Random,
    peer: Option<Peer>,
    out: Vec<(Addr, Vec<u8>)>,
}

impl Endpoint {
    /// An endpoint with its ICE credentials, certificate, and a source of
    /// cryptographic randomness.
    pub fn new(ufrag: &str, password: &str, identity: Identity, random: Random) -> Endpoint {
        Endpoint {
            ufrag: ufrag.as_bytes().to_vec(),
            password: password.as_bytes().to_vec(),
            identity,
            random,
            peer: None,
            out: Vec::new(),
        }
    }

    /// The browser served, if any: its address and ufrag.
    pub fn peer(&self) -> Option<(Addr, &str)> {
        self.peer.as_ref().map(|p| (p.addr, p.ufrag.as_str()))
    }

    /// Whether the data channel is open.
    pub fn is_open(&self) -> bool {
        self.peer.as_ref().is_some_and(|p| p.channel.is_some() && !p.ended)
    }

    /// Ends the browser's association (SCTP ABORT, DTLS close_notify, sent
    /// by the next [`Endpoint::transmit`]) and lets another in.
    pub fn reset(&mut self) {
        if let Some(mut p) = self.peer.take()
            && !p.ended
        {
            p.sctp.abort();
            for pkt in p.sctp.transmit(0) {
                if let Some(d) = p.dtls.send(&pkt) {
                    self.out.push((p.addr, d));
                }
            }
            if let Some(d) = p.dtls.close() {
                self.out.push((p.addr, d));
            }
        }
    }

    /// Sends a binary message on the channel; false if none is open.
    pub fn send(&mut self, data: &[u8]) -> bool {
        match &mut self.peer {
            Some(p) if !p.ended => match p.channel {
                Some(s) => p.sctp.send(s, true, data),
                None => false,
            },
            _ => false,
        }
    }

    /// Bytes sent on the channel and not yet acknowledged.
    pub fn buffered(&self) -> usize {
        self.peer.as_ref().map_or(0, |p| p.sctp.buffered())
    }

    /// SCTP's counts, for the log.
    pub fn sctp_stats(&self) -> Option<webrtc_sctp::Stats> {
        self.peer.as_ref().map(|p| p.sctp.stats)
    }

    /// Takes one datagram from `from`.
    pub fn handle(&mut self, from: Addr, datagram: &[u8], now: u64) -> Vec<Event> {
        let mut events = Vec::new();
        if webrtc_stun::is_stun(datagram) {
            self.stun(from, datagram, now, &mut events);
        } else if webrtc_stun::is_dtls(datagram) {
            self.dtls(from, datagram, now, &mut events);
        }
        events
    }

    fn stun(&mut self, from: Addr, datagram: &[u8], now: u64, events: &mut Vec<Event>) {
        match webrtc_stun::answer(datagram, from, &self.ufrag, &self.password) {
            webrtc_stun::Answer::Checked { check, response } => {
                let theirs = String::from_utf8_lossy(&check.remote_ufrag).into_owned();
                match &mut self.peer {
                    Some(p) if p.ufrag != theirs => {
                        events.push(Event::Busy { from, remote_ufrag: theirs });
                        return;
                    }
                    Some(p) => {
                        p.heard = now;
                        let new = !p.validated.contains(&from);
                        if new && p.validated.len() < 8 {
                            p.validated.push(from);
                        }
                        if check.nominated {
                            p.addr = from;
                        }
                        if new || check.nominated && p.addr != from {
                            events.push(Event::Checked {
                                from,
                                remote_ufrag: theirs,
                                nominated: check.nominated,
                                first: false,
                            });
                        }
                    }
                    None => {
                        let mut r = [0u8; 88];
                        (self.random)(&mut r);
                        let dtls = webrtc_dtls::Server::new(
                            self.identity.clone(),
                            r[..64].try_into().expect("64"),
                            MTU,
                        );
                        let max = dtls.max_payload();
                        let sctp = webrtc_sctp::Association::new(
                            r[64..].try_into().expect("24"),
                            SCTP_PORT,
                            SCTP_PORT,
                            max,
                        );
                        self.peer = Some(Peer {
                            ufrag: theirs.clone(),
                            validated: alloc::vec![from],
                            addr: from,
                            dtls,
                            sctp,
                            channel: None,
                            heard: now,
                            ended: false,
                        });
                        events.push(Event::Checked {
                            from,
                            remote_ufrag: theirs,
                            nominated: check.nominated,
                            first: true,
                        });
                    }
                }
                self.out.push((from, response));
            }
            webrtc_stun::Answer::Refused { why, response } => {
                events.push(Event::CheckRefused { from, why: why.describe() });
                if let Some(r) = response {
                    self.out.push((from, r));
                }
            }
            webrtc_stun::Answer::Ignored => {}
        }
    }

    fn dtls(&mut self, from: Addr, datagram: &[u8], now: u64, events: &mut Vec<Event>) {
        let Some(p) = &mut self.peer else {
            events.push(Event::Unvalidated { from });
            return;
        };
        if !p.validated.contains(&from) {
            events.push(Event::Unvalidated { from });
            return;
        }
        if p.ended {
            return;
        }
        p.heard = now;
        p.addr = from;
        let mut out = Vec::new();
        for e in p.dtls.handle(datagram, now, &mut out) {
            match e {
                webrtc_dtls::Event::Hello { offered_dtls13, suites } => {
                    events.push(Event::DtlsHello { from, offered_dtls13, suites })
                }
                webrtc_dtls::Event::Connected(c) => events.push(Event::DtlsConnected {
                    from,
                    client_fingerprint: c.client_fingerprint,
                    extended_master_secret: c.extended_master_secret,
                    srtp_profile: c.srtp_profile,
                }),
                webrtc_dtls::Event::Data(packet) => {
                    for e in p.sctp.handle(&packet, now) {
                        match e {
                            webrtc_sctp::Event::Established { .. } => {
                                events.push(Event::SctpEstablished)
                            }
                            webrtc_sctp::Event::ChannelOpen { stream, label, protocol, .. } => {
                                if p.channel.is_none() {
                                    p.channel = Some(stream);
                                }
                                events.push(Event::ChannelOpen { stream, label, protocol });
                            }
                            webrtc_sctp::Event::Message { stream, binary, data } => {
                                if p.channel == Some(stream) {
                                    events.push(Event::Message { binary, data });
                                }
                            }
                            webrtc_sctp::Event::ChannelClosed { stream } => {
                                if p.channel == Some(stream) {
                                    p.channel = None;
                                }
                                events.push(Event::ChannelClosed { stream });
                            }
                            webrtc_sctp::Event::Ended(end) => {
                                p.ended = true;
                                events.push(Event::SctpEnded(end));
                            }
                        }
                    }
                }
                webrtc_dtls::Event::Closed(how) => {
                    p.ended = true;
                    events.push(Event::DtlsEnded { from, how });
                }
            }
        }
        for d in out {
            self.out.push((p.addr, d));
        }
    }

    /// The datagrams due: answers, DTLS flights, SCTP's packets.
    pub fn transmit(&mut self, now: u64) -> Vec<(Addr, Vec<u8>)> {
        let mut out = core::mem::take(&mut self.out);
        if let Some(p) = &mut self.peer
            && p.dtls.is_connected()
        {
            for pkt in p.sctp.transmit(now) {
                if let Some(d) = p.dtls.send(&pkt) {
                    out.push((p.addr, d));
                }
            }
        }
        out
    }

    /// The earliest timer: DTLS's flight, SCTP's T3, the silence limit.
    pub fn timeout(&self) -> Option<u64> {
        let p = self.peer.as_ref()?;
        if p.ended {
            return None;
        }
        [p.dtls.timeout(), p.sctp.timeout(), Some(p.heard + SILENCE_MS)].into_iter().flatten().min()
    }

    pub fn on_timeout(&mut self, now: u64) -> Vec<Event> {
        let mut events = Vec::new();
        let Some(p) = &mut self.peer else { return events };
        if p.ended {
            return events;
        }
        if now >= p.heard + SILENCE_MS {
            p.ended = true;
            events.push(Event::Silent { from: p.addr });
            return events;
        }
        let mut out = Vec::new();
        for e in p.dtls.on_timeout(now, &mut out) {
            if let webrtc_dtls::Event::Closed(how) = e {
                p.ended = true;
                events.push(Event::DtlsEnded { from: p.addr, how });
            }
        }
        for d in out {
            self.out.push((p.addr, d));
        }
        for e in p.sctp.on_timeout(now) {
            if let webrtc_sctp::Event::Ended(end) = e {
                p.ended = true;
                events.push(Event::SctpEnded(end));
            }
        }
        events
    }
}

/// `hex:hex:...`, the SDP's fingerprint form (RFC 8122), for the log.
pub fn fingerprint_text(f: &[u8; 32]) -> String {
    let mut s = String::with_capacity(95);
    for (i, b) in f.iter().enumerate() {
        if i > 0 {
            s.push(':');
        }
        let _ = core::fmt::Write::write_fmt(&mut s, format_args!("{b:02X}"));
    }
    s
}

#[cfg(test)]
mod tests;
