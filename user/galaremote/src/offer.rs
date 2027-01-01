//! One offer of a remote session (ARCHITECTURE "Remote sessions from a
//! browser"): from the link shown to the session's end, as a state
//! machine. The program gives it datagrams, the time, the owner's answer
//! and the RDP connection's bytes, and does what its [`Notice`]s say.
//!
//! 1. A browser that holds the link passes ICE, DTLS (the link's
//!    certificate) and opens the data channel: gala shows a fresh pairing
//!    code ([`Notice::Code`]) and sends HELLO.
//! 2. The remote user types the code; SPAKE2 over the channel. A wrong
//!    code costs one of the offer's [`pair::ATTEMPTS`] (the offer's, not
//!    the browser's: reconnecting buys none); the last one ends the
//!    offer.
//! 3. The right code: the owner is asked ([`Notice::Ask`]) and has
//!    [`APPROVAL_MS`] to answer.
//! 4. Allowed: [`Notice::Connect`] (the program connects to the RDP
//!    server) and from then on the channel's messages are the RDP
//!    connection's bytes, both ways.
//! 5. The session's end (either side, or the channel's) ends the offer:
//!    one offer, one session.
//!
//! A browser that leaves before it is allowed in lets the next one try
//! (the endpoint serves one at a time), with the attempts that are left.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use remote_link::Link;
use remote_link::pair::{self, Denied, ServerStep};
use webrtc_direct::{Addr, DtlsClosed, Endpoint, Event, Identity};

/// A source of cryptographic randomness (the system's).
pub type Random = fn(&mut [u8]);

/// The owner's time to answer once the code was right.
pub const APPROVAL_MS: u64 = 60_000;
/// What the RDP bridge keeps unsent on the channel before it stops
/// reading from the RDP server (the data channel's backpressure).
pub const BRIDGE_BUFFER: usize = 256 * 1024;
/// The largest message the bridge sends (the SDP's max-message-size is
/// 64 KiB; RDP's PDUs are cut anywhere).
pub const BRIDGE_CHUNK: usize = 16 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Notice {
    /// A line for the log (`remote: ...`).
    Log(String),
    /// A browser opened the channel: show the code (ASCII digits).
    Code { from: Addr, code: [u8; pair::DIGITS] },
    /// The code was right: ask the owner whether to let them in.
    Ask { from: Addr },
    /// The owner allowed it: connect to the RDP server, then
    /// [`Offer::connected`].
    Connect,
    /// Bytes for the RDP server.
    ToRdp(Vec<u8>),
    /// The offer is over: why (the port can close).
    Over(String),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stage {
    /// No browser yet, or one on its way in.
    Waiting,
    /// The channel is open; the code is being typed.
    Pairing,
    /// The code was right; the owner is asked (until the deadline).
    Asking(u64),
    /// Allowed; the RDP connection is being made.
    Connecting,
    /// The RDP connection is bridged.
    Bridged,
    Over,
}

pub struct Offer {
    link: Link,
    endpoint: Endpoint,
    name: String,
    random: Random,
    stage: Stage,
    pairing: Option<pair::Server>,
    client_fp: Option<[u8; 32]>,
    left: u8,
    /// Bytes from the RDP server not yet on the channel.
    pending: Vec<u8>,
    /// Counters for the session's end line.
    to_browser: u64,
    to_rdp: u64,
    started: u64,
}

fn addr_text(a: Addr) -> String {
    format!("{a}")
}

fn code_text(code: &[u8; pair::DIGITS]) -> String {
    let d: String = code.iter().map(|&c| char::from(c)).collect();
    format!("{} {}", &d[..3], &d[3..])
}

impl Offer {
    /// `name`: the computer's, as the page shows it.
    pub fn new(link: Link, identity: Identity, name: &str, random: Random) -> Offer {
        let endpoint = Endpoint::new(
            &link.ice_ufrag(),
            &link.ice_password(),
            identity,
            alloc::boxed::Box::new(random),
        );
        Offer {
            link,
            endpoint,
            name: name.into(),
            random,
            stage: Stage::Waiting,
            pairing: None,
            client_fp: None,
            left: pair::ATTEMPTS,
            pending: Vec::new(),
            to_browser: 0,
            to_rdp: 0,
            started: 0,
        }
    }

    pub fn link(&self) -> &Link {
        &self.link
    }

    pub fn is_over(&self) -> bool {
        self.stage == Stage::Over
    }

    /// The RDP connection is bridged (the program reads from it).
    pub fn is_bridged(&self) -> bool {
        self.stage == Stage::Bridged
    }

    /// Whether the bridge takes more of the RDP server's bytes now.
    pub fn wants_rdp(&self) -> bool {
        self.stage == Stage::Bridged
            && self.endpoint.buffered() + self.pending.len() < BRIDGE_BUFFER
    }

    /// The owner is being asked.
    pub fn is_asking(&self) -> bool {
        matches!(self.stage, Stage::Asking(_))
    }

    fn draw<const N: usize>(&mut self) -> [u8; N] {
        let mut b = [0u8; N];
        (self.random)(&mut b);
        b
    }

    fn over(&mut self, why: String, out: &mut Vec<Notice>) {
        if self.stage == Stage::Over {
            return;
        }
        self.stage = Stage::Over;
        self.endpoint.reset();
        out.push(Notice::Over(why));
    }

    fn deny(&mut self, why: Denied, out: &mut Vec<Notice>) {
        self.endpoint.send(&[pair::DENIED, why as u8]);
        self.over(why.describe().into(), out);
    }

    /// A datagram from `from`.
    pub fn handle(&mut self, from: Addr, datagram: &[u8], now: u64) -> Vec<Notice> {
        let mut out = Vec::new();
        if self.stage == Stage::Over {
            return out;
        }
        let events = self.endpoint.handle(from, datagram, now);
        for e in events {
            self.event(e, now, &mut out);
        }
        out
    }

    fn event(&mut self, e: Event, now: u64, out: &mut Vec<Notice>) {
        let log = |out: &mut Vec<Notice>, s: String| out.push(Notice::Log(s));
        match e {
            Event::Checked { from, remote_ufrag, nominated, first } => {
                if first {
                    log(
                        out,
                        format!(
                            "remote: ice: a browser's check from {} (its ufrag {remote_ufrag}) verified: it holds the link",
                            addr_text(from)
                        ),
                    );
                } else if nominated {
                    log(out, format!("remote: ice: the browser nominated {}", addr_text(from)));
                } else {
                    log(
                        out,
                        format!("remote: ice: the browser's check from {} too", addr_text(from)),
                    );
                }
            }
            Event::CheckRefused { from, why } => {
                log(out, format!("remote: ice: a check from {} refused: {why}", addr_text(from)))
            }
            Event::Busy { from, remote_ufrag } => log(
                out,
                format!(
                    "remote: ice: a second browser's check from {} (ufrag {remote_ufrag}) refused: one browser at a time",
                    addr_text(from)
                ),
            ),
            Event::Unvalidated { from } => log(
                out,
                format!(
                    "remote: dtls: a datagram from {} which no check validated, dropped",
                    addr_text(from)
                ),
            ),
            Event::DtlsHello { from, offered_dtls13, suites } => log(
                out,
                format!(
                    "remote: dtls: ClientHello from {} ({suites} suites{}), answered with DTLS 1.2 ECDHE-ECDSA-AES128-GCM-SHA256",
                    addr_text(from),
                    if offered_dtls13 { ", DTLS 1.3 offered too" } else { "" }
                ),
            ),
            Event::DtlsConnected {
                from,
                client_fingerprint,
                extended_master_secret,
                srtp_profile,
            } => {
                self.client_fp = Some(client_fingerprint);
                log(
                    out,
                    format!(
                        "remote: dtls: connected with {} (the browser's certificate {}; extended master secret {}; use_srtp {})",
                        addr_text(from),
                        webrtc_direct::fingerprint_text(&client_fingerprint),
                        if extended_master_secret { "yes" } else { "no" },
                        srtp_profile.map_or("none".into(), |p| format!("0x{p:04x}")),
                    ),
                );
            }
            Event::DtlsEnded { from, how } => {
                let what = match how {
                    DtlsClosed::PeerClosed => "the browser closed it".into(),
                    DtlsClosed::PeerAlert(level, desc) => {
                        let mut s = format!(
                            "the browser's alert {} ({})",
                            webrtc_direct::dtls_alert_name(desc),
                            if level == 2 { "fatal" } else { "warning" }
                        );
                        if desc == 42 || desc == 43 || desc == 46 || desc == 48 {
                            s.push_str(
                                ": it refused gala's certificate (its link names another one)",
                            );
                        }
                        s
                    }
                    DtlsClosed::Failed(f) => format!("refused here: {}", f.describe()),
                };
                log(out, format!("remote: dtls: with {} ended: {what}", addr_text(from)));
                self.browser_gone(format!("its DTLS ended ({what})"), out);
            }
            Event::SctpEstablished => log(out, "remote: sctp: association established".into()),
            Event::ChannelOpen { stream, label, protocol } => {
                log(
                    out,
                    format!(
                        "remote: channel: '{label}' opened (stream {stream}{})",
                        if protocol.is_empty() {
                            String::new()
                        } else {
                            format!(", protocol {protocol}")
                        }
                    ),
                );
                if self.stage == Stage::Waiting {
                    self.start_pairing(now, out);
                }
            }
            Event::Message { binary, data } => self.message(binary, data, now, out),
            Event::ChannelClosed { stream } => {
                log(out, format!("remote: channel: closed by the browser (stream {stream})"));
                self.browser_gone("it closed the channel".into(), out);
            }
            Event::SctpEnded(end) => {
                let what = match end {
                    webrtc_direct::SctpEnd::Abort => "aborted by the browser".into(),
                    webrtc_direct::SctpEnd::Shutdown => "shut down".into(),
                    webrtc_direct::SctpEnd::Unanswered(n) => {
                        format!("{n} retransmissions unanswered")
                    }
                };
                log(out, format!("remote: sctp: association ended: {what}"));
                self.browser_gone(format!("its association ended ({what})"), out);
            }
            Event::Silent { from } => {
                log(
                    out,
                    format!(
                        "remote: ice: nothing from {} for {} s: the browser is gone",
                        addr_text(from),
                        webrtc_direct::SILENCE_MS / 1000
                    ),
                );
                self.browser_gone("it fell silent".into(), out);
            }
        }
    }

    fn start_pairing(&mut self, now: u64, out: &mut Vec<Notice>) {
        let Some(client_fp) = self.client_fp else { return };
        let code = loop {
            if let Some(c) = pair::code_from(self.draw::<4>()) {
                break c;
            }
        };
        let server = pair::Server::with_attempts(
            code,
            self.link.secret,
            client_fp,
            self.link.fingerprint,
            self.left,
        );
        self.endpoint.send(&server.hello(&self.name));
        self.pairing = Some(server);
        self.stage = Stage::Pairing;
        self.started = now;
        let from = self.endpoint.peer().map_or(Addr::V4([0; 4], 0), |p| p.0);
        out.push(Notice::Log(format!(
            "remote: pairing: a remote user at {} wants to connect; code {} shown ({} attempts left)",
            addr_text(from),
            code_text(&code),
            self.left
        )));
        out.push(Notice::Code { from, code });
    }

    /// The browser left (or failed) before the session: the next may
    /// try; during a session, the session is over.
    fn browser_gone(&mut self, why: String, out: &mut Vec<Notice>) {
        match self.stage {
            Stage::Waiting | Stage::Pairing | Stage::Asking(_) => {
                self.endpoint.reset();
                self.pairing = None;
                self.client_fp = None;
                if self.stage != Stage::Waiting {
                    out.push(Notice::Log(format!(
                        "remote: pairing: the browser left before it was let in ({why}); the offer stands, {} attempts left",
                        self.left
                    )));
                }
                self.stage = Stage::Waiting;
            }
            Stage::Connecting | Stage::Bridged => {
                self.over(format!("the browser ended the session: {why}"), out);
            }
            Stage::Over => {}
        }
    }

    fn message(&mut self, _binary: bool, data: Vec<u8>, _now: u64, out: &mut Vec<Notice>) {
        match self.stage {
            Stage::Pairing => {
                let r = self.draw::<64>();
                let Some(p) = self.pairing.as_mut() else { return };
                match p.handle(&data, r) {
                    ServerStep::Send(m) => {
                        self.endpoint.send(&m);
                    }
                    ServerStep::Wrong { reply, left } => {
                        self.left = left;
                        self.endpoint.send(&reply);
                        out.push(Notice::Log(format!(
                            "remote: pairing: a wrong code ({left} attempts left)"
                        )));
                        if left == 0 {
                            self.deny(Denied::Attempts, out);
                        }
                    }
                    ServerStep::Paired(reply) => {
                        self.endpoint.send(&reply);
                        self.stage = Stage::Asking(_now + APPROVAL_MS);
                        let from = self.endpoint.peer().map_or(Addr::V4([0; 4], 0), |p| p.0);
                        out.push(Notice::Log(format!(
                            "remote: pairing: the code was right; asking the owner (for {} s)",
                            APPROVAL_MS / 1000
                        )));
                        out.push(Notice::Ask { from });
                    }
                    ServerStep::Refused(why) => {
                        out.push(Notice::Log(format!("remote: pairing: a message refused: {why}")));
                    }
                }
            }
            Stage::Connecting | Stage::Bridged => {
                self.to_rdp += data.len() as u64;
                out.push(Notice::ToRdp(data));
            }
            _ => out.push(Notice::Log(format!(
                "remote: channel: a message of {} bytes before the pairing, dropped",
                data.len()
            ))),
        }
    }

    /// The owner's answer.
    pub fn owner(&mut self, allow: bool, _now: u64) -> Vec<Notice> {
        let mut out = Vec::new();
        if !self.is_asking() {
            return out;
        }
        if allow {
            self.endpoint.send(&[pair::APPROVED]);
            self.stage = Stage::Connecting;
            out.push(Notice::Log(
                "remote: owner: allowed them to see and control this screen; connecting them to the RDP server".into(),
            ));
            out.push(Notice::Connect);
        } else {
            out.push(Notice::Log("remote: owner: refused".into()));
            self.deny(Denied::Owner, &mut out);
        }
        out
    }

    /// The owner withdrew the offer (Ctrl+C, the window closed).
    pub fn withdraw(&mut self) -> Vec<Notice> {
        let mut out = Vec::new();
        if self.endpoint.is_open()
            && self.stage != Stage::Bridged
            && self.stage != Stage::Connecting
        {
            self.endpoint.send(&[pair::DENIED, Denied::Withdrawn as u8]);
        }
        self.over("the owner withdrew the offer".into(), &mut out);
        out
    }

    /// The offer's time is up (no session yet).
    pub fn expire(&mut self) -> Vec<Notice> {
        let mut out = Vec::new();
        match self.stage {
            Stage::Connecting | Stage::Bridged | Stage::Over => {}
            _ => {
                if self.endpoint.is_open() {
                    self.endpoint.send(&[pair::DENIED, Denied::TimedOut as u8]);
                }
                self.over("the offer expired before anyone was let in".into(), &mut out);
            }
        }
        out
    }

    /// The RDP connection is made.
    pub fn connected(&mut self, now: u64) -> Vec<Notice> {
        let mut out = Vec::new();
        if self.stage == Stage::Connecting {
            self.stage = Stage::Bridged;
            self.started = now;
            out.push(Notice::Log(
                "remote: session: started (the RDP server's connection bridged to the channel)"
                    .into(),
            ));
        }
        out
    }

    /// The RDP connection could not be made, or ended: the session is.
    pub fn rdp_ended(&mut self, why: &str, now: u64) -> Vec<Notice> {
        let mut out = Vec::new();
        let secs = now.saturating_sub(self.started) / 1000;
        let line = format!(
            "{why} (after {secs} s; {} bytes to the browser, {} to the RDP server)",
            self.to_browser, self.to_rdp
        );
        self.over(line, &mut out);
        out
    }

    /// Bytes from the RDP server.
    pub fn from_rdp(&mut self, data: &[u8]) {
        self.pending.extend_from_slice(data);
        self.flush();
    }

    fn flush(&mut self) {
        while !self.pending.is_empty() && self.endpoint.buffered() < BRIDGE_BUFFER {
            let n = self.pending.len().min(BRIDGE_CHUNK);
            if !self.endpoint.send(&self.pending[..n]) {
                break;
            }
            self.to_browser += n as u64;
            self.pending.drain(..n);
        }
    }

    pub fn transmit(&mut self, now: u64) -> Vec<(Addr, Vec<u8>)> {
        self.flush();
        self.endpoint.transmit(now)
    }

    /// The earliest timer.
    pub fn timeout(&self) -> Option<u64> {
        let t = self.endpoint.timeout();
        match self.stage {
            Stage::Asking(d) => Some(t.map_or(d, |t| t.min(d))),
            _ => t,
        }
    }

    pub fn on_timeout(&mut self, now: u64) -> Vec<Notice> {
        let mut out = Vec::new();
        if let Stage::Asking(d) = self.stage
            && now >= d
        {
            out.push(Notice::Log(format!("remote: owner: no answer in {} s", APPROVAL_MS / 1000)));
            self.deny(Denied::TimedOut, &mut out);
            return out;
        }
        for e in self.endpoint.on_timeout(now) {
            self.event(e, now, &mut out);
        }
        out
    }

    /// The SCTP counters, for the session's end.
    pub fn stats(&self) -> Option<webrtc_direct::SctpStats> {
        self.endpoint.sctp_stats()
    }
}
