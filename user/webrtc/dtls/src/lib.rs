//! A DTLS 1.2 server for WebRTC, written from the RFCs (RFC 6347 over
//! RFC 5246): what a browser's RTCPeerConnection needs from the passive
//! (server) side of its DTLS association and nothing more.
//!
//! - One cipher suite, TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 (RFC 8422,
//!   RFC 5289), which every browser offers; the key exchange on P-256
//!   (secp256r1), the server's key an ECDSA P-256 key signing with SHA-256.
//! - The client's certificate is required (CertificateRequest for
//!   ecdsa_sign with ecdsa_secp256r1_sha256): its CertificateVerify is
//!   checked and its SHA-256 fingerprint (RFC 8122) reported, which is
//!   what the caller binds its own authentication to (WebRTC Direct: the
//!   server cannot know the browser's fingerprint in advance).
//! - The extended master secret (RFC 7627) when offered (browsers do),
//!   the empty renegotiation_info (RFC 5746) when offered, and use_srtp
//!   (RFC 5764) answered with a profile the client listed, since browsers
//!   set up DTLS-SRTP on every association; no SRTP keys are exported
//!   (there is no media).
//! - No HelloVerifyRequest: the caller starts a server only for an
//!   address that passed an ICE connectivity check signed with the
//!   session's password (RFC 6347 section 4.2.1 lets a server skip the
//!   cookie when it has validated the address otherwise).
//! - No resumption, no renegotiation (a later ClientHello is ignored).
//!   A client offering DTLS 1.3 (supported_versions) gets 1.2.
//!
//! Sans-IO: [`Server::handle`] takes a datagram and the time, and gives
//! back datagrams to send and [`Event`]s; [`Server::on_timeout`] resends
//! the last flight (RFC 6347 section 4.2.4: 1 s, doubling).

#![no_std]

extern crate alloc;
#[cfg(test)]
extern crate std;

pub mod crypto;
pub mod der;

use alloc::vec::Vec;
use p256::ecdsa::signature::{Signer, Verifier};
use p256::ecdsa::{DerSignature, Signature, SigningKey, VerifyingKey};
use p256::elliptic_curve::sec1::ToEncodedPoint;
use p256::{PublicKey, SecretKey};

use crypto::{Keys, ReplayWindow, prf, sha256};

const CHANGE_CIPHER_SPEC: u8 = 20;
const ALERT: u8 = 21;
const HANDSHAKE: u8 = 22;
const APPLICATION_DATA: u8 = 23;

const CLIENT_HELLO: u8 = 1;
const SERVER_HELLO: u8 = 2;
const CERTIFICATE: u8 = 11;
const SERVER_KEY_EXCHANGE: u8 = 12;
const CERTIFICATE_REQUEST: u8 = 13;
const SERVER_HELLO_DONE: u8 = 14;
const CERTIFICATE_VERIFY: u8 = 15;
const CLIENT_KEY_EXCHANGE: u8 = 16;
const FINISHED: u8 = 20;

const EXT_SUPPORTED_GROUPS: u16 = 10;
const EXT_EC_POINT_FORMATS: u16 = 11;
const EXT_SIGNATURE_ALGORITHMS: u16 = 13;
const EXT_USE_SRTP: u16 = 14;
const EXT_EXTENDED_MASTER_SECRET: u16 = 23;
const EXT_SUPPORTED_VERSIONS: u16 = 43;
const EXT_RENEGOTIATION_INFO: u16 = 0xff01;

/// TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256.
pub const SUITE: u16 = 0xc02b;
/// TLS_EMPTY_RENEGOTIATION_INFO_SCSV.
const RENEGOTIATION_SCSV: u16 = 0x00ff;
const SECP256R1: u16 = 23;
const ECDSA_SECP256R1_SHA256: u16 = 0x0403;
/// DTLS 1.2's version on the wire.
const DTLS12: [u8; 2] = [0xfe, 0xfd];
/// SRTP protection profiles in the order taken (RFC 5764, RFC 7714).
const SRTP_PROFILES: [u16; 4] = [0x0007, 0x0001, 0x0008, 0x0002];

/// Alert descriptions (RFC 5246 section 7.2).
pub mod alert {
    pub const CLOSE_NOTIFY: u8 = 0;
    pub const UNEXPECTED_MESSAGE: u8 = 10;
    pub const BAD_RECORD_MAC: u8 = 20;
    pub const HANDSHAKE_FAILURE: u8 = 40;
    pub const BAD_CERTIFICATE: u8 = 42;
    pub const UNSUPPORTED_CERTIFICATE: u8 = 43;
    pub const CERTIFICATE_UNKNOWN: u8 = 46;
    pub const ILLEGAL_PARAMETER: u8 = 47;
    pub const DECODE_ERROR: u8 = 50;
    pub const DECRYPT_ERROR: u8 = 51;
    pub const PROTOCOL_VERSION: u8 = 70;
    pub const INTERNAL_ERROR: u8 = 80;

    /// The description's name, for the log.
    pub fn name(d: u8) -> &'static str {
        match d {
            0 => "close_notify",
            10 => "unexpected_message",
            20 => "bad_record_mac",
            22 => "record_overflow",
            40 => "handshake_failure",
            42 => "bad_certificate",
            43 => "unsupported_certificate",
            44 => "certificate_revoked",
            45 => "certificate_expired",
            46 => "certificate_unknown",
            47 => "illegal_parameter",
            48 => "unknown_ca",
            49 => "access_denied",
            50 => "decode_error",
            51 => "decrypt_error",
            70 => "protocol_version",
            71 => "insufficient_security",
            80 => "internal_error",
            90 => "user_canceled",
            100 => "no_renegotiation",
            110 => "unsupported_extension",
            _ => "another alert",
        }
    }
}

/// The server's certificate and its key.
#[derive(Clone)]
pub struct Identity {
    pub certificate: Vec<u8>,
    /// SHA-256 of the certificate (what the remote's SDP names).
    pub fingerprint: [u8; 32],
    key: SigningKey,
}

impl Identity {
    /// From a DER certificate and its P-256 secret scalar; None when the
    /// scalar is not a key or the certificate does not carry its public
    /// key.
    pub fn new(certificate: Vec<u8>, secret: &[u8; 32]) -> Option<Identity> {
        let key = SigningKey::from_bytes(secret.into()).ok()?;
        let point = key.verifying_key().to_encoded_point(false);
        if der::public_key(&certificate) != Some(der::PublicKey::P256(point.as_bytes())) {
            return None;
        }
        Some(Identity { fingerprint: sha256(&certificate), certificate, key })
    }
}

/// Why the handshake or the association failed on this side.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure {
    /// A record or handshake message that does not parse.
    Malformed(&'static str),
    /// A handshake message out of its place.
    Unexpected(&'static str),
    /// The ClientHello offers no DTLS 1.2.
    Version,
    /// The ClientHello lacks what the one suite needs: the suite, P-256,
    /// ECDSA with SHA-256, the null compression.
    NoCommonParameters(&'static str),
    /// The client sent no certificate, or one without a P-256 key.
    ClientCertificate(&'static str),
    /// Its CertificateVerify does not verify with its certificate's key.
    CertificateVerify,
    /// Its key share is not a P-256 point.
    KeyShare,
    /// Its Finished is not what the handshake hashes to (another key, or
    /// messages changed on the way).
    Finished,
    /// A record of epoch 1 that does not authenticate.
    BadRecord,
    /// The flight was resent until the timer gave up.
    TimedOut,
}

impl Failure {
    pub fn describe(&self) -> &'static str {
        match self {
            Failure::Malformed(w) | Failure::Unexpected(w) => w,
            Failure::Version => "the client offers no DTLS 1.2",
            Failure::NoCommonParameters(w) => w,
            Failure::ClientCertificate(w) => w,
            Failure::CertificateVerify => "the client's CertificateVerify does not verify",
            Failure::KeyShare => "the client's key share is not a P-256 point",
            Failure::Finished => "the client's Finished does not match the handshake",
            Failure::BadRecord => "a record that does not authenticate",
            Failure::TimedOut => {
                "no answer to the server's flight (resent until the timer gave up)"
            }
        }
    }

    fn alert(&self) -> u8 {
        match self {
            Failure::Malformed(_) => alert::DECODE_ERROR,
            Failure::Unexpected(_) => alert::UNEXPECTED_MESSAGE,
            Failure::Version => alert::PROTOCOL_VERSION,
            Failure::NoCommonParameters(_) => alert::HANDSHAKE_FAILURE,
            Failure::ClientCertificate(_) => alert::BAD_CERTIFICATE,
            Failure::CertificateVerify | Failure::Finished => alert::DECRYPT_ERROR,
            Failure::KeyShare => alert::ILLEGAL_PARAMETER,
            Failure::BadRecord => alert::BAD_RECORD_MAC,
            Failure::TimedOut => alert::HANDSHAKE_FAILURE,
        }
    }
}

/// How the association ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Closed {
    /// The client's close_notify.
    PeerClosed,
    /// The client's alert (level, description): its refusal, e.g.
    /// bad_certificate when this certificate is not the one its SDP named.
    PeerAlert(u8, u8),
    /// This side's refusal (the alert sent is the failure's).
    Failed(Failure),
}

/// What the handshake agreed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Connected {
    /// SHA-256 of the client's certificate.
    pub client_fingerprint: [u8; 32],
    pub extended_master_secret: bool,
    /// The use_srtp profile answered, if the client asked.
    pub srtp_profile: Option<u16>,
    /// The client offered DTLS 1.3 too (and got 1.2).
    pub offered_dtls13: bool,
    /// The client's cipher suites, for the log.
    pub client_suites: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// The ClientHello was answered (for the log).
    Hello {
        offered_dtls13: bool,
        suites: usize,
    },
    Connected(Connected),
    /// Application data (an SCTP packet).
    Data(Vec<u8>),
    Closed(Closed),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Hello,
    ClientFlight,
    Done,
    Closed,
}

/// A handshake message being reassembled from fragments.
struct Partial {
    seq: u16,
    kind: u8,
    body: Vec<u8>,
    have: Vec<bool>,
    missing: usize,
}

/// One record of a flight, kept so that it can be sent again with a new
/// sequence number (RFC 6347 section 4.2.4).
#[derive(Clone)]
struct FlightRecord {
    content: u8,
    epoch: u16,
    body: Vec<u8>,
}

/// The longest handshake message taken (the client's certificate chain).
const MAX_MESSAGE: usize = 16 * 1024;
/// Retransmissions of a flight before the handshake is given up (1 s
/// doubling: about a minute in all).
const MAX_RESENDS: u32 = 6;

pub struct Server {
    id: Identity,
    state: State,
    mtu: usize,
    server_random: [u8; 32],
    ecdh: SecretKey,
    client_random: [u8; 32],
    transcript: Vec<u8>,
    next_recv: u16,
    next_send: u16,
    partial: Vec<Partial>,
    seq: [u64; 2],
    keys: Option<Keys>,
    master: [u8; 48],
    replay: ReplayWindow,
    stash: Vec<(u8, u64, Vec<u8>)>,
    got_ccs: bool,
    flight: Vec<FlightRecord>,
    resend_at: Option<u64>,
    resend_wait: u64,
    resends: u32,
    ems: bool,
    srtp: Option<u16>,
    offered13: bool,
    suites: usize,
    client_key: Option<VerifyingKey>,
    /// The client's flight so far: 0 its Certificate next, 1 its
    /// ClientKeyExchange, 2 its CertificateVerify, 3 its Finished.
    step: u8,
    client_fingerprint: [u8; 32],
}

/// A reader over a message's fields.
struct R<'a>(&'a [u8]);

impl<'a> R<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], Failure> {
        if self.0.len() < n {
            return Err(Failure::Malformed("a handshake message ends early"));
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Ok(a)
    }
    fn u8(&mut self) -> Result<u8, Failure> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Result<u16, Failure> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }
    fn u24(&mut self) -> Result<usize, Failure> {
        let b = self.take(3)?;
        Ok(usize::from(b[0]) << 16 | usize::from(b[1]) << 8 | usize::from(b[2]))
    }
    fn v8(&mut self) -> Result<&'a [u8], Failure> {
        let n = self.u8()?;
        self.take(usize::from(n))
    }
    fn v16(&mut self) -> Result<&'a [u8], Failure> {
        let n = self.u16()?;
        self.take(usize::from(n))
    }
    fn v24(&mut self) -> Result<&'a [u8], Failure> {
        let n = self.u24()?;
        self.take(n)
    }
}

fn put_u16(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_be_bytes());
}

fn put_u24(out: &mut Vec<u8>, v: usize) {
    out.extend_from_slice(&(v as u32).to_be_bytes()[1..]);
}

fn ext(out: &mut Vec<u8>, kind: u16, body: &[u8]) {
    put_u16(out, kind);
    put_u16(out, body.len() as u16);
    out.extend_from_slice(body);
}

/// What the ClientHello offers that this server looks at.
struct Hello {
    random: [u8; 32],
    suites: usize,
    has_suite: bool,
    scsv: bool,
    null_compression: bool,
    p256: bool,
    ecdsa_sha256: bool,
    ems: bool,
    reneg: bool,
    srtp: Option<u16>,
    dtls12: bool,
    dtls13: bool,
}

fn parse_hello(body: &[u8]) -> Result<Hello, Failure> {
    let mut r = R(body);
    let version = r.take(2)?;
    let mut h = Hello {
        random: r.take(32)?.try_into().expect("32 bytes"),
        suites: 0,
        has_suite: false,
        scsv: false,
        null_compression: false,
        // RFC 8422 section 4: no supported_groups means any curve (P-256
        // included); no signature_algorithms means SHA-1 (RFC 5246 7.4.1.4.1).
        p256: true,
        ecdsa_sha256: false,
        ems: false,
        reneg: false,
        srtp: None,
        // DTLS 1.2 is 0xfefd; a lower number is a newer version.
        dtls12: version[0] == 0xfe && version[1] <= 0xfd,
        dtls13: false,
    };
    r.v8()?; // session_id
    r.v8()?; // cookie
    let suites = r.v16()?;
    for s in suites.chunks_exact(2) {
        let s = u16::from_be_bytes([s[0], s[1]]);
        h.suites += 1;
        h.has_suite |= s == SUITE;
        h.scsv |= s == RENEGOTIATION_SCSV;
    }
    h.null_compression = r.v8()?.contains(&0);
    if r.0.is_empty() {
        return Ok(h);
    }
    let mut exts = R(r.v16()?);
    let mut saw_sigalgs = false;
    while !exts.0.is_empty() {
        let kind = exts.u16()?;
        let mut e = R(exts.v16()?);
        match kind {
            EXT_SUPPORTED_GROUPS => {
                let groups = e.v16()?;
                h.p256 =
                    groups.chunks_exact(2).any(|g| u16::from_be_bytes([g[0], g[1]]) == SECP256R1);
            }
            EXT_SIGNATURE_ALGORITHMS => {
                saw_sigalgs = true;
                let algs = e.v16()?;
                h.ecdsa_sha256 = algs
                    .chunks_exact(2)
                    .any(|a| u16::from_be_bytes([a[0], a[1]]) == ECDSA_SECP256R1_SHA256);
            }
            EXT_EXTENDED_MASTER_SECRET => h.ems = true,
            EXT_RENEGOTIATION_INFO => h.reneg = true,
            EXT_USE_SRTP => {
                let profiles: Vec<u16> =
                    e.v16()?.chunks_exact(2).map(|p| u16::from_be_bytes([p[0], p[1]])).collect();
                h.srtp = SRTP_PROFILES.iter().copied().find(|p| profiles.contains(p));
            }
            EXT_SUPPORTED_VERSIONS => {
                let versions = e.v8()?;
                for v in versions.chunks_exact(2) {
                    h.dtls13 |= v == [0xfe, 0xfc];
                    h.dtls12 |= v == DTLS12;
                }
            }
            _ => {}
        }
    }
    if !saw_sigalgs {
        h.ecdsa_sha256 = false;
    }
    Ok(h)
}

impl Server {
    /// A server for one client: `random` (64 bytes, the caller's
    /// cryptographic randomness) gives the ServerHello's random and the
    /// ephemeral key; `mtu` bounds every datagram sent.
    pub fn new(id: Identity, random: &[u8; 64], mtu: usize) -> Server {
        let mut scalar = [0u8; 32];
        scalar.copy_from_slice(&random[32..]);
        // A random 32-byte string is a valid scalar but for a chance of
        // about 2^-32; it is folded into range then.
        let ecdh = SecretKey::from_bytes((&scalar).into()).unwrap_or_else(|_| {
            scalar[0] &= 0x7f;
            scalar[31] |= 1;
            SecretKey::from_bytes((&scalar).into()).expect("a scalar below the order")
        });
        Server {
            id,
            state: State::Hello,
            mtu: mtu.max(256),
            server_random: random[..32].try_into().expect("32 bytes"),
            ecdh,
            client_random: [0; 32],
            transcript: Vec::new(),
            next_recv: 0,
            next_send: 0,
            partial: Vec::new(),
            seq: [0; 2],
            keys: None,
            master: [0; 48],
            replay: ReplayWindow::default(),
            stash: Vec::new(),
            got_ccs: false,
            flight: Vec::new(),
            resend_at: None,
            resend_wait: 1000,
            resends: 0,
            ems: false,
            srtp: None,
            offered13: false,
            suites: 0,
            client_key: None,
            step: 0,
            client_fingerprint: [0; 32],
        }
    }

    pub fn is_connected(&self) -> bool {
        self.state == State::Done
    }

    pub fn is_closed(&self) -> bool {
        self.state == State::Closed
    }

    /// When [`Server::on_timeout`] is due (the flight's resend).
    pub fn timeout(&self) -> Option<u64> {
        self.resend_at
    }

    /// The datagram carrying `data` (an SCTP packet) as application data.
    /// None before the handshake completes or after the end.
    pub fn send(&mut self, data: &[u8]) -> Option<Vec<u8>> {
        if self.state != State::Done {
            return None;
        }
        Some(self.record(APPLICATION_DATA, 1, data))
    }

    /// close_notify, and the end of the association.
    pub fn close(&mut self) -> Option<Vec<u8>> {
        if self.state == State::Closed {
            return None;
        }
        let epoch = if self.keys.is_some() && self.state == State::Done { 1 } else { 0 };
        self.state = State::Closed;
        self.resend_at = None;
        Some(self.record(ALERT, epoch, &[1, alert::CLOSE_NOTIFY]))
    }

    /// The largest application datagram's payload [`Server::send`] keeps
    /// within the MTU (record header 13, explicit nonce 8, tag 16).
    pub fn max_payload(&self) -> usize {
        self.mtu - 13 - 8 - 16
    }

    fn record(&mut self, content: u8, epoch: u16, body: &[u8]) -> Vec<u8> {
        let e = usize::from(epoch);
        let seq = self.seq[e];
        self.seq[e] += 1;
        let epoch_seq = u64::from(epoch) << 48 | seq;
        let payload = match (&self.keys, epoch) {
            (Some(k), 1) => k.server.seal(epoch_seq, content, body),
            _ => body.to_vec(),
        };
        let mut out = Vec::with_capacity(13 + payload.len());
        out.push(content);
        out.extend_from_slice(&DTLS12);
        out.extend_from_slice(&epoch_seq.to_be_bytes()[..2]);
        out.extend_from_slice(&epoch_seq.to_be_bytes()[2..]);
        put_u16(&mut out, payload.len() as u16);
        out.extend_from_slice(&payload);
        out
    }

    /// Sends the flight: its records packed into datagrams of at most
    /// the MTU.
    fn send_flight(&mut self, out: &mut Vec<Vec<u8>>) {
        let flight = core::mem::take(&mut self.flight);
        let mut datagram: Vec<u8> = Vec::new();
        for r in &flight {
            let rec = self.record(r.content, r.epoch, &r.body);
            if !datagram.is_empty() && datagram.len() + rec.len() > self.mtu {
                out.push(core::mem::take(&mut datagram));
            }
            datagram.extend_from_slice(&rec);
        }
        if !datagram.is_empty() {
            out.push(datagram);
        }
        self.flight = flight;
    }

    /// Adds handshake message `kind` to the flight (fragmented to fit
    /// the MTU) and to the transcript.
    fn queue_handshake(&mut self, kind: u8, body: &[u8], epoch: u16) {
        let seq = self.next_send;
        self.next_send += 1;
        let mut whole = Vec::with_capacity(12 + body.len());
        whole.push(kind);
        put_u24(&mut whole, body.len());
        put_u16(&mut whole, seq);
        put_u24(&mut whole, 0);
        put_u24(&mut whole, body.len());
        whole.extend_from_slice(body);
        self.transcript.extend_from_slice(&whole);
        // Record header 13, handshake header 12, and room for the AEAD.
        let room = self.mtu - 13 - 12 - 24;
        let mut offset = 0;
        loop {
            let n = (body.len() - offset).min(room);
            let mut frag = Vec::with_capacity(12 + n);
            frag.push(kind);
            put_u24(&mut frag, body.len());
            put_u16(&mut frag, seq);
            put_u24(&mut frag, offset);
            put_u24(&mut frag, n);
            frag.extend_from_slice(&body[offset..offset + n]);
            self.flight.push(FlightRecord { content: HANDSHAKE, epoch, body: frag });
            offset += n;
            if offset >= body.len() {
                break;
            }
        }
    }

    fn fail(&mut self, f: Failure, out: &mut Vec<Vec<u8>>, events: &mut Vec<Event>) {
        if self.state == State::Closed {
            return;
        }
        let epoch = if self.state == State::Done { 1 } else { 0 };
        let rec = self.record(ALERT, epoch, &[2, f.alert()]);
        out.push(rec);
        self.state = State::Closed;
        self.resend_at = None;
        events.push(Event::Closed(Closed::Failed(f)));
    }

    /// Resends the flight when its timer is due.
    pub fn on_timeout(&mut self, now: u64, out: &mut Vec<Vec<u8>>) -> Vec<Event> {
        let mut events = Vec::new();
        let Some(at) = self.resend_at else { return events };
        if now < at {
            return events;
        }
        if self.resends >= MAX_RESENDS {
            self.fail(Failure::TimedOut, out, &mut events);
            return events;
        }
        self.resends += 1;
        self.resend_wait = (self.resend_wait * 2).min(60_000);
        self.resend_at = Some(now + self.resend_wait);
        self.send_flight(out);
        events
    }

    /// Takes one datagram from the client.
    pub fn handle(&mut self, datagram: &[u8], now: u64, out: &mut Vec<Vec<u8>>) -> Vec<Event> {
        let mut events = Vec::new();
        let mut rest = datagram;
        let mut resend = false;
        while rest.len() >= 13 && self.state != State::Closed {
            let content = rest[0];
            let epoch = u16::from_be_bytes([rest[3], rest[4]]);
            let mut sb = [0u8; 8];
            sb[2..].copy_from_slice(&rest[5..11]);
            let seq = u64::from_be_bytes(sb);
            let len = usize::from(u16::from_be_bytes([rest[11], rest[12]]));
            if rest.len() < 13 + len {
                break;
            }
            let payload = &rest[13..13 + len];
            rest = &rest[13 + len..];
            match epoch {
                0 => {
                    if let Err(f) = self.plain(content, payload, now, &mut resend, out, &mut events)
                    {
                        self.fail(f, out, &mut events);
                    }
                }
                1 => {
                    if self.keys.is_none() {
                        // Before the key exchange is processed (reordered):
                        // kept for then, a few at most.
                        if self.stash.len() < 8 {
                            self.stash.push((content, seq, payload.to_vec()));
                        }
                        continue;
                    }
                    if let Err(f) =
                        self.protected(content, seq, payload, now, &mut resend, out, &mut events)
                    {
                        self.fail(f, out, &mut events);
                    }
                }
                _ => {}
            }
        }
        if resend && self.state != State::Closed {
            self.send_flight(out);
        }
        events
    }

    fn plain(
        &mut self,
        content: u8,
        payload: &[u8],
        now: u64,
        resend: &mut bool,
        out: &mut Vec<Vec<u8>>,
        events: &mut Vec<Event>,
    ) -> Result<(), Failure> {
        match content {
            HANDSHAKE => {
                if self.state == State::Done {
                    // The client resending its flight: ours was lost.
                    *resend = true;
                    return Ok(());
                }
                self.fragments(payload, now, resend, out, events)
            }
            CHANGE_CIPHER_SPEC => {
                if self.state == State::Done {
                    *resend = true;
                } else if self.keys.is_none() {
                    return Err(Failure::Unexpected("ChangeCipherSpec before the key exchange"));
                } else {
                    self.got_ccs = true;
                    self.drain_stash(now, resend, out, events)?;
                }
                Ok(())
            }
            ALERT => {
                // A plaintext alert counts only before the association is
                // protected (afterwards anyone could forge one).
                if self.state != State::Done && payload.len() >= 2 {
                    self.alert(payload[0], payload[1], events);
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }

    fn alert(&mut self, level: u8, description: u8, events: &mut Vec<Event>) {
        if description == alert::CLOSE_NOTIFY {
            self.state = State::Closed;
            self.resend_at = None;
            events.push(Event::Closed(Closed::PeerClosed));
        } else if level == 2 {
            self.state = State::Closed;
            self.resend_at = None;
            events.push(Event::Closed(Closed::PeerAlert(level, description)));
        }
    }

    fn drain_stash(
        &mut self,
        now: u64,
        resend: &mut bool,
        out: &mut Vec<Vec<u8>>,
        events: &mut Vec<Event>,
    ) -> Result<(), Failure> {
        for (content, seq, payload) in core::mem::take(&mut self.stash) {
            self.protected(content, seq, &payload, now, resend, out, events)?;
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn protected(
        &mut self,
        content: u8,
        seq: u64,
        payload: &[u8],
        now: u64,
        resend: &mut bool,
        out: &mut Vec<Vec<u8>>,
        events: &mut Vec<Event>,
    ) -> Result<(), Failure> {
        let Some(keys) = &self.keys else { return Ok(()) };
        if !self.replay.fresh(seq) {
            return Ok(());
        }
        let epoch_seq = 1u64 << 48 | seq;
        let Some(plain) = keys.client.open(epoch_seq, content, payload) else {
            // RFC 6347 section 4.1.2.7: an invalid record is discarded
            // (an attacker can send them), not a fatal error.
            return Ok(());
        };
        self.replay.mark(seq);
        match content {
            HANDSHAKE => {
                if self.state == State::Done {
                    *resend = true;
                    return Ok(());
                }
                if !self.got_ccs {
                    return Err(Failure::Unexpected("Finished before ChangeCipherSpec"));
                }
                self.fragments(&plain, now, resend, out, events)
            }
            APPLICATION_DATA if self.state == State::Done => {
                events.push(Event::Data(plain));
                Ok(())
            }
            ALERT if plain.len() >= 2 => {
                self.alert(plain[0], plain[1], events);
                Ok(())
            }
            _ => Ok(()),
        }
    }

    /// The handshake fragments of one record: reassembled, and each
    /// whole message in turn processed.
    fn fragments(
        &mut self,
        mut data: &[u8],
        now: u64,
        resend: &mut bool,
        out: &mut Vec<Vec<u8>>,
        events: &mut Vec<Event>,
    ) -> Result<(), Failure> {
        while data.len() >= 12 {
            let mut r = R(data);
            let kind = r.u8()?;
            let length = r.u24()?;
            let seq = r.u16()?;
            let offset = r.u24()?;
            let flen = r.u24()?;
            let frag = r.take(flen)?;
            data = r.0;
            if length > MAX_MESSAGE || offset + flen > length {
                return Err(Failure::Malformed("a handshake fragment beyond its message"));
            }
            if seq < self.next_recv {
                // A message already processed: the client resent its
                // flight because ours did not arrive.
                *resend = true;
                continue;
            }
            if seq > self.next_recv + 8 {
                continue;
            }
            let i = match self.partial.iter().position(|p| p.seq == seq) {
                Some(i) => i,
                None => {
                    self.partial.push(Partial {
                        seq,
                        kind,
                        body: alloc::vec![0; length],
                        have: alloc::vec![false; length],
                        missing: length,
                    });
                    self.partial.len() - 1
                }
            };
            let p = &mut self.partial[i];
            if p.kind != kind || p.body.len() != length {
                return Err(Failure::Malformed("fragments of one message disagree"));
            }
            for (k, &b) in frag.iter().enumerate() {
                if !p.have[offset + k] {
                    p.have[offset + k] = true;
                    p.body[offset + k] = b;
                    p.missing -= 1;
                }
            }
            while let Some(i) =
                self.partial.iter().position(|p| p.seq == self.next_recv && p.missing == 0)
            {
                let p = self.partial.swap_remove(i);
                self.next_recv += 1;
                self.message(p.kind, p.seq, &p.body, now, out, events)?;
                if self.state == State::Closed {
                    return Ok(());
                }
            }
        }
        Ok(())
    }

    fn add_transcript(&mut self, kind: u8, seq: u16, body: &[u8]) {
        self.transcript.push(kind);
        put_u24(&mut self.transcript, body.len());
        put_u16(&mut self.transcript, seq);
        put_u24(&mut self.transcript, 0);
        put_u24(&mut self.transcript, body.len());
        self.transcript.extend_from_slice(body);
    }

    fn message(
        &mut self,
        kind: u8,
        seq: u16,
        body: &[u8],
        now: u64,
        out: &mut Vec<Vec<u8>>,
        events: &mut Vec<Event>,
    ) -> Result<(), Failure> {
        match (self.state, kind) {
            (State::Hello, CLIENT_HELLO) => {
                let h = parse_hello(body)?;
                if !h.dtls12 {
                    return Err(Failure::Version);
                }
                if !h.has_suite {
                    return Err(Failure::NoCommonParameters(
                        "the client offers no TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
                    ));
                }
                if !h.null_compression {
                    return Err(Failure::NoCommonParameters(
                        "the client offers no null compression",
                    ));
                }
                if !h.p256 {
                    return Err(Failure::NoCommonParameters(
                        "the client offers no P-256 key exchange",
                    ));
                }
                if !h.ecdsa_sha256 {
                    return Err(Failure::NoCommonParameters(
                        "the client offers no ECDSA with SHA-256",
                    ));
                }
                self.client_random = h.random;
                self.ems = h.ems;
                self.srtp = h.srtp;
                self.offered13 = h.dtls13;
                self.suites = h.suites;
                self.add_transcript(kind, seq, body);
                self.server_flight(&h);
                events.push(Event::Hello { offered_dtls13: h.dtls13, suites: h.suites });
                self.state = State::ClientFlight;
                self.resend_wait = 1000;
                self.resends = 0;
                self.resend_at = Some(now + self.resend_wait);
                self.send_flight(out);
                Ok(())
            }
            (State::ClientFlight, CERTIFICATE) if self.step == 0 => {
                let mut r = R(body);
                let mut list = R(r.v24()?);
                if list.0.is_empty() {
                    return Err(Failure::ClientCertificate("the client sent no certificate"));
                }
                let cert = list.v24()?;
                let Some(der::PublicKey::P256(point)) = der::public_key(cert) else {
                    return Err(Failure::ClientCertificate(
                        "the client's certificate has no P-256 key (an RSA certificate?)",
                    ));
                };
                let key = VerifyingKey::from_sec1_bytes(point)
                    .map_err(|_| Failure::ClientCertificate("the client's key is not a point"))?;
                self.client_fingerprint = sha256(cert);
                self.client_key = Some(key);
                self.add_transcript(kind, seq, body);
                self.step = 1;
                Ok(())
            }
            (State::ClientFlight, CLIENT_KEY_EXCHANGE) if self.step == 1 => {
                let mut r = R(body);
                let point = r.v8()?;
                let peer = PublicKey::from_sec1_bytes(point).map_err(|_| Failure::KeyShare)?;
                let shared =
                    p256::ecdh::diffie_hellman(self.ecdh.to_nonzero_scalar(), peer.as_affine());
                let pre_master = shared.raw_secret_bytes();
                self.add_transcript(kind, seq, body);
                if self.ems {
                    let session_hash = sha256(&self.transcript);
                    prf(pre_master, b"extended master secret", &session_hash, &mut self.master);
                } else {
                    let mut seed = [0u8; 64];
                    seed[..32].copy_from_slice(&self.client_random);
                    seed[32..].copy_from_slice(&self.server_random);
                    prf(pre_master, b"master secret", &seed, &mut self.master);
                }
                self.keys =
                    Some(Keys::derive(&self.master, &self.client_random, &self.server_random));
                self.step = 2;
                Ok(())
            }
            (State::ClientFlight, CERTIFICATE_VERIFY) if self.step == 2 => {
                let mut r = R(body);
                let alg = r.u16()?;
                let sig = r.v16()?;
                if alg != ECDSA_SECP256R1_SHA256 {
                    return Err(Failure::CertificateVerify);
                }
                let sig = Signature::from_der(sig).map_err(|_| Failure::CertificateVerify)?;
                let key = self.client_key.as_ref().ok_or(Failure::CertificateVerify)?;
                key.verify(&self.transcript, &sig).map_err(|_| Failure::CertificateVerify)?;
                self.add_transcript(kind, seq, body);
                // A certificate without CertificateVerify proves nothing:
                // Finished is refused until it came.
                self.step = 3;
                Ok(())
            }
            (State::ClientFlight, FINISHED) if self.step == 3 => {
                let mut want = [0u8; 12];
                prf(&self.master, b"client finished", &sha256(&self.transcript), &mut want);
                if body.len() != 12 || !ct_eq(body, &want) {
                    return Err(Failure::Finished);
                }
                self.add_transcript(kind, seq, body);
                let mut verify = [0u8; 12];
                prf(&self.master, b"server finished", &sha256(&self.transcript), &mut verify);
                self.flight.clear();
                self.flight.push(FlightRecord {
                    content: CHANGE_CIPHER_SPEC,
                    epoch: 0,
                    body: alloc::vec![1],
                });
                self.queue_handshake(FINISHED, &verify, 1);
                self.state = State::Done;
                self.resend_at = None;
                self.send_flight(out);
                events.push(Event::Connected(Connected {
                    client_fingerprint: self.client_fingerprint,
                    extended_master_secret: self.ems,
                    srtp_profile: self.srtp,
                    offered_dtls13: self.offered13,
                    client_suites: self.suites,
                }));
                Ok(())
            }
            (State::Done, _) => Ok(()),
            (_, CLIENT_HELLO) => Ok(()),
            (State::ClientFlight, CERTIFICATE_VERIFY | CLIENT_KEY_EXCHANGE) if self.step == 0 => {
                Err(Failure::ClientCertificate("the client sent no certificate"))
            }
            _ => Err(Failure::Unexpected("a handshake message out of order")),
        }
    }

    /// The second flight: ServerHello, Certificate, ServerKeyExchange,
    /// CertificateRequest, ServerHelloDone.
    fn server_flight(&mut self, h: &Hello) {
        let mut sh = Vec::with_capacity(96);
        sh.extend_from_slice(&DTLS12);
        sh.extend_from_slice(&self.server_random);
        sh.push(0); // no session id: no resumption
        put_u16(&mut sh, SUITE);
        sh.push(0); // null compression
        let mut exts = Vec::new();
        if h.reneg || h.scsv {
            ext(&mut exts, EXT_RENEGOTIATION_INFO, &[0]);
        }
        if h.ems {
            ext(&mut exts, EXT_EXTENDED_MASTER_SECRET, &[]);
        }
        if let Some(p) = h.srtp {
            let mut v = Vec::new();
            put_u16(&mut v, 2);
            put_u16(&mut v, p);
            v.push(0); // no MKI
            ext(&mut exts, EXT_USE_SRTP, &v);
        }
        ext(&mut exts, EXT_EC_POINT_FORMATS, &[1, 0]);
        put_u16(&mut sh, exts.len() as u16);
        sh.extend_from_slice(&exts);
        self.queue_handshake(SERVER_HELLO, &sh, 0);

        let mut cert = Vec::with_capacity(self.id.certificate.len() + 6);
        put_u24(&mut cert, self.id.certificate.len() + 3);
        put_u24(&mut cert, self.id.certificate.len());
        cert.extend_from_slice(&self.id.certificate);
        self.queue_handshake(CERTIFICATE, &cert, 0);

        let point = self.ecdh.public_key().to_encoded_point(false);
        let mut params = Vec::with_capacity(70);
        params.push(3); // named_curve
        put_u16(&mut params, SECP256R1);
        params.push(point.as_bytes().len() as u8);
        params.extend_from_slice(point.as_bytes());
        let mut signed = Vec::with_capacity(64 + params.len());
        signed.extend_from_slice(&self.client_random);
        signed.extend_from_slice(&self.server_random);
        signed.extend_from_slice(&params);
        let sig: DerSignature = self.id.key.sign(&signed);
        let mut ske = params;
        put_u16(&mut ske, ECDSA_SECP256R1_SHA256);
        put_u16(&mut ske, sig.as_bytes().len() as u16);
        ske.extend_from_slice(sig.as_bytes());
        self.queue_handshake(SERVER_KEY_EXCHANGE, &ske, 0);

        // ecdsa_sign; ecdsa_secp256r1_sha256; no authorities.
        let cr = [1, 64, 0, 2, 0x04, 0x03, 0, 0];
        self.queue_handshake(CERTIFICATE_REQUEST, &cr, 0);
        self.queue_handshake(SERVER_HELLO_DONE, &[], 0);
    }
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |d, (x, y)| d | (x ^ y)) == 0
}

#[cfg(test)]
mod tests;
