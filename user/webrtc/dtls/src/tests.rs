//! The PRF's vector, records, and whole handshakes against a client
//! written here from the same RFCs (a browser is the interoperability
//! check: xtask's `webrtc-echo` and the remote_session scenarios).

use super::*;
use alloc::vec;
use p256::ecdsa::SigningKey;

/// The TLS 1.2 PRF (SHA-256) vector published with RFC 5246's
/// implementations (secret, seed and label "test label", 100 bytes).
#[test]
fn the_prf_matches_its_test_vector() {
    let secret = hex("9bbe436ba940f017b17652849a71db35");
    let seed = hex("a0ba9f936cda311827a6f796ffd5198c");
    let mut out = [0u8; 100];
    prf(&secret, b"test label", &seed, &mut out);
    assert_eq!(
        out.to_vec(),
        hex(
            "e3f229ba727be17b8d122620557cd453c2aab21d07c3d495329b52d4e61edb5a6b301791e90d35c9c9a46b4e14baf9af0fa022f7077def17abfd3797c0564bab4fbc91666e9def9b97fce34f796789baa48082d122ee42c5a72e5a5110fff70187347b66"
        )
    );
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut v = vec![tag];
    if body.len() < 128 {
        v.push(body.len() as u8);
    } else {
        v.push(0x82);
        v.extend_from_slice(&(body.len() as u16).to_be_bytes());
    }
    v.extend_from_slice(body);
    v
}

/// A certificate carrying `point` (its signature is not checked by
/// anyone here, as the browser's is not by the server).
fn cert(point: &[u8]) -> Vec<u8> {
    let mut alg = tlv(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]);
    alg.extend(tlv(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]));
    let mut bits = vec![0];
    bits.extend_from_slice(point);
    let mut spki = tlv(0x30, &alg);
    spki.extend(tlv(0x03, &bits));
    let sigalg = tlv(0x30, &tlv(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02]));
    let mut tbs = tlv(0xa0, &[2, 1, 2]);
    tbs.extend(tlv(0x02, &[1]));
    tbs.extend(sigalg.clone());
    tbs.extend(tlv(0x30, &[]));
    tbs.extend(tlv(0x30, &[]));
    tbs.extend(tlv(0x30, &[]));
    tbs.extend(tlv(0x30, &spki));
    let mut c = tlv(0x30, &tbs);
    c.extend(sigalg);
    c.extend(tlv(0x03, &[0, 0]));
    tlv(0x30, &c)
}

fn identity(seed: u8) -> (Identity, [u8; 32]) {
    let secret = [seed; 32];
    let key = SigningKey::from_bytes((&secret).into()).unwrap();
    let point = key.verifying_key().to_encoded_point(false);
    (Identity::new(cert(point.as_bytes()), &secret).unwrap(), secret)
}

/// The test's client: one handshake, in-order delivery.
struct Client {
    key: SigningKey,
    cert: Vec<u8>,
    random: [u8; 32],
    transcript: Vec<u8>,
    seq: [u64; 2],
    msg_seq: u16,
    keys: Option<Keys>,
    master: [u8; 48],
    server_random: [u8; 32],
    server_key: Option<VerifyingKey>,
    server_point: Vec<u8>,
    ems: bool,
    /// Messages being put together from fragments: seq -> (type, body).
    assembling: Vec<(u16, u8, Vec<u8>)>,
}

fn hs(kind: u8, seq: u16, body: &[u8]) -> Vec<u8> {
    let mut m = vec![kind];
    put_u24(&mut m, body.len());
    put_u16(&mut m, seq);
    put_u24(&mut m, 0);
    put_u24(&mut m, body.len());
    m.extend_from_slice(body);
    m
}

impl Client {
    fn new(ems: bool) -> Client {
        let key = SigningKey::from_bytes((&[7u8; 32]).into()).unwrap();
        let cert = cert(key.verifying_key().to_encoded_point(false).as_bytes());
        Client {
            key,
            cert,
            random: [0x42; 32],
            transcript: Vec::new(),
            seq: [0; 2],
            msg_seq: 0,
            keys: None,
            master: [0; 48],
            server_random: [0; 32],
            server_key: None,
            server_point: Vec::new(),
            ems,
            assembling: Vec::new(),
        }
    }

    fn record(&mut self, content: u8, epoch: u16, body: &[u8]) -> Vec<u8> {
        let seq = self.seq[usize::from(epoch)];
        self.seq[usize::from(epoch)] += 1;
        let es = u64::from(epoch) << 48 | seq;
        let payload = if epoch == 1 {
            self.keys.as_ref().unwrap().client.seal(es, content, body)
        } else {
            body.to_vec()
        };
        let mut r = vec![content, 0xfe, 0xfd];
        r.extend_from_slice(&es.to_be_bytes()[..]);
        put_u16(&mut r, payload.len() as u16);
        r.extend_from_slice(&payload);
        r
    }

    fn handshake(&mut self, kind: u8, body: &[u8], epoch: u16) -> Vec<u8> {
        let m = hs(kind, self.msg_seq, body);
        self.msg_seq += 1;
        self.transcript.extend_from_slice(&m);
        self.record(HANDSHAKE, epoch, &m)
    }

    fn hello(&mut self, suites: &[u16], with_sigalgs: bool) -> Vec<u8> {
        let mut b = vec![0xfe, 0xfd];
        b.extend_from_slice(&self.random);
        b.push(0);
        b.push(0);
        put_u16(&mut b, (suites.len() * 2) as u16);
        for s in suites {
            put_u16(&mut b, *s);
        }
        b.extend_from_slice(&[1, 0]);
        let mut e = Vec::new();
        ext(&mut e, EXT_SUPPORTED_GROUPS, &[0, 4, 0, 29, 0, 23]);
        if with_sigalgs {
            ext(&mut e, EXT_SIGNATURE_ALGORITHMS, &[0, 4, 0x08, 0x04, 0x04, 0x03]);
        }
        if self.ems {
            ext(&mut e, EXT_EXTENDED_MASTER_SECRET, &[]);
        }
        ext(&mut e, EXT_USE_SRTP, &[0, 4, 0, 1, 0, 7, 0]);
        ext(&mut e, EXT_RENEGOTIATION_INFO, &[0]);
        ext(&mut e, EXT_SUPPORTED_VERSIONS, &[4, 0xfe, 0xfc, 0xfe, 0xfd]);
        put_u16(&mut b, e.len() as u16);
        b.extend_from_slice(&e);
        self.handshake(CLIENT_HELLO, &b, 0)
    }

    /// The server's messages in `datagrams`: (type, body), reassembled.
    fn read(&mut self, datagrams: &[Vec<u8>]) -> Vec<(u8, Vec<u8>)> {
        let mut msgs = Vec::new();
        for d in datagrams {
            let mut rest = &d[..];
            while rest.len() >= 13 {
                let content = rest[0];
                let epoch = u16::from_be_bytes([rest[3], rest[4]]);
                let mut sb = [0u8; 8];
                sb[..].copy_from_slice(&rest[3..11]);
                let es = u64::from_be_bytes(sb);
                let len = usize::from(u16::from_be_bytes([rest[11], rest[12]]));
                let payload = rest[13..13 + len].to_vec();
                rest = &rest[13 + len..];
                let plain = if epoch == 1 {
                    self.keys
                        .as_ref()
                        .unwrap()
                        .server
                        .open(es, content, &payload)
                        .expect("authentic")
                } else {
                    payload
                };
                if content != HANDSHAKE {
                    msgs.push((content | 0x80, plain));
                    continue;
                }
                let mut r = R(&plain);
                while !r.0.is_empty() {
                    let kind = r.u8().unwrap();
                    let length = r.u24().unwrap();
                    let seq = r.u16().unwrap();
                    let offset = r.u24().unwrap();
                    let frag = r.v24().unwrap();
                    let i = match self.assembling.iter().position(|a| a.0 == seq) {
                        Some(i) => i,
                        None => {
                            self.assembling.push((seq, kind, Vec::new()));
                            self.assembling.len() - 1
                        }
                    };
                    assert_eq!(self.assembling[i].2.len(), offset, "in order");
                    self.assembling[i].2.extend_from_slice(frag);
                    if self.assembling[i].2.len() == length {
                        let (seq, kind, body) = self.assembling.remove(i);
                        self.transcript.extend_from_slice(&hs(kind, seq, &body));
                        msgs.push((kind, body));
                    }
                }
            }
        }
        msgs
    }

    /// Takes the server's flight and makes the client's.
    fn respond(&mut self, flight: &[(u8, Vec<u8>)], break_finished: bool) -> Vec<Vec<u8>> {
        let kinds: Vec<u8> = flight.iter().map(|m| m.0).collect();
        assert_eq!(
            kinds,
            [
                SERVER_HELLO,
                CERTIFICATE,
                SERVER_KEY_EXCHANGE,
                CERTIFICATE_REQUEST,
                SERVER_HELLO_DONE
            ]
        );
        let sh = &flight[0].1;
        assert_eq!(sh[..2], DTLS12);
        self.server_random.copy_from_slice(&sh[2..34]);
        assert_eq!(&sh[35..37], &SUITE.to_be_bytes());
        let mut r = R(&flight[1].1);
        let mut list = R(r.v24().unwrap());
        let server_cert = list.v24().unwrap();
        let Some(der::PublicKey::P256(p)) = der::public_key(server_cert) else { panic!() };
        self.server_key = Some(VerifyingKey::from_sec1_bytes(p).unwrap());
        let ske = &flight[2].1;
        let params = &ske[..4 + 65];
        assert_eq!(params[..4], [3, 0, 23, 65]);
        self.server_point = params[4..].to_vec();
        let mut r = R(&ske[69..]);
        assert_eq!(r.u16().unwrap(), ECDSA_SECP256R1_SHA256);
        let sig = Signature::from_der(r.v16().unwrap()).unwrap();
        let mut signed = self.random.to_vec();
        signed.extend_from_slice(&self.server_random);
        signed.extend_from_slice(params);
        self.server_key.as_ref().unwrap().verify(&signed, &sig).expect("the SKE is signed");

        let mut out = Vec::new();
        let mut c = Vec::new();
        put_u24(&mut c, self.cert.len() + 3);
        put_u24(&mut c, self.cert.len());
        c.extend_from_slice(&self.cert.clone());
        out.push(self.handshake(CERTIFICATE, &c, 0));
        let eph = SecretKey::from_bytes((&[9u8; 32]).into()).unwrap();
        let mut cke = vec![65];
        cke.extend_from_slice(eph.public_key().to_encoded_point(false).as_bytes());
        out.push(self.handshake(CLIENT_KEY_EXCHANGE, &cke, 0));
        let peer = PublicKey::from_sec1_bytes(&self.server_point).unwrap();
        let shared = p256::ecdh::diffie_hellman(eph.to_nonzero_scalar(), peer.as_affine());
        if self.ems {
            let h = sha256(&self.transcript);
            prf(shared.raw_secret_bytes(), b"extended master secret", &h, &mut self.master);
        } else {
            let mut seed = self.random.to_vec();
            seed.extend_from_slice(&self.server_random);
            prf(shared.raw_secret_bytes(), b"master secret", &seed, &mut self.master);
        }
        self.keys = Some(Keys::derive(&self.master, &self.random, &self.server_random));
        let sig: DerSignature = self.key.sign(&self.transcript);
        let mut cv = Vec::new();
        put_u16(&mut cv, ECDSA_SECP256R1_SHA256);
        put_u16(&mut cv, sig.as_bytes().len() as u16);
        cv.extend_from_slice(sig.as_bytes());
        out.push(self.handshake(CERTIFICATE_VERIFY, &cv, 0));
        out.push(self.record(CHANGE_CIPHER_SPEC, 0, &[1]));
        let mut fin = [0u8; 12];
        prf(&self.master, b"client finished", &sha256(&self.transcript), &mut fin);
        if break_finished {
            fin[0] ^= 1;
        }
        out.push(self.handshake(FINISHED, &fin, 1));
        out
    }

    fn check_finished(&mut self, msgs: &[(u8, Vec<u8>)]) {
        assert_eq!(msgs[0], (CHANGE_CIPHER_SPEC | 0x80, vec![1]));
        assert_eq!(msgs[1].0, FINISHED);
        // The transcript already has the server's Finished; recompute
        // without it.
        let without = &self.transcript[..self.transcript.len() - 12 - 12];
        let mut want = [0u8; 12];
        prf(&self.master, b"server finished", &sha256(without), &mut want);
        assert_eq!(msgs[1].1, want);
    }
}

fn handshake(mtu: usize, ems: bool) -> (Server, Client, Connected) {
    let (id, _) = identity(3);
    let mut server = Server::new(id.clone(), &[0x55; 64], mtu);
    let mut client = Client::new(ems);
    let mut out = Vec::new();
    let hello = client.hello(&[0xc02f, SUITE], true);
    let ev = server.handle(&hello, 0, &mut out);
    assert_eq!(ev, vec![Event::Hello { offered_dtls13: true, suites: 2 }]);
    assert!(out.iter().all(|d| d.len() <= mtu));
    let flight = client.read(&out);
    let reply = client.respond(&flight, false);
    let mut out = Vec::new();
    let mut events = Vec::new();
    for d in &reply {
        events.extend(server.handle(d, 10, &mut out));
    }
    let Some(Event::Connected(c)) = events.pop() else { panic!("{events:?}") };
    let fin = client.read(&out);
    client.check_finished(&fin);
    (server, client, c)
}

#[test]
fn a_whole_handshake_with_the_extended_master_secret() {
    let (mut server, mut client, c) = handshake(1200, true);
    assert!(c.extended_master_secret);
    assert_eq!(c.srtp_profile, Some(0x0007));
    assert!(c.offered_dtls13);
    assert_eq!(c.client_fingerprint, sha256(&client.cert));
    // Application data both ways.
    let rec = client.record(APPLICATION_DATA, 1, b"sctp packet");
    let mut out = Vec::new();
    assert_eq!(server.handle(&rec, 20, &mut out), vec![Event::Data(b"sctp packet".to_vec())]);
    // A replayed record is dropped.
    assert_eq!(server.handle(&rec, 21, &mut out), vec![]);
    let d = server.send(b"answer").unwrap();
    assert_eq!(client.read(&[d]), vec![(APPLICATION_DATA | 0x80, b"answer".to_vec())]);
    // close_notify ends it.
    let bye = client.record(ALERT, 1, &[1, 0]);
    assert_eq!(server.handle(&bye, 30, &mut out), vec![Event::Closed(Closed::PeerClosed)]);
    assert!(server.is_closed());
}

#[test]
fn a_handshake_without_the_extended_master_secret_and_fragmented_flights() {
    // An MTU of 300 fragments the certificate and the key exchange.
    let (_, _, c) = handshake(300, false);
    assert!(!c.extended_master_secret);
}

#[test]
fn a_wrong_finished_is_refused_with_decrypt_error() {
    let (id, _) = identity(3);
    let mut server = Server::new(id, &[0x55; 64], 1200);
    let mut client = Client::new(true);
    let mut out = Vec::new();
    let hello = client.hello(&[SUITE], true);
    server.handle(&hello, 0, &mut out);
    let flight = client.read(&out);
    let reply = client.respond(&flight, true);
    let mut out = Vec::new();
    let mut events = Vec::new();
    for d in &reply {
        events.extend(server.handle(d, 10, &mut out));
    }
    assert_eq!(events, vec![Event::Closed(Closed::Failed(Failure::Finished))]);
    // The alert: fatal decrypt_error, in the clear (epoch 0).
    assert_eq!(out.last().unwrap()[13..], [2, alert::DECRYPT_ERROR]);
}

#[test]
fn a_hello_without_the_suite_or_ecdsa_is_refused() {
    for (suites, sigalgs) in [(&[0xc02fu16][..], true), (&[SUITE][..], false)] {
        let (id, _) = identity(3);
        let mut server = Server::new(id, &[0x55; 64], 1200);
        let mut client = Client::new(true);
        let mut out = Vec::new();
        let ev = server.handle(&client.hello(suites, sigalgs), 0, &mut out);
        assert!(matches!(ev[..], [Event::Closed(Closed::Failed(Failure::NoCommonParameters(_)))]));
        assert_eq!(out[0][13..], [2, alert::HANDSHAKE_FAILURE]);
    }
}

#[test]
fn the_flight_is_resent_on_its_timer_and_when_the_client_resends() {
    let (id, _) = identity(3);
    let mut server = Server::new(id, &[0x55; 64], 1200);
    let mut client = Client::new(true);
    let mut out = Vec::new();
    let hello = client.hello(&[SUITE], true);
    server.handle(&hello, 0, &mut out);
    assert_eq!(server.timeout(), Some(1000));
    let mut again = Vec::new();
    server.on_timeout(999, &mut again);
    assert!(again.is_empty());
    server.on_timeout(1000, &mut again);
    assert_eq!(again.len(), out.len());
    assert_eq!(server.timeout(), Some(3000));
    // The ClientHello again (its answer lost): the flight again.
    let mut more = Vec::new();
    server.handle(&hello, 1500, &mut more);
    assert_eq!(more.len(), out.len());
    // Resent with new record numbers, same messages.
    assert_ne!(more[0][..13], out[0][..13]);
    let first = 13 + usize::from(u16::from_be_bytes([out[0][11], out[0][12]]));
    assert_eq!(more[0][13..first], out[0][13..first]);
    // Given up after about a minute.
    let mut t = 3000;
    let mut events = Vec::new();
    for _ in 0..10 {
        events.extend(server.on_timeout(t, &mut Vec::new()));
        t = server.timeout().unwrap_or(t);
    }
    assert_eq!(events, vec![Event::Closed(Closed::Failed(Failure::TimedOut))]);
}

#[test]
fn a_client_alert_ends_the_handshake() {
    let (id, _) = identity(3);
    let mut server = Server::new(id, &[0x55; 64], 1200);
    let mut client = Client::new(true);
    let mut out = Vec::new();
    server.handle(&client.hello(&[SUITE], true), 0, &mut out);
    // The browser's answer to a certificate its SDP did not name.
    let alert = client.record(ALERT, 0, &[2, alert::BAD_CERTIFICATE]);
    assert_eq!(
        server.handle(&alert, 5, &mut out),
        vec![Event::Closed(Closed::PeerAlert(2, alert::BAD_CERTIFICATE))]
    );
    assert_eq!(server.timeout(), None);
}

#[test]
fn a_client_without_a_certificate_is_refused() {
    let (id, _) = identity(3);
    let mut server = Server::new(id, &[0x55; 64], 1200);
    let mut client = Client::new(true);
    let mut out = Vec::new();
    server.handle(&client.hello(&[SUITE], true), 0, &mut out);
    let empty = client.handshake(CERTIFICATE, &[0, 0, 0], 0);
    let ev = server.handle(&empty, 5, &mut Vec::new());
    assert!(matches!(ev[..], [Event::Closed(Closed::Failed(Failure::ClientCertificate(_)))]));
}

#[test]
fn the_identity_must_be_its_certificates_key() {
    let (id, secret) = identity(3);
    assert!(Identity::new(id.certificate.clone(), &secret).is_some());
    assert!(Identity::new(id.certificate.clone(), &[4u8; 32]).is_none());
}

#[test]
fn the_replay_window_slides() {
    let mut w = crypto::ReplayWindow::default();
    assert!(w.fresh(5));
    w.mark(5);
    assert!(!w.fresh(5));
    assert!(w.fresh(4));
    w.mark(100);
    assert!(!w.fresh(5), "beyond the window");
    assert!(w.fresh(99));
    w.mark(99);
    assert!(!w.fresh(99));
}
