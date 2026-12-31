//! The endpoint's demultiplexing and one-browser rule (the protocols
//! themselves are their crates' tests; a browser is xtask's).

use super::*;
use webrtc_stun::{
    ATTR_ICE_CONTROLLING, ATTR_USE_CANDIDATE, ATTR_USERNAME, BINDING_REQUEST, Builder,
};

fn identity() -> Identity {
    // A certificate is needed only for its key's match; the DTLS tests
    // cover the handshake.
    let secret = [3u8; 32];
    let key = p256_point(&secret);
    Identity::new(cert(&key), &secret).unwrap()
}

fn p256_point(secret: &[u8; 32]) -> alloc::vec::Vec<u8> {
    let k = p256::ecdsa::SigningKey::from_bytes(secret.into()).unwrap();
    k.verifying_key().to_encoded_point(false).as_bytes().to_vec()
}

fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut v = alloc::vec![tag, body.len() as u8];
    v.extend_from_slice(body);
    v
}

fn cert(point: &[u8]) -> Vec<u8> {
    let mut alg = tlv(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]);
    alg.extend(tlv(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]));
    let mut bits = alloc::vec![0];
    bits.extend_from_slice(point);
    let mut spki = tlv(0x30, &alg);
    spki.extend(tlv(0x03, &bits));
    let mut tbs = tlv(0x02, &[1]);
    for _ in 0..4 {
        tbs.extend(tlv(0x30, &[]));
    }
    tbs.extend(tlv(0x30, &spki));
    let c = tlv(0x30, &tbs);
    tlv(0x30, &c)
}

fn check(ufrag: &str, password: &str, nominate: bool, tx: u8) -> Vec<u8> {
    let mut b = Builder::new(BINDING_REQUEST, &[tx; 12])
        .attr(ATTR_USERNAME, ufrag.as_bytes())
        .attr(ATTR_ICE_CONTROLLING, &[0; 8]);
    if nominate {
        b = b.attr(ATTR_USE_CANDIDATE, &[]);
    }
    b.integrity(password.as_bytes()).fingerprint()
}

fn endpoint() -> Endpoint {
    let mut n = 0u8;
    Endpoint::new(
        "gala",
        "the-password-of-this-session",
        identity(),
        Box::new(move |b: &mut [u8]| {
            for x in b {
                n = n.wrapping_add(1);
                *x = n;
            }
        }),
    )
}

const A: Addr = Addr::V4([198, 51, 100, 7], 40000);
const B: Addr = Addr::V4([203, 0, 113, 9], 50000);

#[test]
fn the_first_valid_check_chooses_the_browser_and_others_are_busy() {
    let mut e = endpoint();
    let ev = e.handle(A, &check("gala:brws", "the-password-of-this-session", false, 1), 0);
    assert_eq!(
        ev,
        alloc::vec![Event::Checked {
            from: A,
            remote_ufrag: "brws".into(),
            nominated: false,
            first: true
        }]
    );
    assert_eq!(e.transmit(0).len(), 1);
    // Another browser's ufrag: refused, unanswered.
    let ev = e.handle(B, &check("gala:othr", "the-password-of-this-session", false, 2), 1);
    assert_eq!(ev, alloc::vec![Event::Busy { from: B, remote_ufrag: "othr".into() }]);
    assert!(e.transmit(1).is_empty());
    // The same browser from another candidate: answered, and validated.
    let ev = e.handle(B, &check("gala:brws", "the-password-of-this-session", true, 3), 2);
    assert!(matches!(ev[..], [Event::Checked { first: false, nominated: true, .. }]));
    assert_eq!(e.peer().unwrap().0, B);
    // Reset lets the next one in.
    e.reset();
    let ev = e.handle(B, &check("gala:othr", "the-password-of-this-session", false, 4), 3);
    assert!(matches!(ev[..], [Event::Checked { first: true, .. }]));
}

#[test]
fn a_check_with_another_password_is_refused_and_dtls_needs_a_check() {
    let mut e = endpoint();
    let ev = e.handle(A, &check("gala:brws", "a-guessed-password-xyz", false, 1), 0);
    assert!(matches!(ev[..], [Event::CheckRefused { .. }]));
    assert!(e.peer().is_none());
    // DTLS from nowhere validated.
    let ev = e.handle(A, &[22, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], 1);
    assert_eq!(ev, alloc::vec![Event::Unvalidated { from: A }]);
}

#[test]
fn a_silent_browser_is_reported() {
    let mut e = endpoint();
    e.handle(A, &check("gala:brws", "the-password-of-this-session", false, 1), 0);
    assert_eq!(e.timeout(), Some(SILENCE_MS));
    assert_eq!(e.on_timeout(SILENCE_MS), alloc::vec![Event::Silent { from: A }]);
}

#[test]
fn fingerprints_print_as_the_sdp_writes_them() {
    let mut f = [0u8; 32];
    f[0] = 0xab;
    f[31] = 0x01;
    let t = fingerprint_text(&f);
    assert!(t.starts_with("AB:00:"));
    assert!(t.ends_with(":01"));
    assert_eq!(t.len(), 95);
}
