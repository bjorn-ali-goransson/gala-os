use super::*;
use pair::*;

fn link() -> Link {
    Link {
        address: Address::V4([203, 0, 113, 7]),
        port: 50389,
        fingerprint: [0xab; 32],
        secret: [0x11; 16],
    }
}

#[test]
fn a_link_round_trips_and_stays_short() {
    let l = link();
    let f = l.encode();
    assert_eq!(f.len(), 75); // 56 bytes
    assert!(f.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'));
    assert_eq!(Link::decode(&f).unwrap(), l);
    assert_eq!(Link::decode(&format!("#{f}")).unwrap(), l);
    assert!(l.url().starts_with("https://gala-os.com/connect/#"));
    let v6 = Link {
        address: Address::V6([0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
        ..l
    };
    assert_eq!(Link::decode(&v6.encode()).unwrap(), v6);
    assert_eq!(format!("{}", v6.address), "2001:db8:0:0:0:0:0:1");
}

#[test]
fn damaged_links_are_refused() {
    let f = link().encode();
    assert_eq!(Link::decode(&f[..f.len() - 2]), Err(LinkError::Length));
    assert_eq!(Link::decode("not base64 !"), Err(LinkError::Encoding));
    let mut other = link().encode().into_bytes();
    other[0] = b'A'; // version 0
    other[1] = b'g';
    assert!(matches!(
        Link::decode(core::str::from_utf8(&other).unwrap()),
        Err(LinkError::Version(_))
    ));
}

#[test]
fn the_ice_credentials_are_ice_chars_and_depend_on_the_secret() {
    let l = link();
    let (u, p) = (l.ice_ufrag(), l.ice_password());
    assert_eq!(u.len(), 16);
    assert_eq!(p.len(), 43);
    for s in [&u, &p] {
        assert!(s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/'), "{s}");
    }
    let other = Link { secret: [0x12; 16], ..l };
    assert_ne!(other.ice_password(), p);
    assert_ne!(other.ice_ufrag(), u);
}

#[test]
fn the_answer_is_an_ice_lite_dtls_server_at_the_links_address() {
    let sdp = answer_sdp(&link(), "0");
    for line in [
        "a=ice-lite",
        "m=application 50389 UDP/DTLS/SCTP webrtc-datachannel",
        "c=IN IP4 203.0.113.7",
        "a=mid:0",
        "a=setup:passive",
        "a=candidate:1 1 udp 2130706431 203.0.113.7 50389 typ host",
    ] {
        assert!(sdp.lines().any(|l| l == line), "{line} in\n{sdp}");
    }
    assert!(sdp.contains("a=fingerprint:sha-256 AB:AB:"));
    assert!(sdp.ends_with("\r\n"));
}

#[test]
fn public_addresses_are_told_from_private_and_shared_ones() {
    assert!(is_public_v4([203, 0, 113, 7]));
    assert!(is_public_v4([8, 8, 8, 8]));
    for a in [
        [10, 0, 2, 15],
        [192, 168, 1, 1],
        [172, 16, 0, 1],
        [127, 0, 0, 1],
        [100, 64, 0, 1],
        [169, 254, 1, 1],
        [224, 0, 0, 1],
    ] {
        assert!(!is_public_v4(a), "{a:?}");
    }
    assert!(is_cgnat_v4([100, 100, 1, 1]));
    assert!(!is_cgnat_v4([100, 128, 0, 1]));
    assert!(is_global_v6(&[0x24, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]));
    assert!(!is_global_v6(&[0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]));
}

fn pair(
    server_code: &[u8; 6],
    typed: &[u8; 6],
    client_fp_seen_by_server: [u8; 32],
) -> (Server, Client, ServerStep) {
    let secret = [5u8; 16];
    let (cfp, sfp) = ([1u8; 32], [2u8; 32]);
    let mut s = Server::new(*server_code, secret, client_fp_seen_by_server, sfp);
    let mut c = Client::new(secret, cfp, sfp);
    let a = c.start(*typed, [7; 64]);
    let ServerStep::Send(b) = s.handle(&a, [9; 64]) else { panic!() };
    let ClientStep::Send(conf) = c.handle(&b) else { panic!() };
    let step = s.handle(&conf, [0; 64]);
    (s, c, step)
}

#[test]
fn the_right_code_pairs_and_both_sides_confirm() {
    let (_, mut c, step) = pair(b"123456", b"123456", [1; 32]);
    let ServerStep::Paired(reply) = step else { panic!("{step:?}") };
    assert_eq!(c.handle(&reply), ClientStep::Paired);
    assert_eq!(c.handle(&[APPROVED]), ClientStep::Approved);
}

#[test]
fn a_wrong_code_counts_and_three_end_it() {
    let (mut s, mut c, step) = pair(b"123456", b"654321", [1; 32]);
    assert_eq!(step, ServerStep::Wrong { reply: alloc::vec![WRONG, 2], left: 2 });
    assert_eq!(c.handle(&[WRONG, 2]), ClientStep::Wrong(2));
    for left in [1u8, 0] {
        let a = c.start(*b"000000", [3; 64]);
        let ServerStep::Send(b) = s.handle(&a, [4; 64]) else { panic!() };
        let ClientStep::Send(conf) = c.handle(&b) else { panic!() };
        assert!(matches!(s.handle(&conf, [0; 64]), ServerStep::Wrong { left: l, .. } if l == left));
    }
    assert!(matches!(s.handle(&c.start(*b"123456", [3; 64]), [4; 64]), ServerStep::Refused(_)));
}

#[test]
fn another_fingerprint_on_gala_side_fails_even_with_the_right_code() {
    // A man in the middle: gala's DTLS peer is not the page's certificate.
    let (_, _, step) = pair(b"123456", b"123456", [0xee; 32]);
    assert!(matches!(step, ServerStep::Wrong { .. }));
}

#[test]
fn codes_are_six_digits_typed_loosely() {
    assert_eq!(normalize_code("123 456"), Some(*b"123456"));
    assert_eq!(normalize_code("123-456"), Some(*b"123456"));
    assert_eq!(normalize_code("12345"), None);
    assert_eq!(normalize_code("1234567"), None);
    assert_eq!(normalize_code("12a456"), None);
    assert_eq!(code_from([0, 0, 0, 42]), Some(*b"000042"));
    assert_eq!(code_from([0xff; 4]), None);
}

#[test]
fn hello_carries_the_name_and_attempts() {
    let s = Server::new(*b"123456", [0; 16], [0; 32], [0; 32]);
    let mut c = Client::new([0; 16], [0; 32], [0; 32]);
    assert_eq!(
        c.handle(&s.hello("GALA-PC")),
        ClientStep::Hello { version: pair::VERSION, left: ATTEMPTS, name: "GALA-PC".into() }
    );
}
