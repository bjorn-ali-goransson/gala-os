//! RFC 5769's test vectors and the ICE-lite answer.

use super::*;

fn hex(s: &str) -> Vec<u8> {
    let digits: Vec<u8> = s.bytes().filter(u8::is_ascii_hexdigit).collect();
    digits
        .chunks(2)
        .map(|p| u8::from_str_radix(core::str::from_utf8(p).unwrap(), 16).unwrap())
        .collect()
}

const PASSWORD: &[u8] = b"VOkJxbRl1RmTxUk/WvJxBt";

/// RFC 5769 section 2.1.
fn sample_request() -> Vec<u8> {
    hex("00 01 00 58 21 12 a4 42 b7 e7 a7 01 bc 34 d6 86 fa 87 df ae
         80 22 00 10 53 54 55 4e 20 74 65 73 74 20 63 6c 69 65 6e 74
         00 24 00 04 6e 00 01 ff 80 29 00 08 93 2f f9 b1 51 26 3b 36
         00 06 00 09 65 76 74 6a 3a 68 36 76 59 20 20 20
         00 08 00 14 9a ea a7 0c bf d8 cb 56 78 1e f2 b5 b2 d3 f2 49 c1 b5 71 a2
         80 28 00 04 e5 7a 3b cf")
}

/// RFC 5769 section 2.2.
fn sample_ipv4_response() -> Vec<u8> {
    hex("01 01 00 3c 21 12 a4 42 b7 e7 a7 01 bc 34 d6 86 fa 87 df ae
         80 22 00 0b 74 65 73 74 20 76 65 63 74 6f 72 20
         00 20 00 08 00 01 a1 47 e1 12 a6 43
         00 08 00 14 2b 91 f5 99 fd 9e 90 c3 8c 74 89 f9 2a f9 ba 53 f0 6b e7 d7
         80 28 00 04 c0 7d 4c 96")
}

/// RFC 5769 section 2.3.
fn sample_ipv6_response() -> Vec<u8> {
    hex("01 01 00 48 21 12 a4 42 b7 e7 a7 01 bc 34 d6 86 fa 87 df ae
         80 22 00 0b 74 65 73 74 20 76 65 63 74 6f 72 20
         00 20 00 14 00 02 a1 47 01 13 a9 fa a5 d3 f1 79 bc 25 f4 b5 be d2 b9 d9
         00 08 00 14 a3 82 95 4e 4b e6 7b f1 17 84 c9 7c 82 92 c2 75 bf e3 ed 41
         80 28 00 04 c8 fb 0b 4c")
}

const TRANSACTION: [u8; 12] =
    [0xb7, 0xe7, 0xa7, 0x01, 0xbc, 0x34, 0xd6, 0x86, 0xfa, 0x87, 0xdf, 0xae];

#[test]
fn the_sample_request_parses_and_its_hashes_verify() {
    let data = sample_request();
    let m = Message::parse(&data).unwrap();
    assert_eq!(m.kind, BINDING_REQUEST);
    assert_eq!(m.transaction, TRANSACTION);
    assert_eq!(m.attr(ATTR_SOFTWARE), Some(&b"STUN test client"[..]));
    assert_eq!(m.username().unwrap(), (&b"evtj"[..], &b"h6vY"[..]));
    assert!(m.attr(ATTR_ICE_CONTROLLED).is_some());
    m.check_fingerprint().unwrap();
    m.check_integrity(PASSWORD).unwrap();
    assert_eq!(m.check_integrity(b"another password"), Err(Error::Integrity));
}

#[test]
fn a_changed_byte_fails_the_fingerprint_and_the_integrity() {
    let mut data = sample_request();
    data[24] ^= 1; // inside SOFTWARE
    let m = Message::parse(&data).unwrap();
    assert_eq!(m.check_fingerprint(), Err(Error::Fingerprint));
    assert_eq!(m.check_integrity(PASSWORD), Err(Error::Integrity));
}

#[test]
fn the_sample_responses_are_built_byte_for_byte() {
    let v4 = Builder::new(BINDING_SUCCESS, &TRANSACTION)
        .padding(0x20)
        .attr(ATTR_SOFTWARE, b"test vector")
        .xor_mapped_address(Addr::V4([192, 0, 2, 1], 32853))
        .integrity(PASSWORD)
        .fingerprint();
    assert_eq!(v4, sample_ipv4_response());
    let ip6 = [
        0x20, 0x01, 0x0d, 0xb8, 0x12, 0x34, 0x56, 0x78, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66,
        0x77,
    ];
    let v6 = Builder::new(BINDING_SUCCESS, &TRANSACTION)
        .padding(0x20)
        .attr(ATTR_SOFTWARE, b"test vector")
        .xor_mapped_address(Addr::V6(ip6, 32853))
        .integrity(PASSWORD)
        .fingerprint();
    assert_eq!(v6, sample_ipv6_response());
}

#[test]
fn an_ice_lite_agent_answers_a_check_with_its_own_password() {
    let from = Addr::V4([198, 51, 100, 7], 40000);
    let Answer::Checked { check, response } = answer(&sample_request(), from, b"evtj", PASSWORD)
    else {
        panic!("not answered");
    };
    assert_eq!(
        check,
        Check { remote_ufrag: b"h6vY".to_vec(), nominated: false, controlling: false }
    );
    let r = Message::parse(&response).unwrap();
    assert_eq!(r.kind, BINDING_SUCCESS);
    assert_eq!(r.transaction, TRANSACTION);
    r.check_integrity(PASSWORD).unwrap();
    r.check_fingerprint().unwrap();
    // The mapped address is the request's source.
    let x = r.attr(ATTR_XOR_MAPPED_ADDRESS).unwrap();
    assert_eq!(x[..2], [0, 1]);
    let port = u16::from_be_bytes([x[2], x[3]]) ^ 0x2112;
    assert_eq!(port, 40000);
    assert_eq!([x[4] ^ 0x21, x[5] ^ 0x12, x[6] ^ 0xa4, x[7] ^ 0x42], [198, 51, 100, 7]);
}

#[test]
fn checks_for_another_ufrag_or_password_are_refused_with_401() {
    let from = Addr::V4([198, 51, 100, 7], 40000);
    for (ufrag, password) in [(&b"evtj"[..], &b"wrong"[..]), (&b"nope"[..], PASSWORD)] {
        let Answer::Refused { why, response: Some(r) } =
            answer(&sample_request(), from, ufrag, password)
        else {
            panic!("not refused");
        };
        assert!(matches!(why, Error::Integrity | Error::Username));
        let r = Message::parse(&r).unwrap();
        assert_eq!(r.kind, BINDING_ERROR);
        assert_eq!(r.attr(ATTR_ERROR_CODE).unwrap()[2..4], [4, 1]);
    }
}

#[test]
fn garbage_and_rfc3489_messages_are_not_stun() {
    assert!(matches!(
        answer(&[0, 1, 0, 0], Addr::V4([1, 2, 3, 4], 5), b"a", b"b"),
        Answer::Refused { why: Error::Truncated, response: None }
    ));
    let mut old = sample_request();
    old[4] = 0; // no magic cookie
    assert_eq!(Message::parse(&old).unwrap_err(), Error::NotStun);
    let mut long = sample_request();
    long[3] = 0x5c; // length past the datagram
    assert_eq!(Message::parse(&long).unwrap_err(), Error::Truncated);
}

#[test]
fn stun_and_dtls_are_told_apart_by_the_first_byte() {
    assert!(is_stun(&[0x00, 0x01]));
    assert!(!is_stun(&[22, 0xfe, 0xfd]));
    assert!(is_dtls(&[22, 0xfe, 0xfd]));
    assert!(!is_dtls(&[]));
    assert!(!is_dtls(&[0x80])); // RTP
}

#[test]
fn ufrags_are_ice_chars() {
    assert!(is_ice_chars(b"abcd+/09", 4, 256));
    assert!(!is_ice_chars(b"abc", 4, 256));
    assert!(!is_ice_chars(b"ab\r\nc", 4, 256));
}
