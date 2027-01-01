use alloc::vec::Vec;

use crate::portmap::*;
use crate::qr;

#[test]
fn pcp_request_is_rfc6887s() {
    let m = pcp_map([10, 0, 2, 15], 3390, 120, [7; 12]);
    assert_eq!(m.len(), 60);
    assert_eq!(&m[..4], &[2, 1, 0, 0]);
    assert_eq!(&m[4..8], &120u32.to_be_bytes());
    assert_eq!(&m[8..24], &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 10, 0, 2, 15]);
    assert_eq!(&m[24..36], &[7; 12]);
    assert_eq!(m[36], 17);
    assert_eq!(&m[40..42], &3390u16.to_be_bytes());
    assert_eq!(&m[42..44], &3390u16.to_be_bytes());
}

fn pcp_answer(result: u8, nonce: [u8; 12], port: u16, ext: [u8; 4], ext_port: u16) -> Vec<u8> {
    let mut r = alloc::vec![2, 0x81, 0, result];
    r.extend_from_slice(&120u32.to_be_bytes());
    r.extend_from_slice(&5u32.to_be_bytes());
    r.extend_from_slice(&[0; 12]);
    r.extend_from_slice(&nonce);
    r.extend_from_slice(&[17, 0, 0, 0]);
    r.extend_from_slice(&port.to_be_bytes());
    r.extend_from_slice(&ext_port.to_be_bytes());
    r.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff]);
    r.extend_from_slice(&ext);
    r
}

#[test]
fn pcp_answers() {
    let n = [3; 12];
    let ok = pcp_answer(0, n, 3390, [203, 0, 113, 7], 41000);
    assert_eq!(
        pcp_reply(&ok, 3390, n),
        Reply::Mapped(Mapping {
            external: [203, 0, 113, 7],
            external_port: 41000,
            internal_port: 3390,
            lifetime: 120
        })
    );
    assert_eq!(pcp_reply(&ok, 3390, [4; 12]), Reply::NotOurs);
    assert_eq!(pcp_reply(&ok, 3391, n), Reply::NotOurs);
    let refused = pcp_answer(2, n, 3390, [0; 4], 0);
    assert_eq!(pcp_reply(&refused, 3390, n), Reply::Refused(2, pcp_result(2)));
    // A NAT-PMP router's answer to a PCP request: version 0, result 1.
    assert_eq!(pcp_reply(&[0, 129, 0, 1, 0, 0, 0, 0], 3390, n), Reply::OtherVersion);
    // A short refusal (no opcode data).
    let mut short = pcp_answer(8, n, 3390, [0; 4], 0);
    short.truncate(24);
    assert_eq!(pcp_reply(&short, 3390, n), Reply::Refused(8, pcp_result(8)));
}

#[test]
fn natpmp_messages() {
    assert_eq!(natpmp_address(), [0, 0]);
    let m = natpmp_map(3390, 120);
    assert_eq!(m, [0, 1, 0, 0, 0x0d, 0x3e, 0x0d, 0x3e, 0, 0, 0, 120]);
    let a = [0, 128, 0, 0, 0, 0, 0, 9, 198, 51, 100, 1];
    assert_eq!(natpmp_address_reply(&a), Ok([198, 51, 100, 1]));
    assert_eq!(
        natpmp_address_reply(&[0, 128, 0, 3, 0, 0, 0, 9, 0, 0, 0, 0]),
        Err(Reply::Refused(3, natpmp_result(3)))
    );
    let r = [0, 129, 0, 0, 0, 0, 0, 9, 0x0d, 0x3e, 0xa0, 0x28, 0, 0, 0, 120];
    assert_eq!(
        natpmp_map_reply(&r, 3390, [198, 51, 100, 1]),
        Reply::Mapped(Mapping {
            external: [198, 51, 100, 1],
            external_port: 41000,
            internal_port: 3390,
            lifetime: 120
        })
    );
    assert_eq!(natpmp_map_reply(&r, 3391, [0; 4]), Reply::NotOurs);
}

#[test]
fn addresses_a_browser_cannot_reach() {
    assert!(unreachable_reason([100, 72, 1, 2]).unwrap().contains("carrier-grade NAT"));
    assert!(unreachable_reason([192, 168, 1, 1]).unwrap().contains("private"));
    assert!(unreachable_reason([10, 1, 1, 1]).is_some());
    assert_eq!(unreachable_reason([203, 0, 113, 7]), None);
}

#[test]
fn qr_code_of_a_link_fits_a_console() {
    let url = "https://gala-os.com/connect/#AQTLAHEHDT4zOkeHyFqXuGk8mT4I1zM8W8LGQ1h4M0q3WlIrZbcjLkXc4Ex4e7k3oQZpQ";
    let (n, m) = qr::encode(url).unwrap();
    assert_eq!(n, 37, "version 5");
    assert_eq!(m.len(), 37 * 37);
    // The finder pattern's corner.
    assert!(m[0] && m[6] && !m[7]);
    let lines = qr::lines(url).unwrap();
    assert_eq!(lines.len(), (37 + 2 * qr::QUIET as usize).div_ceil(2));
    let width =
        lines[0].trim_start_matches("\x1b[30;107m").trim_end_matches("\x1b[0m").chars().count();
    assert_eq!(width, 37 + 2 * qr::QUIET as usize);
    assert!(width <= 80);
}
