//! The class side of the USB serial adapters, against byte sequences
//! written from the specifications: a CDC-ACM function's configuration
//! (PSTN 1.2's example layout: communications interface with header,
//! call management, ACM and union functional descriptors and an
//! interrupt endpoint, then the data interface), SET_LINE_CODING's data,
//! SERIAL_STATE's bitmap, an FT232's descriptors, its baud rate divisors
//! (AN232B-05's worked values) and the status bytes on its packets.

use super::*;
use crate::usb::cdc::{Notification, Notifications};

/// A board's CDC-ACM configuration: interface 0 communications (ACM,
/// AT commands), interface 1 data; notifications on 0x82 (8 bytes,
/// every 16 ms), data on 0x03 OUT and 0x84 IN, 64 bytes.
fn acm_config() -> std::vec::Vec<u8> {
    let mut c = std::vec![9, 2, 0, 0, 2, 1, 0, 0x80, 50];
    c.extend_from_slice(&[9, 4, 0, 0, 1, 2, 2, 1, 0]);
    c.extend_from_slice(&[5, 0x24, 0x00, 0x10, 0x01]); // header, CDC 1.10
    c.extend_from_slice(&[5, 0x24, 0x01, 0x00, 1]); // call management
    c.extend_from_slice(&[4, 0x24, 0x02, 0x06]); // ACM: line, break
    c.extend_from_slice(&[5, 0x24, 0x06, 0, 1]); // union: 0 controls 1
    c.extend_from_slice(&[7, 5, 0x82, 3, 8, 0, 16]);
    c.extend_from_slice(&[9, 4, 1, 0, 2, 0x0a, 0, 0, 0]);
    c.extend_from_slice(&[7, 5, 0x03, 2, 64, 0, 0]);
    c.extend_from_slice(&[7, 5, 0x84, 2, 64, 0, 0]);
    let total = c.len() as u16;
    c[2..4].copy_from_slice(&total.to_le_bytes());
    c
}

#[test]
fn an_acm_function_is_found_with_its_endpoints() {
    let f = find_acm(&acm_config()).expect("an ACM function");
    assert_eq!(f.model, Model::Acm);
    assert_eq!((f.configuration, f.control, f.data, f.data_alt), (1, 0, 1, 0));
    assert_eq!(f.bulk_in, Bulk { address: 0x84, mps: 64 });
    assert_eq!(f.bulk_out, Bulk { address: 0x03, mps: 64 });
    assert_eq!(f.notify, Some(Interrupt { address: 0x82, mps: 8, interval: 16 }));
    assert_eq!(f.capabilities, ACM_LINE | ACM_BREAK);
}

#[test]
fn an_ecm_function_or_a_hid_device_is_no_acm() {
    let mut c = acm_config();
    // The communications interface's subclass made ECM (06).
    c[9 + 6] = 0x06;
    assert_eq!(find_acm(&c), None);
    let hid: &[u8] =
        &[9, 2, 25, 0, 1, 1, 0, 0xa0, 50, 9, 4, 0, 0, 1, 3, 1, 1, 0, 7, 5, 0x81, 3, 8, 0, 10];
    assert_eq!(find_acm(hid), None);
}

#[test]
fn an_acm_function_without_a_notification_endpoint_is_still_one() {
    let mut c = acm_config();
    let at = c.windows(3).position(|w| w == [7, 5, 0x82]).unwrap();
    c.drain(at..at + 7);
    let total = c.len() as u16;
    c[2..4].copy_from_slice(&total.to_le_bytes());
    let f = find_acm(&c).expect("an ACM function");
    assert_eq!(f.notify, None);
    assert_eq!(f.bulk_in.address, 0x84);
}

#[test]
fn a_truncated_configuration_finds_nothing() {
    let c = acm_config();
    assert_eq!(find_acm(&c[..30]), None);
}

#[test]
fn line_coding_is_pstn_table_17() {
    // 115200 8N1.
    let l = Line { baud: 115_200, bits: 8, parity: 0, stop: 0, brk: false };
    assert_eq!(line_coding(&l), [0x00, 0xc2, 0x01, 0x00, 0, 0, 8]);
    // 9600 7E2.
    let l = Line { baud: 9600, bits: 7, parity: 2, stop: 2, brk: false };
    assert_eq!(line_coding(&l), [0x80, 0x25, 0, 0, 2, 2, 7]);
    assert_eq!(control_line_state(true, false), 1);
    assert_eq!(control_line_state(true, true), 3);
    assert_eq!(control_line_state(false, true), 2);
}

#[test]
fn serial_state_is_read_as_a_16550_would_say_it() {
    // bRxCarrier and bTxCarrier: DCD and DSR.
    assert_eq!(serial_state(0x0003), (DCD | DSR, 0, false));
    // bBreak, bRingSignal, bFraming, bParity, bOverRun.
    assert_eq!(serial_state(0x0004), (0, BREAK, false));
    assert_eq!(serial_state(0x0008), (0, 0, true));
    assert_eq!(serial_state(0x0070), (0, FRAMING | PARITY | OVERRUN, false));
    assert_eq!(serial_state(0), (0, 0, false));
}

#[test]
fn serial_state_notifications_are_put_together() {
    let mut n = Notifications::default();
    // Whole: bmRequestType A1, SERIAL_STATE, wValue 0, wIndex 0 (the
    // interface), wLength 2, the bitmap.
    let whole = [0xa1, 0x20, 0, 0, 0, 0, 2, 0, 0x03, 0x00];
    assert_eq!(n.feed(&whole), Some(Notification::SerialState(3)));
    // Split over two 8-byte packets.
    assert_eq!(n.feed(&whole[..8]), None);
    assert_eq!(n.feed(&[0x41, 0x00]), Some(Notification::SerialState(0x41)));
}

/// An FT232R's configuration: one vendor interface, bulk 0x81 IN and
/// 0x02 OUT of 64 bytes.
fn ftdi_config() -> std::vec::Vec<u8> {
    std::vec![
        9, 2, 32, 0, 1, 1, 0, 0xa0, 45, //
        9, 4, 0, 0, 2, 0xff, 0xff, 0xff, 2, //
        7, 5, 0x81, 2, 64, 0, 0, //
        7, 5, 0x02, 2, 64, 0, 0,
    ]
}

#[test]
fn an_ft232_is_found_by_its_ids_and_vendor_interface() {
    let f = find_ftdi(0x0403, 0x6001, &ftdi_config()).expect("an FT232");
    assert_eq!(f.model, Model::Ftdi);
    assert_eq!((f.configuration, f.control), (1, 0));
    assert_eq!(f.bulk_in, Bulk { address: 0x81, mps: 64 });
    assert_eq!(f.bulk_out, Bulk { address: 0x02, mps: 64 });
    assert_eq!(f.notify, None);
    assert!(find_ftdi(0x0403, 0x6015, &ftdi_config()).is_some());
    // Another vendor's device with the same layout, or a multi-port FTDI
    // chip, is not taken for one.
    assert_eq!(find_ftdi(0x1234, 0x6001, &ftdi_config()), None);
    assert_eq!(find_ftdi(0x0403, 0x6010, &ftdi_config()), None);
}

#[test]
fn ftdi_divisors_are_an232b_05s() {
    // 3 MHz / 312.5 = 9600: the integer 312, half (code 1, bit 14).
    assert_eq!(ftdi_divisor(9600), Some((0x4138, 0, 9600)));
    // 3 MHz / 26 = 115384, within 3% of 115200.
    assert_eq!(ftdi_divisor(115_200), Some((26, 0, 115_384)));
    // 3 MHz / 156.25 = 19200 (AN232B-05's example): a quarter, code 2.
    assert_eq!(ftdi_divisor(19_200), Some((156 | 2 << 14, 0, 19_200)));
    // An eighth's code 3, three eighths' code 4 (the high bit in wIndex).
    let (value, index, _) = ftdi_divisor((3_000_000 * 8 / (100 * 8 + 1)) as u32).unwrap();
    assert_eq!((value, index), (100 | 3 << 14, 0));
    let (value, index, _) = ftdi_divisor((3_000_000 * 8 / (100 * 8 + 3)) as u32).unwrap();
    assert_eq!((value, index), (100, 1));
    // The two special divisors.
    assert_eq!(ftdi_divisor(3_000_000), Some((0, 0, 3_000_000)));
    assert_eq!(ftdi_divisor(2_000_000), Some((1, 0, 2_000_000)));
    // Too slow for 14 bits, zero, and between 2 and 3 MBaud where no
    // divisor comes within 3%.
    assert_eq!(ftdi_divisor(100), None);
    assert_eq!(ftdi_divisor(0), None);
    assert_eq!(ftdi_divisor(2_500_000), None);
    // 300 baud: the divisor 10000.
    assert_eq!(ftdi_divisor(300), Some((10_000, 0, 300)));
}

#[test]
fn ftdi_data_values() {
    let l = Line { baud: 9600, bits: 8, parity: 0, stop: 0, brk: false };
    assert_eq!(ftdi_data(&l), Some(0x0008));
    let l = Line { baud: 9600, bits: 7, parity: 2, stop: 2, brk: true };
    assert_eq!(ftdi_data(&l), Some(7 | 2 << 8 | 2 << 11 | 1 << 14));
    let l = Line { baud: 9600, bits: 5, parity: 0, stop: 0, brk: false };
    assert_eq!(ftdi_data(&l), None);
    assert_eq!(ftdi_modem(true, false), 0x0301);
    assert_eq!(ftdi_modem(false, true), 0x0302);
}

#[test]
fn ftdi_status_bytes_come_off_every_packet() {
    // Two whole 64-byte packets and a short one: each begins with its
    // status (CTS and DSR on; the transmitter empty).
    let mut t = std::vec::Vec::new();
    for (i, n) in [62usize, 62, 5].into_iter().enumerate() {
        t.extend_from_slice(&[0x31, 0x60]);
        t.extend((0..n).map(|k| (i * 100 + k) as u8));
    }
    let (len, status) = ftdi_strip(&mut t, 64);
    assert_eq!(len, 62 + 62 + 5);
    assert_eq!(t[0], 0);
    assert_eq!(t[62], 100);
    assert_eq!(t[124], 200);
    assert_eq!(status, Some(Status { lines: CTS | DSR, errors: 0, tx_empty: true }));
}

#[test]
fn ftdi_errors_of_any_packet_are_kept_and_empty_packets_carry_status() {
    // A packet with a framing error and one byte, then a status-only
    // packet (what the chip sends each latency period with no data).
    let mut t = std::vec![0x01, 0x68, b'x'];
    let (len, status) = ftdi_strip(&mut t, 64);
    assert_eq!((len, t[0]), (1, b'x'));
    assert_eq!(status.unwrap().errors, FRAMING);
    let mut only = [0xb1, 0x60];
    let (len, status) = ftdi_strip(&mut only, 64);
    assert_eq!(len, 0);
    assert_eq!(status.unwrap().lines, CTS | DSR | DCD);
    // A lone byte is no packet.
    let (len, status) = ftdi_strip(&mut [0x01], 64);
    assert_eq!((len, status), (0, None));
}
