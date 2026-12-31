//! The USB console against a host made here, which checks every packet's
//! DATA0/DATA1 as the bus does.
#![allow(clippy::disallowed_methods, clippy::disallowed_macros)]

use gala_micro::cdc::{Cdc, Controller, PACKET, TEXT};

#[derive(Default)]
struct Usb {
    /// What each endpoint offers and waits for: (packet, DATA1).
    sends: [Option<(Vec<u8>, bool)>; 3],
    receives: [Option<bool>; 3],
    refused: bool,
    address: u8,
}

impl Controller for Usb {
    fn send(&mut self, endpoint: u8, packet: &[u8], odd: bool) {
        assert!(packet.len() <= PACKET);
        self.sends[usize::from(endpoint)] = Some((packet.to_vec(), odd));
    }
    fn receive(&mut self, endpoint: u8, odd: bool) {
        self.receives[usize::from(endpoint)] = Some(odd);
    }
    fn refuse(&mut self) {
        self.refused = true;
    }
    fn set_address(&mut self, address: u8) {
        self.address = address;
    }
}

struct Host {
    cdc: Cdc,
    usb: Usb,
    /// The next text packet's toggle, each way.
    odd_in: bool,
    odd_out: bool,
}

impl Host {
    fn new() -> Self {
        Host { cdc: Cdc::new(), usb: Usb::default(), odd_in: false, odd_out: false }
    }

    fn setup(&mut self, kind: u8, request: u8, value: u16, index: u16, len: u16) {
        let mut setup = [kind, request, 0, 0, 0, 0, 0, 0];
        for (at, field) in [(2, value), (4, index), (6, len)] {
            setup[at..at + 2].copy_from_slice(&field.to_le_bytes());
        }
        (self.usb.sends[0], self.usb.receives[0], self.usb.refused) = (None, None, false);
        self.cdc.setup(setup, &mut self.usb);
    }

    /// A request that reads: None if it is refused.
    fn get(&mut self, kind: u8, request: u8, value: u16, len: u16) -> Option<Vec<u8>> {
        self.setup(kind, request, value, 0, len);
        let (mut data, mut toggle) = (Vec::new(), true);
        while !self.usb.refused {
            let (packet, odd) = self.usb.sends[0].take().expect("a packet of the reply");
            assert_eq!(odd, toggle);
            toggle = !toggle;
            data.extend(&packet);
            self.cdc.sent(0, &mut self.usb);
            if packet.len() < PACKET || data.len() == usize::from(len) {
                assert_eq!(self.usb.receives[0].take(), Some(true), "the status stage");
                self.cdc.received(0, &[], &mut self.usb);
                return Some(data);
            }
        }
        None
    }

    /// A request without a reply: whether it was taken.
    fn set(&mut self, kind: u8, request: u8, value: u16, index: u16, data: &[u8]) -> bool {
        self.setup(kind, request, value, index, data.len() as u16);
        if self.usb.refused {
            return false;
        }
        if !data.is_empty() {
            assert_eq!(self.usb.receives[0].take(), Some(true));
            self.cdc.received(0, data, &mut self.usb);
        }
        assert_eq!(self.usb.sends[0].take(), Some((Vec::new(), true)), "the status stage");
        self.cdc.sent(0, &mut self.usb);
        true
    }

    fn open(&mut self) {
        assert!(self.set(0x00, 9, 1, 0, &[]));
        (self.odd_in, self.odd_out) = (false, false);
        assert!(self.set(0x21, 0x22, 3, 0, &[]));
    }

    /// The text's next packet, if it is offered.
    fn take(&mut self) -> Option<Vec<u8>> {
        let (packet, odd) = self.usb.sends[usize::from(TEXT)].take()?;
        assert_eq!(odd, self.odd_in);
        self.odd_in = !self.odd_in;
        self.cdc.sent(TEXT, &mut self.usb);
        Some(packet)
    }

    fn give(&mut self, packet: &[u8]) -> bool {
        let Some(odd) = self.usb.receives[usize::from(TEXT)].take() else { return false };
        assert_eq!(odd, self.odd_out);
        self.odd_out = !self.odd_out;
        self.cdc.received(TEXT, packet, &mut self.usb);
        true
    }

    fn text(&mut self) -> Vec<u8> {
        std::iter::from_fn(|| self.take()).flatten().collect()
    }
}

#[test]
fn a_host_finds_a_serial_port() {
    let mut host = Host::new();
    // As Windows asks at first: 64 bytes, of which there are 18.
    let device = host.get(0x80, 6, 0x0100, 64).unwrap();
    assert_eq!((device.len(), device[0], device[1], device[7]), (18, 18, 1, 64));
    assert!(host.set(0x00, 5, 7, 0, &[]));
    assert_eq!(host.usb.address, 7);

    let head = host.get(0x80, 6, 0x0200, 9).unwrap();
    let total = u16::from_le_bytes([head[2], head[3]]);
    let all = host.get(0x80, 6, 0x0200, total).unwrap();
    assert_eq!(all.len(), usize::from(total));
    assert_eq!(all, host.get(0x80, 6, 0x0200, 255).unwrap(), "more than there is");
    // The descriptors fill it exactly, with what they announce.
    let (mut rest, mut interfaces, mut endpoints) = (&all[..], 0, Vec::new());
    while !rest.is_empty() {
        let (one, more) = rest.split_at(usize::from(rest[0]));
        match one[1] {
            4 => interfaces += 1,
            5 => endpoints.push(one[2]),
            _ => {}
        }
        rest = more;
    }
    assert_eq!((interfaces, all[4]), (2, 2));
    assert_eq!(endpoints, [0x81, 0x02, 0x82]);

    let name = host.get(0x80, 6, 0x0302, 255).unwrap();
    assert_eq!(usize::from(name[0]), name.len());
    let units = name[2..].chunks(2).map(|c| u16::from_le_bytes([c[0], c[1]]));
    assert_eq!(String::from_utf16(&units.collect::<Vec<_>>()).unwrap(), "gala micro console");

    assert_eq!(host.get(0x80, 6, 0x0600, 10), None, "no high speed");
    assert_eq!(host.get(0x80, 6, 0x0303, 255), None, "no third string");
    assert!(!host.set(0x00, 9, 2, 0, &[]), "no second configuration");
    assert!(!host.set(0x40, 1, 0, 0, &[]), "no vendor's requests");

    host.open();
    let line = [0x80, 0x25, 0, 0, 0, 0, 8];
    assert!(host.set(0x21, 0x20, 0, 0, &line));
    assert_eq!(host.get(0xa1, 0x21, 0, 7).unwrap(), line);
    assert_eq!(host.get(0x80, 8, 0, 1).unwrap(), [1]);
}

#[test]
fn text_goes_both_ways() {
    let mut host = Host::new();
    host.open();
    assert!(host.cdc.open());
    // The first byte goes at once, the rest as the host comes for it.
    let text: Vec<u8> = (0..1000u32).map(|n| n as u8).collect();
    for &byte in &text {
        assert!(host.cdc.write(byte, &mut host.usb));
    }
    assert!(!host.cdc.flushed());
    assert_eq!(host.text(), text);
    assert!(host.cdc.flushed());

    // 1 + 64 bytes: the full packet is followed by an empty one.
    for byte in 0..65 {
        host.cdc.write(byte, &mut host.usb);
    }
    let lens: Vec<usize> = std::iter::from_fn(|| host.take()).map(|p| p.len()).collect();
    assert_eq!(lens, [1, 64, 0]);

    // What comes in waits; when there is no room the host must.
    let mut given = 0;
    while host.give(&[b'a' + given; PACKET]) {
        given += 1;
    }
    assert_eq!(given, 4);
    let mut read = Vec::new();
    while let Some(byte) = host.cdc.read(&mut host.usb) {
        read.push(byte);
    }
    assert_eq!(read, [[b'a'; 64], [b'b'; 64], [b'c'; 64], [b'd'; 64]].concat());
    assert!(host.give(b"x"));
    assert_eq!(host.cdc.read(&mut host.usb), Some(b'x'));
}

#[test]
fn a_late_terminal_gets_the_last_of_the_text() {
    let mut host = Host::new();
    let text: Vec<u8> = (0..5000u32).map(|n| (n / 7) as u8).collect();
    for &byte in &text {
        host.cdc.keep(byte);
    }
    assert!(host.set(0x00, 9, 1, 0, &[]));
    assert_eq!(host.take(), None, "nobody reads yet");
    host.open();
    assert_eq!(host.text(), text[text.len() - 2048..]);
}

/// The demonstration starts again for each terminal that comes, not for one
/// that says again that it is there.
#[test]
fn a_terminal_that_comes_is_noticed_once() {
    let mut host = Host::new();
    assert!(!host.cdc.opened());
    host.open();
    assert!(host.cdc.opened());
    host.cdc.forget_opened();
    assert!(host.set(0x21, 0x22, 1, 0, &[]));
    assert!(!host.cdc.opened(), "DTR was up");
    assert!(host.set(0x21, 0x22, 0, 0, &[]));
    assert!(!host.cdc.opened() && !host.cdc.open());
    assert!(host.set(0x21, 0x22, 3, 0, &[]));
    assert!(host.cdc.opened() && host.cdc.open());
    assert!(!host.cdc.typed());
    assert!(host.give(b"k") && host.cdc.typed());
    assert_eq!(host.cdc.read(&mut host.usb), Some(b'k'));
    assert!(!host.cdc.typed());
}

#[test]
fn a_slow_host_loses_nothing() {
    let mut host = Host::new();
    host.open();
    let mut written = 0u32;
    while host.cdc.write(written as u8, &mut host.usb) {
        written += 1;
    }
    assert_eq!(written, 2049, "a packet of 1 on its way, and the ring");
    host.take();
    assert!(host.cdc.write(written as u8, &mut host.usb));
    let rest = host.text();
    assert_eq!(rest, (1..=written).map(|n| n as u8).collect::<Vec<_>>());
}

#[test]
fn a_reset_or_a_cleared_halt_starts_from_data0() {
    let mut host = Host::new();
    host.open();
    for byte in b"abc" {
        host.cdc.write(*byte, &mut host.usb);
    }
    assert_eq!(host.take().unwrap(), b"a");
    // "bc" is on its way as DATA1; it comes again as DATA0.
    assert!(host.set(0x02, 1, 0, 0x82, &[]));
    host.odd_in = false;
    assert_eq!(host.take().unwrap(), b"bc");

    assert!(host.give(b"1"));
    assert!(host.set(0x02, 1, 0, 0x02, &[]));
    host.odd_out = false;
    assert!(host.give(b"2"));

    host.cdc.write(b'd', &mut host.usb);
    host.cdc.reset();
    assert!(!host.cdc.open());
    host.usb = Usb::default();
    host.open();
    assert_eq!(host.text(), b"d");
    assert!(host.give(b"3"));
    let read: Vec<u8> = std::iter::from_fn(|| host.cdc.read(&mut host.usb)).collect();
    assert_eq!(read, b"123");
}

/// Any requests in any order: nothing panics, and a refused or half-done
/// transfer does not harm the next.
#[test]
fn random_requests() {
    let mut seed = 1u64;
    let mut random = || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    let mut host = Host::new();
    for _ in 0..200_000 {
        match random() % 8 {
            0..=3 => {
                let mut setup = random().to_le_bytes();
                if random() % 2 == 0 {
                    setup[0] =
                        [0x00, 0x01, 0x02, 0x21, 0x80, 0x81, 0x82, 0xa1][random() as usize % 8];
                    setup[1] %= 0x24;
                    setup[3] %= 7;
                    setup[7] = 0;
                }
                host.cdc.setup(setup, &mut host.usb);
            }
            4 => host.cdc.sent(random() as u8 % 3, &mut host.usb),
            5 => {
                // Only what an endpoint waits for can come.
                let endpoint = random() as u8 % 3;
                if host.usb.receives[usize::from(endpoint)].take().is_some() {
                    let packet = [0x55; PACKET];
                    let len = random() as usize % (PACKET + 1);
                    host.cdc.received(endpoint, &packet[..len], &mut host.usb);
                }
            }
            6 => {
                host.cdc.write(random() as u8, &mut host.usb);
                host.cdc.read(&mut host.usb);
            }
            _ if random() % 64 == 0 => host.cdc.reset(),
            _ => {}
        }
    }
    host.cdc.reset();
    assert_eq!(host.get(0x80, 6, 0x0100, 18).unwrap().len(), 18);
    host.usb = Usb::default();
    host.open();
    host.text();
    while host.cdc.read(&mut host.usb).is_some() {}
    host.cdc.write(b'!', &mut host.usb);
    assert_eq!(host.text(), b"!");
}
