//! IronRDP's client (this crate) against rdpsrv's connection state
//! machine (`user/rdpsrv`'s library) over a loopback socket: the connection sequence, the desktop's
//! bitmaps decoded as sent (compressed, at 32, 24 and 16 bits), input read back. The security exchange is
//! left out (the server selects TLS, which neither side then runs, the
//! client's `insecure_test`): TLS and CredSSP are the service's, over
//! Schannel and secur32, and the boot scenarios test them.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use rdpsrv::bitmap::Sent;
use rdpsrv::connection::{Connection, Event};
use rdpsrv::input::{Button, Event as Input};
use rdpsrv::x224;

fn read_pdu(s: &mut TcpStream, buf: &mut Vec<u8>) -> Option<Vec<u8>> {
    loop {
        if let Ok(Some(n)) = x224::pdu_length(buf)
            && buf.len() >= n
        {
            return Some(buf.drain(..n).collect());
        }
        let mut chunk = [0u8; 65536];
        match s.read(&mut chunk) {
            Ok(0) | Err(_) => return None,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    }
}

/// The desktop the server sends: a horizontal gradient, with a red block
/// at (100, 50)-(149, 89).
fn desktop(w: u32, h: u32) -> Vec<u32> {
    (0..w * h)
        .map(|i| {
            let (x, y) = (i % w, i / w);
            if (100..150).contains(&x) && (50..90).contains(&y) {
                0x00ff_0000
            } else {
                (x & 0xff) << 8 | (y & 0xff)
            }
        })
        .collect()
}

/// The server's half: the connection until the client disconnects;
/// what the desktop's bitmaps came to.
fn serve(listener: TcpListener, events: mpsc::Sender<Event>) -> Sent {
    let (mut s, _) = listener.accept().unwrap();
    let mut buf = Vec::new();
    let cr = read_pdu(&mut s, &mut buf).unwrap();
    let req = x224::parse_connection_request(&cr).unwrap();
    let x224::Decision::Select(p) = x224::decide(req.requested, false) else { panic!("refused") };
    s.write_all(&x224::connection_confirm(p)).unwrap();
    let mut c = Connection::new(req.requested.unwrap(), p);
    let mut sent = Sent::default();
    while let Some(pdu) = read_pdu(&mut s, &mut buf) {
        let event = c.receive(&pdu).unwrap();
        if event == Some(Event::Active) {
            let (w, h, _) = c.desktop();
            let (w, h) = (u32::from(w), u32::from(h));
            sent = c.send_area(0, 0, w, h, &desktop(w, h));
        }
        s.write_all(&c.take_output()).unwrap();
        if let Some(e) = event {
            let end = matches!(e, Event::Disconnected(_));
            let _ = events.send(e);
            if end {
                break;
            }
        }
    }
    sent
}

/// `want` as the client sees it at depth `bpp` (16: 5-6-5, each channel
/// within what its bits lose).
fn same_at(bpp: u32, got: u32, want: u32) -> bool {
    if bpp != 16 {
        return got == want;
    }
    let near = |shift: u32, slack: i32| {
        ((got >> shift & 0xff) as i32 - (want >> shift & 0xff) as i32).abs() <= slack
    };
    near(16, 8) && near(8, 4) && near(0, 8)
}

/// IronRDP connects at depth `bpp`, sees the desktop as sent (compressed:
/// RDP 6.0 planar at 32 bits, interleaved RLE at 24 and 16, which
/// IronRDP decodes), and its input reaches the server.
fn connects_sees_the_desktop_and_sends_input(bpp: u32) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let (tx, rx) = mpsc::channel();
    let server = thread::spawn(move || serve(listener, tx));
    let options = rdp_client::Options {
        addr,
        user: "galatest".into(),
        password: String::new(),
        domain: None,
        width: 300,
        height: 200,
        credssp: false,
        spnego: false,
        insecure_test: true,
        bpp: (bpp != 32).then_some(bpp),
    };
    let mut client = rdp_client::Client::connect(&options).unwrap();
    assert_eq!(client.size(), (300, 200));
    let Event::Connected(data) = rx.recv().unwrap() else { panic!() };
    assert_eq!((data.width, data.height, u32::from(data.bpp)), (300, 200, bpp));
    let Event::ClientInfo(info) = rx.recv().unwrap() else { panic!() };
    assert_eq!(rdpsrv::wire::text(&info.user), "galatest");
    let Event::Capabilities(caps) = rx.recv().unwrap() else { panic!() };
    assert!(caps.fastpath_output);
    // IronRDP takes compressed bitmaps without TS_CD_HEADER.
    assert!(caps.compression && caps.no_compression_header, "{caps:?}");
    assert_eq!(rx.recv().unwrap(), Event::Active);
    // The whole desktop arrives, as sent (the last tile is the
    // bottom-right corner).
    let want = desktop(300, 200);
    assert!(
        client
            .wait(Duration::from_secs(10), |c| same_at(
                bpp,
                c.pixel(299, 199),
                want[199 * 300 + 299]
            ))
            .unwrap()
    );
    for (i, (&got, &want)) in client.pixels().iter().zip(&want).enumerate() {
        assert!(
            same_at(bpp, got, want),
            "{bpp} bpp: ({}, {}): {got:06x}, not {want:06x}",
            i % 300,
            i / 300
        );
    }
    assert!(same_at(bpp, client.pixel(120, 60), 0xff_0000));
    // A click, as the server reads it.
    client.click(120, 60).unwrap();
    let mut seen = Vec::new();
    while seen.len() < 3 {
        let Event::Input(events) = rx.recv_timeout(Duration::from_secs(10)).unwrap() else {
            continue;
        };
        seen.extend(events);
    }
    assert_eq!(
        seen,
        [
            Input::Pointer { x: 120, y: 60, button: None },
            Input::Pointer { x: 120, y: 60, button: Some((Button::Left, true)) },
            Input::Pointer { x: 120, y: 60, button: Some((Button::Left, false)) },
        ]
    );
    client.key(0x1e).unwrap();
    let mut keys = Vec::new();
    while keys.len() < 2 {
        if let Event::Input(events) = rx.recv_timeout(Duration::from_secs(10)).unwrap() {
            keys.extend(events);
        }
    }
    assert_eq!(
        keys,
        [
            Input::Key { scan: 0x1e, extended: false, down: true },
            Input::Key { scan: 0x1e, extended: false, down: false },
        ]
    );
    // A disconnect ends the server's connection.
    client.disconnect().unwrap();
    loop {
        match rx.recv_timeout(Duration::from_secs(10)).unwrap() {
            Event::Disconnected(_) => break,
            _ => continue,
        }
    }
    let sent = server.join().unwrap();
    // Planar codes the gradient as its differences, and at 16 bits its
    // steps become runs: under a third. At 24 bits interleaved RLE has
    // runs in the red block alone (each pixel of a gradient along both
    // axes differs from its neighbours and the one above).
    assert!(sent.compressed, "{bpp} bpp: {sent:?}");
    if bpp == 24 {
        assert!(sent.sent < sent.raw, "{sent:?}");
    } else {
        assert!(sent.sent * 3 < sent.raw, "{bpp} bpp: {sent:?}");
    }
}

#[test]
fn ironrdp_connects_sees_the_desktop_and_sends_input() {
    connects_sees_the_desktop_and_sends_input(32);
}

#[test]
fn ironrdp_decodes_interleaved_rle_at_24_bits() {
    connects_sees_the_desktop_and_sends_input(24);
}

#[test]
fn ironrdp_decodes_interleaved_rle_at_16_bits() {
    connects_sees_the_desktop_and_sends_input(16);
}

#[test]
fn a_client_without_credssp_is_refused() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let server = thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        let mut buf = Vec::new();
        let cr = read_pdu(&mut s, &mut buf).unwrap();
        let req = x224::parse_connection_request(&cr).unwrap();
        let x224::Decision::Refuse(code) = x224::decide(req.requested, true) else { panic!() };
        s.write_all(&x224::connection_failure(code)).unwrap();
        code
    });
    let options = rdp_client::Options {
        addr,
        user: "galatest".into(),
        password: String::new(),
        domain: None,
        width: 300,
        height: 200,
        credssp: false,
        spnego: false,
        insecure_test: false,
        bpp: None,
    };
    let error = rdp_client::Client::connect(&options).err().unwrap();
    assert_eq!(server.join().unwrap(), x224::HYBRID_REQUIRED_BY_SERVER);
    assert!(error.contains("negotiation"), "{error}");
}
