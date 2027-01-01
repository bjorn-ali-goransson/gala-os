//! What gala counts on from smoltcp's retransmission (its copy in
//! `vendor/smoltcp` is patched for it): two ends on a wire that takes some
//! time, loses what the test says, and has a clock of the test's own.

use alloc::vec::Vec;
use std::collections::VecDeque;
use std::vec;

use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{self, DeviceCapabilities, Medium};
use smoltcp::socket::tcp::{Socket, SocketBuffer, State};
use smoltcp::time::Instant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, Ipv4Address, Ipv4Packet, TcpPacket};

/// One way, in ms.
const DELAY: i64 = 10;
const MSS: usize = 1000;
const A: Ipv4Address = Ipv4Address::new(10, 0, 0, 1);
const B: Ipv4Address = Ipv4Address::new(10, 0, 0, 2);

#[derive(Default)]
struct Wire {
    /// What arrives, and when.
    inbox: VecDeque<(i64, Vec<u8>)>,
    outbox: Vec<Vec<u8>>,
}

struct Received(Vec<u8>);
struct Sending<'a>(&'a mut Vec<Vec<u8>>);

impl phy::RxToken for Received {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}

impl phy::TxToken for Sending<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut packet = vec![0; len];
        let done = f(&mut packet);
        self.0.push(packet);
        done
    }
}

impl phy::Device for Wire {
    type RxToken<'a> = Received;
    type TxToken<'a> = Sending<'a>;

    fn receive(&mut self, now: Instant) -> Option<(Received, Sending<'_>)> {
        let due = self.inbox.front().is_some_and(|p| p.0 <= now.total_millis());
        let (_, packet) = due.then(|| self.inbox.pop_front())??;
        Some((Received(packet), Sending(&mut self.outbox)))
    }

    fn transmit(&mut self, _: Instant) -> Option<Sending<'_>> {
        Some(Sending(&mut self.outbox))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut c = DeviceCapabilities::default();
        c.medium = Medium::Ip;
        c.max_transmission_unit = MSS + 40;
        c
    }
}

struct End {
    wire: Wire,
    interface: Interface,
    sockets: SocketSet<'static>,
    socket: SocketHandle,
    /// What came for it.
    came: Vec<u8>,
}

impl End {
    fn new(ip: Ipv4Address, window: usize) -> End {
        let mut wire = Wire::default();
        let config = Config::new(HardwareAddress::Ip);
        let mut interface = Interface::new(config, &mut wire, Instant::ZERO);
        interface.update_ip_addrs(|all| {
            all.push(IpCidr::new(IpAddress::Ipv4(ip), 24)).unwrap();
        });
        let buffer = |len| SocketBuffer::new(vec![0; len]);
        let mut socket = Socket::new(buffer(window), buffer(1 << 20));
        socket.set_ack_delay(None);
        socket.set_nagle_enabled(false);
        let mut sockets = SocketSet::new(Vec::new());
        let socket = sockets.add(socket);
        End { wire, interface, sockets, socket, came: Vec::new() }
    }

    fn socket(&mut self) -> &mut Socket<'static> {
        self.sockets.get_mut(self.socket)
    }

    fn state(&mut self) -> State {
        self.socket().state()
    }

    fn poll(&mut self, now: i64) {
        self.interface.poll(Instant::from_millis(now), &mut self.wire, &mut self.sockets);
        let End { sockets, came, socket, .. } = self;
        let socket = sockets.get_mut::<Socket>(*socket);
        while socket.can_recv() {
            socket.recv(|b| (b.len(), came.extend_from_slice(b))).unwrap();
        }
    }
}

/// `a` sends, `b` receives, whatever else they do.
struct Pair {
    a: End,
    b: End,
    now: i64,
    /// Which of the packets that `a` sends with data or a FIN from now on
    /// are lost, counted from 0.
    lose: Vec<usize>,
    sent: usize,
    /// Bytes `a` sent, however often.
    carried: usize,
}

impl Pair {
    fn new(window: usize) -> Pair {
        let (mut a, mut b) = (End::new(A, window), End::new(B, window));
        b.socket().listen(80).unwrap();
        let End { interface, sockets, socket, .. } = &mut a;
        let socket = sockets.get_mut::<Socket>(*socket);
        socket.connect(interface.context(), (IpAddress::Ipv4(B), 80), 5000).unwrap();
        let mut pair = Pair { a, b, now: 0, lose: Vec::new(), sent: 0, carried: 0 };
        pair.until("connected", |p| p.b.state() == State::Established);
        pair
    }

    fn step(&mut self) {
        self.now += 1;
        self.a.poll(self.now);
        self.b.poll(self.now);
        for packet in core::mem::take(&mut self.a.wire.outbox) {
            let ip = Ipv4Packet::new_checked(&packet[..]).unwrap();
            let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
            let len = tcp.payload().len();
            self.carried += len;
            let counts = len > 0 || tcp.fin();
            let lost = counts && self.lose.contains(&self.sent);
            self.sent += usize::from(counts);
            if !lost {
                self.b.wire.inbox.push_back((self.now + DELAY, packet));
            }
        }
        for packet in core::mem::take(&mut self.b.wire.outbox) {
            self.a.wire.inbox.push_back((self.now + DELAY, packet));
        }
    }

    /// Goes on until `so`: how long that took, in ms.
    fn until(&mut self, what: &str, mut so: impl FnMut(&mut Pair) -> bool) -> i64 {
        let start = self.now;
        while !so(self) {
            let (a, b) = (self.a.state(), self.b.state());
            let here = self.b.came.len();
            assert!(self.now < start + 60_000, "{what}: never ({a}, {b}, {here} bytes came)");
            self.step();
        }
        self.now - start
    }

    fn over(&mut self) -> bool {
        let over = |s| matches!(s, State::Closed | State::TimeWait);
        over(self.a.state()) && over(self.b.state())
    }
}

fn data(len: usize) -> Vec<u8> {
    (0..len as u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 24) as u8).collect()
}

/// Whichever packet is lost, and whichever end closes when, all arrives and
/// both ends are done with it.
#[test]
fn what_is_lost_while_closing_is_sent_again() {
    #[derive(Clone, Copy, Debug)]
    enum Close {
        /// `a` right after it wrote (FIN-WAIT-1).
        First,
        /// `b` before `a` wrote; `a` when all has come (CLOSE-WAIT).
        AfterB,
        /// `b` before `a` wrote; `a` right after (LAST-ACK).
        AfterBAtOnce,
        /// Both at the same time (CLOSING).
        Both,
    }
    let sent = data(8 * MSS);
    for close in [Close::First, Close::AfterB, Close::AfterBAtOnce, Close::Both] {
        // The eighth is the last data (with the FIN, or before it).
        for lose in [vec![0], vec![3], vec![6], vec![7], vec![8], vec![2, 5], vec![0, 8]] {
            let what = std::format!("{close:?}, lost {lose:?}");
            let mut p = Pair::new(64 << 10);
            if matches!(close, Close::AfterB | Close::AfterBAtOnce) {
                p.b.socket().close();
                p.until(&what, |p| p.a.state() == State::CloseWait);
            }
            p.lose = lose;
            p.a.socket().send_slice(&sent).unwrap();
            if !matches!(close, Close::AfterB) {
                p.a.socket().close();
            }
            if matches!(close, Close::Both) {
                p.b.socket().close();
            }
            p.until(&what, |p| p.b.came.len() == sent.len());
            assert_eq!(p.b.came, sent, "{what}");
            p.a.socket().close();
            if matches!(close, Close::First) {
                p.until(&what, |p| p.b.state() == State::CloseWait);
                p.b.socket().close();
            }
            p.until(&what, Pair::over);
        }
    }
}

/// While acknowledgements come, what is still under way is not taken for
/// lost: here the window is full all the time.
#[test]
fn nothing_is_sent_twice_that_was_not_lost() {
    for window in [4 * MSS, 16 * MSS, 64 << 10] {
        let mut p = Pair::new(window);
        let sent = data(1 << 20);
        assert_eq!(p.a.socket().send_slice(&sent).unwrap(), sent.len());
        p.until("all", |p| p.b.came.len() == sent.len());
        assert_eq!((p.carried, window), (sent.len(), window));
    }
}

/// A packet that is lost with others behind it is sent again when those have
/// told so, not when the timer has run out.
#[test]
fn others_that_arrive_tell_of_a_lost_one() {
    let mut p = Pair::new(64 << 10);
    let sent = data(200 * MSS);
    p.lose = vec![1];
    p.a.socket().send_slice(&sent).unwrap();
    let whole = p.until("all", |p| p.b.came.len() == sent.len());
    assert_eq!(p.b.came, sent);
    // The timer is at 700 ms while nothing has been measured. (Everything
    // behind the lost one is sent again with it, which is why this is not a
    // round trip more than without the loss.)
    assert!(whole < 700, "{whole} ms");
}
