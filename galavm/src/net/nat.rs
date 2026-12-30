//! The way out to the network: a router at 10.0.2.2 that is a part of
//! galavm, so that the machine is on the network without a driver or any
//! rights on the host's. What the guest sees is the network QEMU's user
//! mode gives it: itself at 10.0.2.15, DNS at 10.0.2.3, DHCP that says so.
//!
//! (10.0.2.0/24 unless another network is asked for.)
//!
//! The guest's TCP connections end here (`smoltcp` is the other end, for
//! whatever address the guest asked) and go on as connections of the
//! host's, made first: only when the host is connected is the guest's SYN
//! answered, so that a refusal is a refusal. Datagrams leave from a socket
//! of the host's per port of the guest's, whoever they go to, and only who
//! was written to can answer. DNS queries go to the host's own servers.
//!
//! A socket of the host's that waits does so on a thread of its own, which
//! hands what came to the one `Nat` runs on (`Event`) and wakes it.
//!
//! What the guest can reach is the internet; the host itself, at 10.0.2.2,
//! and the addresses of the networks around it only if asked (`Reach::Lan`):
//! whoever uses the guest's desktop need not be who the host belongs to.

use std::collections::{HashMap, VecDeque};
use std::io::{self, Read, Write};
use std::net::{
    IpAddr, Ipv4Addr, Shutdown, SocketAddr, SocketAddrV4, TcpListener, TcpStream, UdpSocket,
};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::{Duration, Instant};

use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{self, ChecksumCapabilities, DeviceCapabilities, Medium};
use smoltcp::socket::tcp;
use smoltcp::wire::{
    ArpPacket, ArpRepr, DhcpMessageType, DhcpPacket, DhcpRepr, EthernetAddress, EthernetFrame,
    EthernetProtocol, EthernetRepr, HardwareAddress, IpAddress, IpCidr, IpListenEndpoint,
    IpProtocol, Ipv4Packet, Ipv4Repr, TcpPacket, UdpPacket, UdpRepr,
};

use crate::output::say;

pub const GUEST_MAC: [u8; 6] = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];
const ROUTER_MAC: [u8; 6] = [0x52, 0x55, 10, 0, 2, 2];
/// The network's address, unless told otherwise.
pub const NETWORK: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 0);
const DNS_PORT: u16 = 53;
const PREFIX: u8 = 24;
const DHCP_SERVER: u16 = 67;
const DHCP_CLIENT: u16 = 68;
/// A lease's length in seconds.
const LEASE: u32 = 86_400;

/// The largest Ethernet frame, without its checksum.
pub const FRAME: usize = 1514;
/// The largest datagram that fits in one.
const DATAGRAM: usize = FRAME - 14 - 20 - 8;

/// A connection's buffers here: what the guest may send ahead of the host,
/// and the host ahead of the guest.
const TO_HOST: usize = 256 << 10;
const TO_GUEST: usize = 256 << 10;
/// The most that is read from a connection of the host's at a time.
const PIECE: usize = 64 << 10;

/// How long the host is given to connect: the guest gives up after about
/// as long.
const CONNECT: Duration = Duration::from_secs(21);
/// How long a port's datagrams are waited for after the last one, and an
/// answer to a DNS query.
const IDLE: Duration = Duration::from_secs(120);
const DNS_IDLE: Duration = Duration::from_secs(10);
/// How long the guest is given to acknowledge, before a connection is
/// taken to be dead.
const DEAD: smoltcp::time::Duration = smoltcp::time::Duration::from_secs(120);
/// How long what is left to write to the host is still written after the
/// guest's end is gone.
const REST: Duration = Duration::from_secs(60);
/// How often a thread that waits for datagrams looks whether it still
/// should.
const LOOK: Duration = Duration::from_secs(2);
/// How long the host's DNS servers are taken to stay the same.
const SERVERS: Duration = Duration::from_secs(5);
/// How many DNS queries are remembered, to know one that comes again.
const QUERIES: usize = 64;
/// The most others a port has to do with at a time.
const KNOWN: usize = 4096;
/// Frames that wait for the guest before more datagrams are dropped.
const BACKLOG: usize = 1024;
/// Failures that are told one by one.
const TOLD: u64 = 20;

/// What the guest can reach.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Reach {
    /// Public addresses alone.
    #[default]
    Internet,
    /// Every address, and the host's own services at 10.0.2.2.
    Lan,
}

/// The host's DNS servers just now.
pub type Servers = Box<dyn FnMut() -> Vec<SocketAddr> + Send>;

pub struct Options {
    /// The machine's network (a /24): its last byte is 0.
    pub network: Ipv4Addr,
    pub reach: Reach,
    /// Addresses of the guest's network that are one of the host's.
    pub maps: Vec<(SocketAddrV4, SocketAddr)>,
    /// Addresses of the host's whose connections and datagrams go to a
    /// port of the guest's.
    pub forwards: Vec<(SocketAddr, u16)>,
    pub servers: Servers,
}

/// Who is who on the guest's network.
#[derive(Clone, Copy)]
struct Addresses {
    router: Ipv4Addr,
    dns: Ipv4Addr,
    guest: Ipv4Addr,
}

impl Addresses {
    fn new(network: Ipv4Addr) -> Addresses {
        let [a, b, c, _] = network.octets();
        let host = |n| Ipv4Addr::new(a, b, c, n);
        Addresses { router: host(2), dns: host(3), guest: host(15) }
    }

    /// Whether `ip` is on it.
    fn has(&self, ip: Ipv4Addr) -> bool {
        ip.octets()[..3] == self.router.octets()[..3]
    }
}

/// What a thread of the host's sockets has to say of connection or port
/// `id`.
enum Event {
    Connected(TcpStream),
    /// The connection could not be made.
    Failed(io::Error),
    /// A connection from outside to this port of the guest's.
    Incoming(TcpStream, u16),
    Data(Vec<u8>),
    /// The other side will send no more.
    End,
    /// The connection broke.
    Broken,
    /// What waited to be sent has been, some of it.
    Sent,
    Datagram(SocketAddr, Vec<u8>),
}

/// An event, and what it is of.
type Told = (u64, Event);

/// Tells the thread `Nat` runs on that there is an event.
pub type Wake = Arc<dyn Fn() + Send + Sync>;

/// How a socket's threads reach `Nat`.
#[derive(Clone)]
struct Tell {
    id: u64,
    events: Sender<Told>,
    wake: Wake,
}

impl Tell {
    /// Whether anybody is there to hear it.
    fn tell(&self, event: Event) -> bool {
        let heard = self.events.send((self.id, event)).is_ok();
        (self.wake)();
        heard
    }
}

/// How many bytes are on their way between two threads, so that the one
/// that is ahead waits.
#[derive(Default)]
struct Gate {
    /// None: closed, nobody waits any more.
    bytes: Mutex<Option<usize>>,
    fewer: Condvar,
}

impl Gate {
    fn new() -> Arc<Gate> {
        Arc::new(Gate { bytes: Mutex::new(Some(0)), fewer: Condvar::new() })
    }

    /// Waits until there are at most `limit`. False: closed.
    fn wait(&self, limit: usize) -> bool {
        let mut bytes = self.bytes.lock().unwrap_or_else(PoisonError::into_inner);
        while bytes.is_some_and(|n| n > limit) {
            bytes = self.fewer.wait(bytes).unwrap_or_else(PoisonError::into_inner);
        }
        bytes.is_some()
    }

    fn change(&self, how: impl FnOnce(usize) -> Option<usize>) {
        let mut bytes = self.bytes.lock().unwrap_or_else(PoisonError::into_inner);
        *bytes = bytes.and_then(how);
        self.fewer.notify_all();
    }

    fn now(&self) -> usize {
        self.bytes.lock().unwrap_or_else(PoisonError::into_inner).unwrap_or(0)
    }
}

/// A connection's side at the host: a thread that writes and one that
/// reads.
struct Host {
    /// Both threads' as well: one handle, for a duplicate of a stream that
    /// `connect_timeout` made sometimes fails to end its side on Windows
    /// ("not connected").
    stream: Arc<TcpStream>,
    /// What to write; an empty piece: nothing after it.
    pieces: Sender<Vec<u8>>,
    writing: Arc<Gate>,
    reading: Arc<Gate>,
    /// Both sides ended it: what is left to write still is.
    done: bool,
}

impl Host {
    fn new(stream: TcpStream, tell: &Tell) -> io::Result<Host> {
        // The guest has its own say on what goes together.
        stream.set_nodelay(true)?;
        let stream = Arc::new(stream);
        let (pieces, to_write) = channel::<Vec<u8>>();
        let (writing, reading) = (Gate::new(), Gate::new());
        let (out, gate, told) = (stream.clone(), writing.clone(), tell.clone());
        std::thread::Builder::new().name("net write".into()).spawn(move || {
            for piece in to_write {
                let last = piece.is_empty();
                let done =
                    if last { out.shutdown(Shutdown::Write) } else { (&*out).write_all(&piece) };
                if done.is_err() {
                    told.tell(Event::Broken);
                }
                gate.change(|n| Some(n - piece.len()));
                if last || done.is_err() || !told.tell(Event::Sent) {
                    return;
                }
            }
        })?;
        let (from, gate, told) = (stream.clone(), reading.clone(), tell.clone());
        std::thread::Builder::new().name("net read".into()).spawn(move || {
            let mut buffer = vec![0; PIECE];
            while gate.wait(TO_GUEST) {
                let event = match (&*from).read(&mut buffer) {
                    Ok(0) => Event::End,
                    Ok(n) => {
                        gate.change(|all| Some(all + n));
                        Event::Data(buffer[..n].to_vec())
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(_) => Event::Broken,
                };
                let more = matches!(event, Event::Data(_));
                if !told.tell(event) || !more {
                    return;
                }
            }
        })?;
        Ok(Host { stream, pieces, writing, reading, done: false })
    }
}

impl Drop for Host {
    fn drop(&mut self) {
        // Ends the threads.
        self.reading.change(|_| None);
        let how = if self.done { Shutdown::Read } else { Shutdown::Both };
        let _ = self.stream.shutdown(how);
        let _ = self.stream.set_write_timeout(Some(REST));
    }
}

/// A connection of the guest's.
struct Connection {
    /// The guest's end, and the one it asked for.
    ends: (SocketAddrV4, SocketAddrV4),
    side: Side,
}

enum Side {
    /// The host is connecting; the guest's SYN waits.
    Connecting(Vec<u8>),
    Open(Open),
}

struct Open {
    host: Host,
    socket: SocketHandle,
    /// Read from the host, the first from this byte on.
    waiting: VecDeque<Vec<u8>>,
    at: usize,
    /// The host has no more to give, the guest has no more to send.
    host_ended: bool,
    guest_ended: bool,
}

/// What a socket for datagrams is for.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Kind {
    /// What the guest sends from a port, wherever to.
    Out,
    /// To the DNS address: queries, for those of the host's servers that
    /// have an IPv6 address, or for the others.
    Dns { v6: bool },
    /// What comes to an address of the host's, and the answers to it.
    In,
}

/// The host's socket for a port of the guest's.
struct Port {
    guest: u16,
    kind: Kind,
    socket: Arc<UdpSocket>,
    /// Who was written to, and so may answer, and when last. (`Kind::In`:
    /// who wrote, and so may be answered.)
    known: HashMap<SocketAddr, Instant>,
    used: Instant,
    open: Arc<AtomicBool>,
}

impl Port {
    /// Something went to `who`, or came from there.
    fn with(&mut self, who: SocketAddr) {
        self.used = Instant::now();
        if self.known.len() >= KNOWN {
            self.known.retain(|_, at| at.elapsed() < IDLE);
        }
        if self.known.len() < KNOWN || self.known.contains_key(&who) {
            self.known.insert(who, self.used);
        }
    }

    fn over(&self) -> bool {
        match self.kind {
            Kind::Out => self.used.elapsed() > IDLE,
            Kind::Dns { .. } => self.used.elapsed() > DNS_IDLE,
            Kind::In => false,
        }
    }
}

impl Drop for Port {
    fn drop(&mut self) {
        self.open.store(false, Ordering::Relaxed);
    }
}

/// What has gone through, for the end of the run.
#[derive(Default)]
struct Counts {
    connections: u64,
    failed: u64,
    incoming: u64,
    refused: u64,
    ports: u64,
    bytes_out: u64,
    bytes_in: u64,
    dropped: u64,
}

pub struct Nat {
    options: Options,
    here: Addresses,
    link: Link,
    interface: Interface,
    sockets: SocketSet<'static>,
    started: Instant,
    tellers: Sender<Told>,
    events: Receiver<Told>,
    wake: Wake,
    /// Where connections and datagrams from outside come in.
    pub listening: Vec<SocketAddr>,
    connections: HashMap<u64, Connection>,
    by_ends: HashMap<(SocketAddrV4, SocketAddrV4), u64>,
    ports: HashMap<u64, Port>,
    by_port: HashMap<(u16, Kind), u64>,
    last_id: u64,
    servers: (Option<Instant>, Vec<SocketAddr>),
    /// The last DNS queries, by the guest's port, and how often each came:
    /// the guest repeats one that is not answered, which then goes to the
    /// next server.
    queries: VecDeque<(u16, Vec<u8>, usize)>,
    counts: Counts,
}

/// The cable between `smoltcp`'s end and the guest.
struct Link {
    from_guest: VecDeque<Vec<u8>>,
    to_guest: VecDeque<Vec<u8>>,
    /// How many frames the guest has room for.
    room: usize,
}

struct Received(Vec<u8>);
struct Send_<'a>(&'a mut VecDeque<Vec<u8>>);

impl phy::RxToken for Received {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}

impl phy::TxToken for Send_<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut frame = vec![0; len];
        let done = f(&mut frame);
        self.0.push_back(frame);
        done
    }
}

impl phy::Device for Link {
    type RxToken<'a> = Received;
    type TxToken<'a> = Send_<'a>;

    fn receive(&mut self, _: smoltcp::time::Instant) -> Option<(Received, Send_<'_>)> {
        // An answer to it goes out whether there is room or not: it waits.
        Some((Received(self.from_guest.pop_front()?), Send_(&mut self.to_guest)))
    }

    fn transmit(&mut self, _: smoltcp::time::Instant) -> Option<Send_<'_>> {
        (self.to_guest.len() < self.room).then_some(Send_(&mut self.to_guest))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut c = DeviceCapabilities::default();
        c.medium = Medium::Ethernet;
        c.max_transmission_unit = FRAME;
        c
    }
}

/// Whether `ip` is an address of the internet's: none of a home's or an
/// office's network, of this computer, or of no single one (IANA's
/// registry of special-purpose addresses, RFC 6890).
fn public(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !(matches!(a, 0 | 10 | 127 | 224..=255)
        || matches!((a, b), (100, 64..=127) | (169, 254) | (172, 16..=31) | (192, 168))
        || matches!(
            (a, b, c),
            (192, 0, 0 | 2) | (198, 18 | 19, _) | (198, 51, 100) | (203, 0, 113)
        ))
}

impl Nat {
    pub fn new(options: Options, wake: Wake) -> Nat {
        let started = Instant::now();
        let here = Addresses::new(options.network);
        let mut link = Link { from_guest: VecDeque::new(), to_guest: VecDeque::new(), room: 0 };
        let mut config = Config::new(HardwareAddress::Ethernet(EthernetAddress(ROUTER_MAC)));
        // Where its sequence numbers start: another place each time.
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
        config.random_seed = now.map_or(1, |d| d.as_nanos() as u64);
        let zero = smoltcp::time::Instant::ZERO;
        let mut interface = Interface::new(config, &mut link, zero);
        interface.update_ip_addrs(|all| {
            for ip in [here.router, here.dns] {
                let _ = all.push(IpCidr::new(IpAddress::Ipv4(ip), PREFIX));
            }
        });
        // It is whoever the guest connects to.
        interface.set_any_ip(true);
        let _ = interface.routes_mut().add_default_ipv4_route(here.router);
        let (tellers, events) = channel();
        let mut nat = Nat {
            options,
            here,
            link,
            interface,
            sockets: SocketSet::new(Vec::new()),
            started,
            tellers,
            events,
            wake,
            listening: Vec::new(),
            connections: HashMap::new(),
            by_ends: HashMap::new(),
            ports: HashMap::new(),
            by_port: HashMap::new(),
            last_id: 0,
            servers: (None, Vec::new()),
            queries: VecDeque::new(),
            counts: Counts::default(),
        };
        for (at, port) in nat.options.forwards.clone() {
            if let Err(e) = nat.listen(at, port) {
                say(format_args!("galavm: net: cannot listen at {at}: {e}"));
            }
        }
        nat
    }

    /// Takes the connections and the datagrams to `at`, for the guest's
    /// `port`.
    fn listen(&mut self, at: SocketAddr, port: u16) -> io::Result<()> {
        let (listener, datagrams) = both_at(at)?;
        let at = listener.local_addr()?;
        self.port(port, Kind::In, datagrams)?;
        say(format_args!("galavm: net: {at} is the machine's port {port}"));
        self.listening.push(at);
        let tell = self.tell(0);
        std::thread::Builder::new().name("net listen".into()).spawn(move || {
            for stream in listener.incoming().flatten() {
                if !tell.tell(Event::Incoming(stream, port)) {
                    return;
                }
            }
        })?;
        Ok(())
    }

    fn tell(&self, id: u64) -> Tell {
        Tell { id, events: self.tellers.clone(), wake: self.wake.clone() }
    }

    fn now(&self) -> smoltcp::time::Instant {
        smoltcp::time::Instant::from_micros(self.started.elapsed().as_micros() as i64)
    }

    fn new_id(&mut self) -> u64 {
        self.last_id += 1;
        self.last_id
    }

    /// Where the guest's `to` is for the host, if it may go there.
    fn reach(&mut self, to: SocketAddrV4) -> Option<SocketAddr> {
        let lan = self.options.reach == Reach::Lan;
        if let Some(&(_, at)) = self.options.maps.iter().find(|m| m.0 == to) {
            return Some(at);
        }
        match *to.ip() {
            ip if ip == self.here.dns && to.port() == DNS_PORT => self.servers().first().copied(),
            ip if ip == self.here.router && lan => Some((Ipv4Addr::LOCALHOST, to.port()).into()),
            ip if self.here.has(ip) => None,
            ip if public(ip) => Some(to.into()),
            // Loopback, broadcast and multicast are of no use there.
            ip if lan && !matches!(ip.octets()[0], 0 | 127 | 224..=255) => Some(to.into()),
            _ => None,
        }
    }

    /// The host's DNS servers.
    fn servers(&mut self) -> &[SocketAddr] {
        if self.servers.0.is_none_or(|at| at.elapsed() > SERVERS) {
            let now = (self.options.servers)();
            if now != self.servers.1 || self.servers.0.is_none() {
                let names: Vec<_> = now.iter().map(|s| s.ip().to_string()).collect();
                let names = if names.is_empty() { "none".into() } else { names.join(", ") };
                say(format_args!("galavm: net: this computer's DNS servers: {names}"));
            }
            self.servers = (Some(Instant::now()), now);
        }
        &self.servers.1
    }

    /// Says why the guest does not get somewhere, the first times.
    fn note(&mut self, what: std::fmt::Arguments) {
        self.counts.refused += 1;
        if self.counts.refused <= TOLD {
            say(format_args!("galavm: net: {what}"));
        }
    }

    /// Takes a frame the guest sent.
    pub fn from_guest(&mut self, frame: Vec<u8>) {
        let Ok(ethernet) = EthernetFrame::new_checked(&frame[..]) else { return };
        match ethernet.ethertype() {
            EthernetProtocol::Arp => {
                // `smoltcp` answers for every address: for the ones that
                // somebody has. (Nobody else is on this network.)
                let asked = ArpPacket::new_checked(ethernet.payload());
                let arp = asked.ok().and_then(|p| ArpRepr::parse(&p).ok());
                let Some(ArpRepr::EthernetIpv4 { target_protocol_addr: ip, .. }) = arp else {
                    return;
                };
                let maps = self.options.maps.iter().map(|m| *m.0.ip());
                if maps.chain([self.here.router, self.here.dns]).any(|a| a == ip) {
                    self.link.from_guest.push_back(frame);
                }
            }
            EthernetProtocol::Ipv4 => {
                let Ok(ip) = Ipv4Packet::new_checked(ethernet.payload()) else { return };
                let (from, to) = (ip.src_addr(), ip.dst_addr());
                match ip.next_header() {
                    IpProtocol::Tcp => {
                        let Ok(tcp) = TcpPacket::new_checked(ip.payload()) else { return };
                        let from = SocketAddrV4::new(from, tcp.src_port());
                        let to = SocketAddrV4::new(to, tcp.dst_port());
                        let (syn, reset) = (tcp.syn() && !tcp.ack(), tcp.rst());
                        self.tcp((from, to), syn, reset, frame);
                    }
                    IpProtocol::Udp => {
                        let Ok(udp) = UdpPacket::new_checked(ip.payload()) else { return };
                        let to = SocketAddrV4::new(to, udp.dst_port());
                        let (port, data) = (udp.src_port(), udp.payload().to_vec());
                        if to.port() == DHCP_SERVER {
                            self.dhcp(&data);
                        } else {
                            self.datagram(port, to, data);
                        }
                    }
                    // An echo: for the router itself alone. Another's
                    // answer would be a lie.
                    IpProtocol::Icmp if [self.here.router, self.here.dns].contains(&to) => {
                        self.link.from_guest.push_back(frame);
                    }
                    _ => {}
                }
            }
            _ => {}
        }
    }

    /// A segment of the connection between `ends`.
    fn tcp(&mut self, ends: (SocketAddrV4, SocketAddrV4), syn: bool, reset: bool, frame: Vec<u8>) {
        if let Some(&id) = self.by_ends.get(&ends) {
            match &self.connections[&id].side {
                // Its SYN again: it waits already.
                Side::Connecting(_) if !reset => return,
                Side::Connecting(_) => return self.forget(id),
                // The port is used again: the old connection is over for
                // the guest.
                Side::Open(open)
                    if syn && !matches!(self.state(open.socket), tcp::State::SynReceived) =>
                {
                    self.forget(id);
                }
                Side::Open(_) => return self.link.from_guest.push_back(frame),
            }
        }
        // Not the start of one: `smoltcp` refuses it.
        if !syn {
            return self.link.from_guest.push_back(frame);
        }
        let Some(at) = self.reach(ends.1) else {
            self.note(format_args!("the guest may not connect to {}", ends.1));
            return self.link.from_guest.push_back(frame);
        };
        let id = self.new_id();
        let tell = self.tell(id);
        let connect = move || {
            tell.tell(match TcpStream::connect_timeout(&at, CONNECT) {
                Ok(stream) => Event::Connected(stream),
                Err(e) => Event::Failed(e),
            });
        };
        if std::thread::Builder::new().name("net connect".into()).spawn(connect).is_ok() {
            self.counts.connections += 1;
            self.connections.insert(id, Connection { ends, side: Side::Connecting(frame) });
            self.by_ends.insert(ends, id);
        }
    }

    fn state(&self, socket: SocketHandle) -> tcp::State {
        self.sockets.get::<tcp::Socket>(socket).state()
    }

    /// Drops connection `id`, whatever it was doing.
    fn forget(&mut self, id: u64) {
        let Some(c) = self.connections.remove(&id) else { return };
        self.by_ends.remove(&c.ends);
        if let Side::Open(open) = c.side {
            self.sockets.remove(open.socket);
        }
    }

    fn socket() -> tcp::Socket<'static> {
        let buffer = |len| tcp::SocketBuffer::new(vec![0; len]);
        let mut socket = tcp::Socket::new(buffer(TO_HOST), buffer(TO_GUEST));
        // The guest is a memory copy away: it hears at once.
        socket.set_nagle_enabled(false);
        socket.set_ack_delay(None);
        socket.set_timeout(Some(DEAD));
        socket
    }

    /// The host is connected (or a connection came to it): the guest's end.
    fn open(&mut self, id: u64, stream: TcpStream) {
        let Some(c) = self.connections.get_mut(&id) else { return };
        let Side::Connecting(syn) = &mut c.side else { return };
        let syn = std::mem::take(syn);
        let ends = c.ends;
        let host = match Host::new(stream, &self.tell(id)) {
            Ok(host) => host,
            Err(e) => return self.failed(id, syn, &e),
        };
        let mut socket = Nat::socket();
        if syn.is_empty() {
            // From outside: the guest is asked.
            let from = (IpAddress::Ipv4(*ends.1.ip()), ends.1.port());
            let to = (IpAddress::Ipv4(*ends.0.ip()), ends.0.port());
            if socket.connect(self.interface.context(), to, from).is_err() {
                return self.forget(id);
            }
        } else {
            let (ip, port) = (ends.1.ip(), ends.1.port());
            let _ = socket.listen(IpListenEndpoint { addr: Some((*ip).into()), port });
        }
        let socket = self.sockets.add(socket);
        if !syn.is_empty() {
            // The SYN alone, for this socket and no other that may listen
            // at the same address.
            let others = std::mem::replace(&mut self.link.from_guest, VecDeque::from([syn]));
            let now = self.now();
            self.interface.poll_ingress_single(now, &mut self.link, &mut self.sockets);
            self.link.from_guest = others;
        }
        let (waiting, at) = (VecDeque::new(), 0);
        let open = Open { host, socket, waiting, at, host_ended: false, guest_ended: false };
        if let Some(c) = self.connections.get_mut(&id) {
            c.side = Side::Open(open);
        }
    }

    /// The host could not connect: the guest hears the same.
    fn failed(&mut self, id: u64, syn: Vec<u8>, e: &io::Error) {
        let Some(c) = self.connections.get(&id) else { return };
        let to = c.ends.1;
        self.counts.failed += 1;
        if self.counts.failed <= TOLD {
            say(format_args!("galavm: net: no connection to {to}: {e}"));
        }
        self.forget(id);
        // Nobody listens, so `smoltcp` refuses the SYN. One that nobody
        // answered is not answered here either.
        if e.kind() != io::ErrorKind::TimedOut && !syn.is_empty() {
            self.link.from_guest.push_back(syn);
        }
    }

    /// A connection from outside to the guest's `port`.
    fn incoming(&mut self, stream: TcpStream, port: u16) {
        let id = self.new_id();
        // The port it comes from, for the guest: any that is not in use.
        let guest = SocketAddrV4::new(self.here.guest, port);
        let free = (0..u64::from(u16::MAX - 49152)).find_map(|n| {
            let from = 49152 + ((id + n) % u64::from(u16::MAX - 49152)) as u16;
            let ends = (guest, SocketAddrV4::new(self.here.router, from));
            (!self.by_ends.contains_key(&ends)).then_some(ends)
        });
        let Some(ends) = free else { return };
        self.counts.incoming += 1;
        self.connections.insert(id, Connection { ends, side: Side::Connecting(Vec::new()) });
        self.by_ends.insert(ends, id);
        self.open(id, stream);
    }

    /// A datagram from the guest's `port`.
    fn datagram(&mut self, port: u16, to: SocketAddrV4, data: Vec<u8>) {
        // An answer to one that came from outside.
        if *to.ip() == self.here.router
            && let Some(p) = self.by_port.get(&(port, Kind::In)).and_then(|id| self.ports.get(id))
            && let Some(who) = p.known.keys().find(|w| w.port() == to.port())
        {
            self.counts.bytes_out += data.len() as u64;
            let _ = p.socket.send_to(&data, who);
            return;
        }
        let dns = *to.ip() == self.here.dns && to.port() == DNS_PORT;
        // To everybody around: nobody is.
        let several =
            |ip: &Ipv4Addr| ip.is_broadcast() || ip.is_multicast() || ip.octets()[3] == 255;
        if !dns && several(to.ip()) {
            return;
        }
        let Some(mut at) = self.reach(to) else {
            return self.note(format_args!("the guest may not send to {to}"));
        };
        if dns {
            at = self.server_for(port, &data).unwrap_or(at);
        }
        let kind = if dns { Kind::Dns { v6: at.is_ipv6() } } else { Kind::Out };
        let any: SocketAddr = if at.is_ipv6() {
            (std::net::Ipv6Addr::UNSPECIFIED, 0).into()
        } else {
            (Ipv4Addr::UNSPECIFIED, 0).into()
        };
        let known = self.by_port.get(&(port, kind)).copied();
        let made = known.map_or_else(|| self.port(port, kind, UdpSocket::bind(any)?), Ok);
        let id = match made {
            Ok(id) => id,
            Err(e) => return self.note(format_args!("no socket for datagrams to {to}: {e}")),
        };
        let Some(p) = self.ports.get_mut(&id) else { return };
        p.with(at);
        self.counts.bytes_out += data.len() as u64;
        // Lost, as datagrams are, if the host cannot send it.
        let _ = p.socket.send_to(&data, at);
    }

    /// Which of the host's DNS servers the query `data` from the guest's
    /// `port` goes to.
    fn server_for(&mut self, port: u16, data: &[u8]) -> Option<SocketAddr> {
        let before = self.queries.iter().position(|(p, d, _)| *p == port && d == data);
        let (_, query, times) = before
            .and_then(|i| self.queries.remove(i))
            .map_or((port, data.to_vec(), 0), |(p, d, n)| (p, d, n + 1));
        self.queries.push_back((port, query, times));
        if self.queries.len() > QUERIES {
            self.queries.pop_front();
        }
        let servers = self.servers();
        servers.get(times % servers.len().max(1)).copied()
    }

    /// `socket` for the guest's port `guest`.
    fn port(&mut self, guest: u16, kind: Kind, socket: UdpSocket) -> io::Result<u64> {
        let socket = Arc::new(socket);
        socket.set_read_timeout(Some(LOOK))?;
        let id = self.new_id();
        let open = Arc::new(AtomicBool::new(true));
        let (from, tell, wanted) = (socket.clone(), self.tell(id), open.clone());
        std::thread::Builder::new().name("net datagrams".into()).spawn(move || {
            let mut buffer = vec![0; 1 << 16];
            while wanted.load(Ordering::Relaxed) {
                // An error is a time without any, or that nobody was there
                // for one that was sent (Windows says so here).
                let Ok((n, who)) = from.recv_from(&mut buffer) else { continue };
                if !tell.tell(Event::Datagram(who, buffer[..n].to_vec())) {
                    return;
                }
            }
        })?;
        let used = Instant::now();
        let port = Port { guest, kind, socket, known: HashMap::new(), used, open };
        self.counts.ports += 1;
        self.ports.insert(id, port);
        self.by_port.insert((guest, kind), id);
        Ok(id)
    }

    /// A datagram for port `id` from the host's `who`.
    fn answered(&mut self, id: u64, who: SocketAddr, data: &[u8]) {
        let Some(p) = self.ports.get_mut(&id) else { return };
        if p.kind != Kind::In && !p.known.contains_key(&who) {
            return;
        }
        p.with(who);
        // Who that is for the guest.
        let map = self.options.maps.iter().find(|m| m.1 == who);
        let from = match (p.kind, map, who.ip()) {
            (Kind::Dns { .. }, ..) => SocketAddrV4::new(self.here.dns, DNS_PORT),
            (Kind::In, ..) => SocketAddrV4::new(self.here.router, who.port()),
            (_, Some(map), _) => map.0,
            (.., IpAddr::V4(ip)) if ip.is_loopback() => {
                SocketAddrV4::new(self.here.router, who.port())
            }
            (.., IpAddr::V4(ip)) => SocketAddrV4::new(ip, who.port()),
            (.., IpAddr::V6(_)) => return,
        };
        if data.len() > DATAGRAM || self.link.to_guest.len() > BACKLOG {
            self.counts.dropped += 1;
            return;
        }
        self.counts.bytes_in += data.len() as u64;
        let to = SocketAddrV4::new(self.here.guest, p.guest);
        self.link.to_guest.push_back(udp(from, to, GUEST_MAC, data));
    }

    /// Answers a DHCP message: the guest's address, and who is around.
    fn dhcp(&mut self, message: &[u8]) {
        let Ok(packet) = DhcpPacket::new_checked(message) else { return };
        let Ok(asked) = DhcpRepr::parse(&packet) else { return };
        let Addresses { router, dns, guest } = self.here;
        let message_type = match asked.message_type {
            DhcpMessageType::Discover => DhcpMessageType::Offer,
            // For another address than its own: no.
            DhcpMessageType::Request
                if asked.requested_ip.is_some_and(|ip| ip != guest)
                    || !asked.client_ip.is_unspecified() && asked.client_ip != guest =>
            {
                DhcpMessageType::Nak
            }
            DhcpMessageType::Request | DhcpMessageType::Inform => DhcpMessageType::Ack,
            _ => return,
        };
        let yes = message_type != DhcpMessageType::Nak;
        let some = |ip: Ipv4Addr| yes.then_some(ip);
        let mut answer = DhcpRepr {
            message_type,
            server_ip: Ipv4Addr::UNSPECIFIED,
            your_ip: some(guest).unwrap_or(Ipv4Addr::UNSPECIFIED),
            router: some(router),
            subnet_mask: some(Ipv4Addr::new(255, 255, 255, 0)),
            server_identifier: Some(router),
            requested_ip: None,
            client_identifier: None,
            parameter_request_list: None,
            dns_servers: yes.then(Default::default),
            max_size: None,
            lease_duration: yes.then_some(LEASE),
            renew_duration: None,
            rebind_duration: None,
            additional_options: &[],
            ..asked
        };
        if let Some(servers) = &mut answer.dns_servers {
            let _ = servers.push(dns);
        }
        let mut data = vec![0; answer.buffer_len()];
        if answer.emit(&mut DhcpPacket::new_unchecked(&mut data[..])).is_err() {
            return;
        }
        // To everybody: the guest has no address yet.
        let (from, to) = (
            SocketAddrV4::new(router, DHCP_SERVER),
            SocketAddrV4::new(Ipv4Addr::BROADCAST, DHCP_CLIENT),
        );
        self.link.to_guest.push_back(udp(from, to, [0xff; 6], &data));
    }

    /// Does what has come up, for a guest that has room for `room` frames:
    /// whether there was anything.
    pub fn poll(&mut self, room: usize) -> bool {
        let mut busy = !self.link.from_guest.is_empty();
        while let Ok((id, event)) = self.events.try_recv() {
            busy = true;
            self.event(id, event);
        }
        self.link.room = room;
        self.pump();
        let (now, before) = (self.now(), self.link.to_guest.len());
        self.interface.poll(now, &mut self.link, &mut self.sockets);
        // What came in just now.
        self.pump();
        busy | (self.link.to_guest.len() != before)
    }

    fn event(&mut self, id: u64, event: Event) {
        match event {
            Event::Incoming(stream, port) => return self.incoming(stream, port),
            Event::Datagram(who, data) => return self.answered(id, who, &data),
            Event::Connected(stream) => return self.open(id, stream),
            Event::Failed(e) => {
                let c = self.connections.get_mut(&id);
                if let Some(Side::Connecting(syn)) = c.map(|c| &mut c.side) {
                    let syn = std::mem::take(syn);
                    self.failed(id, syn, &e);
                }
                return;
            }
            _ => {}
        }
        let Some(Side::Open(open)) = self.connections.get_mut(&id).map(|c| &mut c.side) else {
            return;
        };
        match event {
            Event::Data(data) => {
                self.counts.bytes_in += data.len() as u64;
                open.waiting.push_back(data);
            }
            Event::End => open.host_ended = true,
            Event::Broken => self.sockets.get_mut::<tcp::Socket>(open.socket).abort(),
            _ => {}
        }
    }

    /// Moves what can be moved between the guest's connections and the
    /// host's, and forgets those that are over.
    fn pump(&mut self) {
        let mut over = Vec::new();
        for (&id, c) in &mut self.connections {
            let Side::Open(open) = &mut c.side else { continue };
            let socket = self.sockets.get_mut::<tcp::Socket>(open.socket);
            while let Some(first) = open.waiting.front().filter(|_| socket.can_send()) {
                let n = socket.send_slice(&first[open.at..]).unwrap_or(0);
                open.host.reading.change(|all| Some(all - n));
                open.at += n;
                if open.at == first.len() {
                    open.waiting.pop_front();
                    open.at = 0;
                }
            }
            if open.host_ended && open.waiting.is_empty() && socket.may_send() {
                socket.close();
            }
            while socket.can_recv() && open.host.writing.now() < TO_HOST {
                let Ok(piece) = socket.recv(|data| (data.len(), data.to_vec())) else { break };
                self.counts.bytes_out += piece.len() as u64;
                open.host.writing.change(|all| Some(all + piece.len()));
                // Its thread is gone when the connection broke, which it
                // then said.
                let _ = open.host.pieces.send(piece);
            }
            use tcp::State::{CloseWait, Closed, Closing, LastAck, TimeWait};
            let state = socket.state();
            let ended = matches!(state, CloseWait | Closing | LastAck | TimeWait);
            if ended && !socket.can_recv() && !std::mem::replace(&mut open.guest_ended, true) {
                let _ = open.host.pieces.send(Vec::new());
            }
            // Closed, and its reset sent if that is how.
            if state == Closed && socket.remote_endpoint().is_none() {
                open.host.done = open.host_ended && open.guest_ended;
                over.push(id);
            }
        }
        over.into_iter().for_each(|id| self.forget(id));
        let old: Vec<u64> = self.ports.iter().filter(|p| p.1.over()).map(|p| *p.0).collect();
        for id in old {
            if let Some(p) = self.ports.remove(&id) {
                self.by_port.remove(&(p.guest, p.kind));
            }
        }
    }

    /// The next frame for the guest.
    pub fn to_guest(&mut self) -> Option<Vec<u8>> {
        self.link.to_guest.pop_front()
    }

    /// Whether frames for the guest wait for room.
    pub fn stuck(&self) -> bool {
        !self.link.to_guest.is_empty()
    }

    /// When there is something to do even if nothing happens.
    pub fn due(&mut self) -> Duration {
        let now = self.now();
        let due = self.interface.poll_delay(now, &self.sockets);
        due.map_or(LOOK, |d| Duration::from_micros(d.total_micros()).min(LOOK))
    }

    /// What went through, in a line.
    pub fn report(&self) -> String {
        let c = &self.counts;
        format!(
            "{} connections out ({} failed), {} in, datagrams from {} ports; {} KiB sent, {} KiB \
             received; {} not let through, {} datagrams dropped",
            c.connections,
            c.failed,
            c.incoming,
            c.ports,
            c.bytes_out >> 10,
            c.bytes_in >> 10,
            c.refused,
            c.dropped
        )
    }
}

/// Listeners for connections and for datagrams at `at`; with port 0, at one
/// that is free for both. (Windows keeps hundreds in a row for others, not the
/// same ones for each: `netsh interface ipv4 show excludedportrange`.)
fn both_at(at: SocketAddr) -> io::Result<(TcpListener, UdpSocket)> {
    let mut tries = if at.port() == 0 { 1000 } else { 1 };
    loop {
        let listener = TcpListener::bind(at)?;
        match UdpSocket::bind(listener.local_addr()?) {
            Ok(datagrams) => return Ok((listener, datagrams)),
            Err(e) if tries == 1 => return Err(e),
            Err(_) => tries -= 1,
        }
    }
}

/// The frame of a datagram.
fn udp(from: SocketAddrV4, to: SocketAddrV4, mac: [u8; 6], data: &[u8]) -> Vec<u8> {
    let checksums = ChecksumCapabilities::default();
    let udp = UdpRepr { src_port: from.port(), dst_port: to.port() };
    let ip = Ipv4Repr {
        src_addr: *from.ip(),
        dst_addr: *to.ip(),
        next_header: IpProtocol::Udp,
        payload_len: udp.header_len() + data.len(),
        hop_limit: 64,
    };
    let ethernet = EthernetRepr {
        src_addr: EthernetAddress(ROUTER_MAC),
        dst_addr: EthernetAddress(mac),
        ethertype: EthernetProtocol::Ipv4,
    };
    let mut frame = vec![0; ethernet.buffer_len() + ip.buffer_len() + ip.payload_len];
    ethernet.emit(&mut EthernetFrame::new_unchecked(&mut frame[..]));
    let rest = &mut frame[ethernet.buffer_len()..];
    ip.emit(&mut Ipv4Packet::new_unchecked(&mut rest[..]), &checksums);
    udp.emit(
        &mut UdpPacket::new_unchecked(&mut rest[ip.buffer_len()..]),
        &(*from.ip()).into(),
        &(*to.ip()).into(),
        data.len(),
        |payload| payload.copy_from_slice(data),
        &checksums,
    );
    frame
}

#[cfg(test)]
mod tests {
    use super::*;

    const GUEST: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 15);
    const ROUTER: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 2);
    const DNS: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 3);

    /// A guest: a stack of its own at the other end of the cable, which
    /// loses every n-th frame if asked.
    struct Guest {
        nat: Nat,
        link: Link,
        interface: Interface,
        sockets: SocketSet<'static>,
        lose: Option<u64>,
        frames: u64,
        /// Bytes of connections that came from the router, however often.
        carried: usize,
    }

    fn options(reach: Reach) -> Options {
        let (maps, forwards) = (Vec::new(), Vec::new());
        Options { network: NETWORK, reach, maps, forwards, servers: Box::new(Vec::new) }
    }

    impl Guest {
        fn new(options: Options) -> Guest {
            let nat = Nat::new(options, Arc::new(|| {}));
            let mut link =
                Link { from_guest: VecDeque::new(), to_guest: VecDeque::new(), room: 32 };
            let config = Config::new(HardwareAddress::Ethernet(EthernetAddress(GUEST_MAC)));
            let zero = smoltcp::time::Instant::ZERO;
            let mut interface = Interface::new(config, &mut link, zero);
            interface.update_ip_addrs(|all| {
                let _ = all.push(IpCidr::new(IpAddress::Ipv4(GUEST), PREFIX));
            });
            interface.routes_mut().add_default_ipv4_route(ROUTER).unwrap();
            let sockets = SocketSet::new(Vec::new());
            Guest { nat, link, interface, sockets, lose: None, frames: 0, carried: 0 }
        }

        fn arrives(&mut self) -> bool {
            self.frames += 1;
            self.lose.is_none_or(|n| !self.frames.is_multiple_of(n))
        }

        /// What each has for the other goes over.
        fn turn(&mut self) {
            let now = self.nat.now();
            self.interface.poll(now, &mut self.link, &mut self.sockets);
            while let Some(frame) = self.link.to_guest.pop_front() {
                if self.arrives() {
                    self.nat.from_guest(frame);
                }
            }
            self.nat.poll(32);
            while let Some(frame) = self.nat.to_guest() {
                let ip = EthernetFrame::new_checked(&frame[14..]).ok().map(|_| &frame[14..]);
                let ip = ip.and_then(|p| Ipv4Packet::new_checked(p).ok());
                let tcp = ip.as_ref().and_then(|p| TcpPacket::new_checked(p.payload()).ok());
                self.carried += tcp.map_or(0, |t| t.payload().len());
                if self.arrives() {
                    self.link.from_guest.push_back(frame);
                }
            }
        }

        fn until(&mut self, what: &str, mut so: impl FnMut(&mut Guest) -> bool) {
            let end = Instant::now() + Duration::from_secs(20);
            while !so(self) {
                assert!(Instant::now() < end, "{what}: not in time: {}", self.state());
                self.turn();
                std::thread::yield_now();
            }
        }

        /// What both ends of each connection are at, for a failure.
        fn state(&self) -> String {
            use smoltcp::socket::Socket;
            let ends = |s: &SocketSet| -> Vec<String> {
                let one = |s: &Socket| match s {
                    Socket::Tcp(t) => {
                        format!("{} send {} receive {}", t.state(), t.send_queue(), t.recv_queue())
                    }
                };
                s.iter().map(|(_, s)| one(s)).collect()
            };
            let host = |c: &Connection| match &c.side {
                Side::Connecting(_) => "connecting".to_string(),
                Side::Open(o) => format!(
                    "{} pieces wait, {} bytes to write, {} read; ended: host {}, guest {}",
                    o.waiting.len(),
                    o.host.writing.now(),
                    o.host.reading.now(),
                    o.host_ended,
                    o.guest_ended
                ),
            };
            let hosts: Vec<String> = self.nat.connections.values().map(host).collect();
            let (guest, router) = (ends(&self.sockets), ends(&self.nat.sockets));
            format!(
                "guest {guest:?}, router {router:?}, host {hosts:?}, lost every {:?} of {} frames; {}",
                self.lose,
                self.frames,
                self.nat.report()
            )
        }

        fn connect(&mut self, to: SocketAddrV4, port: u16) -> SocketHandle {
            let mut socket = Nat::socket();
            let to = (IpAddress::Ipv4(*to.ip()), to.port());
            socket.connect(self.interface.context(), to, port).unwrap();
            self.sockets.add(socket)
        }

        fn socket(&mut self, handle: SocketHandle) -> &mut tcp::Socket<'static> {
            self.sockets.get_mut(handle)
        }

        /// Sends `data` over `socket`, ends its side, and returns what comes
        /// until the other ends its own.
        fn exchange(&mut self, socket: SocketHandle, data: &[u8]) -> Vec<u8> {
            let (mut sent, mut came) = (0, Vec::new());
            self.until("the exchange", |g| {
                let s = g.socket(socket);
                if s.can_send() && sent < data.len() {
                    sent += s.send_slice(&data[sent..]).unwrap();
                    if sent == data.len() {
                        s.close();
                    }
                }
                while s.can_recv() {
                    s.recv(|b| (b.len(), came.extend_from_slice(b))).unwrap();
                }
                sent == data.len() && !s.may_recv() && s.state() != tcp::State::SynSent
            });
            came
        }
    }

    fn listener() -> (TcpListener, u16) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        (listener, port)
    }

    /// Answers one connection with every byte it got plus one, once the
    /// other side has sent all.
    fn answer_one(listener: TcpListener) -> std::thread::JoinHandle<usize> {
        std::thread::spawn(move || {
            let mut stream = listener.accept().unwrap().0;
            let mut all = Vec::new();
            stream.read_to_end(&mut all).unwrap();
            all.iter_mut().for_each(|b| *b = b.wrapping_add(1));
            stream.write_all(&all).unwrap();
            all.len()
        })
    }

    fn data(len: usize) -> Vec<u8> {
        (0..len as u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 24) as u8).collect()
    }

    #[test]
    fn a_connection_carries_all_both_ways_and_ends_one_side_at_a_time() {
        for lose in [None, Some(29)] {
            let (listener, port) = listener();
            let server = answer_one(listener);
            let mut guest = Guest::new(options(Reach::Lan));
            guest.lose = lose;
            let sent = data(if lose.is_some() { 60_000 } else { 5_000_000 });
            let socket = guest.connect(SocketAddrV4::new(ROUTER, port), 50_000);
            let came = guest.exchange(socket, &sent);
            assert_eq!(server.join().unwrap(), sent.len());
            assert!(came.iter().zip(&sent).all(|(a, b)| *a == b.wrapping_add(1)));
            assert_eq!(came.len(), sent.len());
            // Nothing is sent again that was not lost.
            if lose.is_none() {
                assert_eq!(guest.carried, sent.len());
            }
            // Nothing is left of it here.
            guest.until("the end", |g| g.nat.connections.is_empty());
            assert!(guest.nat.by_ends.is_empty());
            assert_eq!(guest.nat.sockets.iter().count(), 0);
        }
    }

    #[test]
    fn a_refusal_is_a_refusal() {
        // Port 1: no program is ever given it, so nobody listens there. (One
        // that was free a moment ago may be another test's now.)
        let mut guest = Guest::new(options(Reach::Lan));
        let socket = guest.connect(SocketAddrV4::new(ROUTER, 1), 50_000);
        guest.until("the refusal", |g| g.socket(socket).state() == tcp::State::Closed);
        assert_eq!((guest.nat.counts.failed, guest.nat.connections.len()), (1, 0));
    }

    #[test]
    fn a_connection_that_breaks_is_reset() {
        let (listener, port) = listener();
        let mut guest = Guest::new(options(Reach::Lan));
        let socket = guest.connect(SocketAddrV4::new(ROUTER, port), 50_000);
        guest.until("the connection", |g| g.socket(socket).may_send());
        guest.socket(socket).send_slice(b"never read").unwrap();
        let server = listener.accept().unwrap().0;
        guest.until("the data", |g| g.nat.counts.bytes_out == 10);
        // Closed with something unread, once it is there: the host resets it.
        assert_eq!(server.peek(&mut [0]).unwrap(), 1);
        drop(server);
        guest.until("the reset", |g| g.socket(socket).state() == tcp::State::Closed);
        guest.until("the end", |g| g.nat.connections.is_empty());
    }

    /// Without being asked for more, only the internet is there: neither
    /// this computer nor the networks it is on.
    #[test]
    fn the_host_and_its_networks_are_out_of_reach() {
        let (listener, port) = listener();
        listener.set_nonblocking(true).unwrap();
        let mut guest = Guest::new(options(Reach::Internet));
        let home = Ipv4Addr::new(192, 168, 1, 1);
        for (i, ip) in [ROUTER, home].into_iter().enumerate() {
            let socket = guest.connect(SocketAddrV4::new(ip, port), 50_000 + i as u16);
            guest.until("the refusal", |g| g.socket(socket).state() == tcp::State::Closed);
        }
        assert!(listener.accept().is_err());
        assert_eq!((guest.nat.counts.refused, guest.nat.counts.connections), (2, 0));
        // Who is not there does not answer.
        let nobody = SocketAddrV4::new(Ipv4Addr::new(10, 0, 2, 77), port);
        let socket = guest.connect(nobody, 50_002);
        for _ in 0..100 {
            guest.turn();
            assert_eq!(guest.socket(socket).state(), tcp::State::SynSent);
        }
        // With the networks, too, there is nobody else on the machine's own.
        let mut lan = Nat::new(options(Reach::Lan), Arc::new(|| {}));
        let mut reach = |ip: [u8; 4]| lan.reach(SocketAddrV4::new(ip.into(), 9)).map(|a| a.ip());
        assert_eq!(reach([10, 0, 2, 2]), Some(Ipv4Addr::LOCALHOST.into()));
        assert_eq!(reach([192, 168, 1, 1]), Some(home.into()));
        for ip in [[10, 0, 2, 77], [127, 0, 0, 1], [224, 0, 0, 251], [255; 4], [0; 4]] {
            assert_eq!(reach(ip), None, "{ip:?}");
        }
    }

    #[test]
    fn which_addresses_are_public() {
        let yes = [[8, 8, 8, 8], [1, 1, 1, 1], [172, 15, 0, 1], [172, 32, 0, 1], [100, 63, 0, 1]];
        let more = [[192, 167, 1, 1], [169, 253, 1, 1], [198, 20, 0, 1], [223, 255, 255, 1]];
        for ip in yes.into_iter().chain(more) {
            assert!(public(ip.into()), "{ip:?}");
        }
        let no =
            [[10, 1, 2, 3], [172, 16, 0, 1], [172, 31, 9, 9], [192, 168, 0, 1], [127, 0, 0, 1]];
        let more = [[169, 254, 169, 254], [100, 64, 0, 1], [100, 127, 0, 1], [198, 19, 0, 1]];
        let rest = [[0, 0, 0, 0], [224, 0, 0, 1], [240, 0, 0, 1], [255; 4], [192, 0, 2, 1]];
        for ip in no.into_iter().chain(more).chain(rest) {
            assert!(!public(ip.into()), "{ip:?}");
        }
    }

    #[test]
    fn an_address_can_be_one_of_the_hosts_choosing() {
        let (listener, port) = listener();
        let server = answer_one(listener);
        let at = SocketAddrV4::new(Ipv4Addr::new(10, 0, 2, 100), 80);
        let maps = vec![(at, (Ipv4Addr::LOCALHOST, port).into())];
        let mut guest = Guest::new(Options { maps, ..options(Reach::Internet) });
        let socket = guest.connect(at, 50_000);
        assert_eq!(guest.exchange(socket, b"abc"), b"bcd");
        server.join().unwrap();
    }

    #[test]
    fn connections_from_outside_reach_the_guest() {
        let any: SocketAddr = (Ipv4Addr::LOCALHOST, 0).into();
        let mut guest =
            Guest::new(Options { forwards: vec![(any, 80)], ..options(Reach::Internet) });
        let at = guest.nat.listening[0];
        for round in 0..2 {
            let mut socket = Nat::socket();
            socket.listen(80).unwrap();
            let socket = guest.sockets.add(socket);
            let client = std::thread::spawn(move || {
                let mut stream = TcpStream::connect(at).unwrap();
                stream.write_all(b"GET /").unwrap();
                stream.shutdown(Shutdown::Write).unwrap();
                let mut answer = Vec::new();
                stream.read_to_end(&mut answer).unwrap();
                answer
            });
            guest.until("the connection", |g| g.socket(socket).may_send());
            assert_eq!(guest.exchange(socket, b"hello"), b"GET /", "{round}");
            guest.until("the client", |_| client.is_finished());
            assert_eq!(client.join().unwrap(), b"hello");
        }
        assert_eq!(guest.nat.counts.incoming, 2);
    }

    /// The datagram in `frame`: from, to, data.
    fn datagram(frame: &[u8]) -> (SocketAddrV4, SocketAddrV4, Vec<u8>) {
        let ethernet = EthernetFrame::new_checked(frame).unwrap();
        let ip = Ipv4Packet::new_checked(ethernet.payload()).unwrap();
        assert!(ip.verify_checksum());
        let (from, to) = (ip.src_addr(), ip.dst_addr());
        let udp = UdpPacket::new_checked(ip.payload()).unwrap();
        assert!(udp.verify_checksum(&from.into(), &to.into()));
        let data = udp.payload().to_vec();
        (SocketAddrV4::new(from, udp.src_port()), SocketAddrV4::new(to, udp.dst_port()), data)
    }

    fn next_datagram(nat: &mut Nat) -> (SocketAddrV4, SocketAddrV4, Vec<u8>) {
        let end = Instant::now() + Duration::from_secs(10);
        loop {
            assert!(Instant::now() < end, "no datagram came");
            nat.poll(32);
            if let Some(frame) = nat.to_guest() {
                return datagram(&frame);
            }
            std::thread::yield_now();
        }
    }

    #[test]
    fn datagrams_go_out_and_only_who_was_asked_answers() {
        let other = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let server = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let to = SocketAddrV4::new(ROUTER, server.local_addr().unwrap().port());
        let from = SocketAddrV4::new(GUEST, 5000);
        let mut nat = Nat::new(options(Reach::Lan), Arc::new(|| {}));
        nat.from_guest(udp(from, to, ROUTER_MAC, b"ping"));
        let mut buffer = [0; 64];
        let (n, who) = server.recv_from(&mut buffer).unwrap();
        assert_eq!(&buffer[..n], b"ping");
        other.send_to(b"not asked", who).unwrap();
        server.send_to(b"pong", who).unwrap();
        assert_eq!(next_datagram(&mut nat), (to, from, b"pong".to_vec()));
        // The same port of the guest's is the same one of the host's.
        nat.from_guest(udp(from, to, ROUTER_MAC, b"again"));
        assert_eq!(server.recv_from(&mut buffer).unwrap(), (5, who));
        assert_eq!(nat.counts.ports, 1);
    }

    #[test]
    fn datagrams_from_outside_reach_the_guest_and_are_answered() {
        let any: SocketAddr = (Ipv4Addr::LOCALHOST, 0).into();
        let forwards = vec![(any, 7)];
        let mut nat = Nat::new(Options { forwards, ..options(Reach::Internet) }, Arc::new(|| {}));
        let at = nat.listening[0];
        let clients = [(); 2].map(|()| UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap());
        for client in &clients {
            client.send_to(b"ping", at).unwrap();
            let who = SocketAddrV4::new(ROUTER, client.local_addr().unwrap().port());
            let guest = SocketAddrV4::new(GUEST, 7);
            assert_eq!(next_datagram(&mut nat), (who, guest, b"ping".to_vec()));
            nat.from_guest(udp(guest, who, ROUTER_MAC, b"pong"));
            let mut buffer = [0; 64];
            assert_eq!(client.recv_from(&mut buffer).unwrap(), (4, at));
        }
        // Nobody else can be reached that way.
        let other = SocketAddrV4::new(ROUTER, 9);
        nat.from_guest(udp(SocketAddrV4::new(GUEST, 7), other, ROUTER_MAC, b"pong"));
        assert_eq!(nat.counts.refused, 1);
    }

    #[test]
    fn a_query_without_an_answer_goes_to_the_next_server() {
        // The one that does not answer has an IPv6 address, if there are any.
        let deaf = UdpSocket::bind((std::net::Ipv6Addr::LOCALHOST, 0))
            .or_else(|_| UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)))
            .unwrap();
        let good = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let servers = vec![deaf.local_addr().unwrap(), good.local_addr().unwrap()];
        let options =
            Options { servers: Box::new(move || servers.clone()), ..options(Reach::Internet) };
        let mut nat = Nat::new(options, Arc::new(|| {}));
        let (from, dns) = (SocketAddrV4::new(GUEST, 5001), SocketAddrV4::new(DNS, 53));
        nat.from_guest(udp(from, dns, ROUTER_MAC, b"who is"));
        let mut buffer = [0; 64];
        assert_eq!(deaf.recv_from(&mut buffer).unwrap().0, 6);
        nat.from_guest(udp(from, dns, ROUTER_MAC, b"who is"));
        let (n, who) = good.recv_from(&mut buffer).unwrap();
        assert_eq!(&buffer[..n], b"who is");
        good.send_to(b"it is", who).unwrap();
        assert_eq!(next_datagram(&mut nat), (dns, from, b"it is".to_vec()));
    }

    #[test]
    fn dhcp_gives_the_guest_its_address_and_no_other() {
        let mut nat = Nat::new(options(Reach::Internet), Arc::new(|| {}));
        let mut ask = |message_type, requested_ip| {
            let asked = DhcpRepr {
                message_type,
                transaction_id: 0x1234_5678,
                secs: 0,
                client_hardware_address: EthernetAddress(GUEST_MAC),
                client_ip: Ipv4Addr::UNSPECIFIED,
                your_ip: Ipv4Addr::UNSPECIFIED,
                server_ip: Ipv4Addr::UNSPECIFIED,
                router: None,
                subnet_mask: None,
                relay_agent_ip: Ipv4Addr::UNSPECIFIED,
                broadcast: true,
                requested_ip,
                client_identifier: Some(EthernetAddress(GUEST_MAC)),
                server_identifier: None,
                parameter_request_list: Some(&[1, 3, 6]),
                dns_servers: None,
                max_size: Some(1500),
                lease_duration: None,
                renew_duration: None,
                rebind_duration: None,
                additional_options: &[],
            };
            let mut message = vec![0; asked.buffer_len()];
            asked.emit(&mut DhcpPacket::new_unchecked(&mut message[..])).unwrap();
            let from = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, DHCP_CLIENT);
            let to = SocketAddrV4::new(Ipv4Addr::BROADCAST, DHCP_SERVER);
            nat.from_guest(udp(from, to, [0xff; 6], &message));
            let (from, to, data) = next_datagram(&mut nat);
            assert_eq!((from.port(), to.port()), (DHCP_SERVER, DHCP_CLIENT));
            let packet = DhcpPacket::new_checked(&data[..]).unwrap();
            let r = DhcpRepr::parse(&packet).unwrap();
            assert_eq!((r.transaction_id, r.server_identifier), (0x1234_5678, Some(ROUTER)));
            let dns = r.dns_servers.map(|all| all.to_vec()).unwrap_or_default();
            (r.message_type, r.your_ip, r.router, dns, r.lease_duration)
        };
        use DhcpMessageType::{Ack, Discover, Nak, Offer, Request};
        let gives = |kind| (kind, GUEST, Some(ROUTER), vec![DNS], Some(LEASE));
        assert_eq!(ask(Discover, None), gives(Offer));
        assert_eq!(ask(Request, Some(GUEST)), gives(Ack));
        let other = Some(Ipv4Addr::new(192, 168, 1, 7));
        assert_eq!(ask(Request, other), (Nak, Ipv4Addr::UNSPECIFIED, None, vec![], None));
    }
}
