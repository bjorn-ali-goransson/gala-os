//! The kernel's TCP socket API on smoltcp, independent of NT (`nt::afd`
//! builds Windows sockets on it). Design: docs/ARCHITECTURE.md,
//! "Networking".
//!
//! Interfaces, each with its own socket set: `lo` (127.0.0.1/8, always)
//! and one per network card (`Nic`, up to MAX_CARDS at once: a virtio-net
//! card, USB adapters as they come and go), each with its own address,
//! DHCP client and lease, link and default route; a packet leaves by the
//! card `route::choose` picks. The sets grow fallibly while
//! the sockets' buffers stay within the stack's budget (a share of
//! memory, `buffer_budget`). Our own table of entries maps `SocketId`s to
//! smoltcp sockets: a bound address, a listener (one listening socket per
//! interface, its connections being opened and those waiting to be
//! accepted) or a connection.
//!
//! Every socket's buffers are charged to its owner's quota (`Owner`: the
//! process that made the endpoint, ARCHITECTURE "Pool and handle quotas")
//! while the owner holds it (`Bill`): a listener's sockets to the
//! listener's owner, an accepted connection then to the acceptor's; a
//! socket its owner closed and that still finishes (FIN, TIME-WAIT) is the
//! stack's alone. A socket over its owner's quota is refused
//! (`NetError::OverQuota`). An owner may ask for larger buffers than the
//! default (SO_RCVBUF, SO_SNDBUF), up to MAX_BUFFER each way.
//! The `net` thread polls; after each poll every entry whose readiness
//! changed is reported to the notify hook with the entry's token.

use super::card::Card;
use super::loopback::Loopback;
use crate::mm::heap::{KArc, TryVec};
use crate::quota::{Block, Held, Pool};
use crate::sync::IrqMutex;
use crate::usb::xhci::Adapter;
// Threads and time through the core's runtime (not `nt::platform`: `net`
// is core, below every personality), so the stack also runs in gala-um
// (loopback only there).
use crate::runtime as sched;
use crate::runtime as time;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use smoltcp::iface::{
    Config, Interface, PollIngressSingleResult, PollResult, SocketHandle, SocketSet, SocketStorage,
};
use smoltcp::phy::Device;
use smoltcp::socket::dhcpv4;
use smoltcp::socket::tcp::{self, State};
use smoltcp::wire::{
    HardwareAddress, IpAddress, IpCidr, IpEndpoint, IpListenEndpoint, Ipv4Address,
};

/// A log line from the cards' paths, which the host tests drive: the
/// serial port is not there (WORKFLOW "Host unit tests have no console"),
/// so the line is never written there; the events stay.
macro_rules! log {
    ($level:ident, $($arg:tt)*) => {
        if cfg!(not(test)) {
            $level!($($arg)*);
        }
    };
}

/// Bytes buffered per direction per connection unless its owner asks for
/// more (Windows' default SO_RCVBUF and SO_SNDBUF are 64 KiB too).
pub const BUFFER: usize = 64 * 1024;
/// The most a socket buffers each way: larger SO_RCVBUF/SO_SNDBUF values
/// give this much (gala's buffers are allocated whole when the socket is
/// made, not as data comes).
pub const MAX_BUFFER: usize = 4 << 20;
/// What a default socket's buffers take (both directions).
const SOCKET_COST: u64 = 2 * BUFFER as u64;
/// The share of memory the stack's sockets' buffers may take: a quarter
/// (`buffer_budget`).
const MEMORY_SHARE: u64 = 4;
/// The fewest default sockets the budget allows, however little memory
/// (and in host tests, which have no frame allocator).
const MIN_SOCKETS: usize = 64;
/// Slots a socket set starts with; it doubles as it fills.
const INITIAL_SLOTS: usize = 16;
/// The most connections a listener lets wait (opened or established, not
/// accepted): a bound on what callers ask, not storage (each connection
/// is a socket of its own when it comes). 65535 is the top of Windows'
/// SOMAXCONN_HINT range.
pub const MAX_BACKLOG: usize = 65535;

// Give-up times (ARCHITECTURE "Networking", "Give-up times"): what TCP
// waits for from its peer is bounded, so a peer that stops answering
// costs a socket for a known time, not for ever. Counted on the kernel's
// monotonic clock (clock control moves it), checked each poll
// (`Stack::give_up`).
const SECOND_NS: u64 = 1_000_000_000;
/// A connection attempt (SYN-SENT) with no answer fails after this:
/// Windows' default, TcpMaxConnectRetransmissions 2, the SYN sent at 0,
/// 3 and 9 s and the attempt given up at 21 s (connect: WSAETIMEDOUT;
/// Linux: ETIMEDOUT).
pub const CONNECT_GIVE_UP_NS: u64 = 21 * SECOND_NS;
/// A connection a listener took a SYN for (SYN-RECEIVED) whose
/// handshake does not end within this is dropped and its backlog place
/// freed: Windows' TcpMaxConnectResponseRetransmissions 2, the same
/// schedule as a connect's.
pub const HANDSHAKE_GIVE_UP_NS: u64 = 21 * SECOND_NS;
/// A connection whose peer sends nothing for this while sent data waits
/// for its acknowledgement is reset (send and recv then fail with
/// TimedOut: WSAETIMEDOUT): RFC 1122 4.2.3.5's R2 for data, at least
/// 100 s. A peer that answers (a zero window's probes included) and an
/// idle connection with nothing owed never time out.
pub const DATA_GIVE_UP_NS: u64 = 100 * SECOND_NS;
/// A connection its owner closed gets this long to finish closing
/// (FIN-WAIT-1, FIN-WAIT-2, CLOSING, LAST-ACK, whatever its peer does),
/// then it is reset and its buffers freed: Windows' default
/// TcpTimedWaitDelay, the longest it documents a closed connection
/// lingering. (smoltcp's own TIME-WAIT is 10 s, and a socket there is
/// reaped at once: `reap`.)
pub const ORPHAN_LIFE_NS: u64 = 120 * SECOND_NS;

/// Connections given up since boot, by what they waited for (`log_stats`'
/// "tcp gave up" line): connects, handshakes, data, orphans.
pub(super) static GAVE_UP: [AtomicU64; 4] = [const { AtomicU64::new(0) }; 4];
const GAVE_UP_CONNECT: usize = 0;
const GAVE_UP_HANDSHAKE: usize = 1;
const GAVE_UP_DATA: usize = 2;
const GAVE_UP_ORPHAN: usize = 3;
const EPHEMERAL: core::ops::RangeInclusive<u16> = 49152..=65535;

use super::{Ip, Scope};

pub const LOOPBACK: Ipv4Address = Ipv4Address::new(127, 0, 0, 1);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NetError {
    /// Not possible yet; wait for the notify hook and retry.
    WouldBlock,
    InvalidState,
    AddressInUse,
    AddressNotAvailable,
    Refused,
    Reset,
    NotConnected,
    Unreachable,
    NoMemory,
    /// Over its owner's pool quota (the owner's `quota: ... over its
    /// nonpaged pool` line and event say by how much).
    OverQuota,
    /// The id names no live socket.
    NoSocket,
    /// A datagram larger than the interface carries.
    TooLarge,
    /// The peer did not answer within its give-up time (a connection
    /// attempt: CONNECT_GIVE_UP_NS; data: DATA_GIVE_UP_NS): the
    /// connection was reset.
    TimedOut,
}

/// An IPv4 or IPv6 address and port.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct Addr {
    pub ip: Ip,
    pub port: u16,
}

impl Addr {
    /// An IPv4 address and port.
    pub const fn v4(ip: [u8; 4], port: u16) -> Self {
        Self { ip: Ip::V4(ip), port }
    }

    fn from_endpoint(e: IpEndpoint) -> Self {
        Self { ip: Ip::from_smoltcp(e.addr), port: e.port }
    }

    pub fn endpoint(self) -> IpEndpoint {
        IpEndpoint::new(self.ip.to_smoltcp(), self.port)
    }
}

/// `"a.b.c.d:port"` (a JSON string, for the event stream).
impl core::fmt::Display for Addr {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.ip {
            Ip::V4(_) => write!(f, "\"{}:{}\"", self.ip, self.port),
            Ip::V6(_) => write!(f, "\"[{}]:{}\"", self.ip, self.port),
        }
    }
}

/// A connection event (`events=net`): accepted, connecting, closed.
fn net_event(what: &str, id: SocketId, local: Addr, remote: Option<Addr>) {
    crate::events::emit(
        crate::events::Category::Net,
        what,
        format_args!(
            r#""socket":{},"local":{local},"remote":{}"#,
            id.index,
            remote.map_or(Addr::default(), |r| r)
        ),
    );
}

/// The end of a connection's sending side or of the connection
/// (`events=net`: "tcp shutdown", "tcp close"), with its byte counts: what
/// its owner queued and took, what was still unsent (queued, not yet
/// acknowledged) and unread (received, never taken). A stream that came
/// up short is found by comparing one end's `sent` with the other's
/// `received`.
fn bytes_event(what: &str, id: SocketId, local: Addr, remote: Option<Addr>, b: Bytes) {
    crate::events::emit(
        crate::events::Category::Net,
        what,
        format_args!(
            r#""socket":{},"local":{local},"remote":{},"sent":{},"received":{},"unsent":{},"unread":{}"#,
            id.index,
            remote.map_or(Addr::default(), |r| r),
            b.sent,
            b.received,
            b.unsent,
            b.unread
        ),
    );
}

/// A connection's byte counts (`bytes_event`): `sent` and `received` by
/// its owner since the socket was made (or adopted after a handover);
/// `unsent` and `unread` are the queues' lengths when reported.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct Bytes {
    sent: u64,
    received: u64,
    unsent: usize,
    unread: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SocketId {
    pub(super) index: u32,
    generation: u32,
}

impl SocketId {
    /// The number events name it by (`"socket"`).
    pub fn number(self) -> u32 {
        self.index
    }
}

/// An interface: loopback, or the card in slot n of `Stack::cards`
/// (interface 2 + n).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub(super) enum Side {
    Lo,
    Card(u8),
}

impl Side {
    /// Its place in per-interface arrays (`SIDES` of them).
    pub(super) fn index(self) -> usize {
        match self {
            Side::Lo => 0,
            Side::Card(n) => 1 + usize::from(n),
        }
    }

    fn name(self) -> &'static str {
        match self {
            Side::Lo => "loopback",
            Side::Card(_) => "card",
        }
    }
}

/// The interfaces an address covers (`Stack::sides_for`).
#[derive(Clone, Copy)]
pub(super) struct Sides {
    list: [Side; SIDES],
    len: usize,
}

impl Sides {
    fn new() -> Self {
        Sides { list: [Side::Lo; SIDES], len: 0 }
    }

    fn push(&mut self, side: Side) {
        if let Some(slot) = self.list.get_mut(self.len) {
            *slot = side;
            self.len += 1;
        }
    }

    pub(super) fn as_slice(&self) -> &[Side] {
        &self.list[..self.len]
    }
}

pub(super) type Sock = (Side, SocketHandle);

/// Who a socket is for: the token the notify hook gets, the quota its
/// buffers are charged to (none: the system's, uncharged) and the sizes
/// its owner asked for (0: the default; clamped to BUFFER..=MAX_BUFFER).
#[derive(Clone, Default)]
pub struct Owner {
    pub token: u64,
    pub purse: Option<KArc<Block>>,
    pub rx: usize,
    pub tx: usize,
    /// Charged whatever the limit (a socket a kernel handover carried:
    /// its process held it already).
    pub unchecked: bool,
}

impl From<u64> for Owner {
    /// An owner with no quota and the default buffers (the kernel's own
    /// sockets, host tests).
    fn from(token: u64) -> Owner {
        Owner { token, ..Owner::default() }
    }
}

/// A token's bit for a kernel thread's own socket: the poll wakes the
/// thread whose id is the rest of the token (`Owner::thread`) instead of
/// telling the notify hook.
pub const WAKE_THREAD: u64 = 1 << 63;

impl Owner {
    /// The owner of the calling kernel thread's own socket (the web
    /// platform's bridge): a change wakes the thread, which then looks
    /// at it (`readiness`); no quota, the default buffers.
    pub fn thread() -> Owner {
        Owner::from(WAKE_THREAD | sched::current().as_usize() as u64)
    }

    /// The receive and send buffers' sizes its sockets get.
    pub fn buffers(&self) -> (usize, usize) {
        (self.rx.clamp(BUFFER, MAX_BUFFER), self.tx.clamp(BUFFER, MAX_BUFFER))
    }

    /// Its TCP socket's cost: both buffers.
    fn tcp_cost(&self) -> u64 {
        let (rx, tx) = self.buffers();
        (rx + tx) as u64
    }
}

/// What one socket in a set costs: its bytes against the stack's budget,
/// and their charge to its owner's quota while the owner holds it.
pub(super) struct Bill {
    bytes: u64,
    charge: Option<Held>,
    /// When the wait its give-up time counts from began (monotonic ns):
    /// the socket's making (a connect), the SYN a listener took (`tend`),
    /// its owner's close (`close`).
    since: u64,
    /// The stack gave up on the peer and reset the connection (`give_up`):
    /// the owner's calls fail with TimedOut, not Refused or Reset.
    timed_out: bool,
}

/// What a listener does with a connection request (a SYN) that finds its
/// backlog full.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum WhenFull {
    /// Refuse it (the stack answers with RST: the client's connect fails
    /// with connection refused), as Windows documents for listen.
    #[default]
    Refuse,
    /// Ignore it (no answer: the client sends its SYN again later and gets
    /// in once an accept made room), as Linux does (tcp(7)'s
    /// tcp_abort_on_overflow off).
    Ignore,
}

/// A listener: one socket in LISTEN per interface (the one smoltcp hands
/// the next SYN to; smoltcp has no accept queue, a listening socket
/// *becomes* the connection), and the connections it took. After every
/// packet the stack moves a socket that took a SYN to `opening` and puts
/// a fresh one in its place while the backlog has room (`Stack::tend`),
/// so a listener holds two sockets at most besides its connections.
#[derive(Default)]
pub(super) struct Listener {
    /// The most connections waiting (`opening` and `ready` together).
    backlog: usize,
    when_full: WhenFull,
    /// The socket in LISTEN on each interface (`Side::index`): None while
    /// the backlog is full (WhenFull::Refuse: the stack's own RST answers
    /// the SYN), when no socket could be had (the budget, memory, the
    /// owner's quota), or on a card that is not there; a card adopted
    /// later gets one at the next `tend`.
    catchers: [Option<Sock>; SIDES],
    /// Connections being opened (SYN received, the handshake not done).
    opening: Vec<Sock>,
    /// Established connections waiting to be accepted, with their
    /// sequence numbers (AFD's WAIT_FOR_LISTEN / ACCEPT name them).
    ready: Vec<(u32, Sock)>,
    next_sequence: u32,
    /// The backlog was full at the last look (`events=net` "tcp backlog
    /// full" once each time it fills).
    full: bool,
    /// A listening socket was refused by the owner's quota: until one
    /// fits again, `tend` asks quietly (the quota logs and reports one
    /// refusal per stretch, not one per poll).
    over_quota: bool,
}

impl Listener {
    fn waiting(&self) -> usize {
        self.opening.len() + self.ready.len()
    }
}

pub(super) enum Kind {
    Bound,
    Listener(Listener),
    Conn {
        sock: Sock,
        connected: bool,
    },
    /// A UDP socket (`net::udp`).
    Udp(super::udp::Udp),
}

impl Kind {
    fn is_udp(&self) -> bool {
        matches!(self, Kind::Udp(_))
    }
}

pub(super) struct Entry {
    generation: u32,
    /// Its token, quota and buffer sizes (a listener's connections get
    /// the sizes too).
    pub(super) owner: Owner,
    pub(super) local: Addr,
    /// The families it takes (ports and listening addresses follow it).
    pub(super) scope: Scope,
    pub(super) kind: Kind,
    /// Readiness at the last report (see `signature`); STALE after the
    /// owner sent, received or accepted (the next poll reports it: a queue
    /// emptied and refilled to the same length looks unchanged).
    pub(super) last: u64,
    /// What its owner sent and received (a connection; `bytes_event`).
    pub(super) bytes: Bytes,
}

/// No signature: the next poll reports the entry.
pub(super) const STALE: u64 = u64::MAX;

pub(super) struct Iface<D: Device> {
    pub(super) dev: D,
    iface: Interface,
    pub(super) sockets: SocketSet<'static>,
    /// Sockets in the set.
    count: usize,
}

impl<D: Device> Iface<D> {
    fn new(mut dev: D, hw: HardwareAddress, cidr: Option<IpCidr>) -> Option<Self> {
        let mut config = Config::new(hw);
        config.random_seed = time::monotonic_ns() ^ 0x9e37_79b9_7f4a_7c15;
        let mut iface = Interface::new(config, &mut dev, now());
        iface.update_ip_addrs(|addrs| {
            if let Some(cidr) = cidr {
                let _ = addrs.push(cidr);
            }
        });
        // Empty slots reserved, not made: `Stack::add` grows the set
        // (fallibly) before smoltcp would push.
        let mut storage: Vec<SocketStorage<'static>> = Vec::new();
        storage.try_reserve_exact(INITIAL_SLOTS).ok()?;
        Some(Self { dev, iface, sockets: SocketSet::new(storage), count: 0 })
    }

    /// Takes one received packet; false when there was none.
    fn ingress_one(&mut self, now: smoltcp::time::Instant) -> bool {
        self.iface.poll_ingress_single(now, &mut self.dev, &mut self.sockets)
            != PollIngressSingleResult::None
    }

    /// Sends what the sockets queued; whether a socket may have changed.
    fn egress(&mut self, now: smoltcp::time::Instant) -> bool {
        self.iface.poll_egress(now, &mut self.dev, &mut self.sockets) != PollResult::None
    }
}

/// The most bytes the stack's sockets' buffers take, every interface's
/// together: a quarter of the machine's memory, at least MIN_SOCKETS
/// default sockets' worth. Every listener holds a socket per interface
/// and every connection one, so this bounds listeners and connections
/// alike, whoever owns them; each owner's own share is its pool quota
/// (`Stack::admit`).
fn buffer_budget() -> u64 {
    let (_, frames) = crate::mm::frame_stats();
    (frames.saturating_mul(4096) / MEMORY_SHARE).max(MIN_SOCKETS as u64 * SOCKET_COST)
}

/// The most cards at once, and the most whose interface numbers are kept:
/// a card's slot in `Stack::cards` is its interface number.
pub const MAX_CARDS: usize = 8;
/// The interfaces: loopback and every card's slot (`Side::index`).
pub(super) const SIDES: usize = 1 + MAX_CARDS;

/// A network card's interface: its smoltcp interface and socket set, and
/// its own address configuration. A USB adapter's stays while it is
/// unplugged (absent: no address, no DHCP client, nothing in the
/// interface records), so that it comes back to it and its sockets'
/// handles stay valid.
pub(super) struct Nic {
    pub(super) iface: Iface<Card>,
    /// Its MAC address (the slot's: a card with it comes back here).
    mac: [u8; 6],
    /// Its IPv4 address and prefix (None: absent, or none yet from DHCP).
    pub(super) ip: Option<[u8; 4]>,
    prefix: u8,
    /// Its default gateway (None: none).
    gateway: Option<[u8; 4]>,
    /// Its DHCP client (`net=dhcp`; None: the static address, or absent).
    dhcp: Option<SocketHandle>,
    /// The client while the card is absent (its buffer was allocated
    /// once, `dhcp::client`: one per slot, never one per plug).
    parked: Option<dhcpv4::Socket<'static>>,
    /// The lease its client holds.
    lease: Option<super::dhcp::Lease>,
    /// Whether its link was up at the last poll (`tend_link`).
    link: bool,
    /// Its static address, prefix and gateway, taken off while its link
    /// is down and put back when it returns (`tend_link`: Windows' media
    /// sense); None with the address on, or with DHCP.
    held: Option<([u8; 4], u8, Option<[u8; 4]>)>,
    /// The USB adapter it drives (`usb::net_states`' id; None: a
    /// virtio-net card, or an adapter unplugged).
    usb: Option<u32>,
    /// Its interface metric (`route::interface_metric` of its speed).
    metric: u32,
}

impl Nic {
    /// Whether it is there: a virtio-net card always, a USB adapter while
    /// it is plugged in.
    fn present(&self) -> bool {
        matches!(self.iface.dev, Card::Virtio(_)) || self.usb.is_some()
    }

    /// What the route choice sees of it (`route::choose`).
    fn candidate(&self, n: usize) -> super::route::Candidate {
        super::route::Candidate {
            index: 2 + n as u32,
            up: self.present() && self.link,
            address: self.ip,
            prefix: self.prefix,
            gateway: self.gateway,
            metric: self.metric,
        }
    }

    /// Puts an address, prefix and gateway on it (None: none), the old
    /// ones gone.
    fn configure(&mut self, ip: Option<[u8; 4]>, prefix: u8, gateway: Option<[u8; 4]>) {
        let iface = &mut self.iface.iface;
        iface.routes_mut().remove_default_ipv4_route();
        iface.update_ip_addrs(|addrs| {
            addrs.clear();
            if let Some(ip) = ip {
                let _ = addrs.push(IpCidr::new(IpAddress::Ipv4(Ipv4Address::from(ip)), prefix));
            }
        });
        let gateway = gateway.filter(|g| *g != [0; 4] && ip.is_some());
        if let Some(g) = gateway {
            let _ = iface.routes_mut().add_default_ipv4_route(Ipv4Address::from(g));
        }
        self.ip = ip;
        self.prefix = if ip.is_some() { prefix } else { 0 };
        self.gateway = gateway;
    }

    /// Its link went down (`up` false) or came back: a static address
    /// (no DHCP client) is taken off and held, or put back, as Windows'
    /// media sense takes a disconnected interface's configuration away
    /// (ARCHITECTURE "The stack", the card's link). `index`: its
    /// interface index, for the log.
    fn hold_static(&mut self, up: bool, index: usize) {
        use super::dhcp::Dotted;
        if self.dhcp.is_some() {
            return;
        }
        if !up {
            let Some(ip) = self.ip else { return };
            let prefix = self.prefix;
            self.held = Some((ip, prefix, self.gateway));
            self.configure(None, 0, None);
            log!(
                info,
                "net: the static address {}/{prefix} is taken off interface {index} while its link is down",
                Dotted(ip)
            );
            crate::events::emit(
                crate::events::Category::Net,
                "static held",
                format_args!(r#""address":"{}","prefix":{prefix},"index":{index}"#, Dotted(ip)),
            );
        } else if let Some((ip, prefix, gateway)) = self.held.take() {
            self.configure(Some(ip), prefix, gateway);
            log!(
                info,
                "net: the static address {}/{prefix} is back on interface {index}, gateway {}",
                Dotted(ip),
                Dotted(gateway.unwrap_or([0; 4]))
            );
            crate::events::emit(
                crate::events::Category::Net,
                "static restored",
                format_args!(r#""address":"{}","prefix":{prefix},"index":{index}"#, Dotted(ip)),
            );
        }
    }
}

/// The slot (interface number) a card with `mac` takes among `slots`
/// (each: the MAC address it is kept for, None if never used, and
/// whether its card is there now): the one kept for that MAC whose card
/// is not there (a card plugged in again keeps its interface index and
/// LUID, as Windows keeps an adapter's), else the first never used (a new
/// adapter gets the next pair, as Windows gives one its own), else the
/// first whose card is not there (its MAC forgotten); None when every
/// slot has its card.
pub(super) fn slot_for(slots: &[(Option<[u8; 6]>, bool)], mac: [u8; 6]) -> Option<usize> {
    slots
        .iter()
        .position(|&(m, present)| m == Some(mac) && !present)
        .or_else(|| slots.iter().position(|&(m, _)| m.is_none()))
        .or_else(|| slots.iter().position(|&(_, present)| !present))
}

pub(super) struct Stack {
    pub(super) lo: Iface<Loopback>,
    /// The cards by interface number: slot n is interface 2 + n,
    /// NetLuidIndex 32768 + n (`slot_for`).
    pub(super) cards: [Option<alloc::boxed::Box<Nic>>; MAX_CARDS],
    /// Whether a card's address comes from DHCP (`net=dhcp`) and with
    /// what settings, for a card adopted after boot too.
    dhcp_wanted: Option<super::dhcp::Settings>,
    pub(super) entries: Vec<Option<Entry>>,
    /// Closed by their owner, still finishing (FIN, TIME-WAIT); removed
    /// from their set when done.
    lingering: Vec<Sock>,
    next_port: u16,
    next_generation: u32,
    /// `buffer_budget` when the stack started, and the bytes the sockets
    /// in the sets take now.
    budget: u64,
    bytes: u64,
    /// Each socket in a set and its `Bill`, by socket (binary search).
    bills: Vec<(Sock, Bill)>,
    /// A socket was refused and it was logged (once until a socket goes).
    refused_logged: bool,
    /// The USB adapter last left without a card (no slot, no memory),
    /// so that one adapter's refusal is told once, not every poll.
    adapter_refused: Option<u32>,
}

/// `side`'s socket set, from the stack's parts (for a caller that holds
/// the entries borrowed too: `udp::drain`).
pub(super) fn set_of<'a>(
    lo: &'a mut Iface<Loopback>,
    cards: &'a mut [Option<alloc::boxed::Box<Nic>>; MAX_CARDS],
    side: Side,
) -> Option<&'a mut SocketSet<'static>> {
    match side {
        Side::Lo => Some(&mut lo.sockets),
        Side::Card(n) => cards.get_mut(usize::from(n))?.as_mut().map(|c| &mut c.iface.sockets),
    }
}

static STACK: IrqMutex<Option<Stack>> = IrqMutex::new(None);
static NET_THREAD: AtomicU64 = AtomicU64::new(u64::MAX);
static KICKED: AtomicBool = AtomicBool::new(false);
/// A kernel handover stopped the stack (`stop`); the net thread parks.
static FROZEN: AtomicBool = AtomicBool::new(false);
/// The net thread saw FROZEN and is parked (polls nothing).
static PARKED: AtomicBool = AtomicBool::new(false);
static NOTIFY: IrqMutex<Option<fn(u64)>> = IrqMutex::new(None);

pub static POLLS: AtomicU64 = AtomicU64::new(0);

/// How many times a card's address configuration changed (a lease came,
/// changed or was lost, a link went or came, a card came or went): what
/// NotifyAddrChange waits on (AFD).
static ADDRESS_CHANGES: AtomicU64 = AtomicU64::new(0);

/// The notify hook's token for "the addresses changed" (sockets' tokens
/// start at 1).
pub const ADDRESS_CHANGE_TOKEN: u64 = 0;

/// How many times the cards' address configuration has changed.
pub fn address_changes() -> u64 {
    ADDRESS_CHANGES.load(Ordering::Acquire)
}

fn now() -> smoltcp::time::Instant {
    smoltcp::time::Instant::from_micros((time::monotonic_ns() / 1000) as i64)
}

/// A TCP socket with buffers of `rx` and `tx` bytes.
fn new_socket((rx_len, tx_len): (usize, usize)) -> Option<tcp::Socket<'static>> {
    let (mut rx, mut tx) = (Vec::new(), Vec::new());
    rx.try_reserve_exact(rx_len).ok()?;
    tx.try_reserve_exact(tx_len).ok()?;
    rx.resize(rx_len, 0);
    tx.resize(tx_len, 0);
    let mut socket = tcp::Socket::new(tcp::SocketBuffer::new(rx), tcp::SocketBuffer::new(tx));
    // Small writes go out at once, as with TCP_NODELAY (request/response
    // round trips over loopback would otherwise wait for delayed ACKs).
    socket.set_nagle_enabled(false);
    socket.set_ack_delay(None);
    Some(socket)
}

impl Stack {
    pub(super) fn sockets(&mut self, side: Side) -> Option<&mut SocketSet<'static>> {
        set_of(&mut self.lo, &mut self.cards, side)
    }

    /// The card in slot `n`.
    pub(super) fn card(&self, n: usize) -> Option<&Nic> {
        self.cards.get(n)?.as_deref()
    }

    fn card_mut(&mut self, n: usize) -> Option<&mut Nic> {
        self.cards.get_mut(n)?.as_deref_mut()
    }

    /// The card at `side`.
    pub(super) fn card_at(&self, side: Side) -> Option<&Nic> {
        match side {
            Side::Lo => None,
            Side::Card(n) => self.card(usize::from(n)),
        }
    }

    /// The sockets counted in `side`'s set.
    fn count(&mut self, side: Side) -> Option<&mut usize> {
        match side {
            Side::Lo => Some(&mut self.lo.count),
            Side::Card(n) => self.card_mut(usize::from(n)).map(|c| &mut c.iface.count),
        }
    }

    /// The sockets in every card's set.
    fn on_cards(&self) -> usize {
        self.cards.iter().flatten().map(|c| c.iface.count).sum()
    }

    /// Whether any card is there (`net::has_card`).
    fn any_card(&self) -> bool {
        self.cards.iter().flatten().any(|c| c.present())
    }

    /// The slot of the card a kernel handover carries (its address, lease
    /// and connections; the next kernel's `net::init` finds it first): a
    /// virtio-net card, else the first card there.
    fn boot_card(&self) -> Option<usize> {
        let first = |virtio: bool| {
            (0..MAX_CARDS).find(|&n| {
                self.card(n).is_some_and(|c| {
                    c.present() && (!virtio || matches!(c.iface.dev, Card::Virtio(_)))
                })
            })
        };
        first(true).or_else(|| first(false))
    }

    fn tcp(&mut self, (side, handle): Sock) -> Option<&mut tcp::Socket<'static>> {
        Some(self.sockets(side)?.get_mut::<tcp::Socket>(handle))
    }

    /// Sockets in every set.
    fn in_use(&self) -> usize {
        self.lo.count + self.on_cards()
    }

    /// Logs why a socket is refused, once until a socket goes. (A refusal
    /// by its owner's quota is logged by the quota, per process.)
    fn refused(&mut self, side: Side, why: core::fmt::Arguments<'_>) {
        if !self.refused_logged {
            self.refused_logged = true;
            let (free, total) = crate::mm::frame_stats();
            crate::warn!(
                "net: a {} socket is refused: {why} ({} sockets in use: loopback {}, cards {}; \
                 their buffers {} KiB of the stack's {} KiB, a quarter of memory; \
                 frames free {free} of {total})",
                side.name(),
                self.in_use(),
                self.lo.count,
                self.on_cards(),
                self.bytes / 1024,
                self.budget / 1024,
            );
        }
    }

    /// Whether one more socket of `bytes` may go into `side`'s set for
    /// `owner`: within the stack's budget, room in the set and in the
    /// bills (grown fallibly here, so smoltcp's `add` never allocates),
    /// and within the owner's quota. Callers ask before allocating a
    /// socket's buffers; the bill goes to `add` with the socket (dropped
    /// instead, it gives the charge back).
    pub(super) fn admit(
        &mut self,
        side: Side,
        owner: &Owner,
        bytes: u64,
    ) -> Result<Bill, NetError> {
        if self.bytes.saturating_add(bytes) > self.budget {
            self.refused(
                side,
                format_args!("its {} KiB of buffers are over the budget", bytes / 1024),
            );
            return Err(NetError::NoMemory);
        }
        let set = self.sockets(side).ok_or(NetError::Unreachable)?;
        if !set.has_room() {
            let grow = set.slots().max(INITIAL_SLOTS);
            if set.try_reserve(grow).is_err() {
                self.refused(side, format_args!("out of memory growing the socket set"));
                return Err(NetError::NoMemory);
            }
        }
        if self.bills.try_reserve(1).is_err() {
            self.refused(side, format_args!("out of memory for its bill"));
            return Err(NetError::NoMemory);
        }
        let charge = match &owner.purse {
            None => None,
            Some(purse) if owner.unchecked => Some(Held::new(purse, Pool::NonPaged, bytes)),
            Some(purse) => {
                Some(Held::try_new(purse, Pool::NonPaged, bytes).map_err(|_| NetError::OverQuota)?)
            }
        };
        Ok(Bill { bytes, charge, since: time::monotonic_ns(), timed_out: false })
    }

    /// A TCP socket for `side` with `owner`'s buffers, and its bill
    /// (`admit`).
    fn new_tcp(
        &mut self,
        side: Side,
        owner: &Owner,
    ) -> Result<(tcp::Socket<'static>, Bill), NetError> {
        let bill = self.admit(side, owner, owner.tcp_cost())?;
        let socket = new_socket(owner.buffers()).ok_or_else(|| {
            self.refused(side, format_args!("out of memory for its buffers"));
            NetError::NoMemory
        })?;
        Ok((socket, bill))
    }

    /// The bill of a socket in a set.
    fn bill(&mut self, sock: Sock) -> Option<&mut Bill> {
        let i = self.bills.binary_search_by(|(s, _)| s.cmp(&sock)).ok()?;
        Some(&mut self.bills[i].1)
    }

    /// The socket's owner gave it up (closed, still finishing): its
    /// buffers are the stack's alone from now on.
    fn unbill(&mut self, sock: Sock) {
        if let Some(bill) = self.bill(sock) {
            bill.charge = None;
        }
    }

    /// Charges the socket's buffers to `owner` instead (an accepted
    /// connection: from the listener's owner to the acceptor's). Fails
    /// with OverQuota, the charge left where it was, over the new
    /// owner's quota.
    fn rebill(&mut self, sock: Sock, owner: &Owner) -> Result<(), NetError> {
        let Some(bill) = self.bill(sock) else { return Ok(()) };
        let same = match (&bill.charge, &owner.purse) {
            (Some(c), Some(p)) => KArc::ptr_eq(c.block(), p),
            (None, None) => true,
            _ => false,
        };
        if same {
            return Ok(());
        }
        let charge = match &owner.purse {
            None => None,
            Some(purse) => Some(
                Held::try_new(purse, Pool::NonPaged, bill.bytes)
                    .map_err(|_| NetError::OverQuota)?,
            ),
        };
        bill.charge = charge;
        Ok(())
    }

    /// Puts `socket` in `side`'s set with its bill (`admit` made room).
    pub(super) fn add<S: smoltcp::socket::AnySocket<'static>>(
        &mut self,
        side: Side,
        socket: S,
        bill: Bill,
    ) -> Result<Sock, NetError> {
        if self.bills.try_reserve(1).is_err() {
            return Err(NetError::NoMemory);
        }
        let set = self.sockets(side).ok_or(NetError::Unreachable)?;
        if !set.has_room() {
            return Err(NetError::NoMemory);
        }
        let handle = set.add(socket);
        let sock = (side, handle);
        let at = self.bills.binary_search_by(|(s, _)| s.cmp(&sock)).unwrap_or_else(|i| i);
        self.bytes += bill.bytes;
        // Room was reserved: this cannot fail. (Pushed, then moved to its
        // place: no insert, which may allocate.)
        if self.bills.try_push((sock, bill)).is_ok() {
            self.bills[at..].rotate_right(1);
        }
        if let Some(count) = self.count(side) {
            *count += 1;
        }
        Ok((side, handle))
    }

    pub(super) fn remove(&mut self, (side, handle): Sock) {
        if let Ok(i) = self.bills.binary_search_by(|(s, _)| s.cmp(&(side, handle))) {
            // Its charge goes back with the bill.
            let (_, bill) = self.bills.remove(i);
            self.bytes = self.bytes.saturating_sub(bill.bytes);
        }
        if let Some(set) = self.sockets(side) {
            set.remove(handle);
            if let Some(count) = self.count(side) {
                *count -= 1;
            }
            self.refused_logged = false;
        }
    }

    pub(super) fn entry(&mut self, id: SocketId) -> Result<&mut Entry, NetError> {
        match self.entries.get_mut(id.index as usize) {
            Some(Some(e)) if e.generation == id.generation => Ok(e),
            _ => Err(NetError::NoSocket),
        }
    }

    /// Whether a TCP (or, with `udp`, a UDP) socket has `port`: the two
    /// protocols' ports are apart.
    pub(super) fn port_in_use(&self, port: u16, udp: bool, scope: Scope) -> bool {
        self.entries
            .iter()
            .flatten()
            .any(|e| e.local.port == port && e.kind.is_udp() == udp && e.scope.overlaps(scope))
    }

    pub(super) fn ephemeral_port(&mut self, udp: bool, scope: Scope) -> Result<u16, NetError> {
        for _ in EPHEMERAL {
            let port = self.next_port;
            self.next_port = if port == *EPHEMERAL.end() { *EPHEMERAL.start() } else { port + 1 };
            if !self.port_in_use(port, udp, scope) {
                return Ok(port);
            }
        }
        Err(NetError::AddressInUse)
    }

    pub(super) fn insert(
        &mut self,
        owner: Owner,
        local: Addr,
        scope: Scope,
        kind: Kind,
    ) -> Result<SocketId, NetError> {
        let generation = self.next_generation;
        self.next_generation = self.next_generation.wrapping_add(1);
        let entry =
            Entry { generation, owner, local, scope, kind, last: 0, bytes: Bytes::default() };
        let index = match self.entries.iter().position(Option::is_none) {
            Some(i) => {
                self.entries[i] = Some(entry);
                i
            }
            None => {
                self.entries.try_push(Some(entry)).map_err(|_| NetError::NoMemory)?;
                self.entries.len() - 1
            }
        };
        Ok(SocketId { index: index as u32, generation })
    }

    /// The interfaces a local address listens on: loopback's, a card's
    /// own (the card that has it), or for an unspecified one loopback and
    /// every card there now (one adopted later is added as it comes:
    /// `tend`, `udp::extend`).
    pub(super) fn sides_for(&self, ip: Ip) -> Sides {
        let mut sides = Sides::new();
        if ip.is_loopback() || ip.is_unspecified() {
            sides.push(Side::Lo);
        }
        for n in 0..MAX_CARDS {
            let Some(c) = self.card(n).filter(|c| c.present()) else { continue };
            if ip.is_unspecified() || matches!(ip, Ip::V4(a) if Some(a) == c.ip) {
                sides.push(Side::Card(n as u8));
            }
        }
        sides
    }

    /// The card there whose address is `ip`.
    fn card_with(&self, ip: [u8; 4]) -> Option<usize> {
        (0..MAX_CARDS).find(|&n| self.card(n).is_some_and(|c| c.present() && c.ip == Some(ip)))
    }

    /// The interface a packet to `ip` leaves by: loopback for a loopback
    /// address, else the card `route::choose` picks among those there (the
    /// longest prefix, then the lowest metric); Unreachable when no card
    /// has a route.
    pub(super) fn side_to(&self, ip: Ip) -> Result<Side, NetError> {
        let dest = match ip {
            ip if ip.is_loopback() => return Ok(Side::Lo),
            // The cards have no IPv6 address yet (N3 step 3).
            Ip::V6(_) => return Err(NetError::Unreachable),
            Ip::V4(a) => a,
        };
        let mut candidates = [super::route::Candidate::default(); MAX_CARDS];
        let mut slots = [0usize; MAX_CARDS];
        let mut len = 0;
        for n in 0..MAX_CARDS {
            if let Some(c) = self.card(n).filter(|c| c.present()) {
                candidates[len] = c.candidate(n);
                slots[len] = n;
                len += 1;
            }
        }
        let (at, _) =
            super::route::choose(&candidates[..len], dest).ok_or(NetError::Unreachable)?;
        Ok(Side::Card(slots[at] as u8))
    }

    /// The interface a socket bound to `local` sends to `remote` by: its
    /// own card's for an address of a card (the strong host model,
    /// Windows' default), else `side_to`'s.
    pub(super) fn side_from(&self, local: Ip, remote: Ip) -> Result<Side, NetError> {
        match local {
            Ip::V4(a) if !local.is_unspecified() && !local.is_loopback() => {
                if remote.is_loopback() {
                    return Err(NetError::Unreachable);
                }
                let n = self.card_with(a).ok_or(NetError::AddressNotAvailable)?;
                Ok(Side::Card(n as u8))
            }
            _ => self.side_to(remote),
        }
    }

    /// Whether a socket may bind to `ip`: unspecified, loopback or the
    /// (IPv4) address of a card there.
    pub(super) fn may_bind(&self, ip: Ip) -> bool {
        ip.is_unspecified()
            || ip.is_loopback()
            || matches!(ip, Ip::V4(a) if self.card_with(a).is_some())
    }

    /// The address a socket of `scope` bound to `ip` takes on `side`: the
    /// address itself, or for an unspecified one the side's address of
    /// the scope's family (no address: any family, dual stack); None: it
    /// takes nothing on that side (no IPv6 address on the card yet).
    pub(super) fn side_address(
        &self,
        side: Side,
        ip: Ip,
        scope: Scope,
    ) -> Option<Option<IpAddress>> {
        if !ip.is_unspecified() {
            return Some(Some(ip.to_smoltcp()));
        }
        match (scope, side) {
            (Scope::Dual, _) => Some(None),
            (Scope::V4, Side::Lo) => Some(Some(Ip::V4([127, 0, 0, 1]).to_smoltcp())),
            // Whatever address the card has, now or later (none yet from
            // DHCP, a new lease's): a card has only IPv4 ones.
            (Scope::V4, Side::Card(_)) => Some(None),
            (Scope::V6, Side::Lo) => Some(Some(Ip::V6(Ip::LOOPBACK6).to_smoltcp())),
            (Scope::V6, Side::Card(_)) => None,
        }
    }

    fn listening_socket(
        &mut self,
        side: Side,
        local: Addr,
        scope: Scope,
        owner: &Owner,
    ) -> Result<Sock, NetError> {
        let addr = self.side_address(side, local.ip, scope).ok_or(NetError::AddressNotAvailable)?;
        let (mut socket, bill) = self.new_tcp(side, owner)?;
        let endpoint = IpListenEndpoint { addr, port: local.port };
        socket.listen(endpoint).map_err(|_| NetError::InvalidState)?;
        self.add(side, socket, bill)
    }

    /// Puts every listener's sockets in order (`tend`).
    fn tend_all(&mut self) {
        for i in 0..self.entries.len() {
            if matches!(self.entries[i], Some(Entry { kind: Kind::Listener(_), .. })) {
                self.tend(i);
            }
        }
    }

    /// Puts listener `i`'s sockets in order after smoltcp moved some: a
    /// listening socket that took a SYN joins the connections being opened
    /// (or, with the backlog full and WhenFull::Ignore, is dropped before
    /// it answered: the SYN goes unanswered); an opened connection joins
    /// the ready queue; one that went back to LISTEN (reset during the
    /// handshake) or closed goes; then each interface gets a fresh
    /// listening socket where it has none, while the backlog has room
    /// (always with WhenFull::Ignore). With WhenFull::Refuse and the
    /// backlog full, the listening sockets go: a SYN then finds none and
    /// the stack answers it with RST. Runs after every received packet,
    /// so the next SYN always meets a listener in order.
    fn tend(&mut self, i: usize) {
        let Some(Some(entry)) = self.entries.get_mut(i) else { return };
        let Kind::Listener(listener) = &mut entry.kind else { return };
        let mut l = core::mem::take(listener);
        let (local, scope) = (entry.local, entry.scope);
        // (A reference count, not an allocation.)
        let owner = entry.owner.clone();
        let id = SocketId { index: i as u32, generation: entry.generation };
        // Listening sockets that took a SYN.
        for slot in 0..l.catchers.len() {
            let Some(sock) = l.catchers[slot] else { continue };
            let state = self.tcp(sock).map(|t| t.state());
            if state == Some(State::Listen) {
                continue;
            }
            l.catchers[slot] = None;
            if state.is_some() && l.waiting() < l.backlog && l.opening.try_push(sock).is_ok() {
                // Its handshake's give-up time counts from now.
                if let Some(bill) = self.bill(sock) {
                    bill.since = time::monotonic_ns();
                }
                continue;
            }
            // Over the backlog (WhenFull::Ignore, or two interfaces'
            // sockets took one at once): forgotten before smoltcp sent
            // its SYN-ACK, as if the SYN never came.
            let remote = self.tcp(sock).and_then(|t| t.remote_endpoint()).map(Addr::from_endpoint);
            self.remove(sock);
            net_event("tcp syn ignored", id, local, remote);
        }
        // Connections being opened.
        let mut n = 0;
        while n < l.opening.len() {
            let sock = l.opening[n];
            match self.tcp(sock).map(|t| t.state()) {
                Some(State::SynReceived) => n += 1,
                Some(State::Established | State::CloseWait) => {
                    if l.ready.try_push((l.next_sequence, sock)).is_err() {
                        // No memory to queue it: it stays here, counted
                        // in the backlog, until the next look.
                        n += 1;
                        continue;
                    }
                    l.next_sequence = l.next_sequence.wrapping_add(1);
                    l.opening.remove(n);
                }
                // Back to LISTEN (a reset during the handshake), closed,
                // or gone: no connection came of it.
                _ => {
                    l.opening.remove(n);
                    self.remove(sock);
                }
            }
        }
        // Listening sockets where there is room.
        let room = l.waiting() < l.backlog || l.when_full == WhenFull::Ignore;
        let sides = self.sides_for(local.ip);
        for &side in sides.as_slice() {
            let slot = side.index();
            match l.catchers[slot] {
                None if room && self.side_address(side, local.ip, scope).is_some() => {
                    let fits = |p: &KArc<Block>| p.fits(Pool::NonPaged, owner.tcp_cost());
                    if l.over_quota && !owner.purse.as_ref().is_none_or(fits) {
                        continue;
                    }
                    // On failure (the budget, memory: logged; the owner's
                    // quota: logged by it) the interface refuses
                    // connections until a later look finds room.
                    match self.listening_socket(side, local, scope, &owner) {
                        Ok(sock) => {
                            l.catchers[slot] = Some(sock);
                            l.over_quota = false;
                        }
                        Err(e) => l.over_quota |= e == NetError::OverQuota,
                    }
                }
                Some(sock) if !room => {
                    self.remove(sock);
                    l.catchers[slot] = None;
                }
                _ => {}
            }
        }
        let full = l.waiting() >= l.backlog;
        if full && !l.full {
            net_event("tcp backlog full", id, local, None);
        }
        l.full = full;
        if let Some(Some(Entry { kind: Kind::Listener(listener), .. })) = self.entries.get_mut(i) {
            *listener = l;
        }
    }

    /// Gives up on peers that stopped answering (the give-up times above):
    /// a listener's half-open connections past HANDSHAKE_GIVE_UP_NS are
    /// reset and leave its backlog; a connection attempt past
    /// CONNECT_GIVE_UP_NS and a connection whose sent data has waited
    /// DATA_GIVE_UP_NS on a silent peer are reset and fail their owner's
    /// calls with TimedOut; a closed connection still finishing after
    /// ORPHAN_LIFE_NS is reset (and reaped by `reap`). Each leaves an
    /// `events=net` event and counts in `GAVE_UP`; a connect's also a log
    /// line. `now`: monotonic ns.
    fn give_up(&mut self, now: u64) {
        let past = |since: u64, limit: u64| now.saturating_sub(since) >= limit;
        let heard = |t: &tcp::Socket<'static>| t.last_heard().map(ns_of);
        for i in 0..self.entries.len() {
            let Some(entry) = self.entries[i].as_mut() else { continue };
            let id = SocketId { index: i as u32, generation: entry.generation };
            let local = entry.local;
            match &mut entry.kind {
                Kind::Listener(l) => {
                    let mut opening = core::mem::take(&mut l.opening);
                    let mut n = 0;
                    while n < opening.len() {
                        let sock = opening[n];
                        let since = self.bill(sock).map_or(now, |b| b.since);
                        let Some(t) = self.tcp(sock) else {
                            n += 1;
                            continue;
                        };
                        if t.state() != State::SynReceived || !past(since, HANDSHAKE_GIVE_UP_NS) {
                            n += 1;
                            continue;
                        }
                        let remote = t.remote_endpoint().map(Addr::from_endpoint);
                        // Reset; it lingers until the RST is out (`reap`).
                        t.abort();
                        opening.remove(n);
                        self.orphan(sock, now);
                        GAVE_UP[GAVE_UP_HANDSHAKE].fetch_add(1, Ordering::Relaxed);
                        net_event("tcp handshake given up", id, local, remote);
                    }
                    if let Some(Some(Entry { kind: Kind::Listener(l), .. })) =
                        self.entries.get_mut(i)
                    {
                        l.opening = opening;
                    }
                }
                Kind::Conn { sock, connected } => {
                    let (sock, connected) = (*sock, *connected);
                    let since = self.bill(sock).map_or(now, |b| b.since);
                    let Some(t) = self.tcp(sock) else { continue };
                    let (what, slot) = match t.state() {
                        State::SynSent | State::SynReceived
                            if !connected && past(since, CONNECT_GIVE_UP_NS) =>
                        {
                            ("tcp connect timed out", GAVE_UP_CONNECT)
                        }
                        State::Established | State::CloseWait
                            if t.send_queue() > 0
                                && heard(t).is_some_and(|h| past(h, DATA_GIVE_UP_NS)) =>
                        {
                            ("tcp connection timed out", GAVE_UP_DATA)
                        }
                        _ => continue,
                    };
                    let remote = t.remote_endpoint().map(Addr::from_endpoint);
                    t.abort();
                    if let Some(bill) = self.bill(sock) {
                        bill.timed_out = true;
                    }
                    GAVE_UP[slot].fetch_add(1, Ordering::Relaxed);
                    net_event(what, id, local, remote);
                    if slot == GAVE_UP_CONNECT {
                        let remote = remote.unwrap_or_default();
                        log!(
                            info,
                            "net: tcp connect from {}:{} to {}:{} gave up: no answer in {} s",
                            local.ip,
                            local.port,
                            remote.ip,
                            remote.port,
                            CONNECT_GIVE_UP_NS / SECOND_NS
                        );
                    }
                }
                _ => {}
            }
        }
        for n in 0..self.lingering.len() {
            let sock = self.lingering[n];
            let since = self.bill(sock).map_or(now, |b| b.since);
            let Some(t) = self.tcp(sock) else { continue };
            if matches!(t.state(), State::Closed | State::TimeWait) || !past(since, ORPHAN_LIFE_NS)
            {
                continue;
            }
            let local = t.local_endpoint().map(Addr::from_endpoint).unwrap_or_default();
            let remote = t.remote_endpoint().map(Addr::from_endpoint);
            t.abort();
            GAVE_UP[GAVE_UP_ORPHAN].fetch_add(1, Ordering::Relaxed);
            // No id: its owner closed it.
            crate::events::emit(
                crate::events::Category::Net,
                "tcp orphan reset",
                format_args!(r#""local":{local},"remote":{}"#, remote.unwrap_or_default()),
            );
        }
    }

    /// The earliest give-up time still ahead (`give_up`), as a delay from
    /// `now` in ms: the net thread must look then even if smoltcp has
    /// nothing to do (a connect whose SYN cannot leave, an orphan in
    /// FIN-WAIT-2). Data waiting on a silent peer needs nothing here:
    /// smoltcp retransmits it, and its timer brings the polls.
    fn next_give_up_ms(&mut self, now: u64) -> Option<u64> {
        let mut next: Option<u64> = None;
        let mut consider = |s: &mut Stack, sock: Sock, wanted: &[State], limit: u64| {
            let waiting = s.tcp(sock).is_some_and(|t| wanted.contains(&t.state()));
            if let Some(bill) = s.bill(sock).filter(|b| waiting && !b.timed_out) {
                let deadline = bill.since.saturating_add(limit);
                next = Some(next.map_or(deadline, |n| n.min(deadline)));
            }
        };
        for i in 0..self.entries.len() {
            match &self.entries[i] {
                Some(Entry { kind: Kind::Listener(l), .. }) => {
                    for n in 0..l.opening.len() {
                        let Some(Some(Entry { kind: Kind::Listener(l), .. })) = self.entries.get(i)
                        else {
                            break;
                        };
                        let Some(&sock) = l.opening.get(n) else { break };
                        consider(self, sock, &[State::SynReceived], HANDSHAKE_GIVE_UP_NS);
                    }
                }
                Some(Entry { kind: Kind::Conn { sock, connected: false }, .. }) => {
                    let sock = *sock;
                    consider(self, sock, &[State::SynSent, State::SynReceived], CONNECT_GIVE_UP_NS);
                }
                _ => {}
            }
        }
        for n in 0..self.lingering.len() {
            let sock = self.lingering[n];
            let closing = [State::FinWait1, State::FinWait2, State::Closing, State::LastAck];
            consider(self, sock, &closing, ORPHAN_LIFE_NS);
        }
        next.map(|n| n.saturating_sub(now).div_ceil(1_000_000))
    }

    /// `sock` is the stack's alone from now on (its owner closed it, or
    /// it was a listener's): it lingers until it has finished closing,
    /// for ORPHAN_LIFE_NS at most (`give_up`, `reap`).
    fn orphan(&mut self, sock: Sock, now: u64) {
        if self.lingering.try_push(sock).is_err() {
            self.remove(sock);
        } else {
            self.unbill(sock);
            if let Some(bill) = self.bill(sock) {
                bill.since = now;
            }
        }
    }

    /// Removes lingering sockets that have finished closing.
    fn reap(&mut self) {
        let mut i = 0;
        while i < self.lingering.len() {
            let sock = self.lingering[i];
            let done =
                self.tcp(sock).is_none_or(|s| matches!(s.state(), State::Closed | State::TimeWait));
            if done {
                self.lingering.swap_remove(i);
                self.remove(sock);
            } else {
                i += 1;
            }
        }
    }

    /// A summary of what an entry's owner could do now; a change wakes it.
    fn signature(&mut self, index: usize) -> u64 {
        let Some(entry) = self.entries[index].as_ref() else { return 0 };
        match entry.kind {
            Kind::Bound => 1,
            Kind::Listener(ref l) => 2 | (l.ready.len() as u64) << 8,
            Kind::Conn { sock, .. } => match self.tcp(sock) {
                Some(s) => {
                    3 | (s.state() as u64) << 4
                        | (s.recv_queue() as u64) << 12
                        | (s.send_queue() as u64) << 36
                }
                None => 0,
            },
            Kind::Udp(_) => super::udp::signature(self, index),
        }
    }

    /// One interface's turn: every received packet, each followed by the
    /// listeners' `tend` (so a SYN that a listening socket took is
    /// replaced before the next packet), then what the sockets send.
    /// Whether anything happened.
    fn poll_side(&mut self, side: Side) -> bool {
        let now = now();
        let mut busy = false;
        loop {
            let took = match side {
                Side::Lo => self.lo.ingress_one(now),
                Side::Card(n) => {
                    self.card_mut(usize::from(n)).is_some_and(|c| c.iface.ingress_one(now))
                }
            };
            if !took {
                break;
            }
            busy = true;
            self.tend_all();
        }
        busy |= match side {
            Side::Lo => self.lo.egress(now),
            Side::Card(n) => self.card_mut(usize::from(n)).is_some_and(|c| c.iface.egress(now)),
        };
        busy
    }

    /// Polls every interface; returns the tokens of changed entries.
    fn poll(&mut self, changed: &mut Vec<u64>) {
        POLLS.fetch_add(1, Ordering::Relaxed);
        // Peers given up on first, so that the resets go out below (and
        // `reap` then frees what is done).
        self.give_up(time::monotonic_ns());
        // Loopback traffic answers itself: poll until quiet (bounded).
        for _ in 0..64 {
            let mut busy = self.poll_side(Side::Lo);
            for n in 0..MAX_CARDS {
                if self.card(n).is_some_and(Nic::present) {
                    busy |= self.poll_side(Side::Card(n as u8));
                }
            }
            if !busy {
                break;
            }
        }
        // USB adapters unplugged or plugged in, each card's link going
        // down or coming back, then what its DHCP client heard (a lease,
        // or one lost: also the link's loss). The USB adapters' presence
        // and links are read together, so that one poll sees an unplugged
        // adapter as gone, not as a link down.
        let mut usb = [NO_ADAPTER; MAX_CARDS];
        let plugged = crate::usb::net_states(&mut usb);
        let usb = &usb[..plugged];
        self.tend_cards(usb, changed);
        for n in 0..MAX_CARDS {
            self.tend_link(n, usb, changed);
            self.tend_dhcp(n, changed);
        }
        // What timers did (a handshake given up, a socket closed).
        self.tend_all();
        self.reap();
        super::udp::drain(self);
        // Room for every entry's report (the table grows with the sockets).
        let _ = changed.try_reserve(self.entries.len());
        for i in 0..self.entries.len() {
            let signature = self.signature(i);
            if let Some(entry) = self.entries[i].as_mut()
                && entry.last != signature
            {
                // Recorded only once reported: without memory for the
                // report, the next poll reports it.
                if changed.try_push(entry.owner.token).is_ok() {
                    entry.last = signature;
                }
            }
        }
    }

    /// Notices card `n`'s link going down or coming back: logs it,
    /// reports it as an address change (the adapter's state is part of
    /// what GetAdaptersAddresses shows), and restarts its DHCP client:
    /// on the way down so that its lease is given up now (Windows
    /// releases a DHCP address when the cable is pulled), on the way up
    /// so that it asks for one at once rather than at its next retry. A
    /// static address goes with the link and comes back with it
    /// (`hold_static`).
    /// `usb`: the USB adapters plugged in, read with their links.
    fn tend_link(&mut self, n: usize, usb: &[Adapter], changed: &mut Vec<u64>) {
        let Some(c) = self.card_mut(n) else { return };
        let up = match (c.iface.dev.link_up(), c.usb) {
            (Some(up), _) => up,
            (None, Some(id)) => match usb.iter().find(|a| a.id == id) {
                Some(a) => a.link,
                None => return,
            },
            // Unplugged: `tend_cards` took it away, with its link.
            (None, None) => return,
        };
        if up == c.link {
            return;
        }
        c.link = up;
        let what = if up { "link up" } else { "link down" };
        let index = 2 + n;
        log!(info, "net: {what} (interface {index})");
        crate::events::emit(crate::events::Category::Net, what, format_args!(r#""index":{index}"#));
        if let Some(handle) = c.dhcp {
            c.iface.sockets.get_mut::<dhcpv4::Socket>(handle).reset();
        }
        c.hold_static(up, index);
        ADDRESS_CHANGES.fetch_add(1, Ordering::AcqRel);
        let _ = changed.try_push(ADDRESS_CHANGE_TOKEN);
    }

    /// Follows the USB adapters (`usb`, from `usb::net_states`): a card
    /// whose adapter is no longer plugged in goes (`card_gone`), an
    /// adapter no card drives is adopted (`card_came`); one replaced by
    /// another between two polls is both. A virtio-net card stays for
    /// the whole run.
    fn tend_cards(&mut self, usb: &[Adapter], changed: &mut Vec<u64>) {
        for n in 0..MAX_CARDS {
            let Some(id) = self.card(n).and_then(|c| c.usb) else { continue };
            if !usb.iter().any(|a| a.id == id) {
                self.card_gone(n, changed);
            }
        }
        for a in usb {
            if !self.cards.iter().flatten().any(|c| c.usb == Some(a.id)) {
                self.card_came(*a, changed);
            }
        }
    }

    /// Card `n`'s adapter was unplugged: its address, default route and
    /// lease go, its DHCP client is set aside for the next card in its
    /// slot, and it leaves the interface records (an unplugged adapter is
    /// not in GetAdaptersAddresses on Windows). Its sockets stay, as
    /// through a link that went down: a connection over it fails by its
    /// own timeouts. The other cards are not touched. Reported as an
    /// address change.
    fn card_gone(&mut self, n: usize, changed: &mut Vec<u64>) {
        use super::dhcp::Dotted;
        let Some(c) = self.card_mut(n) else { return };
        let id = c.usb.take();
        let m = c.mac;
        let index = 2 + n;
        log!(
            info,
            "net: the card is gone (usb adapter {}, mac {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}, interface {index})",
            id.unwrap_or(0),
            m[0],
            m[1],
            m[2],
            m[3],
            m[4],
            m[5]
        );
        crate::events::emit(
            crate::events::Category::Net,
            "card gone",
            format_args!(
                r#""id":{},"mac":"{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}","index":{index}"#,
                id.unwrap_or(0),
                m[0],
                m[1],
                m[2],
                m[3],
                m[4],
                m[5]
            ),
        );
        c.configure(None, 0, None);
        // What it held while its link was down goes with it: adopted
        // again, it is configured afresh (`card_came`).
        c.held = None;
        if let Some(handle) = c.dhcp.take()
            && let smoltcp::socket::Socket::Dhcpv4(client) = c.iface.sockets.remove(handle)
        {
            c.parked = Some(client);
        }
        if let Some(l) = c.lease.take() {
            log!(
                info,
                "net: dhcp: lease lost ({}/{}): the card is gone (interface {index})",
                Dotted(l.address),
                l.prefix
            );
            crate::events::emit(
                crate::events::Category::Net,
                "dhcp lost",
                format_args!(
                    r#""address":"{}","prefix":{},"why":"card gone","index":{index}"#,
                    Dotted(l.address),
                    l.prefix
                ),
            );
        }
        c.link = false;
        let any = self.any_card();
        super::CARD.store(any, Ordering::Relaxed);
        ADDRESS_CHANGES.fetch_add(1, Ordering::AcqRel);
        let _ = changed.try_push(ADDRESS_CHANGE_TOKEN);
    }

    /// Adopts adapter `a` as a card beside the others: in the slot its MAC
    /// address had, else a new one (`slot_for`), its interface made the
    /// first time; a DHCP client (the slot's set aside, reset, or a new
    /// one) or the static address; its link as the adapter says now; the
    /// UDP sockets bound to 0.0.0.0 given a socket on it (the listeners'
    /// come at their next `tend`). Reported as an address change.
    fn card_came(&mut self, a: Adapter, changed: &mut Vec<u64>) {
        let m = a.mac;
        let mut slots = [(None, false); MAX_CARDS];
        for (n, slot) in slots.iter_mut().enumerate() {
            if let Some(c) = self.card(n) {
                *slot = (Some(c.mac), c.present());
            }
        }
        // Told once per adapter: `tend_cards` offers it again every poll.
        let told = self.adapter_refused.replace(a.id) == Some(a.id);
        let Some(n) = slot_for(&slots, m) else {
            if told {
                return;
            }
            log!(
                warn,
                "net: the usb adapter on port {} (device {}) is not adopted: {MAX_CARDS} cards are in use",
                a.port,
                a.id
            );
            crate::events::emit(
                crate::events::Category::Net,
                "card refused",
                format_args!(r#""id":{},"port":{},"why":"cards in use""#, a.id, a.port),
            );
            return;
        };
        self.adapter_refused = None;
        let index = 2 + n;
        let hw = smoltcp::wire::EthernetAddress(m);
        let usb = Card::Usb(super::card::UsbNet { mac: m, id: a.id });
        let metric = super::route::interface_metric(usb.speed());
        match self.card_mut(n) {
            Some(c) => {
                c.iface.iface.set_hardware_addr(hw.into());
                c.iface.dev = usb;
                c.mac = m;
                c.metric = metric;
            }
            None => {
                let made = Iface::new(usb, hw.into(), None).and_then(|iface| {
                    crate::mm::heap::try_box(Nic {
                        iface,
                        mac: m,
                        ip: None,
                        prefix: 0,
                        gateway: None,
                        dhcp: None,
                        parked: None,
                        lease: None,
                        link: false,
                        held: None,
                        usb: None,
                        metric,
                    })
                    .ok()
                });
                match made {
                    Some(nic) => self.cards[n] = Some(nic),
                    None if told => return,
                    None => {
                        log!(
                            warn,
                            "net: the usb adapter on port {} is not adopted: no memory for its interface",
                            a.port
                        );
                        return;
                    }
                }
            }
        }
        // Another card there with the static address, on it or held
        // while its link is down: this one does without (two cards
        // cannot both be 10.0.2.15).
        let fixed = super::ADDRESS.octets();
        let static_taken = self.card_with(fixed).is_some()
            || self
                .cards
                .iter()
                .flatten()
                .any(|c| c.present() && c.held.is_some_and(|(ip, _, _)| ip == fixed));
        let dhcp_wanted = self.dhcp_wanted;
        let Some(c) = self.card_mut(n) else { return };
        c.usb = Some(a.id);
        // Its link as the adapter says it now: the first change
        // `tend_link` logs is a real one.
        c.link = a.link;
        let how = if let Some(settings) = dhcp_wanted {
            let client = match c.parked.take() {
                Some(mut client) => {
                    client.reset();
                    Some(client)
                }
                None => super::dhcp::client(settings),
            };
            match client {
                Some(client)
                    if c.iface.sockets.try_reserve(1).is_ok() && c.iface.sockets.has_room() =>
                {
                    // The stack's own: no entry, no bill, not counted.
                    c.dhcp = Some(c.iface.sockets.add(client));
                    "the address from DHCP"
                }
                client => {
                    c.parked = client;
                    log!(
                        warn,
                        "net: the DHCP client of interface {index} could not be made (no memory); no address"
                    );
                    "no address (no memory for a DHCP client)"
                }
            }
        } else if static_taken {
            log!(
                warn,
                "net: interface {index} has no address: the static {} is another card's (boot with net=dhcp)",
                super::ADDRESS
            );
            "no address (the static one is another card's)"
        } else {
            c.configure(
                Some(super::ADDRESS.octets()),
                super::PREFIX,
                Some(super::GATEWAY.octets()),
            );
            // Adopted with its link down: held until it comes up.
            if !c.link {
                c.hold_static(false, index);
            }
            "the static address"
        };
        log!(
            info,
            "net: usb {} adapter adopted (usb device {} on port {}), mac {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}, interface {index}, link {}, metric {metric}, {how}",
            a.model.name(),
            a.id,
            a.port,
            m[0],
            m[1],
            m[2],
            m[3],
            m[4],
            m[5],
            if c.link { "up" } else { "down" }
        );
        crate::events::emit(
            crate::events::Category::Net,
            "card adopted",
            format_args!(
                r#""id":{},"port":{},"mac":"{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}","index":{index}"#,
                a.id, a.port, m[0], m[1], m[2], m[3], m[4], m[5]
            ),
        );
        super::udp::extend(self, Side::Card(n as u8));
        super::CARD.store(true, Ordering::Relaxed);
        ADDRESS_CHANGES.fetch_add(1, Ordering::AcqRel);
        let _ = changed.try_push(ADDRESS_CHANGE_TOKEN);
    }

    /// Applies what card `n`'s DHCP client reports: a lease's address
    /// and default route, or no address once a lease is lost; reports
    /// the change (ADDRESS_CHANGE_TOKEN in `changed`). An ACK that keeps
    /// the lease's configuration renews it: new times, no change.
    fn tend_dhcp(&mut self, n: usize, changed: &mut Vec<u64>) {
        let index = 2 + n;
        let Some(c) = self.card_mut(n) else { return };
        let Some(handle) = c.dhcp else { return };
        let socket = c.iface.sockets.get_mut::<dhcpv4::Socket>(handle);
        // The client's cap (`dhcp_max_lease=`): the lease it holds.
        let max = socket.max_lease_duration().map(|d| u32::try_from(d.secs()).unwrap_or(u32::MAX));
        let lease = match socket.poll() {
            None => return,
            Some(dhcpv4::Event::Configured(config)) => {
                Some(super::dhcp::Lease::of(&config, time::system_time(), max))
            }
            // No lease held, none lost: a new client's first report is
            // "deconfigured", and so is a reset one's before it had a
            // lease (a link down from boot). Nothing changed.
            Some(dhcpv4::Event::Deconfigured) if c.lease.is_none() => return,
            Some(dhcpv4::Event::Deconfigured) => None,
        };
        use super::dhcp::{Dotted, DottedList};
        if let (Some(held), Some(l)) = (c.lease, lease)
            && held.renewed_by(&l)
        {
            // The address, route and DNS servers stand; only the
            // interface records' times are new (GetAdaptersInfo's
            // LeaseObtained and LeaseExpires). NotifyAddrChange's table
            // (addresses to interfaces) did not change: not reported.
            log!(
                info,
                "net: dhcp: lease {}/{} renewed from {}, for {} s (interface {index})",
                Dotted(l.address),
                l.prefix,
                Dotted(l.server),
                l.seconds
            );
            crate::events::emit(
                crate::events::Category::Net,
                "dhcp renewed",
                format_args!(
                    r#""address":"{}","prefix":{},"server":"{}","seconds":{},"index":{index}"#,
                    Dotted(l.address),
                    l.prefix,
                    Dotted(l.server),
                    l.seconds
                ),
            );
            c.lease = Some(l);
            return;
        }
        match lease {
            Some(l) => {
                c.configure(Some(l.address), l.prefix, l.gateway);
                let gateway = l.gateway.unwrap_or([0; 4]);
                log!(
                    info,
                    "net: dhcp: lease {}/{} from {}, gateway {}, dns {}, for {} s (interface {index})",
                    Dotted(l.address),
                    l.prefix,
                    Dotted(l.server),
                    Dotted(gateway),
                    DottedList(l.dns()),
                    l.seconds
                );
                crate::events::emit(
                    crate::events::Category::Net,
                    "dhcp lease",
                    format_args!(
                        r#""address":"{}","prefix":{},"server":"{}","gateway":"{}","seconds":{},"index":{index}"#,
                        Dotted(l.address),
                        l.prefix,
                        Dotted(l.server),
                        Dotted(gateway),
                        l.seconds
                    ),
                );
            }
            None => {
                let (address, prefix) = c.lease.map_or(([0; 4], 0), |l| (l.address, l.prefix));
                c.configure(None, 0, None);
                log!(
                    info,
                    "net: dhcp: lease lost ({}/{prefix}) on interface {index}",
                    Dotted(address)
                );
                crate::events::emit(
                    crate::events::Category::Net,
                    "dhcp lost",
                    format_args!(
                        r#""address":"{}","prefix":{prefix},"index":{index}"#,
                        Dotted(address)
                    ),
                );
            }
        }
        c.lease = lease;
        ADDRESS_CHANGES.fetch_add(1, Ordering::AcqRel);
        // Reported with the sockets' changes (room was reserved for them;
        // without it the waiters find the count changed at their next
        // look).
        let _ = changed.try_push(ADDRESS_CHANGE_TOKEN);
    }

    /// The cards are to interrupt from here on (`on`), or need not:
    /// whether one has something already (`VirtioNet::watch`).
    fn watch(&mut self, on: bool) -> bool {
        self.cards.iter_mut().flatten().fold(false, |any, c| c.iface.dev.watch(on) | any)
    }

    fn poll_delay_ms(&mut self) -> Option<u64> {
        let now = now();
        let lo = self.lo.iface.poll_delay(now, &self.lo.sockets);
        // A card interrupts for a frame, but not for a link that went or
        // for having been reset; one that does not interrupt is polled.
        let cards = self.cards.iter().flatten().filter(|c| c.present());
        let cards = cards.map(|c| if c.iface.dev.interrupts().is_some() { 100 } else { 1 });
        let cards = cards.min().map(smoltcp::time::Duration::from_millis);
        let smoltcp = match (lo, cards) {
            (Some(a), Some(b)) => Some(a.min(b).total_millis()),
            (a, b) => a.or(b).map(|d| d.total_millis()),
        };
        match (smoltcp, self.next_give_up_ms(time::monotonic_ns())) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }
}

/// An empty entry of `usb::net_states`' list.
const NO_ADAPTER: Adapter = Adapter {
    id: 0,
    port: 0,
    mac: [0; 6],
    model: crate::usb::cdc::Model::Ecm,
    link: false,
    used: false,
};

/// The card's client takes over the lease the previous kernel carried
/// (`dhcp::restore`): bound to it, the address on the card, renewing at
/// the carried T1. Returns the lease, or None (logged) when it is not
/// kept and the client asks from scratch.
fn adopt_lease(
    nic: &mut Nic,
    client: SocketHandle,
    carried: &super::dhcp::Carried,
) -> Option<super::dhcp::Lease> {
    use super::dhcp::{Dotted, DottedList};
    let l = carried.lease;
    let now_ns = time::monotonic_ns();
    let mac = nic.mac;
    let socket = nic.iface.sockets.get_mut::<dhcpv4::Socket>(client);
    if let Err(e) = super::dhcp::restore(socket, carried, mac, now_ns) {
        log!(
            info,
            "net: dhcp: the carried lease {}/{} is not kept ({}); asking for an address",
            Dotted(l.address),
            l.prefix,
            e.why()
        );
        crate::events::emit(
            crate::events::Category::Net,
            "dhcp not kept",
            format_args!(
                r#""address":"{}","prefix":{},"why":"{}""#,
                Dotted(l.address),
                l.prefix,
                e.why()
            ),
        );
        return None;
    }
    nic.configure(Some(l.address), l.prefix, l.gateway);
    let (left, renewal) = (carried.seconds_left(now_ns), carried.seconds_to_renewal(now_ns));
    log!(
        info,
        "net: dhcp: lease {}/{} from {} carried from the previous kernel, gateway {}, dns {}, \
         {left} of {} s left, {} in {renewal} s",
        Dotted(l.address),
        l.prefix,
        Dotted(l.server),
        Dotted(l.gateway.unwrap_or([0; 4])),
        DottedList(l.dns()),
        l.seconds,
        if carried.rebinding { "rebinding" } else { "renewing" },
    );
    crate::events::emit(
        crate::events::Category::Net,
        "dhcp carried",
        format_args!(
            r#""address":"{}","prefix":{},"server":"{}","seconds":{},"left":{left},"renewal":{renewal}"#,
            Dotted(l.address),
            l.prefix,
            Dotted(l.server),
            l.seconds
        ),
    );
    Some(l)
}

/// The lease the handover's card's client holds (`Stack::boot_card`;
/// another card's lease is not carried: its client asks again in the
/// next kernel), to carry across a kernel handover (None: no card, no
/// DHCP, or no lease yet).
pub fn carry_lease() -> Option<super::dhcp::Carried> {
    let mut stack = STACK.lock();
    let s = stack.as_mut()?;
    let n = s.boot_card()?;
    let c = s.card_mut(n)?;
    let (handle, lease) = (c.dhcp?, c.lease?);
    let bound = c.iface.sockets.get_mut::<dhcpv4::Socket>(handle).bound()?;
    Some(super::dhcp::Carried::of(&bound, &lease, c.mac))
}

pub(super) fn with_stack<R>(
    f: impl FnOnce(&mut Stack) -> Result<R, NetError>,
) -> Result<R, NetError> {
    let result = with_stack_quiet(f);
    kick();
    result
}

/// `with_stack` for calls that queue nothing (no reason to poll).
pub(super) fn with_stack_quiet<R>(
    f: impl FnOnce(&mut Stack) -> Result<R, NetError>,
) -> Result<R, NetError> {
    match STACK.lock().as_mut() {
        Some(stack) => f(stack),
        None => Err(NetError::Unreachable),
    }
}

/// Wakes the net thread to poll now (something was queued).
pub fn kick() {
    KICKED.store(true, Ordering::Release);
    let id = NET_THREAD.load(Ordering::Acquire);
    if id != u64::MAX {
        sched::wake(sched::ThreadId::from_raw(id as usize));
    }
}

/// A card's IPv4 configuration, as the interface records report it.
#[derive(Clone, Copy, Default)]
pub struct Ethernet {
    /// Its address (0.0.0.0: none yet, DHCP has not given one).
    pub ip: [u8; 4],
    pub prefix: u8,
    pub mac: [u8; 6],
    /// The default gateway (0.0.0.0: none).
    pub gateway: [u8; 4],
    /// The DNS servers (the static configuration's, or the lease's).
    pub dns: [[u8; 4]; super::dhcp::MAX_DNS],
    pub dns_count: usize,
    /// Whether the address is DHCP's (`net=dhcp`), and its lease.
    pub dhcp: bool,
    pub lease: Option<super::dhcp::Lease>,
    /// Whether its link is up.
    pub link: bool,
    /// Its slot (`Stack::cards`): IfIndex 2 + n, NetLuidIndex 32768 + n.
    pub number: u32,
    /// Its link speed (bits/s) and interface metric (`route`).
    pub speed: u64,
    pub metric: u32,
}

/// The cards there now, in interface order, into `out`; how many (a USB
/// adapter's while it is plugged in).
pub fn ethernets(out: &mut [Ethernet; MAX_CARDS]) -> usize {
    let stack = STACK.lock();
    let Some(s) = stack.as_ref() else { return 0 };
    let mut len = 0;
    for n in 0..MAX_CARDS {
        let Some(c) = s.card(n).filter(|c| c.present()) else { continue };
        let dhcp = c.dhcp.is_some();
        let mut e = Ethernet {
            ip: c.ip.unwrap_or([0; 4]),
            prefix: c.prefix,
            mac: c.mac,
            gateway: c.gateway.unwrap_or([0; 4]),
            dns: [super::DNS.octets(), [0; 4], [0; 4]],
            dns_count: usize::from(c.ip.is_some()),
            dhcp,
            lease: c.lease,
            link: c.link,
            number: n as u32,
            speed: c.iface.dev.speed(),
            metric: c.metric,
        };
        if dhcp {
            let l = c.lease;
            e.dns = l.map_or([[0; 4]; super::dhcp::MAX_DNS], |l| l.dns);
            e.dns_count = l.map_or(0, |l| l.dns_count);
        }
        out[len] = e;
        len += 1;
    }
    len
}

/// The interfaces for the state dump: each card (there or not, its MAC,
/// interface number, link, address, gateway, metric and lease).
pub fn dump() {
    use super::dhcp::Dotted;
    let stack = STACK.lock();
    let Some(s) = stack.as_ref() else {
        info!("statedump: net: no stack");
        return;
    };
    let changes = address_changes();
    if s.cards.iter().all(Option::is_none) {
        info!("statedump: net: loopback only; no card ({changes} address changes)");
        return;
    }
    /// How a card's address is configured, for the line below.
    struct How(bool, Option<([u8; 4], u32, u64)>, Option<u32>, bool);
    impl core::fmt::Display for How {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            if let Some(id) = self.2 {
                write!(f, "usb device {id}, ")?;
            }
            match (self.0, self.1) {
                (false, _) if self.3 => f.write_str("static, held while the link is down"),
                (false, _) => f.write_str("static"),
                (true, None) => f.write_str("dhcp, no lease"),
                (true, Some((server, seconds, left))) => {
                    write!(f, "dhcp lease from {} for {seconds} s, {left} s left", Dotted(server))
                }
            }
        }
    }
    for n in 0..MAX_CARDS {
        let Some(c) = s.card(n) else { continue };
        let m = c.mac;
        if !c.present() {
            info!(
                "statedump: net: interface {}: absent (its usb adapter unplugged; mac {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x})",
                n + 2,
                m[0],
                m[1],
                m[2],
                m[3],
                m[4],
                m[5]
            );
            continue;
        }
        let lease = c.lease.map(|l| {
            let left = l.expires().saturating_sub(time::system_time()) / 10_000_000;
            (l.server, l.seconds, left)
        });
        info!(
            "statedump: net: interface {}: {} mac {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}, link {}, address {}/{}{}, gateway {}, metric {}, {}",
            n + 2,
            c.iface.dev.kind(),
            m[0],
            m[1],
            m[2],
            m[3],
            m[4],
            m[5],
            if c.link { "up" } else { "down" },
            Dotted(c.ip.unwrap_or([0; 4])),
            c.prefix,
            if c.ip.is_none() { " (none)" } else { "" },
            Dotted(c.gateway.unwrap_or([0; 4])),
            c.metric,
            How(s.dhcp_wanted.is_some(), lease, c.usb, c.held.is_some())
        );
    }
    info!("statedump: net: {changes} address changes");
}

/// Sets the function told about readiness changes (with the token given
/// when the socket was made).
pub fn set_notify(hook: fn(u64)) {
    *NOTIFY.lock() = Some(hook);
}

/// Starts the stack: loopback always, the card found at boot if `card`
/// is given, in slot 0 (its address from DHCP with `dhcp`'s settings,
/// else the static one; USB adapters plugged in, then or later, are
/// adopted by the poll: `tend_cards`), and the `net` thread. `carried`: the lease the previous kernel's client held (a
/// kernel handover), which the client takes over instead of asking.
pub fn start(
    card: Option<Card>,
    dhcp: Option<super::dhcp::Settings>,
    carried: Option<&super::dhcp::Carried>,
) -> Result<(), NetError> {
    let lo = Iface::new(
        Loopback::new(),
        HardwareAddress::Ip,
        Some(IpCidr::new(IpAddress::Ipv4(LOOPBACK), 8)),
    )
    .map(|mut lo| {
        // ::1 beside 127.0.0.1 (N3 step 1).
        lo.iface.update_ip_addrs(|addrs| {
            let _ = addrs.push(IpCidr::new(Ip::V6(Ip::LOOPBACK6).to_smoltcp(), 128));
        });
        lo
    })
    .ok_or(NetError::NoMemory)?;
    // A USB adapter's id (it may go, and more may come: `tend_cards`).
    let usb_id = match card {
        Some(Card::Usb(ref u)) => Some(u.id),
        _ => None,
    };
    let mut cards: [Option<alloc::boxed::Box<Nic>>; MAX_CARDS] = Default::default();
    if let Some(card) = card {
        let mac = card.mac();
        let metric = super::route::interface_metric(card.speed());
        let hw = smoltcp::wire::EthernetAddress(mac);
        let iface = Iface::new(card, hw.into(), None).ok_or(NetError::NoMemory)?;
        let mut nic = crate::mm::heap::try_box(Nic {
            iface,
            mac,
            ip: None,
            prefix: 0,
            gateway: None,
            dhcp: None,
            parked: None,
            lease: None,
            link: true,
            held: None,
            usb: usb_id,
            metric,
        })
        .map_err(|_| NetError::NoMemory)?;
        if let Some(settings) = dhcp {
            // No address until the DHCP client has a lease (`tend_dhcp`).
            let socket = super::dhcp::client(settings).ok_or(NetError::NoMemory)?;
            let sockets = &mut nic.iface.sockets;
            if sockets.try_reserve(1).is_err() || !sockets.has_room() {
                return Err(NetError::NoMemory);
            }
            // The stack's own: no entry, no bill, not counted.
            let handle = sockets.add(socket);
            nic.dhcp = Some(handle);
            if let Some(c) = carried {
                nic.lease = adopt_lease(&mut nic, handle, c);
            }
        } else {
            nic.configure(
                Some(super::ADDRESS.octets()),
                super::PREFIX,
                Some(super::GATEWAY.octets()),
            );
        }
        cards[0] = Some(nic);
    }
    *STACK.lock() = Some(Stack {
        lo,
        cards,
        dhcp_wanted: dhcp,
        entries: Vec::new(),
        lingering: Vec::new(),
        next_port: *EPHEMERAL.start(),
        next_generation: 1,
        budget: buffer_budget(),
        bytes: 0,
        bills: Vec::new(),
        refused_logged: false,
        adapter_refused: None,
    });
    let id = sched::spawn("net", net_thread, 0).map_err(|_| NetError::NoMemory)?;
    NET_THREAD.store(id.as_usize() as u64, Ordering::Release);
    Ok(())
}

fn net_thread(_: usize) {
    let mut changed: Vec<u64> = Vec::new();
    if changed.try_reserve(MIN_SOCKETS * 2).is_err() {
        crate::warn!("net: out of memory; the network thread stops");
        return;
    }
    loop {
        if FROZEN.load(Ordering::SeqCst) {
            // Stopped for a kernel handover (`stop`): no frame is taken
            // and nothing is acknowledged until `restart` (or the jump).
            PARKED.store(true, Ordering::SeqCst);
            sched::prepare_wait(Some(time::ticks() + (10 * time::TICK_HZ / 1000).max(1)));
            sched::wait();
            continue;
        }
        KICKED.store(false, Ordering::Release);
        changed.clear();
        let delay = {
            let mut guard = STACK.lock();
            let Some(stack) = guard.as_mut() else { return };
            stack.watch(false);
            stack.poll(&mut changed);
            if stack.watch(true) {
                KICKED.store(true, Ordering::Release);
            }
            stack.poll_delay_ms()
        };
        let hook = *NOTIFY.lock();
        for &token in &changed {
            // A kernel thread's own socket (`Owner::thread`): the thread
            // is woken to look at it; the rest are the hook's (AFD's).
            if token & WAKE_THREAD != 0 {
                sched::wake(sched::ThreadId::from_raw((token & !WAKE_THREAD) as usize));
            } else if let Some(hook) = hook {
                hook(token);
            }
        }
        let deadline = delay.map(|ms| time::ticks() + ms.max(1) * time::TICK_HZ / 1000);
        sched::prepare_wait(deadline);
        if KICKED.load(Ordering::Acquire) {
            // Kicked since the poll started: poll again at once.
            sched::wake(sched::current());
        }
        sched::wait();
    }
}

/// Binds a socket to `local` (port 0: an ephemeral port) for `owner`
/// (its token is passed to the notify hook).
pub fn bind(local: Addr, owner: impl Into<Owner>) -> Result<SocketId, NetError> {
    bind_scoped(local, Scope::of(local.ip), owner)
}

/// The same for a socket of `scope` (an IPv6 one with or without
/// IPV6_V6ONLY: `nt::afd`).
pub fn bind_scoped(
    local: Addr,
    scope: Scope,
    owner: impl Into<Owner>,
) -> Result<SocketId, NetError> {
    let owner = owner.into();
    with_stack(|s| {
        if !s.may_bind(local.ip) {
            return Err(NetError::AddressNotAvailable);
        }
        let port = match local.port {
            0 => s.ephemeral_port(false, scope)?,
            p if s.port_in_use(p, false, scope) => return Err(NetError::AddressInUse),
            p => p,
        };
        s.insert(owner, Addr { ip: local.ip, port }, scope, Kind::Bound)
    })
}

/// Changes the owner of bound or listening socket `id` (its buffers'
/// sizes: SO_RCVBUF and SO_SNDBUF set after bind) for the sockets it
/// makes from now on: a listener's next listening sockets and
/// connections, a bound socket's connection; sockets it holds already
/// keep their buffers and charge. InvalidState for a connection or a
/// datagram socket: their buffers were made whole at the start.
pub fn set_owner(id: SocketId, owner: impl Into<Owner>) -> Result<(), NetError> {
    let owner = owner.into();
    with_stack_quiet(|s| {
        let entry = s.entry(id)?;
        match entry.kind {
            Kind::Bound | Kind::Listener(_) => {
                entry.owner = owner;
                Ok(())
            }
            Kind::Conn { .. } | Kind::Udp(_) => Err(NetError::InvalidState),
        }
    })
}

/// Turns a bound socket into a listener that lets up to `backlog`
/// connections wait (1 to MAX_BACKLOG; the personality maps what its
/// programs ask: `nt::afd`, `lx::socket`), and does `when_full` with a
/// request beyond them. A listener already listening is left as it is
/// (Windows keeps the first backlog).
pub fn listen(id: SocketId, backlog: usize, when_full: WhenFull) -> Result<(), NetError> {
    with_stack(|s| {
        let entry = s.entry(id)?;
        match entry.kind {
            Kind::Bound => {}
            Kind::Listener(_) => return Ok(()),
            Kind::Conn { .. } | Kind::Udp(_) => return Err(NetError::InvalidState),
        }
        let backlog = backlog.clamp(1, MAX_BACKLOG);
        entry.kind = Kind::Listener(Listener {
            backlog,
            when_full,
            next_sequence: 1,
            ..Listener::default()
        });
        let quota_refusals = s.entry(id)?.owner.purse.as_ref().map_or(0, |p| p.refused());
        s.tend(id.index as usize);
        let entry = s.entry(id)?;
        let over_quota = entry.owner.purse.as_ref().is_some_and(|p| p.refused() > quota_refusals);
        let Kind::Listener(l) = &mut entry.kind else { return Err(NetError::NoSocket) };
        if l.catchers.iter().all(Option::is_none) {
            // Not one listening socket (the budget or memory, logged by
            // `Stack::refused`; the owner's quota, logged by it): the
            // listen fails, the socket stays bound.
            entry.kind = Kind::Bound;
            return Err(if over_quota { NetError::OverQuota } else { NetError::NoMemory });
        }
        Ok(())
    })
}

/// The oldest established connection waiting on a listener: its sequence
/// number and remote address.
pub fn pending(id: SocketId) -> Result<(u32, Addr), NetError> {
    with_stack_quiet(|s| {
        let Kind::Listener(l) = &s.entry(id)?.kind else {
            return Err(NetError::InvalidState);
        };
        let &(sequence, sock) = l.ready.first().ok_or(NetError::WouldBlock)?;
        let remote = s.tcp(sock).and_then(|t| t.remote_endpoint()).ok_or(NetError::Reset)?;
        Ok((sequence, Addr::from_endpoint(remote)))
    })
}

/// Takes the pending connection `sequence` off a listener as a new socket
/// for `owner` (its buffers are charged to it from now on; over its
/// quota, OverQuota and the connection stays pending).
pub fn accept(id: SocketId, sequence: u32, owner: impl Into<Owner>) -> Result<SocketId, NetError> {
    let owner = owner.into();
    with_stack(|s| {
        s.entries.try_reserve(1).map_err(|_| NetError::NoMemory)?;
        let Kind::Listener(l) = &mut s.entry(id)?.kind else {
            return Err(NetError::InvalidState);
        };
        let pos = l.ready.iter().position(|&(q, _)| q == sequence).ok_or(NetError::InvalidState)?;
        let sock = l.ready[pos].1;
        s.rebill(sock, &owner)?;
        let Kind::Listener(l) = &mut s.entry(id)?.kind else {
            return Err(NetError::InvalidState);
        };
        let (_, sock) = l.ready.remove(pos);
        s.entry(id)?.last = STALE;
        // Room in the backlog: a listening socket again before the next
        // SYN comes (WhenFull::Refuse took them away while it was full).
        s.tend(id.index as usize);
        let local = s.tcp(sock).and_then(|t| t.local_endpoint()).map(Addr::from_endpoint);
        let remote = s.tcp(sock).and_then(|t| t.remote_endpoint()).map(Addr::from_endpoint);
        let local = local.unwrap_or_default();
        match s.insert(owner, local, Scope::of(local.ip), Kind::Conn { sock, connected: true }) {
            Ok(new) => {
                net_event("tcp accept", new, local, remote);
                Ok(new)
            }
            Err(e) => {
                s.remove(sock);
                Err(e)
            }
        }
    })
}

/// Starts connecting to `remote` for `owner` (its buffers' sizes now;
/// binding first if needed). Completion: `connected`.
pub fn connect(
    id: Option<SocketId>,
    remote: Addr,
    owner: impl Into<Owner>,
) -> Result<SocketId, NetError> {
    let owner = owner.into();
    let (id, implicit) = match id {
        Some(id) => (id, false),
        // The unspecified address of the remote's family.
        None => (bind(Addr { ip: remote.ip.unspecified_like(), port: 0 }, owner.clone())?, true),
    };
    let r = with_stack(|s| {
        let bound = s.entry(id)?.local.ip;
        let side = s.side_from(bound, remote.ip)?;
        let card_ip = s.card_at(side).and_then(|c| c.ip);
        let entry = s.entry(id)?;
        if !matches!(entry.kind, Kind::Bound) {
            return Err(NetError::InvalidState);
        }
        let mut local = entry.local;
        if local.ip.is_unspecified() {
            local.ip = match side {
                Side::Lo => remote.ip.loopback_like(),
                Side::Card(_) => Ip::V4(card_ip.ok_or(NetError::Unreachable)?),
            };
        }
        let (mut socket, bill) = s.new_tcp(side, &owner)?;
        let context = match side {
            Side::Lo => s.lo.iface.context(),
            Side::Card(n) => {
                s.card_mut(usize::from(n)).ok_or(NetError::Unreachable)?.iface.iface.context()
            }
        };
        socket
            .connect(context, remote.endpoint(), local.endpoint())
            .map_err(|_| NetError::InvalidState)?;
        let sock = s.add(side, socket, bill)?;
        let entry = s.entry(id)?;
        entry.owner = owner;
        entry.local = local;
        entry.kind = Kind::Conn { sock, connected: false };
        net_event("tcp connect", id, local, Some(remote));
        Ok(id)
    });
    // A binding made here for the attempt goes with it: the caller has no
    // id to close (its port would stay taken until reboot).
    if r.is_err() && implicit {
        close(id, true);
    }
    r
}

/// Whether a connection attempt finished: Ok once established,
/// WouldBlock while in progress, Refused if the peer said no.
pub fn connected(id: SocketId) -> Result<(), NetError> {
    with_stack(|s| {
        let Kind::Conn { sock, connected } = s.entry(id)?.kind else {
            return Err(NetError::InvalidState);
        };
        if connected {
            return Ok(());
        }
        let state = s.tcp(sock).ok_or(NetError::NoSocket)?.state();
        match state {
            State::SynSent | State::SynReceived => Err(NetError::WouldBlock),
            State::Closed if s.bill(sock).is_some_and(|b| b.timed_out) => Err(NetError::TimedOut),
            State::Closed => Err(NetError::Refused),
            _ => {
                if let Kind::Conn { connected, .. } = &mut s.entry(id)?.kind {
                    *connected = true;
                }
                Ok(())
            }
        }
    })
}

/// Runs `f` on a connection's socket and its byte counts.
fn on_conn<R>(
    s: &mut Stack,
    id: SocketId,
    f: impl FnOnce(&mut tcp::Socket<'static>, &mut Bytes) -> Result<R, NetError>,
) -> Result<R, NetError> {
    let entry = s.entry(id)?;
    let Kind::Conn { sock, connected } = entry.kind else {
        return Err(NetError::NotConnected);
    };
    let mut bytes = entry.bytes;
    if s.bill(sock).is_some_and(|b| b.timed_out) {
        return Err(NetError::TimedOut);
    }
    let socket = s.tcp(sock).ok_or(NetError::NoSocket)?;
    if !connected && matches!(socket.state(), State::SynSent | State::SynReceived) {
        return Err(NetError::NotConnected);
    }
    let r = f(socket, &mut bytes)?;
    s.entry(id)?.bytes = bytes;
    Ok(r)
}

/// A question to a connection's socket.
fn ask<R>(
    id: SocketId,
    f: impl FnOnce(&tcp::Socket<'static>) -> Result<R, NetError>,
) -> Result<R, NetError> {
    with_stack_quiet(|s| on_conn(s, id, |t, _| f(t)))
}

/// Something done to a connection's socket, which the net thread is to
/// poll for.
fn conn<R>(
    id: SocketId,
    f: impl FnOnce(&mut tcp::Socket<'static>, &mut Bytes) -> Result<R, NetError>,
) -> Result<R, NetError> {
    conn_told(id, |t, bytes| f(t, bytes).map(|r| (r, true)))
}

/// The same where `f` says whether the net thread is to poll now. A
/// failure changed nothing. **Invariant**: a call that changed nothing
/// neither wakes the net thread nor has the socket reported; the report
/// has waiting requests tried again, which would ask for the next.
fn conn_told<R>(
    id: SocketId,
    f: impl FnOnce(&mut tcp::Socket<'static>, &mut Bytes) -> Result<(R, bool), NetError>,
) -> Result<R, NetError> {
    let (r, poll) = with_stack_quiet(|s| {
        let done = on_conn(s, id, f)?;
        // What the owner does to the socket is not seen by the net thread:
        // the next poll must report the socket whatever it finds.
        s.entry(id)?.last = STALE;
        Ok(done)
    })?;
    if poll {
        kick();
    }
    Ok(r)
}

/// How many bytes `send` would take now; it fails as `send` does.
pub fn writable(id: SocketId) -> Result<usize, NetError> {
    ask(id, |t| {
        if !t.may_send() {
            return Err(cannot_send(t));
        }
        match t.send_capacity() - t.send_queue() {
            0 => Err(NetError::WouldBlock),
            room => Ok(room),
        }
    })
}

/// How many bytes `recv` would give now: 0 at the end of the stream,
/// WouldBlock if none yet.
pub fn readable(id: SocketId) -> Result<usize, NetError> {
    ask(id, |t| match t.recv_queue() {
        0 if t.may_recv() => Err(NetError::WouldBlock),
        queued => Ok(queued),
    })
}

fn cannot_send(t: &tcp::Socket<'static>) -> NetError {
    if t.state() == State::Closed { NetError::Reset } else { NetError::InvalidState }
}

/// Queues bytes for sending; returns how many fit (WouldBlock if none).
pub fn send(id: SocketId, data: &[u8]) -> Result<usize, NetError> {
    conn(id, |t, bytes| {
        if !t.may_send() {
            return Err(cannot_send(t));
        }
        match t.send_slice(data) {
            Ok(0) if !data.is_empty() => Err(NetError::WouldBlock),
            Ok(n) => {
                bytes.sent += n as u64;
                Ok(n)
            }
            Err(_) => Err(NetError::InvalidState),
        }
    })
}

/// Takes received bytes; Ok(0) at end of stream, WouldBlock if none yet.
/// The net thread is to poll if the peer may be waiting for room (the
/// buffer was more than half full: with less in it the next segment's
/// acknowledgement says it in time), or if there is something to report:
/// more to read, or the end of the stream.
pub fn recv(id: SocketId, out: &mut [u8]) -> Result<usize, NetError> {
    conn_told(id, |t, bytes| {
        if t.can_recv() {
            let full = t.recv_queue() > t.recv_capacity() / 2;
            let n = t.recv_slice(out).map_err(|_| NetError::Reset)?;
            bytes.received += n as u64;
            let news = t.recv_queue() > 0 || t.state() != State::Established;
            return Ok((n, full || news));
        }
        if t.may_recv() {
            return Err(NetError::WouldBlock);
        }
        // Nothing buffered and nothing more coming: end of stream.
        // TODO: tell a reset (WSAECONNRESET on Windows) from a FIN; smoltcp
        // ends both in CLOSED.
        Ok((0, false))
    })
}

/// `recv` that leaves the bytes in the socket (MSG_PEEK).
pub fn peek(id: SocketId, out: &mut [u8]) -> Result<usize, NetError> {
    conn(id, |t, _| {
        if t.can_recv() {
            return t.peek_slice(out).map_err(|_| NetError::Reset);
        }
        if t.may_recv() { Err(NetError::WouldBlock) } else { Ok(0) }
    })
}

/// Stops sending (FIN after the queued bytes); `events=net` "tcp
/// shutdown" with the byte counts (`bytes_event`).
pub fn shutdown_send(id: SocketId) -> Result<(), NetError> {
    let (local, remote, bytes) = conn(id, |t, bytes| {
        t.close();
        let local = t.local_endpoint().map(Addr::from_endpoint).unwrap_or_default();
        let remote = t.remote_endpoint().map(Addr::from_endpoint);
        let b = Bytes { unsent: t.send_queue(), unread: t.recv_queue(), ..*bytes };
        Ok((local, remote, b))
    })?;
    bytes_event("tcp shutdown", id, local, remote, bytes);
    Ok(())
}

pub fn local(id: SocketId) -> Result<Addr, NetError> {
    with_stack_quiet(|s| Ok(s.entry(id)?.local))
}

pub fn remote(id: SocketId) -> Result<Addr, NetError> {
    with_stack_quiet(|s| {
        let sock = match &s.entry(id)?.kind {
            Kind::Conn { sock, .. } => *sock,
            Kind::Udp(u) => return u.peer.ok_or(NetError::NotConnected),
            _ => return Err(NetError::NotConnected),
        };
        let t = s.tcp(sock).ok_or(NetError::NoSocket)?;
        t.remote_endpoint().map(Addr::from_endpoint).ok_or(NetError::NotConnected)
    })
}

/// Closes a socket: gracefully (FIN, data already queued is still sent),
/// or with `abort` by reset. Pending connections of a listener are reset.
pub fn close(id: SocketId, abort: bool) {
    let _ = with_stack(|s| {
        let entry = s.entries.get_mut(id.index as usize).and_then(Option::take);
        let Some(entry) = entry.filter(|e| e.generation == id.generation) else {
            return Ok(());
        };
        if let Kind::Conn { sock, .. } = entry.kind {
            let t = s.tcp(sock);
            let remote = t.as_ref().and_then(|t| t.remote_endpoint()).map(Addr::from_endpoint);
            let bytes = Bytes {
                unsent: t.as_ref().map_or(0, |t| t.send_queue()),
                unread: t.as_ref().map_or(0, |t| t.recv_queue()),
                ..entry.bytes
            };
            let what = if abort { "tcp reset" } else { "tcp close" };
            bytes_event(what, id, entry.local, remote, bytes);
        }
        // Lingering, its buffers are the stack's: the owner is done.
        let finish = |s: &mut Stack, sock: Sock, abort: bool| {
            if let Some(t) = s.tcp(sock) {
                if abort { t.abort() } else { t.close() }
            }
            s.orphan(sock, time::monotonic_ns());
        };
        match entry.kind {
            Kind::Bound => {}
            Kind::Listener(l) => {
                for sock in l.catchers.into_iter().flatten() {
                    s.remove(sock);
                }
                // Connections not accepted are reset (half-open ones too).
                for sock in l.opening.into_iter().chain(l.ready.into_iter().map(|(_, sock)| sock)) {
                    finish(s, sock, true);
                }
            }
            Kind::Conn { sock, .. } => finish(s, sock, abort),
            Kind::Udp(u) => {
                for sock in u.socks.into_iter().flatten() {
                    s.remove(sock);
                }
            }
        }
        Ok(())
    });
}

/// What a socket's owner could do now (for select/poll).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Readiness {
    /// Bytes to receive.
    pub readable: bool,
    /// Room to send.
    pub writable: bool,
    /// The peer closed its side (or the connection is gone).
    pub hangup: bool,
    /// A listener has a connection to accept.
    pub acceptable: bool,
    /// A connection is established.
    pub connected: bool,
    /// A connection attempt failed.
    pub refused: bool,
    /// The stack gave up on the peer (`NetError::TimedOut`): a connection
    /// attempt that failed so, or a connection reset so.
    pub timed_out: bool,
    /// Bytes buffered to receive (a connection), connections waiting to
    /// be accepted (a listener): Linux's epoll tells new arrivals by them
    /// (EPOLLET, `lx::socket::arrivals`).
    pub queued: usize,
}

pub fn readiness(id: SocketId) -> Result<Readiness, NetError> {
    with_stack_quiet(|s| {
        let entry = s.entry(id)?;
        Ok(match entry.kind {
            Kind::Bound => Readiness::default(),
            Kind::Listener(ref l) => Readiness {
                acceptable: !l.ready.is_empty(),
                queued: l.ready.len(),
                ..Readiness::default()
            },
            Kind::Conn { sock, connected } => {
                let timed_out = s.bill(sock).is_some_and(|b| b.timed_out);
                let t = s.tcp(sock).ok_or(NetError::NoSocket)?;
                let state = t.state();
                let opening = matches!(state, State::SynSent | State::SynReceived);
                let refused = !connected && state == State::Closed;
                Readiness {
                    readable: t.can_recv(),
                    writable: t.may_send() && t.can_send(),
                    hangup: !opening && !refused && !t.may_recv(),
                    acceptable: false,
                    connected: !opening && !refused,
                    refused,
                    timed_out,
                    queued: t.recv_queue(),
                }
            }
            // Datagrams: readable while one is queued; always writable (a
            // send that finds the queue full waits, as on Windows).
            Kind::Udp(ref u) => {
                Readiness { readable: !u.queue.is_empty(), writable: true, ..Readiness::default() }
            }
        })
    })
}

/// Whether a listener takes connections to the loopback's `port` (bound
/// to a loopback or the unspecified address).
pub fn listening(port: u16) -> bool {
    with_stack_quiet(|s| {
        Ok(s.entries.iter().flatten().any(|e| {
            matches!(e.kind, Kind::Listener(_))
                && e.local.port == port
                && (e.local.ip.is_loopback() || e.local.ip.is_unspecified())
        }))
    })
    .unwrap_or(false)
}

/// Counters for the log: (polls, loopback packets, loopback drops,
/// sockets in use).
pub fn stats() -> (u64, u64, u64, usize) {
    let guard = STACK.lock();
    let Some(s) = guard.as_ref() else { return (0, 0, 0, 0) };
    let sockets = s.lo.count + s.on_cards();
    (POLLS.load(Ordering::Relaxed), s.lo.dev.packets, s.lo.dev.dropped, sockets)
}

/// The interrupts the cards took (`Card::interrupts`; None: no card that
/// interrupts).
pub fn interrupts() -> Option<u64> {
    let stack = STACK.lock();
    let cards = stack.as_ref()?.cards.iter().flatten();
    cards.filter_map(|c| c.iface.dev.interrupts()).reduce(|a, b| a + b)
}

// Kernel handover (ROADMAP R9 (e), ARCHITECTURE "Sockets across a
// handover"): the stack is stopped, every socket is written down in gala's
// own terms (`ConnState`, never smoltcp's memory layout) and the next
// kernel rebuilds the smoltcp sockets from that (through the `carried` /
// `restore` patch of the vendored smoltcp, THIRD_PARTY.md).

/// TCP states as the handover record numbers them (RFC 793's names).
pub mod tcp_state {
    pub const CLOSED: u32 = 0;
    pub const LISTEN: u32 = 1;
    pub const SYN_SENT: u32 = 2;
    pub const SYN_RECEIVED: u32 = 3;
    pub const ESTABLISHED: u32 = 4;
    pub const FIN_WAIT_1: u32 = 5;
    pub const FIN_WAIT_2: u32 = 6;
    pub const CLOSE_WAIT: u32 = 7;
    pub const CLOSING: u32 = 8;
    pub const LAST_ACK: u32 = 9;
    pub const TIME_WAIT: u32 = 10;
}

/// A connection's timer as the handover record numbers it.
pub mod timer_kind {
    /// Nothing in flight (a keep-alive deadline, maybe).
    pub const IDLE: u32 = 0;
    /// Bytes in flight: retransmit at the deadline (then double the delay).
    pub const RETRANSMIT: u32 = 1;
    /// Duplicate acknowledgements came: retransmit at once.
    pub const FAST_RETRANSMIT: u32 = 2;
    /// TIME-WAIT: gone at the deadline.
    pub const CLOSE: u32 = 3;
}

/// A TCP connection in gala's own terms, as a kernel handover carries it
/// (sequence numbers, windows, options as negotiated, the timer's absolute
/// deadline on the kernel's monotonic clock, the socket's own options and
/// its buffers' sizes). The queued bytes are carried next to it
/// (`CarriedConn`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ConnState {
    /// On the card's interface (else loopback): the handover's card
    /// (`Stack::boot_card`), the only one whose connections are carried.
    pub on_card: bool,
    /// `tcp_state`.
    pub state: u32,
    /// The connection's endpoints (None while listening or closed).
    pub tuple: Option<(Addr, Addr)>,
    /// The address it listened on (port 0 and 0.0.0.0: none).
    pub listen: Addr,
    /// SND.UNA: the first byte of the send queue.
    pub send_unacked: u32,
    /// SND.NXT - 1: the last sequence number sent.
    pub send_last: u32,
    /// The sequence number of the first unread byte of the receive queue
    /// (RCV.NXT is it plus the queue's length).
    pub recv_first: u32,
    /// The last acknowledgement number sent.
    pub ack_sent: Option<u32>,
    /// The last window sent (as sent, scaled down).
    pub window_sent: u16,
    /// The window scale this side advertised.
    pub window_shift: u8,
    /// The peer's window, in bytes from SND.UNA.
    pub peer_window: u32,
    /// The peer's window scale (None: it did not offer scaling).
    pub peer_window_scale: Option<u8>,
    /// The peer allows selective acknowledgements.
    pub peer_sack: bool,
    /// The peer's maximum segment size.
    pub peer_mss: u32,
    /// When the last segment came (monotonic ns).
    pub last_received_ns: Option<u64>,
    pub fin_received: bool,
    /// `timer_kind`, its deadline (monotonic ns) and its current delay.
    pub timer: u32,
    pub timer_at_ns: u64,
    pub timer_delay_ns: u64,
    /// The round-trip estimate and its deviation (ms).
    pub rtt_ms: u32,
    pub rtt_dev_ms: u32,
    /// The peer's last timestamp value (0: timestamps not used).
    pub peer_tsval: u32,
    /// Socket options: Nagle's algorithm, delayed ACKs, keep-alive and
    /// idle timeout (ms), hop limit.
    pub nagle: bool,
    pub ack_delay_ms: Option<u32>,
    pub keep_alive_ms: Option<u32>,
    pub timeout_ms: Option<u32>,
    pub hop_limit: Option<u8>,
    /// The buffers' sizes (the receive window was advertised from it).
    pub recv_capacity: u32,
    pub send_capacity: u32,
}

/// A connection with its queued bytes: received and not read; sent and
/// not acknowledged, then not sent yet.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct CarriedConn {
    pub state: ConnState,
    pub received: Vec<u8>,
    pub unsent: Vec<u8>,
}

/// What a socket entry is, carried.
#[derive(Debug, PartialEq, Eq)]
pub enum CarriedKind {
    Bound,
    /// A listener: its backlog, the next sequence number, the established
    /// connections not accepted yet (with their sequence numbers) and the
    /// listening sockets that are not plain LISTEN (half-open, or
    /// established while the backlog was full).
    Listener {
        backlog: u32,
        next_sequence: u32,
        ready: Vec<(u32, CarriedConn)>,
        opening: Vec<CarriedConn>,
    },
    Conn {
        conn: CarriedConn,
        connected: bool,
    },
    /// A UDP socket: its default peer (connect) and the datagrams
    /// received and not read, with their senders.
    Udp {
        peer: Option<Addr>,
        datagrams: Vec<(Addr, Vec<u8>)>,
    },
}

/// One socket of the kernel's API, carried.
#[derive(Debug, PartialEq, Eq)]
pub struct CarriedEntry {
    pub local: Addr,
    pub kind: CarriedKind,
}

/// The handover's card's address configuration (`Stack::boot_card`: the
/// static one, or a DHCP lease's address, prefix and gateway: the next
/// kernel keeps the address; the lease itself goes in the record's LEASE
/// section, `carry_lease`). Other cards are not carried: their adapters
/// are adopted again in the next kernel and ask for addresses anew.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CardConfig {
    pub ip: [u8; 4],
    pub prefix: u8,
    pub gateway: [u8; 4],
    pub mac: [u8; 6],
}

/// The stack's own state, carried.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct CarriedStack {
    pub card: Option<CardConfig>,
    /// The next ephemeral port to try.
    pub next_port: u16,
    /// When the stack stopped (monotonic ns): the next kernel says how
    /// long the network was gone.
    pub stopped_ns: u64,
    /// Connections their owner closed, still finishing (FIN, TIME-WAIT).
    pub lingering: Vec<CarriedConn>,
}

fn state_number(s: State) -> u32 {
    use tcp_state::*;
    match s {
        State::Closed => CLOSED,
        State::Listen => LISTEN,
        State::SynSent => SYN_SENT,
        State::SynReceived => SYN_RECEIVED,
        State::Established => ESTABLISHED,
        State::FinWait1 => FIN_WAIT_1,
        State::FinWait2 => FIN_WAIT_2,
        State::CloseWait => CLOSE_WAIT,
        State::Closing => CLOSING,
        State::LastAck => LAST_ACK,
        State::TimeWait => TIME_WAIT,
    }
}

fn state_of(n: u32) -> Option<State> {
    use tcp_state::*;
    Some(match n {
        CLOSED => State::Closed,
        LISTEN => State::Listen,
        SYN_SENT => State::SynSent,
        SYN_RECEIVED => State::SynReceived,
        ESTABLISHED => State::Established,
        FIN_WAIT_1 => State::FinWait1,
        FIN_WAIT_2 => State::FinWait2,
        CLOSE_WAIT => State::CloseWait,
        CLOSING => State::Closing,
        LAST_ACK => State::LastAck,
        TIME_WAIT => State::TimeWait,
        _ => return None,
    })
}

fn ns_of(i: smoltcp::time::Instant) -> u64 {
    (i.total_micros().max(0) as u64).saturating_mul(1000)
}

fn instant_of(ns: u64) -> smoltcp::time::Instant {
    smoltcp::time::Instant::from_micros((ns / 1000) as i64)
}

fn ms_of(d: Option<smoltcp::time::Duration>) -> Option<u32> {
    d.map(|d| d.total_millis().min(u64::from(u32::MAX)) as u32)
}

fn duration_of(ms: Option<u32>) -> Option<smoltcp::time::Duration> {
    ms.map(|ms| smoltcp::time::Duration::from_millis(u64::from(ms)))
}

fn ip_endpoint(a: Addr) -> IpEndpoint {
    a.endpoint()
}

/// A smoltcp socket in gala's terms.
fn conn_state(on_card: bool, t: &tcp::Socket<'static>) -> ConnState {
    use smoltcp::socket::tcp::CarriedTimer;
    let c = t.carried();
    let (timer, timer_at_ns, timer_delay_ns) = match c.timer {
        CarriedTimer::Idle { keep_alive_at } => {
            (timer_kind::IDLE, keep_alive_at.map_or(0, ns_of), 0)
        }
        CarriedTimer::Retransmit { expires_at, delay } => {
            (timer_kind::RETRANSMIT, ns_of(expires_at), delay.total_micros().saturating_mul(1000))
        }
        CarriedTimer::FastRetransmit => (timer_kind::FAST_RETRANSMIT, 0, 0),
        CarriedTimer::Close { expires_at } => (timer_kind::CLOSE, ns_of(expires_at), 0),
    };
    let listen = Addr {
        ip: c.listen_endpoint.addr.map_or(Ip::V4([0; 4]), Ip::from_smoltcp),
        port: c.listen_endpoint.port,
    };
    ConnState {
        on_card,
        state: state_number(c.state),
        tuple: c.local.zip(c.remote).map(|(l, r)| (Addr::from_endpoint(l), Addr::from_endpoint(r))),
        listen,
        send_unacked: c.local_seq_no.0 as u32,
        send_last: c.remote_last_seq.0 as u32,
        recv_first: c.remote_seq_no.0 as u32,
        ack_sent: c.remote_last_ack.map(|a| a.0 as u32),
        window_sent: c.remote_last_win,
        window_shift: c.remote_win_shift,
        peer_window: c.remote_win_len.min(u32::MAX as usize) as u32,
        peer_window_scale: c.remote_win_scale,
        peer_sack: c.remote_has_sack,
        peer_mss: c.remote_mss.min(u32::MAX as usize) as u32,
        last_received_ns: c.remote_last_ts.map(ns_of),
        fin_received: c.rx_fin_received,
        timer,
        timer_at_ns,
        timer_delay_ns,
        rtt_ms: c.rtt,
        rtt_dev_ms: c.rtt_deviation,
        peer_tsval: c.last_remote_tsval,
        nagle: t.nagle_enabled(),
        ack_delay_ms: ms_of(t.ack_delay()),
        keep_alive_ms: ms_of(t.keep_alive()),
        timeout_ms: ms_of(t.timeout()),
        hop_limit: t.hop_limit(),
        recv_capacity: t.recv_capacity().min(u32::MAX as usize) as u32,
        send_capacity: t.send_capacity().min(u32::MAX as usize) as u32,
    }
}

/// gala's description back in smoltcp's terms.
fn smoltcp_state(s: &ConnState) -> Result<smoltcp::socket::tcp::Carried, NetError> {
    use smoltcp::socket::tcp::{Carried, CarriedTimer};
    use smoltcp::wire::TcpSeqNumber;
    let timer = match s.timer {
        timer_kind::IDLE => CarriedTimer::Idle {
            keep_alive_at: (s.timer_at_ns != 0).then(|| instant_of(s.timer_at_ns)),
        },
        timer_kind::RETRANSMIT => CarriedTimer::Retransmit {
            expires_at: instant_of(s.timer_at_ns),
            delay: smoltcp::time::Duration::from_micros(s.timer_delay_ns / 1000),
        },
        timer_kind::FAST_RETRANSMIT => CarriedTimer::FastRetransmit,
        timer_kind::CLOSE => CarriedTimer::Close { expires_at: instant_of(s.timer_at_ns) },
        _ => return Err(NetError::InvalidState),
    };
    let listen = IpListenEndpoint { addr: s.listen.ip.listen_addr(), port: s.listen.port };
    Ok(Carried {
        state: state_of(s.state).ok_or(NetError::InvalidState)?,
        listen_endpoint: listen,
        local: s.tuple.map(|(l, _)| ip_endpoint(l)),
        remote: s.tuple.map(|(_, r)| ip_endpoint(r)),
        local_seq_no: TcpSeqNumber(s.send_unacked as i32),
        remote_seq_no: TcpSeqNumber(s.recv_first as i32),
        remote_last_seq: TcpSeqNumber(s.send_last as i32),
        remote_last_ack: s.ack_sent.map(|a| TcpSeqNumber(a as i32)),
        remote_last_win: s.window_sent,
        remote_win_shift: s.window_shift,
        remote_win_len: s.peer_window as usize,
        remote_win_scale: s.peer_window_scale,
        remote_has_sack: s.peer_sack,
        remote_mss: s.peer_mss as usize,
        remote_last_ts: s.last_received_ns.map(instant_of),
        rx_fin_received: s.fin_received,
        timer,
        rtt: s.rtt_ms,
        rtt_deviation: s.rtt_dev_ms,
        last_remote_tsval: s.peer_tsval,
    })
}

fn queued(t: &tcp::Socket<'static>, send: bool) -> Result<Vec<u8>, NetError> {
    let len = if send { t.send_queue() } else { t.recv_queue() };
    let mut v = Vec::new();
    v.try_reserve_exact(len).map_err(|_| NetError::NoMemory)?;
    v.resize(len, 0);
    let n = t.queued_bytes(send, 0, &mut v);
    v.truncate(n);
    Ok(v)
}

impl Stack {
    /// Connection `sock`, carried; Unreachable for one on a card other
    /// than the handover's (`boot_card`: only its connections are
    /// carried; the handover is refused).
    fn carry_conn(&mut self, sock: Sock) -> Result<CarriedConn, NetError> {
        let on_card = match sock.0 {
            Side::Lo => false,
            Side::Card(n) if self.boot_card() == Some(usize::from(n)) => true,
            Side::Card(_) => return Err(NetError::Unreachable),
        };
        let t = self.tcp(sock).ok_or(NetError::NoSocket)?;
        Ok(CarriedConn {
            state: conn_state(on_card, t),
            received: queued(t, false)?,
            unsent: queued(t, true)?,
        })
    }

    /// A connection rebuilt from its carried state (added to its set),
    /// its buffers as large as they were, charged to `owner` (whatever
    /// its limit: the process held it already).
    fn adopt_conn(&mut self, c: &CarriedConn, owner: &Owner) -> Result<Sock, NetError> {
        let s = &c.state;
        let (rx, tx) = (s.recv_capacity as usize, s.send_capacity as usize);
        if rx > MAX_BUFFER || tx > MAX_BUFFER {
            // Larger than any socket gets: not one this stack made.
            return Err(NetError::InvalidState);
        }
        // At least the default (a smaller buffer than the window advertised
        // from it would not do).
        let sizes = (rx.max(BUFFER), tx.max(BUFFER));
        let side = match (s.on_card, self.boot_card()) {
            (false, _) => Side::Lo,
            (true, Some(n)) => Side::Card(n as u8),
            (true, None) => return Err(NetError::Unreachable),
        };
        let owner = Owner { unchecked: true, ..owner.clone() };
        let bill = self.admit(side, &owner, (sizes.0 + sizes.1) as u64)?;
        let mut socket = new_socket(sizes).ok_or(NetError::NoMemory)?;
        socket.set_nagle_enabled(s.nagle);
        socket.set_ack_delay(duration_of(s.ack_delay_ms));
        socket.set_keep_alive(duration_of(s.keep_alive_ms));
        socket.set_timeout(duration_of(s.timeout_ms));
        socket.set_hop_limit(s.hop_limit);
        socket
            .restore(&smoltcp_state(s)?, &c.received, &c.unsent)
            .map_err(|_| NetError::InvalidState)?;
        self.add(side, socket, bill)
    }
}

/// Stops the stack for a kernel handover: the net thread finishes its
/// poll (and the notify hooks it calls) and then polls nothing, so no
/// frame is taken and nothing is acknowledged that the record would not
/// hold. False if it did not stop within `ms`. `restart` undoes it (a
/// refused handover).
pub fn stop(ms: u64) -> bool {
    PARKED.store(false, Ordering::SeqCst);
    FROZEN.store(true, Ordering::SeqCst);
    if NET_THREAD.load(Ordering::Acquire) == u64::MAX {
        return true;
    }
    kick();
    let until = time::monotonic_ns() + ms * 1_000_000;
    while !PARKED.load(Ordering::SeqCst) {
        if time::monotonic_ns() >= until {
            return false;
        }
        sched::sleep_ms(1);
    }
    true
}

/// Lets the net thread poll again after `stop`.
pub fn restart() {
    PARKED.store(false, Ordering::SeqCst);
    FROZEN.store(false, Ordering::SeqCst);
    kick();
}

/// Socket `id` as carried (the stack stopped). Unreachable for a socket
/// on a card other than the handover's (bound to its address, or a
/// connection over it): the handover is refused.
pub fn carry_entry(id: SocketId) -> Result<CarriedEntry, NetError> {
    with_stack_quiet(|s| {
        let local = s.entry(id)?.local;
        if let Ip::V4(a) = local.ip
            && !local.ip.is_unspecified()
            && !local.ip.is_loopback()
            && s.card_with(a) != s.boot_card()
        {
            return Err(NetError::Unreachable);
        }
        let entry = s.entry(id)?;
        let kind = match &entry.kind {
            Kind::Bound => CarriedKind::Bound,
            Kind::Conn { sock, connected } => {
                let (sock, connected) = (*sock, *connected);
                CarriedKind::Conn { conn: s.carry_conn(sock)?, connected }
            }
            Kind::Udp(_) => super::udp::carry(s, id)?,
            Kind::Listener(l) => {
                let (backlog, next_sequence) = (l.backlog as u32, l.next_sequence);
                // The listening sockets are not carried: the next kernel
                // makes its own (`tend`).
                let (mut ready_socks, mut opening_socks) = (Vec::new(), Vec::new());
                ready_socks.try_reserve(l.ready.len()).map_err(|_| NetError::NoMemory)?;
                opening_socks.try_reserve(l.opening.len()).map_err(|_| NetError::NoMemory)?;
                ready_socks.extend(l.ready.iter().copied());
                opening_socks.extend(l.opening.iter().copied());
                let (mut ready, mut opening) = (Vec::new(), Vec::new());
                for (q, sock) in ready_socks {
                    ready.try_push((q, s.carry_conn(sock)?)).map_err(|_| NetError::NoMemory)?;
                }
                for sock in opening_socks {
                    opening.try_push(s.carry_conn(sock)?).map_err(|_| NetError::NoMemory)?;
                }
                CarriedKind::Listener { backlog, next_sequence, ready, opening }
            }
        };
        Ok(CarriedEntry { local, kind })
    })
}

/// The stack's own state (the stack stopped): the card's configuration,
/// the ephemeral port counter, the closing connections.
pub fn carry_stack(stopped_ns: u64) -> Result<CarriedStack, NetError> {
    with_stack_quiet(|s| {
        // The handover's card's address, prefix and gateway.
        let card = s.boot_card().and_then(|n| s.card(n)).and_then(|c| {
            Some(CardConfig {
                ip: c.ip?,
                prefix: c.prefix,
                gateway: c.gateway.unwrap_or([0; 4]),
                mac: c.mac,
            })
        });
        let mut lingering = Vec::new();
        for i in 0..s.lingering.len() {
            let sock = s.lingering[i];
            let closed =
                s.tcp(sock).is_none_or(|t| matches!(t.state(), State::Closed | State::Listen));
            // One closing over another card than the handover's is left
            // behind (its peer's retransmissions go unanswered).
            let elsewhere =
                matches!(sock.0, Side::Card(n) if s.boot_card() != Some(usize::from(n)));
            if !closed && !elsewhere {
                let c = s.carry_conn(sock)?;
                lingering.try_push(c).map_err(|_| NetError::NoMemory)?;
            }
        }
        Ok(CarriedStack { card, next_port: s.next_port, stopped_ns, lingering })
    })
}

/// In the next kernel, before the carried sockets: the card's carried
/// configuration (its address kept), the port counter, the closing
/// connections.
pub fn adopt_stack(c: &CarriedStack) -> Result<(), NetError> {
    with_stack(|s| {
        if c.next_port != 0 {
            s.next_port = c.next_port.clamp(*EPHEMERAL.start(), *EPHEMERAL.end());
        }
        if let Some(card) = c.card {
            let n = s.boot_card().ok_or(NetError::Unreachable)?;
            let nic = s.card_mut(n).ok_or(NetError::Unreachable)?;
            if card.mac != nic.mac {
                warn!("net: the card's MAC changed across the handover; keeping the address");
            }
            if Some(card.ip) != nic.ip {
                let gateway = (card.gateway != [0; 4]).then_some(card.gateway);
                nic.configure(Some(card.ip), card.prefix, gateway);
            }
        }
        for conn in &c.lingering {
            // The stack's own (its owner closed it).
            let sock = s.adopt_conn(conn, &Owner::default())?;
            if s.lingering.try_push(sock).is_err() {
                s.remove(sock);
                return Err(NetError::NoMemory);
            }
        }
        Ok(())
    })
}

/// In the next kernel: socket `c` again, for `owner` (reported to the
/// notify hook with its token; charged whatever its limit).
pub fn adopt_entry(c: &CarriedEntry, owner: impl Into<Owner>) -> Result<SocketId, NetError> {
    let owner = Owner { unchecked: true, ..owner.into() };
    with_stack(|s| {
        s.entries.try_reserve(1).map_err(|_| NetError::NoMemory)?;
        let kind = match &c.kind {
            CarriedKind::Bound => Kind::Bound,
            CarriedKind::Udp { peer, datagrams } => {
                Kind::Udp(super::udp::adopt(s, c.local, *peer, datagrams, &owner)?)
            }
            CarriedKind::Conn { conn, connected } => {
                Kind::Conn { sock: s.adopt_conn(conn, &owner)?, connected: *connected }
            }
            CarriedKind::Listener { backlog, next_sequence, ready, opening } => {
                let mut l = Listener {
                    backlog: (*backlog as usize).clamp(1, MAX_BACKLOG),
                    // Only AFD's endpoints are carried (Windows' rule).
                    when_full: WhenFull::Refuse,
                    next_sequence: *next_sequence,
                    ..Listener::default()
                };
                let built = (|| {
                    l.ready.try_reserve(ready.len()).map_err(|_| NetError::NoMemory)?;
                    l.opening.try_reserve(opening.len()).map_err(|_| NetError::NoMemory)?;
                    for (q, conn) in ready {
                        l.ready
                            .try_push((*q, s.adopt_conn(conn, &owner)?))
                            .map_err(|_| NetError::NoMemory)?;
                    }
                    for conn in opening {
                        l.opening
                            .try_push(s.adopt_conn(conn, &owner)?)
                            .map_err(|_| NetError::NoMemory)?;
                    }
                    Ok(())
                })();
                if let Err(e) = built {
                    for &sock in l.opening.iter().chain(l.ready.iter().map(|(_, sock)| sock)) {
                        s.remove(sock);
                    }
                    return Err(e);
                }
                Kind::Listener(l)
            }
        };
        // Room was reserved: this cannot fail.
        // From here on new sockets (a listener's) are checked again.
        let owner = Owner { unchecked: false, ..owner };
        let id = s.insert(owner, c.local, Scope::of(c.local.ip), kind)?;
        // A listener's listening sockets, where its backlog has room.
        s.tend(id.index as usize);
        Ok(id)
    })
}

/// The stack in host tests (`net::tcp`'s and `net::udp`'s).
#[cfg(test)]
pub(super) mod testing {
    use super::*;

    /// The stack is global: tests that use it take turns.
    static TURN: std::sync::Mutex<()> = std::sync::Mutex::new(());

    pub fn turn() -> std::sync::MutexGuard<'static, ()> {
        TURN.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// A stack with only the loopback interface, as `start` makes it.
    pub fn loopback_stack() {
        let lo = Iface::new(
            Loopback::new(),
            HardwareAddress::Ip,
            Some(IpCidr::new(IpAddress::Ipv4(LOOPBACK), 8)),
        )
        .unwrap();
        *STACK.lock() = Some(Stack {
            lo,
            cards: Default::default(),
            dhcp_wanted: None,
            entries: Vec::new(),
            lingering: Vec::new(),
            next_port: *EPHEMERAL.start(),
            next_generation: 1,
            budget: buffer_budget(),
            bytes: 0,
            bills: Vec::new(),
            refused_logged: false,
            adapter_refused: None,
        });
    }

    /// One poll of the net thread: the tokens it would report.
    pub fn poll() -> Vec<u64> {
        let mut changed = Vec::new();
        with_stack_quiet(|s| {
            s.poll(&mut changed);
            Ok(())
        })
        .unwrap();
        changed
    }

    /// A USB adapter with `id` and `mac`, link up.
    pub fn adapter(id: u32, mac: [u8; 6]) -> Adapter {
        Adapter { id, port: id as u8, mac, link: true, used: true, ..NO_ADAPTER }
    }

    /// The net thread's poll seeing exactly `plugged` USB adapters (the
    /// host tests have no controller: `usb::net_states` finds none), then
    /// the listeners put in order; the tokens it would report.
    pub fn plugged(plugged: &[Adapter]) -> Vec<u64> {
        let mut changed = Vec::new();
        with_stack_quiet(|s| {
            s.tend_cards(plugged, &mut changed);
            s.tend_all();
            Ok(())
        })
        .unwrap();
        changed
    }

    /// The test's stack is gone.
    pub fn end() {
        *STACK.lock() = None;
    }
}

#[cfg(test)]
mod tests {
    use super::testing::{adapter, loopback_stack, plugged, poll, turn};
    use super::*;

    const A: [u8; 6] = [0x52, 0x54, 0, 0x12, 0x34, 0x56];
    const B: [u8; 6] = [0x52, 0x54, 0, 0x12, 0x34, 0x57];
    const C: [u8; 6] = [0x52, 0x54, 0, 0x12, 0x34, 0x58];

    /// Interface numbers: a card plugged in again gets its slot back, a
    /// new one the next never used, then one whose card is gone (its MAC
    /// forgotten); none while every slot has its card.
    #[test]
    fn slots_follow_the_macs_seen() {
        assert_eq!(slot_for(&[(None, false); 3], A), Some(0));
        let slots = [(Some(A), true), (None, false), (None, false)];
        assert_eq!(slot_for(&slots, B), Some(1));
        // Two adapters with the same MAC: the second gets a slot of its own.
        assert_eq!(slot_for(&slots, A), Some(1));
        let slots = [(Some(A), false), (Some(B), true), (None, false)];
        assert_eq!(slot_for(&slots, A), Some(0));
        assert_eq!(slot_for(&slots, C), Some(2));
        let full = [(Some(A), false), (Some(B), true)];
        assert_eq!(slot_for(&full, C), Some(0));
        assert_eq!(slot_for(&[(Some(A), true), (Some(B), true)], C), None);
    }

    fn numbers() -> Vec<(u32, [u8; 4])> {
        let mut out = [Ethernet::default(); MAX_CARDS];
        let n = ethernets(&mut out);
        out[..n].iter().map(|e| (e.number, e.ip)).collect()
    }

    /// Two cards at once, each its own interface; a listener and a UDP
    /// socket bound to 0.0.0.0 before either came listen on both; one
    /// unplugged leaves the other; plugged in again it gets its number
    /// back.
    #[test]
    fn cards_come_and_go_beside_each_other() {
        let _turn = turn();
        loopback_stack();
        let listener = bind(Addr::v4([0; 4], 4300), 1).unwrap();
        listen(listener, 4, WhenFull::Refuse).unwrap();
        let udp = super::super::udp::bind(Addr::v4([0; 4], 4301), 2).unwrap();
        let catcher = |side: Side| {
            with_stack_quiet(|s| match &s.entry(listener)?.kind {
                Kind::Listener(l) => Ok(l.catchers[side.index()].is_some()),
                _ => Err(NetError::InvalidState),
            })
            .unwrap()
        };
        let udp_on = |side: Side| {
            with_stack_quiet(|s| match &s.entry(udp)?.kind {
                Kind::Udp(u) => Ok(u.socks[side.index()].is_some()),
                _ => Err(NetError::InvalidState),
            })
            .unwrap()
        };
        assert!(catcher(Side::Lo) && !catcher(Side::Card(0)));

        let before = address_changes();
        let changed = plugged(&[adapter(1, A)]);
        assert!(changed.contains(&ADDRESS_CHANGE_TOKEN));
        assert!(address_changes() > before);
        assert!(catcher(Side::Card(0)) && udp_on(Side::Card(0)));
        // The static address (no net=dhcp in the tests).
        let fixed = super::super::ADDRESS.octets();
        assert_eq!(numbers(), [(0, fixed)]);

        // A second: its own interface, without the static address the
        // first holds.
        plugged(&[adapter(1, A), adapter(2, B)]);
        assert_eq!(numbers(), [(0, fixed), (1, [0; 4])]);
        assert!(catcher(Side::Card(1)) && udp_on(Side::Card(1)));
        let mut out = [Ethernet::default(); MAX_CARDS];
        ethernets(&mut out);
        assert_eq!((out[0].metric, out[0].speed), (35, super::super::route::USB_SPEED));

        // The first unplugged: the second stays as it was.
        plugged(&[adapter(2, B)]);
        assert_eq!(numbers(), [(1, [0; 4])]);
        // Back, as another USB device: its number again, and the static
        // address free for it.
        plugged(&[adapter(2, B), adapter(3, A)]);
        assert_eq!(numbers(), [(0, fixed), (1, [0; 4])]);
        // A third, new.
        plugged(&[adapter(2, B), adapter(3, A), adapter(4, C)]);
        assert_eq!(numbers().iter().map(|n| n.0).collect::<Vec<_>>(), [0, 1, 2]);
        plugged(&[]);
        assert_eq!(numbers(), []);
        // More adapters than slots: the one past MAX_CARDS has no card
        // (refused, told once) until a slot frees.
        let many: Vec<Adapter> = (0..=MAX_CARDS as u32)
            .map(|i| adapter(10 + i, [0x52, 0x54, 1, 0, 0, i as u8]))
            .collect();
        plugged(&many);
        plugged(&many);
        assert_eq!(numbers().len(), MAX_CARDS);
        let last = with_stack_quiet(|s| Ok(s.adapter_refused)).unwrap();
        assert_eq!(last, Some(10 + MAX_CARDS as u32));
        plugged(&many[1..]);
        assert_eq!(numbers().len(), MAX_CARDS);
        assert_eq!(with_stack_quiet(|s| Ok(s.adapter_refused)).unwrap(), None);
        plugged(&[]);
        close(listener, false);
        close(udp, false);
        testing::end();
    }

    /// A static address goes with its card's link: taken off (no
    /// address, no route, an address change) while the link is down,
    /// still the card's (a card plugged in meanwhile does not take it),
    /// and back with its gateway when the link returns. Unplugged while
    /// held, the card forgets it and is configured afresh when it comes
    /// back.
    #[test]
    fn a_static_address_goes_with_the_link() {
        let _turn = turn();
        loopback_stack();
        let fixed = super::super::ADDRESS.octets();
        let link = |n: usize, a: Adapter| {
            let mut changed = Vec::new();
            with_stack_quiet(|s| {
                s.tend_link(n, &[a], &mut changed);
                Ok(())
            })
            .unwrap();
            changed
        };
        let down = |a: Adapter| Adapter { link: false, ..a };
        let route = |ip: [u8; 4]| with_stack_quiet(|s| s.side_to(Ip::V4(ip)));
        plugged(&[adapter(1, A)]);
        assert_eq!(numbers(), [(0, fixed)]);
        assert_eq!(route([10, 0, 2, 100]), Ok(Side::Card(0)));

        let before = address_changes();
        assert!(link(0, down(adapter(1, A))).contains(&ADDRESS_CHANGE_TOKEN));
        assert!(address_changes() > before);
        assert_eq!(numbers(), [(0, [0; 4])]);
        let mut out = [Ethernet::default(); MAX_CARDS];
        ethernets(&mut out);
        assert!(!out[0].link && !out[0].dhcp);
        assert_eq!((out[0].gateway, out[0].dns_count), ([0; 4], 0));
        assert_eq!(route([10, 0, 2, 100]), Err(NetError::Unreachable));
        // A second card meanwhile: the held address is still the first's.
        plugged(&[down(adapter(1, A)), adapter(2, B)]);
        assert_eq!(numbers(), [(0, [0; 4]), (1, [0; 4])]);

        let before = address_changes();
        assert!(link(0, adapter(1, A)).contains(&ADDRESS_CHANGE_TOKEN));
        assert!(address_changes() > before);
        assert_eq!(numbers(), [(0, fixed), (1, [0; 4])]);
        ethernets(&mut out);
        assert_eq!(out[0].gateway, super::super::GATEWAY.octets());
        assert_eq!(route([10, 0, 2, 100]), Ok(Side::Card(0)));

        // Held, then unplugged: plugged in again with its link up, it is
        // configured afresh.
        link(0, down(adapter(1, A)));
        plugged(&[adapter(2, B)]);
        let forgot = with_stack_quiet(|s| Ok(s.card(0).is_some_and(|c| c.held.is_none())));
        assert_eq!(forgot, Ok(true));
        plugged(&[adapter(2, B), adapter(3, A)]);
        assert_eq!(numbers(), [(0, fixed), (1, [0; 4])]);
        // Adopted with its link down: held from the start.
        plugged(&[adapter(2, B)]);
        plugged(&[adapter(2, B), down(adapter(4, A))]);
        assert_eq!(numbers(), [(0, [0; 4]), (1, [0; 4])]);
        link(0, adapter(4, A));
        assert_eq!(numbers(), [(0, fixed), (1, [0; 4])]);
        plugged(&[]);
        testing::end();
    }

    /// A connection leaves by the card whose link has the destination,
    /// else by the default route; with no card only loopback is reached.
    #[test]
    fn connections_leave_by_the_card_whose_link_has_the_address() {
        let _turn = turn();
        loopback_stack();
        let side = |ip: [u8; 4]| with_stack_quiet(|s| s.side_to(Ip::V4(ip)));
        assert_eq!(side([10, 0, 2, 9]), Err(NetError::Unreachable));
        plugged(&[adapter(1, A), adapter(2, B)]);
        with_stack_quiet(|s| {
            let c = s.card_mut(1).ok_or(NetError::NoSocket)?;
            c.configure(Some([10, 0, 4, 15]), 24, Some([10, 0, 4, 2]));
            Ok(())
        })
        .unwrap();
        assert_eq!(side([10, 0, 4, 100]), Ok(Side::Card(1)));
        assert_eq!(side([10, 0, 2, 100]), Ok(Side::Card(0)));
        // Off both links: equal metrics, the lower index.
        assert_eq!(side([8, 8, 8, 8]), Ok(Side::Card(0)));
        assert_eq!(side([127, 0, 0, 1]), Ok(Side::Lo));
        // A socket bound to a card's address sends by that card.
        let from = with_stack_quiet(|s| s.side_from(Ip::V4([10, 0, 4, 15]), Ip::V4([8, 8, 8, 8])));
        assert_eq!(from, Ok(Side::Card(1)));
        plugged(&[]);
        testing::end();
    }

    #[test]
    fn a_reader_is_told_of_the_next_message_of_the_same_size() {
        let _turn = turn();
        loopback_stack();
        let addr = Addr::v4([127, 0, 0, 1], 4000);
        let listener = bind(addr, 1).unwrap();
        listen(listener, 4, WhenFull::Refuse).unwrap();
        let client = connect(None, addr, 2).unwrap();
        for _ in 0..4 {
            poll();
        }
        let (sequence, _) = pending(listener).unwrap();
        let server = accept(listener, sequence, 3).unwrap();
        poll();
        let mut buf = [0u8; 64];
        for round in 0..3 {
            assert_eq!(send(client, &[round; 24]).unwrap(), 24);
            let changed = poll();
            // The server's socket has 24 bytes queued: its owner is told,
            // every round, though the queue looked the same in the last
            // report (24 bytes, consumed since).
            assert!(changed.contains(&3), "round {round}: {changed:?}");
            assert_eq!(recv(server, &mut buf).unwrap(), 24);
            assert_eq!(buf[0], round);
        }
        *STACK.lock() = None;
    }

    /// A call that finds nothing wakes nobody: were its socket reported
    /// for it, whoever waits for data would look again, find nothing
    /// again and so on, for as long as it waits. One that leaves
    /// something to do does.
    #[test]
    fn a_call_that_changes_nothing_wakes_nobody() {
        let _turn = turn();
        loopback_stack();
        let addr = Addr::v4([127, 0, 0, 1], 4000);
        let listener = bind(addr, 1).unwrap();
        listen(listener, 4, WhenFull::Refuse).unwrap();
        let client = connect(None, addr, 2).unwrap();
        for _ in 0..4 {
            poll();
        }
        let (sequence, _) = pending(listener).unwrap();
        let server = accept(listener, sequence, 3).unwrap();
        for _ in 0..4 {
            poll();
        }
        let kicked = || KICKED.swap(false, Ordering::AcqRel);
        let mut buf = vec![0u8; BUFFER];
        kicked();
        assert_eq!(recv(server, &mut buf), Err(NetError::WouldBlock));
        assert_eq!(peek(server, &mut buf), Err(NetError::WouldBlock));
        assert_eq!(readable(server), Err(NetError::WouldBlock));
        assert_eq!(writable(client), Ok(BUFFER));
        assert_eq!(pending(listener), Err(NetError::WouldBlock));
        assert!(!kicked());
        assert_eq!(poll(), []);
        // Something to send; a full buffer; little read, and all of it.
        assert_eq!(send(client, &buf[..100]), Ok(100));
        assert!(kicked());
        assert_eq!(send(client, &buf), Ok(BUFFER - 100));
        assert!(kicked());
        assert_eq!(send(client, &buf), Err(NetError::WouldBlock));
        assert!(!kicked());
        while readable(server) != Ok(BUFFER) {
            poll();
        }
        // The peer waits for room; then some is left to read (which
        // WSAEventSelect reports again); then neither.
        assert_eq!(recv(server, &mut buf[..BUFFER - 200]), Ok(BUFFER - 200));
        assert!(kicked());
        assert_eq!(recv(server, &mut buf[..100]), Ok(100));
        assert!(kicked());
        assert_eq!(recv(server, &mut buf[..100]), Ok(100));
        assert!(!kicked());
        // The last bytes before the end of the stream: the end is news.
        assert_eq!(send(client, &buf[..100]), Ok(100));
        shutdown_send(client).unwrap();
        for _ in 0..4 {
            poll();
        }
        kicked();
        assert_eq!(recv(server, &mut buf), Ok(100));
        assert!(kicked());
        *STACK.lock() = None;
    }

    /// `readable` and `writable` answer what `recv` and `send` then do,
    /// their failures included.
    #[test]
    fn what_a_socket_says_it_takes_and_gives_it_does() {
        let _turn = turn();
        loopback_stack();
        let addr = Addr::v4([127, 0, 0, 1], 4000);
        let listener = bind(addr, 1).unwrap();
        listen(listener, 4, WhenFull::Refuse).unwrap();
        let client = connect(None, addr, 2).unwrap();
        for _ in 0..4 {
            poll();
        }
        let (sequence, _) = pending(listener).unwrap();
        let server = accept(listener, sequence, 3).unwrap();
        poll();
        let mut buf = vec![0u8; BUFFER + 1];
        assert_eq!(readable(server), Err(NetError::WouldBlock));
        assert_eq!(recv(server, &mut buf), Err(NetError::WouldBlock));
        assert_eq!(writable(client), Ok(BUFFER));
        assert_eq!(send(client, &buf[..100]), Ok(100));
        assert_eq!(writable(client), Ok(BUFFER - 100));
        assert_eq!(send(client, &buf), Ok(BUFFER - 100));
        assert_eq!(writable(client), Err(NetError::WouldBlock));
        assert_eq!(send(client, &buf), Err(NetError::WouldBlock));
        let mut got = 0;
        for _ in 0..200 {
            poll();
            if let Ok(n) = readable(server) {
                assert_eq!(recv(server, &mut buf), Ok(n));
                got += n;
            }
        }
        assert_eq!(got, BUFFER);
        assert_eq!(writable(client), Ok(BUFFER));
        // The end of the stream, and no more sending.
        shutdown_send(client).unwrap();
        for _ in 0..4 {
            poll();
        }
        assert_eq!(readable(server), Ok(0));
        assert_eq!(recv(server, &mut buf), Ok(0));
        assert_eq!(writable(client), Err(NetError::InvalidState));
        assert_eq!(send(client, &buf), Err(NetError::InvalidState));
        *STACK.lock() = None;
    }

    /// N3 step 1: a connection over ::1, both ends seeing IPv6 addresses.
    #[test]
    fn connections_over_ipv6_loopback() {
        let _turn = turn();
        loopback_stack();
        let addr = Addr { ip: Ip::V6(Ip::LOOPBACK6), port: 4200 };
        let listener = bind(addr, 1).unwrap();
        listen(listener, 4, WhenFull::Refuse).unwrap();
        let client = connect(None, addr, 2).unwrap();
        polls(4);
        let (sequence, remote) = pending(listener).unwrap();
        assert_eq!(remote.ip, Ip::V6(Ip::LOOPBACK6));
        let server = accept(listener, sequence, 3).unwrap();
        polls(2);
        assert_eq!(local(client).unwrap().ip, Ip::V6(Ip::LOOPBACK6));
        assert_eq!(super::remote(client).unwrap(), addr);
        assert_eq!(send(client, b"over ::1").unwrap(), 8);
        polls(2);
        assert_eq!(recv_all(server, 8), b"over ::1");
        // An IPv6 address off the loopback has no route yet (step 3).
        let far =
            Addr { ip: Ip::V6([0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]), port: 80 };
        assert_eq!(connect(None, far, 4), Err(NetError::Unreachable));
        *STACK.lock() = None;
    }

    /// More listeners than a fixed share of the stack's sockets allowed
    /// (Nginx's ports at backlog 511): each takes its connection.
    #[test]
    fn many_listeners_each_take_a_connection() {
        let _turn = turn();
        loopback_stack();
        let mut listeners = Vec::new();
        for i in 0..20u16 {
            let addr = Addr::v4([127, 0, 0, 1], 4300 + i);
            let l = bind(addr, 100 + u64::from(i)).unwrap();
            listen(l, 511, WhenFull::Refuse).unwrap();
            listeners.push((l, addr));
        }
        for (i, &(l, addr)) in listeners.iter().enumerate() {
            let client = connect(None, addr, 200 + i as u64).unwrap();
            polls(4);
            assert_eq!(connected(client), Ok(()), "listener {i}");
            let (sequence, _) = pending(l).unwrap();
            let server = accept(l, sequence, 300 + i as u64).unwrap();
            assert_eq!(send(client, b"hi").unwrap(), 2);
            assert_eq!(recv_all(server, 2), b"hi");
        }
        *STACK.lock() = None;
    }

    /// Windows' listen: once `backlog` connections wait unaccepted, the
    /// next is refused (WSAECONNREFUSED); an accept makes room again.
    #[test]
    fn a_full_backlog_refuses_until_an_accept() {
        let _turn = turn();
        loopback_stack();
        let addr = Addr::v4([127, 0, 0, 1], 4400);
        let listener = bind(addr, 1).unwrap();
        listen(listener, 2, WhenFull::Refuse).unwrap();
        let a = connect(None, addr, 2).unwrap();
        let b = connect(None, addr, 3).unwrap();
        polls(4);
        assert_eq!((connected(a), connected(b)), (Ok(()), Ok(())));
        let c = connect(None, addr, 4).unwrap();
        polls(4);
        assert_eq!(connected(c), Err(NetError::Refused));
        let (first, _) = pending(listener).unwrap();
        accept(listener, first, 5).unwrap();
        let d = connect(None, addr, 6).unwrap();
        polls(4);
        assert_eq!(connected(d), Ok(()));
        *STACK.lock() = None;
    }

    /// Sockets' buffers are charged to their owner's quota while it holds
    /// them: a listener's to its owner, an accepted connection's then to
    /// the acceptor's; over the quota a socket is refused; closing gives
    /// the charge back (a lingering socket is the stack's).
    #[test]
    fn buffers_are_charged_to_their_owner() {
        use crate::quota::{Block, Pool};
        let _turn = turn();
        loopback_stack();
        let big = 256 * 1024;
        let cost = 2 * big as u64;
        let server = Block::with_limits(1, "server.exe", 0, 3 * cost, 0).unwrap();
        let client = Block::with_limits(2, "client.exe", 0, cost, 0).unwrap();
        let owner = |token, purse: &KArc<Block>| Owner {
            token,
            purse: Some(purse.clone()),
            rx: big,
            tx: big,
            unchecked: false,
        };
        let used = |b: &KArc<Block>| b.pool(Pool::NonPaged).0;
        let addr = Addr::v4([127, 0, 0, 1], 4700);
        let listener = bind(addr, owner(1, &server)).unwrap();
        assert_eq!(used(&server), 0, "a bound address holds no buffers");
        listen(listener, 4, WhenFull::Refuse).unwrap();
        assert_eq!(used(&server), cost, "its listening socket");
        // The client's first connection fits its quota, the second not.
        let a = connect(None, addr, owner(2, &client)).unwrap();
        assert_eq!(used(&client), cost);
        assert_eq!(connect(None, addr, owner(3, &client)), Err(NetError::OverQuota));
        assert_eq!(used(&client), cost);
        polls(4);
        assert_eq!(connected(a), Ok(()));
        // The listener took the SYN and has a new listening socket.
        assert_eq!(used(&server), 2 * cost);
        // Accepted by another owner: the charge moves to it, if it fits.
        let (q, _) = pending(listener).unwrap();
        assert_eq!(accept(listener, q, owner(4, &client)), Err(NetError::OverQuota));
        assert_eq!(used(&server), 2 * cost, "still pending, still the listener's");
        let other = Block::with_limits(3, "worker.exe", 0, cost, 0).unwrap();
        let conn = accept(listener, q, owner(5, &other)).unwrap();
        assert_eq!((used(&server), used(&other)), (cost, cost));
        // Closing gives it back (the sockets linger: the stack's).
        close(conn, false);
        close(a, false);
        assert_eq!((used(&other), used(&client)), (0, 0));
        close(listener, false);
        assert_eq!(used(&server), 0);
        assert!(server.refused() == 0 && client.refused() == 2);
        *STACK.lock() = None;
    }

    /// Linux's way (`lx::socket`): a SYN beyond the backlog goes
    /// unanswered (no refusal); once an accept made room, a SYN gets in.
    #[test]
    fn a_full_backlog_ignores_until_an_accept() {
        let _turn = turn();
        loopback_stack();
        let addr = Addr::v4([127, 0, 0, 1], 4500);
        let listener = bind(addr, 1).unwrap();
        listen(listener, 1, WhenFull::Ignore).unwrap();
        let a = connect(None, addr, 2).unwrap();
        polls(4);
        assert_eq!(connected(a), Ok(()));
        let b = connect(None, addr, 3).unwrap();
        polls(4);
        // Not refused, not connected: its SYN went unanswered.
        assert_eq!(connected(b), Err(NetError::WouldBlock));
        let (first, _) = pending(listener).unwrap();
        accept(listener, first, 4).unwrap();
        // Room again: the next SYN gets in (b's own retransmission needs
        // the clock, which host tests lack; lx_socket boots it).
        let c = connect(None, addr, 5).unwrap();
        polls(4);
        assert_eq!(connected(c), Ok(()));
        assert!(pending(listener).is_ok());
        *STACK.lock() = None;
    }

    /// The socket sets grow past their first slots, and a closed listener
    /// leaves nothing behind.
    #[test]
    fn listeners_hold_one_socket_each_and_free_it() {
        let _turn = turn();
        loopback_stack();
        let before = stats().3;
        let mut ids = Vec::new();
        for i in 0..(INITIAL_SLOTS as u16 + 8) {
            let l = bind(Addr::v4([127, 0, 0, 1], 4600 + i), 1).unwrap();
            listen(l, 511, WhenFull::Refuse).unwrap();
            ids.push(l);
        }
        assert_eq!(stats().3 - before, INITIAL_SLOTS + 8);
        for l in ids {
            close(l, false);
        }
        assert_eq!(stats().3, before);
        *STACK.lock() = None;
    }

    fn polls(n: usize) {
        for _ in 0..n {
            poll();
        }
    }

    /// The stack's give-up check as if the clock read `at` (ns).
    fn give_up_at(at: u64) {
        with_stack_quiet(|s| {
            s.give_up(at);
            Ok(())
        })
        .unwrap();
    }

    /// Loopback loses every packet from now on (`lose`), or not.
    fn lose(on: bool) {
        with_stack_quiet(|s| {
            s.lo.dev.lose = on;
            Ok(())
        })
        .unwrap();
    }

    /// A listener's half-open connections and listening sockets.
    fn half_open(listener: SocketId) -> (usize, usize) {
        with_stack_quiet(|s| match &s.entry(listener)?.kind {
            Kind::Listener(l) => Ok((l.opening.len(), l.catchers.iter().flatten().count())),
            _ => Err(NetError::InvalidState),
        })
        .unwrap()
    }

    /// A connection over loopback: (client, server).
    fn established(addr: Addr) -> (SocketId, SocketId) {
        let listener = bind(addr, 1).unwrap();
        listen(listener, 4, WhenFull::Refuse).unwrap();
        let client = connect(None, addr, 2).unwrap();
        polls(4);
        let (sequence, _) = pending(listener).unwrap();
        let server = accept(listener, sequence, 3).unwrap();
        close(listener, false);
        polls(2);
        assert_eq!(connected(client), Ok(()));
        (client, server)
    }

    /// A listener's half-open connection (SYN-RECEIVED, its SYN-ACK
    /// lost) is given up after HANDSHAKE_GIVE_UP_NS and its backlog
    /// place freed: the listener takes connections again. The connection
    /// attempt that made it fails with TimedOut after CONNECT_GIVE_UP_NS
    /// (both 21 s, Windows'), and nothing is left for the net thread to
    /// wake for.
    #[test]
    fn a_half_open_connection_is_given_up_and_the_backlog_recovers() {
        let _turn = turn();
        loopback_stack();
        let addr = Addr::v4([127, 0, 0, 1], 4500);
        let listener = bind(addr, 1).unwrap();
        listen(listener, 1, WhenFull::Refuse).unwrap();
        let client = connect(None, addr, 2).unwrap();
        let t0 = time::monotonic_ns();
        // The SYN reaches the listener; nothing gets through after it.
        with_stack_quiet(|s| {
            let now = now();
            s.lo.egress(now);
            while s.lo.ingress_one(now) {
                s.tend_all();
            }
            s.lo.dev.lose = true;
            Ok(())
        })
        .unwrap();
        polls(2);
        assert_eq!(half_open(listener), (1, 0), "the backlog is full: no listening socket");
        assert_eq!(connected(client), Err(NetError::WouldBlock));
        let wake = with_stack_quiet(|s| Ok(s.next_give_up_ms(t0))).unwrap();
        assert!(wake.is_some_and(|ms| ms <= 21_000), "{wake:?}");
        give_up_at(t0 + 20 * SECOND_NS);
        assert_eq!(half_open(listener), (1, 0));
        assert_eq!(connected(client), Err(NetError::WouldBlock));
        give_up_at(t0 + 22 * SECOND_NS);
        assert_eq!(connected(client), Err(NetError::TimedOut));
        assert!(readiness(client).unwrap().timed_out);
        lose(false);
        polls(2);
        assert_eq!(half_open(listener), (0, 1), "a listening socket again");
        let wake = with_stack_quiet(|s| Ok(s.next_give_up_ms(t0 + 22 * SECOND_NS))).unwrap();
        assert_eq!(wake, None);
        let again = connect(None, addr, 3).unwrap();
        polls(4);
        assert_eq!(connected(again), Ok(()));
        *STACK.lock() = None;
    }

    /// A connection whose peer stops answering while sent data waits is
    /// reset after DATA_GIVE_UP_NS: send and recv fail with TimedOut. An
    /// idle connection (nothing owed) is never given up.
    #[test]
    fn a_connection_whose_peer_goes_silent_times_out() {
        let _turn = turn();
        loopback_stack();
        let (client, server) = established(Addr::v4([127, 0, 0, 1], 4501));
        give_up_at(time::monotonic_ns() + 3600 * SECOND_NS);
        let mut buf = [0u8; 8];
        assert_eq!(recv(client, &mut buf), Err(NetError::WouldBlock), "idle, kept");
        lose(true);
        assert_eq!(send(client, b"lost").unwrap(), 4);
        polls(1);
        let t1 = time::monotonic_ns();
        give_up_at(t1 + 99 * SECOND_NS);
        assert_eq!(recv(client, &mut buf), Err(NetError::WouldBlock));
        give_up_at(t1 + 101 * SECOND_NS);
        assert_eq!(recv(client, &mut buf), Err(NetError::TimedOut));
        assert_eq!(send(client, b"more"), Err(NetError::TimedOut));
        assert!(readiness(client).unwrap().timed_out);
        // The other end owes nothing: it stays.
        assert_eq!(recv(server, &mut buf), Err(NetError::WouldBlock));
        *STACK.lock() = None;
    }

    /// A connection its owner closed whose peer never closes its side
    /// (FIN-WAIT-2 for ever) is reset after ORPHAN_LIFE_NS and its
    /// buffers freed.
    #[test]
    fn an_orphan_is_reset_after_its_life() {
        let _turn = turn();
        loopback_stack();
        let (_client, server) = established(Addr::v4([127, 0, 0, 1], 4502));
        let bytes = with_stack_quiet(|s| Ok(s.bytes)).unwrap();
        close(server, false);
        polls(4);
        let t1 = time::monotonic_ns();
        let lingering = || {
            with_stack_quiet(|s| {
                let states: Vec<State> = s
                    .lingering
                    .clone()
                    .into_iter()
                    .filter_map(|sock| s.tcp(sock).map(|t| t.state()))
                    .collect();
                Ok(states)
            })
            .unwrap()
        };
        assert_eq!(lingering(), [State::FinWait2]);
        give_up_at(t1 + 119 * SECOND_NS);
        assert_eq!(lingering(), [State::FinWait2]);
        give_up_at(t1 + 121 * SECOND_NS);
        polls(1);
        assert_eq!(lingering(), []);
        assert!(with_stack_quiet(|s| Ok(s.bytes)).unwrap() < bytes, "its buffers are freed");
        *STACK.lock() = None;
    }

    /// A connect that fails makes no lasting binding: the implicit bind
    /// it made goes with it (its port is free again).
    #[test]
    fn a_failed_connect_leaves_no_binding() {
        let _turn = turn();
        loopback_stack();
        let entries = || with_stack_quiet(|s| Ok(s.entries.iter().flatten().count())).unwrap();
        let before = entries();
        let far =
            Addr { ip: Ip::V6([0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]), port: 80 };
        for _ in 0..3 {
            assert_eq!(connect(None, far, 4), Err(NetError::Unreachable));
        }
        assert_eq!(entries(), before);
        *STACK.lock() = None;
    }

    fn recv_all(id: SocketId, want: usize) -> Vec<u8> {
        let mut got = Vec::new();
        let mut buf = [0u8; 4096];
        for _ in 0..64 {
            match recv(id, &mut buf) {
                Ok(n) => got.extend_from_slice(&buf[..n]),
                Err(NetError::WouldBlock) => polls(1),
                Err(e) => panic!("recv: {e:?}"),
            }
            if got.len() >= want {
                break;
            }
        }
        got
    }

    /// R9 (e): connections written down in gala's terms and rebuilt in a
    /// new stack go on: bytes received and not read, bytes not sent yet,
    /// a connection waiting to be accepted (with its sequence number), the
    /// listener accepting new ones, a graceful close.
    #[test]
    fn connections_go_on_in_a_new_stack() {
        let _turn = turn();
        loopback_stack();
        let addr = Addr::v4([127, 0, 0, 1], 4100);
        let listener = bind(addr, 1).unwrap();
        listen(listener, 2, WhenFull::Refuse).unwrap();
        let client = connect(None, addr, 2).unwrap();
        polls(4);
        let (sequence, _) = pending(listener).unwrap();
        let server = accept(listener, sequence, 3).unwrap();
        // Received, not read yet.
        assert_eq!(send(client, &[7; 100]).unwrap(), 100);
        polls(4);
        // A second client, established, not accepted.
        let waiting = connect(None, addr, 4).unwrap();
        polls(4);
        assert_eq!(send(waiting, b"early").unwrap(), 5);
        polls(4);
        let (waiting_sequence, _) = pending(listener).unwrap();
        // Queued, not sent yet (no poll before the handover).
        assert_eq!(send(client, &[9; 50]).unwrap(), 50);
        assert_eq!(send(server, b"reply").unwrap(), 5);

        assert!(stop(100));
        let ids = [listener, client, server, waiting];
        let carried: Vec<CarriedEntry> = ids.iter().map(|&id| carry_entry(id).unwrap()).collect();
        let stack = carry_stack(1).unwrap();
        match &carried[0].kind {
            CarriedKind::Listener { backlog: 2, ready, .. } => {
                assert_eq!(ready.len(), 1);
                assert_eq!(ready[0].0, waiting_sequence);
            }
            other => panic!("listener carried as {other:?}"),
        }
        match &carried[2].kind {
            CarriedKind::Conn { conn, connected: true } => {
                assert_eq!(conn.state.state, tcp_state::ESTABLISHED);
                assert_eq!(conn.received.len(), 100);
                assert_eq!(conn.unsent, b"reply");
                assert_eq!(conn.state.tuple.map(|t| t.0), Some(addr));
            }
            other => panic!("server carried as {other:?}"),
        }
        match &carried[1].kind {
            CarriedKind::Conn { conn, .. } => assert_eq!(conn.unsent.len(), 50),
            other => panic!("client carried as {other:?}"),
        }
        restart();

        // The next kernel: a new stack.
        loopback_stack();
        adopt_stack(&stack).unwrap();
        let ids: Vec<SocketId> = carried
            .iter()
            .enumerate()
            .map(|(i, c)| adopt_entry(c, 10 + i as u64).unwrap())
            .collect();
        let [listener, client, server, waiting] = ids[..] else { unreachable!() };
        assert_eq!(local(server).unwrap(), addr);
        assert_eq!(recv_all(server, 150), [[7u8; 100].as_slice(), &[9; 50]].concat());
        assert_eq!(recv_all(client, 5), b"reply");
        // The connection that waited is accepted by its old number.
        let accepted = accept(listener, waiting_sequence, 20).unwrap();
        assert_eq!(recv_all(accepted, 5), b"early");
        assert_eq!(send(accepted, b"late").unwrap(), 4);
        assert_eq!(recv_all(waiting, 4), b"late");
        // And a new one.
        let third = connect(None, addr, 21).unwrap();
        polls(4);
        let (q, _) = pending(listener).unwrap();
        assert!(q > waiting_sequence);
        let fresh = accept(listener, q, 22).unwrap();
        assert_eq!(send(third, b"new").unwrap(), 3);
        assert_eq!(recv_all(fresh, 3), b"new");
        // Graceful close of a carried connection.
        close(client, false);
        polls(4);
        let mut buf = [0u8; 8];
        assert_eq!(recv(server, &mut buf), Ok(0));
        *STACK.lock() = None;
    }
}
