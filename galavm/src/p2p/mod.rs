//! `--share`: someone else's browser shows the machine's screen and works
//! it, over a direct connection (WebRTC) that no server takes part in
//! (ARCHITECTURE "galavm", "Sharing with a browser").
//!
//! The two people introduce the sides to each other: the invitation galavm
//! makes goes to the other person as a link, the reply their page makes
//! comes back, over whatever they talk through already (`block.rs`). Public
//! STUN servers tell each side its address (`stun.rs`); there is no relay,
//! so two networks that let nothing through cannot be connected, and both
//! ends say so.
//!
//! The texts carry the certificates' fingerprints, so whoever only reads
//! them gains nothing. Whoever could change them on the way is found out
//! by the codes: each side shows one that the person reads to the other,
//! who types it. Both are made of the two fingerprints and of random
//! numbers, galavm's of which was fixed (as a digest) before the visitor's
//! was known: someone in the middle has one guess in a million at each and
//! nothing to compute. Before both codes are typed no picture leaves and
//! no key or click is taken.
//!
//! A session has three kinds of threads: one owns the connection, one per
//! socket reads it, and one looks at the screen like any `screen::Viewer`
//! and codes what changed, when the line has room (`flow.rs`).

pub mod block;
mod crypto;
mod flow;
mod picture;
mod stun;
#[cfg(test)]
mod tests;

use std::collections::VecDeque;
use std::io::ErrorKind;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime};

use ring::digest::{SHA256, digest};
use ring::rand::{SecureRandom, SystemRandom};
use str0m::channel::{ChannelConfig, ChannelData, ChannelId, Reliability};
use str0m::config::{DtlsCert, DtlsVersion, Fingerprint};
use str0m::ice::IceCreds;
use str0m::net::{Protocol, Receive};
use str0m::{Candidate, Event, IceConnectionState, Input as Heard, Output, Rtc};

use crate::input::{self, Input};
use crate::rdp::identity::Identity;
use crate::screen::{Pace, Rect, Remote, Screen};
use block::{Address, Block, Kind};
use flow::Flow;

/// The page that opens invitations.
pub const PAGE: &str = "https://gala-os.com/share/";
/// Who is asked which address the outside sees, unless `--share-stun` says.
pub const STUN: [&str; 2] = ["stun.l.google.com:19302", "stun.cloudflare.com:3478"];

/// How long the STUN servers have to answer.
const LOOKUP: Duration = Duration::from_secs(3);
/// Between two questions to a STUN server while an invitation is out: a
/// NAT forgets a socket nothing leaves (many after 30 s).
const KEEP: Duration = Duration::from_secs(12);
/// How long the two sides may take to find each other.
const MEET: Duration = Duration::from_secs(45);
/// Until then the addresses are tried anew this often: the page may have
/// been asleep.
const AGAIN: Duration = Duration::from_secs(5);
/// How long an invitation waits for its reply. The link says until when, so
/// that the page of a link that is over makes no reply for nothing.
const GOOD: Duration = Duration::from_secs(3600);
/// How often a person may mistype the other's code.
const TRIES: u32 = 3;
/// A message's most: every browser takes these.
const MESSAGE: usize = 32 << 10;
/// Bytes the connection takes before it says it is full.
const BUFFERED: usize = 256 << 10;

/// The visitor's page's messages, by their first byte.
mod said {
    pub const RANDOM: u8 = 2;
    pub const CODE_IS_RIGHT: u8 = 4;
    pub const EVERYTHING: u8 = 7;
    pub const DRAWN: u8 = 8;
    pub const BYE: u8 = 10;
    pub const KEY: u8 = 16;
    pub const POINTER: u8 = 17;
    pub const BUTTON: u8 = 18;
    pub const WHEEL: u8 = 19;
    pub const RELEASE: u8 = 20;
}
/// galavm's.
mod say {
    pub const PROMISE: u8 = 1;
    pub const RANDOM: u8 = 3;
    pub const SCREEN: u8 = 5;
    pub const BYE: u8 = 6;
}

/// Why an invitation nobody answered ended.
const OVER: &str = "no reply came in an hour: the invitation is over";

fn log(what: std::fmt::Arguments) {
    crate::output::say(format_args!("galavm: share: {what}"));
}

/// Where a session is, for whoever shows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Stage {
    /// The link is to be sent, and the reply to be pasted.
    Invited {
        link: String,
    },
    /// The reply is in; the sides look for each other.
    Meeting,
    /// Connected: `ours` is read to the other person, whose is typed.
    Codes {
        ours: String,
        theirs_typed: bool,
    },
    /// The visitor sees the screen and works the machine.
    Open,
    Ended {
        why: String,
    },
}

enum News {
    Packet {
        socket: usize,
        from: SocketAddr,
        data: Vec<u8>,
    },
    Reply(Box<Block>),
    Code(String),
    /// A message's worth of picture `number`, in order; the last one ends
    /// the picture.
    Picture {
        number: u32,
        data: Vec<u8>,
        first: bool,
        last: bool,
    },
    Stop,
}

/// A session, from its invitation to its end.
pub struct Share {
    tell: Mutex<Sender<News>>,
    stage: Arc<Mutex<Stage>>,
}

impl Share {
    pub fn stage(&self) -> Stage {
        self.stage.lock().unwrap_or_else(PoisonError::into_inner).clone()
    }

    fn tell(&self, n: News) -> Result<(), String> {
        let tell = self.tell.lock().unwrap_or_else(PoisonError::into_inner);
        tell.send(n).map_err(|_| "this invitation is over: make a new one".into())
    }

    /// What the user typed or pasted: the other person's code or the
    /// page's reply.
    pub fn hear(&self, text: &str) -> Result<(), String> {
        let digits: String = text.chars().filter(|c| !c.is_whitespace()).collect();
        if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) {
            return match self.stage() {
                Stage::Codes { theirs_typed: false, .. } => self.tell(News::Code(digits)),
                Stage::Codes { .. } => Err("their code was right already".into()),
                _ => Err("no code is asked for now".into()),
            };
        }
        match self.stage() {
            Stage::Invited { .. } => {
                self.tell(News::Reply(Box::new(Block::read(text, Kind::Reply)?)))
            }
            Stage::Ended { .. } => Err("this invitation is over: make a new one".into()),
            _ => Err("the reply is in already".into()),
        }
    }

    pub fn stop(&self) {
        let _ = self.tell(News::Stop);
    }
}

/// The machine's sharing: one session at a time, as whoever sits at it
/// wants (`--share`'s terminal, the monitor, the window).
pub struct Sharing {
    stun: Vec<String>,
    screen: Arc<Screen>,
    input: Arc<Input>,
    now: Mutex<Option<Arc<Share>>>,
}

impl Sharing {
    /// `stun`: who is asked for this computer's outside address; none:
    /// only this network can connect.
    pub fn new(stun: Vec<String>, screen: Arc<Screen>, input: Arc<Input>) -> Sharing {
        Sharing { stun, screen, input, now: Mutex::new(None) }
    }

    fn now(&self) -> Option<Arc<Share>> {
        self.now.lock().unwrap_or_else(PoisonError::into_inner).clone()
    }

    /// A new invitation, its link; the session there was ends.
    pub fn invite(&self) -> Result<String, String> {
        self.stop();
        let share = start(&self.stun, self.screen.clone(), self.input.clone())?;
        let Stage::Invited { link } = share.stage() else { return Err("it ended at once".into()) };
        log(format_args!("send this link, and paste here what comes back: {link}"));
        *self.now.lock().unwrap_or_else(PoisonError::into_inner) = Some(share);
        Ok(link)
    }

    pub fn stage(&self) -> Option<Stage> {
        self.now().map(|s| s.stage())
    }

    pub fn hear(&self, text: &str) -> Result<(), String> {
        self.now().ok_or("nothing is shared: make an invitation first")?.hear(text)
    }

    pub fn stop(&self) {
        if let Some(s) = self.now() {
            s.stop();
        }
    }

    /// Takes the reply and the code from standard input, a line each;
    /// `share`: a new invitation.
    pub fn listen(self: &Arc<Self>) -> Result<(), String> {
        let sharing = self.clone();
        let run = move || {
            for line in std::io::stdin().lines() {
                let Ok(line) = line else { return };
                let done = match line.trim() {
                    "" => continue,
                    "share" => sharing.invite().map(drop),
                    text => sharing.hear(text),
                };
                if let Err(e) = done {
                    log(format_args!("{e}"));
                }
            }
        };
        std::thread::Builder::new()
            .name("share listens".into())
            .spawn(run)
            .map(drop)
            .map_err(|e| format!("starting the thread that reads the reply: {e}"))
    }
}

/// Makes an invitation (it takes as long as the STUN servers do) and
/// serves whoever answers it, once, on threads of its own.
pub fn start(
    stun: &[String],
    screen: Arc<Screen>,
    input: Arc<Input>,
) -> Result<Arc<Share>, String> {
    let random = SystemRandom::new();
    let token = |n: usize| -> Result<String, String> {
        const LETTERS: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut b = vec![0; n];
        random.fill(&mut b).map_err(|_| "no random numbers")?;
        Ok(b.iter().map(|b| char::from(LETTERS[usize::from(b & 63)])).collect())
    };
    let (tell, news) = mpsc::channel();
    let paths = Paths::open(stun, &tell)?;
    let mut paths = paths;
    let shifting = paths.look_up(&news);
    let me = Identity::make()?;
    let name = IceCreds { ufrag: token(4)?, pass: token(24)? };
    let certificate = DtlsCert { certificate: me.certificate, private_key: me.key };
    let mut rtc = Rtc::builder()
        .set_crypto_provider(Arc::new(crypto::provider()))
        .set_dtls_cert(certificate)
        .set_dtls_version(DtlsVersion::Dtls12)
        .set_local_ice_credentials(name.clone())
        .set_sctp_max_buffered_amount(BUFFERED)
        .build(Instant::now());
    let print = rtc.direct_api().local_dtls_fingerprint().bytes.clone();
    let invitation = Block {
        shifting,
        fingerprint: print.try_into().map_err(|_| "the fingerprint is no SHA-256")?,
        name: name.ufrag,
        password: name.pass,
        addresses: paths.addresses(),
        until: SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .ok()
            .and_then(|now| u32::try_from((now + GOOD).as_secs()).ok()),
    };
    for p in &paths.each {
        let host = Candidate::host(p.here, "udp").map_err(|e| e.to_string())?;
        rtc.add_local_candidate(host);
        if let Some(outside) = p.outside.filter(|o| *o != p.here) {
            let c = Candidate::server_reflexive(outside, p.here, "udp");
            rtc.add_local_candidate(c.map_err(|e| e.to_string())?);
        }
    }
    let link = format!("{PAGE}#{}", invitation.text(Kind::Invitation));
    let stage = Arc::new(Mutex::new(Stage::Invited { link }));
    let share = Arc::new(Share { tell: Mutex::new(tell.clone()), stage: stage.clone() });
    let mut random_ = [0; 32];
    random.fill(&mut random_).map_err(|_| "no random numbers")?;
    let session = Session {
        rtc,
        paths,
        stage,
        ours: invitation.fingerprint,
        theirs: [0; 32],
        random: random_,
        codes: None,
        tries: 0,
        typed: (false, false),
        talk: None,
        pictures: None,
        waiting: VecDeque::new(),
        flow: Flow::default(),
        sight: Arc::new(Sight::default()),
        screen,
        input,
        wheel: 0,
        tell,
        reply: None,
        counts: Counts::default(),
        heard: false,
        until: Instant::now() + GOOD,
        remote: None,
    };
    std::thread::Builder::new()
        .name("share".into())
        .spawn(move || session.run(&news))
        .map_err(|e| format!("starting the thread that shares: {e}"))?;
    Ok(share)
}

/// One of the machine's own addresses, with a socket at it.
struct Path {
    socket: UdpSocket,
    here: SocketAddr,
    /// As the STUN servers saw it.
    outside: Option<SocketAddr>,
    /// Two servers saw two addresses.
    shifting: bool,
    servers: Vec<SocketAddr>,
}

struct Paths {
    each: Vec<Path>,
    /// Marks this session's questions among the packets.
    mark: [u8; 8],
}

impl Paths {
    /// A socket at the address this computer reaches the internet from,
    /// for each of IPv4 and IPv6, and a thread that reads it.
    fn open(stun: &[String], tell: &Sender<News>) -> Result<Paths, String> {
        let mut servers = Vec::new();
        for name in stun {
            match name.to_socket_addrs() {
                Ok(found) => servers.extend(found),
                Err(e) => log(format_args!("{name}: {e}")),
            }
        }
        let mut mark = [0; 8];
        SystemRandom::new().fill(&mut mark).map_err(|_| "no random numbers")?;
        let mut each = Vec::new();
        // Documentation's addresses: nothing is sent, the system only says
        // which of its own it would send from.
        for (any, far) in [("0.0.0.0:0", "192.0.2.1:9"), ("[::]:0", "[2001:db8::1]:9")] {
            let route = || {
                let s = UdpSocket::bind(any)?;
                s.connect(far)?;
                s.local_addr()
            };
            let Ok(here) = route().map(|a| a.ip()) else { continue };
            // Link-local IPv6 leads nowhere but the next machine.
            if here.is_unspecified()
                || matches!(here, IpAddr::V6(ip) if ip.segments()[0] & 0xffc0 == 0xfe80)
            {
                continue;
            }
            let Ok(socket) = UdpSocket::bind((here, 0)) else { continue };
            let mine = servers.iter().filter(|s| s.is_ipv4() == here.is_ipv4()).copied().collect();
            Paths::add(&mut each, socket, mine, tell)?;
        }
        if each.is_empty() {
            let socket = UdpSocket::bind("127.0.0.1:0").map_err(|e| format!("share: {e}"))?;
            log(format_args!("no network: only this computer can be connected to"));
            Paths::add(&mut each, socket, Vec::new(), tell)?;
        }
        Ok(Paths { each, mark })
    }

    fn add(
        each: &mut Vec<Path>,
        socket: UdpSocket,
        servers: Vec<SocketAddr>,
        tell: &Sender<News>,
    ) -> Result<(), String> {
        let here = socket.local_addr().map_err(|e| format!("share: {e}"))?;
        let reads = socket.try_clone().map_err(|e| format!("share: {e}"))?;
        // It ends with the session: its next packet finds nobody.
        reads.set_read_timeout(Some(Duration::from_secs(1))).map_err(|e| e.to_string())?;
        let (n, tell) = (each.len(), tell.clone());
        let read = move || {
            let mut buffer = vec![0; 65536];
            loop {
                let news = match reads.recv_from(&mut buffer) {
                    Ok((len, from)) => {
                        News::Packet { socket: n, from, data: buffer[..len].to_vec() }
                    }
                    // Windows tells of an earlier packet nobody took.
                    Err(e) if e.kind() == ErrorKind::ConnectionReset => continue,
                    Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                        // Empty: is anybody there?
                        News::Packet { socket: n, from: here, data: Vec::new() }
                    }
                    Err(e) => {
                        log(format_args!("reading at {here} ended: {e}"));
                        return;
                    }
                };
                if tell.send(news).is_err() {
                    return;
                }
            }
        };
        std::thread::Builder::new()
            .name("share reads".into())
            .spawn(read)
            .map_err(|e| format!("starting the thread that reads: {e}"))?;
        each.push(Path { socket, here, outside: None, shifting: false, servers });
        Ok(())
    }

    fn ask(&self) {
        for p in &self.each {
            for (i, server) in p.servers.iter().enumerate() {
                let mut id = [0; 12];
                id[..8].copy_from_slice(&self.mark);
                id[8] = i as u8;
                let _ = p.socket.send_to(&stun::request(id), server);
            }
        }
    }

    /// Takes a STUN server's answer; false: the packet is another.
    fn answered(&mut self, socket: usize, packet: &[u8]) -> bool {
        let Some((id, at)) = stun::answer(packet).filter(|a| a.0[..8] == self.mark) else {
            return false;
        };
        let p = &mut self.each[socket];
        if at.is_ipv4() != p.here.is_ipv4() {
            return true;
        }
        match p.outside {
            None => {
                log(format_args!(
                    "{} is {at} outside, says {}",
                    p.here,
                    p.servers[usize::from(id[8])]
                ));
                p.outside = Some(at);
            }
            Some(was) if was != at && !p.shifting => {
                log(format_args!(
                    "{} is {at} to {}, not {was}: this network shows everybody another \
                     address, so a direct connection may not work",
                    p.here,
                    p.servers[usize::from(id[8])]
                ));
                p.shifting = true;
            }
            Some(_) => {}
        }
        true
    }

    /// Asks the servers until all have answered or `LOOKUP` is over;
    /// whether the network shows everybody another address.
    fn look_up(&mut self, news: &Receiver<News>) -> bool {
        let asked: usize = self.each.iter().map(|p| p.servers.len()).sum();
        let (began, mut next, mut answers) = (Instant::now(), Instant::now(), Vec::new());
        while answers.len() < asked && began.elapsed() < LOOKUP {
            // One answer is enough to go by; the second only warns.
            if !answers.is_empty() && began.elapsed() > LOOKUP / 3 {
                break;
            }
            if Instant::now() >= next {
                self.ask();
                next = Instant::now() + Duration::from_millis(400);
            }
            if let Ok(News::Packet { socket, from, data }) =
                news.recv_timeout(Duration::from_millis(50))
                && self.answered(socket, &data)
                && !answers.contains(&(socket, from))
            {
                answers.push((socket, from));
            }
        }
        if answers.is_empty() && asked > 0 {
            log(format_args!(
                "no STUN server answered in {} s: only this network can connect",
                LOOKUP.as_secs()
            ));
        }
        self.each.iter().any(|p| p.shifting)
    }

    fn addresses(&self) -> Vec<Address> {
        let mut all = Vec::new();
        for p in &self.each {
            all.push(Address { at: p.here, outside: false });
            if let Some(at) = p.outside.filter(|o| *o != p.here) {
                all.push(Address { at, outside: true });
            }
        }
        all
    }
}

/// What the thread that codes pictures is told.
#[derive(Default)]
struct Sight {
    /// The line has room for a picture.
    room: AtomicBool,
    /// The visitor's page wants all of the screen.
    all: AtomicBool,
    over: AtomicBool,
}

#[derive(Default)]
struct Counts {
    pictures: u64,
    bytes: u64,
    inputs: u64,
}

struct Session {
    rtc: Rtc,
    paths: Paths,
    stage: Arc<Mutex<Stage>>,
    /// The fingerprints of galavm's certificate and the visitor's.
    ours: [u8; 32],
    theirs: [u8; 32],
    random: [u8; 32],
    /// galavm's code and the visitor's, once both random numbers are known.
    codes: Option<(String, String)>,
    tries: u32,
    /// The user here has typed the visitor's code; the visitor galavm's.
    typed: (bool, bool),
    talk: Option<ChannelId>,
    pictures: Option<ChannelId>,
    /// Messages of pictures the connection has not taken yet.
    waiting: VecDeque<Vec<u8>>,
    flow: Flow,
    sight: Arc<Sight>,
    screen: Arc<Screen>,
    input: Arc<Input>,
    wheel: i32,
    tell: Sender<News>,
    reply: Option<(Box<Block>, Instant)>,
    counts: Counts,
    /// A packet of the visitor's has arrived.
    heard: bool,
    /// Nobody may answer the invitation from then on.
    until: Instant,
    /// Once the machine is open to them.
    remote: Option<Remote>,
}

/// The two codes: galavm's, which its user reads out, and the visitor's.
fn codes(ours: &[u8; 32], theirs: &[u8; 32], random: &[u8], other: &[u8]) -> (String, String) {
    let all = [&b"gala connect 1"[..], ours, theirs, random, other].concat();
    let sum = digest(&SHA256, &all);
    let code = |b: &[u8]| {
        let n = b.iter().fold(0u64, |n, b| n << 8 | u64::from(*b));
        format!("{:06}", n % 1_000_000)
    };
    (code(&sum.as_ref()[..8]), code(&sum.as_ref()[8..16]))
}

impl Session {
    fn stage(&self, now: Stage) {
        *self.stage.lock().unwrap_or_else(PoisonError::into_inner) = now;
    }

    fn run(mut self, news: &Receiver<News>) {
        let why = match self.serve(news) {
            Ok(why) | Err(why) => why,
        };
        self.sight.over.store(true, Relaxed);
        self.input.release_all();
        if let Some((_, since)) = &self.reply {
            log(format_args!(
                "{why}; {} s, {} pictures, {} KiB, {} keys and clicks{}",
                since.elapsed().as_secs(),
                self.counts.pictures,
                self.counts.bytes >> 10,
                self.counts.inputs,
                self.flow.line().map_or(String::new(), |(speed, trip)| format!(
                    "; the line: {:.1} Mbit/s, {} ms",
                    speed * 8e-6,
                    trip.as_millis()
                ))
            ));
        } else {
            log(format_args!("{why}"));
        }
        self.remote = None;
        self.stage(Stage::Ended { why });
    }

    /// Until the session ends: why it did. One thing at a time is told to
    /// the connection, and all it has to say to that heard before the next:
    /// str0m's rule (its receive queue is short, and a full one is an
    /// error that ends the connection).
    fn serve(&mut self, news: &Receiver<News>) -> Result<String, String> {
        let (mut keep, mut again) = (Instant::now() + KEEP, Instant::now());
        let mut found = VecDeque::new();
        loop {
            // All the connection has to say.
            let until = loop {
                match self.rtc.poll_output().map_err(|e| format!("the connection broke: {e}"))? {
                    Output::Transmit(t) => {
                        let from = self.paths.each.iter().find(|p| p.here == t.source);
                        if let Some(p) = from {
                            // Lost, if it cannot leave now: sent again.
                            let _ = p.socket.send_to(&t.contents, t.destination);
                        }
                    }
                    Output::Event(e) => {
                        if let Some(end) = self.event(e)? {
                            return Ok(end);
                        }
                    }
                    Output::Timeout(at) => {
                        if !self.pass_on()? {
                            break at;
                        }
                    }
                }
            };
            let now = Instant::now();
            if self.talk.is_none() {
                if now >= keep {
                    self.paths.ask();
                    keep = now + KEEP;
                }
                if self.reply.is_none() && now >= self.until {
                    return Err(OVER.into());
                }
                if let Some((reply, since)) = &self.reply {
                    if since.elapsed() > MEET {
                        return Err(self.why_not(reply));
                    }
                    if now >= again {
                        let all = reply.addresses.iter();
                        found = all.filter_map(|a| Candidate::host(a.at, "udp").ok()).collect();
                        again = now + AGAIN;
                    }
                    if let Some(c) = found.pop_front() {
                        self.rtc.add_remote_candidate(c);
                        continue;
                    }
                }
            }
            let mut wait = until.saturating_duration_since(now);
            if self.talk.is_none() {
                wait = wait.min(keep.saturating_duration_since(now));
                if self.reply.is_some() {
                    wait = wait.min(again.saturating_duration_since(now));
                }
            }
            match news.recv_timeout(wait) {
                Ok(n) => {
                    if let Some(end) = self.news(n)? {
                        return Ok(end);
                    }
                }
                Err(RecvTimeoutError::Timeout) => self.hand(Heard::Timeout(Instant::now()))?,
                Err(RecvTimeoutError::Disconnected) => return Err("nobody is left".into()),
            }
        }
    }

    fn why_not(&self, reply: &Block) -> String {
        let shifting = |yes, whose| if yes { whose } else { "" };
        format!(
            "no direct connection in {} s, and gala has no relay to fall back on: {}{}{}",
            MEET.as_secs(),
            if self.heard {
                "the other side was heard, but its answers do not get through"
            } else {
                "nothing from the other side arrives (is its page still open?)"
            },
            shifting(
                self.paths.each.iter().any(|p| p.shifting),
                "; this side's network shows everybody another address"
            ),
            shifting(
                reply.shifting,
                "; the other side's network shows everybody another address (another \
                 network there, such as a phone's, may work)"
            )
        )
    }

    fn hand(&mut self, heard: Heard) -> Result<(), String> {
        self.rtc.handle_input(heard).map_err(|e| format!("the connection broke: {e}"))
    }

    fn news(&mut self, n: News) -> Result<Option<String>, String> {
        match n {
            News::Packet { socket, from, data } => {
                if data.is_empty() || self.paths.answered(socket, &data) || self.reply.is_none() {
                    return Ok(None);
                }
                let here = self.paths.each[socket].here;
                if let Ok(r) = Receive::new(Protocol::Udp, from, here, &data) {
                    let heard = Heard::Receive(Instant::now(), r);
                    if self.rtc.accepts(&heard) {
                        self.heard = true;
                        self.hand(heard)?;
                    }
                }
            }
            News::Reply(reply) => self.meet(reply)?,
            News::Code(typed) => return self.typed(&typed),
            News::Picture { number, data, first, last } => {
                self.counts.bytes += data.len() as u64;
                if first {
                    self.counts.pictures += 1;
                    self.flow.sent(number, data.len(), Instant::now());
                } else {
                    self.flow.more(data.len());
                }
                if last {
                    self.sight.room.store(self.flow.open(Instant::now()), Relaxed);
                }
                let ends = u8::from(first) | u8::from(last) << 1;
                self.waiting.push_back([&[ends], &data[..]].concat());
            }
            News::Stop => {
                self.talk(&[&[say::BYE], &b"The other person ended it."[..]].concat());
                self.flush();
                return Ok(Some("ended here".into()));
            }
        }
        Ok(None)
    }

    /// Whatever the connection still holds leaves.
    fn flush(&mut self) {
        loop {
            match self.rtc.poll_output() {
                Ok(Output::Transmit(t)) => {
                    if let Some(p) = self.paths.each.iter().find(|p| p.here == t.source) {
                        let _ = p.socket.send_to(&t.contents, t.destination);
                    }
                }
                Ok(Output::Event(_)) => {}
                Ok(Output::Timeout(_)) | Err(_) => return,
            }
        }
    }

    fn meet(&mut self, reply: Box<Block>) -> Result<(), String> {
        if self.reply.is_some() {
            return Ok(());
        }
        log(format_args!("the reply is in: the visitor may be at {}", {
            let all: Vec<_> = reply.addresses.iter().map(|a| a.at.to_string()).collect();
            if all.is_empty() { "an address of this network".into() } else { all.join(", ") }
        }));
        self.theirs = reply.fingerprint;
        let mut api = self.rtc.direct_api();
        // The page made the offer as far as its browser knows: it leads.
        api.set_ice_controlling(false);
        api.set_remote_ice_credentials(IceCreds {
            ufrag: reply.name.clone(),
            pass: reply.password.clone(),
        });
        api.set_remote_fingerprint(Fingerprint {
            hash_func: "sha-256".into(),
            bytes: reply.fingerprint.to_vec(),
        });
        api.start_dtls(false).map_err(|e| format!("DTLS: {e}"))?;
        api.start_sctp(false);
        for (id, label) in [(0, "talk"), (1, "pictures")] {
            api.create_data_channel(ChannelConfig {
                label: label.into(),
                ordered: true,
                reliability: Reliability::Reliable,
                negotiated: Some(id),
                protocol: String::new(),
            });
        }
        self.reply = Some((reply, Instant::now()));
        self.stage(Stage::Meeting);
        Ok(())
    }

    fn event(&mut self, e: Event) -> Result<Option<String>, String> {
        match e {
            Event::ChannelOpen(id, label) if label == "talk" => {
                self.talk = Some(id);
                let took = self.reply.as_ref().map_or(0, |r| r.1.elapsed().as_millis());
                log(format_args!("connected directly, {took} ms after the reply"));
                let promise = digest(&SHA256, &self.random);
                self.talk(&[&[say::PROMISE], promise.as_ref()].concat());
            }
            Event::ChannelOpen(id, label) if label == "pictures" => self.pictures = Some(id),
            Event::ChannelData(d) if Some(d.id) == self.talk => return self.said(&d),
            Event::ChannelClose(id) if Some(id) == self.talk => {
                return Ok(Some("the visitor's page is gone".into()));
            }
            Event::IceConnectionStateChange(IceConnectionState::Disconnected)
                if self.talk.is_some() =>
            {
                return Ok(Some("the connection is lost".into()));
            }
            _ => {}
        }
        Ok(None)
    }

    fn talk(&mut self, message: &[u8]) {
        if let Some(mut c) = self.talk.and_then(|id| self.rtc.channel(id)) {
            let _ = c.write(true, message);
        }
    }

    /// Hands the connection the pictures' messages it has room for; true:
    /// it took one.
    fn pass_on(&mut self) -> Result<bool, String> {
        let (Some(id), Some(m)) = (self.pictures, self.waiting.front()) else { return Ok(false) };
        let Some(mut c) = self.rtc.channel(id) else { return Ok(false) };
        let taken = c.write(true, m).map_err(|e| format!("the connection broke: {e}"))?;
        if taken {
            self.waiting.pop_front();
        }
        Ok(taken)
    }

    /// The user here typed the visitor's code.
    fn typed(&mut self, typed: &str) -> Result<Option<String>, String> {
        let Some((ours, theirs)) = self.codes.clone() else { return Ok(None) };
        if self.typed.0 {
            return Ok(None);
        }
        if typed != theirs {
            self.tries += 1;
            if self.tries == TRIES {
                self.talk(&[&[say::BYE], &b"The code typed there was wrong."[..]].concat());
                self.flush();
                return Err(format!(
                    "{TRIES} wrong codes. If it was no typing mistake, somebody changed the \
                     texts on their way: use another way to send them"
                ));
            }
            log(format_args!("that is not their code; {} more tries", TRIES - self.tries));
            return Ok(None);
        }
        self.typed.0 = true;
        log(format_args!("their code is right"));
        self.stage(Stage::Codes { ours, theirs_typed: true });
        self.open()?;
        Ok(None)
    }

    /// Both codes right: the machine is shown.
    fn open(&mut self) -> Result<(), String> {
        if self.typed != (true, true) {
            return Ok(());
        }
        log(format_args!("open: the visitor sees the screen and works the machine"));
        self.remote = Some(self.screen.remote());
        self.stage(Stage::Open);
        let mode = self.screen.mode();
        let [a, b] = (mode.width as u16).to_be_bytes();
        let [c, d] = (mode.height as u16).to_be_bytes();
        self.talk(&[say::SCREEN, a, b, c, d]);
        self.input.lose_pointer();
        self.sight.all.store(true, Relaxed);
        self.sight.room.store(true, Relaxed);
        let (sight, screen, tell) = (self.sight.clone(), self.screen.clone(), self.tell.clone());
        std::thread::Builder::new()
            .name("share looks".into())
            .spawn(move || look(&sight, &screen, &tell))
            .map_err(|e| format!("starting the thread that looks at the screen: {e}"))?;
        Ok(())
    }

    fn said(&mut self, d: &ChannelData) -> Result<Option<String>, String> {
        let Some((&kind, body)) = d.data.split_first() else { return Ok(None) };
        let two = |at: usize| body.get(at..at + 2).map(|b| u16::from_be_bytes([b[0], b[1]]));
        match kind {
            said::RANDOM if body.len() == 32 && self.codes.is_none() => {
                let random = self.random;
                self.talk(&[&[say::RANDOM], &random[..]].concat());
                let codes = codes(&self.ours, &self.theirs, &random, body);
                let ours = codes.0.clone();
                log(format_args!(
                    "tell them this code: {} {}; and type here the one they tell you",
                    &ours[..3],
                    &ours[3..]
                ));
                self.codes = Some(codes);
                self.stage(Stage::Codes { ours, theirs_typed: false });
            }
            said::CODE_IS_RIGHT if self.codes.is_some() && !self.typed.1 => {
                self.typed.1 = true;
                log(format_args!("the visitor typed this side's code"));
                self.open()?;
            }
            said::BYE => return Ok(Some("the visitor left".into())),
            // The rest is for a machine that is open.
            _ if self.typed != (true, true) => {}
            said::EVERYTHING => self.sight.all.store(true, Relaxed),
            said::DRAWN => {
                if let Some(n) = body.get(..4) {
                    let n = u32::from_be_bytes([n[0], n[1], n[2], n[3]]);
                    self.flow.answered(n, Instant::now());
                    self.sight.room.store(self.flow.open(Instant::now()), Relaxed);
                }
            }
            said::KEY => {
                if let [scan @ 1..0x80, how, ..] = *body {
                    self.counts.inputs += 1;
                    self.input.key(scan, how & 1 != 0, how & 2 != 0);
                }
            }
            said::POINTER => {
                if let (Some(x), Some(y)) = (two(0), two(2)) {
                    self.input.point_at(input::NOBODY, x.into(), y.into());
                }
            }
            said::BUTTON => {
                if let [button @ (input::LEFT | input::RIGHT | input::MIDDLE), down, ..] = *body {
                    self.counts.inputs += 1;
                    self.input.button(button, down != 0);
                }
            }
            said::WHEEL => {
                self.wheel += two(0).map_or(0, |n| i32::from(n as i16));
                let notches = self.wheel / 120;
                self.wheel -= notches * 120;
                if notches != 0 {
                    self.input.mouse(0, 0, notches);
                }
            }
            said::RELEASE => {
                self.input.release_all();
                self.input.lose_pointer();
            }
            _ => {}
        }
        Ok(None)
    }
}

/// Codes what changed on the screen whenever the line has room.
fn look(sight: &Sight, screen: &Screen, tell: &Sender<News>) {
    let mode = screen.mode();
    let mut viewer = screen.viewer();
    let mut pace = Pace::default();
    let mut number = 0u32;
    while !sight.over.load(Relaxed) {
        pace.rest();
        if !sight.room.load(Relaxed) {
            continue;
        }
        let looked = Instant::now();
        let mut rects = match screen.update(&mut viewer) {
            Ok(u) => u.rects,
            Err(e) => {
                log(format_args!("the screen is no longer followed: {e}"));
                break;
            }
        };
        if sight.all.swap(false, Relaxed) {
            rects = vec![Rect { x: 0, y: 0, width: mode.width, height: mode.height }];
        }
        if rects.is_empty() {
            continue;
        }
        pace.show(looked);
        number += 1;
        let cut = picture::cut(&rects);
        let mut data = number.to_be_bytes().to_vec();
        data.extend((cut.len() as u16).to_be_bytes());
        let mut first = true;
        let told = picture::parts(&viewer.picture, mode.width as usize, &cut, |(r, png)| {
            for n in [r.x, r.y, r.width, r.height] {
                data.extend((n as u16).to_be_bytes());
            }
            data.extend((png.len() as u32).to_be_bytes());
            data.extend(png);
            // What is full leaves while the rest is coded.
            while data.len() > MESSAGE {
                let rest = data.split_off(MESSAGE);
                let data = std::mem::replace(&mut data, rest);
                tell.send(News::Picture { number, data, first, last: false })?;
                first = false;
            }
            Ok(())
        });
        // No second picture before the first is counted.
        sight.room.store(false, Relaxed);
        let end = News::Picture { number, data, first, last: true };
        if told.and_then(|()| tell.send(end)).is_err() {
            break;
        }
    }
    screen.leave(viewer);
}
