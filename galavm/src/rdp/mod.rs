//! `--rdp <address>:<port>`: a Remote Desktop server showing the machine's
//! screen and taking its input, written from Microsoft's published
//! specifications, so mstsc and the other clients connect. The machine is
//! shared: every client sees and drives the one screen, as the window
//! does.
//!
//! A connection is a thread: X.224 with network level authentication and
//! nothing less, TLS (`identity.rs`), the password (`credssp.rs`), then
//! RDP's own start (`pdu.rs`). From there a second thread reads the
//! client's input, and this one looks at the screen like any
//! `screen::Viewer` and sends the tiles that changed. It looks again once
//! the last ones are written, so a slow line gets fewer pictures, never a
//! queue of old ones.
//!
//! Before the password nothing of the machine is reachable, a client has
//! `PATIENCE` for all of it and only `STRANGERS` are served at once; a
//! wrong password makes the next answer slower for everybody.

mod credssp;
pub(crate) mod der;
pub mod identity;
mod ntlm;
mod pdu;
mod planar;
#[cfg(test)]
mod tests;

use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering::Relaxed};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, mpsc};
use std::time::{Duration, Instant, SystemTime};

use ring::rand::SecureRandom;
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use rustls::{ServerConfig, ServerConnection};

use crate::input::{self, Input};
use crate::pointer::Shape;
use crate::screen::{Mode, Pace, Rect, Screen, Viewer};
use crate::times::{Answers, Times};
use crate::together;
use identity::Identity;
use pdu::{Mcs, Said};
use planar::TILE;

/// How long a client may take from connecting to its first picture.
const PATIENCE: Duration = Duration::from_secs(30);
/// Clients without the password yet, at once; more are turned away.
const STRANGERS: u32 = 8;
/// Clients let in at once.
const GUESTS: u32 = 8;
/// Tiles leave together, about this much at a time.
const BATCH: usize = 16 << 10;

pub struct Options {
    pub listen: SocketAddr,
    pub user: String,
    pub password: String,
    pub identity: PathBuf,
}

struct Server {
    user: String,
    password: String,
    public: Vec<u8>,
    tls: Arc<ServerConfig>,
    screen: Arc<Screen>,
    input: Arc<Input>,
    strangers: AtomicU32,
    guests: AtomicU32,
    /// Wrong passwords since the last right one.
    wrong: AtomicU32,
}

fn say(what: std::fmt::Arguments) {
    crate::output::say(format_args!("galavm: rdp: {what}"));
}

/// A password for whoever gave none: 100 random bits, readable aloud.
pub fn make_password() -> Result<String, String> {
    const LETTERS: &[u8; 32] = b"abcdefghijkmnpqrstuvwxyz23456789";
    let mut b = [0u8; 20];
    ring::rand::SystemRandom::new().fill(&mut b).map_err(|_| "no random numbers")?;
    let letters: Vec<u8> = b.iter().map(|b| LETTERS[usize::from(b & 31)]).collect();
    let groups: Vec<_> = letters.chunks(5).map(|c| String::from_utf8_lossy(c)).collect();
    Ok(groups.join("-"))
}

/// Serves on threads of their own; the address served.
pub fn start(o: Options, screen: Arc<Screen>, input: Arc<Input>) -> Result<SocketAddr, String> {
    if o.password.is_empty() {
        return Err("rdp: the password is empty".into());
    }
    let (id, made) = Identity::at(&o.identity)?;
    let listener = TcpListener::bind(o.listen).map_err(|e| format!("rdp: {}: {e}", o.listen))?;
    let at = listener.local_addr().map_err(|e| format!("rdp: {e}"))?;
    let key = PrivatePkcs8KeyDer::from(id.key.clone());
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let tls = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .and_then(|b| {
            b.with_no_client_auth()
                .with_single_cert(vec![CertificateDer::from(id.certificate.clone())], key.into())
        })
        .map_err(|e| format!("rdp: TLS: {e}"))?;
    let (sha1, sha256) = id.fingerprints();
    say(format_args!("serving {at} for user {:?}", o.user));
    say(format_args!(
        "certificate {} {}: SHA-1 {sha1}, SHA-256 {sha256}",
        if made { "made in" } else { "of" },
        o.identity.display()
    ));
    let server = Arc::new(Server {
        user: o.user,
        password: o.password,
        public: id.public,
        tls: Arc::new(tls),
        screen,
        input,
        strangers: AtomicU32::new(0),
        guests: AtomicU32::new(0),
        wrong: AtomicU32::new(0),
    });
    std::thread::spawn(move || {
        for (n, stream) in (1u32..).zip(listener.incoming()) {
            let stream = match stream {
                Ok(s) => s,
                Err(e) => {
                    say(format_args!("accepting a client failed: {e}"));
                    std::thread::sleep(Duration::from_millis(100));
                    continue;
                }
            };
            let Some(place) = Place::take(&server, |s| &s.strangers, STRANGERS) else {
                say(format_args!("client {n}: turned away, {STRANGERS} are logging on already"));
                continue;
            };
            let server = server.clone();
            std::thread::spawn(move || {
                let from = stream.peer_addr().map_or("?".into(), |a| a.to_string());
                say(format_args!("client {n}: connected from {from}"));
                match server.serve(n, stream, place) {
                    Ok(end) => say(format_args!("client {n}: {end}")),
                    Err(e) => say(format_args!("client {n}: ended: {e}")),
                }
            });
        }
    });
    Ok(at)
}

/// One of the places for clients, given back when dropped.
struct Place(Arc<Server>, fn(&Server) -> &AtomicU32);

impl Place {
    fn take(server: &Arc<Server>, of: fn(&Server) -> &AtomicU32, most: u32) -> Option<Place> {
        of(server)
            .fetch_update(Relaxed, Relaxed, |n| (n < most).then_some(n + 1))
            .ok()
            .map(|_| Place(server.clone(), of))
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        self.1(&self.0).fetch_sub(1, Relaxed);
    }
}

/// A connection that must be done by `end`, however slowly bytes come.
struct Until {
    stream: TcpStream,
    end: Instant,
}

impl Until {
    fn left(&self) -> io::Result<Option<Duration>> {
        let left = self.end.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "took too long to log on"));
        }
        Ok(Some(left))
    }
}

impl Read for Until {
    fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
        self.stream.set_read_timeout(self.left()?)?;
        self.stream.read(b)
    }
}

impl Write for Until {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        self.stream.set_write_timeout(self.left()?)?;
        self.stream.write(b)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

fn bad(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, what)
}

/// The next message, slow path or fast.
fn message(from: &mut impl Read) -> io::Result<Vec<u8>> {
    let mut m = Vec::new();
    let len = loop {
        let mut b = [0];
        from.read_exact(&mut b)?;
        m.push(b[0]);
        match pdu::message_length(&m) {
            None => {}
            Some(Ok(len)) => break len,
            Some(Err(())) => return Err(bad("not an RDP message")),
        }
    };
    let start = m.len();
    m.resize(len.max(start), 0);
    from.read_exact(&mut m[start..])?;
    Ok(m)
}

/// What the reading thread has for the writing one.
enum News {
    Send(Vec<u8>),
    /// The client is ready for the screen, or wants all of it again.
    All,
    Wanted(bool),
    End(String),
}

type Tls = Arc<Mutex<ServerConnection>>;

fn lock<T>(of: &Mutex<T>) -> MutexGuard<'_, T> {
    of.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Server {
    fn serve(self: &Arc<Self>, n: u32, stream: TcpStream, place: Place) -> Result<String, String> {
        let text = |e: io::Error| e.to_string();
        let _ = stream.set_nodelay(true);
        let began = Instant::now();
        let mut raw = Until { stream, end: began + PATIENCE };
        let first = message(&mut raw).map_err(text)?;
        let asked = pdu::connection_request(&first).ok_or("not an RDP connection request")?;
        let accepted = asked & pdu::PROTOCOL_HYBRID != 0;
        raw.write_all(&pdu::connection_confirm(accepted)).map_err(text)?;
        if !accepted {
            return Err(format!("it has no network level authentication (protocols {asked:#x})"));
        }
        let conn = ServerConnection::new(self.tls.clone()).map_err(|e| e.to_string())?;
        let mut tls = rustls::StreamOwned::new(conn, raw);
        self.log_on(&mut tls)?;
        // Known now: its place among the strangers is another's.
        drop(place);
        let _guest = Place::take(self, |s| &s.guests, GUESTS).ok_or("too many clients")?;
        let _remote = self.screen.remote();
        say(format_args!("client {n}: logged on, {} ms", began.elapsed().as_millis()));
        let client = self.connect(&mut tls, asked).map_err(text)?;
        say(format_args!(
            "client {n}: {:?}, RDP {:#x}, build {}, asked for {}x{}, 32-bit colour {}, channels {:?} (none served)",
            client.name,
            client.version,
            client.build,
            client.width,
            client.height,
            client.deep,
            client.channels
        ));

        let (conn, raw) = tls.into_parts();
        let stream = raw.stream;
        stream.set_read_timeout(None).map_err(text)?;
        stream.set_write_timeout(None).map_err(text)?;
        let tls = Arc::new(Mutex::new(conn));
        let (tell, news) = mpsc::channel();
        let answers = Arc::new(Mutex::new(Answers::default()));
        let hand = self.input.somebody();
        let reading = {
            let (server, tls, answers) = (self.clone(), tls.clone(), answers.clone());
            let mut stream = stream.try_clone().map_err(text)?;
            std::thread::spawn(move || {
                let end = server.listen(&mut stream, &tls, &tell, &answers, hand);
                // Whatever this client still held is let go.
                server.input.release_all();
                let _ = tell.send(News::End(end));
            })
        };
        let mut show = Show {
            tls,
            stream,
            mode: self.screen.mode(),
            sent: 0,
            answers,
            input: self.input.clone(),
            hand,
            pointer: None,
            read: Times::default(),
            coded: Times::default(),
            written: Times::default(),
        };
        let end = show.run(&self.screen, &news);
        let _ = show.stream.shutdown(Shutdown::Both);
        let _ = reading.join();
        // Each time as the middle one, what 95 of 100 took at most, and the
        // worst: which step a slow desktop was slow in.
        say(format_args!("client {n}: {}", lock(&show.answers)));
        say(format_args!(
            "client {n}: a picture was read from the screen in {}, coded in {}, taken by the line in {}",
            show.read, show.coded, show.written
        ));
        Ok(format!(
            "{end}; {} s, {} pictures, {} KiB sent",
            began.elapsed().as_secs(),
            show.read.count(),
            show.sent >> 10
        ))
    }

    fn log_on(&self, tls: &mut (impl Read + Write)) -> Result<(), String> {
        let mut nonce = [0; 8];
        ring::rand::SystemRandom::new().fill(&mut nonce).map_err(|_| "no random numbers")?;
        // A FILETIME: 100 ns since 1601.
        let now = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap_or_default();
        let time = (now.as_nanos() / 100) as u64 + 116_444_736_000_000_000;
        // Guessing gets slower with every wrong guess, up to 5 s each; it
        // is before the answer, so hanging up does not avoid it.
        let wrong = self.wrong.load(Relaxed);
        std::thread::sleep(Duration::from_millis(250 * u64::from(wrong.min(20))));
        match credssp::accept(tls, &self.public, (&self.user, &self.password), nonce, time) {
            Ok(()) => {
                self.wrong.store(0, Relaxed);
                Ok(())
            }
            Err(e) => {
                if let credssp::Failure::Refused(ntlm::Refused::Logon(_)) = e {
                    self.wrong.fetch_add(1, Relaxed);
                }
                Err(format!("not logged on: {e}"))
            }
        }
    }

    /// From MCS's connection to the server's capabilities.
    fn connect(&self, tls: &mut (impl Read + Write), asked: u32) -> io::Result<pdu::Client> {
        let m = message(tls)?;
        let client = pdu::connect_initial(&m).ok_or(bad("no MCS connection"))?;
        tls.write_all(&pdu::connect_response(&client, asked))?;
        tls.flush()?;
        loop {
            let m = message(tls)?;
            let answer = match pdu::mcs(&m).ok_or(bad("not an MCS message"))? {
                Mcs::ErectDomain => continue,
                Mcs::AttachUser => pdu::attach_confirm(),
                Mcs::Join(channel) => pdu::join_confirm(channel),
                Mcs::Data(pdu::GLOBAL, body) if pdu::is_client_info(body) => {
                    tls.write_all(&pdu::no_licence())?;
                    tls.write_all(&pdu::demand_active(self.screen.mode()))?;
                    tls.flush()?;
                    return Ok(client);
                }
                Mcs::Data(..) => continue,
                Mcs::Disconnect => return Err(bad("it left before the desktop")),
            };
            tls.write_all(&answer)?;
            tls.flush()?;
        }
    }

    /// Reads what the client sends until it ends: why it did.
    fn listen(
        &self,
        stream: &mut TcpStream,
        tls: &Tls,
        tell: &mpsc::Sender<News>,
        answers: &Mutex<Answers>,
        hand: u32,
    ) -> String {
        let mut plain = Vec::new();
        let mut person = Person { hand, wheel: 0, answers };
        // TLS may have read past the last message of the start.
        let mut have = 0;
        let mut buffer = vec![0; 16 << 10];
        loop {
            let mut got = &buffer[..have];
            {
                let mut c = lock(tls);
                loop {
                    let state = match c.process_new_packets() {
                        Ok(state) => state,
                        Err(e) => return format!("TLS: {e}"),
                    };
                    let had = plain.len();
                    plain.resize(had + state.plaintext_bytes_to_read(), 0);
                    if let Err(e) = c.reader().read_exact(&mut plain[had..]) {
                        return format!("TLS: {e}");
                    }
                    if state.peer_has_closed() {
                        return "the client closed the connection".into();
                    }
                    if got.is_empty() {
                        break;
                    }
                    if let Err(e) = c.read_tls(&mut got) {
                        return format!("TLS: {e}");
                    }
                }
            }
            let mut at = 0;
            loop {
                let len = match pdu::message_length(&plain[at..]) {
                    Some(Ok(len)) if len <= plain.len() - at => len,
                    Some(Err(())) => return "it sent something that is not RDP".into(),
                    _ => break,
                };
                if let Some(end) = self.hear(&plain[at..at + len], &mut person, tell) {
                    return end;
                }
                at += len;
            }
            plain.drain(..at);
            match stream.read(&mut buffer) {
                Ok(0) => return "the client closed the connection".into(),
                Ok(n) => have = n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => have = 0,
                Err(e) => return format!("the connection broke: {e}"),
            }
        }
    }

    /// One message; Some: it was the last, and why.
    fn hear(&self, m: &[u8], person: &mut Person, tell: &mpsc::Sender<News>) -> Option<String> {
        let unreadable = || Some("it sent a message that cannot be read".into());
        if m[0] != 3 {
            let Some(events) = pdu::fast_input(m) else { return unreadable() };
            self.put(events, person);
            return None;
        }
        let body = match pdu::mcs(m) {
            Some(Mcs::Data(pdu::GLOBAL, body)) => body,
            Some(Mcs::Disconnect) => return Some("the client disconnected".into()),
            // The virtual channels, none of which is served.
            Some(_) => return None,
            None => return unreadable(),
        };
        let news = |n| drop(tell.send(n));
        match pdu::said(body) {
            Some(Said::ConfirmActive) => {
                news(News::Send(pdu::synchronize()));
                news(News::Send(pdu::cooperate()));
            }
            Some(Said::ControlRequested) => news(News::Send(pdu::granted())),
            Some(Said::FontList) => {
                news(News::Send(pdu::font_map()));
                news(News::Send(pdu::no_pointer()));
                news(News::All);
            }
            Some(Said::Input(events)) => self.put(events, person),
            Some(Said::Refresh) => news(News::All),
            Some(Said::Wanted(yes)) => news(News::Wanted(yes)),
            Some(Said::Shutdown) => news(News::Send(pdu::shutdown_denied())),
            Some(Said::Other) => {}
            None => return unreadable(),
        }
        None
    }

    /// Hands a message's events to the machine.
    fn put(&self, events: Vec<pdu::Input>, person: &mut Person) {
        let now = Instant::now();
        // A client keeps its moves and sends many in one message: how often
        // the messages come is how often the guest's pointer moves.
        let moves = events.iter().any(|e| matches!(e, pdu::Input::Mouse { flags: 0x0800, .. }));
        if moves {
            lock(person.answers).moved(now);
        } else if !events.is_empty() {
            lock(person.answers).asked(now);
        }
        events.into_iter().for_each(|e| self.put_one(e, person));
    }

    /// Hands an event to the machine's keyboard and mouse.
    fn put_one(&self, e: pdu::Input, person: &mut Person) {
        match e {
            pdu::Input::Key { scan, extended, down } => {
                if scan != 0 {
                    self.input.key(scan, extended, down);
                }
            }
            pdu::Input::Synchronize => {
                self.input.release_all();
                // The guest's programs may have moved it, or another
                // client.
                self.input.lose_pointer();
            }
            pdu::Input::Mouse { flags, x, y } => {
                if flags & 0x0200 != 0 {
                    // Nine bits, signed; 120 a notch.
                    let turn = i32::from(flags & 0xff) - if flags & 0x100 != 0 { 256 } else { 0 };
                    person.wheel += turn;
                    let notches = person.wheel / 120;
                    person.wheel -= notches * 120;
                    if notches != 0 {
                        self.input.mouse(0, 0, notches);
                    }
                    return;
                }
                if flags & 0x0400 != 0 {
                    return; // the wheel's sideways turn: no PS/2 mouse has it
                }
                self.input.point_at(person.hand, x.into(), y.into());
                let buttons =
                    [(0x1000, input::LEFT), (0x2000, input::RIGHT), (0x4000, input::MIDDLE)];
                for (bit, button) in buttons {
                    if flags & bit != 0 {
                        self.input.button(button, flags & 0x8000 != 0);
                    }
                }
            }
        }
    }
}

/// Whoever is at a client.
struct Person<'a> {
    /// Who moves the pointer, as `Input` knows them.
    hand: u32,
    /// Parts of a wheel's notch not sent yet.
    wheel: i32,
    answers: &'a Mutex<Answers>,
}

/// The sending half of a connection.
struct Show {
    tls: Tls,
    stream: TcpStream,
    mode: Mode,
    sent: u64,
    answers: Arc<Mutex<Answers>>,
    input: Arc<Input>,
    hand: u32,
    /// The pointer the client draws itself, while the guest's is where the
    /// client's is; else the guest's is in the picture and the client has
    /// none.
    pointer: Option<Arc<Shape>>,
    /// What each picture took: to find in the guest's memory, to code, and
    /// to be taken by the line (long on a slow one).
    read: Times,
    coded: Times,
    written: Times,
}

impl Show {
    /// Sends `plain` (and whatever TLS itself has to say); how long the
    /// line took to take it.
    fn send(&mut self, plain: &[u8]) -> io::Result<Duration> {
        let mut out = Vec::new();
        {
            // Only this thread writes to the stream, so records leave in
            // the order they were made; the lock is not held while a slow
            // line takes them.
            let mut c = lock(&self.tls);
            c.set_buffer_limit(None);
            c.writer().write_all(plain)?;
            while c.wants_write() {
                c.write_tls(&mut out)?;
            }
        }
        self.sent += out.len() as u64;
        let began = Instant::now();
        self.stream.write_all(&out)?;
        Ok(began.elapsed())
    }

    fn run(&mut self, screen: &Screen, news: &mpsc::Receiver<News>) -> String {
        let mut viewer = screen.viewer();
        let end = self.watch(screen, &mut viewer, news);
        screen.leave(viewer);
        end
    }

    fn watch(
        &mut self,
        screen: &Screen,
        viewer: &mut Viewer,
        news: &mpsc::Receiver<News>,
    ) -> String {
        let (mut ready, mut wanted, mut all) = (false, true, false);
        let mut pace = Pace::default();
        loop {
            pace.rest();
            loop {
                match news.try_recv() {
                    Ok(News::Send(m)) => {
                        if let Err(e) = self.send(&m) {
                            return format!("the connection broke: {e}");
                        }
                    }
                    Ok(News::All) => (ready, all) = (true, true),
                    Ok(News::Wanted(yes)) => (wanted, all) = (yes, all | yes),
                    Ok(News::End(why)) => return why,
                    Err(mpsc::TryRecvError::Empty) => break,
                    Err(mpsc::TryRecvError::Disconnected) => return "ended".into(),
                }
            }
            if !(ready && wanted) {
                continue;
            }
            let own = self.input.holds(self.hand).then(|| screen.pointer()).flatten();
            let own = own.map(|(shape, ..)| shape);
            if own != self.pointer {
                let m = own.as_ref().map_or_else(pdu::no_pointer, |s| pdu::pointer(s));
                if let Err(e) = self.send(&m) {
                    return format!("the connection broke: {e}");
                }
                viewer.own_pointer = own.is_some();
                self.pointer = own;
            }
            let looked = Instant::now();
            let mut rects = match screen.update(viewer) {
                Ok(update) => update.rects,
                Err(e) => return format!("the screen cannot be read: {e}"),
            };
            if std::mem::take(&mut all) {
                rects = vec![Rect { x: 0, y: 0, width: self.mode.width, height: self.mode.height }];
            }
            let began = Instant::now();
            let asked = lock(&self.answers).looked(began, !rects.is_empty());
            if rects.is_empty() {
                continue;
            }
            self.read.add(began - looked);
            pace.show(looked);
            let line = match self.picture(viewer, &rects) {
                Ok(line) => line,
                Err(e) => return format!("the connection broke: {e}"),
            };
            self.coded.add(began.elapsed().saturating_sub(line));
            self.written.add(line);
            if let Some(asked) = asked {
                lock(&self.answers).left.add(asked.elapsed());
            }
        }
    }

    /// Codes and sends what changed; how long the line took of it.
    fn picture(&mut self, viewer: &Viewer, rects: &[Rect]) -> io::Result<Duration> {
        let (tile, pitch) = (TILE as u32, self.mode.width as usize);
        let mut tiles = Vec::new();
        for r in rects {
            // Bitmaps are a multiple of 4 wide.
            let (left, right) =
                (r.x & !3, (r.x + r.width).next_multiple_of(4).min(self.mode.width));
            for y in (r.y..r.y + r.height).step_by(TILE) {
                let height = tile.min(r.y + r.height - y);
                tiles.extend((left..right).step_by(TILE).map(|x| {
                    let width = tile.min(right - x);
                    Rect { x, y, width, height }
                }));
            }
        }
        let pixels = tiles.iter().map(|t| u64::from(t.width) * u64::from(t.height)).sum();
        let code = |t: &Rect| {
            let coded = planar::compress(t.width as usize, t.height as usize, |i, j| {
                viewer.picture[(t.y as usize + j) * pitch + t.x as usize + i]
            });
            pdu::tile(t.x, t.y, t.width, t.height, &coded)
        };
        let (mut batch, mut line) = (Vec::new(), Duration::ZERO);
        together::each(&tiles, pixels, code, |tile| {
            batch.extend(tile);
            if batch.len() >= BATCH {
                line += self.send(&batch)?;
                batch.clear();
            }
            Ok::<_, io::Error>(())
        })?;
        if !batch.is_empty() {
            line += self.send(&batch)?;
        }
        Ok(line)
    }
}
