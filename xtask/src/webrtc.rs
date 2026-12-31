//! The remote session from a browser, on the host (ROADMAP RS;
//! ARCHITECTURE "Remote sessions from a browser"):
//!
//! - `cargo xtask webrtc-echo`: gala's WebRTC Direct endpoint
//!   (user/webrtc/direct, its STUN, DTLS and SCTP) on a host UDP socket,
//!   reached by headless Chromium through the answer the connect page
//!   would make (xtask/webrtc/echo-check.mjs): the endpoint's
//!   interoperability check without a VM.
//! - `cargo xtask remote-page`: the connect page as the website builds
//!   it (`page_dist`), in headless Chromium (xtask/webrtc/connect-check.mjs)
//!   against galaremote's offer on the host: the pairing and the start of
//!   RDP, without a VM.
//! - The remote_* scenarios' host side: a fake router answering PCP or
//!   NAT-PMP (`router`, from before the boot), the QR code read off the
//!   screen, and the page driven through the session (`client`).

use std::fs;
use std::io::Read;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use remote_link::{Address, Link};
use webrtc_direct::{Addr, Endpoint, Event, Identity};

type Result<T = ()> = std::result::Result<T, String>;

/// Cryptographic randomness from the host.
pub fn random(buf: &mut [u8]) {
    fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(buf)).expect("/dev/urandom");
}

/// A certificate and key as gala makes them (rdpsrv's self-signed P-256
/// certificate).
pub fn identity(name: &str) -> Result<Identity> {
    let mut secret = [0u8; 32];
    let mut serial = [0u8; 16];
    random(&mut secret);
    random(&mut serial);
    let c = rdpsrv::cert::generate(
        &secret,
        &serial,
        name,
        rdpsrv::cert::Date { year: 2026, month: 1, day: 1 },
        10,
    )
    .map_err(|e| format!("certificate: {}", e.0))?;
    Identity::new(c.der, &secret).ok_or_else(|| "certificate: its key does not match".into())
}

fn addr_of(a: SocketAddr) -> Addr {
    match a.ip() {
        IpAddr::V4(v) => Addr::V4(v.octets(), a.port()),
        IpAddr::V6(v) => Addr::V6(v.octets(), a.port()),
    }
}

fn socket_of(a: Addr) -> SocketAddr {
    match a {
        Addr::V4(ip, p) => SocketAddr::from((ip, p)),
        Addr::V6(ip, p) => SocketAddr::from((ip, p)),
    }
}

/// Node for the browser scripts: `XTASK_NODE`, else `node`.
pub fn node() -> std::path::PathBuf {
    std::env::var_os("XTASK_NODE").map_or_else(|| "node".into(), Into::into)
}

/// `cargo xtask webrtc-echo`.
pub fn echo(root: &Path) -> Result {
    let id = identity("gala-echo")?;
    let sock = UdpSocket::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
    let port = sock.local_addr().map_err(|e| e.to_string())?.port();
    let mut secret = [0u8; 16];
    random(&mut secret);
    let link =
        Link { address: Address::V4([127, 0, 0, 1]), port, fingerprint: id.fingerprint, secret };
    let (ufrag, password) = (link.ice_ufrag(), link.ice_password());
    let sdp = remote_link::answer_sdp(&link, "0");
    eprintln!("webrtc-echo: endpoint on 127.0.0.1:{port}, certificate {}", link.fingerprint_sdp());
    let done = Arc::new(AtomicBool::new(false));
    let stop = done.clone();
    let server = thread::spawn(move || -> Result {
        let mut ep = Endpoint::new(&ufrag, &password, id, Box::new(random));
        sock.set_read_timeout(Some(Duration::from_millis(20))).map_err(|e| e.to_string())?;
        let start = Instant::now();
        let mut buf = vec![0u8; 65536];
        let mut echoed = 0u64;
        while !stop.load(Ordering::Relaxed) && start.elapsed() < Duration::from_secs(90) {
            let now = start.elapsed().as_millis() as u64;
            let mut events = Vec::new();
            match sock.recv_from(&mut buf) {
                Ok((n, from)) => events.extend(ep.handle(addr_of(from), &buf[..n], now)),
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) => {}
                Err(e) => return Err(e.to_string()),
            }
            if ep.timeout().is_some_and(|t| t <= now) {
                events.extend(ep.on_timeout(now));
            }
            for e in events {
                match e {
                    Event::Message { data, .. } => {
                        echoed += data.len() as u64;
                        ep.send(&data);
                    }
                    other => eprintln!("webrtc-echo: {:.3} s: {other:?}", now as f64 / 1000.0),
                }
            }
            for (to, d) in ep.transmit(now) {
                let _ = sock.send_to(&d, socket_of(to));
            }
        }
        eprintln!("webrtc-echo: {echoed} bytes echoed; SCTP {:?}", ep.sctp_stats());
        Ok(())
    });
    let out = Command::new(node())
        .arg(root.join("xtask/webrtc/echo-check.mjs"))
        .env("WEBRTC_ANSWER", &sdp)
        .output()
        .map_err(|e| format!("webrtc-echo: node: {e}"))?;
    done.store(true, Ordering::Relaxed);
    let served = server.join().map_err(|_| "webrtc-echo: the endpoint's thread panicked")?;
    eprint!("{}", String::from_utf8_lossy(&out.stderr));
    let stdout = String::from_utf8_lossy(&out.stdout);
    print!("{stdout}");
    served?;
    if out.status.success() && stdout.contains("echo-check: ok") {
        Ok(())
    } else {
        Err(format!("webrtc-echo: the browser's check failed ({})", out.status))
    }
}

// ---- The connect page, built and served --------------------------------

/// `cargo xtask wasm-bindgen`: fetches the pinned wasm-bindgen CLI and
/// prints its path, for a job that builds the website without xtask's
/// page build (ci.yml's micro job: `WASM_BINDGEN=$(cargo xtask
/// wasm-bindgen)`).
pub fn print_wasm_bindgen() -> Result {
    println!("{}", wasm_bindgen()?.display());
    Ok(())
}

/// wasm-bindgen's CLI, the pinned release (PREBUILT "wasm-bindgen"),
/// unpacked once into target/prebuilt/wasm-bindgen/.
fn wasm_bindgen() -> Result<std::path::PathBuf> {
    const TARBALL: &str = "wasm-bindgen-0.2.131-x86_64-unknown-linux-musl.tar.gz";
    let dir = crate::root().join("target/prebuilt/wasm-bindgen");
    let bin = dir.join("wasm-bindgen");
    if bin.exists() {
        return Ok(bin);
    }
    crate::fetch_prebuilt(&format!("target/prebuilt/wasm-bindgen/{TARBALL}"))?;
    let member = format!("{}/wasm-bindgen", TARBALL.trim_end_matches(".tar.gz"));
    crate::run_cmd(
        Command::new("tar")
            .arg("-xzf")
            .arg(dir.join(TARBALL))
            .arg("-C")
            .arg(&dir)
            .args(["--strip-components=1", &member]),
    )?;
    Ok(bin)
}

/// The website built with its connect page (web/dist), once per xtask
/// run: `npm ci` where web/node_modules is missing, then `npm run
/// build`'s steps but fetch-page.mjs (the /try/ page's bundle, which the
/// connect page does not need).
pub fn page_dist() -> Result<std::path::PathBuf> {
    static BUILT: std::sync::OnceLock<std::result::Result<std::path::PathBuf, String>> =
        std::sync::OnceLock::new();
    BUILT
        .get_or_init(|| {
            let web = crate::root().join("web");
            let node = node();
            let bin = node.parent().map(Path::to_path_buf).unwrap_or_default();
            let path = format!("{}:{}", bin.display(), std::env::var("PATH").unwrap_or_default());
            let bindgen = wasm_bindgen()?;
            let step = |what: &str, cmd: &mut Command| -> Result {
                eprintln!("xtask: connect page: {what}");
                crate::run_cmd(
                    cmd.current_dir(&web)
                        .env("PATH", &path)
                        .env("WASM_BINDGEN", &bindgen)
                        .env("CONNECT_TARGET_DIR", crate::target_dir().join("connect-wasm")),
                )
            };
            if !web.join("node_modules").exists() {
                step("npm ci", Command::new(bin.join("npm")).arg("ci"))?;
            }
            let vite = web.join("node_modules/.bin/vite");
            step("vite build", Command::new(&node).arg(&vite).arg("build"))?;
            step("build-connect.mjs", Command::new(&node).arg("build-connect.mjs"))?;
            step(
                "vite build --ssr",
                Command::new(&node).arg(&vite).args([
                    "build",
                    "--ssr",
                    "src/entry-server.tsx",
                    "--outDir",
                    "dist-ssr",
                ]),
            )?;
            step("prerender.mjs", Command::new(&node).arg("prerender.mjs"))?;
            Ok(web.join("dist"))
        })
        .clone()
}

/// Serves `dir` on 127.0.0.1 (a port of its own) for the life of xtask:
/// GETs of its files, a directory's index.html.
pub fn serve_dir(dir: std::path::PathBuf) -> Result<u16> {
    use std::io::Write;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
    let port = listener.local_addr().map_err(|e| e.to_string())?.port();
    thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let dir = dir.clone();
            thread::spawn(move || {
                let mut stream = stream;
                let mut req = Vec::new();
                let mut buf = [0u8; 4096];
                while !req.windows(4).any(|w| w == b"\r\n\r\n") && req.len() < 65536 {
                    match stream.read(&mut buf) {
                        Ok(0) | Err(_) => return,
                        Ok(n) => req.extend_from_slice(&buf[..n]),
                    }
                }
                let req = String::from_utf8_lossy(&req);
                let target = req.split_whitespace().nth(1).unwrap_or("/");
                let path = target.split(['?', '#']).next().unwrap_or("/");
                let mut file = dir.clone();
                for part in path.split('/').filter(|p| !p.is_empty()) {
                    if part == ".." {
                        return;
                    }
                    file.push(part);
                }
                if path.ends_with('/') {
                    file.push("index.html");
                }
                let kind = match file.extension().and_then(|e| e.to_str()) {
                    Some("html") => "text/html; charset=utf-8",
                    Some("js" | "mjs") => "text/javascript; charset=utf-8",
                    Some("css") => "text/css",
                    Some("wasm") => "application/wasm",
                    Some("svg") => "image/svg+xml",
                    Some("json") => "application/json",
                    _ => "application/octet-stream",
                };
                let (status, body) = match fs::read(&file) {
                    Ok(b) => ("200 OK", b),
                    Err(_) => ("404 Not Found", b"not found\n".to_vec()),
                };
                let head = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: {kind}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(head.as_bytes()).and_then(|()| stream.write_all(&body));
            });
        }
    });
    Ok(port)
}

/// The page in headless Chromium (xtask/webrtc/connect-check.mjs): its
/// lines as they come, commands to it.
pub struct Page {
    child: std::process::Child,
    stdin: std::process::ChildStdin,
    lines: std::sync::mpsc::Receiver<String>,
    /// Every line so far (for the report).
    pub seen: Vec<String>,
    note: Box<dyn Fn(&str) + Send>,
}

impl Page {
    pub fn open(url: &str, note: Box<dyn Fn(&str) + Send>) -> Result<Page> {
        let mut child = Command::new(node())
            .arg(crate::root().join("xtask/webrtc/connect-check.mjs"))
            .arg(url)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::inherit())
            .spawn()
            .map_err(|e| format!("node: {e}"))?;
        let stdin = child.stdin.take().ok_or("no stdin")?;
        let stdout = child.stdout.take().ok_or("no stdout")?;
        let (tx, lines) = std::sync::mpsc::channel();
        thread::spawn(move || {
            use std::io::BufRead;
            for line in std::io::BufReader::new(stdout).lines().map_while(std::result::Result::ok) {
                if tx.send(line).is_err() {
                    break;
                }
            }
        });
        Ok(Page { child, stdin, lines, seen: Vec::new(), note })
    }

    /// The next line that contains `what`, within `secs`.
    pub fn wait(&mut self, what: &str, secs: u64) -> Result<String> {
        let until = Instant::now() + Duration::from_secs(secs);
        loop {
            let left = until.saturating_duration_since(Instant::now());
            match self.lines.recv_timeout(left) {
                Ok(line) => {
                    (self.note)(&line);
                    self.seen.push(line.clone());
                    if line.contains(what) {
                        return Ok(line);
                    }
                    if line.contains("connect-check: no Playwright") {
                        return Err(line);
                    }
                }
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                    return Err(format!("the page: no {what:?} within {secs} s"));
                }
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                    return Err(format!("the page's browser ended before {what:?}"));
                }
            }
        }
    }

    pub fn send(&mut self, command: &str) -> Result {
        use std::io::Write;
        writeln!(self.stdin, "{command}").map_err(|e| format!("the page's browser: {e}"))
    }
}

impl Drop for Page {
    fn drop(&mut self) {
        let _ = self.send("quit");
        let until = Instant::now() + Duration::from_secs(10);
        while Instant::now() < until {
            if let Ok(Some(_)) = self.child.try_wait() {
                return;
            }
            thread::sleep(Duration::from_millis(100));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// The page's URL on the local server for `link` (its address made the
/// host's: the forwarded port).
fn page_url(server: u16, link: &Link) -> String {
    format!("http://127.0.0.1:{server}/connect/#{}", link.encode())
}

/// The link of a `remote: link: <url>` line.
pub fn link_of(url: &str) -> Result<Link> {
    let fragment =
        url.split_once('#').map(|(_, f)| f).ok_or_else(|| format!("no fragment in {url}"))?;
    Link::decode(fragment).map_err(|e| format!("the link {url}: {}", e.describe()))
}

// ---- The host check: the page against gala's offer ----------------------

fn fill(b: &mut [u8]) {
    random(b);
}

/// `cargo xtask remote-page`: the connect page (built as the website
/// builds it) in headless Chromium against galaremote's offer
/// (user/galaremote's library: the endpoint, the pairing, the approval)
/// on a host UDP socket: a wrong code refused, the right one paired,
/// the owner's yes, and the page's first RDP bytes reaching the bridge.
/// The RDP server itself is gala's (the remote_session scenario).
pub fn remote_page(_root: &Path) -> Result {
    use galaremote::offer::{Notice, Offer};
    let dist = page_dist()?;
    let server = serve_dir(dist)?;
    let id = identity("gala-remote-page")?;
    let sock = UdpSocket::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
    let port = sock.local_addr().map_err(|e| e.to_string())?.port();
    let mut secret = [0u8; 16];
    random(&mut secret);
    let link =
        Link { address: Address::V4([127, 0, 0, 1]), port, fingerprint: id.fingerprint, secret };
    let url = page_url(server, &link);
    eprintln!("remote-page: offer on 127.0.0.1:{port}; page {url}");
    let (tx, rx) = std::sync::mpsc::channel::<Notice>();
    let (cmd_tx, cmd_rx) = std::sync::mpsc::channel::<bool>();
    let runner = thread::spawn(move || -> Result {
        let mut offer = Offer::new(link, id, "HOST-CHECK", fill);
        sock.set_read_timeout(Some(Duration::from_millis(10))).map_err(|e| e.to_string())?;
        let start = Instant::now();
        let mut buf = vec![0u8; 65536];
        while !offer.is_over() && start.elapsed() < Duration::from_secs(120) {
            let now = start.elapsed().as_millis() as u64;
            let mut notices = Vec::new();
            if let Ok((n, from)) = sock.recv_from(&mut buf) {
                notices.extend(offer.handle(addr_of(from), &buf[..n], now));
            }
            if let Ok(allow) = cmd_rx.try_recv() {
                notices.extend(offer.owner(allow, now));
            }
            if offer.timeout().is_some_and(|t| t <= now) {
                notices.extend(offer.on_timeout(now));
            }
            for n in notices {
                if let Notice::Connect = n {
                    notices_connected(&mut offer, now, &tx);
                }
                let _ = tx.send(n);
            }
            for (to, d) in offer.transmit(now) {
                let _ = sock.send_to(&d, socket_of(to));
            }
        }
        Ok(())
    });
    let mut page = Page::open(&url, Box::new(|l| eprintln!("remote-page: {l}")))?;
    let notice = |what: &dyn Fn(&Notice) -> bool, secs: u64| -> Result<Notice> {
        let until = Instant::now() + Duration::from_secs(secs);
        loop {
            match rx.recv_timeout(until.saturating_duration_since(Instant::now())) {
                Ok(n) => {
                    if let Notice::Log(l) = &n {
                        eprintln!("remote-page: gala: {l}");
                    }
                    if what(&n) {
                        return Ok(n);
                    }
                }
                Err(_) => return Err("gala's offer: not what was waited for".into()),
            }
        }
    };
    let code = match notice(&|n| matches!(n, Notice::Code { .. }), 60)? {
        Notice::Code { code, .. } => code,
        _ => unreachable!(),
    };
    page.wait("state code:", 30)?;
    let digits: String = code.iter().map(|&d| char::from(d)).collect();
    let wrong: String = code.iter().map(|&d| char::from(b'0' + (d - b'0' + 1) % 10)).collect();
    page.send(&format!("type {wrong}"))?;
    page.wait("state wrong:", 30)?;
    notice(&|n| matches!(n, Notice::Log(l) if l.contains("a wrong code (2 attempts left)")), 30)?;
    page.send(&format!("type {} {}", &digits[..3], &digits[3..]))?;
    notice(&|n| matches!(n, Notice::Ask { .. }), 30)?;
    page.wait("state paired:", 30)?;
    cmd_tx.send(true).map_err(|e| e.to_string())?;
    page.wait("state logon:", 30)?;
    page.send("logon galatest not-the-password")?;
    let first = match notice(&|n| matches!(n, Notice::ToRdp(_)), 30)? {
        Notice::ToRdp(d) => d,
        _ => unreachable!(),
    };
    // TPKT (version 3) carrying the X.224 Connection Request.
    if first.len() < 11 || first[0] != 3 || first[5] != 0xe0 {
        return Err(format!(
            "the page's first RDP bytes are not a TPKT X.224 Connection Request: {first:02x?}"
        ));
    }
    eprintln!(
        "remote-page: the page's RDP client sent its X.224 Connection Request ({} bytes)",
        first.len()
    );
    drop(page);
    let _ = runner.join();
    println!(
        "remote-page: ok: a wrong code refused, the right one paired, the owner's yes, RDP on the channel"
    );
    Ok(())
}

fn notices_connected(
    offer: &mut galaremote::offer::Offer,
    now: u64,
    tx: &std::sync::mpsc::Sender<galaremote::offer::Notice>,
) {
    // No RDP server on the host: the bridge is "connected" to nothing,
    // which is enough to see the page's first bytes.
    for n in offer.connected(now) {
        let _ = tx.send(n);
    }
}

// ---- The remote_* scenarios: a router, the QR code, the page -----------

/// What a remote_* scenario's router does (ROADMAP RS; the scenarios in
/// main.rs): PCP maps the port; NAT-PMP only (PCP answered with
/// "unsupported version"), giving a carrier-grade NAT address; nothing
/// at all.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RouterKind {
    Pcp,
    NatPmpCgnat,
    Silent,
}

/// The remote_* scenarios: the router each has (its port on the host,
/// which the guest reaches as 10.0.2.2:<port>, is in its command line:
/// fixed per scenario, so two runs of one scenario do not run at once).
pub const REMOTE_ROUTERS: &[(&str, u16, RouterKind)] = &[
    ("remote_session", 53510, RouterKind::Pcp),
    ("remote_bad_fingerprint", 53511, RouterKind::Pcp),
    ("remote_expired", 53512, RouterKind::Pcp),
    ("remote_cgnat", 53513, RouterKind::NatPmpCgnat),
    ("remote_no_mapping", 53514, RouterKind::Silent),
];

/// The public address the fake router gives (TEST-NET-3).
const PUBLIC: [u8; 4] = [203, 0, 113, 7];
/// The carrier-grade NAT address (RFC 6598's shared space).
const CGNAT: [u8; 4] = [100, 72, 1, 2];

/// A router answering for the length of a boot.
pub struct Router {
    stop: Arc<AtomicBool>,
    thread: Option<thread::JoinHandle<()>>,
}

impl Drop for Router {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// Where the router's and the browser's notes of a remote_* boot go
/// (beside its serial log, which QEMU writes: appended to the report
/// after the run, as the host page's requests are).
pub fn notes_of(serial: &Path) -> std::path::PathBuf {
    serial.with_extension("remote.log")
}

fn note(serial: &Path, line: &str) {
    use std::io::Write;
    if let Ok(mut f) = fs::OpenOptions::new().append(true).create(true).open(notes_of(serial)) {
        let _ = writeln!(f, "xtask: {line}");
    }
}

/// The router of scenario `name`, if it is a remote_* one, its notes
/// (`xtask: router: ...`) beside the serial log `log`.
pub fn router(name: &str, log: &Path) -> Result<Option<Router>> {
    let Some(&(_, port, kind)) = REMOTE_ROUTERS.iter().find(|(n, ..)| *n == name) else {
        return Ok(None);
    };
    // The page the browser loads, built before the boot (a first build
    // compiles the WebAssembly: minutes the guest must not wait).
    if kind != RouterKind::NatPmpCgnat && kind != RouterKind::Silent {
        page_dist()?;
    }
    if kind == RouterKind::Silent {
        return Ok(None);
    }
    let sock = UdpSocket::bind(("127.0.0.1", port)).map_err(|e| {
        format!("the fake router on 127.0.0.1:{port}: {e} (another run of {name}?)")
    })?;
    sock.set_read_timeout(Some(Duration::from_millis(100))).map_err(|e| e.to_string())?;
    let stop = Arc::new(AtomicBool::new(false));
    let flag = stop.clone();
    let log = log.to_path_buf();
    let start = Instant::now();
    let thread = thread::spawn(move || {
        let mut buf = [0u8; 1100];
        while !flag.load(Ordering::Relaxed) {
            let Ok((n, from)) = sock.recv_from(&mut buf) else { continue };
            let req = &buf[..n];
            let epoch = (start.elapsed().as_secs() as u32).to_be_bytes();
            let reply: Vec<u8> = match (kind, req.first(), req.get(1)) {
                (RouterKind::Pcp, Some(2), Some(1)) if n >= 60 => {
                    let lifetime = u32::from_be_bytes([req[4], req[5], req[6], req[7]]);
                    let internal = u16::from_be_bytes([req[40], req[41]]);
                    let client = format!("{}.{}.{}.{}", req[20], req[21], req[22], req[23]);
                    note(
                        &log,
                        &if lifetime == 0 {
                            format!("router: PCP MAP UDP port {internal} from {client}: removed")
                        } else {
                            format!(
                                "router: PCP MAP UDP port {internal} for {lifetime} s from {client}: mapped to 203.0.113.7:{internal}"
                            )
                        },
                    );
                    let mut r = vec![2, 0x81, 0, 0];
                    r.extend_from_slice(&lifetime.to_be_bytes());
                    r.extend_from_slice(&epoch);
                    r.extend_from_slice(&[0; 12]);
                    r.extend_from_slice(&req[24..36]);
                    r.extend_from_slice(&[17, 0, 0, 0]);
                    r.extend_from_slice(&internal.to_be_bytes());
                    r.extend_from_slice(&internal.to_be_bytes());
                    r.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff]);
                    r.extend_from_slice(&PUBLIC);
                    r
                }
                (RouterKind::NatPmpCgnat, Some(2), _) => {
                    note(&log, "router: PCP request answered with NAT-PMP's unsupported version");
                    let mut r = vec![0, 0x80 | req.get(1).copied().unwrap_or(0) & 0x7f, 0, 1];
                    r.extend_from_slice(&epoch);
                    r
                }
                (RouterKind::NatPmpCgnat, Some(0), Some(0)) => {
                    note(&log, "router: NAT-PMP external address: 100.72.1.2");
                    let mut r = vec![0, 128, 0, 0];
                    r.extend_from_slice(&epoch);
                    r.extend_from_slice(&CGNAT);
                    r
                }
                (RouterKind::NatPmpCgnat, Some(0), Some(1)) if n >= 12 => {
                    let internal = u16::from_be_bytes([req[4], req[5]]);
                    let lifetime = u32::from_be_bytes([req[8], req[9], req[10], req[11]]);
                    note(
                        &log,
                        &if lifetime == 0 {
                            format!("router: NAT-PMP map UDP port {internal}: removed")
                        } else {
                            format!(
                                "router: NAT-PMP map UDP port {internal} for {lifetime} s: mapped"
                            )
                        },
                    );
                    let mut r = vec![0, 129, 0, 0];
                    r.extend_from_slice(&epoch);
                    r.extend_from_slice(&internal.to_be_bytes());
                    r.extend_from_slice(&internal.to_be_bytes());
                    r.extend_from_slice(&lifetime.to_be_bytes());
                    r
                }
                _ => {
                    note(
                        &log,
                        &format!("router: a request of {n} bytes not understood, unanswered"),
                    );
                    continue;
                }
            };
            let _ = sock.send_to(&reply, from);
        }
    });
    Ok(Some(Router { stop, thread: Some(thread) }))
}

/// The machine's screen (QEMU's screendump) as `<monitor>.<tag>.ppm`:
/// its width, height and RGB rows, and the file.
fn screendump(monitor: &Path, tag: &str) -> Result<(usize, usize, Vec<u8>, PathBuf)> {
    let ppm = monitor.with_extension(format!("{tag}.ppm"));
    let _ = fs::remove_file(&ppm);
    crate::monitor_command(monitor, &format!("screendump {}", ppm.display()))?;
    let mut last = 0;
    for _ in 0..200 {
        thread::sleep(Duration::from_millis(50));
        let len = fs::metadata(&ppm).map_or(0, |m| m.len());
        if len > 0 && len == last {
            break;
        }
        last = len;
    }
    let (w, h, rgb) = crate::read_ppm(&ppm)?;
    Ok((w, h, rgb, ppm))
}

/// An RGB picture: width, height, rows.
type Picture = (usize, usize, Vec<u8>);

/// Where the browser's picture differs from the screen's: None when it
/// is the same, pixel for pixel; else how many pixels and their bounds.
fn differences(page: &Picture, screen: &Picture) -> Option<String> {
    if (page.0, page.1) != (screen.0, screen.1) {
        return Some(format!(
            "the page's desktop is {}x{}, the screen {}x{}",
            page.0, page.1, screen.0, screen.1
        ));
    }
    let w = page.0;
    let (mut n, mut x0, mut y0, mut x1, mut y1) = (0usize, usize::MAX, usize::MAX, 0, 0);
    for (i, (a, b)) in page.2.chunks_exact(3).zip(screen.2.chunks_exact(3)).enumerate() {
        if a != b {
            n += 1;
            let (x, y) = (i % w, i / w);
            (x0, y0, x1, y1) = (x0.min(x), y0.min(y), x1.max(x), y1.max(y));
        }
    }
    (n > 0).then(|| format!("{n} pixels differ, within ({x0}, {y0})-({x1}, {y1})"))
}

/// The pixel at (x, y), 0xRRGGBB.
fn rgb_at(p: &Picture, x: usize, y: usize) -> u32 {
    let i = 3 * (y * p.0 + x);
    u32::from(p.2[i]) << 16 | u32::from(p.2[i + 1]) << 8 | u32::from(p.2[i + 2])
}

/// rdp_test's teal client area (user/rdp_test: 400 x 300 from
/// `origin`) where nothing covers it: the middle of the first 21 x 21
/// block of teal, scanning from its top left.
fn uncovered_teal(p: &Picture, origin: (usize, usize)) -> Option<(usize, usize)> {
    const TEAL: u32 = 0x00_80_80;
    let (ox, oy) = origin;
    let inside = |x: usize, y: usize| x < p.0 && y < p.1 && rgb_at(p, x, y) == TEAL;
    let block = |x: usize, y: usize| (0..21).all(|j| (0..21).all(|i| inside(x + i, y + j)));
    (oy..oy + 300 - 21)
        .step_by(4)
        .flat_map(|y| (ox..ox + 400 - 21).step_by(4).map(move |x| (x, y)))
        .find(|&(x, y)| block(x, y))
        .map(|(x, y)| (x + 10, y + 10))
}

/// The remote assistance banner's End button (kernel/src/nt/desktop/
/// assist.rs: amber at the screen's top, End the light button at its
/// right): its middle.
fn end_button(p: &Picture) -> Option<(usize, usize)> {
    const BAND: u32 = 0xf9_c7_4f;
    const BUTTON: u32 = 0xfd_fd_fd;
    let row = 3;
    let x0 = (0..p.0).find(|&x| rgb_at(p, x, row) == BAND)?;
    let x1 = (x0..p.0).take_while(|&x| rgb_at(p, x, row) == BAND).last()?;
    let mid = 18;
    let b1 = (x0..=x1).rev().find(|&x| rgb_at(p, x, mid) == BUTTON)?;
    let b0 = (x0..=b1).rev().take_while(|&x| rgb_at(p, x, mid) == BUTTON).last()?;
    Some(((b0 + b1) / 2, mid))
}

/// The QR code on the screen (QEMU's screendump), decoded.
fn screen_qr(monitor: &Path) -> Result<String> {
    // Kept when no code decodes: the screen that was read.
    let (w, h, rgb, ppm) = screendump(monitor, "remote")?;
    let mut img = rqrr::PreparedImage::prepare_from_greyscale(w, h, |x, y| {
        let i = 3 * (y * w + x);
        ((u32::from(rgb[i]) * 3 + u32::from(rgb[i + 1]) * 6 + u32::from(rgb[i + 2])) / 10) as u8
    });
    let grids = img.detect_grids();
    let shown = ppm.display();
    let grid =
        grids.first().ok_or_else(|| format!("no QR code on the {w}x{h} screen ({shown})"))?;
    let (_, content) = grid
        .decode()
        .map_err(|e| format!("the QR code on the screen does not decode: {e:?} ({shown})"))?;
    let _ = fs::remove_file(&ppm);
    Ok(content)
}

/// The last `remote: link: <url>` line in the log.
fn logged_link(log: &Path) -> Result<String> {
    let text = fs::read(log).map(|b| String::from_utf8_lossy(&b).into_owned()).unwrap_or_default();
    text.lines()
        .filter_map(|l| l.split_once("remote: link: ").map(|(_, u)| u.trim().to_string()))
        .next_back()
        .ok_or_else(|| "gala logged no link".into())
}

/// The code of the last `... code 123 456 shown` line in the log.
fn logged_code(log: &Path) -> Result<String> {
    let text = fs::read(log).map(|b| String::from_utf8_lossy(&b).into_owned()).unwrap_or_default();
    text.lines()
        .filter_map(|l| {
            l.split_once("wants to connect; code ")
                .map(|(_, r)| r.chars().take(7).collect::<String>())
        })
        .next_back()
        .map(|c| c.replace(' ', ""))
        .filter(|c| c.len() == 6)
        .ok_or_else(|| "gala logged no pairing code".into())
}

/// What a remote_* scenario's browser does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Remote {
    /// The whole session: the QR code read off the screen, a wrong code
    /// refused, the right one, the owner's Y, the logon and the desktop.
    Session,
    /// The link with another certificate's fingerprint: the page says
    /// the computer is not the link's; the owner withdraws (Esc).
    BadFingerprint,
    /// The offer expires first; the page then hears nothing.
    Expired,
    /// No browser: gala reports why the network takes no connections.
    Unreachable,
}

/// The remote_* scenarios' host side: `port` is the host's end of the
/// guest's UDP 3390, `log` the serial log, `monitor` QEMU's.
pub fn client(kind: Remote, port: u16, log: &Path, monitor: &Path) -> Result {
    let wait = |line: &str, secs: u64| crate::wait_log(log, line, 1, secs);
    if let Remote::Unreachable = kind {
        return wait("remote: your network does not accept incoming connections: ", 120);
    }
    wait("remote: link: ", 300)?;
    let url = logged_link(log)?;
    let mut link = link_of(&url)?;
    if let Remote::Session = kind {
        // The console draws the code after the link's line: a few tries.
        let mut last = String::new();
        let mut read = None;
        for _ in 0..20 {
            match screen_qr(monitor) {
                Ok(c) => {
                    read = Some(c);
                    break;
                }
                Err(e) => last = e,
            }
            thread::sleep(Duration::from_millis(500));
        }
        let read = read.ok_or(last)?;
        if read != url {
            return Err(format!("the QR code on the screen reads {read:?}, gala logged {url:?}"));
        }
        note(log, "remote: the QR code on the screen reads the link gala logged");
    }
    // The browser reaches the guest through QEMU's forward, not the
    // router's public address.
    link.address = Address::V4([127, 0, 0, 1]);
    link.port = port;
    if let Remote::BadFingerprint = kind {
        link.fingerprint[0] ^= 0x5a;
    }
    if let Remote::Expired = kind {
        wait("remote: offer over: the offer expired", 120)?;
        wait("remote: UDP port 3390 closed", 30)?;
    }
    let server = serve_dir(page_dist()?)?;
    let note_log = log.to_path_buf();
    let mut page = Page::open(
        &page_url(server, &link),
        Box::new(move |l| note(&note_log, &format!("remote: {l}"))),
    )?;
    match kind {
        Remote::Session => {
            page.wait("state code:", 120)?;
            wait("wants to connect; code ", 30)?;
            let code = logged_code(log)?;
            let wrong: String =
                code.bytes().map(|d| char::from(b'0' + (d - b'0' + 1) % 10)).collect();
            page.send(&format!("type {wrong}"))?;
            page.wait("state wrong:", 60)?;
            wait("remote: pairing: a wrong code (2 attempts left)", 30)?;
            page.send(&format!("type {} {}", &code[..3], &code[3..]))?;
            page.wait("state paired:", 60)?;
            wait("remote: pairing: the code was right; asking the owner", 30)?;
            let said = crate::monitor_command(monitor, "sendkey y")?;
            if !said.is_empty() {
                return Err(format!("sendkey y: QEMU said {said:?}"));
            }
            page.wait("state logon:", 60)?;
            wait("remote: session: started", 30)?;
            page.send("logon galatest Gala-Test-1")?;
            wait("remote assistance: galatest sees and controls session 1", 120)?;
            // The browser shows the console's screen: the page's canvas
            // once its updates stop for a moment, against the screen
            // right after. The channel carries a whole frame in tens of
            // seconds (uncompressed bitmaps), so the screen may have
            // moved on meanwhile (the clock's minute): the page then
            // catches up, and is compared again, until it is the screen
            // or the deadline passes.
            let shot = monitor.with_extension("page.ppm");
            let until = Instant::now() + Duration::from_secs(240);
            let after_p: Picture = loop {
                page.send(&format!("frame {}", shot.display()))?;
                let r = page.wait("frame ", 180)?;
                if !r.contains(" written ") {
                    return Err(r);
                }
                let after = screendump(monitor, "after")?;
                let (w, h, rgb) = crate::read_ppm(&shot)?;
                let after_p: Picture = (after.0, after.1, after.2);
                match differences(&(w, h, rgb), &after_p) {
                    None => {
                        note(
                            log,
                            &format!(
                                "remote: the page's desktop is the console's screen, pixel for pixel ({w}x{h})"
                            ),
                        );
                        break after_p;
                    }
                    Some(d) if Instant::now() < until => note(
                        log,
                        &format!(
                            "remote: the page's desktop is not the screen yet: {d}; it catches up"
                        ),
                    ),
                    Some(d) => {
                        return Err(format!(
                            "the page's desktop ({}) is not the console's screen ({}): {d}",
                            shot.display(),
                            after.3.display()
                        ));
                    }
                }
            };
            // A click from the page reaches rdp_test's window on the
            // console's desktop (its client area at (860, 100): the
            // scenario's `start_args`).
            let (ox, oy) = (860, 100);
            let (x, y) = uncovered_teal(&after_p, (ox, oy)).ok_or_else(|| {
                format!(
                    "rdp_test's window is not on the screen ({})",
                    monitor.with_extension("after.ppm").display()
                )
            })?;
            page.send(&format!("click {x} {y}"))?;
            wait(&format!("rdp_test: WM_LBUTTONDOWN at ({}, {})", x - ox, y - oy), 60)?;
            note(
                log,
                &format!("remote: the page's click at ({x}, {y}) reached rdp_test on the console"),
            );
            // The owner ends it: the local mouse (PS/2, relative from
            // where the helper's click left the pointer) on the banner's
            // End.
            let screen = screendump(monitor, "banner")?;
            let (ex, ey) = end_button(&(screen.0, screen.1, screen.2))
                .ok_or_else(|| format!("no End button on the screen ({})", screen.3.display()))?;
            let (mut dx, mut dy) = (ex as i64 - x as i64, ey as i64 - y as i64);
            while dx != 0 || dy != 0 {
                let (sx, sy) = (dx.clamp(-100, 100), dy.clamp(-100, 100));
                crate::monitor_command(monitor, &format!("mouse_move {sx} {sy}"))?;
                (dx, dy) = (dx - sx, dy - sy);
                thread::sleep(Duration::from_millis(20));
            }
            thread::sleep(Duration::from_millis(200));
            crate::monitor_command(monitor, "mouse_button 1")?;
            thread::sleep(Duration::from_millis(100));
            crate::monitor_command(monitor, "mouse_button 0")?;
            wait(
                "remote assistance of galatest ended: the owner ended it (End on the banner)",
                60,
            )?;
            page.wait("state ended:", 60)?;
            wait("remote: offer over: ", 120)?;
            drop(page);
            wait("remote: UDP port 3390 closed", 30)
        }
        Remote::BadFingerprint => {
            let r = page.wait("state failed:", 120)?;
            if !r.contains("is not the one the link names") {
                return Err(format!("the page: {r}"));
            }
            wait("remote: dtls: with ", 30)?;
            drop(page);
            let said = crate::monitor_command(monitor, "sendkey esc")?;
            if !said.is_empty() {
                return Err(format!("sendkey esc: QEMU said {said:?}"));
            }
            wait("remote: offer over: the owner withdrew the offer", 60)?;
            wait("remote: UDP port 3390 closed", 30)
        }
        Remote::Expired => {
            let r = page.wait("state failed:", 120)?;
            if !r.contains("did not answer") {
                return Err(format!("the page: {r}"));
            }
            Ok(())
        }
        Remote::Unreachable => unreachable!(),
    }
}
