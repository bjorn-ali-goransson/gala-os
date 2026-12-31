//! The remote session from a browser, on the host (ROADMAP RS;
//! ARCHITECTURE "Remote sessions from a browser"):
//!
//! - `cargo xtask webrtc-echo`: gala's WebRTC Direct endpoint
//!   (user/webrtc/direct, its STUN, DTLS and SCTP) on a host UDP socket,
//!   reached by headless Chromium through the answer the connect page
//!   would make (xtask/webrtc/echo-check.mjs): the endpoint's
//!   interoperability check without a VM.

use std::fs;
use std::io::Read;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::path::Path;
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
