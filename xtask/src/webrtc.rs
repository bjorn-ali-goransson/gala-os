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
