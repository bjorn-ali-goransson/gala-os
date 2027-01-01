//! xtask's RDP client program (ROADMAP RS step B3b): `rdp_client check
//! <port>` is scenario `rdp_server`'s host side, against gala's RDP
//! server through the forwarded port; it prints what it did and exits 0
//! when every step held. `rdp_client desktop <port>` is `rdp_desktop`'s:
//! the session's shell is on the desktop it receives. `rdp_client
//! assist <port>` is `handover_desk_assist`'s: a remote helper across a
//! kernel handover (below).
//!
//! The steps of `check` (galatest's password Gala-Test-1, from
//! user/access_test/access_test.regseed):
//! 1. A client offering TLS alone is refused (RDP_NEG_FAILURE: NLA
//!    required), one with no negotiation request (Standard RDP Security)
//!    dropped, a wrong password refused at NLA, with NTLM's own tokens
//!    and with SPNEGO's.
//! 2. With the password, CredSSP with Negotiate (NTLM inside SPNEGO, as
//!    mstsc and the Windows App send it): the desktop arrives, rdp_test's
//!    teal window at (100, 100), 400 x 300; a click at (300, 200), client
//!    (200, 100), comes back as rdp_test's magenta mark there; the key A
//!    goes too.
//! 3. Disconnected and connected again with NTLM's own tokens: the same
//!    session, the window with its mark (the program ran on).
//! 4. FreeRDP, when the host has it (xfreerdp3 or xfreerdp): `/auth-only`
//!    logs on through NLA with the password and is refused without it.
//!    It sends NTLM's own tokens: WinPR's Negotiate without a Kerberos
//!    ticket falls back to bare NTLM (so does `/auth-pkg-list:ntlm`, and
//!    a realm whose KDC does not answer), so SPNEGO is IronRDP's here.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::process::{Command, ExitCode};
use std::time::Duration;

use rdp_client::{Client, Options};

const TEAL: u32 = 0x00_8080;
const MAGENTA: u32 = 0xff_00ff;

fn options(port: u16, password: &str, spnego: bool) -> Options {
    Options {
        addr: format!("127.0.0.1:{port}"),
        user: "galatest".into(),
        password: password.into(),
        domain: None,
        width: 800,
        height: 600,
        credssp: true,
        spnego,
        insecure_test: false,
        bpp: None,
    }
}

fn step(what: &str) {
    println!("rdp_client: {what}");
}

/// A connection request with no rdpNegReq, as a client knowing only
/// Standard RDP Security sends: the server closes without confirming.
fn no_negotiation(port: u16) -> Result<(), String> {
    let mut s = TcpStream::connect(("127.0.0.1", port)).map_err(|e| e.to_string())?;
    s.set_read_timeout(Some(Duration::from_secs(60))).map_err(|e| e.to_string())?;
    let cookie = b"Cookie: mstshash=xtask\r\n";
    let li = 6 + cookie.len();
    let total = 4 + 1 + li;
    let mut pdu = vec![3, 0, (total >> 8) as u8, total as u8, li as u8, 0xe0, 0, 0, 0, 0, 0];
    pdu.extend_from_slice(cookie);
    s.write_all(&pdu).map_err(|e| e.to_string())?;
    let mut buf = [0u8; 64];
    match s.read(&mut buf) {
        Ok(0) => Ok(()),
        Ok(n) if n >= 6 && buf[5] == 0xd0 => {
            Err(format!("the server confirmed the connection: {:02x?}", &buf[..n]))
        }
        Ok(n) => Err(format!("unexpected answer {:02x?}", &buf[..n])),
        Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => Ok(()),
        Err(e) => Err(format!("no close: {e}")),
    }
}

fn wait_pixel(c: &mut Client, x: u16, y: u16, want: u32, what: &str) -> Result<(), String> {
    if c.wait(Duration::from_secs(120), |c| c.pixel(x, y) == want)? {
        return Ok(());
    }
    Err(format!(
        "{what}: pixel ({x}, {y}) is {:06x}, not {want:06x} ({} updates received{})",
        c.pixel(x, y),
        c.updates,
        c.ended
            .as_deref()
            .map(|e| format!("; the server ended the session: {e}"))
            .unwrap_or_default()
    ))
}

fn freerdp() -> Option<&'static str> {
    ["xfreerdp3", "xfreerdp"].into_iter().find(|p| {
        Command::new(p)
            .arg("/version")
            .output()
            .is_ok_and(|o| o.status.success() || !o.stdout.is_empty())
    })
}

fn freerdp_auth(program: &str, port: u16, password: &str) -> Result<bool, String> {
    let out = Command::new("timeout")
        .args(["300", program])
        .arg(format!("/v:127.0.0.1:{port}"))
        .args([
            "/u:galatest",
            &format!("/p:{password}"),
            "/cert:ignore",
            "/auth-only",
            "/log-level:ERROR",
        ])
        .output()
        .map_err(|e| format!("{program}: {e}"))?;
    let text =
        String::from_utf8_lossy(&out.stderr).into_owned() + &String::from_utf8_lossy(&out.stdout);
    for line in text.lines().filter(|l| !l.trim().is_empty()).take(12) {
        println!("rdp_client:   {program}: {line}");
    }
    Ok(out.status.success())
}

fn check(port: u16) -> Result<(), String> {
    step("a client offering TLS without NLA");
    let mut o = options(port, "Gala-Test-1", false);
    o.credssp = false;
    match Client::connect(&o) {
        Ok(_) => return Err("a client without NLA was let in".into()),
        Err(e) if e.contains("negotiation") => step(&format!("  refused: {e}")),
        Err(e) => return Err(format!("a client without NLA: unexpected failure: {e}")),
    }
    step("a client with no negotiation request (Standard RDP Security)");
    no_negotiation(port)?;
    step("  dropped");
    for (spnego, how) in [(false, "NTLM's own tokens"), (true, "SPNEGO (Negotiate)")] {
        step(&format!("a wrong password, {how}"));
        match Client::connect(&options(port, "not the password", spnego)) {
            Ok(_) => return Err(format!("a wrong password was let in ({how})")),
            Err(e) => step(&format!("  refused: {e}")),
        }
    }
    step("galatest with its password, SPNEGO (Negotiate) as mstsc sends it");
    let mut c = Client::connect(&options(port, "Gala-Test-1", true))?;
    step(&format!("  connected: the desktop is {}x{}", c.size().0, c.size().1));
    wait_pixel(&mut c, 150, 150, TEAL, "rdp_test's window")?;
    step("  rdp_test's teal window is at (100, 100)");
    c.click(300, 200)?;
    // The pointer away from the mark: gala's compositor draws it into the
    // frame.
    c.move_to(700, 500)?;
    wait_pixel(&mut c, 305, 205, MAGENTA, "the click's mark")?;
    step("  the click at (300, 200) came back as the mark at client (200, 100)");
    c.key(0x1e)?;
    // The key's answer is rdp_test's log line (the scenario expects it);
    // a moment for it to go before the disconnect.
    c.wait(Duration::from_secs(5), |_| false)?;
    c.disconnect()?;
    step("disconnected; connecting again with NTLM's own tokens");
    let mut c = Client::connect(&options(port, "Gala-Test-1", false))?;
    wait_pixel(&mut c, 150, 150, TEAL, "rdp_test's window after the reconnect")?;
    wait_pixel(&mut c, 305, 205, MAGENTA, "the mark after the reconnect")?;
    step("  the same session: the window and its mark are there");
    c.disconnect()?;
    match freerdp() {
        None => step("FreeRDP is not installed (apt install freerdp3-x11): its check skipped"),
        Some(p) => {
            step(&format!("{p} /auth-only with the password"));
            if !freerdp_auth(p, port, "Gala-Test-1")? {
                return Err(format!("{p} /auth-only did not log on"));
            }
            step(&format!("  {p} logged on"));
            step(&format!("{p} /auth-only with a wrong password"));
            if freerdp_auth(p, port, "not the password")? {
                return Err(format!("{p} /auth-only logged on with a wrong password"));
            }
            step(&format!("  {p} refused"));
        }
    }
    Ok(())
}

/// The shell's desktop: something but one colour (the wallpaper and the
/// taskbar) arrives.
fn desktop(port: u16) -> Result<(), String> {
    let mut c = Client::connect(&options(port, "Gala-Test-1", true))?;
    step(&format!("connected: the desktop is {}x{}", c.size().0, c.size().1));
    let varied = |c: &Client| {
        let p = c.pixels();
        let first = p[0];
        p.iter().filter(|&&x| x != first).count() > p.len() / 100
    };
    if !c.wait(Duration::from_secs(180), varied)? {
        return Err(format!("the desktop stayed one colour ({} updates)", c.updates));
    }
    step("the session's desktop arrived");
    // Explorer's window (This PC): its white content area, a tenth of
    // the screen at least, which the night wallpaper never is.
    let window = |c: &Client| {
        let p = c.pixels();
        p.iter().filter(|&&x| x & 0x00ff_ffff == 0x00ff_ffff).count() > p.len() / 10
    };
    if !c.wait(Duration::from_secs(180), window)? {
        return Err(format!("no Explorer window on the desktop ({} updates)", c.updates));
    }
    step("Explorer's window is on it");
    c.disconnect()
}

/// handover_desk_test's window (400 x 300 at (100, 100), client area
/// from (101, 133)): red, and the click's magenta mark at client (200,
/// 100); the banner's amber at the screen's top.
const RED: u32 = 0xff_0000;
const BAND: u32 = 0xf9_c74f;
const CLICK: (u16, u16) = (101 + 200, 133 + 100);

/// `assist`: remote assistance across a kernel handover
/// (`handover_desk_assist`). The port reaches handover_desk_test, which
/// bridges this connection to rdpsrv as galaremote does (its ticket, the
/// owner's yes), so galatest is shown the console's own desktop: the red
/// window and the banner. A second connection to the port is the test's
/// control line: `handover` asks for the kernel handover and `handed over`
/// comes when it is done; then the click reaches the window and its mark
/// comes back in the frames, the view going on over the same RDP
/// connection (never reset); `bye`, and the client disconnects.
fn assist(port: u16) -> Result<(), String> {
    let mut o = options(port, "Gala-Test-1", true);
    (o.width, o.height) = (1280, 800);
    let mut c = Client::connect(&o)?;
    step(&format!("connected: the desktop is {}x{}", c.size().0, c.size().1));
    wait_pixel(&mut c, 121, 153, RED, "handover_desk_test's window")?;
    wait_pixel(&mut c, 640, 2, BAND, "the banner")?;
    step("the console's desktop: the red window and the banner");
    let control = std::net::TcpStream::connect(("127.0.0.1", port)).map_err(|e| e.to_string())?;
    control.set_read_timeout(Some(Duration::from_secs(900))).map_err(|e| e.to_string())?;
    let mut lines = BufReader::new(control.try_clone().map_err(|e| e.to_string())?);
    let say = |line: &str| (&control).write_all(format!("{line}\n").as_bytes());
    let mut hear = |want: &str| -> Result<(), String> {
        let mut got = String::new();
        lines.read_line(&mut got).map_err(|e| format!("waiting for {want:?}: {e}"))?;
        if got.trim_end() == want { Ok(()) } else { Err(format!("expected {want:?}, got {got:?}")) }
    };
    say("handover").map_err(|e| e.to_string())?;
    let before = c.updates;
    hear("handed over")?;
    step("the kernel was handed over");
    c.click(CLICK.0, CLICK.1)?;
    // The pointer away from the mark: gala's compositor draws it into the
    // frame.
    c.move_to(900, 600)?;
    wait_pixel(&mut c, CLICK.0 - 4, CLICK.1 - 4, MAGENTA, "the click's mark after the handover")?;
    step(&format!(
        "after the handover: the click reached the window and its mark came back ({} updates since \
         the handover was asked for)",
        c.updates - before
    ));
    hear("clicked")?;
    say("bye").map_err(|e| e.to_string())?;
    c.disconnect()?;
    step("disconnected");
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let port = args.get(1).and_then(|p| p.parse().ok());
    let r = match (args.first().map(String::as_str), port) {
        (Some("check"), Some(port)) => check(port),
        (Some("desktop"), Some(port)) => desktop(port),
        (Some("assist"), Some(port)) => assist(port),
        _ => Err("usage: rdp_client check|desktop|assist <port>".into()),
    };
    match r {
        Ok(()) => {
            step("ok");
            ExitCode::SUCCESS
        }
        Err(e) => {
            println!("rdp_client: failed: {e}");
            ExitCode::FAILURE
        }
    }
}
