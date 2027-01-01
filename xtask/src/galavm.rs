//! `cargo xtask galavm-test <a,b,c>`: boot scenarios on galavm, gala's
//! own virtual machine program (ROADMAP HV, ARCHITECTURE "galavm"),
//! instead of QEMU, and judge them as the QEMU boots are judged. Each
//! scenario's image tree is the one `make_iso` stages, so galavm reads
//! the same limine.conf, files and digests Limine would.
//!
//! galavm needs KVM (`/dev/kvm`); without it the command fails saying so.
//! It runs the scenarios that need nothing galavm lacks so far (`not_yet`),
//! with as many processors and as much memory as QEMU has for them. A disk
//! scenario gets the disks QEMU would have, on virtio-blk, its earlier
//! boots before the judged one, and its disks looked at after it. A network
//! scenario gets a card on galavm's own network, the client that connects
//! to it from the host, and the pages the host serves. A scenario with a screen check gets a framebuffer, a
//! keyboard and a mouse, and the check's steps through galavm's monitor,
//! which answers an input once the guest has read it. Any other scenario
//! boots as its BIOS boot would, with `noscreen`.

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

use crate::{
    Boot, Controller, NetClient, PIXELS_WAIT, PortLease, Result, RunFacts, Scenario, ScreenCheck,
};

/// Why galavm cannot run `name` yet, if it cannot.
fn not_yet(name: &str) -> Option<&'static str> {
    if let Some(s) = crate::scenarios().iter().find(|s| s.name == name) {
        // What only a firmware, Limine or boot-test itself could say.
        const SAID: [(&str, &str); 8] = [
            ("firmware: UEFI", "checks UEFI's firmware (galavm has none)"),
            ("efi: ", "checks UEFI's firmware (galavm has none)"),
            ("bootloader's trampoline", "checks Limine's start of the processors"),
            (
                "reported by the bootloader, 2 in the MADT",
                "checks Limine's start of the processors",
            ),
            ("xtask: clock: ", "boot-test compares the clock"),
            ("xtask: the state dump's", "boot-test takes the windows' pictures from the dump"),
            ("xtask: recording ", "boot-test records the run"),
            ("through the virtio console", "needs a device galavm does not have"),
        ];
        let said = SAID.iter().find(|(text, _)| s.expect.iter().any(|e| e.contains(text)));
        if let Some((_, why)) = said {
            return Some(why);
        }
        if s.cmdline.contains("hook=window=shot") {
            return Some("boot-test takes the pictures its hook asks for");
        }
    }
    if matches!(name, "boot_tampered" | "boot_config_edited") {
        return Some("checks that Limine refuses the image");
    }
    if crate::scenario_boot(name) == Boot::UefiAarch64 {
        return Some("an aarch64 scenario (galavm runs x86-64)");
    }
    let other = |c: Controller| c != Controller::VirtioBlk;
    if other(crate::disk_controller(name))
        || crate::extra_disks(name).iter().any(|d| other(d.controller))
    {
        return Some("needs a disk controller other than virtio-blk");
    }
    if crate::boots_from_disk(name) {
        return Some("boots from its disk (galavm has no firmware)");
    }
    if crate::trust::EARLIER_SIGNING.iter().any(|(n, _)| *n == name) {
        return Some("boots another release first");
    }
    if matches!(name, "update_release_image" | "update_release_image_handover") {
        return Some("its image is a release tree of a feed made for it (boot-test's)");
    }
    if matches!(crate::net_marker(name), Some((_, NetClient::Kiosk(_) | NetClient::Wpt))) {
        return Some("its client drives QEMU's monitor");
    }
    let devices = [
        crate::USB_NET_SCENARIOS,
        crate::TWO_NIC_SCENARIOS,
        crate::IOMMU_SCENARIOS,
        crate::PCI_SCENARIOS,
        crate::GPU_SCENARIOS,
        crate::SOUND_SCENARIOS,
        crate::SOUND_CAPTURE_SCENARIOS,
        crate::USB_INPUT_SCENARIOS,
        crate::QMP_INPUT_SCENARIOS,
        crate::SERIAL_SCENARIOS,
        crate::USB_SERIAL_SCENARIOS,
    ];
    if devices.iter().any(|d| d.contains(&name)) {
        return Some("needs a device galavm does not have");
    }
    if crate::LINK_STEPS.iter().any(|(n, _)| *n == name) {
        return Some("plugs and unplugs as it runs");
    }
    None
}

/// Whether the kernel of a release build ignores what `s` is about: clock
/// control and failpoints are compiled out of it.
fn needs_debug(s: &Scenario) -> bool {
    let mut words = s.cmdline.split_whitespace();
    words.any(|w| w.starts_with("clock=") || w.starts_with("failpoint="))
}

/// The scenario's command line, `chromium_site`'s page the one XTASK_SITE
/// names.
fn site(s: &crate::Scenario) -> String {
    match std::env::var("XTASK_SITE") {
        Ok(page) if s.name == "chromium_site" => s.cmdline.replace(crate::SITE, &page),
        _ => s.cmdline.to_string(),
    }
}

/// A scenario's network: the machine's card and the host's side of it.
struct Net {
    /// galavm's options for it.
    args: Vec<String>,
    /// Who connects to the machine, from when it has printed the line.
    client: Option<(&'static str, NetClient, PortLease)>,
    /// Where the requests for the host's pages are logged.
    served: PathBuf,
}

impl Net {
    /// As boot-test has it: a port of the host's that is the machine's for
    /// a scenario with a client, the host's pages at 10.0.2.100, another
    /// network for those that must ask for their address. None: no card.
    fn new(name: &str, served: PathBuf) -> Result<Option<Net>> {
        let _ = fs::remove_file(&served);
        let (marker, pages) = (crate::net_marker(name), crate::host_page_scenario(name));
        let dhcp = crate::DHCP_SCENARIOS.contains(&name);
        if marker.is_none() && !pages && !dhcp && !crate::CARD_SCENARIOS.contains(&name) {
            return Ok(None);
        }
        // Beyond the host only where the scenario is for that.
        let reach = if name == "chromium_site" { "internet" } else { "lan" };
        let mut args: Vec<String> = vec!["--net".into(), reach.into()];
        if dhcp {
            args.extend(["--net-network".into(), "10.0.3.0".into()]);
        }
        if pages {
            let port = serve_pages(&served)?;
            args.extend(["--net-map".into(), format!("10.0.2.100:80=127.0.0.1:{port}")]);
        }
        let client = match marker {
            Some((marker, kind)) => {
                crate::build_client_program(&kind)?;
                let lease = PortLease::new()?;
                let guest = crate::guest_port(name);
                args.extend(["--net-forward".into(), format!("127.0.0.1:{}={guest}", lease.0)]);
                Some((marker, kind, lease))
            }
            None => None,
        };
        Ok(Some(Net { args, client, served }))
    }
}

/// Answers each connection to the port it returns with an `xtask
/// serve-page` of its own, as QEMU does for boot-test, until this process
/// ends. user/iobench's are answered here: it measures connections, not
/// how long a program takes to start.
fn serve_pages(log: &Path) -> Result<u16> {
    let listener = TcpListener::bind(("127.0.0.1", 0)).map_err(|e| format!("serve-page: {e}"))?;
    let port = listener.local_addr().map_err(|e| format!("serve-page: {e}"))?.port();
    let exe = std::env::current_exe().map_err(|e| format!("xtask's own path: {e}"))?;
    let mut told = Command::new(&exe);
    crate::host_page_env(&mut told, log)?;
    let env: Vec<_> =
        told.get_envs().filter_map(|(k, v)| Some((k.to_owned(), v?.to_owned()))).collect();
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let (exe, env) = (exe.clone(), env.clone());
            std::thread::spawn(move || {
                let Ok(mut out) = stream.try_clone() else { return };
                let mut command = [0];
                if let Ok(1) = stream.peek(&mut command)
                    && command[0].is_ascii_lowercase()
                {
                    let mut from = &stream;
                    let _ = from.read(&mut command);
                    if let Err(e) = crate::bench_peer(command[0], &mut from, &mut out) {
                        eprintln!("xtask: {e}");
                    }
                    return;
                }
                let mut page = Command::new(exe);
                page.arg("serve-page").envs(env);
                page.stdin(OwnedFd::from(stream)).stdout(OwnedFd::from(out));
                if let Err(e) = page.status() {
                    eprintln!("xtask: serve-page: {e}");
                }
            });
        }
    });
    Ok(port)
}

/// galavm, built with `release` as the kernel is. An unoptimized build has
/// its libraries unoptimized too, smoltcp among them: the network then
/// carries a tenth of what it does.
fn galavm_binary(release: bool) -> PathBuf {
    crate::target_dir().join(if release { "release" } else { "debug" }).join("galavm")
}

/// What to boot, and where what it says goes.
struct Machine<'a> {
    release: bool,
    tree: &'a Path,
    cpus: u32,
    memory_mib: u64,
    disks: &'a [PathBuf],
    net: Option<&'a Net>,
    screen: Option<&'static ScreenCheck>,
    /// That its desktop is shown in memory alone (`presenter=test`).
    headless: bool,
    /// It does not end by itself: it is stopped after the screen check.
    stops: bool,
    timeout: Duration,
    /// The serial log, the kernel's events and its boot phases.
    log: &'a Path,
    events: &'a Path,
    phases: &'a Path,
}

/// Runs galavm until it exits or its time has passed: its exit code (None
/// when killed), its standard output (the serial log) and the seconds it
/// took.
fn run(m: &Machine) -> Result<(Option<i32>, String, f64)> {
    let (screen, timeout, log) = (m.screen, m.timeout, m.log);
    let t0 = Instant::now();
    let mut command = Command::new(galavm_binary(m.release));
    for disk in m.disks {
        command.arg("--disk").arg(disk);
    }
    if let Some(net) = m.net {
        command.args(&net.args);
    }
    if screen.is_some() {
        command.args(["--screen", "1280x800"]).stderr(Stdio::piped());
    }
    let mut child = command
        .arg("--tree")
        .arg(m.tree)
        .args(["--cpus", &m.cpus.to_string(), "--memory", &m.memory_mib.to_string()])
        .arg("--events")
        .arg(m.events)
        .arg("--phases")
        .arg(m.phases)
        .arg("--monitor")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|e| format!("starting galavm: {e}"))?;
    let mut out = child.stdout.take().ok_or("galavm: no stdout")?;
    let said = Arc::new(Mutex::new(Vec::new()));
    let heard = said.clone();
    let reader = std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        while let Ok(n @ 1..) = out.read(&mut buf) {
            heard.lock().unwrap().extend_from_slice(&buf[..n]);
        }
    });
    let over = Arc::new(AtomicBool::new(false));
    let client = m.net.and_then(|n| n.client.as_ref()).map(|(marker, kind, lease)| {
        let (marker, kind, port, over, said) =
            (*marker, *kind, lease.0, over.clone(), said.clone());
        let none = PathBuf::new();
        let client = std::thread::spawn(move || {
            while !String::from_utf8_lossy(&said.lock().unwrap()).contains(marker) {
                if over.load(Ordering::Relaxed) {
                    return Err(format!("nothing printed {marker:?}"));
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            crate::run_net_client(kind, port, &none, &none, &none)
        });
        (kind, client)
    });
    let mut monitor = child.stdin.take().ok_or("galavm: no stdin")?;
    let checked = screen.map(|c| {
        let mut monitor = Monitor::new(&mut monitor, &mut child)?;
        check_screen(&mut monitor, c, &said, t0 + timeout, log, m.headless)
    });
    // The check failed, or passed on a machine that does not end by
    // itself (`stops`): it is stopped, as boot-test stops QEMU's.
    let stop = match &checked {
        Some(Ok(_)) => m.stops,
        Some(Err(_)) => true,
        None => false,
    };
    let (mut stopped, mut dumped) = (false, String::new());
    let status = loop {
        if let Some(status) = child.try_wait().map_err(|e| format!("waiting for galavm: {e}"))? {
            break status.code();
        }
        // A server is stopped when its client is done, a moment later: what
        // it logs of it is part of the run.
        let served = m.stops && client.as_ref().is_some_and(|c| c.1.is_finished());
        if served {
            std::thread::sleep(Duration::from_millis(500));
        }
        let late = !stop && !served && t0.elapsed() > timeout;
        // A screen that never came to what the check wants: what the guest
        // was doing says why (whether an input reached a window).
        if matches!(checked, Some(Err(_))) {
            let note = state_dump(&mut monitor, &mut child, &said);
            dumped = format!("\nxtask: the screen check failed; {note}\n");
        }
        if late {
            let note = state_dump(&mut monitor, &mut child, &said);
            dumped = format!("\nxtask: timed out after {}s; {note}\n", timeout.as_secs());
        }
        if stop || served || late {
            let _ = child.kill();
            let _ = child.wait();
            stopped = served;
            break None;
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    over.store(true, Ordering::Relaxed);
    let _ = reader.join();
    let mut serial = String::from_utf8_lossy(&said.lock().unwrap()).into_owned();
    serial += &dumped;
    match checked {
        Some(Ok(note)) => {
            serial += &format!("\n{note}xtask: screen ok\n");
            if stop {
                serial += crate::STOPPED_LINE;
            }
        }
        Some(Err(e)) => serial += &format!("\nxtask: screen: {e}\n"),
        None => {}
    }
    if stopped {
        serial += &format!("\n{}\n", crate::STOPPED_LINE);
    }
    if let Some(net) = m.net {
        serial += "\n";
        serial += &fs::read_to_string(&net.served).unwrap_or_default();
    }
    if let Some((kind, client)) = client {
        serial += &crate::net_client_verdict(&kind, client.join());
    }
    fs::write(log, &serial).map_err(|e| format!("writing {log:?}: {e}"))?;
    Ok((status, serial, t0.elapsed().as_secs_f64()))
}

/// Asks a machine whose time has passed, or whose screen is wrong, for the kernel's state dump (an
/// NMI to every processor) and waits for it, as long as it prints
/// (`STATEDUMP_WAIT`, `STATEDUMP_CAP`: boot-test's rule): what came of it.
fn state_dump(
    monitor: &mut std::process::ChildStdin,
    child: &mut Child,
    said: &Mutex<Vec<u8>>,
) -> String {
    if let Err(e) = writeln!(monitor, "nmi") {
        return format!("no state dump (monitor: {e})");
    }
    let asked = Instant::now();
    let (start, mark) = (said.lock().unwrap().len(), crate::STATEDUMP_END.as_bytes());
    let (mut len, mut grown) = (start, asked);
    loop {
        let (now, done) = {
            let said = said.lock().unwrap();
            (said.len(), said[start..].windows(mark.len()).any(|w| w == mark))
        };
        let took = asked.elapsed().as_secs_f64();
        if done {
            let kib = (now - start) / 1024;
            return format!("the guest's state dump (NMI) took {took:.1}s and printed {kib} KiB");
        }
        if now > len {
            (len, grown) = (now, Instant::now());
        }
        let silent = grown.elapsed() > crate::STATEDUMP_WAIT;
        if silent
            || asked.elapsed() > crate::STATEDUMP_CAP
            || matches!(child.try_wait(), Ok(Some(_)))
        {
            return format!("no whole state dump after {took:.1}s: {} bytes of it", now - start);
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// galavm's `--monitor`: a command in, a line back.
struct Monitor<'a> {
    stdin: &'a mut std::process::ChildStdin,
    replies: mpsc::Receiver<String>,
}

impl<'a> Monitor<'a> {
    fn new(stdin: &'a mut std::process::ChildStdin, child: &mut Child) -> Result<Monitor<'a>> {
        let stderr = child.stderr.take().ok_or("galavm: no stderr")?;
        let (send, replies) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stderr).lines().map_while(|l| l.ok()) {
                // Anything else galavm says there is for whoever watches.
                if !line.starts_with("ok ") && !line.starts_with("error: ") {
                    eprintln!("{line}");
                } else if send.send(line).is_err() {
                    return;
                }
            }
        });
        Ok(Monitor { stdin, replies })
    }

    /// Whether galavm has closed its end (it exited): its last lines read,
    /// nothing more can come.
    fn ended(&self) -> bool {
        loop {
            match self.replies.recv_timeout(Duration::from_secs(1)) {
                Ok(_) => {}
                Err(e) => return e == mpsc::RecvTimeoutError::Disconnected,
            }
        }
    }

    fn ask(&mut self, command: &str) -> Result<String> {
        writeln!(self.stdin, "{command}").map_err(|e| format!("galavm's monitor: {e}"))?;
        let line = self
            .replies
            .recv_timeout(Duration::from_secs(10))
            .map_err(|e| format!("galavm's monitor: {command}: no answer ({e})"))?;
        line.strip_prefix("ok ")
            .map(str::to_string)
            .ok_or_else(|| format!("galavm's monitor: {command}: {line}"))
    }
}

/// A step that may end the machine: input, and nothing to see after it.
fn ends_it(step: &crate::ScreenStep) -> bool {
    !step.input.is_empty() && step.pixels.is_empty()
}

/// The desktop as a PPM at `ppm`: the screen's, or for a `headless` one
/// (`presenter=test`) the frame in memory whose place the log tells.
fn picture(monitor: &mut Monitor, headless: bool, said: &Mutex<Vec<u8>>, ppm: &Path) -> Result {
    if !headless {
        return monitor.ask(&format!("screendump {}", ppm.display())).map(drop);
    }
    let (address, w, h) = crate::frame_place(&String::from_utf8_lossy(&said.lock().unwrap()))?;
    let raw = ppm.with_extension("frame");
    monitor.ask(&format!("memsave {address:#x} {} {}", 4 * w * h, raw.display()))?;
    let data = fs::read(&raw).map_err(|e| format!("reading {raw:?}: {e}"))?;
    let _ = fs::remove_file(&raw);
    crate::write_ppm(&data, w, h, ppm)
}

/// The steps of `check`, then that the screen comes to
/// rest: galavm's window repaints what `changes` names, so a desktop
/// nobody touches must have times with nothing written at all.
fn check_screen(
    monitor: &mut Monitor,
    check: &'static ScreenCheck,
    said: &Mutex<Vec<u8>>,
    end: Instant,
    log: &Path,
    headless: bool,
) -> Result<String> {
    let wait_for = |line: &str| -> Result {
        while !String::from_utf8_lossy(&said.lock().unwrap()).contains(line) {
            if Instant::now() > end {
                return Err(format!("nothing printed {line:?} by the scenario's time limit"));
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        Ok(())
    };
    wait_for(check.marker)?;
    for (n, step) in check.steps.iter().enumerate() {
        wait_for(step.after)?;
        for (i, command) in step.input.iter().enumerate() {
            let Err(e) = monitor.ask(command) else { continue };
            // The last input often ends the program (Esc, Ctrl+Q), and
            // with qemu_exit the machine, before it is answered: the exit
            // status and the expected lines say whether it did its work.
            let last = n + 1 == check.steps.len() && i + 1 == step.input.len();
            if last && step.pixels.is_empty() && monitor.ended() {
                return Ok(format!("xtask: step {n}: the last input ended the machine\n"));
            }
            return Err(format!("step {n}: {e}"));
        }
        if step.pixels.is_empty() {
            continue;
        }
        let ppm = log.with_extension(format!("screen{n}.ppm"));
        let began = Instant::now();
        loop {
            picture(monitor, headless, said, &ppm)?;
            let (w, h, rgb) = crate::read_ppm(&ppm)?;
            let r = crate::check_pixels(w, h, &rgb, step.pixels);
            let _ = crate::ppm_to_png(&ppm, &ppm.with_extension("png"));
            match r {
                Ok(()) => break,
                Err(e) if began.elapsed() > PIXELS_WAIT => return Err(format!("step {n}: {e}")),
                Err(_) => std::thread::sleep(Duration::from_millis(200)),
            }
        }
        // A download the host's page holds until this step has seen it
        // under way (`Net::new`'s log, `host_page_env`).
        let name = log.file_stem().unwrap_or_default().to_string_lossy();
        if crate::HELD_DOWNLOADS.iter().any(|&(held, step)| held == name && step == n) {
            let release = log.with_extension("serve.release");
            fs::write(&release, b"").map_err(|e| format!("step {n}: writing {release:?}: {e}"))?;
        }
    }
    let began = Instant::now();
    let mut quiet = 0;
    let mut last = String::new();
    while quiet < 5 {
        std::thread::sleep(Duration::from_millis(100));
        last = match monitor.ask("changes") {
            Ok(said) => said,
            // As above, a moment later: the input was answered first.
            Err(_) if check.steps.last().is_some_and(ends_it) && monitor.ended() => {
                return Ok("xtask: the last input ended the machine\n".into());
            }
            Err(e) => return Err(e),
        };
        quiet = if last == "pages 0 rects 0" { quiet + 1 } else { 0 };
        if began.elapsed() > PIXELS_WAIT {
            return Err(format!("the screen never came to rest: last {last}"));
        }
    }
    Ok(format!("xtask: the screen at rest: {last}, {quiet} times\n"))
}

/// The boots a disk scenario has before the judged one, on the same disks.
fn earlier_boots(name: &str, machine: &Machine) -> Result {
    let Some(d) = crate::disk_scenario(name) else { return Ok(()) };
    for (n, expect) in (1..).zip(d.earlier_boots) {
        let log = machine.log.with_extension(format!("boot{n}.log"));
        let (status, serial, _) = run(&Machine { log: &log, screen: None, ..*machine })?;
        let missing: Vec<&&str> = expect.iter().filter(|e| !serial.contains(**e)).collect();
        let want = if d.earlier_fail { crate::QEMU_EXIT_FAILURE } else { crate::QEMU_EXIT_SUCCESS };
        if status != Some(want) || !missing.is_empty() {
            return Err(format!(
                "earlier boot {n}: exit status {status:?} (wanted {want}), missing {missing:?} \
                 (serial log: {})",
                log.display()
            ));
        }
    }
    Ok(())
}

pub fn galavm_test(release: bool, filter: Option<&String>) -> Result {
    let Some(filter) = filter else {
        return Err(
            "usage: cargo xtask galavm-test [--release] <scenario>[,<scenario>...] | --list".into(),
        );
    };
    // Which it can run on standard output, one a line; why not the others.
    if filter == "--list" {
        for s in crate::scenarios() {
            match not_yet(s.name) {
                None => println!("{}", s.name),
                Some(why) => eprintln!("xtask: {}: not on galavm yet: {why}", s.name),
            }
        }
        return Ok(());
    }
    let names: Vec<&str> = filter.split(',').collect();
    let mut selected: Vec<&Scenario> = Vec::new();
    // Every one it refuses at once, before anything is built.
    let mut refused = Vec::new();
    for n in &names {
        let s = crate::scenarios()
            .iter()
            .find(|s| s.name == *n)
            .ok_or_else(|| format!("no scenario {n:?}"))?;
        if let Some(why) = not_yet(n) {
            refused.push(format!("{n}: galavm cannot run it yet: {why}"));
        }
        if release && needs_debug(s) {
            refused.push(format!("{n}: needs the debug kernel (without --release)"));
        }
        selected.push(s);
    }
    if !refused.is_empty() {
        return Err(refused.join("\nxtask: error: "));
    }
    if !Path::new("/dev/kvm").exists() {
        return Err("galavm-test needs KVM (/dev/kvm): galavm runs its machine on it".into());
    }
    crate::build_kernel(release)?;
    if selected.iter().any(|s| crate::needs_aarch64_kernel(s.name)) {
        crate::build_kernel_aarch64(release)?;
    }
    let profile = if release { "release" } else { "dev" };
    crate::run_cmd(crate::cargo().args(["build", "--package", "galavm", "--profile", profile]))?;
    let dir = crate::target_dir().join("galavm");
    fs::create_dir_all(&dir).map_err(|e| format!("creating {dir:?}: {e}"))?;
    let mut failed = Vec::new();
    for s in selected {
        let tree = dir.join(format!("{}-tree", s.name));
        let screen = crate::screen_check(s.name);
        let stops = s.exit_status == crate::XTASK_STOPS;
        // No framebuffer: as a BIOS boot's command line has it.
        let noscreen = if screen.is_some() { "" } else { " noscreen" };
        let tree = crate::make_iso_unchecked(
            release,
            &format!("galavm-{}", s.name),
            &format!("{}{noscreen}{}", site(s), crate::events_flag()),
            &crate::extra_modules(s.name),
            &crate::trust::signing_for(s.name),
            crate::Output::ScenarioTree(&tree),
        )?;
        let log = dir.join(format!("{}.log", s.name));
        let events = dir.join(format!("{}.events.jsonl", s.name));
        let phases = dir.join(format!("{}.phases.log", s.name));
        let cpus = crate::telemetry::vm_cpus(Path::new(&format!("test-{}.iso", s.name)));
        // Its disks, beside where its ISO would be.
        let disk = crate::new_disk(s.name, &dir.join(format!("{}.iso", s.name)))?;
        let mut disks: Vec<PathBuf> = disk.iter().cloned().collect();
        if let Some(first) = &disk {
            let more = 1..=crate::extra_disks(s.name).len();
            disks.extend(more.map(|n| crate::extra_disk_beside(first, n)));
        }
        let net = Net::new(s.name, dir.join(format!("{}.serve.log", s.name)))?;
        let machine = Machine {
            release,
            net: net.as_ref(),
            tree: &tree,
            cpus,
            memory_mib: crate::memory_mib(s.name, crate::tree_size(&tree) >> 20),
            disks: &disks,
            screen,
            headless: crate::headless_screen(s.name),
            stops,
            timeout: crate::scenario_timeout(s.name),
            log: &log,
            events: &events,
            phases: &phases,
        };
        let earlier = earlier_boots(s.name, &machine);
        let (status, serial, secs) = match &earlier {
            Ok(()) => run(&machine)?,
            // Nothing to judge but that.
            Err(_) => (None, String::new(), 0.0),
        };
        let facts = RunFacts { iso: None, secs: Some(secs) };
        let judged = earlier
            .and_then(|()| crate::judge(s, status, status.is_none(), &serial, &facts))
            .and_then(|()| disk.as_deref().map_or(Ok(()), |d| crate::check_disk(s.name, d)));
        match judged {
            Ok(()) => eprintln!("xtask: galavm test {:<20} ok  ({secs:.1}s)", s.name),
            Err(e) => {
                // What explains it, as boot-test shows a failed boot's: the
                // serial log, its addresses named, the triage.
                eprintln!(
                    "----- {} serial output on galavm ({}) -----\n{}\n-----",
                    s.name,
                    log.display(),
                    serial.trim_end()
                );
                eprint!("{}", crate::symbolize(release, &serial));
                let events = fs::read_to_string(&events).ok();
                let facts = crate::triage::Facts {
                    scenario: s.name,
                    verdict: Some(&e),
                    secs: Some(secs),
                    host: Some(crate::host_facts()),
                };
                eprint!("{}", crate::triage::triage(&serial, events.as_deref(), &facts));
                // A machine that ended other than by the kernel's own exit
                // (a hang, a triple fault, galavm's error): how far the
                // boot got, as boot-test shows it.
                if !matches!(status, Some(crate::QEMU_EXIT_SUCCESS | crate::QEMU_EXIT_FAILURE)) {
                    let last = crate::telemetry::tail(&phases, 12);
                    eprintln!(
                        "xtask: last boot phases ({}):\n{}",
                        phases.display(),
                        if last.is_empty() { "(none)".to_string() } else { last }
                    );
                }
                eprintln!(
                    "xtask: galavm test {:<20} FAILED: {e} (serial log: {})",
                    s.name,
                    log.display()
                );
                failed.push(s.name);
            }
        }
    }
    if failed.is_empty() {
        Ok(())
    } else {
        Err(format!("galavm: {} failed: {}", failed.len(), failed.join(", ")))
    }
}
