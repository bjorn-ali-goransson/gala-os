//! `cargo xtask galavm-test <a,b,c>`: boot scenarios on galavm, gala's
//! own virtual machine program (ROADMAP HV, ARCHITECTURE "galavm"),
//! instead of QEMU, and judge them as the QEMU boots are judged. Each
//! scenario's image tree is the one `make_iso` stages, so galavm reads
//! the same limine.conf, files and digests Limine would.
//!
//! galavm needs KVM (`/dev/kvm`); without it the command fails saying so.
//! It runs the scenarios that need nothing galavm lacks so far (no
//! network, x86-64), with as many processors and as much memory as QEMU
//! has for them. A disk scenario gets the disks QEMU would have, on
//! virtio-blk, its earlier boots before the judged one, and its disks
//! looked at after it. A scenario with a screen check gets a framebuffer, a
//! keyboard and a mouse, and the check's steps through galavm's monitor,
//! which answers an input once the guest has read it. Any other scenario
//! boots as its BIOS boot would, with `noscreen`.

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

use crate::{Boot, Controller, PIXELS_WAIT, Result, RunFacts, Scenario, ScreenCheck};

/// Why galavm cannot run `name` yet, if it cannot.
fn not_yet(name: &str) -> Option<&'static str> {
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
    if crate::net_marker(name).is_some() {
        return Some("needs a network (galavm has no virtio-net yet)");
    }
    None
}

fn galavm_binary() -> PathBuf {
    crate::target_dir().join("debug").join("galavm")
}

/// What to boot, and where what it says goes.
struct Machine<'a> {
    tree: &'a Path,
    cpus: u32,
    memory_mib: u64,
    disks: &'a [PathBuf],
    screen: Option<&'static ScreenCheck>,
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
    let mut command = Command::new(galavm_binary());
    for disk in m.disks {
        command.arg("--disk").arg(disk);
    }
    if screen.is_some() {
        command.args(["--screen", "1280x800", "--monitor"]);
        command.stdin(Stdio::piped()).stderr(Stdio::piped());
    }
    let mut child = command
        .arg("--tree")
        .arg(m.tree)
        .args(["--cpus", &m.cpus.to_string(), "--memory", &m.memory_mib.to_string()])
        .arg("--events")
        .arg(m.events)
        .arg("--phases")
        .arg(m.phases)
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
    let checked = screen.map(|c| {
        let mut monitor = Monitor::new(&mut child)?;
        check_screen(&mut monitor, c, &said, t0 + timeout, log)
    });
    // The check failed, or passed on a machine that does not end by
    // itself (`stops`): it is stopped, as boot-test stops QEMU's.
    let stop = match &checked {
        Some(Ok(_)) => m.stops,
        Some(Err(_)) => true,
        None => false,
    };
    let status = loop {
        if let Some(status) = child.try_wait().map_err(|e| format!("waiting for galavm: {e}"))? {
            break status.code();
        }
        if stop || t0.elapsed() > timeout {
            let _ = child.kill();
            let _ = child.wait();
            break None;
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    let _ = reader.join();
    let mut serial = String::from_utf8_lossy(&said.lock().unwrap()).into_owned();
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
    fs::write(log, &serial).map_err(|e| format!("writing {log:?}: {e}"))?;
    Ok((status, serial, t0.elapsed().as_secs_f64()))
}

/// galavm's `--monitor`: a command in, a line back.
struct Monitor {
    stdin: std::process::ChildStdin,
    replies: mpsc::Receiver<String>,
}

impl Monitor {
    fn new(child: &mut Child) -> Result<Monitor> {
        let stdin = child.stdin.take().ok_or("galavm: no stdin")?;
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

/// The steps of `check`, then that the screen comes to
/// rest: galavm's window repaints what `changes` names, so a desktop
/// nobody touches must have times with nothing written at all.
fn check_screen(
    monitor: &mut Monitor,
    check: &'static ScreenCheck,
    said: &Mutex<Vec<u8>>,
    end: Instant,
    log: &Path,
) -> Result<String> {
    let wait_for = |line: &str| -> Result {
        while !String::from_utf8_lossy(&said.lock().unwrap()).contains(line) {
            if Instant::now() > end {
                return Err(format!("nothing printed {line:?}"));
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
            monitor.ask(&format!("screendump {}", ppm.display()))?;
            let (w, h, rgb) = crate::read_ppm(&ppm)?;
            let r = crate::check_pixels(w, h, &rgb, step.pixels);
            let _ = crate::ppm_to_png(&ppm, &ppm.with_extension("png"));
            match r {
                Ok(()) => break,
                Err(e) if began.elapsed() > PIXELS_WAIT => return Err(format!("step {n}: {e}")),
                Err(_) => std::thread::sleep(Duration::from_millis(200)),
            }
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
        return Err("usage: cargo xtask galavm-test [--release] <scenario>[,<scenario>...]".into());
    };
    let names: Vec<&str> = filter.split(',').collect();
    let mut selected: Vec<&Scenario> = Vec::new();
    for n in &names {
        let s = crate::scenarios()
            .iter()
            .find(|s| s.name == *n)
            .ok_or_else(|| format!("no scenario {n:?}"))?;
        if let Some(why) = not_yet(n) {
            return Err(format!("{n}: galavm cannot run it yet: {why}"));
        }
        selected.push(s);
    }
    if !Path::new("/dev/kvm").exists() {
        return Err("galavm-test needs KVM (/dev/kvm): galavm runs its machine on it".into());
    }
    crate::build_kernel(release)?;
    crate::run_cmd(crate::cargo().args(["build", "--package", "galavm"]))?;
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
            &format!("{}{noscreen}{}", s.cmdline, crate::events_flag()),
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
        let machine = Machine {
            tree: &tree,
            cpus,
            memory_mib: crate::memory_mib(s.name, crate::tree_size(&tree) >> 20),
            disks: &disks,
            screen,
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
