//! `cargo xtask galavm-test <a,b,c>`: boot scenarios on galavm, gala's
//! own virtual machine program (ROADMAP HV, ARCHITECTURE "galavm"),
//! instead of QEMU, and judge them as the QEMU boots are judged. Each
//! scenario's image tree is the one `make_iso` stages, so galavm reads
//! the same limine.conf, files and digests Limine would.
//!
//! galavm needs KVM (`/dev/kvm`); without it the command fails saying so.
//! It runs the scenarios that need nothing galavm lacks so far: no
//! screen, no disk, no network, x86-64, one processor's worth (galavm
//! lists one processor). A scenario that boots through UEFI under QEMU
//! boots here as its BIOS boot would, with `noscreen`.

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Instant;

use crate::{Boot, Result, RunFacts, Scenario};

/// Why galavm cannot run `name` yet, if it cannot.
fn not_yet(name: &str) -> Option<&'static str> {
    if crate::screen_check(name).is_some() {
        return Some("needs a screen (galavm has no framebuffer yet)");
    }
    if crate::scenario_boot(name) == Boot::UefiAarch64 {
        return Some("an aarch64 scenario (galavm runs x86-64)");
    }
    if crate::disk_scenario(name).is_some() {
        return Some("needs a disk (galavm has no virtio-blk yet)");
    }
    if crate::net_marker(name).is_some() {
        return Some("needs a network (galavm has no virtio-net yet)");
    }
    None
}

fn galavm_binary() -> PathBuf {
    crate::target_dir().join("debug").join("galavm")
}

/// Runs galavm on `tree` until it exits or `timeout` passes: (its exit
/// code, None when killed; its standard output, the serial log). The
/// kernel's events (debugcon) go to `events`, its boot phases to `phases`.
fn run(
    tree: &Path,
    timeout: std::time::Duration,
    log: &Path,
    events: &Path,
    phases: &Path,
) -> Result<(Option<i32>, String, f64)> {
    let t0 = Instant::now();
    let mut child = Command::new(galavm_binary())
        .arg("--tree")
        .arg(tree)
        .arg("--events")
        .arg(events)
        .arg("--phases")
        .arg(phases)
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(|e| format!("starting galavm: {e}"))?;
    let mut out = child.stdout.take().ok_or("galavm: no stdout")?;
    let reader = std::thread::spawn(move || {
        let mut s = Vec::new();
        let _ = out.read_to_end(&mut s);
        s
    });
    let status = loop {
        if let Some(status) = child.try_wait().map_err(|e| format!("waiting for galavm: {e}"))? {
            break status.code();
        }
        if t0.elapsed() > timeout {
            let _ = child.kill();
            let _ = child.wait();
            break None;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    };
    let serial = String::from_utf8_lossy(&reader.join().unwrap_or_default()).into_owned();
    fs::write(log, &serial).map_err(|e| format!("writing {log:?}: {e}"))?;
    Ok((status, serial, t0.elapsed().as_secs_f64()))
}

pub fn galavm_test(filter: Option<&String>) -> Result {
    let Some(filter) = filter else {
        return Err("usage: cargo xtask galavm-test <scenario>[,<scenario>...]".into());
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
    crate::build_kernel(false)?;
    crate::run_cmd(crate::cargo().args(["build", "--package", "galavm"]))?;
    let dir = crate::target_dir().join("galavm");
    fs::create_dir_all(&dir).map_err(|e| format!("creating {dir:?}: {e}"))?;
    let mut failed = Vec::new();
    for s in selected {
        let tree = dir.join(format!("{}-tree", s.name));
        let tree = crate::make_iso_unchecked(
            false,
            &format!("galavm-{}", s.name),
            // No framebuffer: as a BIOS boot's command line has it.
            &format!("{} noscreen{}", s.cmdline, crate::events_flag()),
            &crate::extra_modules(s.name),
            &crate::trust::signing_for(s.name),
            crate::Output::ScenarioTree(&tree),
        )?;
        let log = dir.join(format!("{}.log", s.name));
        let events = dir.join(format!("{}.events.jsonl", s.name));
        let phases = dir.join(format!("{}.phases.log", s.name));
        let (status, serial, secs) =
            run(&tree, crate::scenario_timeout(s.name), &log, &events, &phases)?;
        let facts = RunFacts { iso: None, secs: Some(secs) };
        match crate::judge(s, status, status.is_none(), &serial, &facts) {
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
                eprint!("{}", crate::symbolize(false, &serial));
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
