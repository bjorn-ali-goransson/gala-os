//! `gala setup <disk> --erase [--from <release.tar>]`: installs gala onto
//! a disk (ROADMAP IN step 4; ARCHITECTURE "Installing gala onto a
//! disk"), the command line's front end to the `setup` library, whose
//! steps the graphical installer (user/installer) runs too: the disk
//! (`\\.\PhysicalDrive<disk>`) gets a GPT with an EFI system partition
//! holding a release's files (the tar `--from`, by default
//! `C:\gala\release.tar`: what the update feed publishes, Limine and
//! `EFI/BOOT/BOOTX64.EFI` or `BOOTAA64.EFI` among them) and gala's C:
//! partition over the rest, which the kernel formats at the first boot
//! from the disk. Everything on the disk is lost: without `--erase`
//! nothing is written. Each step is printed as it ends, and said to the
//! kernel by the library (`setup:` lines, `setup` events). Exit codes: 0
//! done, 1 usage, 4 failed (what failed is printed), 6 needs an
//! administrator (the raw disk), 7 cancelled.
//!
//! `gala setup <disk> --free-space [--at <MiB>] [--from <release.tar>]`:
//! gala into the disk's free space instead (a GPT disk), every partition
//! on it and its data kept: the largest free run, or the free space from
//! `--at` MiB to the end of its run. gala's EFI system partition is the
//! disk's own when it has one (gala's files added to its FAT32 volume,
//! nothing there overwritten), else a new one in the free space; C:
//! takes the rest. An MBR disk, a disk with no table, a disk holding
//! gala's C:, too little free space and an EFI system partition that
//! will not take gala's files are refused with the reason and nothing
//! written (exit 4).
//!
//! `gala setup --answer <file> [--from <release.tar>]`: the same install
//! with no questions, as an answer file says (`setup::answer`: which disk
//! by a rule, the erasure confirmed, a restart after). A rule that
//! matches no disk, more than one, or one that is not empty is refused
//! (exit 4, the reason printed and said to the kernel) and nothing is
//! written. The kernel runs it at boot when the image carries an answer
//! file (`gala-unattend.txt`).
//!
//! `gala setup` with no disk, in a console, asks instead: it lists the
//! disks (number, size, model, what is on them), asks which, then asks
//! for ERASE typed out before it writes anything, or, for a disk with
//! partitions and room beside them, FREE to install into its free space;
//! Enter alone cancels either question. A disk that holds gala's C: partition is listed and
//! not offered (it may be the one this machine runs from; `gala setup
//! <disk> --erase` still takes it). It ends by waiting for Enter, so a
//! console window of its own stays until its words are read. With no
//! console it is the usage error it was.

use alloc::string::String;
use alloc::vec::Vec;
use core::ffi::c_void;

use setup::disks::Disk;
use setup::install::{
    self, EXIT_ADMIN, EXIT_CANCELLED, EXIT_FAILED, EXIT_USAGE, Failure, MIB, Mode, Progress, State,
    Step,
};
use setup::win::Win;

use super::{Args, Bool, Handle, fail, out};

#[link(name = "kernel32", kind = "raw-dylib")]
unsafe extern "system" {
    fn ReadFile(h: Handle, buf: *mut u8, len: u32, read: *mut u32, ov: *mut c_void) -> Bool;
    fn GetStdHandle(which: u32) -> Handle;
    fn GetConsoleMode(h: Handle, mode: *mut u32) -> Bool;
}

fn say(parts: &[&str]) {
    for p in parts {
        out(p);
    }
    out("\r\n");
}

/// What the command prints of a report: each step's words as it ends
/// (a failure is printed by `failed`, as the command's error), and the
/// boot entry's failure, which the install goes on from.
fn print(p: &Progress<'_>) {
    if p.state == State::Done || (p.step == Step::BootEntry && p.state == State::Failed) {
        say(&["gala setup: ", p.text]);
    }
}

/// The exit code of failure `f`, its words printed.
fn failed(f: Failure) -> u32 {
    fail(f.exit, &["gala setup: ", &f.message])
}

/// What the unattended install prints: each step as it ends, the disks
/// and the confirmation the answer file gave, the boot entry's failure,
/// the restart.
fn print_unattended(p: &Progress<'_>) {
    if p.state == State::Done
        || p.state == State::Noted
        || (p.step == Step::BootEntry && p.state == State::Failed)
        || (p.step == Step::Reboot && p.state == State::Started)
    {
        say(&["gala setup: ", p.text]);
    }
}

pub fn run(a: &Args) -> u32 {
    let usage = "gala setup <disk> --erase [--from <release.tar>] | gala setup <disk> --free-space [--at <MiB>] [--from <release.tar>] | gala setup --answer <file> [--from <release.tar>]";
    let mut disk = None;
    let mut erase = false;
    let mut free = false;
    let mut at = None;
    let mut answer = None;
    let mut from = String::from(install::DEFAULT_RELEASE);
    let mut i = 2;
    while i < a.count {
        if a.is(i, "--erase") {
            erase = true;
        } else if a.is(i, "--free-space") {
            free = true;
        } else if a.is(i, "--at") && i + 1 < a.count {
            i += 1;
            match super::number(a.get(i)).and_then(|n| u64::try_from(n).ok()) {
                Some(mib) if mib < 1 << 40 => at = Some(mib * MIB),
                _ => return fail(EXIT_USAGE, &["gala setup: --at takes a MiB (", usage, ")"]),
            }
        } else if a.is(i, "--from") && i + 1 < a.count {
            i += 1;
            from = String::from_utf16_lossy(a.get(i));
        } else if a.is(i, "--answer") && i + 1 < a.count {
            i += 1;
            answer = Some(String::from_utf16_lossy(a.get(i)));
        } else if disk.is_none() {
            disk = super::number(a.get(i)).and_then(|n| u32::try_from(n).ok());
            if disk.is_none() {
                return fail(EXIT_USAGE, &[usage]);
            }
        } else {
            return fail(EXIT_USAGE, &[usage]);
        }
        i += 1;
    }
    let mut win = Win::default();
    if let Some(path) = answer {
        // The answer file says which disk and confirms the erasure.
        if disk.is_some() || erase || free || at.is_some() {
            return fail(
                EXIT_USAGE,
                &[
                    "gala setup --answer takes no disk, --erase, --free-space or --at (the answer \
                     file says them; ",
                    usage,
                    ")",
                ],
            );
        }
        return match setup::answer::run(&mut win, &path, &from, &mut print_unattended) {
            Ok(_) => 0,
            Err(f) => failed(f),
        };
    }
    if disk.is_none() && !erase && !free && at.is_none() && console_input() {
        let code = ask_and_install(&mut win, &from);
        out("gala setup: press Enter to close.\r\n");
        let _ = read_line();
        return code;
    }
    let Some(disk) = disk else { return fail(EXIT_USAGE, &[usage]) };
    let mode = match (erase, free) {
        (true, true) => {
            return fail(
                EXIT_USAGE,
                &["gala setup: --erase or --free-space, not both (", usage, ")"],
            );
        }
        (true, false) if at.is_some() => {
            return fail(EXIT_USAGE, &["gala setup: --at goes with --free-space (", usage, ")"]);
        }
        (true, false) => Mode::Erase,
        (false, true) => Mode::FreeSpace(at),
        (false, false) => {
            return fail(
                EXIT_USAGE,
                &[
                    "gala setup erases the whole disk (say so with --erase) or goes into its free \
                     space (--free-space) (",
                    usage,
                    ")",
                ],
            );
        }
    };
    let tar = match install::read_release(&mut win, &from, &mut print) {
        Ok(t) => t,
        Err(f) => return failed(f),
    };
    match install::install(&mut win, disk, &tar, mode, &mut print) {
        Ok(_) => 0,
        Err(f) => failed(f),
    }
}

/// Standard input is a console (someone can answer questions).
fn console_input() -> bool {
    let mut mode = 0;
    // SAFETY: our handle and an output pointer.
    unsafe { GetConsoleMode(GetStdHandle(-10i32 as u32), &mut mode) != 0 }
}

/// A line typed at the console, without its line break (None: the input
/// ended or failed).
fn read_line() -> Option<String> {
    let mut line = Vec::new();
    loop {
        let mut buf = [0u8; 64];
        let mut got = 0u32;
        // SAFETY: our buffer with its length.
        let ok = unsafe {
            ReadFile(
                GetStdHandle(-10i32 as u32),
                buf.as_mut_ptr(),
                buf.len() as u32,
                &mut got,
                core::ptr::null_mut(),
            )
        };
        if ok == 0 || got == 0 {
            return None;
        }
        line.extend_from_slice(&buf[..got as usize]);
        if line.contains(&b'\n') || line.len() > 256 {
            break;
        }
    }
    let text = String::from_utf8_lossy(&line);
    Some(String::from(text.trim()))
}

/// The questions (`gala setup` with no disk, in a console): the exit
/// code.
fn ask_and_install(win: &mut Win, from: &str) -> u32 {
    say(&["gala setup: installs gala onto a disk; everything on the disk you choose is erased"]);
    let tar = match install::read_release(win, from, &mut print) {
        Ok(t) => t,
        Err(f) => return failed(f),
    };
    let disks = match setup::disks::list(win) {
        Ok(d) => d,
        Err(_) => return fail(EXIT_ADMIN, &["gala setup: the disks need an administrator"]),
    };
    if disks.is_empty() {
        return fail(EXIT_FAILED, &["gala setup: this machine has no disk to install onto"]);
    }
    for d in &disks {
        let line = d.line();
        install::note(win, Step::Disks, Some(d.n), &line, &mut |_| {});
        say(&["  ", &line]);
    }
    if !disks.iter().any(Disk::offered) {
        return fail(EXIT_FAILED, &["gala setup: no disk to offer (each holds gala's C:)"]);
    }
    let chosen = loop {
        out("gala setup: which disk? (its number; Enter alone cancels) ");
        let Some(line) = read_line() else { return cancelled(win) };
        if line.is_empty() {
            return cancelled(win);
        }
        let units: Vec<u16> = line.encode_utf16().collect();
        let n = super::number(&units).and_then(|n| u32::try_from(n).ok());
        match disks.iter().find(|d| Some(d.n) == n) {
            Some(d) if !d.offered() => say(&["gala setup: not that one: gala's C: is on it"]),
            Some(d) => break d,
            None => say(&["gala setup: no such disk: ", &line]),
        }
    };
    // A disk with partitions: its free space too, if gala fits there
    // (else why not).
    let erase_text = install::confirm_text(chosen, Mode::Erase);
    let mut confirm = erase_text.clone();
    let mut free_ok = false;
    if chosen.partitions > 0 {
        match chosen.free_plan(None) {
            Ok(_) => {
                free_ok = true;
                let free_text = install::confirm_text(chosen, Mode::FreeSpace(None));
                say(&["gala setup: ERASE: ", &erase_text]);
                say(&["gala setup: FREE: ", &free_text]);
                confirm = alloc::format!("{erase_text}; or {free_text}");
            }
            Err(why) => {
                say(&["gala setup: ", &erase_text]);
                say(&["gala setup: not into its free space: ", &why]);
            }
        }
    } else {
        say(&["gala setup: ", &erase_text]);
    }
    install::note(win, Step::Confirm, Some(chosen.n), &confirm, &mut |_| {});
    if free_ok {
        out(
            "gala setup: type ERASE to erase it, or FREE to go into its free space (Enter alone cancels) ",
        );
    } else {
        out("gala setup: type ERASE to go on (Enter alone cancels) ");
    }
    let mode = match read_line() {
        Some(word) if word.eq_ignore_ascii_case("erase") => Mode::Erase,
        Some(word) if free_ok && word.eq_ignore_ascii_case("free") => Mode::FreeSpace(None),
        _ => return cancelled(win),
    };
    match install::install(win, chosen.n, &tar, mode, &mut print) {
        Ok(_) => 0,
        Err(f) => failed(f),
    }
}

fn cancelled(win: &mut Win) -> u32 {
    let text = "cancelled: nothing was written";
    install::note(win, Step::Cancelled, None, text, &mut |_| {});
    say(&["gala setup: ", text]);
    EXIT_CANCELLED
}
