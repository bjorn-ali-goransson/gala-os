//! `gala system update [check|apply|status]`: gala's own updates (ROADMAP
//! R8 and R9, ARCHITECTURE "The updater"). The checks and the store are
//! `gala::update` (host-tested); this is their system half: the feed over
//! winhttp (`fetch`), the store on C: (galapkg's host, `pkg::Win32`), and
//! the kernel's half through GalaUpdate (kernel/src/nt/update_calls.rs).
//!
//! - check: the feed's metadata checked from the trusted root (the
//!   store's, else the one the image ships) and a newer release's files
//!   fetched, each checked before it is kept: this machine's alone (the
//!   native machine's tree, `tuf::arch`: `x86_64/` or `aarch64/`), and a
//!   release with none for it refused. Nothing is given to the kernel.
//! - apply (an administrator only): check, then the newer release's
//!   manifest and kernel given to the kernel (UPDATE_STAGE: it checks the
//!   manifest with the release key built into it, the rollback floor, and
//!   the kernel against the manifest). On an installed disk whose boot
//!   files are in release directories, every file of the release then
//!   goes to the kernel (UPDATE_INSTALL, the list of other files first),
//!   which checks each against the release's lists and writes it beside
//!   the release that runs; a file refused drops the release. Then the
//!   handover is asked for (UPDATE_APPLY); a boot that cannot take a live
//!   handover (`handover=0`, or the desktop holds what a handover cannot
//!   carry yet, such as a clipboard holding anything: R9 "Next" 2)
//!   leaves the release waiting, staged, nothing switched: a cold boot runs the installed release. This process is
//!   carried across the handover: it waits for the kernel generation to
//!   change, then checks the release that runs (the kernel's word that it
//!   is the staged release, come by the update, and the feed checked
//!   again from the new kernel) and commits it (UPDATE_COMMIT: the new
//!   kernel switches the loader to the release's files and raises the
//!   disk's rollback floor). Run again after a handover whose commit did
//!   not happen, it commits.
//! - status: what runs, what is installed (a cold boot runs it), what is
//!   staged (in memory and on the disk) and what waits for, the disk's
//!   floor, the store's release.
//!
//! Every step is printed and said to the kernel (UPDATE_REPORT: an
//! `update:` line and an `update` event); a refusal is printed with its
//! reason, said to the kernel as one, and nothing is staged. Exit codes:
//! 0 done (or nothing newer), 1 usage, 3 staged but this boot takes no
//! handover, 4 refused or failed, 6 needs an administrator.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use gala::update::{self as up, Action, Files, Found};
use galapkg::install::Host;

use super::{Args, EXIT_FAILED, EXIT_NEEDS_ADMIN, EXIT_NOT_SUPPORTED, out, write_to};

#[link(name = "kernel32", kind = "raw-dylib")]
unsafe extern "system" {
    fn GetSystemTimeAsFileTime(time: *mut u64);
    fn Sleep(ms: u32);
    fn GetCurrentProcess() -> *mut core::ffi::c_void;
    fn IsWow64Process2(process: *mut core::ffi::c_void, machine: *mut u16, native: *mut u16)
    -> i32;
}

#[link(name = "ntdll", kind = "raw-dylib")]
unsafe extern "system" {
    fn GalaUpdate(op: u64, a: u64, b: u64, c: u64, d: u64) -> u32;
}

const UPDATE_STATUS: u64 = 0;
const UPDATE_STAGE: u64 = 1;
const UPDATE_APPLY: u64 = 2;
const UPDATE_COMMIT: u64 = 3;
const UPDATE_REPORT: u64 = 4;
const UPDATE_INSTALL: u64 = 5;
const UPDATE_RUNNING: u64 = 6;
const STATUS_INFO_LENGTH_MISMATCH: u32 = 0xc000_0004;
const REPORT_STEP: u64 = 0;
const REPORT_REFUSED: u64 = 1;
const BY_UPDATE: u64 = 2;
const HANDOVER_OFFERED: u64 = 4;

const STATUS_SUCCESS: u32 = 0;
const STATUS_NOT_SUPPORTED: u32 = 0xc000_00bb;
const STATUS_PRIVILEGE_NOT_HELD: u32 = 0xc000_0061;
const STATUS_INVALID_SIGNATURE: u32 = 0xc000_a000;
const STATUS_REVISION_MISMATCH: u32 = 0xc000_0059;
const STATUS_INVALID_IMAGE_HASH: u32 = 0xc000_0428;
const STATUS_INVALID_DEVICE_STATE: u32 = 0xc000_0184;
const STATUS_OBJECT_NAME_NOT_FOUND: u32 = 0xc000_0034;
/// Where a release's list of its other files is in its tree (the kernel's
/// `manifest::OTHERS_PATH`): given first.
const OTHERS: &str = "boot/limine/disk/gala.others";
/// Why this boot cannot take a live handover (the kernel's WAIT_*).
const WAIT_NO_HANDOVER: u64 = 1;
const WAIT_NOT_CARRIED: u64 = 2;
const WAIT_HELD: u64 = 3;

/// How long the handover may take to come, from the request (every
/// thread at a safe point, the next kernel loaded and started): a
/// handover takes well under a second; one that has not come in this
/// long is not coming, and the release stays staged.
const HANDOVER_WAIT_MS: u32 = 120_000;

/// The kernel's UPDATE_STATUS.
#[derive(Clone, Copy, Default)]
struct Status {
    running: u64,
    floor: u64,
    key: u64,
    boot: u64,
    staged: u64,
    staged_floor: u64,
    disk_floor: u64,
    disk_highest: u64,
    generation: u64,
    flags: u64,
    staged_kernel: u64,
    /// The release the boot volume's loader boots (0: not known, or the
    /// boot files are not in release directories).
    installed: u64,
    /// The newest release directory beyond it (0: none).
    on_disk: u64,
    /// The release a cold boot runs.
    boots_next: u64,
    /// Why this boot cannot take a live handover (0: it can).
    wait: u64,
    /// The staged release's files written and to be written.
    written: u64,
    total: u64,
}

fn status() -> Option<Status> {
    let mut b = [0u8; 128];
    // SAFETY: our buffer with its length.
    let s = unsafe { GalaUpdate(UPDATE_STATUS, b.as_mut_ptr() as u64, 128, 0, 0) };
    if s != STATUS_SUCCESS {
        return None;
    }
    let w = |i: usize| {
        let mut x = [0u8; 8];
        x.copy_from_slice(&b[8 * i..8 * i + 8]);
        u64::from_le_bytes(x)
    };
    Some(Status {
        running: w(0),
        floor: w(1),
        key: w(2),
        boot: w(3),
        staged: w(4),
        staged_floor: w(5),
        disk_floor: w(6),
        disk_highest: w(7),
        generation: w(8),
        flags: w(9),
        staged_kernel: w(10),
        installed: w(11),
        on_disk: w(12),
        boots_next: w(13),
        wait: w(14),
        written: w(15) >> 32,
        total: w(15) & 0xffff_ffff,
    })
}

/// Why this boot cannot take a live handover, in words.
fn wait_text(why: u64) -> &'static str {
    match why {
        WAIT_NO_HANDOVER => "this boot takes no handover requests (`handover=0`)",
        WAIT_NOT_CARRIED => {
            "the desktop holds what a handover cannot carry yet (the kernel's log names it: \
             ROADMAP R9 \"Next\" 2)"
        }
        WAIT_HELD => {
            "a program holds what a handover cannot carry yet (the kernel's log names it: \
             ROADMAP R9 \"Next\" 1)"
        }
        _ => "none",
    }
}

/// A step: printed, and said to the kernel.
fn step(text: &str) {
    out(&format!("gala update: {text}\r\n"));
    // SAFETY: our buffer with its length.
    unsafe { GalaUpdate(UPDATE_REPORT, text.as_ptr() as u64, text.len() as u64, REPORT_STEP, 0) };
}

/// A refusal: printed as the command's error, said to the kernel; the
/// exit code.
fn refused(text: &str) -> u32 {
    write_to(-12i32 as u32, format!("gala: update refused: {text}\r\n").as_bytes());
    // SAFETY: our buffer with its length.
    unsafe {
        GalaUpdate(UPDATE_REPORT, text.as_ptr() as u64, text.len() as u64, REPORT_REFUSED, 0)
    };
    EXIT_FAILED
}

fn failed(text: &str) -> u32 {
    write_to(-12i32 as u32, format!("gala: update: {text}\r\n").as_bytes());
    // SAFETY: our buffer with its length.
    unsafe {
        GalaUpdate(UPDATE_REPORT, text.as_ptr() as u64, text.len() as u64, REPORT_REFUSED, 0)
    };
    EXIT_FAILED
}

/// The time, in seconds since 1970 (the metadata's expiry is in them).
fn now() -> i64 {
    let mut t = 0u64;
    // SAFETY: a FILETIME.
    unsafe { GetSystemTimeAsFileTime(&mut t) };
    (t / 10_000_000) as i64 - 11_644_473_600
}

/// The machine whose release this is (`gala::update::arch_of_machine`):
/// the native machine, which is the kernel's, whatever this build of
/// gala.exe is (an x64 build on ARM64 updates ARM64's kernel).
fn machine() -> Result<&'static str, String> {
    let (mut process, mut native) = (0u16, 0u16);
    // SAFETY: the pseudo-handle of this process and our outputs.
    let ok = unsafe { IsWow64Process2(GetCurrentProcess(), &mut process, &mut native) };
    if ok == 0 {
        return Err("IsWow64Process2 failed: the native machine is not known".into());
    }
    up::arch_of_machine(native)
        .ok_or_else(|| format!("the native machine {native:#06x} is one gala has no releases for"))
}

/// C: through galapkg's host (kernel32).
struct Disk(super::pkg::Win32);

impl Files for Disk {
    fn read(&mut self, path: &str) -> Option<Vec<u8>> {
        self.0.read_file(path).ok()
    }
    fn write(&mut self, path: &str, data: &[u8]) -> Result<(), String> {
        if self.0.exists(path).is_some() {
            self.0.delete_file(path).map_err(|e| format!("{path}: delete: error {}", e.code))?;
        }
        self.0.create_file(path, data).map_err(|e| format!("{path}: write: error {}", e.code))
    }
    fn exists(&mut self, path: &str) -> bool {
        self.0.exists(path) == Some(false)
    }
    fn read_at(&mut self, path: &str, offset: u64, len: usize) -> Option<Vec<u8>> {
        super::pkg::read_range(path, offset, len).ok()
    }
    /// The kernel's copy (UPDATE_RUNNING): an installed disk's running
    /// release directory.
    fn running(&mut self, tree: &str, length: u64) -> Option<(Vec<u8>, String)> {
        let mut data = Vec::new();
        data.try_reserve_exact(usize::try_from(length).ok()?).ok()?;
        data.resize(length as usize, 0);
        // SAFETY: our buffers with their lengths.
        let s = unsafe {
            GalaUpdate(
                UPDATE_RUNNING,
                tree.as_ptr() as u64,
                tree.len() as u64,
                data.as_mut_ptr() as u64,
                length,
            )
        };
        let from = || String::from("the running release's directory on the boot volume");
        match s {
            STATUS_SUCCESS => Some((data, from())),
            // Another file there: the check says so.
            STATUS_INFO_LENGTH_MISMATCH => Some((Vec::new(), from())),
            _ => None,
        }
    }
    fn make_dirs(&mut self, path: &str) -> Result<(), String> {
        let mut at = 0;
        while let Some(i) = path[at..].find('\\') {
            let prefix = &path[..at + i];
            at += i + 1;
            if prefix.ends_with(':') {
                continue;
            }
            if self.0.exists(prefix).is_none() {
                let _ = self.0.create_dir(prefix);
            }
        }
        if self.0.exists(path).is_none() {
            self.0.create_dir(path).map_err(|e| format!("{path}: error {}", e.code))?;
        }
        Ok(())
    }
}

/// The feed over winhttp.
struct Feed {
    base: String,
    /// The fetch log of the file being fetched, for a refusal's words.
    last: String,
}

impl up::tuf::update::Remote for Feed {
    fn fetch(&mut self, path: &str, max: u64) -> Option<Vec<u8>> {
        let url = up::feed_url(&self.base, path);
        let mut last = String::new();
        let got = super::fetch::get(&url, &mut |line| {
            last.clear();
            last.push_str(line);
        });
        self.last = last;
        match got {
            // A longer file is refused by the checks (max + 1 is enough).
            Ok(mut b) => {
                b.truncate(usize::try_from(max.saturating_add(1)).unwrap_or(usize::MAX));
                Some(b)
            }
            Err(_) => None,
        }
    }
}

struct Run {
    disk: Disk,
    store: String,
    root: Vec<u8>,
    feed: Feed,
    /// This machine's directory in a release (`tuf::arch`).
    arch: &'static str,
}

impl Run {
    /// The feed checked into the store; what it found.
    fn check(&mut self) -> Result<up::tuf::update::Outcome, u32> {
        step(&format!(
            "checking {} (store {}) for {}'s files",
            self.feed.base, self.store, self.arch
        ));
        let mut lines = Vec::new();
        let arch = self.arch;
        let r = up::check(
            &mut self.disk,
            &self.store,
            &mut self.feed,
            &self.root,
            now(),
            arch,
            &mut |e| lines.push(format!("{e}")),
        );
        for l in &lines {
            step(l);
        }
        if let Ok(o) = &r {
            let kept = o.files - o.fetched - o.local;
            step(&format!(
                "release {}: {} of this machine's {} files fetched ({} bytes), {} taken from the \
                 copies this machine holds ({} bytes), {kept} in the store already",
                o.release.number, o.fetched, o.files, o.fetched_bytes, o.local, o.local_bytes
            ));
        }
        match r {
            Ok(o) => Ok(o),
            Err(up::tuf::update::Error::Missing { file }) => Err(refused(&format!(
                "{file}: not in the feed ({}): nothing is staged",
                self.feed.last
            ))),
            Err(e) => Err(refused(&format!("{e}: nothing is staged"))),
        }
    }
}

pub fn run(a: &Args, p: &gala::commands::Parsed) -> u32 {
    let text = |name| p.at(name).map(|i| String::from_utf16_lossy(a.get(i)));
    let action = Action::of(text("action").as_deref());
    let mut disk = Disk(super::pkg::Win32::new(false));
    let Some(kernel) = status() else {
        return failed("the kernel has no updater (GalaUpdate)");
    };
    if action == Action::Status {
        return show(&kernel, &mut disk, &text("store").unwrap_or(up::STORE.into()));
    }
    let base = match text("feed") {
        Some(f) => f,
        None => match disk.read(up::SHIPPED_FEED) {
            Some(b) => String::from_utf8_lossy(&b).trim().into(),
            None => {
                return failed(&format!(
                    "no feed: the image ships none ({}); give one with --feed",
                    up::SHIPPED_FEED
                ));
            }
        },
    };
    let root_path = text("root").unwrap_or(up::SHIPPED_ROOT.into());
    let Some(root) = disk.read(&root_path) else {
        return failed(&format!("no trusted root at {root_path}"));
    };
    let store = text("store").unwrap_or(up::STORE.into());
    let arch = match machine() {
        Ok(a) => a,
        Err(e) => return failed(&e),
    };
    let mut run = Run { disk, store, root, feed: Feed { base, last: String::new() }, arch };
    let outcome = match run.check() {
        Ok(o) => o,
        Err(code) => return code,
    };
    let release = outcome.release;
    match up::found(&outcome, kernel.running) {
        Found::Current { feed } => {
            step(&format!(
                "release {} runs; the feed's latest is release {feed} (floor {}): nothing newer",
                kernel.running, release.floor
            ));
            // A release that came by an update and was never committed
            // (the process that asked for it ended first): its check
            // and commit now.
            if action == Action::Apply
                && kernel.flags & BY_UPDATE != 0
                && kernel.disk_highest < kernel.running
            {
                return commit(&kernel, feed);
            }
            0
        }
        Found::Newer { release: n } => {
            step(&format!(
                "release {n} (floor {}) fetched and checked: {} files ({} bytes); release {} runs",
                release.floor, outcome.files, outcome.bytes, kernel.running
            ));
            if action == Action::Check {
                return 0;
            }
            apply(&mut run, &outcome, &kernel)
        }
    }
}

fn apply(run: &mut Run, outcome: &up::tuf::update::Outcome, before: &Status) -> u32 {
    let n = outcome.release.number;
    let store = match up::DiskStore::new(&mut run.disk, &run.store) {
        Ok(s) => s,
        Err(e) => return failed(&e),
    };
    let manifest = match store.release_file(outcome, up::MANIFEST) {
        Ok(b) => b,
        Err(e) => return refused(&e),
    };
    let kernel = match store.release_file(outcome, up::KERNEL) {
        Ok(b) => b,
        Err(e) => return refused(&e),
    };
    if before.staged == n {
        step(&format!("release {n} is staged already"));
    } else {
        // SAFETY: our buffers with their lengths.
        let s = unsafe {
            GalaUpdate(
                UPDATE_STAGE,
                manifest.as_ptr() as u64,
                manifest.len() as u64,
                kernel.as_ptr() as u64,
                kernel.len() as u64,
            )
        };
        let why = match s {
            STATUS_SUCCESS => None,
            STATUS_PRIVILEGE_NOT_HELD => {
                return super::fail(
                    EXIT_NEEDS_ADMIN,
                    &["gala system update apply needs an administrator (elevated, or SYSTEM)"],
                );
            }
            STATUS_INVALID_SIGNATURE => {
                Some("the kernel refused its manifest: not signed by the release key it trusts")
            }
            STATUS_REVISION_MISMATCH => {
                Some("the kernel refused it: below the rollback floor or not newer")
            }
            STATUS_INVALID_IMAGE_HASH => {
                Some("the kernel refused it: its kernel is not the one its manifest lists")
            }
            STATUS_INVALID_DEVICE_STATE => Some("another release is staged"),
            STATUS_NOT_SUPPORTED => Some("this kernel takes no updates (an unsigned build)"),
            _ => Some("the kernel refused it"),
        };
        if let Some(why) = why {
            return refused(&format!("release {n}: {why} (status {s:#010x}): nothing is staged"));
        }
        step(&format!(
            "release {n} staged: the kernel checked its manifest and kernel ({} bytes)",
            kernel.len()
        ));
    }
    // An installed disk whose boot files are in release directories: the
    // whole release goes beside the one that runs.
    if before.installed != 0
        && let Err(code) = install(&store, outcome, n)
    {
        return code;
    }
    let staged = status().unwrap_or(*before);
    // The kernel decides whether this boot hands over (and logs why not).
    // SAFETY: a plain call.
    let s = unsafe { GalaUpdate(UPDATE_APPLY, 0, 0, 0, 0) };
    if s == STATUS_NOT_SUPPORTED {
        let why = wait_text(staged.wait);
        let text = if staged.installed != 0 {
            format!(
                "release {n} is staged on the disk ({} files written and checked) and waits for \
                 a live handover: {why}; nothing is switched: a cold boot runs release {}, the \
                 installed one",
                staged.total, staged.boots_next
            )
        } else {
            let handover = if before.flags & HANDOVER_OFFERED == 0 { "no" } else { "this" };
            format!(
                "release {n} stays staged and waits for a live handover: {why} (this boot takes \
                 {handover} handover); a later boot runs the release that is installed"
            )
        };
        write_to(-12i32 as u32, format!("gala: update: {text}\r\n").as_bytes());
        step(&text);
        return EXIT_NOT_SUPPORTED;
    }
    if s == STATUS_INVALID_DEVICE_STATE {
        return failed(&format!(
            "release {n}: {} of its {} files are on the disk: not applied (run apply again)",
            staged.written, staged.total
        ));
    }
    if s != STATUS_SUCCESS {
        return failed(&format!("the handover to release {n} was not started (status {s:#010x})"));
    }
    step(&format!("the handover to release {n} is started"));
    let mut waited = 0;
    let after = loop {
        // SAFETY: a plain call.
        unsafe { Sleep(100) };
        waited += 100;
        match status() {
            Some(s) if s.generation != before.generation => break s,
            _ if waited >= HANDOVER_WAIT_MS => {
                return failed(&format!(
                    "no handover to release {n} in {} s: it stays staged",
                    HANDOVER_WAIT_MS / 1000
                ));
            }
            _ => {}
        }
    };
    step(&format!(
        "handed over: kernel generation {} (was {}), release {} runs",
        after.generation, before.generation, after.running
    ));
    if after.running != n || after.flags & BY_UPDATE == 0 {
        return failed(&format!(
            "the kernel that runs is release {} (generation {}), not release {n}: not committed",
            after.running, after.generation
        ));
    }
    // The self-check: the new kernel reaches the feed and agrees with it.
    match run.check() {
        Ok(o) if o.release.number == n => {}
        Ok(o) => {
            return failed(&format!(
                "after the handover the feed's latest is release {}, not {n}: not committed",
                o.release.number
            ));
        }
        Err(code) => return code,
    }
    commit(&after, n)
}

/// Gives every file of release `n` to the kernel to write beside the
/// release that runs (its list of other files first); those the kernel
/// keeps in no list are not an installed disk's.
fn install(
    store: &up::DiskStore<'_>,
    outcome: &up::tuf::update::Outcome,
    n: u64,
) -> Result<(), u32> {
    let mut paths: Vec<&str> = outcome.targets.keys().map(String::as_str).collect();
    paths.sort_by_key(|p| *p != OTHERS);
    if !paths.contains(&OTHERS) {
        return Err(refused(&format!(
            "release {n} has no {OTHERS} (the list of its files beyond the manifest): it cannot be \
             installed on this disk; nothing is staged"
        )));
    }
    let (mut written, mut skipped, mut bytes) = (0usize, 0usize, 0u64);
    for path in paths {
        let data = store.release_file(outcome, path).map_err(|e| refused(&e))?;
        // SAFETY: our buffers with their lengths.
        let s = unsafe {
            GalaUpdate(
                UPDATE_INSTALL,
                path.as_ptr() as u64,
                path.len() as u64,
                data.as_ptr() as u64,
                data.len() as u64,
            )
        };
        match s {
            STATUS_SUCCESS => {
                written += 1;
                bytes += data.len() as u64;
            }
            STATUS_OBJECT_NAME_NOT_FOUND => skipped += 1,
            STATUS_INVALID_IMAGE_HASH | STATUS_INVALID_SIGNATURE => {
                return Err(refused(&format!(
                    "release {n}: the kernel refused {path}: not the file the release's signed \
                     lists give (status {s:#010x}); the release is dropped, nothing is switched"
                )));
            }
            _ => {
                return Err(failed(&format!(
                    "release {n}: {path} was not written to the disk (status {s:#010x}); nothing \
                     is switched"
                )));
            }
        }
    }
    step(&format!(
        "release {n}: {written} files ({} KiB) written beside the release that runs and checked by \
         the kernel; {skipped} of the release's files are not an installed disk's",
        bytes / 1024
    ));
    Ok(())
}

fn commit(s: &Status, feed: u64) -> u32 {
    // SAFETY: a plain call.
    let st = unsafe { GalaUpdate(UPDATE_COMMIT, 0, 0, 0, 0) };
    if st == STATUS_PRIVILEGE_NOT_HELD {
        return super::fail(EXIT_NEEDS_ADMIN, &["committing a release needs an administrator"]);
    }
    if st != STATUS_SUCCESS {
        return failed(&format!("release {} was not committed (status {st:#010x})", s.running));
    }
    let after = status().unwrap_or(*s);
    step(&format!(
        "release {} checked and committed (the feed's is {feed}): the disk's rollback floor is {}, highest release {}{}",
        after.running,
        after.disk_floor,
        after.disk_highest,
        if after.installed == after.running {
            format!("; the loader is switched to it: a cold boot runs release {}", after.boots_next)
        } else {
            format!("; a cold boot runs release {}", after.boots_next)
        }
    ));
    0
}

fn show(k: &Status, disk: &mut Disk, store: &str) -> u32 {
    let by = if k.flags & BY_UPDATE != 0 { ", come by an update" } else { "" };
    out(&format!(
        "running: release {} (floor {}, key {:016x}){by}; boot files: release {}\r\n",
        k.running, k.floor, k.key, k.boot
    ));
    if k.staged != 0 {
        out(&format!(
            "staged: release {} (floor {}, kernel {} bytes)\r\n",
            k.staged, k.staged_floor, k.staged_kernel
        ));
    } else {
        out("staged: nothing\r\n");
    }
    if k.disk_highest != 0 {
        out(&format!(
            "disk: rollback floor {}, highest release seen {}\r\n",
            k.disk_floor, k.disk_highest
        ));
    } else {
        out("disk: none keeps a rollback floor\r\n");
    }
    match machine() {
        Ok(a) => out(&format!("machine: {a} (its files of a release are under {a}/)\r\n")),
        Err(e) => out(&format!("machine: {e}\r\n")),
    }
    if k.installed != 0 {
        out(&format!(
            "installed: release {} (the loader boots it from /gala/{})\r\n",
            k.installed, k.installed
        ));
    } else {
        out(&format!(
            "installed: release {} (the boot files; not in release directories)\r\n",
            k.boots_next
        ));
    }
    if k.on_disk != 0 {
        let waits = if k.staged == k.on_disk && k.wait != 0 {
            format!(", waits for a live handover: {}", wait_text(k.wait))
        } else if k.staged == k.on_disk && k.total != 0 {
            format!(", {} of its {} files written", k.written, k.total)
        } else {
            String::new()
        };
        out(&format!("staged on the disk: release {} (/gala/{}){waits}\r\n", k.on_disk, k.on_disk));
    } else {
        out("staged on the disk: nothing\r\n");
    }
    out(&format!("boots next: release {}\r\n", k.boots_next));
    let handover = if k.flags & HANDOVER_OFFERED != 0 { "taken" } else { "not taken (R9)" };
    out(&format!("kernel generation {}; handover requests {handover}\r\n", k.generation));
    let t = disk.read(&format!("{}\\targets.json", store.trim_end_matches('\\')));
    // The release the store's targets name (checked when it was kept).
    let custom = t.and_then(|b| up::tuf::json::parse(&b).ok()).and_then(|v| {
        let c = v.get("signed")?.get("custom")?;
        Some((c.get("release")?.as_int()?, c.get("floor")?.as_int()?))
    });
    match custom {
        Some((n, f)) => out(&format!("store: release {n} (floor {f}) trusted\r\n")),
        None => out("store: no release trusted yet\r\n"),
    }
    0
}
