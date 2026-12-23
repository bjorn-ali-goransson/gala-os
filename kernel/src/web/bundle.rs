//! The page's files (ROADMAP WA milestone 2; docs/GALA_WEB.md "The
//! bundle"): the programs `run=` names and the DLLs and data they load,
//! which a kernel gets as boot modules and gala-um as `--module=`. xtask
//! makes the bundle from the same module resolution gala-um's runs use
//! (`wasm::bundle`); the page hands it over through `gala_bundle_size`
//! and `gala_bundle_read`. Then `run=` runs the programs as the kernel's
//! boot does, and the page learns the last one's exit status
//! (`gala_run_done`).
//!
//! The format, little-endian: a `u32` count of files, then per file a
//! `u32` length and the bytes of its directory on C: (`Windows/System32`,
//! empty for C:\), of its name, and of its contents; then a `u32` count
//! of hard links, per link its directory and name as a file's and the
//! `u32` index of the file it is another name of. The links are an
//! install's: busybox-w32's applets in `C:\Program Files\BusyBox`, each
//! `<applet>.exe` a name of busybox.exe, as `busybox --install` makes
//! them (busybox-w32 runs the applet its own file name names), at no
//! cost in bytes. A file in directory `registry` is no file on C: but
//! registry keys (`nt::registry::load_more`'s format), as the kernel's
//! `registry` boot modules and gala-um's `--module=registry/<file>`:
//! the install's Path. A file in directory `start` is no file either but
//! a program to start once the files are in: its name is the program's
//! (found as `start=` finds one), its contents the program's arguments,
//! as a shortcut's target and arguments (an installer that runs what it
//! installed: a package's Nginx with the page's configuration).
//!
//! A package (docs/GALA_WEB.md "Packages") is a bundle of the same format
//! that the page fetches when the visitor asks for it, checks against its
//! manifest and hands over while gala runs (the web block's package
//! words, `install_package`): its files are added beside the boot's and
//! its `start` programs started.
//!
//! A Linux program (`lxrun=`) is a file like any other, in the directory
//! its Linux path names (`/lx/hello_test`: `lx`, `hello_test`), with the
//! libraries its loader opens where the shared tree finds them
//! (`lib/x86_64-linux-gnu`); `run_linux` starts it as the kernel's
//! `lxrun=` does (`lx::exec::spawn`).

use alloc::string::String;
use alloc::vec::Vec;

use super::{js, threads};

/// The bundle's files (`load`) and those of the packages installed since
/// (`install_package`), for `run=` and `start=` to find their programs in.
static FILES: std::sync::Mutex<Vec<File<'static>>> = std::sync::Mutex::new(Vec::new());

/// The boot bundle's `start` entries, started where `start=`'s are
/// (`start_bundled`).
static BOOT_STARTS: std::sync::Mutex<Vec<File<'static>>> = std::sync::Mutex::new(Vec::new());

/// The packages installed (their names), each once.
static INSTALLED: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

/// The files a page's job looks its programs up in.
fn files() -> std::sync::MutexGuard<'static, Vec<File<'static>>> {
    FILES.lock().unwrap_or_else(|e| e.into_inner())
}

/// One file of the bundle.
#[derive(Clone, Copy)]
struct File<'a> {
    directory: &'a str,
    name: &'a str,
    data: &'a [u8],
}

/// One hard link of the bundle: `directory\name` another name of file
/// `file` (an index in the files).
struct Link<'a> {
    directory: &'a str,
    name: &'a str,
    file: usize,
}

/// A bundle's files and hard links.
struct Parsed<'a> {
    files: Vec<File<'a>>,
    links: Vec<Link<'a>>,
}

/// A cursor over the bundle's bytes.
struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let s = self.bytes.get(self.at..self.at.checked_add(n)?)?;
        self.at += n;
        Some(s)
    }
    fn word(&mut self) -> Option<usize> {
        let w = self.take(4)?;
        usize::try_from(u32::from_le_bytes([w[0], w[1], w[2], w[3]])).ok()
    }
    /// A length and that many bytes.
    fn field(&mut self) -> Option<&'a [u8]> {
        let n = self.word()?;
        self.take(n)
    }
}

/// Reads the bundle's files and links out of `bytes`; None if it is
/// malformed (a link to no file among them included).
fn parse(bytes: &[u8]) -> Option<Parsed<'_>> {
    let mut r = Reader { bytes, at: 0 };
    let count = r.word()?;
    let mut files = Vec::new();
    files.try_reserve(count).ok()?;
    for _ in 0..count {
        let directory = core::str::from_utf8(r.field()?).ok()?;
        let name = core::str::from_utf8(r.field()?).ok()?;
        let data = r.field()?;
        files.push(File { directory, name, data });
    }
    let count = r.word()?;
    let mut links = Vec::new();
    links.try_reserve(count).ok()?;
    for _ in 0..count {
        let directory = core::str::from_utf8(r.field()?).ok()?;
        let name = core::str::from_utf8(r.field()?).ok()?;
        let file = r.word().filter(|&i| i < files.len())?;
        links.push(Link { directory, name, file });
    }
    (r.at == bytes.len()).then_some(Parsed { files, links })
}

/// Adds the page's files to C: (`nt::file::add_boot_file`, as boot
/// modules). Logs what it added; nothing when the page gave no bundle.
pub fn load() {
    let Some(bytes) = js::bundle() else { return };
    // The files' contents are the bundle's, for good (as boot modules).
    let bytes: &'static [u8] = bytes.leak();
    let Some(parsed) = parse(bytes) else {
        crate::error!("web: bundle: {} bytes that are not a bundle; no files added", bytes.len());
        crate::nt::ledger::record("web", "a malformed bundle", bytes.len() as u64);
        return;
    };
    let added = add("web: bundle", bytes.len(), &parsed);
    *BOOT_STARTS.lock().unwrap_or_else(|e| e.into_inner()) = added.starts;
}

/// What `add` did: how many files and links were added of how many, and
/// the bundle's `start` entries (not started yet).
struct Added {
    files: usize,
    of: usize,
    links: usize,
    links_of: usize,
    starts: Vec<File<'static>>,
}

/// Adds a bundle's files to C: (registry keys loaded, `start` entries
/// kept for the caller), its links, and its files to FILES; logs `<what>:
/// N of M files added (K KiB)` and each one not added, and why.
fn add(what: &str, len: usize, parsed: &Parsed<'static>) -> Added {
    let mut added = 0;
    let mut starts = Vec::new();
    let mut of = 0;
    for f in &parsed.files {
        if f.directory == START {
            if starts.try_reserve(1).is_ok() {
                starts.push(*f);
            } else {
                crate::warn!("{what}: no memory to keep start entry {}", f.name);
            }
            continue;
        }
        of += 1;
        if f.directory == REGISTRY {
            // Registry keys, not a file (as the kernel's `registry` boot
            // modules): loaded before any program starts.
            let loaded = core::str::from_utf8(f.data)
                .map_err(|_| crate::nt::status::NtStatus::INVALID_PARAMETER)
                .and_then(|text| {
                    crate::nt::registry::load_more(text, crate::nt::platform::system_time())
                });
            match loaded {
                Ok(()) => {
                    added += 1;
                    crate::info!("{what}: registry keys of {} loaded", f.name);
                }
                Err(e) => crate::warn!("{what}: registry keys of {}: not loaded ({e:?})", f.name),
            }
            continue;
        }
        match crate::nt::file::add_boot_file(f.directory, f.name, f.data, false) {
            Ok(()) => added += 1,
            Err(e) => crate::warn!("{what}: {}/{}: not added ({e:?})", f.directory, f.name),
        }
    }
    crate::info!("{what}: {added} of {of} files added ({} KiB)", len / 1024);
    let links = add_links(what, &parsed.files, &parsed.links);
    let mut all = files();
    if all.try_reserve(parsed.files.len()).is_ok() {
        all.extend(parsed.files.iter().filter(|f| f.directory != START).copied());
    } else {
        crate::warn!("{what}: no memory to list its files for start= and run=");
    }
    Added { files: added, of, links, links_of: parsed.links.len(), starts }
}

/// The boot bundle's `start` entries, started as `start=`'s are, before
/// them (the boot calls it where it handles `start=`).
pub fn start_bundled() {
    let starts = core::mem::take(&mut *BOOT_STARTS.lock().unwrap_or_else(|e| e.into_inner()));
    for f in &starts {
        start_entry("start", f);
    }
}

/// Starts a bundle's `start` entry `f` (its name the program, its contents
/// the arguments), logging `start: <name> (pid N, as the boot user)`;
/// whether it started.
fn start_entry(what: &str, f: &File<'static>) -> bool {
    let Ok(args) = core::str::from_utf8(f.data) else {
        crate::error!("{what}: {}: its arguments are not UTF-8; not started", f.name);
        return false;
    };
    match spawn(what, f.name, args) {
        Some(p) => {
            crate::info!("start: {} (pid {}, as the boot user)", p.name, p.id);
            true
        }
        None => false,
    }
}

/// The kernel's answers to a package (the block's `package_result`, as
/// i32; gala.mjs `PACKAGE_FAILURES`).
#[derive(Clone, Copy, Debug)]
enum Failure {
    /// Not a bundle.
    Malformed = -1,
    NoMemory = -2,
    /// A package of that name was installed already.
    Installed = -3,
    /// Not every file was added (a name C: has already).
    Incomplete = -4,
    /// Its program did not start.
    NotStarted = -5,
    /// The page did not write it within PACKAGE_WAIT_MS.
    TimedOut = -6,
    /// A name or size no package has.
    BadRequest = -7,
}

/// The largest package the kernel takes.
const PACKAGE_MAX: usize = 256 << 20;
/// How long the kernel waits for the page to write a package it made room
/// for (the page copies it at once).
const PACKAGE_WAIT_MS: u64 = 30_000;

/// The control request PACKAGE (`block::control_thread`): the page has a
/// package (fetched, checked against its manifest: wasm/js/package.mjs)
/// and its name's and its lengths in the block. Makes room for both,
/// waits for the page to write them, installs the package (`install`)
/// and answers in `package_result`. Logs what it did, and why not.
pub fn install_package() {
    use core::sync::atomic::Ordering;
    let b = &super::block::BLOCK;
    if b.package.load(Ordering::Acquire) != super::block::PACKAGE_ASKED {
        crate::warn!(
            "web: package: the page asked for an install without a package (state {})",
            b.package.load(Ordering::Relaxed)
        );
        return;
    }
    let answer = |result: Result<(), Failure>| {
        let code = match result {
            Ok(()) => 0,
            Err(f) => f as i32,
        };
        b.package_result.store(code as u32, Ordering::Relaxed);
        b.package.store(super::block::PACKAGE_DONE, Ordering::Release);
        js::notify(&b.package);
    };
    let len = b.package_len.load(Ordering::Relaxed) as usize;
    let name_len = b.package_name_len.load(Ordering::Relaxed) as usize;
    if len == 0 || len > PACKAGE_MAX || name_len == 0 || name_len > 64 {
        crate::error!(
            "web: package: refused: a package of {len} bytes named in {name_len} (at most {} MiB, \
             a name of 1 to 64)",
            PACKAGE_MAX >> 20
        );
        crate::nt::ledger::record("web", "a package of a size refused", len as u64);
        return answer(Err(Failure::BadRequest));
    }
    let mut room: Vec<u8> = Vec::new();
    if room.try_reserve_exact(name_len + len).is_err() {
        crate::error!("web: package: no memory for its {len} bytes; not installed");
        crate::nt::ledger::record("web", "no memory for a package", len as u64);
        return answer(Err(Failure::NoMemory));
    }
    room.resize(name_len + len, 0);
    b.package_at.store(room.as_ptr() as usize as u32, Ordering::Relaxed);
    b.package.store(super::block::PACKAGE_ROOM, Ordering::Release);
    js::notify(&b.package);
    // The page writes at once; once it began (WRITING), it is waited for.
    let began = js::now_ns();
    loop {
        let state = b.package.load(Ordering::Acquire);
        if state == super::block::PACKAGE_WRITTEN {
            break;
        }
        let waited = ((js::now_ns() - began) / 1e6) as u64;
        if state == super::block::PACKAGE_ROOM && waited >= PACKAGE_WAIT_MS {
            if b.package
                .compare_exchange(
                    super::block::PACKAGE_ROOM,
                    super::block::PACKAGE_DONE,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_ok()
            {
                crate::error!(
                    "web: package: the page did not write its {len} bytes within {} s; not installed",
                    PACKAGE_WAIT_MS / 1000
                );
                b.package_result.store(Failure::TimedOut as i32 as u32, Ordering::Relaxed);
                js::notify(&b.package);
                return;
            }
            continue;
        }
        let timeout = if state == super::block::PACKAGE_ROOM {
            Some(PACKAGE_WAIT_MS - waited)
        } else {
            Some(100)
        };
        js::wait(&b.package, state, timeout);
    }
    let name = match core::str::from_utf8(&room[..name_len]) {
        Ok(n) if n.bytes().all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c)) => {
            String::from(n)
        }
        _ => {
            crate::error!("web: package: refused: its name is not letters, digits, '.', '_', '-'");
            return answer(Err(Failure::BadRequest));
        }
    };
    room.drain(..name_len);
    answer(install(&name, room));
}

/// Installs package `name` (its bytes, a bundle): its files added to C:,
/// its `start` programs started; once a package name. Logs `web: package
/// <name>: ...` lines: its files (`add`), each program started, the
/// install's summary, or why it was not installed.
fn install(name: &str, bytes: Vec<u8>) -> Result<(), Failure> {
    let what = alloc::format!("web: package {name}");
    let len = bytes.len();
    let refuse = |why: &str, failure: Failure| {
        crate::error!("{what}: not installed: {why}");
        crate::nt::ledger::record("web", "a package not installed", len as u64);
        Err(failure)
    };
    let mut installed = INSTALLED.lock().unwrap_or_else(|e| e.into_inner());
    if installed.iter().any(|n| n == name) {
        return refuse("a package of that name is installed already", Failure::Installed);
    }
    if installed.try_reserve(1).is_err() {
        return refuse("no memory to note it", Failure::NoMemory);
    }
    if parse(&bytes).is_none() {
        return refuse(&alloc::format!("its {len} bytes are not a bundle"), Failure::Malformed);
    }
    // Its files' contents are the package's, for good (as the bundle's).
    let bytes: &'static [u8] = bytes.leak();
    let Some(parsed) = parse(bytes) else {
        return refuse("its bytes are not a bundle", Failure::Malformed);
    };
    crate::info!(
        "{what}: {len} bytes from the page: {} files, {} hard links",
        parsed.files.len(),
        parsed.links.len()
    );
    let added = add(&what, len, &parsed);
    // Its files are on C: now (some, at least): never installed twice.
    installed.push(String::from(name));
    drop(installed);
    if added.files < added.of || added.links < added.links_of {
        return refuse(
            &alloc::format!(
                "{} of {} files and {} of {} hard links added (the lines above say why); \
                 nothing started",
                added.files,
                added.of,
                added.links,
                added.links_of
            ),
            Failure::Incomplete,
        );
    }
    let mut started = 0;
    for f in &added.starts {
        if start_entry(&what, f) {
            started += 1;
        }
    }
    if started < added.starts.len() {
        return refuse(
            &alloc::format!("{started} of its {} programs started", added.starts.len()),
            Failure::NotStarted,
        );
    }
    crate::info!(
        "{what}: installed ({} files, {} hard links, {} KiB; {started} program{} started)",
        added.files,
        added.links,
        len / 1024,
        if started == 1 { "" } else { "s" }
    );
    Ok(())
}

/// A bundle's directory (`a/b`; empty: `gala`, `add_boot_file`'s) as
/// Windows writes it (`a\\b`).
struct Win<'a>(&'a str);

impl core::fmt::Display for Win<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let dir = if self.0.is_empty() { "gala" } else { self.0 };
        for (i, part) in dir.split('/').enumerate() {
            if i > 0 {
                f.write_str("\\")?;
            }
            f.write_str(part)?;
        }
        Ok(())
    }
}

/// The directory of a bundle's registry keys (`load`).
const REGISTRY: &str = "registry";

/// The directory of a bundle's programs to start (`add`, `start_entry`).
const START: &str = "start";

/// Adds the bundle's hard links (`nt::file::add_boot_link`) and logs, per
/// file and directory, how many were added and where (`web: bundle: 180
/// of 180 hard links to C:\Program Files\BusyBox\busybox.exe in
/// C:\Program Files\BusyBox`), and each one that was not and why; how
/// many were added.
fn add_links(what: &str, files: &[File<'_>], links: &[Link<'_>]) -> usize {
    let mut total = 0;
    let mut i = 0;
    while i < links.len() {
        // A run of links to one file in one directory: one line.
        let (file, directory) = (links[i].file, links[i].directory);
        let run =
            links[i..].iter().take_while(|l| l.file == file && l.directory == directory).count();
        let target = &files[file];
        let mut added = 0;
        for l in &links[i..i + run] {
            match crate::nt::file::add_boot_link(l.directory, l.name, target.directory, target.name)
            {
                Ok(()) => added += 1,
                Err(e) => crate::warn!(
                    "{what}: link {}/{} to {}/{}: not added ({e:?})",
                    l.directory,
                    l.name,
                    target.directory,
                    target.name
                ),
            }
        }
        crate::info!(
            "{what}: {added} of {run} hard links to C:\\{}\\{} in C:\\{}",
            Win(target.directory),
            target.name,
            Win(directory)
        );
        total += added;
        i += run;
    }
    total
}

/// What `run=` or `lxrun=` runs (one per page).
struct Job {
    /// `lxrun=`'s Linux programs rather than `run=`'s Windows ones.
    linux: bool,
    /// The programs, comma-separated: `run=`'s names on C:\, `lxrun=`'s
    /// Linux paths.
    programs: &'static str,
    /// Their arguments, comma-separated, percent-encoded: `args=`'s
    /// command lines, `lxargs=`'s argv lists (shell words).
    args: &'static str,
    /// `lxenv=`: the Linux programs' environment (shell words).
    env: &'static str,
}

/// The page's job, for the thread that runs it to read (one per page).
static JOB: std::sync::OnceLock<Job> = std::sync::OnceLock::new();

/// The last program the job ran and its status (`u32::MAX`: none),
/// while it runs (status None) and after: what the end-of-run report
/// names (`report_ran`).
static LAST: std::sync::Mutex<Option<(String, Option<u32>)>> = std::sync::Mutex::new(None);

/// `run=`: the programs `names` (comma-separated, on C:\) one after
/// another with their `args` (comma-separated, percent-encoded), on a
/// thread of their own; then the page gets the last one's status.
pub fn run(names: &str, args: &str) {
    start(Job { linux: false, programs: leak(names), args: leak(args), env: "" });
}

/// `lxrun=`: the Linux programs `paths` (comma-separated, as the shared
/// tree names them: `/lx/hello_test` is C:\lx\hello_test, from the
/// bundle) one after another, each with its argv from `lxargs`
/// (comma-separated, percent-encoded shell words, argv[0] first; none:
/// the path alone) and all with the environment `lxenv` (the same
/// encoding), as the kernel's `lxrun=` and gala-um's `run_linux`; then
/// the page gets the last one's status (its exit code, or the status
/// of the signal that killed it).
pub fn run_linux(paths: &str, lxargs: &str, lxenv: &str) {
    start(Job { linux: true, programs: leak(paths), args: leak(lxargs), env: leak(lxenv) });
}

fn leak(text: &str) -> &'static str {
    String::from(text).leak()
}

/// Runs `job` on a thread of its own.
fn start(job: Job) {
    let what = if job.linux { "lxrun=" } else { "run=" };
    let programs = job.programs;
    if JOB.set(job).is_err() {
        crate::warn!("web: {what}{programs} ignored: the page runs one run= or lxrun=");
        return;
    }
    fn run_thread(_: usize) {
        let Some(job) = JOB.get() else { return };
        let mut status = 0;
        let mut args = job.args.split(',');
        for program in job.programs.split(',').filter(|n| !n.is_empty()) {
            let encoded = args.next().unwrap_or("");
            *LAST.lock().unwrap_or_else(|e| e.into_inner()) = Some((String::from(program), None));
            status = if job.linux {
                run_linux_one(program, encoded, job.env)
            } else {
                let mut decoded = Vec::new();
                let _ = crate::cmdline::percent_decode(encoded, &mut decoded);
                run_one(program, &String::from_utf8_lossy(&decoded))
            };
            *LAST.lock().unwrap_or_else(|e| e.into_inner()) =
                Some((String::from(program), Some(status)));
        }
        // The end-of-run report: the program, how promptly the page
        // started its threads, and how they shared gala's processors.
        report_ran();
        crate::info!("web: {}", threads::STARTS);
        crate::info!("web: {}", super::cpus::report());
        crate::info!("web: {}", super::cpus::workers_report());
        js::run_done(status);
    }
    if let Err(e) = threads::spawn("run", run_thread, 0, || {}) {
        crate::error!("web: {what}: no thread for {programs} ({e:?})");
        js::run_done(u32::MAX);
    }
}

/// The end-of-run report's line of the page's job (`web: end of run:
/// the page's program: ...`): `run=`'s or `lxrun=`'s last program and how
/// it ended (or that it still runs); nothing without a job.
pub fn report_ran() {
    let last = LAST.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let Some((program, status)) = last else { return };
    let what = if JOB.get().is_some_and(|j| j.linux) { "Linux program" } else { "program" };
    match status {
        Some(u32::MAX) => crate::info!(
            "web: end of run: the page's {what} {program} did not start or left no status"
        ),
        Some(s) => {
            crate::info!("web: end of run: the page's {what} {program} ended with status {s:#010x}")
        }
        None => crate::info!("web: end of run: the page's {what} {program} still runs"),
    }
}

/// The bundle's file at the Linux path `path` (`/lx/hello_test`:
/// directory `lx`, name `hello_test`), if the page carries it.
fn linux_file(path: &str) -> Option<File<'static>> {
    let (directory, name) = path.trim_start_matches('/').rsplit_once('/').unwrap_or(("", path));
    files().iter().copied().find(|f| {
        f.name == name
            && f.directory
                .split(['/', '\\'])
                .filter(|p| !p.is_empty())
                .eq(directory.split('/').filter(|p| !p.is_empty()))
    })
}

/// The words of `encoded` (percent-encoded shell words, as the kernel's
/// `lxargs=` and `lxenv=`), or why not.
fn words(encoded: &str) -> Result<Vec<Vec<u8>>, String> {
    let mut text = Vec::new();
    crate::cmdline::percent_decode(encoded, &mut text)
        .map_err(|_| String::from("out of memory"))?;
    let mut words = Vec::new();
    crate::cmdline::shell_words(&text, &mut words)
        .map_err(|e| alloc::format!("{encoded:?} is not a list of words: {e:?}"))?;
    Ok(words)
}

/// Runs the Linux program at `path` (from the bundle, in C:) with the argv
/// `lxargs` and the environment `lxenv` and waits for it: its exit
/// status (`u32::MAX` if it did not start), with the lines the kernel's
/// `lxrun=` and gala-um's `run_linux` log: `run: begin <path>`, `run:
/// <path> is pid <n>`, its `lx: pid <n> stdout:` lines, `run: <name>
/// finished with status`, the interpreter's report, `run: end <path>`;
/// one it cannot start says why (`run: cannot start <path>: <why>`).
fn run_linux_one(path: &str, lxargs: &str, lxenv: &str) -> u32 {
    crate::info!("run: begin {path}");
    let status = linux_one(path, lxargs, lxenv).unwrap_or_else(|why| {
        crate::error!("run: cannot start {path}: {why}");
        u32::MAX
    });
    crate::nt::ledger::dump();
    crate::info!("run: end {path}");
    status
}

fn linux_one(path: &str, lxargs: &str, lxenv: &str) -> Result<u32, String> {
    if linux_file(path).is_none() {
        let carried = files().len();
        return Err(alloc::format!(
            "not in the bundle ({carried} files; a Linux program's path is its directory on C: \
             and its name)"
        ));
    }
    let argv = words(lxargs).map_err(|e| alloc::format!("lxargs: {e}"))?;
    let envp = words(lxenv).map_err(|e| alloc::format!("lxenv: {e}"))?;
    // The /tmp Linux programs expect (1777), as the kernel's `lxrun=`.
    if let Err(e) = crate::nt::file::with_fs(crate::lx::file::tmp_dir) {
        crate::warn!("lxrun: no /tmp: {e:?}");
    }
    let mut args: Vec<&[u8]> = argv.iter().map(Vec::as_slice).collect();
    if args.is_empty() {
        args.push(path.as_bytes());
    }
    let env: Vec<&[u8]> = envp.iter().map(Vec::as_slice).collect();
    // `lx::exec` logs `lx: exec <path> failed: <why>` too.
    let process = crate::lx::exec::spawn(path, &args, &env).map_err(|e| alloc::format!("{e}"))?;
    // Which process the run is (the transcript check needs it, xtask
    // lx_expect), as the kernel's `lxrun=` says it.
    crate::info!("run: {path} is pid {}", process.id);
    let body = crate::nt::object::ObjectBody::Process(process.clone());
    let object = crate::nt::object::KObject::new(body)
        .map_err(|_| String::from("out of memory waiting for it"))?;
    crate::nt::wait::wait_for(
        core::slice::from_ref(&object),
        false,
        crate::nt::wait::Timeout::Infinite,
    );
    let status = process.exit_status();
    match status {
        Some(s) => crate::info!("run: {} finished with status {:#010x}", process.name, s.0),
        None => crate::warn!("run: {} ended without an exit status", process.name),
    }
    crate::arch::x64_interp::report(process.name);
    Ok(status.map_or(u32::MAX, |s| s.0))
}

/// The bundle's program `name`: the file of that name on C:\, else in the
/// first directory that has one (`C:\nginx\nginx.exe`), as the kernel's
/// boot finds a boot module by its name.
fn program(name: &str) -> Option<File<'static>> {
    let files = files();
    let named = |f: &&File| f.name.eq_ignore_ascii_case(name);
    files
        .iter()
        .filter(named)
        .find(|f| f.directory.is_empty())
        .or_else(|| files.iter().find(named))
        .copied()
}

/// Starts the program `name` from the bundle with `args`, not waiting
/// for it: its process, or None (logged).
fn spawn(
    what: &str,
    name: &str,
    args: &str,
) -> Option<crate::mm::heap::KArc<crate::nt::process::Process>> {
    let name: &'static str = String::from(name).leak();
    let Some(file) = program(name) else {
        let carried = files().len();
        crate::error!("{what}: {name}: not in the bundle ({carried} files)");
        return None;
    };
    match crate::nt::process::spawn_from_pe(
        name,
        file.directory,
        file.data,
        args,
        None,
        None,
        false,
    ) {
        Ok((process, _main_thread)) => Some(process),
        Err(e) => {
            crate::error!("{what}: starting {name}: {e:?}");
            None
        }
    }
}

/// `start=a.exe,b.exe` (with `start_args=`, comma-separated,
/// percent-encoded): programs started before `run=`'s and not waited
/// for, as the kernel's boot starts them (a server the `run=` programs
/// talk to: Nginx). Each logs `start: <name> (pid N, as the boot user)`.
pub fn start_programs(names: &str, args: &str) {
    let mut args = args.split(',');
    for name in names.split(',').filter(|n| !n.is_empty()) {
        let mut decoded = Vec::new();
        if crate::cmdline::percent_decode(args.next().unwrap_or(""), &mut decoded).is_err() {
            crate::error!("start: out of memory for {name}'s arguments");
            continue;
        }
        if let Some(p) = spawn("start", name, &String::from_utf8_lossy(&decoded)) {
            crate::info!("start: {} (pid {}, as the boot user)", p.name, p.id);
        }
    }
}

/// Runs the program `name` from the bundle (`program`) and waits for it:
/// its exit status (`u32::MAX` if it did not start or left none), with
/// the lines the kernel's `run=` and gala-um log.
fn run_one(name: &str, args: &str) -> u32 {
    let Some(process) = spawn("run", name, args) else { return u32::MAX };
    let name = process.name;
    let body = crate::nt::object::ObjectBody::Process(process.clone());
    let Ok(object) = crate::nt::object::KObject::new(body) else {
        crate::error!("run: out of memory waiting for {name}");
        return u32::MAX;
    };
    crate::nt::wait::wait_for(
        core::slice::from_ref(&object),
        false,
        crate::nt::wait::Timeout::Infinite,
    );
    let status = process.exit_status();
    match status {
        Some(s) => crate::info!("run: {} finished with status {:#010x}", process.name, s.0),
        None => crate::warn!("run: {} ended without an exit status", process.name),
    }
    crate::arch::x64_interp::report(process.name);
    crate::nt::ledger::dump();
    status.map_or(u32::MAX, |s| s.0)
}
