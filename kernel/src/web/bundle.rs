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
//! the install's Path.
//!
//! A Linux program (`lxrun=`) is a file like any other, in the directory
//! its Linux path names (`/lx/hello_test`: `lx`, `hello_test`), with the
//! libraries its loader opens where the shared tree finds them
//! (`lib/x86_64-linux-gnu`); `run_linux` starts it as the kernel's
//! `lxrun=` does (`lx::exec::spawn`).

use alloc::string::String;
use alloc::vec::Vec;

use super::{js, threads};

/// The bundle's files (`load`), for `run=` to find its programs in.
static FILES: std::sync::OnceLock<Vec<File<'static>>> = std::sync::OnceLock::new();

/// One file of the bundle.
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
    let Some(Parsed { files, links }) = parse(bytes) else {
        crate::error!("web: bundle: {} bytes that are not a bundle; no files added", bytes.len());
        crate::nt::ledger::record("web", "a malformed bundle", bytes.len() as u64);
        return;
    };
    let mut added = 0;
    for f in &files {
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
                    crate::info!("web: bundle: registry keys of {} loaded", f.name);
                }
                Err(e) => {
                    crate::warn!("web: bundle: registry keys of {}: not loaded ({e:?})", f.name)
                }
            }
            continue;
        }
        match crate::nt::file::add_boot_file(f.directory, f.name, f.data, false) {
            Ok(()) => added += 1,
            Err(e) => crate::warn!("web: bundle: {}/{}: not added ({e:?})", f.directory, f.name),
        }
    }
    crate::info!(
        "web: bundle: {added} of {} files added ({} KiB)",
        files.len(),
        bytes.len() / 1024
    );
    add_links(&files, &links);
    let _ = FILES.set(files);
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

/// Adds the bundle's hard links (`nt::file::add_boot_link`) and logs, per
/// file and directory, how many were added and where (`web: bundle: 180
/// of 180 hard links to C:\Program Files\BusyBox\busybox.exe in
/// C:\Program Files\BusyBox`), and each one that was not and why.
fn add_links(files: &[File<'_>], links: &[Link<'_>]) {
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
                    "web: bundle: link {}/{} to {}/{}: not added ({e:?})",
                    l.directory,
                    l.name,
                    target.directory,
                    target.name
                ),
            }
        }
        crate::info!(
            "web: bundle: {added} of {run} hard links to C:\\{}\\{} in C:\\{}",
            Win(target.directory),
            target.name,
            Win(directory)
        );
        i += run;
    }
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
fn linux_file(path: &str) -> Option<&'static File<'static>> {
    let (directory, name) = path.trim_start_matches('/').rsplit_once('/').unwrap_or(("", path));
    FILES.get()?.iter().find(|f| {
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
        let carried = FILES.get().map_or(0, Vec::len);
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
fn program(name: &str) -> Option<&'static File<'static>> {
    let files = FILES.get()?;
    let named = |f: &&File| f.name.eq_ignore_ascii_case(name);
    files.iter().filter(named).find(|f| f.directory.is_empty()).or_else(|| files.iter().find(named))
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
        let carried = FILES.get().map_or(0, Vec::len);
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
