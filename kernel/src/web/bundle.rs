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
//! empty for C:\), of its name, and of its contents.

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

/// Reads the bundle's files out of `bytes`; None if it is malformed.
fn parse(bytes: &[u8]) -> Option<Vec<File<'_>>> {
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
    (r.at == bytes.len()).then_some(files)
}

/// Adds the page's files to C: (`nt::file::add_boot_file`, as boot
/// modules). Logs what it added; nothing when the page gave no bundle.
pub fn load() {
    let Some(bytes) = js::bundle() else { return };
    // The files' contents are the bundle's, for good (as boot modules).
    let bytes: &'static [u8] = bytes.leak();
    let Some(files) = parse(bytes) else {
        crate::error!("web: bundle: {} bytes that are not a bundle; no files added", bytes.len());
        crate::nt::ledger::record("web", "a malformed bundle", bytes.len() as u64);
        return;
    };
    let mut added = 0;
    for f in &files {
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
    let _ = FILES.set(files);
}

/// `run=`: the programs `names` (comma-separated, on C:\) one after
/// another with their `args` (comma-separated, percent-encoded), on a
/// thread of their own; then the page gets the last one's status.
pub fn run(names: &str, args: &str) {
    let job: &'static str = String::from(names).leak();
    let args: &'static str = String::from(args).leak();
    // The pair lives in a static for the thread to read (one `run=`).
    static JOB: std::sync::OnceLock<(&str, &str)> = std::sync::OnceLock::new();
    if JOB.set((job, args)).is_err() {
        crate::warn!("web: run: a second run= ignored");
        return;
    }
    fn run_thread(_: usize) {
        let Some(&(names, args)) = JOB.get() else { return };
        let mut status = 0;
        let mut args = args.split(',');
        for name in names.split(',').filter(|n| !n.is_empty()) {
            let mut decoded = Vec::new();
            let _ = crate::cmdline::percent_decode(args.next().unwrap_or(""), &mut decoded);
            status = run_one(name, &String::from_utf8_lossy(&decoded));
        }
        // How promptly the page started the programs' threads, and how
        // they shared gala's processors.
        crate::info!("web: {}", threads::STARTS);
        crate::info!("web: {}", super::cpus::report());
        crate::info!("web: {}", super::cpus::workers_report());
        js::run_done(status);
    }
    if let Err(e) = threads::spawn("run", run_thread, 0, || {}) {
        crate::error!("web: run: no thread for {names} ({e:?})");
        js::run_done(u32::MAX);
    }
}

/// Runs the program `name` from C:\ and waits for it: its exit status
/// (`u32::MAX` if it did not start or left none), with the lines the
/// kernel's `run=` and gala-um log.
fn run_one(name: &str, args: &str) -> u32 {
    let name: &'static str = String::from(name).leak();
    let program = FILES.get().and_then(|f| {
        f.iter().find(|f| f.directory.is_empty() && f.name.eq_ignore_ascii_case(name))
    });
    let Some(data) = program.map(|f| f.data) else {
        crate::error!("run: {name}: not in the bundle");
        return u32::MAX;
    };
    let process = match crate::nt::process::spawn_from_pe(name, "", data, args, None, None, false) {
        Ok((process, _main_thread)) => process,
        Err(e) => {
            crate::error!("run: starting {name}: {e:?}");
            return u32::MAX;
        }
    };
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
