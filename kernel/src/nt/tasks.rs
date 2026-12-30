//! The task manager's data (ROADMAP TM step 1; ARCHITECTURE "The task
//! manager"): one query that lists every process of both personalities,
//! Windows and Linux (a WSL distribution's and the Linux personality's
//! own), and one for the machine's load, both through GalaTasks
//! (0x7fe8), gala's own call; and the Linux side of "End task" (a signal
//! for a Linux process, the end of a whole distribution).
//!
//! Windows programs see Linux processes nowhere else:
//! NtQuerySystemInformation's SystemProcessInformation keeps Windows'
//! contents (NT processes only), and `/proc` inside LX shows its own as
//! Linux does. gala's `taskmgr.exe` and `gala ps` read this one.
//!
//! **Processes** (op 0): a header (`HEADER` bytes: version, count, the
//! record size, processors, the monotonic time in ns), then a record of
//! `RECORD` bytes per running process, then the texts they point at
//! (UTF-8, offsets from the buffer's start). A record:
//!
//! | Offset | Field |
//! |---|---|
//! | 0 | pid (u64) |
//! | 8 | parent pid (u64; 0 for one the kernel started) |
//! | 16 | start time (NT time, u64) |
//! | 24 | CPU time in ns (u64: its threads', ended and live) |
//! | 32 | working set in bytes (u64: committed pages stay resident) |
//! | 40 | commit charge in bytes (u64) |
//! | 48 | HWND of its first taskbar window (u64; 0: none) |
//! | 56 | threads (u32) |
//! | 60 | handles (NT) or open fds (Linux) (u32) |
//! | 64 | session (u32) |
//! | 68 | flags (u32: `FLAG_*`) |
//! | 72 | Linux uid of its token (u32) |
//! | 76 | reserved (u32) |
//! | 80 | image name (offset u32, length u32): an NT process's file name, a Linux one's `comm` |
//! | 88 | command line |
//! | 96 | user (the token's account name; a SID string when it has none) |
//! | 104 | WSL distribution (empty: not a distribution's) |
//! | 112 | its taskbar window's title |
//! | 120 | reserved (u64) |
//!
//! **Performance** (op 1): `PERF_HEADER` bytes (version, processors, the
//! monotonic time, physical memory and what is in use, the commit
//! charge, disk bytes read and written, network bytes received and sent,
//! whether a disk and a network card exist, the process, thread and
//! handle counts, and at offset `PERF_BUILD` the kernel's build as the
//! boot banner names it, `BUILD_BYTES` of UTF-8 padded with NULs: what
//! the task manager's Copy text says a pasted view came from), then per
//! processor its busy and idle ns (two u64).
//!
//! **Threads** (op 4, ROADMAP TM step 3): `THREAD_HEADER` bytes
//! (version, count, the record size, processors, the monotonic time,
//! how many buckets a histogram has, how many wait classes there are),
//! then a record of `THREAD_RECORD` bytes per thread the scheduler
//! holds, then the texts they point at. A record:
//!
//! | Offset | Field |
//! |---|---|
//! | 0 | the scheduler's id (u64) |
//! | 8 | pid (u64; 0 for a thread of the kernel's own) |
//! | 16 | tid (u64: an NT thread id, a Linux tid; 0 for the same) |
//! | 24 | CPU time in ns (u64, its turn in progress included) |
//! | 32 | how long it has been in the wait it is in now, in ns (u64; 0: not waiting) |
//! | 40 | context switches (u32, wraps) |
//! | 44 | what it waits on (u32: `sched::WaitClass`'s index) |
//! | 48 | the line of the wait site (u32; 0: none) |
//! | 52 | flags (u32: `TFLAG_*`) |
//! | 56 | the kernel's name for it (offset u32, length u32) |
//! | 64 | its state (`running`, `ready`, `waiting`, `sleeping`, `blocked`, `idle`) |
//! | 72 | the wait site's file, from `src/` on (empty: not waiting) |
//! | 80 | reserved (u64 x 2) |
//! | 96 | the scheduling-latency histogram (`HIST_BYTES`) |
//! | 304 | the run-slice histogram |
//! | 512 | the blocked histogram |
//! | 720 | blocked ns per wait class (u64 x `CLASSES`) |
//!
//! A histogram block is its count (u64), its total ns (u64) and then
//! `BUCKETS` counters (u32), cumulative for the thread's life: the
//! viewer differences two samples for the window it shows (`taskmgr`'s
//! 1, 10 and 60 s), as OpenTelemetry's cumulative exponential histograms
//! are read (ROADMAP OT), and the kernel keeps no epochs of its own.
//!
//! **End task**: Windows processes end through TerminateProcess (the
//! caller's own handle and its access check); op 2 signals a Linux
//! process (`arg` the pid, `length` the signal: SIGTERM, then SIGKILL
//! if it stays), allowed when kill(2) would allow it to a Linux program of the
//! caller's token (the same uid, or root) or for an elevated caller; op
//! 3 ends a WSL distribution's whole tree (`wsl --terminate`'s SIGKILL),
//! by name, under the same rule for every process in it.
//!
//! Observability: `tasks:` log lines (the first query of each caller,
//! every end), `process` events `tasks query` and `tasks end`, and the
//! ledger (`tasks`) for what no record carries yet (a Linux thread's
//! uninterruptible wait: gala's Linux waits are all interruptible).

use alloc::vec::Vec;

use super::platform::{ThreadStats, WAIT_BUCKETS as BUCKETS, WAIT_CLASSES as CLASSES};
use crate::mm::heap::{AllocError, TryVec};
use crate::nt::status::NtStatus;

/// The layout's version (the header's first word).
pub const VERSION: u32 = 1;
/// The processes' header and record sizes.
pub const HEADER: usize = 32;
pub const RECORD: usize = 128;
/// The performance header's size (the processors' pairs follow).
pub const PERF_HEADER: usize = 128;
/// Where the kernel's build string sits in that header, and how many
/// bytes it has (NUL-padded UTF-8).
pub const PERF_BUILD: usize = 88;
pub const BUILD_BYTES: usize = 32;
/// The kernel's build as its boot banner names it (`kernel/src/lib.rs`).
pub const BUILD: &str = concat!("gala-os ", env!("CARGO_PKG_VERSION"));

/// The threads' header and record sizes (op 4), and the size of one
/// histogram block in a record: its count, its total and its buckets,
/// rounded up so that the blocks after it stay 16-byte aligned.
pub const THREAD_HEADER: usize = 32;
pub const HIST_BYTES: usize = (16 + 4 * BUCKETS).next_multiple_of(16);
/// A thread record's fields before its histograms.
pub const THREAD_FIXED: usize = 96;
pub const THREAD_RECORD: usize = THREAD_FIXED + 3 * HIST_BYTES + 8 * CLASSES;
/// The texts of a thread record, in the order of their slots (56 to 72):
/// its name, its state, its wait site's file.
pub const THREAD_TEXTS: usize = 3;

/// A thread of a Linux process.
pub const TFLAG_LINUX: u32 = 1;
/// A processor's idle thread (it runs when nothing else can).
pub const TFLAG_IDLE: u32 = 2;

/// A Linux process (the Linux personality).
pub const FLAG_LINUX: u32 = 1;
/// It has a window on the taskbar (Windows' "Apps").
pub const FLAG_WINDOW: u32 = 2;
/// Its token is elevated.
pub const FLAG_ELEVATED: u32 = 4;
/// A 32-bit (WOW64) process.
pub const FLAG_WOW64: u32 = 8;
/// "Not responding" (ROADMAP TM step 3): input has waited for its
/// windows, untaken, for 5 s (`winstate::HUNG_NS`, Windows' rule).
pub const FLAG_HUNG: u32 = 16;
/// A Linux process in an uninterruptible wait (never set: gala's Linux
/// waits are all interruptible; ledgered).
pub const FLAG_UNINTERRUPTIBLE: u32 = 32;

/// The texts of a record, in the order of their slots (80 to 112).
pub const TEXTS: usize = 5;

/// One process's record before it is encoded.
#[derive(Default)]
pub struct Task {
    pub pid: u64,
    pub parent: u64,
    pub create_time: u64,
    pub cpu_ns: u64,
    pub working_set: u64,
    pub commit: u64,
    pub hwnd: u64,
    pub threads: u32,
    pub handles: u32,
    pub session: u32,
    pub flags: u32,
    pub uid: u32,
    /// Image, command line, user, distribution, window title.
    pub texts: [Vec<u8>; TEXTS],
}

/// The processes' answer: the header, the records, their texts.
pub fn encode(now_ns: u64, cpus: u32, tasks: &[Task]) -> Result<Vec<u8>, AllocError> {
    let fixed = HEADER + RECORD * tasks.len();
    let texts: usize = tasks.iter().flat_map(|t| t.texts.iter()).map(Vec::len).sum();
    let mut out = Vec::new();
    out.try_reserve_exact(fixed + texts).map_err(|_| AllocError)?;
    out.resize(fixed, 0);
    put32(&mut out, 0, VERSION);
    put32(&mut out, 4, tasks.len() as u32);
    put32(&mut out, 8, RECORD as u32);
    put32(&mut out, 12, cpus);
    put64(&mut out, 16, now_ns);
    for (i, t) in tasks.iter().enumerate() {
        let r = HEADER + RECORD * i;
        put64(&mut out, r, t.pid);
        put64(&mut out, r + 8, t.parent);
        put64(&mut out, r + 16, t.create_time);
        put64(&mut out, r + 24, t.cpu_ns);
        put64(&mut out, r + 32, t.working_set);
        put64(&mut out, r + 40, t.commit);
        put64(&mut out, r + 48, t.hwnd);
        put32(&mut out, r + 56, t.threads);
        put32(&mut out, r + 60, t.handles);
        put32(&mut out, r + 64, t.session);
        put32(&mut out, r + 68, t.flags);
        put32(&mut out, r + 72, t.uid);
        for (k, text) in t.texts.iter().enumerate() {
            let at = out.len();
            out.try_extend_from_slice(text)?;
            put32(&mut out, r + 80 + 8 * k, at as u32);
            put32(&mut out, r + 84 + 8 * k, text.len() as u32);
        }
    }
    Ok(out)
}

/// One thread's record before it is encoded: its scheduling statistics
/// as the scheduler gives them, and which process it belongs to.
pub struct ThreadRow {
    pub stats: ThreadStats,
    /// 0 for a thread of the kernel's own, which belongs to no process.
    pub pid: u64,
    pub tid: u64,
    pub flags: u32,
}

/// The part of a wait site's path a program is shown: from `src/` on
/// (`nt/wait.rs`), else the last two components. The kernel's own build
/// directory is nobody's business and is not in the answer.
pub fn site_tail(file: &str) -> &str {
    let b = file.as_bytes();
    let sep = |i: usize| b[i] == b'/' || b[i] == b'\\';
    // After the last `src/`, if there is one.
    let mut after_src = None;
    for i in 0..b.len().saturating_sub(3) {
        if &b[i..i + 3] == b"src" && sep(i + 3) && (i == 0 || sep(i - 1)) {
            after_src = Some(i + 4);
        }
    }
    if let Some(at) = after_src {
        return &file[at..];
    }
    // Else the last two components.
    let mut seen = 0;
    for i in (0..b.len()).rev() {
        if sep(i) {
            seen += 1;
            if seen == 2 {
                return &file[i + 1..];
            }
        }
    }
    file
}

/// The threads' answer (op 4): the header, the records, their texts.
pub fn encode_threads(now_ns: u64, cpus: u32, rows: &[ThreadRow]) -> Result<Vec<u8>, AllocError> {
    let fixed = THREAD_HEADER + THREAD_RECORD * rows.len();
    let texts: usize = rows
        .iter()
        .map(|r| r.stats.name.len() + r.stats.state.len() + site_tail(r.stats.wait_file).len())
        .sum();
    let mut out = Vec::new();
    out.try_reserve_exact(fixed + texts).map_err(|_| AllocError)?;
    out.resize(fixed, 0);
    put32(&mut out, 0, VERSION);
    put32(&mut out, 4, rows.len() as u32);
    put32(&mut out, 8, THREAD_RECORD as u32);
    put32(&mut out, 12, cpus);
    put64(&mut out, 16, now_ns);
    put32(&mut out, 24, BUCKETS as u32);
    put32(&mut out, 28, CLASSES as u32);
    for (i, row) in rows.iter().enumerate() {
        let r = THREAD_HEADER + THREAD_RECORD * i;
        let t = &row.stats;
        put64(&mut out, r, t.id as u64);
        put64(&mut out, r + 8, row.pid);
        put64(&mut out, r + 16, row.tid);
        put64(&mut out, r + 24, t.cpu_ns);
        put64(&mut out, r + 32, t.waiting_ns);
        put32(&mut out, r + 40, t.switches);
        put32(&mut out, r + 44, t.wait.index() as u32);
        put32(&mut out, r + 48, t.wait_line);
        put32(&mut out, r + 52, row.flags);
        for (k, text) in [t.name, t.state, site_tail(t.wait_file)].into_iter().enumerate() {
            let at = out.len();
            out.try_extend_from_slice(text.as_bytes())?;
            put32(&mut out, r + 56 + 8 * k, at as u32);
            put32(&mut out, r + 60 + 8 * k, text.len() as u32);
        }
        for (k, h) in [&t.latency, &t.slice, &t.blocked].into_iter().enumerate() {
            let at = r + THREAD_FIXED + HIST_BYTES * k;
            put64(&mut out, at, h.count());
            put64(&mut out, at + 8, h.total_ns());
            for (b, &count) in h.buckets().iter().enumerate() {
                put32(&mut out, at + 16 + 4 * b, count);
            }
        }
        let at = r + THREAD_FIXED + 3 * HIST_BYTES;
        for (k, &ns) in t.blocked_by_class.iter().enumerate() {
            put64(&mut out, at + 8 * k, ns);
        }
    }
    Ok(out)
}

/// The machine's load (op 1) before it is encoded.
#[derive(Default)]
pub struct Perf {
    pub now_ns: u64,
    pub memory_total: u64,
    pub memory_used: u64,
    pub commit: u64,
    pub disk_read: u64,
    pub disk_written: u64,
    pub net_received: u64,
    pub net_sent: u64,
    pub has_disk: bool,
    pub has_network: bool,
    pub processes: u32,
    pub threads: u32,
    pub handles: u32,
    /// Per processor: (busy, idle) ns.
    pub cpus: Vec<(u64, u64)>,
}

/// The performance answer.
pub fn encode_perf(p: &Perf) -> Result<Vec<u8>, AllocError> {
    let mut out = Vec::new();
    out.try_reserve_exact(PERF_HEADER + 16 * p.cpus.len()).map_err(|_| AllocError)?;
    out.resize(PERF_HEADER + 16 * p.cpus.len(), 0);
    put32(&mut out, 0, VERSION);
    put32(&mut out, 4, p.cpus.len() as u32);
    put64(&mut out, 8, p.now_ns);
    put64(&mut out, 16, p.memory_total);
    put64(&mut out, 24, p.memory_used);
    put64(&mut out, 32, p.commit);
    put64(&mut out, 40, p.disk_read);
    put64(&mut out, 48, p.disk_written);
    put64(&mut out, 56, p.net_received);
    put64(&mut out, 64, p.net_sent);
    put32(&mut out, 72, u32::from(p.has_disk) | u32::from(p.has_network) << 1);
    put32(&mut out, 76, p.processes);
    put32(&mut out, 80, p.threads);
    put32(&mut out, 84, p.handles);
    let build = BUILD.as_bytes();
    let n = build.len().min(BUILD_BYTES);
    out[PERF_BUILD..PERF_BUILD + n].copy_from_slice(&build[..n]);
    for (i, (busy, idle)) in p.cpus.iter().enumerate() {
        put64(&mut out, PERF_HEADER + 16 * i, *busy);
        put64(&mut out, PERF_HEADER + 16 * i + 8, *idle);
    }
    Ok(out)
}

/// The records of the processes in `list` that are still themselves:
/// `read` gathers one's record, and `ended` says whether its exit status
/// is set. A process is skipped when it has ended before its read and
/// dropped when it has ended by the end of it, so a record is kept only
/// if the process was not yet ending when every part of it had been
/// read. Teardown (a Linux process's `comm`, root and Linux state going)
/// starts only after the exit status is set, so a record read from a
/// process that its end overtook mid-read never reaches the list: one
/// check before the read alone listed `sleep`, killed while it was being
/// read, as an `sh` of no distribution, a row End task then aimed at
/// (arm_taskmgr). The records, and how many processes ended during
/// their read.
pub fn still_themselves<P>(
    list: &[P],
    ended: impl Fn(&P) -> bool,
    mut read: impl FnMut(&P) -> Result<Task, NtStatus>,
) -> Result<(Vec<Task>, usize), NtStatus> {
    let mut tasks: Vec<Task> = Vec::new();
    tasks.try_reserve_exact(list.len()).map_err(|_| NtStatus::NO_MEMORY)?;
    let mut overtaken = 0;
    for p in list {
        if ended(p) {
            continue;
        }
        let t = read(p)?;
        if ended(p) {
            overtaken += 1;
            continue;
        }
        tasks.try_push(t).map_err(|_| NtStatus::NO_MEMORY)?;
    }
    Ok((tasks, overtaken))
}

fn put32(out: &mut [u8], at: usize, v: u32) {
    out[at..at + 4].copy_from_slice(&v.to_le_bytes());
}

fn put64(out: &mut [u8], at: usize, v: u64) {
    out[at..at + 8].copy_from_slice(&v.to_le_bytes());
}

/// A SID's string form (`S-1-5-21-...`) from its binary form.
pub fn sid_string(binary: &[u8], out: &mut Vec<u8>) -> Result<(), AllocError> {
    use core::fmt::Write;
    struct W<'a>(&'a mut Vec<u8>, bool);
    impl Write for W<'_> {
        fn write_str(&mut self, s: &str) -> core::fmt::Result {
            if self.0.try_extend_from_slice(s.as_bytes()).is_err() {
                self.1 = true;
                return Err(core::fmt::Error);
            }
            Ok(())
        }
    }
    let (Some(&revision), Some(&count)) = (binary.first(), binary.get(1)) else {
        return Ok(());
    };
    let authority =
        binary.get(2..8).map_or(0, |a| a.iter().fold(0u64, |acc, &b| acc << 8 | u64::from(b)));
    let mut w = W(out, false);
    let _ = write!(w, "S-{revision}-{authority}");
    for i in 0..usize::from(count) {
        let at = 8 + 4 * i;
        let Some(b) = binary.get(at..at + 4) else { break };
        let _ = write!(w, "-{}", u32::from_le_bytes([b[0], b[1], b[2], b[3]]));
    }
    if w.1 { Err(AllocError) } else { Ok(()) }
}

/// UTF-16 as UTF-8 (unpaired surrogates as U+FFFD).
pub fn utf8_of(text: &[u16], out: &mut Vec<u8>) -> Result<(), AllocError> {
    for c in char::decode_utf16(text.iter().copied()) {
        let c = c.unwrap_or(char::REPLACEMENT_CHARACTER);
        let mut b = [0u8; 4];
        out.try_extend_from_slice(c.encode_utf8(&mut b).as_bytes())?;
    }
    Ok(())
}

pub use live::*;

/// What gathers the records from the running system.
mod live {
    use super::*;
    use crate::fs::ramfs::NodeId;
    use crate::mm::heap::KArc;
    use crate::nt::object::ObjectBody;
    use crate::nt::platform::{self, Personality};
    use crate::nt::process::{self, Process};
    use crate::nt::status::NtStatus;
    use core::sync::atomic::{AtomicU64, Ordering};

    /// The callers whose first query was logged (each caller's first
    /// query is, once; a slot per caller, the oldest reused).
    static LOGGED: [AtomicU64; 8] = [const { AtomicU64::new(0) }; 8];
    static NEXT: AtomicU64 = AtomicU64::new(0);

    /// The processes whose "Not responding" was logged (once each).
    static HUNG: [AtomicU64; 8] = [const { AtomicU64::new(0) }; 8];
    static NEXT_HUNG: AtomicU64 = AtomicU64::new(0);

    /// Whether `pid` is not yet in `seen` (and notes it, `next` the slot
    /// to reuse).
    fn first_in(seen: &[AtomicU64], next: &AtomicU64, pid: u64) -> bool {
        if seen.iter().any(|p| p.load(Ordering::Relaxed) == pid) {
            return false;
        }
        let slot = next.fetch_add(1, Ordering::Relaxed) as usize % seen.len();
        seen[slot].store(pid, Ordering::Relaxed);
        true
    }

    /// Whether `pid`'s query is its first (and notes it).
    fn first_query(pid: u64) -> bool {
        first_in(&LOGGED, &NEXT, pid)
    }

    /// Whether `pid` is seen not responding for the first time.
    fn first_hung(pid: u64) -> bool {
        first_in(&HUNG, &NEXT_HUNG, pid)
    }

    fn no_memory(_: AllocError) -> NtStatus {
        NtStatus::NO_MEMORY
    }

    /// The account name of `p`'s token user: SYSTEM and the services'
    /// well-known accounts, a local account's name, else the SID.
    fn user_of(p: &Process, users: &[(Vec<u16>, u32)], out: &mut Vec<u8>) -> Result<(), NtStatus> {
        let token = p.token.lock().clone();
        let ObjectBody::Token(t) = &token.body else { return Ok(()) };
        let sid = t.data.lock().user.sid;
        let known: &[(crate::nt::token::Sid, &str)] = &[
            (crate::nt::token::LOCAL_SYSTEM, "SYSTEM"),
            (crate::nt::token::Sid::new(5, &[19]), "LOCAL SERVICE"),
            (crate::nt::token::Sid::new(5, &[20]), "NETWORK SERVICE"),
        ];
        if let Some((_, name)) = known.iter().find(|(s, _)| *s == sid) {
            return out.try_extend_from_slice(name.as_bytes()).map_err(no_memory);
        }
        if let Some(rid) = crate::nt::accounts::local_rid(&sid)
            && let Some((name, _)) = users.iter().find(|(_, r)| *r == rid)
        {
            return utf8_of(name, out).map_err(no_memory);
        }
        let mut binary = [0u8; 68];
        sid.write(&mut binary);
        sid_string(&binary[..sid.len()], out).map_err(no_memory)
    }

    /// A caller's listings of the processes (op 0), counted from its
    /// first: a task manager's refresh, which a log line times every
    /// `LISTINGS_LOGGED` of them (`note_listing`).
    #[derive(Clone, Copy)]
    struct Listings {
        pid: u64,
        count: u64,
        /// The first's and the last's start (the monotonic clock), the
        /// caller's CPU time at the first, the longest gap between two
        /// starts, and the time the listings themselves took.
        first_ns: u64,
        last_ns: u64,
        cpu_first_ns: u64,
        longest_gap_ns: u64,
        took_ns: u64,
    }

    const NO_LISTINGS: Listings = Listings {
        pid: 0,
        count: 0,
        first_ns: 0,
        last_ns: 0,
        cpu_first_ns: 0,
        longest_gap_ns: 0,
        took_ns: 0,
    };

    /// A line every this many listings of a caller (its 10th, 20th, ...;
    /// a task manager lists them every second).
    const LISTINGS_LOGGED: u64 = 10;

    /// The callers' listings (a slot per caller, the oldest reused).
    static LISTINGS: crate::sync::IrqMutex<[Listings; 8]> =
        crate::sync::IrqMutex::new([NO_LISTINGS; 8]);
    static NEXT_LISTINGS: AtomicU64 = AtomicU64::new(0);

    /// `caller` listed the processes from `start_ns` to now (the
    /// monotonic clock): every LISTINGS_LOGGED listings, how often it
    /// lists them, what its threads ran meanwhile (its CPU time: a task
    /// manager's refresh and repaint, per listing) and what a listing
    /// took (the query's own share of it).
    fn note_listing(caller: &Process, start_ns: u64) {
        let end = platform::monotonic_ns();
        let cpu = caller.cpu_times().total();
        let pid = caller.id;
        let done = {
            let mut all = LISTINGS.lock();
            let at = match all.iter().position(|l| l.pid == pid && l.count != 0) {
                Some(i) => i,
                None => {
                    let i = NEXT_LISTINGS.fetch_add(1, Ordering::Relaxed) as usize % all.len();
                    all[i] = Listings {
                        pid,
                        first_ns: start_ns,
                        last_ns: start_ns,
                        cpu_first_ns: cpu,
                        ..NO_LISTINGS
                    };
                    i
                }
            };
            let l = &mut all[at];
            if l.count != 0 {
                l.longest_gap_ns = l.longest_gap_ns.max(start_ns.saturating_sub(l.last_ns));
            }
            l.count += 1;
            l.last_ns = start_ns;
            l.took_ns += end.saturating_sub(start_ns);
            let done = l.count.is_multiple_of(LISTINGS_LOGGED).then_some(*l);
            if done.is_some() {
                // The next line covers the listings from this one on.
                *l = Listings {
                    first_ns: start_ns,
                    cpu_first_ns: cpu,
                    longest_gap_ns: 0,
                    took_ns: 0,
                    ..*l
                };
            }
            done
        };
        let Some(l) = done else { return };
        let ms = |ns: u64| ns as f64 / 1e6;
        // The gaps between the starts the line covers: the previous
        // line's last listing to this one, or the first to this one.
        let gaps = if l.count == LISTINGS_LOGGED { LISTINGS_LOGGED - 1 } else { LISTINGS_LOGGED };
        let span = l.last_ns.saturating_sub(l.first_ns);
        crate::info!(
            "tasks: pid {pid} ({}) listed the processes {} times: the last {gaps} every {:.0} ms \
             on average (longest {:.0} ms); its threads ran {:.1} ms per listing meanwhile (CPU \
             time), a listing itself took {:.2} ms",
            caller.name,
            l.count,
            ms(span / gaps),
            ms(l.longest_gap_ns),
            ms(cpu.saturating_sub(l.cpu_first_ns) / gaps),
            ms(l.took_ns / LISTINGS_LOGGED.min(l.count)),
        );
    }

    /// Every running process of both personalities (GalaTasks op 0), for
    /// `caller`.
    pub fn processes(caller: &Process) -> Result<Vec<u8>, NtStatus> {
        let start_ns = platform::monotonic_ns();
        // `process::running` keeps the ending ones (the state dump must
        // still show a process stuck in teardown); the list does not
        // (`still_themselves`).
        let list = process::running().map_err(no_memory)?;
        let users = crate::nt::accounts::local_users().unwrap_or_default();
        let distros = crate::nt::desktop::distro_roots();
        // The taskbar windows of each session the processes are in (one
        // listing per session).
        let mut windows: Vec<(u32, Vec<crate::nt::desktop::Listed>)> = Vec::new();
        for p in &list {
            if windows.iter().any(|(s, _)| *s == p.session) {
                continue;
            }
            let listed = crate::nt::desktop::list_windows(&p.desk.shell).unwrap_or_default();
            windows.try_push((p.session, listed)).map_err(no_memory)?;
        }
        let read = |p: &KArc<Process>| -> Result<Task, NtStatus> {
            let mut t = Task {
                pid: p.id,
                parent: p.parent_id,
                create_time: p.create_time,
                cpu_ns: p.cpu_times().total(),
                commit: p.commit.load(Ordering::Relaxed) * platform::PAGE_SIZE,
                threads: p.thread_count() as u32,
                session: p.session,
                uid: crate::lx::identity::of_process(p).uid,
                ..Task::default()
            };
            t.working_set = p.vad.lock().sizes().0.1;
            if p.elevated() {
                t.flags |= FLAG_ELEVATED;
            }
            if p.wow64.is_some() {
                t.flags |= FLAG_WOW64;
            }
            // The name and the command line from the one read: an
            // execve replaces both, and two reads could fall either side
            // of it (`nt::process::Naming`).
            let name = p
                .with_naming(|name, command_line| {
                    t.texts[1].try_extend_from_slice(command_line).map(|()| name)
                })
                .map_err(no_memory)?;
            user_of(p, &users, &mut t.texts[2])?;
            if p.personality == Personality::Linux {
                t.flags |= FLAG_LINUX;
                linux_parts(p, &distros, name, &mut t)?;
            } else {
                t.handles = p.handles.lock().iter().count() as u32;
                t.texts[0].try_extend_from_slice(p.name.as_bytes()).map_err(no_memory)?;
            }
            if crate::nt::desktop::not_responding(&p.desk.shell, p.id) {
                t.flags |= FLAG_HUNG;
                if first_hung(p.id) {
                    crate::info!(
                        "tasks: pid {} ({}) is not responding: its input has waited untaken \
                         for 5 s or more",
                        p.id,
                        p.name
                    );
                }
            }
            let listed = windows.iter().find(|(s, _)| *s == p.session);
            if let Some(w) = listed.and_then(|(_, l)| l.iter().find(|w| w.owner == p.id)) {
                t.flags |= FLAG_WINDOW;
                t.hwnd = p.desk.windows.hwnd_of_desktop(p.id as u32, w.id).unwrap_or(0);
                utf8_of(&w.title[..w.title_len], &mut t.texts[4]).map_err(no_memory)?;
            }
            Ok(t)
        };
        let (tasks, overtaken) = still_themselves(&list, |p| p.exit_status().is_some(), read)?;
        let linux = tasks.iter().filter(|t| t.flags & FLAG_LINUX != 0).count();
        let nt = tasks.len() - linux;
        let hung = tasks.iter().filter(|t| t.flags & FLAG_HUNG != 0).count();
        if overtaken != 0 {
            // The race `still_themselves` closes: rare, and what a stale
            // or missing row in Task Manager would be explained by.
            crate::info!(
                "tasks: pid {} ({}) lists the processes: left out {overtaken} that ended while \
                 being read",
                caller.id,
                caller.name
            );
        }
        let cpus = platform::online_count();
        let out = encode(platform::monotonic_ns(), cpus, &tasks).map_err(no_memory)?;
        if first_query(caller.id) {
            crate::info!(
                "tasks: pid {} ({}) lists the processes: {nt} Windows, {linux} Linux, \
                 {} distribution(s) registered",
                caller.id,
                caller.name,
                distros.len()
            );
            // What no record carries yet.
            crate::nt::ledger::record("tasks", "linux uninterruptible wait", 0);
        }
        crate::events::emit(
            crate::events::Category::Process,
            "tasks query",
            format_args!(
                r#""by":{},"nt":{nt},"linux":{linux},"hung":{hung},"ended":{overtaken}"#,
                caller.id
            ),
        );
        note_listing(caller, start_ns);
        Ok(out)
    }

    /// A Linux process's image (`comm`), fds and distribution.
    /// `name` is what the process is called now, taken with its command
    /// line in the one read (`nt::process::Core::with_naming`) so that
    /// the two always describe the same image -- not the main thread's
    /// `comm`, which a program may set to anything it likes and which
    /// changes a moment before the command line does.
    fn linux_parts(
        p: &Process,
        distros: &[(crate::nt::desktop::linux::Name, NodeId)],
        name: crate::nt::process::CurrentName,
        t: &mut Task,
    ) -> Result<(), NtStatus> {
        t.texts[0].try_extend_from_slice(name.as_str().as_bytes()).map_err(no_memory)?;
        let Some(lx) = crate::lx::state::get(p.id) else {
            // Between its start and its Linux state, or after its end.
            return Ok(());
        };
        t.handles = lx.fds.lock().iter().filter(|s| s.is_some()).count() as u32;
        if let Some((distro, _)) = distros.iter().find(|(_, root)| *root == lx.root) {
            t.texts[3].try_extend_from_slice(distro.as_bytes()).map_err(no_memory)?;
        }
        Ok(())
    }

    /// The callers whose first thread query was logged.
    static LOGGED_THREADS: [AtomicU64; 8] = [const { AtomicU64::new(0) }; 8];
    static NEXT_THREADS: AtomicU64 = AtomicU64::new(0);

    /// Every thread the scheduler holds, with its scheduling statistics
    /// (GalaTasks op 4; ROADMAP TM step 3).
    ///
    /// The statistics are read under the scheduler's lock, which nothing
    /// may allocate under, so the room for them is taken first: one pass
    /// counts the threads and the next fills the buffer. A thread made
    /// between the two passes is left out and said so, which is what a
    /// row missing from the view would be explained by.
    pub fn threads(caller: &Process) -> Result<Vec<u8>, NtStatus> {
        let mut count = 0usize;
        platform::thread_stats(&mut |_| count += 1);
        let mut rows: Vec<ThreadRow> = Vec::new();
        rows.try_reserve_exact(count).map_err(|_| NtStatus::NO_MEMORY)?;
        let mut late = 0usize;
        platform::thread_stats(&mut |t| {
            if rows.len() == count {
                late += 1;
                return;
            }
            // The capacity was reserved above, so this allocates
            // nothing; a refusal would mean the count and the fill
            // disagreed, which `late` says.
            if rows.try_push(ThreadRow { stats: *t, pid: 0, tid: 0, flags: 0 }).is_err() {
                late += 1;
            }
        });
        // The ids and the personality outside the lock: both take locks
        // of their own (the thread registry, the process list).
        let linux: Vec<u64> = {
            let mut v = Vec::new();
            for p in process::running().map_err(no_memory)? {
                if p.personality == Personality::Linux {
                    v.try_push(p.id).map_err(no_memory)?;
                }
            }
            v
        };
        for row in &mut rows {
            if let Some((pid, tid)) = crate::nt::thread::ids_of_sched(row.stats.id) {
                row.pid = pid;
                row.tid = tid;
                if linux.contains(&pid) {
                    row.flags |= TFLAG_LINUX;
                }
            }
            if row.stats.idle {
                row.flags |= TFLAG_IDLE;
            }
        }
        let waiting = rows.iter().filter(|r| r.stats.waiting_ns != 0).count();
        if first_in(&LOGGED_THREADS, &NEXT_THREADS, caller.id) {
            crate::info!(
                "tasks: pid {} ({}) lists the threads: {} threads, {waiting} waiting, {} buckets",
                caller.id,
                caller.name,
                rows.len(),
                BUCKETS
            );
            // What the Statistics view cannot show yet (ROADMAP TM step 3).
            for what in [
                "system call latency percentiles",
                "page faults per second",
                "growing working set, commit and handles (leak suspects)",
                "kernel lock contention and wait",
                "the objects a wait names",
            ] {
                crate::nt::ledger::record("tasks", what, 0);
            }
        }
        if late != 0 {
            crate::info!(
                "tasks: pid {} ({}) lists the threads: left out {late} made while listing",
                caller.id,
                caller.name
            );
        }
        crate::events::emit(
            crate::events::Category::Process,
            "tasks threads",
            format_args!(
                r#""by":{},"threads":{},"waiting":{waiting},"late":{late}"#,
                caller.id,
                rows.len()
            ),
        );
        encode_threads(platform::monotonic_ns(), platform::online_count(), &rows).map_err(no_memory)
    }

    /// The machine's load (GalaTasks op 1).
    pub fn perf() -> Result<Vec<u8>, NtStatus> {
        let (free, total) = platform::frame_stats();
        let (disk_read, disk_written, has_disk) = platform::disk_traffic();
        let mut p = Perf {
            now_ns: platform::monotonic_ns(),
            memory_total: total * platform::PAGE_SIZE,
            memory_used: total.saturating_sub(free) * platform::PAGE_SIZE,
            commit: crate::nt::charge::committed().0 * platform::PAGE_SIZE,
            disk_read,
            disk_written,
            net_received: crate::net::card::RX_BYTES.load(Ordering::Relaxed),
            net_sent: crate::net::card::TX_BYTES.load(Ordering::Relaxed),
            has_disk,
            has_network: crate::net::has_card(),
            ..Perf::default()
        };
        for q in process::running().map_err(no_memory)? {
            p.processes += 1;
            p.threads += q.thread_count() as u32;
            p.handles += q.handles.lock().iter().count() as u32;
        }
        let online = platform::online_mask();
        for cpu in 0..64 {
            if online & (1 << cpu) == 0 {
                continue;
            }
            let load = platform::cpu_load(cpu).unwrap_or_default();
            p.cpus.try_push((load.busy(), load.idle)).map_err(no_memory)?;
        }
        encode_perf(&p).map_err(no_memory)
    }

    /// Whether `caller` may signal Linux process `target` (kill(2)'s
    /// rule for a Linux program of the caller's token: the same uid, or
    /// root; or an elevated caller).
    fn may_signal(caller: &Process, target: &Process) -> bool {
        let from = crate::lx::identity::of_process(caller).uid;
        from == 0 || caller.elevated() || from == crate::lx::identity::of_process(target).uid
    }

    /// One end-task line and event.
    fn ended(caller: &Process, what: &str, pid: u64, detail: &str, status: NtStatus) {
        let mut target = [0u8; 24];
        let target = if pid == 0 { "" } else { fmt_detail(&mut target, format_args!(" {pid}")) };
        crate::info!(
            "tasks: pid {} ({}) ends {what}{target}{detail}: {:#010x}",
            caller.id,
            caller.name,
            status.0
        );
        crate::events::emit(
            crate::events::Category::Process,
            "tasks end",
            format_args!(
                r#""by":{},"what":"{what}","pid":{pid},"detail":{},"status":{}"#,
                caller.id,
                crate::events::Str(detail),
                status.0
            ),
        );
    }

    /// Signal `sig` for Linux process `pid` (GalaTasks op 2).
    pub fn signal(caller: &Process, pid: u64, sig: u32) -> NtStatus {
        let status = (|| {
            if sig == 0 || sig > lx_abi::signal::NSIG {
                return NtStatus::INVALID_PARAMETER;
            }
            let Some(target) = process::by_id(pid) else { return NtStatus::INVALID_CID };
            if target.personality != Personality::Linux {
                // A Windows process ends through TerminateProcess.
                return NtStatus::INVALID_PARAMETER;
            }
            if !may_signal(caller, &target) {
                return NtStatus::ACCESS_DENIED;
            }
            match crate::lx::sigcalls::signal_from(caller, &target, sig) {
                Ok(_) => NtStatus::SUCCESS,
                Err(_) => NtStatus::INVALID_CID,
            }
        })();
        let mut detail = [0u8; 24];
        let detail = fmt_detail(&mut detail, format_args!(" with signal {sig}"));
        ended(caller, "linux process", pid, detail, status);
        status
    }

    /// Ends distribution `name`'s every process (GalaTasks op 3); how
    /// many.
    pub fn end_distribution(caller: &Process, name: &[u8]) -> Result<usize, NtStatus> {
        let result = (|| {
            let root =
                crate::nt::desktop::distro_root_of(name).ok_or(NtStatus::OBJECT_NAME_NOT_FOUND)?;
            let pids = crate::lx::distro::processes(Some(root)).map_err(|_| NtStatus::NO_MEMORY)?;
            let targets: Vec<KArc<Process>> = {
                let mut v = Vec::new();
                for pid in pids {
                    if let Some(p) = process::by_id(pid) {
                        v.try_push(p).map_err(no_memory)?;
                    }
                }
                v
            };
            if targets.iter().any(|t| !may_signal(caller, t)) {
                return Err(NtStatus::ACCESS_DENIED);
            }
            drop(targets);
            crate::lx::distro::terminate(Some(root)).map_err(|_| NtStatus::NO_MEMORY)
        })();
        let shown = core::str::from_utf8(name).unwrap_or("?");
        let status = result.as_ref().map_or_else(|s| *s, |_| NtStatus::SUCCESS);
        let mut detail = [0u8; 96];
        let n = result.as_ref().copied().unwrap_or(0);
        let detail = fmt_detail(&mut detail, format_args!(" ({shown}: {n} process(es))"));
        ended(caller, "linux distribution", 0, detail, status);
        if result.is_ok() {
            crate::events::emit(
                crate::events::Category::Wsl,
                "wsl terminate",
                format_args!(
                    r#""distro":{},"by":{},"count":{n}"#,
                    crate::events::Str(shown),
                    caller.id
                ),
            );
        }
        result
    }

    /// `args` formatted into `buf` (cut at its end).
    fn fmt_detail<'b>(buf: &'b mut [u8], args: core::fmt::Arguments) -> &'b str {
        struct W<'a>(&'a mut [u8], usize);
        impl core::fmt::Write for W<'_> {
            fn write_str(&mut self, s: &str) -> core::fmt::Result {
                for &b in s.as_bytes() {
                    if self.1 < self.0.len() {
                        self.0[self.1] = b;
                        self.1 += 1;
                    }
                }
                Ok(())
            }
        }
        let mut w = W(buf, 0);
        let _ = core::fmt::write(&mut w, args);
        let n = w.1;
        core::str::from_utf8(&buf[..n]).unwrap_or("")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn u32_at(b: &[u8], at: usize) -> u32 {
        u32::from_le_bytes(b[at..at + 4].try_into().unwrap())
    }

    fn u64_at(b: &[u8], at: usize) -> u64 {
        u64::from_le_bytes(b[at..at + 8].try_into().unwrap())
    }

    fn text(b: &[u8], record: usize, k: usize) -> &[u8] {
        let at = u32_at(b, record + 80 + 8 * k) as usize;
        let n = u32_at(b, record + 84 + 8 * k) as usize;
        &b[at..at + n]
    }

    #[test]
    fn records_and_their_texts() {
        let tasks = [
            Task {
                pid: 4,
                parent: 0,
                create_time: 1234,
                cpu_ns: 5_000_000,
                working_set: 8192,
                commit: 4096,
                hwnd: 0x20010,
                threads: 3,
                handles: 17,
                session: 1,
                flags: FLAG_WINDOW,
                uid: 1000,
                texts: [
                    b"taskmgr.exe".to_vec(),
                    b"C:\\Windows\\System32\\taskmgr.exe".to_vec(),
                    b"gala".to_vec(),
                    vec![],
                    b"Task Manager".to_vec(),
                ],
            },
            Task {
                pid: 9,
                parent: 7,
                threads: 1,
                handles: 3,
                flags: FLAG_LINUX,
                texts: [
                    b"sleep".to_vec(),
                    b"sleep 600".to_vec(),
                    b"gala".to_vec(),
                    b"bb".to_vec(),
                    vec![],
                ],
                ..Task::default()
            },
        ];
        let b = encode(77, 2, &tasks).unwrap();
        assert_eq!(
            (u32_at(&b, 0), u32_at(&b, 4), u32_at(&b, 8), u32_at(&b, 12)),
            (VERSION, 2, 128, 2)
        );
        assert_eq!(u64_at(&b, 16), 77);
        let r0 = HEADER;
        assert_eq!(
            (u64_at(&b, r0), u64_at(&b, r0 + 16), u64_at(&b, r0 + 24)),
            (4, 1234, 5_000_000)
        );
        assert_eq!(
            (u64_at(&b, r0 + 32), u64_at(&b, r0 + 40), u64_at(&b, r0 + 48)),
            (8192, 4096, 0x20010)
        );
        assert_eq!((u32_at(&b, r0 + 56), u32_at(&b, r0 + 60), u32_at(&b, r0 + 64)), (3, 17, 1));
        assert_eq!((u32_at(&b, r0 + 68), u32_at(&b, r0 + 72)), (FLAG_WINDOW, 1000));
        assert_eq!(text(&b, r0, 0), b"taskmgr.exe");
        assert_eq!(text(&b, r0, 4), b"Task Manager");
        assert_eq!(text(&b, r0, 3), b"");
        let r1 = HEADER + RECORD;
        assert_eq!((u64_at(&b, r1), u64_at(&b, r1 + 8)), (9, 7));
        assert_eq!(u32_at(&b, r1 + 68), FLAG_LINUX);
        assert_eq!(text(&b, r1, 1), b"sleep 600");
        assert_eq!(text(&b, r1, 3), b"bb");
        // The texts follow the records, nothing after them.
        let total: usize = tasks.iter().flat_map(|t| t.texts.iter()).map(|t| t.len()).sum();
        assert_eq!(b.len(), HEADER + 2 * RECORD + total);
    }

    #[test]
    fn no_processes_is_a_header() {
        let b = encode(1, 1, &[]).unwrap();
        assert_eq!(b.len(), HEADER);
        assert_eq!(u32_at(&b, 4), 0);
    }

    #[test]
    fn performance_layout() {
        let p = Perf {
            now_ns: 5,
            memory_total: 512 << 20,
            memory_used: 100 << 20,
            commit: 80 << 20,
            disk_read: 1,
            disk_written: 2,
            net_received: 3,
            net_sent: 4,
            has_disk: false,
            has_network: true,
            processes: 6,
            threads: 20,
            handles: 300,
            cpus: vec![(10, 90), (50, 50)],
        };
        let b = encode_perf(&p).unwrap();
        assert_eq!(b.len(), PERF_HEADER + 32);
        assert_eq!((u32_at(&b, 0), u32_at(&b, 4), u64_at(&b, 8)), (VERSION, 2, 5));
        assert_eq!(
            (u64_at(&b, 16), u64_at(&b, 24), u64_at(&b, 32)),
            (512 << 20, 100 << 20, 80 << 20)
        );
        assert_eq!((u64_at(&b, 40), u64_at(&b, 48), u64_at(&b, 56), u64_at(&b, 64)), (1, 2, 3, 4));
        assert_eq!(u32_at(&b, 72), 2);
        assert_eq!((u32_at(&b, 76), u32_at(&b, 80), u32_at(&b, 84)), (6, 20, 300));
        // The build, NUL-padded, so a reader of the old layout is not
        // hurt and the Copy text can say what a view came from.
        let build = &b[PERF_BUILD..PERF_BUILD + BUILD_BYTES];
        assert!(BUILD.len() <= BUILD_BYTES, "the build string fits: {BUILD}");
        assert_eq!(&build[..BUILD.len()], BUILD.as_bytes());
        assert!(build[BUILD.len()..].iter().all(|&b| b == 0));
        assert!(BUILD.starts_with("gala-os "));
        assert_eq!((u64_at(&b, PERF_HEADER + 16), u64_at(&b, PERF_HEADER + 24)), (50, 50));
    }

    /// A process that ends while its record is read is not listed: its
    /// parts may already be teardown's (a Linux process's `comm` and
    /// distribution gone: `sleep` read as an `sh` of no distribution).
    /// One that had ended before is not read at all.
    #[test]
    fn a_process_ending_while_read_is_left_out() {
        use core::cell::Cell;
        // (pid, ended before the read, ends during it)
        let list = [(1u64, false, false), (2, true, false), (3, false, true), (4, false, false)];
        let ended: [Cell<bool>; 4] = core::array::from_fn(|i| Cell::new(list[i].1));
        let index = |pid: u64| list.iter().position(|e| e.0 == pid).unwrap();
        let mut read_pids = vec![];
        let (tasks, overtaken) = still_themselves(
            &list,
            |e| ended[index(e.0)].get(),
            |e| {
                read_pids.push(e.0);
                if e.2 {
                    ended[index(e.0)].set(true);
                }
                Ok(Task { pid: e.0, ..Task::default() })
            },
        )
        .unwrap();
        assert_eq!(read_pids, [1, 3, 4]);
        assert_eq!(tasks.iter().map(|t| t.pid).collect::<Vec<_>>(), [1, 4]);
        assert_eq!(overtaken, 1);
    }

    /// A read that fails fails the list.
    #[test]
    fn a_failed_read_fails_the_list() {
        let r = still_themselves(&[1u64], |_| false, |_| Err(NtStatus::NO_MEMORY));
        assert!(matches!(r, Err(s) if s == NtStatus::NO_MEMORY));
    }

    /// A wait site is shown from `src/` on, so no build directory of
    /// anyone's reaches a program or a log.
    #[test]
    fn a_wait_site_is_shown_from_src_on() {
        assert_eq!(site_tail("kernel/src/nt/pipe.rs"), "nt/pipe.rs");
        assert_eq!(site_tail("/home/someone/gala-os/kernel/src/nt/wait.rs"), "nt/wait.rs");
        assert_eq!(site_tail(r"C:\x\gala\kernel\src\sched\mod.rs"), r"sched\mod.rs");
        // No `src` component: the last two parts, which name no
        // directory above them either.
        assert_eq!(site_tail("/a/b/c/d.rs"), "c/d.rs");
        assert_eq!(site_tail("d.rs"), "d.rs");
        assert_eq!(site_tail("c/d.rs"), "c/d.rs");
    }

    /// The threads' layout (op 4): the header's sizes, a record's
    /// fields, its texts and its three histograms with the per-class
    /// totals after them.
    #[test]
    fn thread_records_carry_their_histograms() {
        use super::super::platform::{Hist, WaitClass};
        let mut latency = Hist::new();
        latency.add(400_000);
        let mut blocked = Hist::new();
        blocked.add(50_000_000);
        let mut by_class = [0u64; CLASSES];
        by_class[WaitClass::Pipe.index()] = 50_000_000;
        let stats = ThreadStats {
            id: 9,
            name: "nt thread",
            cpu_ns: 1_234_000,
            switches: 77,
            idle: false,
            state: "waiting",
            wait: WaitClass::Pipe,
            wait_file: "kernel/src/nt/pipe.rs",
            wait_line: 1234,
            waiting_ns: 9_000_000,
            latency,
            slice: Hist::new(),
            blocked,
            blocked_by_class: by_class,
        };
        let rows = [ThreadRow { stats, pid: 4, tid: 8, flags: TFLAG_LINUX }];
        let b = encode_threads(55, 2, &rows).unwrap();
        assert_eq!(
            (u32_at(&b, 0), u32_at(&b, 4), u32_at(&b, 8), u32_at(&b, 12)),
            (VERSION, 1, THREAD_RECORD as u32, 2)
        );
        assert_eq!(
            (u64_at(&b, 16), u32_at(&b, 24), u32_at(&b, 28)),
            (55, BUCKETS as u32, CLASSES as u32)
        );
        let r = THREAD_HEADER;
        assert_eq!((u64_at(&b, r), u64_at(&b, r + 8), u64_at(&b, r + 16)), (9, 4, 8));
        assert_eq!((u64_at(&b, r + 24), u64_at(&b, r + 32)), (1_234_000, 9_000_000));
        assert_eq!(u32_at(&b, r + 40), 77);
        assert_eq!(u32_at(&b, r + 44), WaitClass::Pipe.index() as u32);
        assert_eq!((u32_at(&b, r + 48), u32_at(&b, r + 52)), (1234, TFLAG_LINUX));
        let text = |k: usize| {
            let at = u32_at(&b, r + 56 + 8 * k) as usize;
            let n = u32_at(&b, r + 60 + 8 * k) as usize;
            core::str::from_utf8(&b[at..at + n]).unwrap()
        };
        assert_eq!((text(0), text(1), text(2)), ("nt thread", "waiting", "nt/pipe.rs"));
        // The histograms: count, total, then the buckets.
        let at = r + THREAD_FIXED;
        assert_eq!((u64_at(&b, at), u64_at(&b, at + 8)), (1, 400_000));
        assert_eq!(u32_at(&b, at + 16 + 4 * Hist::bucket_of(400_000)), 1);
        let slice = at + HIST_BYTES;
        assert_eq!(u64_at(&b, slice), 0);
        let blocked_at = at + 2 * HIST_BYTES;
        assert_eq!((u64_at(&b, blocked_at), u64_at(&b, blocked_at + 8)), (1, 50_000_000));
        let classes = r + THREAD_FIXED + 3 * HIST_BYTES;
        assert_eq!(u64_at(&b, classes + 8 * WaitClass::Pipe.index()), 50_000_000);
        assert_eq!(u64_at(&b, classes + 8 * WaitClass::Event.index()), 0);
        // The texts follow the records, nothing after them.
        assert_eq!(b.len(), THREAD_HEADER + THREAD_RECORD + 9 + 7 + 10);
    }

    /// A histogram block has room for its counters, and the blocks after
    /// it stay 16-byte aligned in the record.
    #[test]
    fn a_histogram_block_holds_every_bucket() {
        const { assert!(HIST_BYTES >= 16 + 4 * BUCKETS) };
        assert_eq!(HIST_BYTES % 16, 0);
        assert_eq!(THREAD_FIXED % 16, 0);
    }

    #[test]
    fn no_threads_is_a_header() {
        let b = encode_threads(1, 1, &[]).unwrap();
        assert_eq!(b.len(), THREAD_HEADER);
        assert_eq!(u32_at(&b, 4), 0);
    }

    #[test]
    fn sid_strings() {
        let mut s = Vec::new();
        // S-1-5-18 (SYSTEM): revision 1, one sub-authority, authority 5.
        sid_string(&[1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0], &mut s).unwrap();
        assert_eq!(s, b"S-1-5-18");
        let mut s = Vec::new();
        sid_string(&[1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x20, 2, 0, 0], &mut s).unwrap();
        assert_eq!(s, b"S-1-5-32-544");
    }

    #[test]
    fn titles_become_utf8() {
        let mut s = Vec::new();
        utf8_of(&"Görev Yöneticisi".encode_utf16().collect::<Vec<_>>(), &mut s).unwrap();
        assert_eq!(s, "Görev Yöneticisi".as_bytes());
        let mut s = Vec::new();
        utf8_of(&[0xd800, b'a' as u16], &mut s).unwrap();
        assert_eq!(s, "\u{fffd}a".as_bytes());
    }
}
