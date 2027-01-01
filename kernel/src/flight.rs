//! The flight recorder (docs/OBSERVABILITY.md "Flight recorder", ROADMAP R4): an
//! always-on ring per CPU of the last events, kept in memory whether the
//! event stream is on or not, and printed when the kernel panics or the
//! hang watchdog finds a CPU that stopped taking timer interrupts. A record
//! is three words: the time (ns since boot) shifted left 8 with its kind in
//! the low byte, then two values whose meaning depends on the kind.
//! Recording costs one atomic increment and three stores; a record being
//! written while the ring is dumped may show torn (it is for people).

use core::sync::atomic::{AtomicU64, Ordering};

/// What a record is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Kind {
    /// A system call starts: a = number | pid << 32, b = thread id
    /// (a Linux call's number carries [`LINUX`]).
    Syscall = 1,
    /// It ends: a = number (with [`LINUX`] for a Linux call) | thread
    /// id << 32, b = its status (a Linux call's return value). The thread
    /// is named because a call need not end on the CPU, or right after
    /// the records, it started with: a call that blocks or is preempted
    /// resumes on whichever CPU picks the thread, after other threads'
    /// records.
    SyscallDone = 2,
    /// A process ended: a = pid, b = exit status.
    ProcessExit = 3,
    /// The watchdog's own mark: a = the CPU it found stuck.
    Watchdog = 4,
    /// The timer preempted a thread between `prepare_wait` and `wait`: it
    /// is queued to run on to its wait, not blocked (ARCHITECTURE
    /// "Threads and scheduling"). a = the scheduler's thread id (index |
    /// generation << 32, as the state dump's `sched: thread` lines number
    /// it), b = the line of its wait site (`prepare_wait`'s caller, which
    /// the state dump names with its file).
    PreemptedWait = 5,
    /// That thread runs again: a = its id, b = how its wait stands
    /// ([`RESUMED_WAITING`], [`RESUMED_WOKEN`], [`RESUMED_TIMED_OUT`]).
    WaitResumed = 6,
    /// A gap gala's user mode recorded (`GalaRecordMissing`): a = the
    /// thread, b = the ledger's handle for the name
    /// (`nt::ledger::user_name`).
    ///
    /// The name itself does not fit -- a record is two words -- and the
    /// ledger already holds every gap name, so the record names the row
    /// instead of copying it. It rides in the same rings as the calls so
    /// that it is kept exactly as long as the call that made it: an
    /// account of a thread's last calls either has a gap's name or does
    /// not have the call either. The ring dump leaves the handle as a
    /// number, because resolving it takes the ledger's lock and the dump
    /// runs where a CPU may be holding it (a panic, the hang watchdog).
    Gap = 7,
}

/// A `wait-resumed` record's outcome: `Waiting` again, its `wait` to come.
pub const RESUMED_WAITING: u64 = 0;
/// Woken while it was queued: its `wait` returns at once.
pub const RESUMED_WOKEN: u64 = 1;
/// Its deadline passed while it was queued: its `wait` times out.
pub const RESUMED_TIMED_OUT: u64 = 2;

impl Kind {
    #[cfg_attr(any(test, host_std), allow(dead_code))]
    fn name(byte: u8) -> &'static str {
        match byte {
            1 => "syscall",
            2 => "syscall-done",
            3 => "process-exit",
            4 => "watchdog",
            5 => "preempted-wait",
            6 => "wait-resumed",
            7 => "gap",
            _ => "?",
        }
    }
}

/// In a system call record's number: a Linux call (its number in the
/// machine's Linux table, not NT's).
pub const LINUX: u64 = 1 << 31;

/// Records kept per CPU.
pub const PER_CPU: usize = 256;

/// One CPU's ring.
pub struct Ring {
    head: AtomicU64,
    slots: [[AtomicU64; 3]; PER_CPU],
}

impl Ring {
    pub const fn new() -> Self {
        Ring {
            head: AtomicU64::new(0),
            slots: [const { [const { AtomicU64::new(0) }; 3] }; PER_CPU],
        }
    }

    /// Adds a record at time `t` (ns).
    pub fn push(&self, t: u64, kind: Kind, a: u64, b: u64) {
        let at = self.head.fetch_add(1, Ordering::Relaxed) as usize % PER_CPU;
        let s = &self.slots[at];
        s[0].store((t << 8) | kind as u64, Ordering::Relaxed);
        s[1].store(a, Ordering::Relaxed);
        s[2].store(b, Ordering::Relaxed);
    }

    /// The records, oldest first: (time, kind byte, a, b).
    pub fn records(&self) -> impl Iterator<Item = (u64, u8, u64, u64)> + '_ {
        let head = self.head.load(Ordering::Relaxed) as usize;
        let n = head.min(PER_CPU);
        (head - n..head).map(move |i| {
            let s = &self.slots[i % PER_CPU];
            let w = s[0].load(Ordering::Relaxed);
            (w >> 8, w as u8, s[1].load(Ordering::Relaxed), s[2].load(Ordering::Relaxed))
        })
    }
}

impl Default for Ring {
    fn default() -> Self {
        Self::new()
    }
}

/// What a recorded call's number is called: a system service of the NT
/// table, or a Linux call from the machine's Linux table.
pub fn call_name(number: u64) -> &'static str {
    if number & LINUX != 0 {
        crate::lx::syscalls::name(number & !LINUX).unwrap_or("an unknown Linux call")
    } else {
        crate::nt::syscalls::service_name(number as u32)
    }
}

/// One system call a thread made: when it started (ns), its number and,
/// when it returned before the records were read, its status.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Call {
    pub at: u64,
    pub number: u64,
    pub status: Option<u32>,
}

/// The most of a gap's name an account of the calls carries. A ledger
/// name may be 160 bytes (`nt::ledger::USER_NAME_LEN`) and the account
/// is one log line with two dozen calls on it, so a longer name is
/// printed cut rather than pushing the calls around it off the line;
/// the ledger's own row carries it whole.
pub const GAP_NAME: usize = 72;

/// In a gap's handle: the name is in this module's own ring and not the
/// ledger's table, at the ticket the low half of the handle holds (the
/// kind rides in the same bits the ledger's handles carry it in, so a
/// reader asks `nt::ledger::user_handle_what` of either).
///
/// The ledger's caps bound what a boot's rows cost, which is right for
/// rows and wrong as an answer to "can this crash report name the gaps
/// in its own window": a bulk report past the cap is counted under
/// `?bulk` and loses its name, and 161 absent registry values and 841
/// run-time lookups came in that way in the run before Word's fault
/// (ROADMAP OF). So a gap the ledger refused a row keeps its name here
/// instead, in a ring as long as an account is.
pub const OWN_NAME: u64 = 1 << 63;

/// Names of gaps the ledger would not keep ([`OWN_NAME`]): as long as
/// an account of the calls is, since that is what they are for.
#[cfg_attr(host_std, allow(dead_code))]
const OWN_NAMES: usize = CALLS;

/// One kept name: the ticket it was given (0 for a slot never written),
/// the name's whole length and as much of it as a slot holds.
#[cfg_attr(host_std, allow(dead_code))]
#[derive(Clone, Copy)]
struct Kept {
    ticket: u64,
    len: usize,
    text: [u8; GAP_NAME],
}

/// The ring of names gaps keep here ([`OWN_NAME`]).
#[cfg_attr(host_std, allow(dead_code))]
struct Names {
    slots: [Kept; OWN_NAMES],
    /// The next ticket, which is also how many names have been kept: a
    /// ticket's slot is the ticket modulo the ring, and the slot says
    /// which ticket it holds, so a ticket the ring has moved past names
    /// nothing rather than whatever took its place.
    next: u64,
}

#[cfg_attr(host_std, allow(dead_code))]
impl Names {
    const fn new() -> Self {
        Names { slots: [Kept { ticket: 0, len: 0, text: [0; GAP_NAME] }; OWN_NAMES], next: 1 }
    }

    /// Keeps `name` and gives the handle for it.
    fn keep(&mut self, name: &[u8]) -> u64 {
        let ticket = self.next;
        self.next += 1;
        let n = name.len().min(GAP_NAME);
        let slot = &mut self.slots[(ticket % OWN_NAMES as u64) as usize];
        slot.ticket = ticket;
        slot.len = name.len();
        slot.text[..n].copy_from_slice(&name[..n]);
        OWN_NAME | ticket
    }

    /// The name `handle` names, into `out`; the name's whole length,
    /// which may be more than was copied. `None` when the handle is not
    /// one of this ring's or the ring has moved past it.
    fn get(&self, handle: u64, out: &mut [u8]) -> Option<usize> {
        if handle & OWN_NAME == 0 {
            return None;
        }
        // The ticket is the low half; the kind rides above it.
        let ticket = handle & 0xffff_ffff;
        if ticket == 0 {
            return None;
        }
        let slot = self.slots[(ticket % OWN_NAMES as u64) as usize];
        if slot.ticket != ticket {
            return None;
        }
        let n = slot.len.min(GAP_NAME).min(out.len());
        out[..n].copy_from_slice(&slot.text[..n]);
        Some(slot.len)
    }
}

#[cfg(not(any(test, host_std)))]
static OWN: crate::sync::IrqMutex<Names> = crate::sync::IrqMutex::new(Names::new());

/// Keeps `name` for an account of the calls and gives the handle for it:
/// for a record the ledger refused a row, whose name nothing else holds.
/// `kind` is the ledger's `user_what` code, as its own handles carry.
#[cfg(not(any(test, host_std)))]
pub fn keep_name(name: &[u8], kind: u32) -> u64 {
    OWN.lock().keep(name) | crate::nt::ledger::kind_bits(kind)
}

/// Host unit tests and gala-um: nothing is kept, so the handle names
/// nothing and the account prints the call without a gap.
#[cfg(any(test, host_std))]
pub fn keep_name(_name: &[u8], _kind: u32) -> u64 {
    OWN_NAME
}

/// The name `handle` names ([`Names::get`]).
#[cfg(not(any(test, host_std)))]
pub fn own_name(handle: u64, out: &mut [u8]) -> Option<usize> {
    OWN.lock().get(handle, out)
}

#[cfg(any(test, host_std))]
pub fn own_name(_handle: u64, _out: &mut [u8]) -> Option<usize> {
    None
}

/// One gap gala's user mode recorded, as a crash report keeps it: when
/// (ns since boot) and the handle for the name
/// ([`Kind::Gap`], [`OWN_NAME`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Gap {
    pub at: u64,
    pub handle: u64,
}

/// Calls kept for a crash report: what a thread was doing before the
/// exception.
///
/// The note takes them when the exception is taken
/// (`nt::crashreport::Note::new`) and the report prints what the note
/// took, because what runs in between is the program's own handler and
/// how much it does is not gala's to bound: Office's walks the stack and
/// writes a crash record of its own under
/// `Software\Microsoft\Office\Common\CrashPersistence`, dozens of
/// calls, which left every call before the fault out of the ring and the
/// report describing the handler instead (ROADMAP OF). A count chosen
/// against one program's handler -- eleven in a `crash_raise` run -- is
/// no count at all for another's, so the cut is by time and not by
/// number (scenario `crash_chatty`).
pub const CALLS: usize = 24;

/// Call ends kept while pairing them with their calls: one per call kept,
/// and room for ends of calls older than those (a call a callback was made
/// from, whose end comes after the calls inside it).
const ENDS: usize = CALLS + 8;

/// The last calls of thread `tid` in `rings` that started at or before
/// `until` (ns), oldest first, into `out`; the count written. A call's
/// status is the `syscall-done` record of the same thread and number that
/// followed it in time, on any CPU: a call that blocks or is preempted
/// resumes on whichever CPU picks its thread, and other threads' records
/// come between its start and its end even on one CPU. A call with no such
/// end had not returned when the records were read (the call the thread
/// died in, one a frame above is still in, or one that does not return,
/// as NtContinue).
///
/// `until` holds for the ends as well as the calls, because the ends are
/// kept in a buffer of their own that holds the latest of them: an end
/// after the cut belongs to a call after the cut, and keeping it would
/// crowd out the end of a call before it, which is the status the
/// account is for (the host test below). A call whose end is not in the
/// records when they are read has none to show -- the call that reports
/// an exception never does, being the one the note is taken inside. It
/// is how a crash report's account stays the calls before the exception;
/// pass `u64::MAX` for everything kept.
/// The latest of `item` by its time into `kept` (holding `*n`): how both
/// accounts below keep the newest of what the rings hold without sorting
/// them, the rings being per CPU and read in turn.
fn keep<T: Copy>(kept: &mut [T], n: &mut usize, item: T, at: impl Fn(&T) -> u64) {
    if *n < kept.len() {
        kept[*n] = item;
        *n += 1;
    } else if let Some(oldest) = kept[..*n].iter_mut().min_by_key(|c| at(c))
        && at(oldest) < at(&item)
    {
        *oldest = item;
    }
}

/// The gaps thread `tid` recorded at or before `until` (ns), oldest
/// first, into `out`; the count written. `until` is the cut a crash
/// report's account is taken at, as for the calls: the gaps after it are
/// the program's own handler's, and Office's handler records plenty.
#[cfg_attr(host_std, allow(dead_code))]
fn gaps_of<'a>(
    rings: impl Iterator<Item = &'a Ring>,
    tid: u64,
    out: &mut [Gap],
    until: u64,
) -> usize {
    let mut n = 0;
    for ring in rings {
        for (at, kind, a, b) in ring.records() {
            if kind == Kind::Gap as u8 && a == tid && at <= until {
                keep(out, &mut n, Gap { at, handle: b }, |g| g.at);
            }
        }
    }
    out[..n].sort_unstable_by_key(|g| g.at);
    n
}

#[cfg_attr(host_std, allow(dead_code))]
fn calls_of<'a>(
    rings: impl Iterator<Item = &'a Ring>,
    tid: u64,
    out: &mut [Call],
    until: u64,
) -> usize {
    let mut n = 0;
    // The thread's call ends: (time, number, status).
    let mut ends = [(0u64, 0u64, 0u32); ENDS];
    let mut m = 0;
    let room = ENDS.min(out.len() + (ENDS - CALLS));
    for ring in rings {
        for (at, kind, a, b) in ring.records() {
            match kind {
                k if k == Kind::Syscall as u8 && b == tid && at <= until => {
                    let call = Call { at, number: a & 0xffff_ffff, status: None };
                    keep(out, &mut n, call, |c| c.at);
                }
                k if k == Kind::SyscallDone as u8 && a >> 32 == tid && at <= until => {
                    keep(&mut ends[..room], &mut m, (at, a & 0xffff_ffff, b as u32), |e| e.0);
                }
                _ => {}
            }
        }
    }
    out[..n].sort_unstable_by_key(|c| c.at);
    ends[..m].sort_unstable_by_key(|e| e.0);
    // Each end, oldest first, closes the latest call of its number that
    // started before it and is still open (a callback's calls end before
    // the call they were made from).
    for &(at, number, status) in &ends[..m] {
        if let Some(call) = out[..n]
            .iter_mut()
            .rev()
            .skip_while(|c| c.at > at)
            .find(|c| c.number == number && c.status.is_none())
        {
            call.status = Some(status);
        }
    }
    n
}

/// The last calls of thread `tid` on every CPU that started at or before
/// `until`, oldest first (the crash report: what the thread was doing
/// before the exception, which an exception a program raises itself
/// leaves nothing else to go on).
#[cfg(not(any(test, host_std)))]
pub fn thread_calls(tid: u64, out: &mut [Call], until: u64) -> usize {
    calls_of(RINGS.iter(), tid, out, until)
}

/// Host unit tests and gala-um: nothing is kept, so there is nothing to
/// say.
#[cfg(any(test, host_std))]
pub fn thread_calls(_tid: u64, _out: &mut [Call], _until: u64) -> usize {
    0
}

/// The gaps thread `tid` recorded at or before `until`, oldest first:
/// what names the `GalaRecordMissing` calls in the account above, each
/// of which would otherwise say that something was missing and not what
/// (ROADMAP OF).
#[cfg(not(any(test, host_std)))]
pub fn thread_gaps(tid: u64, out: &mut [Gap], until: u64) -> usize {
    gaps_of(RINGS.iter(), tid, out, until)
}

#[cfg(any(test, host_std))]
pub fn thread_gaps(_tid: u64, _out: &mut [Gap], _until: u64) -> usize {
    0
}

/// How many calls thread `tid` made after `since` (ns): the ones a crash
/// report's account leaves out, which are the program's own handler's.
/// The report says how many there were, so that an account which stops at
/// the exception reads as deliberate rather than as all the thread did.
#[cfg(not(any(test, host_std)))]
pub fn calls_since(tid: u64, since: u64) -> usize {
    RINGS
        .iter()
        .flat_map(|ring| ring.records())
        .filter(|&(at, kind, _, b)| kind == Kind::Syscall as u8 && b == tid && at > since)
        .count()
}

#[cfg(any(test, host_std))]
pub fn calls_since(_tid: u64, _since: u64) -> usize {
    0
}

/// Now, as the records are stamped: what a note's account of the calls is
/// cut at (0 where nothing is kept, as in the host unit tests).
#[cfg(not(any(test, host_std)))]
pub fn now_ns() -> u64 {
    crate::time::raw_monotonic_ns()
}

/// Host unit tests, gala-um and the browser: the platform's clock.
#[cfg(any(test, host_std))]
pub fn now_ns() -> u64 {
    crate::nt::platform::monotonic_ns()
}

#[cfg(not(any(test, host_std)))]
static RINGS: [Ring; crate::arch::smp::MAX_CPUS] =
    [const { Ring::new() }; crate::arch::smp::MAX_CPUS];

/// Records an event on this CPU's ring.
#[cfg(not(any(test, host_std)))]
pub fn record(kind: Kind, a: u64, b: u64) {
    record_at(now_ns(), kind, a, b);
}

/// `record` at `now` (`now_ns`), for a caller that has read the clock.
#[cfg(not(any(test, host_std)))]
#[inline]
pub fn record_at(now: u64, kind: Kind, a: u64, b: u64) {
    let cpu = crate::arch::percpu::cpu_index() as usize;
    if let Some(ring) = RINGS.get(cpu) {
        ring.push(now, kind, a, b);
    }
}

/// Host unit tests and gala-um: nothing kept (the host has its own tools).
#[cfg(any(test, host_std))]
pub fn record(_kind: Kind, _a: u64, _b: u64) {}
#[cfg(any(test, host_std))]
pub fn record_at(_now: u64, _kind: Kind, _a: u64, _b: u64) {}

/// The last `max` records of the CPUs in `cpus` (a bit mask), merged by
/// time, oldest first, through `print`.
#[cfg(not(any(test, host_std)))]
pub fn dump(cpus: u64, max: usize, mut print: impl FnMut(core::fmt::Arguments)) {
    let mut last = [(0u64, 0u8, 0u64, 0u64, 0usize); 64];
    let mut n = 0;
    // The newest `max` overall: walk each ring and keep the latest.
    for (cpu, ring) in RINGS.iter().enumerate().filter(|(c, _)| cpus & (1 << c) != 0) {
        for (t, kind, a, b) in ring.records() {
            if kind == 0 {
                continue;
            }
            let entry = (t, kind, a, b, cpu);
            if n < max.min(last.len()) {
                last[n] = entry;
                n += 1;
            } else if let Some(oldest) = last[..n].iter_mut().min_by_key(|e| e.0)
                && oldest.0 < t
            {
                *oldest = entry;
            }
        }
    }
    last[..n].sort_unstable_by_key(|e| e.0);
    print(format_args!("flight: the last {n} events (time ns, cpu, kind, values):"));
    for &(t, kind, a, b, cpu) in &last[..n] {
        // System calls by name, with the caller (xtask's triage reads
        // these to show each thread's last calls).
        let service = call_name;
        match kind {
            1 => print(format_args!(
                "flight: {t} cpu {cpu} {} {a:#x} {b:#x} ({} pid {} tid {b})",
                Kind::name(kind),
                service(a & 0xffff_ffff),
                a >> 32
            )),
            2 => print(format_args!(
                "flight: {t} cpu {cpu} {} {a:#x} {b:#x} ({} status {b:#010x} tid {})",
                Kind::name(kind),
                service(a & 0xffff_ffff),
                a >> 32
            )),
            5 => print(format_args!(
                "flight: {t} cpu {cpu} {} {a:#x} {b:#x} (sched thread {} preempted between \
                 prepare_wait and wait, its wait at line {b}: queued to run on to it)",
                Kind::name(kind),
                SchedThread(a)
            )),
            6 => print(format_args!(
                "flight: {t} cpu {cpu} {} {a:#x} {b:#x} (sched thread {} runs on: {})",
                Kind::name(kind),
                SchedThread(a),
                match b {
                    RESUMED_WAITING => "waiting again",
                    RESUMED_WOKEN => "woken meanwhile",
                    RESUMED_TIMED_OUT => "its deadline passed",
                    _ => "?",
                }
            )),
            _ => print(format_args!("flight: {t} cpu {cpu} {} {a:#x} {b:#x}", Kind::name(kind))),
        }
    }
}

/// A scheduler thread id as the state dump's `sched: thread` lines print
/// it: `6`, or `6.2` for a reused slot.
#[cfg(not(any(test, host_std)))]
struct SchedThread(u64);

#[cfg(not(any(test, host_std)))]
impl core::fmt::Display for SchedThread {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.0 >> 32 {
            0 => write!(f, "{}", self.0 & 0xffff_ffff),
            g => write!(f, "{}.{g}", self.0 & 0xffff_ffff),
        }
    }
}

#[cfg(any(test, host_std))]
pub fn dump(_cpus: u64, _max: usize, _print: impl FnMut(core::fmt::Arguments)) {}

// ---- The hang watchdog ----

/// Per CPU: its timer interrupts so far; for the CPU watching it, the
/// heartbeat it saw last, at which of the watcher's own ticks it stopped
/// moving, and whether that stall was reported.
#[cfg(not(any(test, host_std)))]
static HEARTBEAT: [AtomicU64; crate::arch::smp::MAX_CPUS] =
    [const { AtomicU64::new(0) }; crate::arch::smp::MAX_CPUS];
/// CPU `cpu`'s timer interrupts so far (the state dump's check that every
/// CPU still takes them after its NMI part).
#[cfg(not(any(test, host_std)))]
pub fn heartbeat(cpu: usize) -> u64 {
    HEARTBEAT.get(cpu).map_or(0, |b| b.load(Ordering::Relaxed))
}

#[cfg(any(test, host_std))]
pub fn heartbeat(_cpu: usize) -> u64 {
    0
}
#[cfg(not(any(test, host_std)))]
static SEEN: [[AtomicU64; 3]; crate::arch::smp::MAX_CPUS] =
    [const { [const { AtomicU64::new(0) }; 3] }; crate::arch::smp::MAX_CPUS];
/// Per CPU: at which of its own ticks it last looked at the CPU it
/// watches.
#[cfg(not(any(test, host_std)))]
static LOOKED: [AtomicU64; crate::arch::smp::MAX_CPUS] =
    [const { AtomicU64::new(0) }; crate::arch::smp::MAX_CPUS];

/// Seconds without a timer interrupt before a CPU is reported.
pub const STUCK_SECONDS: u64 = 5;

/// What the watcher knows of one CPU: the heartbeat seen, at which of the
/// watcher's own ticks it stopped moving, whether that stall was reported.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Seen {
    pub beat: u64,
    pub since: u64,
    pub reported: bool,
}

/// Looks at a CPU whose heartbeat is `beat` when the watcher's own
/// heartbeat is `mine`: the new view and whether to report it (once per
/// stall, when it has not moved for STUCK_SECONDS).
///
/// The watcher's own ticks are the clock, not the TSC, because the TSC
/// runs while the host is not running this machine at all: a pause of the
/// whole VM (a QEMU monitor command, a host that swaps) leaves every
/// heartbeat where it was and the TSC seconds ahead, which reads as a
/// neighbor stuck with interrupts off -- `virtio_gpu_reset` reported one
/// over a pause of QEMU's own. Ticks the watcher did not take cannot
/// accuse the CPU it watches.
pub fn watch(beat: u64, mine: u64, hz: u64, seen: Seen) -> (Seen, bool) {
    if beat != seen.beat {
        return (Seen { beat, since: mine, reported: false }, false);
    }
    let stuck = !seen.reported && mine.saturating_sub(seen.since) >= STUCK_SECONDS * hz.max(1);
    (Seen { reported: seen.reported || stuck, ..seen }, stuck)
}

/// From every CPU's timer interrupt: counts this CPU's heartbeat; every
/// `hz` ticks of its own (a second of the time this CPU was given) looks
/// at the next online CPU's and reports it if it stopped (a CPU spinning
/// with interrupts off: a lock never released, a loop in an interrupt
/// handler).
#[cfg(not(any(test, host_std)))]
pub fn on_tick(hz: u64) {
    let me = crate::arch::percpu::cpu_index() as usize;
    let Some(beat) = HEARTBEAT.get(me) else { return };
    let mine = beat.fetch_add(1, Ordering::Relaxed) + 1;
    if mine.saturating_sub(LOOKED[me].load(Ordering::Relaxed)) < hz.max(1) {
        return;
    }
    LOOKED[me].store(mine, Ordering::Relaxed);
    let online = crate::arch::smp::online_mask();
    if online.count_ones() < 2 {
        return;
    }
    // The next online CPU after this one (round the mask).
    let next = (1..64).map(|k| (me + k) % 64).find(|&c| online & (1 << c) != 0);
    let Some(next) = next else { return };
    let slot = &SEEN[next];
    let seen = Seen {
        beat: slot[0].load(Ordering::Relaxed),
        since: slot[1].load(Ordering::Relaxed),
        reported: slot[2].load(Ordering::Relaxed) != 0,
    };
    let current = HEARTBEAT[next].load(Ordering::Relaxed);
    let (seen, report) = watch(current, mine, hz, seen);
    slot[0].store(seen.beat, Ordering::Relaxed);
    slot[1].store(seen.since, Ordering::Relaxed);
    slot[2].store(u64::from(seen.reported), Ordering::Relaxed);
    if report {
        record(Kind::Watchdog, next as u64, current);
        crate::console::emergency_println(format_args!(
            "watchdog: CPU {next} has taken no timer interrupt for {STUCK_SECONDS} s \
             (interrupts off: a lock never released?); its last events:"
        ));
        dump(1 << next, 32, crate::console::emergency_println);
        // And where it is (an NMI gets through with interrupts off).
        crate::statedump::trace_cpu(next);
    }
}

#[cfg(any(test, host_std))]
pub fn on_tick(_hz: u64) {}

/// Seconds a thread may stay in the kernel without blocking or reaching
/// user mode before the watchdog reports it (a loop in the kernel; being
/// preempted does not count as progress).
pub const KERNEL_RUN_SECONDS: u64 = 20;

/// Whether a thread that this tick finds in the kernel is reported, from
/// the ticks that have found it there without progress (`count`; 0: none
/// yet, BLOCKED: it blocked since) and the tick rate: the new count and
/// the verdict (reported again KERNEL_RUN_SECONDS later if it still has
/// not moved).
///
/// Ticks that found *this thread* in the kernel, not elapsed time, so
/// KERNEL_RUN_SECONDS is time the thread itself ran there. The clock
/// counted two things that are not a thread in a loop: a machine the host
/// stopped or starved (the TSC runs while no tick arrives), and a thread
/// that was ready but not running, which is time waiting for a CPU and
/// not time in the kernel at all.
pub fn kernel_run(count: u64, hz: u64) -> (u64, bool) {
    // It blocked since (however long it waited): counted from this tick.
    let n = if count == BLOCKED { 1 } else { count.saturating_add(1) };
    if n >= KERNEL_RUN_SECONDS * hz.max(1) { (0, true) } else { (n, false) }
}

/// Per thread (by id, modulo the table): the ticks that have found it in
/// the kernel without progress, or BLOCKED.
#[cfg(not(any(test, host_std)))]
static PROGRESS: [AtomicU64; 4096] = [const { AtomicU64::new(0) }; 4096];

/// A blocked thread's count: the first tick that finds it running again
/// starts counting afresh (a long wait is not time in the kernel).
pub const BLOCKED: u64 = u64::MAX;

/// Thread `id` blocks (waits, sleeps): counted afresh when it runs again.
#[cfg(not(any(test, host_std)))]
pub fn blocked(id: usize) {
    PROGRESS[id % PROGRESS.len()].store(BLOCKED, Ordering::Relaxed);
}

#[cfg(any(test, host_std))]
pub fn blocked(_id: usize) {}

/// Thread `id` made progress (a system call ended, it runs user code, it
/// yields, a line of a long dump was printed): its count starts afresh.
/// One store, and no clock read, on the system-call path.
#[cfg(not(any(test, host_std)))]
pub fn progress(id: usize) {
    PROGRESS[id % PROGRESS.len()].store(0, Ordering::Relaxed);
}

#[cfg(any(test, host_std))]
pub fn progress(_id: usize) {}

/// Per thread (by id, modulo the table): every tick that has found it in
/// kernel code, never reset (progress and blocking leave it alone). A
/// difference of two reads is time the thread itself ran in the kernel by
/// the watchdog's own measure; the absolute value means nothing (a slot
/// is shared by ids equal modulo the table).
#[cfg(not(any(test, host_std)))]
static KERNEL_TICKS: [AtomicU64; 4096] = [const { AtomicU64::new(0) }; 4096];

/// Reports of a thread in the kernel without progress, since boot.
#[cfg(not(any(test, host_std)))]
static KERNEL_REPORTS: AtomicU64 = AtomicU64::new(0);

/// Ticks that have found thread `id` in kernel code so far (see
/// KERNEL_TICKS: only a difference means something).
#[cfg(not(any(test, host_std)))]
pub fn kernel_ticks(id: usize) -> u64 {
    KERNEL_TICKS[id % KERNEL_TICKS.len()].load(Ordering::Relaxed)
}

#[cfg(any(test, host_std))]
pub fn kernel_ticks(_id: usize) -> u64 {
    0
}

/// How many times the watchdog has reported a thread in the kernel.
#[cfg(not(any(test, host_std)))]
pub fn kernel_reports() -> u64 {
    KERNEL_REPORTS.load(Ordering::Relaxed)
}

#[cfg(any(test, host_std))]
pub fn kernel_reports() -> u64 {
    0
}

/// From the timer interrupt: thread `id` was found running kernel code
/// (not idle) at `rip`; one that has neither blocked nor reached user mode
/// for KERNEL_RUN_SECONDS of its own run time is reported with its name
/// and this CPU's last events.
#[cfg(not(any(test, host_std)))]
pub fn on_kernel_tick(id: usize, rip: u64, hz: u64) {
    KERNEL_TICKS[id % KERNEL_TICKS.len()].fetch_add(1, Ordering::Relaxed);
    let slot = &PROGRESS[id % PROGRESS.len()];
    let (count, report) = kernel_run(slot.load(Ordering::Relaxed), hz);
    slot.store(count, Ordering::Relaxed);
    if report {
        KERNEL_REPORTS.fetch_add(1, Ordering::Relaxed);
        let me = crate::arch::percpu::cpu_index();
        record(Kind::Watchdog, u64::from(me), id as u64);
        crate::console::emergency_println(format_args!(
            "watchdog: thread {id} ({}) has been in the kernel for {KERNEL_RUN_SECONDS} s \
             without blocking or reaching user mode (CPU {me}, rip {rip:#x}); this CPU's last events:",
            crate::sched::current_name()
        ));
        dump(1 << me, 32, crate::console::emergency_println);
    }
}

#[cfg(any(test, host_std))]
pub fn on_kernel_tick(_id: usize, _rip: u64, _hz: u64) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_calls_kept_are_the_ones_before_the_exception() {
        // Thread 16 opens a key that is not there, then faults, and its
        // own handler makes more calls than there is room for -- which is
        // what Office's does (it walks the stack and writes a crash
        // record of its own: scenario `crash_chatty`). Cut at the fault,
        // the account is the call before it; uncut, the handler's calls
        // are the whole of it and the report says nothing about the crash.
        let ring = Ring::new();
        ring.push(10, Kind::Syscall, 0x12, 16);
        ring.push(20, Kind::SyscallDone, 0x12 | 16 << 32, 0xc000_0034);
        for i in 0..CALLS as u64 + 8 {
            ring.push(100 + 2 * i, Kind::Syscall, 0x8, 16);
            ring.push(101 + 2 * i, Kind::SyscallDone, 0x8 | 16 << 32, 0);
        }
        let mut out = [Call::default(); CALLS];
        let n = calls_of([&ring].into_iter(), 16, &mut out, 99);
        assert_eq!(&out[..n], &[Call { at: 10, number: 0x12, status: Some(0xc000_0034) }]);
        let n = calls_of([&ring].into_iter(), 16, &mut out, u64::MAX);
        assert_eq!(n, CALLS);
        assert!(out[..n].iter().all(|c| c.number == 0x8));
    }

    #[test]
    fn a_threads_last_calls_keep_each_calls_own_status() {
        let ring = Ring::new();
        // Two threads on one CPU: 16 opens a key that is not there, 20
        // waits, then 16 writes.
        ring.push(10, Kind::Syscall, 0x12, 16);
        ring.push(20, Kind::SyscallDone, 0x12 | 16 << 32, 0xc000_0034);
        ring.push(30, Kind::Syscall, 0x4, 20);
        ring.push(40, Kind::SyscallDone, 0x4 | 20 << 32, 0x102);
        ring.push(50, Kind::Syscall, 0x8, 16);
        ring.push(60, Kind::SyscallDone, 0x8 | 16 << 32, 0);
        let mut out = [Call::default(); CALLS];
        let n = calls_of([&ring].into_iter(), 16, &mut out, u64::MAX);
        assert_eq!(
            &out[..n],
            &[
                Call { at: 10, number: 0x12, status: Some(0xc000_0034) },
                Call { at: 50, number: 0x8, status: Some(0) },
            ]
        );
    }

    #[test]
    fn a_call_that_never_returned_is_kept_without_a_status() {
        let ring = Ring::new();
        ring.push(10, Kind::Syscall, 0x91, 16);
        let mut out = [Call::default(); CALLS];
        let n = calls_of([&ring].into_iter(), 16, &mut out, u64::MAX);
        assert_eq!(&out[..n], &[Call { at: 10, number: 0x91, status: None }]);
    }

    #[test]
    fn a_call_that_ends_on_another_cpu_keeps_its_status() {
        // arm_crash_raise: thread 8's NtWriteFile (0x8) blocks on CPU 0,
        // thread 12 makes a call there, and 8 resumes on CPU 1, where its
        // call ends and the next one starts.
        let (cpu0, cpu1) = (Ring::new(), Ring::new());
        cpu0.push(10, Kind::Syscall, 0x8, 8);
        cpu0.push(20, Kind::Syscall, 0x4, 12);
        cpu1.push(30, Kind::SyscallDone, 0x8 | 8 << 32, 0);
        cpu1.push(40, Kind::Syscall, 0x23, 8);
        cpu1.push(50, Kind::SyscallDone, 0x23 | 8 << 32, 0);
        cpu0.push(60, Kind::SyscallDone, 0x4 | 12 << 32, 0x102);
        let mut out = [Call::default(); CALLS];
        let n = calls_of([&cpu0, &cpu1].into_iter(), 8, &mut out, u64::MAX);
        assert_eq!(
            &out[..n],
            &[
                Call { at: 10, number: 0x8, status: Some(0) },
                Call { at: 40, number: 0x23, status: Some(0) },
            ]
        );
    }

    #[test]
    fn another_threads_call_between_a_call_and_its_end_takes_nothing_from_it() {
        // One CPU: 16's wait (0x4) is preempted, 20 makes the same call
        // and it ends with its own status, then 16's ends.
        let ring = Ring::new();
        ring.push(10, Kind::Syscall, 0x4, 16);
        ring.push(20, Kind::Syscall, 0x4, 20);
        ring.push(30, Kind::SyscallDone, 0x4 | 20 << 32, 0x102);
        ring.push(40, Kind::SyscallDone, 0x4 | 16 << 32, 0);
        let mut out = [Call::default(); CALLS];
        let n = calls_of([&ring].into_iter(), 16, &mut out, u64::MAX);
        assert_eq!(&out[..n], &[Call { at: 10, number: 0x4, status: Some(0) }]);
    }

    #[test]
    fn a_callbacks_calls_end_before_the_call_they_were_made_from() {
        // 16 makes 0x50, a callback inside it makes 0x50 and 0x8 (which
        // return) and 0x1 (the callback's return, which does not), then
        // the outer 0x50 ends.
        let ring = Ring::new();
        ring.push(10, Kind::Syscall, 0x50, 16);
        ring.push(20, Kind::Syscall, 0x50, 16);
        ring.push(30, Kind::SyscallDone, 0x50 | 16 << 32, 0xc000_000d);
        ring.push(40, Kind::Syscall, 0x8, 16);
        ring.push(50, Kind::SyscallDone, 0x8 | 16 << 32, 0);
        ring.push(60, Kind::Syscall, 0x1, 16);
        ring.push(70, Kind::SyscallDone, 0x50 | 16 << 32, 0);
        let mut out = [Call::default(); CALLS];
        let n = calls_of([&ring].into_iter(), 16, &mut out, u64::MAX);
        assert_eq!(
            &out[..n],
            &[
                Call { at: 10, number: 0x50, status: Some(0) },
                Call { at: 20, number: 0x50, status: Some(0xc000_000d) },
                Call { at: 40, number: 0x8, status: Some(0) },
                Call { at: 60, number: 0x1, status: None },
            ]
        );
    }

    #[test]
    fn the_calls_kept_are_the_last_ones_whatever_cpu_they_ran_on() {
        let (first, second) = (Ring::new(), Ring::new());
        for i in 0..20u64 {
            let ring = if i % 2 == 0 { &first } else { &second };
            ring.push(100 + i, Kind::Syscall, i, 16);
            ring.push(100 + i, Kind::SyscallDone, i | 16 << 32, 0);
        }
        let mut out = [Call::default(); 4];
        let n = calls_of([&first, &second].into_iter(), 16, &mut out, u64::MAX);
        assert_eq!(n, 4);
        assert_eq!(out.map(|c| c.number), [16, 17, 18, 19]);
    }

    #[test]
    fn the_ring_keeps_the_last_records_in_order() {
        let r = Ring::new();
        for i in 0..(PER_CPU as u64 + 10) {
            r.push(100 + i, Kind::Syscall, i, 0);
        }
        let all: alloc::vec::Vec<_> = r.records().collect();
        assert_eq!(all.len(), PER_CPU);
        assert_eq!(all[0], (110, Kind::Syscall as u8, 10, 0));
        assert_eq!(all[PER_CPU - 1].2, PER_CPU as u64 + 9);
    }

    /// Ticks a second, as the timer interrupt calls these.
    const HZ: u64 = 1000;

    #[test]
    fn a_thread_in_the_kernel_without_progress_is_reported_every_twenty_seconds() {
        // The first tick that finds it there: no verdict.
        assert_eq!(kernel_run(0, HZ), (1, false));
        // Blocked since: counted afresh, however long it waited.
        assert_eq!(kernel_run(BLOCKED, HZ), (1, false));
        // Within the limit.
        assert_eq!(kernel_run(19 * HZ, HZ), (19 * HZ + 1, false));
        // At the limit: reported, and counted again for the next one.
        assert_eq!(kernel_run(20 * HZ - 1, HZ), (0, true));
        // Forty seconds of ticks: two reports, and none before 20 s.
        let mut count = 0;
        let mut reports = 0;
        for _ in 0..40 * HZ {
            let (c, r) = kernel_run(count, HZ);
            count = c;
            reports += usize::from(r);
        }
        assert_eq!(reports, 2);
    }

    /// A machine the host stops or starves takes no ticks while it is
    /// stopped, so the pause is not time in the kernel: this is what the
    /// TSC counted and what counting ticks does not.
    #[test]
    fn a_pause_of_the_whole_machine_is_not_time_in_the_kernel() {
        // 19 s of ticks, then the host stops the VM for a minute (no
        // ticks at all), then one more tick: still under the limit.
        let mut count = 0;
        for _ in 0..19 * HZ {
            count = kernel_run(count, HZ).0;
        }
        assert_eq!(kernel_run(count, HZ), (19 * HZ + 1, false));
    }

    #[test]
    fn the_watchdog_reports_a_heartbeat_stopped_for_five_seconds_once() {
        let mut seen = Seen { beat: 0, since: 0, reported: false };
        let mut reports = 0;
        // Moving: never reported.
        for k in 1..10u64 {
            let (s, r) = watch(k * 1000, k * HZ, HZ, seen);
            seen = s;
            reports += usize::from(r);
        }
        assert_eq!(reports, 0);
        // Stopped at the watcher's 9th second: reported once 5 s of the
        // watcher's own ticks later, not again.
        for k in 10..30u64 {
            let (s, r) = watch(9000, k * HZ, HZ, seen);
            seen = s;
            reports += usize::from(r);
            assert_eq!(r, k == 14);
        }
        assert_eq!(reports, 1);
        // Moving again, then stopping again: reported again.
        let (s, _) = watch(9001, 30 * HZ, HZ, seen);
        seen = s;
        let (_, r) = watch(9001, 35 * HZ, HZ, seen);
        assert!(r);
    }

    /// The whole machine paused: every heartbeat stands still, the TSC
    /// runs on, and the watcher takes no ticks either -- so its next look
    /// is one tick after its last, not five seconds after, and it accuses
    /// nobody (`virtio_gpu_reset` reported a CPU stuck over a pause of
    /// QEMU's own).
    #[test]
    fn a_pause_of_the_whole_machine_is_not_a_stalled_cpu() {
        let seen = Seen { beat: 99, since: 0, reported: false };
        let (seen, report) = watch(100, 10 * HZ, HZ, seen);
        assert!(!report);
        let (_, report) = watch(100, 10 * HZ + 1, HZ, seen);
        assert!(!report);
    }

    /// A gap the ledger would not name keeps its name here, and reads
    /// back whole; a name longer than a slot reads back cut, with the
    /// length it really had, so the account can say that it cut one.
    #[test]
    fn a_kept_gap_name_reads_back_by_its_handle() {
        let mut names = Names::new();
        let first = names.keep(b"advapi32.dll!absent key(a value Word reads)");
        let second = names.keep(b"kernel32.dll!GetProcAddress(SomeOptionalExport)");
        let mut out = [0u8; GAP_NAME];
        assert_eq!(names.get(first, &mut out), Some(43));
        assert_eq!(&out[..43], b"advapi32.dll!absent key(a value Word reads)");
        assert_eq!(names.get(second, &mut out), Some(47));
        assert_eq!(&out[..47], b"kernel32.dll!GetProcAddress(SomeOptionalExport)");
        // Longer than a slot: cut, and the whole length is still said.
        let long = [b'x'; GAP_NAME + 10];
        let handle = names.keep(&long);
        assert_eq!(names.get(handle, &mut out), Some(GAP_NAME + 10));
        assert_eq!(out, [b'x'; GAP_NAME]);
        // A handle with a kind in its own bits still finds its name, and
        // the kind reads back as the code it was made from -- the
        // account printed `stub refused` (11) of a `looked up` (12)
        // while this ring encoded that field itself (ROADMAP OF).
        let with_kind = second | crate::nt::ledger::kind_bits(12);
        assert_eq!(names.get(with_kind, &mut out), Some(47));
        assert_eq!(&out[..47], b"kernel32.dll!GetProcAddress(SomeOptionalExport)");
        assert_eq!(crate::nt::ledger::user_handle_what(with_kind), Some("looked up"));
    }

    /// A handle the ring has moved past names nothing, rather than
    /// whatever name took its slot: a wrong name in a crash report is
    /// worse than none, which is the whole reason the slot carries the
    /// ticket it holds.
    #[test]
    fn a_handle_the_ring_moved_past_names_nothing() {
        let mut names = Names::new();
        let first = names.keep(b"the first gap");
        for i in 0..OWN_NAMES {
            let _ = names.keep(&[b'a' + (i % 26) as u8; 8]);
        }
        let mut out = [0u8; GAP_NAME];
        assert_eq!(names.get(first, &mut out), None);
        // And a handle that is not one of this ring's at all.
        assert_eq!(names.get(0, &mut out), None);
        assert_eq!(names.get(OWN_NAME, &mut out), None);
        assert_eq!(names.get(7, &mut out), None);
    }

    /// The gaps kept are the thread's own and stop at the exception, as
    /// the calls do: a handler of its own records gaps too (Office's
    /// writes a crash record, and every registry value it cannot find is
    /// a gap), and gaps of the thread that queued an APC are a different
    /// account.
    #[test]
    fn the_gaps_kept_are_this_threads_and_from_before_the_exception() {
        let ring = Ring::new();
        ring.push(10, Kind::Gap, 16, 0x11);
        ring.push(20, Kind::Gap, 20, 0x22);
        ring.push(30, Kind::Gap, 16, 0x33);
        ring.push(50, Kind::Gap, 16, 0x44);
        let mut out = [Gap::default(); CALLS];
        let n = gaps_of([&ring].into_iter(), 16, &mut out, 40);
        assert_eq!(&out[..n], &[Gap { at: 10, handle: 0x11 }, Gap { at: 30, handle: 0x33 }]);
        let n = gaps_of([&ring].into_iter(), 16, &mut out, u64::MAX);
        assert_eq!(n, 3);
        assert_eq!(out[n - 1], Gap { at: 50, handle: 0x44 });
    }

    /// More gaps than there is room for: the newest are kept and come
    /// out oldest first. A thread that records gaps on either side of a
    /// migration has them on two rings, and the account must still read
    /// in order -- which is what pairs each gap with the call that made
    /// it (`crashreport::Calls`).
    #[test]
    fn the_newest_gaps_are_kept_and_read_oldest_first() {
        let (cpu0, cpu1) = (Ring::new(), Ring::new());
        for i in 0..CALLS as u64 + 4 {
            let ring = if i % 2 == 0 { &cpu0 } else { &cpu1 };
            ring.push(100 + i, Kind::Gap, 16, 0x1000 + i);
        }
        let mut out = [Gap::default(); CALLS];
        let n = gaps_of([&cpu0, &cpu1].into_iter(), 16, &mut out, u64::MAX);
        assert_eq!(n, CALLS);
        assert!(out[..n].windows(2).all(|w| w[0].at < w[1].at));
        assert_eq!(out[0].at, 104);
        assert_eq!(
            out[n - 1],
            Gap { at: 100 + CALLS as u64 + 3, handle: 0x1000 + CALLS as u64 + 3 }
        );
    }
}
