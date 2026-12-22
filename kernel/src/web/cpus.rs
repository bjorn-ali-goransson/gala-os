//! gala's processors on the page (ARCHITECTURE "The web platform",
//! "Processors", "Workers as CPUs"): a program thread runs its code and
//! its system calls only while it holds one of N processors (`cpus=`,
//! else the host's count), which `sched::cpus::Processors` hands out with
//! the kernel scheduler's policy (round robin, a quantum, affinity as a
//! hard mask).
//!
//! The Workers, two ways (`workers=`, else the page's JSPI decides:
//! `choose_workers`):
//! - **one per processor** (`cpu`, where the page has JavaScript Promise
//!   Integration: `WebAssembly.Suspending`, `WebAssembly.promising`): the
//!   processor's Worker (wasm/js/worker.mjs `cpuLoop`) runs whichever
//!   thread holds the processor, named by the processor's word (`RUN`:
//!   the holder's launch block, threads.rs `Launch`). A thread that gives
//!   its processor up in the middle of the kernel (a wait, a sleep, a
//!   yield, the page's HTTP answer, a wait for a processor) suspends its
//!   stack (`suspend`, the import `gala_cpu_switch`) and is bound to that
//!   Worker's processor until it runs again (`Queued::bound`); one that
//!   gives it up between two of its instructions (`boundary`: a spent
//!   quantum, an affinity that excludes it) keeps its interpreter state,
//!   its stack ends (`gala_thread_move`), and whichever processor takes
//!   it next restarts it on its Worker (`gala_thread_resume`). A waiting
//!   thread is parked (`park`): a wake, its deadline or its word (its
//!   Worker's look while the processor is free, else its holder's at a
//!   point: `due_on`) gives it its processor back. Helper
//!   threads keep Workers of their own.
//! - **one per thread** (`thread`, the fallback without JSPI): each thread
//!   has its Worker; one waiting for a processor blocks there, on its own
//!   condition variable, until a thread that gives one up grants it.
//!
//! Scheduling points, on the thread itself: a platform wait or sleep and
//! a wait for the page (`leave` .. `come_back`, or `park`), a yield
//! (`point`), its end, and `boundary` between two of its instructions
//! (after each system call's, exception's and interruption's return and
//! each budget's end of its interpreter), where a spent quantum (while
//! another thread waits for the processor) or an affinity that no longer
//! allows it moves it. The NT layer's helper threads (timers, the page's
//! input, the run thread) take no processor: they are the kernel's own
//! work, as the kernel's interrupts are.
//!
//! Invariants: a thread never gives its processor up while it holds a
//! spin lock (an `IrqMutex`; counted per thread, `lock_taken`): another
//! thread spinning on that lock may hold the processor it needs (and with
//! Workers as CPUs its suspended stack would never run again). One that
//! would keeps it (and its Worker), and says so (`web: thread N (name)
//! waits holding K spin locks`). A thread waiting for a processor is
//! outside the interpreter (`mm::reach`) and outside translated code (a
//! shootdown never waits for it). With Workers as CPUs a thread holding
//! processor K runs on K's Worker: a suspended stack is bound to its
//! Worker's processor, and `RUN[K]` names K's holder, set under the
//! processors' lock at every grant and release.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use core::cell::Cell;
use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64, Ordering::Relaxed};
use std::sync::{Condvar, Mutex, MutexGuard, OnceLock};

use crate::sched::ThreadId;
use crate::sched::cpus::{Acquired, Grant, MAX, Moved, Point, Processors};

use super::{js, threads};

/// A thread's processor while it has none.
const NONE: u32 = u32::MAX;

/// A processor held this long past its holder's last scheduling point,
/// while threads wait for it, is a warn line (`watch`).
const STUCK_NS: u64 = 1_000_000_000;

/// A thread's part (threads.rs's `Slot::cpu`).
pub struct PerThread {
    /// It takes a processor: a program thread, from its start to its end.
    takes: AtomicBool,
    /// The processor it holds (NONE: none), and the last it held.
    cpu: AtomicU32,
    last: AtomicU32,
    /// Its affinity (0: every processor).
    affinity: AtomicU64,
    /// Times it was given a processor (its context switches).
    switches: AtomicU32,
    /// Its affinity moved it off its processor: `boundary` moves it.
    resched: AtomicBool,
    /// When it last passed a scheduling point (`raw_ns`; the watchdog).
    point_ns: AtomicU64,
    /// The processor granted to it while it was queued.
    grant: Mutex<Option<u32>>,
    granted: Condvar,
    /// It waited holding a spin lock already (one warn line per thread).
    warned: AtomicBool,
    /// When it was last given a processor (a handoff's latency).
    granted_ns: AtomicU64,
    /// The time it held processors before the current one (its CPU time:
    /// `held_ns`), and since when it holds that one.
    held: AtomicU64,
    held_since: AtomicU64,
    /// Workers as CPUs: the processor whose Worker has its stack (NONE:
    /// none yet); it is parked (off its processor until `claim`); the
    /// processors whose Workers it ran on; the interpreter state a move
    /// kept for the Worker that restarts it (`boundary`).
    on: AtomicU32,
    parked: AtomicBool,
    ran_on: AtomicU64,
    moved: Mutex<Option<Box<x64emu::Cpu>>>,
}

impl PerThread {
    pub const fn new() -> Self {
        PerThread {
            takes: AtomicBool::new(false),
            cpu: AtomicU32::new(NONE),
            last: AtomicU32::new(NONE),
            affinity: AtomicU64::new(0),
            switches: AtomicU32::new(0),
            resched: AtomicBool::new(false),
            point_ns: AtomicU64::new(0),
            grant: Mutex::new(None),
            granted: Condvar::new(),
            warned: AtomicBool::new(false),
            granted_ns: AtomicU64::new(0),
            held: AtomicU64::new(0),
            held_since: AtomicU64::new(0),
            on: AtomicU32::new(NONE),
            parked: AtomicBool::new(false),
            ran_on: AtomicU64::new(0),
            moved: Mutex::new(None),
        }
    }

    /// Whether it takes a processor (a program thread).
    pub fn takes(&self) -> bool {
        self.takes.load(Relaxed)
    }
}

impl Default for PerThread {
    fn default() -> Self {
        Self::new()
    }
}

static PROCS: OnceLock<Mutex<Processors>> = OnceLock::new();
/// Threads waiting for a processor (the queue's length, for `point`'s
/// look without the lock).
static WAITING: AtomicU32 = AtomicU32::new(0);
/// The processor and holder the watchdog last warned about.
static WARNED: AtomicU64 = AtomicU64::new(0);

std::thread_local! {
    /// Spin locks (`IrqMutex`) this thread holds (sync.rs's `host_cpu`).
    static LOCKS: Cell<u32> = const { Cell::new(0) };
    /// Workers as CPUs: the processor whose Worker runs this thread's
    /// stack (NONE: one Worker per thread), fixed while the stack lives.
    static HERE: Cell<u32> = const { Cell::new(NONE) };
}

const THREAD: u8 = 0;
const CPU: u8 = 1;

/// How program threads get Workers (`choose_workers`).
static WORKERS: AtomicU8 = AtomicU8::new(THREAD);
/// Why (the end-of-run report's words).
static WHY: OnceLock<&'static str> = OnceLock::new();

/// Each processor's word (Workers as CPUs): the address of its holder's
/// launch block (threads.rs `Launch`; 0: none), which its Worker runs.
static RUN: [AtomicU32; MAX] = [const { AtomicU32::new(0) }; MAX];

/// What each processor's Worker did (Workers as CPUs): the threads it ran,
/// fresh threads it started, suspended stacks it resumed, moved threads
/// it restarted, stacks suspended on it, stacks that ended on it at a
/// boundary for their thread to move (to whichever processor takes it
/// next: this one again, or another's Worker), parked stacks it resumed
/// for their watch while the processor was free (a deadline, a word).
struct WorkerCounts {
    threads: AtomicU32,
    starts: AtomicU64,
    resumes: AtomicU64,
    watched: AtomicU64,
    restarts: AtomicU64,
    suspends: AtomicU64,
    moves: AtomicU64,
}

static WORKER: [WorkerCounts; MAX] = [const {
    WorkerCounts {
        threads: AtomicU32::new(0),
        starts: AtomicU64::new(0),
        resumes: AtomicU64::new(0),
        watched: AtomicU64::new(0),
        restarts: AtomicU64::new(0),
        suspends: AtomicU64::new(0),
        moves: AtomicU64::new(0),
    }
}; MAX];

/// Handoffs: a thread that waited for a grant runs again (one Worker per
/// thread: its condition variable's wake; Workers as CPUs: its suspended
/// stack resumed, or its moved state restarted): how many, the sum of
/// their latencies from the grant to the thread running, the longest.
/// Moved threads restarted on another processor's Worker than the one
/// their stack ended on (Workers as CPUs).
static CROSSED: AtomicU64 = AtomicU64::new(0);

/// Timed wakes of program threads (a wait's deadline, a sleep's end):
/// how long after it each ran again holding its processor (`timed_wake`),
/// counted by how late: under 0.1, 0.25, 0.5, 1 and 2 ms, and more.
static TIMED: AtomicU64 = AtomicU64::new(0);
static TIMED_NS: AtomicU64 = AtomicU64::new(0);
static TIMED_MAX: AtomicU64 = AtomicU64::new(0);
const LATE_US: [u64; 5] = [100, 250, 500, 1000, 2000];
static TIMED_BY: [AtomicU64; 6] = [const { AtomicU64::new(0) }; 6];

/// A program thread whose wait timed out (or whose sleep ended) runs
/// again holding its processor: `deadline_ns` (the page's clock) was
/// when it was due.
pub fn timed_wake(deadline_ns: u64) {
    let late = threads::raw_ns().saturating_sub(deadline_ns);
    TIMED.fetch_add(1, Relaxed);
    TIMED_NS.fetch_add(late, Relaxed);
    TIMED_MAX.fetch_max(late, Relaxed);
    let i = LATE_US.iter().position(|&us| late < us * 1000).unwrap_or(LATE_US.len());
    TIMED_BY[i].fetch_add(1, Relaxed);
}

/// `T timed wakes, past their deadline by mean M us, longest L us (under
/// 0.1 ms a, ...)`.
fn timed_report() -> String {
    let n = TIMED.load(Relaxed);
    let by = |i: usize| TIMED_BY[i].load(Relaxed);
    alloc::format!(
        "{n} timed wakes, past their deadline by mean {:.1} us, longest {:.1} us (under 0.1 ms \
         {}, under 0.25 ms {}, under 0.5 ms {}, under 1 ms {}, under 2 ms {}, more {})",
        TIMED_NS.load(Relaxed).checked_div(n).unwrap_or(0) as f64 / 1e3,
        TIMED_MAX.load(Relaxed) as f64 / 1e3,
        by(0),
        by(1),
        by(2),
        by(3),
        by(4),
        by(5),
    )
}

static HANDOFFS: AtomicU64 = AtomicU64::new(0);
static HANDOFF_NS: AtomicU64 = AtomicU64::new(0);
static HANDOFF_MAX: AtomicU64 = AtomicU64::new(0);

fn handoff(t: &PerThread) {
    let ns = threads::raw_ns().saturating_sub(t.granted_ns.load(Relaxed));
    HANDOFFS.fetch_add(1, Relaxed);
    HANDOFF_NS.fetch_add(ns, Relaxed);
    HANDOFF_MAX.fetch_max(ns, Relaxed);
}

/// Whether program threads are multiplexed on one Worker per processor.
pub fn multiplexed() -> bool {
    WORKERS.load(Relaxed) == CPU
}

/// The boot's choice of Workers (after `init`): `asked` is `workers=`
/// (`thread`, `cpu`), `jspi` whether the page has JSPI's standard API.
/// With Workers as CPUs the page then makes one Worker per processor
/// (`gala_cpu_workers`).
pub fn choose_workers(asked: Option<&str>, jspi: bool) {
    let n = count();
    let have = if jspi { "the page has JSPI" } else { "the page has no JSPI" };
    let (cpu, why) = match asked {
        Some("thread") => (false, "workers=thread"),
        Some("cpu") if jspi => (true, "workers=cpu"),
        Some("cpu") => {
            crate::warn!(
                "web: workers=cpu, but the page has no JSPI (WebAssembly.Suspending, \
                 WebAssembly.promising): one Worker per thread"
            );
            (false, "workers=cpu without JSPI")
        }
        Some(other) => {
            crate::warn!("web: workers={other} is not a mode (thread, cpu): the page's choice");
            (jspi, have)
        }
        None => (jspi, have),
    };
    let _ = WHY.set(why);
    if cpu {
        WORKERS.store(CPU, Relaxed);
        crate::info!(
            "web: workers: one per processor ({why}): {n} Workers, program threads multiplexed \
             on them (JSPI: WebAssembly.Suspending, WebAssembly.promising); helper threads on \
             Workers of their own"
        );
        js::cpu_workers(n, RUN.as_ptr() as usize);
    } else {
        crate::info!("web: workers: one per thread ({why})");
    }
}

/// The processor whose Worker runs the calling thread's stack (Workers as
/// CPUs), for what a Worker keeps (the translator's slots in its function
/// table: jit.rs); None with one Worker per thread.
pub fn here() -> Option<u32> {
    Some(HERE.with(Cell::get)).filter(|&k| k != NONE)
}

/// The boot makes `n` processors.
pub fn init(n: u32) {
    MADE_NS.store(threads::raw_ns(), Relaxed);
    if PROCS.set(Mutex::new(Processors::new(n))).is_err() {
        crate::warn!("web: processors made twice; the first {} stay", count());
    }
}

/// The processors there are.
pub fn count() -> u32 {
    PROCS.get().map_or(1, |p| lock(p).count())
}

fn lock(p: &Mutex<Processors>) -> MutexGuard<'_, Processors> {
    p.lock().unwrap_or_else(|e| e.into_inner())
}

/// The quantum, in nanoseconds.
fn quantum_ns() -> u64 {
    u64::from(crate::sched::QUANTUM_TICKS) * 1_000_000_000 / crate::runtime::TICK_HZ
}

fn tid(id: ThreadId) -> u32 {
    id.as_usize() as u32
}

pub fn lock_taken() {
    LOCKS.with(|n| n.set(n.get() + 1));
}

pub fn lock_released() {
    LOCKS.with(|n| n.set(n.get().saturating_sub(1)));
}

/// Names processor `cpu`'s holder (`tid`; 0: none) to its Worker (Workers
/// as CPUs; under PROCS).
fn publish(cpu: u32, tid: u32) {
    if !multiplexed() {
        return;
    }
    let Some(word) = RUN.get(cpu as usize) else { return };
    let launch = if tid == 0 { 0 } else { threads::launch(ThreadId::from_raw(tid as usize)) };
    word.store(launch as u32, Relaxed);
    js::notify(word);
}

/// After a step of the processors (under PROCS): the queue's length for
/// `point`'s look without the lock, and the holders a point at a
/// user-mode boundary would move to a free processor for a queued thread
/// that cannot take it (`Processors::displaceable`) are made to reach one
/// soon: their translated code leaves at its next block, their
/// interpreter at its budget's end.
fn settled(procs: &Processors) {
    WAITING.store(procs.queue_len() as u32, Relaxed);
    if procs.queue_len() == 0 {
        return;
    }
    for t in procs.displaceable() {
        threads::poke(ThreadId::from_raw(t as usize));
    }
}

/// Each processor's busy time before its current holder's turn (its
/// holders' time on it: `load`), and when the processors were made.
static BUSY: [AtomicU64; MAX] = [const { AtomicU64::new(0) }; MAX];
static MADE_NS: AtomicU64 = AtomicU64::new(0);

/// Thread `t` now holds processor `cpu` (under PROCS).
fn hold(t: &PerThread, cpu: u32, now: u64) {
    t.cpu.store(cpu, Relaxed);
    t.held_since.store(now, Relaxed);
}

/// Thread `t` gives processor `cpu` up (under PROCS): its turn goes to
/// its CPU time and to the processor's busy time.
fn unhold(t: &PerThread, cpu: u32, now: u64) {
    t.cpu.store(NONE, Relaxed);
    let turn = now.saturating_sub(t.held_since.load(Relaxed));
    t.held.fetch_add(turn, Relaxed);
    if let Some(b) = BUSY.get(cpu as usize) {
        b.fetch_add(turn, Relaxed);
    }
}

/// Thread `id`'s CPU time: the time it held processors, its current turn
/// included (Task Manager's CPU time on the web).
pub fn held_ns(id: ThreadId) -> u64 {
    threads::with_cpu(id, |t| {
        let turn = match t.cpu.load(Relaxed) {
            NONE => 0,
            _ => threads::raw_ns().saturating_sub(t.held_since.load(Relaxed)),
        };
        t.held.load(Relaxed) + turn
    })
    .unwrap_or(0)
}

/// Processor `cpu`'s (busy, idle) nanoseconds since the processors were
/// made: its holders' time on it, the current turn included.
pub fn load(cpu: usize) -> Option<(u64, u64)> {
    let p = PROCS.get()?;
    let procs = lock(p);
    let now = threads::raw_ns();
    let r = procs.running(u32::try_from(cpu).ok()?);
    let busy = BUSY.get(cpu)?.load(Relaxed)
        + r.map_or(0, |r| {
            let id = ThreadId::from_raw(r.tid as usize);
            threads::with_cpu(id, |t| now.saturating_sub(t.held_since.load(Relaxed))).unwrap_or(0)
        });
    let all = now.saturating_sub(MADE_NS.load(Relaxed));
    Some((busy.min(all), all.saturating_sub(busy)))
}

/// Gives `g`'s thread its processor (under PROCS).
fn deliver(g: Option<Grant>) {
    let Some(g) = g else { return };
    threads::with_cpu(ThreadId::from_raw(g.tid as usize), |t| {
        let now = threads::raw_ns();
        hold(t, g.cpu, now);
        t.switches.fetch_add(1, Relaxed);
        t.point_ns.store(now, Relaxed);
        t.granted_ns.store(now, Relaxed);
        if multiplexed() {
            publish(g.cpu, g.tid);
        } else {
            *t.grant.lock().unwrap_or_else(|e| e.into_inner()) = Some(g.cpu);
            t.granted.notify_all();
        }
    });
}

/// Processor `cpu` was given up: to `next`, or to nobody (under PROCS).
fn handed(cpu: u32, next: Option<Grant>) {
    match next {
        Some(_) => deliver(next),
        None => publish(cpu, 0),
    }
}

/// Waits for the processor a later step grants (the thread is queued):
/// one Worker per thread, on its condition variable; with Workers as
/// CPUs, its stack suspended until its processor's Worker resumes it.
fn wait_for_grant(t: &PerThread) {
    if multiplexed() {
        suspend(t);
        return;
    }
    let mut g = t.grant.lock().unwrap_or_else(|e| e.into_inner());
    while g.is_none() {
        g = t.granted.wait(g).unwrap_or_else(|e| e.into_inner());
    }
    *g = None;
    drop(g);
    handoff(t);
}

/// Workers as CPUs: suspends the calling thread's stack (it gave its
/// processor up and waits for its Worker's processor: a grant, or a
/// park's claim and then a grant); its Worker runs the next thread
/// meanwhile. Returns holding that processor again.
fn suspend(t: &PerThread) {
    suspend_watching(t, None);
}

/// `suspend`, for a parked thread with a watch (`park`): true when its
/// Worker resumed it for the watch (its deadline came or its word changed
/// while its processor was free), holding no processor; false when its
/// processor's grant resumed it.
fn suspend_watching(t: &PerThread, watch: Option<&Watch>) -> bool {
    let w = WORKER.get(HERE.with(Cell::get) as usize);
    if let Some(w) = w {
        w.suspends.fetch_add(1, Relaxed);
    }
    let (due, word, expected) = watch
        .map_or((None, 0, 0), |w| ((w.due_ns != u64::MAX).then_some(w.due_ns), w.word, w.expected));
    let fired = js::cpu_switch(due, word, expected);
    if let Some(w) = w {
        if fired { &w.watched } else { &w.resumes }.fetch_add(1, Relaxed);
    }
    if !fired {
        handoff(t);
    }
    t.point_ns.store(threads::raw_ns(), Relaxed);
    fired
}

/// The processor `t` may take while its stack lives: with Workers as
/// CPUs, its stack's Worker's; else any its mask allows.
fn bound(t: &PerThread) -> Option<u32> {
    let on = t.on.load(Relaxed);
    (multiplexed() && on != NONE).then_some(on)
}

/// Thread `t` (the caller) wants a processor: one at once, or a wait for
/// a grant.
fn acquire(me: ThreadId, t: &PerThread) {
    let Some(p) = PROCS.get() else { return };
    *t.grant.lock().unwrap_or_else(|e| e.into_inner()) = None;
    let last = t.last.load(Relaxed);
    let now = threads::raw_ns();
    let mut procs = lock(p);
    let got = procs.acquire_bound(
        tid(me),
        t.affinity.load(Relaxed),
        (last != NONE).then_some(last),
        bound(t),
        now,
    );
    settled(&procs);
    if let Acquired::Now(cpu) = got {
        hold(t, cpu, now);
        t.switches.fetch_add(1, Relaxed);
        t.point_ns.store(now, Relaxed);
        publish(cpu, tid(me));
    }
    drop(procs);
    if got == Acquired::Queued {
        wait_for_grant(t);
    }
}

/// A program thread starts (on its Worker, before its entry): it takes
/// processors from now on, beginning with one now. With Workers as CPUs
/// it holds one already (`admit`: that processor's Worker started it).
pub fn start_thread() {
    let me = threads::current();
    threads::with_cpu(me, |t| {
        if t.takes.load(Relaxed) && t.cpu.load(Relaxed) != NONE {
            return;
        }
        t.takes.store(true, Relaxed);
        acquire(me, t);
    });
}

/// Workers as CPUs: program thread `id` is made (`threads::spawn`): it
/// takes processors from now on, and the first it is given starts it on
/// that processor's Worker.
pub fn admit(id: ThreadId) {
    let Some(p) = PROCS.get() else { return };
    threads::with_cpu(id, |t| {
        t.takes.store(true, Relaxed);
        let now = threads::raw_ns();
        let mut procs = lock(p);
        if let Acquired::Now(cpu) = procs.acquire(tid(id), t.affinity.load(Relaxed), None, now) {
            deliver(Some(Grant { tid: tid(id), cpu, waited: 0 }));
        }
        settled(&procs);
    });
}

/// Workers as CPUs: the calling thread's stack begins on the Worker of the
/// processor it holds (a fresh thread's start; `restarted`: a moved
/// thread's restart): that Worker's counts, and `here`.
pub fn begin_here(restarted: bool) {
    let me = threads::current();
    let cpu = threads::with_cpu(me, |t| {
        let cpu = t.cpu.load(Relaxed);
        t.on.store(cpu, Relaxed);
        if let Some(w) = WORKER.get(cpu as usize) {
            if t.ran_on.fetch_or(1 << cpu, Relaxed) & (1 << cpu) == 0 {
                w.threads.fetch_add(1, Relaxed);
            }
            if restarted { &w.restarts } else { &w.starts }.fetch_add(1, Relaxed);
        }
        // Its stack ended on the processor it left last.
        if restarted && t.last.load(Relaxed) != cpu {
            CROSSED.fetch_add(1, Relaxed);
        }
        handoff(t);
        t.point_ns.store(threads::raw_ns(), Relaxed);
        cpu
    });
    HERE.with(|h| h.set(cpu.unwrap_or(NONE)));
}

/// Workers as CPUs: the interpreter state the calling thread kept when it
/// moved (`boundary`), for its restart on this Worker.
pub fn take_moved() -> Option<x64emu::Cpu> {
    threads::with_cpu(threads::current(), |t| {
        t.moved.lock().unwrap_or_else(|e| e.into_inner()).take().map(|c| *c)
    })
    .flatten()
}

/// Before the calling thread blocks (a wait, a sleep, a wait for the
/// page): gives its processor up. Whether it did (then `come_back` after
/// the block).
pub fn leave() -> bool {
    let me = threads::current();
    threads::with_cpu(me, |t| {
        let cpu = t.cpu.load(Relaxed);
        if !t.takes.load(Relaxed) || cpu == NONE {
            return false;
        }
        let held = LOCKS.with(Cell::get);
        if held != 0 {
            if !t.warned.swap(true, Relaxed) {
                let worker = if multiplexed() { " and blocks its Worker" } else { "" };
                crate::warn!(
                    "web: thread {} ({}) waits holding {held} spin locks: it keeps processor \
                     {cpu}{worker} while it waits (a lock held across a wait)",
                    me.as_usize(),
                    threads::name(me)
                );
            }
            return false;
        }
        let Some(p) = PROCS.get() else { return false };
        let mut procs = lock(p);
        let now = threads::raw_ns();
        unhold(t, cpu, now);
        t.last.store(cpu, Relaxed);
        let next = procs.release(cpu, now);
        settled(&procs);
        handed(cpu, next);
        true
    })
    .unwrap_or(false)
}

/// After a block `leave` gave the processor up for: takes one again.
pub fn come_back() {
    let me = threads::current();
    threads::with_cpu(me, |t| acquire(me, t));
}

/// Runs `f`, a block, off the processor (one Worker per thread: with
/// Workers as CPUs a block parks instead, `park`).
pub fn off<R>(f: impl FnOnce() -> R) -> R {
    let left = leave();
    let r = f();
    if left {
        come_back();
    }
    r
}

/// A scheduling point of the calling thread in the middle of the kernel
/// (`yielding`: NtYieldExecution or a zero delay): it hands its processor
/// on if it yields to a thread waiting for it, if its quantum is spent
/// while one waits, or (one Worker per thread) if its affinity no longer
/// allows it. With Workers as CPUs it then waits for its own processor
/// (its stack is on that Worker): its affinity moves it at its next
/// `boundary`.
pub fn point(yielding: bool) {
    let me = threads::current();
    threads::with_cpu(me, |t| {
        if let Some(got) = point_in(me, t, yielding, multiplexed()) {
            settle(t, got);
        }
    });
}

/// `point`'s look and the processors' step (`bind`: in the middle of the
/// kernel, bound to its Worker's processor): None if it keeps its
/// processor, else what it holds now (the next thread was given the one
/// it left).
fn point_in(me: ThreadId, t: &PerThread, yielding: bool, bind: bool) -> Option<Acquired> {
    let cpu = t.cpu.load(Relaxed);
    if cpu == NONE {
        return None;
    }
    let now = threads::raw_ns();
    t.point_ns.store(now, Relaxed);
    // Threads parked on this processor's Worker whose watch is due want it.
    due_on(cpu, now);
    let resched = t.resched.load(Relaxed);
    if (!resched || bind) && WAITING.load(Relaxed) == 0 {
        return None;
    }
    if LOCKS.with(Cell::get) != 0 {
        return None;
    }
    let p = PROCS.get()?;
    if !bind {
        t.resched.store(false, Relaxed);
    }
    let mut procs = lock(p);
    let Point::Moved { why, next, now: got } =
        procs.point_in(cpu, now, quantum_ns(), yielding, bind)
    else {
        return None;
    };
    settled(&procs);
    t.last.store(cpu, Relaxed);
    unhold(t, cpu, now);
    *t.grant.lock().unwrap_or_else(|e| e.into_inner()) = None;
    handed(cpu, next);
    if let Acquired::Now(c) = got {
        hold(t, c, now);
        t.switches.fetch_add(1, Relaxed);
        t.granted_ns.store(now, Relaxed);
        publish(c, tid(me));
    }
    drop(procs);
    if why == Moved::Migrated {
        crate::info!(
            "web: thread {} ({}) leaves processor {cpu}: its affinity no longer allows it",
            me.as_usize(),
            threads::name(me)
        );
    }
    Some(got)
}

/// After `point_in` moved the thread, on its own Worker: a processor at
/// once, or a wait for one.
fn settle(t: &PerThread, got: Acquired) {
    if got == Acquired::Queued {
        wait_for_grant(t);
    }
}

/// The calling thread between two instructions (`x64_interp::Host::
/// boundary`: `cpu` whole, no lock held): its scheduling point. With
/// Workers as CPUs a thread that gives its processor up here does not
/// wait on this Worker: it keeps `cpu`, its stack ends, and the processor
/// it is given next restarts it on its Worker (threads.rs `restart`).
pub fn boundary(cpu: &x64emu::Cpu) {
    let me = threads::current();
    let moving = threads::with_cpu(me, |t| {
        let got = point_in(me, t, false, false)?;
        if !multiplexed() {
            settle(t, got);
            return None;
        }
        let on = t.on.load(Relaxed);
        if got == Acquired::Now(on) {
            // Its own processor again.
            return None;
        }
        // Kept before its stack ends; a Worker that restarts it waits for
        // that end (its launch block's `live`).
        *t.moved.lock().unwrap_or_else(|e| e.into_inner()) = Some(Box::new(cpu.clone()));
        if let Some(w) = WORKER.get(on as usize) {
            w.moves.fetch_add(1, Relaxed);
        }
        // No stack binds it now: any processor its mask allows takes it.
        t.on.store(NONE, Relaxed);
        Some(())
    });
    if moving.flatten().is_some() {
        threads::moving(me);
        js::thread_move();
    }
}

/// The calling thread ends: its processor goes to the next.
pub fn exit_thread() {
    let me = threads::current();
    threads::with_cpu(me, |t| {
        if !t.takes.swap(false, Relaxed) {
            return;
        }
        let Some(p) = PROCS.get() else { return };
        let mut procs = lock(p);
        match t.cpu.load(Relaxed) {
            NONE => procs.forget(tid(me)),
            cpu => {
                let now = threads::raw_ns();
                unhold(t, cpu, now);
                let next = procs.release(cpu, now);
                handed(cpu, next);
            }
        }
        settled(&procs);
    });
}

/// Workers as CPUs: what a parked thread waits for besides a wake.
#[derive(Clone, Copy, Debug)]
pub enum Until {
    /// Nothing else.
    Woken,
    /// The programs' clock (`threads::ticks`) reaching a tick.
    Tick(u64),
    /// The page's clock (`threads::raw_ns`) reaching a time.
    Ns(u64),
    /// The 32-bit word at `addr` no longer holding `expected` (the page's
    /// answer: http.rs), or the page's clock reaching `until_ns`.
    Word { addr: usize, expected: u32, until_ns: u64 },
}

/// A parked thread's watch: when it is due on the page's clock (u64::MAX:
/// never), and the word it waits on (0: none) with the value it holds
/// meanwhile.
#[derive(Clone, Copy)]
struct Watch {
    tid: u32,
    due_ns: u64,
    word: usize,
    expected: u32,
}

/// While the programs' clock is under clock control a tick's time on the
/// page's clock is not known in advance (it may be advanced, or run at
/// another rate): a parked thread looks again at least this often, as one
/// Worker per thread's waits do (threads.rs `wait_on`).
const CONTROLLED_LOOK_NS: u64 = 2_000_000;

impl Watch {
    fn of(tid: u32, until: Until) -> Watch {
        let (due_ns, word, expected) = match until {
            Until::Woken => (u64::MAX, 0, 0),
            Until::Tick(t) => {
                let at = t.saturating_mul(1_000_000);
                let due = if crate::clockctl::armed() {
                    let now = threads::raw_ns();
                    now + at.saturating_sub(threads::monotonic_ns()).min(CONTROLLED_LOOK_NS)
                } else {
                    // The programs' clock is the page's.
                    at
                };
                (due, 0, 0)
            }
            Until::Ns(n) => (n, 0, 0),
            Until::Word { addr, expected, until_ns } => (until_ns, addr, expected),
        };
        Watch { tid, due_ns, word, expected }
    }

    fn watches(&self) -> bool {
        self.due_ns != u64::MAX || self.word != 0
    }

    /// Whether it is due at `now`: its time came, or its word changed.
    fn due(&self, now: u64) -> bool {
        if now >= self.due_ns {
            return true;
        }
        if self.word == 0 {
            return false;
        }
        // SAFETY: the address of a live, aligned 32-bit word the parked
        // thread waits on (http.rs's exchange, freed only after its
        // answer, by that thread once it runs again: after it took its
        // watch out of WATCHES under the same lock this is read under).
        let word = unsafe { &*(self.word as *const AtomicU32) };
        word.load(core::sync::atomic::Ordering::SeqCst) != self.expected
    }
}

/// Workers as CPUs: the watches of the threads parked on each processor's
/// Worker (their stacks are there), the earliest one's time (`DUE`, the
/// page's clock; u64::MAX: none) and how many watch a word (`WORDS`), so
/// that the processor's holder looks at them in one load at its points
/// (`due_on`); its Worker, while the processor is free, waits for them
/// itself (worker.mjs `cpuLoop`, from what `gala_cpu_switch` was given).
static WATCHES: [Mutex<Vec<Watch>>; MAX] = [const { Mutex::new(Vec::new()) }; MAX];
static DUE: [AtomicU64; MAX] = [const { AtomicU64::new(u64::MAX) }; MAX];
static WORDS: [AtomicU32; MAX] = [const { AtomicU32::new(0) }; MAX];

fn watches(k: u32) -> Option<MutexGuard<'static, Vec<Watch>>> {
    WATCHES.get(k as usize).map(|m| m.lock().unwrap_or_else(|e| e.into_inner()))
}

fn watch_add(k: u32, w: &Watch) {
    let Some(mut list) = watches(k) else { return };
    list.push(*w);
    DUE[k as usize].fetch_min(w.due_ns, Relaxed);
    if w.word != 0 {
        WORDS[k as usize].fetch_add(1, Relaxed);
    }
}

fn watch_remove(k: u32, tid: u32) {
    let Some(mut list) = watches(k) else { return };
    list.retain(|w| w.tid != tid);
    let due = list.iter().map(|w| w.due_ns).min().unwrap_or(u64::MAX);
    DUE[k as usize].store(due, Relaxed);
    WORDS[k as usize].store(list.iter().filter(|w| w.word != 0).count() as u32, Relaxed);
}

/// The holder of processor `k` at a scheduling point: a thread parked on
/// `k`'s Worker whose watch is due is claimed and wants `k` back (queued
/// for it, bound: the holder's point then hands `k` on as for any
/// waiting thread). While `k` is free its Worker sees the watches itself.
fn due_on(k: u32, now: u64) {
    let (Some(due), Some(words)) = (DUE.get(k as usize), WORDS.get(k as usize)) else { return };
    if due.load(Relaxed) > now && words.load(Relaxed) == 0 {
        return;
    }
    let ready: Vec<u32> = match watches(k) {
        Some(list) => list.iter().filter(|w| w.due(now)).map(|w| w.tid).collect(),
        None => return,
    };
    for t in ready {
        let id = ThreadId::from_raw(t as usize);
        if threads::with_cpu(id, claim) == Some(true) {
            WATCH_CLAIMS.fetch_add(1, Relaxed);
            unpark(id);
        }
    }
}

/// Parked threads claimed for their watch by their processor's holder
/// (`due_on`), not by their Worker.
static WATCH_CLAIMS: AtomicU64 = AtomicU64::new(0);

/// Workers as CPUs: gives the calling program thread's processor up for a
/// wait (`leave`), then parks it if `arm` (called once its processor is
/// given up, under the caller's own lock) still finds nothing to wait
/// for and marked it parked (`mark_parked`): its stack suspends until a
/// `claim` (a wake, or `until`: its Worker's look while the processor is
/// free, its holder's at a point, `due_on`) and its processor's return.
/// Else it takes its processor again at once. Returns holding it. false:
/// the thread cannot park (one Worker per thread, a helper thread, a spin
/// lock held): the caller blocks its Worker instead.
pub fn park(until: Until, arm: impl FnOnce(&PerThread) -> bool) -> bool {
    if !multiplexed() {
        return false;
    }
    let me = threads::current();
    let parked = threads::with_cpu(me, |t| {
        if !t.takes.load(Relaxed) || bound(t).is_none() || !leave() {
            return false;
        }
        if !arm(t) {
            acquire(me, t);
            return true;
        }
        // Its stack's Worker's processor: the one that takes it again.
        let k = t.on.load(Relaxed);
        let watch = Watch::of(tid(me), until);
        let watched = watch.watches();
        if watched {
            watch_add(k, &watch);
        }
        let fired = suspend_watching(t, watched.then_some(&watch));
        if watched {
            watch_remove(k, tid(me));
        }
        if fired {
            // Resumed by its Worker for its watch, holding no processor:
            // its own claim gives it its processor back; if a wake
            // claimed it first, that wake's grant resumes it.
            if claim(t) {
                acquire(me, t);
            } else {
                suspend(t);
            }
        }
        true
    });
    parked == Some(true)
}

/// Marks `t` parked (`park`'s `arm`, under the caller's lock).
pub fn mark_parked(t: &PerThread) {
    t.parked.store(true, Relaxed);
}

/// Claims a thread if it is parked (a park is claimed once): then the
/// caller gives it its processor back (`unpark`). For a wake, under the
/// lock the parker's `arm` took.
pub fn claim(t: &PerThread) -> bool {
    t.parked.swap(false, Relaxed)
}

/// A claimed parked thread wants its processor again: its stack's
/// Worker's, at once or as soon as it is given up.
pub fn unpark(id: ThreadId) {
    let Some(p) = PROCS.get() else { return };
    threads::with_cpu(id, |t| {
        let last = t.last.load(Relaxed);
        let now = threads::raw_ns();
        let mut procs = lock(p);
        let got = procs.acquire_bound(
            tid(id),
            t.affinity.load(Relaxed),
            (last != NONE).then_some(last),
            bound(t),
            now,
        );
        if let Acquired::Now(cpu) = got {
            deliver(Some(Grant { tid: tid(id), cpu, waited: 0 }));
        }
        settled(&procs);
    });
}

/// Thread `id` may run only on the processors of `mask` (0: all).
pub fn set_affinity(id: ThreadId, mask: u64) {
    let poke = threads::with_cpu(id, |t| {
        t.affinity.store(mask, Relaxed);
        if !t.takes.load(Relaxed) {
            return false;
        }
        let Some(p) = PROCS.get() else { return false };
        let mut procs = lock(p);
        match procs.set_mask(tid(id), mask, threads::raw_ns()) {
            Ok(granted) => {
                settled(&procs);
                deliver(granted);
                false
            }
            // On a processor it may no longer use: it moves at its next
            // scheduling point at a boundary (the calling thread's is its
            // system call's return).
            Err(_) => {
                t.resched.store(true, Relaxed);
                true
            }
        }
    });
    if poke == Some(true) && id != threads::current() {
        // Its translated code leaves at the next block, its interpreter
        // at the budget's end.
        threads::poke(id);
    }
}

/// The processor the calling thread is on (0 for a thread that takes
/// none: the NT layer's helpers).
pub fn current_cpu() -> u32 {
    threads::with_cpu(threads::current(), |t| t.cpu.load(Relaxed))
        .filter(|&c| c != NONE)
        .unwrap_or(0)
}

/// Thread `id`'s context switches (times it was given a processor).
pub fn switches(id: ThreadId) -> u32 {
    threads::with_cpu(id, |t| t.switches.load(Relaxed)).unwrap_or(0)
}

/// The tick thread's look (every 100 ms): a processor whose holder has
/// passed no scheduling point for STUCK_NS while threads wait for one (a
/// long system call, a block outside `leave`, with Workers as CPUs a
/// block that holds its Worker) is a warn line, once per processor and
/// holder.
pub fn watch() {
    let Some(p) = PROCS.get() else { return };
    if WAITING.load(Relaxed) == 0 {
        return;
    }
    let Ok(procs) = p.try_lock() else { return };
    let now = threads::raw_ns();
    for cpu in 0..procs.count() {
        let Some(r) = procs.running(cpu) else { continue };
        let id = ThreadId::from_raw(r.tid as usize);
        let Some(at) = threads::with_cpu(id, |t| t.point_ns.load(Relaxed)) else { continue };
        let key = (u64::from(cpu) << 32) | u64::from(r.tid);
        if now.saturating_sub(at) >= STUCK_NS && WARNED.swap(key, Relaxed) != key {
            crate::warn!(
                "web: processor {cpu}: thread {} ({}) has passed no scheduling point for {} ms \
                 while {} threads wait for a processor (a long system call, or a block that \
                 does not give the processor up)",
                r.tid,
                threads::name(id),
                now.saturating_sub(at) / 1_000_000,
                procs.queue_len()
            );
        }
    }
}

/// `processors: N; S switches (Q after waiting), P preempted, ...`.
pub fn report() -> String {
    let Some(p) = PROCS.get() else { return "processors: none made".into() };
    let procs = lock(p);
    let c = procs.counts();
    let longest = if c.queued == 0 {
        String::from("no thread waited for one")
    } else {
        alloc::format!(
            "longest wait for a processor {:.2} ms (thread {} {})",
            c.longest_wait as f64 / 1e6,
            c.longest_tid,
            threads::name(ThreadId::from_raw(c.longest_tid as usize))
        )
    };
    let handoffs = HANDOFFS.load(Relaxed);
    alloc::format!(
        "processors: {}; {} switches onto one ({} after waiting for one), {} preempted at a \
         quantum's end, {} moved by their affinity, {} yields handed on, {} moved to a free \
         processor for a thread that could take no other; {longest}; {} waiting now; {handoffs} \
         handoffs ({}), mean {:.1} us, longest {:.1} us; {}",
        procs.count(),
        c.switches,
        c.queued,
        c.preempted,
        c.migrated,
        c.yielded,
        c.displaced,
        procs.queue_len(),
        if multiplexed() { "stacks resumed or restarted" } else { "condition variables" },
        HANDOFF_NS.load(Relaxed).checked_div(handoffs).unwrap_or(0) as f64 / 1e3,
        HANDOFF_MAX.load(Relaxed) as f64 / 1e3,
        timed_report(),
    )
}

/// `workers: one per processor (why): N Workers ran T program threads
/// ...`: what each processor's Worker did (Workers as CPUs), or the
/// Workers of one per thread, and the helper threads' Workers.
pub fn workers_report() -> String {
    let (programs, helpers) = threads::program_and_helper_counts();
    let why = WHY.get().copied().unwrap_or("not chosen");
    if !multiplexed() {
        return alloc::format!(
            "workers: one per thread ({why}): {programs} program threads and {helpers} helper \
             threads, each on a Worker of its own"
        );
    }
    let n = count();
    let mut each = String::new();
    let mut moves = 0;
    for k in 0..n {
        let Some(w) = WORKER.get(k as usize) else { break };
        let (starts, resumes, restarts, watched) = (
            w.starts.load(Relaxed),
            w.resumes.load(Relaxed),
            w.restarts.load(Relaxed),
            w.watched.load(Relaxed),
        );
        moves += w.moves.load(Relaxed);
        each.push_str(&alloc::format!(
            "{}Worker {k}: {} threads, {} switches ({starts} starts, {resumes} resumes, \
             {restarts} restarts, {watched} for a parked thread's watch), {} suspensions, {} \
             stacks ended at a boundary",
            if k == 0 { "" } else { "; " },
            w.threads.load(Relaxed),
            starts + resumes + restarts + watched,
            w.suspends.load(Relaxed),
            w.moves.load(Relaxed),
        ));
    }
    alloc::format!(
        "workers: one per processor ({why}): {n} Workers ran {programs} program threads ({each}); \
         {moves} stacks ended at a boundary, {} of them restarted on another Worker; {} parked \
         threads claimed for their watch by their processor's holder; {helpers} helper threads \
         on Workers of their own",
        CROSSED.load(Relaxed),
        WATCH_CLAIMS.load(Relaxed),
    )
}

/// The state dump's lines: each processor's thread and the queue.
pub fn dump() {
    let Some(p) = PROCS.get() else { return };
    let Ok(procs) = p.try_lock() else {
        crate::info!("statedump: web: processors: their lock is held");
        return;
    };
    let now = threads::raw_ns();
    for cpu in 0..procs.count() {
        match procs.running(cpu) {
            Some(r) => crate::info!(
                "statedump: web: processor {cpu}: thread {} ({}) for {} ms",
                r.tid,
                threads::name(ThreadId::from_raw(r.tid as usize)),
                now.saturating_sub(r.since) / 1_000_000
            ),
            None => crate::info!("statedump: web: processor {cpu}: idle"),
        }
    }
    for q in procs.queue() {
        let bound = match q.bound {
            Some(b) => alloc::format!(", its stack on processor {b}'s Worker"),
            None => String::new(),
        };
        crate::info!(
            "statedump: web: waiting for a processor: thread {} ({}) for {} ms, mask {:#x}{bound}",
            q.tid,
            threads::name(ThreadId::from_raw(q.tid as usize)),
            now.saturating_sub(q.since) / 1_000_000,
            q.mask
        );
    }
}

/// A program thread's line of the state dump: its processor and its
/// Worker (`statedump: web: thread N (name): ...`).
pub fn dump_thread(id: ThreadId, name: &str, t: &PerThread) {
    if !t.takes.load(Relaxed) {
        return;
    }
    let cpu = t.cpu.load(Relaxed);
    let on = t.on.load(Relaxed);
    let state = if cpu != NONE {
        alloc::format!("on processor {cpu}")
    } else if t.parked.load(Relaxed) {
        String::from("parked (waiting)")
    } else {
        String::from("waiting for a processor")
    };
    let worker = if !multiplexed() {
        String::from("a Worker of its own")
    } else if t.moved.lock().map(|m| m.is_some()).unwrap_or(false) {
        String::from("no stack (moved: it restarts on the Worker of the processor it is given)")
    } else if on == NONE {
        String::from("no Worker yet (not started)")
    } else {
        alloc::format!("its stack on processor {on}'s Worker")
    };
    crate::info!("statedump: web: thread {} ({name}): {state}; {worker}", id.as_usize());
}
