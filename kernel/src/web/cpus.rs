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
//!   thread is parked (`park`): a wake, its deadline or its word (the tick
//!   thread's look, `watch_parked`) gives it its processor back. Helper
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
/// next: this one again, or another's Worker).
struct WorkerCounts {
    threads: AtomicU32,
    starts: AtomicU64,
    resumes: AtomicU64,
    restarts: AtomicU64,
    suspends: AtomicU64,
    moves: AtomicU64,
}

static WORKER: [WorkerCounts; MAX] = [const {
    WorkerCounts {
        threads: AtomicU32::new(0),
        starts: AtomicU64::new(0),
        resumes: AtomicU64::new(0),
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

/// Gives `g`'s thread its processor (under PROCS).
fn deliver(g: Option<Grant>) {
    let Some(g) = g else { return };
    threads::with_cpu(ThreadId::from_raw(g.tid as usize), |t| {
        let now = threads::raw_ns();
        t.cpu.store(g.cpu, Relaxed);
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
    let w = WORKER.get(HERE.with(Cell::get) as usize);
    if let Some(w) = w {
        w.suspends.fetch_add(1, Relaxed);
    }
    js::cpu_switch();
    if let Some(w) = w {
        w.resumes.fetch_add(1, Relaxed);
    }
    handoff(t);
    t.point_ns.store(threads::raw_ns(), Relaxed);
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
    WAITING.store(procs.queue_len() as u32, Relaxed);
    if let Acquired::Now(cpu) = got {
        t.cpu.store(cpu, Relaxed);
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
        WAITING.store(procs.queue_len() as u32, Relaxed);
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
        t.cpu.store(NONE, Relaxed);
        t.last.store(cpu, Relaxed);
        let next = procs.release(cpu, threads::raw_ns());
        WAITING.store(procs.queue_len() as u32, Relaxed);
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
    WAITING.store(procs.queue_len() as u32, Relaxed);
    t.last.store(cpu, Relaxed);
    t.cpu.store(NONE, Relaxed);
    *t.grant.lock().unwrap_or_else(|e| e.into_inner()) = None;
    handed(cpu, next);
    if let Acquired::Now(c) = got {
        t.cpu.store(c, Relaxed);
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
        match t.cpu.swap(NONE, Relaxed) {
            NONE => procs.forget(tid(me)),
            cpu => {
                let next = procs.release(cpu, threads::raw_ns());
                handed(cpu, next);
            }
        }
        WAITING.store(procs.queue_len() as u32, Relaxed);
    });
}

/// Workers as CPUs: what a parked thread waits for besides a wake (the
/// tick thread's look, `watch_parked`).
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

struct Watch {
    tid: u32,
    until: Until,
}

/// Parked threads with something to watch (a deadline, a word).
static PARKED: Mutex<Vec<Watch>> = Mutex::new(Vec::new());

/// Workers as CPUs: gives the calling program thread's processor up for a
/// wait (`leave`), then parks it if `arm` (called once its processor is
/// given up, under the caller's own lock) still finds nothing to wait
/// for and marked it parked (`mark_parked`): its stack suspends until a
/// `claim` (a wake, or `until`) and its processor's return. Else it takes
/// its processor again at once. Returns holding it. false: the thread
/// cannot park (one Worker per thread, a helper thread, a spin lock
/// held): the caller blocks its Worker instead.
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
        let watched = !matches!(until, Until::Woken);
        if watched {
            PARKED.lock().unwrap_or_else(|e| e.into_inner()).push(Watch { tid: tid(me), until });
        }
        suspend(t);
        if watched {
            PARKED.lock().unwrap_or_else(|e| e.into_inner()).retain(|w| w.tid != tid(me));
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
        WAITING.store(procs.queue_len() as u32, Relaxed);
    });
}

/// The tick thread's look (every millisecond, with Workers as CPUs): a
/// parked thread whose deadline passed or whose word changed is claimed
/// and given its processor back.
pub fn watch_parked() {
    if !multiplexed() {
        return;
    }
    let (now, tick) = (threads::raw_ns(), threads::ticks());
    let mut due: Vec<u32> = Vec::new();
    {
        let parked = PARKED.lock().unwrap_or_else(|e| e.into_inner());
        for w in parked.iter() {
            let ready = match w.until {
                Until::Woken => false,
                Until::Tick(t) => tick >= t,
                Until::Ns(n) => now >= n,
                Until::Word { addr, expected, until_ns } => {
                    // SAFETY: the address of a live, aligned 32-bit word
                    // the parked thread waits on (http.rs's exchange, freed
                    // only after its answer, by that thread once it runs
                    // again: after its entry here is gone).
                    let word = unsafe { &*(addr as *const AtomicU32) };
                    now >= until_ns || word.load(core::sync::atomic::Ordering::SeqCst) != expected
                }
            };
            if ready {
                due.push(w.tid);
            }
        }
    }
    for t in due {
        let id = ThreadId::from_raw(t as usize);
        if threads::with_cpu(id, claim) == Some(true) {
            unpark(id);
        }
    }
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
                WAITING.store(procs.queue_len() as u32, Relaxed);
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
         quantum's end, {} moved by their affinity, {} yields handed on; {longest}; {} waiting \
         now; {handoffs} handoffs ({}), mean {:.1} us, longest {:.1} us",
        procs.count(),
        c.switches,
        c.queued,
        c.preempted,
        c.migrated,
        c.yielded,
        procs.queue_len(),
        if multiplexed() { "stacks resumed or restarted" } else { "condition variables" },
        HANDOFF_NS.load(Relaxed).checked_div(handoffs).unwrap_or(0) as f64 / 1e3,
        HANDOFF_MAX.load(Relaxed) as f64 / 1e3,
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
        let (starts, resumes, restarts) =
            (w.starts.load(Relaxed), w.resumes.load(Relaxed), w.restarts.load(Relaxed));
        moves += w.moves.load(Relaxed);
        each.push_str(&alloc::format!(
            "{}Worker {k}: {} threads, {} switches ({starts} starts, {resumes} resumes, \
             {restarts} restarts), {} suspensions, {} stacks ended at a boundary",
            if k == 0 { "" } else { "; " },
            w.threads.load(Relaxed),
            starts + resumes + restarts,
            w.suspends.load(Relaxed),
            w.moves.load(Relaxed),
        ));
    }
    alloc::format!(
        "workers: one per processor ({why}): {n} Workers ran {programs} program threads ({each}); \
         {moves} stacks ended at a boundary, {} of them restarted on another Worker; {helpers} \
         helper threads on Workers of their own",
        CROSSED.load(Relaxed)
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
