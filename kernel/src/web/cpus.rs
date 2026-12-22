//! gala's processors on the page (ARCHITECTURE "The web platform",
//! "Processors"): a program thread runs its code and its system calls
//! only while it holds one of N processors (`cpus=`, else the host's
//! count), which `sched::cpus::Processors` hands out with the kernel
//! scheduler's policy (round robin, a quantum, affinity as a hard mask).
//! Each thread still has its Worker: one waiting for a processor blocks
//! there, on its own condition variable, until a thread that gives one up
//! grants it.
//!
//! Scheduling points, on the thread itself: a platform wait or sleep and
//! a wait for the page (`leave` .. `come_back`), a yield, its end, and
//! `point` at each system call's, exception's and interruption's return
//! and each budget's end of its interpreter, where a spent quantum (while
//! another thread waits for the processor) or an affinity that no longer
//! allows it moves it. The NT layer's helper threads (timers, the page's
//! input, the run thread) take no processor: they are the kernel's own
//! work, as the kernel's interrupts are.
//!
//! Invariant: a thread never gives its processor up while it holds a spin
//! lock (an `IrqMutex`; counted per thread, `lock_taken`): another thread
//! spinning on that lock may hold the processor it needs. One that would
//! keeps it, and says so (`web: thread N (name) waits holding K spin
//! locks`). A thread waiting for a processor is outside the interpreter
//! (`mm::reach`) and outside translated code (a shootdown never waits
//! for it).

use core::cell::Cell;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering::Relaxed};
use std::sync::{Condvar, Mutex, MutexGuard, OnceLock};

use crate::sched::ThreadId;
use crate::sched::cpus::{Acquired, Grant, Moved, Point, Processors};

use super::threads;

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
    /// Its affinity moved it off its processor: `point` moves it.
    resched: AtomicBool,
    /// When it last passed a scheduling point (`raw_ns`; the watchdog).
    point_ns: AtomicU64,
    /// The processor granted to it while it was queued.
    grant: Mutex<Option<u32>>,
    granted: Condvar,
    /// It waited holding a spin lock already (one warn line per thread).
    warned: AtomicBool,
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
        }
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

/// Gives `g`'s thread its processor (under PROCS).
fn deliver(g: Option<Grant>) {
    let Some(g) = g else { return };
    threads::with_cpu(ThreadId::from_raw(g.tid as usize), |t| {
        t.cpu.store(g.cpu, Relaxed);
        t.switches.fetch_add(1, Relaxed);
        t.point_ns.store(threads::raw_ns(), Relaxed);
        *t.grant.lock().unwrap_or_else(|e| e.into_inner()) = Some(g.cpu);
        t.granted.notify_all();
    });
}

/// Waits for the processor a later step grants (the thread is queued).
fn wait_for_grant(t: &PerThread) {
    let mut g = t.grant.lock().unwrap_or_else(|e| e.into_inner());
    while g.is_none() {
        g = t.granted.wait(g).unwrap_or_else(|e| e.into_inner());
    }
    *g = None;
}

/// Thread `t` (the caller) wants a processor: one at once, or a wait for
/// a grant.
fn acquire(me: ThreadId, t: &PerThread) {
    let Some(p) = PROCS.get() else { return };
    *t.grant.lock().unwrap_or_else(|e| e.into_inner()) = None;
    let last = t.last.load(Relaxed);
    let now = threads::raw_ns();
    let mut procs = lock(p);
    let got = procs.acquire(tid(me), t.affinity.load(Relaxed), (last != NONE).then_some(last), now);
    WAITING.store(procs.queue_len() as u32, Relaxed);
    drop(procs);
    match got {
        Acquired::Now(cpu) => {
            t.cpu.store(cpu, Relaxed);
            t.switches.fetch_add(1, Relaxed);
            t.point_ns.store(now, Relaxed);
        }
        Acquired::Queued => wait_for_grant(t),
    }
}

/// A program thread starts (on its Worker, before its entry): it takes
/// processors from now on, beginning with one now.
pub fn start_thread() {
    let me = threads::current();
    threads::with_cpu(me, |t| {
        t.takes.store(true, Relaxed);
        acquire(me, t);
    });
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
                crate::warn!(
                    "web: thread {} ({}) waits holding {held} spin locks: it keeps processor \
                     {cpu} while it waits (a lock held across a wait)",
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
        deliver(next);
        true
    })
    .unwrap_or(false)
}

/// After a block `leave` gave the processor up for: takes one again.
pub fn come_back() {
    let me = threads::current();
    threads::with_cpu(me, |t| acquire(me, t));
}

/// Runs `f`, a block, off the processor.
pub fn off<R>(f: impl FnOnce() -> R) -> R {
    let left = leave();
    let r = f();
    if left {
        come_back();
    }
    r
}

/// A scheduling point of the calling thread (a system call's return, a
/// budget's end; `yielding`: NtYieldExecution or a zero delay): it hands
/// its processor on if its quantum is spent and another thread waits for
/// it, if it yields to one, or if its affinity no longer allows it.
pub fn point(yielding: bool) {
    let me = threads::current();
    threads::with_cpu(me, |t| {
        let cpu = t.cpu.load(Relaxed);
        if cpu == NONE {
            return;
        }
        let now = threads::raw_ns();
        t.point_ns.store(now, Relaxed);
        let resched = t.resched.load(Relaxed);
        if !resched && WAITING.load(Relaxed) == 0 {
            return;
        }
        if LOCKS.with(Cell::get) != 0 {
            return;
        }
        let Some(p) = PROCS.get() else { return };
        t.resched.store(false, Relaxed);
        let mut procs = lock(p);
        let Point::Moved { why, next, now: got } = procs.point(cpu, now, quantum_ns(), yielding)
        else {
            return;
        };
        WAITING.store(procs.queue_len() as u32, Relaxed);
        t.last.store(cpu, Relaxed);
        t.cpu.store(NONE, Relaxed);
        *t.grant.lock().unwrap_or_else(|e| e.into_inner()) = None;
        deliver(next);
        drop(procs);
        if why == Moved::Migrated {
            crate::info!(
                "web: thread {} ({}) leaves processor {cpu}: its affinity no longer allows it",
                me.as_usize(),
                threads::name(me)
            );
        }
        match got {
            Acquired::Now(c) => {
                t.cpu.store(c, Relaxed);
                t.switches.fetch_add(1, Relaxed);
            }
            Acquired::Queued => wait_for_grant(t),
        }
    });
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
            cpu => deliver(procs.release(cpu, threads::raw_ns())),
        }
        WAITING.store(procs.queue_len() as u32, Relaxed);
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
                WAITING.store(procs.queue_len() as u32, Relaxed);
                deliver(granted);
                false
            }
            // On a processor it may no longer use: it moves at its next
            // scheduling point (the calling thread's is its system call's
            // return).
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
/// long system call, a block outside `leave`) is a warn line, once per
/// processor and holder.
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
pub fn report() -> alloc::string::String {
    let Some(p) = PROCS.get() else { return "processors: none made".into() };
    let procs = lock(p);
    let c = procs.counts();
    let longest = if c.queued == 0 {
        alloc::string::String::from("no thread waited for one")
    } else {
        alloc::format!(
            "longest wait for a processor {:.2} ms (thread {} {})",
            c.longest_wait as f64 / 1e6,
            c.longest_tid,
            threads::name(ThreadId::from_raw(c.longest_tid as usize))
        )
    };
    alloc::format!(
        "processors: {}; {} switches onto one ({} after waiting for one), {} preempted at a \
         quantum's end, {} moved by their affinity, {} yields handed on; {longest}; {} waiting \
         now",
        procs.count(),
        c.switches,
        c.queued,
        c.preempted,
        c.migrated,
        c.yielded,
        procs.queue_len()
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
        crate::info!(
            "statedump: web: waiting for a processor: thread {} ({}) for {} ms, mask {:#x}",
            q.tid,
            threads::name(ThreadId::from_raw(q.tid as usize)),
            now.saturating_sub(q.since) / 1_000_000,
            q.mask
        );
    }
}
