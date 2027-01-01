//! The browser's threads, waits and clock: Web Workers on the one shared
//! memory, a mutex and condition variable per thread for
//! `prepare_wait`/`wait`/`wake` (the standard library's, which wait with
//! `memory.atomic.wait32`), and the page's clocks. As gala-um's threads
//! (kernel/src/hosted/threads.rs), with Workers for host threads.
//!
//! A thread is made here (its id, its stack and its thread-local storage
//! from the heap). A helper thread, and a program thread with one Worker
//! per thread, is started by the page: `js::spawn` hands it to one of
//! the page's started Workers (its pool: the module already
//! instantiated, waiting for a thread), or, when none is idle, asks the
//! page's main thread for a new Worker. Either sets its stack pointer and
//! storage and calls `gala_thread_start(id)` (wasm/src/lib.rs), which is
//! `start` here. With Workers as CPUs (cpus.rs) a program thread is
//! admitted to the processors instead, and the Worker of the first
//! processor it is given starts it from its launch block (`Launch`); a
//! wait parks it (`park_wait`) instead of blocking a Worker. How long a
//! start took is the thread's start latency (`StartStats`: the end-of-run
//! report and the state dump; a slow one is a warn line).
//! A thread's stack has no guard page: a canary at its end is checked at
//! every wait, so an overflow is reported instead of corrupting the heap
//! silently.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::mem::ManuallyDrop;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::Duration;

use crate::mm::heap::KArcCell;
use crate::nt::object::{KObject, ObjectRef};
use crate::sched::{SpawnError, ThreadId, WakeReason};

use super::{cpus, js};

/// Each thread's stack (the boot thread's is the module's own, 1 MiB).
pub const STACK: usize = 1 << 20;

/// The canary at the low end of a thread's stack (`check_stack`).
const CANARY: u64 = 0x6761_6c61_5f73_7461; // "gala_sta"
const CANARY_WORDS: usize = 8;

/// A program thread's launch block (Workers as CPUs): what a processor's
/// Worker reads when the processor's word names it (cpus.rs `RUN`;
/// worker.mjs `cpuLoop`, its `LAUNCH` offsets): the thread, its stack's
/// top, its storage, how it starts (`FRESH`: `gala_thread_start`, its
/// storage initialized; `RESTART`: `gala_thread_resume`, its storage
/// kept), and whether a stack of it lives (1 from a Worker's start of it
/// to that stack's end: a Worker that would start it waits for 0, so a
/// moved thread never runs on two stacks; with a Worker of its own, 1
/// from `spawn` until that Worker left its stack after its end; an ended
/// thread's stack is freed at 0: `reclaim`).
#[repr(C)]
pub struct Launch {
    tid: AtomicU32,
    top: AtomicU32,
    tls: AtomicU32,
    state: AtomicU32,
    live: AtomicU32,
}

const FRESH: u32 = 0;
const RESTART: u32 = 1;

#[derive(Default)]
struct WaitState {
    woken: bool,
    deadline: Option<u64>,
}

/// What a new thread runs, until it has started.
type Start = Box<dyn FnOnce() + Send>;

struct Slot {
    name: &'static str,
    state: Mutex<WaitState>,
    wake: Condvar,
    /// The thread's entry, taken by `start`.
    start: Mutex<Option<Start>>,
    /// The low end of its stack (0: the boot thread's, the module's own).
    stack_low: usize,
    /// `Threads::interrupt` asked it to pass through the user-return hook
    /// (taken by its interpreter between budgets: `take_interrupt`).
    interrupted: AtomicBool,
    /// The same request as translated code reads it (jit.rs: nonzero,
    /// it leaves at its next block's entry): set and cleared with
    /// `interrupted`, its address stable (a slot is never freed).
    stop: AtomicU32,
    /// When `spawn` handed it to the page (`raw_ns`; 0: the boot thread)
    /// and how (`js::Started`).
    made_ns: AtomicU64,
    how: AtomicU32,
    /// Its processor (a program thread's: cpus.rs).
    cpu: cpus::PerThread,
    /// A program thread (else a helper, or the boot thread).
    program: bool,
    /// Its launch block (Workers as CPUs; its `live` word is also how a
    /// Worker of one thread says it left the thread's stack).
    launch: Launch,
    /// Its stack and storage, freed once it ended and no Worker is on
    /// them (`reclaim`); None for the boot thread and once freed.
    owned: Mutex<Option<Owned>>,
}

/// A thread's stack and thread-local storage, from the heap.
struct Owned {
    /// Held to be freed: the thread reaches it by its stack pointer.
    _stack: Vec<u64>,
    tls: Option<(core::ptr::NonNull<u8>, core::alloc::Layout)>,
}

// SAFETY: the storage pointer is the thread's block from the global
// allocator, freed once (`reclaim`) by whichever thread finds the thread
// ended; nothing else reaches it through this value.
unsafe impl Send for Owned {}

impl Drop for Owned {
    fn drop(&mut self) {
        if let Some((p, layout)) = self.tls.take() {
            // SAFETY: allocated by `spawn_in` with this layout, freed here
            // once; its thread has ended and no Worker is on it.
            unsafe { std::alloc::dealloc(p.as_ptr(), layout) };
        }
    }
}

static SLOTS: Mutex<Vec<Arc<Slot>>> = Mutex::new(Vec::new());

/// Ended threads whose stacks are not freed yet (`reclaim`).
static ENDED: Mutex<Vec<Arc<Slot>>> = Mutex::new(Vec::new());

/// Thread stacks made, and freed after their threads ended (the end of
/// run's `web: thread stacks:` line).
static STACKS_MADE: AtomicU64 = AtomicU64::new(0);
static STACKS_FREED: AtomicU64 = AtomicU64::new(0);
/// The most stacks held at once (made, not yet freed).
static STACKS_PEAK: AtomicU64 = AtomicU64::new(0);
/// Ended threads whose stacks could not be listed for freeing (no
/// memory): kept for good.
static STACKS_LOST: AtomicU64 = AtomicU64::new(0);

std::thread_local! {
    static CURRENT: core::cell::Cell<Option<ThreadId>> = const { core::cell::Cell::new(None) };
    /// The thread's NT object (`Threads::set_object`), taken out by the
    /// thread's exit: its storage is freed without running a destructor.
    static OBJECT: ManuallyDrop<KArcCell<KObject>> =
        const { ManuallyDrop::new(KArcCell::empty()) };
}

fn new_slot(name: &'static str, start: Option<Start>, stack_low: usize, program: bool) -> ThreadId {
    let mut slots = SLOTS.lock().unwrap_or_else(|e| e.into_inner());
    let tid = slots.len() as u32 + 1;
    slots.push(Arc::new(Slot {
        name,
        state: Mutex::new(WaitState::default()),
        wake: Condvar::new(),
        start: Mutex::new(start),
        stack_low,
        interrupted: AtomicBool::new(false),
        stop: AtomicU32::new(0),
        made_ns: AtomicU64::new(0),
        how: AtomicU32::new(0),
        cpu: cpus::PerThread::new(),
        program,
        launch: Launch {
            tid: AtomicU32::new(tid),
            top: AtomicU32::new(0),
            tls: AtomicU32::new(0),
            state: AtomicU32::new(FRESH),
            live: AtomicU32::new(0),
        },
        owned: Mutex::new(None),
    }));
    // Id 0 is never used (the kernel's boot thread).
    ThreadId::from_raw(slots.len())
}

/// The address of thread `id`'s launch block (cpus.rs's `RUN`).
pub(super) fn launch(id: ThreadId) -> usize {
    slot(id).map_or(0, |s| &s.launch as *const Launch as usize)
}

/// Thread `id` (the caller) moves (cpus.rs `boundary`): the Worker that
/// takes it next restarts it from what it kept.
pub(super) fn moving(id: ThreadId) {
    if let Some(s) = slot(id) {
        s.launch.state.store(RESTART, Relaxed);
    }
}

/// The program threads and helper threads made so far.
pub fn program_and_helper_counts() -> (usize, usize) {
    let slots = SLOTS.lock().unwrap_or_else(|e| e.into_inner());
    let programs = slots.iter().filter(|s| s.program).count();
    // The boot thread (no stack of its own) is neither.
    let helpers = slots.iter().filter(|s| !s.program && s.stack_low != 0).count();
    (programs, helpers)
}

/// The state dump's line of each program thread: its processor and its
/// Worker (cpus.rs `dump_thread`).
pub fn dump() {
    let slots: Vec<Arc<Slot>> = SLOTS.lock().unwrap_or_else(|e| e.into_inner()).clone();
    for (i, s) in slots.iter().enumerate() {
        cpus::dump_thread(ThreadId::from_raw(i + 1), s.name, &s.cpu);
    }
}

fn slot(id: ThreadId) -> Option<Arc<Slot>> {
    SLOTS.lock().unwrap_or_else(|e| e.into_inner()).get(id.as_usize().checked_sub(1)?).cloned()
}

/// `f` on thread `id`'s processor state (cpus.rs), if it has a slot.
pub(super) fn with_cpu<R>(id: ThreadId, f: impl FnOnce(&cpus::PerThread) -> R) -> Option<R> {
    slot(id).map(|s| f(&s.cpu))
}

/// The calling thread's id (the boot thread gets one on first use).
pub fn current() -> ThreadId {
    CURRENT.with(|c| match c.get() {
        Some(id) => id,
        None => {
            let id = new_slot("boot", None, 0, false);
            c.set(Some(id));
            id
        }
    })
}

/// Sets what the calling thread is to the NT layer.
pub fn set_object(object: Option<ObjectRef>) {
    let _before = OBJECT.with(|o| o.replace(object));
}

/// What it is.
pub fn object() -> Option<ObjectRef> {
    // SAFETY: the cell is this thread's alone, and it is not replacing it:
    // it is here.
    OBJECT.with(|o| unsafe { o.get() })
}

/// The calling thread's id, if it has one (no new id is made).
pub fn current_if_known() -> Option<ThreadId> {
    CURRENT.with(core::cell::Cell::get)
}

/// Thread `id`'s name (the page's messages, the log).
pub fn name(id: ThreadId) -> &'static str {
    slot(id).map_or("?", |s| s.name)
}

/// Threads made so far (the boot's statistics line).
pub fn count() -> usize {
    SLOTS.lock().unwrap_or_else(|e| e.into_inner()).len()
}

/// Starts `entry(arg)` on a new helper thread (a Worker of its own, the
/// page's); `setup` runs first on it.
pub fn spawn(
    name: &'static str,
    entry: fn(usize),
    arg: usize,
    setup: impl FnOnce() + Send + 'static,
) -> Result<ThreadId, SpawnError> {
    spawn_in(name, entry, arg, setup, false)
}

/// Starts `entry(arg)` on a new program thread (`setup` first): a Worker
/// of its own, or with Workers as CPUs the Worker of the first processor
/// it is given.
pub fn spawn_program(
    name: &'static str,
    entry: fn(usize),
    arg: usize,
    setup: impl FnOnce() + Send + 'static,
) -> Result<ThreadId, SpawnError> {
    spawn_in(name, entry, arg, setup, true)
}

fn spawn_in(
    name: &'static str,
    entry: fn(usize),
    arg: usize,
    setup: impl FnOnce() + Send + 'static,
    program: bool,
) -> Result<ThreadId, SpawnError> {
    // Ended threads' stacks first: what they free may serve this one.
    reclaim();
    let mut stack: Vec<u64> = Vec::new();
    stack.try_reserve_exact(STACK / 8).map_err(|_| SpawnError::OutOfMemory)?;
    stack.resize(STACK / 8, 0);
    stack[..CANARY_WORDS].fill(CANARY);
    // The thread's until it ended and its Worker left it (`reclaim`).
    let low = stack.as_ptr() as usize;
    let (size, align) = js::tls_layout();
    let mut owned = Owned { _stack: stack, tls: None };
    let tls = if size == 0 {
        0
    } else {
        let layout = core::alloc::Layout::from_size_align(size, align.max(1))
            .map_err(|_| SpawnError::OutOfMemory)?;
        // SAFETY: a non-zero size; the thread's storage, freed with
        // `owned`.
        let p = unsafe { std::alloc::alloc_zeroed(layout) };
        let Some(p) = core::ptr::NonNull::new(p) else { return Err(SpawnError::OutOfMemory) };
        owned.tls = Some((p, layout));
        p.as_ptr() as usize
    };
    let run: Start = Box::new(move || {
        setup();
        entry(arg);
    });
    let id = new_slot(name, Some(run), low, program);
    // The stack grows down from its top, 16-byte aligned.
    let top = (low + STACK) & !15;
    let Ok(raw) = u32::try_from(id.as_usize()) else { return Err(SpawnError::OutOfMemory) };
    let made = slot(id);
    if let Some(s) = &made {
        s.made_ns.store(raw_ns(), Relaxed);
        s.launch.top.store(top as u32, Relaxed);
        s.launch.tls.store(tls as u32, Relaxed);
        *s.owned.lock().unwrap_or_else(|e| e.into_inner()) = Some(owned);
        let made = STACKS_MADE.fetch_add(1, Relaxed) + 1;
        STACKS_PEAK.fetch_max(made.saturating_sub(STACKS_FREED.load(Relaxed)), Relaxed);
        if !(program && cpus::multiplexed()) {
            // A Worker of its own is on its stack from its start until it
            // ended (worker.mjs clears the word then: `gala_thread_live`).
            // With Workers as CPUs a processor's Worker sets it and
            // clears it each time it runs the thread's stack.
            s.launch.live.store(1, Relaxed);
        }
    }
    if program && cpus::multiplexed() {
        // Its first processor's Worker starts it (cpus.rs `RUN`).
        if let Some(s) = &made {
            s.how.store(CPU_STARTED, Relaxed);
        }
        STARTS.cpus.given.fetch_add(1, Relaxed);
        cpus::admit(id);
        return Ok(id);
    }
    // The page may start it before this returns: what it says of how is
    // recorded after, and `start` waits for nothing of it.
    let how = js::spawn(raw, top, tls, name);
    if how == js::Started::Not {
        crate::warn!("web: the page could not start thread {raw} ({name})");
        // Never started: its stack is free at once.
        if let Some(s) = &made {
            s.launch.live.store(0, Relaxed);
            if s.owned.lock().unwrap_or_else(|e| e.into_inner()).take().is_some() {
                STACKS_FREED.fetch_add(1, Relaxed);
            }
        }
        return Err(SpawnError::OutOfMemory);
    }
    if let Some(s) = &made {
        s.how.store(how as u32, Relaxed);
    }
    match how {
        js::Started::Pool => STARTS.pooled.given.fetch_add(1, Relaxed),
        _ => STARTS.fresh.given.fetch_add(1, Relaxed),
    };
    Ok(id)
}

/// A thread whose start took longer than this is a warn line: a program
/// that gives a new thread a moment to block (iocp_test, wait_test: 20
/// ms) sees it late.
const SLOW_START_NS: u64 = 10_000_000;

/// The start latencies (from `spawn` to `start`) of one kind of start.
pub struct Latency {
    /// Handed over / started; the sum and the longest of their
    /// latencies, and the longest's thread id; how many took over
    /// SLOW_START_NS.
    given: AtomicU32,
    started: AtomicU32,
    sum_ns: AtomicU64,
    max_ns: AtomicU64,
    max_id: AtomicU32,
    slow: AtomicU32,
}

impl Latency {
    const fn new() -> Latency {
        Latency {
            given: AtomicU32::new(0),
            started: AtomicU32::new(0),
            sum_ns: AtomicU64::new(0),
            max_ns: AtomicU64::new(0),
            max_id: AtomicU32::new(0),
            slow: AtomicU32::new(0),
        }
    }

    fn record(&self, id: u32, latency: u64) {
        self.started.fetch_add(1, Relaxed);
        self.sum_ns.fetch_add(latency, Relaxed);
        if self.max_ns.fetch_max(latency, Relaxed) < latency {
            self.max_id.store(id, Relaxed);
        }
        if latency > SLOW_START_NS {
            self.slow.fetch_add(1, Relaxed);
        }
    }
}

/// `G given, S started, mean M ms, longest L ms (thread N name), K over
/// 10 ms`.
impl core::fmt::Display for Latency {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let started = u64::from(self.started.load(Relaxed));
        let ms = |ns: u64| ns as f64 / 1e6;
        let max_id = self.max_id.load(Relaxed);
        write!(
            f,
            "{} given, {started} started, mean {:.2} ms, longest {:.2} ms (thread {max_id} {}), \
             {} over {} ms",
            self.given.load(Relaxed),
            ms(self.sum_ns.load(Relaxed).checked_div(started).unwrap_or(0)),
            ms(self.max_ns.load(Relaxed)),
            name(ThreadId::from_raw(max_id as usize)),
            self.slow.load(Relaxed),
            SLOW_START_NS / 1_000_000,
        )
    }
}

/// How the page started the threads it was given (`spawn`, `start`): on
/// the started Workers of its pool, on new ones, or (Workers as CPUs) on
/// the Worker of the first processor a program thread was given.
pub struct StartStats {
    pooled: Latency,
    fresh: Latency,
    cpus: Latency,
}

pub static STARTS: StartStats =
    StartStats { pooled: Latency::new(), fresh: Latency::new(), cpus: Latency::new() };

/// `Slot::how` of a program thread its processor's Worker starts.
const CPU_STARTED: u32 = 3;

/// `thread starts: on the pool's Workers ...; on new Workers ...[; on
/// processors' Workers ...]`.
impl core::fmt::Display for StartStats {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "thread starts: on the pool's Workers {}; on new Workers {}",
            self.pooled, self.fresh
        )?;
        if cpus::multiplexed() {
            write!(f, "; on processors' Workers {}", self.cpus)?;
        }
        Ok(())
    }
}

/// A new thread's start (`gala_thread_start`, on its Worker): runs what
/// `spawn` was given, then ends the thread.
pub fn start(id: u32) -> ! {
    let raw = id;
    let id = ThreadId::from_raw(id as usize);
    CURRENT.with(|c| c.set(Some(id)));
    if let Some(s) = slot(id) {
        let latency = raw_ns().saturating_sub(s.made_ns.load(Relaxed));
        let how = s.how.load(Relaxed);
        if how == CPU_STARTED {
            // On the Worker of the processor it was given: its wait for
            // one is part of its latency, which is no Worker's.
            STARTS.cpus.record(raw, latency);
            cpus::begin_here(false);
            let run = s.start.lock().unwrap_or_else(|e| e.into_inner()).take();
            match run {
                Some(run) => run(),
                None => crate::error!("web: thread {raw} started with nothing to run"),
            }
            exit()
        }
        let fresh = how == js::Started::Fresh as u32;
        if fresh { &STARTS.fresh } else { &STARTS.pooled }.record(raw, latency);
        if latency > SLOW_START_NS {
            // `how` may not be stored yet when the start beat `spawn`'s
            // return: then it was the pool's (a new Worker cannot). A new
            // Worker is slow by nature (the page makes it and it
            // instantiates the module: the boot's threads, before the
            // pool's Workers are ready, and any made while none is idle);
            // a pool Worker that was slow is what to look into (the
            // page's process busy?).
            let (ms, name) = (latency as f64 / 1e6, s.name);
            if fresh {
                crate::info!(
                    "web: thread {raw} ({name}) started {ms:.1} ms after it was made, on a \
                     new Worker (no started one was idle)"
                );
            } else {
                crate::warn!(
                    "web: thread {raw} ({name}) started {ms:.1} ms after it was made, on a \
                     started Worker of the pool"
                );
            }
        }
    }
    let run = slot(id).and_then(|s| s.start.lock().unwrap_or_else(|e| e.into_inner()).take());
    match run {
        Some(run) => run(),
        None => crate::error!("web: thread {} started with nothing to run", id.as_usize()),
    }
    exit()
}

/// A moved program thread's restart (`gala_thread_resume`, Workers as
/// CPUs), on the Worker of the processor it was given, on its own stack
/// and storage (kept: `CURRENT` is its id already): its program code goes
/// on from the interpreter state it kept (cpus.rs `boundary`).
pub fn restart(id: u32) -> ! {
    if current_if_known() != Some(ThreadId::from_raw(id as usize)) {
        crate::error!(
            "web: thread {id} restarted on storage that is thread {:?}'s",
            current_if_known().map(ThreadId::as_usize)
        );
    }
    cpus::begin_here(true);
    match cpus::take_moved() {
        Some(cpu) => super::entry::resume_user(cpu),
        None => {
            crate::error!("web: thread {id} restarted with no state kept to go on from");
            exit()
        }
    }
}

/// Ends the calling thread: its processor goes to the next thread, its
/// Worker unwinds and closes (with Workers as CPUs, its stack ends and
/// its processor's Worker runs the next). Its stack and storage are
/// freed by the next `reclaim` after its Worker left them.
pub fn exit() -> ! {
    if let Some(s) = current_if_known().and_then(slot)
        && s.stack_low != 0
    {
        // What its storage points to, before the storage goes (freeing
        // it runs no thread-local destructor).
        super::jit::thread_ended();
        let mut ended = ENDED.lock().unwrap_or_else(|e| e.into_inner());
        if ended.try_reserve(1).is_ok() {
            ended.push(s);
        } else {
            STACKS_LOST.fetch_add(1, Relaxed);
            drop(ended);
            crate::warn!(
                "web: thread {} ({}) ended with no memory to list its stack for freeing: its {} \
                 KiB are kept for good",
                s.launch.tid.load(Relaxed),
                s.name,
                STACK / 1024
            );
        }
    }
    cpus::exit_thread();
    js::thread_exit()
}

/// Frees the stacks and storage of ended threads that no Worker is on
/// any more (their launch block's `live` word 0): a Worker of one
/// thread clears it once the thread's stack unwound (worker.mjs, after
/// `gala_thread_exit`'s exception), a processor's Worker when the
/// thread's stack ended. The thread's slot stays (its id and `stop`
/// word are never reused).
pub fn reclaim() {
    let gone: Vec<Arc<Slot>> = {
        let mut ended = ENDED.lock().unwrap_or_else(|e| e.into_inner());
        let mut gone = Vec::new();
        if gone.try_reserve(ended.len()).is_err() {
            return;
        }
        ended.retain(|s| {
            let left = s.launch.live.load(core::sync::atomic::Ordering::Acquire) == 0;
            if left {
                gone.push(s.clone());
            }
            !left
        });
        gone
    };
    for s in gone {
        if s.owned.lock().unwrap_or_else(|e| e.into_inner()).take().is_some() {
            STACKS_FREED.fetch_add(1, Relaxed);
        }
    }
}

/// The address of thread `id`'s `live` word (`gala_thread_live`, for a
/// Worker of one thread to clear once it left the thread's stack).
pub fn live_word(id: u32) -> usize {
    slot(ThreadId::from_raw(id as usize)).map_or(0, |s| &s.launch.live as *const AtomicU32 as usize)
}

/// `thread stacks: M made, F freed after their threads ended, H held
/// (K KiB with their storage), at most P at once, W of ended threads
/// waiting for their Worker to leave them[, L kept for good]` (`reclaim`
/// first).
pub fn stacks_report() -> impl core::fmt::Display {
    reclaim();
    let made = STACKS_MADE.load(Relaxed);
    let freed = STACKS_FREED.load(Relaxed);
    let waiting = ENDED.lock().unwrap_or_else(|e| e.into_inner()).len();
    let lost = STACKS_LOST.load(Relaxed);
    let held = made.saturating_sub(freed);
    let (size, _) = js::tls_layout();
    let kib = held * (STACK + size) as u64 / 1024;
    let peak = STACKS_PEAK.load(Relaxed);
    struct Line(u64, u64, u64, u64, u64, usize, u64);
    impl core::fmt::Display for Line {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            let Line(made, freed, held, kib, peak, waiting, lost) = *self;
            write!(
                f,
                "thread stacks: {made} made, {freed} freed after their threads ended, {held} \
                 held ({kib} KiB with their storage), at most {peak} at once, {waiting} of \
                 ended threads waiting for their Worker to leave them"
            )?;
            if lost > 0 {
                write!(f, ", {lost} kept for good (no memory to list them)")?;
            }
            Ok(())
        }
    }
    Line(made, freed, held, kib, peak, waiting, lost)
}

/// Panics if the calling thread's stack overflowed into its canary.
fn check_stack(s: &Slot) {
    if s.stack_low == 0 {
        return;
    }
    // SAFETY: the canary words at the low end of this thread's own stack
    // (freed only after the thread ended: `reclaim`), read as plain u64s.
    let intact = (0..CANARY_WORDS)
        .all(|i| unsafe { (s.stack_low as *const u64).add(i).read_volatile() } == CANARY);
    if !intact {
        panic!("web: thread {} overflowed its {} KiB stack", s.name, STACK / 1024);
    }
}

pub fn prepare_wait(deadline: Option<u64>) {
    if let Some(s) = slot(current()) {
        check_stack(&s);
        *s.state.lock().unwrap_or_else(|e| e.into_inner()) = WaitState { woken: false, deadline };
    }
}

/// Waits for `wake` or the deadline `prepare_wait` set, off its
/// processor (cpus.rs) unless the wake came first: blocking its Worker
/// (one per thread), or parked (Workers as CPUs).
pub fn wait() -> WakeReason {
    let Some(s) = slot(current()) else { return WakeReason::Woken };
    {
        let mut state = s.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.woken {
            state.woken = false;
            return WakeReason::Woken;
        }
    }
    let deadline = s.state.lock().unwrap_or_else(|e| e.into_inner()).deadline;
    let reason = if cpus::multiplexed() && s.cpu.takes() {
        park_wait(&s)
    } else {
        cpus::off(|| wait_on(&s))
    };
    if let Some(d) = deadline
        && reason == WakeReason::TimedOut
        && s.cpu.takes()
        && !crate::clockctl::armed()
    {
        // Due when the programs' clock (the page's, not armed) reached
        // its tick.
        cpus::timed_wake(d.saturating_mul(1_000_000));
    }
    reason
}

/// `wait` with Workers as CPUs: the thread parks (its stack suspended, its
/// processor given up) until a wake or its deadline (its Worker's timer
/// while idle, the processor's holder at each point: `cpus::due_on`), and
/// checks again holding its processor. One that cannot park (a
/// spin lock held) blocks its Worker and keeps its processor, as with one
/// Worker per thread.
fn park_wait(s: &Slot) -> WakeReason {
    loop {
        let until = {
            let mut state = s.state.lock().unwrap_or_else(|e| e.into_inner());
            if state.woken {
                state.woken = false;
                return WakeReason::Woken;
            }
            match state.deadline {
                Some(d) if ticks() >= d => return WakeReason::TimedOut,
                Some(d) => cpus::Until::Tick(d),
                None => cpus::Until::Woken,
            }
        };
        let parked = cpus::park(until, |t| {
            let state = s.state.lock().unwrap_or_else(|e| e.into_inner());
            let due = state.woken || state.deadline.is_some_and(|d| ticks() >= d);
            if !due {
                cpus::mark_parked(t);
            }
            !due
        });
        if !parked {
            return wait_on(s);
        }
    }
}

fn wait_on(s: &Slot) -> WakeReason {
    let mut state = s.state.lock().unwrap_or_else(|e| e.into_inner());
    loop {
        if state.woken {
            state.woken = false;
            return WakeReason::Woken;
        }
        match state.deadline {
            Some(d) => {
                let now = ticks();
                if now >= d {
                    return WakeReason::TimedOut;
                }
                // Until the tick's start on the page's clock (the
                // programs' clock when not armed), not whole milliseconds
                // from now: those end up to one past it. Under clock
                // control it looks again every 2 ms.
                let wait = if crate::clockctl::armed() {
                    Duration::from_millis((d - now).min(2))
                } else {
                    Duration::from_nanos(d.saturating_mul(1_000_000).saturating_sub(raw_ns()))
                };
                state = s.wake.wait_timeout(state, wait).unwrap_or_else(|e| e.into_inner()).0;
            }
            None => state = s.wake.wait(state).unwrap_or_else(|e| e.into_inner()),
        }
    }
}

pub fn wake(id: ThreadId) {
    if let Some(s) = slot(id) {
        let claimed = {
            let mut state = s.state.lock().unwrap_or_else(|e| e.into_inner());
            state.woken = true;
            // Parked (Workers as CPUs): it wants its processor back.
            cpus::claim(&s.cpu)
        };
        s.wake.notify_all();
        if claimed {
            cpus::unpark(id);
        }
    }
}

/// Asks thread `id`, running program code, to pass through the
/// user-return hook (an APC, a suspension, its end): its interpreter
/// looks between budgets.
pub fn interrupt(id: ThreadId) {
    if let Some(s) = slot(id) {
        s.interrupted.store(true, Relaxed);
        s.stop.store(1, Relaxed);
    }
}

/// Makes thread `id`, running program code, reach its next scheduling
/// point soon (cpus.rs: its affinity moved it): its translated code
/// leaves at the next block (the stop word), without the user-return
/// hook's request.
pub(super) fn poke(id: ThreadId) {
    if let Some(s) = slot(id) {
        s.stop.store(1, Relaxed);
    }
}

/// Whether the calling thread was asked to (see `interrupt`), clearing it.
pub fn take_interrupt() -> bool {
    slot(current()).is_some_and(|s| {
        s.stop.store(0, Relaxed);
        s.interrupted.swap(false, Relaxed)
    })
}

/// The address of the calling thread's stop word (`Slot::stop`), which
/// translated code reads at each block's entry (`x64wasm::ctx::STOP_AT`).
pub fn stop_word() -> usize {
    // The current thread always has a slot (`current` makes one).
    slot(current()).map_or(0, |s| s.stop.as_ptr() as usize)
}

/// Whether the calling thread's stop word is set (not cleared: the
/// interpreter's loop takes it, `take_interrupt`). The word, not the
/// flag: `interrupt` and `take_interrupt` racing can leave the word set
/// with the flag taken, and translated code leaves at every block entry
/// while the word is set, so the dispatcher must return to the loop that
/// clears it (jit.rs) rather than call the module again.
pub fn stop_requested() -> bool {
    slot(current()).is_some_and(|s| s.stop.load(Relaxed) != 0)
}

/// Blocks for at least `ms` milliseconds (off its processor; a zero
/// sleep is a yield).
pub fn sleep_ms(ms: u64) {
    if ms == 0 {
        cpus::point(true);
        return;
    }
    let program = slot(current()).is_some_and(|s| s.cpu.takes());
    let end = raw_ns().saturating_add(ms.saturating_mul(1_000_000));
    sleep_until(end, program);
    if program {
        cpus::timed_wake(end);
    }
}

fn sleep_until(end: u64, program: bool) {
    if cpus::multiplexed() && program {
        // Parked until the page's clock reaches its end (the tick
        // thread's look); a wake meanwhile parks it again.
        while raw_ns() < end {
            let parked = cpus::park(cpus::Until::Ns(end), |t| {
                let due = raw_ns() >= end;
                if !due {
                    cpus::mark_parked(t);
                }
                !due
            });
            if !parked {
                // It cannot park (a spin lock held): it blocks its Worker.
                std::thread::sleep(Duration::from_nanos(end.saturating_sub(raw_ns())));
                return;
            }
        }
        return;
    }
    cpus::off(|| std::thread::sleep(Duration::from_nanos(end.saturating_sub(raw_ns()))))
}

/// gala's processors (`cpus=`, else the host's: navigator.
/// hardwareConcurrency; at most 64).
pub fn cpu_count() -> u32 {
    *CPUS.get_or_init(|| js::cpus().clamp(1, 64))
}

/// The boot's choice of the processor count (`cpus=`): `Err` with the
/// count already in use when something asked for it first.
pub fn set_cpu_count(n: u32) -> Result<(), u32> {
    CPUS.set(n.clamp(1, 64)).map_err(|_| cpu_count())
}

static CPUS: OnceLock<u32> = OnceLock::new();

pub fn online_mask() -> u64 {
    match cpu_count() {
        64 => u64::MAX,
        n => (1 << n) - 1,
    }
}

/// The page's monotonic clock in nanoseconds, never going back (each
/// Worker reads its own `performance.now()`).
pub fn raw_ns() -> u64 {
    static LATEST: AtomicU64 = AtomicU64::new(0);
    let now = js::now_ns().max(0.0) as u64;
    LATEST.fetch_max(now, Relaxed).max(now)
}

/// 100 ns units between 1601-01-01 and 1970-01-01.
const EPOCH_DIFFERENCE: u64 = 11_644_473_600 * 10_000_000;

/// The system time at start (100 ns units since 1601).
pub fn boot_system_time() -> u64 {
    static BOOT: OnceLock<u64> = OnceLock::new();
    *BOOT.get_or_init(|| {
        let unix_ms = js::unix_ms().max(0.0) as u64;
        // The clock had run this long when it was read.
        EPOCH_DIFFERENCE + unix_ms * 10_000 - raw_ns() / 100
    })
}

/// The programs' clock, through clock control (`clockctl`) when armed.
pub fn monotonic_ns() -> u64 {
    crate::clockctl::virtual_ns(raw_ns())
}

pub fn clock_control(op: crate::clockctl::Op) -> crate::clockctl::State {
    crate::clockctl::apply(op, raw_ns(), boot_system_time())
}

/// Milliseconds since start (TICK_HZ = 1000, as in the kernel).
pub fn ticks() -> u64 {
    monotonic_ns() / 1_000_000
}

pub fn system_time() -> u64 {
    let t = boot_system_time() + monotonic_ns() / 100;
    crate::clockctl::offset_system(t, crate::clockctl::system_offset())
}

/// Calls `callback(ticks)` every millisecond on a thread of its own (the
/// kernel's tick: kuser's clock, its timers), with the processors'
/// watchdog every 100 ticks. A parked thread's deadline or word is not
/// its business: its Worker and its processor's holder watch those
/// (`cpus::due_on`), within the millisecond the tick could not keep.
pub fn start_ticks(callback: fn(u64)) {
    static CALLBACK: OnceLock<fn(u64)> = OnceLock::new();
    if CALLBACK.set(callback).is_err() {
        crate::warn!("web: a second tick callback ignored");
        return;
    }
    fn tick_thread(_: usize) {
        let Some(&callback) = CALLBACK.get() else { return };
        let mut n = 0u32;
        loop {
            sleep_ms(1);
            callback(ticks());
            n = n.wrapping_add(1);
            if n.is_multiple_of(100) {
                cpus::watch();
            }
        }
    }
    if let Err(e) = spawn("tick", tick_thread, 0, || {}) {
        crate::error!("web: no tick thread ({e:?}): timers will not fire");
    }
}
