//! The browser's threads, waits and clock: one Web Worker per NT thread
//! (and per NT-layer helper thread) on the one shared memory, a mutex and
//! condition variable per thread for `prepare_wait`/`wait`/`wake` (the
//! standard library's, which wait with `memory.atomic.wait32`), and the
//! page's clocks. As gala-um's threads (kernel/src/hosted/threads.rs),
//! with Workers for host threads.
//!
//! A thread is made here (its id, its stack and its thread-local storage
//! from the heap) and started by the page: `js::spawn` asks the page's
//! main thread for a Worker, which instantiates the module on the shared
//! memory, sets its stack pointer and storage and calls
//! `gala_thread_start(id)` (wasm/src/lib.rs), which is `start` here.
//! A thread's stack has no guard page: a canary at its end is checked at
//! every wait, so an overflow is reported instead of corrupting the heap
//! silently.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::Duration;

use crate::sched::{SpawnError, ThreadId, WakeReason};

use super::js;

/// Each thread's stack (the boot thread's is the module's own, 1 MiB).
pub const STACK: usize = 1 << 20;

/// The canary at the low end of a thread's stack (`check_stack`).
const CANARY: u64 = 0x6761_6c61_5f73_7461; // "gala_sta"
const CANARY_WORDS: usize = 8;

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
}

static SLOTS: Mutex<Vec<Arc<Slot>>> = Mutex::new(Vec::new());

std::thread_local! {
    static CURRENT: core::cell::Cell<Option<ThreadId>> = const { core::cell::Cell::new(None) };
}

fn new_slot(name: &'static str, start: Option<Start>, stack_low: usize) -> ThreadId {
    let mut slots = SLOTS.lock().unwrap_or_else(|e| e.into_inner());
    slots.push(Arc::new(Slot {
        name,
        state: Mutex::new(WaitState::default()),
        wake: Condvar::new(),
        start: Mutex::new(start),
        stack_low,
        interrupted: AtomicBool::new(false),
    }));
    // Id 0 is never used (the kernel's boot thread).
    ThreadId::from_raw(slots.len())
}

fn slot(id: ThreadId) -> Option<Arc<Slot>> {
    SLOTS.lock().unwrap_or_else(|e| e.into_inner()).get(id.as_usize().checked_sub(1)?).cloned()
}

/// The calling thread's id (the boot thread gets one on first use).
pub fn current() -> ThreadId {
    CURRENT.with(|c| match c.get() {
        Some(id) => id,
        None => {
            let id = new_slot("boot", None, 0);
            c.set(Some(id));
            id
        }
    })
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

/// Starts `entry(arg)` on a new thread (a Worker the page makes);
/// `setup` runs first on it.
pub fn spawn(
    name: &'static str,
    entry: fn(usize),
    arg: usize,
    setup: impl FnOnce() + Send + 'static,
) -> Result<ThreadId, SpawnError> {
    let mut stack: Vec<u64> = Vec::new();
    stack.try_reserve_exact(STACK / 8).map_err(|_| SpawnError::OutOfMemory)?;
    stack.resize(STACK / 8, 0);
    stack[..CANARY_WORDS].fill(CANARY);
    // The thread's for good (its Worker ends with it; M1 leaks it then).
    let stack = stack.leak();
    let low = stack.as_ptr() as usize;
    let (size, align) = js::tls_layout();
    let tls = if size == 0 {
        0
    } else {
        let layout = core::alloc::Layout::from_size_align(size, align.max(1))
            .map_err(|_| SpawnError::OutOfMemory)?;
        // SAFETY: a non-zero size; the thread's storage for good.
        let p = unsafe { std::alloc::alloc_zeroed(layout) };
        if p.is_null() {
            return Err(SpawnError::OutOfMemory);
        }
        p as usize
    };
    let run: Start = Box::new(move || {
        setup();
        entry(arg);
    });
    let id = new_slot(name, Some(run), low);
    // The stack grows down from its top, 16-byte aligned.
    let top = (low + STACK) & !15;
    let Ok(raw) = u32::try_from(id.as_usize()) else { return Err(SpawnError::OutOfMemory) };
    if !js::spawn(raw, top, tls, name) {
        crate::warn!("web: the page could not start thread {raw} ({name})");
        return Err(SpawnError::OutOfMemory);
    }
    Ok(id)
}

/// A new thread's start (`gala_thread_start`, on its Worker): runs what
/// `spawn` was given, then ends the thread.
pub fn start(id: u32) -> ! {
    let id = ThreadId::from_raw(id as usize);
    CURRENT.with(|c| c.set(Some(id)));
    let run = slot(id).and_then(|s| s.start.lock().unwrap_or_else(|e| e.into_inner()).take());
    match run {
        Some(run) => run(),
        None => crate::error!("web: thread {} started with nothing to run", id.as_usize()),
    }
    exit()
}

/// Ends the calling thread: its Worker unwinds and closes.
pub fn exit() -> ! {
    js::thread_exit()
}

/// Panics if the calling thread's stack overflowed into its canary.
fn check_stack(s: &Slot) {
    if s.stack_low == 0 {
        return;
    }
    // SAFETY: the canary words at the low end of this thread's own stack
    // (leaked, never freed while the thread lives), read as plain u64s.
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

pub fn wait() -> WakeReason {
    let Some(s) = slot(current()) else { return WakeReason::Woken };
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
                let ms = if crate::clockctl::armed() { (d - now).min(2) } else { d - now };
                state = s
                    .wake
                    .wait_timeout(state, Duration::from_millis(ms))
                    .unwrap_or_else(|e| e.into_inner())
                    .0;
            }
            None => state = s.wake.wait(state).unwrap_or_else(|e| e.into_inner()),
        }
    }
}

pub fn wake(id: ThreadId) {
    if let Some(s) = slot(id) {
        s.state.lock().unwrap_or_else(|e| e.into_inner()).woken = true;
        s.wake.notify_all();
    }
}

/// Asks thread `id`, running program code, to pass through the
/// user-return hook (an APC, a suspension, its end): its interpreter
/// looks between budgets.
pub fn interrupt(id: ThreadId) {
    if let Some(s) = slot(id) {
        s.interrupted.store(true, Relaxed);
    }
}

/// Whether the calling thread was asked to (see `interrupt`), clearing it.
pub fn take_interrupt() -> bool {
    slot(current()).is_some_and(|s| s.interrupted.swap(false, Relaxed))
}

/// Blocks for at least `ms` milliseconds.
pub fn sleep_ms(ms: u64) {
    std::thread::sleep(Duration::from_millis(ms))
}

/// The host's processors (navigator.hardwareConcurrency, at most 64).
pub fn cpu_count() -> u32 {
    *CPUS.get_or_init(|| js::cpus().clamp(1, 64))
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

/// Calls `callback(ticks)` every millisecond on a thread of its own.
pub fn start_ticks(callback: fn(u64)) {
    static CALLBACK: OnceLock<fn(u64)> = OnceLock::new();
    if CALLBACK.set(callback).is_err() {
        crate::warn!("web: a second tick callback ignored");
        return;
    }
    fn tick_thread(_: usize) {
        let Some(&callback) = CALLBACK.get() else { return };
        loop {
            sleep_ms(1);
            callback(ticks());
        }
    }
    if let Err(e) = spawn("tick", tick_thread, 0, || {}) {
        crate::error!("web: no tick thread ({e:?}): timers will not fire");
    }
}
