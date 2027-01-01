//! Kernel threads and a round-robin, preemptive scheduler for all CPUs.
//!
//! Urgent threads (`Urgency`) go before the others: a CPU takes the most
//! urgent thread it may run, and one that becomes ready takes a CPU from a
//! less urgent thread at once. `urgent` says how long they may.
//!
//! One run queue, shared by every CPU under `SCHED` (an `IrqMutex`, so a
//! spinlock with interrupts off). Each CPU has its current and idle thread
//! and quantum in `Scheduler::cpus`, indexed by `percpu::cpu_index()`,
//! which is only read while `SCHED` is held (interrupts are off then, so
//! the thread cannot move to another CPU meanwhile).
//!
//! A thread switched away from keeps `on_cpu` set until the CPU has saved
//! its context and runs the next thread (`finish_switch`); no other CPU
//! picks it up before that, and its stack is not freed before that.
//!
//! Locking rule: every lock that can be taken while a thread may be
//! preempted must be an `IrqMutex`. The timer interrupt can then only
//! preempt code that holds no locks.

/// gala's processors on a host that gives it threads only (the web
/// platform's; host-tested).
#[cfg(any(test, feature = "web"))]
pub mod cpus;
mod due;
pub mod stats;
#[allow(unsafe_code)]
mod switch;
mod table;
mod urgent;

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::vec::Vec;
use core::fmt;
use core::panic::Location;

use crate::arch::context::{Context, KernelStack, StackError};
use crate::arch::paging::{self, SharedUserSpace};
use crate::arch::syscall::UserRegs;
use crate::arch::x64_frames::DebugRegs;
use crate::arch::xstate::XState;
use crate::arch::{cpu, percpu, smp};
use crate::mm::heap::{AllocError, TryVec, try_box};
use crate::personality::Personality;
use crate::sync::IrqMutex;
use crate::time;

pub use stats::{Hist, ThreadStats, WaitClass};
pub use urgent::{MOST_LEVEL, Urgency};

/// Timer ticks a thread may run before it is preempted (also the web
/// platform's processors' quantum, `cpus`).
pub const QUANTUM_TICKS: u32 = 10;

/// A thread's id: its slot in the scheduler's table (`index`, the low
/// `INDEX_BITS` bits) and that slot's generation (the bits above), so
/// that an id is never the id of a later thread in the same slot
/// (`table`).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ThreadId(usize);

/// Bits of a `ThreadId` that are its slot: 32 with 64-bit addresses; 24
/// in WebAssembly's 32-bit ones (whose platform numbers its threads
/// densely from 1, generation 0: kernel/src/web/threads.rs).
const INDEX_BITS: u32 = if usize::BITS >= 64 { 32 } else { 24 };

impl ThreadId {
    fn new(index: usize, generation: u32) -> Self {
        Self(((generation as usize) << INDEX_BITS) | index)
    }

    /// The whole id (unique while the thread's record exists; for atomics,
    /// `from_raw`, equality).
    pub fn as_usize(self) -> usize {
        self.0
    }

    /// The id whose `as_usize` is `raw` (for ids kept in atomics).
    pub fn from_raw(raw: usize) -> Self {
        Self(raw)
    }

    /// The thread's slot: small and dense (live threads only), for tables
    /// indexed by thread; two threads that ever lived may share one, so
    /// such a table checks the whole id.
    pub fn index(self) -> usize {
        self.0 & ((1 << INDEX_BITS) - 1)
    }

    fn generation(self) -> u32 {
        (self.0 >> INDEX_BITS) as u32
    }
}

impl fmt::Display for ThreadId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.generation() {
            0 => write!(f, "#{}", self.index()),
            g => write!(f, "#{}.{g}", self.index()),
        }
    }
}

impl fmt::Debug for ThreadId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.generation() {
            0 => write!(f, "ThreadId({})", self.index()),
            g => write!(f, "ThreadId({}.{g})", self.index()),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Running,
    Ready,
    Blocked,
    Sleeping {
        until_tick: u64,
    },
    /// Waiting for `wake` or, if set, until the tick deadline or the
    /// alarm (`raw_monotonic_ns`), whichever comes first.
    Waiting {
        until_tick: Option<u64>,
        alarm: Option<u64>,
    },
    Dead,
}

impl State {
    /// A wait whose time has already come.
    fn over(self) -> bool {
        let State::Waiting { until_tick, alarm } = self else { return false };
        until_tick.is_some_and(|d| d <= time::ticks())
            || alarm.is_some_and(|at| at <= time::raw_monotonic_ns())
    }
}

struct Thread {
    name: &'static str,
    state: State,
    /// Its saved registers and x87/SSE/AVX area; `None` once a dead
    /// thread is reaped (the area is a heap block per thread, and dead
    /// threads' records stay in the table).
    context: Option<Context>,
    /// `None` for the boot thread and the APs' idle threads (stacks that
    /// are never freed), and after reaping.
    stack: Option<KernelStack>,
    entry: Option<(fn(usize), usize)>,
    /// Threads blocked in `join` on this one.
    joiners: Vec<ThreadId>,
    /// Set for threads that run user code.
    user: Option<UserThread>,
    /// Why the last `wait` ended.
    wake_reason: WakeReason,
    /// Where the last `prepare_wait` was called from (printed beside
    /// `Waiting` in the state dump: which wait a stuck thread is in).
    wait_site: Option<&'static Location<'static>>,
    /// The `Waiting` state the timer preempted it in, between
    /// `prepare_wait` and `wait`: it is queued to run on as a ready
    /// thread, and is `Waiting` again when it does (`schedule`), unless a
    /// `wake` came meanwhile (`None` again).
    preempted_wait: Option<State>,
    /// Preempted while `Waiting` (`switch_away`): its next run resumes the
    /// wait (`resume_wait`, which records how it stands).
    resumes_wait: bool,
    /// Taken off its CPU while `Waiting` by its own `wait` (a `schedule`
    /// after `prepare_wait`), until a CPU picks it again. The state dump
    /// tells by it a thread blocked in its wait from one still running
    /// toward it; a `Waiting` thread that is neither (off every CPU, not
    /// in its wait) is what preemption must never make (ARCHITECTURE
    /// "Threads and scheduling").
    in_wait: bool,
    /// Some CPU is running on this thread's stack (see the module docs).
    on_cpu: bool,
    /// CPUs this thread may run on.
    affinity: u64,
    /// Whether it goes before others.
    urgency: Urgency,
    /// A CPU's idle thread: never queued, run when nothing else is.
    is_idle: bool,
    /// Registers the current system call returns with (NtContinue).
    pending_continue: Option<UserRegs>,
    /// Times a CPU switched to this thread (SYSTEM_THREAD_INFORMATION's
    /// ContextSwitches; wraps).
    switches: u32,
    /// Nanoseconds it ran on a CPU before its current turn (the task
    /// manager's CPU time: `cpu_time_ns`).
    run_ns: u64,
    /// Its scheduling distributions (`sched::stats`, the task manager's
    /// Statistics view): written in place, never allocated after the
    /// thread is made.
    stats: stats::Counters,
}

/// Why a `prepare_wait`/`wait` ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WakeReason {
    Woken,
    TimedOut,
}

/// User-mode side of a thread.
struct UserThread {
    /// Keeps the address space alive while the thread exists; `root` is
    /// its PML4, read without taking the space's lock.
    space: SharedUserSpace,
    root: u64,
    /// GS base in user mode (the TEB; a Linux thread's arch_prctl value).
    gs_base: u64,
    /// FS base in user mode: 0 for NT threads; a Linux thread's
    /// arch_prctl(ARCH_SET_FS) value (its TLS); a WOW64 thread's 32-bit
    /// TEB.
    fs_base: u64,
    /// A WOW64 thread (`set_teb32`): its FS is the TEB32 segment, loaded
    /// with DS and ES at every switch to it (they are per CPU, and 32-bit
    /// code needs them).
    teb32: bool,
    /// Its process's personality: which dispatcher its system calls go to
    /// (`crate::personality`; fixed for the thread's life).
    personality: Personality,
    /// Its client id (an NT thread id, a Linux tid), for the event stream.
    client: u64,
    /// Its debug registers (`DebugRegs`): the addresses and control it
    /// armed, and the status its last debug trap left. The record is the
    /// truth; the processor holds the running thread's copy.
    debug: DebugRegs,
}

/// One CPU's scheduling state.
#[derive(Clone, Copy)]
struct Cpu {
    /// Whether this CPU schedules (its idle thread exists).
    online: bool,
    current: ThreadId,
    idle: Option<ThreadId>,
    quantum_left: u32,
    need_resched: bool,
    /// How much of its time went to urgent threads.
    share: urgent::Share,
    /// The thread this CPU just switched away from, whose `on_cpu` is
    /// cleared by `finish_switch` on this CPU.
    prev: Option<ThreadId>,
    /// The idle thread is reaping: not preempted until done (see
    /// `idle_loop`).
    reaping: bool,
    /// When `current`'s turn began (`time::raw_monotonic_ns`), and the
    /// time this CPU ran its idle thread and anything else before it
    /// (`cpu_load`: the task manager's per-processor graphs).
    since: u64,
    idle_ns: u64,
    busy_ns: u64,
}

const OFFLINE: Cpu = Cpu {
    online: false,
    current: ThreadId(0),
    idle: None,
    quantum_left: QUANTUM_TICKS,
    need_resched: false,
    share: urgent::Share::NEW,
    prev: None,
    reaping: false,
    since: 0,
    idle_ns: 0,
    busy_ns: 0,
};

struct Scheduler {
    /// By `ThreadId`: the live threads and the dead ones not reaped yet
    /// (`reap` removes a record and its slot is reused under a new id).
    /// Boxed so that each `Context` keeps its address when the table grows.
    threads: table::Table<Box<Thread>>,
    /// Invariant: capacity >= the table's slots, so pushing never allocates.
    ready: VecDeque<ThreadId>,
    cpus: [Cpu; smp::MAX_CPUS],
    /// A kernel handover is collecting the programs' state: threads that
    /// run user code are not picked (they stay where they are, blocked or
    /// queued), and a running one leaves its CPU at the next tick.
    users_frozen: bool,
    /// Who is due when: the `Sleeping` threads by raw tick, the `Waiting`
    /// ones by tick (the programs' clock) and by alarm (nanoseconds of the
    /// raw clock). A thread is in them exactly while it is in that state
    /// (`rest`, `make_ready`). Invariant: room for the table's slots.
    sleepers: due::Due,
    timeouts: due::Due,
    alarms: due::Due,
    /// The CPU whose timer sees to the first of `alarms`: it interrupts
    /// itself for it, or its tick comes sooner and looks again.
    alarm_cpu: usize,
    alarm_stats: AlarmStats,
    /// Threads with an urgency (none of them dead): while there is none,
    /// the first thread of the queue that may run is the one to run.
    urgent: usize,
    urgent_stats: UrgentStats,
}

/// What urgent threads did to others, since boot.
#[derive(Clone, Copy)]
pub struct UrgentStats {
    /// Times one became ready and took a CPU from a less urgent thread.
    pub took: u64,
    /// Times they had used up their share of a CPU and shared the rest of
    /// the second with everybody (`urgent::Share`).
    pub used_up: u64,
}

/// How the alarms went, since boot.
#[derive(Clone, Copy)]
pub struct AlarmStats {
    /// Waits that asked for one.
    pub set: u64,
    /// Timer interrupts that came for an alarm and not for a tick, and
    /// those of them that found nobody due (the wait had ended early).
    pub interrupts: u64,
    pub idle: u64,
    /// How long after its time each wait that ran out was ended.
    pub late: Hist,
}

static SCHED: IrqMutex<Option<Scheduler>> = IrqMutex::new(None);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpawnError {
    NotInitialized,
    OutOfMemory,
    Stack(StackError),
}

impl From<AllocError> for SpawnError {
    fn from(_: AllocError) -> Self {
        SpawnError::OutOfMemory
    }
}

fn with<R>(f: impl FnOnce(&mut Scheduler) -> R) -> R {
    f(SCHED.lock().as_mut().expect("scheduler not initialized"))
}

/// This CPU's index; stable while `SCHED` is held (interrupts are off).
fn me() -> usize {
    percpu::cpu_index() as usize
}

/// Every CPU.
const ALL_CPUS: u64 = u64::MAX;

impl Scheduler {
    /// A thread known to be in the table (the current one, a queued one).
    fn thread(&mut self, id: ThreadId) -> &mut Thread {
        self.threads.get_mut(id).expect("a live thread's record")
    }

    /// CPU `cpu`'s span since its last account, at `now`, goes to the
    /// thread it ran (its CPU time) and to the CPU's busy or idle time;
    /// the span, which is the turn `cpu`'s current thread has just had
    /// (its run slice, if it gives the CPU up now).
    fn account(&mut self, cpu: usize, now: u64) -> u64 {
        let c = &mut self.cpus[cpu];
        let span = now.saturating_sub(c.since);
        c.since = now;
        let (cur, idle) = (c.current, c.idle == Some(c.current));
        if idle {
            c.idle_ns += span;
        } else {
            c.busy_ns += span;
        }
        if let Some(t) = self.threads.get_mut(cur) {
            t.run_ns += span;
        }
        span
    }

    /// The thread running on this CPU.
    fn current(&self) -> ThreadId {
        self.cpus[me()].current
    }

    fn make_ready(&mut self, id: ThreadId) {
        let now = time::raw_monotonic_ns();
        let t = self.thread(id);
        // The wait it was in (if it was in one) is over and counted, and
        // its wait for a processor starts here (`stats::Counters`).
        t.stats.became_ready(now);
        let was = core::mem::replace(&mut t.state, State::Ready);
        match was {
            State::Sleeping { .. } => self.sleepers.clear(id),
            State::Waiting { until_tick, alarm } => {
                if until_tick.is_some() {
                    self.timeouts.clear(id);
                }
                if alarm.is_some() {
                    self.alarms.clear(id);
                }
            }
            _ => {}
        }
        let t = self.thread(id);
        if t.is_idle {
            return;
        }
        let affinity = t.affinity;
        debug_assert!(self.ready.len() < self.ready.capacity());
        self.ready.push_back(id);
        // Wake one idle CPU that may run it (an idle CPU sits in `hlt`).
        let here = me();
        if let Some(cpu) = (0..smp::MAX_CPUS).find(|&c| {
            let cpu = &self.cpus[c];
            c != here && cpu.online && Some(cpu.current) == cpu.idle && affinity & (1 << c) != 0
        }) {
            smp::send_reschedule(cpu as u32);
        } else if self.thread(id).urgency.is_urgent() {
            self.take_cpu(id, affinity);
        }
    }

    /// `id`, urgent and just queued with no idle CPU to go to: the CPU with
    /// the least urgent thread below it makes room, as soon as it may be
    /// interrupted. (An idle CPU found here is this one: it looks at the
    /// queue before it halts, and needs no telling.)
    fn take_cpu(&mut self, id: ThreadId, affinity: u64) {
        let least = (0..smp::MAX_CPUS)
            .filter(|&c| self.cpus[c].online && affinity & (1 << c) != 0)
            .map(|c| (self.level(self.cpus[c].current, c), c))
            .min();
        let Some((level, cpu)) = least else { return };
        let c = &mut self.cpus[cpu];
        if Some(c.current) != c.idle && level < self.level(id, cpu) {
            self.cpus[cpu].need_resched = true;
            self.urgent_stats.took += 1;
            smp::send_reschedule(cpu as u32);
        }
    }

    /// How urgent thread `id` is on CPU `cpu` now: 0 for an ordinary one,
    /// and for all while the CPU's urgent threads have used up their share.
    fn level(&self, id: ThreadId, cpu: usize) -> u8 {
        if self.cpus[cpu].share.used_up() {
            return 0;
        }
        self.threads.get(id).map_or(0, |t| t.urgency.level())
    }

    /// The most urgent level among the queued threads CPU `cpu` may run;
    /// None when it may run none of them.
    fn best(&self, cpu: usize) -> Option<u8> {
        let mut may_run = self.ready.iter().filter(|&&id| self.runnable_here(id, cpu));
        if self.urgent == 0 {
            return may_run.next().map(|_| 0);
        }
        may_run.map(|&id| self.level(id, cpu)).max()
    }

    /// Sets how urgent a thread is, and keeps the count of those that are.
    fn set_urgency(&mut self, id: ThreadId, urgency: Urgency) {
        let Some(t) = self.threads.get_mut(id).filter(|t| t.state != State::Dead) else { return };
        let was = core::mem::replace(&mut t.urgency, urgency);
        self.urgent += usize::from(urgency.is_urgent());
        self.urgent -= usize::from(was.is_urgent());
    }

    /// `id` (running here) stops until its time comes or a `wake`: `state`
    /// is `Sleeping` or `Waiting`.
    fn rest(&mut self, id: ThreadId, state: State) {
        self.thread(id).state = state;
        match state {
            State::Sleeping { until_tick } => self.sleepers.set(id, until_tick),
            State::Waiting { until_tick, alarm } => {
                if let Some(tick) = until_tick {
                    self.timeouts.set(id, tick);
                }
                if let Some(at) = alarm {
                    self.alarms.set(id, at);
                    if self.alarms.first().is_some_and(|(_, first)| first == id) {
                        self.set_alarm();
                    }
                }
            }
            _ => debug_assert!(false, "{state:?} is no rest"),
        }
    }

    /// This CPU sees to the first alarm. Interrupts are off.
    fn set_alarm(&mut self) {
        let Some((at, _)) = self.alarms.first() else { return };
        self.alarm_cpu = me();
        time::alarm_here(at);
    }

    /// Ends the waits whose alarm has come, and has this CPU see to the
    /// next one. Returns how many ended.
    fn ring(&mut self) -> usize {
        let now = time::raw_monotonic_ns();
        let mut n = 0;
        while let Some((at, id)) = self.alarms.take(now) {
            self.alarm_stats.late.add(now - at);
            self.thread(id).wake_reason = WakeReason::TimedOut;
            self.make_ready(id);
            n += 1;
        }
        self.set_alarm();
        n
    }

    /// Whether a queued thread may run on CPU `cpu` now: allowed there and
    /// not still on another CPU's stack (the current thread is fine).
    fn runnable_here(&self, id: ThreadId, cpu: usize) -> bool {
        let Some(t) = self.threads.get(id) else { return false };
        t.affinity & (1 << cpu) != 0
            && (!t.on_cpu || id == self.cpus[cpu].current)
            && !(self.users_frozen && t.user.is_some())
    }

    fn has_work(&self, cpu: usize) -> bool {
        self.ready.iter().any(|&id| self.runnable_here(id, cpu))
    }

    /// Takes the most urgent queued thread that may run on `cpu`, and among
    /// equals the first.
    fn pick(&mut self, cpu: usize) -> Option<ThreadId> {
        let best = self.best(cpu)?;
        let i = self.ready.iter().position(|&id| {
            self.runnable_here(id, cpu) && (self.urgent == 0 || self.level(id, cpu) == best)
        })?;
        self.ready.remove(i)
    }

    fn add(&mut self, thread: Thread) -> Result<ThreadId, SpawnError> {
        self.add_boxed(try_box(thread)?).map_err(|_| SpawnError::OutOfMemory)
    }

    /// Adds a thread; on failure (no memory) hands it back, so that the
    /// caller can drop it outside the lock.
    #[allow(clippy::result_large_err)]
    fn add_boxed(&mut self, thread: Box<Thread>) -> Result<ThreadId, Box<Thread>> {
        let grow = self.threads.slots_after_insert().saturating_sub(self.ready.len());
        let slots = self.threads.slots_after_insert();
        if self.ready.try_reserve(grow).is_err()
            || !self.sleepers.reserve(slots)
            || !self.timeouts.reserve(slots)
            || !self.alarms.reserve(slots)
        {
            return Err(thread);
        }
        let id = self.threads.insert(thread)?;
        MADE.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        Ok(id)
    }
}

/// A thread record for code that is already running on this CPU.
fn adopted(name: &'static str, is_idle: bool, affinity: u64) -> Result<Thread, SpawnError> {
    Ok(Thread {
        name,
        state: State::Running,
        context: Some(Context::current().map_err(|_| SpawnError::OutOfMemory)?),
        stack: None,
        entry: None,
        joiners: Vec::new(),
        user: None,
        wake_reason: WakeReason::Woken,
        wait_site: None,
        preempted_wait: None,
        resumes_wait: false,
        in_wait: false,
        on_cpu: true,
        affinity,
        urgency: Urgency::ORDINARY,
        is_idle,
        pending_continue: None,
        switches: 0,
        run_ns: 0,
        stats: stats::Counters::new(),
    })
}

/// Adopts the running boot thread as thread #0 and starts the boot CPU's
/// idle thread.
pub fn init() -> Result<(), SpawnError> {
    let mut sched = Scheduler {
        threads: table::Table::new(),
        ready: VecDeque::new(),
        cpus: [OFFLINE; smp::MAX_CPUS],
        users_frozen: false,
        sleepers: due::Due::new(),
        timeouts: due::Due::new(),
        alarms: due::Due::new(),
        alarm_cpu: 0,
        alarm_stats: AlarmStats { set: 0, interrupts: 0, idle: 0, late: Hist::new() },
        urgent: 0,
        urgent_stats: UrgentStats { took: 0, used_up: 0 },
    };
    let boot = sched.add(adopted("boot", false, ALL_CPUS)?)?;
    sched.cpus[0] = Cpu { online: true, current: boot, ..OFFLINE };
    crate::sync::lockdep::running(0, lockdep_holder(boot));
    *SCHED.lock() = Some(sched);
    let idle = spawn("idle", idle_loop, 0)?;
    with(|s| {
        // `spawn` queued it; the idle thread is only run when nothing else is.
        s.ready.retain(|&t| t != idle);
        let t = s.thread(idle);
        t.is_idle = true;
        t.affinity = 1;
        s.cpus[0].idle = Some(idle);
    });
    Ok(())
}

/// Entered by each AP once its CPU is set up (see `arch::smp`): adopts the
/// running code as the CPU's idle thread and starts scheduling there.
pub fn run_ap(index: u32) -> ! {
    let cpu = index as usize;
    // The record (and its save area) is allocated outside the lock.
    let record = adopted("idle", true, 1 << cpu);
    let added = with(|s| {
        let id = s.add(record?)?;
        s.cpus[cpu] = Cpu {
            online: true,
            current: id,
            idle: Some(id),
            since: time::raw_monotonic_ns(),
            ..OFFLINE
        };
        crate::sync::lockdep::running(cpu, lockdep_holder(id));
        Ok::<_, SpawnError>(())
    });
    if let Err(e) = added {
        crate::warn!("sched: CPU {index} stays idle: {e:?}");
        loop {
            cpu::enable_interrupts_and_halt();
        }
    }
    time::start_tick_here();
    idle_loop(0);
    unreachable!("the idle loop does not return");
}

/// Creates a thread running `entry(arg)`. It starts on the next switch.
pub fn spawn(name: &'static str, entry: fn(usize), arg: usize) -> Result<ThreadId, SpawnError> {
    spawn_inner(name, entry, arg, None, crate::arch::context::STACK_PAGES)
}

/// `spawn` with a kernel stack of `pages` pages (at most
/// `arch::context::MAX_STACK_PAGES`), for work that nests deeper than a
/// thread's usual 64 KiB allows (the AML interpreter's thread).
pub fn spawn_with_stack(
    name: &'static str,
    entry: fn(usize),
    arg: usize,
    pages: usize,
) -> Result<ThreadId, SpawnError> {
    spawn_inner(name, entry, arg, None, pages)
}

/// Creates a thread that runs `entry(arg)` in kernel mode inside the user
/// address space `space`, with user GS base `gs_base`; its system calls
/// go to `personality`'s dispatcher. `entry` normally ends by entering
/// user mode.
pub fn spawn_user(
    name: &'static str,
    entry: fn(usize),
    arg: usize,
    space: SharedUserSpace,
    gs_base: u64,
    personality: Personality,
    client: u64,
) -> Result<ThreadId, SpawnError> {
    let root = space.lock().root();
    spawn_inner(
        name,
        entry,
        arg,
        Some(UserThread {
            space,
            root,
            gs_base,
            fs_base: 0,
            teb32: false,
            personality,
            client,
            debug: DebugRegs::default(),
        }),
        crate::arch::context::STACK_PAGES,
    )
}

fn spawn_inner(
    name: &'static str,
    entry: fn(usize),
    arg: usize,
    user: Option<UserThread>,
    stack_pages: usize,
) -> Result<ThreadId, SpawnError> {
    // Ended threads give back their kernel stacks first: the idle threads
    // reap only when a CPU has nothing to do, and on a machine that never
    // idles (KVM, a program making and ending threads back to back) the
    // dead ones' stacks would otherwise use up the stack window's slots
    // (memload_test: CreateThread failed at its ~1040th thread). Each
    // spawn reaps up to a batch, more than the one thread it adds.
    reap();
    // Allocate outside the scheduler lock.
    let stack = KernelStack::with_pages(stack_pages).map_err(SpawnError::Stack)?;
    let context = Context::new_thread(&stack, thread_start).map_err(|_| SpawnError::OutOfMemory)?;
    let thread = Thread {
        name,
        state: State::Ready,
        context: Some(context),
        stack: Some(stack),
        entry: Some((entry, arg)),
        joiners: Vec::new(),
        user,
        wake_reason: WakeReason::Woken,
        wait_site: None,
        preempted_wait: None,
        resumes_wait: false,
        in_wait: false,
        on_cpu: false,
        affinity: ALL_CPUS,
        urgency: Urgency::ORDINARY,
        is_idle: false,
        pending_continue: None,
        switches: 0,
        run_ns: 0,
        stats: stats::Counters::new(),
    };
    let thread = try_box(thread)?;
    let added = {
        let mut guard = SCHED.lock();
        match guard.as_mut() {
            None => Err((SpawnError::NotInitialized, Some(thread))),
            Some(sched) => match sched.add_boxed(thread) {
                Ok(id) => {
                    sched.make_ready(id);
                    Ok(id)
                }
                Err(thread) => Err((SpawnError::OutOfMemory, Some(thread))),
            },
        }
    };
    // On failure the thread (and its stack) is dropped here, outside the
    // lock: freeing a stack flushes other CPUs' TLBs.
    added.map_err(|(e, _thread)| e)
}

extern "C" fn thread_start() -> ! {
    finish_switch();
    let (entry, arg) = with(|s| {
        let id = s.current();
        s.thread(id).entry.take().expect("new thread has an entry point")
    });
    cpu::enable_interrupts();
    entry(arg);
    exit()
}

/// Ends the current thread.
pub fn exit() -> ! {
    with(|s| {
        let id = s.current();
        let joiners = core::mem::take(&mut s.thread(id).joiners);
        for j in joiners {
            s.make_ready(j);
        }
        s.set_urgency(id, Urgency::ORDINARY);
        s.thread(id).state = State::Dead;
    });
    schedule();
    unreachable!("dead thread was scheduled again");
}

pub fn current() -> ThreadId {
    with(|s| s.current())
}

/// The current thread's user (FS, GS) bases; (0, 0) for a kernel thread.
/// Where user mode sets the thread pointer itself (aarch64's TPIDR_EL0:
/// `percpu::live_user_fs_base`), the record is refreshed from it first.
pub fn user_bases() -> (u64, u64) {
    with(|s| {
        let id = s.current();
        let Some(u) = s.thread(id).user.as_mut() else { return (0, 0) };
        if let Some(live) = percpu::live_user_fs_base() {
            u.fs_base = live;
        }
        (u.fs_base, u.gs_base)
    })
}

/// The current thread's user address space; None for a kernel thread
/// (the aarch64 kernel's x64 interpreter reaches a program's memory
/// through it: `arch::aarch64::x64`).
#[cfg_attr(not(emulates_x64), allow(dead_code))]
pub fn current_user_space() -> Option<SharedUserSpace> {
    with(|s| {
        let id = s.current();
        s.thread(id).user.as_ref().map(|u| u.space.clone())
    })
}

/// Makes the current user thread one that runs 32-bit code (WOW64), with
/// its 32-bit TEB at `teb32` (below 4 GiB) as FS from this return to user
/// mode on (ARCHITECTURE "Plan: WOW64"). False for a kernel thread or an
/// address above 4 GiB.
pub fn set_teb32(teb32: u64) -> bool {
    let Ok(base) = u32::try_from(teb32) else { return false };
    with(|s| {
        let id = s.current();
        let Some(u) = s.thread(id).user.as_mut() else { return false };
        u.fs_base = teb32;
        u.teb32 = true;
        percpu::load_teb32(base);
        true
    })
}

/// Sets the current user thread's FS and/or GS base, for this return to
/// user mode and every later switch to it (Linux's arch_prctl). The
/// caller has checked the values are canonical user addresses. False for
/// a kernel thread.
pub fn set_user_bases(fs: Option<u64>, gs: Option<u64>) -> bool {
    // Under the scheduler's lock (interrupts off): no switch between the
    // thread's record and this CPU's registers.
    with(|s| {
        let id = s.current();
        let Some(u) = s.thread(id).user.as_mut() else { return false };
        if let Some(fs) = fs {
            u.fs_base = fs;
            percpu::set_user_fs_base(fs);
        }
        if let Some(gs) = gs {
            u.gs_base = gs;
            percpu::set_user_gs_base(gs);
        }
        true
    })
}

/// The debug registers of the thread `id`: what it watches and the
/// status its last debug trap left, as its CONTEXT reports them
/// (CONTEXT_DEBUG_REGISTERS). None for a kernel thread and for a thread
/// that never armed one -- the caller then leaves the CONTEXT's debug
/// fields alone, as gala always did before any program armed a
/// watchpoint.
pub fn user_debug_regs(id: ThreadId) -> Option<DebugRegs> {
    with(|s| s.thread(id).user.as_ref().map(|u| u.debug).filter(DebugRegs::in_use))
}

/// Arms (or disarms) the debug registers of the thread `id`, from its
/// CONTEXT. The record is what every later switch to it loads; when it is
/// the thread running here, this CPU's registers are set too, so the arm
/// holds from the return to user mode and not merely from the next
/// switch. False for a kernel thread.
///
/// The scheduler's lock is held throughout (interrupts off), so no switch
/// comes between the record and the registers.
pub fn set_user_debug_regs(id: ThreadId, debug: DebugRegs) -> bool {
    with(|s| {
        let here = me();
        let running = s.cpus[here].current == id;
        let Some(u) = s.thread(id).user.as_mut() else { return false };
        u.debug = debug;
        if running {
            percpu::load_debug_regs(&debug);
        }
        true
    })
}

/// On a debug trap in the thread running here: reads this CPU's DR6 into
/// the thread's record, so the CONTEXT its handler gets says which
/// watchpoint matched. Only software clears DR6, and the handler clears
/// it in the record (`set_user_debug_regs` on the way back).
pub fn note_debug_status() {
    let status = percpu::debug_status();
    with(|s| {
        let id = s.cpus[me()].current;
        if let Some(u) = s.thread(id).user.as_mut() {
            u.debug.status = status;
        }
    });
}
/// This CPU's current thread and whether it is its idle thread; None
/// before the scheduler exists (early timer ticks).
/// Per CPU: whether it runs its idle thread (set at each switch), for
/// readers that may not take the scheduler's lock (the profiler's choice
/// of CPUs to sample, from another CPU's tick).
static RUNNING_IDLE: [core::sync::atomic::AtomicBool; crate::arch::smp::MAX_CPUS] =
    [const { core::sync::atomic::AtomicBool::new(false) }; crate::arch::smp::MAX_CPUS];

/// Whether CPU `cpu` runs its idle thread (lock-free; as of its last
/// switch).
pub fn cpu_idle(cpu: usize) -> bool {
    RUNNING_IDLE.get(cpu).is_some_and(|f| f.load(core::sync::atomic::Ordering::Relaxed))
}

pub fn current_if_running() -> Option<(ThreadId, bool)> {
    let guard = SCHED.lock();
    let s = guard.as_ref()?;
    let id = s.cpus[me()].current;
    Some((id, s.threads.get(id).is_some_and(|t| t.is_idle)))
}

pub fn current_name() -> &'static str {
    with(|s| {
        let id = s.current();
        s.thread(id).name
    })
}

/// Makes the current thread's system call return with `regs`.
pub fn set_pending_continue(regs: UserRegs) {
    with(|s| {
        let id = s.current();
        s.thread(id).pending_continue = Some(regs);
    });
}

/// Takes the registers set by `set_pending_continue`, if any.
pub fn take_pending_continue() -> Option<UserRegs> {
    with(|s| {
        let id = s.current();
        s.thread(id).pending_continue.take()
    })
}

/// `nomigrate` (kernel command line, for telling migration bugs from
/// others): a thread that runs user code stays on the CPU it first ran on.
pub static NO_MIGRATE: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// `checkuser` (kernel command line): every return to user mode checks
/// that this CPU is set up for the thread returning (`check_user_return`).
pub static CHECK_USER_RETURN: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

/// On a return to user mode (interrupts off, after the user-return hook):
/// panics unless this CPU is set up for the current thread, as the
/// switch that last put it here must have left it: its kernel stack for
/// the next entry, its address space loaded, its TEB as the user GS base,
/// and no other CPU running it.
pub fn check_user_return() {
    with(|s| {
        let here = me();
        let id = s.cpus[here].current;
        let others = (0..smp::MAX_CPUS)
            .filter(|&c| c != here && s.cpus[c].online && s.cpus[c].current == id)
            .fold(0u64, |m, c| m | 1 << c);
        let t = s.thread(id);
        let stack_top = t.stack.as_ref().map_or(0, KernelStack::top);
        let (root, gs) = t.user.as_ref().map_or((0, 0), |u| (u.root, u.gs_base));
        let personality = t.user.as_ref().map_or(Personality::Nt, |u| u.personality);
        let (cr3, kstack, ugs) =
            (paging::active_root(), percpu::kernel_stack(), percpu::user_gs_base());
        let cpu_personality = percpu::personality();
        if others != 0
            || !t.on_cpu
            || t.state != State::Running
            || kstack != stack_top
            || cr3 != root
            || ugs != gs
            || cpu_personality != personality
        {
            panic!(
                "sched: thread {id} ({}) returns to user mode on CPU {here} with others {others:#x}, \
                 on_cpu {}, state {:?}, kernel stack {kstack:#x} (its own {stack_top:#x}), \
                 cr3 {cr3:#x} (its {root:#x}), user GS {ugs:#x} (its {gs:#x}), \
                 personality {cpu_personality} (its {personality})",
                t.name, t.on_cpu, t.state
            );
        }
    });
}

/// How many times a CPU switched to thread `id` (0 for an unknown id).
pub fn context_switches(id: ThreadId) -> u32 {
    with(|s| s.threads.get(id).map_or(0, |t| t.switches))
}

/// Nanoseconds thread `id` has run on a CPU, its current turn included
/// (0 for an unknown id). Counted at every `schedule` of a CPU: the
/// span since that CPU's last one goes to the thread it ran.
pub fn cpu_time_ns(id: ThreadId) -> u64 {
    let now = time::raw_monotonic_ns();
    with(|s| {
        let Some(t) = s.threads.get(id) else { return 0 };
        let running = s.cpus.iter().find(|c| c.online && c.current == id);
        t.run_ns + running.map_or(0, |c| now.saturating_sub(c.since))
    })
}

/// CPU `cpu`'s time so far: (busy, idle) nanoseconds, its current turn
/// included; None for a CPU that does not schedule.
pub fn cpu_load(cpu: usize) -> Option<(u64, u64)> {
    let now = time::raw_monotonic_ns();
    with(|s| {
        let c = s.cpus.get(cpu).filter(|c| c.online)?;
        let turn = now.saturating_sub(c.since);
        if c.idle == Some(c.current) {
            Some((c.busy_ns, c.idle_ns + turn))
        } else {
            Some((c.busy_ns + turn, c.idle_ns))
        }
    })
}

/// The CPU the caller runs on (it may move right after).
pub fn current_cpu() -> u32 {
    percpu::cpu_index()
}

/// Sets the CPUs thread `id` may run on (`mask` must contain an online
/// CPU). A thread running on a CPU outside the mask moves at its next
/// reschedule: right away for the caller itself, else within a tick.
pub fn set_affinity(id: ThreadId, mask: u64) {
    let move_self = with(|s| {
        let here = me();
        let Some(t) = s.threads.get_mut(id) else { return false };
        t.affinity = mask;
        let running = t.state == State::Running;
        for c in 0..smp::MAX_CPUS {
            if running && s.cpus[c].online && s.cpus[c].current == id && mask & (1 << c) == 0 {
                if c == here {
                    return true;
                }
                s.cpus[c].need_resched = true;
            }
        }
        false
    });
    if move_self {
        schedule();
    }
}

/// Sets how urgent thread `id` is. It counts from now: one that waits for a
/// CPU may take one at once, and the running one may have to give its up.
pub fn set_urgency(id: ThreadId, urgency: Urgency) {
    let look = with(|s| {
        s.set_urgency(id, urgency);
        let Some(t) = s.threads.get(id) else { return false };
        let (state, affinity) = (t.state, t.affinity);
        if state == State::Ready && urgency.is_urgent() {
            s.take_cpu(id, affinity);
        }
        state == State::Running
    });
    // The caller itself: whoever is more urgent now goes first. (A thread
    // that runs on another CPU is looked at when its turn ends.)
    if look && current() == id {
        schedule_if_outranked();
    }
}

/// Gives up the CPU if a queued thread is more urgent than this one.
fn schedule_if_outranked() {
    let outranked = with(|s| {
        let here = me();
        let level = s.level(s.cpus[here].current, here);
        s.best(here).is_some_and(|best| best > level)
    });
    if outranked {
        schedule();
    }
}

/// Clears `on_cpu` of the thread this CPU just switched away from. Runs
/// on the new thread right after every switch (and first thing in new
/// threads).
fn finish_switch() {
    with(|s| {
        let cpu = me();
        if let Some(prev) = s.cpus[cpu].prev.take() {
            s.thread(prev).on_cpu = false;
        }
    });
}

/// `id` as the thread lockdep names as a lock's holder: its own number,
/// one higher so that 0 is left to mean "no thread recorded".
fn lockdep_holder(id: ThreadId) -> u64 {
    id.as_usize() as u64 + 1
}

/// Picks the next thread and switches to it. The current thread is
/// re-queued if it is still running.
fn schedule() {
    switch_away(false);
}

/// `schedule` for the timer's preemption (`preempt`): a thread taken off
/// the CPU between `prepare_wait` and `wait` is queued, not blocked. Its
/// code up to `wait` is still to run, and may be what makes it wakeable
/// (the Linux personality records the thread as its signals' sleeper
/// after `prepare`, `lx::wait::block`): blocked there it would wait for a
/// wake nothing knows to send.
fn switch_away(preempt: bool) {
    let restore = cpu::disable_interrupts();
    // Nothing may be held here: the held locks belong to the CPU, not to
    // the thread (ARCHITECTURE "Lock-order checking", the invariant).
    crate::sync::lockdep::none_held_at_switch();
    let switch_pair = {
        let mut guard = SCHED.lock();
        let s = guard.as_mut().expect("scheduler not initialized");
        let here = me();
        let cur = s.cpus[here].current;
        let now = time::raw_monotonic_ns();
        let slice = s.account(here, now);
        let state = s.thread(cur).state;
        if state == State::Running {
            let keeps_place = preempt && s.level(cur, here) > 0 && {
                let t = s.thread(cur);
                !t.urgency.in_turns()
            };
            s.make_ready(cur);
            // An urgent thread without turns that had to make room for a
            // more urgent one goes on before its equals.
            if keeps_place && s.ready.back() == Some(&cur) {
                s.ready.rotate_right(1);
            }
        } else if preempt && matches!(state, State::Waiting { .. }) {
            s.make_ready(cur);
            let t = s.thread(cur);
            t.preempted_wait = Some(state);
            t.resumes_wait = true;
            PREEMPTED_WAITS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
            let line = t.wait_site.map_or(0, |at| u64::from(at.line()));
            crate::flight::record(crate::flight::Kind::PreemptedWait, cur.as_usize() as u64, line);
        } else {
            // It blocks (waits, sleeps, ends): the watchdog counts afresh
            // when it runs again. What it is blocked on is what the
            // waiter named (`wait_as`), else what its wait site says
            // (`stats::WaitClass::of_site`).
            crate::flight::blocked(cur.as_usize());
            if !preempt && matches!(state, State::Waiting { .. }) {
                s.thread(cur).in_wait = true;
            }
            let t = s.thread(cur);
            let fallback = wait_fallback(&t.state, t.wait_site);
            t.stats.began_wait(now, fallback);
        }
        let next = s.pick(here).or(s.cpus[here].idle).unwrap_or(cur);
        if next != cur {
            // The turn that has just ended is `cur`'s run slice.
            s.thread(cur).stats.slice.add(slice);
        }
        s.thread(next).stats.took_cpu(now);
        s.thread(next).state = State::Running;
        s.thread(next).in_wait = false;
        if NO_MIGRATE.load(core::sync::atomic::Ordering::Relaxed) {
            let n = s.thread(next);
            if n.user.is_some() && n.affinity == ALL_CPUS {
                n.affinity = 1 << here;
            }
        }
        // From here the locks taken on this CPU belong to `next`: the
        // switch below runs it on this same CPU.
        crate::sync::lockdep::running(here, lockdep_holder(next));
        let cpu = &mut s.cpus[here];
        cpu.current = next;
        cpu.quantum_left = QUANTUM_TICKS;
        cpu.need_resched = false;
        // Every thread that runs, or may run, has its context.
        let has_contexts = s.thread(cur).context.is_some() && s.thread(next).context.is_some();
        (next != cur && has_contexts).then_some(()).and_then(|()| {
            s.cpus[here].prev = Some(cur);
            // The thread pointer user mode set itself goes with the
            // thread (aarch64's TPIDR_EL0), as its context does.
            if let (Some(live), Some(u)) =
                (percpu::live_user_fs_base(), s.thread(cur).user.as_mut())
            {
                u.fs_base = live;
            }
            let from: *const Context =
                s.thread(cur).context.as_ref().map_or(core::ptr::null(), |c| c as *const Context);
            let n = s.thread(next);
            n.on_cpu = true;
            if let Some(flag) = RUNNING_IDLE.get(here) {
                flag.store(n.is_idle, core::sync::atomic::Ordering::Relaxed);
            }
            n.switches = n.switches.wrapping_add(1);
            let target = switch::Target {
                context: n.context.as_ref()?,
                kernel_stack_top: n.stack.as_ref().map(KernelStack::top),
                root: n.user.as_ref().map_or_else(paging::kernel_root, |u| u.root),
                user_gs_base: n.user.as_ref().map_or(0, |u| u.gs_base),
                user_fs_base: n.user.as_ref().map_or(0, |u| u.fs_base),
                teb32: n.user.as_ref().is_some_and(|u| u.teb32),
                personality: n.user.as_ref().map_or(Personality::Nt, |u| u.personality),
                client: n.user.as_ref().map_or(0, |u| u.client),
                debug: n.user.as_ref().map_or_else(DebugRegs::default, |u| u.debug),
            };
            Some((from, target))
        })
    };
    // The lock is released before switching. `cur` keeps `on_cpu` until
    // `finish_switch`, so no other CPU runs it or frees its stack meanwhile.
    if let Some((from, target)) = switch_pair {
        switch::switch(from, target);
        finish_switch();
    }
    if preempt {
        resume_wait();
    }
    if restore {
        cpu::enable_interrupts();
    }
}

/// Times the timer preempted a thread between `prepare_wait` and `wait`
/// (`switch_away`).
static PREEMPTED_WAITS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// How many times the timer has preempted a thread between `prepare_wait`
/// and `wait` since boot (each queued to run on to its wait): logged
/// beside a failpoint summary (`unix_wait`'s window) and in the state
/// dump.
pub fn preempted_waits() -> u64 {
    PREEMPTED_WAITS.load(core::sync::atomic::Ordering::Relaxed)
}

/// A thread preempted while `Waiting` runs again: it is `Waiting` again
/// (it has not called `wait` yet), unless it was woken meanwhile or its
/// deadline has passed (a `wait-resumed` flight record says which).
/// Interrupts are off (`switch_away`).
fn resume_wait() {
    with(|s| {
        let id = s.current();
        let t = s.thread(id);
        if !core::mem::take(&mut t.resumes_wait) {
            return;
        }
        let outcome = match t.preempted_wait.take() {
            None => crate::flight::RESUMED_WOKEN,
            Some(state) => {
                s.rest(id, state);
                if state.over() {
                    s.thread(id).wake_reason = WakeReason::TimedOut;
                    s.make_ready(id);
                    crate::flight::RESUMED_TIMED_OUT
                } else {
                    crate::flight::RESUMED_WAITING
                }
            }
        };
        crate::flight::record(crate::flight::Kind::WaitResumed, id.as_usize() as u64, outcome);
    });
}

/// Gives up the CPU to another ready thread, if any.
pub fn yield_now() {
    // A voluntary yield is a polling wait, not a spin: progress for the
    // watchdog (preemption is not).
    crate::flight::progress(current().as_usize());
    schedule();
}

/// Blocks the current thread for at least `ms` milliseconds of real time
/// (raw ticks: clock control does not stretch the kernel's own sleeps).
/// The wake is one tick later than `ms` asks: the current tick period is
/// partly over, so `n` ticks from now can be just over `n - 1` periods.
pub fn sleep_ms(ms: u64) {
    let ticks = ms.saturating_mul(time::TICK_HZ).div_ceil(1000).max(1);
    with(|s| {
        let id = s.current();
        debug_assert!(s.thread(id).state == State::Running, "a sleep after a prepared wait");
        s.rest(id, State::Sleeping { until_tick: time::raw_ticks() + ticks + 1 });
    });
    schedule();
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JoinError {
    NoSuchThread,
    JoinSelf,
    OutOfMemory,
}

/// Waits until thread `id` has exited.
pub fn join(id: ThreadId) -> Result<(), JoinError> {
    loop {
        let wait = with(|s| {
            let me = s.current();
            if id == me {
                return Err(JoinError::JoinSelf);
            }
            // A thread whose record is gone has ended (and been reaped).
            let Some(target) = s.threads.get_mut(id) else { return Ok(false) };
            if target.state == State::Dead {
                return Ok(false);
            }
            target.joiners.try_push(me).map_err(|_| JoinError::OutOfMemory)?;
            debug_assert!(s.thread(me).state == State::Running, "a join after a prepared wait");
            s.thread(me).state = State::Blocked;
            Ok(true)
        })?;
        if !wait {
            return Ok(());
        }
        schedule();
    }
}

/// Address-space references `reap` calls hold while they free (taken from
/// dead threads, not dropped yet): diagnostics for a leak check.
static REAPING: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

/// How many address-space references reaps in progress hold.
pub fn held_by_reaps() -> usize {
    REAPING.load(core::sync::atomic::Ordering::Relaxed)
}

/// Threads made since boot (each `spawn`, `spawn_user`, adopted CPU).
static MADE: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// Threads made since boot: with `thread_counts`, whether the table
/// stays at what runs while threads come and go (`stats: threads`).
pub fn threads_made() -> u64 {
    MADE.load(core::sync::atomic::Ordering::Relaxed)
}

/// `(threads, dead ones, the table's slots)`: for low-memory reports and
/// the end-of-run statistics (a dead thread's record, stack and save area
/// go at the next `reap`; the slots stay, for the threads to come).
pub fn thread_counts() -> (usize, usize, usize) {
    with(|s| {
        let dead = s.threads.iter().filter(|(_, t)| t.state == State::Dead).count();
        (s.threads.len(), dead, s.threads.slots())
    })
}

/// Removes dead threads that no CPU runs on any more (up to a batch):
/// their records go, with their stacks, save areas and last
/// address-space references, and their slots are free for new threads.
pub fn reap() -> usize {
    // Take the records out under the lock, drop them (unmap the stacks)
    // outside it.
    let mut records: [Option<Box<Thread>>; 8] = Default::default();
    let mut n = 0;
    with(|s| {
        let mut ids = [None; 8];
        for (id, t) in s.threads.iter() {
            if n == ids.len() {
                break;
            }
            if t.state == State::Dead && !t.on_cpu {
                ids[n] = Some(id);
                n += 1;
            }
        }
        for (record, id) in records.iter_mut().zip(ids.into_iter().flatten()) {
            *record = s.threads.remove(id);
        }
    });
    // Not active any more (a switch away loaded another root), so an
    // address space may be freed with its last thread.
    let mut spaces: [Option<SharedUserSpace>; 8] = Default::default();
    for (space, t) in spaces.iter_mut().zip(records.iter_mut().flatten()) {
        *space = t.user.take().map(|u| u.space);
    }
    let held = spaces.iter().flatten().count();
    REAPING.fetch_add(held, core::sync::atomic::Ordering::Relaxed);
    drop(records);
    drop(spaces);
    REAPING.fetch_sub(held, core::sync::atomic::Ordering::Relaxed);
    n
}

/// First half of a wait: marks the current thread as waiting (until `wake`
/// or the tick `deadline`). The caller then releases the locks that protect
/// its wait condition and calls [`wait`]. A `wake` in between is not lost:
/// the thread is simply already runnable when it calls `wait`.
#[track_caller]
pub fn prepare_wait(deadline: Option<u64>) {
    begin_wait(deadline, None, Location::caller());
}

/// `prepare_wait` with an alarm as well: the wait also ends when the
/// monotonic clock (`time::monotonic_ns`) reads `alarm`, to the precision
/// of the CPU's timer and not of the tick, and never before it. The tick
/// after it ends the wait too, should the timer's interrupt be lost or the
/// CPU that set it be busy with interrupts off. Under clock control, whose
/// clock moves by ticks, that tick is all there is.
#[track_caller]
pub fn prepare_wait_until(deadline: Option<u64>, alarm: Option<u64>) {
    let site = Location::caller();
    let Some(at) = alarm else { return begin_wait(deadline, None, site) };
    let after = time::tick_after(at);
    let tick = Some(deadline.map_or(after, |d| d.min(after)));
    begin_wait(tick, (!crate::clockctl::armed()).then_some(at), site);
}

fn begin_wait(until_tick: Option<u64>, alarm: Option<u64>, site: &'static Location<'static>) {
    let state = State::Waiting { until_tick, alarm };
    with(|s| {
        let id = s.current();
        let t = s.thread(id);
        // A prepared wait is always ended by `wait`: one left behind
        // would leave this running thread waiting (descheduled at its
        // next preemption) or queued while it runs.
        debug_assert!(
            t.state == State::Running,
            "{} prepared a wait at {site} with one prepared at {:?} not waited for",
            t.name,
            t.wait_site
        );
        t.wake_reason = WakeReason::Woken;
        t.wait_site = Some(site);
        s.alarm_stats.set += u64::from(alarm.is_some());
        if state.over() {
            let t = s.thread(id);
            t.state = state;
            t.wake_reason = WakeReason::TimedOut;
            s.make_ready(id);
        } else {
            s.rest(id, state);
        }
    });
}

/// Second half of a wait: blocks until woken or timed out.
pub fn wait() -> WakeReason {
    schedule();
    with(|s| {
        let id = s.current();
        s.thread(id).wake_reason
    })
}

/// Makes a waiting thread runnable. No effect on threads in other states,
/// but one preempted while waiting (queued, `preempted_wait`) is waiting
/// no more: its `wait` returns at once.
pub fn wake(id: ThreadId) {
    with(|s| {
        let Some(t) = s.threads.get_mut(id) else { return };
        if matches!(t.state, State::Waiting { .. }) {
            s.make_ready(id);
        } else {
            t.preempted_wait = None;
        }
    });
}

/// Called from the boot CPU's timer interrupt (after EOI): wakes sleepers
/// (by `raw`, the real tick count) and timed-out waiters (by `now`, the
/// programs' clock: virtual under clock control), then does this CPU's
/// preemption.
pub(crate) fn on_tick(now: u64, raw: u64) {
    {
        let mut guard = SCHED.lock();
        let Some(s) = guard.as_mut() else { return };
        while let Some((_, id)) = s.sleepers.take(raw) {
            s.make_ready(id);
        }
        while let Some((_, id)) = s.timeouts.take(now) {
            s.thread(id).wake_reason = WakeReason::TimedOut;
            s.make_ready(id);
        }
    }
    on_tick_here();
}

/// Called from the timer interrupt of a CPU that set an alarm, when it
/// came for that and not for a tick.
pub(crate) fn on_alarm() {
    {
        let mut guard = SCHED.lock();
        let Some(s) = guard.as_mut() else { return };
        let ended = s.ring();
        s.alarm_stats.interrupts += 1;
        s.alarm_stats.idle += u64::from(ended == 0);
    }
    preempt_here(false);
}

/// Called from the handler of the reschedule interrupt (after EOI): a
/// thread more urgent than this CPU's has become ready. An idle CPU sees to
/// its work itself (`idle_loop`), which the interrupt only ended its halt
/// for.
pub fn on_reschedule() {
    let asked = {
        let guard = SCHED.lock();
        guard.as_ref().is_some_and(|s| {
            let c = &s.cpus[me()];
            c.online && c.need_resched && Some(c.current) != c.idle
        })
    };
    if asked {
        preempt_here(false);
    }
}

/// What urgent threads did to others, since boot.
pub fn urgent_stats() -> UrgentStats {
    with(|s| s.urgent_stats)
}

/// How the alarms went, since boot (the end-of-run statistics).
pub fn alarm_stats() -> AlarmStats {
    with(|s| s.alarm_stats)
}

/// Called from every CPU's timer interrupt: preempts the current thread
/// when its quantum is used up or it was asked to move.
pub(crate) fn on_tick_here() {
    preempt_here(true);
}

/// The timer interrupt's scheduling on this CPU; `tick`: it came for a
/// tick, which is a piece of the current thread's quantum and the time to
/// look at the alarms this CPU sees to.
fn preempt_here(tick: bool) {
    let preempt = {
        let mut guard = SCHED.lock();
        let Some(s) = guard.as_mut() else { return };
        let here = me();
        if !s.cpus[here].online {
            return;
        }
        if tick && s.alarm_cpu == here {
            s.ring();
        }
        if tick {
            let urgent = s.threads.get(s.cpus[here].current).is_some_and(|t| t.urgency.is_urgent());
            s.urgent_stats.used_up += u64::from(s.cpus[here].share.tick(urgent));
        }
        let best = s.best(here);
        let has_work = best.is_some();
        // Whether the best of the queue may go before the current thread:
        // a more urgent one always, an equal one when turns are taken.
        let level = s.level(s.cpus[here].current, here);
        let in_turns =
            level == 0 || s.threads.get(s.cpus[here].current).is_none_or(|t| t.urgency.in_turns());
        let goes_first = best.is_some_and(|b| b > level || b == level && in_turns);
        let cpu = &mut s.cpus[here];
        cpu.quantum_left = cpu.quantum_left.saturating_sub(u32::from(tick));
        if best.is_some_and(|b| b > level) {
            cpu.need_resched = true;
        }
        let idle_with_work = Some(cpu.current) == cpu.idle && has_work;
        if cpu.quantum_left == 0 || idle_with_work {
            cpu.need_resched = true;
        }
        if cpu.reaping && idle_with_work {
            // It switches as soon as the reap is done (`idle_loop`).
            return;
        }
        // A thread that must leave this CPU goes even with nothing queued
        // (a user thread too while users are frozen).
        let Some(current) = s.threads.get(cpu.current) else { return };
        let must_move =
            current.affinity & (1 << here) == 0 || (s.users_frozen && current.user.is_some());
        if must_move {
            cpu.need_resched = true;
        }
        cpu.need_resched && (goes_first || must_move)
    };
    if preempt {
        switch_away(true);
    }
}

fn idle_loop(_: usize) {
    loop {
        // Not preempted while reaping: an idle thread switched away from
        // runs again only when its CPU has nothing else to do, and the
        // dead threads' stacks and address spaces it has taken would stay
        // allocated until then (on a busy CPU, for seconds: an exited
        // process's memory looked leaked, "address space still referenced
        // 8 times after exit": reap's batch of 8).
        with(|s| s.cpus[me()].reaping = true);
        reap();
        with(|s| s.cpus[me()].reaping = false);
        let has_work = {
            // Check and halt with interrupts off, so a wakeup between the
            // check and `hlt` cannot be missed (`sti; hlt` is atomic, and a
            // reschedule IPI sent meanwhile stays pending until then).
            cpu::disable_interrupts();
            with(|s| s.has_work(me()))
        };
        if has_work {
            cpu::enable_interrupts();
            schedule();
        } else {
            cpu::enable_interrupts_and_halt();
        }
    }
}

/// Stops (or lets again) the scheduler from running threads that run user
/// code (a kernel handover: `users_quiet` then tells when none is on a
/// CPU any more). Kernel threads go on.
pub fn freeze_users(frozen: bool) {
    with(|s| {
        s.users_frozen = frozen;
        if !frozen {
            // Idle CPUs look at the queue again.
            for c in 0..smp::MAX_CPUS {
                if c != me() && s.cpus[c].online && Some(s.cpus[c].current) == s.cpus[c].idle {
                    smp::send_reschedule(c as u32);
                }
            }
        }
    });
}

/// Whether no thread that runs user code is on a CPU (after
/// `freeze_users`).
pub fn users_quiet() -> bool {
    with(|s| !s.threads.iter().any(|(_, t)| t.user.is_some() && t.on_cpu))
}

/// How a thread that runs user code stands, for a kernel handover.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UserWait {
    /// Blocked in a wait (`prepare_wait`/`wait`) until the tick, if any.
    Waiting(Option<u64>),
    /// Anything else: running, queued, sleeping in the kernel, ...
    Busy,
    Dead,
}

/// `id`'s state and, if it is off every CPU, its saved x87/SSE/AVX state.
pub fn user_wait(id: ThreadId) -> (UserWait, Option<XState>) {
    with(|s| {
        let Some(t) = s.threads.get(id) else { return (UserWait::Dead, None) };
        let state = match t.state {
            State::Waiting { until_tick, .. } if !t.on_cpu => UserWait::Waiting(until_tick),
            State::Dead => UserWait::Dead,
            _ => UserWait::Busy,
        };
        let fx = t.context.as_ref().filter(|_| !t.on_cpu).map(switch::saved_xstate);
        (state, fx)
    })
}

/// Logs every thread's scheduling state (for hangs; see `nt::thread::dump`).
pub fn dump() {
    let now = time::ticks();
    let raw = time::raw_monotonic_ns();
    with(|s| {
        let (live, slots) = (s.threads.len(), s.threads.slots());
        info!(
            "sched: {live} threads (dead ones not reaped yet among them) in {slots} slots; \
             preempted between prepare_wait and wait {} times",
            preempted_waits()
        );
        for (id, t) in s.threads.iter() {
            info!(
                "sched: thread {} ({}) {:?}{} affinity {:#x}{} (now tick {now})",
                ThreadIdNumber(id),
                t.name,
                t.state,
                WaitSite(t),
                t.affinity,
                Waiting(&t.stats, raw)
            );
        }
    });
}

/// For a state dump that must not wait (an NMI): each online CPU's
/// current thread `(cpu, thread id, name, state)` if the scheduler's lock
/// is free; false if it is held.
pub fn lock_owner() -> Option<u32> {
    SCHED.owner_cpu()
}

pub fn try_cpu_threads(mut f: impl FnMut(usize, usize, &'static str, &'static str)) -> bool {
    let Some(guard) = SCHED.try_lock_untracked() else { return false };
    if let Some(s) = guard.as_ref() {
        for (cpu, c) in s.cpus.iter().enumerate().filter(|(_, c)| c.online) {
            if let Some(t) = s.threads.get(c.current) {
                let idle = c.idle == Some(c.current);
                f(cpu, c.current.index(), t.name, if idle { "idle" } else { state_name(&t.state) });
            }
        }
    }
    true
}

/// A thread id as the state dump prints it: `6`, or `6.2` for a reused
/// slot (as in `ThreadId(6.2)`).
struct ThreadIdNumber(ThreadId);

impl fmt::Display for ThreadIdNumber {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0.generation() {
            0 => write!(f, "{}", self.0.index()),
            g => write!(f, "{}.{g}", self.0.index()),
        }
    }
}

/// Where a waiting thread's wait began and how far it is in it: ` at
/// <file:line>, in its wait` (blocked in `wait`), `, running to its wait`
/// (on its CPU between `prepare_wait` and `wait`), `, off its CPU before
/// its wait` (nothing runs it on to its `wait`: the lost wakeup that
/// preemption must not make), and for a ready thread the timer preempted
/// there, ` (preempted in its wait at <file:line>: queued to run on to
/// it)`.
struct WaitSite<'a>(&'a Thread);

impl fmt::Display for WaitSite<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let t = self.0;
        match (&t.state, t.wait_site) {
            (State::Waiting { .. }, Some(at)) => {
                write!(f, " at {}:{}", at.file(), at.line())?;
                f.write_str(match (t.in_wait, t.on_cpu) {
                    (true, _) => ", in its wait",
                    (false, true) => ", running to its wait",
                    (false, false) => ", off its CPU before its wait (nothing runs it on to it)",
                })
            }
            (_, Some(at)) if t.preempted_wait.is_some() => write!(
                f,
                " (preempted in its wait at {}:{}: queued to run on to it)",
                at.file(),
                at.line()
            ),
            _ => Ok(()),
        }
    }
}

/// ` waiting on <class> for <n> ms, p50/p99 <a>/<b> ms over <n>` for a
/// thread that is in a wait: what it is blocked on now, how long this
/// wait has already lasted, and what its waits usually cost -- the state
/// dump's answer to "is this one stuck, or is this what it always does".
struct Waiting<'a>(&'a stats::Counters, u64);

impl fmt::Display for Waiting<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let ms = |ns: u64| ns / 1_000_000;
        let c = self.0;
        if c.blocked_since == 0 {
            return Ok(());
        }
        write!(f, " waiting on {}", c.wait.name())?;
        if !c.note.as_str().is_empty() {
            write!(f, " {}", c.note.as_str())?;
        }
        write!(f, " for {} ms", ms(self.1.saturating_sub(c.blocked_since)))?;
        if c.blocked.count() != 0 {
            write!(
                f,
                ", p50/p99 {}/{} ms over {} waits",
                ms(c.blocked.quantile(500)),
                ms(c.blocked.quantile(990)),
                c.blocked.count()
            )?;
        }
        Ok(())
    }
}

fn state_name(state: &State) -> &'static str {
    match state {
        State::Running => "running",
        State::Ready => "ready",
        State::Blocked => "blocked",
        State::Sleeping { .. } => "sleeping",
        State::Waiting { .. } => "waiting",
        State::Dead => "dead",
    }
}

/// Logs every thread that still holds the user address space whose PML4
/// is `root` (state, whether a CPU is on its stack, which CPU runs it):
/// what keeps an exited process's address space alive. Returns how many.
pub fn dump_space_holders(root: u64) -> usize {
    let now = time::ticks();
    let mut n = 0;
    with(|s| {
        for (id, t) in s.threads.iter() {
            if t.user.as_ref().is_some_and(|u| u.root == root) {
                n += 1;
                let running_on = s.cpus.iter().position(|c| c.online && c.current == id);
                info!(
                    "sched: thread {} ({}) {:?} on_cpu {} running on {running_on:?} \
                     affinity {:#x} stack {} (now tick {now})",
                    ThreadIdNumber(id),
                    t.name,
                    t.state,
                    t.on_cpu,
                    t.affinity,
                    t.stack.is_some()
                );
            }
        }
    });
    n
}

/// The class of a wait nobody named: a sleep is a timer, a `join` or an
/// exit is another thread, and anything else is what the module the wait
/// was prepared in is about (`stats::WaitClass::of_site`).
fn wait_fallback(state: &State, site: Option<&'static Location<'static>>) -> WaitClass {
    match (state, site) {
        (State::Sleeping { .. }, _) => WaitClass::Timer,
        (State::Blocked, _) => WaitClass::Process,
        (_, Some(at)) => WaitClass::of_site(at.file()),
        _ => WaitClass::Other,
    }
}

/// Names what the current thread's next wait is on, for the statistics'
/// Wait column: the waiter knows the object where the wait site does not
/// (`nt::wait` serves every kind of object from one place). Taken by the
/// wait that follows, so a class named and not waited on is dropped by
/// the next wait rather than kept for it.
pub fn wait_as(class: WaitClass) {
    with(|s| {
        let id = s.current();
        s.thread(id).stats.next_wait = Some(class);
    });
}

/// Which object the current thread's next wait is on
/// (`stats::WaitNote`), for the state dump. Set beside [`wait_as`] by
/// the waiter, which is the only place that can still reach the object.
pub fn waiting_for(note: stats::WaitNote) {
    with(|s| {
        let id = s.current();
        s.thread(id).stats.next_note = note;
    });
}

/// Every thread's scheduling statistics (`sched::stats`): the task
/// manager's Statistics view and the state dump read them. `f` is called
/// under the scheduler's lock, so it must not block or allocate.
pub fn thread_stats(mut f: impl FnMut(&ThreadStats)) {
    let now = time::raw_monotonic_ns();
    with(|s| {
        for (id, t) in s.threads.iter() {
            let running = s.cpus.iter().find(|c| c.online && c.current == id);
            let site = t.wait_site.filter(|_| t.stats.blocked_since != 0);
            // Which thread idles a processor is the CPU's own record of
            // it, not its state: an idle thread off its processor for a
            // moment is still the idle thread.
            let idle = s.cpus.iter().any(|c| c.idle == Some(id));
            f(&ThreadStats {
                id: id.as_usize(),
                name: t.name,
                cpu_ns: t.run_ns + running.map_or(0, |c| now.saturating_sub(c.since)),
                switches: t.switches,
                idle,
                state: if idle && running.is_some() { "idle" } else { state_name(&t.state) },
                wait: t.stats.wait,
                wait_file: site.map_or("", |at| at.file()),
                wait_line: site.map_or(0, Location::line),
                waiting_ns: if t.stats.blocked_since == 0 {
                    0
                } else {
                    now.saturating_sub(t.stats.blocked_since)
                },
                latency: t.stats.latency,
                slice: t.stats.slice,
                blocked: t.stats.blocked,
                blocked_by_class: t.stats.blocked_by_class,
            });
        }
    });
}

/// Thread `id`'s state as SYSTEM_THREAD_INFORMATION's ThreadState
/// reports it (KTHREAD_STATE: 1 Ready, 2 Running, 4 Terminated, 5
/// Waiting; 5 for an id that is gone, as a snapshot of a thread that has
/// just ended shows). Measured on this host's Windows 11: the thread
/// making the call reads 2 and a thread blocked on an event or in a
/// sleep reads 5 (ARCHITECTURE "The task manager").
pub fn nt_thread_state(id: ThreadId) -> u32 {
    with(|s| match s.threads.get(id).map(|t| t.state) {
        Some(State::Running) => 2,
        Some(State::Ready) => 1,
        Some(State::Dead) => 4,
        _ => 5,
    })
}

/// `(id, name, state)` for every thread, for diagnostics.
pub fn for_each_thread(mut f: impl FnMut(ThreadId, &'static str, &'static str)) {
    with(|s| {
        for (id, t) in s.threads.iter() {
            f(id, t.name, state_name(&t.state));
        }
    });
}

/// A thread's kernel stack in use (`kernel_stacks`): from `sp` up to
/// `top`; `top` 0 when its end is not known.
#[derive(Clone, Copy, Debug)]
pub struct StackInUse {
    pub thread: ThreadId,
    pub name: &'static str,
    pub sp: u64,
    pub top: u64,
}

/// `kernel_stacks`' `out` had no room for every thread.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NoRoom;

/// Every live thread's kernel stack in use, into `out` (within its
/// capacity: nothing is allocated; `NoRoom` when it is too small): a thread on
/// a CPU from that CPU's stack pointer in `cpu_sp`, a switched-out one
/// from the one it was saved with, to its stack's top (a kernel stack's,
/// the boot thread's, an AP's own). Dead threads never run again and are
/// left out. For a hot swap of the kernel (SN step 1e), while every other
/// CPU is stopped (`smp::stop_others`).
pub fn kernel_stacks(cpu_sp: &[u64], out: &mut Vec<StackInUse>) -> Result<(), NoRoom> {
    with(|s| {
        for (id, t) in s.threads.iter() {
            if matches!(t.state, State::Dead) {
                continue;
            }
            let Some(context) = &t.context else { continue };
            let on = s.cpus.iter().position(|c| c.online && c.current == id);
            let sp = match on {
                Some(c) => cpu_sp.get(c).copied().unwrap_or(0),
                None => context.saved_sp(),
            };
            let top = match &t.stack {
                Some(stack) => stack.top(),
                None => match s.cpus.iter().position(|c| c.idle == Some(id)) {
                    Some(c) if c > 0 => smp::ap_stack_top(c),
                    _ if t.name == "boot" => crate::arch::hotpatch::boot_stack_top(),
                    _ => 0,
                },
            };
            if out.len() == out.capacity() {
                return Err(NoRoom);
            }
            out.try_push(StackInUse { thread: id, name: t.name, sp, top }).map_err(|_| NoRoom)?;
        }
        Ok(())
    })
}
