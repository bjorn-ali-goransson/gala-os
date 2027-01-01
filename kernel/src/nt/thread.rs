//! NT threads: user threads of a process, as waitable kernel objects.
//!
//! Termination of another thread is cooperative: the target is flagged and
//! woken, and exits at its next safe point (return to user mode from a
//! system call or interrupt, or after a wait wakes up). It never exits while
//! holding kernel locks.

use super::platform;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use super::crashreport::{Note, Notes};
use super::layout::{self, teb};
use super::object::{KObject, ObjectBody, ObjectRef};
use super::platform::PAGE_SIZE;
use super::platform::PageFlags;
use super::platform::ThreadId;
use super::platform::UserRegs;
use super::process::{self, Process};
use super::status::NtStatus;
use super::vad;
use super::wait::{self, Dispatcher};
use crate::mm::heap::{KArc, TryVec};
use crate::sync::IrqMutex;

pub struct NtThread {
    /// ClientId.UniqueThread.
    pub id: u64,
    pub teb: u64,
    /// A WOW64 thread's 32-bit TEB (its FS in 32-bit code); 0 otherwise.
    pub teb32: u64,
    /// The reservation of the user stack it was created with (INITIAL_TEB's
    /// StackAllocationBase, its TEB's DeallocationStack; a WOW64 thread's
    /// 32-bit one), freed with its TEB when it ends itself, as Windows
    /// does (`release_user_memory`); 0: none.
    user_stack: u64,
    pub process: KArc<Process>,
    /// Scheduler thread, once spawned.
    sched_id: IrqMutex<Option<ThreadId>>,
    /// Signaled when the thread has exited.
    pub dispatcher: Dispatcher,
    exit_status: IrqMutex<Option<NtStatus>>,
    suspend_count: IrqMutex<Suspend>,
    /// Its last suspension or resume: who asked, where from and when
    /// (`SuspendMark`). A suspended thread is in no wait and runs
    /// nothing, so the count alone says nothing about the cause; every
    /// thread dump prints this beside it.
    suspend_mark: IrqMutex<Option<SuspendMark>>,
    /// Suspensions counted since it was created: what tells a thread
    /// stopped once from one stopped again and again.
    suspends: AtomicU32,
    /// Set when this thread is to end on its way back to user mode: asked
    /// by another thread (`request_termination`) or by itself.
    terminate_request: IrqMutex<Option<NtStatus>>,
    /// Another thread ended it (TerminateThread): its stack stays.
    ended_by_other: core::sync::atomic::AtomicBool,
    /// What it starts with: its registers. Its x87/SSE state is always
    /// fresh (MXCSR 0x1f80, XMM 0): NtCreateThread ignores the CONTEXT's
    /// floating-point part, as Windows 11 does.
    start: UserRegs,
    /// ThreadQuerySetWin32StartAddress.
    pub win32_start: u64,
    /// The image pages its last faults brought in, kept for it however
    /// short memory is (`section::FaultHolds`: forward progress); let go
    /// when it ends.
    image_holds: IrqMutex<super::section::FaultHolds>,
    /// ThreadNameInformation (SetThreadDescription), UTF-16; empty if
    /// none was set. Not carried across a kernel handover.
    pub name: IrqMutex<Vec<u16>>,
    /// NT times (ThreadTimes); exit time 0 while running.
    pub create_time: u64,
    pub exit_time: IrqMutex<u64>,
    /// How long it ran, once it has ended: its scheduler's record, which
    /// has it until then, goes away.
    ran: IrqMutex<Option<platform::CpuTimes>>,
    /// (Priority, BasePriority) as reported; stored, not yet used by the
    /// scheduler.
    pub priority: IrqMutex<(i32, i32)>,
    /// ThreadAffinityMask: the CPUs it may run on.
    affinity: core::sync::atomic::AtomicU64,
    /// Queued user APCs (FIFO), run at alertable waits; room is kept for
    /// the completion routines of I/O requests in progress
    /// (`notify::Reserved`). Each carries who queued it (`ApcBy`).
    apcs: IrqMutex<crate::mm::heap::ReservedVec<UserApc>>,
    /// How many of them are special, changed with the queue's lock held:
    /// every system call asks on its way back, without the lock.
    special_apcs: AtomicU32,
    /// The last user APC this thread was given, kept after it has left
    /// the queue: what a crash report of an exception the APC raised
    /// names the deciding thread by (`last_apc`).
    apc_mark: IrqMutex<Option<UserApc>>,
    /// Set while the thread is in an alertable wait (an APC wakes it).
    alertable: core::sync::atomic::AtomicBool,
    /// The KWAIT_REASON of the wait it is in (`wait::WaitReason`), while
    /// it is a registered waiter; `NOT_WAITING` otherwise.
    wait_reason: core::sync::atomic::AtomicU8,
    /// The exceptions it took, kept for the crash report of its process
    /// (`crashreport::Notes`): made the first time it takes one, because
    /// a note is large and most threads never take any. The process has
    /// a slot of its own as well, for the kernel's own context and for a
    /// thread these could not be made for; `process::terminate` moves
    /// the notes of the thread whose exception ends the process into it,
    /// because the report is written once the last thread has exited
    /// (`process::finish`) and no thread is there to ask by then. Not
    /// carried across a kernel handover: a note is the kernel's own
    /// memory, and the kernel it was made in is gone.
    notes: IrqMutex<Option<alloc::boxed::Box<super::crashreport::Notes>>>,
    /// Mutants it owns (abandoned if it exits).
    owned_mutants: IrqMutex<Vec<ObjectRef>>,
    /// While suspended on its way to user mode: the registers it will
    /// resume with (NtGet/SetContextThread from other threads).
    parked: IrqMutex<Option<Parked>>,
    /// While it is inside a system call: its user registers at the
    /// `syscall` (the context Windows reports for a thread suspended while
    /// blocked in one).
    in_syscall: InSyscall,
    /// While it is inside a Linux system call (`lx::dispatch`): the call,
    /// for the state dump only. Kept apart from `in_syscall`, which
    /// handover and hot swap read as an NT call to make again.
    lx_call: IrqMutex<Option<LxCall>>,
    /// The impersonation token it acts with (nt::token), if any.
    pub impersonation: IrqMutex<Option<ObjectRef>>,
    /// Its number in its process, in creation order (0: the first): the
    /// same on every platform and every run of a program, unlike thread
    /// ids (record/replay's streams).
    pub ordinal: u32,
    /// A thread a kernel handover carried over, or a Linux fork's child:
    /// how it goes on when it starts (instead of `start`).
    resume: IrqMutex<Option<Resume>>,
    /// The user FS and GS bases it starts with (a Linux fork's child
    /// keeps its parent's); None: 0, or the TEB's for an NT thread.
    start_bases: Option<(u64, u64)>,
    /// While a kernel handover holds it on its way back to user mode
    /// (`hold_for_handover`): its full user state.
    held: IrqMutex<Option<Parked>>,
    /// Set once it has entered user mode (a thread created suspended has
    /// not, until resumed).
    entered: core::sync::atomic::AtomicBool,
    /// The absolute deadline of the reissued call (`take_restart_deadline`):
    /// Some(None) = none (infinite).
    restart_deadline: IrqMutex<Option<Option<u64>>>,
    /// Its I/O requests outstanding (`IoPending`): ThreadIsIoPending.
    io_pending: AtomicU32,
    /// ThreadIdealProcessor: the processor it would rather run on, a hint
    /// kept and reported (the scheduler does not take it yet). It starts
    /// at the process's next processor in turn (`default_ideal`); not
    /// carried across a kernel handover (it starts there again).
    ideal: AtomicU32,
    /// ThreadDynamicCodePolicy: it makes code though its process gave
    /// that up but for such threads (nt::mitigation).
    makes_code: core::sync::atomic::AtomicBool,
    /// Its base priority was set as such (ThreadActualBasePriority), not
    /// by an increment: 1 and 15 are then not the saturated ones.
    pub base_as_such: core::sync::atomic::AtomicBool,
    pub hints: super::hints::Hints,
    /// NtContinue's account: how many contexts it has resumed, the last
    /// address it resumed at, and how many resumes in a row went there.
    /// `notes` above sees only the exceptions the kernel delivered. An
    /// exception a program raises itself (RtlRaiseException) is
    /// dispatched entirely in user mode, so nothing faults, no note is
    /// made and no crash report is written; a thread going round a
    /// raise-and-continue loop for ever gets the line a thread quietly
    /// at work gets ("in user mode at rip X"), and the flight recorder
    /// is the only other place it shows. NtContinue is the one place in
    /// the kernel that loop passes through (OBSERVABILITY "State dump",
    /// scenario `statedump_test`).
    continues: AtomicU64,
    continued_at: AtomicU64,
    same_continues: AtomicU64,
}

/// A new thread's ideal processor: its process's threads take the online
/// processors in turn, as Windows Internals describes Windows' per-process
/// seed.
fn default_ideal(ordinal: u32) -> u32 {
    let online = platform::online_mask();
    let count = online.count_ones().max(1);
    // The (ordinal mod count)-th online processor.
    (0..64u32)
        .filter(|&cpu| online & (1u64 << cpu) != 0)
        .nth((ordinal % count) as usize)
        .unwrap_or(0)
}

/// One I/O request of a thread, counted while it is outstanding (an IRP
/// on the thread's list, in Windows' terms): created when the request
/// starts, dropped when it completes or is cancelled. ThreadIsIoPending
/// (GetThreadIOPendingFlag) is whether a thread has any.
pub struct IoPending(ObjectRef);

impl IoPending {
    /// One request of the running thread (None for kernel threads).
    pub fn current() -> Option<IoPending> {
        let object = current()?;
        as_thread(&object).io_pending.fetch_add(1, Ordering::AcqRel);
        Some(IoPending(object))
    }
}

impl Drop for IoPending {
    fn drop(&mut self) {
        as_thread(&self.0).io_pending.fetch_sub(1, Ordering::AcqRel);
    }
}

/// How a thread a kernel handover carried goes on (ARCHITECTURE
/// invariants 1 and 2).
#[derive(Clone)]
pub enum Resume {
    /// Blocked in a system call: made again with the user registers at
    /// the `syscall` (its arguments), the user's x87/SSE state, and the
    /// deadline (timer tick) it had, kept absolute.
    Syscall { number: u32, regs: UserRegs, fx: platform::XState, deadline: Option<u64> },
    /// Stopped in user mode (interrupted, or on its way back from a system
    /// call): goes on with exactly these registers and x87/SSE state.
    User { regs: UserRegs, fx: platform::XState },
    /// Created suspended and never run: starts with `regs` once resumed.
    Start { regs: UserRegs },
}

/// Set while a kernel handover stops the programs: every thread that
/// returns to user mode waits on the way (`hold_for_handover`).
static HOLD: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Why a thread stays out of user mode.
#[derive(Clone, Copy, Default)]
struct Suspend {
    /// NtSuspendThread's count, what NtResumeThread lowers.
    count: u32,
    /// Callers that keep it still just while they read or set its registers
    /// (`Stopped`): no suspension, so no program sees it in a count.
    held: u32,
    /// One of them, waiting for it to park (`NtThread::await_parked`).
    watcher: Option<ThreadId>,
}

impl Suspend {
    fn stops(self) -> bool {
        self.count > 0 || self.held > 0
    }
}

/// The user state of a thread that stands: parked on its way to user mode,
/// or in a system call with a context set for when it returns.
#[derive(Clone)]
pub struct Parked {
    pub regs: UserRegs,
    pub fx: platform::XState,
    /// Set by NtSetContextThread: resume with `regs`/`fx`.
    pub changed: bool,
    /// Of a thread in a system call, which takes it when the call returns:
    /// `fx` is not the thread's own state (`fx_set`: one set for it).
    pub early: bool,
    pub fx_set: bool,
    /// Stopped in 32-bit code (a WOW64 thread interrupted in compatibility
    /// mode): `regs` are its 32-bit registers, zero-extended, and it goes on
    /// at CS 0x23. Otherwise in 64-bit code (a WOW64 thread's is wow64.dll's).
    pub compat: bool,
}

impl Parked {
    fn new(regs: UserRegs, fx: platform::XState, compat: bool) -> Self {
        Self { regs, fx, changed: false, early: false, fx_set: false, compat }
    }
}

/// The most a thread can be suspended (MAXIMUM_SUSPEND_COUNT).
const MAXIMUM_SUSPEND_COUNT: u32 = 127;

/// What a suspension leaves behind: who raised or lowered a thread's
/// suspend count, where that thread called from, and when. A suspension
/// is the one way a thread stops without a wait -- it holds no handle,
/// is queued for nothing and runs nothing -- so without this a dump
/// shows a count and no cause, which is all Word's parked main thread
/// showed (ROADMAP OF).
#[derive(Clone, Copy)]
struct SuspendMark {
    why: Why,
    /// The thread that asked: (pid, tid); (0, 0) for the kernel's own
    /// code (a service's first thread, a Linux fork's child).
    by: (u64, u64),
    /// Where it called from: the return address above its system-call
    /// stub, as a thread dump names a wait's caller (0: none).
    from: u64,
    /// The count the call left behind.
    count: u32,
    /// Uptime in ms when it was made.
    at: u64,
}

/// Which call a `SuspendMark` is of.
#[derive(Clone, Copy, PartialEq)]
enum Why {
    /// Created suspended (CREATE_SUSPENDED): it has never run.
    Created,
    Suspended,
    Resumed,
    /// A resume of a thread that was not suspended: it answers 0 and
    /// changes nothing, so a program that has lost count of its own
    /// suspensions -- or whose suspension gala refused -- shows up here.
    Stray,
}

impl Why {
    /// How a line says it, before who asked.
    fn text(self) -> &'static str {
        match self {
            Why::Created => "created suspended by",
            Why::Suspended => "suspended by",
            Why::Resumed => "resumed by",
            Why::Stray => "resumed while not suspended by",
        }
    }

    /// Its event's name and `why` field (`events=thread`).
    fn event(self) -> (&'static str, &'static str) {
        match self {
            Why::Created => ("thread suspend", "created"),
            Why::Suspended => ("thread suspend", "suspended"),
            Why::Resumed => ("thread resume", "resumed"),
            Why::Stray => ("thread resume", "stray"),
        }
    }
}

/// Who asked, as a line says it: a thread and where it called from (with
/// the image it is in, resolved when the mark was made), or the
/// kernel's own code.
struct By(SuspendMark, Option<super::crashreport::At>);

impl core::fmt::Display for By {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let m = self.0;
        if m.by == (0, 0) {
            return write!(f, "the kernel");
        }
        write!(f, "pid {} tid {}", m.by.0, m.by.1)?;
        match (&self.1, m.from) {
            (Some(at), _) => write!(f, ", called from {at}"),
            (None, 0) => Ok(()),
            (None, from) => write!(f, ", called from {from:#x}"),
        }
    }
}

/// Suspension lines a boot prints before it keeps only the count: a
/// program that suspends in a loop (a debugger stepping, a profiler
/// sampling) must not bury the log, and past that the mark every thread
/// dump prints is the record that answers the question.
const SUSPEND_LINES: u32 = 64;

/// Suspensions, resumes and refusals since boot, how many of them were
/// printed (`SUSPEND_LINES`), and how many were a thread's own creation,
/// which prints nothing (`note`).
static SUSPENDS: AtomicU32 = AtomicU32::new(0);
static SUSPEND_PRINTED: AtomicU32 = AtomicU32::new(0);
static SUSPEND_CREATES: AtomicU32 = AtomicU32::new(0);

/// Whether this record is printed: a thread's own creation never is, and
/// past the boot's budget nothing is. The line that says the budget is
/// spent is printed once, so a log that goes quiet here cannot be read
/// as a run that stopped suspending.
fn budget(creation: bool) -> bool {
    SUSPENDS.fetch_add(1, Ordering::Relaxed);
    if creation {
        SUSPEND_CREATES.fetch_add(1, Ordering::Relaxed);
        return false;
    }
    let printed = SUSPEND_PRINTED.fetch_add(1, Ordering::Relaxed);
    if printed == SUSPEND_LINES {
        info!(
            "suspend: {SUSPEND_LINES} lines printed; the rest are counted only (every thread dump still names each thread's own)"
        );
    }
    printed < SUSPEND_LINES
}

/// Records a thread's suspension or resume as its mark and logs it: who
/// asked, where that thread called from, and the count the call left
/// behind. The mark is kept whatever the log budget, so a thread dump
/// always names the cause of a suspension.
fn note(t: &NtThread, why: Why, count: u32) {
    let asker = current();
    let caller = asker.as_ref().map(as_thread);
    // The caller's registers at its `syscall` give the return address
    // above the stub, which is what a thread dump names a wait's caller
    // by. No lock is held here: this copies user memory, which waits for
    // a page that is not there. A WOW64 thread's 64-bit registers are
    // wow64.dll's, not the program's, so it gets no address (as the
    // thread dump gives it none).
    let from = match caller.filter(|c| c.teb32 == 0) {
        Some(c) => {
            let regs = c.in_syscall.get().map(|(_, regs)| regs);
            regs.and_then(|regs| super::abi::stub_return_address(&c.process, &regs)).unwrap_or(0)
        }
        None => 0,
    };
    let mark = SuspendMark {
        why,
        by: caller.map_or((0, 0), |c| (c.process.id, c.id)),
        from,
        count,
        at: platform::monotonic_ns() / 1_000_000,
    };
    let before = t.suspend_mark.lock().replace(mark);
    if matches!(why, Why::Created | Why::Suspended) {
        t.suspends.fetch_add(1, Ordering::Relaxed);
    }
    // Every CreateThread starts its thread suspended -- kernel32 asks
    // for CREATE_SUSPENDED and resumes it once the handle is the
    // caller's -- so in a program that starts dozens of threads that
    // pair is all a log of suspensions holds: OfficeClickToRun spent
    // this one's whole budget on 25 threads of its own before Word had
    // started (ROADMAP OF). The pair is counted and kept as the thread's
    // mark, so a thread created suspended and never resumed still has
    // its cause in every dump, and it is not printed: `thread create` is
    // where a thread being made is said.
    let creation = match why {
        Why::Created => true,
        Why::Resumed => count == 0 && matches!(before, Some(b) if b.why == Why::Created),
        _ => false,
    };
    let (event, field) = why.event();
    crate::events::emit(
        crate::events::Category::Thread,
        event,
        format_args!(
            r#""pid":{},"tid":{},"by_pid":{},"by_tid":{},"from":{from},"count":{count},"why":"{field}""#,
            t.process.id, t.id, mark.by.0, mark.by.1
        ),
    );
    if !budget(creation) {
        return;
    }
    // The address is resolved to its image before the line (`At` keeps
    // the name it found), so no lock of the images is taken while the
    // name's is held.
    let at = match (caller, from) {
        (Some(c), from) if from != 0 => Some(super::crashreport::At::of(&c.process, from)),
        _ => None,
    };
    info!(
        "suspend: pid {} tid {} ({}) {} {}: count {count}",
        t.process.id,
        t.id,
        t.process.name_now(),
        why.text(),
        By(mark, at)
    );
}

/// Logs a suspension or a resume that did not happen, with the status
/// the caller is answered with. kernel32's SuspendThread turns a failure
/// into (DWORD)-1, and a program may take that as fatal with nothing
/// else left behind: Office's Mso30win32client raises 0xe0000002 one
/// instruction past its own call (ROADMAP OF). `what` is "suspension"
/// or "resume"; `target` is the thread named, when the handle named one
/// at all.
pub fn refused(what: &str, target: Option<&ObjectRef>, handle: u64, status: NtStatus) {
    let asker = current();
    let caller = asker.as_ref().map(as_thread);
    let (pid, tid) = caller.map_or((0, 0), |c| (c.process.id, c.id));
    crate::events::emit(
        crate::events::Category::Thread,
        "thread suspend refused",
        format_args!(
            r#""by_pid":{pid},"by_tid":{tid},"handle":{handle},"what":"{what}","status":{}"#,
            status.0
        ),
    );
    if !budget(false) {
        return;
    }
    match target.map(as_thread) {
        Some(t) => info!(
            "suspend: pid {} tid {} ({}): no {what} for pid {pid} tid {tid}: {:#010x}",
            t.process.id,
            t.id,
            t.process.name_now(),
            status.0
        ),
        None => info!(
            "suspend: no {what} on handle {handle:#x} for pid {pid} tid {tid}: {:#010x}",
            status.0
        ),
    }
}

/// Who queued a user APC, kept with it. An APC is how one thread makes
/// another run code, so an exception one raises is a decision of the
/// queueing thread and not of the thread that dies of it: Office's
/// shared code ends a thread this way, suspending it, queueing an APC
/// that raises 0xe0000002 in its context and resuming it (ROADMAP OF).
/// The victim's stack and last calls then describe the victim, and this
/// is the only record of who decided (`crashreport`).
#[derive(Clone, Copy, Debug)]
pub enum ApcBy {
    /// Not queued yet (`UserApc::new`): `queue_apc` fills it in.
    Unset,
    /// Queued by (pid, tid) -- (0, 0) for the kernel's own code, an I/O
    /// completion or a timer -- from `from`, the return address above
    /// that thread's system-call stub (0: none, as for a WOW64 thread,
    /// whose 64-bit registers are wow64.dll's), at `at` ms of uptime.
    Thread { by: (u64, u64), from: u64, at: u64 },
    /// Queued before a handover: the queuer is not carried (`carry`).
    Carried,
}

/// A user-mode APC: `routine(args[0], args[1], args[2])`. A special one
/// (QueueUserAPC2's QUEUE_USER_APC_FLAGS_SPECIAL_USER_APC) runs at the
/// thread's next return to user mode, not only in an alertable wait.
#[derive(Clone, Copy, Debug)]
pub struct UserApc {
    pub routine: u64,
    pub args: [u64; 3],
    pub special: bool,
    /// Who queued it: `queue_apc` fills this in, so a crash report of an
    /// exception `routine` raises can name them.
    pub by: ApcBy,
    /// The timer whose expiry queued it (`object::Timer::serial`; 0:
    /// none): a timer has one APC outstanding, which setting it again
    /// or cancelling it removes (`nt::timer`).
    pub timer: u64,
}

impl UserApc {
    /// An APC to queue. Who queued it is recorded when it is queued, not
    /// here: the thread that builds one (an I/O request's completion
    /// routine) need not be the one whose call queues it.
    pub fn new(routine: u64, args: [u64; 3], special: bool) -> UserApc {
        UserApc { routine, args, special, by: ApcBy::Unset, timer: 0 }
    }

    /// Timer `serial`'s APC.
    pub fn of_timer(self, serial: u64) -> UserApc {
        UserApc { timer: serial, ..self }
    }

    /// One carried across a handover, whose queuer is not carried.
    pub fn carried(routine: u64, args: [u64; 3], special: bool) -> UserApc {
        UserApc { routine, args, special, by: ApcBy::Carried, timer: 0 }
    }
}

/// The base priority of every process (NORMAL_PRIORITY_CLASS).
pub const PROCESS_BASE_PRIORITY: i32 = 8;

/// The base priority for a ThreadBasePriority increment over the process's
/// base: -2..=2, or saturation to idle (1) / time critical (15) with -15/15.
pub fn base_priority(increment: i32) -> Option<i32> {
    match increment {
        -2..=2 => Some(PROCESS_BASE_PRIORITY + increment),
        15 => Some(15),
        -15 => Some(1),
        _ => None,
    }
}

/// The ThreadBasePriority increment a base priority was set from (its
/// inverse): what THREAD_BASIC_INFORMATION.BasePriority reports. The
/// saturated bases (15, 1) give the increments that set them (15, -15),
/// but where the base was set `as_such` (`procinfo_test`).
pub fn base_increment(base: i32, as_such: bool) -> i32 {
    match base {
        15 if !as_such => 15,
        1 if !as_such => -15,
        base => base - PROCESS_BASE_PRIORITY,
    }
}

impl NtThread {
    /// Counts the special APCs in its queue afresh, after some were taken
    /// out of it unseen; `apcs` is the queue, locked.
    fn count_special(&self, apcs: &[UserApc]) {
        let special = apcs.iter().filter(|a| a.special).count();
        self.special_apcs.store(special as u32, Ordering::Release);
    }

    pub fn affinity(&self) -> u64 {
        self.affinity.load(core::sync::atomic::Ordering::Relaxed)
    }

    /// Sets ThreadAffinityMask (validated by the caller); the thread moves
    /// to an allowed CPU at its next reschedule.
    pub fn set_affinity(&self, mask: u64) {
        self.affinity.store(mask, core::sync::atomic::Ordering::Relaxed);
        self.apply_affinity();
    }

    fn apply_affinity(&self) {
        let tid = *self.sched_id.lock();
        if let Some(tid) = tid {
            platform::set_affinity(tid, self.affinity());
        }
    }

    /// SYSTEM_THREAD_INFORMATION's WaitReason (KWAIT_REASON) while it is
    /// in a dispatcher wait or a delay; None otherwise.
    pub fn wait_reason(&self) -> Option<u8> {
        Some(self.wait_reason.load(Ordering::SeqCst)).filter(|&r| r != NOT_WAITING)
    }

    /// SYSTEM_THREAD_INFORMATION's ContextSwitches: times a processor
    /// switched to it (kept from before a handover: 0 then).
    pub fn context_switches(&self) -> u32 {
        let tid = *self.sched_id.lock();
        tid.map_or(0, platform::context_switches)
    }

    /// The debug registers it armed and the status its last debug trap
    /// left, for its CONTEXT (CONTEXT_DEBUG_REGISTERS). None for a
    /// thread that armed none and once its scheduler record is gone, and
    /// the CONTEXT then reports zeros, as it did before any program
    /// armed a watchpoint.
    pub fn debug_regs(&self) -> Option<platform::DebugRegs> {
        let tid = *self.sched_id.lock();
        tid.and_then(platform::user_debug_regs)
    }

    /// Arms its debug registers from a CONTEXT. False once its scheduler
    /// record is gone and where the platform has none to arm.
    pub fn set_debug_regs(&self, debug: platform::DebugRegs) -> bool {
        let tid = *self.sched_id.lock();
        tid.is_some_and(|tid| platform::set_user_debug_regs(tid, debug))
    }

    /// Waits for the thread, which was asked to stop, to park, until the
    /// next tick at the latest: it may block in a system call or end
    /// instead, which wakes nobody and the caller looks for again. The
    /// thread wakes one waiter (`stand`); a second one sleeps its time out.
    fn await_parked(&self) {
        let me = platform::current();
        let deadline = platform::ticks() + 1;
        {
            let mut suspend = self.suspend_count.lock();
            suspend.watcher.get_or_insert(me);
            platform::prepare_wait(Some(deadline));
        }
        // It parked before it could know of this waiter.
        if self.parked.lock().is_some() {
            platform::wake(me);
        }
        platform::wait();
        let mut suspend = self.suspend_count.lock();
        if suspend.watcher == Some(me) {
            suspend.watcher = None;
        }
    }

    /// SYSTEM_THREAD_INFORMATION's ThreadState (KTHREAD_STATE: 2
    /// Running, 1 Ready, 5 Waiting, 4 Terminated), from the scheduler;
    /// Waiting for a thread whose scheduler record is gone, which is
    /// what a snapshot of one that has just ended shows.
    pub fn nt_state(&self) -> u32 {
        let tid = *self.sched_id.lock();
        tid.map_or(5, platform::thread_state)
    }

    /// How long it has run on a processor, in the kernel and in its
    /// program (since the last kernel handover, if there was one).
    pub fn cpu_times(&self) -> platform::CpuTimes {
        if let Some(ran) = *self.ran.lock() {
            return ran;
        }
        let tid = *self.sched_id.lock();
        tid.and_then(platform::cpu_times).unwrap_or_default()
    }

    /// ExitStatus as reported by NtQueryInformationThread.
    pub fn exit_status(&self) -> NtStatus {
        self.exit_status.lock().unwrap_or(NtStatus::PENDING)
    }

    pub fn has_exited(&self) -> bool {
        self.exit_status.lock().is_some()
    }

    /// ThreadIsIoPending: it has I/O requests outstanding (`IoPending`).
    pub fn io_pending(&self) -> bool {
        self.io_pending.load(Ordering::Acquire) != 0
    }

    /// ThreadIdealProcessor.
    pub fn ideal_processor(&self) -> u32 {
        self.ideal.load(Ordering::Relaxed)
    }

    /// ThreadDynamicCodePolicy.
    pub fn makes_code(&self) -> bool {
        self.makes_code.load(Ordering::Relaxed)
    }

    /// Sets ThreadDynamicCodePolicy (allowed by the caller).
    pub fn set_makes_code(&self, on: bool) {
        self.makes_code.store(on, Ordering::Relaxed);
    }

    /// Sets ThreadIdealProcessor (validated by the caller); the previous one.
    pub fn set_ideal_processor(&self, cpu: u32) -> u32 {
        self.ideal.swap(cpu, Ordering::Relaxed)
    }
}

/// Every live NT thread. Lookup by scheduler id or ClientId.
static THREADS: IrqMutex<Vec<ObjectRef>> = IrqMutex::new(Vec::new());
/// NT thread and process ids share one sequence (multiples of 4).
static NEXT_ID: AtomicU64 = AtomicU64::new(4);

pub fn next_id() -> u64 {
    NEXT_ID.fetch_add(4, Ordering::Relaxed)
}

fn as_thread(object: &ObjectRef) -> &NtThread {
    match &object.body {
        ObjectBody::Thread(t) => t,
        _ => unreachable!("THREADS holds thread objects only"),
    }
}

/// Arms `debug` on every live thread of `process`, for a watchpoint
/// resolved after its threads were made (`nt::watch`'s
/// `watch=<module>+<offset>`, which has no address until the module is
/// mapped): how many took it, and how many could not because their
/// scheduler record is gone.
///
/// A thread already running on another processor takes it at its next
/// switch, so an address it reaches before then is missed; the line that
/// reports this says so, because a watch that quietly starts late reads
/// as an address nothing touched.
pub(in crate::nt) fn arm_debug_regs(
    process: &Process,
    debug: platform::DebugRegs,
) -> (usize, usize) {
    // A snapshot, so no thread is armed under the process's threads
    // lock: arming takes the thread's own lock and the scheduler's, and
    // nothing here needs those three held at once.
    let Ok(threads) = process.threads() else { return (0, 0) };
    let mut armed = 0;
    let mut refused = 0;
    for object in &threads {
        if as_thread(object).set_debug_regs(debug) {
            armed += 1;
        } else {
            refused += 1;
        }
    }
    (armed, refused)
}

/// A fault of the running thread brought an image page in: it stays while
/// it is among the thread's last ones (`section::FaultHolds`). Nothing for
/// a kernel thread. Called with no lock held.
pub fn hold_fault_page(page: super::section::Hold) {
    if let Some(me) = current() {
        let let_go = page.hold_in(&mut as_thread(&me).image_holds.lock());
        drop(let_go);
    }
}

/// The NT thread object of the running thread (None for kernel threads,
/// and for a thread past its exit). The thread itself gives it to the
/// platform where it begins (`thread_entry`) and takes it back where it
/// ends (`exit_current`): its creator doing the first raced the thread's
/// own exit, leaving a stale reference that kept its process alive. Every
/// system call asks for it: no lock and no search (`platform::object`).
#[inline]
pub fn current() -> Option<ObjectRef> {
    platform::object()
}

/// The process and thread ids of the thread the scheduler knows as
/// `sched` (its `ThreadId::as_usize`), for the task manager's per-thread
/// statistics; None for a thread of the kernel's own, which belongs to
/// no process.
pub fn ids_of_sched(sched: usize) -> Option<(u64, u64)> {
    let object = platform::object_of(ThreadId::from_raw(sched))?;
    let t = as_thread(&object);
    Some((t.process.id, t.id))
}

/// The running thread's number in its process (`NtThread::ordinal`; 0 for
/// kernel threads).
pub fn current_ordinal() -> u32 {
    current().map_or(0, |t| as_thread(&t).ordinal)
}

/// The current thread's TEB and its stack reservation `[bottom, base)`
/// (DeallocationStack, StackBase), if it is a thread of `process`.
pub fn current_stack(process: &Process) -> Option<(u64, u64, u64)> {
    let object = current()?;
    let t = as_thread(&object);
    if !core::ptr::eq(&*t.process, process) {
        return None;
    }
    let space_of = process.space_now()?;
    let mut space = space_of.lock();
    let mut word = |off: u64| {
        let mut b = [0u8; 8];
        space.read(t.teb + off, &mut b).ok().map(|()| u64::from_le_bytes(b))
    };
    let base = word(teb::STACK_BASE)?;
    let bottom = word(teb::DEALLOCATION_STACK)?;
    (bottom != 0 && bottom < base).then_some((t.teb, bottom, base))
}

/// The pages of `process`'s live threads' TEBs (and WOW64 TEB32s), into
/// `out` (as far as it has room without growing: the page file's clock
/// keeps them in memory, since the kernel reads them under the VAD's
/// lock, `current_stack`, where no fault can be resolved).
pub fn teb_pages(process: &Process, out: &mut Vec<u64>) {
    process.for_each_thread(|object| {
        let t = as_thread(object);
        for page in 0..teb::PAGES {
            if out.len() < out.capacity() {
                let _ = out.try_push(t.teb + page * PAGE_SIZE);
            }
        }
        if t.teb32 != 0 && out.len() < out.capacity() {
            let _ = out.try_push(t.teb32 / PAGE_SIZE * PAGE_SIZE);
        }
    });
}

/// The current WOW64 thread's TEB32 and its 32-bit stack reservation
/// `[bottom, base)` (the TEB32's DeallocationStack and StackBase), if it
/// is a WOW64 thread of `process`: the stack its 32-bit code grows
/// through its guard page.
pub fn current_stack32(process: &Process) -> Option<(u64, u64, u64)> {
    use layout::wow64::teb32;
    let object = current()?;
    let t = as_thread(&object);
    if !core::ptr::eq(&*t.process, process) || t.teb32 == 0 {
        return None;
    }
    let space_of = process.space_now()?;
    let mut space = space_of.lock();
    let mut word = |off: u64| {
        let mut b = [0u8; 4];
        space.read(t.teb32 + off, &mut b).ok().map(|()| u64::from(u32::from_le_bytes(b)))
    };
    let base = word(teb32::STACK_BASE)?;
    let bottom = word(teb32::DEALLOCATION_STACK)?;
    (bottom != 0 && bottom < base).then_some((t.teb32, bottom, base))
}

fn by_id(id: u64) -> Option<ObjectRef> {
    THREADS.lock().iter().find(|o| as_thread(o).id == id).cloned()
}

/// The object of thread `id` (NtOpenThread).
pub fn object_by_id(id: u64) -> Option<ObjectRef> {
    by_id(id)
}

/// Whether thread `id` exists and has not exited.
pub fn is_running(id: u64) -> bool {
    by_id(id).is_some_and(|t| !as_thread(&t).has_exited())
}

/// The process of the thread with id `id`.
pub fn process_of(id: u64) -> Option<KArc<Process>> {
    by_id(id).map(|t| as_thread(&t).process.clone())
}

/// Creates a user thread in `process` that starts with `regs` once resumed
/// (if `suspended`). `stack` is `(base, limit, allocation base)` for the
/// TEB (StackBase, StackLimit, DeallocationStack).
/// `win32_start` is what ThreadQuerySetWin32StartAddress reports.
pub fn create(
    process: &KArc<Process>,
    regs: UserRegs,
    win32_start: u64,
    stack: (u64, u64, u64),
    suspended: bool,
) -> Result<ObjectRef, NtStatus> {
    create_inner(process, regs, win32_start, stack, suspended, Begin::Start)
}

/// Creates a thread of WOW64 process `process` that starts in 32-bit code
/// as `start` says: in its wow64.dll's GalaWow64Start (rcx = its CPU
/// area, on its 64-bit stack `stack`), which enters 32-bit code with the
/// area's context; it gets a TEB32 beside its TEB.
pub fn create_wow64(
    process: &KArc<Process>,
    start: super::wow64::Start32,
    stack: (u64, u64, u64),
    suspended: bool,
) -> Result<ObjectRef, NtStatus> {
    let regs = UserRegs::default();
    // As for 64-bit threads (`nt_create_thread`): the return register,
    // where kernel32's thunk takes the start routine; else the start eip.
    let win32_start = u64::from(if start.gpr[0] != 0 { start.gpr[0] } else { start.eip });
    create_inner(process, regs, win32_start, stack, suspended, Begin::Wow64(start))
}

/// Creates a thread of the Linux personality that goes on in user mode
/// with exactly `regs`, the x87/SSE state `fx` and the FS and GS bases
/// `bases`: a fork's child's (its parent's state at the fork,
/// `lx::fork`) or a clone'd thread (`lx::threads`). `suspended`: it
/// waits for `resume` (its Linux state is set up first).
pub fn create_forked(
    process: &KArc<Process>,
    regs: UserRegs,
    fx: platform::XState,
    bases: (u64, u64),
    suspended: bool,
) -> Result<ObjectRef, NtStatus> {
    let begin = Begin::Resume((Resume::User { regs, fx }, bases));
    create_inner(process, regs, regs.ip(), (0, 0, 0), suspended, begin)
}

/// A thread object's id (its NT ClientId thread; a Linux thread's core
/// id).
pub fn id_of(object: &ObjectRef) -> u64 {
    as_thread(object).id
}

/// How a new thread first enters user mode. Passed once, by value, to
/// `create_inner` (as the resumed state always was): no box, which
/// would be an allocation to fail.
#[allow(clippy::large_enum_variant)]
enum Begin {
    /// At its start registers.
    Start,
    /// As a Linux fork's child or clone'd thread goes on: the state and
    /// its FS and GS bases.
    Resume((Resume, (u64, u64))),
    /// A WOW64 thread: in wow64.dll, which enters 32-bit code.
    Wow64(super::wow64::Start32),
}

fn create_inner(
    process: &KArc<Process>,
    regs: UserRegs,
    win32_start: u64,
    stack: (u64, u64, u64),
    suspended: bool,
    begin: Begin,
) -> Result<ObjectRef, NtStatus> {
    let (resume, wow64) = match begin {
        Begin::Start => (None, None),
        Begin::Resume(r) => (Some(r), None),
        Begin::Wow64(start) => (None, Some(start)),
    };
    let wow64_stack = wow64.as_ref().map(|s| u64::from(s.stack.2));
    if wow64.is_none() && !regs.is_valid() {
        return Err(NtStatus::INVALID_PARAMETER);
    }
    let id = next_id();
    // Only NT threads have a TEB (and start with it as their GS base); a
    // Linux thread starts with GS and FS bases 0 (arch_prctl_test).
    let teb_addr = if process.personality == super::platform::Personality::Nt {
        allocate_teb(process, id, stack)?
    } else {
        0
    };
    // A WOW64 thread: its TEB32 and CPU area, and its start in wow64.dll.
    let (regs, teb32) = match (wow64, process.wow64.as_ref()) {
        (Some(start), Some(state)) => {
            let teb32 = super::wow64::allocate_teb32(process, state, teb_addr, id, &start)?;
            // As if called with its CPU area (rsp % 16 == 8, a shadow area
            // above).
            let area = teb_addr + layout::wow64::TEB64_CPU_AREA;
            let entry = state.start.load(Ordering::Relaxed);
            (super::abi::call_regs(process.guest, entry, area, start.stack64 & !0xf), teb32)
        }
        (Some(_), None) => return Err(NtStatus::INVALID_PARAMETER),
        (None, _) => (regs, 0),
    };
    if !regs.is_valid() {
        return Err(NtStatus::INVALID_PARAMETER);
    }
    let user_stack = match (&wow64_stack, process.personality) {
        (Some(bottom), _) => *bottom,
        (None, super::platform::Personality::Nt) => stack.2,
        _ => 0,
    };
    let ordinal = process.threads_created.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    let thread = NtThread {
        id,
        teb: teb_addr,
        teb32,
        user_stack,
        process: process.clone(),
        sched_id: IrqMutex::named("thread.sched_id", None),
        affinity: core::sync::atomic::AtomicU64::new(platform::online_mask()),
        dispatcher: Dispatcher::new(0),
        exit_status: IrqMutex::new(None),
        suspend_count: IrqMutex::named(
            "thread.suspend_count",
            Suspend { count: u32::from(suspended), ..Suspend::default() },
        ),
        suspend_mark: IrqMutex::named("thread.suspend_mark", None),
        notes: IrqMutex::named("thread.notes", None),
        suspends: AtomicU32::new(0),
        terminate_request: IrqMutex::new(None),
        ended_by_other: core::sync::atomic::AtomicBool::new(false),
        start: regs,
        win32_start,
        image_holds: IrqMutex::named("thread.image_holds", super::section::FaultHolds::new()),
        name: IrqMutex::named("thread.name", Vec::new()),
        create_time: platform::system_time(),
        exit_time: IrqMutex::named("thread.exit_time", 0),
        ran: IrqMutex::named("thread.ran", None),
        priority: IrqMutex::new((PROCESS_BASE_PRIORITY, PROCESS_BASE_PRIORITY)),
        apcs: IrqMutex::new(crate::mm::heap::ReservedVec::new()),
        special_apcs: AtomicU32::new(0),
        apc_mark: IrqMutex::named("thread.apc_mark", None),
        alertable: core::sync::atomic::AtomicBool::new(false),
        wait_reason: core::sync::atomic::AtomicU8::new(NOT_WAITING),
        owned_mutants: IrqMutex::new(Vec::new()),
        parked: IrqMutex::new(None),
        in_syscall: InSyscall::none(),
        lx_call: IrqMutex::new(None),
        impersonation: IrqMutex::new(None),
        ordinal,
        start_bases: resume.as_ref().map(|r| r.1),
        resume: IrqMutex::new(resume.map(|r| r.0)),
        restart_deadline: IrqMutex::new(None),
        held: IrqMutex::new(None),
        entered: core::sync::atomic::AtomicBool::new(false),
        io_pending: AtomicU32::new(0),
        ideal: AtomicU32::new(default_ideal(ordinal)),
        makes_code: core::sync::atomic::AtomicBool::new(false),
        base_as_such: core::sync::atomic::AtomicBool::new(false),
        hints: super::hints::Hints::new(process.hints.memory_priority()),
        continues: AtomicU64::new(0),
        continued_at: AtomicU64::new(0),
        same_continues: AtomicU64::new(0),
    };
    let thread = crate::mm::heap::try_box(thread).map_err(|_| NtStatus::NO_MEMORY)?;
    let object = KObject::new(ObjectBody::Thread(thread)).map_err(|_| NtStatus::NO_MEMORY)?;
    // Its descriptor, from its process's primary token (CreateThread's
    // default; without memory the same default is computed when asked).
    let token = process.token.lock().clone();
    *object.security.lock() =
        super::process::default_descriptor(&token, &super::object::THREAD_MAPPING)
            .and_then(|d| d.to_bytes(u32::MAX))
            .ok();
    THREADS.lock().try_push(object.clone()).map_err(|_| NtStatus::NO_MEMORY)?;
    if let Err(status) = process.add_thread(object.clone()) {
        THREADS.lock().retain(|o| !KArc::ptr_eq(o, &object));
        return Err(status);
    }
    match platform::spawn_user(
        process.name,
        thread_entry,
        id as usize,
        process.live_space()?,
        teb_addr,
        process.personality,
        id,
    ) {
        Ok(tid) => {
            *as_thread(&object).sched_id.lock() = Some(tid);
            crate::events::emit(
                crate::events::Category::Thread,
                "thread create",
                format_args!(
                    r#""pid":{},"tid":{id},"start":{},"teb":{teb_addr},"teb32":{teb32}"#,
                    process.id, win32_start
                ),
            );
            if suspended {
                note(as_thread(&object), Why::Created, 1);
            }
            Ok(object)
        }
        Err(_) => {
            THREADS.lock().retain(|o| !KArc::ptr_eq(o, &object));
            let _ = process.remove_thread(&object);
            Err(NtStatus::NO_MEMORY)
        }
    }
}

/// Reserves, maps and fills a TEB for thread `id`.
fn allocate_teb(
    process: &Process,
    id: u64,
    (stack_base, stack_limit, stack_bottom): (u64, u64, u64),
) -> Result<u64, NtStatus> {
    let size = teb::PAGES * PAGE_SIZE;
    let addr = {
        let mut vad = process.vad.lock();
        let mut addr = layout::FIRST_TEB_ADDRESS;
        loop {
            match vad.reserve(Some(addr), size, vad::PAGE_READWRITE, vad::MEM_PRIVATE, false) {
                Ok(_) => break,
                Err(NtStatus::CONFLICTING_ADDRESSES) => addr += vad::ALLOCATION_GRANULARITY,
                Err(e) => return Err(e),
            }
        }
        vad.commit(addr, size, vad::PAGE_READWRITE)?;
        // Mapped under the VAD lock (ARCHITECTURE "Virtual memory").
        let flags = PageFlags { user: true, global: false, ..PageFlags::KERNEL_RW };
        let mapped = process.live_space()?.lock().map_zeroed(addr, teb::PAGES, flags);
        mapped.map_err(|_| NtStatus::NO_MEMORY)?;
        addr
    };
    let put = |off: u64, v: u64| process.write_u64(addr + off, v).map_err(|_| NtStatus::NO_MEMORY);
    put(teb::STACK_BASE, stack_base)?;
    put(teb::STACK_LIMIT, stack_limit)?;
    put(teb::DEALLOCATION_STACK, stack_bottom)?;
    put(teb::SELF, addr)?;
    put(teb::CLIENT_ID_PROCESS, process.id)?;
    put(teb::CLIENT_ID_THREAD, id)?;
    put(teb::PEB, layout::PEB_ADDRESS)?;
    Ok(addr)
}

fn thread_entry(id: usize) {
    let Some(object) = by_id(id as u64) else { platform::exit() };
    let t = as_thread(&object);
    // Its id first: whoever asks something of it from now on finds it by
    // the id (`platform::ask`), and what was asked before is looked for
    // below, before its program is entered.
    *t.sched_id.lock() = Some(platform::current());
    platform::set_object(Some(object.clone()));
    t.apply_affinity();
    // A watchpoint the kernel armed goes on every user thread
    // (`nt::watch`), installed here because every one of them begins
    // here, whichever call made it. A program that arms its own
    // replaces the whole record and takes this with it.
    if let Some(regs) = super::watch::thread_regs()
        && !platform::set_user_debug_regs(platform::current(), regs)
    {
        super::watch::unarmable();
    }
    let resume = t.resume.lock().take();
    if let Some((fs, gs)) = t.start_bases {
        platform::set_user_bases(Some(fs), Some(gs));
    }
    // A WOW64 thread: its TEB32 as FS (and the segments 32-bit code needs)
    // from now on.
    if t.teb32 != 0 && !platform::set_teb32(t.teb32) {
        warn!(
            "wow64: {} (pid {}) thread {}: this platform cannot run 32-bit code",
            t.process.name, t.process.id, t.id
        );
        drop(object);
        exit_current(NtStatus::NOT_SUPPORTED);
    }
    let mut regs = t.start;
    let guest = t.process.guest;
    // Stopped in user mode by a handover: goes on with the parked state.
    let resumed_user = matches!(resume, Some(Resume::User { .. }));
    match resume {
        Some(Resume::Syscall { number, regs, fx, deadline }) => {
            // Carried over by a kernel handover: the blocked call again,
            // with its deadline (the kernel never touches the x87/SSE
            // registers, so the user's state set here is what user mode
            // gets back).
            *t.restart_deadline.lock() = Some(deadline);
            t.entered.store(true, Ordering::SeqCst);
            drop(object);
            platform::xrstor(&fx);
            let mut frame = platform::SyscallFrame::from_regs(&regs, u64::from(number));
            platform::reissue_syscall(&mut frame);
        }
        Some(Resume::User { regs, fx }) => {
            // Stopped in user mode by a handover: parked as a suspended
            // thread is (NtGetContextThread sees it while it stays
            // suspended), then on with every register.
            *t.parked.lock() = Some(Parked::new(regs, fx, false));
        }
        Some(Resume::Start { regs: start }) => regs = start,
        None => {}
    }
    // Stay here while suspended; `resume` wakes us. (Who looks at it
    // meanwhile parks its start itself: `parked_state`.)
    let parked = stand(t, || None);
    let pending = *t.terminate_request.lock();
    drop(object);
    if let Some(status) = pending {
        exit_current(status);
    }
    // The parked state of a handover's thread, or of one created
    // suspended whose context was set before it first ran (its start
    // otherwise, `parked_state`).
    if let Some(p) = parked.filter(|p| resumed_user || p.changed) {
        platform::xrstor(&p.fx);
        enter_user(guest, &p.regs);
    }
    // Its start: the reset floating-point state, whatever the CONTEXT it
    // was created with says (NtCreateThread ignores its FP part).
    platform::xrstor(&default_fx(guest));
    enter_user(guest, &regs)
}

/// Enters the thread's user code at `regs`: on the processor, or for an
/// x64 process on the aarch64 kernel in the x86-64 interpreter
/// (`platform::x64`, which reads `regs` as its carrier).
fn enter_user(guest: super::abi::Guest, regs: &platform::UserRegs) -> ! {
    match guest {
        super::abi::Guest::Native => platform::enter_user(regs),
        #[cfg(emulates_x64)]
        super::abi::Guest::X64 => platform::x64::enter(regs),
    }
}

/// NtResumeThread: returns the previous suspend count.
pub fn resume(object: &ObjectRef) -> u32 {
    let ObjectBody::Thread(t) = &object.body else { return 0 };
    let mut suspend = t.suspend_count.lock();
    let previous = suspend.count;
    if previous > 0 {
        suspend.count -= 1;
        if !suspend.stops()
            && let Some(tid) = *t.sched_id.lock()
        {
            platform::wake(tid);
        }
    }
    let now = suspend.count;
    drop(suspend);
    note(t, if previous == 0 { Why::Stray } else { Why::Resumed }, now);
    previous
}

/// Asks thread `object` to terminate with `status` (another thread).
pub fn request_termination(object: &ObjectRef, status: NtStatus) {
    let ObjectBody::Thread(t) = &object.body else { return };
    if t.has_exited() {
        return;
    }
    t.ended_by_other.store(true, Ordering::Relaxed);
    // Asked before anyone can see the request: a wait ends for it
    // (`is_terminating`), and a thread back from its wait and not asked
    // yet would go on with its program, into its exit, and be ended there
    // with the loader lock (`tls_limits`). Its id is read after the
    // request is stored: a thread that has none yet looks for the request
    // once it has (`thread_entry`).
    let mut request = t.terminate_request.lock();
    request.get_or_insert(status);
    let tid = *t.sched_id.lock();
    if let Some(tid) = tid {
        platform::ask(tid);
    }
    drop(request);
    if let Some(tid) = tid {
        platform::wake(tid);
        platform::interrupt(tid);
    }
}

/// Queues a user APC to thread `object`, waking it if it is in an
/// alertable wait (NtQueueApcThread).
pub fn queue_user_apc(object: &ObjectRef, apc: UserApc) -> Result<(), NtStatus> {
    queue_apc(object, apc, false)
}

/// Whether timer `serial`'s APC is queued on thread `object`, not yet
/// delivered.
pub fn timer_apc_queued(object: &ObjectRef, serial: u64) -> bool {
    let ObjectBody::Thread(t) = &object.body else { return false };
    t.apcs.lock().iter().any(|a| a.timer == serial)
}

/// Removes timer `serial`'s APC from thread `object`'s queue (the timer
/// set again or cancelled: CancelWaitableTimer cancels outstanding APCs).
/// How many went.
pub fn remove_timer_apcs(object: &ObjectRef, serial: u64) -> usize {
    let ObjectBody::Thread(t) = &object.body else { return 0 };
    let mut apcs = t.apcs.lock();
    let before = apcs.len();
    apcs.retain(|a| a.timer != serial);
    t.count_special(&apcs);
    before - apcs.len()
}

/// Keeps room in `object`'s APC queue for the completion routine of an
/// I/O request in progress (`notify::Reserved`).
pub fn reserve_apc(object: &ObjectRef) -> Result<(), NtStatus> {
    let ObjectBody::Thread(t) = &object.body else { return Err(NtStatus::OBJECT_TYPE_MISMATCH) };
    t.apcs.lock().reserve_slot().map_err(|_| NtStatus::INSUFFICIENT_RESOURCES)
}

/// Gives back a slot `reserve_apc` kept.
pub fn release_apc(object: &ObjectRef) {
    if let ObjectBody::Thread(t) = &object.body {
        t.apcs.lock().release_slot();
    }
}

/// Queues an I/O request's completion routine into the slot reserved for
/// it (no allocation); the slot is used up either way.
pub fn queue_reserved_apc(object: &ObjectRef, apc: UserApc) -> Result<(), NtStatus> {
    queue_apc(object, apc, true)
}

/// Who is queueing a user APC, for its `ApcBy`: the calling thread and
/// the return address above its system-call stub, as `note` records a
/// suspension's caller. Reading that address copies user memory, which
/// waits for a page that is not there, so this is called before any lock
/// (no lock may be held across a wait).
fn queued_by() -> ApcBy {
    let asker = current();
    let caller = asker.as_ref().map(as_thread);
    let from = match caller.filter(|c| c.teb32 == 0) {
        Some(c) => {
            let regs = c.in_syscall.get().map(|(_, regs)| regs);
            regs.and_then(|regs| super::abi::stub_return_address(&c.process, &regs)).unwrap_or(0)
        }
        None => 0,
    };
    ApcBy::Thread {
        by: caller.map_or((0, 0), |c| (c.process.id, c.id)),
        from,
        at: platform::monotonic_ns() / 1_000_000,
    }
}

fn queue_apc(object: &ObjectRef, apc: UserApc, reserved: bool) -> Result<(), NtStatus> {
    let ObjectBody::Thread(t) = &object.body else { return Err(NtStatus::OBJECT_TYPE_MISMATCH) };
    // Before the dispatcher lock: `queued_by` reads user memory.
    let apc = UserApc { by: queued_by(), ..apc };
    wait::with_dispatcher_lock(|| {
        // Under the lock the thread's exit marks it under (`exit_current`).
        if t.has_exited() {
            if reserved {
                t.apcs.lock().release_slot();
            }
            return Err(NtStatus::UNSUCCESSFUL);
        }
        let mut apcs = t.apcs.lock();
        let pushed = if reserved { apcs.push_reserved(apc) } else { apcs.try_push(apc) };
        if apc.special && pushed.is_ok() {
            t.special_apcs.fetch_add(1, Ordering::Release);
        }
        drop(apcs);
        pushed.map_err(|_| NtStatus::NO_MEMORY)?;
        if t.alertable.load(Ordering::SeqCst)
            && let Some(tid) = *t.sched_id.lock()
        {
            platform::wake(tid);
        }
        Ok(())
    })
}

/// The current thread's ClientId.UniqueThread.
pub fn current_id() -> Option<u64> {
    current().map(|o| as_thread(&o).id)
}

/// Records that the current thread now owns `mutant`.
pub fn note_mutant_owned(mutant: &ObjectRef) {
    if let Some(o) = current() {
        // Without memory for the record, abandonment is missed; the mutant
        // still works.
        let _ = as_thread(&o).owned_mutants.lock().try_push(mutant.clone());
    }
}

/// Records that the current thread released `mutant` completely.
pub fn note_mutant_released(mutant: &ObjectRef) {
    if let Some(o) = current() {
        as_thread(&o).owned_mutants.lock().retain(|m| !KArc::ptr_eq(m, mutant));
    }
}

/// Abandons the mutants a dying thread still owns: they become free and
/// the next acquirer is told (STATUS_ABANDONED_WAIT_n).
fn abandon_mutants(t: &NtThread) {
    let owned = core::mem::take(&mut *t.owned_mutants.lock());
    for object in owned {
        // Checked and freed in one hold of the dispatcher lock.
        wait::change_mutant(&object, |state| {
            if state.owner == Some(t.id) {
                *state = super::object::MutantState { owner: None, count: 0, abandoned: true };
            }
        });
    }
}

/// Whether the current thread has a user APC queued.
/// NtContinue resumed the running thread at `ip` (`Thread::continues`).
/// On the syscall's own path, where the thread is already being looked
/// up for its APC queue.
pub fn continued_to(ip: u64) {
    let Some(object) = current() else { return };
    let t = as_thread(&object);
    t.continues.fetch_add(1, Ordering::Relaxed);
    if t.continued_at.swap(ip, Ordering::Relaxed) == ip {
        t.same_continues.fetch_add(1, Ordering::Relaxed);
    } else {
        t.same_continues.store(1, Ordering::Relaxed);
    }
}

pub fn has_user_apc() -> bool {
    current().is_some_and(|o| !as_thread(&o).apcs.lock().is_empty())
}

/// Whether thread `t` has a special one, which every system call's return
/// runs.
#[inline]
pub fn has_special_user_apc(t: &NtThread) -> bool {
    t.special_apcs.load(Ordering::Acquire) != 0
}

/// Takes the current thread's next user APC; `special_only` takes the
/// first special one and leaves normal APCs queued for an alertable wait.
pub fn take_user_apc(special_only: bool) -> Option<UserApc> {
    let object = current()?;
    let t = as_thread(&object);
    let mut apcs = t.apcs.lock();
    let at = if special_only { apcs.iter().position(|a| a.special)? } else { 0 };
    let apc = (!apcs.is_empty()).then(|| apcs.remove(at))?;
    if apc.special {
        t.special_apcs.fetch_sub(1, Ordering::Release);
    }
    drop(apcs);
    // Kept after it has left the queue: an exception the routine raises
    // is reported with who queued it (`last_apc`).
    *t.apc_mark.lock() = Some(apc);
    Some(apc)
}

/// What became of a note a thread was given to keep
/// (`crashreport::keep_fault`, `keep_unhandled`).
pub enum Kept {
    /// The thread keeps it.
    Thread,
    /// There is no NT thread to keep it for: the kernel's own context.
    NoThread,
    /// Its notes could not be made (no room).
    NoRoom,
}

/// The notes of thread `object`, for anything but the running thread.
fn notes_of(object: &ObjectRef) -> Option<&IrqMutex<Option<alloc::boxed::Box<Notes>>>> {
    match &object.body {
        ObjectBody::Thread(t) => Some(&t.notes),
        _ => None,
    }
}

/// The running thread's notes, made if it has none yet.
fn with_notes<R>(f: impl FnOnce(&mut Notes) -> R) -> Result<R, Kept> {
    let Some(object) = current() else {
        return Err(Kept::NoThread);
    };
    let thread = as_thread(&object);
    // Made before the lock is taken, so the heap is never reached with
    // it held; a thread makes its notes once and keeps them.
    let fresh = if thread.notes.lock().is_none() {
        match crate::mm::heap::try_box(Notes::default()) {
            Ok(notes) => Some(notes),
            Err(_) => return Err(Kept::NoRoom),
        }
    } else {
        None
    };
    let mut slot = thread.notes.lock();
    if slot.is_none() {
        *slot = Some(fresh.ok_or(Kept::NoRoom)?);
    }
    // Just made, or there already: a thread's notes are never taken away
    // from it, only emptied (`take_notes`).
    Ok(f(slot.as_mut().ok_or(Kept::NoRoom)?))
}

/// Keeps the kernel's own account of the fault the running thread took.
pub fn keep_fault(note: Note) -> Kept {
    match with_notes(|notes| {
        notes.count(&note);
        notes.fault = Some(note);
    }) {
        Ok(()) => Kept::Thread,
        Err(why) => why,
    }
}

/// Keeps the report ntdll made of an exception no handler took, for the
/// thread that took it.
pub fn keep_unhandled(note: Note) -> Kept {
    match with_notes(|notes| notes.unhandled = Some(note)) {
        Ok(()) => Kept::Thread,
        Err(why) => why,
    }
}

/// Takes the running thread's report of an unhandled exception out of
/// its notes: its top-level filter continued past it, so no crash report
/// will be written from it (`crashreport::continued`).
pub fn take_unhandled() -> Option<Note> {
    let object = current()?;
    as_thread(&object).notes.lock().as_mut()?.unhandled.take()
}

/// Empties the notes of thread `object` and answers what was in them:
/// the exception it took is what ends its process, so they move into the
/// process while there is still a thread to take them from
/// (`crashreport::promote`). The notes themselves stay with the thread,
/// so an exception it takes on its way out is still its own and writes
/// over nothing.
pub fn take_notes(object: &ObjectRef) -> Option<(Option<Note>, Option<Note>)> {
    let mut slot = notes_of(object)?.lock();
    let notes = slot.as_mut()?;
    Some((notes.fault.take(), notes.unhandled.take()))
}

/// The report ntdll made for thread `object` and nobody withdrew,
/// without taking it: the whole note, because the line written about a
/// note no crash report is written from is all the run keeps of that
/// exception and says what the report would have said of it. The
/// kernel's fault notes are not asked for: one is kept for every fault,
/// including those a handler goes on to take, so a fault note left
/// behind says nothing.
pub fn unhandled_left(object: &ObjectRef) -> Option<Note> {
    notes_of(object)?.lock().as_ref()?.unhandled
}

/// The last user APC the current thread was given, with who queued it:
/// what a crash report names the thread that decided an exception the
/// APC's routine raised. A note takes it as the exception is recorded,
/// because the report is written when the process's last thread has
/// exited (`process::finish`) and no thread is there to ask by then.
/// None when the thread has run no APC.
pub fn delivered_apc() -> Option<UserApc> {
    let object = current()?;
    *as_thread(&object).apc_mark.lock()
}

/// Marks the current thread as in (or out of) an alertable wait.
pub fn set_alertable(on: bool) {
    if let Some(o) = current() {
        as_thread(&o).alertable.store(on, Ordering::SeqCst);
    }
}

/// `NtThread::wait_reason` when the thread is in no wait.
const NOT_WAITING: u8 = u8::MAX;

/// Marks the current thread as in a wait for `reason` (once it is a
/// registered waiter, so a signal from now on reaches it), or in none.
pub fn set_wait_reason(reason: Option<super::wait::WaitReason>) {
    if let Some(o) = current() {
        let r = reason.map_or(NOT_WAITING, |r| r as u8);
        as_thread(&o).wait_reason.store(r, Ordering::SeqCst);
    }
}

/// Whether the current thread has been asked to terminate.
pub fn is_terminating() -> bool {
    current().is_some_and(|o| as_thread(&o).terminate_request.lock().is_some())
}

/// For waits that termination must end: call right after
/// `platform::prepare_wait`. `request_termination` sets the request, then
/// wakes the thread, which only works once it is marked waiting; checking
/// here, after `prepare_wait`, closes the gap: a request made before this
/// check is seen (the thread wakes itself, so `wait` returns at once), one
/// made after finds it waiting. (Without it a thread asked to terminate
/// just before it slept slept forever: Go's ExitProcess then never ended
/// the process.)
pub fn wake_if_terminating() {
    if is_terminating() {
        platform::wake(platform::current());
    }
}

/// Runs on the way back to user mode of a thread that has been asked to
/// look (`platform::ask`): acts on a pending termination, a suspension, a
/// handover's hold. Whoever leaves one of them stores it, then asks.
fn on_user_return(regs: &mut UserRegs, compat: bool) -> bool {
    let Some(object) = current() else { return false };
    let t = as_thread(&object);
    let terminate = *t.terminate_request.lock();
    if let Some(status) = terminate {
        drop(object);
        exit_current(status);
    }
    if HOLD.load(Ordering::SeqCst) {
        hold(t, regs, compat);
        let terminate = *t.terminate_request.lock();
        if let Some(status) = terminate {
            drop(object);
            exit_current(status);
        }
    }
    // A 32-bit program's thread between its registers and the place
    // wow64.dll keeps them at goes on, and stops at its next interrupt.
    let between = |w: &super::wow64::Wow64Process| !compat && w.between(regs.ip());
    if t.process.wow64.as_ref().is_some_and(between) {
        platform::ask(platform::current());
        return false;
    }
    // Suspended: wait here, with the user state where other threads can
    // read and change it, until resumed (or terminated).
    let parked = stand(t, || Some(Parked::new(*regs, platform::xsave(), compat)));
    let terminate = *t.terminate_request.lock();
    if let Some(status) = terminate {
        drop(object);
        exit_current(status);
    }
    match parked {
        Some(p) if p.changed => {
            *regs = p.regs;
            if !p.early || p.fx_set {
                platform::xrstor(&p.fx);
            }
            true
        }
        _ => false,
    }
}

/// Keeps the calling thread here, on its way to user mode, while it is
/// suspended or somebody looks at its registers (`Stopped`), and until it
/// is to end. What `park` gives is what they see meanwhile, unless a state
/// was set already (while it was in its system call, or before it first
/// ran). Returns the state it is left with, taken under the lock that
/// decides that it goes on: whoever stops it after that finds none, and
/// waits for the one it parks with next.
fn stand(t: &NtThread, park: impl Fn() -> Option<Parked>) -> Option<Parked> {
    let mut parked = false;
    loop {
        let suspend = t.suspend_count.lock();
        if !suspend.stops() || t.terminate_request.lock().is_some() {
            t.entered.store(true, Ordering::SeqCst);
            return t.parked.lock().take();
        }
        if !parked {
            drop(suspend);
            parked = true;
            let state = park();
            {
                let mut kept = t.parked.lock();
                if kept.is_none() {
                    *kept = state;
                }
            }
            // Woken under the lock: a watcher that gave up takes it before
            // it goes on, so the wake cannot reach its next wait.
            let mut suspend = t.suspend_count.lock();
            if let Some(watcher) = suspend.watcher.take() {
                platform::wake(watcher);
            }
            continue;
        }
        platform::prepare_wait(None);
        if t.terminate_request.lock().is_some() {
            platform::wake(platform::current()); // see `wake_if_terminating`
        }
        drop(suspend);
        platform::wait();
    }
}

/// Waits on the way back to user mode while a kernel handover stops the
/// programs, with its user state where the handover reads it
/// (`snapshot`). Nothing is held here: the system call or interrupt is
/// over, so the thread is at a safe point.
fn hold(t: &NtThread, regs: &UserRegs, compat: bool) {
    *t.held.lock() = Some(Parked::new(*regs, platform::xsave(), compat));
    loop {
        if !HOLD.load(Ordering::SeqCst) || t.terminate_request.lock().is_some() {
            break;
        }
        platform::prepare_wait(None);
        if !HOLD.load(Ordering::SeqCst) || t.terminate_request.lock().is_some() {
            platform::wake(platform::current()); // see `wake_if_terminating`
        }
        platform::wait();
    }
    *t.held.lock() = None;
}

/// A kernel handover stops (true) or lets go (false) the programs: with
/// `on`, every thread waits at its next return to user mode (one in user
/// mode gets there at its next timer tick, one in a system call when the
/// call returns); with false the held threads go on.
pub fn hold_for_handover(on: bool) {
    HOLD.store(on, Ordering::SeqCst);
    platform::ask_all(on);
    // Under the list's lock: nothing to allocate, so none is left held.
    for object in THREADS.lock().iter() {
        let t = as_thread(object);
        let sched = *t.sched_id.lock();
        let Some(id) = sched else { continue };
        if on {
            platform::interrupt(id);
        } else if t.held.lock().is_some() {
            platform::wake(id);
        }
    }
}

/// From an NMI (a hot swap asked for at a resumed machine's first
/// instruction, `crate::hotswap`): every thread returning to user mode waits
/// on the way, as `hold_for_handover(true)` makes them, without waking
/// anyone (two stores, nothing locked). The hot swap then calls
/// `hold_for_handover` itself, from a thread that may take locks.
pub fn hold_from_nmi() {
    HOLD.store(true, Ordering::SeqCst);
    platform::ask_all(true);
}

/// NtSuspendThread: raises the suspend count (the thread stops on its way
/// back to user mode). Returns the previous count.
pub fn suspend(object: &ObjectRef) -> Result<u32, NtStatus> {
    let ObjectBody::Thread(t) = &object.body else { return Err(NtStatus::OBJECT_TYPE_MISMATCH) };
    // Checked under the suspend count, which the thread's exit marks it
    // under (`exit_current`): no suspension is counted once it began.
    let mut suspend = t.suspend_count.lock();
    let refusal = if t.has_exited() || t.terminate_request.lock().is_some() {
        Some(NtStatus::THREAD_IS_TERMINATING)
    } else if suspend.count >= MAXIMUM_SUSPEND_COUNT {
        Some(NtStatus::SUSPEND_COUNT_EXCEEDED)
    } else {
        None
    };
    // The count's guard ends before the record: it names the process,
    // whose lock is not taken under this one anywhere else.
    if let Some(status) = refusal {
        drop(suspend);
        refused("suspension", Some(object), 0, status);
        return Err(status);
    }
    let previous = suspend.count;
    suspend.count += 1;
    drop(suspend);
    stop_soon(t);
    note(t, Why::Suspended, previous + 1);
    Ok(previous)
}

/// A thread running user code stops at its next pass through the hook, one
/// in a system call when that returns.
fn stop_soon(t: &NtThread) {
    if let Some(tid) = *t.sched_id.lock() {
        platform::ask(tid);
        platform::interrupt(tid);
    }
}

/// A thread kept out of user mode while its registers are read or set,
/// whether it is suspended or not (NtGetContextThread and
/// NtSetContextThread, for which Windows interrupts a running thread). It
/// goes on when this is dropped.
pub struct Stopped<'a>(&'a NtThread);

/// Keeps thread `object` still (`Stopped`). None: not a thread.
pub fn stop(object: &ObjectRef) -> Option<Stopped<'_>> {
    let ObjectBody::Thread(t) = &object.body else { return None };
    let mut suspend = t.suspend_count.lock();
    let stood = suspend.stops();
    suspend.held += 1;
    drop(suspend);
    if !stood {
        stop_soon(t);
    }
    Some(Stopped(t))
}

impl Drop for Stopped<'_> {
    fn drop(&mut self) {
        let mut suspend = self.0.suspend_count.lock();
        suspend.held -= 1;
        if !suspend.stops()
            && let Some(tid) = *self.0.sched_id.lock()
        {
            platform::wake(tid);
        }
    }
}

/// The deadline a reissued system call keeps (a kernel handover): taken by
/// the call's timeout (`Call::timeout`) instead of its argument, once.
/// Some(None): no deadline.
pub fn take_restart_deadline() -> Option<Option<u64>> {
    let object = current()?;
    as_thread(&object).restart_deadline.lock().take()
}

/// What a kernel handover needs to know about a thread.
#[derive(Clone)]
pub struct Snapshot {
    pub id: u64,
    pub teb: u64,
    /// A WOW64 thread's 32-bit TEB (0 for others).
    pub teb32: u64,
    pub process: KArc<Process>,
    pub sched: Option<ThreadId>,
    /// The system call it is in (number, user registers at the `syscall`).
    pub in_syscall: Option<(u32, UserRegs)>,
    pub suspended: u32,
    pub terminating: bool,
    pub apcs: usize,
    pub impersonating: bool,
    pub win32_start: u64,
    pub create_time: u64,
    pub exit_time: u64,
    pub priority: (i32, i32),
    pub affinity: u64,
    pub ordinal: u32,
    pub exit_status: Option<NtStatus>,
    /// Held on its way back to user mode by a handover: its user state.
    pub held: Option<Parked>,
    /// Parked by suspension on its way back to user mode.
    pub parked: Option<Parked>,
    /// Whether it has entered user mode (not: created suspended).
    pub entered: bool,
    /// What it starts with if it has not entered user mode yet.
    pub start: UserRegs,
    /// The Linux system call it is in, by number (a Linux thread).
    pub lx_call: Option<u64>,
}

/// `object`'s state, if it is a thread.
pub fn snapshot(object: &ObjectRef) -> Option<Snapshot> {
    let ObjectBody::Thread(t) = &object.body else { return None };
    // One lock at a time (see `dump`).
    let sched = *t.sched_id.lock();
    let in_syscall = t.in_syscall.get();
    let suspended = t.suspend_count.lock().count;
    let terminating = t.terminate_request.lock().is_some();
    let apcs = t.apcs.lock().len();
    let impersonating = t.impersonation.lock().is_some();
    let exit_time = *t.exit_time.lock();
    let priority = *t.priority.lock();
    let exit_status = *t.exit_status.lock();
    let held = t.held.lock().clone();
    let parked = t.parked.lock().clone();
    let lx_call = t.lx_call.lock().map(|c| c.number);
    Some(Snapshot {
        id: t.id,
        teb: t.teb,
        teb32: t.teb32,
        process: t.process.clone(),
        sched,
        in_syscall,
        suspended,
        terminating,
        apcs,
        impersonating,
        win32_start: t.win32_start,
        create_time: t.create_time,
        exit_time,
        priority,
        affinity: t.affinity(),
        ordinal: t.ordinal,
        exit_status,
        held,
        parked,
        entered: t.entered.load(Ordering::SeqCst),
        start: t.start,
        lx_call,
    })
}

/// The user APCs queued to thread `object`, oldest first.
pub fn queued_apcs(object: &ObjectRef) -> Result<Vec<UserApc>, crate::mm::heap::AllocError> {
    let ObjectBody::Thread(t) = &object.body else { return Ok(Vec::new()) };
    let apcs = t.apcs.lock();
    let mut out = Vec::new();
    out.try_extend_from_slice(&apcs)?;
    Ok(out)
}

/// Every live NT thread object.
pub fn all() -> Result<Vec<ObjectRef>, crate::mm::heap::AllocError> {
    let threads = THREADS.lock();
    let mut out = Vec::new();
    out.try_reserve(threads.len()).map_err(|_| crate::mm::heap::AllocError)?;
    for t in threads.iter() {
        out.try_push(t.clone())?;
    }
    Ok(out)
}

/// The next NT id `next_id` would hand out.
pub fn peek_next_id() -> u64 {
    NEXT_ID.load(Ordering::Relaxed)
}

/// Makes ids continue from at least `next` (ids carried by a handover are
/// never handed out again).
pub fn continue_ids_from(next: u64) {
    NEXT_ID.fetch_max(next, Ordering::Relaxed);
}

/// A thread a kernel handover carried over (`handover::programs`).
pub struct Adopted {
    pub id: u64,
    pub teb: u64,
    pub process: KArc<Process>,
    pub win32_start: u64,
    pub create_time: u64,
    pub priority: (i32, i32),
    pub affinity: u64,
    pub ordinal: u32,
    /// A live thread: the call it was blocked in. None: it has exited,
    /// with (status, exit time) (a handle still names it).
    pub resume: Option<Resume>,
    pub exited: Option<(NtStatus, u64)>,
    /// Its suspend count and queued user APCs (oldest first).
    pub suspend: u32,
    pub apcs: Vec<UserApc>,
    /// Its thread pointers (FS and GS bases; aarch64's TPIDR_EL0 as FS)
    /// set before it goes on: a Linux thread's, which its TEB does not
    /// give (`lx::carry`). None: the TEB's.
    pub bases: Option<(u64, u64)>,
}

/// Rebuilds a thread object from a kernel handover's record. A live one
/// joins its process and the thread list; `start_adopted` runs it.
pub fn adopt(a: Adopted) -> Result<ObjectRef, NtStatus> {
    let live = a.exited.is_none();
    let online = platform::online_mask();
    let affinity = if a.affinity & online != 0 { a.affinity & online } else { online };
    let thread = NtThread {
        id: a.id,
        teb: a.teb,
        teb32: 0,
        user_stack: 0,
        process: a.process.clone(),
        sched_id: IrqMutex::named("thread.sched_id", None),
        affinity: core::sync::atomic::AtomicU64::new(affinity),
        dispatcher: Dispatcher::new(i32::from(!live)),
        exit_status: IrqMutex::new(a.exited.map(|e| e.0)),
        suspend_count: IrqMutex::named(
            "thread.suspend_count",
            Suspend { count: a.suspend, ..Suspend::default() },
        ),
        // A handover carries the count, not who asked: a thread suspended
        // across it says so (`dump`).
        suspend_mark: IrqMutex::named("thread.suspend_mark", None),
        notes: IrqMutex::named("thread.notes", None),
        suspends: AtomicU32::new(0),
        terminate_request: IrqMutex::new(None),
        ended_by_other: core::sync::atomic::AtomicBool::new(false),
        start: UserRegs::default(),
        win32_start: a.win32_start,
        image_holds: IrqMutex::named("thread.image_holds", super::section::FaultHolds::new()),
        name: IrqMutex::named("thread.name", Vec::new()),
        create_time: a.create_time,
        exit_time: IrqMutex::named("thread.exit_time", a.exited.map_or(0, |e| e.1)),
        ran: IrqMutex::named("thread.ran", None),
        priority: IrqMutex::new(a.priority),
        special_apcs: AtomicU32::new(a.apcs.iter().filter(|a| a.special).count() as u32),
        apcs: IrqMutex::new(crate::mm::heap::ReservedVec::from_vec(a.apcs)),
        apc_mark: IrqMutex::named("thread.apc_mark", None),
        alertable: core::sync::atomic::AtomicBool::new(false),
        wait_reason: core::sync::atomic::AtomicU8::new(NOT_WAITING),
        owned_mutants: IrqMutex::new(Vec::new()),
        parked: IrqMutex::new(None),
        in_syscall: InSyscall::none(),
        lx_call: IrqMutex::new(None),
        impersonation: IrqMutex::new(None),
        ordinal: a.ordinal,
        resume: IrqMutex::new(a.resume),
        start_bases: a.bases,
        restart_deadline: IrqMutex::new(None),
        held: IrqMutex::new(None),
        entered: core::sync::atomic::AtomicBool::new(false),
        io_pending: AtomicU32::new(0),
        ideal: AtomicU32::new(default_ideal(a.ordinal)),
        makes_code: core::sync::atomic::AtomicBool::new(false),
        base_as_such: core::sync::atomic::AtomicBool::new(false),
        hints: super::hints::Hints::new(super::hints::MEMORY_PRIORITY_NORMAL),
        continues: AtomicU64::new(0),
        continued_at: AtomicU64::new(0),
        same_continues: AtomicU64::new(0),
    };
    let thread = crate::mm::heap::try_box(thread).map_err(|_| NtStatus::NO_MEMORY)?;
    let object = KObject::new(ObjectBody::Thread(thread)).map_err(|_| NtStatus::NO_MEMORY)?;
    if live {
        THREADS.lock().try_push(object.clone()).map_err(|_| NtStatus::NO_MEMORY)?;
        if let Err(status) = a.process.add_thread(object.clone()) {
            THREADS.lock().retain(|o| !KArc::ptr_eq(o, &object));
            return Err(status);
        }
    }
    continue_ids_from(a.id + 4);
    Ok(object)
}

/// Starts a thread `adopt` rebuilt: it makes its blocked call again.
pub fn start_adopted(object: &ObjectRef) -> Result<(), NtStatus> {
    let ObjectBody::Thread(t) = &object.body else { return Err(NtStatus::OBJECT_TYPE_MISMATCH) };
    let p = &t.process;
    let tid = platform::spawn_user(
        p.name,
        thread_entry,
        t.id as usize,
        p.live_space()?,
        t.teb,
        p.personality,
        t.id,
    )
    .map_err(|_| NtStatus::NO_MEMORY)?;
    *t.sched_id.lock() = Some(tid);
    Ok(())
}

/// Records that thread `owner` owns `mutant` (a mutant carried over by a
/// kernel handover; abandoned if the thread exits).
pub fn note_owner(owner: &ObjectRef, mutant: &ObjectRef) -> Result<(), NtStatus> {
    let ObjectBody::Thread(t) = &owner.body else { return Err(NtStatus::OBJECT_TYPE_MISMATCH) };
    t.owned_mutants.lock().try_push(mutant.clone()).map_err(|_| NtStatus::NO_MEMORY)
}

/// The running thread `t` begins system call `number`, made with `regs`
/// (the dispatcher calls this and `left_syscall` around every service).
#[inline]
pub fn entered_syscall(t: &NtThread, number: u32, regs: &UserRegs) {
    t.in_syscall.enter(number, regs);
}

/// The running thread `t` has its service behind it.
#[inline]
pub fn left_syscall(t: &NtThread) {
    // A system call that ends is progress for the hang watchdog (a thread
    // that calls the kernel in a loop is mostly in kernel code).
    crate::flight::progress(platform::current().as_usize());
    t.in_syscall.leave();
}

/// The system call a thread is in and the registers it made it with. The
/// thread itself writes it, twice a call; a dump, a handover, whoever asks
/// for its context reads it, seldom. So the writer takes no lock and never
/// waits, and a reader that meets a write in progress takes the thread as
/// being in no call: it is at the very start of one, and nothing of it has
/// happened yet.
struct InSyscall {
    /// Odd while `enter` writes.
    version: AtomicU32,
    /// The call's number plus one; 0: in none.
    number: AtomicU64,
    regs: [AtomicU64; UserRegs::WORDS],
}

impl InSyscall {
    const fn none() -> Self {
        Self {
            version: AtomicU32::new(0),
            number: AtomicU64::new(0),
            regs: [const { AtomicU64::new(0) }; UserRegs::WORDS],
        }
    }

    #[inline]
    fn enter(&self, number: u32, regs: &UserRegs) {
        // One writer: a load and a store are enough.
        let version = self.version.load(Ordering::Relaxed);
        self.version.store(version.wrapping_add(1), Ordering::Relaxed);
        // The odd version is seen before anything written after it.
        core::sync::atomic::fence(Ordering::Release);
        for (word, value) in self.regs.iter().zip(regs.to_words()) {
            word.store(value, Ordering::Relaxed);
        }
        self.number.store(u64::from(number) + 1, Ordering::Relaxed);
        self.version.store(version.wrapping_add(2), Ordering::Release);
    }

    #[inline]
    fn leave(&self) {
        self.number.store(0, Ordering::Release);
    }

    fn get(&self) -> Option<(u32, UserRegs)> {
        // A thread that makes calls faster than they can be read is in one
        // and out of it by turns: a few tries, then "in none", which is as
        // true.
        for _ in 0..8 {
            let version = self.version.load(Ordering::Acquire);
            let number = self.number.load(Ordering::Acquire).checked_sub(1)?;
            if version % 2 == 1 {
                return None;
            }
            let words = core::array::from_fn(|i| self.regs[i].load(Ordering::Relaxed));
            // What was read is no newer than the version read next.
            core::sync::atomic::fence(Ordering::Acquire);
            if self.version.load(Ordering::Relaxed) == version {
                return Some((number as u32, UserRegs::from_words(&words)));
            }
        }
        None
    }
}

/// A Linux system call a thread is in: its number (the architecture's
/// Linux table, `lx::syscalls`), its first four arguments, the user
/// address it returns to and when it began.
#[derive(Clone, Copy)]
pub struct LxCall {
    pub number: u64,
    pub args: [u64; 4],
    pub ip: u64,
    pub since_ns: u64,
}

/// Records the Linux system call thread `object` is in (None: it
/// returned), for the state dump: a thread blocked in a `read` is
/// otherwise indistinguishable from one idle in user code.
pub fn set_in_linux_call(object: &ObjectRef, call: Option<LxCall>) {
    *as_thread(object).lx_call.lock() = call;
}

/// The user state of a thread, of any process, which is stopped for it if
/// it runs (`stop`): parked on its way to user mode, its start registers if
/// it has not run yet, or, while it is inside a system call (blocked in a
/// wait, say), its registers at the `syscall` with the default
/// floating-point state, or the context set since (`set_parked_state`).
/// Waits for one of them, as Windows does (up to 30 s: a thread just
/// created or held back by a loaded host may take long to get there; a
/// one-second limit failed context_test's GetThreadContext under load
/// with STATUS_UNSUCCESSFUL). STATUS_UNSUCCESSFUL for one that has ended.
pub fn parked_state(object: &ObjectRef) -> Result<Parked, NtStatus> {
    let ObjectBody::Thread(t) = &object.body else { return Err(NtStatus::OBJECT_TYPE_MISMATCH) };
    let _stopped = stop(object);
    let give_up = platform::monotonic_ns().saturating_add(30_000_000_000);
    loop {
        // Looked at first: a thread that is not on a processor now, with
        // the stop asked for, does not get to its program without parking,
        // so what the rest finds stays true. One that is may be leaving its
        // system call this moment, and its registers there with it.
        let runs = {
            let sched = *t.sched_id.lock();
            sched.is_some_and(|id| platform::thread_state(id) == THREAD_STATE_RUNNING)
        };
        if let Some(p) = t.parked.lock().clone() {
            return Ok(p);
        }
        if t.has_exited() {
            break;
        }
        // Not run yet: its start (as Windows reports a new thread's
        // context), parked where NtSetContextThread changes it and the
        // thread's first entry finds it.
        if !t.entered.load(Ordering::SeqCst) {
            let mut parked = t.parked.lock();
            let start = || Parked::new(t.start, default_fx(t.process.guest), false);
            return Ok(parked.get_or_insert_with(start).clone());
        }
        if !runs && let Some((_, mut regs)) = t.in_syscall.get() {
            // In a system call: the 64-bit code that made it, as it will
            // return (the result register 0, as `syscalls::caller_regs`).
            regs.set_syscall_result(0);
            let state = Parked::new(regs, default_fx(t.process.guest), false);
            return Ok(Parked { early: true, ..state });
        }
        if platform::monotonic_ns() >= give_up {
            break;
        }
        t.await_parked();
    }
    Err(NtStatus::UNSUCCESSFUL)
}

/// KTHREAD_STATE's Running (`platform::thread_state`).
const THREAD_STATE_RUNNING: u32 = 2;

/// ` name "..."` for a named thread (SetThreadDescription), else nothing.
struct NameField<'a>(&'a [u16]);

impl core::fmt::Display for NameField<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        if self.0.is_empty() {
            return Ok(());
        }
        write!(f, " name {}", crate::events::Utf16(self.0))
    }
}

/// How many handles of a wait on several objects the dump names: NT's
/// MAXIMUM_WAIT_OBJECTS, which the service refuses to go past, so a
/// count above it is a number read out of memory that is not the call's.
const MAX_WAIT_HANDLES: u32 = 64;

/// Logs every NT thread: its process, suspend count, and the system call
/// it is in (its user rip, and for a wait the objects, their signal
/// state, a timer's due tick and the timeout) or that it runs user code.
/// For hangs (the kernel's `run=` dumps this when a program takes over a
/// minute).
/// Which argument of a waiting system call points at its NT timeout, for
/// the state dump: the calls a program stops in for want of something
/// that never comes (nt/wait.rs `Timeout`).
fn timeout_arg(name: &str) -> Option<usize> {
    match name {
        "NtWaitForSingleObject" => Some(2),
        "NtWaitForMultipleObjects" => Some(4),
        "NtWaitForKeyedEvent" => Some(3),
        "NtDelayExecution" => Some(1),
        _ => None,
    }
}

/// What a wait's NT timeout says it will do (`Timeout::from_nt`):
/// negative is relative to the call in 100 ns units, positive an absolute
/// system time, and zero no wait at all.
struct Deadline(i64);

impl core::fmt::Display for Deadline {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.0 {
            0 => f.write_str("its wait does not wait at all (a poll)"),
            v if v < 0 => write!(
                f,
                "its wait gives up after {} ms (from when the call began)",
                v.unsigned_abs() / 10_000
            ),
            v => write!(
                f,
                "its wait gives up at system time {v} (100 ns units; now {})",
                platform::system_time()
            ),
        }
    }
}

pub fn dump() {
    let Ok(threads) = crate::mm::heap::try_to_vec(&THREADS.lock()) else {
        info!("thread: no memory to list the threads");
        return;
    };
    info!(
        "thread: {} suspensions, resumes and refusals so far, {} of them a thread's own creation (not printed)",
        SUSPENDS.load(Ordering::Relaxed),
        SUSPEND_CREATES.load(Ordering::Relaxed)
    );
    for object in threads.iter() {
        let t = as_thread(object);
        let in_syscall = t.in_syscall.get();
        let lx_call = *t.lx_call.lock();
        // One lock at a time (format arguments' guards would live to the
        // end of the statement: sched_id held while taking suspend_count,
        // the inverse of `resume`'s order).
        let sched = *t.sched_id.lock();
        let suspended = t.suspend_count.lock().count;
        {
            // The name's guard ends with the line it prints: what follows
            // copies user memory, which waits for a page that is not
            // there, and no lock may be held across a wait.
            let name = t.name.lock();
            info!(
                "thread: pid {} tid {} (sched {:?}) start {:#x}{} suspend {} exited {} \
                 in a system call {} session {} personality {} ({})",
                t.process.id,
                t.id,
                sched,
                t.win32_start,
                NameField(&name),
                suspended,
                t.has_exited(),
                in_syscall.is_some() || lx_call.is_some(),
                t.process.session,
                t.process.personality,
                t.process.name_now()
            );
        }
        // The exceptions handed to it, which a thread that is still
        // running has taken and handled: no crash report is written
        // from them, so without this a thread faulting in a loop looks
        // like one quietly at work. Copied out of the notes before the
        // line, because resolving the module an address is in reads
        // user memory, which waits for a page that is not there.
        let account = t
            .notes
            .lock()
            .as_ref()
            .and_then(|n| n.fault.map(|fault| (n.taken, n.same, fault)))
            .filter(|&(taken, ..)| taken > 0);
        if let Some((taken, same, fault)) = account {
            info!(
                "thread:   {}",
                super::crashreport::Account { process: &t.process, taken, same, last: &fault }
            );
        }
        // The contexts NtContinue has resumed it with, and how many of
        // them in a row went to one address: the only trace in the
        // kernel of a thread raising and continuing past exceptions of
        // its own, which nothing faults for and no report is written
        // from (`Thread::continues`).
        let continues = t.continues.load(Ordering::Relaxed);
        if continues > 0 {
            info!(
                "thread:   {} contexts resumed (NtContinue), the last {} of them to {}",
                continues,
                t.same_continues.load(Ordering::Relaxed),
                super::crashreport::At::of(&t.process, t.continued_at.load(Ordering::Relaxed))
            );
        }
        // Why it is stopped, when it is. A suspended thread is in no
        // wait and in no queue, so the count on the line above is all
        // there would otherwise be; a thread parked with a count of 0 is
        // a resume that was lost.
        let parked_at = t.parked.lock().as_ref().map(|p| (p.regs.ip(), p.regs.sp()));
        if suspended > 0 || parked_at.is_some() {
            match *t.suspend_mark.lock() {
                Some(m) => {
                    // Resolved before the line, and only when the caller
                    // is of this process: another process's images do not
                    // place its address.
                    let at = (m.from != 0 && m.by.0 == t.process.id)
                        .then(|| super::crashreport::At::of(&t.process, m.from));
                    info!(
                        "thread:   {} {} at {} ms; count {} ({} suspensions so far)",
                        m.why.text(),
                        By(m, at),
                        m.at,
                        m.count,
                        t.suspends.load(Ordering::Relaxed)
                    );
                }
                None => info!("thread:   stopped with no record of who asked"),
            }
            if let Some((ip, sp)) = parked_at {
                info!(
                    "thread:   parked at rip {} rsp {sp:#x}",
                    super::crashreport::At::of(&t.process, ip)
                );
            }
        }
        if let Some(c) = lx_call {
            let [a0, a1, a2, a3] = c.args;
            info!(
                "thread:   linux {}({a0:#x}, {a1:#x}, {a2:#x}, {a3:#x}) from rip {:#x} for {} ms",
                crate::lx::syscalls::name(c.number).unwrap_or("?"),
                c.ip,
                platform::monotonic_ns().saturating_sub(c.since_ns) / 1_000_000
            );
            continue;
        }
        let Some((number, regs)) = in_syscall else {
            // Running user code: where a tick last caught it, with the
            // module it is in (a tight loop's address says nothing on
            // its own, and an address in no module at all is itself
            // worth seeing).
            let rip = (*t.sched_id.lock()).and_then(platform::last_user_rip);
            if let Some(rip) = rip {
                info!(
                    "thread:   in user mode at rip {} (last tick)",
                    super::crashreport::At::of(&t.process, rip)
                );
            }
            continue;
        };
        let name = super::syscalls::service_name(number);
        info!("thread:   {name} from rip {:#x}", regs.ip());
        // Argument `i` of the call (0 if unreadable).
        let arg = |i: usize| match super::abi::saved_arg(t.process.guest, &regs, i) {
            super::abi::ArgSlot::Value(v) => v,
            super::abi::ArgSlot::Stack(at) => t.process.read_u64(at).unwrap_or(0),
        };
        // Who called the system call stub: its return address (the lock
        // or wait in kernel32/ntdll a hang sits in), with its module.
        if t.teb32 == 0
            && let Some(ret) = super::abi::stub_return_address(&t.process, &regs)
        {
            info!("thread:   called from {}", super::crashreport::At::of(&t.process, ret));
        }
        // A WOW64 thread: the 32-bit code that made the call (its CPU
        // area, where wow64.dll keeps the caller's registers).
        if t.teb32 != 0 {
            match super::wow64::saved_registers(&t.process, t.teb) {
                Some(r) => info!(
                    "thread:   called from 32-bit code: eip={:#010x} esp={:#010x} eax={:#010x} \
                     ebx={:#010x} ecx={:#010x} edx={:#010x} esi={:#010x} edi={:#010x} \
                     ebp={:#010x}",
                    r[0], r[1], r[2], r[3], r[4], r[5], r[6], r[7], r[8]
                ),
                None => info!("thread:   called from 32-bit code (its CPU area is unreadable)"),
            }
        }
        // What the dump says about one object a thread is waiting on:
        // its kind and whether it is signalled, or how many packets a
        // completion port holds (a port is ready while it holds any,
        // its dispatcher flag being set by a post and never cleared, so
        // the flag is no sign). Shared with the wait on several objects
        // below, whose handles want exactly these lines.
        // Whether an object a wait names is the process's own queue wake
        // (GalaWindowListen, nt/window.rs): user32 waits on it for
        // messages, so a thread parked on it with nothing signalled is a
        // message loop with an empty queue and not a program stopped on
        // an object of its own. Both are a pair of unnamed auto-reset
        // events nobody has set, reached through the same function of
        // kernel32, so until this the dump could not tell them apart --
        // and Word's main thread is one of the two (ROADMAP OF).
        // `None`: the registry's lock was held.
        let queue_wake = t.process.desk.windows.listener_now(t.process.id as u32);
        let wake_note = |object: &ObjectRef| match &queue_wake {
            Some(Some(q)) if KArc::ptr_eq(q, object) => {
                " (its process's queue wake: a message posted to this process sets it)"
            }
            Some(_) => "",
            None => " (the window registry's lock was held: a queue wake among these is not named)",
        };
        let describe = |handle: super::object::Handle, e: &super::object::HandleEntry| {
            if let ObjectBody::IoCompletion(c) = &e.object.body {
                match c.queue.try_lock() {
                    Some(q) => info!(
                        "thread:   on handle {:#x}: IoCompletion with {} packets queued",
                        handle.0,
                        q.len()
                    ),
                    None => info!("thread:   on handle {:#x}: IoCompletion (queue busy)", handle.0),
                }
            } else {
                let signal = e.object.dispatcher().map_or(-1, |d| d.signal_state());
                info!(
                    "thread:   on handle {:#x}: {} signal {signal}{}",
                    handle.0,
                    e.object.type_name(),
                    wake_note(&e.object)
                );
            }
        };
        // A wait on several objects keeps the count in its first argument
        // and the handles in an array the second points at, so there is
        // no handle here to take: `multiple` leaves the lines below to
        // the loop that reads that array, where taking the count for a
        // handle would name whatever object answers to the number 2.
        let multiple = name == "NtWaitForMultipleObjects";
        let handle = super::object::Handle(if multiple { 0 } else { arg(0) });
        // The entry leaves the table on this line (`get` clones it): the
        // lines below copy user memory, which waits for a page that is
        // not there, and no lock may be held across a wait.
        let entry = t.process.handles.lock().get(handle);
        if let Some(e) = entry {
            describe(handle, &e);
            // A keyed event (critical sections, SRW locks, condition
            // variables, WaitOnAddress sleep on them): the key (the second
            // argument), the pointer-sized value at it, and who else is
            // queued for it in this process.
            if let ObjectBody::KeyedEvent(_) = &e.object.body {
                let key = arg(1);
                let queued = super::keyed_event::pending_for(&e.object, key, t.process.id);
                match t.process.read_u64(key) {
                    Ok(v) => info!(
                        "thread:   key {key:#x} (value there {v:#x}); queued for it: \
                         (waiters, releasers, all entries) {queued:?}"
                    ),
                    Err(_) => info!(
                        "thread:   key {key:#x} (not readable); queued for it: \
                         (waiters, releasers, all entries) {queued:?}"
                    ),
                }
            }
            if let ObjectBody::Timer(timer) = &e.object.body {
                info!(
                    "thread:   timer due tick {:?} (now {})",
                    timer.state.lock().due,
                    platform::ticks()
                );
            }
        }
        // Every object a wait on several is waiting for, which nothing
        // named before: a thread parked for ever in one (Word's main
        // thread) left the dump with the call and its caller and not one
        // word of what it is waiting for.
        if multiple {
            let count = arg(0) as u32;
            info!(
                "thread:   waiting for {} {count} objects{}",
                if arg(2) == 0 { "all" } else { "any of" },
                if arg(3) != 0 { ", alertable" } else { "" }
            );
            if count > MAX_WAIT_HANDLES {
                info!(
                    "thread:   {count} is past the {MAX_WAIT_HANDLES} objects a wait may name: \
                     the first {MAX_WAIT_HANDLES} of them follow"
                );
            }
            for i in 0..count.min(MAX_WAIT_HANDLES) {
                let at = arg(1).wrapping_add(8 * u64::from(i));
                let Ok(h) = t.process.read_u64(at) else {
                    info!("thread:   object {i}: its handle at {at:#x} is unreadable");
                    continue;
                };
                let h = super::object::Handle(h);
                // Out of the table on this line, as above: the lines
                // hold no lock while they wait for a page.
                let entry = t.process.handles.lock().get(h);
                match entry {
                    Some(e) => describe(h, &e),
                    None => info!("thread:   on handle {:#x}: no such handle", h.0),
                }
            }
        }
        // What the wait means to do, which is in the timeout the call
        // points at and nowhere else: a thread stopped for ever and one
        // about to come back are the same line without it. The kernel
        // turned it into a tick when the call began and keeps no copy of
        // what it was given, so this reads the call's own argument again.
        if let Some(i) = timeout_arg(name) {
            let at = arg(i);
            if at == 0 {
                info!("thread:   its wait has no deadline");
            } else {
                match t.process.read_u64(at) {
                    Ok(v) => info!("thread:   {}", Deadline(v as i64)),
                    Err(_) => {
                        info!("thread:   its wait has a deadline at {at:#x}, which is unreadable")
                    }
                }
            }
        }
        // The path above the system call stub: the `called from` line
        // names the one function that made the call, which for a wait is
        // whatever wait function of kernel32 or ntdll the program went
        // through and says nothing of what it was doing (ROADMAP OF).
        super::stack_at::dump_path(&t.process, regs.sp(), "thread:   ");
        // A D3DKMT keyed mutex (a Direct3D runtime handing a surface
        // over): the handle and the key are in the argument block the
        // service reads (its second argument), not in a register, and
        // the mutex is not an object with a handle in the table, so the
        // lines above say nothing about it (nt::keyed_mutex).
        if name == "GalaKeyedMutex" {
            let mut block = [0u8; 16];
            match t.process.read(arg(1), &mut block) {
                Ok(()) => {
                    let handle = u32::from_le_bytes([block[0], block[1], block[2], block[3]]);
                    let key = u64::from_le_bytes([
                        block[8], block[9], block[10], block[11], block[12], block[13], block[14],
                        block[15],
                    ]);
                    match super::keyed_mutex::waiting_on(t.process.id, handle, key) {
                        Some((waiters, handles)) => info!(
                            "thread:   keyed mutex {handle:#x} op {}, key {key:#x}: \
                             {waiters} waiting for that key, {handles} handles open",
                            arg(0)
                        ),
                        None => info!(
                            "thread:   keyed mutex {handle:#x} op {}, key {key:#x} \
                             (not this process's, or the table is busy)",
                            arg(0)
                        ),
                    }
                }
                Err(_) => info!(
                    "thread:   keyed mutex op {}, its argument block at {:#x} is unreadable",
                    arg(0),
                    arg(1)
                ),
            }
        }
        // NtWaitForSingleObject's timeout (the third argument:
        // *LARGE_INTEGER).
        if name == "NtWaitForSingleObject" && arg(2) != 0 {
            info!("thread:   timeout {:?}", t.process.read_u64(arg(2)).ok().map(|v| v as i64));
        }
    }
}

/// The floating-point state a thread of `guest` starts with, as the
/// platform holds it: the processor's reset state (FCW 0x37f, MXCSR
/// 0x1f80 on x86-64), or for an x64 thread on the aarch64 kernel x86-64's
/// carried in the platform's (an all-zero aarch64 state would read as
/// MXCSR 0 and FCW 0: every exception unmasked).
fn default_fx(guest: super::abi::Guest) -> platform::XState {
    match guest {
        super::abi::Guest::Native => platform::XState::initial(),
        #[cfg(emulates_x64)]
        super::abi::Guest::X64 => {
            platform::x64::xstate_to_carrier(&platform::x64_guest::XState::initial())
        }
    }
}

/// Replaces the user state of a thread: applied when it resumes, or for one
/// in a system call when that returns. (Who reads the state, changes it and
/// sets it here keeps the thread still over all of it: `stop`.)
pub fn set_parked_state(
    object: &ObjectRef,
    regs: UserRegs,
    fx: Option<platform::XState>,
) -> Result<(), NtStatus> {
    let ObjectBody::Thread(t) = &object.body else { return Err(NtStatus::OBJECT_TYPE_MISMATCH) };
    let _stopped = stop(object);
    let state = parked_state(object)?;
    let mut parked = t.parked.lock();
    let p = parked.get_or_insert(state);
    p.regs = regs;
    if let Some(fx) = fx {
        p.fx = fx;
        p.fx_set = true;
    }
    p.changed = true;
    drop(parked);
    // One in a system call looks for it on its way back.
    if let Some(tid) = *t.sched_id.lock() {
        platform::ask(tid);
    }
    Ok(())
}

/// Ends the current thread with `status`. If it was the last thread of its
/// process, the process ends too.
/// Whether the thread's process is ending (all its threads go with it).
fn process_is_exiting(t: &NtThread) -> bool {
    t.process.exit_status().is_some()
}

pub fn exit_current(status: NtStatus) -> ! {
    // Everything referenced here must be dropped before `platform::exit`,
    // which never returns.
    if let Some(object) = current() {
        let t = as_thread(&object);
        // The thread counts as exited from here, decided under the locks
        // that queuing an APC (the dispatcher lock) and suspending (the
        // suspend count) check it under: a call sees it before its exit
        // began or after, never between a check and its effect (an APC
        // accepted that never runs, a suspension never seen). User APCs
        // still queued are discarded, as on Windows.
        wait::with_dispatcher_lock(|| {
            let _count = t.suspend_count.lock();
            t.exit_status.lock().get_or_insert(status);
            let mut apcs = t.apcs.lock();
            apcs.clear();
            t.count_special(&apcs);
        });
        // A timer it set with a routine is cancelled, its state kept
        // (SetWaitableTimer).
        super::timer::setter_exited(&object);
        crate::events::emit(
            crate::events::Category::Thread,
            "thread exit",
            format_args!(r#""pid":{},"tid":{},"status":{}"#, t.process.id, t.id, status.0),
        );
        *t.exit_time.lock() = platform::system_time();
        // Its faults' image pages need keeping no more (their layouts
        // dropped with the lock gone).
        let let_go = t.image_holds.lock().release_all();
        drop(let_go);
        if status != NtStatus::SUCCESS && !process_is_exiting(t) {
            // A thread dying alone with an error is worth a line (a hang
            // that follows is often its consequence).
            info!(
                "thread: pid {} tid {} exited with status {:#010x}",
                t.process.id, t.id, status.0
            );
        }
        // Leave the process before waking waiters: once the thread object
        // is signaled, the thread must no longer count as live (e.g. for
        // ThreadAmILastThread).
        abandon_mutants(t);
        // Its windows are destroyed with it, as on Windows (user32 frees
        // its own records at DLL_THREAD_DETACH; this covers threads that
        // never got there), and messages sent to it fail.
        t.process.desk.windows.thread_ended(t.process.id as u32, t.id as u32);
        t.process.desk.hooks.thread_ended(t.process.id as u32, t.id as u32);
        // The clipboard it had open is closed (its listeners told).
        super::clipboard::thread_ended(&t.process, t.id);
        // Its registry change notifications end (unless made
        // REG_NOTIFY_THREAD_AGNOSTIC), their events signaled.
        super::regnotify::thread_ended(t.process.id, t.id);
        // A desktop handle it was set to (SetThreadDesktop) may be closed.
        t.process.ui.thread_ended(t.id);
        THREADS.lock().retain(|o| !KArc::ptr_eq(o, &object));
        // Its CPU time stays with it, and with the process, which adds it
        // to its own when it takes the thread out (`remove_thread`).
        let ran = t.cpu_times();
        *t.ran.lock() = Some(ran);
        // From here the thread is one of the kernel's own (`current`).
        platform::set_object(None);
        let process = t.process.clone();
        let (teb, teb32) = (t.teb, t.teb32);
        // Ended by another thread (TerminateThread): its stack stays, as
        // TerminateThread's documentation says of Windows. Ended itself:
        // its stack goes, however it was made (a raw NtCreateThread's
        // too: threadchurn_test on Windows finds it freed).
        let by_other = t.ended_by_other.load(Ordering::Relaxed);
        let user_stack = if by_other { 0 } else { t.user_stack };
        let last = process.remove_thread(&object);
        // What the thread's user mode had (a process's last thread leaves
        // it to its address space's end).
        if !last && !process_is_exiting(t) {
            release_user_memory(&process, teb, teb32, user_stack);
        }
        wait::set_signal(&object, 1);
        drop(object);
        // Exactly one of several threads exiting at once on different CPUs
        // is the last one (decided under the process's thread lock).
        if last {
            process::finish(&process, status);
        }
    }
    platform::exit()
}

/// Frees an ended thread's user-mode memory while its process goes on: its
/// TEB, a WOW64 thread's 64-bit stack and TEB32, and the user stack it
/// was created with (`user_stack`, 0 to keep it). Windows frees a
/// thread's TEB when it ends, and its stack when it ends itself, whoever
/// allocated it (CreateThread's documentation: "the thread's stack is
/// freed when the thread terminates"; a raw NtCreateThread's stack is
/// gone too once its thread ended itself: threadchurn_test); kept, each
/// thread a program makes and ends would leave both behind (the
/// Click-to-Run client makes thousands).
fn release_user_memory(process: &Process, teb: u64, teb32: u64, user_stack: u64) {
    if teb32 != 0 {
        super::wow64::release_thread(process, teb, teb32);
    }
    for (what, base) in [("stack", user_stack), ("TEB", teb)] {
        if base == 0 {
            continue;
        }
        if let Err(e) =
            super::vm::free(process, base, 0, super::vm::MEM_RELEASE, super::vad::By::Kernel)
        {
            warn!(
                "thread: {} (pid {}): cannot free an ended thread's {what} at {base:#x}: {e:?}",
                process.name, process.id
            );
        }
    }
}

/// Makes the current thread exit with `status` on its way back to user
/// mode (so the caller can unwind and drop its references first).
pub fn exit_current_on_return(status: NtStatus) {
    if let Some(object) = current() {
        as_thread(&object).terminate_request.lock().get_or_insert(status);
        platform::ask(platform::current());
    }
}

pub fn init() {
    platform::set_user_return_hook(on_user_return);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_call_is_read_whole_or_not_at_all() {
        let call = InSyscall::none();
        assert!(call.get().is_none());
        let regs = |n: u64| UserRegs::from_words(&core::array::from_fn(|i| n * 100 + i as u64));
        call.enter(0, &regs(3));
        let (number, read) = call.get().expect("in a call");
        assert_eq!((number, read.to_words()), (0, regs(3).to_words()));
        call.leave();
        assert!(call.get().is_none());
        // Read while it is written: every word is of the call whose number
        // it comes with. Most calls end at once; each 64th lasts until the
        // reader has looked twice more, so once from start to end within
        // it: that look finds it, however the two are scheduled.
        let (looks, met) = (AtomicU32::new(0), AtomicU32::new(0));
        let done = core::sync::atomic::AtomicBool::new(false);
        const LONG: u32 = 1000;
        std::thread::scope(|s| {
            let reader = s.spawn(|| {
                while !done.load(Ordering::Acquire) {
                    let found = call.get();
                    if let Some((number, read)) = &found {
                        assert_eq!(read.to_words(), regs(u64::from(*number)).to_words());
                        met.fetch_add(1, Ordering::Relaxed);
                    }
                    looks.fetch_add(1, Ordering::Release);
                    if found.is_some() {
                        std::thread::yield_now(); // the writer may wait for the look
                    }
                }
            });
            for n in 1..=LONG * 64 {
                call.enter(n, &regs(u64::from(n)));
                if n % 64 == 0 {
                    let from = looks.load(Ordering::Acquire);
                    while looks.load(Ordering::Acquire) < from + 2 && !reader.is_finished() {
                        std::thread::yield_now();
                    }
                }
                call.leave();
            }
            done.store(true, Ordering::Release);
        });
        let met = met.into_inner();
        assert!(met >= LONG, "{met} of {LONG} calls in progress were found");
    }

    #[test]
    fn base_priority_increments() {
        assert_eq!(base_priority(0), Some(8));
        assert_eq!(base_priority(2), Some(10));
        assert_eq!(base_priority(-2), Some(6));
        assert_eq!(base_priority(15), Some(15));
        assert_eq!(base_priority(-15), Some(1));
        assert_eq!(base_priority(3), None);
        for increment in [-15, -2, -1, 0, 1, 2, 15] {
            let base = base_priority(increment).unwrap();
            assert_eq!(base_increment(base, false), increment);
        }
    }

    /// What a parked thread's deadline line says, which is read from the
    /// NT timeout the waiting call points at: negative counts 100 ns
    /// units from when the call began, zero waits not at all. (An
    /// absolute one prints the system time beside it, which belongs to a
    /// running kernel and not to a host test.)
    #[test]
    fn a_waits_deadline_reads_as_nt_gives_it() {
        assert_eq!(
            alloc::format!("{}", Deadline(-10_000_000_000)),
            "its wait gives up after 1000000 ms (from when the call began)"
        );
        assert_eq!(
            alloc::format!("{}", Deadline(-10_000)),
            "its wait gives up after 1 ms (from when the call began)"
        );
        assert_eq!(alloc::format!("{}", Deadline(0)), "its wait does not wait at all (a poll)");
    }

    /// Which argument of each waiting call points at its timeout: the
    /// last one in every case, and nothing for a call that has none, so
    /// the dump cannot read another argument as a deadline.
    #[test]
    fn a_waits_timeout_is_its_last_argument() {
        assert_eq!(timeout_arg("NtWaitForSingleObject"), Some(2));
        assert_eq!(timeout_arg("NtWaitForMultipleObjects"), Some(4));
        assert_eq!(timeout_arg("NtWaitForKeyedEvent"), Some(3));
        assert_eq!(timeout_arg("NtDelayExecution"), Some(1));
        assert_eq!(timeout_arg("NtReadFile"), None);
    }
}
