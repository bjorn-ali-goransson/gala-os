//! Carrying programs across a kernel handover (ROADMAP R9 milestones (b)
//! and (c), ARCHITECTURE "Programs across a handover"): the running kernel
//! brings every thread of every program to a safe point, writes the
//! programs down as data (`programs`' formats), and the next kernel
//! rebuilds the objects, the address spaces (the user pages stay in their
//! frames, image pages are laid out again from their files) and the
//! threads (ARCHITECTURE invariants 1 and 2).
//!
//! Safe points: a thread returning to user mode waits on the way
//! (`thread::hold_for_handover`; one in user mode gets there at its next
//! timer tick, one in a system call when the call returns) with its full
//! user context (every register, the x87/SSE state) kept as data; a thread
//! blocked in a call that has done nothing yet (a wait, a synchronous pipe
//! read, `syscalls::restart_as`; of a signal and wait, the wait) stays
//! blocked and makes the call again in the next kernel with its absolute
//! deadline; a suspended thread, or one
//! created suspended, is carried as it is.
//!
//! What cannot be carried yet makes the handover refuse, before the point
//! of no return, with the reason (`Refusal`): threads blocked in other
//! system calls (or that never get to a safe point), terminating threads,
//! impersonation; console windows, jobs; object directories, the AFD
//! device and the other object kinds not listed in `programs`;
//! asynchronous pipe I/O in flight, writable views of files; files a
//! program wrote (without `persist`) or that complete to a port.
//!
//! Sockets (milestone (e)): once the threads are stopped the network is
//! stopped too (`net::tcp::stop`), and every AFD endpoint is written down
//! with its kernel socket and pending requests (`handover::sockets`).

use alloc::vec::Vec;
use core::fmt;

use super::clipboard;
use super::consoles;
use super::desktop;
use super::programs::{
    self, ApcRec, EventRec, ExitedThreadRec, FileRec, FileSectionRec, HandleRec, ImageSectionRec,
    MutantRec, ObjectHead, PacketRec, PageKind, PageRec, PipeEndRec, PipeRec, ProcessRec,
    SectionRec, SemaphoreRec, ThreadRec, TimerRec, TokenRec, ViewRec, thread_state,
};
use super::record::{self, Range, Reader, Record, Wide, Writer, tag};
use super::registry;
use super::sockets::{self, RequestRec, SocketRec};
use crate::mm::PAGE_SIZE;
use crate::mm::frame::Frame;
use crate::mm::heap::{AllocError, KArc, TryVec};
use crate::net::tcp;
use crate::nt::object::{
    CompletionPacket, CompletionQueue, Event, EventType, HandleEntry, IoCompletion, KObject,
    Mutant, MutantState, ObjectBody, ObjectRef, Semaphore, Timer, TimerState,
};
use crate::nt::platform::{self, UserRegs, XState};
use crate::nt::process::{self, Process};
use crate::nt::section::ImageLayout;
use crate::nt::status::NtStatus;
use crate::nt::thread::{Resume, UserApc};
use crate::nt::wait::Dispatcher;
use crate::nt::winsta::CarriedConnection;
use crate::nt::{
    afd, file, keyed_event, keyed_mutex, kuser, namespace, pipe, section, syscalls, thread, vad,
};
use crate::sched::{self, UserWait};
use crate::sync::IrqMutex;

/// How long the programs may take to reach safe points.
const QUIET_MS: u64 = 3000;

/// STATUS_SUCCESS, as a finished system call returns it (rax).
const SUCCESS: u64 = 0;

/// Why programs cannot be carried (the handover is not done).
#[derive(Clone, Copy, Debug)]
pub enum Refusal {
    /// A thread that does not stop where it can be carried.
    Thread {
        pid: u64,
        tid: u64,
        why: &'static str,
        call: Option<&'static str>,
    },
    /// A process holds something not carried yet.
    Process {
        pid: u64,
        what: &'static str,
    },
    /// Kernel state the programs depend on is not carried yet.
    Kernel(&'static str),
    NoMemory,
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Refusal::Thread { pid, tid, why, call: Some(call) } => {
                write!(f, "thread {tid} of process {pid} {why} ({call})")
            }
            Refusal::Thread { pid, tid, why, call: None } => {
                write!(f, "thread {tid} of process {pid} {why}")
            }
            Refusal::Process { pid, what } => write!(f, "process {pid} has {what}"),
            Refusal::Kernel(what) => f.write_str(what),
            Refusal::NoMemory => f.write_str("out of memory"),
        }
    }
}

impl From<AllocError> for Refusal {
    fn from(_: AllocError) -> Self {
        Refusal::NoMemory
    }
}

/// A live thread, as carried.
struct ThreadState {
    object: ObjectRef,
    snap: thread::Snapshot,
    resume: Resume,
    apcs: Vec<UserApc>,
}

struct ProcessState {
    process: KArc<Process>,
    pages: Vec<PageRec>,
    views: Vec<ViewRec>,
    handles: Vec<HandleRec>,
    /// Its connection to a window station and desktops, unless it has
    /// none (`winsta::Connection`, as a new process has it).
    ui: Option<CarriedConnection<ObjectRef>>,
}

/// The programs, collected with their threads stopped (`collect`).
pub struct Programs {
    processes: Vec<ProcessState>,
    threads: Vec<ThreadState>,
    /// Object `id` is `objects[id - 1]`.
    objects: Vec<ObjectRef>,
    /// Timers' states as they were when the threads stopped (the timer
    /// worker goes on until the jump: a timer firing after this fires
    /// again, at once, in the next kernel).
    timers: Vec<(u32, TimerState)>,
    /// The pipes the pipe ends reach (PipeRec::index is the place + 1).
    pipes: Vec<KArc<pipe::Pipe>>,
    /// Frames of owned pages and section pages, sorted.
    frames: Vec<u64>,
    /// Milestone (e): the TCP stack (stopped) and the AFD endpoints, by
    /// object id; None and empty when no program holds a socket.
    net: Option<tcp::CarriedStack>,
    sockets: Vec<SocketRec>,
    /// The sessions' desktops (None when no session has one,
    /// `handover::desktop`).
    desktops: Option<desktop::Desktops<ObjectRef>>,
    /// Console sessions and the next session id (None: no session is
    /// carried).
    consoles: Option<(Vec<crate::nt::conhost::Carried<ObjectRef>>, u32)>,
    /// What the next kernel's boot would not make again of the registry
    /// (`handover::registry`).
    registry: registry::Changes,
    /// The key objects reached, with their watches (objects by id).
    keys: Vec<registry::Key>,
    /// The window stations' clipboards anyone used (`handover::clipboard`).
    clipboards: Vec<clipboard::Board>,
    /// Remote assistance under way (ASSIST, `handover::assist`).
    assists: Vec<super::assist::Assist>,
    /// The wlanapi sessions, the interface's connection and the
    /// desktops' network icons (`handover::wifi`).
    wifi: super::wifi::Wifi,
    /// The Linux processes' own state (`lx::carry`, the LX_* sections).
    linux: super::linux::Linux,
}

impl Programs {
    pub fn process_count(&self) -> usize {
        self.processes.len()
    }

    pub fn thread_count(&self) -> usize {
        self.threads.len()
    }

    /// Threads stopped in user mode (interrupted or on their way back).
    pub fn user_mode_count(&self) -> usize {
        self.threads.iter().filter(|t| matches!(t.resume, Resume::User { .. })).count()
    }

    pub fn frame_count(&self) -> usize {
        self.frames.len()
    }

    pub fn object_count(&self) -> usize {
        self.objects.len()
    }

    /// Sockets carried: (endpoints, TCP connections, listeners, UDP
    /// sockets).
    pub fn socket_counts(&self) -> (usize, usize, usize, usize) {
        let mut conns = self.net.as_ref().map_or(0, |n| n.lingering.len());
        let (mut listeners, mut udp) = (0, 0);
        for s in &self.sockets {
            match s.entry.as_ref().map(|e| &e.kind) {
                Some(tcp::CarriedKind::Conn { .. }) => conns += 1,
                Some(tcp::CarriedKind::Listener { ready, opening, .. }) => {
                    listeners += 1;
                    conns += ready.len() + opening.len();
                }
                Some(tcp::CarriedKind::Udp { .. }) => udp += 1,
                _ => {}
            }
        }
        (self.sockets.len(), conns, listeners, udp)
    }

    /// The extended state the threads carry (XCR0 bits): what this kernel
    /// enables (x87, SSE, AVX, AVX-512 where the CPU has it); the next
    /// kernel's note must say it restores all of it.
    pub fn xstate(&self) -> u64 {
        if self.threads.is_empty() { 0 } else { platform::xstate_enabled() }
    }
}

/// Lets the programs run again (a refused or failed handover).
pub fn release() {
    crate::nt::pagefile::hold(false);
    tcp::restart();
    sched::freeze_users(false);
    // Linux calls block again (before the held threads go: a call they
    // make again would be stopped at once).
    crate::lx::carry::stop(false);
    thread::hold_for_handover(false);
}

/// Stops the programs and collects them: Ok(None) if there are none;
/// Err with the reason (the programs run on) if they cannot be carried.
/// On Ok(Some) the threads stay stopped: the handover goes on, or
/// `release` lets them run.
///
/// For a sleep (`sleep`), a thread waiting in the NtInitiatePowerAction
/// that asked for it has what it waits for once the machine wakes: it is
/// carried as having returned STATUS_SUCCESS.
pub fn collect(sleep: bool) -> Result<Option<Programs>, Refusal> {
    FOR_SLEEP.store(sleep, core::sync::atomic::Ordering::Relaxed);
    let processes = process::running()?;
    if processes.is_empty() {
        return Ok(None);
    }
    if crate::clockctl::armed() {
        return Err(Refusal::Kernel("clock control is on (its state is not carried)"));
    }
    // A D3DKMT keyed mutex lives in a table of the kernel's own, not in
    // an object a program holds a handle to, so there is nothing to
    // write into the record yet: the programs that have one stay put
    // (nt::keyed_mutex, ROADMAP GPU).
    if let Some(pid) = keyed_mutex::any_open() {
        return Err(Refusal::Process {
            pid,
            what: "a D3DKMT keyed mutex open (its state is not carried)",
        });
    }
    // The same for a shared texture: the resource table is the kernel's
    // own, and the global handles programs hold name entries in it
    // (nt::sharedgpu, ROADMAP GPU).
    if crate::nt::sharedgpu::any_open() {
        return Err(Refusal::Kernel("a shared GPU resource is registered (it is not carried)"));
    }
    // Nothing goes to the page file while the programs are carried.
    crate::nt::pagefile::hold(true);
    let collected = wait_quiet().and_then(|threads| collect_stopped(&processes, threads));
    if collected.is_err() {
        release();
    }
    collected.map(Some)
}

/// Whether the programs are being carried across a sleep (`collect`).
static FOR_SLEEP: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// When `wait_quiet` last began to stop the programs (raw monotonic ns;
/// 0: never): from then on a thread whose wait ends does not get back to
/// user mode (`hold_for_handover`), so a sleep due then is late from
/// there. The record's log line says how long before it that was.
static STOPPED_AT_NS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
/// The same in the tick count (the record's STOPPED section).
static STOPPED_AT_TICKS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// The tick count when the programs were stopped for this handover.
pub fn stopped_ticks() -> Option<u64> {
    match STOPPED_AT_NS.load(core::sync::atomic::Ordering::Relaxed) {
        0 => None,
        _ => Some(STOPPED_AT_TICKS.load(core::sync::atomic::Ordering::Relaxed)),
    }
}

/// Milliseconds since the programs were stopped for a handover (None if
/// they were not).
pub fn stopped_ms() -> Option<u64> {
    match STOPPED_AT_NS.load(core::sync::atomic::Ordering::Relaxed) {
        0 => None,
        at => Some(crate::time::raw_monotonic_ns().saturating_sub(at) / 1_000_000),
    }
}

/// Brings every thread of a program to a safe point and stops it there
/// (they stay stopped on success), returning them as they were then.
/// Threads returning to user mode wait on the way (`hold_for_handover`);
/// the rest must be blocked in a call that can be made again. The
/// scheduler is only frozen once all are there (a thread frozen on its
/// way to its safe point would never reach it); a thread woken in between
/// is caught by the check after freezing. Once frozen, a thread can still
/// be woken (a timer, an event): it is queued but does not run, so its
/// wait has consumed nothing.
fn wait_quiet() -> Result<Vec<ThreadState>, Refusal> {
    STOPPED_AT_TICKS.store(crate::time::raw_ticks(), core::sync::atomic::Ordering::Relaxed);
    STOPPED_AT_NS
        .store(crate::time::raw_monotonic_ns().max(1), core::sync::atomic::Ordering::Relaxed);
    thread::hold_for_handover(true);
    // Linux threads blocked in a call: woken, the call made again once
    // they go on (`lx::carry`), held on their way to user mode.
    crate::lx::carry::stop(true);
    let until = crate::time::SpinDeadline::after_ns(QUIET_MS * 1_000_000);
    loop {
        let mut check = check_threads().map(drop);
        if check.is_ok() {
            sched::freeze_users(true);
            let stopped = if sched::users_quiet() { check_threads() } else { Err(None) };
            match stopped {
                Ok(threads) => return Ok(threads),
                Err(why) => check = Err(why),
            }
            sched::freeze_users(false);
        }
        match check {
            Err(why) if until.passed() => {
                return Err(why.unwrap_or(Refusal::Thread {
                    pid: 0,
                    tid: 0,
                    why: "still runs on a CPU",
                    call: None,
                }));
            }
            _ => sched::sleep_ms(2),
        }
    }
}

/// A carried thread's x87/SSE/AVX state: the FXSAVE part, and the XSAVE
/// area past it (THREADS version 3's blob) when it was saved under the
/// XCR0 this kernel enables. Other extended state cannot be restored here
/// (the running kernel checked the note, `version::agree_xstate`, but this
/// kernel chose its XCR0 on this CPU): the programs are refused.
fn carried_xstate(t: &ThreadRec<'_>) -> Result<XState, NtStatus> {
    let mut state = XState::from_legacy(&t.fx);
    if t.xstate == programs::XSTATE_LEGACY && t.extended.is_empty() {
        return Ok(state);
    }
    let enabled = platform::xstate_enabled();
    let len = platform::xstate::size_of(enabled) - 512;
    if t.xstate != enabled || t.extended.len() < len {
        warn!(
            "handover: thread {} carried under XCR0 {:#x} ({} bytes), this kernel enables {:#x}",
            t.tid,
            t.xstate,
            t.extended.len(),
            enabled
        );
        return Err(NtStatus::NOT_SUPPORTED);
    }
    let legacy_bv = state.bv();
    state.bytes_mut()[512..512 + len].copy_from_slice(&t.extended[..len]);
    state.set_bv(state.bv() | legacy_bv);
    Ok(state)
}

/// Every live thread as carried, or why one cannot be (yet).
fn check_threads() -> Result<Vec<ThreadState>, Option<Refusal>> {
    let mut out = Vec::new();
    for object in thread::all().map_err(|_| Some(Refusal::NoMemory))? {
        let Some(snap) = thread::snapshot(&object) else { continue };
        let refuse =
            |why, call| Some(Refusal::Thread { pid: snap.process.id, tid: snap.id, why, call });
        let Some(sched_id) = snap.sched else { return Err(refuse("has not started", None)) };
        // An x64 thread on the aarch64 kernel runs in the interpreter,
        // whose state (its registers in the carrier, the place it is in)
        // a handover does not carry.
        if snap.process.guest != crate::nt::abi::Guest::Native {
            return Err(refuse("runs x64 code in the interpreter", None));
        }
        if snap.terminating {
            return Err(refuse("is terminating", None));
        }
        let (state, fx) = sched::user_wait(sched_id);
        if snap.parked.as_ref().is_some_and(|p| p.early) {
            return Err(refuse("has a context set for when its system call returns", None));
        }
        let resume = if let Some(h) = &snap.held {
            // On its way back to user mode: every register.
            Resume::User { regs: h.regs, fx: h.fx.clone() }
        } else if let (Some(p), true) = (&snap.parked, snap.suspended > 0) {
            // Suspended on its way back to user mode.
            Resume::User { regs: p.regs, fx: p.fx.clone() }
        } else if let Some((number, regs)) = snap.in_syscall
            && number == syscalls::NT_INITIATE_POWER_ACTION
            && FOR_SLEEP.load(core::sync::atomic::Ordering::Relaxed)
            && let (UserWait::Waiting(_), Some(fx)) = (state, fx.clone())
        {
            // The sleep it asked for: done once the machine wakes.
            let done = platform::SyscallFrame::from_regs(&regs, SUCCESS).return_regs();
            Resume::User { regs: done, fx }
        } else if let Some((number, regs)) = snap.in_syscall {
            let call = Some(syscalls::service_name(number));
            let Some((number, regs)) = syscalls::restart_as(&snap.process, number, &regs) else {
                return Err(refuse("is in a system call that cannot be made again", call));
            };
            let (UserWait::Waiting(deadline), Some(fx)) = (state, fx) else {
                return Err(refuse("is not blocked yet", call));
            };
            Resume::Syscall { number, regs, fx, deadline }
        } else if !snap.entered && snap.suspended > 0 && matches!(state, UserWait::Waiting(_)) {
            Resume::Start { regs: snap.start }
        } else if let Some(n) = snap.lx_call
            && matches!(state, UserWait::Waiting(_))
        {
            // Blocked in a Linux call outside `lx::wait` (an NT wait
            // through lx::ntio, a vfork's parent): nothing stops it.
            let call = Some(crate::lx::syscalls::name(n).unwrap_or("a Linux system call"));
            return Err(refuse("is blocked in a Linux call a handover does not stop", call));
        } else {
            return Err(refuse("runs user code", None));
        };
        let apcs = thread::queued_apcs(&object).map_err(|_| Some(Refusal::NoMemory))?;
        let object = object.clone();
        out.try_push(ThreadState { object, snap, resume, apcs })
            .map_err(|_| Some(Refusal::NoMemory))?;
    }
    keyed_event_waits(&mut out)?;
    Ok(out)
}

/// Threads blocked in a keyed event call whose partner has already come
/// (paired, woken, not yet run) have finished their call: they are
/// carried as returning STATUS_SUCCESS, not as making it again. A thread
/// still unpaired makes its call again.
fn keyed_event_waits(threads: &mut [ThreadState]) -> Result<(), Option<Refusal>> {
    for i in 0..threads.len() {
        let Resume::Syscall { number, regs, ref fx, .. } = threads[i].resume else { continue };
        let Some(release) = syscalls::keyed_event_kind(number) else { continue };
        let process = threads[i].snap.process.clone();
        let guest = process.guest;
        let (handle, key) = (call_arg(guest, &regs, 0), call_arg(guest, &regs, 1));
        let object = if handle == 0 {
            keyed_event::system().map_err(|_| Some(Refusal::NoMemory))?
        } else {
            let entry = process.handles.lock().get(crate::nt::object::Handle(handle));
            match entry {
                Some(e) => e.object,
                None => continue, // the call fails again the same way
            }
        };
        // The same call by other threads of the process.
        let same = threads
            .iter()
            .filter(|t| {
                KArc::ptr_eq(&t.snap.process, &process)
                    && matches!(t.resume, Resume::Syscall { number: n, regs: r, .. }
                        if n == number && call_arg(guest, &r, 0) == handle
                            && call_arg(guest, &r, 1) == key)
            })
            .count();
        let unpaired = keyed_event::unpaired(&object, key, release, process.id);
        if unpaired == same {
            continue;
        }
        if unpaired != 0 {
            // Which of them was paired cannot be told.
            return Err(Some(Refusal::Thread {
                pid: process.id,
                tid: threads[i].snap.id,
                why: "was paired in a keyed event with others still waiting",
                call: Some(syscalls::service_name(number)),
            }));
        }
        // Finished: returns STATUS_SUCCESS as the call's return to user
        // mode would (x86-64's SYSRET: rcx = rip, r11 = rflags).
        let done = platform::SyscallFrame::from_regs(&regs, SUCCESS).return_regs();
        let fx = fx.clone();
        threads[i].resume = Resume::User { regs: done, fx };
    }
    Ok(())
}

fn collect_stopped(
    processes: &[KArc<Process>],
    threads: Vec<ThreadState>,
) -> Result<Programs, Refusal> {
    let mut p = Programs {
        processes: Vec::new(),
        threads: Vec::new(),
        objects: Vec::new(),
        timers: Vec::new(),
        pipes: Vec::new(),
        frames: Vec::new(),
        net: None,
        sockets: Vec::new(),
        desktops: None,
        consoles: None,
        registry: registry::Changes { whole: false, ops: Vec::new() },
        keys: Vec::new(),
        clipboards: Vec::new(),
        assists: Vec::new(),
        wifi: super::wifi::Wifi::default(),
        linux: super::linux::Linux::default(),
    };
    // The network stops before anything is written down: from here no
    // frame is taken and nothing acknowledged that the record would not
    // hold (peers send again what was not acknowledged).
    if !tcp::stop(NET_STOP_MS) {
        return Err(Refusal::Kernel("the network did not stop"));
    }
    let stopped_ns = crate::time::raw_monotonic_ns();
    // Live threads' objects first (handles to them name these ids).
    for t in &threads {
        if !processes.iter().any(|q| KArc::ptr_eq(q, &t.snap.process)) {
            return Err(Refusal::Process { pid: t.snap.process.id, what: "ended" });
        }
        id_of(&mut p.objects, &t.object)?;
    }
    for t in &threads {
        if let Some(token) = impersonation_of(&t.object) {
            id_of(&mut p.objects, &token)?;
        }
    }
    p.threads = threads;
    for process in processes {
        let state = collect_process(&mut p, process)?;
        p.processes.try_push(state)?;
    }
    // The Linux processes' own state, each thread's pointers from the
    // scheduler (where a stopped thread's are kept).
    let sched_of =
        |tid: u64| p.threads.iter().find(|t| t.snap.id == tid).and_then(|t| t.snap.sched);
    let object_id =
        |o: &ObjectRef| p.objects.iter().position(|x| KArc::ptr_eq(x, o)).map(|i| i as u32 + 1);
    p.linux = crate::lx::carry::collect(
        processes,
        |tid| sched_of(tid).and_then(sched::user_bases_of),
        object_id,
    )
    .map_err(|r| match r {
        crate::lx::carry::Refuse::NoMemory => Refusal::NoMemory,
        crate::lx::carry::Refuse::Process(pid, what) => Refusal::Process { pid, what },
    })?;
    // The desktops, whose events and surfaces' sections are carried with
    // the programs' objects.
    collect_desktops(&mut p)?;
    collect_consoles(&mut p)?;
    collect_clipboards(&mut p)?;
    p.assists = super::assist::collect()?;
    // Every object reached: what it needs (objects it names get ids too,
    // so the list grows while it is walked), and its frames.
    let mut i = 0;
    while let Some(object) = p.objects.get(i).cloned() {
        i += 1;
        for needed in needs(&object)? {
            id_of(&mut p.objects, &needed)?;
        }
        let mut frames = Vec::new();
        match check_object(&p, &object, &mut frames) {
            Ok(()) => p.frames.try_extend_from_slice(&frames)?,
            Err(Some(what)) => return Err(Refusal::Process { pid: owner_of(&p, &object), what }),
            Err(None) => return Err(Refusal::NoMemory),
        }
        if let ObjectBody::Timer(t) = &object.body {
            let mut state = t.state.lock().clone();
            // A disarmed timer's routine is not carried: it only named
            // where its last APC was queued (`nt::timer`), and queued
            // APCs are carried without their timer.
            if state.due.is_none() {
                state.apc = None;
            }
            p.timers.try_push((i as u32, state))?;
        }
        if let ObjectBody::Pipe(end) = &object.body
            && !p.pipes.iter().any(|q| KArc::ptr_eq(q, end.pipe()))
        {
            p.pipes.try_push(end.pipe().clone())?;
        }
    }
    p.frames.sort_unstable();
    p.frames.dedup();
    collect_wifi(&mut p)?;
    log_made_stations(&p.objects);
    collect_sockets(&mut p, stopped_ns)?;
    collect_registry(&mut p)?;
    Ok(p)
}

/// The Wi-Fi state (`handover::wifi`): every wlanapi session reached,
/// the interface's connection, and each desktop's network icon with its
/// agent (a program carried as any other), each logged. What cannot be
/// carried now (a connection being made, a trial under way) refuses.
fn collect_wifi(p: &mut Programs) -> Result<(), Refusal> {
    use crate::nt::wlan;
    if let Some(why) = wlan::handover_refusal() {
        return Err(Refusal::Kernel(why));
    }
    for (i, object) in p.objects.iter().enumerate() {
        let ObjectBody::WlanFile(f) = &object.body else { continue };
        let owner = owner_of(p, object);
        let s = wlan::carry_session(f).map_err(|status| match status {
            NtStatus::NO_MEMORY => Refusal::NoMemory,
            _ => Refusal::Process { pid: owner, what: "a wlanapi session that is closing" },
        })?;
        crate::info!(
            "handover: carrying wlanapi session {} of process {}: sources {:#x}, {} queued, {} \
             dropped",
            s.id,
            s.pid,
            s.sources,
            s.notes.len(),
            s.dropped
        );
        p.wifi.sessions.try_push((i as u32 + 1, s))?;
    }
    let desks = crate::nt::session::desks().map_err(|_| Refusal::NoMemory)?;
    for desk in &desks {
        let Some((agent, state)) = crate::nt::desktop::carry_wifi(&desk.shell) else { continue };
        if !p.processes.iter().any(|s| s.process.id == agent) {
            return Err(Refusal::Kernel("the Wi-Fi agent is not among the programs carried"));
        }
        let mut words = [0u8; 160];
        let n = crate::nt::desktop::wifi_words(state.as_ref(), &mut words);
        crate::info!(
            "handover: carrying session {}'s network icon: agent pid {agent}, {}",
            desk.session,
            core::str::from_utf8(&words[..n]).unwrap_or("?")
        );
        p.wifi.icons.try_push(super::wifi::Icon { session: desk.session, agent, state })?;
    }
    p.wifi.wlan = wlan::carry().map_err(|status| match status {
        NtStatus::NO_MEMORY => Refusal::NoMemory,
        _ => Refusal::Kernel("a Wi-Fi connection being made"),
    })?;
    if let Some(c) = &p.wifi.wlan {
        match &c.link {
            Some(l) => crate::info!(
                "handover: carrying the wireless interface: connected with profile {} (BSS {}), \
                 {} session(s) opened so far; the next kernel joins again",
                ShownPath(&l.profile),
                l.bss,
                c.opened
            ),
            None => crate::info!(
                "handover: carrying the wireless interface: not connected, {} session(s) opened \
                 so far",
                c.opened
            ),
        }
    }
    Ok(())
}

/// The key objects reached (by their keys' full names, with their
/// watches) and the registry's changes the next kernel's boot would not
/// make again: every volatile key, and without a change log (`persist`)
/// every key made or changed since boot and the boot keys deleted.
fn collect_registry(p: &mut Programs) -> Result<(), Refusal> {
    let mut keys = Vec::new();
    for i in 0..p.objects.len() {
        let ObjectBody::Key(k) = &p.objects[i].body else { continue };
        let owner = owner_of(p, &p.objects[i]);
        let (deleted, path) = crate::nt::registry::with(|r| {
            if r.is_deleted(k.id) {
                Ok((true, Vec::new()))
            } else {
                Ok((false, r.full_name(k.id)?))
            }
        })
        .map_err(|_| Refusal::Process { pid: owner, what: "a registry key whose name is gone" })?;
        let watch = match crate::nt::regnotify::carry(k.owner()) {
            Ok(w) => w,
            Err(what) => return Err(Refusal::Process { pid: owner, what }),
        };
        // Reached with the key object (`needs`): its ids are there.
        let watch = match watch {
            Some(w) => Some(w.map(|o| Ok(p.id(&o))).map_err(|_| Refusal::NoMemory)?),
            None => None,
        };
        keys.try_push(registry::Key {
            object: i as u32 + 1,
            deleted,
            path,
            opened_as: crate::mm::heap::try_to_vec(&k.name)?,
            watch,
        })?;
    }
    // Without a change log (`persist`) the next kernel's registry is its
    // boot's: everything since boot goes with the record.
    let mut ops = Vec::new();
    let mut whole = false;
    crate::nt::registry::with(|r| {
        whole = !r.recording;
        r.carry_each(whole, |op, volatile| {
            ops.try_push((op, volatile)).map_err(|_| NtStatus::NO_MEMORY)
        })
    })
    .map_err(|_| Refusal::NoMemory)?;
    p.registry = registry::Changes { whole, ops };
    let (k, v, vol, gone) = registry::counts(&p.registry);
    if !p.registry.ops.is_empty() {
        crate::info!(
            "handover: carrying the registry's changes since boot: {k} key(s) ({vol} volatile) and \
             {v} value(s), {gone} boot key(s) deleted{}",
            if whole { "" } else { " (the volatile keys: the disk's log keeps the rest)" }
        );
    }
    if !keys.is_empty() {
        let deleted = keys.iter().filter(|k| k.deleted).count();
        let watches = keys.iter().filter_map(|k| k.watch.as_ref());
        let (mut n, mut waiting, mut kept) = (0, 0, 0);
        for w in watches {
            n += 1;
            waiting += w.requests.len();
            kept += usize::from(w.changed);
        }
        crate::info!(
            "handover: carrying {} open registry key(s) ({deleted} deleted), {n} change \
             notification(s) ({waiting} request(s) waiting, {kept} change(s) kept)",
            keys.len()
        );
    }
    p.keys = keys;
    Ok(())
}

/// How long the net thread may take to stop.
const NET_STOP_MS: u64 = 1000;

/// The programs' sockets as data (milestone (e)): every AFD endpoint
/// collected, its kernel socket and pending requests, and the stack's own
/// state if there is any socket.
fn collect_sockets(p: &mut Programs, stopped_ns: u64) -> Result<(), Refusal> {
    for i in 0..p.objects.len() {
        let ObjectBody::Socket(endpoint) = &p.objects[i].body else { continue };
        let owner = owner_of(p, &p.objects[i]);
        let refuse = |what| Refusal::Process { pid: owner, what };
        // The record writes IPv4 addresses (ROADMAP N3: IPv6 sockets
        // across a handover are a step of their own).
        if matches!(endpoint.state.transport, afd::Transport::Tcp6 | afd::Transport::Udp6) {
            return Err(refuse("an IPv6 socket"));
        }
        let c = afd::carry(&endpoint.state).map_err(|_| Refusal::NoMemory)?;
        let entry = match c.socket {
            Some(id) => Some(tcp::carry_entry(id).map_err(|e| match e {
                tcp::NetError::NoMemory => Refusal::NoMemory,
                // Only the handover's card is carried (`tcp::carry_entry`).
                tcp::NetError::Unreachable => {
                    refuse("a socket on a second network card (only the first card's are carried)")
                }
                _ => refuse("a socket whose connection cannot be written down"),
            })?),
            None => None,
        };
        let mut requests = Vec::new();
        for q in &c.requests {
            if !p.processes.iter().any(|s| KArc::ptr_eq(&s.process, &q.process)) {
                return Err(refuse("a socket request of a process that is not carried"));
            }
            let mut endpoints = Vec::new();
            for (handle, state, events) in &q.endpoints {
                let id = p
                    .objects
                    .iter()
                    .position(|o| matches!(&o.body, ObjectBody::Socket(e) if KArc::ptr_eq(&e.state, state)))
                    .ok_or(refuse("a socket request naming a socket that is not carried"))?;
                endpoints.try_push((*handle, id as u32 + 1, *events))?;
            }
            let mut buffers = Vec::new();
            buffers.try_extend_from_slice(&q.buffers)?;
            let (apc_thread, apc) = match &q.apc {
                Some((thread, a)) => (p.id(thread), [a.routine, a.args[0], a.args[1], a.args[2]]),
                None => (0, [0; 4]),
            };
            requests.try_push(RequestRec {
                kind: q.kind,
                pid: q.process.id,
                iosb: q.iosb,
                event: p.id_opt(&q.event),
                context: q.context,
                apc_thread,
                apc,
                flag: q.flag,
                done: q.done,
                output: q.output,
                output_len: q.output_len,
                receive: q.receive,
                local: q.local,
                buffers,
                endpoints,
                address: q.address,
                address_len: q.address_len,
                to: q.to,
            })?;
        }
        let (port, key) = c.completion.as_ref().map_or((0, 0), |(o, k)| (p.id(o), *k));
        let (select_event, select_mask) = c.select.as_ref().map_or((0, 0), |(o, m)| (p.id(o), *m));
        let rec = SocketRec {
            id: i as u32 + 1,
            transport: c.transport.number(),
            non_blocking: c.non_blocking,
            modes: c.modes,
            port,
            key,
            select_event,
            select_mask,
            recorded: c.recorded,
            signal: c.signal,
            entry,
            requests,
            send_side: c.send_side,
        };
        p.sockets.try_push(rec)?;
    }
    // The stack's own state with the programs' sockets: NT's endpoints'
    // and the Linux processes' TCP sockets (LX_INET).
    if !p.sockets.is_empty() || !p.linux.inets.is_empty() {
        let stack = tcp::carry_stack(stopped_ns).map_err(|_| Refusal::NoMemory)?;
        if stack.lingering.iter().any(|c| c.state.tuple.is_some_and(|(l, _)| l.ip.is_v6())) {
            return Err(Refusal::Kernel("a closing IPv6 connection"));
        }
        p.net = Some(stack);
    }
    Ok(())
}

/// The objects `object` names that must be carried with it: a data
/// section's file, the thread a timer's APC goes to.
fn needs(object: &ObjectRef) -> Result<Vec<ObjectRef>, AllocError> {
    let mut out = Vec::new();
    match &object.body {
        ObjectBody::Section(s) => {
            if let Some((f, _)) = s.mapped_file() {
                out.try_push(f.clone())?;
            }
        }
        ObjectBody::Timer(t) => {
            let state = t.state.lock();
            let apc = state.apc.as_ref().filter(|_| state.due.is_some()).map(|a| a.0.clone());
            drop(state);
            if let Some(thread) = apc {
                out.try_push(thread)?;
            }
        }
        // Its window station (checked with it).
        ObjectBody::Desktop(d) => out.try_push(d.station.clone())?,
        // Its watch's subordinate key, the waiting requests' events and
        // completion routines' threads (a synchronous request refuses the
        // handover in `collect_registry`).
        ObjectBody::Key(k) => {
            if let Ok(Some(w)) = crate::nt::regnotify::carry(k.owner()) {
                if let Some(o) = w.subordinate {
                    out.try_push(o)?;
                }
                for r in w.requests {
                    for o in r.event.into_iter().chain(r.apc.map(|a| a.0)) {
                        out.try_push(o)?;
                    }
                }
            }
        }
        // Its completion port, selected event, requests' events and
        // completion routines' threads.
        ObjectBody::Socket(e) => {
            for o in afd::referenced(&e.state).map_err(|_| AllocError)? {
                out.try_push(o)?;
            }
        }
        _ => {}
    }
    Ok(out)
}

/// The impersonation token thread `object` acts with, if any.
fn impersonation_of(object: &ObjectRef) -> Option<ObjectRef> {
    match &object.body {
        ObjectBody::Thread(t) => t.impersonation.lock().clone(),
        _ => None,
    }
}

/// The id of `object` (assigned on first sight).
fn id_of(objects: &mut Vec<ObjectRef>, object: &ObjectRef) -> Result<u32, AllocError> {
    if let Some(i) = objects.iter().position(|o| KArc::ptr_eq(o, object)) {
        return Ok(i as u32 + 1);
    }
    objects.try_push(object.clone())?;
    Ok(objects.len() as u32)
}

/// The node of the file an image section was made from.
fn image_file(s: &section::Section) -> Option<crate::fs::ramfs::NodeId> {
    let name = s.file_name.as_ref()?;
    let device: Vec<u16> = {
        let mut v = Vec::new();
        for c in file::VOLUME_DEVICE.encode_utf16() {
            v.try_push(c).ok()?;
        }
        v
    };
    let rest = name.strip_prefix(device.as_slice())?;
    let parts = file::components(rest, false).ok()?;
    file::with_fs(|fs| fs.resolve(crate::fs::ramfs::ROOT, &parts)).ok()
}

fn collect_process(p: &mut Programs, process: &KArc<Process>) -> Result<ProcessState, Refusal> {
    let pid = process.id;
    let refuse = |what| Refusal::Process { pid, what };
    // NT and Linux processes are carried (PROCESSES' personality; a
    // Linux process's own state is `lx::carry`'s).
    let linux = process.personality == crate::personality::Personality::Linux;
    if !linux && process.personality != crate::personality::Personality::Nt {
        return Err(refuse("a personality other than NT or Linux"));
    }
    // A WOW64 process's 32-bit side (its address limit, TEB32s, the
    // segment its threads need) is not in the record yet (ROADMAP WOW).
    if process.wow64.is_some() {
        return Err(refuse("32-bit code (WOW64)"));
    }
    if process.job.lock().is_some() {
        return Err(refuse("a job"));
    }
    // The package's directory of named objects is not in the record yet.
    if process.container().is_some() {
        return Err(refuse("an app container"));
    }
    // A service's process: the SCM's record of it (its status, its
    // dispatcher's request slot) is not carried yet.
    if crate::nt::scm_run::runs_service(pid) {
        return Err(refuse("a service the SCM started"));
    }
    // The executable is laid out again from its file (a Linux process's
    // image pages are its own: its program is checked by `lx::carry`).
    if !linux {
        let exe = process::open_program(process.path).map_err(|_| refuse("no executable file"))?;
        if !matches!(&exe.body, ObjectBody::File(f) if file::survives_handover(f.node)) {
            return Err(refuse("an executable that the next kernel would not find"));
        }
        drop(exe);
    }
    // Section views (their sections are checked with the other objects).
    let mut views = Vec::new();
    let mut view_sections = Vec::new();
    for v in process.views.lock().iter() {
        view_sections.try_push(v.section.clone())?;
        views.try_push((v.base, v.size, v.offset))?;
    }
    // A Linux file mapping's section (it keeps a Linux open file
    // description) is written down by `lx::carry` (LX_MAPS, by the id
    // given here); its anonymous shared memory is a plain section. A
    // Linux process has no other kind.
    if linux
        && view_sections.iter().any(|s| {
            matches!(&s.body, ObjectBody::Section(s)
                if !s.is_anonymous() && s.linux_file().is_none())
        })
    {
        return Err(refuse("a view of a section that is neither memory nor a Linux file"));
    }
    let mut view_recs = Vec::new();
    for ((base, size, offset), s) in views.iter().zip(&view_sections) {
        let section = id_of(&mut p.objects, s)?;
        view_recs.try_push(ViewRec { base: *base, size: *size, offset: *offset, section })?;
    }
    // The image layout of the view at `va`, and the view's base.
    let image_view = |va: u64| -> Option<(&KArc<ImageLayout>, u64)> {
        let i = views.iter().position(|&(b, s, _)| (b..b + s).contains(&va))?;
        match &view_sections[i].body {
            ObjectBody::Section(s) => s.image.as_ref().map(|l| (l, views[i].0)),
            _ => None,
        }
    };
    // The pages, as the page tables have them: those in the page file
    // first brought back (the record carries memory only).
    crate::nt::pagefile::bring_back(process)
        .map_err(|_| refuse("pages in the page file that do not fit in memory"))?;
    let mut raw: Vec<(u64, Frame, crate::mm::paging::PageFlags)> = Vec::new();
    let mut full = false;
    let space_of = process.space_now().ok_or(refuse("no address space (it has exited)"))?;
    space_of.lock().for_each_page(|va, frame, flags| {
        if raw.try_push((va, frame, flags)).is_err() {
            full = true;
        }
    });
    if full {
        return Err(Refusal::NoMemory);
    }
    let (image_base, image_size) = process.image;
    let layout =
        if linux { None } else { Some(process.layout().ok_or(refuse("no PE image layout"))?) };
    let mut pages = Vec::new();
    pages.try_reserve_exact(raw.len()).map_err(|_| Refusal::NoMemory)?;
    for &(va, frame, flags) in &raw {
        let page = if !flags.borrowed {
            p.frames.try_push(frame.number())?;
            PageRec { va, value: frame.number(), kind: PageKind::Owned, flags }
        } else if va == kuser::ADDRESS {
            PageRec { va, value: 0, kind: PageKind::SharedData, flags }
        } else if let Some(layout) = &layout
            && (image_base..image_base + image_size).contains(&va)
            && layout.resident_frame(((va - image_base) / PAGE_SIZE) as usize) == Some(frame)
        {
            PageRec { va, value: (va - image_base) / PAGE_SIZE, kind: PageKind::Image, flags }
        } else if let Some((l, base)) = image_view(va) {
            let index = ((va - base) / PAGE_SIZE) as usize;
            if l.view_frame(index, base, false) != Some(frame) {
                return Err(refuse("a DLL page the handover cannot carry"));
            }
            PageRec { va, value: index as u64, kind: PageKind::ImageView, flags }
        } else if section::frame_for(process, va).is_some_and(|p| p.frame == frame) {
            PageRec { va, value: 0, kind: PageKind::Section, flags }
        } else {
            return Err(refuse("a mapped page the handover cannot carry"));
        };
        let _ = pages.try_push(page);
    }
    // The primary token.
    let token = process.token.lock().clone();
    id_of(&mut p.objects, &token)?;
    // Handles.
    let mut entries: Vec<(u64, HandleEntry)> = Vec::new();
    for (h, e) in process.handles.lock().iter() {
        entries.try_push((h.0, e.clone()))?;
    }
    let mut handles = Vec::new();
    for (handle, e) in &entries {
        let object = id_of(&mut p.objects, &e.object)?;
        handles.try_push(HandleRec {
            handle: *handle,
            object,
            access: e.access,
            attributes: e.attributes,
        })?;
    }
    // Its window station connection (as a new process's: none to carry).
    let ui = process.ui.carry().map_err(|_| Refusal::NoMemory)?;
    let ui = if ui.origin == crate::nt::winsta::Origin::Logon
        && ui.spec.is_empty()
        && ui.inherited.is_none()
        && ui.resolved.is_none()
        && ui.station.is_none()
        && ui.station_handle == 0
        && ui.desktop_handle == 0
        && ui.threads.is_empty()
    {
        None
    } else {
        for o in ui.objects() {
            id_of(&mut p.objects, o)?;
        }
        Some(ui)
    };
    Ok(ProcessState { process: process.clone(), pages, views: view_recs, handles, ui })
}

/// Every session's desktop that has anything (`handover::desktop`), its
/// objects given ids; why one cannot be carried now.
fn collect_desktops(p: &mut Programs) -> Result<(), Refusal> {
    let desks = crate::nt::session::desks().map_err(|_| Refusal::NoMemory)?;
    let mut carried = Vec::new();
    for desk in &desks {
        let counts = desk.windows.counts();
        let (hooks, events) = desk.hooks.counts();
        let shell = desk.shell.carry().map_err(|why| {
            if why == "out of memory" { Refusal::NoMemory } else { Refusal::Kernel(why) }
        })?;
        let empty = counts == Default::default() && hooks == 0 && events == 0;
        if empty && shell.as_ref().is_none_or(|s| s.state.windows.is_empty()) {
            continue;
        }
        let windows = desk.windows.carry().map_err(|_| Refusal::NoMemory)?;
        let hooks = desk.hooks.carry().map_err(|_| Refusal::NoMemory)?;
        // The desktop each window is on, as an object (the next kernel's
        // desktops have their own numbers; a program's is made again by
        // name, WINDOW_STATIONS).
        let mut on = Vec::new();
        for w in windows.windows.iter().filter(|w| w.on != 0) {
            let Some(d) = crate::nt::winsta::desktop_by_id(desk.session, w.on) else {
                return Err(Refusal::Kernel("a window on a desktop no station holds"));
            };
            id_of(&mut p.objects, &d)?;
            on.try_push((w.hwnd, d))?;
        }
        for (_, o) in &windows.listeners {
            id_of(&mut p.objects, o)?;
        }
        for (_, _, o) in &windows.idle {
            id_of(&mut p.objects, o)?;
        }
        for m in &windows.sent {
            id_of(&mut p.objects, &m.done)?;
        }
        for s in &windows.surfaces {
            id_of(&mut p.objects, &s.section)?;
        }
        if let Some(s) = &shell {
            for (_, o) in &s.state.listeners {
                id_of(&mut p.objects, o)?;
            }
            if let Some(o) = &s.damage_listener {
                id_of(&mut p.objects, o)?;
            }
        }
        let on_screen = shell.as_ref().map_or(0, |s| s.state.windows.len());
        let released = shell.as_ref().map_or(0, |s| s.state.swallowed.len());
        if let Some((layers, windows, bytes)) =
            shell.as_ref().map(|s| layer_counts(&s.state.layers)).filter(|&(n, ..)| n > 0)
        {
            crate::info!(
                "handover: carrying session {}'s composition layers: {layers} layer(s) over \
                 {windows} window(s) ({bytes} bytes of pictures)",
                desk.session
            );
        }
        crate::info!(
            "handover: carrying session {}'s desktop: {on_screen} window(s) on the screen, {} in \
             the registry, {} posted and {} sent message(s), {} input message(s) waiting, {} \
             key(s) released",
            desk.session,
            windows.windows.len(),
            windows.posted.len(),
            windows.sent.len(),
            shell.as_ref().map_or(0, |s| s.state.input.len()),
            released
        );
        carried
            .try_push(desktop::Desk {
                session: desk.session,
                windows,
                hooks,
                shell,
                on,
                handovers: crate::nt::desktop::handovers().saturating_add(1),
            })
            .map_err(|_| Refusal::NoMemory)?;
    }
    if carried.is_empty() {
        return Ok(());
    }
    let mut wallpaper = Vec::new();
    wallpaper.try_extend_from_slice(crate::nt::desktop::wallpaper_name().as_bytes())?;
    let console = crate::nt::session::active_console();
    let on_screen = carried.iter().any(|d| {
        d.session == console
            && d.shell
                .as_ref()
                .is_some_and(|s| s.presenter.0 == crate::nt::desktop::Kind::Console as u32)
    });
    p.desktops = Some(desktop::Desktops {
        next_hwnd: crate::nt::window::next_hwnd_index(),
        console,
        wallpaper,
        on_screen,
        desks: carried,
    });
    Ok(())
}

/// Every window station's clipboard anyone used, by the station's name:
/// its formats and bytes, owner, opener, listeners and sequence numbers
/// (`nt::clipboard::Clipboard::carry`). The windows and processes it
/// names are the desktops' and the programs' own, carried with the same
/// numbers.
fn collect_clipboards(p: &mut Programs) -> Result<(), Refusal> {
    use crate::nt::winsta::{self, Plain};
    let sessions = crate::nt::session::ids().map_err(|_| Refusal::NoMemory)?;
    for session in sessions {
        let names = match winsta::station_names(session) {
            Ok(n) => n,
            Err(NtStatus::NO_MEMORY) => return Err(Refusal::NoMemory),
            // No stations in it (yet).
            Err(_) => continue,
        };
        for name in names {
            let Ok(station) = winsta::station_by_name(session, &name) else { continue };
            let Some(s) = winsta::station_of(&station) else { continue };
            let Some(clip) = s.clipboard.carry().map_err(|_| Refusal::NoMemory)? else { continue };
            let named = winsta::named(&station).map_err(|_| Refusal::NoMemory)?;
            let owner = named.as_ref().and_then(|n| n.owner);
            let made = !station.permanent;
            crate::info!(
                "handover: carrying {}'s clipboard in session {session}: {} format(s) ({} \
                 bytes), sequence number {}, owner {}, {} listener(s){}",
                Plain(&name),
                clip.formats.len(),
                clip.bytes(),
                clip.sequence,
                OwnerOf(clip.owner),
                clip.listeners.len(),
                OpenBy(clip.open)
            );
            p.clipboards.try_push(clipboard::Board {
                session,
                station: name,
                owner,
                made,
                clip,
            })?;
        }
    }
    Ok(())
}

/// The window stations and desktops a program made among the objects
/// carried, named in the log (WINDOW_STATIONS carries them by name).
fn log_made_stations(objects: &[ObjectRef]) {
    use crate::nt::winsta::{self, Plain};
    for o in objects {
        let Ok(Some(n)) = winsta::named(o) else { continue };
        let made = if n.desktop.is_some() { n.made_desktop } else { n.made_station };
        if !made {
            continue;
        }
        let what = if n.desktop.is_some() { "desktop" } else { "window station" };
        crate::info!(
            "handover: carrying the {what} {}{}{} in session {} a program made ({} handle(s))",
            Plain(&n.station),
            if n.desktop.is_some() { "\\" } else { "" },
            Plain(n.desktop.as_deref().unwrap_or(&[])),
            n.session,
            o.handle_count()
        );
    }
}

/// A clipboard's owner, for the log.
struct OwnerOf(Option<(u32, u64)>);

impl fmt::Display for OwnerOf {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            None => f.write_str("none"),
            Some((pid, hwnd)) => write!(f, "pid {pid} window {hwnd:#x}"),
        }
    }
}

/// Who has a clipboard open, for the log.
struct OpenBy(Option<crate::nt::clipboard::Opener>);

impl fmt::Display for OpenBy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            None => Ok(()),
            Some(o) => {
                write!(f, ", open by thread {} of pid {} (window {:#x})", o.tid, o.pid, o.hwnd)
            }
        }
    }
}

/// The console sessions of the carried processes (`nt::conhost::carry`),
/// the hosts' events carried with the programs' objects.
fn collect_consoles(p: &mut Programs) -> Result<(), Refusal> {
    if let Some(why) = crate::nt::conhost::carry_refusal() {
        return Err(Refusal::Kernel(why));
    }
    let mut members = Vec::new();
    for s in &p.processes {
        if let Some(c) = s.process.console() {
            members.try_push((s.process.id, c.id))?;
        }
    }
    let (sessions, next_id) = crate::nt::conhost::carry(&members).map_err(|_| Refusal::NoMemory)?;
    if sessions.is_empty() {
        return Ok(());
    }
    for c in &sessions {
        if let Some(e) = &c.event {
            id_of(&mut p.objects, e)?;
        }
        // A host that is not carried (a kernel-side one) would leave the
        // window without anyone drawing it.
        if c.host != 0 && !p.processes.iter().any(|s| s.process.id == c.host) {
            return Err(Refusal::Kernel("a console session whose host is not carried"));
        }
        crate::info!(
            "handover: carrying console {}: host pid {}, {} process(es), {} byte(s) of output \
             not shown yet, {} key(s) queued, {} character(s) being typed, {} byte(s) of lines \
             waiting",
            c.id,
            c.host,
            c.members.len(),
            c.output.len(),
            c.input.len(),
            c.editing.len(),
            c.ready.len()
        );
    }
    p.consoles = Some((sessions, next_id));
    Ok(())
}

/// A UTF-16 path in a log line.
struct ShownPath<'a>(&'a [u16]);

impl fmt::Display for ShownPath<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        use core::fmt::Write;
        for c in char::decode_utf16(self.0.iter().copied()) {
            f.write_char(c.unwrap_or(char::REPLACEMENT_CHARACTER))?;
        }
        Ok(())
    }
}

/// A desktop's layers for the log: how many, over how many windows
/// (painted pictures kept under them), the bytes of both.
fn layer_counts(l: &crate::nt::winstate::layers::CarriedLayers) -> (usize, usize, usize) {
    let pixels = l.bases.iter().map(|(_, b)| b.len()).sum::<usize>()
        + l.layers.iter().map(|x| x.pixels.len()).sum::<usize>();
    (l.layers.len(), l.bases.len(), 4 * pixels)
}

/// The process whose handle reaches `object` (for a refusal's message).
fn owner_of(p: &Programs, object: &ObjectRef) -> u64 {
    let id = p.id(object);
    p.processes
        .iter()
        .find(|s| s.handles.iter().any(|h| h.object == id))
        .map_or(0, |s| s.process.id)
}

/// Whether section protection `protect` lets a view write the file.
fn writes_file(protect: u32) -> bool {
    matches!(protect, vad::PAGE_READWRITE | vad::PAGE_EXECUTE_READWRITE)
}

/// Checks that `object` can be carried (Err(Some(what)): not; Err(None):
/// out of memory); adds the frames it holds to `frames`.
fn check_object(
    p: &Programs,
    object: &ObjectRef,
    frames: &mut Vec<u64>,
) -> Result<(), Option<&'static str>> {
    let refuse = Some;
    // A name is carried if its directory is one every kernel makes.
    if let Some(n) = object.name.lock().as_ref()
        && !n.parent.permanent
    {
        return Err(refuse("a named object in a directory of its own"));
    }
    match &object.body {
        ObjectBody::Event(_) | ObjectBody::Semaphore(_) | ObjectBody::Mutant(_) => {}
        ObjectBody::ConsoleInput | ObjectBody::ConsoleOutput => {}
        ObjectBody::IoCompletion(_) => {}
        ObjectBody::KeyedEvent(_) => {
            if keyed_event::system().is_ok_and(|s| KArc::ptr_eq(&s, object)) {
                return Err(refuse("a handle to the system's keyed event"));
            }
        }
        ObjectBody::Timer(t) => {
            let state = t.state.lock();
            let apc = state.apc.as_ref().filter(|_| state.due.is_some()).map(|a| a.0.clone());
            drop(state);
            if let Some(thread) = apc
                && !p.threads.iter().any(|t| KArc::ptr_eq(&t.object, &thread))
            {
                return Err(refuse("a timer whose APC goes to a thread not carried"));
            }
        }
        ObjectBody::Section(s) => {
            if s.image.is_some() {
                if !image_file(s).is_some_and(file::survives_handover) {
                    return Err(refuse("an image the next kernel would not find"));
                }
            } else if let Some((_, node)) = s.mapped_file() {
                if writes_file(s.protect) {
                    return Err(refuse("a writable view of a file"));
                }
                if !file::survives_handover(node) {
                    return Err(refuse("a view of a file the next kernel would not find"));
                }
            } else {
                for (_, frame) in s.allocated_pages().map_err(|_| None)? {
                    frames.try_push(frame.number()).map_err(|_| None)?;
                }
            }
        }
        ObjectBody::File(f) => {
            if f.completion.lock().is_some() {
                return Err(refuse("a file bound to a completion port"));
            }
            if f.deletes_on_close() {
                return Err(refuse("a file to delete on close"));
            }
            if !file::survives_handover(f.node) {
                // Which one: the refusal's line names the process alone.
                if let Ok(path) = file::volume_path(f.node) {
                    crate::warn!(
                        "handover: process {} holds {}, made or written since boot: without a \
                         volume (`persist`) the next kernel's files are the boot's",
                        owner_of(p, object),
                        ShownPath(&path)
                    );
                }
                return Err(refuse("a file the next kernel would not find (written since boot)"));
            }
        }
        ObjectBody::Pipe(end) => {
            if end.completion.lock().is_some() {
                return Err(refuse("a pipe bound to a completion port"));
            }
            // Asynchronous I/O in flight is checked when the pipe is
            // written down (`pipe::carry`); checked here too, before the
            // point of no return.
            pipe::carry(end.pipe())?;
        }
        ObjectBody::Thread(_) => {
            let snap = thread::snapshot(object).ok_or(None)?;
            let live = p.threads.iter().any(|t| KArc::ptr_eq(&t.object, object));
            let process_carried =
                p.processes.iter().any(|s| KArc::ptr_eq(&s.process, &snap.process));
            if !live && (snap.exit_status.is_none() || !process_carried) {
                return Err(refuse("a handle to a thread of another program"));
            }
        }
        ObjectBody::Process(target) => {
            if !p.processes.iter().any(|s| KArc::ptr_eq(&s.process, target)) {
                return Err(refuse("a handle to a process that is not carried"));
            }
        }
        // Sockets (milestone (e)): written down by `collect_sockets`.
        ObjectBody::Socket(_) => {}
        ObjectBody::AfdDevice => return Err(refuse("a handle to the AFD device")),
        ObjectBody::NamedPipeDevice => return Err(refuse("a handle to the pipe device")),
        // By its key's full name, with its watch (`collect_registry`).
        ObjectBody::Key(_) => {}
        ObjectBody::Job(_) => return Err(refuse("a job object")),
        ObjectBody::Token(t) => {
            if t.data.lock().container.is_some() {
                return Err(refuse("a handle to an app container's token"));
            }
        }
        // Window stations and desktops go by name (WINDOW_STATIONS): the
        // system's, which the next kernel has or makes (a session's and
        // a logon session's, with their descriptors), and a program's
        // (CreateWindowStation, CreateDesktop: a sandbox's), made again
        // there with its descriptor (SECURITY). A station's clipboard is
        // carried by the station's name (CLIPBOARDS, `collect_clipboards`).
        ObjectBody::WindowStation(_) | ObjectBody::Desktop(_) => {}
        // The service control manager's handles are not carried yet.
        ObjectBody::ScManager(_) | ObjectBody::Service(_) => {
            return Err(refuse("a service control manager handle"));
        }
        ObjectBody::Directory(_) | ObjectBody::SymbolicLink(_) => {
            return Err(refuse("an object directory or link handle"));
        }
        // `collect` refuses the run before this, so a handle to one is
        // only reached when nothing is registered and the program is
        // between its open and its first request.
        ObjectBody::SharedGpuFile(_) => {
            return Err(refuse("an open shared GPU resource"));
        }
        // A wlanapi session's registration and queue are carried in
        // WIFI (`collect_wifi`).
        ObjectBody::WlanFile(_) => {}
        // A serial port is this machine's hardware, and its line is open
        // to whatever is at the other end.
        ObjectBody::SerialFile(_) => return Err(refuse("an open serial port")),
        // A stream's position and the frames at the device are this
        // device's; the next kernel resets it (ARCHITECTURE "Sound").
        ObjectBody::SoundStream(_) => return Err(refuse("an open sound stream")),
        // A GPU open's objects and address space are the device's.
        ObjectBody::GpuFile(_) => return Err(refuse("an open of the GPU")),
        ObjectBody::GpuExport(_) => return Err(refuse("an exported GPU object")),
        ObjectBody::Volume
        | ObjectBody::GpuDevice
        | ObjectBody::VolumeFile(_)
        | ObjectBody::DiskDevice(_)
        | ObjectBody::Disk(_)
        | ObjectBody::NullDevice
        | ObjectBody::SharedGpuDevice
        | ObjectBody::WlanDevice
        | ObjectBody::LcdDevice
        | ObjectBody::Lcd(_)
        | ObjectBody::SerialDevice(_)
        | ObjectBody::MupDevice
        | ObjectBody::Null(_) => return Err(refuse("a device handle")),
        // The host's request lives in the browser's page, which a
        // handover does not carry.
        ObjectBody::HostHttp(_) => return Err(refuse("an HTTP request the host carries")),
    }
    Ok(())
}

/// What a running program holds that every handover refuses, found
/// without stopping the programs (the updater's `wait_reason`: a release
/// staged while it is held waits instead of asking for a handover that
/// would be refused): a handle to a job object (`check_object`).
pub fn held_refusal() -> Option<&'static str> {
    let Ok(running) = crate::nt::process::running() else { return None };
    running
        .iter()
        .any(|p| p.handles.lock().iter().any(|(_, e)| matches!(e.object.body, ObjectBody::Job(_))))
        .then_some("a job object")
}

/// A named object's name (empty: unnamed).
fn name_of(object: &ObjectRef) -> Result<Vec<u16>, AllocError> {
    if object.name.lock().is_none() {
        return Ok(Vec::new());
    }
    namespace::full_name(object)
}

/// The user registers in a record's order (the architecture's: x86-64's
/// 16 general-purpose registers, rip, rflags).
fn regs_of(r: &UserRegs) -> programs::Regs {
    r.to_words()
}

fn user_regs(r: &programs::Regs) -> UserRegs {
    UserRegs::from_words(r)
}

/// Argument `i` of the system call a carried thread is blocked in (its
/// registers `regs`); one in a register (the keyed event calls' handle
/// and key are).
fn call_arg(guest: crate::nt::abi::Guest, regs: &UserRegs, i: usize) -> u64 {
    match crate::nt::abi::saved_arg(guest, regs, i) {
        crate::nt::abi::ArgSlot::Value(v) => v,
        crate::nt::abi::ArgSlot::Stack(_) => 0,
    }
}

impl Programs {
    /// The id of an object already collected.
    fn id(&self, object: &ObjectRef) -> u32 {
        self.objects.iter().position(|o| KArc::ptr_eq(o, object)).map_or(0, |i| i as u32 + 1)
    }

    fn id_opt(&self, object: &Option<ObjectRef>) -> u32 {
        object.as_ref().map_or(0, |o| self.id(o))
    }

    /// Writes the programs' sections (twice per handover: once to size
    /// the record; the programs are stopped, so both are the same).
    pub fn write(&self, w: &mut Writer) -> Result<(), AllocError> {
        // A Linux process needs a reader that knows the personality.
        w.section_needing(
            tag::PROCESSES,
            programs::version_of(tag::PROCESSES),
            record::REQUIRED,
            programs::processes_must_read(!self.linux.is_empty()),
        )?;
        let header = w.begin_entry()?;
        w.u64(thread::peek_next_id())?;
        w.end_entry(header)?;
        for s in &self.processes {
            let q = &s.process;
            ProcessRec {
                id: q.id,
                parent_id: q.parent_id,
                create_time: q.create_time,
                image_base: q.image.0,
                image_size: q.image.1,
                exception_dispatcher: q.exception_dispatcher(),
                apc_dispatcher: q.apc_dispatcher.load(core::sync::atomic::Ordering::Relaxed),
                threads_created: q.threads_created.load(core::sync::atomic::Ordering::Relaxed),
                priority_class: u32::from(
                    q.priority_class.load(core::sync::atomic::Ordering::Relaxed),
                ),
                name: q.name,
                path: q.path,
                image_digest: q.layout().map_or(0, |l| l.digest()),
                token: self.id(&q.token.lock().clone()),
                session: Some(q.session),
                personality: match q.personality {
                    crate::personality::Personality::Linux => programs::PERSONALITY_LINUX,
                    _ => programs::PERSONALITY_NT,
                },
                handovers: handovers_of(q.id).saturating_add(1),
            }
            .write(w)?;
        }
        programs::section(w, tag::ADDRESS_SPACES)?;
        for s in &self.processes {
            let e = w.begin_entry()?;
            w.u64(s.process.id)?;
            s.process.vad.lock().write_to(w)?;
            w.table(s.views.len() as u32, ViewRec::STRIDE)?;
            for v in &s.views {
                v.write(w)?;
            }
            w.table(s.pages.len() as u32, PageRec::STRIDE)?;
            for page in &s.pages {
                page.write(w)?;
            }
            w.end_entry(e)?;
        }
        // Each thread's whole extended state: the FXSAVE part in `fx`, the
        // XSAVE area past it (header and components, standard format) in
        // the blob, under this kernel's XCR0. With any blob filled, THREADS
        // needs a version-3 reader (`programs::threads_must_read`).
        let enabled = platform::xstate_enabled();
        let size = platform::xstate::size_of(enabled);
        let extended = enabled & !programs::XSTATE_LEGACY != 0 && !self.threads.is_empty();
        w.section_needing(
            tag::THREADS,
            programs::version_of(tag::THREADS),
            record::REQUIRED,
            programs::threads_must_read(extended),
        )?;
        for t in &self.threads {
            let (state, number, regs, xs, deadline, mxcsr) = match &t.resume {
                Resume::Syscall { number, regs, fx, deadline } => {
                    (thread_state::SYSCALL, *number, *regs, Some(fx), *deadline, None)
                }
                Resume::User { regs, fx } => (thread_state::USER, 0, *regs, Some(fx), None, None),
                // A START thread's x87/SSE state is fresh: no MXCSR.
                Resume::Start { regs } => (thread_state::START, 0, *regs, None, None, None),
            };
            let fx = xs.map_or([0; 512], |s| *s.legacy());
            let (xstate, blob): (u64, &[u8]) = match xs {
                Some(s) if extended => (enabled, &s.bytes()[512..size]),
                _ => (programs::XSTATE_LEGACY, &[]),
            };
            let mut apcs: Vec<ApcRec> = Vec::new();
            for a in &t.apcs {
                apcs.try_push([a.routine, a.args[0], a.args[1], a.args[2], u64::from(a.special)])?;
            }
            ThreadRec {
                tid: t.snap.id,
                pid: t.snap.process.id,
                teb: t.snap.teb,
                win32_start: t.snap.win32_start,
                create_time: t.snap.create_time,
                affinity: t.snap.affinity,
                object: self.id(&t.object),
                ordinal: t.snap.ordinal,
                priority: t.snap.priority.0,
                base_priority: t.snap.priority.1,
                number,
                regs: regs_of(&regs),
                deadline,
                fx,
                state,
                suspend: t.snap.suspended,
                mxcsr,
                impersonation: impersonation_of(&t.object).map_or(0, |o| self.id(&o)),
                xstate,
                extended: blob,
            }
            .write(w, &apcs)?;
        }
        self.write_objects(w)?;
        programs::section(w, tag::HANDLES)?;
        for s in &self.processes {
            let e = w.begin_entry()?;
            w.u64(s.process.id)?;
            w.table(s.handles.len() as u32, HandleRec::STRIDE)?;
            for h in &s.handles {
                h.write(w)?;
            }
            w.end_entry(e)?;
        }
        self.write_desktops(w)?;
        // The registry: only when there is anything (a record without it
        // goes to a kernel that predates it).
        if !self.registry.ops.is_empty() {
            programs::section(w, tag::REGISTRY)?;
            registry::write_changes(w, &self.registry)?;
        }
        if !self.keys.is_empty() {
            programs::section(w, tag::REGISTRY_KEYS)?;
            for k in &self.keys {
                registry::write_key(w, k)?;
            }
        }
        if !self.clipboards.is_empty() {
            programs::section(w, tag::CLIPBOARDS)?;
            for b in &self.clipboards {
                clipboard::write(w, b)?;
            }
        }
        if !self.assists.is_empty() {
            programs::section(w, tag::ASSIST)?;
            super::assist::write(w, &self.assists)?;
        }
        if !self.wifi.is_empty() {
            programs::section(w, tag::WIFI)?;
            super::wifi::write(w, &self.wifi)?;
        }
        // The Linux processes' own state (none without one).
        self.linux.write(w)?;
        if let Some((sessions, next_id)) = &self.consoles {
            let mut mapped = Vec::new();
            for c in sessions {
                let ids = |o: ObjectRef| Ok::<u32, AllocError>(self.id(&o));
                let copy = crate::nt::conhost::Carried {
                    event: c.event.clone(),
                    user: c.user,
                    output: crate::mm::heap::try_to_vec(&c.output)?,
                    input: crate::mm::heap::try_to_vec(&c.input)?,
                    editing: crate::mm::heap::try_to_vec(&c.editing)?,
                    ready: crate::mm::heap::try_to_vec(&c.ready)?,
                    takers: crate::mm::heap::try_to_vec(&c.takers)?,
                    members: crate::mm::heap::try_to_vec(&c.members)?,
                    ..*c
                };
                mapped.try_push(copy.map(ids)?)?;
            }
            programs::section(w, tag::CONSOLE_SESSIONS)?;
            consoles::write(w, &consoles::Consoles { next_id: *next_id, sessions: mapped })?;
        }
        record::write_ranges_flagged(
            w,
            tag::USER_FRAMES,
            record::REQUIRED,
            frame_ranges(&self.frames),
        )
    }

    /// DESKTOPS, WINDOW_STATIONS and WINSTA_CONNECTIONS, each only when
    /// there is such state (a record without them goes to a kernel that
    /// predates them).
    fn write_desktops(&self, w: &mut Writer) -> Result<(), AllocError> {
        let id = |o: &ObjectRef| self.id(o);
        if let Some(d) = &self.desktops {
            desktop::write(w, d, id)?;
            // Only when a window has a layer (a kernel that does not know
            // LAYERS may take a desktop without).
            if desktop::any_layers(d) {
                programs::section(w, tag::LAYERS)?;
                desktop::write_layers(w, d)?;
            }
        }
        let mut named = Vec::new();
        for (i, o) in self.objects.iter().enumerate() {
            if let Some(n) = crate::nt::winsta::named(o).map_err(|_| AllocError)? {
                named.try_push((i as u32 + 1, n))?;
            }
        }
        if !named.is_empty() {
            let made = named.iter().any(|(_, n)| n.made_station || n.made_desktop);
            w.section_needing(
                tag::WINDOW_STATIONS,
                programs::version_of(tag::WINDOW_STATIONS),
                record::REQUIRED,
                desktop::stations_must_read(made),
            )?;
            for (id, n) in &named {
                desktop::write_station(w, *id, n)?;
            }
        }
        if self.processes.iter().any(|s| s.ui.is_some()) {
            programs::section(w, tag::WINSTA_CONNECTIONS)?;
            for s in &self.processes {
                if let Some(ui) = &s.ui {
                    desktop::write_connection(w, s.process.id, ui, id)?;
                }
            }
        }
        Ok(())
    }

    fn write_objects(&self, w: &mut Writer) -> Result<(), AllocError> {
        // The pipes first (their ends name them).
        programs::section(w, tag::PIPES)?;
        for (i, pipe) in self.pipes.iter().enumerate() {
            let c = pipe::carry(pipe).map_err(|_| AllocError)?;
            PipeRec {
                index: i as u32 + 1,
                name: Wide(&[]),
                max_instances: c.max_instances,
                message_type: c.message_type,
                quota: c.quota,
                conn: c.conn,
                server_open: c.server_open,
                generation: c.generation,
                inbox: [&c.inbox[0], &c.inbox[1]],
                asked: c.asked,
                default_wait: c.default_wait,
                processes: [c.server_process, c.client_process],
            }
            .write(w, &c.name, [&c.messages[0], &c.messages[1]])?;
        }
        // One pass per kind, in the order of their tags.
        let kinds = [
            tag::EVENTS,
            tag::SEMAPHORES,
            tag::MUTANTS,
            tag::TIMERS,
            tag::SECTIONS,
            tag::FILES,
            tag::IO_COMPLETIONS,
            tag::EXITED_THREADS,
            tag::PROCESS_OBJECTS,
            tag::CONSOLES,
            tag::IMAGE_SECTIONS,
            tag::FILE_SECTIONS,
            tag::PIPE_ENDS,
            tag::KEYED_EVENTS,
            tag::TOKENS,
        ];
        for kind in kinds {
            programs::section(w, kind)?;
            for (i, object) in self.objects.iter().enumerate() {
                let id = i as u32 + 1;
                self.write_object(w, kind, id, object)?;
            }
        }
        programs::section(w, tag::SECURITY)?;
        for (i, object) in self.objects.iter().enumerate() {
            let sd = object.security.lock();
            if let Some(sd) = sd.as_ref() {
                programs::write_security(w, i as u32 + 1, sd)?;
            }
        }
        // Milestone (e): only when a program holds a socket.
        if let Some(net) = &self.net {
            sockets::write_net(w, net)?;
            sockets::sockets_section(w, &self.sockets)?;
            for s in &self.sockets {
                s.write(w)?;
            }
        }
        // Only when a program gave something up.
        let mut restricted = self.processes.iter().filter(|s| s.process.mitigation.any());
        if let Some(first) = restricted.next() {
            programs::section(w, tag::POLICIES)?;
            for s in core::iter::once(first).chain(restricted) {
                let mut threads = Vec::new();
                for t in &self.threads {
                    if let ObjectBody::Thread(nt) = &t.object.body
                        && nt.process.id == s.process.id
                        && nt.makes_code()
                    {
                        threads.try_push(nt.id)?;
                    }
                }
                let words = s.process.mitigation.words();
                programs::write_policies(w, s.process.id, &words, &threads)?;
            }
        }
        Ok(())
    }

    fn write_object(
        &self,
        w: &mut Writer,
        kind: u32,
        id: u32,
        object: &ObjectRef,
    ) -> Result<(), AllocError> {
        let head = ObjectHead { id, name: Wide(&[]) };
        match (&object.body, kind) {
            (ObjectBody::Event(e), tag::EVENTS) => {
                let kind = u32::from(e.kind == EventType::Synchronization);
                let signal = e.dispatcher.signal_state();
                EventRec { head, kind, signal }.write(w, &name_of(object)?)?;
            }
            (ObjectBody::Semaphore(s), tag::SEMAPHORES) => {
                let count = s.dispatcher.signal_state();
                SemaphoreRec { head, count, maximum: s.maximum }.write(w, &name_of(object)?)?;
            }
            (ObjectBody::Mutant(m), tag::MUTANTS) => {
                let st = *m.state.lock();
                MutantRec {
                    head,
                    owner: st.owner.unwrap_or(0),
                    count: st.count,
                    abandoned: st.abandoned,
                }
                .write(w, &name_of(object)?)?;
            }
            (ObjectBody::Timer(t), tag::TIMERS) => {
                let st = match self.timers.iter().find(|(i, _)| *i == id) {
                    Some((_, st)) => st.clone(),
                    None => t.state.lock().clone(),
                };
                let apc = st
                    .apc
                    .as_ref()
                    .map(|(thread, routine, context)| (self.id(thread), *routine, *context));
                TimerRec {
                    head,
                    synchronization: t.synchronization,
                    signal: t.dispatcher.signal_state(),
                    due: st.due,
                    due_time: st.due_time,
                    period: st.period,
                    apc,
                    resume: st.resume,
                }
                .write(w, &name_of(object)?)?;
            }
            (ObjectBody::Section(s), tag::SECTIONS) if s.is_anonymous() => {
                let pages = s.allocated_pages()?;
                let rec =
                    SectionRec { head, size: s.size, protect: s.protect, attributes: s.attributes };
                let frames = pages.iter().map(|&(i, f)| (i as u64, f.number()));
                rec.write(w, &name_of(object)?, pages.len() as u32, frames)?;
            }
            (ObjectBody::Section(s), tag::IMAGE_SECTIONS) => {
                let Some(layout) = &s.image else { return Ok(()) };
                let node = image_file(s).ok_or(AllocError)?;
                let path = file::volume_path(node).map_err(|_| AllocError)?;
                ImageSectionRec {
                    head,
                    digest: layout.digest(),
                    size: layout.size(),
                    dynamic: layout.dynamic().unwrap_or(0),
                    path: Wide(&[]),
                    no_execute: s.image_use.no_execute,
                }
                .write(w, &name_of(object)?, &path)?;
            }
            (ObjectBody::Section(s), tag::FILE_SECTIONS) => {
                let Some((f, _)) = s.mapped_file() else { return Ok(()) };
                FileSectionRec { head, size: s.size, protect: s.protect, file: self.id(f) }
                    .write(w, &name_of(object)?)?;
            }
            (ObjectBody::File(f), tag::FILES) => {
                // The name it was opened by (a hard link's own).
                let path = file::handle_path(f).map_err(|_| AllocError)?;
                let shape = if f.directory {
                    file::FILE_DIRECTORY_FILE
                } else {
                    file::FILE_NON_DIRECTORY_FILE
                };
                FileRec {
                    id,
                    granted: f.granted,
                    share: f.share_mask(),
                    options: f.mode | shape,
                    position: *f.position.lock(),
                    path: Wide(&[]),
                }
                .write(w, &path)?;
            }
            (ObjectBody::IoCompletion(c), tag::IO_COMPLETIONS) => {
                let e = w.begin_entry()?;
                let name = name_of(object)?;
                w.u32(id)?;
                w.wide(&name)?;
                let queue = c.queue.lock();
                w.table(queue.len() as u32, PacketRec::STRIDE)?;
                for p in queue.packets() {
                    PacketRec {
                        key: p.key,
                        context: p.context,
                        information: p.information,
                        status: p.status,
                    }
                    .write(w)?;
                }
                drop(queue);
                w.end_entry(e)?;
            }
            (ObjectBody::Thread(_), tag::EXITED_THREADS) => {
                if self.threads.iter().any(|t| KArc::ptr_eq(&t.object, object)) {
                    return Ok(());
                }
                let Some(s) = thread::snapshot(object) else { return Ok(()) };
                ExitedThreadRec {
                    id,
                    exit_status: s.exit_status.map_or(0, |x| x.0),
                    tid: s.id,
                    pid: s.process.id,
                    teb: s.teb,
                    win32_start: s.win32_start,
                    create_time: s.create_time,
                    exit_time: s.exit_time,
                }
                .write(w)?;
            }
            (ObjectBody::Process(q), tag::PROCESS_OBJECTS) => {
                programs::write_process_object(w, id, q.id)?;
            }
            (ObjectBody::ConsoleInput, tag::CONSOLES) => programs::write_console(w, id, true)?,
            (ObjectBody::ConsoleOutput, tag::CONSOLES) => programs::write_console(w, id, false)?,
            (ObjectBody::Pipe(end), tag::PIPE_ENDS) => {
                let c = end.carried();
                let pipe = self.pipes.iter().position(|q| KArc::ptr_eq(q, end.pipe()));
                PipeEndRec {
                    id,
                    pipe: pipe.map_or(0, |i| i as u32 + 1),
                    end: c.end,
                    synchronous: c.synchronous,
                    message_reads: c.message_reads,
                    modes: c.modes,
                    generation: c.generation,
                }
                .write(w)?;
            }
            (ObjectBody::KeyedEvent(_), tag::KEYED_EVENTS) => {
                programs::write_keyed_event(w, id, &name_of(object)?)?;
            }
            (ObjectBody::Token(t), tag::TOKENS) => write_token(w, id, t)?,
            _ => {}
        }
        Ok(())
    }
}

/// A TOKENS entry for token `t`.
fn write_token(w: &mut Writer, id: u32, t: &crate::nt::token::Token) -> Result<(), AllocError> {
    use crate::nt::token::TokenType;
    let d = t.data.lock().try_clone().map_err(|_| AllocError)?;
    let (kind, level) = match d.kind {
        TokenType::Primary => (0, 0),
        TokenType::Impersonation(level) => (1, level),
    };
    let mut groups = Vec::new();
    for g in &d.groups {
        groups.try_push((g.sid.to_padded(), g.attributes))?;
    }
    let mut restricted = Vec::new();
    for g in &d.restricted {
        restricted.try_push((g.sid.to_padded(), g.attributes))?;
    }
    let mut privileges = Vec::new();
    for p in &d.privileges {
        privileges.try_push((p.luid, p.attributes))?;
    }
    TokenRec {
        id,
        kind,
        level,
        token_id: t.id,
        origin: t.origin,
        user: (d.user.sid.to_padded(), d.user.attributes),
        primary_group: d.primary_group.to_padded(),
        owner: d.owner.to_padded(),
        default_dacl: &d.default_dacl,
        authentication_id: d.authentication_id,
        modified_id: d.modified_id,
        session: d.session,
        elevation_type: d.elevation_type,
        source_name: d.source.0,
        source_id: d.source.1,
        sandbox_inert: d.sandbox_inert,
    }
    .write(w, &groups, &privileges, &restricted)
}

/// A token object from a TOKENS entry.
fn read_token(e: &mut Reader<'_>) -> Result<(u32, ObjectRef), NtStatus> {
    use crate::nt::token::{Group, Privilege, Sid, Token, TokenData, TokenType, process_unique};
    let (t, tables) = TokenRec::read(e);
    let sid = |b: &[u8]| Sid::parse(b).ok_or(NtStatus::INVALID_SID);
    let groups_of = |table: &record::Table<'_>| -> Result<Vec<Group>, NtStatus> {
        let mut v = Vec::new();
        for mut g in table.iter() {
            let (s, attributes) = programs::read_group(&mut g);
            v.try_push(Group { sid: sid(&s)?, attributes }).map_err(no_memory)?;
        }
        Ok(v)
    };
    let mut privileges = Vec::new();
    for mut p in tables[2].iter() {
        let (luid, attributes) = programs::read_privilege(&mut p);
        privileges.try_push(Privilege { luid, attributes }).map_err(no_memory)?;
    }
    let mut default_dacl = Vec::new();
    default_dacl.try_extend_from_slice(t.default_dacl).map_err(no_memory)?;
    let data = TokenData {
        kind: match t.kind {
            0 => TokenType::Primary,
            1 => TokenType::Impersonation(t.level),
            _ => return Err(NtStatus::INVALID_PARAMETER),
        },
        user: Group { sid: sid(&t.user.0)?, attributes: t.user.1 },
        groups: groups_of(&tables[0])?,
        privileges,
        restricted: groups_of(&tables[1])?,
        primary_group: sid(&t.primary_group)?,
        owner: sid(&t.owner)?,
        default_dacl,
        authentication_id: t.authentication_id,
        modified_id: t.modified_id,
        session: t.session,
        elevation_type: t.elevation_type,
        source: (t.source_name, t.source_id),
        sandbox_inert: t.sandbox_inert,
        // Not carried: after a handover a logon's token is impersonated
        // fully only by holders of SeImpersonatePrivilege or its user.
        logon_creator: 0,
        unique: process_unique(),
        // Refused before (`collect_object`).
        container: None,
    };
    let token = Token::adopt(t.token_id, t.origin, data);
    Ok((t.id, new_object(ObjectBody::Token(token))?))
}

/// Sorted frame numbers as physical ranges.
fn frame_ranges(frames: &[u64]) -> impl Iterator<Item = Range> + '_ {
    let mut i = 0;
    core::iter::from_fn(move || {
        let first = *frames.get(i)?;
        let mut n = 1;
        while frames.get(i + n as usize) == Some(&(first + n)) {
            n += 1;
        }
        i += n as usize;
        Some(Range { base: first * PAGE_SIZE, len: n * PAGE_SIZE, what: 0 })
    })
}

// The receiving kernel.

/// The processes a handover brought in (`run=` waits for them instead of
/// starting the program again).
static RESUMED: IrqMutex<Vec<KArc<Process>>> = IrqMutex::new(Vec::new());

/// (pid, handovers come through) of the processes a handover brought, for
/// PROCESSES version 5 (`handover_next`; the default build keeps none).
static HANDOVERS: IrqMutex<Vec<(u64, u32)>> = IrqMutex::named("handover.counts", Vec::new());

fn note_handovers(pid: u64, count: u32) -> Result<(), AllocError> {
    HANDOVERS.lock().try_push((pid, count))
}

/// The handovers process `pid` has come through (0: started here).
fn handovers_of(pid: u64) -> u32 {
    HANDOVERS.lock().iter().find(|e| e.0 == pid).map_or(0, |e| e.1)
}

/// Takes the carried process named `name` (an executable's file name), if
/// any (the list then forgets it, so its memory goes when it ends): of
/// several, the first started (the lowest id: `run=`'s own, not the
/// children it made of itself), whatever was taken before.
pub fn resumed(name: &str) -> Option<KArc<Process>> {
    let mut list = RESUMED.lock();
    let i = list
        .iter()
        .enumerate()
        .filter(|(_, p)| p.name.eq_ignore_ascii_case(name))
        .min_by_key(|(_, p)| p.id)?
        .0;
    Some(list.swap_remove(i))
}

/// Rebuilds the programs a handover record carries and lets their threads
/// go on. After `nt::init` and C:'s files.
pub fn restore(rec: &Record<'_>) {
    if rec.section(tag::PROCESSES).is_none() {
        return;
    }
    match restore_all(rec) {
        Ok((processes, threads, pause_ms)) => {
            let at = rec
                .section(tag::CLOCK)
                .map_or(0, |mut c| record::Clock::read(&mut c).monotonic_ns());
            let now = crate::time::raw_monotonic_ns();
            crate::info!(
                "handover: {processes} process(es) and {threads} thread(s) resumed, {} ms after \
                 the record (stopped {pause_ms} ms of the tick count)",
                now.saturating_sub(at) / 1_000_000
            );
        }
        Err(e) => crate::error!("handover: cannot resume the programs: {e:?}"),
    }
}

/// Objects by id while rebuilding.
struct Objects(Vec<Option<ObjectRef>>);

impl Objects {
    fn set(&mut self, id: u32, object: ObjectRef) -> Result<(), NtStatus> {
        let i = id.checked_sub(1).ok_or(NtStatus::INVALID_PARAMETER)? as usize;
        if i >= 1 << 20 {
            return Err(NtStatus::INVALID_PARAMETER);
        }
        while self.0.len() <= i {
            self.0.try_push(None).map_err(|_| NtStatus::NO_MEMORY)?;
        }
        if self.0[i].is_some() {
            return Err(NtStatus::INVALID_PARAMETER);
        }
        self.0[i] = Some(object);
        Ok(())
    }

    fn get(&self, id: u32) -> Option<&ObjectRef> {
        self.0.get(id.checked_sub(1)? as usize)?.as_ref()
    }
}

fn no_memory(_: AllocError) -> NtStatus {
    NtStatus::NO_MEMORY
}

/// Links a carried object under its name.
fn name(object: &ObjectRef, name: Wide<'_>) -> Result<(), NtStatus> {
    if name.is_empty() {
        return Ok(());
    }
    namespace::create(None, &name.to_vec().map_err(no_memory)?, object.clone(), false, false)?;
    Ok(())
}

/// Runs `f` on each entry of section `tag`; an error names the section.
fn each(
    rec: &Record<'_>,
    tag: u32,
    mut f: impl FnMut(Reader<'_>) -> Result<(), NtStatus>,
) -> Result<(), Failed> {
    let Some(mut r) = rec.section(tag) else { return Ok(()) };
    let mut index = 0;
    while let Some(e) = r.entry() {
        f(e).map_err(|status| Failed { section: tag, index, status })?;
        index += 1;
    }
    Ok(())
}

/// Where rebuilding the programs failed: the section and entry.
#[derive(Debug)]
pub struct Failed {
    pub section: u32,
    pub index: u32,
    pub status: NtStatus,
}

impl From<NtStatus> for Failed {
    fn from(status: NtStatus) -> Self {
        Failed { section: 0, index: 0, status }
    }
}

fn new_object(body: ObjectBody) -> Result<ObjectRef, NtStatus> {
    KObject::new(body).map_err(no_memory)
}

/// The layout of the image file at `path` (from the volume root) in this
/// kernel, checked against the previous kernel's digest.
fn image_layout_at(path: &[u16], digest: u64) -> Result<KArc<ImageLayout>, NtStatus> {
    let parts = file::components(path, false)?;
    let node =
        file::with_fs(|fs| fs.resolve(crate::fs::ramfs::ROOT, &parts)).map_err(file::fs_status)?;
    let layout = section::image_layout(node)?;
    if digest != 0 && layout.digest() != digest {
        return Err(NtStatus::INVALID_IMAGE_HASH);
    }
    Ok(layout)
}

/// The system ntdll's section object, if `path` is its file and its layout
/// has `digest` (every process shares that one section).
fn system_ntdll(path: &[u16], digest: u64) -> Option<ObjectRef> {
    let ntdll = crate::nt::ntdll::get()?;
    let ObjectBody::Section(s) = &ntdll.section.body else { return None };
    let node = image_file(s)?;
    let same_file = file::volume_path(node).is_ok_and(|p| p == path);
    let same_bytes = s.image.as_ref().is_some_and(|l| l.digest() == digest);
    (same_file && same_bytes).then_some(ntdll.section)
}

fn restore_all(rec: &Record<'_>) -> Result<(usize, usize, u64), Failed> {
    let mut objects = Objects(Vec::new());
    if let Some(mut header) = rec.section(tag::PROCESSES).and_then(|mut r| r.entry()) {
        thread::continue_ids_from(header.u64());
    }
    // The registry as the programs left it, then their keys in it.
    if let Some(r) = rec.section(tag::REGISTRY) {
        let restored = restore_registry(r);
        // The screen's DPI from the registry as the programs left it (a
        // user's choice is there), before the desktops are adopted at it;
        // whatever the replay did, the DPI is chosen from what is there.
        crate::nt::desktop::dpi::choose_with_carried_registry();
        restored?;
    }
    let mut watches = Vec::new();
    each(rec, tag::REGISTRY_KEYS, |mut e| {
        let k = registry::read_key(&mut e).map_err(no_memory)?;
        let id = crate::nt::registry::with(|r| r.adopt_key(&k.path, k.deleted));
        let id = id.inspect_err(|s| {
            warn!(
                "handover: the open registry key {} is not in this kernel's registry: {s:?}",
                crate::events::Utf16(&k.path)
            )
        })?;
        let body = crate::nt::registry::KeyObject { id, name: k.opened_as };
        // Made outside the registry's lock (a key object's drop takes it).
        let o = new_object(ObjectBody::Key(body))?;
        if let Some(w) = k.watch {
            watches.try_push((o.clone(), w)).map_err(no_memory)?;
        }
        objects.set(k.object, o)
    })?;
    // Objects that need nothing else.
    each(rec, tag::EVENTS, |mut e| {
        let ev = EventRec::read(&mut e);
        let kind = if ev.kind == 1 { EventType::Synchronization } else { EventType::Notification };
        let o =
            new_object(ObjectBody::Event(Event { kind, dispatcher: Dispatcher::new(ev.signal) }))?;
        name(&o, ev.head.name)?;
        objects.set(ev.head.id, o)
    })?;
    each(rec, tag::SEMAPHORES, |mut e| {
        let s = SemaphoreRec::read(&mut e);
        let o = new_object(ObjectBody::Semaphore(Semaphore {
            dispatcher: Dispatcher::new(s.count),
            maximum: s.maximum,
        }))?;
        name(&o, s.head.name)?;
        objects.set(s.head.id, o)
    })?;
    let mut timers = Vec::new();
    let mut timer_apcs = Vec::new();
    each(rec, tag::TIMERS, |mut e| {
        let t = TimerRec::read(&mut e);
        let state = TimerState {
            due: t.due,
            due_time: t.due_time,
            period: t.period,
            // Only clock control moves the system time alone, and a
            // handover is refused while it is armed.
            absolute: false,
            apc: None,
            resume: t.resume,
        };
        let o = new_object(ObjectBody::Timer(Timer {
            dispatcher: Dispatcher::new(t.signal),
            synchronization: t.synchronization,
            state: IrqMutex::new(state),
            serial: Timer::serial(),
        }))?;
        name(&o, t.head.name)?;
        if t.due.is_some() {
            timers.try_push(o.clone()).map_err(no_memory)?;
        }
        if let Some(apc) = t.apc {
            timer_apcs.try_push((o.clone(), apc)).map_err(no_memory)?;
        }
        objects.set(t.head.id, o)
    })?;
    each(rec, tag::SECTIONS, |mut e| {
        let (s, frames) = SectionRec::read(&mut e);
        let frames = frames.iter().map(|mut f| (f.u64() as usize, Frame::from_number(f.u64())));
        let section = section::Section::adopt(s.size, s.protect, s.attributes, frames)?;
        let o = new_object(ObjectBody::Section(section))?;
        name(&o, s.head.name)?;
        objects.set(s.head.id, o)
    })?;
    each(rec, tag::IMAGE_SECTIONS, |mut e| {
        let s = ImageSectionRec::read(&mut e);
        let path = s.path.to_vec().map_err(no_memory)?;
        let o = match system_ntdll(&path, s.digest) {
            Some(o) if !s.no_execute => o,
            _ => {
                let layout = image_layout_at(&path, s.digest)?;
                let parts = file::components(&path, false)?;
                let node = file::with_fs(|fs| fs.resolve(crate::fs::ramfs::ROOT, &parts))
                    .map_err(file::fs_status)?;
                let section = section::Section::of_layout(layout, node, s.no_execute)?;
                new_object(ObjectBody::Section(section))?
            }
        };
        let ObjectBody::Section(section) = &o.body else { return Err(NtStatus::INTERNAL_ERROR) };
        let layout = section.image.as_ref().ok_or(NtStatus::INTERNAL_ERROR)?;
        if layout.size() != s.size {
            return Err(NtStatus::INVALID_IMAGE_FORMAT);
        }
        if s.dynamic != 0 {
            layout.adopt_dynamic(s.dynamic)?;
        }
        name(&o, s.head.name)?;
        objects.set(s.head.id, o)
    })?;
    each(rec, tag::FILES, |mut e| {
        let f = FileRec::read(&mut e);
        let path = f.path.to_vec().map_err(no_memory)?;
        let o = file::reopen(&path, f.granted, f.share, f.options, f.position)?;
        objects.set(f.id, o)
    })?;
    each(rec, tag::FILE_SECTIONS, |mut e| {
        let s = FileSectionRec::read(&mut e);
        let f = objects.get(s.file).ok_or(NtStatus::INVALID_HANDLE)?.clone();
        let ObjectBody::File(file_body) = &f.body else {
            return Err(NtStatus::OBJECT_TYPE_MISMATCH);
        };
        let node = file_body.node;
        let section = section::Section::new_file(f.clone(), node, s.size, s.protect)?;
        let o = new_object(ObjectBody::Section(section))?;
        name(&o, s.head.name)?;
        objects.set(s.head.id, o)
    })?;
    let mut pipes: Vec<(u32, KArc<pipe::Pipe>)> = Vec::new();
    each(rec, tag::PIPES, |mut e| {
        let (p, messages) = PipeRec::read(&mut e);
        let copy = |b: &[u8]| -> Result<Vec<u8>, NtStatus> {
            let mut v = Vec::new();
            v.try_extend_from_slice(b).map_err(no_memory)?;
            Ok(v)
        };
        let lengths = |t: &record::Table<'_>| -> Result<Vec<u64>, NtStatus> {
            let mut v = Vec::new();
            for mut m in t.iter() {
                v.try_push(m.u64()).map_err(no_memory)?;
            }
            Ok(v)
        };
        let carried = pipe::Carried {
            name: p.name.to_vec().map_err(no_memory)?,
            max_instances: p.max_instances,
            message_type: p.message_type,
            quota: p.quota,
            conn: p.conn,
            server_open: p.server_open,
            generation: p.generation,
            inbox: [copy(p.inbox[0])?, copy(p.inbox[1])?],
            messages: [lengths(&messages[0])?, lengths(&messages[1])?],
            asked: p.asked,
            default_wait: p.default_wait,
            server_process: p.processes[0],
            client_process: p.processes[1],
        };
        pipes.try_push((p.index, pipe::adopt(carried)?)).map_err(no_memory)
    })?;
    each(rec, tag::PIPE_ENDS, |mut e| {
        let r = PipeEndRec::read(&mut e);
        let (_, p) = pipes.iter().find(|(i, _)| *i == r.pipe).ok_or(NtStatus::INVALID_HANDLE)?;
        let end = pipe::adopt_end(
            p.clone(),
            pipe::CarriedEnd {
                end: r.end,
                generation: r.generation,
                synchronous: r.synchronous,
                message_reads: r.message_reads,
                modes: r.modes,
            },
        )?;
        objects.set(r.id, new_object(ObjectBody::Pipe(end))?)
    })?;
    // The wlanapi sessions, as the file objects the handles name, then
    // the interface (its profiles loaded, the connection joined again);
    // the network icons wait for the desktops below.
    let wifi = match rec.section(tag::WIFI) {
        Some(r) => super::wifi::read(r).map_err(|status| Failed {
            section: tag::WIFI,
            index: 0,
            status,
        })?,
        None => super::wifi::Wifi::default(),
    };
    let super::wifi::Wifi { sessions: wlan_sessions, icons: wifi_icons, wlan } = wifi;
    for (index, (id, s)) in wlan_sessions.into_iter().enumerate() {
        let made = crate::nt::wlan::adopt_session(s)
            .and_then(|o| objects.set(id, o))
            .map_err(|status| Failed { section: tag::WIFI, index: index as u32, status });
        made?;
    }
    if let Some(c) = wlan {
        crate::nt::wlan::adopt(c).map_err(|status| Failed {
            section: tag::WIFI,
            index: 0,
            status,
        })?;
    }
    each(rec, tag::TOKENS, |mut e| {
        let (id, o) = read_token(&mut e)?;
        objects.set(id, o)
    })?;
    each(rec, tag::KEYED_EVENTS, |mut e| {
        let head = programs::read_keyed_event(&mut e);
        let o = new_object(ObjectBody::KeyedEvent(keyed_event::KeyedEvent::default()))?;
        name(&o, head.name)?;
        objects.set(head.id, o)
    })?;
    each(rec, tag::IO_COMPLETIONS, |mut e| {
        let head_id = e.u32();
        let head_name = e.wide();
        let mut queue = CompletionQueue::default();
        for mut p in e.table().iter() {
            let p = PacketRec::read(&mut p);
            queue
                .push(CompletionPacket::new(p.key, p.context, p.status, p.information))
                .map_err(no_memory)?;
        }
        let o = new_object(ObjectBody::IoCompletion(IoCompletion {
            dispatcher: Dispatcher::new(0),
            queue: IrqMutex::new(queue),
        }))?;
        name(&o, head_name)?;
        objects.set(head_id, o)
    })?;
    each(rec, tag::CONSOLES, |mut e| {
        let (id, input) = programs::read_console(&mut e);
        let body = if input { ObjectBody::ConsoleInput } else { ObjectBody::ConsoleOutput };
        objects.set(id, new_object(body)?)
    })?;
    // Window stations and desktops: this kernel's, by name; a program's
    // made again, stations before their desktops, pinned (as by a
    // handle) until the handles and connections hold them.
    let _winsta_pins = restore_stations(rec, &mut objects)?;
    // Sockets (milestone (e)): the stack's own state, then the endpoints
    // with their kernel sockets; their requests once the processes and
    // threads they name are there.
    let sockets = restore_sockets(rec, &mut objects)?;

    // The Linux processes' own state: its file mappings' sections first
    // (the views below name them), the rest once the processes are
    // there.
    let linux = super::linux::Linux::read(rec).map_err(|e| {
        warn!("handover: the Linux state cannot be read: {e:?}");
        match e {
            super::linux::ReadError::NoMemory => NtStatus::NO_MEMORY,
            super::linux::ReadError::Unknown(_) => NtStatus::NOT_SUPPORTED,
        }
    })?;
    let (linux_rebuild, linux_sections) = crate::lx::carry::Rebuild::begin(&linux)
        .map_err(|status| Failed { section: tag::LX_MAPS, index: 0, status })?;
    for (id, s) in linux_sections {
        objects.set(id, new_object(ObjectBody::Section(s))?)?;
    }

    // Processes with their address spaces.
    let mut processes: Vec<KArc<Process>> = Vec::new();
    let mut first = true;
    each(rec, tag::PROCESSES, |mut e| {
        if core::mem::take(&mut first) {
            return Ok(()); // the header (the next NT id)
        }
        let p = ProcessRec::read(&mut e);
        let process = restore_process(rec, &p, &objects)?;
        if programs::version_of(tag::PROCESSES) >= 5 {
            // 0: an older writer did not count (this one is the first
            // counted).
            let count = p.handovers.max(1);
            note_handovers(process.id, count).map_err(no_memory)?;
            crate::info!(
                "handover: process {} has come through {count} handover(s){}",
                process.name,
                if p.handovers == 0 {
                    " (counted from here: an older PROCESSES version)"
                } else {
                    ""
                }
            );
        }
        processes.try_push(process).map_err(no_memory)
    })?;
    share_owned_frames(rec).map_err(|status| Failed {
        section: tag::ADDRESS_SPACES,
        index: 0,
        status,
    })?;
    let find = |pid: u64| processes.iter().find(|p| p.id == pid).cloned();
    each(rec, tag::WINSTA_CONNECTIONS, |mut e| {
        let (pid, c) = desktop::read_connection(&mut e)?;
        let process = find(pid).ok_or(NtStatus::INVALID_CID)?;
        let c = c.map(|id| objects.get(id).cloned().ok_or(NtStatus::INVALID_HANDLE))?;
        process.ui.adopt(c);
        Ok(())
    })?;
    each(rec, tag::PROCESS_OBJECTS, |mut e| {
        let (id, pid) = programs::read_process_object(&mut e);
        let p = find(pid).ok_or(NtStatus::INVALID_CID)?;
        objects.set(id, new_object(ObjectBody::Process(p))?)
    })?;

    // The rest of the Linux processes' own state (their threads'
    // pointers for below).
    let bases = linux_rebuild.finish(&linux)?;
    drop(linux);

    // Threads: objects first, started last.
    let mut live = Vec::new();
    each(rec, tag::THREADS, |mut e| {
        let (t, apc_table) = ThreadRec::read(&mut e);
        let fx = carried_xstate(&t)?;
        let process = find(t.pid).ok_or(NtStatus::INVALID_CID)?;
        let regs = user_regs(&t.regs);
        let resume = match t.state {
            thread_state::SYSCALL => {
                if !regs.is_valid() || !syscalls::restartable(t.number) {
                    return Err(NtStatus::INVALID_PARAMETER);
                }
                Resume::Syscall { number: t.number, regs, fx, deadline: t.deadline }
            }
            thread_state::USER => {
                if !regs.is_valid() {
                    return Err(NtStatus::INVALID_PARAMETER);
                }
                Resume::User { regs, fx }
            }
            thread_state::START => {
                if !regs.is_valid() {
                    return Err(NtStatus::INVALID_PARAMETER);
                }
                // An MXCSR from an older writer is ignored: a new thread
                // starts with a fresh x87/SSE state.
                Resume::Start { regs }
            }
            _ => return Err(NtStatus::INVALID_PARAMETER),
        };
        let mut apcs = Vec::new();
        for mut a in apc_table.iter() {
            let [routine, a0, a1, a2, special] = programs::read_apc(&mut a);
            apcs.try_push(UserApc::carried(routine, [a0, a1, a2], special != 0))
                .map_err(no_memory)?;
        }
        let o = thread::adopt(thread::Adopted {
            id: t.tid,
            teb: t.teb,
            process,
            win32_start: t.win32_start,
            create_time: t.create_time,
            priority: (t.priority, t.base_priority),
            affinity: t.affinity,
            ordinal: t.ordinal,
            resume: Some(resume),
            exited: None,
            suspend: t.suspend,
            apcs,
            bases: bases.iter().find(|b| b.0 == t.tid).map(|b| b.1),
        })?;
        if t.impersonation != 0 {
            let token = objects.get(t.impersonation).ok_or(NtStatus::INVALID_HANDLE)?.clone();
            if let ObjectBody::Thread(nt) = &o.body {
                *nt.impersonation.lock() = Some(token);
            }
        }
        live.try_push((t.tid, o.clone())).map_err(no_memory)?;
        objects.set(t.object, o)
    })?;
    each(rec, tag::POLICIES, |mut e| {
        let (pid, words, threads) = programs::read_policies(&mut e);
        let mut all = crate::nt::mitigation::NONE;
        // One this kernel does not know could not be held to.
        for (i, mut flags) in words.iter().enumerate() {
            *all.get_mut(i).ok_or(NtStatus::NOT_SUPPORTED)? = flags.u64() as u32;
        }
        find(pid).ok_or(NtStatus::INVALID_CID)?.mitigation.adopt(&all);
        for mut tid in threads.iter() {
            let tid = tid.u64();
            let (_, o) = live.iter().find(|(id, _)| *id == tid).ok_or(NtStatus::INVALID_CID)?;
            if let ObjectBody::Thread(t) = &o.body {
                t.set_makes_code(true);
            }
        }
        Ok(())
    })?;
    each(rec, tag::EXITED_THREADS, |mut e| {
        let x = ExitedThreadRec::read(&mut e);
        let process = find(x.pid).ok_or(NtStatus::INVALID_CID)?;
        let o = thread::adopt(thread::Adopted {
            id: x.tid,
            teb: x.teb,
            process,
            win32_start: x.win32_start,
            create_time: x.create_time,
            priority: (thread::PROCESS_BASE_PRIORITY, thread::PROCESS_BASE_PRIORITY),
            affinity: 0,
            ordinal: 0,
            resume: None,
            exited: Some((NtStatus(x.exit_status), x.exit_time)),
            suspend: 0,
            apcs: Vec::new(),
            bases: None,
        })?;
        objects.set(x.id, o)
    })?;
    each(rec, tag::MUTANTS, |mut e| {
        let m = MutantRec::read(&mut e);
        let owner = (m.owner != 0).then_some(m.owner);
        let state = MutantState { owner, count: m.count, abandoned: m.abandoned };
        let o = new_object(ObjectBody::Mutant(Mutant {
            dispatcher: Dispatcher::new(i32::from(owner.is_none())),
            state: IrqMutex::new(state),
        }))?;
        if let Some(tid) = owner {
            let (_, t) = live.iter().find(|(id, _)| *id == tid).ok_or(NtStatus::INVALID_CID)?;
            thread::note_owner(t, &o)?;
        }
        name(&o, m.head.name)?;
        objects.set(m.head.id, o)
    })?;
    // The registry's watches, their requests' events and threads there.
    let watch_count = watches.len();
    for (o, w) in watches {
        restore_watch(&o, w, &objects, &find).map_err(|status| Failed {
            section: tag::REGISTRY_KEYS,
            index: 0,
            status,
        })?;
    }
    if let Some(keys) = rec.section(tag::REGISTRY_KEYS) {
        let mut keys = keys;
        let mut n = 0;
        while keys.entry().is_some() {
            n += 1;
        }
        crate::info!(
            "handover: {n} open registry key(s) resumed, {watch_count} change notification(s)"
        );
    }
    // Timers' APCs go to threads rebuilt now.
    for (timer, (thread_id, routine, context)) in &timer_apcs {
        let thread = objects.get(*thread_id).ok_or(NtStatus::INVALID_HANDLE)?.clone();
        if let ObjectBody::Timer(t) = &timer.body {
            t.state.lock().apc = Some((thread, *routine, *context));
        }
    }

    each(rec, tag::SOCKETS, |mut e| {
        let s = SocketRec::read(&mut e).map_err(socket_damage)?;
        let object = objects.get(s.id).ok_or(NtStatus::INVALID_HANDLE)?.clone();
        let mut requests = Vec::new();
        for q in s.requests {
            let process = find(q.pid).ok_or(NtStatus::INVALID_CID)?;
            let get = |id: u32| match id {
                0 => Ok(None),
                id => objects.get(id).cloned().map(Some).ok_or(NtStatus::INVALID_HANDLE),
            };
            let apc = match get(q.apc_thread)? {
                Some(thread) => {
                    let [routine, a0, a1, a2] = q.apc;
                    Some((thread, UserApc::carried(routine, [a0, a1, a2], false)))
                }
                None => None,
            };
            let mut endpoints = Vec::new();
            for (handle, id, events) in q.endpoints {
                let o = get(id)?.ok_or(NtStatus::INVALID_HANDLE)?;
                let ObjectBody::Socket(ep) = &o.body else {
                    return Err(NtStatus::OBJECT_TYPE_MISMATCH);
                };
                endpoints.try_push((handle, ep.state.clone(), events)).map_err(no_memory)?;
            }
            requests
                .try_push(afd::CarriedRequest {
                    kind: q.kind,
                    process,
                    iosb: q.iosb,
                    event: get(q.event)?,
                    context: q.context,
                    apc,
                    flag: q.flag,
                    done: q.done,
                    output: q.output,
                    output_len: q.output_len,
                    receive: q.receive,
                    local: q.local,
                    buffers: q.buffers,
                    endpoints,
                    address: q.address,
                    address_len: q.address_len,
                    to: q.to,
                })
                .map_err(no_memory)?;
        }
        afd::adopt_requests(&object, requests)
    })?;
    if let Some((count, stopped_ns)) = sockets {
        let now = crate::time::raw_monotonic_ns();
        crate::info!(
            "handover: {count} socket(s) resumed; the network was stopped for {} ms",
            now.saturating_sub(stopped_ns) / 1_000_000
        );
    }

    // Handle tables.
    each(rec, tag::HANDLES, |mut e| {
        let pid = e.u64();
        let process = find(pid).ok_or(NtStatus::INVALID_CID)?;
        let mut table = process.handles.lock();
        for mut h in e.table().iter() {
            let h = HandleRec::read(&mut h);
            let object = objects.get(h.object).ok_or(NtStatus::INVALID_HANDLE)?.clone();
            let entry = HandleEntry { object, access: h.access, attributes: h.attributes };
            table
                .insert_at(crate::nt::object::Handle(h.handle), entry)
                .map_err(|_| NtStatus::INVALID_HANDLE)?;
        }
        Ok(())
    })?;
    each(rec, tag::SECURITY, |mut e| {
        let (id, sd) = programs::read_security(&mut e);
        let object = objects.get(id).ok_or(NtStatus::INVALID_HANDLE)?;
        let mut copy = Vec::new();
        copy.try_extend_from_slice(sd).map_err(no_memory)?;
        if let ObjectBody::Pipe(end) = &object.body {
            end.set_security(crate::nt::security::copy_bytes(&copy)?);
        }
        *object.security.lock() = Some(copy);
        Ok(())
    })?;
    for t in &timers {
        crate::nt::timer::adopt(t)?;
    }

    // Console sessions, their processes put back in them.
    if let Some(r) = rec.section(tag::CONSOLE_SESSIONS) {
        restore_consoles(r, &objects, &find).map_err(|(index, status)| Failed {
            section: tag::CONSOLE_SESSIONS,
            index,
            status,
        })?;
    }

    // The desktops, before any thread runs: their windows, messages and
    // input, shown again.
    if let Some(r) = rec.section(tag::DESKTOPS) {
        restore_desktops(r, rec.section(tag::LAYERS), &objects)
            .map_err(|(section, status)| Failed { section, index: 0, status })?;
    }
    // The clipboards, over the stations and windows now there.
    if let Some(r) = rec.section(tag::CLIPBOARDS) {
        restore_clipboards(r, &find).map_err(|(index, status)| Failed {
            section: tag::CLIPBOARDS,
            index,
            status,
        })?;
    }

    // The network icons and their agents, on the desktops made live
    // above: the agent is not started again (`nt::action`).
    for (index, i) in wifi_icons.into_iter().enumerate() {
        let Some(desk) = crate::nt::session::desk(i.session) else {
            return Err(Failed {
                section: tag::WIFI,
                index: index as u32,
                status: NtStatus::INVALID_PARAMETER,
            });
        };
        crate::nt::desktop::adopt_wifi(&desk.shell, i.agent, i.state);
        let mut words = [0u8; 160];
        let n = crate::nt::desktop::wifi_words(i.state.as_ref(), &mut words);
        crate::info!(
            "handover: session {}'s network icon resumed: agent pid {}, {}",
            i.session,
            i.agent,
            core::str::from_utf8(&words[..n]).unwrap_or("?")
        );
    }

    // Remote assistance under way, on the desktops made live above.
    if let Some(r) = rec.section(tag::ASSIST) {
        super::assist::restore(r).map_err(|status| Failed {
            section: tag::ASSIST,
            index: 0,
            status,
        })?;
    }

    // Go. The pause is published first: a thread may run on another CPU
    // as soon as it starts and ask GalaHandoverPause at once (a sleep
    // that spanned the handover is already due).
    let pause_ms = publish_pause(rec);
    for (_, t) in &live {
        thread::start_adopted(t)?;
    }
    for p in &processes {
        crate::info!(
            "handover: resumed process {} (pid {}): {} thread(s)",
            p.name,
            p.id,
            p.thread_count()
        );
        RESUMED.lock().try_push(p.clone()).map_err(no_memory)?;
    }
    Ok((processes.len(), live.len(), pause_ms))
}

/// REGISTRY: the changes applied over this kernel's boot keys (and the
/// disk's log), in order; a change whose key is not there is skipped, as
/// a log's replay skips it.
fn restore_registry(r: Reader<'_>) -> Result<(), Failed> {
    let fail =
        |index: usize, status| Failed { section: tag::REGISTRY, index: index as u32, status };
    let c = registry::read_changes(r).map_err(|e| match e {
        None => fail(0, NtStatus::NO_MEMORY),
        Some(i) => fail(i, NtStatus::INVALID_PARAMETER),
    })?;
    let (k, v, vol, gone) = registry::counts(&c);
    let mut skipped = 0;
    crate::nt::registry::with(|reg| {
        for (i, (op, volatile)) in c.ops.iter().enumerate() {
            match reg.apply_as(op, *volatile) {
                Ok(()) => {}
                Err(NtStatus::NO_MEMORY) => return Err(NtStatus::NO_MEMORY),
                Err(status) => {
                    skipped += 1;
                    warn!("handover: registry change {i} not applied: {status:?}");
                }
            }
        }
        Ok(())
    })
    .map_err(|status| fail(0, status))?;
    crate::info!(
        "handover: the registry's changes since boot applied: {k} key(s) ({vol} volatile) and \
         {v} value(s), {gone} boot key(s) deleted, {skipped} skipped{}",
        if c.whole { "" } else { " (over the disk's log)" }
    );
    Ok(())
}

/// A key object's carried watch given back: its subordinate key object,
/// the requests' events and completion routines' threads by id.
fn restore_watch(
    key: &ObjectRef,
    w: crate::nt::regnotify::Carried<u32>,
    objects: &Objects,
    find: &dyn Fn(u64) -> Option<KArc<Process>>,
) -> Result<(), NtStatus> {
    let ObjectBody::Key(k) = &key.body else { return Err(NtStatus::OBJECT_TYPE_MISMATCH) };
    let w = w.map(|id| objects.get(id).cloned().ok_or(NtStatus::INVALID_HANDLE))?;
    let subordinate = match &w.subordinate {
        Some(o) => match &o.body {
            ObjectBody::Key(s) => Some((o.clone(), s.id)),
            _ => return Err(NtStatus::OBJECT_TYPE_MISMATCH),
        },
        None => None,
    };
    crate::nt::regnotify::adopt(k.owner(), k.id, subordinate, w, find)
}

/// CONSOLE_SESSIONS: each session made again with its state, its host's
/// event, and its processes put in it. A failure names the session's
/// index in the section: an object id not in OBJECTS (INVALID_HANDLE), a
/// process not carried (INVALID_CID), a size over the session's limits
/// (INVALID_PARAMETER).
fn restore_consoles(
    r: Reader<'_>,
    objects: &Objects,
    find: &dyn Fn(u64) -> Option<KArc<crate::nt::process::Process>>,
) -> Result<(), (u32, NtStatus)> {
    let c = consoles::read(r).map_err(|_| (0, NtStatus::NO_MEMORY))?;
    for (index, s) in (0u32..).zip(c.sessions) {
        let at = |status| (index, status);
        let members =
            crate::mm::heap::try_to_vec(&s.members).map_err(|_| at(NtStatus::NO_MEMORY))?;
        let (id, host, pending) = (s.id, s.host, s.output.len());
        let s = s.map(|o| objects.get(o).cloned().ok_or(NtStatus::INVALID_HANDLE)).map_err(at)?;
        let session = crate::nt::conhost::adopt(s, c.next_id).map_err(at)?;
        for pid in &members {
            let process = find(*pid).ok_or(at(NtStatus::INVALID_CID))?;
            process.set_console(Some(session.clone()));
        }
        crate::info!(
            "handover: console {id} resumed: host pid {host}, {} process(es), {pending} byte(s) \
             of output not shown yet",
            members.len()
        );
    }
    Ok(())
}

/// DESKTOPS: each session's registry, hooks and desktop given back (the
/// desktop made live and shown whole), HWNDs going on from where the
/// writer's were, the same wallpaper.
/// WINDOW_STATIONS: each station and desktop object, the system's found
/// or made as a session makes them, a program's made again by name
/// (stations first, a desktop needs its station). The pins keep the
/// program's alive until their handles exist.
fn restore_stations(
    rec: &Record<'_>,
    objects: &mut Objects,
) -> Result<Vec<crate::nt::object::NamePin>, Failed> {
    use crate::nt::winsta::{self, Plain};
    let mut entries = Vec::new();
    each(rec, tag::WINDOW_STATIONS, |mut e| {
        let entry = desktop::read_station(&mut e).map_err(no_memory)?;
        entries.try_push(entry).map_err(no_memory)
    })?;
    let mut pins = Vec::new();
    pins.try_reserve_exact(entries.len()).map_err(|_| Failed {
        section: tag::WINDOW_STATIONS,
        index: 0,
        status: NtStatus::NO_MEMORY,
    })?;
    let (mut stations, mut desktops) = (0, 0);
    for desktops_now in [false, true] {
        for (index, (id, n)) in entries.iter().enumerate() {
            if n.desktop.is_some() != desktops_now {
                continue;
            }
            let failed =
                |status| Failed { section: tag::WINDOW_STATIONS, index: index as u32, status };
            let pin = winsta::find_named(n).map_err(|st| {
                crate::warn!(
                    "handover: window station {}{}{} in session {} not found or made: {st:?}",
                    Plain(&n.station),
                    if n.desktop.is_some() { "\\" } else { "" },
                    Plain(n.desktop.as_deref().unwrap_or(&[])),
                    n.session
                );
                failed(st)
            })?;
            objects.set(*id, (*pin).clone()).map_err(failed)?;
            stations += usize::from(n.desktop.is_none() && n.made_station);
            desktops += usize::from(n.made_desktop);
            // Reserved above.
            pins.try_push(pin).map_err(|_| failed(NtStatus::NO_MEMORY))?;
        }
    }
    if stations + desktops != 0 {
        crate::info!(
            "handover: {stations} window station(s) and {desktops} desktop(s) a program made, made \
             again"
        );
    }
    Ok(pins)
}

/// CLIPBOARDS: each clipboard onto its station (found or made by name, as
/// WINDOW_STATIONS' are), its charged bytes charged to their setters
/// again. A station not found is named; the index is the entry's.
fn restore_clipboards(
    mut r: Reader<'_>,
    find: &dyn Fn(u64) -> Option<KArc<Process>>,
) -> Result<(), (u32, NtStatus)> {
    use crate::nt::winsta::{self, Named, Plain};
    let mut i = 0;
    while let Some(mut e) = r.entry() {
        let at = |status| (i, status);
        let b = clipboard::read(&mut e).map_err(|_| at(NtStatus::NO_MEMORY))?;
        let named = Named {
            session: b.session,
            station: b.station,
            desktop: None,
            owner: b.owner,
            made_station: b.made,
            made_desktop: false,
            heap: 0,
        };
        // A program's station is there already (WINDOW_STATIONS: its
        // handles or a connection hold it); the system's is found or made.
        let station = if named.made_station {
            winsta::station_by_name(named.session, &named.station)
        } else {
            winsta::find_named(&named)
        };
        let station = station.map_err(|st| {
            crate::warn!(
                "handover: the clipboard's window station {} in session {} is not in this \
                 kernel: {st:?}",
                Plain(&named.station),
                named.session
            );
            at(st)
        })?;
        let s = winsta::station_of(&station).ok_or(at(NtStatus::OBJECT_TYPE_MISMATCH))?;
        let (count, bytes, sequence) = (b.clip.formats.len(), b.clip.bytes(), b.clip.sequence);
        let charge = |pid: u32, len: usize| {
            let process = find(u64::from(pid))?;
            crate::nt::clipboard::charge(&process.quota, len).ok()
        };
        let uncharged = s.clipboard.adopt(b.clip, charge).map_err(at)?;
        crate::info!(
            "handover: {}'s clipboard in session {} resumed: {count} format(s) ({bytes} bytes), \
             sequence number {sequence}",
            Plain(&named.station),
            named.session
        );
        if uncharged != 0 {
            crate::warn!(
                "handover: {uncharged} format(s) on {}'s clipboard in session {} not charged \
                 again: their setter is not carried or its paged pool quota refused them",
                Plain(&named.station),
                named.session
            );
        }
        i += 1;
    }
    Ok(())
}

/// DESKTOPS with LAYERS (the windows' composition layers) when there is
/// one; a failure names the section it came from.
fn restore_desktops(
    r: Reader<'_>,
    layers: Option<Reader<'_>>,
    objects: &Objects,
) -> Result<(), (u32, NtStatus)> {
    let mut d = desktop::read(r).map_err(|s| (tag::DESKTOPS, s))?;
    if let Some(l) = layers {
        desktop::read_layers(l, &mut d).map_err(|s| (tag::LAYERS, s))?;
    }
    restore_desks(d, objects).map_err(|s| (tag::DESKTOPS, s))
}

fn restore_desks(d: desktop::Desktops<u32>, objects: &Objects) -> Result<(), NtStatus> {
    crate::nt::window::continue_hwnds_from(d.next_hwnd);
    let wallpaper = core::str::from_utf8(&d.wallpaper).unwrap_or("");
    if !wallpaper.is_empty() && wallpaper != crate::nt::desktop::wallpaper_name() {
        crate::info!("handover: the desktop's wallpaper is {wallpaper}, as before");
        crate::nt::desktop::choose_wallpaper(Some(wallpaper));
    }
    let get = |id: u32| objects.get(id).cloned().ok_or(NtStatus::INVALID_HANDLE);
    for desk in d.desks {
        let at = crate::nt::session::ensure(desk.session)?;
        let mut windows = desk.windows.map(get)?;
        // Each window on its desktop, by this kernel's number.
        for (hwnd, id) in desk.on {
            let d = get(id)?;
            let number =
                crate::nt::winsta::desktop_number(&d).ok_or(NtStatus::OBJECT_TYPE_MISMATCH)?;
            for w in windows.windows.iter_mut().filter(|w| w.hwnd == hwnd) {
                w.on = number;
            }
        }
        let (registered, posted, sent) =
            (windows.windows.len(), windows.posted.len(), windows.sent.len());
        at.windows.adopt(windows)?;
        at.hooks.adopt(desk.hooks)?;
        crate::nt::desktop::note_handovers(desk.handovers);
        let layered = desk.shell.as_ref().map(|s| layer_counts(&s.state.layers));
        let on_screen = match desk.shell {
            Some(s) => crate::nt::desktop::adopt(&at.shell, s.map(get)?)?,
            None => 0,
        };
        if let Some((layers, windows, bytes)) = layered.filter(|&(n, ..)| n > 0) {
            crate::info!(
                "handover: session {}'s composition layers resumed: {layers} layer(s) over \
                 {windows} window(s) ({bytes} bytes of pictures)",
                desk.session
            );
        }
        crate::info!(
            "handover: session {}'s desktop resumed: {on_screen} window(s) on the screen, \
             {registered} in the registry, {posted} posted and {sent} sent message(s)",
            desk.session
        );
        if programs::version_of(tag::DESKTOPS) >= 2 {
            crate::info!(
                "handover: session {}'s desktop has come through {} handover(s){}",
                desk.session,
                desk.handovers.max(1),
                if desk.handovers == 0 {
                    " (counted from here: an older DESKTOPS version)"
                } else {
                    ""
                }
            );
        }
    }
    Ok(())
}

/// Notes how long the programs were stopped (GalaHandoverPause), up to
/// now, just before their threads go on, and returns it (ms). In the tick
/// count that waits' deadlines and GetTickCount use, from when the
/// programs stopped (just before the record; the record's own time if the
/// writer did not say): what a sleep spanning the handover can be late by.
fn publish_pause(rec: &Record<'_>) -> u64 {
    let stopped = rec.section(tag::STOPPED).map(|mut s| s.u64()).unwrap_or_else(|| {
        rec.section(tag::CLOCK).map_or(0, |mut c| record::Clock::read(&mut c).ticks())
    });
    let ticks = crate::time::raw_ticks().saturating_sub(stopped);
    let pause_ms = ticks * 1000 / crate::time::TICK_HZ;
    crate::nt::syscalls::set_handover_pause(super::generation(), pause_ms);
    pause_ms
}

fn socket_damage(e: Option<AllocError>) -> NtStatus {
    if e.is_some() { NtStatus::NO_MEMORY } else { NtStatus::INVALID_PARAMETER }
}

/// NET and the first pass over SOCKETS: the stack's carried state (the
/// card's address, the port counter, closing connections) and every
/// endpoint with its kernel socket rebuilt. Returns how many endpoints
/// and when the old kernel stopped the network (None: no sockets).
fn restore_sockets(
    rec: &Record<'_>,
    objects: &mut Objects,
) -> Result<Option<(usize, u64)>, Failed> {
    let Some(mut net) = rec.section(tag::NET) else { return Ok(None) };
    let fail = |section, status| Failed { section, index: 0, status };
    let stack = sockets::read_net(&mut net).map_err(|_| fail(tag::NET, NtStatus::NO_MEMORY))?;
    tcp::adopt_stack(&stack).map_err(|e| fail(tag::NET, afd::status_of(e)))?;
    let mut count = 0;
    each(rec, tag::SOCKETS, |mut e| {
        let s = SocketRec::read(&mut e).map_err(socket_damage)?;
        let get = |id: u32| match id {
            0 => Ok(None),
            id => objects.get(id).cloned().map(Some).ok_or(NtStatus::INVALID_HANDLE),
        };
        let c = afd::CarriedEndpoint {
            transport: afd::Transport::from_number(s.transport)
                .ok_or(NtStatus::INVALID_PARAMETER)?,
            socket: None,
            completion: get(s.port)?.map(|o| (o, s.key)),
            modes: s.modes,
            non_blocking: s.non_blocking,
            select: get(s.select_event)?.map(|o| (o, s.select_mask)),
            recorded: s.recorded,
            signal: s.signal,
            send_side: s.send_side,
            requests: Vec::new(),
        };
        let object = afd::adopt(&c, s.entry.as_ref())?;
        count += 1;
        objects.set(s.id, object)
    })?;
    Ok(Some((count, stack.stopped_ns)))
}

/// Gives back the owners of the frames several carried pages hold: a
/// Linux fork's copy-on-write pages, one frame mapped read-only in the
/// parent and the child (`lx::fork`). The frame allocator's owner counts
/// are not in the record, the pages are: an OWNED frame listed by n
/// pages has n owners (NT programs never list one twice). Without this
/// a write in one process would change the other's page, and the second
/// free would free a frame already free.
fn share_owned_frames(rec: &Record<'_>) -> Result<(), NtStatus> {
    let Some(mut spaces) = rec.section(tag::ADDRESS_SPACES) else { return Ok(()) };
    let mut owned: Vec<u64> = Vec::new();
    while let Some(mut e) = spaces.entry() {
        let _pid = e.u64();
        vad::Vad::read_from(&mut e)?;
        let _views = e.table();
        for mut page in e.table().iter() {
            let page = PageRec::read(&mut page).ok_or(NtStatus::INVALID_PARAMETER)?;
            if page.kind == PageKind::Owned {
                owned.try_push(page.value).map_err(no_memory)?;
            }
        }
    }
    owned.sort_unstable();
    let (mut frames, mut shares) = (0u64, 0u64);
    for run in owned.chunk_by(|a, b| a == b).filter(|r| r.len() > 1) {
        frames += 1;
        for _ in 1..run.len() {
            if !crate::mm::share_frame(Frame::from_number(run[0])) {
                warn!(
                    "handover: frame {:#x} has {} owners, which the frame allocator cannot count",
                    run[0],
                    run.len()
                );
                return Err(NtStatus::INSUFFICIENT_RESOURCES);
            }
            shares += 1;
        }
    }
    if frames != 0 {
        crate::info!(
            "handover: {frames} frame(s) shared copy-on-write again ({shares} owner(s) more than one)"
        );
    }
    Ok(())
}

/// A process and its address space, from PROCESSES and ADDRESS_SPACES.
fn restore_process(
    rec: &Record<'_>,
    p: &ProcessRec<'_>,
    objects: &Objects,
) -> Result<KArc<Process>, NtStatus> {
    let mut spaces = rec.section(tag::ADDRESS_SPACES).ok_or(NtStatus::INVALID_PARAMETER)?;
    let mut e = loop {
        let mut e = spaces.entry().ok_or(NtStatus::INVALID_PARAMETER)?;
        if e.u64() == p.id {
            break e;
        }
    };
    let name = process::intern(p.name).map_err(no_memory)?;
    let path = process::intern(p.path).map_err(no_memory)?;
    let personality = match p.personality {
        programs::PERSONALITY_NT => crate::personality::Personality::Nt,
        programs::PERSONALITY_LINUX => crate::personality::Personality::Linux,
        _ => return Err(NtStatus::NOT_SUPPORTED),
    };
    // A Linux process's image pages are its own (Owned); an NT one's
    // executable is laid out again.
    let layout = if personality == crate::personality::Personality::Linux {
        None
    } else {
        let exe = process::open_program(path)?;
        let ObjectBody::File(f) = &exe.body else { return Err(NtStatus::OBJECT_TYPE_MISMATCH) };
        let layout = section::image_layout(f.node)?;
        drop(exe);
        if layout.base != p.image_base || layout.size() != p.image_size {
            return Err(NtStatus::INVALID_IMAGE_FORMAT);
        }
        if p.image_digest != 0 && layout.digest() != p.image_digest {
            return Err(NtStatus::INVALID_IMAGE_HASH);
        }
        Some(layout)
    };
    let vad = vad::Vad::read_from(&mut e)?;
    let mut views = Vec::new();
    for mut v in e.table().iter() {
        let v = ViewRec::read(&mut v);
        let section = objects.get(v.section).ok_or(NtStatus::INVALID_HANDLE)?.clone();
        views.try_push(section::View::new(v.base, v.size, v.offset, section)).map_err(no_memory)?;
    }
    let mut space = crate::nt::platform::UserSpace::new().map_err(|_| NtStatus::NO_MEMORY)?;
    for mut page in e.table().iter() {
        let page = PageRec::read(&mut page).ok_or(NtStatus::INVALID_PARAMETER)?;
        let view = views.iter().find(|v| (v.base..v.base + v.size).contains(&page.va));
        let frame = match page.kind {
            PageKind::Owned => {
                let frame = Frame::from_number(page.value);
                if space.map_adopted(page.va, frame, page.flags).is_err() {
                    return Err(NtStatus::NO_MEMORY);
                }
                continue;
            }
            PageKind::SharedData => {
                kuser::map_page(&mut space).map_err(|_| NtStatus::NO_MEMORY)?;
                continue;
            }
            // Image pages come back at their first touch
            // (`section::frame_for`): the layout builds them then, and
            // only a listed process's mappings may hold a layout's frame
            // (the trimmer unmaps them from listed processes alone).
            PageKind::Image | PageKind::ImageView => continue,
            PageKind::Section => view.and_then(|v| {
                let index = (page.va - v.base + v.offset) / PAGE_SIZE;
                match &v.section.body {
                    ObjectBody::Section(s) => s.frame(index as usize),
                    _ => None,
                }
            }),
        };
        let mapped = frame.is_some_and(|f| space.map_borrowed(page.va, f, page.flags).is_ok());
        if !mapped {
            return Err(NtStatus::NO_MEMORY);
        }
    }
    process::adopt(process::Adopted {
        id: p.id,
        parent_id: p.parent_id,
        name,
        path,
        space,
        vad,
        views,
        image: (p.image_base, p.image_size),
        layout,
        personality,
        exception_dispatcher: p.exception_dispatcher,
        apc_dispatcher: p.apc_dispatcher,
        create_time: p.create_time,
        threads_created: p.threads_created,
        priority_class: p.priority_class as u8,
        token: match p.token {
            0 => None,
            id => Some(objects.get(id).ok_or(NtStatus::INVALID_HANDLE)?.clone()),
        },
        session: p.session,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames_become_ranges() {
        let frames = [1u64, 2, 3, 7, 9, 10];
        let r: Vec<_> = frame_ranges(&frames).map(|r| (r.base, r.len)).collect();
        assert_eq!(r, [(0x1000, 0x3000), (0x7000, 0x1000), (0x9000, 0x2000)]);
        assert_eq!(frame_ranges(&[]).count(), 0);
    }

    #[test]
    fn registers_round_trip() {
        let words = core::array::from_fn(|i| i as u64 * 7 + 1);
        let r = UserRegs::from_words(&words);
        assert_eq!(regs_of(&r), words);
        assert_eq!(regs_of(&user_regs(&regs_of(&r))), words);
    }
}
