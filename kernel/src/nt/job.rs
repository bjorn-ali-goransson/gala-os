//! Job objects: groups of processes with limits (documented in the Win32
//! "Job Objects" pages and JOBOBJECT_*_INFORMATION; what those leave open
//! is as Windows 11 does it: user/job_test).
//!
//! A process is in a chain of jobs: the innermost (`Process::job`), the
//! one that is within, and so on (`jobs_of`). A job gets its place, within
//! the job its first process was in or in none, with that process, and
//! keeps it for good. It counts, limits and hears of the processes of the
//! jobs within it too, so its `members` are all of these. A process a
//! member creates starts in its creator's jobs, unless their limits let it
//! out (`for_child`), and leaves them when it ends (`left`).
//!
//! Enforced: the active-process limit, the two memory limits (nt::charge),
//! KILL_ON_JOB_CLOSE, breaking away and the interface limits on others'
//! windows, the clipboard, desktops and system parameters. Kept and
//! reported only, with a row in the ledger: working sets, processor time
//! and rate, affinity, priority.
//!
//! **Order.** Every change of who is in which job happens with
//! `MEMBERSHIP` held, and so do the messages it causes, so that a
//! completion port has them in the order of the changes. After it a
//! process's VAD, its job pointer, one job's state at a time, a port's
//! queue, the dispatcher's lock. A chain that can be reached from a
//! process does not change any more, only the process's end of it, and
//! that with its VAD locked: nt::charge walks it with the VAD lock alone.

use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use super::object::{
    CompletionPacket, GenericMapping, ObjectBody, ObjectRef, READ_CONTROL,
    STANDARD_RIGHTS_REQUIRED, SYNCHRONIZE,
};
use super::platform::CpuTimes;
use super::process::{self, Process};
use super::status::NtStatus;
use super::wait::{self, Dispatcher};
use crate::mm::heap::{KArc, TryVec};
use crate::sync::IrqMutex;

pub const JOB_OBJECT_ASSIGN_PROCESS: u32 = 0x1;
pub const JOB_OBJECT_SET_ATTRIBUTES: u32 = 0x2;
pub const JOB_OBJECT_QUERY: u32 = 0x4;
pub const JOB_OBJECT_TERMINATE: u32 = 0x8;
pub const JOB_OBJECT_ALL_ACCESS: u32 = STANDARD_RIGHTS_REQUIRED | SYNCHRONIZE | 0x3f;

pub const JOB_MAPPING: GenericMapping = GenericMapping {
    read: READ_CONTROL | JOB_OBJECT_QUERY,
    write: READ_CONTROL
        | JOB_OBJECT_ASSIGN_PROCESS
        | JOB_OBJECT_SET_ATTRIBUTES
        | JOB_OBJECT_TERMINATE,
    execute: READ_CONTROL | SYNCHRONIZE,
    all: JOB_OBJECT_ALL_ACCESS,
};

/// NtIsProcessInJob's answers.
pub const PROCESS_IN_JOB: NtStatus = NtStatus(0x0000_0123);
pub const PROCESS_NOT_IN_JOB: NtStatus = NtStatus(0x0000_0124);

// The information classes (JOBOBJECTINFOCLASS) and their sizes on x64.
pub const BASIC_ACCOUNTING: u32 = 1;
pub const BASIC_LIMIT: u32 = 2;
pub const PROCESS_ID_LIST: u32 = 3;
pub const UI_RESTRICTIONS: u32 = 4;
pub const END_OF_JOB_TIME: u32 = 6;
pub const COMPLETION_PORT: u32 = 7;
pub const BASIC_AND_IO_ACCOUNTING: u32 = 8;
pub const EXTENDED_LIMIT: u32 = 9;
pub const CPU_RATE_CONTROL: u32 = 15;
const BASIC_ACCOUNTING_SIZE: usize = 48;
const BASIC_AND_IO_ACCOUNTING_SIZE: usize = 96;
const BASIC_LIMIT_SIZE: usize = 64;
/// The largest of the classes but the list of processes.
pub const EXTENDED_LIMIT_SIZE: usize = 144;

// JOBOBJECT_EXTENDED_LIMIT_INFORMATION, which starts with the basic one:
// where its values are. (IO_COUNTERS at 64: nothing is counted.)
const PROCESS_TIME: usize = 0;
const JOB_TIME: usize = 8;
const LIMIT_FLAGS: usize = 16;
const WORKING_SET: usize = 24;
const ACTIVE_PROCESSES: usize = 40;
const AFFINITY: usize = 48;
const PRIORITY_CLASS: usize = 56;
const SCHEDULING_CLASS: usize = 60;
const PROCESS_MEMORY: usize = 112;
const JOB_MEMORY: usize = 120;
const PEAK_PROCESS_MEMORY: usize = 128;
const PEAK_JOB_MEMORY: usize = 136;

// LimitFlags (JOB_OBJECT_LIMIT_*).
const LIMIT_WORKING_SET: u32 = 0x1;
const LIMIT_PROCESS_TIME: u32 = 0x2;
const LIMIT_JOB_TIME: u32 = 0x4;
const LIMIT_ACTIVE_PROCESS: u32 = 0x8;
const LIMIT_AFFINITY: u32 = 0x10;
const LIMIT_PRIORITY_CLASS: u32 = 0x20;
const PRESERVE_JOB_TIME: u32 = 0x40;
const LIMIT_SCHEDULING_CLASS: u32 = 0x80;
const LIMIT_PROCESS_MEMORY: u32 = 0x100;
const LIMIT_JOB_MEMORY: u32 = 0x200;
const BREAKAWAY_OK: u32 = 0x800;
const SILENT_BREAKAWAY_OK: u32 = 0x1000;
const KILL_ON_JOB_CLOSE: u32 = 0x2000;
const SUBSET_AFFINITY: u32 = 0x4000;
/// The flags the basic class sets, and all there are.
const BASIC_FLAGS: u32 = 0xff;
const ALL_FLAGS: u32 = 0x7fff;
/// Limits that are kept and reported, and not enforced.
pub const NOT_ENFORCED: u32 = LIMIT_WORKING_SET
    | LIMIT_PROCESS_TIME
    | LIMIT_JOB_TIME
    | LIMIT_AFFINITY
    | LIMIT_PRIORITY_CLASS
    | LIMIT_SCHEDULING_CLASS;

/// Each value with its flag: without it the value stays a new job's.
const VALUES: [(u32, usize, usize); 9] = [
    (LIMIT_WORKING_SET, WORKING_SET, 16),
    (LIMIT_PROCESS_TIME, PROCESS_TIME, 8),
    (LIMIT_JOB_TIME, JOB_TIME, 8),
    (LIMIT_ACTIVE_PROCESS, ACTIVE_PROCESSES, 4),
    (LIMIT_AFFINITY, AFFINITY, 8),
    (LIMIT_PRIORITY_CLASS, PRIORITY_CLASS, 4),
    (LIMIT_SCHEDULING_CLASS, SCHEDULING_CLASS, 4),
    (LIMIT_PROCESS_MEMORY, PROCESS_MEMORY, 8),
    (LIMIT_JOB_MEMORY, JOB_MEMORY, 8),
];

/// NORMAL_PRIORITY_CLASS and the scheduling class of a new job, which it
/// reports although no flag enables them.
const NORMAL_PRIORITY_CLASS: u32 = 0x20;
const DEFAULT_SCHEDULING_CLASS: u32 = 5;
const HIGH_PRIORITY_CLASS: u32 = 0x80;
const REALTIME_PRIORITY_CLASS: u32 = 0x100;
/// IDLE, BELOW_NORMAL, ABOVE_NORMAL and the three above: any other value
/// is taken for NORMAL.
const PRIORITY_CLASSES: [u32; 6] =
    [0x40, 0x4000, NORMAL_PRIORITY_CLASS, 0x8000, HIGH_PRIORITY_CLASS, REALTIME_PRIORITY_CLASS];
/// The smallest maximum working set there is: 20 pages.
const LEAST_WORKING_SET: u64 = 20 * 4096;

// Interface limits (JOB_OBJECT_UILIMIT_*).
pub const UI_HANDLES: u32 = 0x1;
pub const UI_READ_CLIPBOARD: u32 = 0x2;
pub const UI_WRITE_CLIPBOARD: u32 = 0x4;
pub const UI_DESKTOP: u32 = 0x40;
const ALL_UI: u32 = 0x3ff;

fn u32_at(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

fn u64_at(b: &[u8], at: usize) -> u64 {
    u64::from(u32_at(b, at)) | u64::from(u32_at(b, at + 4)) << 32
}

/// JOBOBJECT_EXTENDED_LIMIT_INFORMATION as a job keeps it.
#[derive(Clone)]
pub struct Limits([u8; EXTENDED_LIMIT_SIZE]);

impl Limits {
    /// A new job's.
    const NONE: Limits = {
        let mut l = [0; EXTENDED_LIMIT_SIZE];
        l[PRIORITY_CLASS] = NORMAL_PRIORITY_CLASS as u8;
        l[SCHEDULING_CLASS] = DEFAULT_SCHEDULING_CLASS as u8;
        Limits(l)
    };

    pub fn flags(&self) -> u32 {
        u32_at(&self.0, LIMIT_FLAGS)
    }

    fn has(&self, flag: u32) -> bool {
        self.flags() & flag != 0
    }

    /// How many processes may be in the job at a time.
    fn active_processes(&self) -> Option<u32> {
        self.has(LIMIT_ACTIVE_PROCESS).then(|| u32_at(&self.0, ACTIVE_PROCESSES))
    }

    /// What one process of the job, and all of them, may commit (bytes).
    fn process_memory(&self) -> Option<u64> {
        self.has(LIMIT_PROCESS_MEMORY).then(|| u64_at(&self.0, PROCESS_MEMORY))
    }

    fn job_memory(&self) -> Option<u64> {
        self.has(LIMIT_JOB_MEMORY).then(|| u64_at(&self.0, JOB_MEMORY))
    }

    /// NtSetInformationJobObject's two classes of limits, `data` being of
    /// the class's size. The basic one sets its own flags and values and
    /// leaves the others; `processors` is the mask of those there are;
    /// `raise`: the caller may raise priorities
    /// (SeIncreaseBasePriorityPrivilege), which Windows asks for a working
    /// set too.
    fn set(
        &mut self,
        class: u32,
        data: &[u8],
        processors: u64,
        raise: bool,
    ) -> Result<(), NtStatus> {
        let (size, allowed) = match class {
            BASIC_LIMIT => (BASIC_LIMIT_SIZE, BASIC_FLAGS),
            _ => (EXTENDED_LIMIT_SIZE, ALL_FLAGS),
        };
        if data.len() != size {
            return Err(NtStatus::INFO_LENGTH_MISMATCH);
        }
        let flags = u32_at(data, LIMIT_FLAGS);
        let given = |flag: u32| flags & flag != 0;
        let (min, max) = (u64_at(data, WORKING_SET), u64_at(data, WORKING_SET + 8));
        let affinity = u64_at(data, AFFINITY);
        let priority = u32_at(data, PRIORITY_CLASS);
        let scheduling = u32_at(data, SCHEDULING_CLASS);
        if flags & !allowed != 0
            || given(SUBSET_AFFINITY) && !given(LIMIT_AFFINITY)
            || given(LIMIT_JOB_TIME) && u64_at(data, JOB_TIME) == 0
            || given(LIMIT_AFFINITY) && (affinity == 0 || affinity & !processors != 0)
            || given(LIMIT_SCHEDULING_CLASS) && scheduling > 9
            || given(LIMIT_WORKING_SET) && (min == 0 || min > max || max < LEAST_WORKING_SET)
        {
            return Err(NtStatus::INVALID_PARAMETER);
        }
        let raises = given(LIMIT_WORKING_SET)
            || given(LIMIT_SCHEDULING_CLASS) && scheduling > DEFAULT_SCHEDULING_CLASS
            || given(LIMIT_PRIORITY_CLASS)
                && matches!(priority, HIGH_PRIORITY_CLASS | REALTIME_PRIORITY_CLASS);
        if raises && !raise {
            return Err(NtStatus::PRIVILEGE_NOT_HELD);
        }
        let kept = if class == BASIC_LIMIT { self.flags() & !BASIC_FLAGS } else { 0 };
        let mut new = Limits::NONE;
        for (flag, at, size) in VALUES {
            let from: &[u8] = if given(flag) {
                data
            } else if kept & flag != 0 {
                &self.0
            } else {
                continue;
            };
            new.0[at..at + size].copy_from_slice(&from[at..at + size]);
        }
        if given(LIMIT_PRIORITY_CLASS) && !PRIORITY_CLASSES.contains(&priority) {
            new.0[PRIORITY_CLASS..PRIORITY_CLASS + 4]
                .copy_from_slice(&NORMAL_PRIORITY_CLASS.to_le_bytes());
        }
        // Asks for the time to go on counting: nothing to keep.
        let flags = kept | flags & !PRESERVE_JOB_TIME;
        new.0[LIMIT_FLAGS..LIMIT_FLAGS + 4].copy_from_slice(&flags.to_le_bytes());
        *self = new;
        Ok(())
    }
}

/// A completion port's message about a job (JOB_OBJECT_MSG_*).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum Message {
    ActiveProcessLimit = 3,
    ActiveProcessZero = 4,
    NewProcess = 6,
    ExitProcess = 7,
    AbnormalExitProcess = 8,
    ProcessMemoryLimit = 9,
    JobMemoryLimit = 10,
}

impl Message {
    fn name(self) -> &'static str {
        match self {
            Message::ActiveProcessLimit => "active process limit",
            Message::ActiveProcessZero => "active process zero",
            Message::NewProcess => "new process",
            Message::ExitProcess => "exit process",
            Message::AbnormalExitProcess => "abnormal exit process",
            Message::ProcessMemoryLimit => "process memory limit",
            Message::JobMemoryLimit => "job memory limit",
        }
    }

    /// What the end of a process with `status` is: abnormal for the
    /// exceptions a processor raises and for a Ctrl+C, whoever gave the
    /// status; for no other failure.
    fn of_exit(status: NtStatus) -> Message {
        match status.0 {
            0x8000_0001..=0x8000_0004
            | 0xc000_0005
            | 0xc000_0006
            | 0xc000_001d
            | 0xc000_0025
            | 0xc000_0026
            | 0xc000_008c..=0xc000_0096
            | 0xc000_00fd
            | 0xc000_013a
            | 0xc000_02b4
            | 0xc000_02b5 => Message::AbnormalExitProcess,
            _ => Message::ExitProcess,
        }
    }
}

pub struct Job {
    /// Its number in the log and in the event stream.
    id: u64,
    /// Signaled from the first TerminateJobObject on: nothing else signals
    /// a job.
    pub dispatcher: Dispatcher,
    state: IrqMutex<JobState>,
}

/// Where a job stands among the others.
#[derive(Clone)]
enum Place {
    /// It never had a process: its first one settles it.
    Open,
    /// Within this job, or in none.
    Within(Option<ObjectRef>),
}

struct JobState {
    limits: Limits,
    place: Place,
    /// The processes in it, those of the jobs within it too, in the order
    /// they joined.
    members: Vec<KArc<Process>>,
    /// How many ever joined.
    total: u32,
    /// How long those ran that have ended.
    ran: CpuTimes,
    /// Where its messages go, and the key they carry.
    port: Option<(ObjectRef, u64)>,
    /// The interface limits, and whether it was ever given any, or a job
    /// within it was: only one job of a chain may be.
    ui: u32,
    ui_given: bool,
    ui_below: bool,
    /// Those the log has told a refusal of.
    ui_told: u32,
    /// EndOfJobTimeAction.
    end_of_time: u32,
    /// JOBOBJECT_CPU_RATE_CONTROL_INFORMATION.
    cpu_rate: [u8; 8],
    /// The commit charge of its processes, the highest it was, and the
    /// highest of one of them (pages; nt::charge).
    committed: u64,
    peak_job: u64,
    peak_process: u64,
}

static MEMBERSHIP: IrqMutex<()> = IrqMutex::named("job.membership", ());

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

impl Job {
    pub fn new() -> Job {
        Job {
            id: NEXT_ID.fetch_add(1, Ordering::Relaxed),
            dispatcher: Dispatcher::new(0),
            state: IrqMutex::named(
                "job",
                JobState {
                    limits: Limits::NONE,
                    place: Place::Open,
                    members: Vec::new(),
                    total: 0,
                    ran: CpuTimes::default(),
                    port: None,
                    ui: 0,
                    ui_given: false,
                    ui_below: false,
                    ui_told: 0,
                    end_of_time: 0,
                    cpu_rate: [0; 8],
                    committed: 0,
                    peak_job: 0,
                    peak_process: 0,
                },
            ),
        }
    }

    /// The object's job. (Every `ObjectRef` in this module is one.)
    fn of(object: &ObjectRef) -> &Job {
        match &object.body {
            ObjectBody::Job(j) => j,
            _ => unreachable!("a job object"),
        }
    }
}

impl Default for Job {
    fn default() -> Self {
        Job::new()
    }
}

/// A job and those it is within, from the inner to the outer.
pub struct Chain(Option<ObjectRef>);

impl Iterator for Chain {
    type Item = ObjectRef;

    fn next(&mut self) -> Option<ObjectRef> {
        let job = self.0.take()?;
        if let Place::Within(outer) = &Job::of(&job).state.lock().place {
            self.0 = outer.clone();
        }
        Some(job)
    }
}

/// The jobs `process` is in, from the innermost.
pub fn jobs_of(process: &Process) -> Chain {
    Chain(process.job.lock().clone())
}

/// What assigning a process to a job comes to.
#[derive(Debug, PartialEq, Eq)]
enum Assignment {
    /// It is in the job already.
    None,
    /// The job, which never had a process, takes its place within the one
    /// the process is in.
    Settles,
    /// The process joins the job, and those that is within up to the one
    /// the process is in.
    Joins,
}

/// Whether a process whose innermost job is `current` can be put in `job`:
/// only below the job it is in, and not across two chains.
fn assignment(job: &ObjectRef, current: Option<&ObjectRef>) -> Result<Assignment, NtStatus> {
    if Chain(current.cloned()).any(|j| KArc::ptr_eq(&j, job)) {
        return Ok(Assignment::None);
    }
    let mut at = job.clone();
    loop {
        let place = Job::of(&at).state.lock().place.clone();
        let outer = match place {
            Place::Open => {
                // One job of a chain has interface limits.
                let ui = Job::of(job).state.lock().ui_given;
                let above = Chain(current.cloned()).any(|j| Job::of(&j).state.lock().ui_given);
                return if ui && above {
                    Err(NtStatus::NOT_SUPPORTED)
                } else {
                    Ok(Assignment::Settles)
                };
            }
            Place::Within(outer) => outer,
        };
        match (outer, current) {
            (None, None) => return Ok(Assignment::Joins),
            (None, Some(_)) => return Err(NtStatus::ACCESS_DENIED),
            (Some(outer), Some(current)) if KArc::ptr_eq(&outer, current) => {
                return Ok(Assignment::Joins);
            }
            (Some(outer), _) => at = outer,
        }
    }
}

/// Says that interface limits were given to a job below `jobs`.
fn mark_ui_below(jobs: Chain) {
    for job in jobs {
        Job::of(&job).state.lock().ui_below = true;
    }
}

/// Puts `process` in `job`. With `MEMBERSHIP` held.
fn join(process: &KArc<Process>, job: &ObjectRef) -> Result<(), NtStatus> {
    if process.exit_status().is_some() {
        return Err(NtStatus::ACCESS_DENIED);
    }
    let current = process.job.lock().clone();
    let settles = match assignment(job, current.as_ref())? {
        Assignment::None => return Ok(()),
        assignment => assignment == Assignment::Settles,
    };
    let joined = || {
        let inside = |j: &ObjectRef| current.as_ref().is_some_and(|c| KArc::ptr_eq(c, j));
        Chain(Some(job.clone())).take_while(move |j| !inside(j))
    };
    for job in joined() {
        if is_full(&job) {
            refused_as_full(&job, process.id, process.name);
            return Err(NtStatus::QUOTA_EXCEEDED);
        }
        let room = Job::of(&job).state.lock().members.try_reserve(1);
        room.map_err(|_| NtStatus::NO_MEMORY)?;
    }
    // Nothing fails from here on.
    if settles {
        let ui = {
            let mut s = Job::of(job).state.lock();
            s.place = Place::Within(current.clone());
            s.ui_given
        };
        if ui {
            mark_ui_below(Chain(current.clone()));
        }
    }
    {
        // Its commit charge is the jobs' too from here, exactly.
        let _vad = process.vad.lock();
        let pages = process.commit.load(Ordering::Relaxed);
        // The job it was in is the end of the chain joined, once settled.
        for job in joined() {
            let mut s = Job::of(&job).state.lock();
            let _ = s.members.try_push(process.clone());
            s.total += 1;
            s.charge(pages, pages);
        }
        *process.job.lock() = Some(job.clone());
    }
    for job in joined() {
        post(&job, Message::NewProcess, process.id);
    }
    Ok(())
}

/// Whether `job` has as many processes as it may.
fn is_full(job: &ObjectRef) -> bool {
    let s = Job::of(job).state.lock();
    s.limits.active_processes().is_some_and(|limit| s.members.len() as u64 >= u64::from(limit))
}

/// Tells of a process (`pid`, or its creator) `job` had no place for.
fn refused_as_full(job: &ObjectRef, pid: u64, name: &str) {
    let (id, members) = {
        let j = Job::of(job);
        (j.id, j.state.lock().members.len())
    };
    crate::info!(
        "job {id}: full with {members} processes, its limit: refused one more (pid {pid}, {name})"
    );
    post(job, Message::ActiveProcessLimit, 0);
}

/// NtAssignProcessToJobObject.
pub fn assign(process: &KArc<Process>, job: &ObjectRef) -> Result<(), NtStatus> {
    let _membership = MEMBERSHIP.lock();
    join(process, job)
}

/// The job a process that `parent` makes starts in (None: in none): the
/// parent's innermost whose limits do not let it out. `breakaway`: the
/// caller asks for that (CREATE_BREAKAWAY_FROM_JOB), which is refused if
/// already the innermost does not. Refused too when a job is full, before
/// anything is made.
pub fn for_child(parent: &Process, breakaway: bool) -> Result<Option<ObjectRef>, NtStatus> {
    let mut at = parent.job.lock().clone();
    let mut innermost = true;
    while let Some(job) = &at {
        let (flags, place) = {
            let s = Job::of(job).state.lock();
            (s.limits.flags(), s.place.clone())
        };
        if flags & SILENT_BREAKAWAY_OK == 0 && !(breakaway && flags & BREAKAWAY_OK != 0) {
            if breakaway && innermost {
                crate::info!(
                    "job {}: pid {} ({}) may not start a program outside of it",
                    Job::of(job).id,
                    parent.id,
                    parent.name
                );
                return Err(NtStatus::ACCESS_DENIED);
            }
            break;
        }
        innermost = false;
        at = match place {
            Place::Within(outer) => outer,
            Place::Open => None,
        };
    }
    if let Some(job) = Chain(at.clone()).find(is_full) {
        refused_as_full(&job, parent.id, parent.name);
        return Err(NtStatus::QUOTA_EXCEEDED);
    }
    Ok(at)
}

/// Puts `child`, which `parent` has made and which has not run yet, in the
/// job it starts in (`for_child`) and then in each of `list`
/// (PROC_THREAD_ATTRIBUTE_JOB_LIST).
pub fn start(
    parent: &Process,
    child: &KArc<Process>,
    job: Option<&ObjectRef>,
    list: &[ObjectRef],
) -> Result<(), NtStatus> {
    if job.is_none() && list.is_empty() {
        return Ok(());
    }
    let _membership = MEMBERSHIP.lock();
    // A parent ended with its job leaves no child behind: `end` finds
    // every process that joined before the parent was marked.
    if parent.exit_status().is_some() {
        return Err(NtStatus::PROCESS_IS_TERMINATING);
    }
    job.into_iter().chain(list).try_for_each(|job| join(child, job))
}

/// `process` has ended with `status`: it leaves its jobs. (It still knows
/// which it was in.)
pub fn left(process: &KArc<Process>, status: NtStatus) {
    if process.job.lock().is_none() {
        return;
    }
    let ran = process.cpu_times();
    let _membership = MEMBERSHIP.lock();
    for job in jobs_of(process) {
        let mut s = Job::of(&job).state.lock();
        let at = s.members.iter().position(|p| KArc::ptr_eq(p, process));
        if let Some(at) = at {
            let gone = s.members.remove(at);
            s.ran = s.ran.plus(ran);
            drop(s);
            drop(gone);
        }
    }
    // One that ended with its job is not told of, only that the job is
    // empty.
    if !process.ended_by_job.load(Ordering::Relaxed) {
        for job in jobs_of(process) {
            post(&job, Message::of_exit(status), process.id);
        }
    }
    for job in jobs_of(process) {
        if Job::of(&job).state.lock().members.is_empty() {
            post(&job, Message::ActiveProcessZero, 0);
        }
    }
}

/// Ends the processes in `job` with `status`.
fn end_members(job: &ObjectRef, status: NtStatus, why: core::fmt::Arguments<'_>) {
    let mut ended = 0;
    loop {
        let next = {
            let _membership = MEMBERSHIP.lock();
            let s = Job::of(job).state.lock();
            let next = s.members.iter().find(|p| p.exit_status().is_none()).cloned();
            if let Some(p) = &next {
                p.ended_by_job.store(true, Ordering::Relaxed);
            }
            next
        };
        let Some(process) = next else { break };
        // Its exit status is set on return: it is not found again.
        process::terminate(&process, status, true);
        ended += 1;
    }
    if ended != 0 {
        crate::info!(
            "job {}: {why}: {ended} processes ended with status {:#010x}",
            Job::of(job).id,
            status.0
        );
    }
}

/// NtTerminateJobObject.
pub fn terminate(job: &ObjectRef, status: NtStatus) {
    end_members(job, status, format_args!("terminated by pid {}", caller_id()));
    wait::set_signal(job, 1);
}

fn caller_id() -> u64 {
    process::current().map_or(0, |p| p.id)
}

/// The last handle to `job` is closed: it says nothing more, and ends its
/// processes if it was to (its processes go on being in it otherwise).
pub fn closed(job: &ObjectRef) {
    let (port, kill) = {
        let mut s = Job::of(job).state.lock();
        (s.port.take(), s.limits.has(KILL_ON_JOB_CLOSE))
    };
    drop(port);
    if kill {
        end_members(job, NtStatus::SUCCESS, format_args!("its last handle closed"));
    }
}

/// Sends `message` about `pid` (0: about none) to `job`'s completion port,
/// if it has one.
fn post(job: &ObjectRef, message: Message, pid: u64) {
    let j = Job::of(job);
    crate::events::emit(
        crate::events::Category::Process,
        "job",
        format_args!(r#""job":{},"message":"{}","pid":{pid}"#, j.id, message.name()),
    );
    let Some((port, key)) = j.state.lock().port.clone() else { return };
    let packet = CompletionPacket::new(key, pid, 0, u64::from(message as u32));
    if super::syscalls::post_packet(&port, packet) != NtStatus::SUCCESS {
        crate::warn!(
            "job {}: no memory to tell its completion port: {} (pid {pid})",
            j.id,
            message.name()
        );
    }
}

/// JobObjectAssociateCompletionPortInformation: the messages go to `port`
/// with `key` from now on (None: nowhere), one for each process already
/// there first. A job with a port must lose it before it gets another.
pub fn associate(job: &ObjectRef, port: Option<(ObjectRef, u64)>) -> Result<(), NtStatus> {
    let _membership = MEMBERSHIP.lock();
    let gives = port.is_some();
    let old = {
        let mut s = Job::of(job).state.lock();
        if gives && s.port.is_some() {
            return Err(NtStatus::INVALID_PARAMETER);
        }
        core::mem::replace(&mut s.port, port)
    };
    drop(old);
    if gives {
        // By its place in the list, which only `MEMBERSHIP` changes.
        let member = |i: usize| Job::of(job).state.lock().members.get(i).map(|p| p.id);
        for pid in (0..).map_while(member) {
            post(job, Message::NewProcess, pid);
        }
    }
    Ok(())
}

/// NtSetInformationJobObject's classes of limits and of interface limits
/// (`data` is what the caller gave; `processors`, `raise`: `Limits::set`).
pub fn set(
    job: &ObjectRef,
    class: u32,
    data: &[u8],
    processors: u64,
    raise: bool,
) -> Result<(), NtStatus> {
    let word = || {
        let bytes = <[u8; 4]>::try_from(data).map_err(|_| NtStatus::INFO_LENGTH_MISMATCH)?;
        Ok::<_, NtStatus>(u32::from_le_bytes(bytes))
    };
    match class {
        BASIC_LIMIT | EXTENDED_LIMIT => {
            Job::of(job).state.lock().limits.set(class, data, processors, raise)
        }
        UI_RESTRICTIONS => set_ui(job, word()?),
        END_OF_JOB_TIME => {
            let action = word()?;
            if action > 1 {
                return Err(NtStatus::INVALID_PARAMETER);
            }
            Job::of(job).state.lock().end_of_time = action;
            Ok(())
        }
        CPU_RATE_CONTROL => {
            let rate = data.try_into().map_err(|_| NtStatus::INFO_LENGTH_MISMATCH)?;
            Job::of(job).state.lock().cpu_rate = rate;
            Ok(())
        }
        BASIC_ACCOUNTING | PROCESS_ID_LIST | BASIC_AND_IO_ACCOUNTING => {
            Err(NtStatus::INVALID_PARAMETER)
        }
        _ => Err(NtStatus::INVALID_INFO_CLASS),
    }
}

/// JobObjectBasicUIRestrictions: one job of a chain has them. Giving a job
/// none that never had any is nothing.
fn set_ui(job: &ObjectRef, mask: u32) -> Result<(), NtStatus> {
    if mask & !ALL_UI != 0 {
        return Err(NtStatus::INVALID_PARAMETER);
    }
    let _membership = MEMBERSHIP.lock();
    let above = || {
        let mut chain = Chain(Some(job.clone()));
        chain.next();
        chain
    };
    if Job::of(job).state.lock().ui_below || above().any(|j| Job::of(&j).state.lock().ui_given) {
        return Err(NtStatus::NOT_SUPPORTED);
    }
    let mut s = Job::of(job).state.lock();
    s.ui = mask;
    if mask != 0 {
        s.ui_given = true;
        drop(s);
        mark_ui_below(above());
    }
    Ok(())
}

/// Whether interface limit `limit` of one of its jobs keeps `process` from
/// `what`.
pub fn forbids(process: &Process, limit: u32, what: &str) -> bool {
    let has = |j: &ObjectRef| Job::of(j).state.lock().ui & limit != 0;
    let job = jobs_of(process).find(has);
    if let Some(job) = &job {
        interface_refused(job, process, limit, what);
    }
    job.is_some()
}

/// Whether `process` may use the windows of process `owner`: a job with
/// JOB_OBJECT_UILIMIT_HANDLES keeps its processes to their own and each
/// other's.
pub fn may_use_windows_of(process: &Process, owner: u64) -> bool {
    if process.id == owner {
        return true;
    }
    let keeps = |j: &ObjectRef| {
        let s = Job::of(j).state.lock();
        s.ui & UI_HANDLES != 0 && !s.members.iter().any(|p| p.id == owner)
    };
    let job = jobs_of(process).find(keeps);
    if let Some(job) = &job {
        interface_refused(job, process, UI_HANDLES, "a window of another program");
    }
    job.is_none()
}

/// Says that interface limit `limit` of `job` kept `process` from `what`:
/// the event stream each time, the log once for the job.
fn interface_refused(job: &ObjectRef, process: &Process, limit: u32, what: &str) {
    let j = Job::of(job);
    crate::events::emit(
        crate::events::Category::Process,
        "job",
        format_args!(
            r#""job":{},"message":"interface limit","limit":{limit},"pid":{}"#,
            j.id, process.id
        ),
    );
    let told = {
        let mut s = j.state.lock();
        let told = s.ui_told & limit != 0;
        s.ui_told |= limit;
        told
    };
    if !told {
        crate::info!(
            "job {}: its interface limits keep pid {} ({}) from {what} (told once)",
            j.id,
            process.id,
            process.name
        );
    }
}

/// NtQueryInformationJobObject's classes but the list of processes, into
/// `out`: the size; None: no such class.
pub fn query(job: &ObjectRef, class: u32, out: &mut [u8; EXTENDED_LIMIT_SIZE]) -> Option<usize> {
    let s = Job::of(job).state.lock();
    let mut put = |at: usize, bytes: &[u8]| out[at..at + bytes.len()].copy_from_slice(bytes);
    match class {
        BASIC_ACCOUNTING | BASIC_AND_IO_ACCOUNTING => {
            // Times of all processes, and in this period (which only a
            // limit of time starts anew); page faults and what was read
            // and written are not counted.
            let live = s.members.iter().fold(CpuTimes::default(), |a, p| a.plus(p.cpu_times()));
            let ran = s.ran.plus(live);
            for (i, ns) in [ran.user, ran.kernel, ran.user, ran.kernel].into_iter().enumerate() {
                put(8 * i, &(ns / 100).to_le_bytes());
            }
            // TotalPageFaultCount, TotalProcesses, ActiveProcesses and
            // TotalTerminatedProcesses (those ended for a limit of time).
            for (i, n) in [0, s.total, s.members.len() as u32, 0].into_iter().enumerate() {
                put(32 + 4 * i, &n.to_le_bytes());
            }
            if class == BASIC_ACCOUNTING {
                return Some(BASIC_ACCOUNTING_SIZE);
            }
            put(BASIC_ACCOUNTING_SIZE, &[0; BASIC_AND_IO_ACCOUNTING_SIZE - BASIC_ACCOUNTING_SIZE]);
            Some(BASIC_AND_IO_ACCOUNTING_SIZE)
        }
        BASIC_LIMIT => {
            put(0, &s.limits.0[..BASIC_LIMIT_SIZE]);
            Some(BASIC_LIMIT_SIZE)
        }
        EXTENDED_LIMIT => {
            put(0, &s.limits.0);
            let bytes = |pages: u64| pages.saturating_mul(4096).to_le_bytes();
            put(PEAK_PROCESS_MEMORY, &bytes(s.peak_process));
            put(PEAK_JOB_MEMORY, &bytes(s.peak_job));
            Some(EXTENDED_LIMIT_SIZE)
        }
        UI_RESTRICTIONS => {
            put(0, &s.ui.to_le_bytes());
            Some(4)
        }
        END_OF_JOB_TIME => {
            put(0, &s.end_of_time.to_le_bytes());
            Some(4)
        }
        CPU_RATE_CONTROL => {
            put(0, &s.cpu_rate);
            Some(8)
        }
        _ => None,
    }
}

/// The ids of the processes in `job`, in the order they joined.
pub fn process_ids(job: &ObjectRef) -> Result<Vec<u64>, NtStatus> {
    let mut ids = Vec::new();
    let s = Job::of(job).state.lock();
    ids.try_reserve_exact(s.members.len()).map_err(|_| NtStatus::NO_MEMORY)?;
    for p in &s.members {
        let _ = ids.try_push(p.id);
    }
    Ok(ids)
}

impl JobState {
    /// Adds `pages` to the charge; `own`: the process's with them.
    fn charge(&mut self, pages: u64, own: u64) {
        self.committed += pages;
        self.peak_job = self.peak_job.max(self.committed);
        self.peak_process = self.peak_process.max(own);
    }
}

/// Adds `pages` to the commit charge of `process`'s jobs, `own` being its
/// own charge with them; if `check`, refused with nothing charged when a
/// limit of one of them would be passed. The caller holds the process's
/// VAD lock.
pub fn charge(process: &Process, pages: u64, own: u64, check: bool) -> Result<(), NtStatus> {
    for job in jobs_of(process) {
        let over = {
            let mut s = Job::of(&job).state.lock();
            let over = |limit: Option<u64>, pages: u64| limit.is_some_and(|l| pages * 4096 > l);
            let message = if over(s.limits.process_memory(), own) {
                Some((Message::ProcessMemoryLimit, s.limits.process_memory()))
            } else if over(s.limits.job_memory(), s.committed + pages) {
                Some((Message::JobMemoryLimit, s.limits.job_memory()))
            } else {
                None
            };
            let message = message.filter(|_| check);
            if message.is_none() {
                s.charge(pages, own);
            }
            message
        };
        let Some((message, limit)) = over else { continue };
        // The jobs within it have it already.
        for inner in jobs_of(process).take_while(|j| !KArc::ptr_eq(j, &job)) {
            let mut s = Job::of(&inner).state.lock();
            s.committed = s.committed.saturating_sub(pages);
        }
        crate::info!(
            "job {}: pid {} ({}) may not commit {} KiB more: the {} is {} KiB",
            Job::of(&job).id,
            process.id,
            process.name,
            pages * 4,
            message.name(),
            limit.unwrap_or(0) / 1024
        );
        post(&job, message, process.id);
        return Err(NtStatus::COMMITMENT_LIMIT);
    }
    Ok(())
}

/// Takes `pages` off the commit charge of `process`'s jobs.
pub fn uncharge(process: &Process, pages: u64) {
    for job in jobs_of(process) {
        let mut s = Job::of(&job).state.lock();
        s.committed = s.committed.saturating_sub(pages);
    }
}

/// `process`'s jobs for the state dump, from the innermost: each one's
/// number, processes and limits.
pub struct Described<'a>(pub &'a Process);

impl core::fmt::Display for Described<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        for (i, job) in jobs_of(self.0).enumerate() {
            let j = Job::of(&job);
            let (members, flags, ui) = {
                let s = j.state.lock();
                (s.members.len(), s.limits.flags(), s.ui)
            };
            let within = if i == 0 { "job" } else { " within job" };
            write!(f, "{within} {} ({members} processes, limits {flags:#x}, ui {ui:#x})", j.id)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nt::object::KObject;

    /// The processors of a machine with four.
    const FOUR: u64 = 0xf;

    fn basic(flags: u32) -> [u8; BASIC_LIMIT_SIZE] {
        let mut b = [0u8; BASIC_LIMIT_SIZE];
        b[LIMIT_FLAGS..LIMIT_FLAGS + 4].copy_from_slice(&flags.to_le_bytes());
        b
    }

    fn extended(flags: u32) -> [u8; EXTENDED_LIMIT_SIZE] {
        let mut b = [0u8; EXTENDED_LIMIT_SIZE];
        b[..BASIC_LIMIT_SIZE].copy_from_slice(&basic(flags));
        b
    }

    #[test]
    fn a_value_is_kept_with_its_flag() {
        let mut l = Limits::NONE;
        assert_eq!((u32_at(&l.0, 56), u32_at(&l.0, 60)), (32, 5));
        assert!(l.0[..56].iter().all(|&b| b == 0));
        let mut data = extended(LIMIT_ACTIVE_PROCESS | LIMIT_PROCESS_MEMORY | KILL_ON_JOB_CLOSE);
        data[40] = 9;
        data[48] = 2;
        data[57] = 0x40;
        data[60] = 3;
        data[112..120].copy_from_slice(&(64u64 << 20).to_le_bytes());
        data[120..128].copy_from_slice(&(64u64 << 20).to_le_bytes());
        l.set(EXTENDED_LIMIT, &data, FOUR, false).unwrap();
        assert_eq!(l.flags(), 0x2108);
        assert_eq!(l.active_processes(), Some(9));
        assert_eq!((l.process_memory(), l.job_memory()), (Some(64 << 20), None));
        assert_eq!((u64_at(&l.0, 48), u32_at(&l.0, 56), u32_at(&l.0, 60)), (0, 32, 5));
        assert_eq!(u64_at(&l.0, 120), 0);
        // The basic class replaces its own flags and values only.
        l.set(BASIC_LIMIT, &basic(0), FOUR, false).unwrap();
        assert_eq!(l.flags(), 0x2100);
        assert_eq!((l.active_processes(), u32_at(&l.0, 40)), (None, 0));
        assert_eq!(l.process_memory(), Some(64 << 20));
        // The other one all.
        l.set(EXTENDED_LIMIT, &extended(PRESERVE_JOB_TIME), FOUR, false).unwrap();
        assert_eq!((l.flags(), u64_at(&l.0, 112)), (0, 0));
    }

    #[test]
    fn limits_no_job_can_have_are_refused() {
        let mut l = Limits::NONE;
        let mut set = |data: &[u8], class, raise| l.set(class, data, FOUR, raise);
        let bad = Err(NtStatus::INVALID_PARAMETER);
        let not_held = Err(NtStatus::PRIVILEGE_NOT_HELD);
        assert_eq!(set(&basic(0)[..63], BASIC_LIMIT, true), Err(NtStatus::INFO_LENGTH_MISMATCH));
        assert_eq!(set(&basic(0x100), BASIC_LIMIT, true), bad);
        assert_eq!(set(&extended(0x8000), EXTENDED_LIMIT, true), bad);
        assert_eq!(set(&extended(SUBSET_AFFINITY), EXTENDED_LIMIT, true), bad);
        // No time at all; no processor, and one there is not.
        assert_eq!(set(&basic(LIMIT_JOB_TIME), BASIC_LIMIT, true), bad);
        assert_eq!(set(&basic(LIMIT_AFFINITY), BASIC_LIMIT, true), bad);
        let mut b = basic(LIMIT_AFFINITY);
        b[48] = 0x11;
        assert_eq!(set(&b, BASIC_LIMIT, true), bad);
        b[48] = 0x1;
        assert_eq!(set(&b, BASIC_LIMIT, false), Ok(()));
        // Scheduling classes above 5, high priorities and working sets are
        // for those who may raise priorities.
        for (class, raise, answer) in
            [(5, false, Ok(())), (6, false, not_held), (9, true, Ok(())), (10, true, bad)]
        {
            let mut b = basic(LIMIT_SCHEDULING_CLASS);
            b[60] = class;
            assert_eq!(set(&b, BASIC_LIMIT, raise), answer);
        }
        let mut b = basic(LIMIT_PRIORITY_CLASS);
        b[56] = 0x80;
        assert_eq!(set(&b, BASIC_LIMIT, false), not_held);
        assert_eq!(set(&b, BASIC_LIMIT, true), Ok(()));
        let mut b = basic(LIMIT_WORKING_SET);
        assert_eq!(set(&b, BASIC_LIMIT, false), bad);
        b[26] = 0x10;
        b[34] = 0x40;
        assert_eq!(set(&b, BASIC_LIMIT, false), not_held);
        // A priority class that is none is the normal one.
        let mut b = basic(LIMIT_PRIORITY_CLASS);
        b[56] = 0x30;
        l.set(BASIC_LIMIT, &b, FOUR, false).unwrap();
        assert_eq!(u32_at(&l.0, 56), 32);
    }

    #[test]
    fn a_job_takes_its_place_with_its_first_process() {
        let job = || KObject::new(ObjectBody::Job(Job::new())).unwrap();
        let place = |j: &ObjectRef, within: Option<&ObjectRef>| {
            Job::of(j).state.lock().place = Place::Within(within.cloned());
        };
        let denied = Err(NtStatus::ACCESS_DENIED);
        let (a, b, c, d, e) = (job(), job(), job(), job(), job());
        // A process in none, and one in a, both to a job without any yet.
        assert_eq!(assignment(&a, None), Ok(Assignment::Settles));
        place(&a, None);
        assert_eq!(assignment(&b, Some(&a)), Ok(Assignment::Settles));
        place(&b, Some(&a));
        // One in a to b, which is within a; one in none to b, and so to a.
        assert_eq!(assignment(&b, Some(&a)), Ok(Assignment::Joins));
        assert_eq!(assignment(&b, None), Ok(Assignment::Joins));
        let ids: Vec<u64> = Chain(Some(b.clone())).map(|j| Job::of(&j).id).collect();
        assert_eq!(ids, [Job::of(&b).id, Job::of(&a).id]);
        // To one it is in already, the inner and the outer.
        assert_eq!(assignment(&b, Some(&b)), Ok(Assignment::None));
        assert_eq!(assignment(&a, Some(&b)), Ok(Assignment::None));
        // Across: another chain's, and from one job to another within the
        // same.
        place(&c, None);
        assert_eq!(assignment(&c, Some(&a)), denied);
        assert_eq!(assignment(&a, Some(&c)), denied);
        assert_eq!(assignment(&b, Some(&c)), denied);
        place(&d, Some(&a));
        place(&e, Some(&a));
        assert_eq!(assignment(&e, Some(&d)), denied);
        // Interface limits are one job's of a chain.
        let f = job();
        Job::of(&f).state.lock().ui_given = true;
        assert_eq!(assignment(&f, Some(&b)), Ok(Assignment::Settles));
        Job::of(&a).state.lock().ui_given = true;
        assert_eq!(assignment(&f, Some(&b)), Err(NtStatus::NOT_SUPPORTED));
        assert_eq!(assignment(&f, None), Ok(Assignment::Settles));
    }

    #[test]
    fn interface_limits_are_one_jobs_of_a_chain() {
        let job = || KObject::new(ObjectBody::Job(Job::new())).unwrap();
        let (outer, inner) = (job(), job());
        Job::of(&outer).state.lock().place = Place::Within(None);
        Job::of(&inner).state.lock().place = Place::Within(Some(outer.clone()));
        let refused = Err(NtStatus::NOT_SUPPORTED);
        assert_eq!(set_ui(&inner, 0x400), Err(NtStatus::INVALID_PARAMETER));
        // None given to one that never had any counts for nothing.
        assert_eq!((set_ui(&outer, 0), set_ui(&inner, 0)), (Ok(()), Ok(())));
        assert_eq!(set_ui(&inner, 0x40), Ok(()));
        assert_eq!((set_ui(&outer, 1), set_ui(&outer, 0)), (refused, refused));
        // Nor does taking them back change that.
        assert_eq!(set_ui(&inner, 0), Ok(()));
        assert_eq!(set_ui(&outer, 1), refused);
        let (outer, inner) = (job(), job());
        Job::of(&inner).state.lock().place = Place::Within(Some(outer.clone()));
        assert_eq!(set_ui(&outer, 1), Ok(()));
        assert_eq!((set_ui(&inner, 1), set_ui(&inner, 0)), (refused, refused));
    }

    #[test]
    fn which_ends_are_abnormal() {
        for code in [
            0x8000_0001,
            0x8000_0002,
            0x8000_0003,
            0x8000_0004,
            0xc000_0005,
            0xc000_0006,
            0xc000_001d,
            0xc000_0025,
            0xc000_0026,
            0xc000_008c,
            0xc000_0094,
            0xc000_0096,
            0xc000_00fd,
            0xc000_013a,
            0xc000_02b4,
            0xc000_02b5,
        ] {
            assert_eq!(Message::of_exit(NtStatus(code)), Message::AbnormalExitProcess, "{code:#x}");
        }
        for code in [
            0,
            1,
            0x4001_0004,
            0x4001_0005,
            0x4001_0008,
            0x4000_0015,
            0x8000_0005,
            0xc000_0008,
            0xc000_000d,
            0xc000_0017,
            0xc000_0022,
            0xc000_0135,
            0xc000_0138,
            0xc000_0139,
            0xc000_0142,
            0xc000_0194,
            0xc000_0235,
            0xc000_026b,
            0xc000_0374,
            0xc000_0409,
            0xc000_0417,
            0xc000_0420,
            0xc06d_007e,
            0xe06d_7363,
            0xcfff_ffff,
            0xffff_ffff,
        ] {
            assert_eq!(Message::of_exit(NtStatus(code)), Message::ExitProcess, "{code:#x}");
        }
    }

    #[test]
    fn what_a_new_job_reports() {
        let job = KObject::new(ObjectBody::Job(Job::new())).unwrap();
        let mut out = [0xffu8; EXTENDED_LIMIT_SIZE];
        for (class, size) in [(1, 48), (2, 64), (4, 4), (6, 4), (8, 96), (9, 144), (15, 8)] {
            assert_eq!(query(&job, class, &mut out), Some(size), "class {class}");
        }
        assert_eq!(query(&job, BASIC_ACCOUNTING, &mut out), Some(48));
        assert!(out[..48].iter().all(|&b| b == 0));
        assert_eq!(query(&job, 99, &mut out), None);
        assert!(process_ids(&job).unwrap().is_empty());
        {
            let mut s = Job::of(&job).state.lock();
            s.charge(3, 3);
            s.charge(2, 2);
            s.committed -= 4;
            s.charge(1, 1);
        }
        query(&job, EXTENDED_LIMIT, &mut out);
        assert_eq!((u64_at(&out, 128), u64_at(&out, 136)), (3 * 4096, 5 * 4096));
        assert_eq!(
            set(&job, BASIC_ACCOUNTING, &[0; 48], FOUR, true),
            Err(NtStatus::INVALID_PARAMETER)
        );
        assert_eq!(
            set(&job, END_OF_JOB_TIME, &2u32.to_le_bytes(), FOUR, true),
            Err(NtStatus::INVALID_PARAMETER)
        );
        assert_eq!(
            set(&job, END_OF_JOB_TIME, &[1], FOUR, true),
            Err(NtStatus::INFO_LENGTH_MISMATCH)
        );
        assert_eq!(set(&job, 99, &[1], FOUR, true), Err(NtStatus::INVALID_INFO_CLASS));
    }
}
