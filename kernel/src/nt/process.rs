//! Processes: a user address space, a handle table and threads. Includes
//! the loader for PE executables (ntdll binds their imports).

use super::platform;
use alloc::vec::Vec;
use core::fmt;
use core::sync::atomic::AtomicUsize;

use super::layout::{self, peb};
use super::object::{HandleTable, KObject, ObjectBody, ObjectRef};
use super::pe::{PeError, PeImage};
use super::platform::PAGE_SIZE;
use super::platform::PageFlags;
use super::platform::Personality;
use super::platform::SpawnError;
use super::platform::UserRegs;
use super::platform::{PagingError, SharedUserSpace, UserFault, UserSpace};
use super::platform::{TrapFrame, TrapKind};
use super::status::NtStatus;
use super::thread;
use super::vad::{self, Vad};
use super::vm::{self, AccessKind};
use super::wait::{self, Dispatcher};
use crate::mm::heap::{AllocError, KArc, TryVec};
use crate::sync::IrqMutex;

/// PROCESS_PRIORITY_CLASS_NORMAL.
pub const PRIORITY_CLASS_NORMAL: u8 = 2;

/// The personality-independent part of a process (ARCHITECTURE "Plan: a
/// second personality (Linux)", seam 3, done with RS step B2): its
/// identity and parent, address space, threads, credentials (the primary
/// token), session and desktop, exit status and memory charge. The NT
/// personality's state (handles, the PE image, ntdll's dispatchers, the
/// job, the console, crash notes) is `Process` around it; a Linux
/// personality would put its fd table, signal state and pid/pgid/sid
/// around the same core. `Process` derefs to it, so `process.space`,
/// `process.session` and the like read the core.
pub struct Core {
    pub id: u64,
    /// The creating process's id (0: started by the kernel).
    pub parent_id: u64,
    pub name: &'static str,
    /// The Win32 path of the executable (`C:\\gala\\x.exe`).
    pub path: &'static str,
    /// The root of the Click-to-Run package whose program this is, if
    /// any: the process finds the package's own files at the paths its
    /// manifest's tokens name (nt::pkgview), decided once, here.
    pub package: Option<&'static str>,
    /// The address space, while the process has one: `release_space`
    /// gives it up at the exit, as Windows tears a process's virtual
    /// address space down there and keeps only the object, so a handle
    /// held past the exit reaches no memory (process_test measures
    /// VirtualQueryEx and ReadProcessMemory through one). Every caller
    /// goes through `space_now` or `live_space`; this lock is a leaf,
    /// held only while the reference is cloned out of it.
    pub space: IrqMutex<Option<SharedUserSpace>>,
    /// Lock order: `vad` before the space's own lock.
    pub vad: IrqMutex<Vad>,
    /// Mapped section views (lock order: `views`, then `vad`, then the
    /// space's own lock).
    pub views: IrqMutex<Vec<super::section::View>>,
    /// The place in `views` of the view the last fault was in, looked at
    /// first by the next (`section::resident`); whatever it says, the view
    /// there is checked.
    pub(super) last_view: AtomicUsize,
    /// Thread objects of the live threads.
    threads: IrqMutex<Vec<ObjectRef>>,
    /// Threads created so far (each thread's `ordinal`).
    pub threads_created: core::sync::atomic::AtomicU32,
    exit_status: IrqMutex<Option<NtStatus>>,
    /// Signaled when the process has ended.
    pub dispatcher: Dispatcher,
    /// NT times (ProcessTimes); exit time 0 while it runs.
    pub create_time: u64,
    pub exit_time: IrqMutex<u64>,
    /// A page fault found no free frame (logged once).
    pub oom_logged: core::sync::atomic::AtomicBool,
    /// Pages of committed private memory charged to the process
    /// (nt::charge); set to 0 for good when it ends.
    pub commit: core::sync::atomic::AtomicU64,
    /// The most it was charged (PeakPagefileUsage).
    pub commit_peak: core::sync::atomic::AtomicU64,
    pub commit_ended: core::sync::atomic::AtomicBool,
    /// How long its ended threads ran; changed with `threads` locked, so
    /// that each counts here or as a live one, never both (`cpu_times`).
    threads_ran: IrqMutex<platform::CpuTimes>,
    /// What it is called now and the command line that goes with it,
    /// under the one lock (`Naming`).
    pub naming: IrqMutex<Naming>,
    /// The primary token (nt::token).
    pub token: IrqMutex<ObjectRef>,
    /// Its security descriptor (self-relative, nt::security): the one its
    /// primary token gave it at creation (`default_descriptor`), or the
    /// one NtSetSecurityObject set; None (a process a kernel handover
    /// carried over, or no memory at creation): its token's default, as
    /// `default_descriptor` computes it when asked.
    pub security: IrqMutex<Option<Vec<u8>>>,
    /// Its session (nt::session): its primary token's TokenSessionId when
    /// it was created; fixed for its life (PEB.SessionId,
    /// ProcessSessionInformation, where `Local\` names go).
    pub session: u32,
    /// Its session's desktop (nt::session::Desk): the window registry,
    /// WinEvent hooks and shasha's desktop its windows live in.
    pub desk: KArc<super::session::Desk>,
}

/// An NT process: its core (`Core`, shared with any later personality)
/// and the NT personality's state.
pub struct Process {
    /// What every personality's process has.
    core: Core,
    pub handles: IrqMutex<HandleTable>,
    /// Its pool and handle quotas (nt::quota), also attached to `handles`.
    pub quota: KArc<super::quota::Block>,
    /// The executable's mapping: (base, size).
    pub image: (u64, u64),
    /// Its layout, whose shared frames back the executable's pages (held
    /// for as long as they are mapped). None for a process of another
    /// personality (a Linux program's ELF image is copied in, `lx::exec`).
    _layout: Option<KArc<super::section::ImageLayout>>,
    /// ntdll!KiUserExceptionDispatcher in this process (in a WOW64
    /// process wow64.dll's GalaWow64Exception, for its 64-bit code), or 0:
    /// then user exceptions end the process.
    pub(super) exception_dispatcher: core::sync::atomic::AtomicU64,
    /// ntdll!KiUserApcDispatcher in this process, or 0 (no user APCs run).
    pub apc_dispatcher: core::sync::atomic::AtomicU64,
    /// The innermost job the process is in (nt::job, `jobs_of`); it
    /// keeps it when it has ended, though the job knows it no more.
    pub job: IrqMutex<Option<ObjectRef>>,
    /// It was ended with its job, whose completion port is not told of
    /// each such process.
    pub ended_by_job: core::sync::atomic::AtomicBool,
    /// What it gave up for good (nt::mitigation).
    pub mitigation: super::mitigation::Policies,
    pub hints: super::hints::Hints,
    /// The priority class (PROCESS_PRIORITY_CLASS_*: 2 is NORMAL), as set
    /// through ProcessPriorityClass. Recorded only: every thread runs at
    /// the normal base priority (thread.rs).
    pub priority_class: core::sync::atomic::AtomicU8,
    /// The console session its console output also goes to (a console
    /// window's), inherited by the processes it creates; `console()`.
    /// It changes while the process runs (nt::conattach: `gala console
    /// attach` and `detach`, AllocConsole, AttachConsole, FreeConsole).
    /// A leaf lock, held only to clone or swap the reference.
    console: IrqMutex<Option<KArc<super::conhost::Session>>>,
    /// It has no console at all (FreeConsole): CONIN$ and CONOUT$ do not
    /// open, AttachConsole and AllocConsole may give it one. Without it
    /// and without a session its console is the serial line.
    pub console_freed: core::sync::atomic::AtomicBool,
    /// The last exception one of its threads took (a crash report when it
    /// ends the process; nt::crashreport).
    pub last_exception: super::crashreport::NoteSlot,
    /// The exception no handler took, as ntdll reported it before calling
    /// the top-level filter (GalaUnhandledException): reported when the
    /// process ends, whatever its status (a filter such as Crashpad's
    /// ends the process with its own code).
    pub unhandled_exception: super::crashreport::NoteSlot,
    /// Its window station and desktops (nt::winsta): what its creator
    /// asked for, resolved at its first window station or desktop call.
    pub ui: super::winsta::Connection,
    /// Its system-call ABI, fixed at creation from the image (a PE image
    /// is NT): its threads' system calls go to that personality's
    /// dispatcher (`crate::personality`, ROADMAP LX seam 2).
    pub personality: Personality,
    /// A 32-bit (x86) process's WOW64 state (`nt::wow64`); None for a
    /// 64-bit one.
    pub wow64: Option<super::wow64::Wow64Process>,
    /// The ABI its code runs under, from its image's machine: the
    /// architecture's own, or on the aarch64 kernel x64's, run by the
    /// x86-64 interpreter (`abi::Guest`; ARCHITECTURE "x64 programs on
    /// ARM64").
    pub guest: super::abi::Guest,
    /// What the interpreter (and the JIT) did for an x64 process (its
    /// `x64emu:` and `x64jit:`/`x64wasm:` lines when it ends): on the
    /// aarch64 kernel and the web platform, where its code is not run by
    /// the processor.
    #[cfg(any(emulates_x64, feature = "web"))]
    pub x64emu: crate::nt::platform::x64_guest::Counters,
}

/// The descriptor a process or thread gets from primary token `token`
/// when created without one (CreateProcess, CreateProcessAsUser and
/// CreateThread document "the ACLs in the default security descriptor"
/// as the token's): owner and group the token's, its default DACL mapped
/// through the object's `mapping`, and a mandatory label of the token's
/// integrity level with no-write-up and no-read-up ("Mandatory Integrity
/// Control": a process at a lower level neither writes nor reads it,
/// while PROCESS_QUERY_LIMITED_INFORMATION and SYNCHRONIZE, which the
/// label leaves, stay open to the DACL).
pub fn default_descriptor(
    token: &ObjectRef,
    mapping: &super::object::GenericMapping,
) -> Result<super::security::Descriptor, NtStatus> {
    use super::security::{LABEL_NO_READ_UP, LABEL_NO_WRITE_UP, creator_default};
    match &token.body {
        ObjectBody::Token(t) => {
            let data = t.data.lock();
            let level = data.integrity_level();
            creator_default(&data, mapping, level, LABEL_NO_WRITE_UP | LABEL_NO_READ_UP)
        }
        _ => Err(NtStatus::NO_TOKEN),
    }
}

/// A new process's stored descriptor (None without memory: the same
/// default is then computed when asked).
fn initial_security(token: &ObjectRef) -> Option<Vec<u8>> {
    let d = default_descriptor(token, &super::object::PROCESS_MAPPING).ok()?;
    d.to_bytes(u32::MAX).ok()
}

impl core::ops::Deref for Process {
    type Target = Core;

    fn deref(&self) -> &Core {
        &self.core
    }
}

impl Process {
    /// The personality-independent part.
    pub fn core(&self) -> &Core {
        &self.core
    }

    /// Its primary token's integrity level (Medium if it has no label).
    pub fn integrity_level(&self) -> u32 {
        let token = self.token.lock().clone();
        match &token.body {
            ObjectBody::Token(t) => t.data.lock().integrity_level(),
            _ => super::token::MEDIUM_LEVEL,
        }
    }

    /// Its primary token is elevated (TokenElevation: an administrator's
    /// full token, SYSTEM's).
    pub fn elevated(&self) -> bool {
        let token = self.token.lock().clone();
        match &token.body {
            ObjectBody::Token(t) => t.data.lock().elevated(),
            _ => false,
        }
    }

    /// The package whose app container it is in (nt::container), and
    /// whether that is a less privileged one; None: in none.
    pub fn container(&self) -> Option<(super::token::Sid, bool)> {
        let token = self.token.lock().clone();
        match &token.body {
            ObjectBody::Token(t) => {
                let data = t.data.lock();
                data.container.as_ref().map(|c| (*c.package.sid(), c.less_privileged))
            }
            _ => None,
        }
    }

    /// Its console session now, if any.
    pub fn console(&self) -> Option<KArc<super::conhost::Session>> {
        self.console.lock().clone()
    }

    /// Puts it in console session `session` (None: none); the one it was
    /// in. Only nt::conattach moves a running process.
    pub fn set_console(
        &self,
        session: Option<KArc<super::conhost::Session>>,
    ) -> Option<KArc<super::conhost::Session>> {
        core::mem::replace(&mut *self.console.lock(), session)
    }

    /// Whether it is in console session `session` now.
    pub fn in_console(&self, session: &super::conhost::Session) -> bool {
        self.console.lock().as_ref().is_some_and(|c| core::ptr::eq(&**c, session))
    }
}

impl fmt::Debug for Process {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Process({} pid {})", self.name, self.id)
    }
}

impl Process {
    /// The executable's layout (whose frames back its unwritten pages).
    pub fn layout(&self) -> Option<&KArc<super::section::ImageLayout>> {
        self._layout.as_ref()
    }

    /// ntdll!KiUserExceptionDispatcher in this process, or 0.
    pub fn exception_dispatcher(&self) -> u64 {
        self.exception_dispatcher.load(core::sync::atomic::Ordering::Relaxed)
    }

    /// The NT path of the executable (`\\Device\\HarddiskVolume1\\gala\\x.exe`).
    pub fn image_nt_path(&self) -> Result<Vec<u16>, NtStatus> {
        let mut name = Vec::new();
        // The volume device instead of the drive letter.
        let rest = self.path.get(2..).unwrap_or(self.path);
        for part in [super::file::VOLUME_DEVICE, rest] {
            for b in part.bytes() {
                name.try_push(u16::from(b)).map_err(|_| NtStatus::NO_MEMORY)?;
            }
        }
        Ok(name)
    }

    pub fn exit_status(&self) -> Option<NtStatus> {
        *self.exit_status.lock()
    }

    /// Adds a new thread, unless the process is terminating: `terminate`
    /// records the exit status before it snapshots the threads, so checking
    /// it under the threads lock means a thread created concurrently is
    /// either refused or in the snapshot (and asked to terminate). Go's
    /// runtime creating a thread while another called ExitProcess left a
    /// process that never ended.
    pub fn add_thread(&self, thread: ObjectRef) -> Result<(), NtStatus> {
        let mut threads = self.threads.lock();
        if self.exit_status.lock().is_some() {
            return Err(NtStatus::PROCESS_IS_TERMINATING);
        }
        threads.try_push(thread).map_err(|_| NtStatus::NO_MEMORY)
    }

    /// Removes `thread`; whether it was the last one (decided under the
    /// lock, so that of threads exiting at once exactly one is last).
    pub fn remove_thread(&self, thread: &ObjectRef) -> bool {
        let mut threads = self.threads.lock();
        let before = threads.len();
        threads.retain(|t| !KArc::ptr_eq(t, thread));
        if before == threads.len() {
            return false;
        }
        if let ObjectBody::Thread(t) = &thread.body {
            let mut ran = self.threads_ran.lock();
            *ran = ran.plus(t.cpu_times());
        }
        threads.is_empty()
    }

    pub fn thread_count(&self) -> usize {
        self.threads.lock().len()
    }

    /// A snapshot of the live threads.
    pub fn threads(&self) -> Result<Vec<ObjectRef>, crate::mm::heap::AllocError> {
        let threads = self.threads.lock();
        let mut out = Vec::new();
        out.try_reserve(threads.len()).map_err(|_| crate::mm::heap::AllocError)?;
        for t in threads.iter() {
            out.try_push(t.clone())?;
        }
        Ok(out)
    }

    /// Calls `f` on each live thread under the threads lock, without
    /// allocating (terminating a process must not fail: a snapshot that
    /// could not be made once left the other threads running).
    pub fn for_each_thread(&self, mut f: impl FnMut(&ObjectRef)) {
        for t in self.threads.lock().iter() {
            f(t);
        }
    }

    /// Its memory priority (nt::hints), which its threads get with it.
    pub fn set_memory_priority(&self, priority: u32) -> Result<(), NtStatus> {
        self.hints.set_memory_priority(priority)?;
        self.for_each_thread(|o| {
            if let ObjectBody::Thread(t) = &o.body {
                let _ = t.hints.set_memory_priority(priority);
            }
        });
        Ok(())
    }

    /// Its address space, while it has one (`space`): None once it has
    /// exited.
    pub fn space_now(&self) -> Option<SharedUserSpace> {
        self.space.lock().clone()
    }

    /// Its address space, or STATUS_PROCESS_IS_TERMINATING once the exit
    /// has released it (ERROR_ACCESS_DENIED in Win32, what Windows'
    /// VirtualQueryEx reports through a handle to an exited process).
    /// The refusal is an event, since a program that depends on reaching
    /// an exited process's memory fails here and nowhere else.
    pub fn live_space(&self) -> Result<SharedUserSpace, NtStatus> {
        match self.space_now() {
            Some(space) => Ok(space),
            None => {
                crate::events::emit(
                    crate::events::Category::Process,
                    "address space gone",
                    format_args!(r#""pid":{}"#, self.id),
                );
                Err(NtStatus::PROCESS_IS_TERMINATING)
            }
        }
    }

    /// Runs a user-memory copy at `at`, resolving demand-zero faults on
    /// the way (each retry backs at least one more page). A process whose
    /// exit has released its address space faults at once: there is
    /// nothing left to copy (NtReadVirtualMemory then reports
    /// STATUS_PARTIAL_COPY, as Windows' does).
    fn with_faults(
        &self,
        at: u64,
        kind: AccessKind,
        mut op: impl FnMut(&mut UserSpace) -> Result<(), UserFault>,
    ) -> Result<(), UserFault> {
        // A page that is not there is made below, which waits for the
        // file or the disk: no lock may be held here (lockdep says which,
        // at every copy, not only at those that have to wait).
        crate::sync::lockdep::none_held_at_user_memory();
        let space = self.space_now().ok_or(UserFault { address: at })?;
        loop {
            let result = op(&mut space.lock());
            match result {
                Err(fault)
                    if vm::resolve_fault(self, fault.address, kind) == vm::Fault::Resolved =>
                {
                    continue;
                }
                other => return other,
            }
        }
    }

    /// Copies `buf.len()` bytes from user address `addr`.
    pub fn read(&self, addr: u64, buf: &mut [u8]) -> Result<(), UserFault> {
        self.with_faults(addr, AccessKind::Read, |s| s.read(addr, buf))
    }

    /// Copies `buf.len()` bytes from user address `addr` if the pages
    /// are there, and gives None if one is not, having made nothing and
    /// waited for nothing (what it copied before it stopped is in
    /// `buf`): for a caller that holds a lock and so may not wait for a
    /// page. It lets its lock go, reads the same bytes with `read`
    /// (which makes the page) and tries again -- `lx::futex`'s
    /// compare-and-requeue, the one caller, as Linux's own reads the
    /// word under `pagefault_disable` and retries. Every other copy uses
    /// `read`.
    pub fn read_if_there(&self, addr: u64, buf: &mut [u8]) -> Option<()> {
        self.space_now()?.lock().read(addr, buf).ok()
    }

    pub fn read_u64(&self, addr: u64) -> Result<u64, UserFault> {
        let mut b = [0; 8];
        self.read(addr, &mut b)?;
        Ok(u64::from_le_bytes(b))
    }

    pub fn write(&self, addr: u64, data: &[u8]) -> Result<(), UserFault> {
        self.with_faults(addr, AccessKind::Write, |s| s.write(addr, data))
    }

    pub fn write_u64(&self, addr: u64, value: u64) -> Result<(), UserFault> {
        self.write(addr, &value.to_le_bytes())
    }

    /// Writes an IO_STATUS_BLOCK at `addr`, in the layout this process's
    /// code reads: x64's (Status in a pointer-sized union, then
    /// Information: 16 bytes), or in a WOW64 process the x86 one (8
    /// bytes). Every call a WOW64 process makes comes from wow64.dll on
    /// behalf of 32-bit code, which passes its caller's block through, so
    /// I/O that completes later reports where and as the caller looks
    /// (ARCHITECTURE "Plan: WOW64").
    pub fn write_iosb(
        &self,
        addr: u64,
        status: NtStatus,
        information: u64,
    ) -> Result<(), UserFault> {
        let mut b = [0u8; 16];
        b[0..4].copy_from_slice(&status.0.to_le_bytes());
        if self.wow64.is_some() {
            b[4..8].copy_from_slice(&(information as u32).to_le_bytes());
            return self.write(addr, &b[..8]);
        }
        b[8..16].copy_from_slice(&information.to_le_bytes());
        self.write(addr, &b)
    }
}

/// Every process object: running ones, and exited ones while something
/// else (a handle, a thread object) still refers to them, so they can be
/// opened by id as on Windows. `prune` forgets the rest.
static PROCESSES: IrqMutex<Vec<KArc<Process>>> = IrqMutex::new(Vec::new());

/// Runs `f` on every listed process with the list's lock held (no
/// process is added or dropped meanwhile; `f` may take each process's
/// views and address-space locks, in that order: the image trimmer,
/// `section::trim`).
pub fn with_each(mut f: impl FnMut(&Process)) {
    for p in PROCESSES.lock().iter() {
        f(p);
    }
}

/// Drops exited processes that only PROCESSES refers to (outside the lock:
/// dropping one frees what the record still holds -- its address space
/// went at the exit, `release_space`).
pub fn prune() {
    loop {
        let victim = {
            let mut list = PROCESSES.lock();
            let Some(i) =
                list.iter().position(|p| *p.exit_time.lock() != 0 && KArc::strong_count(p) == 1)
            else {
                return;
            };
            list.swap_remove(i)
        };
        drop(victim);
    }
}

/// For a leaked address space: whether its process is still known, what
/// refers to it (its references besides PROCESSES' own: thread objects,
/// handles in other processes; its live threads), and the handles that
/// name it or one of its threads in any listed process's handle table
/// (an exited process's table is closed at its exit, so one there was
/// put in after it).
pub fn describe_holders(space: &SharedUserSpace) -> impl core::fmt::Display {
    // One lock at a time (the list's, then each process's own).
    let found = PROCESSES
        .lock()
        .iter()
        .find(|p| p.space.lock().as_ref().is_some_and(|s| KArc::ptr_eq(s, space)))
        .cloned();
    let Some(p) = found else { return DescribeHolders(None, Vec::new()) };
    // Besides the list's and `found`'s own.
    let refs = KArc::strong_count(&p) - 2;
    let exited = *p.exit_time.lock() != 0;
    let mut handles = Vec::new();
    for holder in listed().unwrap_or_default().iter() {
        let holder_exited = *holder.exit_time.lock() != 0;
        for (h, entry) in holder.handles.lock().iter() {
            let tid = match &entry.object.body {
                ObjectBody::Process(q) if KArc::ptr_eq(q, &p) => None,
                ObjectBody::Thread(t) if KArc::ptr_eq(&t.process, &p) => Some(t.id),
                _ => continue,
            };
            let held = Holder {
                pid: holder.id,
                name: holder.name,
                exited: holder_exited,
                handle: h.0,
                access: entry.access,
                tid,
            };
            if handles.len() >= MAX_HOLDERS || handles.try_push(held).is_err() {
                break;
            }
        }
    }
    DescribeHolders(Some((p.id, refs, p.thread_count(), exited)), handles)
}

/// The most holding handles `describe_holders` names.
const MAX_HOLDERS: usize = 8;

/// Every listed process (exited ones too).
fn listed() -> Result<Vec<KArc<Process>>, AllocError> {
    let list = PROCESSES.lock();
    let mut out = Vec::new();
    out.try_reserve(list.len()).map_err(|_| AllocError)?;
    for p in list.iter() {
        out.try_push(p.clone())?;
    }
    Ok(out)
}

/// A handle that names the leaked process (`tid` None) or a thread of it.
struct Holder {
    pid: u64,
    name: &'static str,
    exited: bool,
    handle: u64,
    access: u32,
    tid: Option<u64>,
}

struct DescribeHolders(Option<(u64, usize, usize, bool)>, Vec<Holder>);

impl core::fmt::Display for DescribeHolders {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let Some((id, refs, threads, exited)) = self.0 else {
            return write!(f, "forgotten (not in the process list)");
        };
        write!(
            f,
            "pid {id} still listed: {refs} other references, {threads} live threads, \
             exited {exited}; "
        )?;
        if self.1.is_empty() {
            return write!(f, "no handle in a listed process names it or its threads");
        }
        write!(f, "handles naming it:")?;
        for h in &self.1 {
            write!(
                f,
                " pid {} ({}{}) handle {:#x} access {:#x} ",
                h.pid,
                h.name,
                if h.exited { ", exited" } else { "" },
                h.handle,
                h.access
            )?;
            match h.tid {
                None => write!(f, "Process;")?,
                Some(tid) => write!(f, "Thread tid {tid};")?,
            }
        }
        Ok(())
    }
}

/// The running processes (for SystemProcessInformation).
pub fn running() -> Result<Vec<KArc<Process>>, AllocError> {
    let list = PROCESSES.lock();
    let mut out = Vec::new();
    out.try_reserve(list.len()).map_err(|_| AllocError)?;
    for p in list.iter().filter(|p| *p.exit_time.lock() == 0) {
        out.try_push(p.clone())?;
    }
    Ok(out)
}

/// Whether process `pid` has not ended.
pub fn is_running(pid: u64) -> bool {
    PROCESSES.lock().iter().any(|p| p.id == pid && *p.exit_time.lock() == 0)
}

/// The state dump's process lines: each running process's commit charge
/// and its pool and handle quotas (`process: pid P (x.exe) commit N KiB, R reservations, G regions;
/// paged U/L (peak P) ...`).
pub fn dump() {
    let Ok(list) = running() else {
        info!("process: no memory to list the processes");
        return;
    };
    for p in list.iter() {
        // One lock at a time (format arguments' guards live to the end of
        // the statement).
        let (reservations, regions) = p.vad.lock().shape();
        info!(
            "process: pid {} ({}) commit {} KiB, {reservations} reservations, {regions} regions; {}",
            p.id,
            p.name,
            p.commit.load(core::sync::atomic::Ordering::Relaxed) * 4,
            *p.quota
        );
        if p.job.lock().is_some() {
            info!("process: pid {} is in {}", p.id, super::job::Described(p));
        }
        if p.mitigation.any() {
            info!("process: pid {} gave up: {}", p.id, super::mitigation::Described(&p.mitigation));
        }
    }
}

/// The process with id `id` (running, or exited and still referenced).
pub fn by_id(id: u64) -> Option<KArc<Process>> {
    prune();
    PROCESSES.lock().iter().find(|p| p.id == id).cloned()
}

/// The integrity level of process `id`'s primary token (UIPI; None: no
/// such process).
pub fn integrity_level(id: u64) -> Option<u32> {
    by_id(id).map(|p| p.integrity_level())
}

/// The process owning the current thread, if it is a user thread.
pub fn current() -> Option<KArc<Process>> {
    let t = thread::current()?;
    match &t.body {
        ObjectBody::Thread(t) => Some(t.process.clone()),
        _ => None,
    }
}

#[derive(Debug)]
pub enum LoadError {
    Pe(PeError),
    ImportsNotSupported,
    /// A 32-bit program, and no wow64.dll to run it (nt::wow64).
    NoWow64,
    BadImageBase,
    OutOfMemory,
    Paging(PagingError),
    Spawn(SpawnError),
    /// The first thread could not be set up to start (its entry through
    /// ntdll, or the thread itself), with the status that said why.
    Start(NtStatus),
}

impl From<AllocError> for LoadError {
    fn from(_: AllocError) -> Self {
        LoadError::OutOfMemory
    }
}

impl From<PagingError> for LoadError {
    fn from(e: PagingError) -> Self {
        LoadError::Paging(e)
    }
}

impl From<NtStatus> for LoadError {
    fn from(status: NtStatus) -> Self {
        if status == NtStatus::NO_MEMORY || status == NtStatus::INSUFFICIENT_RESOURCES {
            LoadError::OutOfMemory
        } else {
            LoadError::BadImageBase
        }
    }
}

impl LoadError {
    /// `self` if it is out of memory, else `other` (a more precise error
    /// for a failed status).
    fn or(self, other: LoadError) -> LoadError {
        if matches!(self, LoadError::OutOfMemory) { self } else { other }
    }
}

impl From<UserFault> for LoadError {
    fn from(_: UserFault) -> Self {
        LoadError::BadImageBase
    }
}

/// Page flags for an image section: writable sections are copy-on-write,
/// mapped read-only until written.
const USER_RW: PageFlags = PageFlags { user: true, global: false, ..PageFlags::KERNEL_RW };

/// The page flags of a process's private read/write structures (PEB,
/// parameters, TEBs).
pub fn user_rw_flags() -> PageFlags {
    USER_RW
}

fn put_u64(space: &mut UserSpace, addr: u64, value: u64) -> Result<(), UserFault> {
    space.write_initial(addr, &value.to_le_bytes())
}

fn put_u32(space: &mut UserSpace, addr: u64, value: u32) -> Result<(), UserFault> {
    space.write_initial(addr, &value.to_le_bytes())
}

/// Maps the executable at its preferred base: its ranges are committed
/// and each page is mapped at its first touch (`section::frame_for`), to
/// the layout's shared frame (read-only, or copy-on-write for writable
/// sections, which a first write makes private: `vm::resolve_fault`), so
/// processes of the same program share its pages, as image views do, and
/// a page the layout dropped under memory pressure comes back.
fn map_image(vad: &mut Vad, image: &super::section::ImageLayout) -> Result<u64, LoadError> {
    let base = image.base;
    let size = image.size();
    let end = base.checked_add(size).ok_or(LoadError::BadImageBase)?;
    // Keep the first 64 KiB free (null-pointer region) and stay clear of
    // our fixed structures.
    if base < 0x1_0000 || end > layout::PEB_ADDRESS {
        return Err(LoadError::BadImageBase);
    }
    // TODO: relocate when the preferred base is taken.
    vad.reserve(Some(base), size, vad::PAGE_EXECUTE_WRITECOPY, vad::MEM_IMAGE, false)?;
    // One commit per run of equal protection (as an image view's).
    let protect = image.page_protect();
    let mut i = 0;
    while i < protect.len() {
        let run = protect[i..].iter().take_while(|&&p| p == protect[i]).count();
        vad.commit(base + i as u64 * PAGE_SIZE, run as u64 * PAGE_SIZE, protect[i])?;
        i += run;
    }
    Ok(base)
}

const VER_PLATFORM_WIN32_NT: u32 = 2;
/// Boot modules live here; it is also the initial current directory.
const BOOT_DIRECTORY: &str = "C:\\gala\\";
/// FILE_TRAVERSE | SYNCHRONIZE, as Windows opens the current directory.
const CURDIR_ACCESS: u32 = 0x20 | super::object::SYNCHRONIZE;
/// `NAME=value` in `buf` (`name` includes the `=`; it must fit with ten
/// digits).
fn number_variable<'a>(buf: &'a mut [u8; 24], name: &'a str, value: u32) -> &'a str {
    buf[..name.len()].copy_from_slice(name.as_bytes());
    let mut digits = [0u8; 10];
    let mut n = 0;
    let mut v = value;
    loop {
        digits[n] = b'0' + (v % 10) as u8;
        n += 1;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    for i in 0..n {
        buf[name.len() + i] = digits[n - 1 - i];
    }
    core::str::from_utf8(&buf[..name.len() + n]).unwrap_or(name)
}

/// The initial environment: the system's variables and the profile of
/// the user `gala` (directories made by `file::init`), as a Windows logon
/// sets them (a 64-bit process's; a 32-bit one's is adjusted:
/// `wow64::environment`).
const ENVIRONMENT: &[&str] = &[
    "ALLUSERSPROFILE=C:\\ProgramData",
    "APPDATA=C:\\Users\\gala\\AppData\\Roaming",
    "CommonProgramFiles=C:\\Program Files\\Common Files",
    "CommonProgramFiles(x86)=C:\\Program Files (x86)\\Common Files",
    "CommonProgramW6432=C:\\Program Files\\Common Files",
    "ComSpec=C:\\Windows\\System32\\cmd.exe",
    "COMPUTERNAME=GALA",
    "HOMEDRIVE=C:",
    "HOMEPATH=\\Users\\gala",
    "LOCALAPPDATA=C:\\Users\\gala\\AppData\\Local",
    "NUMBER_OF_PROCESSORS=", // completed with the count in `load`
    "OS=Windows_NT",
    "Path=C:\\Windows\\System32;C:\\Windows",
    "PROCESSOR_ARCHITECTURE=AMD64",
    "ProgramData=C:\\ProgramData",
    "ProgramFiles=C:\\Program Files",
    "ProgramFiles(x86)=C:\\Program Files (x86)",
    "ProgramW6432=C:\\Program Files",
    "PUBLIC=C:\\Users\\Public",
    "SystemDrive=C:",
    "SystemRoot=C:\\Windows",
    "TEMP=C:\\Users\\Public",
    "TMP=C:\\Users\\Public",
    "USERDOMAIN=GALA",
    "USERNAME=gala",
    "USERPROFILE=C:\\Users\\gala",
    "windir=C:\\Windows",
];

/// The machine's registry key of the system's environment variables,
/// from the registry's root (`registry::ROOT`).
const SYSTEM_ENVIRONMENT_KEY: [&str; 6] =
    ["MACHINE", "SYSTEM", "CurrentControlSet", "Control", "Session Manager", "Environment"];

/// `Path=` and the machine's Path as Windows' logon gives it to the boot
/// user's programs: `Session Manager\Environment`'s `Path` value (its
/// `%NAME%`s expanded against ENVIRONMENT when it is REG_EXPAND_SZ),
/// written into `buf`. What an installer adds there (the page bundle's
/// busybox-w32, `C:\Program Files\BusyBox`: kernel::web::bundle) is on
/// the PATH of the programs the desktop starts, as on Windows after the
/// next logon. None without the value or when it cannot be read
/// (ENVIRONMENT's Path stands). The user's own `HKCU\Environment` Path
/// is not read yet (ARCHITECTURE "The package manager": the logon
/// environment).
fn logon_path(buf: &mut Vec<u8>) -> Option<&str> {
    const REG_EXPAND_SZ: u32 = 2;
    let mut raw = Vec::new();
    let expand = super::registry::with(|r| {
        let mut at = super::registry::ROOT;
        let mut part = Vec::new();
        for name in SYSTEM_ENVIRONMENT_KEY.iter().chain(["Path"].iter()) {
            part.clear();
            for u in name.encode_utf16() {
                part.try_push(u).map_err(|_| NtStatus::NO_MEMORY)?;
            }
            if *name != "Path" {
                at = r.lookup(at, &part)?;
                continue;
            }
            let value = r.value(at, &part)?;
            let units = value.data.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]]));
            for c in char::decode_utf16(units.take_while(|&u| u != 0)) {
                let mut utf8 = [0u8; 4];
                let c = c.unwrap_or(char::REPLACEMENT_CHARACTER).encode_utf8(&mut utf8);
                raw.try_extend_from_slice(c.as_bytes()).map_err(|_| NtStatus::NO_MEMORY)?;
            }
            return Ok(value.kind == REG_EXPAND_SZ);
        }
        Err(NtStatus::OBJECT_NAME_NOT_FOUND)
    })
    .ok()?;
    let text = core::str::from_utf8(&raw).ok()?;
    // Expanded, each `%NAME%` a value of ENVIRONMENT's (none is longer
    // than 64 bytes).
    let names = text.matches('%').count() / 2;
    buf.try_reserve_exact(5 + text.len() + names * 64).ok()?;
    buf.try_extend_from_slice(b"Path=").ok()?;
    if expand {
        let start = buf.len();
        buf.resize(buf.capacity(), 0);
        let n = expand_environment(text, &mut buf[start..])?.len();
        buf.truncate(start + n);
    } else {
        buf.try_extend_from_slice(text.as_bytes()).ok()?;
    }
    let path = core::str::from_utf8(buf).ok()?;
    // Said once per value: what PATH the desktop's programs search (a
    // command cmd cannot find is read against this).
    let hash = path.bytes().fold(0xcbf2_9ce4_8422_2325u64, |h, b| {
        (h ^ u64::from(b)).wrapping_mul(0x0000_0100_0000_01b3)
    });
    if LOGON_PATH_SAID.swap(hash, core::sync::atomic::Ordering::Relaxed) != hash {
        crate::info!("process: the logon's {path} (Session Manager\\Environment)");
    }
    Some(path)
}

/// The hash of the logon Path `logon_path` last logged.
static LOGON_PATH_SAID: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// What a LocalSystem service's environment has in place of the boot
/// user's (ENVIRONMENT): SYSTEM's profile, the system's temporary
/// directory, the machine account as USERNAME (`<COMPUTERNAME>$`) and
/// PATHEXT, as Windows' SCM gives a LocalSystem own-process service
/// (measured on 26200, issue #65). The other variables are the boot
/// environment's (not measured).
pub const SERVICE_ENVIRONMENT: &[&str] = &[
    "APPDATA=C:\\Windows\\system32\\config\\systemprofile\\AppData\\Roaming",
    "LOCALAPPDATA=C:\\Windows\\system32\\config\\systemprofile\\AppData\\Local",
    "PATHEXT=.COM;.EXE;.BAT;.CMD;.VBS;.VBE;.JS;.JSE;.WSF;.WSH;.MSC",
    "TEMP=C:\\Windows\\TEMP",
    "TMP=C:\\Windows\\TEMP",
    "USERNAME=GALA$",
    "USERPROFILE=C:\\Windows\\system32\\config\\systemprofile",
];

/// The name of variable `var` (`NAME=value`).
fn variable_name(var: &str) -> &str {
    var.split('=').next().unwrap_or(var)
}

/// Orders variable names as Windows sorts an environment block
/// (case-insensitive).
fn name_order(a: &str, b: &str) -> core::cmp::Ordering {
    a.bytes().map(|c| c.to_ascii_uppercase()).cmp(b.bytes().map(|c| c.to_ascii_uppercase()))
}

/// `base` with `overrides` in place of its variables of the same names and
/// the others added, in name order, into `out`: the count.
fn environment_with<'a>(base: &[&'a str], overrides: &[&'a str], out: &mut [&'a str]) -> usize {
    let mut n = 0;
    let replaced = |var: &str| {
        overrides.iter().any(|o| variable_name(o).eq_ignore_ascii_case(variable_name(var)))
    };
    let kept = base.iter().filter(|v| !replaced(v));
    for &var in kept.chain(overrides) {
        if n == out.len() {
            break;
        }
        let name = variable_name(var);
        let at =
            out[..n].iter().position(|o| name_order(variable_name(o), name).is_gt()).unwrap_or(n);
        out[at..=n].rotate_right(1);
        out[at] = var;
        n += 1;
    }
    n
}

/// Opens a directory (`C:\\...`, Win32 form) as a directory file object.
fn open_directory(win32: &str) -> Option<ObjectRef> {
    use super::file;
    let rest = win32.get(2..)?.trim_end_matches('\\');
    let mut name = Vec::new();
    for c in rest.encode_utf16() {
        name.try_push(c).ok()?;
    }
    let path = file::FilePath { start: crate::fs::ramfs::ROOT, name, linux: None };
    let share = file::FILE_SHARE_READ | file::FILE_SHARE_WRITE | file::FILE_SHARE_DELETE;
    let options = file::FILE_DIRECTORY_FILE | file::FILE_SYNCHRONOUS_IO_NONALERT;
    file::create(&path, CURDIR_ACCESS, share, file::FILE_OPEN, options).ok().map(|c| c.object)
}

/// Names and paths of processes live as long as the kernel: each distinct
/// string is allocated once.
static INTERNED: IrqMutex<Vec<&'static str>> = IrqMutex::new(Vec::new());

pub fn intern(s: &str) -> Result<&'static str, AllocError> {
    let mut table = INTERNED.lock();
    if let Some(&found) = table.iter().find(|&&t| t == s) {
        return Ok(found);
    }
    table.try_reserve(1).map_err(|_| AllocError)?;
    let mut owned: Vec<u8> = Vec::new();
    owned.try_extend_from_slice(s.as_bytes())?;
    let leaked: &'static str = core::str::from_utf8(owned.leak()).unwrap_or("?");
    table.try_push(leaked)?;
    Ok(leaked)
}

/// Creates a process from a PE executable that is a boot module (in
/// `directory` on C:) and starts its main thread. `args` follow the image
/// path on the command line; it starts in `cwd` (a Win32 path, `C:\a\`
/// or `C:/a`), or in C:\gala.
pub fn spawn_from_pe(
    name: &'static str,
    directory: &str,
    data: &[u8],
    args: &str,
    cwd: Option<&str>,
    console: Option<KArc<super::conhost::Session>>,
    suspended: bool,
) -> Result<(KArc<Process>, ObjectRef), LoadError> {
    // The current directory with backslashes and a trailing one, as the
    // process parameters keep it.
    let mut current: Vec<u8> = Vec::new();
    match cwd {
        Some(dir) if !dir.is_empty() => {
            for b in dir.bytes() {
                current.try_push(if b == b'/' { b'\\' } else { b })?;
            }
            if current.last() != Some(&b'\\') {
                current.try_push(b'\\')?;
            }
        }
        _ => current.try_extend_from_slice(BOOT_DIRECTORY.as_bytes())?,
    }
    let current_directory = core::str::from_utf8(&current).unwrap_or(BOOT_DIRECTORY);
    // C:\<directory>\<name>, the directory as the boot module names it
    // (`a/b`, empty for C:\gala).
    let mut image_path: Vec<u8> = Vec::new();
    if directory.is_empty() {
        image_path.try_extend_from_slice(BOOT_DIRECTORY.as_bytes())?;
    } else {
        image_path.try_extend_from_slice(b"C:\\")?;
        for part in directory.split(['/', '\\']).filter(|p| !p.is_empty()) {
            image_path.try_extend_from_slice(part.as_bytes())?;
            image_path.try_push(b'\\')?;
        }
    }
    image_path.try_extend_from_slice(name.as_bytes())?;
    let image_path = core::str::from_utf8(&image_path).unwrap_or(name);
    // The command line: the image path (quoted if it has spaces), then the
    // arguments, as a shell would pass them.
    let mut command_line: Vec<u8> = Vec::new();
    let quote = image_path.contains(' ');
    if quote {
        command_line.try_push(b'"')?;
    }
    command_line.try_extend_from_slice(image_path.as_bytes())?;
    if quote {
        command_line.try_push(b'"')?;
    }
    if !args.is_empty() {
        command_line.try_push(b' ')?;
        command_line.try_extend_from_slice(args.as_bytes())?;
    }
    let command_line = core::str::from_utf8(&command_line).unwrap_or(image_path);
    // Parsed first for the precise error; boot programs are not cached.
    PeImage::parse(data).map_err(LoadError::Pe)?;
    // (Out of memory is not a bad image: fault injection showed hello.exe
    // failing to start with BadPeSignature.)
    let layout = super::section::ImageLayout::new(data)
        .map_err(|e| LoadError::from(e).or(LoadError::Pe(PeError::BadPeSignature)))?;
    spawn(Spawn {
        name,
        path: intern(image_path)?,
        image: KArc::try_new(layout)?,
        command_line,
        current_directory,
        environment: None,
        handles: None,
        suspended,
        runtime_data: &[],
        dll_path: "",
        parent_id: 0,
        token: None,
        console,
        mitigation: super::mitigation::NONE,
    })
}

/// What a new process starts with.
pub struct Spawn<'a> {
    /// The executable's file name (for logs and events).
    pub name: &'static str,
    /// Its Win32 path.
    pub path: &'static str,
    /// The executable, laid out (`section::image_layout`, cached per file).
    pub image: KArc<super::section::ImageLayout>,
    pub command_line: &'a str,
    /// With a trailing backslash.
    pub current_directory: &'a str,
    /// `NAME=value` strings; None: the boot environment.
    pub environment: Option<&'a [&'a str]>,
    /// The handle table and the standard handles in it; None: new console
    /// handles.
    pub handles: Option<(HandleTable, [u64; 3])>,
    /// The main thread waits for a resume.
    pub suspended: bool,
    /// STARTUPINFO's lpReserved2 bytes for the parameters' RuntimeData.
    pub runtime_data: &'a [u8],
    /// SetDllDirectory's directory in its creator (empty: none), for the
    /// parameters' DllPath: its loader searches it too.
    pub dll_path: &'a str,
    /// The creating process's id (0: the kernel).
    pub parent_id: u64,
    /// The primary token; None: the boot user's (nt::token).
    pub token: Option<ObjectRef>,
    /// The console session (nt::conhost), if any.
    pub console: Option<KArc<super::conhost::Session>>,
    /// The mitigation policies it starts with (`mitigation::for_child`).
    pub mitigation: super::mitigation::Words,
}

/// Creates a process from a PE executable and starts (or prepares) its
/// main thread.
pub fn spawn(spec: Spawn<'_>) -> Result<(KArc<Process>, ObjectRef), LoadError> {
    let started = platform::monotonic_ns();
    let spawned = spawn_inner(spec);
    super::stats::spawned(super::stats::since(started));
    spawned
}

fn spawn_inner(spec: Spawn<'_>) -> Result<(KArc<Process>, ObjectRef), LoadError> {
    let Spawn {
        name,
        path,
        image,
        command_line,
        current_directory,
        environment,
        handles,
        suspended,
        runtime_data,
        dll_path,
        parent_id,
        token,
        console,
        mitigation,
    } = spec;
    let info = image.info;
    if info.is_dll {
        return Err(LoadError::Pe(PeError::NotExecutable));
    }
    // An executable for a machine this architecture does not run (an x64
    // program on ARM64): STATUS_INVALID_IMAGE_FORMAT, as Windows refuses
    // one it has no emulation for, rather than running its code.
    if !platform::runs_machine(info.machine) {
        warn!(
            "process {name}: its image is for machine {:#x}, which this kernel does not run",
            info.machine
        );
        return Err(LoadError::Pe(PeError::UnsupportedMachine(info.machine)));
    }
    // Binding imports is the user-mode loader's job (ntdll), as on Windows.
    let guest = super::abi::Guest::of_machine(info.machine);
    if info.has_imports && !info.x86 && super::ntdll::get_for(guest).is_none() {
        return Err(LoadError::ImportsNotSupported);
    }
    // A 32-bit program runs through WOW64 (nt::wow64); its imports are
    // bound by the 32-bit ntdll.
    if info.x86 && info.has_imports && super::ntdll::get32().is_none() {
        warn!("wow64: {name} imports DLLs, and there is no {} to bind them", super::ntdll::PATH32);
        return Err(LoadError::ImportsNotSupported);
    }
    let mut space = UserSpace::new()?;
    // An x64 process on aarch64: its pages never executable by the
    // processor (the JIT's code runs from its own cache).
    #[cfg(emulates_x64)]
    if guest == super::abi::Guest::X64 {
        space.emulate_code();
    }
    let mut vad = Vad::default();
    if info.x86 {
        vad.set_limit(super::wow64::limit(info.large_address_aware));
    }
    let base = map_image(&mut vad, &image)?;
    let id = thread::next_id();
    crate::events::emit(
        crate::events::Category::Image,
        "image",
        format_args!(
            r#""pid":{id},"name":{},"base":{base},"size":{}"#,
            crate::events::Str(name),
            info.size_of_image
        ),
    );

    // Main thread stack, laid out as Windows does: a reservation of the
    // header's SizeOfStackReserve (in 64 KiB units) whose top pages
    // (SizeOfStackCommit, at least STACK_COMMIT) are committed, with a guard
    // page below them that moves down as the stack grows
    // (`vm::resolve_fault`); the bottom page stays reserved. It ends at
    // STACK_TOP when it fits below it, else it goes where there is room.
    let reserve = info.stack_reserve.clamp(0x1_0000, layout::MAX_STACK).next_multiple_of(0x1_0000);
    let commit =
        info.stack_commit.max(layout::STACK_COMMIT).next_multiple_of(PAGE_SIZE).min(reserve / 2);
    let preferred = layout::STACK_TOP.checked_sub(reserve).filter(|&b| b >= 0x1_0000);
    let reserved = match preferred {
        Some(b) => vad
            .reserve(Some(b), reserve, vad::PAGE_READWRITE, vad::MEM_PRIVATE, false)
            .or_else(|_| vad.reserve(None, reserve, vad::PAGE_READWRITE, vad::MEM_PRIVATE, false)),
        None => vad.reserve(None, reserve, vad::PAGE_READWRITE, vad::MEM_PRIVATE, false),
    }?;
    let stack_bottom = reserved.0;
    let stack_top = stack_bottom + reserve;
    let stack_limit = stack_top - commit;
    vad.commit(stack_limit, commit, vad::PAGE_READWRITE)?;
    vad.commit(stack_limit - PAGE_SIZE, PAGE_SIZE, vad::PAGE_READWRITE | vad::PAGE_GUARD)?;
    // A WOW64 process's main thread also has a 64-bit stack, for its
    // wow64.dll code (system call thunks), laid out the same way.
    let stack64 = if info.x86 { Some(super::wow64::reserve_stack64(&mut vad)?) } else { None };

    super::kuser::map_into(&mut space, &mut vad)?;

    // Handles: given (inherited), or new ones for the standard streams.
    let (mut handles, std_handles) = match handles {
        Some(given) => given,
        None => {
            let mut handles = HandleTable::default();
            let stdin = handles.insert_console(KObject::new(ObjectBody::ConsoleInput)?)?;
            let output = KObject::new(ObjectBody::ConsoleOutput)?;
            let stdout = handles.insert_console(output.clone())?;
            let stderr = handles.insert_console(output)?;
            (handles, [stdin.0, stdout.0, stderr.0])
        }
    };
    // Its quotas: what it holds from here on is charged (the handles it
    // starts with too, without a limit).
    let quota = super::quota::new_block(id, name)?;
    handles.attach_quota(quota.clone());

    // The current directory, as a handle.
    let cwd_handle = match open_directory(current_directory) {
        Some(object) => handles
            .insert(super::object::HandleEntry { object, access: CURDIR_ACCESS, attributes: 0 })
            .map_or(0, |h| h.0),
        None => {
            warn!("process {name}: cannot open the current directory");
            0
        }
    };

    // RTL_USER_PROCESS_PARAMETERS.
    let cpus = platform::online_count();
    let mut cpus_var = [0u8; 24];
    let cpus_var = number_variable(&mut cpus_var, "NUMBER_OF_PROCESSORS=", cpus);
    // The machine's Path, as the logon reads it (`logon_path`).
    let mut path_var = Vec::new();
    let path_var = if environment.is_none() { logon_path(&mut path_var) } else { None };
    let mut environment_default = [""; ENVIRONMENT.len()];
    for (slot, var) in environment_default.iter_mut().zip(ENVIRONMENT) {
        *slot = match *var {
            "NUMBER_OF_PROCESSORS=" => cpus_var,
            v if v.starts_with("Path=") => path_var.unwrap_or(v),
            v => v,
        };
    }
    // As WOW64 sets it for the process's bitness (nt::wow64).
    let adjusted = super::wow64::environment(environment.unwrap_or(&environment_default), info.x86)
        .map_err(|_| LoadError::OutOfMemory)?;
    let environment = adjusted.vars().map_err(|_| LoadError::OutOfMemory)?;
    let p = layout::PARAMS_ADDRESS;
    let block = super::params::build(
        &super::params::ProcessParameters {
            image_path: path,
            command_line,
            current_directory,
            current_directory_handle: cwd_handle,
            dll_path,
            std_handles,
            environment: &environment,
            runtime_data,
        },
        p,
    )
    .map_err(|_| LoadError::OutOfMemory)?;
    let pages = block.len() as u64 / PAGE_SIZE;
    vm::register(&mut vad, p, pages * PAGE_SIZE, vad::MEM_PRIVATE, vad::PAGE_READWRITE)?;
    space.map_zeroed(p, pages, USER_RW)?;
    space.write_initial(p, &block)?;

    // PEB.
    let peb_addr = layout::PEB_ADDRESS;
    vm::register(
        &mut vad,
        peb_addr,
        peb::PAGES * PAGE_SIZE,
        vad::MEM_PRIVATE,
        vad::PAGE_READWRITE,
    )?;
    space.map_zeroed(peb_addr, peb::PAGES, USER_RW)?;
    put_u64(&mut space, peb_addr + peb::IMAGE_BASE_ADDRESS, base)?;
    put_u64(&mut space, peb_addr + peb::PROCESS_PARAMETERS, p)?;
    put_u32(&mut space, peb_addr + peb::NUMBER_OF_PROCESSORS, cpus)?;
    put_u32(&mut space, peb_addr + peb::OS_MAJOR_VERSION, super::kuser::MAJOR_VERSION)?;
    put_u32(&mut space, peb_addr + peb::OS_MINOR_VERSION, super::kuser::MINOR_VERSION)?;
    space.write_initial(
        peb_addr + peb::OS_BUILD_NUMBER,
        &(super::kuser::BUILD_NUMBER as u16).to_le_bytes(),
    )?;
    put_u32(&mut space, peb_addr + peb::OS_PLATFORM_ID, VER_PLATFORM_WIN32_NT)?;
    put_u32(&mut space, peb_addr + peb::IMAGE_SUBSYSTEM, u32::from(info.subsystem))?;
    let (major, minor) = info.subsystem_version;
    put_u32(&mut space, peb_addr + peb::IMAGE_SUBSYSTEM_MAJOR_VERSION, u32::from(major))?;
    put_u32(&mut space, peb_addr + peb::IMAGE_SUBSYSTEM_MINOR_VERSION, u32::from(minor))?;
    // The session is the primary token's (as NtCreateUserProcess takes
    // it); its directories are made on first use (nt::session).
    let token = match token {
        Some(t) => t,
        None => super::token::for_new_process(None).map_err(|_| LoadError::OutOfMemory)?,
    };
    let session = super::token::session_of(&token);
    let desk = super::session::ensure(session)?;
    put_u32(&mut space, peb_addr + peb::SESSION_ID, session)?;
    // A WOW64 process: the PEB32 and the 32-bit parameters (the same
    // values), below its 32-bit limit.
    let wow64 = if info.x86 {
        let params = super::params::ProcessParameters {
            image_path: path,
            command_line,
            current_directory,
            current_directory_handle: cwd_handle,
            dll_path,
            std_handles,
            environment: &environment,
            runtime_data,
        };
        // The block's size first (it does not depend on where it goes).
        let size = super::params::build32(&params, 0).map_err(|_| LoadError::OutOfMemory)?.len();
        let at = (layout::wow64::PEB32_ADDRESS - size as u64) & !(vad::ALLOCATION_GRANULARITY - 1);
        let block = super::params::build32(&params, at).map_err(|_| LoadError::OutOfMemory)?;
        let peb32 = super::wow64::Peb32 {
            image_base: base as u32,
            params: at as u32,
            cpus,
            subsystem: info.subsystem,
            subsystem_version: info.subsystem_version,
            session,
        };
        super::wow64::set_up_space(&mut space, &mut vad, at, &block, &peb32)?;
        Some(super::wow64::Wow64Process::new(layout::wow64::PEB32_ADDRESS))
    } else {
        None
    };
    let space = KArc::try_new(platform::SpaceLock::new(space))?;
    let last_exception = super::crashreport::note_slot()?;
    let unhandled_exception = super::crashreport::note_slot()?;
    let process = KArc::try_new(Process {
        core: Core {
            id,
            parent_id,
            name,
            path,
            package: super::pkgview::package_of(path),
            space: IrqMutex::named("process.space", Some(space)),
            vad: IrqMutex::new(vad),
            views: IrqMutex::new(Vec::new()),
            last_view: AtomicUsize::new(0),
            threads: IrqMutex::new(Vec::new()),
            threads_created: core::sync::atomic::AtomicU32::new(0),
            exit_status: IrqMutex::new(None),
            dispatcher: Dispatcher::new(0),
            create_time: platform::system_time(),
            exit_time: IrqMutex::named("process.exit_time", 0),
            oom_logged: core::sync::atomic::AtomicBool::new(false),
            commit: core::sync::atomic::AtomicU64::new(0),
            commit_peak: core::sync::atomic::AtomicU64::new(0),
            commit_ended: core::sync::atomic::AtomicBool::new(false),
            threads_ran: IrqMutex::named("process.threads_ran", platform::CpuTimes::default()),
            naming: IrqMutex::new(Naming::EMPTY),
            security: IrqMutex::new(initial_security(&token)),
            token: IrqMutex::new(token),
            session,
            desk,
        },
        handles: IrqMutex::new(handles),
        quota,
        image: (base, u64::from(info.size_of_image)),
        _layout: Some(image.clone()),
        exception_dispatcher: core::sync::atomic::AtomicU64::new(0),
        apc_dispatcher: core::sync::atomic::AtomicU64::new(0),
        job: IrqMutex::new(None),
        ended_by_job: core::sync::atomic::AtomicBool::new(false),
        mitigation: super::mitigation::Policies::new(mitigation),
        hints: super::hints::Hints::new(super::hints::MEMORY_PRIORITY_NORMAL),
        priority_class: core::sync::atomic::AtomicU8::new(PRIORITY_CLASS_NORMAL),
        console: IrqMutex::new(console),
        console_freed: core::sync::atomic::AtomicBool::new(false),
        last_exception,
        unhandled_exception,
        ui: super::winsta::Connection::new(),
        // A PE image: the NT personality (an ELF loader would choose Linux).
        personality: Personality::Nt,
        wow64,
        guest,
        #[cfg(any(emulates_x64, feature = "web"))]
        x64emu: crate::nt::platform::x64_guest::Counters::new(),
    })?;
    prune();
    PROCESSES.lock().try_push(process.clone())?;

    // A WOW64 process: gala's wow64.dll, then the main thread, which starts
    // there and enters 32-bit code at the entry point (stdcall, the PEB32
    // as its argument above a null return address), through the 32-bit
    // ntdll's LdrInitializeThunk when there is one.
    if let (Some(state), Some(stack64)) = (process.wow64.as_ref(), stack64) {
        let entry = (base + u64::from(info.entry_rva)) as u32;
        let peb32 = state.peb32 as u32;
        let esp = (stack_top - 8) as u32;
        let mut frame = [0u8; 8];
        frame[4..].copy_from_slice(&peb32.to_le_bytes());
        let started = super::wow64::map_dll(&process)
            .and_then(|()| process.write(u64::from(esp), &frame).map_err(|_| NtStatus::NO_MEMORY))
            .and_then(|()| {
                let start = super::wow64::Start32 {
                    eip: entry,
                    esp,
                    gpr: [entry, 0, 0, peb32, 0, 0, 0],
                    stack: (stack_top as u32, stack_limit as u32, stack_bottom as u32),
                    stack64: stack64.0,
                };
                let start = super::wow64::through_ntdll32(&process, &start)?.unwrap_or(start);
                thread::create_wow64(&process, start, stack64, suspended).map(|t| (t, start.eip))
            });
        let (main, eip) = match started {
            Ok(t) => t,
            Err(status) => {
                PROCESSES.lock().retain(|p| !KArc::ptr_eq(p, &process));
                return Err(if status == NtStatus::INVALID_IMAGE_FORMAT {
                    LoadError::NoWow64
                } else {
                    LoadError::from(status)
                });
            }
        };
        announce_start(&process, u64::from(eip), command_line);
        return Ok((process, main));
    }

    // Main thread: starts at the entry point with the PEB as its argument,
    // as if called (`abi::call_regs`); with an ntdll, at its
    // LdrInitializeThunk with that as the context.
    let start =
        super::abi::call_regs(process.guest, base + u64::from(info.entry_rva), peb_addr, stack_top);
    let started = through_ntdll(&process, &start, stack_top).and_then(|regs| {
        thread::create(
            &process,
            regs,
            start.ip(),
            (stack_top, stack_limit, stack_bottom),
            suspended,
        )
        .map(|t| (t, regs))
    });
    let (main, regs) = match started {
        Ok(t) => t,
        Err(status) => {
            PROCESSES.lock().retain(|p| !KArc::ptr_eq(p, &process));
            return Err(LoadError::Start(status));
        }
    };
    announce_start(&process, regs.ip(), command_line);
    Ok((process, main))
}

/// The `process ... starting at` line and the `process start` event, with
/// the process's personality and its creator: the parent process and the
/// thread that created it (the caller's, when it has a parent; 0 for
/// processes the kernel starts).
pub fn announce_start(process: &Process, rip: u64, command_line: &str) {
    let (id, session, personality) = (process.id, process.session, process.personality);
    let (ppid, ptid) = match process.parent_id {
        0 => (0, 0),
        p => (p, crate::events::current_client()),
    };
    crate::events::note_process(id, command_line);
    set_command_line(process, command_line);
    // An emulated process's line says what runs its code: translated by
    // the x64 JIT or interpreted (`x64jit=`).
    #[cfg(emulates_x64)]
    let runs = platform::x64_guest::runs_code();
    #[cfg(not(emulates_x64))]
    let runs = "";
    let emulated = process.guest != super::abi::Guest::Native;
    let (machine, wow64, runs) = match (process.wow64.is_some(), emulated) {
        (true, true) => ("x86", ", 32-bit x86 (WOW64) ", runs),
        (true, false) => ("x86", ", 32-bit x86 (WOW64)", ""),
        (false, true) => (process.guest.name(), ", x64 ", runs),
        (false, false) => (process.guest.name(), "", ""),
    };
    // An elevated primary token (an administrator's full token: SYSTEM's,
    // or what ShellExecute's "runas" starts) is named on the line.
    let elevated = process.elevated();
    let container = process.container();
    let package = super::container::Name(container.as_ref().map(|(package, _)| package));
    let inside = match container {
        None => "",
        Some((_, false)) => ", in app container ",
        Some((_, true)) => ", in less privileged app container ",
    };
    info!(
        "process {} (pid {id}, session {session}): starting at {rip:#x}, personality \
         {personality}{wow64}{runs}{}{inside}{package}",
        process.name,
        if elevated { ", elevated token" } else { "" }
    );
    crate::events::emit(
        crate::events::Category::Process,
        "process start",
        format_args!(
            r#""pid":{id},"session":{session},"name":{},"personality":"{personality}","machine":"{machine}","ppid":{ppid},"ptid":{ptid},"elevated":{elevated},"package":"{package}","image_base":{},"entry":{rip},"cmdline":{}"#,
            crate::events::Str(process.name),
            process.image.0,
            crate::events::Str(command_line)
        ),
    );
}

/// A program's file name, kept without allocating (at most 64 bytes).
#[derive(Clone, Copy)]
pub struct CurrentName {
    bytes: [u8; 64],
    len: u8,
}

impl CurrentName {
    pub const EMPTY: CurrentName = CurrentName { bytes: [0; 64], len: 0 };

    /// The file name of `path` (after its last `/`), cut at 64 bytes on a
    /// character's boundary.
    pub fn of_path(path: &[u8]) -> CurrentName {
        let name = path.rsplit(|&b| b == b'/').next().unwrap_or(path);
        let s = core::str::from_utf8(name).unwrap_or("?");
        let mut n = s.len().min(64);
        while !s.is_char_boundary(n) {
            n -= 1;
        }
        let mut bytes = [0; 64];
        bytes[..n].copy_from_slice(&s.as_bytes()[..n]);
        CurrentName { bytes, len: n as u8 }
    }

    pub fn as_str(&self) -> &str {
        core::str::from_utf8(&self.bytes[..usize::from(self.len)]).unwrap_or("?")
    }
}

impl core::fmt::Display for CurrentName {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// What a process is called and the command line that goes with it.
/// An execve replaces both, and they are kept under the one lock and
/// read in one go (`Core::with_naming`): a process list that read them
/// one after the other could catch an execve between the two and show
/// the new program's name beside the command line of the image it
/// replaced.
pub struct Naming {
    /// Its program's file name since an execve replaced its first image;
    /// empty before that, when `name` is its name.
    pub current: CurrentName,
    /// Its command line (UTF-8; a Linux program's argv joined by
    /// spaces), for the task manager (`nt::tasks`); empty if there was
    /// no memory to keep it.
    pub command_line: Vec<u8>,
}

impl Naming {
    pub const EMPTY: Naming = Naming { current: CurrentName::EMPTY, command_line: Vec::new() };
}

impl Core {
    /// Its name now and its command line, both from the one read: what
    /// shows the two together (`nt::tasks`) must take them this way.
    pub fn with_naming<T>(&self, f: impl FnOnce(CurrentName, &[u8]) -> T) -> T {
        let naming = self.naming.lock();
        let current = if naming.current.len == 0 {
            CurrentName::of_path(self.name.as_bytes())
        } else {
            naming.current
        };
        f(current, &naming.command_line)
    }

    /// Its program's name now: the one an execve gave it, else its first
    /// image's (`name`). Logs and the process list show it.
    pub fn name_now(&self) -> CurrentName {
        self.with_naming(|current, _| current)
    }
}

/// `command_line`'s bytes, or nothing without the memory for them
/// (logged).
fn kept(process: &Process, command_line: &str) -> Option<Vec<u8>> {
    let mut copy = Vec::new();
    if copy.try_extend_from_slice(command_line.as_bytes()).is_err() {
        crate::warn!("process: pid {}: no memory to keep its command line", process.id);
        return None;
    }
    Some(copy)
}

/// Keeps `process`'s command line, its name unchanged (its first
/// image's: `announce_start`). Without the memory it stays as it was
/// (logged).
pub fn set_command_line(process: &Process, command_line: &str) {
    let Some(copy) = kept(process, command_line) else { return };
    process.naming.lock().command_line = copy;
}

/// Keeps what an execve made of `process`: the new program's file name
/// and the command line of that same image, set together so that no
/// reader sees one of them beside the other image's (`Naming`). Without
/// the memory for the command line it is left empty rather than left
/// behind, since the one it had belongs to the image this one replaced.
pub fn set_naming(process: &Process, current: CurrentName, command_line: &str) {
    let command_line = kept(process, command_line).unwrap_or_default();
    *process.naming.lock() = Naming { current, command_line };
}

impl Core {
    /// How long its threads have run, ended and live.
    pub fn cpu_times(&self) -> platform::CpuTimes {
        let threads = self.threads.lock();
        let mut ran = *self.threads_ran.lock();
        for t in threads.iter() {
            if let ObjectBody::Thread(t) = &t.body {
                ran = ran.plus(t.cpu_times());
            }
        }
        ran
    }

    /// How many live threads it has.
    pub fn thread_count(&self) -> usize {
        self.threads.lock().len()
    }
}

/// A process of another personality than NT (`lx::exec`): its address
/// space laid out by its loader, no PEB, no ntdll, no handles. Its
/// threads are created with `thread::create` (which gives a non-NT thread
/// no TEB).
pub struct Bare {
    pub name: &'static str,
    /// Its path (a Linux program's, as it was executed).
    pub path: &'static str,
    pub space: UserSpace,
    pub vad: Vad,
    /// The executable's span: (base, size).
    pub image: (u64, u64),
    pub personality: Personality,
    /// The process that created it (a Linux fork's parent, the NT
    /// program that started it: `lx::distro`); 0: none.
    pub parent_id: u64,
    /// The primary token it gets a copy of (its creator's, as
    /// CreateProcess gives); None: the boot user's.
    pub token: Option<ObjectRef>,
    /// Its console session (its creator's), if any.
    pub console: Option<KArc<super::conhost::Session>>,
}

/// Creates the process record for `bare` and lists it (no thread yet).
pub fn create_bare(bare: Bare) -> Result<KArc<Process>, LoadError> {
    let id = thread::next_id();
    let token =
        super::token::for_new_process(bare.token.as_ref()).map_err(|_| LoadError::OutOfMemory)?;
    let session = super::token::session_of(&token);
    let desk = super::session::ensure(session)?;
    let space = KArc::try_new(platform::SpaceLock::new(bare.space))?;
    let quota = super::quota::new_block(id, bare.name)?;
    let mut handles = HandleTable::default();
    handles.attach_quota(quota.clone());
    let last_exception = super::crashreport::note_slot()?;
    let unhandled_exception = super::crashreport::note_slot()?;
    let process = KArc::try_new(Process {
        core: Core {
            id,
            parent_id: bare.parent_id,
            name: bare.name,
            path: bare.path,
            package: super::pkgview::package_of(bare.path),
            space: IrqMutex::named("process.space", Some(space)),
            vad: IrqMutex::new(bare.vad),
            views: IrqMutex::new(Vec::new()),
            last_view: AtomicUsize::new(0),
            threads: IrqMutex::new(Vec::new()),
            threads_created: core::sync::atomic::AtomicU32::new(0),
            exit_status: IrqMutex::new(None),
            dispatcher: Dispatcher::new(0),
            create_time: platform::system_time(),
            exit_time: IrqMutex::named("process.exit_time", 0),
            oom_logged: core::sync::atomic::AtomicBool::new(false),
            commit: core::sync::atomic::AtomicU64::new(0),
            commit_peak: core::sync::atomic::AtomicU64::new(0),
            commit_ended: core::sync::atomic::AtomicBool::new(false),
            threads_ran: IrqMutex::named("process.threads_ran", platform::CpuTimes::default()),
            naming: IrqMutex::new(Naming::EMPTY),
            security: IrqMutex::new(initial_security(&token)),
            token: IrqMutex::new(token),
            session,
            desk,
        },
        handles: IrqMutex::new(handles),
        quota,
        image: bare.image,
        _layout: None,
        exception_dispatcher: core::sync::atomic::AtomicU64::new(0),
        apc_dispatcher: core::sync::atomic::AtomicU64::new(0),
        job: IrqMutex::new(None),
        ended_by_job: core::sync::atomic::AtomicBool::new(false),
        mitigation: super::mitigation::Policies::new(super::mitigation::NONE),
        hints: super::hints::Hints::new(super::hints::MEMORY_PRIORITY_NORMAL),
        priority_class: core::sync::atomic::AtomicU8::new(PRIORITY_CLASS_NORMAL),
        console: IrqMutex::new(bare.console),
        console_freed: core::sync::atomic::AtomicBool::new(false),
        last_exception,
        unhandled_exception,
        ui: super::winsta::Connection::new(),
        personality: bare.personality,
        wow64: None,
        guest: super::abi::Guest::Native,
        #[cfg(any(emulates_x64, feature = "web"))]
        x64emu: crate::nt::platform::x64_guest::Counters::new(),
    })?;
    prune();
    PROCESSES.lock().try_push(process.clone())?;
    Ok(process)
}

/// Takes a process created by `create_bare` off the list again (its
/// first thread could not be started).
pub fn forget_bare(process: &KArc<Process>) {
    PROCESSES.lock().retain(|p| !KArc::ptr_eq(p, process));
}

/// The initial registers: `start` itself, or, if there is a system ntdll,
/// its LdrInitializeThunk(&CONTEXT of `start`, ntdll base) with the
/// CONTEXT at the top of the stack (`abi::ldr_thunk_regs`). The ntdll view
/// is mapped here.
fn through_ntdll(
    process: &Process,
    start: &UserRegs,
    stack_top: u64,
) -> Result<UserRegs, NtStatus> {
    let Some(ntdll) = super::ntdll::get_for(process.guest) else { return Ok(*start) };
    let view = super::section::map_view(
        process,
        &ntdll.section,
        0,
        0,
        0,
        vad::PAGE_EXECUTE_WRITECOPY,
        false,
    )?;
    if let Some(rva) = ntdll.dispatcher_rva {
        process
            .exception_dispatcher
            .store(view.base + u64::from(rva), core::sync::atomic::Ordering::Relaxed);
    }
    if let Some(rva) = ntdll.apc_dispatcher_rva {
        process
            .apc_dispatcher
            .store(view.base + u64::from(rva), core::sync::atomic::Ordering::Relaxed);
    }
    let thunk = view.base + u64::from(ntdll.thunk_rva);
    super::abi::ldr_thunk_regs(process, start, stack_top, thunk, view.base)
}

/// Ends `process` with `status`: other threads are asked to terminate, and
/// the calling thread exits too if it belongs to the process.
pub fn terminate(process: &KArc<Process>, status: NtStatus, include_caller: bool) {
    // Whether this is the status the process ends with: the first one
    // set is, and the exception the crash report describes is that
    // thread's (`crashreport::promote`).
    let first = {
        let mut exit = process.exit_status.lock();
        let first = exit.is_none();
        exit.get_or_insert(status);
        first
    };
    let me = thread::current();
    let mine = me.as_ref().is_some_and(
        |m| matches!(&m.body, ObjectBody::Thread(t) if KArc::ptr_eq(&t.process, process)),
    );
    // The notes of the thread whose exception ends the process move into
    // the process now: by `finish` the threads have exited and none is
    // left to take them from.
    if let Some(me) = me.as_ref().filter(|_| first && mine) {
        super::crashreport::promote(process, me, status);
    }
    process.for_each_thread(|t| {
        if !me.as_ref().is_some_and(|m| KArc::ptr_eq(m, t)) {
            thread::request_termination(t, status);
        }
    });
    if include_caller && mine {
        // Exits on the way back to user mode.
        thread::exit_current_on_return(status);
    }
}

/// Ends the current thread's process (NtTerminateProcess(NtCurrentProcess()));
/// takes effect when the caller returns towards user mode.
pub fn terminate_current(status: NtStatus) {
    if let Some(p) = current() {
        terminate(&p, status, true);
    }
}

/// Called when the last thread of `process` has exited.
pub fn finish(process: &KArc<Process>, last_status: NtStatus) {
    let status = *process.exit_status.lock().get_or_insert(last_status);
    *process.exit_time.lock() = platform::system_time();
    // A line the program left open ends here, before the exit lines.
    crate::console::end_program_line(process.id);
    // Its control-handler thread takes no more Ctrl+C.
    if let Some(session) = process.console() {
        session.forget_taker(process.id);
    }
    // A console window `gala console attach` or AllocConsole made for it
    // closes once nothing else is in it (nt::conattach).
    super::conattach::process_ended(process);
    // A Linux process's last output lines and how it ended, before the
    // core's line (ROADMAP LX).
    if process.personality == Personality::Linux {
        crate::lx::process_ended(process, status);
    }
    // Ended by an exception: what Windows' error report would say.
    let note = **process.last_exception.lock();
    let unhandled = **process.unhandled_exception.lock();
    if let Some(note) = note.filter(|n| n.status == status).or(unhandled) {
        super::crashreport::report(process, &note, status);
    }
    // How long it lived (creation to exit, 100 ns units): what run-all.ps1
    // times a program by on Windows (`cargo xtask compare` sets them side
    // by side).
    let lived_ms = process.exit_time.lock().saturating_sub(process.create_time) / 10_000;
    // An x64 process on the aarch64 kernel: what the interpreter did for
    // it (instructions and their rate, system calls, exceptions,
    // unimplemented instructions, the software TLB's misses).
    #[cfg(emulates_x64)]
    if process.guest == super::abi::Guest::X64 {
        process.x64emu.report(format_args!("{} (pid {})", process.name_now(), process.id));
    }
    // On the web platform every process's code is interpreted (and
    // translated to WebAssembly where hot: the `x64wasm:` line).
    #[cfg(feature = "web")]
    if process.x64emu.retired() != 0 || process.x64emu.jit_retired() != 0 {
        process.x64emu.report(format_args!("{} (pid {})", process.name_now(), process.id));
    }
    info!(
        "process {} (pid {}) exited with status {:#010x} after {} ms",
        process.name_now(),
        process.id,
        status.0,
        lived_ms
    );
    crate::events::emit(
        crate::events::Category::Process,
        "process exit",
        format_args!(
            r#""pid":{},"session":{},"status":{},"personality":"{}","paged_peak":{},"nonpaged_peak":{},"handles_peak":{}"#,
            process.id,
            process.session,
            status.0,
            process.personality,
            process.quota.pool(super::quota::Pool::Paged).1,
            process.quota.pool(super::quota::Pool::NonPaged).1,
            process.quota.handles().1
        ),
    );
    super::desktop::process_ended(&process.desk.shell, process.id);
    process.desk.windows.process_ended(process.id as u32);
    super::clipboard::process_ended(process);
    // A desktop only it was on goes (nt::winsta).
    process.ui.process_ended();
    process.desk.hooks.process_ended(process.id as u32);
    super::conhost::process_ended(process.id);
    super::action::console_host_ended(process.id);
    super::keyed_mutex::process_ended(process.id);
    // A service it ran that had not stopped: stopped, its process aborted.
    super::scm_run::process_ended(process);
    super::charge::ended(process);
    // Close every handle (this breaks reference cycles through handles to
    // the process's own objects) and forget the process.
    let entries = process.handles.lock().close_all();
    drop(entries);
    // The address space goes before the object is signaled, so that a
    // waiter that wakes finds the process without one (as on Windows).
    release_space(process);
    // Its jobs' completion ports hear of it.
    super::job::left(process, status);
    // Signaled last, as on Windows: a waiter that wakes finds the
    // process's handles closed (its named objects gone, its files and pipe
    // ends closed). Signaled first, a parent on another CPU could open a
    // name only the child held, or see a file still open (smprace_test).
    wait::signal_dispatcher(&process.dispatcher, 1);
    crate::flight::record(crate::flight::Kind::ProcessExit, process.id, u64::from(status.0));
    // Stays in PROCESSES while referenced (OpenProcess by id); `prune`
    // forgets it after that.
}

/// Gives up an exited process's address space: its section views, the
/// VAD's reservations (whose peaks are read one last time first, so
/// VM_COUNTERS still answers PeakVirtualSize and PeakWorkingSetSize for
/// the process that was) and the reference to the space itself. Windows
/// tears the virtual address space down at the exit and keeps only the
/// object, so a handle held past it reaches no memory; gala kept the
/// whole space instead, and a handle to an exited process held its frames
/// for as long as the holder lived (Chromium's crashpad handler holds one
/// to every process it watches: 290 MiB of a browser that had exited).
///
/// The frames go when the last reference to the space goes, which is not
/// here: the exiting thread's scheduler record still holds one, and the
/// CPU is running on this space's page tables. `sched::reap` drops it
/// after the switch away, as it always has.
fn release_space(process: &KArc<Process>) {
    // Out of the locks first, freed after they are released.
    let views = core::mem::take(&mut *process.views.lock());
    let ((reserved, committed), _) = {
        let mut vad = process.vad.lock();
        let sizes = vad.sizes();
        vad.clear();
        sizes
    };
    let space = process.space.lock().take();
    crate::events::emit(
        crate::events::Category::Process,
        "address space released",
        format_args!(
            r#""pid":{},"reserved":{},"committed":{},"views":{}"#,
            process.id,
            reserved,
            committed,
            views.len()
        ),
    );
    drop(views);
    drop(space);
}

/// An x87 exception's status (#MF), from the status word `fsw` and the
/// control word `fcw`: the first unmasked exception pending in the SDM's
/// order of priority (Vol. 1 8.7: invalid operation, a stack fault among
/// them, then denormal operand, divide by zero, overflow, underflow,
/// inexact result).
fn x87_status(fsw: u16, fcw: u16) -> NtStatus {
    let pending = fsw & !fcw & 0x3f;
    if pending & 0x01 != 0 {
        if fsw & 0x40 != 0 {
            NtStatus::FLOAT_STACK_CHECK
        } else {
            NtStatus::FLOAT_INVALID_OPERATION
        }
    } else if pending & 0x02 != 0 {
        NtStatus::FLOAT_DENORMAL_OPERAND
    } else if pending & 0x04 != 0 {
        NtStatus::FLOAT_DIVIDE_BY_ZERO
    } else if pending & 0x08 != 0 {
        NtStatus::FLOAT_OVERFLOW
    } else if pending & 0x10 != 0 {
        NtStatus::FLOAT_UNDERFLOW
    } else {
        NtStatus::FLOAT_INEXACT_RESULT
    }
}

/// What the floating-point exceptions are told from, in an x87/SSE
/// state's FXSAVE image: x87's control and status words and MXCSR.
#[derive(Clone, Copy, Debug, Default)]
pub(in crate::nt) struct FloatState {
    pub fcw: u16,
    pub fsw: u16,
    pub mxcsr: u32,
}

impl FloatState {
    pub fn from_fxsave(fx: &[u8]) -> Self {
        let u16_at = |at: usize| fx.get(at..at + 2).map_or(0, |b| u16::from_le_bytes([b[0], b[1]]));
        let mxcsr = fx.get(24..28).map_or(0, |b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]));
        Self { fcw: u16_at(0), fsw: u16_at(2), mxcsr }
    }
}

/// An SSE/AVX exception's status (#XM), from MXCSR: in 64-bit code the
/// STATUS_FLOAT_* of the first unmasked exception flagged, in x87's order
/// of priority (`x87_status`; SDM Vol. 1 4.9.2); in 32-bit code (WOW64)
/// STATUS_FLOAT_MULTIPLE_TRAPS for the exceptions found before computing
/// (invalid operation, denormal operand, divide by zero) and
/// STATUS_FLOAT_MULTIPLE_FAULTS for those of the result (overflow,
/// underflow, inexact), which is what Windows reports there (Wine's
/// test_simd_exceptions, run on Windows; the denormal operand is placed
/// by the SDM's pre-computation class, unmeasured).
fn simd_status(mxcsr: u32, compat: bool) -> NtStatus {
    let pending = (mxcsr & !(mxcsr >> 7) & 0x3f) as u16;
    if compat {
        return if pending & 0x07 != 0 || pending == 0 {
            NtStatus::FLOAT_MULTIPLE_TRAPS
        } else {
            NtStatus::FLOAT_MULTIPLE_FAULTS
        };
    }
    // x87's control word masks in the same bits as the flags; the stack
    // fault bit (SF) is no MXCSR flag.
    x87_status(pending, !pending & 0x3f)
}

/// User-mode CPU exceptions: resolved (demand paging, guard pages, COW),
/// delivered to the process's exception dispatcher, or fatal. The
/// platform's, and on the aarch64 kernel an x64 thread's from the
/// interpreter (`abi::UserTrap`).
fn on_user_exception<T: super::abi::UserTrap>(frame: &mut T, cr2: Option<u64>) {
    platform::enter_kernel();
    user_exception(frame, cr2);
    platform::leave_kernel();
}

fn user_exception<T: super::abi::UserTrap>(frame: &mut T, cr2: Option<u64>) {
    let vector = frame.vector();
    let process = current();
    let pid = process.as_ref().map_or(0, |p| p.id);
    if crate::events::enabled(crate::events::Category::Fault) {
        crate::events::emit(
            crate::events::Category::Fault,
            "fault",
            format_args!(
                r#""pid":{pid},"vector":{vector},"rip":{},"cr2":{},"error":{}"#,
                frame.ip(),
                cr2.unwrap_or(0),
                frame.error_code()
            ),
        );
    }
    if super::syscalls::tracing() {
        info!(
            "trace: pid {pid} fault: vector {vector} at rip {:#x} (cr2 {:#x}, error {:#x})",
            frame.ip(),
            cr2.unwrap_or(0),
            frame.error_code()
        );
    }
    if let (Some(access), Some(addr), Some(process)) = (frame.page_fault_access(), cr2, &process) {
        let kind = match access {
            platform::FaultAccess::Execute => AccessKind::Execute,
            platform::FaultAccess::Write => AccessKind::Write,
            platform::FaultAccess::Read => AccessKind::Read,
        };
        // `imports=`: an instruction fetch at a trap address is the
        // first call through an import slot, which the kernel answers by
        // putting the export's address in the slot and sending the call
        // on; any other access there is the program using the import's
        // value as a pointer, answered by disarming the slot and
        // repairing the register (nt::traceimports). Before the fault is
        // resolved, because the trap page is reserved on purpose:
        // resolving it could only deny it.
        if frame.trace_imports(process, addr, kind == AccessKind::Execute) {
            return;
        }
        match vm::resolve_fault(process, addr, kind) {
            vm::Fault::Resolved => return, // retry the instruction
            vm::Fault::Raise(status) => {
                if !frame.deliver(process, status, cr2) {
                    frame.keep_note(process, status, cr2);
                    warn!(
                        "user exception: {:#x} at {} {:#x} (cr2 {addr:#x})",
                        status.0,
                        frame.ip_name(),
                        frame.ip()
                    );
                    terminate_current(status);
                }
                return;
            }
            vm::Fault::Denied | vm::Fault::OutOfMemory | vm::Fault::PagedOut => {}
        }
    }
    let status = match frame.kind() {
        TrapKind::DivideError => NtStatus::INTEGER_DIVIDE_BY_ZERO,
        TrapKind::Breakpoint => NtStatus::BREAKPOINT,
        TrapKind::SingleStep => {
            // The processor wrote which watchpoint matched into DR6 and
            // only software clears it: keep it on the thread, where the
            // CONTEXT its handler reads it from.
            platform::note_debug_status();
            // A watchpoint the kernel armed answers itself: it records
            // who wrote the address and the thread resumes at the
            // instruction after the write, so a program that never asked
            // to be watched is never told that it was (`nt::watch`).
            if let Some(process) = &process
                && super::watch::took(process, frame)
            {
                return;
            }
            NtStatus::SINGLE_STEP
        }
        TrapKind::InvalidOpcode => NtStatus::ILLEGAL_INSTRUCTION,
        TrapKind::Protection => NtStatus::PRIVILEGED_INSTRUCTION,
        TrapKind::Assertion => NtStatus::ASSERTION_FAILURE,
        TrapKind::FastFail => {
            // No handler runs (`__fastfail`'s contract): the process ends
            // with STATUS_STACK_BUFFER_OVERRUN, its crash report naming
            // where and the log the code.
            let status = NtStatus::STACK_BUFFER_OVERRUN;
            if let Some(process) = &process {
                frame.keep_note(process, status, None);
            }
            warn!(
                "user exception: fast fail (code {}) at {} {:#x}: the process ends, no handler runs",
                frame.fast_fail_code(),
                frame.ip_name(),
                frame.ip()
            );
            terminate_current(status);
            return;
        }
        TrapKind::X87FloatingPoint => {
            // The interrupted thread's x87 state, which the trap changed
            // none of: the processor's, the signal frame's in gala-um, the
            // interpreter's on the aarch64 kernel and the web platform.
            let fp = frame.float_state();
            x87_status(fp.fsw, fp.fcw)
        }
        TrapKind::SimdFloatingPoint => {
            // MXCSR holds the flags the faulting instruction raised (the
            // interpreter's and the JIT's too, which set them first).
            simd_status(frame.float_state().mxcsr, frame.compat())
        }
        TrapKind::PageFault | TrapKind::Other => NtStatus::ACCESS_VIOLATION,
    };
    if let Some(process) = &process {
        if frame.deliver(process, status, cr2) {
            return;
        }
        frame.keep_note(process, status, cr2);
    }
    warn!(
        "user exception: {} at {} {:#x} (cr2 {:#x}, error {:#x})",
        frame.exception_name(),
        frame.ip_name(),
        frame.ip(),
        cr2.unwrap_or(0),
        frame.error_code()
    );
    // Takes effect on the way back to user mode (the user-return hook).
    terminate_current(status)
}

pub fn init() {
    platform::set_user_exception_handler(on_user_exception::<TrapFrame>);
    // An x64 thread's exceptions and its interpreter's work, on the
    // aarch64 kernel (`platform::x64`).
    #[cfg(emulates_x64)]
    {
        platform::x64::set_exception_handler(
            on_user_exception::<crate::nt::platform::x64_guest::TrapFrame>,
        );
        platform::x64::set_account(account_x64);
    }
    thread::init();
}

/// Adds the interpreter's work to the current process's counters (its
/// `x64emu:` line, `finish`).
#[cfg(emulates_x64)]
fn account_x64(work: &crate::nt::platform::x64_guest::Work) {
    if let Some(process) = current() {
        process.x64emu.add(work);
    }
}

/// Opens the executable at Win32 path `path` (`C:\...`) for reading.
pub(crate) fn open_program(path: &str) -> Result<ObjectRef, NtStatus> {
    use super::file;
    let rest = path.strip_prefix("C:").or_else(|| path.strip_prefix("c:"));
    let rest = rest.ok_or(NtStatus::OBJECT_PATH_SYNTAX_BAD)?;
    let mut name: Vec<u16> = Vec::new();
    for c in rest.encode_utf16() {
        name.try_push(c).map_err(|_| NtStatus::NO_MEMORY)?;
    }
    let path = file::FilePath { start: crate::fs::ramfs::ROOT, name, linux: None };
    let opened = file::create(
        &path,
        file::FILE_READ_DATA,
        file::FILE_SHARE_READ,
        file::FILE_OPEN,
        file::FILE_NON_DIRECTORY_FILE,
    )?;
    Ok(opened.object)
}

/// A process a kernel handover carried over (`handover::programs`): its
/// address space rebuilt from the record, no threads yet.
pub struct Adopted {
    pub id: u64,
    pub parent_id: u64,
    pub name: &'static str,
    pub path: &'static str,
    pub space: UserSpace,
    pub vad: Vad,
    pub views: Vec<super::section::View>,
    pub image: (u64, u64),
    /// Its executable's layout (None: a Linux process, whose image pages
    /// are its own, ARCHITECTURE "Linux programs across a handover").
    pub layout: Option<KArc<super::section::ImageLayout>>,
    pub personality: Personality,
    pub exception_dispatcher: u64,
    pub apc_dispatcher: u64,
    pub create_time: u64,
    pub threads_created: u32,
    pub priority_class: u8,
    /// Its primary token (None: an older record without one: the boot
    /// user's, made again).
    pub token: Option<ObjectRef>,
    /// Its session (None: an older record without one: its token's).
    pub session: Option<u32>,
}

/// Rebuilds a process from a kernel handover's record, its commit charged
/// again.
pub fn adopt(a: Adopted) -> Result<KArc<Process>, NtStatus> {
    use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64};
    let token = match a.token {
        Some(t) => t,
        None => super::token::for_new_process(None).map_err(|_| NtStatus::NO_MEMORY)?,
    };
    let session = a.session.unwrap_or_else(|| super::token::session_of(&token));
    let desk = super::session::ensure(session)?;
    let space =
        KArc::try_new(platform::SpaceLock::new(a.space)).map_err(|_| NtStatus::NO_MEMORY)?;
    let commit = a.vad.private_commit();
    let quota = super::quota::new_block(a.id, a.name).map_err(|_| NtStatus::NO_MEMORY)?;
    let mut handles = HandleTable::default();
    handles.attach_quota(quota.clone());
    let guest = a
        .layout
        .as_ref()
        .map_or(super::abi::Guest::Native, |l| super::abi::Guest::of_machine(l.info.machine));
    let last_exception = super::crashreport::note_slot().map_err(|_| NtStatus::NO_MEMORY)?;
    let unhandled_exception = super::crashreport::note_slot().map_err(|_| NtStatus::NO_MEMORY)?;
    let process = KArc::try_new(Process {
        core: Core {
            id: a.id,
            parent_id: a.parent_id,
            name: a.name,
            path: a.path,
            package: super::pkgview::package_of(a.path),
            space: IrqMutex::named("process.space", Some(space)),
            vad: IrqMutex::new(a.vad),
            views: IrqMutex::new(a.views),
            last_view: AtomicUsize::new(0),
            threads: IrqMutex::new(Vec::new()),
            threads_created: AtomicU32::new(a.threads_created),
            exit_status: IrqMutex::new(None),
            dispatcher: Dispatcher::new(0),
            create_time: a.create_time,
            exit_time: IrqMutex::named("process.exit_time", 0),
            oom_logged: AtomicBool::new(false),
            commit: AtomicU64::new(0),
            commit_peak: AtomicU64::new(0),
            commit_ended: AtomicBool::new(false),
            threads_ran: IrqMutex::named("process.threads_ran", platform::CpuTimes::default()),
            naming: IrqMutex::new(Naming::EMPTY),
            security: IrqMutex::new(initial_security(&token)),
            token: IrqMutex::new(token),
            session,
            desk,
        },
        handles: IrqMutex::new(handles),
        quota,
        image: a.image,
        _layout: a.layout,
        exception_dispatcher: AtomicU64::new(a.exception_dispatcher),
        apc_dispatcher: AtomicU64::new(a.apc_dispatcher),
        job: IrqMutex::new(None),
        ended_by_job: core::sync::atomic::AtomicBool::new(false),
        // The record's POLICIES, when there are any, are read after it.
        mitigation: super::mitigation::Policies::new(super::mitigation::NONE),
        hints: super::hints::Hints::new(super::hints::MEMORY_PRIORITY_NORMAL),
        priority_class: AtomicU8::new(a.priority_class),
        console: IrqMutex::new(None),
        console_freed: core::sync::atomic::AtomicBool::new(false),
        last_exception,
        unhandled_exception,
        ui: super::winsta::Connection::new(),
        // PROCESSES' own (version 4; NT from an older record).
        personality: a.personality,
        wow64: None,
        guest,
        #[cfg(any(emulates_x64, feature = "web"))]
        x64emu: crate::nt::platform::x64_guest::Counters::new(),
    })
    .map_err(|_| NtStatus::NO_MEMORY)?;
    {
        let _vad = process.vad.lock();
        super::charge::sync(&process, commit);
    }
    PROCESSES.lock().try_push(process.clone()).map_err(|_| NtStatus::NO_MEMORY)?;
    thread::continue_ids_from(a.id + 4);
    Ok(process)
}

/// Forgets a process `adopt` made whose threads could not be rebuilt.
pub fn forget_adopted(process: &KArc<Process>) {
    process.exit_status.lock().get_or_insert(NtStatus::UNSUCCESSFUL);
    finish(process, NtStatus::UNSUCCESSFUL);
}

/// Whether the program at Win32 path `path` exists (the start menu).
pub fn program_exists(path: &str) -> bool {
    open_program(path).is_ok()
}

/// Whether the program at Win32 path `path` is a console program
/// (IMAGE_SUBSYSTEM_WINDOWS_CUI): started from the start menu, it gets a
/// console window, as one started from Explorer does.
pub fn is_console_program(path: &str) -> Result<bool, NtStatus> {
    let object = open_program(path)?;
    let ObjectBody::File(f) = &object.body else { return Err(NtStatus::OBJECT_TYPE_MISMATCH) };
    Ok(super::section::image_layout(f.node)?.info.subsystem
        == super::pe::IMAGE_SUBSYSTEM_WINDOWS_CUI)
}

/// `text` with each `%NAME%` of the initial environment (ENVIRONMENT,
/// names compared case-insensitively, as ExpandEnvironmentStrings does)
/// replaced by its value, in `buf`; a `%` that starts no known name stays.
/// None when it does not fit.
pub fn expand_environment<'b>(text: &str, buf: &'b mut [u8]) -> Option<&'b str> {
    let mut n = 0;
    let mut put = |buf: &mut [u8], part: &str| -> Option<()> {
        buf.get_mut(n..n + part.len())?.copy_from_slice(part.as_bytes());
        n += part.len();
        Some(())
    };
    let mut rest = text;
    while let Some(at) = rest.find('%') {
        put(buf, &rest[..at])?;
        let after = &rest[at + 1..];
        let value = after.find('%').and_then(|end| {
            let name = &after[..end];
            ENVIRONMENT.iter().find_map(|v| {
                let (k, value) = v.split_once('=')?;
                (!name.is_empty() && k.eq_ignore_ascii_case(name)).then_some((value, end))
            })
        });
        match value {
            Some((value, end)) => {
                put(buf, value)?;
                rest = &after[end + 1..];
            }
            None => {
                put(buf, "%")?;
                rest = after;
            }
        }
    }
    put(buf, rest)?;
    core::str::from_utf8(&buf[..n]).ok()
}

/// Starts the program at Win32 path `path` with arguments `args` (after
/// the quoted path on its command line) in `directory` (a Win32 path
/// with a trailing backslash, a start menu shortcut's "Start in"; None:
/// the program's own directory), with new console handles, under
/// primary token `token` (None: the boot user's, shasha's start menu;
/// GalaDesktopAction's Start passes a copy of the caller's, as
/// CreateProcess would), in console session `console` (a console
/// window's, `nt::action::start_from_menu`; None: none); its process id.
pub fn launch(
    path: &'static str,
    args: &str,
    directory: Option<&str>,
    token: Option<ObjectRef>,
    console: Option<KArc<super::conhost::Session>>,
) -> Result<u64, NtStatus> {
    launch_process(path, args, directory, token, console).map(|p| p.id)
}

/// `launch`, with the process itself: one that may end at once is still
/// there to give a handle to (`nt::elevate`'s answer to GalaElevate).
pub fn launch_process(
    path: &'static str,
    args: &str,
    directory: Option<&str>,
    token: Option<ObjectRef>,
    console: Option<KArc<super::conhost::Session>>,
) -> Result<KArc<Process>, NtStatus> {
    spawn_program(path, args, directory, token, console, false).map(|(p, _)| p)
}

/// Whether Win32 path `path` names a directory that can be a process's
/// current directory (a start menu shortcut's "Start in").
pub fn directory_exists(path: &str) -> bool {
    open_directory(path).is_some()
}

/// `launch`, its main thread waiting for `thread::resume`: the caller
/// knows the process before it runs (the shell hands the network flyout's
/// password to the `gala wifi connect` it starts, and to no other). The
/// process and that thread.
pub fn launch_suspended(
    path: &'static str,
    args: &str,
    token: Option<ObjectRef>,
) -> Result<(KArc<Process>, ObjectRef), NtStatus> {
    spawn_program(path, args, None, token, None, true)
}

fn spawn_program(
    path: &'static str,
    args: &str,
    directory: Option<&str>,
    token: Option<ObjectRef>,
    console: Option<KArc<super::conhost::Session>>,
    suspended: bool,
) -> Result<(KArc<Process>, ObjectRef), NtStatus> {
    let object = open_program(path)?;
    let ObjectBody::File(f) = &object.body else { return Err(NtStatus::OBJECT_TYPE_MISMATCH) };
    let layout = super::section::image_layout(f.node)?;
    let file_name = path.rsplit('\\').next().unwrap_or(path);
    let directory = directory.unwrap_or(&path[..path.len() - file_name.len()]);
    let name = intern(file_name).map_err(|_| NtStatus::NO_MEMORY)?;
    let mut command_line: Vec<u8> = Vec::new();
    for b in [b"\"", path.as_bytes(), b"\""] {
        command_line.try_extend_from_slice(b).map_err(|_| NtStatus::NO_MEMORY)?;
    }
    if !args.is_empty() {
        for b in [b" ", args.as_bytes()] {
            command_line.try_extend_from_slice(b).map_err(|_| NtStatus::NO_MEMORY)?;
        }
    }
    // What the shell starts is on the shell's desktop (the session's
    // WinSta0\Default), as Explorer's children are: a SYSTEM or service
    // token's logon station is a desktop nothing shows, where its windows
    // could not be made. Made suspended, so that this is set before it
    // runs.
    let mut spec = Vec::new();
    for c in "WinSta0\\Default".encode_utf16() {
        spec.try_push(c).map_err(|_| NtStatus::NO_MEMORY)?;
    }
    let (process, thread) = spawn(Spawn {
        name,
        path,
        image: layout,
        command_line: core::str::from_utf8(&command_line).unwrap_or(path),
        current_directory: directory,
        environment: None,
        handles: None,
        suspended: true,
        runtime_data: &[],
        dll_path: "",
        parent_id: 0,
        token,
        console,
        mitigation: super::mitigation::NONE,
    })
    .map_err(|e| {
        // The status folds most causes into NO_MEMORY: the log keeps which.
        crate::warn!("process: launching {path} failed: {e:?}");
        match e {
            LoadError::Pe(_) => NtStatus::INVALID_IMAGE_FORMAT,
            _ => NtStatus::NO_MEMORY,
        }
    })?;
    process.ui.request(super::winsta::Origin::Shell, spec, None);
    if !suspended {
        super::thread::resume(&thread);
    }
    Ok((process, thread))
}

/// Creates a service's process (nt::scm_run): the executable at Win32
/// path `path` with `command_line` as given (the service's ImagePath),
/// in `current_directory` (with a trailing backslash), under primary
/// token `token`, with new standard handles (they write to the kernel
/// log) and no console session. Its main thread waits for a resume, so
/// the SCM knows the process before it runs; the process and that
/// thread.
pub fn launch_service(
    path: &str,
    command_line: &str,
    current_directory: &str,
    token: ObjectRef,
) -> Result<(KArc<Process>, ObjectRef), NtStatus> {
    let object = open_program(path)?;
    let ObjectBody::File(f) = &object.body else { return Err(NtStatus::OBJECT_TYPE_MISMATCH) };
    let layout = super::section::image_layout(f.node)?;
    let file_name = path.rsplit('\\').next().unwrap_or(path);
    let name = intern(file_name).map_err(|_| NtStatus::NO_MEMORY)?;
    let path = intern(path).map_err(|_| NtStatus::NO_MEMORY)?;
    // SYSTEM's environment (SERVICE_ENVIRONMENT), and no standard handles:
    // all three are NULL in a service (measured on 26200, issue #65).
    let mut cpus = [0u8; 24];
    let cpus = number_variable(&mut cpus, "NUMBER_OF_PROCESSORS=", platform::online_count());
    let mut base = [""; ENVIRONMENT.len()];
    for (slot, var) in base.iter_mut().zip(ENVIRONMENT) {
        *slot = if *var == "NUMBER_OF_PROCESSORS=" { cpus } else { var };
    }
    let mut vars = [""; ENVIRONMENT.len() + SERVICE_ENVIRONMENT.len()];
    let n = environment_with(&base, SERVICE_ENVIRONMENT, &mut vars);
    spawn(Spawn {
        name,
        path,
        image: layout,
        command_line,
        current_directory,
        environment: Some(&vars[..n]),
        handles: Some((HandleTable::default(), [0; 3])),
        suspended: true,
        runtime_data: &[],
        dll_path: "",
        parent_id: 0,
        token: Some(token),
        console: None,
        mitigation: super::mitigation::NONE,
    })
    .map_err(|e| match e {
        LoadError::Pe(_) | LoadError::NoWow64 => NtStatus::INVALID_IMAGE_FORMAT,
        _ => NtStatus::NO_MEMORY,
    })
}

#[cfg(test)]
mod tests {
    use super::{
        NtStatus, environment_with, expand_environment, number_variable, simd_status, x87_status,
    };

    /// #XM's status: the specific one in 64-bit code (Windows' answers
    /// for divide by zero, invalid operation and overflow), the two
    /// multiple ones in 32-bit code.
    #[test]
    fn simd_exceptions_have_their_float_status() {
        // The default MXCSR (0x1f80) with ZE unmasked and flagged.
        assert_eq!(simd_status(0x1d84, false), NtStatus::FLOAT_DIVIDE_BY_ZERO);
        // IE unmasked; PE flagged too but masked.
        assert_eq!(simd_status(0x1f21, false), NtStatus::FLOAT_INVALID_OPERATION);
        // OE and PE flagged, OE unmasked.
        assert_eq!(simd_status(0x1ba8, false), NtStatus::FLOAT_OVERFLOW);
        assert_eq!(simd_status(0x1d84, true), NtStatus::FLOAT_MULTIPLE_TRAPS);
        assert_eq!(simd_status(0x1f21, true), NtStatus::FLOAT_MULTIPLE_TRAPS);
        assert_eq!(simd_status(0x1ba8, true), NtStatus::FLOAT_MULTIPLE_FAULTS);
        // Every exception unmasked, underflow and inexact flagged.
        assert_eq!(simd_status(0x0030, false), NtStatus::FLOAT_UNDERFLOW);
    }

    /// #MF's status: the unmasked exception pending, the first in the
    /// SDM's priority; a stack fault is the invalid operation with SF.
    #[test]
    fn x87_exceptions_have_their_float_status() {
        // ZE pending, unmasked (the default control word less ZE's mask).
        assert_eq!(x87_status(0x8084, 0x037b), NtStatus::FLOAT_DIVIDE_BY_ZERO);
        assert_eq!(x87_status(0x80c1, 0x037e), NtStatus::FLOAT_STACK_CHECK);
        assert_eq!(x87_status(0x8081, 0x037e), NtStatus::FLOAT_INVALID_OPERATION);
        // PE and OE pending, both unmasked: overflow first.
        assert_eq!(x87_status(0x80a8, 0x0350), NtStatus::FLOAT_OVERFLOW);
        // A masked exception pending with an unmasked one.
        assert_eq!(x87_status(0x80b0, 0x036f), NtStatus::FLOAT_UNDERFLOW);
        assert_eq!(x87_status(0x80a2, 0x035d), NtStatus::FLOAT_DENORMAL_OPERAND);
        assert_eq!(x87_status(0x80a0, 0x035f), NtStatus::FLOAT_INEXACT_RESULT);
    }

    #[test]
    fn environment_variables_expand_as_the_boot_users() {
        let mut buf = [0u8; 96];
        assert_eq!(
            expand_environment("%LocalAppData%\\Programs\\x.exe", &mut buf),
            Some("C:\\Users\\gala\\AppData\\Local\\Programs\\x.exe")
        );
        let mut buf = [0u8; 96];
        assert_eq!(
            expand_environment("%SystemRoot%\\System32\\cmd.exe", &mut buf),
            Some("C:\\Windows\\System32\\cmd.exe")
        );
        // Unknown names and lone percent signs stay.
        let mut buf = [0u8; 96];
        assert_eq!(expand_environment("100% %NoSuch% %%", &mut buf), Some("100% %NoSuch% %%"));
        let mut buf = [0u8; 8];
        assert_eq!(expand_environment("%ProgramFiles%", &mut buf), None);
    }

    #[test]
    fn a_service_environment_replaces_and_adds_in_name_order() {
        let base = ["APPDATA=a", "OS=Windows_NT", "Path=p", "USERNAME=gala"];
        let mut out = [""; 6];
        let n = environment_with(&base, &["PATHEXT=.COM", "USERNAME=GALA$"], &mut out);
        assert_eq!(
            &out[..n],
            ["APPDATA=a", "OS=Windows_NT", "Path=p", "PATHEXT=.COM", "USERNAME=GALA$"]
        );
    }

    #[test]
    fn number_variables() {
        let mut buf = [0u8; 24];
        assert_eq!(number_variable(&mut buf, "NUMBER_OF_PROCESSORS=", 2), "NUMBER_OF_PROCESSORS=2");
        let mut buf = [0u8; 24];
        assert_eq!(number_variable(&mut buf, "N=", 0), "N=0");
        let mut buf = [0u8; 24];
        assert_eq!(number_variable(&mut buf, "N=", 4_000_000_000), "N=4000000000");
    }
}
