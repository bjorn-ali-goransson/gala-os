//! A Linux process's own state beside its core process (`nt::Process`
//! until ROADMAP LX seam 3 splits the core from NT): the program break,
//! the file-descriptor table, pipes (with their wait queues), signals
//! (`lx::signal`), its threads (`LxThread`: clear-tid addresses; the
//! first thread's Linux tid is the pid), its parent and children (fork,
//! wait4), and the line buffers that carry stdout and stderr to the log.
//!
//! Kept in a table keyed by pid (`get`), added by `exec` or `fork` and
//! dropped when the process ends (`ended`, from `nt::process::finish`):
//! its fds close first (pipe ends counted down), then its parent learns
//! of the end (a zombie for wait4, SIGCHLD, its waiters woken), so a
//! parent woken by the end reads EOF from a pipe only the child held.
//!
//! Output: what a Linux program writes to fd 1 or 2 (while they are the
//! console) is logged a line at a time as `lx: pid <pid> stdout: <line>`
//! (or `stderr`), and the end as `lx: pid <pid> -- exit status <n>` (or
//! `-- killed by signal <n>`): the transcript format of `cargo xtask
//! lx-expect`, which the boot scenarios compare with each test's
//! expected.txt.

use alloc::collections::VecDeque;
use alloc::vec::Vec;
use core::fmt;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use lx_abi::signal::{SA_NOCLDWAIT, SIG_IGN, SIGCHLD, Siginfo};

use super::file::OpenFile;
use super::signal::{self, Signals, Target};
use super::wait::WaitQueue;
use crate::fs::ramfs::NodeId;
use crate::mm::heap::{AllocError, KArc, TryVec};
use crate::nt::platform::{self, ThreadId};
use crate::nt::status::NtStatus;
use crate::sync::IrqMutex;

/// A pipe's capacity (F_GETPIPE_SZ; Linux's default, write_exit_test).
pub const PIPE_CAPACITY: usize = 65536;
/// The most file descriptors a process may have open (RLIMIT_NOFILE's
/// usual soft limit).
pub const MAX_FDS: usize = 1024;
/// A line longer than this is logged in pieces.
const MAX_LINE: usize = 4096;

/// The console stream an fd refers to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stream {
    Stdin,
    Stdout,
    Stderr,
    /// The output of a program the kernel runs for itself (Xwayland and
    /// what it starts: `wayland::xwayland`), logged as `lx: pid N
    /// service: <line>`, apart from a test program's transcript.
    Service,
}

impl Stream {
    fn name(self) -> &'static str {
        match self {
            Stream::Stdin => "stdin",
            Stream::Stdout => "stdout",
            Stream::Stderr => "stderr",
            Stream::Service => "service",
        }
    }
}

/// A page of a pipe's ring (Linux keeps a pipe's bytes in whole pages).
pub const PIPE_PAGE: usize = 4096;
/// The largest pipe an unprivileged process may ask for (the default
/// /proc/sys/fs/pipe-max-size).
pub const PIPE_MAX: usize = 1 << 20;

/// The bytes in a pipe and its open ends.
pub struct PipeState {
    pub data: VecDeque<u8>,
    pub readers: u32,
    pub writers: u32,
    /// Its size in bytes, whole pages (F_GETPIPE_SZ, F_SETPIPE_SZ).
    pub capacity: usize,
    /// How far into its first page the bytes start (read from it already):
    /// that page is not free again until it is read through.
    pub head: usize,
    /// Threads blocked on either end (reads, writes, poll, epoll): woken
    /// by every change (`changed_for_readers`, `changed_for_writers`).
    pub waiters: WaitQueue,
    /// Counts the changes a reader waits for (bytes written, the last
    /// writer gone) and those a writer waits for (bytes read, the last
    /// reader gone): epoll's EPOLLET reports a ready end when its count
    /// moved since the last report.
    pub read_events: u64,
    pub write_events: u64,
    /// A reader is copying bytes it found at the front out to its
    /// program (`begin_read` .. `end_read`): the copy is made without the
    /// lock (a page of the program's may have to be read from disk), and
    /// the bytes leave the pipe only once it succeeded (EFAULT leaves
    /// them there: brk_test). Readers take turns, so no two copy the same
    /// bytes (pipe(7): each byte reaches one reader; jobserver_test).
    pub reading: bool,
}

/// What a reader found when it came for bytes (`PipeState::begin_read`).
pub enum ReadStart {
    /// Another reader is copying bytes out: wait for its `end_read`.
    Busy,
    /// No bytes (an end of file if no writer is left).
    Empty,
    /// Up to the count asked for, copied from the front; the reader holds
    /// the turn until `end_read`.
    Bytes(Vec<u8>),
}

impl PipeState {
    /// Bytes a write may add: the whole pages free, plus what is left of
    /// the last page in use (writes fill it before taking a new one).
    pub fn free(&self) -> usize {
        self.capacity.saturating_sub(self.head + self.data.len())
    }

    /// Whether a whole page is free (poll's POLLOUT: poll_test on Linux,
    /// a full pipe is writable again once a page of it was read).
    pub fn page_free(&self) -> bool {
        (self.head + self.data.len()).div_ceil(PIPE_PAGE) * PIPE_PAGE < self.capacity
    }

    /// A read of up to `count` bytes starts: a copy of the bytes at the
    /// front, and the turn (`reading`) until `end_read`.
    pub fn begin_read(&mut self, count: usize) -> Result<ReadStart, AllocError> {
        if self.reading {
            return Ok(ReadStart::Busy);
        }
        let n = self.data.len().min(count);
        if n == 0 {
            return Ok(ReadStart::Empty);
        }
        let mut data = Vec::new();
        data.try_reserve_exact(n).map_err(|_| AllocError)?;
        data.extend(self.data.iter().take(n));
        self.reading = true;
        Ok(ReadStart::Bytes(data))
    }

    /// The read `begin_read` started ends: its `n` bytes leave the pipe if
    /// they reached the program (`copied`), else they stay at the front
    /// for the next read. Either way the turn passes on.
    pub fn end_read(&mut self, n: usize, copied: bool) {
        self.reading = false;
        if copied {
            self.consumed(n);
        } else {
            // Readers waiting for the turn.
            self.waiters.wake_all();
        }
    }

    /// `n` bytes were read from the front.
    pub fn consumed(&mut self, n: usize) {
        if n > self.data.len() {
            // Only a reader holding the turn consumes, and only what it
            // found: more than the pipe holds is a broken turn, not a
            // reason to stop the machine.
            crate::error!("lx: pipe read consumed {n} bytes of {}", self.data.len());
        }
        let n = n.min(self.data.len());
        self.data.drain(..n);
        self.head = if self.data.is_empty() { 0 } else { (self.head + n) % PIPE_PAGE };
        self.changed_for_writers();
    }

    /// Something a reader waits for happened (bytes, the last writer
    /// gone): the waiters wake.
    pub fn changed_for_readers(&mut self) {
        self.read_events += 1;
        self.waiters.wake_all();
    }

    /// Something a writer waits for happened (room, the last reader
    /// gone, a new size).
    pub fn changed_for_writers(&mut self) {
        self.write_events += 1;
        self.waiters.wake_all();
    }
}

pub struct Pipe {
    pub state: IrqMutex<PipeState>,
}

/// What an fd refers to.
#[derive(Clone)]
pub enum Object {
    Console(Stream),
    PipeRead(KArc<Pipe>),
    PipeWrite(KArc<Pipe>),
    /// A regular file or directory (`lx::file`).
    File(KArc<OpenFile>),
    /// A character device (`/dev/null` and friends: `lx::file`).
    Device(super::file::Device),
    /// A TCP socket (`lx::socket`).
    Socket(KArc<super::socket::Socket>),
    /// An epoll instance (`lx::epoll`).
    Epoll(KArc<super::epoll::Epoll>),
    /// An AF_UNIX socket (`lx::unix` on `crate::unix`).
    Unix(KArc<super::unix::UnixSocket>),
    /// An eventfd's counter (`lx::eventfd`).
    EventFd(KArc<super::eventfd::EventFd>),
    /// A timerfd's expiries (`lx::timerfd`).
    TimerFd(KArc<super::timerfd::TimerFd>),
    /// A process's pidfd (`lx::pidfd`).
    PidFd(KArc<super::pidfd::PidFd>),
    /// An inotify instance (`lx::inotify`).
    Inotify(KArc<super::inotify::Inotify>),
    /// A Windows-side object: a standard handle of the NT program that
    /// started the process (`lx::ntio`, `lx::distro`).
    Nt(KArc<super::ntio::NtFile>),
    /// A pseudo-terminal's master or slave (`lx::pty`).
    Pty(super::pty::End),
    /// A serial port: `/dev/ttyS1`, `/dev/ttyUSB0` (`lx::serial`).
    Serial(KArc<super::serial::Tty>),
    /// The GPU's render node, or a dma-buf, sync object or sync file
    /// made from it (`lx::drm`).
    Drm(super::drm::Drm),
}

impl Drop for Fd {
    fn drop(&mut self) {
        // The description's last reference: the epoll sets watching it
        // forget it (epoll(7): a closed file leaves every set).
        let watchers = core::mem::take(&mut *self.watchers.lock());
        for e in watchers {
            e.forget(self.id());
        }
        match &self.object {
            // Its watches see no more changes.
            Object::Inotify(n) => super::inotify::closed(n),
            Object::PipeRead(p) => {
                let mut st = p.state.lock();
                st.readers -= 1;
                if st.readers == 0 {
                    st.changed_for_writers();
                }
            }
            Object::PipeWrite(p) => {
                let mut st = p.state.lock();
                st.writers -= 1;
                if st.writers == 0 {
                    st.changed_for_readers();
                }
            }
            // An epoll closed: its set goes (what it watched is released).
            Object::Epoll(e) => e.close(),
            // A unix socket's last description: its name is free, its
            // connection's side closes.
            Object::Unix(u) => u.release(),
            // Its termios stays for the port's next open.
            Object::Serial(t) => super::serial::closed(t),
            Object::Console(_)
            | Object::File(_)
            | Object::Device(_)
            | Object::Socket(_)
            | Object::EventFd(_)
            | Object::TimerFd(_)
            | Object::PidFd(_)
            | Object::Pty(_)
            | Object::Drm(_)
            | Object::Nt(_) => {}
        }
    }
}

/// An open file description, shared by the fds dup'ed from it (their
/// status flags with it; close-on-exec is each fd's own: `Slot`).
pub struct Fd {
    pub object: Object,
    /// O_NONBLOCK (F_SETFL changes it for every dup).
    pub nonblock: AtomicBool,
    /// The epoll instances whose sets hold this description: told when it
    /// goes (`Drop`).
    pub watchers: IrqMutex<Vec<KArc<super::epoll::Epoll>>>,
}

impl Fd {
    pub fn new(object: Object, nonblock: bool) -> Fd {
        match &object {
            Object::PipeRead(p) => p.state.lock().readers += 1,
            Object::PipeWrite(p) => p.state.lock().writers += 1,
            Object::Console(_)
            | Object::File(_)
            | Object::Device(_)
            | Object::Socket(_)
            | Object::Unix(_)
            | Object::Epoll(_)
            | Object::EventFd(_)
            | Object::TimerFd(_)
            | Object::PidFd(_)
            | Object::Inotify(_)
            | Object::Pty(_)
            | Object::Serial(_)
            | Object::Drm(_)
            | Object::Nt(_) => {}
        }
        Fd { object, nonblock: AtomicBool::new(nonblock), watchers: IrqMutex::new(Vec::new()) }
    }

    /// The description's identity while it lives (epoll's key with the fd
    /// number).
    pub fn id(&self) -> usize {
        self as *const Fd as usize
    }

    pub fn nonblock(&self) -> bool {
        self.nonblock.load(Ordering::Relaxed)
    }
}

/// An fd: its description and its own close-on-exec flag (FD_CLOEXEC).
pub struct Slot {
    pub fd: KArc<Fd>,
    pub cloexec: bool,
}

/// Whether a vfork's parent may go on, and the parent thread waiting.
#[derive(Default)]
pub struct Vfork {
    pub released: bool,
    pub waiter: Option<ThreadId>,
}

/// The program break (brk(2)): `start` is fixed at exec, `current` is
/// what brk last set; the pages up to `current` rounded up are mapped.
#[derive(Clone, Copy, Debug)]
pub struct Brk {
    pub start: u64,
    pub current: u64,
}

/// A process's children: those running, those ended and not yet waited
/// for (zombies: pid and how they ended), and the threads blocked in
/// wait4.
#[derive(Default)]
pub struct Children {
    pub running: Vec<u64>,
    pub ended: Vec<(u64, NtStatus)>,
    /// Threads in wait4/waitid, with the pid each asked for (-1 or 0:
    /// any child), for the state dump.
    pub waiters: Vec<(ThreadId, i64)>,
}

/// A thread's own Linux state beside its signals (`signal::Signals`).
pub struct LxThread {
    /// Its core thread id (`Call::tid`).
    pub tid: u64,
    /// set_tid_address / CLONE_CHILD_CLEARTID: at the thread's exit a 0
    /// is stored there and one futex waiter woken (pthread_join).
    pub clear_tid: u64,
    /// set_robust_list's head (get_robust_list reads it back; the locks
    /// on it are released when the thread ends: `futex::release_robust`).
    pub robust_list: u64,
    /// Its name (prctl's PR_SET_NAME and PR_GET_NAME, Linux's "comm"):
    /// at most 15 bytes and a NUL, the rest NULs. A new thread has its
    /// creator's, a process its program's file name (`Comm::of_path`).
    pub comm: Comm,
    /// sigaltstack(2): its alternate signal stack (`DISABLED_STACK`: none),
    /// where SA_ONSTACK handlers run (`sigcalls::push_frame`).
    pub altstack: lx_abi::signal::Stack,
    /// Its seccomp state (`lx::seccomp`): a thread it makes and a fork's
    /// child get its own; execve keeps it.
    pub seccomp: super::seccomp::Seccomp,
    /// A kernel handover stopped its call `.0` (the number) and makes it
    /// again: the deadline `.1` it had (monotonic ns), which the call
    /// made again keeps (`Call::deadline_after`, `lx::carry`).
    pub restart: Option<(u64, u64)>,
}

/// No alternate signal stack (a new thread's, after execve).
pub const DISABLED_STACK: lx_abi::signal::Stack =
    lx_abi::signal::Stack { ss_sp: 0, ss_flags: lx_abi::signal::SS_DISABLE, ss_size: 0 };

/// A thread's name: 16 bytes, NUL-terminated.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Comm(pub [u8; 16]);

impl Comm {
    /// The name execve gives: the path's last component, cut to 15 bytes.
    pub fn of_path(path: &[u8]) -> Comm {
        let base = path.rsplit(|&b| b == b'/').next().unwrap_or(path);
        Comm::of_bytes(base)
    }

    /// `bytes` up to a NUL, cut to 15 bytes.
    pub fn of_bytes(bytes: &[u8]) -> Comm {
        let mut c = [0u8; 16];
        let n = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len()).min(15);
        c[..n].copy_from_slice(&bytes[..n]);
        Comm(c)
    }
}

pub struct LxProcess {
    pub pid: u64,
    /// The core thread id of the thread Linux calls by the pid (the
    /// process's first: its tid is the pid; other threads' tids are their
    /// core ids, from the same sequence as pids, so never a pid).
    pub main_tid: AtomicU64,
    /// Its threads (clone with CLONE_THREAD adds them, exit removes them).
    pub threads: IrqMutex<Vec<LxThread>>,
    /// The parent's pid; 0 for a process the kernel started (`lxrun=`).
    pub parent: u64,
    /// Its session and process group (`lx::session`): its own for a
    /// process the kernel started, its parent's for a fork's child.
    pub sid: AtomicU64,
    pub pgid: AtomicU64,
    /// The signal the parent gets when this process ends (SIGCHLD for a
    /// fork; clone's low byte).
    pub exit_signal: u32,
    pub brk: IrqMutex<Brk>,
    pub signals: IrqMutex<Signals>,
    pub children: IrqMutex<Children>,
    /// Indexed by fd; None: closed.
    pub fds: IrqMutex<Vec<Option<Slot>>>,
    /// The current directory (chdir; a forked child's starts as its
    /// parent's).
    pub cwd: IrqMutex<NodeId>,
    /// Its root directory: the shared tree's root, or a WSL
    /// distribution's (`lx::distro`); a fork's child has its parent's,
    /// execve keeps it (no chroot yet).
    pub root: NodeId,
    /// The file-mode creation mask (umask(2); 022 at the start).
    pub umask: IrqMutex<u32>,
    /// The program it runs (its node: `/proc/self/exe`; execve changes
    /// it, a fork's child has its parent's).
    pub exe: IrqMutex<NodeId>,
    /// Its resource limits (getrlimit(2), `lx::resource`): a fork's child
    /// has its parent's, execve keeps them.
    pub rlimits: IrqMutex<super::resource::Limits>,
    /// PR_SET_NO_NEW_PRIVS: set once, kept by its children and across
    /// execve (gala has no set-user-id programs it would hold back).
    pub no_new_privs: core::sync::atomic::AtomicBool,
    /// Some thread of it has seccomp state (`lx::seccomp::check` looks
    /// only then).
    pub seccomp_used: core::sync::atomic::AtomicBool,
    /// PR_SET_PDEATHSIG: the signal it gets when its parent ends (0:
    /// none); not a fork's child's, kept across execve.
    pub pdeathsig: core::sync::atomic::AtomicU32,
    /// Its life as its pidfds see it (`lx::pidfd`): ended when it does.
    pub life: KArc<super::pidfd::Life>,
    /// The image's auxiliary vector, as its initial stack has it (pairs
    /// up to AT_NULL's): PR_GET_AUXV's answer, as Linux's saved_auxv.
    pub auxv: IrqMutex<Vec<u8>>,
    /// ITIMER_REAL (`lx::timer`; alarm, setitimer).
    pub alarm: IrqMutex<Option<super::timer::Alarm>>,
    /// A vfork child's hold on its parent (`lx::fork`): released when it
    /// execs or ends.
    pub vfork: IrqMutex<Vfork>,
    /// stdout's and stderr's bytes since their last newline.
    lines: IrqMutex<[Vec<u8>; 2]>,
    /// The unimplemented system calls already logged (once each).
    missing: IrqMutex<Vec<u64>>,
}

static TABLE: IrqMutex<Vec<KArc<LxProcess>>> = IrqMutex::new(Vec::new());

/// Creates the state of a new Linux process `pid` running the program at
/// node `exe`, in directory `cwd` under root directory `root`, with fds
/// 0, 1 and 2 on `stdio` (None: the console, which is the log).
pub fn create(
    pid: u64,
    brk: u64,
    cwd: NodeId,
    exe: NodeId,
    root: NodeId,
    stdio: Option<[Object; 3]>,
) -> Result<KArc<LxProcess>, AllocError> {
    let mut fds = Vec::new();
    let objects = stdio.unwrap_or([
        Object::Console(Stream::Stdin),
        Object::Console(Stream::Stdout),
        Object::Console(Stream::Stderr),
    ]);
    for object in objects {
        let fd = KArc::try_new(Fd::new(object, false))?;
        fds.try_push(Some(Slot { fd, cloexec: false }))?;
    }
    let state = KArc::try_new(LxProcess {
        pid,
        main_tid: AtomicU64::new(0),
        threads: IrqMutex::new(Vec::new()),
        parent: 0,
        sid: AtomicU64::new(pid),
        pgid: AtomicU64::new(pid),
        exit_signal: SIGCHLD,
        brk: IrqMutex::new(Brk { start: brk, current: brk }),
        signals: IrqMutex::new(Signals::default()),
        children: IrqMutex::new(Children::default()),
        fds: IrqMutex::new(fds),
        cwd: IrqMutex::new(cwd),
        root,
        umask: IrqMutex::new(0o022),
        exe: IrqMutex::new(exe),
        rlimits: IrqMutex::new(super::resource::Limits::default()),
        no_new_privs: core::sync::atomic::AtomicBool::new(false),
        seccomp_used: core::sync::atomic::AtomicBool::new(false),
        pdeathsig: core::sync::atomic::AtomicU32::new(0),
        life: super::pidfd::Life::new()?,
        auxv: IrqMutex::new(Vec::new()),
        vfork: IrqMutex::new(Vfork { released: true, waiter: None }),
        alarm: IrqMutex::new(None),
        lines: IrqMutex::new([Vec::new(), Vec::new()]),
        missing: IrqMutex::new(Vec::new()),
    })?;
    TABLE.lock().try_push(state.clone())?;
    Ok(state)
}

/// The state of a forked child `pid` of `parent`: the same break, the
/// same open file descriptions in the same slots (shared: a pipe end
/// stays open while either holds it), the same signal actions, nothing
/// pending, no children, no thread yet (`add_thread` with the forking
/// thread's mask before it starts). It is listed, and counted as a
/// running child of `parent`, before its thread starts.
pub fn fork(parent: &LxProcess, pid: u64, vfork: bool) -> Result<KArc<LxProcess>, AllocError> {
    let mut fds = Vec::new();
    {
        let from = parent.fds.lock();
        fds.try_reserve_exact(from.len()).map_err(|_| AllocError)?;
        for slot in from.iter() {
            fds.try_push(slot.as_ref().map(|s| Slot { fd: s.fd.clone(), cloexec: s.cloexec }))?;
        }
    }
    let brk = *parent.brk.lock();
    let signals = parent.signals.lock().forked();
    let cwd = *parent.cwd.lock();
    let umask = *parent.umask.lock();
    let exe = *parent.exe.lock();
    let rlimits = parent.rlimits.lock().clone();
    let auxv = {
        let a = parent.auxv.lock();
        let mut v = Vec::new();
        v.try_extend_from_slice(&a)?;
        v
    };
    let state = KArc::try_new(LxProcess {
        pid,
        main_tid: AtomicU64::new(0),
        threads: IrqMutex::new(Vec::new()),
        parent: parent.pid,
        sid: AtomicU64::new(parent.sid.load(Ordering::Relaxed)),
        pgid: AtomicU64::new(parent.pgid.load(Ordering::Relaxed)),
        exit_signal: SIGCHLD,
        brk: IrqMutex::new(brk),
        signals: IrqMutex::new(signals),
        children: IrqMutex::new(Children::default()),
        fds: IrqMutex::new(fds),
        cwd: IrqMutex::new(cwd),
        root: parent.root,
        umask: IrqMutex::new(umask),
        exe: IrqMutex::new(exe),
        rlimits: IrqMutex::new(rlimits),
        no_new_privs: core::sync::atomic::AtomicBool::new(
            parent.no_new_privs.load(core::sync::atomic::Ordering::Relaxed),
        ),
        seccomp_used: core::sync::atomic::AtomicBool::new(
            parent.seccomp_used.load(core::sync::atomic::Ordering::Relaxed),
        ),
        auxv: IrqMutex::new(auxv),
        pdeathsig: core::sync::atomic::AtomicU32::new(0),
        life: super::pidfd::Life::new()?,
        vfork: IrqMutex::new(Vfork { released: !vfork, waiter: None }),
        // A child starts with no timer (setitimer(2)).
        alarm: IrqMutex::new(None),
        lines: IrqMutex::new([Vec::new(), Vec::new()]),
        missing: IrqMutex::new(Vec::new()),
    })?;
    parent.children.lock().running.try_push(pid)?;
    if let Err(e) = TABLE.lock().try_push(state.clone()) {
        parent.children.lock().running.retain(|&c| c != pid);
        return Err(e);
    }
    Ok(state)
}

/// A Linux process as a kernel handover carried it (`lx::carry`): its
/// state, listed. Its threads' own parts are `threads`; their signal
/// parts are in `signals`.
pub struct Adopted {
    pub pid: u64,
    /// Its life, which carried pidfds of it share (`lx::pidfd`).
    pub life: KArc<super::pidfd::Life>,
    pub main_tid: u64,
    pub threads: Vec<LxThread>,
    pub parent: u64,
    pub sid: u64,
    pub pgid: u64,
    pub exit_signal: u32,
    pub brk: Brk,
    pub signals: Signals,
    pub children: Children,
    pub fds: Vec<Option<Slot>>,
    pub cwd: NodeId,
    pub root: NodeId,
    pub umask: u32,
    pub exe: NodeId,
    pub rlimits: super::resource::Limits,
    pub no_new_privs: bool,
    pub pdeathsig: u32,
    pub auxv: Vec<u8>,
    pub alarm: Option<super::timer::Alarm>,
    pub lines: [Vec<u8>; 2],
}

/// Lists a process a kernel handover carried.
pub fn adopt(a: Adopted) -> Result<KArc<LxProcess>, AllocError> {
    let state = KArc::try_new(LxProcess {
        pid: a.pid,
        main_tid: AtomicU64::new(a.main_tid),
        threads: IrqMutex::new(a.threads),
        parent: a.parent,
        sid: AtomicU64::new(a.sid),
        pgid: AtomicU64::new(a.pgid),
        exit_signal: a.exit_signal,
        brk: IrqMutex::new(a.brk),
        signals: IrqMutex::new(a.signals),
        children: IrqMutex::new(a.children),
        fds: IrqMutex::new(a.fds),
        cwd: IrqMutex::new(a.cwd),
        root: a.root,
        umask: IrqMutex::new(a.umask),
        exe: IrqMutex::new(a.exe),
        rlimits: IrqMutex::new(a.rlimits),
        no_new_privs: core::sync::atomic::AtomicBool::new(a.no_new_privs),
        // Seccomp state is refused by the handover.
        seccomp_used: core::sync::atomic::AtomicBool::new(false),
        pdeathsig: core::sync::atomic::AtomicU32::new(a.pdeathsig),
        life: a.life,
        auxv: IrqMutex::new(a.auxv),
        alarm: IrqMutex::new(a.alarm),
        vfork: IrqMutex::new(Vfork { released: true, waiter: None }),
        lines: IrqMutex::new(a.lines),
        missing: IrqMutex::new(Vec::new()),
    })?;
    TABLE.lock().try_push(state.clone())?;
    Ok(state)
}

/// Every Linux process listed (a kernel handover's collect).
pub fn all() -> Result<Vec<KArc<LxProcess>>, AllocError> {
    let t = TABLE.lock();
    let mut v = Vec::new();
    v.try_reserve_exact(t.len()).map_err(|_| AllocError)?;
    for p in t.iter() {
        v.try_push(p.clone())?;
    }
    Ok(v)
}

impl LxProcess {
    /// stdout's and stderr's bytes since their last newline (a kernel
    /// handover carries them, so a line is not cut in two on the log).
    pub fn pending_lines(&self) -> Result<[Vec<u8>; 2], AllocError> {
        let l = self.lines.lock();
        let mut out = [Vec::new(), Vec::new()];
        for (o, i) in out.iter_mut().zip(l.iter()) {
            o.try_extend_from_slice(i)?;
        }
        Ok(out)
    }
}

/// Undoes `fork` for a child whose thread could not start: unlisted, no
/// longer the parent's child, its fds closed; nobody is told.
pub fn discard(child: &LxProcess) {
    super::procfs::ended(child.pid);
    TABLE.lock().retain(|p| p.pid != child.pid);
    if let Some(parent) = get(child.parent) {
        parent.children.lock().running.retain(|&c| c != child.pid);
    }
    let fds = core::mem::take(&mut *child.fds.lock());
    drop(fds);
}

/// The pids of the Linux processes whose root directory is `root` (a
/// WSL distribution's processes: `lx::distro`); with `root` None, of
/// every process not rooted at the shared tree's root.
pub fn rooted_at(root: Option<NodeId>) -> Result<Vec<u64>, AllocError> {
    let table = TABLE.lock();
    let mut out = Vec::new();
    for p in table.iter() {
        let wanted = match root {
            Some(r) => p.root == r,
            None => p.root != crate::fs::ramfs::ROOT,
        };
        if wanted {
            out.try_push(p.pid)?;
        }
    }
    Ok(out)
}

/// The state of Linux process `pid`.
/// Calls `f` for each Linux process (under the table's lock: `f` takes no
/// other lock of theirs but their atomics).
pub fn each(mut f: impl FnMut(&LxProcess)) {
    for p in TABLE.lock().iter() {
        f(p);
    }
}

/// A descriptor argument's slot: its low 32 bits. Linux's system calls
/// take descriptors as int or unsigned int, and the x86-64 C ABI leaves
/// an int argument's upper register half undefined, so programs may pass
/// garbage there (Ubuntu 26.04's glycin did; fdbits_test). -1 stays an
/// invalid slot (0xffff_ffff).
pub fn slot(fd: u64) -> u64 {
    u64::from(fd as u32)
}

/// Whether Linux process `pid` has ended and is not reaped yet: a status
/// in a live process's `Children::ended`.
pub fn is_zombie(pid: u64) -> bool {
    let table: Vec<KArc<LxProcess>> = {
        let t = TABLE.lock();
        let mut v = Vec::new();
        if v.try_reserve_exact(t.len()).is_err() {
            return false;
        }
        for p in t.iter() {
            let _ = v.try_push(p.clone());
        }
        v
    };
    table.iter().any(|p| p.children.lock().ended.iter().any(|&(c, _)| c == pid))
}

pub fn get(pid: u64) -> Option<KArc<LxProcess>> {
    TABLE.lock().iter().find(|p| p.pid == pid).cloned()
}

/// The process holding the thread whose Linux tid is `tid`, and its core
/// thread id (tkill).
pub fn find_thread(tid: u64) -> Option<(KArc<LxProcess>, u64)> {
    let table = TABLE.lock();
    table.iter().find_map(|p| p.core_tid(tid).map(|t| (p.clone(), t)))
}

/// How a Linux process ended, as a shell (and `cargo xtask lx-expect`)
/// reports it: an exit status (exit_group's argument & 0xff), or the
/// signal that killed it (a signal's default action,
/// `signal::killed_status`, or the signal a CPU exception stands for: an
/// NT exception status ends it while faults are not yet signals).
pub struct Ending(pub NtStatus);

impl fmt::Display for Ending {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match signal::killed_by(self.0) {
            Some(sig) => write!(f, "-- killed by signal {sig}"),
            None => write!(f, "-- exit status {}", self.0.0),
        }
    }
}

/// Linux process `pid` has ended with `status`: what is left of its
/// output lines is logged, then how it ended; its fds close, then it
/// leaves the table and becomes its parent's zombie in one step
/// (`become_zombie`), and then its parent is told (`child_ended`).
pub fn ended(pid: u64, status: NtStatus) {
    super::procfs::ended(pid);
    let Some(state) = get(pid) else { return };
    // A session leader's end leaves its terminal without a session.
    if state.sid.load(Ordering::Relaxed) == pid {
        super::pty::session_ended(pid);
    }
    {
        let mut lines = state.lines.lock();
        for (i, stream) in [Stream::Stdout, Stream::Stderr].into_iter().enumerate() {
            if !lines[i].is_empty() {
                log_line(pid, stream, &lines[i]);
                lines[i].clear();
            }
        }
    }
    crate::info!("lx: pid {pid} {}", Ending(status));
    state.release_vfork();
    // The fds close with the state (pipe ends counted down), before the
    // parent hears of it.
    let fds = core::mem::take(&mut *state.fds.lock());
    drop(fds);
    let (parent, reaped) = become_zombie(&state, status);
    // Its pidfds are readable from now on, before its parent hears.
    state.life.end();
    // Its own children are nobody's now (no reaper yet: they are not
    // waited for); those that asked (PR_SET_PDEATHSIG) get their signal.
    let orphans = {
        let mut children = state.children.lock();
        children.ended.clear();
        core::mem::take(&mut children.running)
    };
    for child in orphans {
        let sig = get(child).map_or(0, |c| c.pdeathsig.load(core::sync::atomic::Ordering::Relaxed));
        if sig != 0 {
            super::sigcalls::send_from_kernel(child, sig);
        }
    }
    if let Some(parent) = parent {
        child_ended(&parent, &state, status, reaped);
    }
}

/// Process `child` (ended with `status`) leaves the table and, in the
/// same step (under the table's lock), moves from its parent's running
/// children to its zombies for wait4 (unless the parent ignores SIGCHLD
/// or set SA_NOCLDWAIT: then it is reaped at once, wait(2)). So a kill
/// or pidfd_send_signal always finds it, running or a zombie, until it
/// is reaped (0, as Linux's), and ESRCH after. The parent (if it is
/// still there) and whether the child was reaped at once.
fn become_zombie(child: &LxProcess, status: NtStatus) -> (Option<KArc<LxProcess>>, bool) {
    let mut table = TABLE.lock();
    table.retain(|p| p.pid != child.pid);
    let parent = match child.parent {
        0 => None,
        ppid => table.iter().find(|p| p.pid == ppid).cloned(),
    };
    let Some(parent) = parent else { return (None, true) };
    let reap_now = {
        let sigs = parent.signals.lock();
        let chld = sigs.action(SIGCHLD);
        chld.handler == SIG_IGN || chld.flags & SA_NOCLDWAIT != 0
    };
    let mut c = parent.children.lock();
    c.running.retain(|&p| p != child.pid);
    if !reap_now && c.ended.try_push((child.pid, status)).is_err() {
        crate::warn!(
            "lx: pid {}: no memory to keep child {}'s status: wait4 will not see it",
            parent.pid,
            child.pid
        );
    }
    drop(c);
    drop(table);
    (Some(parent), reap_now)
}

/// Child `child` of `parent` ended with `status` and is its zombie (or
/// was reaped at once: `reap_now`, `become_zombie`): the parent gets its
/// exit signal (SIGCHLD: discarded at its default action), and threads
/// waiting in wait4 wake.
fn child_ended(parent: &LxProcess, child: &LxProcess, status: NtStatus, reap_now: bool) {
    let waiters = core::mem::take(&mut parent.children.lock().waiters);
    let (code, value) = signal::child_code(status);
    let info = if child.exit_signal == SIGCHLD {
        let uid = crate::nt::process::by_id(child.pid)
            .map_or(super::identity::NOBODY, |p| super::identity::of_process(&p).uid);
        Siginfo::child(code, child.pid as i32, uid, value)
    } else {
        Siginfo::from_process(child.exit_signal as i32, 0, child.pid as i32, 0)
    };
    let raised = super::sigcalls::raise_for(parent, parent.pid, 0, info, Target::Process);
    crate::events::emit(
        crate::events::Category::Process,
        "lx child ended",
        format_args!(
            r#""pid":{},"child":{},"wait_status":{},"signal":{},"raised":"{raised:?}","reaped":{reap_now}"#,
            parent.pid,
            child.pid,
            signal::wait_status(status),
            child.exit_signal
        ),
    );
    for (w, _) in waiters {
        platform::wake(w);
    }
}

fn log_line(pid: u64, stream: Stream, line: &[u8]) {
    crate::info!("lx: pid {pid} {}: {}", stream.name(), Lossy(line));
}

impl LxProcess {
    /// A new thread `tid` of this process (exec's, fork's or clone's)
    /// with signal mask `mask`; the first is the main thread (tid = pid).
    pub fn add_thread(
        &self,
        tid: u64,
        mask: lx_abi::signal::SigSet,
        comm: Comm,
    ) -> Result<(), AllocError> {
        self.threads.lock().try_push(LxThread {
            tid,
            clear_tid: 0,
            robust_list: 0,
            comm,
            altstack: DISABLED_STACK,
            seccomp: super::seccomp::Seccomp::default(),
            restart: None,
        })?;
        if let Err(e) = self.signals.lock().add_thread(tid, mask) {
            self.threads.lock().retain(|t| t.tid != tid);
            return Err(e);
        }
        let _ = self.main_tid.compare_exchange(0, tid, Ordering::AcqRel, Ordering::Acquire);
        Ok(())
    }

    /// Thread `tid` leaves (exit): its record and what was pending for it
    /// alone go; returns its clear-tid address and robust list head.
    pub fn remove_thread(&self, tid: u64) -> (u64, u64) {
        self.signals.lock().remove_thread(tid);
        let mut threads = self.threads.lock();
        let found =
            threads.iter().find(|t| t.tid == tid).map_or((0, 0), |t| (t.clear_tid, t.robust_list));
        threads.retain(|t| t.tid != tid);
        found
    }

    /// Sets thread `tid`'s robust list head (set_robust_list).
    pub fn set_robust_list(&self, tid: u64, head: u64) {
        if let Some(t) = self.threads.lock().iter_mut().find(|t| t.tid == tid) {
            t.robust_list = head;
        }
    }

    /// Thread `tid`'s robust list head, if it is one of this process's.
    pub fn robust_list(&self, tid: u64) -> Option<u64> {
        self.threads.lock().iter().find(|t| t.tid == tid).map(|t| t.robust_list)
    }

    /// Thread `tid`'s name (an unknown thread's is empty).
    pub fn comm(&self, tid: u64) -> Comm {
        self.threads.lock().iter().find(|t| t.tid == tid).map(|t| t.comm).unwrap_or_default()
    }

    /// Names thread `tid` (prctl's PR_SET_NAME, execve).
    /// Thread `tid`'s alternate signal stack.
    pub fn altstack(&self, tid: u64) -> lx_abi::signal::Stack {
        self.threads.lock().iter().find(|t| t.tid == tid).map_or(DISABLED_STACK, |t| t.altstack)
    }

    /// Thread `tid`'s seccomp state.
    pub fn seccomp(&self, tid: u64) -> super::seccomp::Seccomp {
        self.threads
            .lock()
            .iter()
            .find(|t| t.tid == tid)
            .map(|t| t.seccomp.clone())
            .unwrap_or_default()
    }

    pub fn set_seccomp(&self, tid: u64, s: super::seccomp::Seccomp) {
        if let Some(t) = self.threads.lock().iter_mut().find(|t| t.tid == tid) {
            t.seccomp = s;
        }
    }

    /// Every thread's (SECCOMP_FILTER_FLAG_TSYNC).
    pub fn set_seccomp_all(&self, s: &super::seccomp::Seccomp) {
        for t in self.threads.lock().iter_mut() {
            t.seccomp = s.clone();
        }
    }

    pub fn set_altstack(&self, tid: u64, s: lx_abi::signal::Stack) {
        if let Some(t) = self.threads.lock().iter_mut().find(|t| t.tid == tid) {
            t.altstack = s;
        }
    }

    pub fn set_comm(&self, tid: u64, comm: Comm) {
        if let Some(t) = self.threads.lock().iter_mut().find(|t| t.tid == tid) {
            t.comm = comm;
        }
    }

    /// Sets thread `tid`'s clear-tid address (set_tid_address).
    pub fn set_clear_tid(&self, tid: u64, addr: u64) {
        if let Some(t) = self.threads.lock().iter_mut().find(|t| t.tid == tid) {
            t.clear_tid = addr;
        }
    }

    /// The Linux tid of core thread `tid` (gettid).
    pub fn linux_tid(&self, tid: u64) -> u64 {
        if tid == self.main_tid.load(Ordering::Acquire) { self.pid } else { tid }
    }

    /// The core thread id of this process's thread whose Linux tid is
    /// `tid`, if it has one.
    pub fn core_tid(&self, tid: u64) -> Option<u64> {
        let main = self.main_tid.load(Ordering::Acquire);
        let core = if tid == self.pid {
            main
        } else if tid == main {
            // The main thread's core id is not a Linux tid.
            return None;
        } else {
            tid
        };
        self.threads.lock().iter().any(|t| t.tid == core).then_some(core)
    }

    /// Bytes written to the console stream `stream` (stdout or stderr):
    /// logged a line at a time.
    pub fn console_write(&self, stream: Stream, data: &[u8]) -> Result<(), AllocError> {
        let i = if matches!(stream, Stream::Stderr | Stream::Service) { 1 } else { 0 };
        let mut lines = self.lines.lock();
        let buf = &mut lines[i];
        for &b in data {
            if b == b'\n' {
                log_line(self.pid, stream, buf);
                buf.clear();
                continue;
            }
            if buf.len() >= MAX_LINE {
                log_line(self.pid, stream, buf);
                buf.clear();
            }
            buf.try_push(b)?;
        }
        Ok(())
    }

    /// Whether unimplemented system call `number` is new to this process
    /// (it is then remembered; logged once each).
    pub fn first_miss(&self, number: u64) -> bool {
        let mut seen = self.missing.lock();
        !seen.contains(&number) && seen.try_push(number).is_ok()
    }

    /// The open file description of `fd`.
    pub fn fd(&self, fd: u64) -> Option<KArc<Fd>> {
        let fds = self.fds.lock();
        usize::try_from(slot(fd))
            .ok()
            .and_then(|i| fds.get(i))
            .and_then(|s| s.as_ref())
            .map(|s| s.fd.clone())
    }

    /// `fd`'s close-on-exec flag; None if it is not open.
    pub fn cloexec(&self, fd: u64) -> Option<bool> {
        let fds = self.fds.lock();
        usize::try_from(slot(fd))
            .ok()
            .and_then(|i| fds.get(i))
            .and_then(|s| s.as_ref())
            .map(|s| s.cloexec)
    }

    /// Sets `fd`'s close-on-exec flag; false if it is not open.
    pub fn set_cloexec(&self, fd: u64, on: bool) -> bool {
        let mut fds = self.fds.lock();
        match usize::try_from(slot(fd)).ok().and_then(|i| fds.get_mut(i)).and_then(|s| s.as_mut()) {
            Some(s) => {
                s.cloexec = on;
                true
            }
            None => false,
        }
    }

    /// Puts `fd` in the lowest free slot; EMFILE when there is none.
    pub fn install(&self, fd: KArc<Fd>) -> Result<u64, u16> {
        self.install_from(fd, false, 0)
    }

    /// Puts `fd` in the lowest free slot at or above `min` (F_DUPFD);
    /// EMFILE when there is none, EINVAL for `min` beyond the limit.
    pub fn install_from(&self, fd: KArc<Fd>, cloexec: bool, min: u64) -> Result<u64, u16> {
        let min =
            usize::try_from(slot(min)).ok().filter(|&m| m < MAX_FDS).ok_or(super::errno::EINVAL)?;
        let mut fds = self.fds.lock();
        let slot = Some(Slot { fd, cloexec });
        if let Some(i) = (min..fds.len()).find(|&i| fds[i].is_none()) {
            fds[i] = slot;
            return Ok(i as u64);
        }
        let at = fds.len().max(min);
        if at >= MAX_FDS {
            return Err(super::errno::EMFILE);
        }
        while fds.len() < at {
            fds.try_push(None).map_err(|_| super::errno::ENOMEM)?;
        }
        fds.try_push(slot).map_err(|_| super::errno::ENOMEM)?;
        Ok(at as u64)
    }

    /// Puts `fd` at slot `target` (dup2, dup3), closing what was there;
    /// EBADF for a slot beyond the limit.
    pub fn install_at(&self, target: u64, fd: KArc<Fd>, cloexec: bool) -> Result<(), u16> {
        let at = usize::try_from(slot(target))
            .ok()
            .filter(|&t| t < MAX_FDS)
            .ok_or(super::errno::EBADF)?;
        let old = {
            let mut fds = self.fds.lock();
            while fds.len() <= at {
                fds.try_push(None).map_err(|_| super::errno::ENOMEM)?;
            }
            fds[at].replace(Slot { fd, cloexec })
        };
        // Dropped outside the table's lock (a pipe end counts down).
        drop(old);
        Ok(())
    }

    /// A vfork child execs or ends: its parent goes on.
    pub fn release_vfork(&self) {
        let waiter = {
            let mut v = self.vfork.lock();
            v.released = true;
            v.waiter.take()
        };
        if let Some(w) = waiter {
            platform::wake(w);
        }
    }

    /// execve: the fds marked close-on-exec close.
    pub fn close_on_exec(&self) {
        let mut closed: Vec<Slot> = Vec::new();
        {
            let mut fds = self.fds.lock();
            for slot in fds.iter_mut() {
                if slot.as_ref().is_some_and(|s| s.cloexec)
                    && let Some(s) = slot.take()
                {
                    // Kept to drop outside the lock; with no room it drops
                    // here (closing takes a pipe's or the file system's
                    // lock, never the table's).
                    let _ = closed.try_push(s);
                }
            }
        }
        drop(closed);
    }

    /// Closes `fd`; false if it was not open.
    pub fn close(&self, fd: u64) -> bool {
        let taken = {
            let mut fds = self.fds.lock();
            usize::try_from(slot(fd)).ok().and_then(|i| fds.get_mut(i)).and_then(Option::take)
        };
        // Dropped outside the table's lock (a pipe end counts down).
        taken.is_some()
    }
}

/// The state dump's lines for every Linux process: its threads, each
/// with its Linux tid, mask, pending set and whether it is blocked in a
/// wait, and its epoll sets.
pub fn dump() {
    let mut all: Vec<KArc<LxProcess>> = Vec::new();
    {
        let table = TABLE.lock();
        if all.try_reserve_exact(table.len()).is_err() {
            return;
        }
        all.extend(table.iter().cloned());
    }
    for p in all {
        {
            let sigs = p.signals.lock();
            for tid in sigs.thread_ids() {
                if let Some(t) = sigs.thread(tid) {
                    crate::info!(
                        "lx: pid {} thread {} (core {tid}): mask {:#x} pending {:#x} process pending {:#x} {}",
                        p.pid,
                        p.linux_tid(tid),
                        t.mask.0,
                        t.pending.set.0,
                        sigs.process.set.0,
                        if t.sleeper.is_some() { "blocked" } else { "running" }
                    );
                }
            }
        }
        {
            // Its children and who waits for them: a wait4 that never
            // returned names the pid it wanted and whether that child
            // is still running, a zombie, or gone.
            let c = p.children.lock();
            if !c.running.is_empty() || !c.ended.is_empty() || !c.waiters.is_empty() {
                crate::info!(
                    "lx: pid {} children: running {:?}, zombies (pid, status) {:?}, waiting (thread, pid wanted) {:?}",
                    p.pid,
                    c.running,
                    c.ended,
                    c.waiters,
                );
            }
        }
        let fds = p.fds.lock();
        for (i, slot) in fds.iter().enumerate() {
            let Some(Slot { fd, .. }) = slot else { continue };
            match &fd.object {
                Object::Epoll(e) => super::epoll::dump(p.pid, i, e),
                Object::TimerFd(t) => {
                    let (clock, next, interval, ticks) = t.describe();
                    crate::info!(
                        "lx: pid {} fd {i}: timerfd (clock {clock}, next {next:?} ns, interval {interval} ns, {ticks} expirations), {} waiting",
                        p.pid,
                        t.waiters.len()
                    );
                }
                Object::EventFd(e) => {
                    let (count, semaphore) = e.describe();
                    crate::info!(
                        "lx: pid {} fd {i}: eventfd (count {count}{}), {} waiting",
                        p.pid,
                        if semaphore { ", semaphore" } else { "" },
                        e.waiters.len()
                    );
                }
                Object::Nt(n) => {
                    crate::info!("lx: pid {} fd {i}: windows {:?}", p.pid, n.kind);
                }
                Object::Pty(end) => super::pty::describe(p.pid, i, end),
                Object::Serial(t) => super::serial::describe(p.pid, i, t),
                Object::Drm(d) => super::drm::describe(p.pid, i, d),
                // Connected ones too (`unix::dump` lists only the named):
                // an X or Wayland client's connection, its bytes queued
                // each way and the threads on it.
                Object::Unix(u) => {
                    crate::info!(
                        "lx: pid {} fd {i}: unix {}",
                        p.pid,
                        crate::unix::described(&u.core)
                    );
                }
                _ => {}
            }
        }
    }
}

/// Text that may not be UTF-8, shown with U+FFFD for bad bytes.
struct Lossy<'a>(&'a [u8]);

impl fmt::Display for Lossy<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for chunk in self.0.utf8_chunks() {
            f.write_str(chunk.valid())?;
            if !chunk.invalid().is_empty() {
                f.write_str("\u{fffd}")?;
            }
        }
        Ok(())
    }
}

/// A new pipe (no ends yet: `Fd::new` counts them).
pub fn new_pipe() -> Result<KArc<Pipe>, AllocError> {
    KArc::try_new(Pipe {
        state: IrqMutex::new(PipeState {
            data: VecDeque::new(),
            readers: 0,
            writers: 0,
            capacity: PIPE_CAPACITY,
            head: 0,
            waiters: WaitQueue::new(),
            read_events: 0,
            write_events: 0,
            reading: false,
        }),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_thread_name_is_15_bytes_of_the_program_s_file_name() {
        assert_eq!(&Comm::of_path(b"/lx/prctl_test-pie").0, b"prctl_test-pie\0\0");
        assert_eq!(&Comm::of_path(b"./a-very-long-program-name").0, b"a-very-long-pro\0");
        assert_eq!(Comm::of_path(b"plain"), Comm::of_bytes(b"plain"));
        // prctl's bytes stop at a NUL.
        assert_eq!(&Comm::of_bytes(b"ab\0cd").0[..3], b"ab\0");
        assert_eq!(Comm::of_bytes(b""), Comm::default());
    }

    #[test]
    fn endings_read_as_a_shell_reports_them() {
        assert_eq!(alloc::format!("{}", Ending(NtStatus(44))), "-- exit status 44");
        assert_eq!(alloc::format!("{}", Ending(NtStatus(0))), "-- exit status 0");
        let segv = alloc::format!("{}", Ending(NtStatus::ACCESS_VIOLATION));
        assert_eq!(segv, "-- killed by signal 11");
        // pipe_test: a child at SIGPIPE's default action.
        let pipe = alloc::format!("{}", Ending(signal::killed_status(13)));
        assert_eq!(pipe, "-- killed by signal 13");
    }

    #[test]
    fn a_pipe_frees_whole_pages() {
        // pipe_test on Linux: a full pipe that gave up 100 bytes takes no
        // 100-byte write (its first page is still in use); once 4096 more
        // are read, one page is free.
        let pipe = new_pipe().unwrap();
        let mut st = pipe.state.lock();
        st.data.extend(core::iter::repeat_n(0u8, PIPE_CAPACITY));
        assert_eq!(st.free(), 0);
        st.consumed(100);
        assert_eq!(st.free(), 0);
        st.consumed(4096);
        assert_eq!(st.free(), 4096);
        // Read empty, the next write starts on a fresh page.
        let n = st.data.len();
        st.consumed(n);
        assert_eq!((st.head, st.free()), (0, PIPE_CAPACITY));
    }

    #[test]
    fn pipe_readers_take_turns() {
        // jobserver_test: a byte reaches one reader. The second reader of
        // one byte waits while the first copies it out.
        let pipe = new_pipe().unwrap();
        let mut st = pipe.state.lock();
        st.data.extend(b"ab");
        let Ok(ReadStart::Bytes(a)) = st.begin_read(1) else { panic!("first reader") };
        assert_eq!(a, b"a");
        assert!(matches!(st.begin_read(1), Ok(ReadStart::Busy)));
        // A copy into a bad buffer (EFAULT) leaves the byte there.
        st.end_read(1, false);
        let Ok(ReadStart::Bytes(again)) = st.begin_read(2) else { panic!("second reader") };
        assert_eq!(again, b"ab");
        st.end_read(2, true);
        assert!(st.data.is_empty());
        assert!(matches!(st.begin_read(1), Ok(ReadStart::Empty)));
    }

    #[test]
    fn pipe_ends_are_counted() {
        let pipe = new_pipe().unwrap();
        let r = Fd::new(Object::PipeRead(pipe.clone()), false);
        let w = Fd::new(Object::PipeWrite(pipe.clone()), true);
        let ends = |p: &Pipe| {
            let st = p.state.lock();
            (st.readers, st.writers)
        };
        assert_eq!(ends(&pipe), (1, 1));
        drop(w);
        assert_eq!(pipe.state.lock().writers, 0);
        drop(r);
        assert_eq!(pipe.state.lock().readers, 0);
    }
}
