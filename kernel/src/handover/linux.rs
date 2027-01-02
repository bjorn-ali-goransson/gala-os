//! The Linux processes' own state across a kernel handover (ROADMAP LX
//! "Next" 8, layer 1; ARCHITECTURE "Linux programs across a handover"):
//! the formats of the LX_* sections, as plain data. `lx::carry` fills
//! them from the running kernel's Linux state and rebuilds that state
//! from them; the core of each process (its address space, its threads'
//! registers, its token) is carried as an NT process's is (PROCESSES with
//! the Linux personality, ADDRESS_SPACES, THREADS).
//!
//! Objects are named by ids unique in their section (1 upward): an open
//! file description (LX_FILES) by the fds of every process that holds it
//! and by the messages that pass it (SCM_RIGHTS), a pipe (LX_PIPES) by
//! its ends' descriptions, a memfd (LX_MEMFDS) by the descriptions open
//! on it, a socket (LX_SOCKETS) by its description or the listener whose
//! backlog holds it, a connection (LX_CONNECTIONS) by its two sockets, an
//! epoll set (LX_EPOLLS) by its description, a file mapping (LX_MAPS)
//! by the core's object id its views name. So what two processes share
//! after a fork, a dup or a descriptor passed along is shared again.
//!
//! Every section is version 1 and REQUIRED (a reader that skipped one
//! would lose what the programs hold); each is written only when there is
//! such state. Lists are entries with a length (`Writer::begin_entry`),
//! so an item gains fields at its end as sections do; a nested list is a
//! count and that many entries.

use alloc::vec::Vec;

use super::record::{REQUIRED, Reader, Record, Writer, tag};
use crate::mm::heap::{AllocError, TryVec};

/// A siginfo's size (Linux's `siginfo_t`).
pub const SIGINFO: usize = 128;

/// What an open file description is a view of (LX_FILES' kind field).
pub mod kind {
    pub const CONSOLE: u32 = 1;
    pub const PIPE_READ: u32 = 2;
    pub const PIPE_WRITE: u32 = 3;
    pub const FILE: u32 = 4;
    pub const DEVICE: u32 = 5;
    pub const EPOLL: u32 = 6;
    pub const UNIX: u32 = 7;
    pub const EVENTFD: u32 = 8;
    pub const TIMERFD: u32 = 9;
    pub const INET: u32 = 10;
    pub const PTY: u32 = 11;
    pub const PIDFD: u32 = 12;
    pub const INOTIFY: u32 = 13;
}

/// Pending signals: the set and the queued siginfos, oldest first.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Pending {
    pub set: u64,
    pub queue: Vec<[u8; SIGINFO]>,
}

/// A thread's Linux state.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Thread {
    /// Its core thread id (THREADS' tid).
    pub tid: u64,
    pub clear_tid: u64,
    pub robust_list: u64,
    pub comm: [u8; 16],
    /// sigaltstack: (ss_sp, ss_flags, ss_size).
    pub altstack: (u64, u32, u64),
    pub mask: u64,
    pub pending: Pending,
    /// The mask an rt_sigsuspend replaced (None: none).
    pub saved_mask: Option<u64>,
    /// Its thread pointers: x86-64's FS and GS bases, aarch64's
    /// TPIDR_EL0 (as FS) and 0.
    pub bases: (u64, u64),
    /// The call a handover stopped, made again when it goes on, and the
    /// deadline (monotonic ns) it keeps: (number, deadline).
    pub restart: Option<(u64, u64)>,
}

/// An fd: its number, the description it names, close-on-exec.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FdRec {
    pub fd: u32,
    pub desc: u32,
    pub cloexec: bool,
}

/// A Linux process's own state.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Process {
    pub pid: u64,
    pub parent: u64,
    pub sid: u64,
    pub pgid: u64,
    /// The core thread id Linux calls by the pid.
    pub main_tid: u64,
    pub exit_signal: u32,
    /// The break: (start, current).
    pub brk: (u64, u64),
    pub umask: u32,
    pub no_new_privs: bool,
    pub pdeathsig: u32,
    /// Its root, cwd and program, by their paths from the file system's
    /// root (`RamFs::path_of`).
    pub root: Vec<u16>,
    pub cwd: Vec<u16>,
    pub exe: Vec<u16>,
    /// Its initial stack's auxiliary vector (PR_GET_AUXV).
    pub auxv: Vec<u8>,
    /// ITIMER_REAL: (deadline on the monotonic clock, interval).
    pub alarm: Option<(u64, u64)>,
    /// getrlimit's (soft, hard) pairs, by resource.
    pub rlimits: Vec<(u64, u64)>,
    /// Its children running, and those ended not waited for: (pid, NT
    /// status as `lx::state` keeps it).
    pub running: Vec<u64>,
    pub ended: Vec<(u64, u32)>,
    /// Signal n's action at n - 1: (handler, flags, restorer, mask).
    pub actions: Vec<[u64; 4]>,
    /// Process-directed pending signals.
    pub pending: Pending,
    pub threads: Vec<Thread>,
    pub fds: Vec<FdRec>,
    /// stdout's and stderr's bytes since their last newline (what the log
    /// has not shown yet).
    pub lines: [Vec<u8>; 2],
}

/// A regular file's, directory's or memfd's description.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FileRec {
    /// The node's path from the file system's root; empty for a memfd.
    pub path: Vec<u16>,
    /// The memfd it is open on (LX_MEMFDS' id; 0: none).
    pub memfd: u32,
    pub dir: bool,
    pub readable: bool,
    pub writable: bool,
    pub path_only: bool,
    pub append: bool,
    pub position: u64,
    /// getdents64's place: the entry index and the last name returned.
    pub cursor: u64,
    pub cursor_last: Option<Vec<u16>>,
    /// The access it opened the node with: read 1, write 2, delete 4.
    pub access: u32,
}

/// A file mapped into memory (mmap of a file, ld.so's of a library): the
/// section its views show (`lx::mm`), which the core names by object id
/// in the process's views (ADDRESS_SPACES), made again on the file it
/// keeps open. The pages a private mapping copied on a write are the
/// process's own (carried with the address space); the others are the
/// file's, mapped again from it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MapRec {
    /// The section's object id (the views' `section`).
    pub object: u32,
    /// What the file cannot shrink below while it is mapped.
    pub size: u64,
    /// MAP_SHARED (else MAP_PRIVATE: copy-on-write).
    pub shared: bool,
    /// A shared mapping that writes the file (it is open for writing and
    /// not sealed against it).
    pub writes: bool,
    /// The file it keeps open: by path, or a memfd (an unlinked file's
    /// contents are one).
    pub file: FileRec,
}

/// A unix socket description's options (`lx::unix`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UnixOptions {
    pub passcred: u32,
    pub sndbuf: Option<u32>,
    pub rcvbuf: Option<u32>,
    pub rcvtimeo: [u8; 16],
    pub sndtimeo: [u8; 16],
}

/// A TCP socket's options (`lx::socket`: kept and read back).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct InetOptions {
    pub reuseaddr: u32,
    pub keepalive: u32,
    pub reuseport: u32,
    pub broadcast: u32,
    pub nodelay: u32,
    pub v6only: u32,
    pub sndbuf: Option<u32>,
    pub rcvbuf: Option<u32>,
    pub linger: [u8; 8],
    pub rcvtimeo: [u8; 16],
    pub sndtimeo: [u8; 16],
}

/// Where a TCP socket is in its life (InetRec::phase).
pub mod inet_phase {
    pub const FRESH: u32 = 0;
    pub const BOUND: u32 = 1;
    pub const LISTENING: u32 = 2;
    pub const CONNECTING: u32 = 3;
    pub const CONNECTED: u32 = 4;
}

/// A TCP socket (`lx::socket::Socket`) and the kernel socket behind it
/// (the stack's, as SOCKETS holds an AFD endpoint's: `sockets::write_entry`).
#[derive(Debug, Default, PartialEq, Eq)]
pub struct InetRec {
    pub id: u32,
    /// AF_INET (the record's addresses are IPv4).
    pub family: u32,
    pub phase: u32,
    pub options: InetOptions,
    /// SO_ERROR: a non-blocking connect's failure not reported yet.
    pub error: u32,
    pub shut_read: bool,
    pub shut_write: bool,
    /// Bytes or connections taken (the count EPOLLET compares).
    pub taken: u64,
    pub entry: Option<crate::net::tcp::CarriedEntry>,
}

/// A pseudo-terminal (`lx::pty::Pty`): its number, whether its master
/// is open (in the table of ptys: a slave outlives it, hung up), the
/// session it is the controlling terminal of and that session's
/// foreground group, its termios and size, and the line discipline's
/// queues.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct PtyRec {
    pub id: u32,
    pub number: u32,
    pub locked: bool,
    pub listed: bool,
    pub session: u64,
    pub pgrp: u64,
    pub changes: u64,
    /// c_iflag, c_oflag, c_cflag, c_lflag.
    pub flags: [u32; 4],
    pub line_discipline: u8,
    pub cc: [u8; lx_abi::termios::NCCS],
    /// Rows, columns, pixels across and down.
    pub size: [u16; 4],
    /// The canonical line being edited.
    pub line: Vec<u8>,
    /// Lines ended and not read.
    pub lines: Vec<Vec<u8>>,
    /// Bytes readable (non-canonical).
    pub raw: Vec<u8>,
    /// What the master reads.
    pub out: Vec<u8>,
    /// The next character typed is literal (VLNEXT).
    pub literal: bool,
}

/// An inotify instance (`lx::inotify::Inotify`): its watches (wd, the
/// watched file's path, mask), the next wd, the events queued (as read
/// gives them) and where the last one starts.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct InotifyRec {
    pub id: u32,
    pub next_wd: u32,
    pub watches: Vec<(u32, Vec<u16>, u32)>,
    pub queue: Vec<u8>,
    pub last: Option<u64>,
}

/// What a description is a view of.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum What {
    /// The console stream (`lx::state::Stream` as 0..=3).
    Console(u32),
    PipeRead(u32),
    PipeWrite(u32),
    File(FileRec),
    /// A character device (`lx::file::DeviceKind` as 0..=4: null, zero,
    /// full, random, urandom).
    Device {
        kind: u32,
        readable: bool,
        writable: bool,
    },
    Epoll(u32),
    Unix {
        socket: u32,
        options: UnixOptions,
    },
    EventFd {
        value: u64,
        semaphore: bool,
        changes: u64,
    },
    TimerFd {
        realtime: bool,
        clock: u64,
        next: Option<u64>,
        interval: u64,
        ticks: u64,
        changes: u64,
    },
    /// A TCP socket (LX_INET's id).
    Inet(u32),
    /// A pty's master or slave (LX_PTYS' id; /dev/tty is its slave).
    Pty {
        pty: u32,
        master: bool,
    },
    /// A pidfd: its process by pid (a carried one's, or one that ended).
    PidFd {
        pid: u64,
        ended: bool,
    },
    /// An inotify instance (LX_INOTIFY's id).
    Inotify(u32),
}

/// An open file description.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Desc {
    pub id: u32,
    pub nonblock: bool,
    pub what: What,
}

/// A pipe.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PipeRec {
    pub id: u32,
    pub capacity: u64,
    /// How far into its first page the bytes start.
    pub head: u64,
    pub read_events: u64,
    pub write_events: u64,
    pub data: Vec<u8>,
}

/// A memfd.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MemfdRec {
    pub id: u32,
    /// Its name as the file system shows it (`memfd:<name>`).
    pub name: Vec<u16>,
    pub mode: u32,
    pub seals: u32,
    pub data: Vec<u8>,
}

/// Credentials (pid, uid, gid).
pub type Cred = (u64, u32, u32);

/// A socket's name: `sun_path`'s bytes, and the path of the socket file a
/// bound socket's path name made (None: an abstract name, or a name whose
/// file is gone or is not this socket's) with the file's permission bits.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AddressRec {
    pub bytes: Vec<u8>,
    pub node: Option<Vec<u16>>,
    pub mode: u16,
}

/// Where a socket is in its life.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum PhaseRec {
    #[default]
    Fresh,
    Listening {
        backlog: u64,
        /// The sockets waiting to be accepted (LX_SOCKETS' ids), oldest
        /// first.
        queue: Vec<u32>,
        cred: Cred,
        arrivals: u64,
    },
    Connected {
        conn: u32,
        side: u32,
    },
}

/// A unix socket (`crate::unix::Socket`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SocketRec {
    pub id: u32,
    /// Linux's SOCK_* number.
    pub kind: u32,
    pub cred: Cred,
    pub address: Option<AddressRec>,
    pub peer_address: Option<AddressRec>,
    pub peer_cred: Option<Cred>,
    pub shutdown: u32,
    pub bound: bool,
    pub released: bool,
    pub phase: PhaseRec,
}

/// One write's bytes on a connection (a stream's partly read: from
/// `at`) and the descriptions it passes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MsgRec {
    pub data: Vec<u8>,
    pub at: u64,
    pub rights: Vec<u32>,
}

/// One direction of a connection: what side i reads.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SideRec {
    pub queue: Vec<MsgRec>,
    pub queued: u64,
    pub shutdown: u32,
    pub open: bool,
    pub arrivals: u64,
    pub room: u64,
}

/// A unix connection.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ConnRec {
    pub id: u32,
    pub kind: u32,
    pub sides: [SideRec; 2],
}

/// An epoll set's entry.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EntryRec {
    pub fd: u64,
    pub desc: u32,
    pub events: u32,
    pub data: u64,
    /// EPOLLET: the object's change count at its last report.
    pub seen: Option<u64>,
    pub disabled: bool,
}

/// An epoll set.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EpollRec {
    pub id: u32,
    pub entries: Vec<EntryRec>,
}

/// Everything the LX_* sections hold.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Linux {
    pub processes: Vec<Process>,
    pub descs: Vec<Desc>,
    pub pipes: Vec<PipeRec>,
    pub memfds: Vec<MemfdRec>,
    pub sockets: Vec<SocketRec>,
    pub conns: Vec<ConnRec>,
    pub epolls: Vec<EpollRec>,
    pub maps: Vec<MapRec>,
    pub inets: Vec<InetRec>,
    pub ptys: Vec<PtyRec>,
    pub inotifies: Vec<InotifyRec>,
}

fn flag(b: bool) -> u32 {
    u32::from(b)
}

fn put_opt(w: &mut Writer, v: Option<u64>) -> Result<(), AllocError> {
    w.u32(flag(v.is_some()))?;
    w.u32(0)?;
    w.u64(v.unwrap_or(0))
}

fn get_opt(r: &mut Reader<'_>) -> Option<u64> {
    let present = r.u32() != 0;
    let _ = r.u32();
    let v = r.u64();
    present.then_some(v)
}

fn put_pending(w: &mut Writer, p: &Pending) -> Result<(), AllocError> {
    w.u64(p.set)?;
    w.u32(p.queue.len() as u32)?;
    w.u32(SIGINFO as u32)?;
    for i in &p.queue {
        w.bytes(i)?;
    }
    Ok(())
}

fn get_pending(r: &mut Reader<'_>) -> Result<Pending, AllocError> {
    let set = r.u64();
    let mut queue = Vec::new();
    for mut i in r.table().iter() {
        queue.try_push(i.array::<SIGINFO>())?;
    }
    Ok(Pending { set, queue })
}

fn put_cred(w: &mut Writer, c: Cred) -> Result<(), AllocError> {
    w.u64(c.0)?;
    w.u32(c.1)?;
    w.u32(c.2)
}

fn get_cred(r: &mut Reader<'_>) -> Cred {
    (r.u64(), r.u32(), r.u32())
}

fn copy(b: &[u8]) -> Result<Vec<u8>, AllocError> {
    let mut v = Vec::new();
    v.try_extend_from_slice(b)?;
    Ok(v)
}

fn put_address(w: &mut Writer, a: &Option<AddressRec>) -> Result<(), AllocError> {
    match a {
        None => w.u32(0),
        Some(a) => {
            w.u32(if a.node.is_some() { 2 } else { 1 })?;
            w.blob(&a.bytes)?;
            w.wide(a.node.as_deref().unwrap_or(&[]))?;
            // Version 2: a socket file's mode.
            if a.node.is_some() { w.u32(u32::from(a.mode)) } else { Ok(()) }
        }
    }
}

fn get_address(r: &mut Reader<'_>) -> Result<Option<AddressRec>, AllocError> {
    let present = r.u32();
    if present == 0 {
        return Ok(None);
    }
    let bytes = copy(r.blob())?;
    let node = r.wide().to_vec()?;
    // A version-1 writer never wrote a socket file (it refused them).
    let mode = if present == 2 && r.version >= 2 { r.u32() as u16 } else { 0 };
    Ok(Some(AddressRec { bytes, node: (present == 2).then_some(node), mode }))
}

/// A nested list: its count, then each item as an entry.
fn put_list<T>(
    w: &mut Writer,
    items: &[T],
    mut each: impl FnMut(&mut Writer, &T) -> Result<(), AllocError>,
) -> Result<(), AllocError> {
    w.u32(items.len() as u32)?;
    for item in items {
        let e = w.begin_entry()?;
        each(w, item)?;
        w.end_entry(e)?;
    }
    Ok(())
}

fn get_list<T>(
    r: &mut Reader<'_>,
    mut each: impl FnMut(&mut Reader<'_>) -> Result<T, AllocError>,
) -> Result<Vec<T>, AllocError> {
    let n = r.u32();
    let mut out = Vec::new();
    for _ in 0..n {
        let Some(mut e) = r.entry() else { break };
        out.try_push(each(&mut e)?)?;
    }
    Ok(out)
}

fn write_thread(w: &mut Writer, t: &Thread) -> Result<(), AllocError> {
    w.u64(t.tid)?;
    w.u64(t.clear_tid)?;
    w.u64(t.robust_list)?;
    w.bytes(&t.comm)?;
    w.u64(t.altstack.0)?;
    w.u32(t.altstack.1)?;
    w.u32(0)?;
    w.u64(t.altstack.2)?;
    w.u64(t.mask)?;
    put_opt(w, t.saved_mask)?;
    w.u64(t.bases.0)?;
    w.u64(t.bases.1)?;
    put_opt(w, t.restart.map(|r| r.0))?;
    w.u64(t.restart.map_or(0, |r| r.1))?;
    put_pending(w, &t.pending)
}

fn read_thread(r: &mut Reader<'_>) -> Result<Thread, AllocError> {
    let tid = r.u64();
    let clear_tid = r.u64();
    let robust_list = r.u64();
    let comm = r.array::<16>();
    let sp = r.u64();
    let flags = r.u32();
    let _ = r.u32();
    let size = r.u64();
    let mask = r.u64();
    let saved_mask = get_opt(r);
    let bases = (r.u64(), r.u64());
    let number = get_opt(r);
    let deadline = r.u64();
    let pending = get_pending(r)?;
    Ok(Thread {
        tid,
        clear_tid,
        robust_list,
        comm,
        altstack: (sp, flags, size),
        mask,
        pending,
        saved_mask,
        bases,
        restart: number.map(|n| (n, deadline)),
    })
}

fn write_process(w: &mut Writer, p: &Process) -> Result<(), AllocError> {
    for v in [p.pid, p.parent, p.sid, p.pgid, p.main_tid] {
        w.u64(v)?;
    }
    w.u32(p.exit_signal)?;
    w.u32(p.umask)?;
    w.u64(p.brk.0)?;
    w.u64(p.brk.1)?;
    w.u32(flag(p.no_new_privs))?;
    w.u32(p.pdeathsig)?;
    w.wide(&p.root)?;
    w.wide(&p.cwd)?;
    w.wide(&p.exe)?;
    w.blob(&p.auxv)?;
    put_opt(w, p.alarm.map(|a| a.0))?;
    w.u64(p.alarm.map_or(0, |a| a.1))?;
    w.table(p.rlimits.len() as u32, 16)?;
    for &(cur, max) in &p.rlimits {
        w.u64(cur)?;
        w.u64(max)?;
    }
    w.table(p.running.len() as u32, 8)?;
    for &pid in &p.running {
        w.u64(pid)?;
    }
    w.table(p.ended.len() as u32, 16)?;
    for &(pid, status) in &p.ended {
        w.u64(pid)?;
        w.u32(status)?;
        w.u32(0)?;
    }
    w.table(p.actions.len() as u32, 32)?;
    for a in &p.actions {
        for &v in a {
            w.u64(v)?;
        }
    }
    put_pending(w, &p.pending)?;
    w.table(p.fds.len() as u32, 12)?;
    for f in &p.fds {
        w.u32(f.fd)?;
        w.u32(f.desc)?;
        w.u32(flag(f.cloexec))?;
    }
    w.blob(&p.lines[0])?;
    w.blob(&p.lines[1])?;
    put_list(w, &p.threads, write_thread)
}

fn read_process(r: &mut Reader<'_>) -> Result<Process, AllocError> {
    let (pid, parent, sid, pgid, main_tid) = (r.u64(), r.u64(), r.u64(), r.u64(), r.u64());
    let exit_signal = r.u32();
    let umask = r.u32();
    let brk = (r.u64(), r.u64());
    let no_new_privs = r.u32() != 0;
    let pdeathsig = r.u32();
    let root = r.wide().to_vec()?;
    let cwd = r.wide().to_vec()?;
    let exe = r.wide().to_vec()?;
    let auxv = copy(r.blob())?;
    let alarm_at = get_opt(r);
    let interval = r.u64();
    let alarm = alarm_at.map(|at| (at, interval));
    let mut rlimits = Vec::new();
    for mut l in r.table().iter() {
        rlimits.try_push((l.u64(), l.u64()))?;
    }
    let mut running = Vec::new();
    for mut c in r.table().iter() {
        running.try_push(c.u64())?;
    }
    let mut ended = Vec::new();
    for mut c in r.table().iter() {
        ended.try_push((c.u64(), c.u32()))?;
    }
    let mut actions = Vec::new();
    for mut a in r.table().iter() {
        actions.try_push([a.u64(), a.u64(), a.u64(), a.u64()])?;
    }
    let pending = get_pending(r)?;
    let mut fds = Vec::new();
    for mut f in r.table().iter() {
        fds.try_push(FdRec { fd: f.u32(), desc: f.u32(), cloexec: f.u32() != 0 })?;
    }
    let lines = [copy(r.blob())?, copy(r.blob())?];
    let threads = get_list(r, read_thread)?;
    Ok(Process {
        pid,
        parent,
        sid,
        pgid,
        main_tid,
        exit_signal,
        brk,
        umask,
        no_new_privs,
        pdeathsig,
        root,
        cwd,
        exe,
        auxv,
        alarm,
        rlimits,
        running,
        ended,
        actions,
        pending,
        threads,
        fds,
        lines,
    })
}

fn write_file(w: &mut Writer, f: &FileRec) -> Result<(), AllocError> {
    w.u32(f.memfd)?;
    let bits = flag(f.dir)
        | flag(f.readable) << 1
        | flag(f.writable) << 2
        | flag(f.path_only) << 3
        | flag(f.append) << 4;
    w.u32(bits)?;
    w.u32(f.access)?;
    w.u64(f.position)?;
    w.u64(f.cursor)?;
    w.wide(&f.path)?;
    w.u32(flag(f.cursor_last.is_some()))?;
    w.wide(f.cursor_last.as_deref().unwrap_or(&[]))
}

fn read_file(r: &mut Reader<'_>) -> Result<FileRec, AllocError> {
    let memfd = r.u32();
    let bits = r.u32();
    let access = r.u32();
    let position = r.u64();
    let cursor = r.u64();
    let path = r.wide().to_vec()?;
    let has_last = r.u32() != 0;
    let last = r.wide().to_vec()?;
    Ok(FileRec {
        path,
        memfd,
        dir: bits & 1 != 0,
        readable: bits & 2 != 0,
        writable: bits & 4 != 0,
        path_only: bits & 8 != 0,
        append: bits & 16 != 0,
        position,
        cursor,
        cursor_last: has_last.then_some(last),
        access,
    })
}

fn write_map(w: &mut Writer, m: &MapRec) -> Result<(), AllocError> {
    w.u32(m.object)?;
    w.u32(flag(m.shared) | flag(m.writes) << 1)?;
    w.u64(m.size)?;
    write_file(w, &m.file)
}

fn read_map(r: &mut Reader<'_>) -> Result<MapRec, AllocError> {
    let object = r.u32();
    let bits = r.u32();
    let size = r.u64();
    let file = read_file(r)?;
    Ok(MapRec { object, size, shared: bits & 1 != 0, writes: bits & 2 != 0, file })
}

fn write_inet(w: &mut Writer, s: &InetRec) -> Result<(), AllocError> {
    w.u32(s.id)?;
    w.u32(s.family)?;
    w.u32(s.phase)?;
    w.u32(s.error)?;
    w.u32(flag(s.shut_read) | flag(s.shut_write) << 1)?;
    w.u32(0)?;
    w.u64(s.taken)?;
    let o = &s.options;
    for v in [o.reuseaddr, o.keepalive, o.reuseport, o.broadcast, o.nodelay, o.v6only] {
        w.u32(v)?;
    }
    put_opt(w, o.sndbuf.map(u64::from))?;
    put_opt(w, o.rcvbuf.map(u64::from))?;
    w.bytes(&o.linger)?;
    w.bytes(&o.rcvtimeo)?;
    w.bytes(&o.sndtimeo)?;
    super::sockets::write_entry(w, &s.entry)
}

/// A TCP socket; None: damaged (its kernel socket cannot be read).
fn read_inet(r: &mut Reader<'_>) -> Result<Option<InetRec>, AllocError> {
    let (id, family, phase, error) = (r.u32(), r.u32(), r.u32(), r.u32());
    let bits = r.u32();
    let _ = r.u32();
    let taken = r.u64();
    let mut v = [0u32; 6];
    for x in &mut v {
        *x = r.u32();
    }
    let sndbuf = get_opt(r).map(|v| v as u32);
    let rcvbuf = get_opt(r).map(|v| v as u32);
    let options = InetOptions {
        reuseaddr: v[0],
        keepalive: v[1],
        reuseport: v[2],
        broadcast: v[3],
        nodelay: v[4],
        v6only: v[5],
        sndbuf,
        rcvbuf,
        linger: r.array(),
        rcvtimeo: r.array(),
        sndtimeo: r.array(),
    };
    let entry = match super::sockets::read_entry(r) {
        Ok(e) => e,
        Err(Some(e)) => return Err(e),
        Err(None) => return Ok(None),
    };
    Ok(Some(InetRec {
        id,
        family,
        phase,
        options,
        error,
        shut_read: bits & 1 != 0,
        shut_write: bits & 2 != 0,
        taken,
        entry,
    }))
}

fn write_pty(w: &mut Writer, p: &PtyRec) -> Result<(), AllocError> {
    w.u32(p.id)?;
    w.u32(p.number)?;
    w.u32(flag(p.locked) | flag(p.listed) << 1 | flag(p.literal) << 2)?;
    w.u32(u32::from(p.line_discipline))?;
    w.u64(p.session)?;
    w.u64(p.pgrp)?;
    w.u64(p.changes)?;
    for f in p.flags {
        w.u32(f)?;
    }
    w.bytes(&p.cc)?;
    for v in p.size {
        w.u32(u32::from(v))?;
    }
    w.blob(&p.line)?;
    w.u32(p.lines.len() as u32)?;
    for l in &p.lines {
        w.blob(l)?;
    }
    w.blob(&p.raw)?;
    w.blob(&p.out)
}

fn read_pty(r: &mut Reader<'_>) -> Result<PtyRec, AllocError> {
    let (id, number, bits) = (r.u32(), r.u32(), r.u32());
    let line_discipline = r.u32() as u8;
    let (session, pgrp, changes) = (r.u64(), r.u64(), r.u64());
    let flags = [r.u32(), r.u32(), r.u32(), r.u32()];
    let cc = r.array();
    let size = [r.u32() as u16, r.u32() as u16, r.u32() as u16, r.u32() as u16];
    let line = copy(r.blob())?;
    let mut lines = Vec::new();
    for _ in 0..r.u32() {
        lines.try_push(copy(r.blob())?)?;
    }
    Ok(PtyRec {
        id,
        number,
        locked: bits & 1 != 0,
        listed: bits & 2 != 0,
        literal: bits & 4 != 0,
        session,
        pgrp,
        changes,
        flags,
        line_discipline,
        cc,
        size,
        line,
        lines,
        raw: copy(r.blob())?,
        out: copy(r.blob())?,
    })
}

fn write_inotify(w: &mut Writer, i: &InotifyRec) -> Result<(), AllocError> {
    w.u32(i.id)?;
    w.u32(i.next_wd)?;
    put_opt(w, i.last)?;
    w.u32(i.watches.len() as u32)?;
    for (wd, path, mask) in &i.watches {
        w.u32(*wd)?;
        w.u32(*mask)?;
        w.wide(path)?;
    }
    w.blob(&i.queue)
}

fn read_inotify(r: &mut Reader<'_>) -> Result<InotifyRec, AllocError> {
    let (id, next_wd) = (r.u32(), r.u32());
    let last = get_opt(r);
    let mut watches = Vec::new();
    for _ in 0..r.u32() {
        let (wd, mask) = (r.u32(), r.u32());
        let path = r.wide().to_vec()?;
        watches.try_push((wd, path, mask))?;
    }
    Ok(InotifyRec { id, next_wd, watches, queue: copy(r.blob())?, last })
}

fn write_desc(w: &mut Writer, d: &Desc) -> Result<(), AllocError> {
    w.u32(d.id)?;
    w.u32(flag(d.nonblock))?;
    match &d.what {
        What::Console(s) => {
            w.u32(kind::CONSOLE)?;
            w.u32(*s)
        }
        What::PipeRead(p) => {
            w.u32(kind::PIPE_READ)?;
            w.u32(*p)
        }
        What::PipeWrite(p) => {
            w.u32(kind::PIPE_WRITE)?;
            w.u32(*p)
        }
        What::File(f) => {
            w.u32(kind::FILE)?;
            write_file(w, f)
        }
        What::Device { kind: k, readable, writable } => {
            w.u32(kind::DEVICE)?;
            w.u32(*k)?;
            w.u32(flag(*readable) | flag(*writable) << 1)
        }
        What::Epoll(e) => {
            w.u32(kind::EPOLL)?;
            w.u32(*e)
        }
        What::Unix { socket, options } => {
            w.u32(kind::UNIX)?;
            w.u32(*socket)?;
            w.u32(options.passcred)?;
            put_opt(w, options.sndbuf.map(u64::from))?;
            put_opt(w, options.rcvbuf.map(u64::from))?;
            w.bytes(&options.rcvtimeo)?;
            w.bytes(&options.sndtimeo)
        }
        What::EventFd { value, semaphore, changes } => {
            w.u32(kind::EVENTFD)?;
            w.u32(flag(*semaphore))?;
            w.u64(*value)?;
            w.u64(*changes)
        }
        What::TimerFd { realtime, clock, next, interval, ticks, changes } => {
            w.u32(kind::TIMERFD)?;
            w.u32(flag(*realtime))?;
            w.u64(*clock)?;
            put_opt(w, *next)?;
            w.u64(*interval)?;
            w.u64(*ticks)?;
            w.u64(*changes)
        }
        What::Inet(i) => {
            w.u32(kind::INET)?;
            w.u32(*i)
        }
        What::Pty { pty, master } => {
            w.u32(kind::PTY)?;
            w.u32(*pty)?;
            w.u32(flag(*master))
        }
        What::PidFd { pid, ended } => {
            w.u32(kind::PIDFD)?;
            w.u64(*pid)?;
            w.u32(flag(*ended))
        }
        What::Inotify(i) => {
            w.u32(kind::INOTIFY)?;
            w.u32(*i)
        }
    }
}

/// A description; None for a kind this kernel does not know (the record
/// is then refused: a description lost is state lost).
fn read_desc(r: &mut Reader<'_>) -> Result<Option<Desc>, AllocError> {
    let id = r.u32();
    let nonblock = r.u32() != 0;
    let what = match r.u32() {
        kind::CONSOLE => What::Console(r.u32()),
        kind::PIPE_READ => What::PipeRead(r.u32()),
        kind::PIPE_WRITE => What::PipeWrite(r.u32()),
        kind::FILE => What::File(read_file(r)?),
        kind::DEVICE => {
            let k = r.u32();
            let bits = r.u32();
            What::Device { kind: k, readable: bits & 1 != 0, writable: bits & 2 != 0 }
        }
        kind::EPOLL => What::Epoll(r.u32()),
        kind::UNIX => {
            let socket = r.u32();
            let passcred = r.u32();
            let sndbuf = get_opt(r).map(|v| v as u32);
            let rcvbuf = get_opt(r).map(|v| v as u32);
            let rcvtimeo = r.array::<16>();
            let sndtimeo = r.array::<16>();
            What::Unix {
                socket,
                options: UnixOptions { passcred, sndbuf, rcvbuf, rcvtimeo, sndtimeo },
            }
        }
        kind::EVENTFD => {
            let semaphore = r.u32() != 0;
            What::EventFd { semaphore, value: r.u64(), changes: r.u64() }
        }
        kind::TIMERFD => {
            let realtime = r.u32() != 0;
            let clock = r.u64();
            let next = get_opt(r);
            What::TimerFd {
                realtime,
                clock,
                next,
                interval: r.u64(),
                ticks: r.u64(),
                changes: r.u64(),
            }
        }
        kind::INET => What::Inet(r.u32()),
        kind::PTY => What::Pty { pty: r.u32(), master: r.u32() != 0 },
        kind::PIDFD => What::PidFd { pid: r.u64(), ended: r.u32() != 0 },
        kind::INOTIFY => What::Inotify(r.u32()),
        _ => return Ok(None),
    };
    Ok(Some(Desc { id, nonblock, what }))
}

fn write_socket(w: &mut Writer, s: &SocketRec) -> Result<(), AllocError> {
    w.u32(s.id)?;
    w.u32(s.kind)?;
    put_cred(w, s.cred)?;
    w.u32(s.shutdown)?;
    w.u32(flag(s.bound) | flag(s.released) << 1)?;
    put_address(w, &s.address)?;
    put_address(w, &s.peer_address)?;
    w.u32(flag(s.peer_cred.is_some()))?;
    w.u32(0)?;
    put_cred(w, s.peer_cred.unwrap_or_default())?;
    match &s.phase {
        PhaseRec::Fresh => w.u32(0),
        PhaseRec::Listening { backlog, queue, cred, arrivals } => {
            w.u32(1)?;
            w.u64(*backlog)?;
            put_cred(w, *cred)?;
            w.u64(*arrivals)?;
            w.table(queue.len() as u32, 4)?;
            for &q in queue {
                w.u32(q)?;
            }
            Ok(())
        }
        PhaseRec::Connected { conn, side } => {
            w.u32(2)?;
            w.u32(*conn)?;
            w.u32(*side)
        }
    }
}

fn read_socket(r: &mut Reader<'_>) -> Result<Option<SocketRec>, AllocError> {
    let id = r.u32();
    let kind = r.u32();
    let cred = get_cred(r);
    let shutdown = r.u32();
    let bits = r.u32();
    let address = get_address(r)?;
    let peer_address = get_address(r)?;
    let has_peer = r.u32() != 0;
    let _ = r.u32();
    let peer = get_cred(r);
    let phase = match r.u32() {
        0 => PhaseRec::Fresh,
        1 => {
            let backlog = r.u64();
            let cred = get_cred(r);
            let arrivals = r.u64();
            let mut queue = Vec::new();
            for mut q in r.table().iter() {
                queue.try_push(q.u32())?;
            }
            PhaseRec::Listening { backlog, queue, cred, arrivals }
        }
        2 => PhaseRec::Connected { conn: r.u32(), side: r.u32() },
        _ => return Ok(None),
    };
    Ok(Some(SocketRec {
        id,
        kind,
        cred,
        address,
        peer_address,
        peer_cred: has_peer.then_some(peer),
        shutdown,
        bound: bits & 1 != 0,
        released: bits & 2 != 0,
        phase,
    }))
}

fn write_conn(w: &mut Writer, c: &ConnRec) -> Result<(), AllocError> {
    w.u32(c.id)?;
    w.u32(c.kind)?;
    for s in &c.sides {
        w.u64(s.queued)?;
        w.u64(s.arrivals)?;
        w.u64(s.room)?;
        w.u32(s.shutdown)?;
        w.u32(flag(s.open))?;
        put_list(w, &s.queue, |w, m| {
            w.u64(m.at)?;
            w.blob(&m.data)?;
            w.table(m.rights.len() as u32, 4)?;
            for &d in &m.rights {
                w.u32(d)?;
            }
            Ok(())
        })?;
    }
    Ok(())
}

fn read_conn(r: &mut Reader<'_>) -> Result<ConnRec, AllocError> {
    let id = r.u32();
    let kind = r.u32();
    let mut sides: [SideRec; 2] = Default::default();
    for s in sides.iter_mut() {
        s.queued = r.u64();
        s.arrivals = r.u64();
        s.room = r.u64();
        s.shutdown = r.u32();
        s.open = r.u32() != 0;
        s.queue = get_list(r, |m| {
            let at = m.u64();
            let data = copy(m.blob())?;
            let mut rights = Vec::new();
            for mut d in m.table().iter() {
                rights.try_push(d.u32())?;
            }
            Ok(MsgRec { data, at, rights })
        })?;
    }
    Ok(ConnRec { id, kind, sides })
}

fn write_epoll(w: &mut Writer, e: &EpollRec) -> Result<(), AllocError> {
    w.u32(e.id)?;
    w.u32(0)?;
    put_list(w, &e.entries, |w, x| {
        w.u64(x.fd)?;
        w.u32(x.desc)?;
        w.u32(x.events)?;
        w.u64(x.data)?;
        put_opt(w, x.seen)?;
        w.u32(flag(x.disabled))
    })
}

fn read_epoll(r: &mut Reader<'_>) -> Result<EpollRec, AllocError> {
    let id = r.u32();
    let _ = r.u32();
    let entries = get_list(r, |x| {
        let fd = x.u64();
        let desc = x.u32();
        let events = x.u32();
        let data = x.u64();
        let seen = get_opt(x);
        Ok(EntryRec { fd, desc, events, data, seen, disabled: x.u32() != 0 })
    })?;
    Ok(EpollRec { id, entries })
}

/// Starts one of the LX_* sections (version 1, REQUIRED).
fn section(w: &mut Writer, tag: u32) -> Result<(), AllocError> {
    w.section(tag, super::programs::version_of(tag), REQUIRED)
}

impl Linux {
    pub fn is_empty(&self) -> bool {
        self.processes.is_empty()
    }

    /// Writes the LX_* sections that have anything (none without a Linux
    /// process: a record without them goes to a kernel that predates
    /// them).
    pub fn write(&self, w: &mut Writer) -> Result<(), AllocError> {
        if self.processes.is_empty() {
            return Ok(());
        }
        section(w, tag::LX_PROCESSES)?;
        for p in &self.processes {
            let e = w.begin_entry()?;
            write_process(w, p)?;
            w.end_entry(e)?;
        }
        fn each<T>(
            w: &mut Writer,
            tag: u32,
            items: &[T],
            f: fn(&mut Writer, &T) -> Result<(), AllocError>,
        ) -> Result<(), AllocError> {
            if items.is_empty() {
                return Ok(());
            }
            section(w, tag)?;
            for item in items {
                let e = w.begin_entry()?;
                f(w, item)?;
                w.end_entry(e)?;
            }
            Ok(())
        }
        each(w, tag::LX_FILES, &self.descs, write_desc)?;
        each(w, tag::LX_PIPES, &self.pipes, |w, p| {
            w.u32(p.id)?;
            w.u32(0)?;
            w.u64(p.capacity)?;
            w.u64(p.head)?;
            w.u64(p.read_events)?;
            w.u64(p.write_events)?;
            w.blob(&p.data)
        })?;
        each(w, tag::LX_MEMFDS, &self.memfds, |w, m| {
            w.u32(m.id)?;
            w.u32(m.mode)?;
            w.u32(m.seals)?;
            w.u32(0)?;
            w.wide(&m.name)?;
            w.blob(&m.data)
        })?;
        // LX_SOCKETS: a version-1 reader misreads a socket file's entry
        // (the mode after its path).
        if !self.sockets.is_empty() {
            let named = self.sockets.iter().any(|s| {
                [&s.address, &s.peer_address]
                    .iter()
                    .any(|a| a.as_ref().is_some_and(|a| a.node.is_some()))
            });
            let must_read = super::version::kind_of(tag::LX_SOCKETS).map_or(0, |k| k.must_read);
            w.section_needing(
                tag::LX_SOCKETS,
                super::programs::version_of(tag::LX_SOCKETS),
                REQUIRED,
                if named { must_read.max(2) } else { must_read },
            )?;
            for s in &self.sockets {
                let e = w.begin_entry()?;
                write_socket(w, s)?;
                w.end_entry(e)?;
            }
        }
        each(w, tag::LX_CONNECTIONS, &self.conns, write_conn)?;
        each(w, tag::LX_EPOLLS, &self.epolls, write_epoll)?;
        each(w, tag::LX_MAPS, &self.maps, write_map)?;
        each(w, tag::LX_INET, &self.inets, write_inet)?;
        each(w, tag::LX_PTYS, &self.ptys, write_pty)?;
        each(w, tag::LX_INOTIFY, &self.inotifies, write_inotify)
    }

    /// The LX_* sections of `rec` (empty when it has none). A description
    /// or socket of a kind this kernel does not know is damage: refused.
    pub fn read(rec: &Record<'_>) -> Result<Linux, ReadError> {
        let mut l = Linux::default();
        fn each(
            rec: &Record<'_>,
            tag: u32,
            mut f: impl FnMut(&mut Reader<'_>) -> Result<(), ReadError>,
        ) -> Result<(), ReadError> {
            let Some(mut r) = rec.section(tag) else { return Ok(()) };
            while let Some(mut e) = r.entry() {
                f(&mut e)?;
            }
            Ok(())
        }
        each(rec, tag::LX_PROCESSES, |e| Ok(l.processes.try_push(read_process(e)?)?))?;
        each(rec, tag::LX_FILES, |e| {
            let d = read_desc(e)?.ok_or(ReadError::Unknown(tag::LX_FILES))?;
            Ok(l.descs.try_push(d)?)
        })?;
        each(rec, tag::LX_PIPES, |e| {
            let id = e.u32();
            let _ = e.u32();
            let (capacity, head, read_events, write_events) = (e.u64(), e.u64(), e.u64(), e.u64());
            let data = copy(e.blob())?;
            Ok(l.pipes.try_push(PipeRec { id, capacity, head, read_events, write_events, data })?)
        })?;
        each(rec, tag::LX_MEMFDS, |e| {
            let (id, mode, seals) = (e.u32(), e.u32(), e.u32());
            let _ = e.u32();
            let name = e.wide().to_vec()?;
            let data = copy(e.blob())?;
            Ok(l.memfds.try_push(MemfdRec { id, name, mode, seals, data })?)
        })?;
        each(rec, tag::LX_SOCKETS, |e| {
            let s = read_socket(e)?.ok_or(ReadError::Unknown(tag::LX_SOCKETS))?;
            Ok(l.sockets.try_push(s)?)
        })?;
        each(rec, tag::LX_CONNECTIONS, |e| Ok(l.conns.try_push(read_conn(e)?)?))?;
        each(rec, tag::LX_EPOLLS, |e| Ok(l.epolls.try_push(read_epoll(e)?)?))?;
        each(rec, tag::LX_MAPS, |e| Ok(l.maps.try_push(read_map(e)?)?))?;
        each(rec, tag::LX_INET, |e| {
            let s = read_inet(e)?.ok_or(ReadError::Unknown(tag::LX_INET))?;
            Ok(l.inets.try_push(s)?)
        })?;
        each(rec, tag::LX_PTYS, |e| Ok(l.ptys.try_push(read_pty(e)?)?))?;
        each(rec, tag::LX_INOTIFY, |e| Ok(l.inotifies.try_push(read_inotify(e)?)?))?;
        Ok(l)
    }
}

/// Why the LX_* sections could not be read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReadError {
    NoMemory,
    /// A kind this kernel does not know in the section with this tag.
    Unknown(u32),
}

impl From<AllocError> for ReadError {
    fn from(_: AllocError) -> Self {
        ReadError::NoMemory
    }
}

#[cfg(test)]
mod tests {
    use super::super::record;
    use super::*;

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().collect()
    }

    fn sample() -> Linux {
        let mut info = [0u8; SIGINFO];
        info[0] = 10;
        info[16] = 7;
        let thread = Thread {
            tid: 44,
            clear_tid: 0x7000_0010,
            robust_list: 0x7000_0020,
            comm: *b"carry_test\0\0\0\0\0\0",
            altstack: (0x5000_0000, 0, 16384),
            mask: 1 << 9,
            pending: Pending { set: 1 << 11, queue: vec![info] },
            saved_mask: Some(0x55),
            bases: (0x4010_0000, 0),
            restart: Some((35, 9_000_000_000)),
        };
        Linux {
            processes: vec![Process {
                pid: 40,
                parent: 0,
                sid: 40,
                pgid: 40,
                main_tid: 41,
                exit_signal: 17,
                brk: (0x60_0000, 0x62_0000),
                umask: 0o27,
                no_new_privs: true,
                pdeathsig: 9,
                root: wide(""),
                cwd: wide("\\lx"),
                exe: wide("\\lx\\carry_test"),
                auxv: vec![1, 2, 3, 4, 5],
                alarm: Some((5_000_000_000, 0)),
                rlimits: vec![(512, 4096), (u64::MAX, u64::MAX)],
                running: vec![48],
                ended: vec![(52, 0x300)],
                actions: vec![[0x40_1000, 0x0400_0000, 0x40_2000, 0], [0, 0, 0, 0]],
                pending: Pending { set: 1 << 9, queue: vec![info, info] },
                threads: vec![
                    thread.clone(),
                    Thread { tid: 46, saved_mask: None, restart: None, ..thread },
                ],
                fds: vec![
                    FdRec { fd: 0, desc: 1, cloexec: false },
                    FdRec { fd: 7, desc: 2, cloexec: true },
                ],
                lines: [b"half a li".to_vec(), Vec::new()],
            }],
            descs: vec![
                Desc { id: 1, nonblock: false, what: What::Console(1) },
                Desc { id: 2, nonblock: true, what: What::PipeWrite(1) },
                Desc {
                    id: 3,
                    nonblock: false,
                    what: What::File(FileRec {
                        path: Vec::new(),
                        memfd: 1,
                        readable: true,
                        writable: true,
                        append: true,
                        position: 3,
                        cursor: 2,
                        cursor_last: Some(wide("b")),
                        access: 3,
                        ..FileRec::default()
                    }),
                },
                Desc {
                    id: 4,
                    nonblock: false,
                    what: What::Unix {
                        socket: 2,
                        options: UnixOptions {
                            passcred: 1,
                            sndbuf: Some(4096),
                            rcvbuf: None,
                            rcvtimeo: [3; 16],
                            sndtimeo: [0; 16],
                        },
                    },
                },
                Desc {
                    id: 5,
                    nonblock: false,
                    what: What::TimerFd {
                        realtime: false,
                        clock: 1,
                        next: Some(9_000),
                        interval: 0,
                        ticks: 2,
                        changes: 4,
                    },
                },
                Desc {
                    id: 6,
                    nonblock: false,
                    what: What::EventFd { value: 5, semaphore: true, changes: 1 },
                },
                Desc {
                    id: 7,
                    nonblock: false,
                    what: What::Device { kind: 4, readable: true, writable: false },
                },
                Desc { id: 8, nonblock: false, what: What::Epoll(1) },
                Desc { id: 9, nonblock: true, what: What::Inet(1) },
                Desc { id: 10, nonblock: false, what: What::Inet(2) },
                Desc { id: 11, nonblock: false, what: What::Pty { pty: 1, master: true } },
                Desc { id: 12, nonblock: true, what: What::Pty { pty: 1, master: false } },
                Desc { id: 13, nonblock: false, what: What::PidFd { pid: 12, ended: false } },
                Desc { id: 14, nonblock: true, what: What::PidFd { pid: 20, ended: true } },
                Desc { id: 15, nonblock: true, what: What::Inotify(1) },
            ],
            pipes: vec![PipeRec {
                id: 1,
                capacity: 65536,
                head: 11,
                read_events: 3,
                write_events: 1,
                data: b"in the pipe".to_vec(),
            }],
            memfds: vec![MemfdRec {
                id: 1,
                name: wide("memfd:carry"),
                mode: 0o777,
                seals: 1,
                data: b"memfd contents".to_vec(),
            }],
            sockets: vec![
                SocketRec {
                    id: 1,
                    kind: 1,
                    cred: (40, 1000, 1000),
                    address: Some(AddressRec { bytes: b"\0gala".to_vec(), node: None, mode: 0 }),
                    bound: true,
                    phase: PhaseRec::Listening {
                        backlog: 4,
                        queue: vec![3],
                        cred: (40, 1000, 1000),
                        arrivals: 1,
                    },
                    ..SocketRec::default()
                },
                SocketRec {
                    id: 2,
                    kind: 1,
                    cred: (40, 1000, 1000),
                    peer_address: Some(AddressRec {
                        bytes: b"/tmp/s\0".to_vec(),
                        node: Some(wide("\\tmp\\s")),
                        mode: 0o755,
                    }),
                    peer_cred: Some((40, 0, 0)),
                    shutdown: 1,
                    phase: PhaseRec::Connected { conn: 1, side: 0 },
                    ..SocketRec::default()
                },
            ],
            conns: vec![ConnRec {
                id: 1,
                kind: 1,
                sides: [
                    SideRec {
                        queue: vec![
                            MsgRec { data: b"queued".to_vec(), at: 2, rights: Vec::new() },
                            MsgRec { data: b"+fd".to_vec(), at: 0, rights: vec![2, 3] },
                        ],
                        queued: 521,
                        shutdown: 0,
                        open: true,
                        arrivals: 2,
                        room: 1,
                    },
                    SideRec { open: false, shutdown: 3, ..SideRec::default() },
                ],
            }],
            epolls: vec![EpollRec {
                id: 1,
                entries: vec![
                    EntryRec { fd: 3, desc: 2, events: 1, data: 0xa, seen: None, disabled: false },
                    EntryRec {
                        fd: 9,
                        desc: 6,
                        events: 0x8000_0001,
                        data: 0xe,
                        seen: Some(4),
                        disabled: true,
                    },
                ],
            }],
            inotifies: vec![InotifyRec {
                id: 1,
                next_wd: 3,
                watches: vec![(1, wide("\\lx"), 0x302), (2, wide("\\"), 0x100)],
                queue: vec![1, 0, 0, 0, 0, 1, 0, 0],
                last: Some(0),
            }],
            ptys: vec![
                PtyRec {
                    id: 1,
                    number: 3,
                    listed: true,
                    session: 9,
                    pgrp: 10,
                    changes: 17,
                    flags: [0x500, 5, 0xbf, 0x8a3b],
                    cc: [3; lx_abi::termios::NCCS],
                    size: [40, 100, 0, 0],
                    line: b"partial".to_vec(),
                    lines: vec![b"one\n".to_vec(), Vec::new()],
                    out: b"ready\r\n".to_vec(),
                    literal: true,
                    ..PtyRec::default()
                },
                PtyRec {
                    id: 2,
                    number: 4,
                    locked: true,
                    raw: b"raw".to_vec(),
                    ..PtyRec::default()
                },
            ],
            inets: vec![
                InetRec {
                    id: 1,
                    family: 2,
                    phase: inet_phase::LISTENING,
                    options: InetOptions {
                        reuseaddr: 1,
                        keepalive: 1,
                        rcvbuf: Some(32768),
                        linger: [1, 0, 0, 0, 5, 0, 0, 0],
                        rcvtimeo: [7; 16],
                        ..InetOptions::default()
                    },
                    taken: 2,
                    entry: Some(crate::net::tcp::CarriedEntry {
                        local: crate::net::tcp::Addr::v4([127, 0, 0, 1], 40000),
                        kind: crate::net::tcp::CarriedKind::Bound,
                    }),
                    ..InetRec::default()
                },
                InetRec {
                    id: 2,
                    family: 2,
                    phase: inet_phase::FRESH,
                    options: InetOptions {
                        nodelay: 1,
                        sndbuf: Some(4096),
                        ..InetOptions::default()
                    },
                    error: 111,
                    shut_write: true,
                    ..InetRec::default()
                },
            ],
            maps: vec![
                MapRec {
                    object: 7,
                    size: 0x3000,
                    shared: false,
                    writes: false,
                    file: FileRec {
                        path: wide("\\lib\\x86_64-linux-gnu\\libc.so.6"),
                        readable: true,
                        access: 1,
                        ..FileRec::default()
                    },
                },
                MapRec {
                    object: 9,
                    size: 0x2000,
                    shared: true,
                    writes: true,
                    file: FileRec {
                        memfd: 1,
                        readable: true,
                        writable: true,
                        access: 3,
                        ..FileRec::default()
                    },
                },
            ],
        }
    }

    #[test]
    fn linux_state_round_trips() {
        let l = sample();
        let mut w = Writer::new(1).unwrap();
        l.write(&mut w).unwrap();
        let bytes = w.finish().unwrap();
        let rec = record::parse(&bytes).unwrap();
        for t in [
            tag::LX_PROCESSES,
            tag::LX_FILES,
            tag::LX_PIPES,
            tag::LX_MEMFDS,
            tag::LX_SOCKETS,
            tag::LX_CONNECTIONS,
            tag::LX_EPOLLS,
            tag::LX_MAPS,
            tag::LX_INET,
            tag::LX_PTYS,
            tag::LX_INOTIFY,
        ] {
            assert!(rec.section(t).is_some(), "section {t}");
        }
        assert_eq!(Linux::read(&rec).unwrap(), l);
    }

    #[test]
    fn nothing_is_written_without_a_linux_process() {
        let mut w = Writer::new(1).unwrap();
        Linux::default().write(&mut w).unwrap();
        let bytes = w.finish().unwrap();
        let rec = record::parse(&bytes).unwrap();
        assert_eq!(rec.sections().count(), 0);
        assert!(Linux::read(&rec).unwrap().is_empty());
        // Only the sections with state: a process with a console alone.
        let l = Linux {
            processes: sample().processes,
            descs: vec![Desc { id: 1, nonblock: false, what: What::Console(1) }],
            ..Linux::default()
        };
        let mut w = Writer::new(1).unwrap();
        l.write(&mut w).unwrap();
        let bytes = w.finish().unwrap();
        let rec = record::parse(&bytes).unwrap();
        assert_eq!(rec.sections().count(), 2);
        assert!(rec.section(tag::LX_PIPES).is_none());
        assert_eq!(Linux::read(&rec).unwrap(), l);
    }

    #[test]
    fn an_unknown_kind_is_refused() {
        let mut w = Writer::new(1).unwrap();
        w.section(tag::LX_FILES, 1, REQUIRED).unwrap();
        let e = w.begin_entry().unwrap();
        w.u32(1).unwrap();
        w.u32(0).unwrap();
        w.u32(99).unwrap();
        w.end_entry(e).unwrap();
        let bytes = w.finish().unwrap();
        let rec = record::parse(&bytes).unwrap();
        assert_eq!(Linux::read(&rec), Err(ReadError::Unknown(tag::LX_FILES)));
    }

    #[test]
    fn a_damaged_process_reads_as_zeros_not_a_panic() {
        let l = sample();
        let mut w = Writer::new(1).unwrap();
        l.write(&mut w).unwrap();
        let bytes = w.finish().unwrap();
        // Every truncation of the first entry's body: the reader stops
        // where the data does.
        let rec = record::parse(&bytes).unwrap();
        let mut r = rec.section(tag::LX_PROCESSES).unwrap();
        let e = r.entry().unwrap();
        let body = e.rest();
        for n in 0..body.len() {
            let mut w = Writer::new(1).unwrap();
            w.section(tag::LX_PROCESSES, 1, REQUIRED).unwrap();
            let at = w.begin_entry().unwrap();
            w.bytes(&body[..n]).unwrap();
            w.end_entry(at).unwrap();
            let bytes = w.finish().unwrap();
            let rec = record::parse(&bytes).unwrap();
            let _ = Linux::read(&rec);
        }
    }
}
