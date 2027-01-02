//! Linux processes across a live kernel handover (ROADMAP LX "Next" 8,
//! layer 1; ARCHITECTURE "Linux programs across a handover"): stopping
//! their threads at a point a call can be made again from, writing down
//! their own state (`handover::linux`'s sections) and building it again
//! in the next kernel. What the core carries for every process (address
//! space, threads' registers, token) is `handover::carry`'s.
//!
//! **Stopping.** The handover's collect calls `stop(true)` once threads
//! returning to user mode are held (`thread::hold_for_handover`): the
//! flag is set, then every Linux thread blocked in a wait (`lx::wait`,
//! the one way a Linux call blocks) is woken, and a wait begun later
//! sees the flag. The wait returns EINTR; `dispatch` finds no signal to
//! deliver and rewinds the call (`rewind`: the registers of the
//! `syscall` again, as Linux's freezer makes a call again, a transparent
//! restart), so the thread is held on its way back to user mode and
//! carried as a thread in user mode. A call made again keeps its first
//! deadline (`LxThread::restart`, `Call::deadline_after`): a 3 s
//! nanosleep stopped after 1 s sleeps 2 more. What Linux reports for a
//! signal instead is what a signal gives (a write that moved some bytes
//! returns their count). A thread blocked elsewhere (an NT wait through
//! `lx::ntio`, a vfork parent) refuses the handover; so does anything
//! below not carried soundly (`collect`'s refusals name it).
//!
//! **Observability.** Each process carried is logged with its counts
//! (`handover: carrying Linux process P (name): T thread(s), F fd(s), ...`)
//! and the totals; a refusal names the process and what it holds; the
//! next kernel logs what it rebuilt.

use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

use lx_abi::signal::{KSigaction, SigSet, Siginfo};

use super::dispatch::{Call, Result};
use super::errno::{EFAULT, EPERM};
use super::file::{Cursor, DeviceKind, OpenFile};
use super::signal::{Pending, Signals, ThreadSignals};
use super::state::{self, Fd, LxProcess, LxThread, Object, Pipe, PipeState, Slot, Stream};
use crate::fs::ramfs::{self, NodeId};
use crate::handover::linux::{self as rec, Desc, FileRec, Linux, What};
use crate::mm::heap::{AllocError, KArc, TryVec, try_box};
use crate::nt::object::{ObjectBody, ObjectRef};
use crate::nt::platform::{self, UserRegs};
use crate::nt::process::Process;
use crate::nt::section::Section;
use crate::nt::status::NtStatus;
use crate::sync::IrqMutex;
use crate::unix::{self, CarriedPhase, ConnHandle, Cred, Right, Socket};

/// gala's own calls (ENOSYS on Linux): ask for a kernel handover (a test
/// program's, as NT's GalaRequestHandover), and the last one's
/// generation and pause (GalaHandoverPause).
pub const GALA_REQUEST_HANDOVER: u32 = 0x7f5a;
pub const GALA_HANDOVER_PAUSE: u32 = 0x7f5b;

static STOP: AtomicBool = AtomicBool::new(false);

/// Whether a kernel handover is stopping the programs (a Linux wait
/// returns EINTR and its call is made again).
pub fn stopping() -> bool {
    STOP.load(Ordering::SeqCst)
}

/// Starts (or ends: the handover refused, or done) stopping the Linux
/// threads: the flag first, then every sleeper woken (a wait begun after
/// the flag sees it: `lx::wait::block`).
pub fn stop(on: bool) {
    STOP.store(on, Ordering::SeqCst);
    if !on {
        return;
    }
    state::each(|p| {
        let s = p.signals.lock();
        for (_, t) in s.threads() {
            if let Some(w) = t.sleeper {
                platform::wake(w);
            }
        }
    });
}

/// Call `number` (first argument `arg0`) returned EINTR: if a handover
/// stopped it (no signal to deliver, the process not ending), the
/// registers that make it again, its deadline kept for then.
pub fn rewind(call: &Call<'_>, number: u64, arg0: u64, deadline: Option<u64>) -> Option<UserRegs> {
    if !stopping() || super::wait::ending(call) {
        return None;
    }
    {
        let mut s = call.lx.signals.lock();
        if s.deliverable(call.tid).is_some() {
            return None;
        }
        // rt_sigsuspend's mask goes back: the call sets it again.
        s.restore_saved_mask(call.tid);
    }
    if let Some(t) = call.lx.threads.lock().iter_mut().find(|t| t.tid == call.tid) {
        t.restart = deadline.map(|d| (number, d));
    }
    let mut regs = super::dispatch::return_regs(call.frame);
    super::machine::restart(&mut regs, number, arg0);
    Some(regs)
}

/// The carried deadline of call `number` by thread `tid`, made again
/// after a handover stopped it (taken: any call clears it).
pub fn take_restart(lx: &LxProcess, tid: u64, number: u64) -> Option<u64> {
    let mut threads = lx.threads.lock();
    let t = threads.iter_mut().find(|t| t.tid == tid)?;
    match t.restart.take() {
        Some((n, d)) if n == number => Some(d),
        _ => None,
    }
}

/// GalaRequestHandover from a Linux program (the test programs'
/// `handover=1` runs: `nt::syscalls::request_test_handover`).
pub fn request_handover(call: &Call<'_>) -> Result {
    if crate::nt::syscalls::request_test_handover(call.process.name, call.process.id) {
        Ok(0)
    } else {
        Err(EPERM)
    }
}

/// GalaHandoverPause(out): the last handover's generation and pause (ms)
/// as two u64s.
pub fn handover_pause(call: &Call<'_>, out: u64) -> Result {
    let (generation, ms) = crate::nt::syscalls::handover_pause();
    let mut b = [0u8; 16];
    b[..8].copy_from_slice(&generation.to_le_bytes());
    b[8..].copy_from_slice(&ms.to_le_bytes());
    call.process.write(out, &b).map_err(|_| EFAULT)?;
    Ok(0)
}

/// Why the Linux state cannot be carried.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refuse {
    NoMemory,
    /// Process `pid` holds this.
    Process(u64, &'static str),
}

impl From<AllocError> for Refuse {
    fn from(_: AllocError) -> Self {
        Refuse::NoMemory
    }
}

/// The counts a carried process's log line and the totals give.
#[derive(Clone, Copy, Debug, Default)]
pub struct Counts {
    pub threads: usize,
    pub fds: usize,
    pub pipes: usize,
    pub memfds: usize,
    pub sockets: usize,
    pub connections: usize,
    pub queued: usize,
    pub in_flight: usize,
    pub epolls: usize,
    pub entries: usize,
    pub maps: usize,
    pub inets: usize,
    pub ptys: usize,
    pub pending: usize,
    pub children: usize,
    pub zombies: usize,
}

/// Writes the state down, giving each object an id (1 upward) at first
/// sight.
struct Collector {
    out: Linux,
    /// Descriptions by `Fd::id`, with the description kept (their epoll
    /// entries are looked at last).
    descs: Vec<(usize, KArc<Fd>)>,
    pipes: Vec<usize>,
    memfds: Vec<NodeId>,
    sockets: Vec<KArc<Socket>>,
    conns: Vec<usize>,
    epolls: Vec<usize>,
    inets: Vec<KArc<super::socket::Socket>>,
    ptys: Vec<KArc<super::pty::Pty>>,
    inotifies: Vec<KArc<super::inotify::Inotify>>,
    /// The Linux processes carried (a pidfd of another refuses).
    carried: Vec<u64>,
    /// The process whose fds are being written (a refusal names it).
    pid: u64,
}

fn refuse<T>(pid: u64, what: &'static str) -> core::result::Result<T, Refuse> {
    Err(Refuse::Process(pid, what))
}

/// A node's path in the shared tree, if it is in it (not on a mounted
/// volume) and the next kernel finds it (`nt::file::survives_handover`).
fn carried_path(node: NodeId) -> Option<Vec<u16>> {
    if !crate::nt::file::survives_handover(node) {
        return None;
    }
    crate::nt::file::with_fs(|fs| {
        let n = fs.node(node)?;
        if n.volume() != ramfs::ROOT || n.detached() {
            return None;
        }
        fs.path_of(node).ok()
    })
}

/// A bound unix socket's file: its path and mode, for the next kernel to
/// make it again; None when it was unlinked (no one reaches the socket by
/// its path, as on Linux). Refused: a file on a mounted volume, or in a
/// directory the next kernel would not find.
fn socket_file(node: NodeId) -> core::result::Result<Option<(Vec<u16>, u16)>, &'static str> {
    let found = crate::nt::file::with_fs(|fs| {
        let Some(n) = fs.node(node) else { return Ok(None) };
        if n.detached() {
            return Ok(None);
        }
        if n.volume() != ramfs::ROOT {
            return Err("a unix socket named on a mounted volume (its file is not carried)");
        }
        let (mode, parent) = (n.mode.unwrap_or(0o777), n.parent());
        let path = fs.path_of(node).map_err(|_| "a unix socket whose file has no path")?;
        Ok(Some((path, mode, parent)))
    })?;
    let Some((path, mode, parent)) = found else { return Ok(None) };
    if !crate::nt::file::survives_handover(parent) {
        return Err("a unix socket in a directory the next kernel would not find");
    }
    Ok(Some((path, mode)))
}

/// A carried bound socket's file, at `path` with permission bits `mode`,
/// opened for the socket: made anew, or the one there already when it is
/// a socket file (the file system kept it: `persist`). Its directory must
/// be there (the collector checked the previous kernel's survives).
fn make_socket_file(path: &[u16], mode: u16) -> core::result::Result<NodeId, NtStatus> {
    let parts = crate::nt::file::components(path, false)?;
    let (name, dirs) = parts.split_last().ok_or(NtStatus::OBJECT_NAME_INVALID)?;
    let now = crate::nt::platform::system_time();
    crate::nt::file::with_fs(|fs| {
        let dir = fs.resolve(ramfs::ROOT, dirs)?;
        let node = match fs.create_socket(dir, name, mode, now) {
            Ok(node) => node,
            Err(crate::fs::ramfs::FsError::Exists) => {
                let node = fs.resolve(dir, &[name])?;
                if !fs.node(node).is_some_and(|n| n.is_socket()) {
                    return Err(crate::fs::ramfs::FsError::Exists);
                }
                node
            }
            Err(e) => return Err(e),
        };
        fs.open(node, Default::default(), Default::default())?;
        Ok(node)
    })
    .map_err(|e| {
        crate::warn!(
            "handover: a Linux socket's file {} cannot be made again: {e:?}",
            alloc::string::String::from_utf16_lossy(path)
        );
        crate::nt::file::fs_status(e)
    })
}

/// Undoes `make_socket_file` for a socket that could not be made.
fn drop_socket_file(node: NodeId) {
    crate::nt::file::with_fs(|fs| {
        fs.close(node, Default::default(), Default::default());
        let (parent, name) = match fs.node(node) {
            Some(n) => (n.parent(), copy(n.name()).ok()),
            None => return,
        };
        if let Some(name) = name {
            let _ = fs.unlink(parent, &name);
        }
    });
}

/// The node at a carried path.
fn node_at(path: &[u16]) -> core::result::Result<NodeId, NtStatus> {
    let parts = crate::nt::file::components(path, false)?;
    crate::nt::file::with_fs(|fs| fs.resolve(ramfs::ROOT, &parts))
        .map_err(crate::nt::file::fs_status)
}

fn device_index(k: DeviceKind) -> Option<u32> {
    Some(match k {
        DeviceKind::Null => 0,
        DeviceKind::Zero => 1,
        DeviceKind::Full => 2,
        DeviceKind::Random => 3,
        DeviceKind::Urandom => 4,
        _ => return None,
    })
}

const DEVICES: [DeviceKind; 5] =
    [DeviceKind::Null, DeviceKind::Zero, DeviceKind::Full, DeviceKind::Random, DeviceKind::Urandom];

fn stream_index(s: Stream) -> u32 {
    match s {
        Stream::Stdin => 0,
        Stream::Stdout => 1,
        Stream::Stderr => 2,
        Stream::Service => 3,
    }
}

const STREAMS: [Stream; 4] = [Stream::Stdin, Stream::Stdout, Stream::Stderr, Stream::Service];

fn cred_rec(c: Cred) -> rec::Cred {
    (c.pid, c.uid, c.gid)
}

fn cred_of(c: rec::Cred) -> Cred {
    Cred { pid: c.0, uid: c.1, gid: c.2 }
}

fn copy<T: Copy>(b: &[T]) -> core::result::Result<Vec<T>, AllocError> {
    let mut v = Vec::new();
    v.try_extend_from_slice(b)?;
    Ok(v)
}

impl Collector {
    fn desc(&mut self, f: &KArc<Fd>) -> core::result::Result<u32, Refuse> {
        if let Some(i) = self.descs.iter().position(|(id, _)| *id == f.id()) {
            return Ok(i as u32 + 1);
        }
        self.descs.try_push((f.id(), f.clone()))?;
        let id = self.descs.len() as u32;
        // A placeholder, so a description reached again through itself
        // (a socket passed over its own connection) has its id.
        self.out.descs.try_push(Desc { id, nonblock: false, what: What::Console(0) })?;
        let pid = self.pid;
        let what = match &f.object {
            Object::Console(s) => What::Console(stream_index(*s)),
            Object::PipeRead(p) => What::PipeRead(self.pipe(p)?),
            Object::PipeWrite(p) => What::PipeWrite(self.pipe(p)?),
            Object::File(file) => What::File(self.file(file)?),
            Object::Device(d) => match device_index(d.kind) {
                Some(kind) => What::Device { kind, readable: d.readable, writable: d.writable },
                None => return refuse(pid, "a terminal device"),
            },
            Object::Epoll(e) => {
                let key = &**e as *const super::epoll::Epoll as usize;
                let i = match self.epolls.iter().position(|&k| k == key) {
                    Some(i) => i,
                    None => {
                        self.epolls.try_push(key)?;
                        self.out.epolls.try_push(rec::EpollRec {
                            id: self.epolls.len() as u32,
                            entries: Vec::new(),
                        })?;
                        self.epolls.len() - 1
                    }
                };
                What::Epoll(i as u32 + 1)
            }
            Object::Unix(u) => {
                let (passcred, sndbuf, rcvbuf, rcvtimeo, sndtimeo) = u.options();
                What::Unix {
                    socket: self.socket(&u.core)?,
                    options: rec::UnixOptions { passcred, sndbuf, rcvbuf, rcvtimeo, sndtimeo },
                }
            }
            Object::EventFd(e) => {
                let (value, semaphore, changes) = e.carried();
                What::EventFd { value, semaphore, changes }
            }
            Object::TimerFd(t) => {
                let (realtime, clock, s) = t.carried();
                What::TimerFd {
                    realtime,
                    clock,
                    next: s.next,
                    interval: s.interval,
                    ticks: s.ticks,
                    changes: s.changes,
                }
            }
            Object::Socket(sock) => What::Inet(self.inet(sock)?),
            Object::PidFd(p) => {
                let ended = p.ended();
                // A running process outside the handover: every Linux
                // process is carried, so none today; named all the same.
                if !ended && !self.carried.contains(&p.pid) {
                    return refuse(pid, "a pidfd of a process that is not carried");
                }
                What::PidFd { pid: p.pid, ended }
            }
            Object::Inotify(i) => What::Inotify(self.inotify(i)?),
            Object::Nt(_) => {
                return refuse(pid, "a Windows handle (an NT program's standard handle)");
            }
            Object::Pty(end) => What::Pty { pty: self.pty(&end.pty)?, master: end.master },
            Object::Serial(_) => return refuse(pid, "a serial port"),
            Object::Drm(_) => {
                return refuse(pid, "the GPU's render node or an object made from it");
            }
        };
        self.out.descs[id as usize - 1] = Desc { id, nonblock: f.nonblock(), what };
        Ok(id)
    }

    fn pipe(&mut self, p: &KArc<Pipe>) -> core::result::Result<u32, Refuse> {
        let key = &**p as *const Pipe as usize;
        if let Some(i) = self.pipes.iter().position(|&k| k == key) {
            return Ok(i as u32 + 1);
        }
        let st = p.state.lock();
        let mut data = Vec::new();
        data.try_reserve_exact(st.data.len()).map_err(|_| AllocError)?;
        data.extend(st.data.iter().copied());
        let r = rec::PipeRec {
            id: self.pipes.len() as u32 + 1,
            capacity: st.capacity as u64,
            head: st.head as u64,
            read_events: st.read_events,
            write_events: st.write_events,
            data,
        };
        drop(st);
        self.pipes.try_push(key)?;
        self.out.pipes.try_push(r)?;
        Ok(self.pipes.len() as u32)
    }

    fn file(&mut self, f: &OpenFile) -> core::result::Result<FileRec, Refuse> {
        let pid = self.pid;
        let cursor = f.cursor.lock();
        let cursor_last = match &cursor.last {
            Some(l) => Some(copy(l)?),
            None => None,
        };
        let mut r = FileRec {
            path: Vec::new(),
            memfd: 0,
            dir: f.dir,
            readable: f.readable,
            writable: f.writable,
            path_only: f.path_only,
            append: f.append.load(Ordering::Relaxed),
            position: *f.position.lock(),
            cursor: cursor.index,
            cursor_last,
            access: f.access_bits(),
        };
        drop(cursor);
        let node = f.node;
        let detached = crate::nt::file::with_fs(|fs| fs.node(node).map(|n| n.detached()));
        match detached {
            None => return refuse(pid, "a file that is gone"),
            Some(true) => r.memfd = self.memfd(node)?,
            Some(false) => match carried_path(node) {
                Some(p) => r.path = p,
                None => {
                    if let Ok(path) = super::file::path_of(ramfs::ROOT, node) {
                        crate::warn!(
                            "handover: Linux process {pid} holds {}, made or written since boot \
                             or on a mounted volume: the next kernel would not find it",
                            crate::events::Str(core::str::from_utf8(&path).unwrap_or("?"))
                        );
                    }
                    return refuse(
                        pid,
                        "a file the next kernel would not find (written since boot)",
                    );
                }
            },
        }
        Ok(r)
    }

    fn memfd(&mut self, node: NodeId) -> core::result::Result<u32, Refuse> {
        if let Some(i) = self.memfds.iter().position(|&n| n == node) {
            return Ok(i as u32 + 1);
        }
        let pid = self.pid;
        let got = crate::nt::file::with_fs(|fs| -> core::result::Result<_, Refuse> {
            // Its contents as its mappings (even shared writable ones:
            // the threads are stopped) left them.
            let n = fs.node(node).ok_or(Refuse::Process(pid, "a memfd that is gone"))?;
            let (size, mode, seals, name) = (n.size(), n.mode, n.seals(), copy(n.name())?);
            let mut data = Vec::new();
            data.try_reserve_exact(size as usize).map_err(|_| AllocError)?;
            data.resize(size as usize, 0);
            let read = fs
                .read(node, 0, &mut data)
                .map_err(|_| Refuse::Process(pid, "an unreadable memfd"))?;
            data.truncate(read);
            Ok((mode, seals, name, data))
        })?;
        let (mode, seals, name, data) = got;
        self.memfds.try_push(node)?;
        self.out.memfds.try_push(rec::MemfdRec {
            id: self.memfds.len() as u32,
            name,
            mode: u32::from(mode.unwrap_or(0o777)),
            seals: seals.unwrap_or(u32::MAX),
            data,
        })?;
        Ok(self.memfds.len() as u32)
    }

    fn socket(&mut self, s: &KArc<Socket>) -> core::result::Result<u32, Refuse> {
        if let Some(i) = self.sockets.iter().position(|k| KArc::ptr_eq(k, s)) {
            return Ok(i as u32 + 1);
        }
        let pid = self.pid;
        let c = s.carried()?;
        // A bound socket's path name: its socket file, made again by the
        // next kernel where it was. Another socket showing a path (an
        // accepted one its listener's, a peer's) holds no file: its bytes.
        let own = match &c.address {
            Some((_, Some(node))) if c.bound && !c.released => {
                socket_file(*node).map_err(|what| Refuse::Process(pid, what))?
            }
            _ => None,
        };
        self.sockets.try_push(s.clone())?;
        let id = self.sockets.len() as u32;
        let addr = |a: Option<unix::CarriedAddress>| {
            a.map(|(bytes, _)| rec::AddressRec { bytes, node: None, mode: 0 })
        };
        let mut address = addr(c.address);
        if let (Some(a), Some((path, mode))) = (address.as_mut(), own) {
            a.node = Some(path);
            a.mode = mode;
        }
        self.out.sockets.try_push(rec::SocketRec {
            id,
            kind: s.kind as u32,
            cred: cred_rec(s.cred),
            address,
            peer_address: addr(c.peer_address),
            peer_cred: c.peer_cred.map(cred_rec),
            shutdown: u32::from(c.shutdown),
            bound: c.bound,
            released: c.released,
            phase: rec::PhaseRec::Fresh,
        })?;
        let phase = match c.phase {
            CarriedPhase::Fresh => rec::PhaseRec::Fresh,
            CarriedPhase::Listening { backlog, queue, cred, arrivals } => {
                let mut ids = Vec::new();
                for q in &queue {
                    ids.try_push(self.socket(q)?)?;
                }
                rec::PhaseRec::Listening {
                    backlog: backlog as u64,
                    queue: ids,
                    cred: cred_rec(cred),
                    arrivals,
                }
            }
            CarriedPhase::Connected { conn, side } => {
                rec::PhaseRec::Connected { conn: self.conn(&conn)?, side: side as u32 }
            }
        };
        self.out.sockets[id as usize - 1].phase = phase;
        Ok(id)
    }

    fn conn(&mut self, c: &ConnHandle) -> core::result::Result<u32, Refuse> {
        if let Some(i) = self.conns.iter().position(|&k| k == c.id()) {
            return Ok(i as u32 + 1);
        }
        let pid = self.pid;
        self.conns.try_push(c.id())?;
        let id = self.conns.len() as u32;
        self.out.conns.try_push(rec::ConnRec {
            id,
            kind: c.kind() as u32,
            sides: Default::default(),
        })?;
        // The rights as descriptions, taken under the connection's lock;
        // written down after it (one may be a socket on it).
        let sides = c.carried(|r: &Right| {
            (**r)
                .downcast_ref::<KArc<Fd>>()
                .cloned()
                .ok_or(Refuse::Process(pid, "a right of another personality in flight"))
        })?;
        let mut out: [rec::SideRec; 2] = Default::default();
        for (o, s) in out.iter_mut().zip(sides) {
            for (data, at, rights) in s.queue {
                let mut ids = Vec::new();
                for f in &rights {
                    ids.try_push(self.desc(f)?)?;
                }
                o.queue.try_push(rec::MsgRec { data, at: at as u64, rights: ids })?;
            }
            o.queued = s.queued as u64;
            o.shutdown = u32::from(s.shutdown);
            o.open = s.open;
            o.arrivals = s.arrivals;
            o.room = s.room;
        }
        self.out.conns[id as usize - 1].sides = out;
        Ok(id)
    }

    /// An inotify instance, its watches by the watched files' paths.
    fn inotify(&mut self, i: &KArc<super::inotify::Inotify>) -> core::result::Result<u32, Refuse> {
        if let Some(k) = self.inotifies.iter().position(|k| KArc::ptr_eq(k, i)) {
            return Ok(k as u32 + 1);
        }
        let c = i.carried()?;
        let mut watches = Vec::new();
        for (wd, node, mask) in c.watches {
            let Some(path) = carried_path(node) else {
                crate::warn!(
                    "handover: pid {}: inotify watch {wd} is on a file the next kernel would \
                     not find (written since boot, or on a mounted volume)",
                    self.pid
                );
                return refuse(
                    self.pid,
                    "an inotify watch on a file the next kernel would not find",
                );
            };
            watches.try_push((wd as u32, path, mask))?;
        }
        self.inotifies.try_push(i.clone())?;
        let id = self.inotifies.len() as u32;
        self.out.inotifies.try_push(rec::InotifyRec {
            id,
            next_wd: c.next_wd as u32,
            watches,
            queue: c.queue,
            last: c.last.map(|l| l as u64),
        })?;
        Ok(id)
    }

    /// A pseudo-terminal (its master, its slave or /dev/tty name it).
    fn pty(&mut self, p: &KArc<super::pty::Pty>) -> core::result::Result<u32, Refuse> {
        if let Some(i) = self.ptys.iter().position(|k| KArc::ptr_eq(k, p)) {
            return Ok(i as u32 + 1);
        }
        let id = self.ptys.len() as u32 + 1;
        let r = super::pty::carried(p, id).map_err(|_| Refuse::NoMemory)?;
        self.ptys.try_push(p.clone())?;
        self.out.ptys.try_push(r)?;
        Ok(id)
    }

    /// A TCP socket with the stack's socket behind it (the network is
    /// stopped: nothing arrives or is acknowledged while it is read).
    fn inet(&mut self, s: &KArc<super::socket::Socket>) -> core::result::Result<u32, Refuse> {
        if let Some(i) = self.inets.iter().position(|k| KArc::ptr_eq(k, s)) {
            return Ok(i as u32 + 1);
        }
        let pid = self.pid;
        let c = s.carried();
        // The record's addresses are IPv4 (NT's IPv6 endpoints are refused
        // alike: ROADMAP N3).
        if c.family != super::socket::AF_INET {
            return refuse(pid, "an IPv6 TCP socket (the record's addresses are IPv4)");
        }
        let entry = match c.id {
            Some(id) => Some(crate::net::tcp::carry_entry(id).map_err(|e| match e {
                crate::net::tcp::NetError::NoMemory => Refuse::NoMemory,
                crate::net::tcp::NetError::Unreachable => Refuse::Process(
                    pid,
                    "a TCP socket on a second network card (only the first card's are carried)",
                ),
                _ => Refuse::Process(pid, "a TCP socket whose connection cannot be written down"),
            })?),
            None => None,
        };
        self.inets.try_push(s.clone())?;
        let id = self.inets.len() as u32;
        self.out.inets.try_push(rec::InetRec {
            id,
            family: u32::from(c.family),
            phase: c.phase,
            options: c.options,
            error: u32::from(c.error),
            shut_read: c.shut_read,
            shut_write: c.shut_write,
            taken: c.taken,
            entry,
        })?;
        Ok(id)
    }

    /// A Linux file mapping's section, object `object` in the core's list
    /// (once: the views cut from one mapping, and a fork's, share it).
    fn map(&mut self, object: u32, section: &Section) -> core::result::Result<(), Refuse> {
        if self.out.maps.iter().any(|m| m.object == object) {
            return Ok(());
        }
        let pid = self.pid;
        let Some((file, node, shared, writes)) = section.linux_file() else { return Ok(()) };
        let detached = crate::nt::file::with_fs(|fs| fs.node(node).map(|n| n.detached()));
        if writes && detached == Some(false) {
            // What its views wrote is in the file's pages only: no record
            // of the file system holds it (NT's writable views of a file
            // are refused alike). A memfd's or unlinked file's contents
            // are carried whole.
            if let Ok(path) = super::file::path_of(ramfs::ROOT, node) {
                crate::warn!(
                    "handover: Linux process {pid} maps {} shared and writable: what it wrote                      through the mapping would not be in the next kernel's file",
                    crate::events::Str(core::str::from_utf8(&path).unwrap_or("?"))
                );
            }
            return refuse(pid, "a file mapped shared and writable (its writes are not carried)");
        }
        let file = self.file(file)?;
        self.out.maps.try_push(rec::MapRec { object, size: section.size, shared, writes, file })?;
        Ok(())
    }

    /// The epoll sets' entries, once every description is known.
    fn epoll_entries(&mut self) -> core::result::Result<(), Refuse> {
        let mut i = 0;
        // Entries may name descriptions only an epoll holds no fd for:
        // none (a description's end removes it from every set), but an
        // epoll in an epoll is found here, so the list may grow.
        while i < self.descs.len() {
            let f = self.descs[i].1.clone();
            i += 1;
            let Object::Epoll(e) = &f.object else { continue };
            let Some(Desc { what: What::Epoll(eid), .. }) = self.out.descs.get(i - 1) else {
                continue;
            };
            let eid = *eid;
            let mut entries = Vec::new();
            for (fd, desc, interest) in e.carried()? {
                let Some(d) = self.descs.iter().position(|(k, _)| *k == desc) else {
                    return refuse(self.pid, "an epoll entry whose file is not carried");
                };
                entries.try_push(rec::EntryRec {
                    fd,
                    desc: d as u32 + 1,
                    events: interest.events,
                    data: interest.data,
                    seen: interest.seen,
                    disabled: interest.disabled,
                })?;
            }
            self.out.epolls[eid as usize - 1].entries = entries;
        }
        Ok(())
    }
}

fn pending_rec(p: &Pending) -> core::result::Result<rec::Pending, AllocError> {
    let mut queue = Vec::new();
    for i in p.queued() {
        queue.try_push(i.to_bytes())?;
    }
    Ok(rec::Pending { set: p.set.0, queue })
}

/// Writes down the Linux state of `processes` (those with the Linux
/// personality among the programs carried; their threads stopped), with
/// each thread's thread pointers from `bases` and the object ids the
/// core gave their views' sections (`object_id`); logs what is carried.
pub fn collect(
    processes: &[KArc<Process>],
    bases: impl Fn(u64) -> Option<(u64, u64)>,
    object_id: impl Fn(&ObjectRef) -> Option<u32>,
) -> core::result::Result<Linux, Refuse> {
    let mut c = Collector {
        out: Linux::default(),
        descs: Vec::new(),
        pipes: Vec::new(),
        memfds: Vec::new(),
        sockets: Vec::new(),
        conns: Vec::new(),
        epolls: Vec::new(),
        inets: Vec::new(),
        ptys: Vec::new(),
        inotifies: Vec::new(),
        carried: Vec::new(),
        pid: 0,
    };
    let linux: Vec<&KArc<Process>> = {
        let mut v = Vec::new();
        for p in
            processes.iter().filter(|p| p.personality == crate::personality::Personality::Linux)
        {
            v.try_push(p)?;
        }
        v
    };
    if linux.is_empty() {
        return Ok(c.out);
    }
    for p in &linux {
        c.carried.try_push(p.id)?;
    }
    if super::shm::segments() > 0 {
        return refuse(
            linux[0].id,
            "a System V shared memory segment (the segment table is not carried)",
        );
    }
    let mut counts = Vec::new();
    for p in &linux {
        let pid = p.id;
        c.pid = pid;
        let lx = state::get(pid).ok_or(Refuse::Process(pid, "no Linux state"))?;
        if lx.root != ramfs::ROOT {
            return refuse(pid, "a root in a WSL distribution (its volume is not carried)");
        }
        if lx.seccomp_used.load(Ordering::Relaxed) {
            return refuse(pid, "seccomp state");
        }
        {
            let v = lx.vfork.lock();
            if !v.released || v.waiter.is_some() {
                return refuse(pid, "a vfork child that has not called execve yet");
            }
        }
        let before = (
            c.out.descs.len(),
            c.out.pipes.len(),
            c.out.memfds.len(),
            c.out.sockets.len(),
            c.out.conns.len(),
            c.out.epolls.len(),
            c.out.inets.len(),
            c.out.ptys.len(),
        );
        let root = carried_path(lx.root)
            .ok_or(Refuse::Process(pid, "a root the next kernel would not find"))?;
        let cwd = carried_path(*lx.cwd.lock())
            .ok_or(Refuse::Process(pid, "a current directory the next kernel would not find"))?;
        let exe = carried_path(*lx.exe.lock())
            .ok_or(Refuse::Process(pid, "a program the next kernel would not find"))?;
        // Its threads' own state.
        let sigs = lx.signals.lock();
        let actions: Vec<[u64; 4]> = {
            let mut v = Vec::new();
            for a in sigs.actions() {
                v.try_push([a.handler, a.flags, a.restorer, a.mask])?;
            }
            v
        };
        let pending = pending_rec(&sigs.process)?;
        let mut tsigs = Vec::new();
        for (tid, t) in sigs.threads() {
            tsigs.try_push((
                *tid,
                t.mask.0,
                pending_rec(&t.pending)?,
                t.saved_mask.map(|m| m.0),
            ))?;
        }
        drop(sigs);
        let mut threads = Vec::new();
        for t in lx.threads.lock().iter() {
            if t.seccomp.mode() != 0 {
                return refuse(pid, "seccomp state");
            }
            let at = tsigs
                .iter()
                .position(|s| s.0 == t.tid)
                .ok_or(Refuse::Process(pid, "a thread without signal state"))?;
            let (_, mask, pending, saved) = tsigs.swap_remove(at);
            threads.try_push(rec::Thread {
                tid: t.tid,
                clear_tid: t.clear_tid,
                robust_list: t.robust_list,
                comm: t.comm.0,
                altstack: (t.altstack.ss_sp, t.altstack.ss_flags as u32, t.altstack.ss_size),
                mask,
                pending,
                saved_mask: saved,
                bases: bases(t.tid).unwrap_or((0, 0)),
                restart: t.restart,
            })?;
        }
        // The fds.
        let mut slots = Vec::new();
        for (i, s) in lx.fds.lock().iter().enumerate() {
            if let Some(s) = s {
                slots.try_push((i as u32, s.fd.clone(), s.cloexec))?;
            }
        }
        let mut fds = Vec::new();
        for (fd, f, cloexec) in &slots {
            fds.try_push(rec::FdRec { fd: *fd, desc: c.desc(f)?, cloexec: *cloexec })?;
        }
        drop(slots);
        // Its file mappings (ld.so's libraries among them): each view's
        // section that keeps a Linux file open.
        let mut sections = Vec::new();
        for v in p.views.lock().iter() {
            if let ObjectBody::Section(s) = &v.section.body
                && s.linux_file().is_some()
                && !sections.iter().any(|o: &ObjectRef| KArc::ptr_eq(o, &v.section))
            {
                sections.try_push(v.section.clone())?;
            }
        }
        for o in &sections {
            let ObjectBody::Section(s) = &o.body else { continue };
            let id =
                object_id(o).ok_or(Refuse::Process(pid, "a file mapping the core did not list"))?;
            c.map(id, s)?;
        }
        let children = lx.children.lock();
        let running = copy(&children.running)?;
        let mut ended = Vec::new();
        for &(pid, status) in &children.ended {
            ended.try_push((pid, status.0))?;
        }
        drop(children);
        let mut rlimits = Vec::new();
        for l in lx.rlimits.lock().0.iter() {
            rlimits.try_push((l.cur, l.max))?;
        }
        let brk = *lx.brk.lock();
        let n = Counts {
            threads: threads.len(),
            fds: fds.len(),
            pipes: c.out.pipes.len() - before.1,
            memfds: c.out.memfds.len() - before.2,
            sockets: c.out.sockets.len() - before.3,
            connections: c.out.conns.len() - before.4,
            epolls: c.out.epolls.len() - before.5,
            maps: sections.len(),
            inets: c.out.inets.len() - before.6,
            ptys: c.out.ptys.len() - before.7,
            pending: pending.queue.len()
                + threads.iter().map(|t| t.pending.queue.len()).sum::<usize>(),
            children: running.len(),
            zombies: ended.len(),
            ..Counts::default()
        };
        let _ = before.0;
        counts.try_push((pid, p.name, n))?;
        c.out.processes.try_push(rec::Process {
            pid,
            parent: lx.parent,
            sid: lx.sid.load(Ordering::Relaxed),
            pgid: lx.pgid.load(Ordering::Relaxed),
            main_tid: lx.main_tid.load(Ordering::Acquire),
            exit_signal: lx.exit_signal,
            brk: (brk.start, brk.current),
            umask: *lx.umask.lock(),
            no_new_privs: lx.no_new_privs.load(Ordering::Relaxed),
            pdeathsig: lx.pdeathsig.load(Ordering::Relaxed),
            root,
            cwd,
            exe,
            auxv: copy(&lx.auxv.lock())?,
            alarm: lx.alarm.lock().map(|a| (a.deadline, a.interval)),
            rlimits,
            running,
            ended,
            actions,
            pending,
            threads,
            fds,
            lines: lx.pending_lines()?,
        })?;
    }
    c.epoll_entries()?;
    // The totals, and each process's line.
    let mut total = Counts::default();
    for conn in &c.out.conns {
        for s in &conn.sides {
            total.queued += s.queue.len();
            total.in_flight += s.queue.iter().map(|m| m.rights.len()).sum::<usize>();
        }
    }
    total.entries = c.out.epolls.iter().map(|e| e.entries.len()).sum();
    for (pid, name, n) in &counts {
        crate::info!(
            "handover: carrying Linux process {pid} ({name}): {} thread(s), {} fd(s), {} pipe(s), \
             {} memfd(s), {} unix socket(s) on {} connection(s), {} epoll set(s), {} file \
             mapping(s), {} TCP socket(s), {} pty(s), {} pending signal(s), {} child(ren) \
             running, {} ended not waited for",
            n.threads,
            n.fds,
            n.pipes,
            n.memfds,
            n.sockets,
            n.connections,
            n.epolls,
            n.maps,
            n.inets,
            n.ptys,
            n.pending,
            n.children,
            n.zombies
        );
        total.threads += n.threads;
        total.fds += n.fds;
    }
    crate::info!(
        "handover: carrying {} Linux process(es): {} thread(s), {} fd(s) on {} open file \
         description(s), {} pipe(s) ({} bytes), {} memfd(s) ({} bytes), {} unix socket(s), {} \
         connection(s) with {} message(s) queued and {} fd(s) in flight, {} epoll set(s) with {} \
         entr(ies), {} file mapping(s) ({} of memfds), {}, {}, {}, {} inotify instance(s) with {} \
         watch(es) and {} bytes of events queued",
        c.out.processes.len(),
        total.threads,
        total.fds,
        c.out.descs.len(),
        c.out.pipes.len(),
        c.out.pipes.iter().map(|p| p.data.len()).sum::<usize>(),
        c.out.memfds.len(),
        c.out.memfds.iter().map(|m| m.data.len()).sum::<usize>(),
        c.out.sockets.len(),
        c.out.conns.len(),
        total.queued,
        total.in_flight,
        c.out.epolls.len(),
        total.entries,
        c.out.maps.len(),
        c.out.maps.iter().filter(|m| m.file.memfd != 0).count(),
        InetTotals(&c.out.inets),
        PtyTotals(&c.out.ptys),
        PidFdTotals(&c.out),
        c.out.inotifies.len(),
        c.out.inotifies.iter().map(|i| i.watches.len()).sum::<usize>(),
        c.out.inotifies.iter().map(|i| i.queue.len()).sum::<usize>()
    );
    Ok(c.out)
}

/// The TCP sockets' totals for the log: `N TCP socket(s) (L listening
/// with W connection(s) waiting, C connected, B bytes in flight)`.
struct InetTotals<'a>(&'a [rec::InetRec]);

impl core::fmt::Display for InetTotals<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        use crate::net::tcp::CarriedKind;
        let (mut listening, mut waiting, mut connected, mut bytes) = (0, 0, 0, 0);
        for s in self.0 {
            match s.entry.as_ref().map(|e| &e.kind) {
                Some(CarriedKind::Listener { ready, opening, .. }) => {
                    listening += 1;
                    waiting += ready.len() + opening.len();
                    for c in ready.iter().map(|r| &r.1).chain(opening) {
                        bytes += c.received.len() + c.unsent.len();
                    }
                }
                Some(CarriedKind::Conn { conn, .. }) => {
                    connected += 1;
                    bytes += conn.received.len() + conn.unsent.len();
                }
                _ => {}
            }
        }
        write!(
            f,
            "{} TCP socket(s) ({listening} listening with {waiting} connection(s) waiting, \
             {connected} connected, {bytes} bytes in flight)",
            self.0.len()
        )
    }
}

/// The ptys' totals for the log: `N pty(s) (C controlling terminal(s),
/// B bytes queued)`.
struct PtyTotals<'a>(&'a [rec::PtyRec]);

impl core::fmt::Display for PtyTotals<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let controlling = self.0.iter().filter(|p| p.session != 0).count();
        let bytes: usize = self
            .0
            .iter()
            .map(|p| {
                p.line.len()
                    + p.lines.iter().map(Vec::len).sum::<usize>()
                    + p.raw.len()
                    + p.out.len()
            })
            .sum();
        write!(
            f,
            "{} pty(s) ({controlling} controlling terminal(s), {bytes} bytes queued)",
            self.0.len()
        )
    }
}

/// The pidfds' totals for the log: `N pidfd(s) (E of processes that
/// ended)`.
struct PidFdTotals<'a>(&'a Linux);

impl core::fmt::Display for PidFdTotals<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let (mut all, mut ended) = (0, 0);
        for d in &self.0.descs {
            if let What::PidFd { ended: e, .. } = d.what {
                all += 1;
                ended += usize::from(e);
            }
        }
        write!(f, "{all} pidfd(s) ({ended} of processes that ended)")
    }
}

/// What `restore` rebuilt that the core needs: each Linux thread's
/// thread pointers, by thread id.
pub type Bases = Vec<(u64, (u64, u64))>;

fn no_memory(_: AllocError) -> NtStatus {
    NtStatus::NO_MEMORY
}

fn pending_of(p: &rec::Pending) -> core::result::Result<Pending, NtStatus> {
    let mut queue = Vec::new();
    for i in &p.queue {
        queue.try_push(Siginfo::from_bytes(i)).map_err(no_memory)?;
    }
    Ok(Pending::adopt(SigSet(p.set), queue))
}

/// The Linux state being rebuilt from a handover record: begun before
/// the processes' address spaces (their views name the file mappings'
/// sections), finished once their core is rebuilt, their threads not
/// started yet. The memfds are held open by their making until then
/// (their descriptions and sections hold them after), and closed when it
/// goes, finished or not.
pub struct Rebuild {
    memfds: Vec<(u32, NodeId)>,
}

impl Drop for Rebuild {
    fn drop(&mut self) {
        let memfds = core::mem::take(&mut self.memfds);
        if memfds.is_empty() {
            return;
        }
        crate::nt::file::with_fs(|fs| {
            for &(_, node) in &memfds {
                fs.close(node, super::file::READ_WRITE, super::file::SHARE_ALL);
            }
        });
    }
}

/// A carried file's description made again: on its path, or on memfd
/// `f.memfd` of `memfds`.
fn open_file(f: &FileRec, memfds: &[(u32, NodeId)]) -> core::result::Result<OpenFile, NtStatus> {
    let node = if f.memfd != 0 {
        memfds.iter().find(|m| m.0 == f.memfd).map(|m| m.1).ok_or(NtStatus::INVALID_PARAMETER)?
    } else {
        node_at(&f.path)?
    };
    let cursor = Cursor {
        index: f.cursor,
        last: match &f.cursor_last {
            Some(l) => Some(copy(l).map_err(no_memory)?),
            None => None,
        },
    };
    OpenFile::adopt(
        node,
        f.dir,
        f.readable,
        f.writable,
        f.path_only,
        f.append,
        f.position,
        cursor,
        f.access,
    )
    .map_err(crate::nt::file::fs_status)
}

impl Rebuild {
    /// Makes the memfds again with their contents, then the file
    /// mappings' sections on their files (by the core's object ids, for
    /// the views), then the memfds' seals (a seal against future writes
    /// keeps the shared writable mappings made before it). Logs them.
    pub fn begin(l: &Linux) -> core::result::Result<(Rebuild, Vec<(u32, Section)>), NtStatus> {
        let mut rebuild = Rebuild { memfds: Vec::new() };
        let mut sections = Vec::new();
        if l.processes.is_empty() {
            return Ok((rebuild, sections));
        }
        let now = platform::system_time();
        for m in &l.memfds {
            let node =
                crate::nt::file::with_fs(|fs| -> core::result::Result<NodeId, ramfs::FsError> {
                    let node = fs.create_anonymous(
                        &m.name,
                        m.mode as u16,
                        Some(0),
                        super::file::READ_WRITE,
                        super::file::SHARE_ALL,
                        now,
                    )?;
                    fs.write(node, 0, &m.data, now)?;
                    Ok(node)
                })
                .map_err(crate::nt::file::fs_status)?;
            rebuild.memfds.try_push((m.id, node)).map_err(no_memory)?;
        }
        for m in &l.maps {
            let file = open_file(&m.file, &rebuild.memfds)?;
            let node = file.node;
            let file = KArc::try_new(file).map_err(no_memory)?;
            let section = Section::new_linux_file(file, node, m.size, m.shared, m.writes)
                .inspect_err(|e| {
                    crate::warn!(
                        "handover: Linux file mapping {} cannot be made again on its file: {e:?}",
                        m.object
                    );
                })?;
            sections.try_push((m.object, section)).map_err(no_memory)?;
        }
        for (m, &(_, node)) in l.memfds.iter().zip(&rebuild.memfds) {
            crate::nt::file::with_fs(|fs| {
                fs.adopt_seals(node, (m.seals != u32::MAX).then_some(m.seals))
            })
            .map_err(crate::nt::file::fs_status)?;
        }
        if !l.maps.is_empty() {
            crate::info!(
                "handover: {} Linux file mapping(s) attached again to their files ({} of memfds, \
                 {} shared)",
                l.maps.len(),
                l.maps.iter().filter(|m| m.file.memfd != 0).count(),
                l.maps.iter().filter(|m| m.shared).count()
            );
        }
        Ok((rebuild, sections))
    }

    /// Rebuilds the rest of the Linux state (the processes' core rebuilt,
    /// their threads not started yet); returns their threads' pointers.
    /// Logs what it rebuilt.
    pub fn finish(self, l: &Linux) -> core::result::Result<Bases, NtStatus> {
        let mut bases = Vec::new();
        if l.processes.is_empty() {
            return Ok(bases);
        }
        restore_with(l, &self.memfds, &mut bases)?;
        Ok(bases)
    }
}

fn restore_with(
    l: &Linux,
    memfds: &[(u32, NodeId)],
    bases: &mut Bases,
) -> core::result::Result<(), NtStatus> {
    let mut pipes: Vec<(u32, KArc<Pipe>)> = Vec::new();
    for p in &l.pipes {
        let mut data = alloc::collections::VecDeque::new();
        data.try_reserve(p.data.len()).map_err(|_| NtStatus::NO_MEMORY)?;
        data.extend(p.data.iter().copied());
        let pipe = KArc::try_new(Pipe {
            state: IrqMutex::new(PipeState {
                data,
                readers: 0,
                writers: 0,
                capacity: p.capacity as usize,
                head: p.head as usize,
                waiters: super::wait::WaitQueue::new(),
                read_events: p.read_events,
                write_events: p.write_events,
                reading: false,
            }),
        })
        .map_err(no_memory)?;
        pipes.try_push((p.id, pipe)).map_err(no_memory)?;
    }
    let mut sockets: Vec<(u32, KArc<Socket>)> = Vec::new();
    let mut files = 0;
    for s in &l.sockets {
        let kind = match s.kind {
            1 => unix::Kind::Stream,
            2 => unix::Kind::Dgram,
            5 => unix::Kind::SeqPacket,
            _ => return Err(NtStatus::INVALID_PARAMETER),
        };
        let addr = |a: &Option<rec::AddressRec>| -> core::result::Result<_, NtStatus> {
            match a {
                None => Ok(None),
                Some(a) => Ok(Some((copy(&a.bytes).map_err(no_memory)?, None))),
            }
        };
        let mut address = addr(&s.address)?;
        // A bound socket's file, made again where it was (held open while
        // bound, as `lx::unix::bind_path` holds it).
        let file = match (&s.address, address.as_mut()) {
            (Some(rec::AddressRec { node: Some(path), mode, .. }), Some(a))
                if s.bound && !s.released =>
            {
                let node = make_socket_file(path, *mode)?;
                a.1 = Some(node);
                files += 1;
                Some(node)
            }
            _ => None,
        };
        let socket = Socket::adopt(
            kind,
            cred_of(s.cred),
            address,
            addr(&s.peer_address)?,
            s.peer_cred.map(cred_of),
            s.shutdown as u8,
            s.bound,
            s.released,
        )
        .map_err(|e| {
            crate::warn!("handover: Linux socket {} cannot be made again: {e:?}", s.id);
            if let Some(node) = file {
                drop_socket_file(node);
            }
            NtStatus::ADDRESS_ALREADY_EXISTS
        })?;
        sockets.try_push((s.id, socket)).map_err(no_memory)?;
    }
    if files > 0 {
        crate::info!("handover: {files} unix socket file(s) made again at their paths");
    }
    let socket = |id: u32| {
        sockets.iter().find(|s| s.0 == id).map(|s| s.1.clone()).ok_or(NtStatus::INVALID_PARAMETER)
    };
    let pipe = |id: u32| {
        pipes.iter().find(|s| s.0 == id).map(|s| s.1.clone()).ok_or(NtStatus::INVALID_PARAMETER)
    };
    let mut epolls: Vec<(u32, KArc<super::epoll::Epoll>)> = Vec::new();
    for e in &l.epolls {
        epolls
            .try_push((e.id, super::epoll::Epoll::empty().map_err(no_memory)?))
            .map_err(no_memory)?;
    }
    // TCP sockets, their stack sockets made again (the stack's own state
    // is rebuilt before: NET).
    let mut inets: Vec<(u32, KArc<super::socket::Socket>)> = Vec::new();
    for s in &l.inets {
        let carried = super::socket::Carried {
            family: s.family as u16,
            phase: s.phase,
            id: None,
            options: s.options,
            error: s.error as u16,
            shut_read: s.shut_read,
            shut_write: s.shut_write,
            taken: s.taken,
        };
        let sock = super::socket::Socket::adopt(carried, s.entry.as_ref()).map_err(|e| {
            crate::warn!("handover: Linux TCP socket {} cannot be made again: {e:?}", s.id);
            crate::nt::afd::status_of(e)
        })?;
        inets.try_push((s.id, sock)).map_err(no_memory)?;
    }
    // The processes' lives, which their pidfds share (`lx::pidfd`).
    let mut lives: Vec<(u64, KArc<super::pidfd::Life>)> = Vec::new();
    for p in &l.processes {
        lives
            .try_push((p.pid, super::pidfd::Life::new().map_err(no_memory)?))
            .map_err(no_memory)?;
    }
    // inotify instances, their watches on the files found by their paths.
    let mut inotifies: Vec<(u32, KArc<super::inotify::Inotify>)> = Vec::new();
    for i in &l.inotifies {
        let mut watches = Vec::new();
        for (wd, path, mask) in &i.watches {
            watches.try_push((*wd as i32, node_at(path)?, *mask)).map_err(no_memory)?;
        }
        let carried = super::inotify::Carried {
            watches,
            next_wd: i.next_wd as i32,
            queue: copy(&i.queue).map_err(no_memory)?,
            last: i.last.map(|l| l as usize),
        };
        let made = super::inotify::Inotify::adopt(carried).map_err(no_memory)?;
        inotifies.try_push((i.id, made)).map_err(no_memory)?;
    }
    // Pseudo-terminals, before the descriptions that open them.
    let mut ptys: Vec<(u32, KArc<super::pty::Pty>)> = Vec::new();
    for p in &l.ptys {
        let pty = super::pty::adopt(p).map_err(|e| {
            crate::warn!(
                "handover: Linux pty {} (pts {}) cannot be made again: errno {e}",
                p.id,
                p.number
            );
            if e == super::errno::EBUSY {
                NtStatus::OBJECT_NAME_COLLISION
            } else {
                NtStatus::NO_MEMORY
            }
        })?;
        ptys.try_push((p.id, pty)).map_err(no_memory)?;
    }
    // The descriptions.
    let mut descs: Vec<(u32, KArc<Fd>)> = Vec::new();
    for d in &l.descs {
        let object = match &d.what {
            What::Console(s) => {
                Object::Console(*STREAMS.get(*s as usize).ok_or(NtStatus::INVALID_PARAMETER)?)
            }
            What::PipeRead(p) => Object::PipeRead(pipe(*p)?),
            What::PipeWrite(p) => Object::PipeWrite(pipe(*p)?),
            What::File(f) => {
                let file = open_file(f, memfds)?;
                Object::File(KArc::try_new(file).map_err(no_memory)?)
            }
            What::Device { kind, readable, writable } => Object::Device(super::file::Device {
                kind: *DEVICES.get(*kind as usize).ok_or(NtStatus::INVALID_PARAMETER)?,
                readable: *readable,
                writable: *writable,
            }),
            What::Epoll(e) => Object::Epoll(
                epolls
                    .iter()
                    .find(|x| x.0 == *e)
                    .map(|x| x.1.clone())
                    .ok_or(NtStatus::INVALID_PARAMETER)?,
            ),
            What::Unix { socket: s, options: o } => Object::Unix(
                super::unix::UnixSocket::adopt(
                    socket(*s)?,
                    (o.passcred, o.sndbuf, o.rcvbuf, o.rcvtimeo, o.sndtimeo),
                )
                .map_err(|_| NtStatus::NO_MEMORY)?,
            ),
            What::EventFd { value, semaphore, changes } => Object::EventFd(
                super::eventfd::EventFd::adopt(*value, *semaphore, *changes).map_err(no_memory)?,
            ),
            What::Inotify(i) => Object::Inotify(
                inotifies
                    .iter()
                    .find(|x| x.0 == *i)
                    .map(|x| x.1.clone())
                    .ok_or(NtStatus::INVALID_PARAMETER)?,
            ),
            What::PidFd { pid, ended } => {
                let life = if *ended {
                    // Ended (a zombie, or reaped): readable, and a signal
                    // finds the zombie by its parent's children.
                    let life = super::pidfd::Life::new().map_err(no_memory)?;
                    life.end();
                    life
                } else {
                    lives
                        .iter()
                        .find(|x| x.0 == *pid)
                        .map(|x| x.1.clone())
                        .ok_or(NtStatus::INVALID_PARAMETER)?
                };
                Object::PidFd(
                    KArc::try_new(super::pidfd::PidFd { pid: *pid, life }).map_err(no_memory)?,
                )
            }
            What::Pty { pty, master } => Object::Pty(super::pty::End::new(
                ptys.iter()
                    .find(|x| x.0 == *pty)
                    .map(|x| x.1.clone())
                    .ok_or(NtStatus::INVALID_PARAMETER)?,
                *master,
            )),
            What::Inet(i) => Object::Socket(
                inets
                    .iter()
                    .find(|x| x.0 == *i)
                    .map(|x| x.1.clone())
                    .ok_or(NtStatus::INVALID_PARAMETER)?,
            ),
            What::TimerFd { realtime, clock, next, interval, ticks, changes } => {
                let setting = super::timerfd::Setting {
                    next: *next,
                    interval: *interval,
                    ticks: *ticks,
                    changes: *changes,
                };
                Object::TimerFd(
                    super::timerfd::TimerFd::adopt(*realtime, *clock, setting)
                        .map_err(|_| NtStatus::NO_MEMORY)?,
                )
            }
        };
        let fd = KArc::try_new(Fd::new(object, d.nonblock)).map_err(no_memory)?;
        descs.try_push((d.id, fd)).map_err(no_memory)?;
    }
    let desc = |id: u32| {
        descs.iter().find(|s| s.0 == id).map(|s| s.1.clone()).ok_or(NtStatus::INVALID_PARAMETER)
    };
    // Connections, with the descriptions they pass.
    let mut conns: Vec<(u32, ConnHandle)> = Vec::new();
    for c in &l.conns {
        let on = |side: u32| {
            l.sockets.iter().find(|s| matches!(s.phase, rec::PhaseRec::Connected { conn, side: x } if conn == c.id && x == side)).map(|s| s.id)
        };
        let a = on(0).map(socket).transpose()?;
        let b = on(1).map(socket).transpose()?;
        let kind = match c.kind {
            1 => unix::Kind::Stream,
            2 => unix::Kind::Dgram,
            5 => unix::Kind::SeqPacket,
            _ => return Err(NtStatus::INVALID_PARAMETER),
        };
        let mut sides: [unix::CarriedSide<Right>; 2] = [empty_side(), empty_side()];
        for (o, s) in sides.iter_mut().zip(&c.sides) {
            for m in &s.queue {
                let mut rights: Vec<Right> = Vec::new();
                for &r in &m.rights {
                    let boxed: Right = try_box(desc(r)?).map_err(no_memory)?;
                    rights.try_push(boxed).map_err(no_memory)?;
                }
                o.queue
                    .try_push((copy(&m.data).map_err(no_memory)?, m.at as usize, rights))
                    .map_err(no_memory)?;
            }
            o.queued = s.queued as usize;
            o.shutdown = s.shutdown as u8;
            o.open = s.open;
            o.arrivals = s.arrivals;
            o.room = s.room;
        }
        let handle =
            ConnHandle::adopt(kind, [a.as_deref(), b.as_deref()], sides).map_err(no_memory)?;
        conns.try_push((c.id, handle)).map_err(no_memory)?;
    }
    for s in &l.sockets {
        let phase = match &s.phase {
            rec::PhaseRec::Fresh => CarriedPhase::Fresh,
            rec::PhaseRec::Listening { backlog, queue, cred, arrivals } => {
                let mut q = Vec::new();
                for &id in queue {
                    q.try_push(socket(id)?).map_err(no_memory)?;
                }
                CarriedPhase::Listening {
                    backlog: *backlog as usize,
                    queue: q,
                    cred: cred_of(*cred),
                    arrivals: *arrivals,
                }
            }
            rec::PhaseRec::Connected { conn, side } => CarriedPhase::Connected {
                conn: conns
                    .iter()
                    .find(|c| c.0 == *conn)
                    .map(|c| c.1.clone())
                    .ok_or(NtStatus::INVALID_PARAMETER)?,
                side: *side as usize,
            },
        };
        socket(s.id)?.adopt_phase(phase).map_err(no_memory)?;
    }
    for e in &l.epolls {
        let ep = epolls
            .iter()
            .find(|x| x.0 == e.id)
            .map(|x| x.1.clone())
            .ok_or(NtStatus::INVALID_PARAMETER)?;
        for x in &e.entries {
            let interest = super::epoll::Interest {
                events: x.events,
                data: x.data,
                seen: x.seen,
                disabled: x.disabled,
            };
            let f = desc(x.desc)?;
            super::epoll::Epoll::adopt_entry(&ep, x.fd, &f, interest).map_err(no_memory)?;
        }
    }
    // The processes.
    for p in &l.processes {
        let mut fds: Vec<Option<Slot>> = Vec::new();
        for f in &p.fds {
            let at = f.fd as usize;
            if at >= state::MAX_FDS {
                return Err(NtStatus::INVALID_PARAMETER);
            }
            while fds.len() <= at {
                fds.try_push(None).map_err(no_memory)?;
            }
            fds[at] = Some(Slot { fd: desc(f.desc)?, cloexec: f.cloexec });
        }
        let mut threads = Vec::new();
        let mut tsigs = Vec::new();
        for t in &p.threads {
            threads
                .try_push(LxThread {
                    tid: t.tid,
                    clear_tid: t.clear_tid,
                    robust_list: t.robust_list,
                    comm: state::Comm(t.comm),
                    altstack: lx_abi::signal::Stack {
                        ss_sp: t.altstack.0,
                        ss_flags: t.altstack.1 as i32,
                        ss_size: t.altstack.2,
                    },
                    seccomp: super::seccomp::Seccomp::default(),
                    restart: t.restart,
                })
                .map_err(no_memory)?;
            tsigs
                .try_push((
                    t.tid,
                    ThreadSignals {
                        mask: SigSet(t.mask),
                        pending: pending_of(&t.pending)?,
                        saved_mask: t.saved_mask.map(SigSet),
                        sleeper: None,
                    },
                ))
                .map_err(no_memory)?;
            bases.try_push((t.tid, t.bases)).map_err(no_memory)?;
        }
        let mut actions = Vec::new();
        for a in &p.actions {
            actions
                .try_push(KSigaction { handler: a[0], flags: a[1], restorer: a[2], mask: a[3] })
                .map_err(no_memory)?;
        }
        let signals = Signals::adopt(&actions, pending_of(&p.pending)?, tsigs);
        let mut children =
            state::Children { running: copy(&p.running).map_err(no_memory)?, ..Default::default() };
        for &(pid, status) in &p.ended {
            children.ended.try_push((pid, NtStatus(status))).map_err(no_memory)?;
        }
        let mut rlimits = super::resource::Limits::default();
        for (l, &(cur, max)) in rlimits.0.iter_mut().zip(&p.rlimits) {
            *l = super::resource::Limit { cur, max };
        }
        let exe = node_at(&p.exe)?;
        let life = lives
            .iter()
            .find(|x| x.0 == p.pid)
            .map(|x| x.1.clone())
            .ok_or(NtStatus::INVALID_PARAMETER)?;
        let lx = state::adopt(state::Adopted {
            pid: p.pid,
            life,
            main_tid: p.main_tid,
            threads,
            parent: p.parent,
            sid: p.sid,
            pgid: p.pgid,
            exit_signal: p.exit_signal,
            brk: state::Brk { start: p.brk.0, current: p.brk.1 },
            signals,
            children,
            fds,
            cwd: node_at(&p.cwd)?,
            root: node_at(&p.root)?,
            umask: p.umask,
            exe,
            rlimits,
            no_new_privs: p.no_new_privs,
            pdeathsig: p.pdeathsig,
            auxv: copy(&p.auxv).map_err(no_memory)?,
            alarm: p.alarm.map(|(deadline, interval)| super::timer::Alarm { deadline, interval }),
            lines: [copy(&p.lines[0]).map_err(no_memory)?, copy(&p.lines[1]).map_err(no_memory)?],
        })
        .map_err(no_memory)?;
        // /proc/<pid>/exe and auxv, as exec made them.
        if let Ok(path) = super::file::path_of(ramfs::ROOT, exe) {
            super::procfs::image(p.pid, &path, &lx.auxv.lock());
        }
        crate::info!(
            "handover: Linux process {} goes on: {} thread(s), {} fd(s), {} child(ren) running, {} \
             ended not waited for",
            p.pid,
            p.threads.len(),
            p.fds.len(),
            p.running.len(),
            p.ended.len()
        );
    }
    crate::info!(
        "handover: rebuilt {} Linux process(es): {} open file description(s), {} pipe(s), {} \
         memfd(s), {} unix socket(s), {} connection(s), {} epoll set(s), {} file mapping(s), \
         {}, {}, {}, {} inotify instance(s)",
        l.processes.len(),
        l.descs.len(),
        l.pipes.len(),
        l.memfds.len(),
        l.sockets.len(),
        l.conns.len(),
        l.epolls.len(),
        l.maps.len(),
        InetTotals(&l.inets),
        PtyTotals(&l.ptys),
        PidFdTotals(l),
        l.inotifies.len()
    );
    Ok(())
}

fn empty_side() -> unix::CarriedSide<Right> {
    unix::CarriedSide {
        queue: Vec::new(),
        queued: 0,
        shutdown: 0,
        open: true,
        arrivals: 0,
        room: 0,
    }
}
