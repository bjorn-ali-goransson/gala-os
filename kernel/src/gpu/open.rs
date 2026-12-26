//! One open of the render node (`DrmFile`): its handle tables, its GPU
//! address space and the ioctls that work on them.
//!
//! The rules are amdgpu's and the DRM core's as Linux 6.18 has them
//! (amdgpu_gem.c, amdgpu_cs.c, amdgpu_ctx.c, amdgpu_bo_list.c and
//! amdgpu_kms.c, MIT, read for their checks and error codes; the DRM
//! core's, which is GPL, only as drm.h documents it and as Mesa's
//! drm-shim and libdrm use it). Where gala answers differently it says
//! so at the place, and ARCHITECTURE "AMD compute driver" lists them.
//!
//! Isolation (SECURITY "GPU objects"): every handle is looked up in this
//! open's tables only, so a number another open (another process) holds
//! names nothing here, and an mmap offset is honoured only for an object
//! this open has a handle to. The only ways across are file descriptors
//! (`export_bo`/`import_bo`, sync object fds), which the front end makes.
//!
//! Locking: one IrqMutex for the open's state, never held across a copy
//! from or to user memory (`User`): each ioctl reads what it needs
//! first, then takes the lock, then writes its answers.

use super::handles::{Full, Handles};
use super::sync::{self, Fence, Syncobj};
use super::uapi::*;
use super::va::{self, Vm};
use super::{Device, Text};
use crate::lx::errno::{EACCES, EFAULT, EINVAL, ENOENT, ENOMEM, ENOSPC, EPERM, ETIME};
use crate::mm::heap::{KArc, TryVec};
use crate::nt::object::ObjectRef;
use crate::quota::{Block, Held, Pool};
use crate::sync::IrqMutex;
use alloc::vec::Vec;
use core::fmt::Write;
use core::sync::atomic::{AtomicU64, Ordering};

/// The caller's memory, as the front end reaches it.
pub trait User {
    fn read(&self, addr: u64, out: &mut [u8]) -> Result<(), u16>;
    fn write(&self, addr: u64, data: &[u8]) -> Result<(), u16>;
}

/// Who calls, and when.
pub struct Caller<'a> {
    pub user: &'a dyn User,
    /// CLOCK_MONOTONIC now, in ns (waits' absolute timeouts).
    pub now: u64,
    /// The calling process's quota block: buffer objects are charged to it.
    pub quota: &'a KArc<Block>,
    /// Whether the caller may raise a context above normal priority
    /// (amdgpu's CAP_SYS_NICE: gala's root).
    pub privileged: bool,
}

/// What an ioctl came to.
#[derive(Debug, PartialEq, Eq)]
pub enum Done {
    /// Answered: the argument buffer holds the reply.
    Ok,
    /// A wait not yet satisfied: block until the device's waiters are
    /// woken or the monotonic clock reads the deadline (None: no
    /// deadline), then make the same ioctl again.
    Pending(Option<u64>),
}

type Answer = Result<Done, u16>;

/// The most bytes one ioctl reads of what its argument points at (a CS's
/// chunks, a BO list, a sync object array): what the caller can make the
/// kernel copy at once. Past it the ioctl is ENOMEM, as Linux's
/// kvmalloc of a size it cannot have.
pub const MAX_COPY: usize = 4 << 20;

/// A buffer object: memory the GPU can map, with the handles of every
/// open that has it.
pub struct Bo {
    pub id: u64,
    pub size: u64,
    pub alignment: u64,
    pub domains: u64,
    pub flags: u64,
    pub memory: ObjectRef,
    /// Its fake mmap offset on the render node (GEM_MMAP's answer).
    pub offset: u64,
    heap: usize,
    device: &'static Device,
    _charge: Held,
    pub meta: IrqMutex<Metadata>,
    /// The last submission that used it (GEM_WAIT_IDLE).
    pub busy: IrqMutex<Option<KArc<Fence>>>,
}

#[derive(Clone, Copy)]
pub struct Metadata {
    pub tiling: u64,
    pub flags: u64,
    pub size: u32,
    pub data: [u32; 64],
}

impl Drop for Bo {
    fn drop(&mut self) {
        self.device.charge(self.heap, self.size, false);
        self.device.unplace(self.offset);
    }
}

/// One context (amdgpu_ctx): its priority and, per ring, the sequence
/// numbers handed out and the fences of the submissions.
struct Ctx {
    priority: i32,
    stable_pstate: u32,
    rings: Vec<RingState>,
}

struct RingState {
    ip: u32,
    ring: u32,
    /// The next submission's sequence number (from 1).
    next: u64,
    /// Fences of recent submissions, (seq, fence), oldest first; at most
    /// FENCES_KEPT (amdgpu keeps amdgpu_sched_jobs; older ones are
    /// signalled by then).
    fences: Vec<(u64, KArc<Fence>)>,
}

const FENCES_KEPT: usize = 64;

/// A submission as the backend gets it.
pub struct Job<'a> {
    pub ip: u32,
    pub ring: u32,
    pub seq: u64,
    /// The context's priority (AMDGPU_CTX_PRIORITY_*): the real backend's
    /// choice of queue.
    pub priority: i32,
    pub ibs: &'a [ChunkIb],
    pub fence: &'a KArc<Fence>,
}

struct State {
    bos: Handles<KArc<Bo>>,
    ctxs: Handles<Ctx>,
    lists: Handles<Vec<KArc<Bo>>>,
    syncobjs: Handles<KArc<Syncobj>>,
    vm: Vm,
}

/// Which personality's front end made an open: the render node
/// (`lx::drm`) or `\Device\Gpu0` (`nt::gpu`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Front {
    Linux,
    Nt,
}

/// An open's node in logs and `gala gpu`: `renderD128` or
/// `\Device\Gpu0` (the device's minor less 128).
pub struct Node(pub Front, pub u32);

impl core::fmt::Display for Node {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.0 {
            Front::Linux => write!(f, "renderD{}", self.1),
            Front::Nt => write!(f, "\\Device\\Gpu{}", self.1.saturating_sub(128)),
        }
    }
}

/// What `gala gpu` shows of an open, kept as counters the open updates.
pub struct Client {
    pub pid: u64,
    /// The front end and the device's minor (`Node`).
    pub front: Front,
    pub minor: u32,
    pub name: [u8; 16],
    pub bos: AtomicU64,
    pub bo_bytes: AtomicU64,
    pub va_bytes: AtomicU64,
    pub mappings: AtomicU64,
    pub ctxs: AtomicU64,
    pub syncobjs: AtomicU64,
    pub submissions: AtomicU64,
    pub refused: AtomicU64,
    pub ioctls: AtomicU64,
}

impl Client {
    fn name(&self) -> &str {
        let n = self.name.iter().position(|&b| b == 0).unwrap_or(16);
        core::str::from_utf8(&self.name[..n]).unwrap_or("?")
    }

    pub fn node(&self) -> Node {
        Node(self.front, self.minor)
    }

    pub fn report(&self, out: &mut Text) -> core::fmt::Result {
        let l = |a: &AtomicU64| a.load(Ordering::Relaxed);
        writeln!(
            out,
            "  pid {} ({}) {}: {} buffers {} KiB, {} mappings {} KiB, {} contexts, {} sync objects, {} submissions, {} ioctls ({} refused)",
            self.pid,
            self.name(),
            self.node(),
            l(&self.bos),
            l(&self.bo_bytes) >> 10,
            l(&self.mappings),
            l(&self.va_bytes) >> 10,
            l(&self.ctxs),
            l(&self.syncobjs),
            l(&self.submissions),
            l(&self.ioctls),
            l(&self.refused)
        )
    }
}

/// How many submissions and refusals of one open get a `gpu:` line of
/// their own (the rest are counted, and the close's line has them).
const LOGGED: u64 = 8;

pub struct DrmFile {
    pub device: &'static Device,
    pub client: KArc<Client>,
    state: IrqMutex<State>,
}

impl Drop for DrmFile {
    fn drop(&mut self) {
        let c = &self.client;
        let l = |a: &AtomicU64| a.load(Ordering::Relaxed);
        log!(
            "gpu: close pid {} ({}) {}: {} ioctls, {} refused, {} submissions; {} buffers {} KiB, {} mappings left",
            c.pid,
            c.name(),
            c.node(),
            l(&c.ioctls),
            l(&c.refused),
            l(&c.submissions),
            l(&c.bos),
            l(&c.bo_bytes) >> 10,
            l(&c.mappings)
        );
        self.device.remove_client(&self.client);
    }
}

fn full(e: Full) -> u16 {
    match e {
        Full::NoMemory => ENOMEM,
        Full::Limit => ENOSPC,
    }
}

/// Reads `count` items of `size` bytes from `addr`, each zero-extended
/// or cut to `want` bytes (amdgpu's copy of arrays whose element grew).
fn read_array(
    user: &dyn User,
    addr: u64,
    count: u32,
    size: u32,
    want: usize,
) -> Result<Vec<u8>, u16> {
    let total = (count as usize).checked_mul(want).filter(|&t| t <= MAX_COPY).ok_or(ENOMEM)?;
    let mut out = Vec::new();
    out.try_reserve_exact(total).map_err(|_| ENOMEM)?;
    out.resize(total, 0);
    let take = want.min(size as usize);
    if size as usize == want {
        if total > 0 {
            user.read(addr, &mut out)?;
        }
        return Ok(out);
    }
    for i in 0..count as usize {
        let at = addr.checked_add(i as u64 * u64::from(size)).ok_or(EFAULT)?;
        user.read(at, &mut out[i * want..i * want + take])?;
    }
    Ok(out)
}

fn read_u32s(user: &dyn User, addr: u64, count: u32) -> Result<Vec<u32>, u16> {
    let bytes = read_array(user, addr, count, 4, 4)?;
    let mut out = Vec::new();
    out.try_reserve_exact(count as usize).map_err(|_| ENOMEM)?;
    for i in 0..count as usize {
        let _ = out.try_push(u32_at(&bytes, i * 4));
    }
    Ok(out)
}

fn read_u64s(user: &dyn User, addr: u64, count: u32) -> Result<Vec<u64>, u16> {
    let bytes = read_array(user, addr, count, 8, 8)?;
    let mut out = Vec::new();
    out.try_reserve_exact(count as usize).map_err(|_| ENOMEM)?;
    for i in 0..count as usize {
        let _ = out.try_push(u64_at(&bytes, i * 8));
    }
    Ok(out)
}

/// amdgpu_gem_timeout: an absolute CLOCK_MONOTONIC time, negative (as
/// a signed value) for none.
fn deadline(timeout: u64) -> Option<u64> {
    (timeout as i64 >= 0).then_some(timeout)
}

/// A chunk of a CS, its data read.
struct ChunkData {
    id: u32,
    data: Vec<u8>,
}

impl DrmFile {
    /// A new open of the render node by process `pid` (`name` its comm).
    pub fn open(device: &'static Device, pid: u64, name: &[u8]) -> Result<KArc<DrmFile>, u16> {
        Self::open_as(device, Front::Linux, pid, name)
    }

    /// A new open of `device` through `front` by process `pid` (`name`
    /// its comm or image name, the first 15 bytes).
    pub fn open_as(
        device: &'static Device,
        front: Front,
        pid: u64,
        name: &[u8],
    ) -> Result<KArc<DrmFile>, u16> {
        let mut n = [0u8; 16];
        let len = name.len().min(15);
        n[..len].copy_from_slice(&name[..len]);
        let client = KArc::try_new(Client {
            pid,
            front,
            minor: device.minor,
            name: n,
            bos: AtomicU64::new(0),
            bo_bytes: AtomicU64::new(0),
            va_bytes: AtomicU64::new(0),
            mappings: AtomicU64::new(0),
            ctxs: AtomicU64::new(0),
            syncobjs: AtomicU64::new(0),
            submissions: AtomicU64::new(0),
            refused: AtomicU64::new(0),
            ioctls: AtomicU64::new(0),
        })
        .map_err(|_| ENOMEM)?;
        let state = State {
            bos: Handles::default(),
            ctxs: Handles::default(),
            lists: Handles::default(),
            syncobjs: Handles::default(),
            vm: Vm::new(device.backend.vm_pages()),
        };
        device.add_client(client.clone())?;
        let f =
            KArc::try_new(DrmFile { device, client: client.clone(), state: IrqMutex::new(state) });
        match f {
            Ok(f) => {
                log!("gpu: open {} by pid {} ({})", f.client.node(), pid, f.client.name());
                Ok(f)
            }
            Err(_) => {
                device.remove_client(&client);
                Err(ENOMEM)
            }
        }
    }

    /// Counts the ioctl and, for a refusal, logs it (the first LOGGED of
    /// this open; a ledger row is the caller's for what gala lacks).
    pub fn account(&self, nr: u32, r: &Answer) {
        let c = &self.client;
        c.ioctls.fetch_add(1, Ordering::Relaxed);
        if let Err(e) = r {
            let n = c.refused.fetch_add(1, Ordering::Relaxed);
            if n < LOGGED {
                log!("gpu: pid {} {} ({:#x}) -> errno {}", c.pid, name(nr), nr, e);
            } else if n == LOGGED {
                log!("gpu: pid {}: further refusals are counted only", c.pid);
            }
        }
    }

    fn sync_counts(&self, s: &State) {
        let c = &self.client;
        c.bos.store(s.bos.len() as u64, Ordering::Relaxed);
        c.bo_bytes.store(s.bos.iter().map(|(_, b)| b.size).sum(), Ordering::Relaxed);
        c.va_bytes.store(s.vm.mapped(), Ordering::Relaxed);
        c.mappings.store(s.vm.mappings().len() as u64, Ordering::Relaxed);
        c.ctxs.store(s.ctxs.len() as u64, Ordering::Relaxed);
        c.syncobjs.store(s.syncobjs.len() as u64, Ordering::Relaxed);
    }

    /// An ioctl the core answers: `nr` (a core number, or amdgpu's plus
    /// DRM_COMMAND_BASE), `arg` its argument at the kernel's size,
    /// zero-extended (written back by the caller, cut to the caller's
    /// size). The ones that make or take file descriptors are the front
    /// end's.
    pub fn ioctl(&self, c: &Caller<'_>, nr: u32, arg: &mut [u8]) -> Answer {
        if let Some(n) = nr.checked_sub(DRM_COMMAND_BASE).filter(|_| nr < DRM_COMMAND_END) {
            return self.amdgpu(c, n, arg);
        }
        match nr {
            DRM_VERSION => self.version(c, arg),
            DRM_GET_UNIQUE => {
                let slot = self.device.backend.pci().slot.as_bytes();
                let (len, ptr) = (u64_at(arg, 0), u64_at(arg, 8));
                if len >= slot.len() as u64 && ptr != 0 {
                    c.user.write(ptr, slot)?;
                }
                put_u64(arg, 0, slot.len() as u64);
                Ok(Done::Ok)
            }
            DRM_GET_CAP => {
                let v = match u64_at(arg, 0) {
                    DRM_CAP_PRIME => DRM_PRIME_CAP_IMPORT | DRM_PRIME_CAP_EXPORT,
                    DRM_CAP_SYNCOBJ | DRM_CAP_SYNCOBJ_TIMELINE | DRM_CAP_TIMESTAMP_MONOTONIC => 1,
                    DRM_CAP_ADDFB2_MODIFIERS => 1,
                    cap => {
                        crate::nt::ledger::record("drm GET_CAP", "linux option missing", cap);
                        return Err(EINVAL);
                    }
                };
                put_u64(arg, 8, v);
                Ok(Done::Ok)
            }
            // What a render node does not permit (no DRM master, no
            // flink names): DRM's EACCES for an ioctl without
            // DRM_RENDER_ALLOW.
            DRM_GET_MAGIC | DRM_AUTH_MAGIC | DRM_SET_VERSION | DRM_GEM_FLINK | DRM_GEM_OPEN
            | DRM_SET_CLIENT_CAP => Err(EACCES),
            DRM_GEM_CLOSE => {
                let handle = u32_at(arg, 0);
                let mut s = self.state.lock();
                let bo = s.bos.remove(handle).ok_or(EINVAL)?;
                s.vm.remove_bo(bo.id);
                self.sync_counts(&s);
                drop(s);
                drop(bo);
                Ok(Done::Ok)
            }
            DRM_SYNCOBJ_CREATE => {
                let flags = u32_at(arg, 4);
                if flags & !DRM_SYNCOBJ_CREATE_SIGNALED != 0 {
                    return Err(EINVAL);
                }
                let obj = Syncobj::new(flags & DRM_SYNCOBJ_CREATE_SIGNALED != 0)?;
                let h = self.add_syncobj(obj)?;
                put_u32(arg, 0, h);
                Ok(Done::Ok)
            }
            DRM_SYNCOBJ_DESTROY => {
                if u32_at(arg, 4) != 0 {
                    return Err(EINVAL);
                }
                let mut s = self.state.lock();
                s.syncobjs.remove(u32_at(arg, 0)).ok_or(EINVAL)?;
                self.sync_counts(&s);
                Ok(Done::Ok)
            }
            DRM_SYNCOBJ_WAIT | DRM_SYNCOBJ_TIMELINE_WAIT => {
                self.syncobj_wait(c, arg, nr == DRM_SYNCOBJ_TIMELINE_WAIT)
            }
            DRM_SYNCOBJ_RESET | DRM_SYNCOBJ_SIGNAL | DRM_SYNCOBJ_TIMELINE_SIGNAL => {
                let timeline = nr == DRM_SYNCOBJ_TIMELINE_SIGNAL;
                let a = SyncobjArray::decode(arg, timeline);
                if a.flags != 0 {
                    return Err(EINVAL);
                }
                if a.count == 0 {
                    return Err(EINVAL);
                }
                let objs =
                    self.syncobjs_of(c, a.handles, if timeline { a.points } else { 0 }, a.count)?;
                for (obj, point) in objs.iter() {
                    match nr {
                        DRM_SYNCOBJ_RESET => obj.replace(None),
                        _ => obj.add_point(*point, Fence::new(0, true)?)?,
                    }
                }
                self.device.changed();
                Ok(Done::Ok)
            }
            DRM_SYNCOBJ_QUERY => {
                let a = SyncobjArray::decode(arg, true);
                if a.flags & !DRM_SYNCOBJ_QUERY_FLAGS_LAST_SUBMITTED != 0 || a.count == 0 {
                    return Err(EINVAL);
                }
                let objs = self.syncobjs_of(c, a.handles, 0, a.count)?;
                let last = a.flags & DRM_SYNCOBJ_QUERY_FLAGS_LAST_SUBMITTED != 0;
                for (i, (obj, _)) in objs.iter().enumerate() {
                    let v = obj.payload(last);
                    c.user.write(a.points + 8 * i as u64, &v.to_le_bytes())?;
                }
                Ok(Done::Ok)
            }
            DRM_SYNCOBJ_TRANSFER => {
                let t = SyncobjTransfer::decode(arg);
                if t.flags & !DRM_SYNCOBJ_WAIT_FLAGS_WAIT_FOR_SUBMIT != 0 {
                    return Err(EINVAL);
                }
                let (src, dst) = {
                    let s = self.state.lock();
                    (
                        s.syncobjs.get(t.src).cloned().ok_or(ENOENT)?,
                        s.syncobjs.get(t.dst).cloned().ok_or(ENOENT)?,
                    )
                };
                let fence = src.fence_at(t.src_point).ok_or(EINVAL)?;
                dst.add_point(t.dst_point, fence)?;
                self.device.changed();
                Ok(Done::Ok)
            }
            _ => {
                crate::nt::ledger::record("drm ioctl", "linux option missing", u64::from(nr));
                Err(EINVAL)
            }
        }
    }

    fn version(&self, c: &Caller<'_>, arg: &mut [u8]) -> Answer {
        const NAME: &[u8] = b"amdgpu";
        const DATE: &[u8] = b"20150101";
        let desc = self.device.backend.describe().as_bytes();
        let v = VersionIn::decode(arg);
        // Each text copied up to the caller's length, the whole length
        // answered (libdrm asks twice: lengths, then texts).
        for ((len, ptr), text) in [(v.name, NAME), (v.date, DATE), (v.desc, desc)] {
            let n = (len as usize).min(text.len());
            if n > 0 && ptr != 0 {
                c.user.write(ptr, &text[..n])?;
            }
        }
        VersionIn::encode(arg, (3, 49, 0), NAME.len(), DATE.len(), desc.len());
        Ok(Done::Ok)
    }

    fn amdgpu(&self, c: &Caller<'_>, n: u32, arg: &mut [u8]) -> Answer {
        match n {
            AMDGPU_GEM_CREATE => self.gem_create(c, arg),
            AMDGPU_GEM_MMAP => {
                let s = self.state.lock();
                let bo = s.bos.get(u32_at(arg, 0)).ok_or(ENOENT)?;
                if bo.flags & AMDGPU_GEM_CREATE_NO_CPU_ACCESS != 0 {
                    return Err(EPERM);
                }
                let offset = bo.offset;
                drop(s);
                arg.fill(0);
                put_u64(arg, 0, offset);
                Ok(Done::Ok)
            }
            AMDGPU_CTX => self.ctx(c, arg),
            AMDGPU_BO_LIST => self.bo_list(c, arg),
            AMDGPU_CS => self.cs(c, arg),
            AMDGPU_INFO => self.info(c, arg),
            AMDGPU_GEM_METADATA => self.metadata(arg),
            AMDGPU_GEM_WAIT_IDLE => {
                let (handle, timeout) = (u32_at(arg, 0), u64_at(arg, 8));
                let bo = self.state.lock().bos.get(handle).cloned().ok_or(ENOENT)?;
                let busy = bo.busy.lock().as_ref().is_some_and(|f| !f.signalled());
                if busy && deadline(timeout).is_none_or(|d| c.now < d) {
                    return Ok(Done::Pending(deadline(timeout)));
                }
                arg.fill(0);
                put_u32(arg, 0, u32::from(busy));
                put_u32(arg, 4, bo.domains as u32);
                Ok(Done::Ok)
            }
            AMDGPU_GEM_VA => self.gem_va(arg),
            AMDGPU_WAIT_CS => {
                let w = WaitCs::decode(arg);
                let fence = self.fence(&w.fence)?;
                let busy = fence.as_ref().is_some_and(|f| !f.signalled());
                if busy && deadline(w.timeout).is_none_or(|d| c.now < d) {
                    return Ok(Done::Pending(deadline(w.timeout)));
                }
                arg.fill(0);
                put_u64(arg, 0, u64::from(busy));
                Ok(Done::Ok)
            }
            AMDGPU_GEM_OP => self.gem_op(c, arg),
            AMDGPU_WAIT_FENCES => self.wait_fences(c, arg),
            AMDGPU_VM => {
                // RESERVE_VMID / UNRESERVE_VMID: a VMID of its own is a
                // debugging aid; there is nothing to reserve in the sim
                // and the real backend gives each open its own already.
                match u32_at(arg, 0) {
                    AMDGPU_VM_OP_RESERVE_VMID | AMDGPU_VM_OP_UNRESERVE_VMID => {
                        arg.fill(0);
                        Ok(Done::Ok)
                    }
                    _ => Err(EINVAL),
                }
            }
            // DRM master only (amdgpu_sched_ioctl): a render node is not.
            AMDGPU_SCHED => Err(EACCES),
            _ => {
                crate::nt::ledger::record("amdgpu ioctl", "linux option missing", u64::from(n));
                Err(EINVAL)
            }
        }
    }

    fn gem_create(&self, c: &Caller<'_>, arg: &mut [u8]) -> Answer {
        let g = GemCreate::decode(arg);
        if g.flags & !AMDGPU_GEM_CREATE_SETTABLE_MASK != 0
            || g.domains & !AMDGPU_GEM_DOMAIN_MASK != 0
        {
            return Err(EINVAL);
        }
        // No TMZ (encrypted memory) on either backend.
        if g.flags & AMDGPU_GEM_CREATE_ENCRYPTED != 0 {
            return Err(EINVAL);
        }
        if g.domains & AMDGPU_GEM_DOMAIN_MMIO_REMAP != 0 {
            return Err(EINVAL);
        }
        let flags = g.flags | AMDGPU_GEM_CREATE_VRAM_CLEARED;
        let oa = AMDGPU_GEM_DOMAIN_GDS | AMDGPU_GEM_DOMAIN_GWS | AMDGPU_GEM_DOMAIN_OA;
        if g.domains & oa != 0 {
            if flags & AMDGPU_GEM_CREATE_VM_ALWAYS_VALID != 0 {
                return Err(EINVAL);
            }
            // gfx12 has none of these on-chip memories.
            crate::nt::ledger::record("amdgpu GEM_CREATE", "linux option missing", g.domains);
            return Err(EINVAL);
        }
        if g.domains & AMDGPU_GEM_DOMAIN_DOORBELL != 0 {
            crate::nt::ledger::record("amdgpu GEM_CREATE", "linux option missing", g.domains);
            return Err(EINVAL);
        }
        // A size of 0 is EINVAL (gala's answer: amdgpu's comes from TTM).
        let size = g.size.checked_next_multiple_of(4096).filter(|&s| s > 0).ok_or(EINVAL)?;
        // Which heap it counts in: VRAM if asked (its CPU-visible part
        // when the CPU must reach it), else GTT (CPU-only memory is GTT's
        // too, as amdgpu places it).
        let heaps = self.device.backend.heaps(self.device.used());
        let vram = g.domains & AMDGPU_GEM_DOMAIN_VRAM != 0;
        if size > heaps[if vram { 0 } else { 2 }].total {
            return Err(ENOMEM);
        }
        let visible = flags & AMDGPU_GEM_CREATE_CPU_ACCESS_REQUIRED != 0 && size <= heaps[1].total;
        let heap = match (vram, visible) {
            (true, true) => 1,
            (true, false) => 0,
            (false, _) => 2,
        };
        let charge = Held::try_new(c.quota, Pool::NonPaged, size).map_err(|_| ENOMEM)?;
        let memory = self.device.backend.memory(size)?;
        let (id, offset) = self.device.place(size)?;
        self.device.charge(heap, size, true);
        let bo = KArc::try_new(Bo {
            id,
            size,
            alignment: g.alignment,
            domains: g.domains,
            flags,
            memory,
            offset,
            heap,
            device: self.device,
            _charge: charge,
            meta: IrqMutex::new(Metadata { tiling: 0, flags: 0, size: 0, data: [0; 64] }),
            busy: IrqMutex::new(None),
        })
        .map_err(|_| ENOMEM)?;
        let handle = {
            let mut s = self.state.lock();
            let h = s.bos.insert(bo).map_err(full)?;
            self.sync_counts(&s);
            h
        };
        arg.fill(0);
        put_u32(arg, 0, handle);
        Ok(Done::Ok)
    }

    fn info(&self, c: &Caller<'_>, arg: &mut [u8]) -> Answer {
        let q = Info::decode(arg);
        if q.out_size == 0 || q.out == 0 {
            return Err(EINVAL);
        }
        let mut answer = [0u8; 512];
        let size = match q.query {
            AMDGPU_INFO_MEMORY => {
                encode_memory(&mut answer, self.device.backend.heaps(self.device.used()));
                MEMORY_INFO_SIZE
            }
            AMDGPU_INFO_VRAM_GTT => {
                let h = self.device.backend.heaps(self.device.used());
                put_u64(&mut answer, 0, h[0].usable);
                put_u64(&mut answer, 8, h[1].usable);
                put_u64(&mut answer, 16, h[2].usable);
                VRAM_GTT_SIZE
            }
            AMDGPU_INFO_VRAM_USAGE | AMDGPU_INFO_VIS_VRAM_USAGE | AMDGPU_INFO_GTT_USAGE => {
                let used = self.device.used();
                let v = match q.query {
                    AMDGPU_INFO_VRAM_USAGE => used[0] + used[1],
                    AMDGPU_INFO_VIS_VRAM_USAGE => used[1],
                    _ => used[2],
                };
                put_u64(&mut answer, 0, v);
                8
            }
            // Nothing moves, is evicted or faults in the sim; no VRAM is
            // lost.
            AMDGPU_INFO_NUM_BYTES_MOVED
            | AMDGPU_INFO_NUM_EVICTIONS
            | AMDGPU_INFO_NUM_VRAM_CPU_PAGE_FAULTS => 8,
            AMDGPU_INFO_VRAM_LOST_COUNTER => 4,
            AMDGPU_INFO_TIMESTAMP => {
                // The GPU's counter runs at gpu_counter_freq (kHz).
                let ticks = (u128::from(c.now) * 100_000 / 1_000_000) as u64;
                put_u64(&mut answer, 0, ticks);
                8
            }
            AMDGPU_INFO_READ_MMR_REG => {
                let (reg, count, instance) = (q.args[0], q.args[1], q.args[2]);
                if count > 128 {
                    return Err(EINVAL);
                }
                for i in 0..count {
                    let (v, known) = self.device.backend.register(reg + i, instance);
                    if !known {
                        crate::nt::ledger::record(
                            "amdgpu READ_MMR_REG",
                            "linux option missing",
                            u64::from(reg + i),
                        );
                    }
                    put_u32(&mut answer, 4 * i as usize, v);
                }
                4 * count as usize
            }
            _ => match self.device.backend.info(&q, &mut answer) {
                Some(n) => n,
                None => {
                    crate::nt::ledger::record(
                        "amdgpu INFO",
                        "linux option missing",
                        u64::from(q.query),
                    );
                    return Err(EINVAL);
                }
            },
        };
        let n = size.min(q.out_size as usize);
        c.user.write(q.out, &answer[..n])?;
        Ok(Done::Ok)
    }

    fn ctx(&self, c: &Caller<'_>, arg: &mut [u8]) -> Answer {
        let x = CtxIn::decode(arg);
        let priority = match x.priority {
            AMDGPU_CTX_PRIORITY_VERY_LOW
            | -512
            | AMDGPU_CTX_PRIORITY_NORMAL
            | AMDGPU_CTX_PRIORITY_HIGH
            | AMDGPU_CTX_PRIORITY_VERY_HIGH => x.priority,
            _ => AMDGPU_CTX_PRIORITY_NORMAL,
        };
        let mut s = self.state.lock();
        match x.op {
            AMDGPU_CTX_OP_ALLOC_CTX => {
                if x.flags != 0 {
                    return Err(EINVAL);
                }
                if priority > AMDGPU_CTX_PRIORITY_NORMAL && !c.privileged {
                    return Err(EACCES);
                }
                let h = s
                    .ctxs
                    .insert(Ctx { priority, stable_pstate: 0, rings: Vec::new() })
                    .map_err(full)?;
                self.sync_counts(&s);
                arg.fill(0);
                put_u32(arg, 0, h);
            }
            AMDGPU_CTX_OP_FREE_CTX => {
                if x.flags != 0 {
                    return Err(EINVAL);
                }
                s.ctxs.remove(x.ctx).ok_or(EINVAL)?;
                self.sync_counts(&s);
                arg.fill(0);
            }
            AMDGPU_CTX_OP_QUERY_STATE | AMDGPU_CTX_OP_QUERY_STATE2 => {
                if x.flags != 0 {
                    return Err(EINVAL);
                }
                s.ctxs.get(x.ctx).ok_or(EINVAL)?;
                // No reset has happened: no flags, no hangs, NO_RESET.
                arg.fill(0);
            }
            AMDGPU_CTX_OP_GET_STABLE_PSTATE => {
                let ctx = s.ctxs.get(x.ctx).ok_or(EINVAL)?;
                let v = ctx.stable_pstate;
                arg.fill(0);
                put_u32(arg, 0, v);
            }
            AMDGPU_CTX_OP_SET_STABLE_PSTATE => {
                if x.flags & !AMDGPU_CTX_STABLE_PSTATE_FLAGS_MASK != 0 {
                    return Err(EINVAL);
                }
                let ctx = s.ctxs.get_mut(x.ctx).ok_or(EINVAL)?;
                ctx.stable_pstate = x.flags;
                arg.fill(0);
            }
            _ => return Err(EINVAL),
        }
        Ok(Done::Ok)
    }

    /// The objects of `count` handles (and points) at `handles`.
    fn bos_of(&self, entries: &[u8], count: u32) -> Result<Vec<KArc<Bo>>, u16> {
        let s = self.state.lock();
        let mut out = Vec::new();
        out.try_reserve_exact(count as usize).map_err(|_| ENOMEM)?;
        for i in 0..count as usize {
            let bo = s.bos.get(u32_at(entries, i * 8)).ok_or(ENOENT)?;
            let _ = out.try_push(bo.clone());
        }
        Ok(out)
    }

    fn bo_list(&self, c: &Caller<'_>, arg: &mut [u8]) -> Answer {
        let l = BoListIn::decode(arg);
        let entries = read_array(c.user, l.entries, l.count, l.entry_size, 8)?;
        let handle = match l.op {
            AMDGPU_BO_LIST_OP_CREATE => {
                let bos = self.bos_of(&entries, l.count)?;
                self.state.lock().lists.insert(bos).map_err(full)?
            }
            AMDGPU_BO_LIST_OP_DESTROY => {
                // amdgpu answers 0 whether the list existed or not.
                let old = self.state.lock().lists.remove(l.list);
                drop(old);
                0
            }
            AMDGPU_BO_LIST_OP_UPDATE => {
                let bos = self.bos_of(&entries, l.count)?;
                let mut s = self.state.lock();
                let slot = s.lists.get_mut(l.list).ok_or(ENOENT)?;
                let old = core::mem::replace(slot, bos);
                drop(s);
                drop(old);
                l.list
            }
            _ => return Err(EINVAL),
        };
        arg.fill(0);
        put_u32(arg, 0, handle);
        Ok(Done::Ok)
    }

    fn metadata(&self, arg: &mut [u8]) -> Answer {
        let (handle, op) = (u32_at(arg, 0), u32_at(arg, 4));
        let bo = self.state.lock().bos.get(handle).cloned().ok_or(ENOENT)?;
        match op {
            AMDGPU_GEM_METADATA_OP_SET_METADATA => {
                let size = u32_at(arg, 24);
                if size > 256 {
                    return Err(EINVAL);
                }
                let mut m = bo.meta.lock();
                m.flags = u64_at(arg, 8);
                m.tiling = u64_at(arg, 16);
                m.size = size;
                for i in 0..64 {
                    m.data[i] = u32_at(arg, 28 + 4 * i);
                }
            }
            AMDGPU_GEM_METADATA_OP_GET_METADATA => {
                let m = *bo.meta.lock();
                put_u64(arg, 8, m.flags);
                put_u64(arg, 16, m.tiling);
                put_u32(arg, 24, m.size);
                for i in 0..64 {
                    put_u32(arg, 28 + 4 * i, if (i as u32) * 4 < m.size { m.data[i] } else { 0 });
                }
            }
            _ => return Err(EINVAL),
        }
        Ok(Done::Ok)
    }

    fn gem_op(&self, c: &Caller<'_>, arg: &mut [u8]) -> Answer {
        let (handle, op, value) = (u32_at(arg, 0), u32_at(arg, 4), u64_at(arg, 8));
        let bo = self.state.lock().bos.get(handle).cloned().ok_or(ENOENT)?;
        match op {
            AMDGPU_GEM_OP_GET_GEM_CREATE_INFO => {
                let mut info = [0u8; 32];
                put_u64(&mut info, 0, bo.size);
                put_u64(&mut info, 8, bo.alignment);
                put_u64(&mut info, 16, bo.domains);
                put_u64(&mut info, 24, bo.flags);
                c.user.write(value, &info)?;
                Ok(Done::Ok)
            }
            AMDGPU_GEM_OP_SET_PLACEMENT => {
                // The sim keeps every object where it is; the preferred
                // domains are taken and not acted on.
                if value & !(AMDGPU_GEM_DOMAIN_VRAM | AMDGPU_GEM_DOMAIN_GTT | AMDGPU_GEM_DOMAIN_CPU)
                    != 0
                {
                    return Err(EINVAL);
                }
                Ok(Done::Ok)
            }
            _ => {
                crate::nt::ledger::record("amdgpu GEM_OP", "linux option missing", u64::from(op));
                Err(EINVAL)
            }
        }
    }

    fn gem_va(&self, arg: &mut [u8]) -> Answer {
        let v = GemVa::decode(arg);
        if v.timeline_syncobj != 0 || v.num_syncobjs != 0 {
            // Fences in and out of a mapping change: every mapping is
            // done at once here, so none is waited for; the out object
            // would be signalled at once.
            crate::nt::ledger::record(
                "amdgpu GEM_VA",
                "linux option missing",
                u64::from(v.num_syncobjs),
            );
        }
        let mut s = self.state.lock();
        let va = s.vm.check(&v)?;
        let bo = if v.operation != AMDGPU_VA_OP_CLEAR && v.flags & AMDGPU_VM_PAGE_PRT == 0 {
            let bo = s.bos.get(v.handle).ok_or(ENOENT)?;
            Some((bo.id, bo.size))
        } else {
            None
        };
        let r =
            va::Request { op: v.operation, flags: v.flags, va, offset: v.offset, size: v.size, bo };
        s.vm.apply(&r)?;
        self.sync_counts(&s);
        Ok(Done::Ok)
    }

    /// The fence of a submission (ctx, ip, instance, ring, seq): None if
    /// it is old enough to be signalled for certain; EINVAL for a
    /// context, ring or sequence number that does not exist
    /// (amdgpu_ctx_get_fence).
    fn fence(&self, f: &FenceRef) -> Result<Option<KArc<Fence>>, u16> {
        let s = self.state.lock();
        let ctx = s.ctxs.get(f.ctx).ok_or(EINVAL)?;
        self.check_ring(f.ip_type, f.ip_instance, f.ring)?;
        let Some(r) = ctx.rings.iter().find(|r| r.ip == f.ip_type && r.ring == f.ring) else {
            // Nothing submitted there: only seq 0 exists... none does.
            return if f.seq == 0 { Ok(None) } else { Err(EINVAL) };
        };
        if f.seq >= r.next {
            return Err(EINVAL);
        }
        Ok(r.fences.iter().find(|(s, _)| *s == f.seq).map(|(_, f)| f.clone()))
    }

    fn check_ring(&self, ip: u32, instance: u32, ring: u32) -> Result<(), u16> {
        if ip >= AMDGPU_HW_IP_NUM || instance != 0 || ring >= 32 {
            return Err(EINVAL);
        }
        if self.device.backend.rings(ip) & (1 << ring) == 0 {
            return Err(EINVAL);
        }
        Ok(())
    }

    fn wait_fences(&self, c: &Caller<'_>, arg: &mut [u8]) -> Answer {
        let (fences, count, all, timeout) =
            (u64_at(arg, 0), u32_at(arg, 8), u32_at(arg, 12) != 0, u64_at(arg, 16));
        let bytes = read_array(c.user, fences, count, FenceRef::SIZE as u32, FenceRef::SIZE)?;
        let mut first = None;
        let mut pending = false;
        for i in 0..count as usize {
            let f = FenceRef::decode_fence(&bytes[i * FenceRef::SIZE..]);
            let done = self.fence(&f)?.is_none_or(|f| f.signalled());
            if done {
                first.get_or_insert(i as u32);
            } else {
                pending = true;
            }
        }
        let satisfied = if all { !pending } else { first.is_some() };
        if !satisfied && deadline(timeout).is_none_or(|d| c.now < d) {
            return Ok(Done::Pending(deadline(timeout)));
        }
        arg.fill(0);
        put_u32(arg, 0, u32::from(satisfied));
        put_u32(arg, 4, first.unwrap_or(0));
        Ok(Done::Ok)
    }

    fn syncobjs_of(
        &self,
        c: &Caller<'_>,
        handles: u64,
        points: u64,
        count: u32,
    ) -> Result<Vec<(KArc<Syncobj>, u64)>, u16> {
        let hs = read_u32s(c.user, handles, count)?;
        let ps = if points != 0 { read_u64s(c.user, points, count)? } else { Vec::new() };
        let s = self.state.lock();
        sync::find_all(&hs, &ps, |h| s.syncobjs.get(h).cloned())
    }

    fn syncobj_wait(&self, c: &Caller<'_>, arg: &mut [u8], timeline: bool) -> Answer {
        let w = SyncobjWait::decode(arg, timeline);
        let known = DRM_SYNCOBJ_WAIT_FLAGS_WAIT_ALL
            | DRM_SYNCOBJ_WAIT_FLAGS_WAIT_FOR_SUBMIT
            | DRM_SYNCOBJ_WAIT_FLAGS_WAIT_AVAILABLE
            | DRM_SYNCOBJ_WAIT_FLAGS_WAIT_DEADLINE;
        if w.flags & !known != 0 || w.count == 0 {
            return Err(EINVAL);
        }
        let objs = self.syncobjs_of(c, w.handles, if timeline { w.points } else { 0 }, w.count)?;
        let wait = sync::Wait {
            objects: &objs,
            all: w.flags & DRM_SYNCOBJ_WAIT_FLAGS_WAIT_ALL != 0,
            for_submit: w.flags & DRM_SYNCOBJ_WAIT_FLAGS_WAIT_FOR_SUBMIT != 0,
            available: timeline && w.flags & DRM_SYNCOBJ_WAIT_FLAGS_WAIT_AVAILABLE != 0,
        };
        match wait.check()? {
            sync::Outcome::Done(first) => {
                let at =
                    if timeline { SyncobjWait::FIRST_TIMELINE } else { SyncobjWait::FIRST_BINARY };
                put_u32(arg, at, first);
                Ok(Done::Ok)
            }
            sync::Outcome::Pending => {
                // An absolute CLOCK_MONOTONIC time; past it, ETIME.
                let d = deadline(w.timeout as u64);
                if d.is_some_and(|d| c.now >= d) {
                    return Err(ETIME);
                }
                Ok(Done::Pending(d))
            }
        }
    }

    fn cs(&self, c: &Caller<'_>, arg: &mut [u8]) -> Answer {
        let cs = CsIn::decode(arg);
        if cs.num_chunks == 0 {
            return Err(EINVAL);
        }
        {
            let s = self.state.lock();
            s.ctxs.get(cs.ctx).ok_or(EINVAL)?;
        }
        // Pass 1 (amdgpu_cs_pass1): the chunks, copied in.
        let pointers = read_u64s(c.user, cs.chunks, cs.num_chunks)?;
        let mut chunks: Vec<ChunkData> = Vec::new();
        chunks.try_reserve_exact(pointers.len()).map_err(|_| ENOMEM)?;
        let mut copied = 0usize;
        for p in pointers.iter() {
            let mut head = [0u8; Chunk::SIZE];
            c.user.read(*p, &mut head)?;
            let h = Chunk::decode(&head);
            let len = h.length_dw as usize * 4;
            copied = copied.checked_add(len).filter(|&t| t <= MAX_COPY).ok_or(ENOMEM)?;
            let data = read_array(c.user, h.data, h.length_dw, 4, 4)?;
            let _ = chunks.try_push(ChunkData { id: h.id, data });
        }
        let mut ibs: Vec<ChunkIb> = Vec::new();
        let mut list_chunk = None;
        let mut user_fence = None;
        let mut deps: Vec<FenceRef> = Vec::new();
        let mut waits: Vec<(u32, u64, u32)> = Vec::new();
        let mut signals: Option<Vec<(u32, u64)>> = None;
        for ch in chunks.iter() {
            let size = ch.data.len();
            match ch.id {
                AMDGPU_CHUNK_ID_IB => {
                    if size < ChunkIb::SIZE {
                        return Err(EINVAL);
                    }
                    let ib = ChunkIb::decode(&ch.data);
                    self.check_ring(ib.ip_type, ib.ip_instance, ib.ring)?;
                    // One ring per submission here (no gangs yet).
                    if ibs
                        .first()
                        .is_some_and(|f: &ChunkIb| (f.ip_type, f.ring) != (ib.ip_type, ib.ring))
                    {
                        crate::nt::ledger::record(
                            "amdgpu CS",
                            "linux option missing",
                            u64::from(ib.ip_type),
                        );
                        return Err(EINVAL);
                    }
                    if ib.flags & AMDGPU_IB_FLAG_CE != 0 {
                        return Err(EINVAL);
                    }
                    ibs.try_push(ib).map_err(|_| ENOMEM)?;
                }
                AMDGPU_CHUNK_ID_FENCE => {
                    if size < 8 {
                        return Err(EINVAL);
                    }
                    user_fence = Some((u32_at(&ch.data, 0), u32_at(&ch.data, 4)));
                }
                AMDGPU_CHUNK_ID_BO_HANDLES => {
                    if size < BoListIn::SIZE || list_chunk.is_some() {
                        return Err(EINVAL);
                    }
                    let l = BoListIn::decode(&ch.data);
                    let entries = read_array(c.user, l.entries, l.count, l.entry_size, 8)?;
                    list_chunk = Some(self.bos_of(&entries, l.count)?);
                }
                AMDGPU_CHUNK_ID_DEPENDENCIES | AMDGPU_CHUNK_ID_SCHEDULED_DEPENDENCIES => {
                    for i in 0..size / FenceRef::SIZE {
                        deps.try_push(FenceRef::decode_dep(&ch.data[i * FenceRef::SIZE..]))
                            .map_err(|_| ENOMEM)?;
                    }
                }
                AMDGPU_CHUNK_ID_SYNCOBJ_IN => {
                    for i in 0..size / 4 {
                        waits.try_push((u32_at(&ch.data, i * 4), 0, 0)).map_err(|_| ENOMEM)?;
                    }
                }
                AMDGPU_CHUNK_ID_SYNCOBJ_TIMELINE_WAIT => {
                    for i in 0..size / 16 {
                        let at = i * 16;
                        waits
                            .try_push((
                                u32_at(&ch.data, at),
                                u64_at(&ch.data, at + 8),
                                u32_at(&ch.data, at + 4),
                            ))
                            .map_err(|_| ENOMEM)?;
                    }
                }
                AMDGPU_CHUNK_ID_SYNCOBJ_OUT | AMDGPU_CHUNK_ID_SYNCOBJ_TIMELINE_SIGNAL => {
                    if signals.is_some() {
                        return Err(EINVAL);
                    }
                    let timeline = ch.id == AMDGPU_CHUNK_ID_SYNCOBJ_TIMELINE_SIGNAL;
                    let step = if timeline { 16 } else { 4 };
                    let mut v = Vec::new();
                    for i in 0..size / step {
                        let at = i * step;
                        let point = if timeline { u64_at(&ch.data, at + 8) } else { 0 };
                        v.try_push((u32_at(&ch.data, at), point)).map_err(|_| ENOMEM)?;
                    }
                    signals = Some(v);
                }
                AMDGPU_CHUNK_ID_CP_GFX_SHADOW => {
                    // Graphics state shadowing: nothing to shadow without
                    // a graphics ring that runs.
                }
                id => {
                    crate::nt::ledger::record(
                        "amdgpu CS chunk",
                        "linux option missing",
                        u64::from(id),
                    );
                    return Err(EINVAL);
                }
            }
        }
        let Some(first) = ibs.first().copied() else { return Err(EINVAL) };
        let s = self.state.lock();
        // The BO list: a chunk's or a handle's, not both.
        let list = match (list_chunk, cs.bo_list) {
            (Some(_), h) if h != 0 => return Err(EINVAL),
            (Some(l), _) => l,
            (None, 0) => Vec::new(),
            (None, h) => {
                let l = s.lists.get(h).ok_or(ENOENT)?;
                let mut v = Vec::new();
                v.try_reserve_exact(l.len()).map_err(|_| ENOMEM)?;
                for b in l.iter() {
                    let _ = v.try_push(b.clone());
                }
                v
            }
        };
        if let Some((handle, offset)) = user_fence {
            let bo = s.bos.get(handle).ok_or(EINVAL)?;
            if bo.size != 4096 || offset > 4096 - 8 {
                return Err(EINVAL);
            }
        }
        // gala's check, not amdgpu's: every IB is inside this open's
        // mappings (amdgpu leaves an unmapped IB to the GPU's VM fault).
        for ib in ibs.iter() {
            if !s.vm.covers(ib.va, u64::from(ib.bytes)) {
                return Err(EINVAL);
            }
        }
        drop(s);
        for d in deps.iter() {
            self.fence(d)?;
        }
        let mut wait_objs = Vec::new();
        let mut post = Vec::new();
        {
            let s = self.state.lock();
            for (h, point, flags) in waits.iter() {
                let obj = s.syncobjs.get(*h).ok_or(ENOENT)?;
                if obj.fence_at(*point).is_none() {
                    // drm_syncobj_find_fence: nothing to wait for is
                    // EINVAL; WAIT_FOR_SUBMIT would wait for a submission
                    // and gala answers ETIME at once (named in
                    // ARCHITECTURE: no wait-before-submit in CS).
                    return Err(if flags & DRM_SYNCOBJ_WAIT_FLAGS_WAIT_FOR_SUBMIT != 0 {
                        ETIME
                    } else {
                        EINVAL
                    });
                }
                wait_objs.try_push(obj.clone()).map_err(|_| ENOMEM)?;
            }
            for (h, point) in signals.iter().flatten() {
                let obj = s.syncobjs.get(*h).ok_or(EINVAL)?;
                post.try_push((obj.clone(), *point)).map_err(|_| ENOMEM)?;
            }
        }
        // The submission: a sequence number on its ring, a fence.
        let (seq, fence, priority) = {
            let mut s = self.state.lock();
            let ctx = s.ctxs.get_mut(cs.ctx).ok_or(EINVAL)?;
            let priority = ctx.priority;
            let i = match ctx
                .rings
                .iter()
                .position(|r| r.ip == first.ip_type && r.ring == first.ring)
            {
                Some(i) => i,
                None => {
                    ctx.rings
                        .try_push(RingState {
                            ip: first.ip_type,
                            ring: first.ring,
                            next: 1,
                            fences: Vec::new(),
                        })
                        .map_err(|_| ENOMEM)?;
                    ctx.rings.len() - 1
                }
            };
            let r = &mut ctx.rings[i];
            let seq = r.next;
            let fence = Fence::new(seq, false)?;
            if r.fences.len() >= FENCES_KEPT {
                r.fences.remove(0);
            }
            r.fences.try_push((seq, fence.clone())).map_err(|_| ENOMEM)?;
            r.next += 1;
            (seq, fence, priority)
        };
        let job =
            Job { ip: first.ip_type, ring: first.ring, seq, priority, ibs: &ibs, fence: &fence };
        self.device.backend.submit(&job)?;
        for bo in list.iter() {
            *bo.busy.lock() = Some(fence.clone());
        }
        for (obj, point) in post.iter() {
            obj.add_point(*point, fence.clone())?;
        }
        drop(wait_objs);
        let n = self.client.submissions.fetch_add(1, Ordering::Relaxed);
        self.device.submissions.fetch_add(1, Ordering::Relaxed);
        if n < LOGGED {
            let bytes: u64 = ibs.iter().map(|i| u64::from(i.bytes)).sum();
            log!(
                "gpu: cs pid {} ctx {} ip {} ring {} seq {}: {} IBs {} bytes, {} BOs, {} waits, {} signals ({}: {})",
                self.client.pid,
                cs.ctx,
                first.ip_type,
                first.ring,
                seq,
                ibs.len(),
                bytes,
                list.len(),
                waits.len(),
                post.len(),
                self.device.backend.name(),
                if fence.signalled() { "signalled, not executed" } else { "queued" }
            );
        }
        self.device.changed();
        arg.fill(0);
        put_u64(arg, 0, seq);
        Ok(Done::Ok)
    }

    // ---- what the front end's file descriptors use ----------------------

    /// The object behind `handle`, for a PRIME export.
    pub fn export_bo(&self, handle: u32) -> Result<KArc<Bo>, u16> {
        self.state.lock().bos.get(handle).cloned().ok_or(ENOENT)
    }

    /// A handle for `bo` in this open: the one it has already, if any
    /// (DRM's PRIME import gives an object one handle per open).
    pub fn import_bo(&self, bo: KArc<Bo>) -> Result<u32, u16> {
        let mut s = self.state.lock();
        if let Some((h, _)) = s.bos.iter().find(|(_, b)| b.id == bo.id) {
            return Ok(h);
        }
        let h = s.bos.insert(bo).map_err(full)?;
        self.sync_counts(&s);
        Ok(h)
    }

    pub fn syncobj(&self, handle: u32) -> Result<KArc<Syncobj>, u16> {
        self.state.lock().syncobjs.get(handle).cloned().ok_or(ENOENT)
    }

    pub fn add_syncobj(&self, obj: KArc<Syncobj>) -> Result<u32, u16> {
        let mut s = self.state.lock();
        let h = s.syncobjs.insert(obj).map_err(full)?;
        self.sync_counts(&s);
        Ok(h)
    }

    /// FENCE_TO_HANDLE's fence: a submission's, or a signalled one for a
    /// submission old enough to be done.
    pub fn fence_of(&self, f: &FenceRef) -> Result<KArc<Fence>, u16> {
        match self.fence(f)? {
            Some(f) => Ok(f),
            None => Fence::new(f.seq, true),
        }
    }

    /// The object mapped at mmap offset `offset` for `len` bytes, if this
    /// open has a handle to it: EACCES for another open's object, EINVAL
    /// for none or a length past it.
    pub fn mmap(&self, offset: u64, len: u64) -> Result<KArc<Bo>, u16> {
        let s = self.state.lock();
        match s.bos.iter().find(|(_, b)| b.offset == offset) {
            Some((_, b)) if len <= b.size => {
                if b.flags & AMDGPU_GEM_CREATE_NO_CPU_ACCESS != 0 {
                    return Err(EPERM);
                }
                Ok(b.clone())
            }
            Some(_) => Err(EINVAL),
            None if self.device.is_offset(offset) => Err(EACCES),
            None => Err(EINVAL),
        }
    }

    /// The state dump's lines for this open.
    pub fn describe(&self, out: &mut Text) -> core::fmt::Result {
        self.client.report(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gpu::Sim;
    use core::cell::RefCell;

    static DEV: Device = Device::new(&Sim, 128);

    /// User memory: one buffer at address 0x1000.
    struct Mem(RefCell<Vec<u8>>);

    const BASE: u64 = 0x1000;

    impl User for Mem {
        fn read(&self, addr: u64, out: &mut [u8]) -> Result<(), u16> {
            let m = self.0.borrow();
            let at = addr.checked_sub(BASE).ok_or(EFAULT)? as usize;
            out.copy_from_slice(m.get(at..at + out.len()).ok_or(EFAULT)?);
            Ok(())
        }
        fn write(&self, addr: u64, data: &[u8]) -> Result<(), u16> {
            let mut m = self.0.borrow_mut();
            let at = addr.checked_sub(BASE).ok_or(EFAULT)? as usize;
            m.get_mut(at..at + data.len()).ok_or(EFAULT)?.copy_from_slice(data);
            Ok(())
        }
    }

    fn mem() -> Mem {
        let mut v = Vec::new();
        v.try_reserve(0x4000).unwrap();
        v.resize(0x4000, 0);
        Mem(RefCell::new(v))
    }

    fn quota() -> KArc<Block> {
        Block::with_limits(1, "t", 1 << 30, 1 << 30, 1000).unwrap()
    }

    fn call<'a>(m: &'a Mem, q: &'a KArc<Block>) -> Caller<'a> {
        Caller { user: m, now: 1000, quota: q, privileged: false }
    }

    fn amd(n: u32) -> u32 {
        DRM_COMMAND_BASE + n
    }

    fn create(f: &DrmFile, c: &Caller<'_>, size: u64, domains: u64) -> u32 {
        let mut a = [0u8; 32];
        put_u64(&mut a, 0, size);
        put_u64(&mut a, 16, domains);
        assert_eq!(f.ioctl(c, amd(AMDGPU_GEM_CREATE), &mut a), Ok(Done::Ok));
        u32_at(&a, 0)
    }

    fn map(f: &DrmFile, c: &Caller<'_>, handle: u32, va: u64, size: u64) -> Answer {
        let mut a = [0u8; 64];
        put_u32(&mut a, 0, handle);
        put_u32(&mut a, 8, AMDGPU_VA_OP_MAP);
        put_u32(&mut a, 12, AMDGPU_VM_PAGE_READABLE | AMDGPU_VM_PAGE_EXECUTABLE);
        put_u64(&mut a, 16, va);
        put_u64(&mut a, 32, size);
        f.ioctl(c, amd(AMDGPU_GEM_VA), &mut a)
    }

    #[test]
    fn buffers_handles_and_isolation() {
        let (m, q) = (mem(), quota());
        let c = call(&m, &q);
        let f = DrmFile::open(&DEV, 1, b"t").unwrap();
        let g = DrmFile::open(&DEV, 2, b"u").unwrap();
        let h = create(&f, &c, 5000, AMDGPU_GEM_DOMAIN_VRAM);
        assert_eq!(h, 1);
        assert_eq!(q.pool(Pool::NonPaged).0, 8192);
        let mut a = [0u8; 8];
        put_u32(&mut a, 0, h);
        assert_eq!(f.ioctl(&c, amd(AMDGPU_GEM_MMAP), &mut a), Ok(Done::Ok));
        let offset = u64_at(&a, 0);
        assert!(offset >= super::super::MMAP_OFFSET_START);
        // The other open: the handle names nothing, the offset is not its.
        put_u32(&mut a, 0, h);
        assert_eq!(g.ioctl(&c, amd(AMDGPU_GEM_MMAP), &mut a), Err(ENOENT));
        assert!(matches!(g.mmap(offset, 4096), Err(EACCES)));
        assert!(f.mmap(offset, 8192).is_ok());
        assert!(matches!(f.mmap(offset, 8193), Err(EINVAL)));
        assert!(matches!(f.mmap(offset + 4096, 4096), Err(EINVAL)));
        // PRIME: the other open gets a handle of its own to the object.
        let gh = g.import_bo(f.export_bo(h).unwrap()).unwrap();
        assert_eq!(gh, 1);
        assert!(g.mmap(offset, 4096).is_ok());
        assert_eq!(g.import_bo(f.export_bo(h).unwrap()), Ok(1));
        // Bad flags and domains.
        let mut a = [0u8; 32];
        put_u64(&mut a, 0, 4096);
        put_u64(&mut a, 24, 1 << 40);
        assert_eq!(f.ioctl(&c, amd(AMDGPU_GEM_CREATE), &mut a), Err(EINVAL));
        put_u64(&mut a, 24, 0);
        put_u64(&mut a, 16, 0x100);
        assert_eq!(f.ioctl(&c, amd(AMDGPU_GEM_CREATE), &mut a), Err(EINVAL));
        // Close: EINVAL for a handle that is not there.
        let mut a = [0u8; 8];
        put_u32(&mut a, 0, 7);
        assert_eq!(f.ioctl(&c, DRM_GEM_CLOSE, &mut a), Err(EINVAL));
        put_u32(&mut a, 0, h);
        assert_eq!(f.ioctl(&c, DRM_GEM_CLOSE, &mut a), Ok(Done::Ok));
        // Still alive through the other open's handle.
        assert!(g.mmap(offset, 4096).is_ok());
        assert_eq!(q.pool(Pool::NonPaged).0, 8192);
        drop(g);
        assert_eq!(q.pool(Pool::NonPaged).0, 0);
        assert!(!DEV.is_offset(offset));
    }

    #[test]
    fn info_cut_at_the_callers_size() {
        let (m, q) = (mem(), quota());
        let c = call(&m, &q);
        let f = DrmFile::open(&DEV, 1, b"t").unwrap();
        let mut a = [0u8; 32];
        put_u64(&mut a, 0, BASE);
        put_u32(&mut a, 8, 8);
        put_u32(&mut a, 12, AMDGPU_INFO_DEV_INFO);
        m.0.borrow_mut()[8] = 0xaa;
        assert_eq!(f.ioctl(&c, amd(AMDGPU_INFO), &mut a), Ok(Done::Ok));
        assert_eq!(u32_at(&m.0.borrow(), 0), 0x7550);
        assert_eq!(m.0.borrow()[8], 0xaa);
        put_u32(&mut a, 12, 0x7f);
        assert_eq!(f.ioctl(&c, amd(AMDGPU_INFO), &mut a), Err(EINVAL));
        put_u32(&mut a, 8, 0);
        put_u32(&mut a, 12, AMDGPU_INFO_DEV_INFO);
        assert_eq!(f.ioctl(&c, amd(AMDGPU_INFO), &mut a), Err(EINVAL));
    }

    #[test]
    fn submission_signals_its_syncobj() {
        let (m, q) = (mem(), quota());
        let c = call(&m, &q);
        let f = DrmFile::open(&DEV, 1, b"t").unwrap();
        let bo = create(&f, &c, 4096, AMDGPU_GEM_DOMAIN_GTT);
        assert_eq!(map(&f, &c, bo, 0x100000, 4096), Ok(Done::Ok));
        // Overlapping: EINVAL.
        assert_eq!(map(&f, &c, bo, 0x100000, 4096), Err(EINVAL));
        let mut ctx = [0u8; 16];
        put_u32(&mut ctx, 0, AMDGPU_CTX_OP_ALLOC_CTX);
        assert_eq!(f.ioctl(&c, amd(AMDGPU_CTX), &mut ctx), Ok(Done::Ok));
        let ctx_id = u32_at(&ctx, 0);
        let mut so = [0u8; 8];
        assert_eq!(f.ioctl(&c, DRM_SYNCOBJ_CREATE, &mut so), Ok(Done::Ok));
        let so = u32_at(&so, 0);
        // User memory: chunk pointers at 0x1000, chunks at 0x1100, data
        // at 0x1200 (IB) and 0x1300 (syncobj out).
        {
            let mut mm = m.0.borrow_mut();
            put_u64(&mut mm, 0, 0x1100);
            put_u64(&mut mm, 8, 0x1110);
            put_u32(&mut mm, 0x100, AMDGPU_CHUNK_ID_IB);
            put_u32(&mut mm, 0x104, 8);
            put_u64(&mut mm, 0x108, 0x1200);
            put_u32(&mut mm, 0x110, AMDGPU_CHUNK_ID_SYNCOBJ_OUT);
            put_u32(&mut mm, 0x114, 1);
            put_u64(&mut mm, 0x118, 0x1300);
            put_u64(&mut mm, 0x208, 0x100000);
            put_u32(&mut mm, 0x210, 64);
            put_u32(&mut mm, 0x214, AMDGPU_HW_IP_COMPUTE);
            put_u32(&mut mm, 0x300, so);
            // The handle array for the wait, at 0x1400.
            put_u32(&mut mm, 0x400, so);
        }
        // Not signalled yet: a wait with timeout now is ETIME; without
        // WAIT_FOR_SUBMIT, EINVAL (no fence).
        let mut w = [0u8; 40];
        put_u64(&mut w, 0, 0x1400);
        put_u64(&mut w, 8, 0);
        put_u32(&mut w, 16, 1);
        assert_eq!(f.ioctl(&c, DRM_SYNCOBJ_WAIT, &mut w), Err(EINVAL));
        put_u32(&mut w, 20, DRM_SYNCOBJ_WAIT_FLAGS_WAIT_FOR_SUBMIT);
        assert_eq!(f.ioctl(&c, DRM_SYNCOBJ_WAIT, &mut w), Err(ETIME));
        put_u64(&mut w, 8, u64::MAX);
        assert_eq!(f.ioctl(&c, DRM_SYNCOBJ_WAIT, &mut w), Ok(Done::Pending(None)));
        let mut cs = [0u8; 24];
        put_u32(&mut cs, 0, ctx_id);
        put_u32(&mut cs, 8, 2);
        put_u64(&mut cs, 16, 0x1000);
        assert_eq!(f.ioctl(&c, amd(AMDGPU_CS), &mut cs), Ok(Done::Ok));
        assert_eq!(u64_at(&cs, 0), 1);
        assert_eq!(f.ioctl(&c, DRM_SYNCOBJ_WAIT, &mut w), Ok(Done::Ok));
        // An IB outside the mappings: EINVAL; a ring that is not there.
        m.0.borrow_mut()[0x208..0x210].copy_from_slice(&0x200000u64.to_le_bytes());
        let mut cs2 = cs;
        put_u32(&mut cs2, 0, ctx_id);
        put_u32(&mut cs2, 4, 0);
        put_u32(&mut cs2, 8, 2);
        put_u32(&mut cs2, 12, 0);
        put_u64(&mut cs2, 16, 0x1000);
        assert_eq!(f.ioctl(&c, amd(AMDGPU_CS), &mut cs2), Err(EINVAL));
        // WAIT_CS on seq 1: done; seq 2 does not exist.
        let mut wc = [0u8; 32];
        put_u64(&mut wc, 0, 1);
        put_u32(&mut wc, 16, AMDGPU_HW_IP_COMPUTE);
        put_u32(&mut wc, 28, ctx_id);
        assert_eq!(f.ioctl(&c, amd(AMDGPU_WAIT_CS), &mut wc), Ok(Done::Ok));
        assert_eq!(u64_at(&wc, 0), 0);
        put_u64(&mut wc, 0, 2);
        put_u32(&mut wc, 28, ctx_id);
        assert_eq!(f.ioctl(&c, amd(AMDGPU_WAIT_CS), &mut wc), Err(EINVAL));
        // A context that is not there.
        put_u32(&mut cs, 0, 99);
        put_u32(&mut cs, 8, 2);
        assert_eq!(f.ioctl(&c, amd(AMDGPU_CS), &mut cs), Err(EINVAL));
    }
}
