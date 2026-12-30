//! The GPU's render node for the Linux personality (ROADMAP AMD, the
//! kernel interface of ARCHITECTURE "AMD compute driver"):
//! `/dev/dri/renderD128` and what libdrm reads to find it, so Ubuntu's
//! unmodified libdrm and RADV open it as on Linux. user/lx/drm_test is
//! the ioctl-level spec, user/lx/radv_test (scenario lx_radv_kernel) the
//! one of RADV on it.
//!
//! What is here (the device's objects and rules are `gpu`'s):
//! - the node: `/dev/dri/renderD128`, a character device 226:128 found
//!   by path as /dev/null is (`node_at`), listed in a `/dev` volume that
//!   holds only `dri/` (the path-found devices are not listed, as
//!   before), mounted while a GPU exists;
//! - sysfs as libdrm 2.4's drmGetDevice2 walks it, a `/sys` volume:
//!   `dev/char/226:128` a link to the node's directory under
//!   `devices/pci0000:00/<slot>/drm/renderD128` (`dev`, `uevent` with
//!   DEVNAME, `device` and `subsystem` links), the PCI function's
//!   directory (`vendor`, `device`, `subsystem_vendor`,
//!   `subsystem_device`, `revision`, `class`, `uevent` with
//!   PCI_SLOT_NAME, `subsystem` a link ending in `bus/pci`, `drm/`);
//! - each open a descriptor (`Object::Drm(Drm::Render)`) holding its
//!   `gpu::open::DrmFile`, shared by fork and dup as Linux shares an
//!   open file;
//! - the ioctls: the argument copied in at the kernel's size
//!   (zero-extended from a shorter caller's, cut from a longer one's),
//!   answered by the open, copied back at the caller's size; a wait the
//!   open cannot answer yet blocks here on the device's waiters until a
//!   change or its deadline, and is asked again;
//! - the descriptors objects cross between opens with: a PRIME dma-buf
//!   (`Drm::DmaBuf`, mmap-able), a sync object's fd (`Drm::Syncobj`), a
//!   sync file (`Drm::SyncFile`, one fence);
//! - SYNCOBJ_EVENTFD: an eventfd (`lx::eventfd`) the device counts up
//!   once when the sync object's point signals (`gpu::Device::watch`);
//! - mmap of a buffer object at its GEM_MMAP offset (`source`): the
//!   object's memory, shared.
//!
//! Observability: `gpu:` lines (`gpu::open`), a ledger row for an ioctl
//! of another type or number, each descriptor a line in the state dump
//! (`describe`).

use super::dispatch::{Call, Result};
use super::errno::{EBADF, EFAULT, EINVAL, ENOMEM, ENOTTY};
use super::state::{Fd, Object};
use crate::fs::ramfs::{self, FsError, NodeId};
use crate::gpu::Notify;
use crate::gpu::open::{Bo, Caller, Done, DrmFile, User};
use crate::gpu::sync::{Fence, Syncobj};
use crate::gpu::uapi::{self, *};
use crate::mm::heap::KArc;
use crate::nt::{ledger, object::ObjectRef, platform};
use core::sync::atomic::{AtomicUsize, Ordering};

/// The DRM character devices' major (devices(7)).
pub const DRM_MAJOR: u32 = 226;

/// What a DRM descriptor is.
#[derive(Clone)]
pub enum Drm {
    /// An open of the render node.
    Render(KArc<DrmFile>),
    /// A buffer object exported with PRIME.
    DmaBuf(KArc<Bo>),
    /// A sync object exported whole.
    Syncobj(KArc<Syncobj>),
    /// One fence, exported as a sync file.
    SyncFile(KArc<Fence>),
}

/// The render node's path, if a GPU exists: its minor.
pub fn node_at(path: &[u8]) -> Option<u32> {
    let d = crate::gpu::device()?;
    let name = path.strip_prefix(b"/dev/dri/renderD")?;
    let minor: u32 = core::str::from_utf8(name).ok()?.parse().ok()?;
    (minor == d.minor && name.first() != Some(&b'0')).then_some(minor)
}

struct CallUser<'a, 'b>(&'a Call<'b>);

impl User for CallUser<'_, '_> {
    fn read(&self, addr: u64, out: &mut [u8]) -> core::result::Result<(), u16> {
        self.0.process.read(addr, out).map_err(|_| EFAULT)
    }

    fn write(&self, addr: u64, data: &[u8]) -> core::result::Result<(), u16> {
        self.0.process.write(addr, data).map_err(|_| EFAULT)
    }
}

/// open(2) of the render node: the device's descriptor decides, for the
/// process's NT token (`nt::gpu::check`: read and write, whatever the
/// open's O_ACCMODE, as every ioctl needs both), EACCES with a `gpu: open
/// refused` line otherwise.
pub fn open(call: &Call<'_>, nonblock: bool, cloexec: bool) -> Result {
    let device = crate::gpu::device().ok_or(super::errno::ENOENT)?;
    let comm = call.lx.comm(call.tid);
    let token = call.process.token.lock().clone();
    let checked = match &token.body {
        crate::nt::object::ObjectBody::Token(t) => crate::nt::gpu::check(&t.data.lock()),
        _ => Err(crate::nt::gpu::Refusal::Check(crate::nt::status::NtStatus::NO_TOKEN)),
    };
    if let Err(why) = checked {
        let name = core::str::from_utf8(&comm.0).unwrap_or("?").trim_end_matches('\0');
        let node = crate::gpu::open::Node(crate::gpu::open::Front::Linux, device.minor);
        crate::nt::gpu::refused(call.lx.pid, name, &node, &why);
        return Err(super::errno::EACCES);
    }
    let file = DrmFile::open(device, call.lx.pid, &comm.0)?;
    install(call, Drm::Render(file), nonblock, cloexec)
}

fn install(call: &Call<'_>, d: Drm, nonblock: bool, cloexec: bool) -> Result {
    let f = KArc::try_new(Fd::new(Object::Drm(d), nonblock)).map_err(|_| ENOMEM)?;
    call.lx.install_from(f, cloexec, 0)
}

/// ioctl(2) on a DRM descriptor.
pub fn ioctl(call: &Call<'_>, d: &Drm, cmd: u32, arg: u64) -> Result {
    let io = Ioctl::decode(cmd);
    let file = match d {
        Drm::Render(file) => file,
        // DMA_BUF_IOCTL_SYNC ('b' 0): the CPU's access brackets; the
        // sim's memory is coherent.
        Drm::DmaBuf(_) if io.kind == u32::from(b'b') && io.nr == 0 => return Ok(0),
        _ => return Err(ENOTTY),
    };
    if io.kind != DRM_IOCTL_BASE {
        ledger::record("drm ioctl type", "linux option missing", u64::from(cmd));
        return Err(ENOTTY);
    }
    let Some(size) = uapi::kernel_size(io.nr) else {
        ledger::record("drm ioctl", "linux option missing", u64::from(io.nr));
        file.account(io.nr, &Err(EINVAL));
        return Err(EINVAL);
    };
    let mut buf = [0u8; 512];
    let buf = &mut buf[..size];
    let user_size = io.size.min(size);
    if io.dir & IOC_WRITE != 0 && user_size > 0 {
        call.process.read(arg, &mut buf[..user_size]).map_err(|_| EFAULT)?;
    }
    let r = answer(call, file, io.nr, buf);
    file.account(io.nr, &r);
    r?;
    if io.dir & IOC_READ != 0 && user_size > 0 {
        call.process.write(arg, &buf[..user_size]).map_err(|_| EFAULT)?;
    }
    Ok(0)
}

fn answer(
    call: &Call<'_>,
    file: &KArc<DrmFile>,
    nr: u32,
    buf: &mut [u8],
) -> core::result::Result<Done, u16> {
    match nr {
        DRM_PRIME_HANDLE_TO_FD => {
            let (handle, flags) = (u32_at(buf, 0), u32_at(buf, 4));
            if flags & !(DRM_CLOEXEC | DRM_RDWR) != 0 {
                return Err(EINVAL);
            }
            let bo = file.export_bo(handle)?;
            let fd = install(call, Drm::DmaBuf(bo), false, flags & DRM_CLOEXEC != 0)?;
            put_u32(buf, 8, fd as u32);
            return Ok(Done::Ok);
        }
        DRM_PRIME_FD_TO_HANDLE => {
            let f = call.lx.fd(u64::from(u32_at(buf, 8))).ok_or(EBADF)?;
            let Object::Drm(Drm::DmaBuf(bo)) = &f.object else { return Err(EINVAL) };
            let h = file.import_bo(bo.clone())?;
            put_u32(buf, 0, h);
            return Ok(Done::Ok);
        }
        DRM_SYNCOBJ_HANDLE_TO_FD => {
            let (handle, flags, point) = (u32_at(buf, 0), u32_at(buf, 4), u64_at(buf, 16));
            let obj = file.syncobj(handle)?;
            let d = match flags {
                0 => Drm::Syncobj(obj),
                DRM_SYNCOBJ_HANDLE_TO_FD_FLAGS_EXPORT_SYNC_FILE => {
                    Drm::SyncFile(obj.fence_at(point).ok_or(EINVAL)?)
                }
                _ => return Err(EINVAL),
            };
            let fd = install(call, d, false, true)?;
            put_u32(buf, 8, fd as u32);
            return Ok(Done::Ok);
        }
        DRM_SYNCOBJ_FD_TO_HANDLE => {
            let (handle, flags, point) = (u32_at(buf, 0), u32_at(buf, 4), u64_at(buf, 16));
            let f = call.lx.fd(u64::from(u32_at(buf, 8))).ok_or(EBADF)?;
            match (flags, &f.object) {
                (0, Object::Drm(Drm::Syncobj(obj))) => {
                    let h = file.add_syncobj(obj.clone())?;
                    put_u32(buf, 0, h);
                }
                (
                    DRM_SYNCOBJ_FD_TO_HANDLE_FLAGS_IMPORT_SYNC_FILE,
                    Object::Drm(Drm::SyncFile(fence)),
                ) => {
                    file.syncobj(handle)?.add_point(point, fence.clone())?;
                    file.device.changed();
                }
                _ => return Err(EINVAL),
            }
            return Ok(Done::Ok);
        }
        n if n == DRM_COMMAND_BASE + AMDGPU_FENCE_TO_HANDLE => {
            let fence = file.fence_of(&FenceRef::decode_fence(buf))?;
            let what = u32_at(buf, 24);
            buf.fill(0);
            match what {
                AMDGPU_FENCE_TO_HANDLE_GET_SYNCOBJ | AMDGPU_FENCE_TO_HANDLE_GET_SYNCOBJ_FD => {
                    let obj = Syncobj::new(false)?;
                    obj.replace(Some(fence));
                    if what == AMDGPU_FENCE_TO_HANDLE_GET_SYNCOBJ {
                        put_u32(buf, 0, file.add_syncobj(obj)?);
                    } else {
                        put_u32(buf, 0, install(call, Drm::Syncobj(obj), false, true)? as u32);
                    }
                }
                AMDGPU_FENCE_TO_HANDLE_GET_SYNC_FILE_FD => {
                    put_u32(buf, 0, install(call, Drm::SyncFile(fence), false, true)? as u32);
                }
                _ => return Err(EINVAL),
            }
            return Ok(Done::Ok);
        }
        DRM_SYNCOBJ_EVENTFD => {
            // An eventfd counted up once when the point signals: the
            // fd's checks after the open's (EBADF for no descriptor,
            // EINVAL for one that is not an eventfd).
            let (obj, point, available) = file.eventfd_args(buf)?;
            let fd = u32_at(buf, 16) as i32;
            let f = u64::try_from(fd).ok().and_then(|fd| call.lx.fd(fd)).ok_or(EBADF)?;
            let Object::EventFd(e) = &f.object else { return Err(EINVAL) };
            file.watch(obj, point, available, Notify::EventFd(e.clone()))?;
            return Ok(Done::Ok);
        }
        _ => {}
    }
    let device = file.device;
    let user = CallUser(call);
    let quota = call.process.quota.clone();
    let privileged = super::identity::of_process(&call.process).uid == 0;
    loop {
        // The device's change count before the look: a change between
        // the look and the wait below makes the wait end at once.
        let seen = device.generation();
        let c = Caller { user: &user, now: platform::monotonic_ns(), quota: &quota, privileged };
        let deadline = match file.ioctl(&c, nr, buf)? {
            Done::Ok => return Ok(Done::Ok),
            Done::Pending(deadline) => deadline,
        };
        // Blocks until a submission, a signal or a sync object change
        // wakes the device's waiters, or the deadline; then looks again
        // (the answer past the deadline is the ioctl's timeout answer).
        let me = platform::current();
        device.waiters.add(me).map_err(|_| ENOMEM)?;
        super::wait::prepare(call, deadline);
        if device.generation() != seen {
            // Changed between the look and the wait: look again, awake.
            device.waiters.remove(me);
            super::wait::abandon();
            continue;
        }
        let r = super::wait::block(call);
        device.waiters.remove(me);
        r?;
    }
}

/// What an mmap of `d` at `offset` for `len` bytes maps: the buffer
/// object's memory and the view's offset in it.
pub fn source(d: &Drm, offset: u64, len: u64) -> core::result::Result<(ObjectRef, u64), u16> {
    match d {
        Drm::Render(file) => Ok((file.mmap(offset, len)?.memory.clone(), 0)),
        Drm::DmaBuf(bo) => {
            if offset.checked_add(len).is_none_or(|end| end > bo.size) {
                return Err(EINVAL);
            }
            Ok((bo.memory.clone(), offset))
        }
        _ => Err(super::errno::ENODEV),
    }
}

/// poll(2)'s events: a sync file is readable once its fence is
/// signalled, a dma-buf always (the sim's buffers are never busy for the
/// CPU), a render node and a sync object never.
pub fn readiness(d: &Drm) -> u16 {
    use super::socket::{POLLIN, POLLOUT, POLLRDNORM, POLLWRNORM};
    match d {
        Drm::SyncFile(f) if f.signalled() => POLLIN | POLLRDNORM,
        Drm::DmaBuf(_) => POLLIN | POLLRDNORM | POLLOUT | POLLWRNORM,
        _ => 0,
    }
}

/// The descriptor's line in the state dump.
pub fn describe(pid: u64, fd: usize, d: &Drm) {
    match d {
        Drm::Render(file) => {
            let mut t = crate::gpu::Text::default();
            let _ = file.describe(&mut t);
            let text = core::str::from_utf8(&t.0).unwrap_or("?").trim();
            crate::info!("lx: pid {pid} fd {fd}: renderD{} {}", file.device.minor, text);
        }
        Drm::DmaBuf(bo) => {
            crate::info!("lx: pid {pid} fd {fd}: dma-buf of buffer {} ({} bytes)", bo.id, bo.size)
        }
        Drm::Syncobj(o) => {
            crate::info!("lx: pid {pid} fd {fd}: sync object ({} timeline points)", o.points())
        }
        Drm::SyncFile(f) => {
            crate::info!(
                "lx: pid {pid} fd {fd}: sync file (seq {}, signalled {})",
                f.seq,
                f.signalled()
            )
        }
    }
}

// ---- /dev and /sys ---------------------------------------------------------

const NONE: NodeId = usize::MAX;
static DEV: AtomicUsize = AtomicUsize::new(NONE);
static SYS: AtomicUsize = AtomicUsize::new(NONE);

/// `/dev`'s volume while a GPU exists (NONE otherwise): `dri/renderD128`.
pub fn dev_volume(fs: &mut ramfs::RamFs) -> core::result::Result<NodeId, FsError> {
    let Some(d) = crate::gpu::device() else { return Ok(NONE) };
    let v = DEV.load(Ordering::Relaxed);
    if fs.node(v).is_some_and(|n| n.volume() == v) {
        return Ok(v);
    }
    let now = platform::system_time();
    let v = fs.create_volume(0o755, now)?;
    let dri = super::procfs::dir_in(fs, v, b"dri", now)?;
    let mut name = crate::gpu::Text::default();
    let _ = core::fmt::Write::write_fmt(&mut name, format_args!("renderD{}", d.minor));
    // A placeholder the listing shows: opening or stat'ing the path is
    // the device (`node_at`), whatever the node is; its mode is the
    // device descriptor's (`nt::gpu::linux_mode`).
    super::procfs::file_in(fs, dri, &name.0, b"", crate::nt::gpu::linux_mode().2 as u16, now)?;
    DEV.store(v, Ordering::Relaxed);
    Ok(v)
}

/// `/sys`'s volume while a GPU exists (NONE otherwise).
pub fn sys_volume(fs: &mut ramfs::RamFs) -> core::result::Result<NodeId, FsError> {
    let Some(d) = crate::gpu::device() else { return Ok(NONE) };
    let v = SYS.load(Ordering::Relaxed);
    if fs.node(v).is_some_and(|n| n.volume() == v) {
        return Ok(v);
    }
    let now = platform::system_time();
    let v = fs.create_volume(0o555, now)?;
    let pci = d.backend.pci();
    let mut t = crate::gpu::Text::default();
    let mut text =
        |args: core::fmt::Arguments<'_>| -> core::result::Result<alloc::vec::Vec<u8>, FsError> {
            t.0.clear();
            core::fmt::Write::write_fmt(&mut t, args).map_err(|_| FsError::NoMemory)?;
            crate::mm::heap::try_to_vec(&t.0).map_err(|_| FsError::NoMemory)
        };
    let minor = d.minor;
    let render = text(format_args!("renderD{minor}"))?;
    let devices = super::procfs::dir_in(fs, v, b"devices", now)?;
    let root = super::procfs::dir_in(fs, devices, b"pci0000:00", now)?;
    let func = super::procfs::dir_in(fs, root, pci.slot.as_bytes(), now)?;
    let files: [(&[u8], alloc::vec::Vec<u8>); 7] = [
        (b"vendor", text(format_args!("{:#06x}\n", pci.vendor))?),
        (b"device", text(format_args!("{:#06x}\n", pci.device))?),
        (b"subsystem_vendor", text(format_args!("{:#06x}\n", pci.subsystem_vendor))?),
        (b"subsystem_device", text(format_args!("{:#06x}\n", pci.subsystem_device))?),
        (b"revision", text(format_args!("{:#04x}\n", pci.revision))?),
        (b"class", text(format_args!("0x030000\n"))?),
        (
            b"uevent",
            text(format_args!(
                "DRIVER=amdgpu\nPCI_CLASS=30000\nPCI_ID={:04X}:{:04X}\nPCI_SUBSYS_ID={:04X}:{:04X}\nPCI_SLOT_NAME={}\nMODALIAS=pci:v{:08X}d{:08X}sv{:08X}sd{:08X}bc03sc00i00\n",
                pci.vendor,
                pci.device,
                pci.subsystem_vendor,
                pci.subsystem_device,
                pci.slot,
                pci.vendor,
                pci.device,
                pci.subsystem_vendor,
                pci.subsystem_device
            ))?,
        ),
    ];
    for (name, body) in files.iter() {
        super::procfs::file_in(fs, func, name, body, 0o444, now)?;
    }
    super::procfs::link_in(fs, func, b"subsystem", b"../../../bus/pci", now)?;
    let drm = super::procfs::dir_in(fs, func, b"drm", now)?;
    let node = super::procfs::dir_in(fs, drm, &render, now)?;
    super::procfs::file_in(
        fs,
        node,
        b"dev",
        &text(format_args!("{DRM_MAJOR}:{minor}\n"))?,
        0o444,
        now,
    )?;
    let uevent = text(format_args!(
        "MAJOR={DRM_MAJOR}\nMINOR={minor}\nDEVNAME=dri/renderD{minor}\nDEVTYPE=drm_minor\n"
    ))?;
    super::procfs::file_in(fs, node, b"uevent", &uevent, 0o444, now)?;
    let up = text(format_args!("../../../{}", pci.slot))?;
    super::procfs::link_in(fs, node, b"device", &up, now)?;
    super::procfs::link_in(fs, node, b"subsystem", b"../../../../../class/drm", now)?;
    let bus = super::procfs::dir_in(fs, v, b"bus", now)?;
    super::procfs::dir_in(fs, bus, b"pci", now)?;
    let class = super::procfs::dir_in(fs, v, b"class", now)?;
    let class_drm = super::procfs::dir_in(fs, class, b"drm", now)?;
    let to_node = text(format_args!("../../devices/pci0000:00/{}/drm/renderD{minor}", pci.slot))?;
    super::procfs::link_in(fs, class_drm, &render, &to_node, now)?;
    let dev = super::procfs::dir_in(fs, v, b"dev", now)?;
    let chr = super::procfs::dir_in(fs, dev, b"char", now)?;
    let numbers = text(format_args!("{DRM_MAJOR}:{minor}"))?;
    let to_node = text(format_args!("../../devices/pci0000:00/{}/drm/renderD{minor}", pci.slot))?;
    super::procfs::link_in(fs, chr, &numbers, &to_node, now)?;
    SYS.store(v, Ordering::Relaxed);
    Ok(v)
}
