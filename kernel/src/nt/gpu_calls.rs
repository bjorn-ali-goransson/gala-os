//! GalaGpu: the calls on `\Device\Gpu0` (nt::gpu; ARCHITECTURE "The NT
//! side"): an open, then NtDeviceIoControlFile with one code per DRM
//! ioctl, amdgpu's argument structs as they are. The rules are the
//! open's (`gpu::open`), so the render node's and these agree call for
//! call; what differs is the front end's part: handles where Linux has
//! fds, GALA_GPU_MMAP where it has mmap(2), an NT wait where it sleeps,
//! and each errno as its NTSTATUS (`gpu::status`).

use super::super::gpu::{self as nt_gpu, Export, File, MMAP_NR, MMAP_SIZE, OPEN_ACCESS};
use super::super::object::{
    EVENT_MODIFY_STATE, Event, EventType, HandleEntry, KObject, ObjectBody, ObjectRef,
    SECTION_MAP_READ, SECTION_MAP_WRITE, SECTION_QUERY,
};
use super::super::status::NtStatus;
use super::super::wait::{self, Dispatcher, Timeout};
use super::super::{ledger, platform, section, token};
use super::{Call, Handle, security_calls};
use crate::gpu::Notify;
use crate::gpu::open::{Caller, Done, DrmFile, Front, Node, User};
use crate::gpu::sync::Syncobj;
use crate::gpu::uapi::{self, *};
use crate::lx::errno::{EACCES, EBADF, EFAULT, EINTR, EINVAL, EMFILE, ENOMEM};
use crate::mm::heap::KArc;

/// OBJ_INHERIT: a handle a child process created with inheritance gets.
const OBJ_INHERIT: u32 = 0x2;
/// What a sync object's or sync file's handle grants (FILE_ALL_ACCESS:
/// SYNCHRONIZE included, so a wait on it is refused for what it is, not
/// for the right).
const SYNC_ACCESS: u32 = 0x001f_01ff;
const PAGE_READONLY: u32 = 0x02;
const PAGE_READWRITE: u32 = 0x04;

/// An open of the device by the caller: the descriptor's check for read
/// and write (`gpu::check`, a `gpu: open refused` line when it fails),
/// then the rights asked for. Returns the new open's object and the
/// handle's rights.
pub(super) fn open(
    call: &Call<'_>,
    device: &ObjectRef,
    access: u32,
) -> Result<(ObjectRef, u32), NtStatus> {
    let gpu = crate::gpu::device().ok_or(NtStatus::OBJECT_NAME_NOT_FOUND)?;
    let node = Node(Front::Nt, gpu.minor);
    let checked = security_calls::with_access_token(call, |t| Ok(nt_gpu::check(t)))?;
    if let Err(why) = checked {
        nt_gpu::refused(call.process.id, call.process.name, &node, &why);
        return Err(NtStatus::ACCESS_DENIED);
    }
    let granted = security_calls::check_object(call, device, access)?;
    let file = DrmFile::open_as(gpu, Front::Nt, call.process.id, call.process.name.as_bytes())
        .map_err(nt_gpu::status)?;
    let object = KObject::new(ObjectBody::GpuFile(File { file, dispatcher: Dispatcher::new(1) }))
        .map_err(|_| NtStatus::NO_MEMORY)?;
    Ok((object, granted))
}

struct ProcessUser<'a>(&'a Call<'a>);

impl User for ProcessUser<'_> {
    fn read(&self, addr: u64, out: &mut [u8]) -> Result<(), u16> {
        self.0.process.read(addr, out).map_err(|_| EFAULT)
    }

    fn write(&self, addr: u64, data: &[u8]) -> Result<(), u16> {
        self.0.process.write(addr, data).map_err(|_| EFAULT)
    }
}

/// NtDeviceIoControlFile on an open: (status, IoStatus.Information).
pub(super) fn control(
    call: &Call<'_>,
    entry: &HandleEntry,
    file: &File,
    code: u32,
    input: (u64, u32),
    output: (u64, u32),
) -> (NtStatus, u64) {
    let Some(nr) = nt_gpu::ioctl_nr(code) else {
        ledger::record("NtDeviceIoControlFile", "gpu", u64::from(code));
        return (NtStatus::INVALID_DEVICE_REQUEST, 0);
    };
    if entry.access & OPEN_ACCESS != OPEN_ACCESS {
        return (NtStatus::ACCESS_DENIED, 0);
    }
    let file = &file.file;
    let size = if nr == MMAP_NR { Some(MMAP_SIZE) } else { uapi::kernel_size(nr) };
    let Some(size) = size else {
        ledger::record("GalaGpu ioctl", "gpu", u64::from(nr));
        file.account(nr, &Err(EINVAL));
        return (nt_gpu::status(EINVAL), 0);
    };
    let mut buf = [0u8; 512];
    let buf = &mut buf[..size];
    let take = (input.1 as usize).min(size);
    if take > 0 && call.process.read(input.0, &mut buf[..take]).is_err() {
        return (NtStatus::ACCESS_VIOLATION, 0);
    }
    let r = if nr == MMAP_NR { mmap(call, file, buf) } else { answer(call, file, nr, buf) };
    file.account(nr, &r);
    if let Err(e) = r {
        return (nt_gpu::status(e), 0);
    }
    let give = (output.1 as usize).min(size);
    if give > 0 && call.process.write(output.0, &buf[..give]).is_err() {
        return (NtStatus::ACCESS_VIOLATION, 0);
    }
    (NtStatus::SUCCESS, give as u64)
}

/// A handle in the caller's table for exported `what`.
fn install(call: &Call<'_>, what: Export, access: u32, inherit: bool) -> Result<u32, u16> {
    let object = KObject::new(ObjectBody::GpuExport(what)).map_err(|_| ENOMEM)?;
    let attributes = if inherit { OBJ_INHERIT } else { 0 };
    let h = call
        .process
        .handles
        .lock()
        .insert(HandleEntry { object, access, attributes })
        .map_err(|s| nt_gpu::errno(s).unwrap_or(EMFILE))?;
    Ok(h.0 as u32)
}

/// The object an fd field's handle names (EBADF for no handle).
fn named(call: &Call<'_>, v: u32) -> Result<ObjectRef, u16> {
    call.handle(Handle(u64::from(v))).map(|e| e.object).map_err(|_| EBADF)
}

/// GALA_GPU_MMAP: mmap(2) of a GEM_MMAP offset, MAP_SHARED, anywhere.
fn mmap(call: &Call<'_>, file: &KArc<DrmFile>, buf: &mut [u8]) -> Result<Done, u16> {
    let (offset, len, prot, flags) =
        (u64_at(buf, 0), u64_at(buf, 8), u32_at(buf, 16), u32_at(buf, 20));
    if flags != 0 || prot & !3 != 0 || len == 0 {
        return Err(EINVAL);
    }
    let bo = file.mmap(offset, len)?;
    let protect = if prot & 2 != 0 { PAGE_READWRITE } else { PAGE_READONLY };
    let view = section::map_view(&call.process, &bo.memory, 0, 0, len, protect, false)
        .map_err(|s| nt_gpu::errno(s).unwrap_or(ENOMEM))?;
    buf.fill(0);
    put_u64(buf, 0, view.base);
    Ok(Done::Ok)
}

fn answer(call: &Call<'_>, file: &KArc<DrmFile>, nr: u32, buf: &mut [u8]) -> Result<Done, u16> {
    match nr {
        DRM_PRIME_HANDLE_TO_FD => {
            let (handle, flags) = (u32_at(buf, 0), u32_at(buf, 4));
            if flags & !(DRM_CLOEXEC | DRM_RDWR) != 0 {
                return Err(EINVAL);
            }
            let bo = file.export_bo(handle)?;
            let write = if flags & DRM_RDWR != 0 { SECTION_MAP_WRITE } else { 0 };
            let access = SECTION_QUERY | SECTION_MAP_READ | write;
            let h = install(call, Export::Buffer(bo), access, flags & DRM_CLOEXEC == 0)?;
            put_u32(buf, 8, h);
            return Ok(Done::Ok);
        }
        DRM_PRIME_FD_TO_HANDLE => {
            let object = named(call, u32_at(buf, 8))?;
            let ObjectBody::GpuExport(Export::Buffer(bo)) = &object.body else {
                return Err(EINVAL);
            };
            let h = file.import_bo(bo.clone())?;
            put_u32(buf, 0, h);
            return Ok(Done::Ok);
        }
        DRM_SYNCOBJ_HANDLE_TO_FD => {
            let (handle, flags, point) = (u32_at(buf, 0), u32_at(buf, 4), u64_at(buf, 16));
            let obj = file.syncobj(handle)?;
            let what = match flags {
                0 => Export::Syncobj(obj),
                DRM_SYNCOBJ_HANDLE_TO_FD_FLAGS_EXPORT_SYNC_FILE => {
                    Export::SyncFile(obj.fence_at(point).ok_or(EINVAL)?)
                }
                _ => return Err(EINVAL),
            };
            put_u32(buf, 8, install(call, what, SYNC_ACCESS, false)?);
            return Ok(Done::Ok);
        }
        DRM_SYNCOBJ_FD_TO_HANDLE => {
            let (handle, flags, point) = (u32_at(buf, 0), u32_at(buf, 4), u64_at(buf, 16));
            let object = named(call, u32_at(buf, 8))?;
            match (flags, &object.body) {
                (0, ObjectBody::GpuExport(Export::Syncobj(obj))) => {
                    let h = file.add_syncobj(obj.clone())?;
                    put_u32(buf, 0, h);
                }
                (
                    DRM_SYNCOBJ_FD_TO_HANDLE_FLAGS_IMPORT_SYNC_FILE,
                    ObjectBody::GpuExport(Export::SyncFile(fence)),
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
            let h = match what {
                AMDGPU_FENCE_TO_HANDLE_GET_SYNCOBJ | AMDGPU_FENCE_TO_HANDLE_GET_SYNCOBJ_FD => {
                    let obj = Syncobj::new(false)?;
                    obj.replace(Some(fence));
                    if what == AMDGPU_FENCE_TO_HANDLE_GET_SYNCOBJ {
                        file.add_syncobj(obj)?
                    } else {
                        install(call, Export::Syncobj(obj), SYNC_ACCESS, false)?
                    }
                }
                AMDGPU_FENCE_TO_HANDLE_GET_SYNC_FILE_FD => {
                    install(call, Export::SyncFile(fence), SYNC_ACCESS, false)?
                }
                _ => return Err(EINVAL),
            };
            put_u32(buf, 0, h);
            return Ok(Done::Ok);
        }
        DRM_SYNCOBJ_EVENTFD => {
            // The fd field carries an event's handle, set (as NtSetEvent
            // sets it) once the point signals: an eventfd's place on
            // Windows. No handle is EBADF's INVALID_HANDLE, a handle of
            // another type EINVAL's INVALID_PARAMETER, one without
            // EVENT_MODIFY_STATE EACCES's ACCESS_DENIED.
            let (obj, point, available) = file.eventfd_args(buf)?;
            let entry = call.handle(Handle(u64::from(u32_at(buf, 16)))).map_err(|_| EBADF)?;
            if !matches!(entry.object.body, ObjectBody::Event(_)) {
                return Err(EINVAL);
            }
            let event = entry.require(EVENT_MODIFY_STATE).map_err(|_| EACCES)?.clone();
            file.watch(obj, point, available, Notify::Event(event))?;
            return Ok(Done::Ok);
        }
        _ => {}
    }
    let device = file.device;
    let user = ProcessUser(call);
    let quota = call.process.quota.clone();
    // amdgpu's CAP_SYS_NICE (a context above NORMAL): an elevated token
    // or SYSTEM.
    let privileged = security_calls::with_access_token(call, |t| {
        Ok(t.elevated() || t.user.sid == token::LOCAL_SYSTEM)
    })
    .unwrap_or(false);
    let mut until = None;
    loop {
        // The device's change count before the look: a change between
        // the look and the wait below ends the wait at once.
        let seen = device.generation();
        let c = Caller { user: &user, now: platform::monotonic_ns(), quota: &quota, privileged };
        let deadline = match file.ioctl(&c, nr, buf) {
            Ok(Done::Ok) => return Ok(Done::Ok),
            Ok(Done::Pending(deadline)) => deadline,
            Err(e) => {
                // The clock the program reads has passed it too.
                if let Some(at) = until {
                    crate::nt::kuser::reach(at);
                }
                return Err(e);
            }
        };
        until = deadline;
        // An NT wait, alertable, on an event the next change sets, until
        // the deadline; then the same question again (past the deadline
        // the open answers the ioctl's own timeout).
        let notify = Event { kind: EventType::Notification, dispatcher: Dispatcher::new(0) };
        let event = KObject::new(ObjectBody::Event(notify)).map_err(|_| ENOMEM)?;
        device.wake_at_change(event.clone())?;
        if device.generation() != seen {
            device.forget_waker(&event);
            continue;
        }
        let timeout = match deadline {
            None => Timeout::Infinite,
            Some(at) => {
                let ns = at.saturating_sub(platform::monotonic_ns());
                Timeout::Tick(
                    platform::ticks() + ns.div_ceil(1_000_000_000 / platform::TICK_HZ) + 1,
                )
            }
        };
        let objects = [event];
        let st =
            wait::wait_for_alertable(&objects, false, timeout, true, wait::WaitReason::Executive);
        device.forget_waker(&objects[0]);
        match st {
            // EINTR's place: the caller asks again once its APC has run.
            NtStatus::USER_APC | NtStatus::THREAD_IS_TERMINATING => return Err(EINTR),
            NtStatus::NO_MEMORY => return Err(ENOMEM),
            _ => {}
        }
    }
}
