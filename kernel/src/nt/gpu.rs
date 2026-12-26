//! The GPU for Windows programs (ROADMAP AMD; ARCHITECTURE "The kernel
//! interface (A4)", "The NT side"): `\Device\Gpu0`, whose opens are the
//! same `gpu::open::DrmFile`s the render node's are, spoken to with one
//! IOCTL per DRM ioctl carrying amdgpu's own argument structs (GalaGpu;
//! the calls themselves are `syscalls::gpu_calls`). user/gpu_test is the
//! spec.
//!
//! Here: the device object and its descriptor, which decides who may
//! open the GPU for both personalities (SECURITY "GPU objects"; the
//! render node's mode and owner are read from it, `linux_mode`); the
//! objects a handle can name (an open, a buffer object exported as a
//! section, a sync object, a sync file); the IOCTL codes; the errno each
//! refusal is on Linux as the NTSTATUS the ABI gives it (`status`,
//! `errno`); the state dump's lines for every GPU handle (`dump`).
//!
//! Observability: `gpu:` lines for opens, closes, refusals and
//! submissions (`gpu::open`), `gpu: open refused` with the reason, a
//! ledger row for a code or number gala does not have, `gala gpu`
//! listing NT opens as `\Device\Gpu0`, `statedump: gpu:` lines.

use alloc::vec::Vec;

use super::object::{HandleEntry, KObject, ObjectBody, ObjectRef};
use super::security::{self, Descriptor, SE_DACL_PRESENT};
use super::status::NtStatus;
use super::token::{LOCAL_SYSTEM, Sid, TokenData};
use super::wait::Dispatcher;
use crate::gpu::open::{Bo, DrmFile};
use crate::gpu::sync::{Fence, Syncobj};
use crate::lx::errno::*;
use crate::mm::heap::{KArc, TryVec};
use crate::sync::IrqMutex;

/// The device, and the DOS name a program opens (`\\.\Gpu0`).
pub const DEVICE: &str = "\\Device\\Gpu0";
pub const LINK: &str = "\\??\\Gpu0";

/// IOCTL_GALA_GPU(nr) = CTL_CODE(FILE_DEVICE_VIDEO, 0x900 + nr,
/// METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS): the code of
/// DRM ioctl `nr`.
pub const fn ioctl_code(nr: u32) -> u32 {
    (0x23 << 16) | (3 << 14) | ((0x900 + nr) << 2)
}

/// The DRM ioctl number a code carries, if it is GalaGpu's.
pub fn ioctl_nr(code: u32) -> Option<u32> {
    let n = code.checked_sub(ioctl_code(0))?;
    (n % 4 == 0 && n / 4 <= 0xff).then_some(n / 4)
}

/// GALA_GPU_MMAP's number: mmap(2) of a GEM_MMAP offset, above every
/// number DRM uses.
pub const MMAP_NR: u32 = 0xf0;
/// Its argument: offset, length (u64), prot (PROT_READ 1, PROT_WRITE 2),
/// flags (0) (u32); the view's address comes back at 0.
pub const MMAP_SIZE: usize = 24;

/// The statuses that are not Windows' constants elsewhere in gala.
const STATUS_RETRY: NtStatus = NtStatus(0xc000_022d);
const STATUS_POSSIBLE_DEADLOCK: NtStatus = NtStatus(0xc000_0194);
/// An errno with no NTSTATUS of its own: a customer status (bit 29),
/// facility 0x47, the errno in the low 16 bits.
const ERRNO_STATUS: u32 = 0xe047_0000;

/// The errnos the ABI gives a status of its own, one to one.
const TABLE: &[(u16, NtStatus)] = &[
    (EPERM, NtStatus::PRIVILEGE_NOT_HELD),
    (ENOENT, NtStatus::NOT_FOUND),
    (EINTR, NtStatus::USER_APC),
    (EIO, NtStatus::IO_DEVICE_ERROR),
    (EBADF, NtStatus::INVALID_HANDLE),
    (EAGAIN, STATUS_RETRY),
    (ENOMEM, NtStatus::NO_MEMORY),
    (EACCES, NtStatus::ACCESS_DENIED),
    (EFAULT, NtStatus::ACCESS_VIOLATION),
    (EBUSY, NtStatus::DEVICE_BUSY),
    (ENODEV, NtStatus::NO_SUCH_DEVICE),
    (EINVAL, NtStatus::INVALID_PARAMETER),
    (ENOTTY, NtStatus::INVALID_DEVICE_REQUEST),
    (ENOSPC, NtStatus::INSUFFICIENT_RESOURCES),
    (EDEADLK, STATUS_POSSIBLE_DEADLOCK),
    (ENOSYS, NtStatus::NOT_IMPLEMENTED),
    (ETIME, NtStatus::IO_TIMEOUT),
    (EOPNOTSUPP, NtStatus::NOT_SUPPORTED),
    (ECANCELED, NtStatus::CANCELLED),
];

/// The NTSTATUS a refusal with Linux's `errno` is (ARCHITECTURE "The NT
/// side", Statuses).
pub fn status(errno: u16) -> NtStatus {
    match TABLE.iter().find(|(e, _)| *e == errno) {
        Some(&(_, s)) => s,
        None => NtStatus(ERRNO_STATUS | u32::from(errno)),
    }
}

/// The errno a GalaGpu status stands for (the winsys's way back), or
/// None for a status the ABI does not give.
pub fn errno(s: NtStatus) -> Option<u16> {
    if let Some(&(e, _)) = TABLE.iter().find(|(_, t)| *t == s) {
        return Some(e);
    }
    (s.0 & 0xffff_0000 == ERRNO_STATUS).then_some(s.0 as u16)
}

// ---- the objects --------------------------------------------------------

/// An open of `\Device\Gpu0`: one `DrmFile`, shared by every handle to
/// it (duplicated, inherited). Signaled, as a file is between I/Os.
pub struct File {
    pub file: KArc<DrmFile>,
    pub dispatcher: Dispatcher,
}

/// What an exported handle names (the object bodies).
pub enum Export {
    /// A buffer object, as a section (PRIME_HANDLE_TO_FD).
    Buffer(KArc<Bo>),
    /// A sync object whole (SYNCOBJ_HANDLE_TO_FD).
    Syncobj(KArc<Syncobj>),
    /// One fence (EXPORT_SYNC_FILE, FENCE_TO_HANDLE's sync file).
    SyncFile(KArc<Fence>),
}

// ---- the device and who may open it -----------------------------------------

const ADMINISTRATORS: Sid = Sid::new(5, &[32, 544]);
const USERS: Sid = Sid::new(5, &[32, 545]);
const EVERYONE: Sid = Sid::new(1, &[0]);
const FILE_ALL_ACCESS: u32 = 0x001f_01ff;
/// FILE_GENERIC_READ | FILE_GENERIC_WRITE.
const READ_WRITE: u32 = 0x0012_0089 | 0x0012_0116;
/// What an open asks for, on either personality: reading and writing
/// the device (every GalaGpu IOCTL needs both).
pub const OPEN_ACCESS: u32 = super::file::FILE_READ_DATA | super::file::FILE_WRITE_DATA;

/// The device's descriptor (SECURITY "GPU objects"): everything to
/// SYSTEM and Administrators, read and write to Users, nothing to anyone
/// else; no label, so the default Medium no-write-up bars a Low (or
/// AppContainer) token from opening it for writing.
pub fn descriptor() -> Result<Vec<u8>, NtStatus> {
    let dacl = security::allow_acl(&[
        (FILE_ALL_ACCESS, LOCAL_SYSTEM, 0),
        (FILE_ALL_ACCESS, ADMINISTRATORS, 0),
        (READ_WRITE, USERS, 0),
    ])?;
    Descriptor {
        control: SE_DACL_PRESENT,
        owner: Some(ADMINISTRATORS),
        group: Some(LOCAL_SYSTEM),
        dacl: Some(dacl),
        sacl: None,
    }
    .to_bytes(u32::MAX)
}

/// The device object, once made.
static DEVICE_OBJECT: IrqMutex<Option<ObjectRef>> = IrqMutex::new(None);

/// Names the device if the command line made a GPU (`gpu::device`).
pub fn init() -> Result<(), NtStatus> {
    if crate::gpu::device().is_none() {
        return Ok(());
    }
    let device =
        KObject::with_permanence(ObjectBody::GpuDevice, true).map_err(|_| NtStatus::NO_MEMORY)?;
    *device.security.lock() = Some(descriptor()?);
    super::namespace::create(None, &wide(DEVICE)?, device.clone(), false, false)?;
    let link = super::namespace::new_symbolic_link(&wide(DEVICE)?)?;
    super::namespace::create(None, &wide(LINK)?, link, false, false)?;
    *DEVICE_OBJECT.lock() = Some(device);
    Ok(())
}

fn wide(text: &str) -> Result<Vec<u16>, NtStatus> {
    let mut out = Vec::new();
    for c in text.encode_utf16() {
        out.try_push(c).map_err(|_| NtStatus::NO_MEMORY)?;
    }
    Ok(out)
}

/// The device's descriptor as it stands (an administrator may have
/// changed it), or the default before the device is named.
fn current() -> Result<Descriptor, NtStatus> {
    let stored = DEVICE_OBJECT
        .lock()
        .as_ref()
        .and_then(|d| d.security.lock().as_deref().map(security::copy_bytes));
    let bytes = match stored {
        Some(b) => b?,
        None => descriptor()?,
    };
    Descriptor::parse(&bytes)
}

/// Why an open was refused, for its `gpu: open refused` line.
#[derive(Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The token's integrity is below the device's (Medium, no write up).
    Integrity(u32),
    /// The DACL grants the token less than read and write.
    Dacl,
    /// The check itself failed (no memory, a damaged descriptor).
    Check(NtStatus),
}

impl core::fmt::Display for Refusal {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Refusal::Integrity(level) => write!(
                f,
                "the token's integrity {level:#x} is below the device's Medium label (no write up)"
            ),
            Refusal::Dacl => f.write_str(
                "the device's DACL grants this token less than read and write (SYSTEM, Administrators and Users may open it)",
            ),
            Refusal::Check(s) => write!(f, "the access check failed: {:#010x}", s.0),
        }
    }
}

/// Whether `token` may open the GPU (read and write), on either
/// personality: the device descriptor's access check.
pub fn check(token: &TokenData) -> Result<u32, Refusal> {
    let d = current().map_err(Refusal::Check)?;
    match security::access_check(&d, token, OPEN_ACCESS, &super::object::FILE_MAPPING, false) {
        Ok(granted) => Ok(granted),
        Err(NtStatus::ACCESS_DENIED) if token.integrity_level() < super::token::MEDIUM_LEVEL => {
            Err(Refusal::Integrity(token.integrity_level()))
        }
        Err(NtStatus::ACCESS_DENIED) => Err(Refusal::Dacl),
        Err(s) => Err(Refusal::Check(s)),
    }
}

/// Logs a refused open (every one: a refusal is rare and each is a
/// program that will not run on the GPU).
pub fn refused(pid: u64, name: &str, node: &dyn core::fmt::Display, why: &Refusal) {
    crate::warn!("gpu: open refused: pid {pid} ({name}) {node}: {why}");
}

/// The render node's owner, group and mode (st_uid, st_gid, permission
/// bits), read from the device's descriptor: the owner is root when the
/// descriptor's owner is Administrators or SYSTEM; the group is `users`
/// (100) and its bits are what Users is allowed; the others' are what
/// Everyone is. A right is read with FILE_READ_DATA, write with
/// FILE_WRITE_DATA. Display only: the open itself is the access check
/// (`check`), as a Windows program's is.
pub fn linux_mode() -> (u32, u32, u32) {
    let Ok(d) = current() else { return (0, 0, 0) };
    mode_of(&d)
}

fn mode_of(d: &Descriptor) -> (u32, u32, u32) {
    let bits = |mask: u32| {
        let r = if mask & super::file::FILE_READ_DATA != 0 { 4 } else { 0 };
        let w = if mask & super::file::FILE_WRITE_DATA != 0 { 2 } else { 0 };
        r | w
    };
    let (mut owner, mut group, mut other) = (0, 0, 0);
    if let Some(acl) = d.dacl.as_deref() {
        for (mask, sid) in security::allowed(acl) {
            if Some(sid) == d.owner {
                owner |= bits(mask);
            }
            if sid == USERS {
                group |= bits(mask);
            }
            if sid == EVERYONE {
                other |= bits(mask);
            }
        }
    }
    let uid = match d.owner {
        Some(s) if s == ADMINISTRATORS || s == LOCAL_SYSTEM => 0,
        Some(s) => crate::lx::identity::uid_of(&s),
        None => 0,
    };
    (uid, crate::lx::identity::USERS_GID, owner << 6 | group << 3 | other)
}

// ---- the state dump -------------------------------------------------------

/// The state dump's lines: every handle a process holds to a GPU object
/// (`statedump: gpu: pid P handle H: ...`), each open with its counts.
pub fn dump() {
    if crate::gpu::device().is_none() {
        return;
    }
    let Ok(list) = super::process::running() else {
        crate::info!("statedump: gpu: no memory to list the processes");
        return;
    };
    for p in list.iter() {
        let Some(handles) = p.handles.try_lock() else {
            crate::info!("statedump: gpu: pid {}: its handle table is locked", p.id);
            continue;
        };
        for (h, e) in handles.iter() {
            describe(p.id, h.0, e);
        }
    }
}

fn describe(pid: u64, h: u64, e: &HandleEntry) {
    match &e.object.body {
        ObjectBody::GpuFile(f) => {
            let mut t = crate::gpu::Text::default();
            let _ = f.file.describe(&mut t);
            let text = core::str::from_utf8(&t.0).unwrap_or("?").trim();
            crate::info!("statedump: gpu: pid {pid} handle {h:#x}: open {text}");
        }
        ObjectBody::GpuExport(Export::Buffer(bo)) => crate::info!(
            "statedump: gpu: pid {pid} handle {h:#x}: buffer {} as a section ({} bytes)",
            bo.id,
            bo.size
        ),
        ObjectBody::GpuExport(Export::Syncobj(o)) => crate::info!(
            "statedump: gpu: pid {pid} handle {h:#x}: sync object ({} timeline points)",
            o.points()
        ),
        ObjectBody::GpuExport(Export::SyncFile(f)) => crate::info!(
            "statedump: gpu: pid {pid} handle {h:#x}: sync file (seq {}, signalled {})",
            f.seq,
            f.signalled()
        ),
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_carry_the_drm_number() {
        // INFO is DRM_COMMAND_BASE + 5; SYNCOBJ_WAIT a core number.
        assert_eq!(ioctl_code(0x45), 0x0023_e514);
        assert_eq!(ioctl_code(0), 0x0023_e400);
        assert_eq!(ioctl_nr(0x0023_e514), Some(0x45));
        assert_eq!(ioctl_nr(ioctl_code(0xc3)), Some(0xc3));
        assert_eq!(ioctl_nr(ioctl_code(MMAP_NR)), Some(0xf0));
        assert_eq!(ioctl_nr(ioctl_code(0xff)), Some(0xff));
        // Past nr 0xff, not on a 4-byte step, below the base, another
        // method: not GalaGpu's.
        assert_eq!(ioctl_nr(ioctl_code(0xff) + 4), None);
        assert_eq!(ioctl_nr(ioctl_code(0x45) + 1), None);
        assert_eq!(ioctl_nr(0x0023_e3fc), None);
        assert_eq!(ioctl_nr(0x0022_0000), None);
    }

    #[test]
    fn every_errno_is_one_status_and_back() {
        for e in 1..200u16 {
            let s = status(e);
            assert_eq!(errno(s), Some(e), "errno {e} -> {:#x}", s.0);
        }
        // No two errnos share a status.
        for (i, (_, a)) in TABLE.iter().enumerate() {
            assert!(TABLE[i + 1..].iter().all(|(_, b)| b != a));
        }
        assert_eq!(status(EINVAL), NtStatus(0xc000_000d));
        assert_eq!(status(ENOENT), NtStatus(0xc000_0225));
        assert_eq!(status(ETIME), NtStatus(0xc000_00b5));
        assert_eq!(status(EINTR), NtStatus(0x0000_00c0));
        assert_eq!(status(ERANGE), NtStatus(0xe047_0022));
        assert_eq!(errno(NtStatus::SUCCESS), None);
        assert_eq!(errno(NtStatus::OBJECT_NAME_NOT_FOUND), None);
    }

    #[test]
    fn users_may_open_low_integrity_may_not() {
        let user = TokenData::boot_user().unwrap();
        assert_eq!(check(&user).map(|g| g & OPEN_ACCESS), Ok(OPEN_ACCESS));
        let mut low = TokenData::boot_user().unwrap();
        for g in low.groups.iter_mut() {
            if super::super::token::label_level(&g.sid).is_some() {
                g.sid = Sid::new(16, &[0x1000]);
            }
        }
        assert_eq!(check(&low), Err(Refusal::Integrity(0x1000)));
        // A token in neither Users nor Administrators: refused by the DACL.
        let mut outsider = TokenData::boot_user().unwrap();
        outsider.groups.retain(|g| g.sid != USERS);
        assert_eq!(check(&outsider), Err(Refusal::Dacl));
    }

    #[test]
    fn the_node_is_root_users_0660() {
        let d = Descriptor::parse(&descriptor().unwrap()).unwrap();
        assert_eq!(mode_of(&d), (0, 100, 0o660));
    }
}
