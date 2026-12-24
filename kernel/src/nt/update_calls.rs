//! GalaUpdate: the kernel's half of gala's updater (ROADMAP R8 and R9,
//! ARCHITECTURE "The updater"). `gala update` (user/gala) checks the
//! update feed's TUF metadata and fetches a release; the kernel checks
//! that release's signed manifest with the key built into it, holds its
//! kernel for a handover (`trust::stage`), starts the handover when it is
//! allowed, and keeps the rollback floor once the release that came by
//! the handover has passed its updater's self-check. Every operation
//! is logged (`update:`) and an `update` event.
//!
//! GalaUpdate(Operation, A, B, C, D):
//! - UPDATE_STATUS: A the output, B its length (at least STATUS_LEN):
//!   eleven u64, see `status`.
//! - UPDATE_STAGE: A, B the release's manifest (`boot/gala.manifest`),
//!   C, D its kernel (`boot/kernel`). An elevated caller only.
//!   STATUS_INVALID_SIGNATURE for a manifest refused (another key, a bad
//!   signature, damage), STATUS_REVISION_MISMATCH for a release below the
//!   rollback floor or not newer than the running one,
//!   STATUS_INVALID_IMAGE_HASH for a kernel that is not the manifest's,
//!   STATUS_INVALID_DEVICE_STATE when another release is staged,
//!   STATUS_NOT_SUPPORTED for an unsigned build or a boot without a
//!   verified manifest.
//! - UPDATE_APPLY: hands the machine over to the staged release's kernel
//!   (the handover is started; it happens once every thread is at a safe
//!   point, and the caller is carried across it). STATUS_NOT_FOUND with
//!   nothing staged; STATUS_NOT_SUPPORTED where this boot takes no
//!   handover requests (R9: `handover=`). An elevated caller only.
//! - UPDATE_COMMIT: the release that runs passed its self-check: the
//!   disk's rollback floor and highest release seen are raised for it
//!   (`trust::committed_floor`). STATUS_NOT_FOUND without a verified
//!   release; SUCCESS without a disk (nothing kept). An elevated caller
//!   only.
//! - UPDATE_REPORT: A, B a line of the updater's (UTF-8, at most
//!   MAX_REPORT bytes, cut there), C what it is (REPORT_STEP, a step
//!   done; REPORT_REFUSED, the feed or a release refused, so nothing is
//!   staged). Logged as `update: pid N: <line>` and an `update` event, so
//!   what the updater checked and refused is in the machine's log beside
//!   the kernel's own checks. Any caller.

use alloc::vec::Vec;

use super::super::status::NtStatus;
use super::Call;
use crate::trust::{self, StageRefusal, update::StageError};

pub const UPDATE_STATUS: u64 = 0;
pub const UPDATE_STAGE: u64 = 1;
pub const UPDATE_APPLY: u64 = 2;
pub const UPDATE_COMMIT: u64 = 3;
pub const UPDATE_REPORT: u64 = 4;
/// UPDATE_REPORT's kinds.
const REPORT_STEP: u64 = 0;
const REPORT_REFUSED: u64 = 1;
/// The longest report line taken.
const MAX_REPORT: u64 = 512;

/// UPDATE_STATUS's output: eleven u64.
pub const STATUS_LEN: u64 = 88;
/// The status's flags.
const SIGNED: u64 = 1;
const BY_UPDATE: u64 = 2;
const HANDOVER_OFFERED: u64 = 4;

/// The largest manifest and kernel taken (a release's are about 30 KiB
/// and 3 MiB).
const MAX_MANIFEST: u64 = 1 << 20;
const MAX_KERNEL: u64 = 64 << 20;

pub(super) fn gala_update(call: &mut Call<'_>) -> NtStatus {
    let op = arg!(call, 0);
    let pid = call.process.id;
    match op {
        UPDATE_STATUS => status(call),
        UPDATE_REPORT => report(call),
        UPDATE_STAGE | UPDATE_APPLY | UPDATE_COMMIT if !call.process.elevated() => {
            crate::warn!("update: pid {pid} asked to {} and is not elevated: refused", name(op));
            emit(pid, name(op), "not elevated", 0);
            NtStatus::PRIVILEGE_NOT_HELD
        }
        UPDATE_STAGE => stage(call),
        UPDATE_APPLY => apply(pid),
        UPDATE_COMMIT => commit(pid),
        _ => NtStatus::INVALID_PARAMETER,
    }
}

fn name(op: u64) -> &'static str {
    match op {
        UPDATE_STAGE => "stage a release",
        UPDATE_APPLY => "apply the staged release",
        UPDATE_COMMIT => "commit the running release",
        _ => "query",
    }
}

fn emit(pid: u64, what: &str, outcome: &str, release: u64) {
    crate::events::emit(
        crate::events::Category::Update,
        "update",
        format_args!(
            r#""pid":{pid},"step":{},"outcome":{},"release":{release}"#,
            crate::events::Str(what),
            crate::events::Str(outcome)
        ),
    );
}

/// UPDATE_REPORT: the updater's line, in the log and as an event.
fn report(call: &mut Call<'_>) -> NtStatus {
    let pid = call.process.id;
    let (ptr, len, kind) = (arg!(call, 1), arg!(call, 2), arg!(call, 3));
    let mut bytes = [0u8; MAX_REPORT as usize];
    let n = len.min(MAX_REPORT) as usize;
    if call.process.read(ptr, &mut bytes[..n]).is_err() {
        return NtStatus::ACCESS_VIOLATION;
    }
    let text = core::str::from_utf8(&bytes[..n]).unwrap_or("(not UTF-8)");
    let cut = if len > MAX_REPORT { " (cut)" } else { "" };
    match kind {
        REPORT_STEP => {
            crate::info!("update: pid {pid}: {text}{cut}");
            emit(pid, "check", text, 0);
        }
        REPORT_REFUSED => {
            crate::warn!("update: pid {pid}: refused: {text}{cut}");
            emit(pid, "refused", text, 0);
        }
        _ => return NtStatus::INVALID_PARAMETER,
    }
    NtStatus::SUCCESS
}

/// UPDATE_STATUS: the running release, its floor and key id, the boot
/// files' release, the staged release and its floor (0: none), the disk's
/// floor and highest release seen (0: no disk), the kernel generation
/// (handovers so far), the flags (SIGNED, BY_UPDATE, HANDOVER_OFFERED),
/// and the staged kernel's size.
fn status(call: &mut Call<'_>) -> NtStatus {
    let (out, len) = (arg!(call, 1), arg!(call, 2));
    if len < STATUS_LEN {
        return NtStatus::BUFFER_TOO_SMALL;
    }
    let running = trust::running();
    let boot = trust::manifest();
    let staged = trust::staged();
    let disk = crate::nt::persist::floor();
    let mut flags = 0;
    if trust::KEY.is_some() {
        flags |= SIGNED;
    }
    if let (Some(r), Some(b)) = (running, boot)
        && r.release != b.release
    {
        flags |= BY_UPDATE;
    }
    if super::handover_offered() {
        flags |= HANDOVER_OFFERED;
    }
    let words = [
        running.map_or(0, |m| m.release),
        running.map_or(0, |m| m.floor),
        running.map_or(0, |m| m.key_id),
        boot.map_or(0, |m| m.release),
        staged.map_or(0, |s| s.release),
        staged.map_or(0, |s| s.floor),
        disk.map_or(0, |f| f.floor),
        disk.map_or(0, |f| f.highest),
        crate::handover::generation(),
        flags,
        staged.map_or(0, |s| s.kernel_len),
    ];
    let mut bytes = [0u8; STATUS_LEN as usize];
    for (i, w) in words.iter().enumerate() {
        bytes[8 * i..8 * i + 8].copy_from_slice(&w.to_le_bytes());
    }
    if call.process.write(out, &bytes).is_err() {
        return NtStatus::ACCESS_VIOLATION;
    }
    NtStatus::SUCCESS
}

/// Reads `len` bytes of the caller's at `ptr` (at most `max`).
fn read_user(call: &Call<'_>, ptr: u64, len: u64, max: u64) -> Result<Vec<u8>, NtStatus> {
    if len == 0 || len > max {
        return Err(NtStatus::INVALID_PARAMETER);
    }
    let mut v = Vec::new();
    v.try_reserve_exact(len as usize).map_err(|_| NtStatus::NO_MEMORY)?;
    v.resize(len as usize, 0u8);
    call.process.read(ptr, &mut v).map_err(|_| NtStatus::ACCESS_VIOLATION)?;
    Ok(v)
}

fn stage(call: &mut Call<'_>) -> NtStatus {
    let pid = call.process.id;
    let (m_ptr, m_len, k_ptr, k_len) = (arg!(call, 1), arg!(call, 2), arg!(call, 3), arg!(call, 4));
    let manifest = match read_user(call, m_ptr, m_len, MAX_MANIFEST) {
        Ok(m) => m,
        Err(s) => return s,
    };
    let kernel = match read_user(call, k_ptr, k_len, MAX_KERNEL) {
        Ok(k) => k,
        Err(s) => return s,
    };
    let disk_floor = crate::nt::persist::floor().map_or(0, |f| f.floor);
    let running = trust::running().map_or(0, |m| m.release);
    match trust::stage(&manifest, &kernel, disk_floor) {
        Ok(s) => {
            // What the kernel is, from its version note (the handover
            // checks it again before anything is stopped).
            let build = trust::staged_kernel()
                .and_then(|k| crate::handover::elf::parse(k, KERNEL_VIRT, KERNEL_SPAN).ok())
                .and_then(|image| crate::handover::version::of_image(&image).ok())
                .map(|t| t.build());
            crate::info!(
                "update: release {} staged by pid {pid} (manifest verified with key {:016x}, \
                 rollback floor {}; its kernel {} bytes, {}); release {running} runs",
                s.release,
                s.key_id,
                s.floor,
                s.kernel_len,
                build.unwrap_or("its version note unread")
            );
            emit(pid, "stage", "staged", s.release);
            NtStatus::SUCCESS
        }
        Err(e) => {
            crate::warn!("update: the release pid {pid} gave is refused: {e}; nothing is staged");
            emit(pid, "stage", "refused", 0);
            match e {
                StageRefusal::Check(StageError::Manifest(
                    crate::trust::manifest::ManifestError::BelowFloor { .. },
                ))
                | StageRefusal::Check(StageError::NotNewer { .. }) => NtStatus::REVISION_MISMATCH,
                StageRefusal::Check(StageError::Manifest(_)) => NtStatus::INVALID_SIGNATURE,
                StageRefusal::Check(StageError::NoKernel { .. })
                | StageRefusal::Check(StageError::KernelNotListed { .. }) => {
                    NtStatus::INVALID_IMAGE_HASH
                }
                StageRefusal::AlreadyStaged(_) => NtStatus::INVALID_DEVICE_STATE,
                StageRefusal::Unsigned | StageRefusal::NoRelease => NtStatus::NOT_SUPPORTED,
                StageRefusal::OutOfMemory => NtStatus::NO_MEMORY,
            }
        }
    }
}

/// The kernel's link address and the most its image may span (as
/// `handover`'s own check).
const KERNEL_VIRT: u64 = 0xffff_ffff_8000_0000;
const KERNEL_SPAN: u64 = 1 << 30;

fn apply(pid: u64) -> NtStatus {
    let Some(s) = trust::staged() else {
        crate::warn!("update: pid {pid} asked to apply, and no release is staged");
        emit(pid, "apply", "nothing staged", 0);
        return NtStatus::NOT_FOUND;
    };
    if !super::request_handover() {
        crate::warn!(
            "update: release {} stays staged: this boot takes no handover requests (ROADMAP R9: \
             `handover=`); its kernel runs from the next handover",
            s.release
        );
        emit(pid, "apply", "no handover here", s.release);
        return NtStatus::NOT_SUPPORTED;
    }
    crate::info!(
        "update: pid {pid} asked for the handover to release {}; it happens once every thread \
         is at a safe point",
        s.release
    );
    emit(pid, "apply", "handover asked", s.release);
    NtStatus::SUCCESS
}

fn commit(pid: u64) -> NtStatus {
    let Some(want) = trust::committed_floor() else {
        crate::warn!("update: pid {pid} asked to commit, and no verified release runs");
        emit(pid, "commit", "no release", 0);
        return NtStatus::NOT_FOUND;
    };
    let boot = trust::manifest().map_or(0, |m| m.release);
    let Some(before) = crate::nt::persist::floor() else {
        crate::info!(
            "update: release {} checked by pid {pid}; no disk keeps a rollback floor here",
            want.highest
        );
        emit(pid, "commit", "no disk", want.highest);
        return NtStatus::SUCCESS;
    };
    match crate::nt::persist::raise_floor(want) {
        Some(Ok(now)) => {
            crate::info!(
                "update: release {} checked by pid {pid}: the disk's floor is release {} (was \
                 {}), highest release seen {} (was {}); the boot files are release {boot}'s, \
                 which a cold boot runs",
                want.highest,
                now.floor,
                before.floor,
                now.highest,
                before.highest
            );
            emit(pid, "commit", "committed", want.highest);
            NtStatus::SUCCESS
        }
        Some(Err(e)) => {
            crate::warn!(
                "update: cannot raise the disk's floor for release {}: {e:?}",
                want.highest
            );
            emit(pid, "commit", "disk error", want.highest);
            NtStatus::IO_DEVICE_ERROR
        }
        None => {
            emit(pid, "commit", "no disk", want.highest);
            NtStatus::SUCCESS
        }
    }
}
