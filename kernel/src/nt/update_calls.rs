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
//! - UPDATE_INSTALL: A, B a path in the staged release's tree (UTF-8,
//!   `boot/kernel32.dll`), C, D the file's bytes: written into the
//!   release's directory on the boot volume (`/gala/<release>/`, beside
//!   the one that runs; nothing the loader reads changes) once checked:
//!   the manifest's bytes the staged manifest's, the page lists the
//!   manifest's, a listed file its entry's size and SHA-256, the list of
//!   other files (`manifest::OTHERS_PATH`, sent first) verified with the
//!   release key, each file it lists its entry's.
//!   STATUS_OBJECT_NAME_NOT_FOUND for a path in neither list (not one an
//!   installed disk keeps: the caller goes on); STATUS_INVALID_IMAGE_HASH
//!   (INVALID_SIGNATURE for the other files' list) for a file that is
//!   not its list's: the release is dropped, its directory removed,
//!   nothing staged; STATUS_NOT_FOUND with nothing staged;
//!   STATUS_NOT_SUPPORTED where the boot files are not in a release
//!   directory (a CD: the kernel alone is taken). An elevated caller
//!   only.
//! - UPDATE_APPLY: hands the machine over to the staged release's kernel
//!   (the handover is started; it happens once every thread is at a safe
//!   point, and the caller is carried across it). STATUS_NOT_FOUND with
//!   nothing staged; STATUS_INVALID_DEVICE_STATE on an installed disk
//!   whose release directory is not whole yet; STATUS_NOT_SUPPORTED where
//!   this boot cannot take a live handover (`wait_reason`: `handover=0`,
//!   or the desktops hold what a handover cannot carry yet, such as a
//!   window's composition layers, R9 "Next" 2): the release waits,
//!   staged, and nothing is switched. An elevated
//!   caller only. It is the only way to ask for a handover outside test
//!   boots (GalaRequestHandover answers only `handover=<n>`'s), and it
//!   goes only to the staged release's kernel (`handover::next_image`);
//!   the boot thread takes it (`run=`'s wait, or once its work is done).
//! - UPDATE_COMMIT: the release that runs passed its self-check. Where it
//!   came by a handover onto an installed disk, its directory is read
//!   back and checked whole, the loader switched to it
//!   (`bootvol::switch_to`), the disk's rollback floor raised for it (it
//!   is now the installed release: `trust::committed_floor`), and the
//!   releases no boot needs removed; elsewhere the floor alone (never
//!   above the installed release). STATUS_NOT_FOUND without a verified
//!   release; STATUS_INVALID_IMAGE_HASH for a release directory that is
//!   not whole (nothing switched, the floor kept); SUCCESS without a disk
//!   (nothing kept). An elevated caller only.
//! - UPDATE_RUNNING: A, B a path in the running release's tree (UTF-8,
//!   `boot/kernel32.dll`), C, D a buffer of the length the caller
//!   expects: the file as the running release's directory on the boot
//!   volume holds it (an installed disk's `/gala/<release>/`), so the
//!   updater takes its own release's files from the disk rather than
//!   fetch them; it checks them against the feed's signed targets.
//!   STATUS_INFO_LENGTH_MISMATCH for a file of another length (not read),
//!   STATUS_OBJECT_NAME_NOT_FOUND for none there, STATUS_NOT_SUPPORTED
//!   where the boot files are not in a release directory (a CD, the
//!   image: the updater reads the image's release tree instead). Any
//!   caller (the boot files are C:'s, which anyone reads).
//! - UPDATE_REPORT: A, B a line of the updater's (UTF-8, at most
//!   MAX_REPORT bytes, cut there), C what it is (REPORT_STEP, a step
//!   done; REPORT_REFUSED, the feed or a release refused, so nothing is
//!   staged). Logged as `update: pid N: <line>` and an `update` event, so
//!   what the updater checked and refused is in the machine's log beside
//!   the kernel's own checks. Any caller.

use alloc::vec::Vec;

use super::super::status::NtStatus;
use super::Call;
use crate::fs::release::Step;
use crate::trust::{self, StageRefusal, update::StageError};

pub const UPDATE_STATUS: u64 = 0;
pub const UPDATE_STAGE: u64 = 1;
pub const UPDATE_APPLY: u64 = 2;
pub const UPDATE_COMMIT: u64 = 3;
pub const UPDATE_REPORT: u64 = 4;
pub const UPDATE_INSTALL: u64 = 5;
pub const UPDATE_RUNNING: u64 = 6;
/// UPDATE_REPORT's kinds.
const REPORT_STEP: u64 = 0;
const REPORT_REFUSED: u64 = 1;
/// The longest report line taken.
const MAX_REPORT: u64 = 512;

/// UPDATE_STATUS's output: eleven u64 (STATUS_LEN), and five more for a
/// caller that gives room (STATUS_LEN_INSTALLED).
pub const STATUS_LEN: u64 = 88;
pub const STATUS_LEN_INSTALLED: u64 = 128;
/// Why this boot cannot take a live handover (`wait_reason`).
pub const WAIT_NONE: u64 = 0;
pub const WAIT_NO_HANDOVER: u64 = 1;
/// The desktops hold what a handover cannot carry yet (a window's
/// composition layers, a mouse button held, ...:
/// `desktop::handover_refusal`).
pub const WAIT_NOT_CARRIED: u64 = 2;
/// A program holds what every handover refuses (a job object:
/// `handover::carry::held_refusal`).
pub const WAIT_HELD: u64 = 3;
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
        UPDATE_RUNNING => running(call),
        UPDATE_STAGE | UPDATE_APPLY | UPDATE_COMMIT | UPDATE_INSTALL
            if !call.process.elevated() =>
        {
            crate::warn!("update: pid {pid} asked to {} and is not elevated: refused", name(op));
            emit(pid, name(op), "not elevated", 0);
            NtStatus::PRIVILEGE_NOT_HELD
        }
        UPDATE_STAGE => stage(call),
        UPDATE_APPLY => apply(pid),
        UPDATE_COMMIT => commit(pid),
        UPDATE_INSTALL => install(call),
        _ => NtStatus::INVALID_PARAMETER,
    }
}

fn name(op: u64) -> &'static str {
    match op {
        UPDATE_STAGE => "stage a release",
        UPDATE_APPLY => "apply the staged release",
        UPDATE_COMMIT => "commit the running release",
        UPDATE_INSTALL => "install a release's file",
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
/// and the staged kernel's size; then (STATUS_LEN_INSTALLED) the release
/// the boot volume's loader boots (0: not known, or the boot files are
/// not in release directories), the newest release directory beyond it
/// (staged on the disk), the release a cold boot runs next, why this
/// boot cannot take a live handover (`wait_reason`), and the staged
/// release's files written to the disk and to be written (high and low
/// 32 bits).
fn status(call: &mut Call<'_>) -> NtStatus {
    let (out, len) = (arg!(call, 1), arg!(call, 2));
    if len < STATUS_LEN {
        return NtStatus::BUFFER_TOO_SMALL;
    }
    let installed = crate::fs::bootvol::installed();
    let (written, total) = progress();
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
        installed,
        crate::fs::bootvol::staged_on_disk(),
        if installed != 0 { installed } else { boot.map_or(0, |m| m.release) },
        wait_reason(),
        (written << 32) | total,
    ];
    let mut bytes = [0u8; STATUS_LEN_INSTALLED as usize];
    for (i, w) in words.iter().enumerate() {
        bytes[8 * i..8 * i + 8].copy_from_slice(&w.to_le_bytes());
    }
    let n = len.min(STATUS_LEN_INSTALLED) as usize;
    if call.process.write(out, &bytes[..n]).is_err() {
        return NtStatus::ACCESS_VIOLATION;
    }
    NtStatus::SUCCESS
}

/// Reads `len` bytes of the caller's at `ptr` (at most `max`).
/// UPDATE_RUNNING: the running release's file at a tree path, from its
/// directory on the boot volume.
fn running(call: &mut Call<'_>) -> NtStatus {
    let (p_ptr, p_len, d_ptr, d_len) = (arg!(call, 1), arg!(call, 2), arg!(call, 3), arg!(call, 4));
    if crate::fs::bootvol::served_release().is_none() {
        return NtStatus::NOT_SUPPORTED;
    }
    let mut path_buf = [0u8; MAX_PATH as usize];
    if p_len == 0 || p_len > MAX_PATH || d_len > MAX_KERNEL {
        return NtStatus::INVALID_PARAMETER;
    }
    if call.process.read(p_ptr, &mut path_buf[..p_len as usize]).is_err() {
        return NtStatus::ACCESS_VIOLATION;
    }
    let Ok(tree) = core::str::from_utf8(&path_buf[..p_len as usize]) else {
        return NtStatus::INVALID_PARAMETER;
    };
    let tree = tree.trim_start_matches('/');
    if tree.split('/').any(|p| p.is_empty() || p == "." || p == "..") {
        return NtStatus::INVALID_PARAMETER;
    }
    use crate::fs::bootvol::Served;
    match crate::fs::bootvol::read_served(tree, d_len) {
        Ok(Served::Bytes(data)) => {
            if call.process.write(d_ptr, &data).is_err() {
                return NtStatus::ACCESS_VIOLATION;
            }
            NtStatus::SUCCESS
        }
        Ok(Served::OtherSize(_)) => NtStatus::INFO_LENGTH_MISMATCH,
        Ok(Served::Missing) => NtStatus::OBJECT_NAME_NOT_FOUND,
        Err(e) => {
            crate::warn!(
                "update: pid {}: the running release's /{tree} could not be read from the boot \
                 volume: {e}",
                call.process.id
            );
            NtStatus::IO_DEVICE_ERROR
        }
    }
}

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
    let on_disk = crate::fs::bootvol::served_release();
    let (written, total) = progress();
    if let Some(n) = on_disk
        && (total == 0 || written < total)
    {
        crate::warn!(
            "update: release {} cannot be applied: {written} of its {} files are written to \
             /gala/{} on the boot volume (release {n}'s boot files are in release directories: \
             the whole release goes there first); nothing is switched",
            s.release,
            Count(total),
            s.release
        );
        emit(pid, "apply", "not installed", s.release);
        return NtStatus::INVALID_DEVICE_STATE;
    }
    let why = wait();
    if why.0 != WAIT_NONE {
        match on_disk {
            Some(n) => crate::warn!(
                "update: release {} is staged on the boot volume (/gala/{}, its {total} files \
                 written and checked) and waits for a live handover: {}; nothing is switched: \
                 a cold boot runs release {n}, the installed one",
                s.release,
                s.release,
                why
            ),
            None => crate::warn!(
                "update: release {} stays staged (its kernel): it waits for a live handover: {}; \
                 a cold boot runs the release that is installed",
                s.release,
                why
            ),
        }
        emit(pid, "apply", "waits for a live handover", s.release);
        return NtStatus::NOT_SUPPORTED;
    }
    if on_disk.is_some() {
        power_cut(Step::FilesWritten);
    }
    if !super::request_handover() {
        crate::warn!("update: release {}: the handover could not be asked for", s.release);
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
    let Some(run) = trust::running() else {
        crate::warn!("update: pid {pid} asked to commit, and no verified release runs");
        emit(pid, "commit", "no release", 0);
        return NtStatus::NOT_FOUND;
    };
    // An installed disk whose loader does not boot the release that runs
    // (it came by a handover): its directory checked whole, the loader
    // switched to it.
    let served = crate::fs::bootvol::served_release();
    let before_switch = crate::fs::bootvol::installed();
    if served.is_some()
        && before_switch != 0
        && before_switch != run.release
        && let Err(s) = switch(pid, run.release, before_switch)
    {
        return s;
    }
    let installed = served.map(|_| crate::fs::bootvol::installed()).filter(|&n| n != 0);
    let Some(want) = trust::committed_floor(installed) else {
        emit(pid, "commit", "no release", 0);
        return NtStatus::NOT_FOUND;
    };
    let cold = installed.unwrap_or_else(|| trust::manifest().map_or(0, |m| m.release));
    let Some(before) = crate::nt::persist::floor() else {
        crate::info!(
            "update: release {} checked by pid {pid}; no disk keeps a rollback floor here",
            want.highest
        );
        emit(pid, "commit", "no disk", want.highest);
        return NtStatus::SUCCESS;
    };
    let status = match crate::nt::persist::raise_floor(want) {
        Some(Ok(now)) => {
            crate::info!(
                "update: release {} checked by pid {pid}: the disk's floor is release {} (was \
                 {}), highest release seen {} (was {}); a cold boot runs release {cold}, the \
                 installed one",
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
            return NtStatus::IO_DEVICE_ERROR;
        }
        None => {
            emit(pid, "commit", "no disk", want.highest);
            NtStatus::SUCCESS
        }
    };
    if let Some(n) = served
        && installed == Some(run.release)
    {
        power_cut(Step::FloorRaised);
        clean(run.release, n);
    }
    status
}

/// The commit's switch: release `m`'s directory read back and checked
/// against its lists, the loader switched to it from `old`.
fn switch(pid: u64, m: u64, old: u64) -> Result<(), NtStatus> {
    let (Some(key), Some((manifest, bytes))) = (trust::KEY, trust::running_manifest()) else {
        return Err(NtStatus::NOT_FOUND);
    };
    match crate::fs::bootvol::check(&manifest, bytes, &key) {
        Ok(c) => crate::info!(
            "update: release {m}'s directory /gala/{m} read back: its {} files and {} others \
             ({} KiB) are its lists'",
            c.files,
            c.others,
            c.bytes / 1024
        ),
        Err(e) => {
            crate::error!(
                "update: release {m} runs, and its directory on the boot volume is refused: {e}; \
                 nothing is switched: the loader boots release {old}, the floor is kept"
            );
            emit(pid, "commit", "release directory refused", m);
            return Err(NtStatus::INVALID_IMAGE_HASH);
        }
    }
    power_cut(Step::Checked);
    match crate::fs::bootvol::switch_to(m, &mut power_cut) {
        Ok(n) => {
            crate::info!(
                "update: the loader is switched to release {m} ({n} loader directories, one \
                 write each): a cold boot runs release {m} whole (was {old})"
            );
            emit(pid, "commit", "switched", m);
            Ok(())
        }
        Err(e) => {
            crate::error!(
                "update: the loader cannot be switched to release {m}: {e}; the loader boots \
                 release {}",
                crate::fs::bootvol::installed()
            );
            emit(pid, "commit", "not switched", m);
            Err(NtStatus::IO_DEVICE_ERROR)
        }
    }
}

/// After a commit that switched to release `m`: every release directory
/// but `m`'s and `served`'s (the one this boot's files are read from
/// until a cold boot) removed, and the old loaders.
fn clean(m: u64, served: u64) {
    match crate::fs::bootvol::clean(&[m, served], &mut power_cut) {
        Ok(c) => {
            crate::info!(
                "update: removed {} release directories and {} old loader directories; release \
                 {m} is installed{}",
                c.releases,
                c.loaders,
                Kept(served, m)
            );
        }
        Err(e) => crate::warn!(
            "update: what release {m} replaced is not all removed: {e} (a cold boot removes it)"
        ),
    }
    crate::fs::bootvol::log_releases("after the commit");
}

/// The release kept while this boot reads its files.
struct Kept(u64, u64);

impl core::fmt::Display for Kept {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        if self.0 == self.1 {
            return Ok(());
        }
        write!(
            f,
            " (release {}'s directory is kept while this boot reads its files: the next cold \
             boot removes it)",
            self.0
        )
    }
}

/// A count, or "(not known yet)" for 0.
struct Count(u64);

impl core::fmt::Display for Count {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        if self.0 == 0 { f.write_str("(not known yet)") } else { write!(f, "{}", self.0) }
    }
}

/// Why this boot cannot take a live handover (WAIT_NONE: it can).
pub fn wait_reason() -> u64 {
    wait().0
}

/// `wait_reason` with what the desktops hold that cannot be carried.
fn wait() -> WaitText {
    if !super::handover_offered() {
        WaitText(WAIT_NO_HANDOVER, None)
    } else if let Some(why) = crate::nt::desktop::handover_refusal() {
        WaitText(WAIT_NOT_CARRIED, Some(why))
    } else if let Some(why) = crate::handover::carry::held_refusal() {
        WaitText(WAIT_HELD, Some(why))
    } else {
        WaitText(WAIT_NONE, None)
    }
}

pub struct WaitText(u64, Option<&'static str>);

/// Why a release staged on the boot volume waits for a live handover
/// (the hardware report's `release:` line); None when this boot could
/// take one.
pub fn waiting() -> Option<WaitText> {
    Some(wait()).filter(|w| w.0 != WAIT_NONE)
}

impl core::fmt::Display for WaitText {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.0 {
            WAIT_NO_HANDOVER => f.write_str("this boot takes no handover requests (`handover=0`)"),
            WAIT_NOT_CARRIED => write!(
                f,
                "the desktop holds what a handover cannot carry yet: {} (ROADMAP R9 \"Next\" 2)",
                self.1.unwrap_or("not known")
            ),
            WAIT_HELD => write!(
                f,
                "a program holds what a handover cannot carry yet: {} (ROADMAP R9 \"Next\" 1)",
                self.1.unwrap_or("not known")
            ),
            _ => f.write_str("none"),
        }
    }
}

use crate::fs::bootvol::power_cut;

/// The staged release's install: which of its files are on the disk.
struct Install {
    release: u64,
    /// The manifest's entries written.
    listed: Vec<bool>,
    /// The other files' list (verified) and its entries written.
    others: Option<(Vec<u8>, Vec<bool>)>,
    manifest: bool,
    pages: bool,
}

impl Install {
    fn written(&self) -> u64 {
        let n = |v: &[bool]| v.iter().filter(|&&b| b).count() as u64;
        n(&self.listed)
            + self.others.as_ref().map_or(0, |(_, v)| 1 + n(v))
            + u64::from(self.manifest)
            + u64::from(self.pages)
    }

    /// The files to write (0 until the other files' list is in).
    fn total(&self) -> u64 {
        match &self.others {
            Some((_, v)) => self.listed.len() as u64 + v.len() as u64 + 3,
            None => 0,
        }
    }
}

static INSTALL: crate::sync::IrqMutex<Option<Install>> = crate::sync::IrqMutex::new(None);

/// The staged release's files written and to be written (0, 0: none).
fn progress() -> (u64, u64) {
    let staged = trust::staged().map(|s| s.release);
    match INSTALL.lock().as_ref() {
        Some(i) if Some(i.release) == staged => (i.written(), i.total()),
        _ => (0, 0),
    }
}

/// What a file of the release is.
#[derive(Clone, Copy)]
enum Kind {
    Manifest,
    Pages,
    Others,
    Listed(usize),
    Other(usize),
}

/// The longest path taken.
const MAX_PATH: u64 = 256;

fn install(call: &mut Call<'_>) -> NtStatus {
    let pid = call.process.id;
    let (p_ptr, p_len, d_ptr, d_len) = (arg!(call, 1), arg!(call, 2), arg!(call, 3), arg!(call, 4));
    let Some((m, m_bytes)) = trust::staged_manifest() else {
        crate::warn!("update: pid {pid} gave a release's file, and no release is staged");
        return NtStatus::NOT_FOUND;
    };
    let Some(key) = trust::KEY else { return NtStatus::NOT_SUPPORTED };
    if crate::fs::bootvol::served_release().is_none() {
        return NtStatus::NOT_SUPPORTED;
    }
    let mut path_buf = [0u8; MAX_PATH as usize];
    if p_len == 0 || p_len > MAX_PATH {
        return NtStatus::INVALID_PARAMETER;
    }
    if call.process.read(p_ptr, &mut path_buf[..p_len as usize]).is_err() {
        return NtStatus::ACCESS_VIOLATION;
    }
    let Ok(tree) = core::str::from_utf8(&path_buf[..p_len as usize]) else {
        return NtStatus::INVALID_PARAMETER;
    };
    let tree = tree.trim_start_matches('/');
    if tree.split('/').any(|p| p.is_empty() || p == "." || p == "..") {
        return NtStatus::INVALID_PARAMETER;
    }
    let mut full_path = crate::fs::release::Path::new();
    full_path.push("/");
    full_path.push(tree);
    let full = full_path.as_str();
    let data = if d_len == 0 {
        Vec::new()
    } else {
        match read_user(call, d_ptr, d_len, MAX_KERNEL) {
            Ok(d) => d,
            Err(s) => return s,
        }
    };
    // A new install for a release staged anew.
    {
        let mut i = INSTALL.lock();
        if i.as_ref().is_none_or(|i| i.release != m.release) {
            let mut listed = Vec::new();
            if listed.try_reserve_exact(m.len()).is_err() {
                return NtStatus::NO_MEMORY;
            }
            listed.resize(m.len(), false);
            *i = Some(Install {
                release: m.release,
                listed,
                others: None,
                manifest: false,
                pages: false,
            });
        }
    }
    let first = progress().0 == 0;
    let kind = match classify(&m, m_bytes, &key, full, &data) {
        Ok(Some(k)) => k,
        Ok(None) => return NtStatus::OBJECT_NAME_NOT_FOUND,
        Err((why, status)) => return refuse(pid, m.release, full, &why, status),
    };
    if first {
        power_cut(Step::FirstFile);
    }
    let written = match crate::fs::bootvol::install(m.release, tree, &data) {
        Ok(w) => w,
        Err(e) => {
            crate::error!(
                "update: release {}: {full} cannot be written to /gala/{}: {e}; nothing is \
                 switched",
                m.release,
                m.release
            );
            emit(pid, "install", "not written", m.release);
            return match e {
                crate::fs::bootvol::Fail::Not(_) => NtStatus::NOT_SUPPORTED,
                _ => NtStatus::IO_DEVICE_ERROR,
            };
        }
    };
    let others_len = match kind {
        Kind::Others => crate::trust::manifest::verify_others(&data, &key).map_or(0, |o| o.len()),
        _ => 0,
    };
    let mut flags = Vec::new();
    if flags.try_reserve_exact(others_len).is_err() {
        return NtStatus::NO_MEMORY;
    }
    flags.resize(others_len, false);
    let (done, total) = {
        let mut g = INSTALL.lock();
        let Some(i) = g.as_mut() else { return NtStatus::INTERNAL_ERROR };
        match kind {
            Kind::Manifest => i.manifest = true,
            Kind::Pages => i.pages = true,
            Kind::Listed(n) => i.listed[n] = true,
            Kind::Other(n) => {
                if let Some((_, v)) = i.others.as_mut() {
                    v[n] = true;
                }
            }
            Kind::Others => i.others = Some((data, flags)),
        }
        (i.written(), i.total())
    };
    let how = match written {
        crate::fs::release::Written::Written => "written",
        crate::fs::release::Written::Kept => "there already (kept)",
    };
    if done == total || done == 1 || done % 64 == 0 {
        crate::info!(
            "update: release {}: {full} {how} in /gala/{} ({done} of {} files)",
            m.release,
            m.release,
            Count(total)
        );
    }
    if total > 1 && done == total / 2 {
        power_cut(Step::HalfFiles);
    }
    if done == total {
        emit(pid, "install", "installed", m.release);
    }
    NtStatus::SUCCESS
}

/// What file `full` of release `m` is, checked against its list (None:
/// in no list); a refusal's reason and status.
fn classify(
    m: &crate::trust::manifest::Manifest<'_>,
    m_bytes: &[u8],
    key: &[u8; 32],
    full: &str,
    data: &[u8],
) -> Result<Option<Kind>, (RefusedText, NtStatus)> {
    use crate::trust::manifest;
    let not_list = (RefusedText::NotItsList, NtStatus::INVALID_IMAGE_HASH);
    if full == manifest::MANIFEST_PATH {
        return if data == m_bytes { Ok(Some(Kind::Manifest)) } else { Err(not_list) };
    }
    if full == manifest::PAGES_PATH {
        let mut bad = false;
        let n = crate::trust::pages::check(m, data, |_, _| bad = true);
        return match n {
            Ok(n) if !bad && n == m.len() => Ok(Some(Kind::Pages)),
            _ => Err(not_list),
        };
    }
    if full == manifest::OTHERS_PATH {
        return match manifest::verify_others(data, key) {
            Ok(o) if o.release == m.release => Ok(Some(Kind::Others)),
            Ok(o) => Err((RefusedText::OtherRelease(o.release), NtStatus::INVALID_SIGNATURE)),
            Err(e) => Err((RefusedText::Others(e), NtStatus::INVALID_SIGNATURE)),
        };
    }
    let sha = crate::trust::sha256::digest(data);
    let matches = |e: &manifest::Entry<'_>| e.size == data.len() as u64 && e.sha256 == sha;
    let not_entry = (RefusedText::NotItsEntry, NtStatus::INVALID_IMAGE_HASH);
    if let Some((i, e)) = m.entries().enumerate().find(|(_, e)| e.path == full) {
        return if matches(&e) { Ok(Some(Kind::Listed(i))) } else { Err(not_entry) };
    }
    let g = INSTALL.lock();
    let Some((bytes, _)) = g.as_ref().and_then(|i| i.others.as_ref()) else { return Ok(None) };
    let Ok(o) = manifest::verify_others(bytes, key) else { return Ok(None) };
    match o.entries().enumerate().find(|(_, e)| e.path == full) {
        Some((n, e)) if matches(&e) => Ok(Some(Kind::Other(n))),
        Some(_) => Err(not_entry),
        None => Ok(None),
    }
}

enum RefusedText {
    OtherRelease(u64),
    Others(crate::trust::manifest::ManifestError),
    NotItsEntry,
    NotItsList,
}

impl core::fmt::Display for RefusedText {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            RefusedText::OtherRelease(n) => write!(f, "the list of release {n}'s other files"),
            RefusedText::Others(e) => write!(f, "the list of other files does not verify: {e}"),
            RefusedText::NotItsEntry => f.write_str("not the size and SHA-256 its list gives"),
            RefusedText::NotItsList => {
                f.write_str("not the release's (its signed manifest or its page lists)")
            }
        }
    }
}

/// A file of the staged release refused: the release dropped, its
/// directory removed; nothing is switched.
fn refuse(pid: u64, n: u64, path: &str, why: &RefusedText, status: NtStatus) -> NtStatus {
    let dropped = trust::unstage();
    *INSTALL.lock() = None;
    let removed = crate::fs::bootvol::remove_release(n);
    crate::error!(
        "update: release {n}'s {path} is refused: {why}; the release is dropped ({}), its \
         directory on the boot volume {}; nothing is switched: the loader boots release {}",
        if dropped.is_some() { "no longer staged" } else { "it was not staged" },
        match removed {
            Ok(true) => "removed",
            Ok(false) => "was not there",
            Err(_) => "NOT removed (a cold boot keeps it beside)",
        },
        crate::fs::bootvol::installed()
    );
    emit(pid, "install", "refused", n);
    status
}
