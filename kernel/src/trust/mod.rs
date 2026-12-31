//! The chain of trust after boot (R8, ARCHITECTURE "Chain of trust"):
//! Limine has checked the kernel and its boot modules against the hashes
//! in its enrolled config (steps 2-3); from here the kernel checks what it
//! loads later against a signed manifest (steps 4-5) and keeps a rollback
//! floor on the disk (step 6).
//!
//! The public key the kernel trusts is built in: `GALA_TRUST_KEY` (64 hex
//! digits, the Ed25519 public key) when the kernel is compiled; xtask sets
//! it to its test key (`target/trust/`). A kernel built without it is an
//! *unsigned build*: it checks nothing and never raises the floor.
//!
//! A release the updater staged (`stage`, GalaUpdate; `update` has its
//! checks) is held here for the handover to its kernel, and the kernel
//! handed over to runs it (`RUNNING`, from the record's RELEASE section):
//! the boot's manifest still describes the boot files, the running one
//! the release this kernel is part of.

pub mod manifest;
pub mod pages;
pub mod update;
/// SHA-256, gala's own (its own crate: optimized in test builds too).
pub use gala_sha256 as sha256;

use crate::boot::BootInfo;
use crate::sync::IrqMutex;
use manifest::{Manifest, ManifestError};

/// The boot module holding the manifest (xtask ships `/boot/gala.manifest`
/// with module string `manifest`).
pub const MODULE_STRING: &str = "manifest";

/// The release key this kernel trusts, if it was built with one.
pub const KEY: Option<[u8; 32]> = match option_env!("GALA_TRUST_KEY") {
    Some(hex) => Some(parse_key(hex.as_bytes())),
    None => None,
};

/// 64 hex digits as 32 bytes (at compile time: a bad key fails the build).
const fn parse_key(hex: &[u8]) -> [u8; 32] {
    const fn digit(c: u8) -> u8 {
        match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            b'A'..=b'F' => c - b'A' + 10,
            _ => panic!("GALA_TRUST_KEY: not a hex digit"),
        }
    }
    assert!(hex.len() == 64, "GALA_TRUST_KEY: 64 hex digits expected");
    let mut key = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        key[i] = (digit(hex[2 * i]) << 4) | digit(hex[2 * i + 1]);
        i += 1;
    }
    key
}

/// What the boot found.
#[derive(Clone, Copy)]
enum State {
    /// `boot` has not run (gala-um, or early).
    Unknown,
    /// No key built in: nothing is checked.
    Unsigned,
    /// No manifest module.
    Missing,
    Rejected(ManifestError),
    Verified(Manifest<'static>),
}

static STATE: IrqMutex<State> = IrqMutex::new(State::Unknown);

/// Why an image is not trusted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Untrusted {
    /// The boot had no manifest.
    NoManifest,
    /// The boot's manifest was refused.
    Rejected(ManifestError),
    /// Not listed: the image's size and the start of its SHA-256.
    NotListed { release: u64, size: u64, sha256: [u8; 8] },
}

impl core::fmt::Display for Untrusted {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Untrusted::NoManifest => f.write_str("this kernel booted without a signed manifest"),
            Untrusted::Rejected(e) => write!(f, "this boot's manifest was refused ({e})"),
            Untrusted::NotListed { release, size, sha256 } => {
                write!(f, "it is not in the signed manifest of release {release} (SHA-256 ")?;
                for b in sha256 {
                    write!(f, "{b:02x}")?;
                }
                write!(f, "..., {size} bytes)")
            }
        }
    }
}

/// Finds and verifies the boot's manifest (once per kernel, a kernel
/// handed over to included: the modules are still there).
pub fn boot(info: &BootInfo) {
    let state = match KEY {
        None => {
            info!("manifest: unsigned build (no release key built in): nothing is checked");
            State::Unsigned
        }
        Some(key) => match info.modules.iter().find(|m| m.cmdline == MODULE_STRING) {
            None => {
                warn!("manifest: none in the boot modules; no kernel will be handed over to");
                State::Missing
            }
            Some(module) => match manifest::verify(module.data, &key) {
                Ok(m) => {
                    *BOOT_BYTES.lock() = Some(module.data);
                    info!(
                        "manifest: release {} verified (rollback floor {}, {} files, key {:016x})",
                        m.release,
                        m.floor,
                        m.len(),
                        m.key_id
                    );
                    State::Verified(m)
                }
                Err(e) => {
                    error!(
                        "manifest: {} refused: {e}; no kernel will be handed over to",
                        module.path
                    );
                    State::Rejected(e)
                }
            },
        },
    };
    *STATE.lock() = state;
    if let State::Verified(boot) = state {
        take_handed_over_release(info, &boot);
    }
}

/// A release that came by a handover (the RELEASE section): its manifest,
/// where it lies (kept for good), and the release the boot files are.
#[derive(Clone, Copy)]
struct Carried {
    manifest: Manifest<'static>,
    /// Its signed bytes.
    bytes: &'static [u8],
    phys: u64,
    len: u64,
}

/// The release this kernel runs when it is not the boot's: handed over
/// to by an update (its manifest checked again here).
static RUNNING: IrqMutex<Option<Carried>> = IrqMutex::new(None);

/// A release the updater staged: its manifest and kernel, in pages of
/// their own that are never freed (a handover hands them on).
#[derive(Clone, Copy)]
struct Staged {
    manifest: Carried,
    kernel: &'static [u8],
}

static STAGED: IrqMutex<Option<Staged>> = IrqMutex::new(None);

/// After the boot's manifest is verified: a RELEASE section in the record
/// names the release the previous kernel handed over to this one for (a
/// staged update's). Its manifest must verify with this kernel's key, be
/// newer than the boot's, and list this kernel's own file; else this
/// kernel runs as the boot's release (an error says why).
fn take_handed_over_release(info: &BootInfo, boot: &Manifest<'static>) {
    let (Some(key), Some(record)) = (KEY, info.handover.as_ref()) else { return };
    let Some(section) = record.record.section(crate::handover::record::tag::RELEASE) else {
        return;
    };
    let Some(range) = crate::handover::record::read_ranges(&section).next() else { return };
    let pages = crate::arch::handover::OwnedPages::kept(range.base, range.len);
    let Some(bytes) = pages.leak(range.len) else { return };
    let m = match manifest::verify(bytes, &key) {
        Ok(m) => m,
        Err(e) => {
            error!(
                "manifest: the release handed over with is refused: {e}; this kernel runs as \
                 release {}",
                boot.release
            );
            return;
        }
    };
    let own = info.kernel_file.map(|f| (f.len() as u64, digest_of(f)));
    let listed = own.and_then(|(size, hash)| m.find(size, &hash));
    let Some(entry) = listed else {
        error!(
            "manifest: release {} was handed over with, but this kernel's file is not in it; \
             this kernel runs as release {}",
            m.release, boot.release
        );
        return;
    };
    info!(
        "manifest: release {} verified (handed over to by an update; rollback floor {}, {} \
         files, key {:016x}): this kernel is its {}; the boot files are release {}'s",
        m.release,
        m.floor,
        m.len(),
        m.key_id,
        entry.path,
        boot.release
    );
    *RUNNING.lock() = Some(Carried { manifest: m, bytes, phys: range.base, len: range.len });
}

/// The release that runs: the one handed over to by an update, else the
/// boot's (None: an unsigned build, or no verified manifest).
pub fn running() -> Option<Manifest<'static>> {
    RUNNING.lock().map(|c| c.manifest).or_else(verified)
}

/// What a staged release is, for GalaUpdate's status.
#[derive(Clone, Copy, Debug)]
pub struct StagedInfo {
    pub release: u64,
    pub floor: u64,
    pub key_id: u64,
    pub kernel_len: u64,
}

/// The staged release, if any.
pub fn staged() -> Option<StagedInfo> {
    STAGED.lock().map(|s| StagedInfo {
        release: s.manifest.manifest.release,
        floor: s.manifest.manifest.floor,
        key_id: s.manifest.manifest.key_id,
        kernel_len: s.kernel.len() as u64,
    })
}

/// The staged release's manifest and its signed bytes.
pub fn staged_manifest() -> Option<(Manifest<'static>, &'static [u8])> {
    STAGED.lock().map(|s| (s.manifest.manifest, s.manifest.bytes))
}

/// The running release's manifest and its signed bytes (the boot's
/// module, or the one a handover carried).
pub fn running_manifest() -> Option<(Manifest<'static>, &'static [u8])> {
    if let Some(c) = *RUNNING.lock() {
        return Some((c.manifest, c.bytes));
    }
    match *STATE.lock() {
        State::Verified(m) => BOOT_BYTES.lock().map(|b| (m, b)),
        _ => None,
    }
}

/// The boot manifest's bytes (the module's).
static BOOT_BYTES: IrqMutex<Option<&'static [u8]>> = IrqMutex::new(None);

/// Drops the staged release (its files refused on the way to the disk):
/// its pages given back, nothing staged. Never while a handover to it is
/// asked for (the caller has not asked).
pub fn unstage() -> Option<u64> {
    let s = STAGED.lock().take()?;
    let hhdm = crate::mm::hhdm_offset();
    let page = crate::mm::PAGE_SIZE;
    let kernel = (s.kernel.as_ptr() as u64).wrapping_sub(hhdm);
    {
        let mut hashed = HASHED.lock();
        if hashed.is_some_and(|(at, ..)| at == s.kernel.as_ptr() as usize) {
            *hashed = None;
        }
    }
    let round = |len: u64| len.div_ceil(page).max(1) * page;
    crate::arch::handover::OwnedPages::kept(s.manifest.phys, round(s.manifest.len)).free();
    crate::arch::handover::OwnedPages::kept(kernel, round(s.kernel.len() as u64)).free();
    Some(s.manifest.manifest.release)
}

/// The staged release's kernel (the next handover's image).
pub fn staged_kernel() -> Option<&'static [u8]> {
    STAGED.lock().map(|s| s.kernel)
}

/// Why `stage` refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StageRefusal {
    /// An unsigned build has no key to check a release with.
    Unsigned,
    /// This boot has no verified manifest: nothing says what runs.
    NoRelease,
    /// Another release is staged already (it cannot be replaced: the
    /// handover may be under way).
    AlreadyStaged(u64),
    Check(update::StageError),
    OutOfMemory,
}

impl core::fmt::Display for StageRefusal {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            StageRefusal::Unsigned => f.write_str("this kernel is an unsigned build"),
            StageRefusal::NoRelease => f.write_str("this boot has no verified manifest"),
            StageRefusal::AlreadyStaged(r) => write!(f, "release {r} is staged already"),
            StageRefusal::Check(e) => write!(f, "{e}"),
            StageRefusal::OutOfMemory => f.write_str("out of memory for it"),
        }
    }
}

/// Copies `bytes` into pages of their own that are kept for good.
fn keep(bytes: &[u8]) -> Result<(&'static [u8], u64), StageRefusal> {
    let pages = (bytes.len() as u64).div_ceil(crate::mm::PAGE_SIZE).max(1);
    let mut owned =
        crate::arch::handover::OwnedPages::allocate(pages).ok_or(StageRefusal::OutOfMemory)?;
    let phys = owned.phys();
    if !owned.write(0, bytes) {
        owned.free();
        return Err(StageRefusal::OutOfMemory);
    }
    owned.leak(bytes.len() as u64).map(|b| (b, phys)).ok_or(StageRefusal::OutOfMemory)
}

/// R8 for a release the updater fetched: checks its manifest (`update`'s
/// checks, against the running release and the rollback floor: the
/// disk's `disk_floor` and the running manifest's) and that `kernel` is
/// its kernel, then holds both for the next handover. Logged either way
/// (`update:` lines) by the caller.
pub fn stage(
    manifest_bytes: &[u8],
    kernel: &[u8],
    disk_floor: u64,
) -> Result<StagedInfo, StageRefusal> {
    let Some(key) = KEY else { return Err(StageRefusal::Unsigned) };
    let Some(run) = running() else { return Err(StageRefusal::NoRelease) };
    if let Some(s) = staged() {
        return Err(StageRefusal::AlreadyStaged(s.release));
    }
    let running = update::Running { release: run.release, floor: run.floor.max(disk_floor) };
    let hash = sha256::digest(kernel);
    update::check(manifest_bytes, &key, running, kernel.len() as u64, &hash)
        .map_err(StageRefusal::Check)?;
    let (m_bytes, m_phys) = keep(manifest_bytes)?;
    let (k_bytes, _) = keep(kernel)?;
    // Checked again where it is kept (the caller's copy could have
    // changed under the first check: it was in user memory).
    let (m, _) =
        update::check(m_bytes, &key, running, k_bytes.len() as u64, &sha256::digest(k_bytes))
            .map_err(StageRefusal::Check)?;
    let staged = Staged {
        manifest: Carried { manifest: m, bytes: m_bytes, phys: m_phys, len: m_bytes.len() as u64 },
        kernel: k_bytes,
    };
    *HASHED.lock() = Some((k_bytes.as_ptr() as usize, k_bytes.len(), hash));
    *STAGED.lock() = Some(staged);
    Ok(StagedInfo {
        release: m.release,
        floor: m.floor,
        key_id: m.key_id,
        kernel_len: kernel.len() as u64,
    })
}

/// The ranges a handover must keep for the next kernel beyond what the
/// bootloader loaded (carved out of its free memory): the staged release's
/// manifest and kernel, the running release's manifest.
pub fn kept_ranges() -> [Option<(u64, u64)>; 3] {
    let hhdm = crate::mm::hhdm_offset();
    let staged = *STAGED.lock();
    let running = *RUNNING.lock();
    [
        staged.map(|s| (s.manifest.phys, s.manifest.len)),
        staged.map(|s| ((s.kernel.as_ptr() as u64).wrapping_sub(hhdm), s.kernel.len() as u64)),
        running.map(|c| (c.phys, c.len)),
    ]
}

/// The RELEASE section's range: the release the next kernel is part of
/// (the staged one's manifest, else the one this kernel runs by a
/// handover; None: the boot's, which the next kernel finds itself).
pub fn release_range() -> Option<(u64, u64)> {
    let staged = STAGED.lock().map(|s| (s.manifest.phys, s.manifest.len));
    staged.or_else(|| RUNNING.lock().map(|c| (c.phys, c.len)))
}

/// What the updater's self-check commits: the disk's floor and highest
/// release seen for the release that runs (`update::committed_floor`),
/// `installed` being the release a cold boot runs (the boot volume's
/// loader's, the boot's own where it is not known), None with no
/// verified release.
pub fn committed_floor(installed: Option<u64>) -> Option<crate::fs::volume::Floor> {
    let run = running()?;
    let boot = verified()?;
    let (floor, highest) = update::committed_floor(&run, installed.unwrap_or(boot.release));
    Some(crate::fs::volume::Floor { floor, highest })
}

/// R8 step 4 for a kernel handover: `file` must be listed, size and
/// SHA-256, in the verified manifest (an unsigned build takes anything).
pub fn trusted(file: &[u8]) -> Result<(), Untrusted> {
    let state = *STATE.lock();
    let m = match state {
        State::Unknown | State::Unsigned => return Ok(()),
        State::Missing => return Err(Untrusted::NoManifest),
        State::Rejected(e) => return Err(Untrusted::Rejected(e)),
        State::Verified(m) => m,
    };
    let hash = digest_of(file);
    // A staged release's manifest first, then the one this kernel runs
    // by a handover, then the boot's.
    let staged = STAGED.lock().map(|s| s.manifest.manifest);
    let carried = RUNNING.lock().map(|c| c.manifest);
    let lists = [(staged, " (staged by the updater)"), (carried, ""), (Some(m), "")];
    for (list, how) in lists {
        let Some(list) = list else { continue };
        if let Some(e) = list.find(file.len() as u64, &hash) {
            info!("manifest: the next kernel is {} of release {}{how}", e.path, list.release);
            return Ok(());
        }
    }
    let mut start = [0u8; 8];
    start.copy_from_slice(&hash[..8]);
    let release = running().map_or(m.release, |r| r.release);
    Err(Untrusted::NotListed { release, size: file.len() as u64, sha256: start })
}

/// The boot's verified manifest (None: an unsigned build, or none, or
/// one refused).
pub fn manifest() -> Option<manifest::Manifest<'static>> {
    match *STATE.lock() {
        State::Verified(m) => Some(m),
        _ => None,
    }
}

/// The last image hashed: its address, length and SHA-256 (boot modules
/// and the kernel file do not move or change).
static HASHED: IrqMutex<Option<(usize, usize, [u8; 32])>> = IrqMutex::new(None);

fn digest_of(file: &[u8]) -> [u8; 32] {
    let key = (file.as_ptr() as usize, file.len());
    if let Some((at, len, hash)) = *HASHED.lock()
        && (at, len) == key
    {
        return hash;
    }
    let hash = sha256::digest(file);
    *HASHED.lock() = Some((key.0, key.1, hash));
    hash
}

/// Hashes the image a handover will check, ahead of time (at boot, with
/// `handover=`): under emulation the SHA-256 of a kernel takes a few
/// hundred milliseconds, which would otherwise pass between a program's
/// request and the handover.
pub fn prepare(file: &[u8]) {
    if matches!(*STATE.lock(), State::Verified(_)) {
        digest_of(file);
    }
}

/// The verified release (None for an unsigned build or a refused manifest).
fn verified() -> Option<Manifest<'static>> {
    match *STATE.lock() {
        State::Verified(m) => Some(m),
        _ => None,
    }
}

/// R8 step 6, after the volume is mounted: the release must not be below
/// the floor stored on the disk. Err with the reason: the kernel must not
/// go on (an older release put back).
pub fn check_rollback(stored: Option<u64>) -> Result<(), ManifestError> {
    let (Some(m), Some(stored)) = (verified(), stored) else { return Ok(()) };
    m.allowed_above(stored)?;
    info!("rollback: release {} runs on a disk whose floor is {stored}", m.release);
    Ok(())
}

/// What the disk's rollback floor should be raised to after a boot that
/// got this far with a verified manifest (the release works): the
/// manifest's floor, and its release as the highest seen.
pub fn floor_for_disk() -> Option<crate::fs::volume::Floor> {
    verified().map(|m| crate::fs::volume::Floor { floor: m.floor, highest: m.release })
}
