//! Memory management core.

pub mod frame;
#[allow(unsafe_code)]
pub mod heap;
pub mod memmap;
pub mod paging;
pub mod reach;
pub mod swap;
pub mod vmap;

use core::sync::atomic::{AtomicU64, Ordering};

use crate::boot::{self, BootInfo};
use crate::mm::heap::TryVec;
use crate::sync::IrqMutex;
use frame::{Frame, FrameAllocator, FreeError};
pub use frame::{USES, Use};
use memmap::RegionKind;

/// Size of a base page.
pub const PAGE_SIZE: u64 = 4096;

static FRAMES: IrqMutex<Option<FrameAllocator<'static>>> = IrqMutex::new(None);
/// The allocator's free and managed frames as the last holder of its lock
/// left them: every fault asks whether memory is short (`frame_stats`), and
/// the lock is the allocations'.
static FREE: AtomicU64 = AtomicU64::new(0);
static MANAGED: AtomicU64 = AtomicU64::new(0);
static HHDM_OFFSET: AtomicU64 = AtomicU64::new(0);

/// Virtual address at which all RAM is direct-mapped.
pub fn hhdm_offset() -> u64 {
    HHDM_OFFSET.load(Ordering::Relaxed)
}

#[derive(Debug)]
pub enum InitError {
    NoBitmapStorage,
}

/// Sets up the global frame allocator from the boot memory map.
pub fn init(info: &BootInfo) -> Result<(), InitError> {
    HHDM_OFFSET.store(info.hhdm_offset, Ordering::Relaxed);
    // Track bootloader-reclaimable memory too, so it can be released later.
    let end = info
        .memory_map
        .iter()
        .filter(|r| matches!(r.kind, RegionKind::Usable | RegionKind::BootloaderReclaimable))
        .map(|r| r.end())
        .max()
        .unwrap_or(0);
    let words = FrameAllocator::words_for(end);
    let (bitmap, reserved) =
        boot::take_frame_bitmap(info, words).ok_or(InitError::NoBitmapStorage)?;
    let reserved = [0..boot::LOW_MEMORY_END, reserved];
    let mut alloc = FrameAllocator::from_memory_map(bitmap, info.memory_map.iter(), &reserved);
    // After a kernel handover: the programs' pages stay where they are
    // (ROADMAP R9 (b)); nothing has been allocated yet.
    let user = info
        .handover
        .as_ref()
        .and_then(|r| r.record.section(crate::handover::record::tag::USER_FRAMES));
    if let Some(section) = user {
        for range in crate::handover::record::read_ranges(&section) {
            alloc.claim(range.base / PAGE_SIZE, (range.base + range.len).div_ceil(PAGE_SIZE));
        }
    }
    // A virtio-gpu the previous kernel left running still uses its memory
    // (`handover::scanout`): kept until `display::init` resets it.
    let scanout = info
        .handover
        .as_ref()
        .and_then(|r| r.record.section(crate::handover::record::tag::SCANOUT));
    if let Some(section) = scanout {
        for range in crate::handover::scanout::ranges(section) {
            alloc.claim(range.base / PAGE_SIZE, (range.base + range.len).div_ceil(PAGE_SIZE));
        }
    }
    set_frames(alloc);
    Ok(())
}

/// The machine's frames, from now on.
fn set_frames(alloc: FrameAllocator<'static>) {
    let mut frames = FRAMES.lock();
    publish(&alloc);
    *frames = Some(alloc);
}

fn publish(alloc: &FrameAllocator<'static>) {
    FREE.store(alloc.free_frames(), Ordering::Relaxed);
    MANAGED.store(alloc.total_frames(), Ordering::Relaxed);
}

/// The ranges of the bootloader's memory the kernel took back
/// (`take_back_boot_memory`), physical `[start, end)`: usable memory now,
/// which a kernel handover's memory map says.
static TAKEN_BACK: IrqMutex<alloc::vec::Vec<(u64, u64)>> = IrqMutex::new(alloc::vec::Vec::new());

/// What `take_back_boot_memory` did, for its log line.
#[derive(Debug, Default)]
pub struct BootMemory {
    /// Frames given to the allocator as free.
    pub freed: u64,
    /// Frames kept in use (`Use::Boot`).
    pub kept: u64,
    /// Bytes each `boot::BootKeep` holds (overlaps not removed).
    pub kept_bytes: [u64; boot::BootKeep::ALL.len()],
    /// Pieces kept.
    pub kept_pieces: [u64; boot::BootKeep::ALL.len()],
}

/// Takes the bootloader's reclaimable memory into the frame allocator
/// (above `boot::LOW_MEMORY_END`, which the allocator never manages): every
/// frame `boot::bootloader_memory_in_use` does not name is freed, the rest
/// kept in use as `Use::Boot`; with `poison`, the freed ones are filled
/// with 0xb0 first. Call once, when no processor runs the bootloader's
/// code any more and nothing reads the bootloader's memory but through
/// `BootInfo`. Err: why nothing was taken back.
pub fn take_back_boot_memory(info: &BootInfo, poison: bool) -> Result<BootMemory, &'static str> {
    use alloc::vec::Vec;
    let mut report = BootMemory::default();
    let mut keep: Vec<(u64, u64)> = Vec::new();
    let mut failed = false;
    boot::bootloader_memory_in_use(info, &mut |what, start, end| {
        let i = boot::BootKeep::ALL.iter().position(|&k| k == what).unwrap_or(0);
        report.kept_bytes[i] += end - start;
        report.kept_pieces[i] += 1;
        let page = (start & !(PAGE_SIZE - 1), end.next_multiple_of(PAGE_SIZE));
        failed |= keep.try_push(page).is_err();
    })?;
    if failed {
        return Err("no memory for the list of what is kept");
    }
    keep.sort_unstable();
    // Merged: sorted, disjoint.
    let mut merged: Vec<(u64, u64)> = Vec::new();
    for (s, e) in keep {
        match merged.last_mut() {
            Some(last) if s <= last.1 => last.1 = last.1.max(e),
            _ => merged.try_push((s, e)).map_err(|_| "no memory for the list of what is kept")?,
        }
    }
    let mut taken: Vec<(u64, u64)> = Vec::new();
    let mut give = |start: u64, end: u64, free: bool, report: &mut BootMemory| {
        if end <= start {
            return Ok(());
        }
        if free && poison {
            boot::poison_bootloader_memory(info.hhdm_offset, start, end);
        }
        let n = with_frames(|a| a.adopt(start / PAGE_SIZE, end / PAGE_SIZE, free)).unwrap_or(0);
        if free {
            report.freed += n;
            taken.try_push((start, end)).map_err(|_| "no memory for the list of what was freed")?;
        } else {
            report.kept += n;
        }
        Ok::<(), &'static str>(())
    };
    for r in info.memory_map.iter().filter(|r| r.kind == RegionKind::BootloaderReclaimable) {
        let start = r.base.max(boot::LOW_MEMORY_END).next_multiple_of(PAGE_SIZE);
        let end = r.end() & !(PAGE_SIZE - 1);
        let mut at = start;
        for &(s, e) in merged.iter().filter(|&&(s, e)| s < end && e > start) {
            give(at, s.max(at), true, &mut report)?;
            give(s.max(at), e.min(end), false, &mut report)?;
            at = at.max(e.min(end));
        }
        give(at, end, true, &mut report)?;
    }
    *TAKEN_BACK.lock() = taken;
    Ok(report)
}

/// The ranges `take_back_boot_memory` freed (physical `[start, end)`),
/// for `f`: usable memory in a kernel handover's map.
pub fn boot_memory_taken_back(mut f: impl FnMut(u64, u64)) {
    for &(s, e) in TAKEN_BACK.lock().iter() {
        f(s, e);
    }
}

/// Frees the whole pages of `[start, end)`, bootloader memory that
/// `take_back_boot_memory` kept (the kernel's file, kept for a sleep the
/// machine turns out not to offer), and lists them with what it freed (a
/// handover's map shows them usable); the pages freed, or Err when the
/// list has no room (nothing freed).
pub fn give_back_boot_memory(start: u64, end: u64) -> Result<u64, &'static str> {
    let (start, end) = (start.next_multiple_of(PAGE_SIZE), end & !(PAGE_SIZE - 1));
    if end <= start {
        return Ok(0);
    }
    TAKEN_BACK
        .lock()
        .try_push((start, end))
        .map_err(|_| "no memory for the list of what was freed")?;
    let mut n = 0;
    for f in start / PAGE_SIZE..end / PAGE_SIZE {
        n += u64::from(free_frame(Frame::from_number(f)).is_ok());
    }
    Ok(n)
}

/// A host platform's frames (`host_std`): gala-um's are the pages of a
/// memfd of `size` bytes, mapped whole at `hhdm_offset`; the browser's a
/// region of linear memory (frame 0 stays unused, like low memory on a
/// PC).
#[cfg(host_std)]
pub fn init_hosted(hhdm_offset: u64, size: u64, bitmap: &'static mut [u64]) {
    HHDM_OFFSET.store(hhdm_offset, Ordering::Relaxed);
    let usable =
        memmap::MemoryRegion { base: PAGE_SIZE, len: size - PAGE_SIZE, kind: RegionKind::Usable };
    set_frames(FrameAllocator::from_memory_map(bitmap, [usable], &[]));
}

/// Host unit tests (`arch::soft_space`): the frames are the test
/// process's own pages at `base..base + len`, which the test mapped there,
/// and the HHDM is the identity (offset 0, as the other host tests take
/// a heap page's address for its frame's).
#[cfg(test)]
pub fn init_identity_for_tests(base: u64, len: u64, bitmap: &'static mut [u64]) {
    HHDM_OFFSET.store(0, Ordering::Relaxed);
    let usable = memmap::MemoryRegion { base, len, kind: RegionKind::Usable };
    set_frames(FrameAllocator::from_memory_map(bitmap, [usable], &[]));
}

fn with_frames<R>(f: impl FnOnce(&mut FrameAllocator<'static>) -> R) -> Option<R> {
    let mut frames = FRAMES.lock();
    let alloc = frames.as_mut()?;
    let result = f(alloc);
    publish(alloc);
    Some(result)
}

/// Allocates one physical frame for `use_` (counted per use: `frame_uses`),
/// or `None` if memory is exhausted (or the allocator is not initialized
/// yet).
pub fn allocate_frame(use_: Use) -> Option<Frame> {
    if crate::failpoint::hit(crate::failpoint::Point::Frame) {
        return None;
    }
    with_frames(|a| a.allocate_for(use_)).flatten()
}

/// See [`FrameAllocator::allocate_contiguous`].
pub fn allocate_frames(count: u64, align: u64, use_: Use) -> Option<Frame> {
    if crate::failpoint::hit(crate::failpoint::Point::Frame) {
        return None;
    }
    with_frames(|a| a.allocate_contiguous_for(count, align, use_)).flatten()
}

/// Frames in use per `Use` (indexed by `Use as usize`): with the free
/// frames they add up to the managed ones.
pub fn frame_uses() -> [u64; USES] {
    with_frames(|a| a.uses()).unwrap_or([0; USES])
}

/// `frame_uses` if the allocator's lock is free (a state dump).
pub fn try_frame_uses() -> Option<[u64; USES]> {
    let guard = FRAMES.try_lock_untracked()?;
    guard.as_ref().map(|a| a.uses())
}

/// Frames in use per use, for log lines: `heap N, page tables N, ...`
/// (only uses with frames).
pub struct FrameUses(pub [u64; USES]);

impl core::fmt::Display for FrameUses {
    fn fmt(&self, out: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let mut first = true;
        for u in Use::ALL {
            let n = self.0[u as usize];
            if n == 0 {
                continue;
            }
            if !first {
                out.write_str(", ")?;
            }
            first = false;
            write!(out, "{} {n}", u.name())?;
        }
        if first {
            out.write_str("none counted")?;
        }
        Ok(())
    }
}

/// `framecheck` (kernel command line): user mappings of each frame are
/// counted (`note_user_map`), and freeing a frame some user space still
/// maps panics (a frame with two owners: one's writes show in the other).
pub static FRAME_CHECK: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Frames below 4 GiB whose user mappings `framecheck` counts.
const COUNTED_FRAMES: usize = 1 << 20;
static USER_MAPS: [core::sync::atomic::AtomicU8; COUNTED_FRAMES] =
    [const { core::sync::atomic::AtomicU8::new(0) }; COUNTED_FRAMES];

/// Counts a user mapping of `frame` made (`add`) or removed.
pub fn note_user_map(frame: Frame, add: bool) {
    if !FRAME_CHECK.load(Ordering::Relaxed) {
        return;
    }
    if let Some(count) = USER_MAPS.get(frame.number() as usize) {
        let _ = count.fetch_update(Ordering::AcqRel, Ordering::Acquire, |c| {
            Some(if add { c.saturating_add(1) } else { c.saturating_sub(1) })
        });
    }
}

/// An owner gives `frame` up: it is freed with its last owner (see
/// `share_frame`).
pub fn free_frame(frame: Frame) -> Result<(), FreeError> {
    let result = with_frames(|a| {
        // Only the last owner's free makes the frame free: then no user
        // space may map it any more.
        if FRAME_CHECK.load(Ordering::Relaxed)
            && !a.is_shared(frame)
            && let Some(count) = USER_MAPS.get(frame.number() as usize)
        {
            let n = count.load(Ordering::Acquire);
            if n != 0 {
                panic!("mm: frame {:#x} freed while user spaces map it {n} times", frame.start());
            }
        }
        a.free(frame)
    })
    .unwrap_or(Err(FreeError::OutOfRange));
    if result == Err(FreeError::NotAllocated) {
        // A frame freed twice: a bug (callers ignore the result), which
        // a reuse in between would turn into memory shared by two owners.
        if DOUBLE_FREES.fetch_add(1, core::sync::atomic::Ordering::Relaxed) == 0 {
            crate::error!("mm: frame {:#x} freed twice", frame.start());
        }
    }
    result
}

/// Gives the frame allocator its owner counts (`frame::FrameAllocator::
/// share`): one `u16` per frame number the bitmap spans (frames are
/// numbered by physical address: QEMU `virt`'s memory starts at 1 GiB,
/// and an x86-64 machine's continues above the PCI hole, so a table of
/// the managed frames' count would leave the frames above it unshareable),
/// from the heap, once it is up. Without them (no memory) nothing is
/// shared: a fork copies its pages, as the log line says.
pub fn init_sharing() {
    init_uses();
    let Some(frames) = with_frames(|a| a.span()) else { return };
    let Ok(count) = usize::try_from(frames) else { return };
    let mut table: alloc::vec::Vec<u16> = alloc::vec::Vec::new();
    if table.try_reserve_exact(count).is_err() {
        crate::warn!("mm: no memory for {count} frames' owner counts: forks copy their pages");
        return;
    }
    table.resize(count, 0);
    let table = table.leak();
    with_frames(|a| a.set_share_table(table));
    crate::info!(
        "mm: owner counts for {count} frames ({} KiB): copy-on-write sharing on",
        count * 2 / 1024
    );
}

/// Gives the frame allocator its table of frames' uses (one byte per frame
/// of the span, from the heap): from then on every frame in use is
/// counted by what it is for (`frame_uses`). Without memory for it the
/// counts stay empty, as the log line says.
fn init_uses() {
    let Some(span) = with_frames(|a| a.span()) else { return };
    let Ok(count) = usize::try_from(span) else { return };
    let mut table: alloc::vec::Vec<u8> = alloc::vec::Vec::new();
    if table.try_reserve_exact(count).is_err() {
        crate::warn!("mm: no memory for {count} frames' uses: frames are not counted by use");
        return;
    }
    table.resize(count, 0);
    let table = table.leak();
    with_frames(|a| a.set_use_table(table));
    crate::info!("mm: frames counted by use ({} KiB table)", count / 1024);
}

/// Adds an owner to `frame` (a fork's copy-on-write page); false if it
/// cannot have another (the caller copies it).
pub fn share_frame(frame: Frame) -> bool {
    with_frames(|a| a.share(frame).is_ok()).unwrap_or(false)
}

/// Whether `frame` has more than one owner: a page on it is mapped
/// read-only, and a write copies it (`UserSpace::make_writable`).
pub fn frame_shared(frame: Frame) -> bool {
    with_frames(|a| a.is_shared(frame)).unwrap_or(false)
}

/// Pages copied at a write because their frame was shared (copy-on-write
/// copies since boot).
pub static COW_COPIES: AtomicU64 = AtomicU64::new(0);

/// `(frames with more than one owner, copy-on-write copies)` (the stats
/// line).
pub fn sharing_stats() -> (u64, u64) {
    let shared = with_frames(|a| a.shared_frames()).unwrap_or(0);
    (shared, COW_COPIES.load(Ordering::Relaxed))
}

static DOUBLE_FREES: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// Frames freed while free (see `free_frame`).
pub fn double_frees() -> u64 {
    DOUBLE_FREES.load(core::sync::atomic::Ordering::Relaxed)
}

/// `(free, managed)` frames: the second is the machine's memory, not the
/// span the bitmap covers (ARCHITECTURE "Physical memory"). The commit
/// limit, both pool quotas and KUSER_SHARED_DATA's NumberOfPhysicalPages
/// are this figure. Two loads, no lock.
pub fn frame_stats() -> (u64, u64) {
    (FREE.load(Ordering::Relaxed), MANAGED.load(Ordering::Relaxed))
}

/// Frames the bitmap spans: one past the highest physical page, holes
/// included. Not a quantity of memory -- [`frame_stats`]'s total is that,
/// and on a machine whose memory has a hole this is the larger of the
/// two. What SYSTEM_BASIC_INFORMATION's HighestPhysicalPageNumber is
/// taken from.
pub fn frame_span() -> u64 {
    with_frames(|a| a.span()).unwrap_or(0)
}

/// What [`frame_self_check`] found.
#[derive(Clone, Copy, Debug)]
pub struct FrameCheck {
    /// Free frames before the round, while the 18 frames of it were held,
    /// and after they were given back (the first and the last equal).
    pub free_before: u64,
    pub free_held: u64,
    pub free_after: u64,
    /// The two single frames were not the same frame.
    pub distinct: bool,
    /// The run of 16 started on a 16-frame boundary.
    pub aligned: bool,
    /// The allocator had no memory for the round, which leaves the rest of
    /// the answer meaningless.
    pub refused: bool,
    /// Freeing a frame twice was refused.
    pub double_free_refused: bool,
}

/// Takes two single frames and a 16-frame run, gives them back and frees
/// one of them twice, with the allocator's lock held throughout: the free
/// count is the whole kernel's, so an allocation made on another CPU
/// inside the round would make the balance lie (as it would the heap's,
/// `heap::self_check`). None where the allocator is not up yet.
pub fn frame_self_check() -> Option<FrameCheck> {
    const RUN: u64 = 16;
    with_frames(|a| {
        let free_before = a.free_frames();
        let one = a.allocate_for(Use::Untagged);
        let two = a.allocate_for(Use::Untagged);
        let run = a.allocate_contiguous_for(RUN, RUN, Use::Untagged);
        let free_held = a.free_frames();
        for f in [one, two].into_iter().flatten() {
            let _ = a.free(f);
        }
        if let Some(r) = run {
            for i in 0..RUN {
                let _ = a.free(Frame::from_number(r.number() + i));
            }
        }
        FrameCheck {
            free_before,
            free_held,
            free_after: a.free_frames(),
            distinct: matches!((one, two), (Some(x), Some(y)) if x != y),
            aligned: run.is_some_and(|r| r.number().is_multiple_of(RUN)),
            refused: one.is_none() || two.is_none() || run.is_none(),
            // A frame that is free already: the allocator's own answer,
            // not the one `free_frame` gives (which also asks whether a
            // user space still maps it).
            double_free_refused: one.is_some_and(|f| a.free(f).is_err()),
        }
    })
}

/// The fewest free frames there have been (the low-water mark).
pub fn frame_low_water() -> u64 {
    with_frames(|a| a.low_free_frames()).unwrap_or(0)
}

/// `(free, managed, low-water)` if the allocator's lock is free (a state
/// dump from an NMI or a panic, which must not wait).
pub fn try_frame_stats() -> Option<(u64, u64, u64)> {
    let guard = FRAMES.try_lock_untracked()?;
    guard.as_ref().map(|a| (a.free_frames(), a.total_frames(), a.low_free_frames()))
}

/// The CPU holding the frame allocator's lock, for a dump that could not
/// take it.
pub fn frame_lock_owner() -> Option<u32> {
    FRAMES.owner_cpu()
}
