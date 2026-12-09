//! The browser's memory: "physical memory" is one block of the module's
//! linear memory (`MEMORY_SIZE`, from the heap at boot). Frames are its
//! pages, handed out by the kernel's own frame allocator; the HHDM is the
//! block itself (linear memory is one flat view). A user address space
//! is `arch::soft_space`'s map with nothing to mirror: no code of a
//! program runs on the machine, the user-mode interpreter (ROADMAP WA
//! milestone 2) reads and writes through the map.

use crate::arch::paging::PagingError;
use crate::arch::soft_space::{self, Mirror, SoftSpace};
use crate::mm::frame::Frame;
use crate::mm::paging::PageFlags;
use crate::mm::{self, PAGE_SIZE};

/// Bytes of "physical memory": frames for sections, KUSER_SHARED_DATA,
/// programs' pages and the NT layer's page-sized heap allocations (file
/// pages). Linear memory is committed as it grows, so this is real
/// memory: enough for the desktop and a few programs.
pub const MEMORY_SIZE: u64 = 64 << 20;

/// Takes the block from the heap and starts the frame allocator on it.
pub fn init() -> Result<(), &'static str> {
    let layout = core::alloc::Layout::from_size_align(MEMORY_SIZE as usize, PAGE_SIZE as usize)
        .map_err(|_| "the frames' layout")?;
    // SAFETY: a non-zero size; the block is the frames' for good. Taken
    // from the system allocator (not `Allocator`, which would serve its
    // pages from the frames that do not exist yet).
    let base = unsafe { std::alloc::System.alloc(layout) };
    if base.is_null() {
        return Err("no linear memory for the frames");
    }
    let words = crate::mm::frame::FrameAllocator::words_for(MEMORY_SIZE);
    let mut bitmap: alloc::vec::Vec<u64> = alloc::vec::Vec::new();
    bitmap.try_reserve_exact(words).map_err(|_| "no memory for the frame bitmap")?;
    bitmap.resize(words, 0);
    note_grown(base as usize + MEMORY_SIZE as usize);
    mm::init_hosted(base as u64, MEMORY_SIZE, bitmap.leak());
    mm::init_sharing();
    crate::info!(
        "web: {} MiB of frames at {:#x} in linear memory",
        MEMORY_SIZE >> 20,
        base as usize
    );
    Ok(())
}

use core::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::alloc::GlobalAlloc;

/// The shared memory's size as the heap last grew it: the most any
/// instance's `memory.size` showed right after an allocation, and at
/// least the end of every block the heap handed out. Every Worker must
/// see at least this much before it runs a thread (wasm/js/worker.mjs
/// joins the memory for that); a trap's lines compare it with what the
/// trapping Worker saw (`gala_memory_end`).
static GROWN_TO: AtomicUsize = AtomicUsize::new(0);

/// See `GROWN_TO`.
pub fn grown_to() -> usize {
    GROWN_TO.load(Relaxed)
}

/// An allocation's block ends at `end`: the memory has at least that and
/// what this instance's `memory.size` shows (the allocator may have just
/// grown it here, which this instance always sees at once).
fn note_grown(end: usize) {
    let seen = core::arch::wasm32::memory_size::<0>().saturating_mul(65536).max(end);
    if seen > GROWN_TO.load(Relaxed) {
        GROWN_TO.fetch_max(seen, Relaxed);
    }
}

/// The module's global allocator (wasm/src/lib.rs): page-sized,
/// page-aligned allocations (ramfs file pages, which sections map) are
/// frames, as the kernel heap's page allocations are frames in the HHDM;
/// everything else is the standard library's allocator over linear
/// memory.
pub struct Allocator;

fn in_frames(addr: u64) -> bool {
    let base = mm::hhdm_offset();
    base != 0 && (base..base + MEMORY_SIZE).contains(&addr)
}

// SAFETY: frames are exclusively owned page-sized, page-aligned memory
// while allocated; the rest is the system allocator's contract.
unsafe impl GlobalAlloc for Allocator {
    unsafe fn alloc(&self, layout: core::alloc::Layout) -> *mut u8 {
        if layout.size() == PAGE_SIZE as usize
            && layout.align() == PAGE_SIZE as usize
            && let Some(frame) = mm::allocate_frame(mm::Use::Heap)
        {
            return (mm::hhdm_offset() + frame.start()) as usize as *mut u8;
        }
        // SAFETY: forwarded.
        let p = unsafe { std::alloc::System.alloc(layout) };
        if !p.is_null() {
            note_grown(p as usize + layout.size());
        }
        p
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: core::alloc::Layout) {
        if in_frames(ptr as u64) {
            let _ = mm::free_frame(Frame::containing(ptr as u64 - mm::hhdm_offset()));
        } else {
            // SAFETY: forwarded; it came from the system allocator.
            unsafe { std::alloc::System.dealloc(ptr, layout) }
        }
    }
}

/// The frame of a heap page from `Allocator`'s frame path.
pub fn frame_of_heap_page(addr: usize) -> Option<Frame> {
    in_frames(addr as u64).then(|| Frame::containing(addr as u64 - mm::hhdm_offset()))
}

/// Nothing shows a space's pages but the map itself.
pub struct Unmirrored;

impl Mirror for Unmirrored {
    type Bookkeeping = ();
    fn bookkeeping() {}
    fn place(_: u64, _: Frame, _: PageFlags, _: bool) -> Result<(), PagingError> {
        Ok(())
    }
    fn protect(_: u64, _: PageFlags) -> Result<(), PagingError> {
        Ok(())
    }
    fn remove(_: u64) {}
    fn release(_: u64) {}
}

/// A program's address space.
pub type UserSpace = SoftSpace<Unmirrored>;
/// A user address space shared by the threads of a process.
pub type SharedUserSpace = crate::mm::heap::KArc<SpaceLock>;
pub type SpaceLock = soft_space::SpaceLock<Unmirrored>;
pub use crate::arch::soft_space::SharedPage;
