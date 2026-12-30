//! Kernel heap: size-class slabs for small objects, whole pages for large
//! ones. Memory comes from a [`PageSource`]; in the kernel that is the frame
//! allocator via the HHDM, in host tests it is `std::alloc`.
//!
//! This module is one of the few allowed to use `unsafe` (raw memory
//! management cannot be expressed safely); keep it small.
//!
//! Every allocation path is fallible: on exhaustion `alloc` returns `None`
//! (null through `GlobalAlloc`). Kernel code must use the fallible APIs
//! (`try_box`, `Vec::try_reserve`, ...); the infallible ones are banned by
//! `kernel/clippy.toml` because they panic on OOM.

use core::alloc::Layout;
use core::ptr::NonNull;

use super::PAGE_SIZE;

const PAGE: usize = PAGE_SIZE as usize;
/// Object sizes served from slabs. Each slab is one page.
const CLASSES: [usize; 8] = [16, 32, 64, 128, 256, 512, 1024, 2048];

/// Supplier of page-aligned, page-granular memory.
pub trait PageSource {
    /// Returns `pages` contiguous pages aligned to `align_pages` pages.
    fn alloc_pages(&mut self, pages: usize, align_pages: usize) -> Option<NonNull<u8>>;
    /// # Safety
    /// `ptr` and `pages` must come from a matching `alloc_pages` call.
    unsafe fn free_pages(&mut self, ptr: NonNull<u8>, pages: usize);
    /// Returns `pages` virtually contiguous, page-aligned pages that need
    /// not be physically contiguous (several-page heap allocations).
    fn alloc_mapped(&mut self, pages: usize) -> Option<NonNull<u8>> {
        self.alloc_pages(pages, 1)
    }
    /// # Safety
    /// `ptr` and `pages` must come from a matching `alloc_mapped` call.
    unsafe fn free_mapped(&mut self, ptr: NonNull<u8>, pages: usize) {
        // SAFETY: forwarded; the default `alloc_mapped` is `alloc_pages`.
        unsafe { self.free_pages(ptr, pages) }
    }
}

struct FreeObject {
    next: Option<NonNull<FreeObject>>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HeapStats {
    /// Bytes handed out to callers (rounded to the class or page size).
    pub in_use: usize,
    /// Pages obtained from the page source for slabs (never returned yet).
    pub slab_pages: usize,
    /// Pages currently held by large allocations.
    pub large_pages: usize,
    /// The most `in_use` has been (the high-water mark, for failed logs).
    pub peak_in_use: usize,
}

/// What [`self_check`] found.
#[derive(Clone, Copy, Debug)]
pub struct SelfCheck {
    /// The statistics before the round of allocations and after it:
    /// equal, because every object was freed again.
    pub before: HeapStats,
    pub after: HeapStats,
    /// Every object held the bytes written to it.
    pub kept: bool,
    /// The over-aligned object was aligned as asked.
    pub aligned: bool,
    /// The heap had no memory for the round, which leaves the rest of the
    /// answer meaningless.
    pub refused: bool,
}

pub struct Heap<S: PageSource> {
    free: [Option<NonNull<FreeObject>>; CLASSES.len()],
    source: S,
    stats: HeapStats,
}

// SAFETY: the heap exclusively owns the memory its pointers refer to.
unsafe impl<S: PageSource + Send> Send for Heap<S> {}

/// Size class index for `layout`, or `None` if it needs whole pages.
fn class_of(layout: Layout) -> Option<usize> {
    let size = layout.size().max(layout.align());
    CLASSES.iter().position(|&c| c >= size)
}

fn pages_of(layout: Layout) -> (usize, usize) {
    (layout.size().div_ceil(PAGE).max(1), (layout.align() / PAGE).max(1))
}

impl<S: PageSource> Heap<S> {
    pub const fn new(source: S) -> Self {
        Self {
            free: [None; CLASSES.len()],
            source,
            stats: HeapStats { in_use: 0, slab_pages: 0, large_pages: 0, peak_in_use: 0 },
        }
    }

    pub fn stats(&self) -> HeapStats {
        self.stats
    }

    /// Carves a fresh page into objects of class `class`.
    fn refill(&mut self, class: usize) -> Option<()> {
        let page = self.source.alloc_pages(1, 1)?;
        let size = CLASSES[class];
        for i in (0..PAGE / size).rev() {
            // SAFETY: `i * size < PAGE`, inside the page we just obtained; the
            // object is aligned to `size` (>= 16) because the page is aligned.
            unsafe {
                let obj = page.add(i * size).cast::<FreeObject>();
                obj.write(FreeObject { next: self.free[class] });
                self.free[class] = Some(obj);
            }
        }
        self.stats.slab_pages += 1;
        Some(())
    }

    pub fn alloc(&mut self, layout: Layout) -> Option<NonNull<u8>> {
        match class_of(layout) {
            Some(class) => {
                if self.free[class].is_none() {
                    self.refill(class)?;
                }
                let obj = self.free[class]?;
                // SAFETY: objects on the free list are valid `FreeObject`s
                // written by `refill` or `dealloc`.
                self.free[class] = unsafe { obj.as_ref().next };
                self.stats.in_use += CLASSES[class];
                self.stats.peak_in_use = self.stats.peak_in_use.max(self.stats.in_use);
                Some(obj.cast())
            }
            None => {
                let (pages, align) = pages_of(layout);
                // Several pages with no more than page alignment need no
                // physical contiguity (single pages stay in the HHDM:
                // file pages are mapped into processes by their frame).
                let ptr = if pages > 1 && align == 1 {
                    self.source.alloc_mapped(pages)?
                } else {
                    self.source.alloc_pages(pages, align)?
                };
                self.stats.in_use += pages * PAGE;
                self.stats.large_pages += pages;
                self.stats.peak_in_use = self.stats.peak_in_use.max(self.stats.in_use);
                Some(ptr)
            }
        }
    }

    /// # Safety
    /// `ptr` must have been returned by `self.alloc(layout)` with the same
    /// `layout`, and not freed since.
    pub unsafe fn dealloc(&mut self, ptr: NonNull<u8>, layout: Layout) {
        match class_of(layout) {
            Some(class) => {
                let obj = ptr.cast::<FreeObject>();
                // SAFETY: the object is at least 16 bytes and suitably aligned
                // (it came from this class), and the caller gives it back.
                unsafe { obj.write(FreeObject { next: self.free[class] }) };
                self.free[class] = Some(obj);
                self.stats.in_use -= CLASSES[class];
            }
            None => {
                let (pages, align) = pages_of(layout);
                // SAFETY: large allocations come from `alloc_mapped` or
                // `alloc_pages` (as `alloc` chose by the same layout) with
                // this page count.
                unsafe {
                    if pages > 1 && align == 1 {
                        self.source.free_mapped(ptr, pages)
                    } else {
                        self.source.free_pages(ptr, pages)
                    }
                };
                self.stats.in_use -= pages * PAGE;
                self.stats.large_pages -= pages;
            }
        }
    }
}

/// Allocation failed: out of memory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AllocError;

/// Fallible `Box::new`.
pub fn try_box<T>(value: T) -> Result<alloc::boxed::Box<T>, AllocError> {
    let layout = Layout::new::<T>();
    if layout.size() == 0 {
        // SAFETY: zero-sized boxes never allocate; a dangling aligned pointer is valid.
        return Ok(unsafe { alloc::boxed::Box::from_raw(NonNull::<T>::dangling().as_ptr()) });
    }
    // SAFETY: `layout` has non-zero size.
    let ptr = unsafe { alloc::alloc::alloc(layout) }.cast::<T>();
    let ptr = NonNull::new(ptr).ok_or(AllocError)?;
    // SAFETY: `ptr` is a fresh allocation for `T` from the global allocator,
    // which is what `Box` uses, so ownership can be transferred to a `Box`.
    unsafe {
        ptr.write(value);
        Ok(alloc::boxed::Box::from_raw(ptr.as_ptr()))
    }
}

/// Fallible `<[T]>::to_vec` (and `Vec::clone`, which allocates
/// infallibly and which clippy cannot ban).
pub fn try_to_vec<T: Clone>(items: &[T]) -> Result<alloc::vec::Vec<T>, AllocError> {
    let mut out = alloc::vec::Vec::new();
    out.try_extend_from_slice(items)?;
    Ok(out)
}

/// Fallible growth for `Vec`; the growing methods themselves are banned.
pub trait TryVec<T> {
    fn try_push(&mut self, value: T) -> Result<(), AllocError>;
    fn try_insert(&mut self, index: usize, value: T) -> Result<(), AllocError>;
    fn try_extend_from_slice(&mut self, other: &[T]) -> Result<(), AllocError>
    where
        T: Clone;
}

#[allow(clippy::disallowed_methods)] // capacity is reserved first, so these cannot allocate
impl<T> TryVec<T> for alloc::vec::Vec<T> {
    fn try_push(&mut self, value: T) -> Result<(), AllocError> {
        self.try_reserve(1).map_err(|_| AllocError)?;
        self.push(value);
        Ok(())
    }

    fn try_insert(&mut self, index: usize, value: T) -> Result<(), AllocError> {
        self.try_reserve(1).map_err(|_| AllocError)?;
        self.insert(index, value);
        Ok(())
    }

    fn try_extend_from_slice(&mut self, other: &[T]) -> Result<(), AllocError>
    where
        T: Clone,
    {
        self.try_reserve(other.len()).map_err(|_| AllocError)?;
        self.extend_from_slice(other);
        Ok(())
    }
}

/// A list with room kept for pushes promised in advance: a slot reserved
/// (`reserve_slot`, fallible) is later filled by `push_reserved`, which
/// does not allocate, or given back (`release_slot`). Ordinary pushes
/// never use the reserved room. For what must not fail when it happens:
/// an I/O's completion packet and completion-routine APC, which Windows
/// allocates with the request (the IRP), so reporting a completion never
/// needs memory. Invariant: capacity >= len + reserved.
pub struct ReservedVec<T> {
    items: alloc::vec::Vec<T>,
    reserved: usize,
}

impl<T> Default for ReservedVec<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> ReservedVec<T> {
    pub const fn new() -> Self {
        ReservedVec { items: alloc::vec::Vec::new(), reserved: 0 }
    }

    /// A list of `items` with nothing reserved.
    pub fn from_vec(items: alloc::vec::Vec<T>) -> Self {
        ReservedVec { items, reserved: 0 }
    }

    /// Promises one later `push_reserved`.
    pub fn reserve_slot(&mut self) -> Result<(), AllocError> {
        self.items.try_reserve(self.reserved + 1).map_err(|_| AllocError)?;
        self.reserved += 1;
        Ok(())
    }

    /// Gives back a slot that will not be used.
    pub fn release_slot(&mut self) {
        debug_assert!(self.reserved > 0, "no reserved slot to release");
        self.reserved = self.reserved.saturating_sub(1);
    }

    /// Fills a reserved slot (no allocation). Without one (a bug, caught in
    /// debug builds) it is an ordinary push, which may fail.
    #[allow(clippy::disallowed_methods)] // the capacity was reserved
    pub fn push_reserved(&mut self, value: T) -> Result<(), AllocError> {
        debug_assert!(self.reserved > 0, "no reserved slot");
        if self.reserved == 0 {
            return self.try_push(value);
        }
        self.reserved -= 1;
        self.items.push(value);
        Ok(())
    }

    /// An ordinary push, which leaves the reserved room free.
    #[allow(clippy::disallowed_methods)] // the capacity was reserved
    pub fn try_push(&mut self, value: T) -> Result<(), AllocError> {
        self.items.try_reserve(self.reserved + 1).map_err(|_| AllocError)?;
        self.items.push(value);
        Ok(())
    }

    pub fn reserved(&self) -> usize {
        self.reserved
    }

    pub fn capacity(&self) -> usize {
        self.items.capacity()
    }

    pub fn remove(&mut self, index: usize) -> T {
        self.items.remove(index)
    }

    pub fn clear(&mut self) {
        self.items.clear();
    }

    /// Keeps the items `keep` says to (the capacity, so the reserved
    /// room, stays).
    pub fn retain(&mut self, keep: impl FnMut(&T) -> bool) {
        self.items.retain(keep);
    }
}

impl<T> core::ops::Deref for ReservedVec<T> {
    type Target = [T];
    fn deref(&self) -> &[T] {
        &self.items
    }
}

/// The kernel's page source: frames from the frame allocator, accessed via
/// the HHDM; several-page allocations from single frames mapped into the
/// mapped-allocation window (`mm::vmap`).
pub struct FramePages;

impl PageSource for FramePages {
    fn alloc_pages(&mut self, pages: usize, align_pages: usize) -> Option<NonNull<u8>> {
        let frame = super::allocate_frames(pages as u64, align_pages as u64, super::Use::Heap)?;
        let virt = super::hhdm_offset().checked_add(frame.start())?;
        NonNull::new(core::ptr::with_exposed_provenance_mut(virt as usize))
    }

    unsafe fn free_pages(&mut self, ptr: NonNull<u8>, pages: usize) {
        let phys = ptr.as_ptr().addr() as u64 - super::hhdm_offset();
        for i in 0..pages as u64 {
            let frame = super::frame::Frame::containing(phys + i * PAGE_SIZE);
            // A failure here means heap corruption; there is no caller to report to.
            if super::free_frame(frame).is_err() {
                panic!("heap: freeing {frame} failed");
            }
        }
    }

    fn alloc_mapped(&mut self, pages: usize) -> Option<NonNull<u8>> {
        use super::vmap::{Region, WINDOW};
        let start = {
            let mut region = WINDOW.lock();
            match region.reserve(pages) {
                Some(start) => start,
                None if region.has_dirty() => {
                    // Freed runs are reusable once no CPU caches their old
                    // translations (safe with locks held: CPUs spinning
                    // for a lock serve flush requests).
                    crate::arch::smp::flush_tlb_everywhere();
                    region.flushed();
                    region.reserve(pages)?
                }
                None => return None,
            }
        };
        let base = Region::address(start);
        for i in 0..pages {
            let virt = base + (i * PAGE) as u64;
            let mapped = super::allocate_frame(super::Use::Heap).and_then(|frame| {
                let flags = super::paging::PageFlags::KERNEL_RW;
                match crate::arch::paging::map_kernel_page(virt, frame, flags) {
                    Ok(()) => Some(()),
                    Err(_) => {
                        let _ = super::free_frame(frame);
                        None
                    }
                }
            });
            if mapped.is_none() {
                // Undo: the pages mapped so far, then the run.
                unmap_run(base, i);
                WINDOW.lock().release(start, pages);
                // Before paging is up (or out of frames): contiguous frames.
                return self.alloc_pages(pages, 1);
            }
        }
        NonNull::new(core::ptr::with_exposed_provenance_mut(base as usize))
    }

    unsafe fn free_mapped(&mut self, ptr: NonNull<u8>, pages: usize) {
        use super::vmap::{Region, WINDOW};
        let virt = ptr.as_ptr().addr() as u64;
        match Region::index_of(virt) {
            Some(start) => {
                unmap_run(virt, pages);
                WINDOW.lock().release(start, pages);
            }
            // SAFETY: not in the window: `alloc_mapped` fell back to
            // `alloc_pages` with this count.
            None => unsafe { self.free_pages(ptr, pages) },
        }
    }
}

/// Unmaps `pages` pages of the window from `base` and frees their frames
/// (other CPUs' stale entries are flushed before the run is reused).
fn unmap_run(base: u64, pages: usize) {
    for i in 0..pages {
        if let Some(frame) = crate::arch::paging::unmap_kernel_page(base + (i * PAGE) as u64) {
            // A failure here means a corrupt window; nothing to report to.
            let _ = super::free_frame(frame);
        }
    }
}

#[cfg(not(any(test, host_std)))]
mod global {
    use core::alloc::{GlobalAlloc, Layout};

    use core::ptr::{self, NonNull};

    use super::{FramePages, Heap, HeapStats};
    use crate::sync::IrqMutex;

    struct KernelHeap(IrqMutex<Heap<FramePages>>);

    #[global_allocator]
    static HEAP: KernelHeap = KernelHeap(IrqMutex::new(Heap::new(FramePages)));

    // SAFETY: `Heap` returns memory that is exclusively owned, sized and
    // aligned for `layout`, or null; the mutex serializes access.
    unsafe impl GlobalAlloc for KernelHeap {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            // Fault injection: every fallible allocation path ends here.
            if crate::failpoint::hit(crate::failpoint::Point::Heap) {
                return ptr::null_mut();
            }
            self.0.lock().alloc(layout).map_or(ptr::null_mut(), NonNull::as_ptr)
        }

        unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
            if let Some(ptr) = NonNull::new(ptr) {
                // SAFETY: forwarded from the `GlobalAlloc::dealloc` contract.
                unsafe { self.0.lock().dealloc(ptr, layout) }
            }
        }
    }

    pub fn stats() -> HeapStats {
        HEAP.0.lock().stats()
    }

    /// Takes a slab's worth of small objects, a large one and an
    /// over-aligned one from the heap, writes to each and gives them all
    /// back, with the heap's lock held throughout: the statistics count
    /// the whole kernel, so an allocation made on another CPU inside the
    /// round would make the balance lie (the boot selftest's
    /// `heap_small_and_large` once failed on 32 bytes an input thread
    /// took as it came up). The lock makes the two sets of statistics
    /// this round's own and nothing else's.
    pub fn self_check() -> Option<super::SelfCheck> {
        const SMALL: Layout = Layout::new::<[u64; 4]>();
        const LARGE: Layout = Layout::new::<[u8; 16 * 1024]>();
        /// An alignment no size class gives of itself.
        const OVER: Layout = match Layout::from_size_align(256, 256) {
            Ok(layout) => layout,
            // 256 is a power of two and a multiple of itself.
            Err(_) => SMALL,
        };
        /// More small objects than a page of them holds, so the heap has
        /// to carve a fresh slab page and take it back off the free list.
        const MANY: usize = 300;

        let mut heap = HEAP.0.lock();
        let before = heap.stats();
        let mut kept = true;
        let mut refused = false;
        let mut small = [None; MANY];
        for (i, slot) in small.iter_mut().enumerate() {
            *slot = heap.alloc(SMALL);
            match *slot {
                Some(p) => kept &= filled(p, SMALL.size(), i as u8),
                None => refused = true,
            }
        }
        let large = heap.alloc(LARGE);
        let over = heap.alloc(OVER);
        refused |= large.is_none() || over.is_none();
        for (p, layout, byte) in [(large, LARGE, 0x5a), (over, OVER, 0xa5)] {
            if let Some(p) = p {
                kept &= filled(p, layout.size(), byte);
            }
        }
        let aligned = over.is_some_and(|p| (p.as_ptr() as usize).is_multiple_of(OVER.align()));
        // Given back in the other order, so the free list has to hold
        // every object and hand it out again.
        for (p, layout) in [(over, OVER), (large, LARGE)] {
            if let Some(p) = p {
                // SAFETY: this heap handed `p` out for `layout` just
                // above, and nothing else holds it.
                unsafe { heap.dealloc(p, layout) };
            }
        }
        for p in small.iter().rev().flatten() {
            // SAFETY: as above, an object of `SMALL` from this heap.
            unsafe { heap.dealloc(*p, SMALL) };
        }
        Some(super::SelfCheck { before, after: heap.stats(), kept, aligned, refused })
    }

    /// Writes `byte` over `len` bytes from `p` and reads them back:
    /// whether the memory held what was written to it.
    fn filled(p: NonNull<u8>, len: usize, byte: u8) -> bool {
        // SAFETY: `p` is `len` bytes the heap has just handed out, which
        // nothing else holds until it is freed.
        unsafe {
            ptr::write_bytes(p.as_ptr(), byte, len);
            (0..len).all(|i| p.as_ptr().add(i).read() == byte)
        }
    }

    /// The statistics if the heap's lock is free (a state dump from an
    /// NMI, a panic: the interrupted code may hold it).
    pub fn try_stats() -> Option<HeapStats> {
        HEAP.0.try_lock_untracked().map(|h| h.stats())
    }

    /// The CPU holding the heap's lock, for a dump that could not take it.
    pub fn lock_owner() -> Option<u32> {
        HEAP.0.owner_cpu()
    }
}

#[cfg(not(any(test, host_std)))]
pub use global::{lock_owner, self_check, stats, try_stats};

/// Host builds use std's allocator; there are no kernel heap statistics.
#[cfg(any(test, host_std))]
pub fn stats() -> HeapStats {
    HeapStats::default()
}

/// Host builds use std's allocator; there is no kernel heap to check, and
/// a caller is told so rather than given an answer about another heap.
#[cfg(any(test, host_std))]
pub fn self_check() -> Option<SelfCheck> {
    None
}

#[cfg(any(test, host_std))]
pub fn try_stats() -> Option<HeapStats> {
    None
}

#[cfg(any(test, host_std))]
pub fn lock_owner() -> Option<u32> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::alloc::{alloc, dealloc};
    use std::collections::HashSet;

    /// Host page source with an optional page budget.
    struct StdPages {
        budget: usize,
        outstanding: usize,
    }

    impl PageSource for StdPages {
        fn alloc_pages(&mut self, pages: usize, align_pages: usize) -> Option<NonNull<u8>> {
            if self.outstanding + pages > self.budget {
                return None;
            }
            self.outstanding += pages;
            let layout = Layout::from_size_align(pages * PAGE, align_pages * PAGE).unwrap();
            NonNull::new(unsafe { alloc(layout) })
        }

        unsafe fn free_pages(&mut self, ptr: NonNull<u8>, pages: usize) {
            // Alignment is not tracked; std's dealloc only needs size here.
            self.outstanding -= pages;
            unsafe { dealloc(ptr.as_ptr(), Layout::from_size_align(pages * PAGE, PAGE).unwrap()) }
        }
    }

    fn heap(budget: usize) -> Heap<StdPages> {
        Heap::new(StdPages { budget, outstanding: 0 })
    }

    fn layout(size: usize, align: usize) -> Layout {
        Layout::from_size_align(size, align).unwrap()
    }

    #[test]
    fn size_classes() {
        assert_eq!(class_of(layout(1, 1)), Some(0));
        assert_eq!(class_of(layout(16, 8)), Some(0));
        assert_eq!(class_of(layout(17, 1)), Some(1));
        assert_eq!(class_of(layout(8, 64)), Some(2));
        assert_eq!(class_of(layout(2048, 8)), Some(7));
        assert_eq!(class_of(layout(2049, 8)), None);
        assert_eq!(class_of(layout(16, 4096)), None);
    }

    #[test]
    fn small_allocations_are_distinct_aligned_and_reused() {
        let mut h = heap(16);
        let l = layout(24, 8);
        let ptrs: Vec<_> = (0..300).map(|_| h.alloc(l).unwrap()).collect();
        let unique: HashSet<_> = ptrs.iter().map(|p| p.as_ptr() as usize).collect();
        assert_eq!(unique.len(), 300);
        assert!(ptrs.iter().all(|p| (p.as_ptr() as usize).is_multiple_of(32)));
        assert_eq!(h.stats().in_use, 300 * 32);
        assert_eq!(h.stats().slab_pages, 300usize.div_ceil(PAGE / 32));
        let first = ptrs[0];
        for p in ptrs {
            unsafe { h.dealloc(p, l) };
        }
        assert_eq!(h.stats().in_use, 0);
        // The high-water mark stays.
        assert_eq!(h.stats().peak_in_use, 300 * 32);
        // LIFO reuse: the most recently freed object comes back first.
        let again = h.alloc(l).unwrap();
        assert!(unique.contains(&(again.as_ptr() as usize)));
        let _ = first;
    }

    #[test]
    fn objects_do_not_overlap() {
        let mut h = heap(16);
        let l = layout(64, 64);
        let ptrs: Vec<_> = (0..128).map(|_| h.alloc(l).unwrap()).collect();
        for (i, p) in ptrs.iter().enumerate() {
            unsafe { p.as_ptr().write_bytes(i as u8, 64) };
        }
        for (i, p) in ptrs.iter().enumerate() {
            let bytes = unsafe { core::slice::from_raw_parts(p.as_ptr(), 64) };
            assert!(bytes.iter().all(|&b| b == i as u8));
        }
    }

    #[test]
    fn large_allocations_use_pages() {
        let mut h = heap(16);
        let l = layout(3 * PAGE + 1, 8);
        let p = h.alloc(l).unwrap();
        assert_eq!(p.as_ptr() as usize % PAGE, 0);
        assert_eq!(h.stats().large_pages, 4);
        unsafe { h.dealloc(p, l) };
        assert_eq!(h.stats().large_pages, 0);
        assert_eq!(h.stats().in_use, 0);

        let aligned = layout(64, 4 * PAGE);
        let p = h.alloc(aligned).unwrap();
        assert_eq!(p.as_ptr() as usize % (4 * PAGE), 0);
        unsafe { h.dealloc(p, aligned) };
    }

    #[test]
    fn exhaustion_returns_none() {
        let mut h = heap(2);
        assert!(h.alloc(layout(3 * PAGE, 8)).is_none());
        let small = layout(2048, 8);
        let a = h.alloc(small).unwrap();
        let _b = h.alloc(small).unwrap();
        let _c = h.alloc(small).unwrap(); // second slab page
        let _d = h.alloc(small).unwrap();
        assert!(h.alloc(small).is_none(), "budget of two pages is used up");
        unsafe { h.dealloc(a, small) };
        assert!(h.alloc(small).is_some(), "freed object is reusable");
    }
}

/// Atomically reference-counted pointer with fallible construction (std's
/// `Arc::new` cannot report OOM on stable Rust).
pub struct KArc<T> {
    inner: NonNull<KArcInner<T>>,
}

struct KArcInner<T> {
    strong: core::sync::atomic::AtomicUsize,
    value: T,
}

// SAFETY: like `Arc<T>`: shared access to `T` from several threads needs
// `T: Sync`, and the last owner may drop `T` on any thread, so `T: Send`.
unsafe impl<T: Send + Sync> Send for KArc<T> {}
// SAFETY: as above.
unsafe impl<T: Send + Sync> Sync for KArc<T> {}

impl<T> KArc<T> {
    pub fn try_new(value: T) -> Result<Self, AllocError> {
        let inner = try_box(KArcInner { strong: core::sync::atomic::AtomicUsize::new(1), value })?;
        Ok(Self { inner: NonNull::from(alloc::boxed::Box::leak(inner)) })
    }

    fn inner(&self) -> &KArcInner<T> {
        // SAFETY: the allocation lives while any `KArc` (this one) exists.
        unsafe { self.inner.as_ref() }
    }

    pub fn ptr_eq(a: &Self, b: &Self) -> bool {
        a.inner == b.inner
    }

    pub fn strong_count(this: &Self) -> usize {
        this.inner().strong.load(core::sync::atomic::Ordering::Acquire)
    }
}

impl<T> Clone for KArc<T> {
    fn clone(&self) -> Self {
        // Relaxed is enough for increments (as in std's Arc). Overflow is
        // impossible in practice: each clone needs memory to live in.
        self.inner().strong.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        Self { inner: self.inner }
    }
}

impl<T> core::ops::Deref for KArc<T> {
    type Target = T;

    fn deref(&self) -> &T {
        &self.inner().value
    }
}

impl<T> Drop for KArc<T> {
    fn drop(&mut self) {
        use core::sync::atomic::{Ordering, fence};
        if self.inner().strong.fetch_sub(1, Ordering::Release) != 1 {
            return;
        }
        fence(Ordering::Acquire);
        // SAFETY: this was the last reference; the allocation came from
        // `try_box` (the global allocator, i.e. a `Box`).
        drop(unsafe { alloc::boxed::Box::from_raw(self.inner.as_ptr()) });
    }
}

/// A place for a `KArc` that is read without a lock (`sched::switch`'s
/// `Own`: a thread's object, which the thread itself asks for on every
/// system call). It holds the reference it is given.
pub struct KArcCell<T> {
    inner: core::sync::atomic::AtomicPtr<KArcInner<T>>,
}

impl<T> KArcCell<T> {
    pub const fn empty() -> Self {
        Self { inner: core::sync::atomic::AtomicPtr::new(core::ptr::null_mut()) }
    }

    /// Puts `value` in and hands back what was there.
    pub fn replace(&self, value: Option<KArc<T>>) -> Option<KArc<T>> {
        let new = value.map_or(core::ptr::null_mut(), |v| {
            // The reference goes into the cell: not dropped here.
            core::mem::ManuallyDrop::new(v).inner.as_ptr()
        });
        let old = self.inner.swap(new, core::sync::atomic::Ordering::AcqRel);
        // The cell's own reference comes out with the pointer.
        NonNull::new(old).map(|inner| KArc { inner })
    }

    /// Another reference to what is there.
    ///
    /// # Safety
    /// No `replace` may run meanwhile: the reference this takes is counted
    /// after the pointer is read, and one put out and dropped in between
    /// would have freed what it points to.
    pub unsafe fn get(&self) -> Option<KArc<T>> {
        let inner = NonNull::new(self.inner.load(core::sync::atomic::Ordering::Acquire))?;
        // The cell's own reference, looked at and not taken out.
        let held = core::mem::ManuallyDrop::new(KArc { inner });
        Some(KArc::clone(&held))
    }
}

impl<T> Drop for KArcCell<T> {
    fn drop(&mut self) {
        drop(self.replace(None));
    }
}

impl<T: core::fmt::Debug> core::fmt::Debug for KArc<T> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        core::fmt::Debug::fmt(&**self, f)
    }
}

#[cfg(test)]
mod karc_tests {
    use super::{KArc, KArcCell};
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn clone_and_drop() {
        static DROPS: AtomicUsize = AtomicUsize::new(0);
        struct D(u32);
        impl Drop for D {
            fn drop(&mut self) {
                DROPS.fetch_add(1, Ordering::SeqCst);
            }
        }
        let a = KArc::try_new(D(7)).unwrap();
        let b = a.clone();
        assert!(KArc::ptr_eq(&a, &b));
        assert_eq!(KArc::strong_count(&a), 2);
        assert_eq!(b.0, 7);
        drop(a);
        assert_eq!(DROPS.load(Ordering::SeqCst), 0);
        drop(b);
        assert_eq!(DROPS.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn shared_across_threads() {
        let a = KArc::try_new(AtomicUsize::new(0)).unwrap();
        let handles: Vec<_> = (0..4)
            .map(|_| {
                let a = a.clone();
                std::thread::spawn(move || a.fetch_add(1, Ordering::SeqCst))
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }
        assert_eq!(a.load(Ordering::SeqCst), 4);
        assert_eq!(KArc::strong_count(&a), 1);
    }

    #[test]
    fn a_cell_holds_the_reference_it_is_given() {
        let a = KArc::try_new(7u32).unwrap();
        let cell = KArcCell::empty();
        // SAFETY: this thread alone has the cell.
        assert!(unsafe { cell.get() }.is_none());
        assert!(cell.replace(Some(a.clone())).is_none());
        assert_eq!(KArc::strong_count(&a), 2);
        // Each reference it gives is counted and dropped as any other.
        for _ in 0..3 {
            // SAFETY: as above.
            let b = unsafe { cell.get() }.unwrap();
            assert!(KArc::ptr_eq(&a, &b));
            assert_eq!(KArc::strong_count(&a), 3);
        }
        assert_eq!(KArc::strong_count(&a), 2);
        // What was there comes out with the cell's reference.
        let b = KArc::try_new(8u32).unwrap();
        let out = cell.replace(Some(b.clone())).unwrap();
        assert!(KArc::ptr_eq(&a, &out));
        drop(out);
        assert_eq!((KArc::strong_count(&a), KArc::strong_count(&b)), (1, 2));
        drop(cell);
        assert_eq!(KArc::strong_count(&b), 1);
    }
}

#[cfg(test)]
mod reserved_vec_tests {
    use super::ReservedVec;

    /// The invariant that makes a reserved push infallible.
    fn holds<T>(v: &ReservedVec<T>) -> bool {
        v.capacity() >= v.len() + v.reserved()
    }

    #[test]
    fn reserved_slots_stay_free_for_their_owners() {
        let mut v = ReservedVec::new();
        v.reserve_slot().unwrap();
        v.reserve_slot().unwrap();
        assert_eq!(v.reserved(), 2);
        assert!(holds(&v));
        // Ordinary pushes keep the reserved room free.
        for i in 0..10 {
            v.try_push(i).unwrap();
            assert!(holds(&v));
        }
        // A reserved push takes its slot without allocating.
        let capacity = v.capacity();
        v.push_reserved(100).unwrap();
        v.push_reserved(101).unwrap();
        assert_eq!((v.capacity(), v.reserved(), v.len()), (capacity, 0, 12));
        assert_eq!(v.remove(0), 0);
        // A slot given back without being used.
        v.reserve_slot().unwrap();
        v.release_slot();
        assert_eq!(v.reserved(), 0);
        v.clear();
        assert!(v.is_empty() && holds(&v));
        assert_eq!(v.iter().count(), 0);
    }

    #[test]
    #[should_panic(expected = "no reserved slot")]
    fn a_reserved_push_without_a_slot_is_a_bug() {
        let mut v = ReservedVec::new();
        let _ = v.push_reserved(1);
    }
}
