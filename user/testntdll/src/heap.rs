//! The NT heap API (RtlCreateHeap, RtlAllocateHeap, ...), on which
//! kernel32's Heap* functions sit, and the process heap that
//! LdrInitializeThunk creates and records in PEB.ProcessHeap.
//!
//! A heap is a 4 KiB control page (from NtAllocateVirtualMemory) with free
//! lists of power-of-two blocks from 32 bytes to 64 KiB, carved from 1 MiB
//! regions; larger requests get their own allocation. Every block starts
//! with a 16-byte header, so the caller's memory is 16-byte aligned:
//! (class or LARGE, the size asked for), which RtlSizeHeap reports. Large
//! blocks have 32 more bytes before that header: the links into one of
//! the heap's two lists of them (in use, and freed but kept) and what
//! their allocation holds, so RtlDestroyHeap can release everything and
//! a kept block can be given out again. Nothing but a large block of
//! KEEP bytes or more is released before RtlDestroyHeap, which is what
//! Windows leaves behind as well. A spinlock per heap serializes it
//! (HEAP_NO_SERIALIZE is not needed for correctness); the heap's state is
//! behind it in an UnsafeCell, so threads share the control page as `&Heap`
//! and only the lock's holder borrows the state mutably.

use core::cell::UnsafeCell;
use core::ptr::null_mut;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use super::{NtAllocateVirtualMemory, NtFreeVirtualMemory};

const MEM_COMMIT_RESERVE: u32 = 0x3000;
const MEM_RELEASE: u32 = 0x8000;
const PAGE_READWRITE: u32 = 4;
const CURRENT_PROCESS: isize = -1;

const HEAP_ZERO_MEMORY: u32 = 0x8;
const HEAP_REALLOC_IN_PLACE_ONLY: u32 = 0x10;

const HEADER: usize = 16;
/// Large blocks: the list links and what the allocation holds, then the
/// usual header, so that the caller's memory stays 16-byte aligned.
/// +0 next, +8 prev, +16 the bytes after this header that the allocation
/// holds, +24 spare, +32 LARGE, +40 the size asked for.
const LARGE_HEADER: usize = 48;
const MIN_SHIFT: u32 = 5;
const MAX_SHIFT: u32 = 16;
const CLASSES: usize = (MAX_SHIFT - MIN_SHIFT + 1) as usize;
const REGION: usize = 1 << 20;
const LARGE: u64 = u64::MAX;
/// A block smaller than this Windows carves out of memory it does not
/// give back, so a program that writes into a block it has freed finds
/// the memory still there; from this size up a block has an allocation
/// of its own, which HeapFree releases. Measured on Windows 11 24H2: a
/// freed block's pages are still committed up to 0xfe000 and free from
/// 0xff000, in the process heap and in a heap of the program's own
/// making alike (heap_test). Every large block here has an allocation of
/// its own, so to leave the same thing behind the heap keeps a freed one
/// below this size for the next caller instead of releasing pages a
/// program may still be writing into: WINWORD's DXVK writes into a block
/// of a few hundred KiB after freeing it (ROADMAP OF).
///
/// A kept block can only be given out again to a large request that
/// fits, where Windows would coalesce its segment for anything, so a
/// program whose large requests keep growing holds on to more than
/// Windows would (ARCHITECTURE "ntdll: heaps and the run-time
/// library").
const KEEP: usize = 0xff_000;
const MAGIC: u64 = u64::from_le_bytes(*b"galaheap");

/// Shared by every thread that has the handle: only the magic and the
/// lock are touched without the lock held; the rest is borrowed mutably
/// under it (`with_lock`), so no two `&mut` to it ever live at once.
#[repr(C)]
struct Heap {
    magic: AtomicU64,
    lock: AtomicBool,
    state: UnsafeCell<HeapState>,
}

// SAFETY: `state` is only reached under `lock`.
unsafe impl Sync for Heap {}

/// What the heap's lock guards.
struct HeapState {
    free: [*mut u8; CLASSES],
    next: usize,
    end: usize,
    /// Regions, each starting with a pointer to the next.
    regions: *mut u8,
    /// Large blocks in use (the start of their allocation): next, prev.
    large: *mut u8,
    /// Large blocks freed but kept for the next caller: next, prev.
    kept: *mut u8,
}

/// Pages from the kernel, with what the allocation holds (the kernel
/// rounds the length up to a page).
fn alloc_pages_len(size: usize) -> (*mut u8, usize) {
    let (mut base, mut len) = (0usize, size);
    let status = NtAllocateVirtualMemory(
        CURRENT_PROCESS,
        &mut base,
        0,
        &mut len,
        MEM_COMMIT_RESERVE,
        PAGE_READWRITE,
    );
    if status == 0 { (base as *mut u8, len) } else { (null_mut(), 0) }
}

fn alloc_pages(size: usize) -> *mut u8 {
    alloc_pages_len(size).0
}

fn free_pages(p: *mut u8) {
    let (mut base, mut len) = (p as usize, 0usize);
    NtFreeVirtualMemory(CURRENT_PROCESS, &mut base, &mut len, MEM_RELEASE);
}

/// Puts a large block at the head of one of the heap's lists.
///
/// # Safety
/// `start` is the start of a large block's allocation, on no list, and
/// `list` is the head of one of its heap's lists, under that heap's lock.
unsafe fn link(list: &mut *mut u8, start: *mut u8) {
    // SAFETY: the caller's block and list.
    unsafe {
        *start.cast::<*mut u8>() = *list;
        *start.add(8).cast::<*mut u8>() = null_mut();
        if !(*list).is_null() {
            *(*list).add(8).cast::<*mut u8>() = start;
        }
    }
    *list = start;
}

/// Takes a large block out of the list it is on.
///
/// # Safety
/// `start` is on the list `list` heads, under its heap's lock.
unsafe fn unlink(list: &mut *mut u8, start: *mut u8) {
    // SAFETY: the caller's block and list.
    unsafe {
        let next = *start.cast::<*mut u8>();
        let prev = *start.add(8).cast::<*mut u8>();
        if prev.is_null() {
            *list = next;
        } else {
            *prev.cast::<*mut u8>() = next;
        }
        if !next.is_null() {
            *next.add(8).cast::<*mut u8>() = prev;
        }
    }
}

/// The smallest block the heap kept that holds `size` bytes, taken off
/// the kept list: the start of its allocation and what it holds. The
/// smallest, so that a request that needs a big one still finds it.
fn unlink_kept(heap: &mut HeapState, size: usize) -> Option<(*mut u8, usize)> {
    if size >= KEEP {
        return None;
    }
    let (mut best, mut fits) = (null_mut::<u8>(), usize::MAX);
    let mut block = heap.kept;
    // SAFETY: the kept list's links, and the capacity each block records.
    unsafe {
        while !block.is_null() {
            let capacity = *block.add(16).cast::<u64>() as usize;
            if capacity >= size && capacity < fits {
                (best, fits) = (block, capacity);
            }
            block = *block.cast::<*mut u8>();
        }
        if best.is_null() {
            return None;
        }
        unlink(&mut heap.kept, best);
    }
    Some((best, fits))
}

/// The heap behind a handle, if it is one of ours.
fn heap<'a>(h: *mut u8) -> Option<&'a Heap> {
    if h.is_null() {
        return None;
    }
    // SAFETY: heap handles point to their control page; shared, its
    // state behind the lock.
    let heap = unsafe { &*h.cast::<Heap>() };
    (heap.magic.load(Ordering::Relaxed) == MAGIC).then_some(heap)
}

fn with_lock<R>(heap: &Heap, f: impl FnOnce(&mut HeapState) -> R) -> R {
    while heap
        .lock
        .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        core::hint::spin_loop();
    }
    // SAFETY: the lock is held: this is the only borrow of the state.
    let r = f(unsafe { &mut *heap.state.get() });
    heap.lock.store(false, Ordering::Release);
    r
}

fn class_of(size: usize) -> Option<usize> {
    let block = size.checked_add(HEADER)?.max(1 << MIN_SHIFT).checked_next_power_of_two()?;
    let shift = block.trailing_zeros();
    (shift <= MAX_SHIFT).then(|| (shift - MIN_SHIFT) as usize)
}

fn class_size(class: usize) -> usize {
    1 << (class as u32 + MIN_SHIFT)
}

/// A block of class `class`: from its free list or the current region.
fn take(heap: &mut HeapState, class: usize) -> *mut u8 {
    let head = heap.free[class];
    if !head.is_null() {
        // SAFETY: free blocks keep the next free block after the header.
        heap.free[class] = unsafe { *head.add(HEADER).cast::<*mut u8>() };
        return head;
    }
    let size = class_size(class);
    if heap.end - heap.next < size {
        let region = alloc_pages(REGION);
        if region.is_null() {
            return null_mut();
        }
        // SAFETY: the region's first 16 bytes link the regions.
        unsafe { *region.cast::<*mut u8>() = heap.regions };
        heap.regions = region;
        heap.next = region as usize + HEADER;
        heap.end = region as usize + REGION;
    }
    let block = heap.next as *mut u8;
    heap.next += size;
    block
}

/// RtlCreateHeap(Flags, HeapBase, ReserveSize, CommitSize, Lock,
/// Parameters): a new growable heap (the sizes and a caller's base are
/// not used: the heap grows by regions as needed).
#[unsafe(no_mangle)]
pub extern "system" fn RtlCreateHeap(
    _flags: u32,
    _base: *mut u8,
    _reserve: usize,
    _commit: usize,
    _lock: *mut u8,
    _parameters: *mut u8,
) -> *mut u8 {
    let page = alloc_pages(4096);
    if page.is_null() {
        return page;
    }
    let heap = Heap {
        magic: AtomicU64::new(MAGIC),
        lock: AtomicBool::new(false),
        state: UnsafeCell::new(HeapState {
            free: [null_mut(); CLASSES],
            next: 0,
            end: 0,
            regions: null_mut(),
            large: null_mut(),
            kept: null_mut(),
        }),
    };
    // SAFETY: a fresh page, large enough.
    unsafe { page.cast::<Heap>().write(heap) };
    page
}

/// RtlDestroyHeap: releases the heap and everything in it; NULL on
/// success, else the handle (as for the process heap, which stays).
#[unsafe(no_mangle)]
pub extern "system" fn RtlDestroyHeap(h: *mut u8) -> *mut u8 {
    let Some(heap) = heap(h) else { return h };
    if h == process_heap() {
        return h;
    }
    let (mut region, large, kept) = with_lock(heap, |heap| (heap.regions, heap.large, heap.kept));
    heap.magic.store(0, Ordering::Relaxed);
    // SAFETY: the heap's own lists of its allocations.
    unsafe {
        while !region.is_null() {
            let next = *region.cast::<*mut u8>();
            free_pages(region);
            region = next;
        }
        for list in [large, kept] {
            let mut block = list;
            while !block.is_null() {
                let next = *block.cast::<*mut u8>();
                free_pages(block);
                block = next;
            }
        }
    }
    free_pages(h);
    null_mut()
}

/// RtlAllocateHeap(HeapHandle, Flags, Size): 16-byte aligned memory, zeroed
/// with HEAP_ZERO_MEMORY; NULL if there is none.
#[unsafe(no_mangle)]
pub extern "system" fn RtlAllocateHeap(h: *mut u8, flags: u32, size: usize) -> *mut u8 {
    let Some(heap) = heap(h) else { return null_mut() };
    let p = match class_of(size) {
        Some(class) => {
            let block = with_lock(heap, |heap| take(heap, class));
            if block.is_null() {
                return block;
            }
            // SAFETY: a block of class_size(class) bytes.
            unsafe {
                *block.cast::<u64>() = class as u64;
                *block.add(8).cast::<u64>() = size as u64;
                block.add(HEADER)
            }
        }
        None => {
            let Some(total) = size.checked_add(LARGE_HEADER) else { return null_mut() };
            // A block the heap kept when it was freed, if one of them
            // holds the request; else an allocation of its own.
            let kept = with_lock(heap, |heap| unlink_kept(heap, size));
            let (start, capacity, fresh) = match kept {
                Some((start, capacity)) => (start, capacity, false),
                None => {
                    let (start, len) = alloc_pages_len(total);
                    if start.is_null() {
                        return start;
                    }
                    (start, len - LARGE_HEADER, true)
                }
            };
            // SAFETY: an allocation holding `capacity` bytes after its
            // header; the list is the heap's, under its lock.
            unsafe {
                with_lock(heap, |heap| link(&mut heap.large, start));
                *start.add(16).cast::<u64>() = capacity as u64;
                *start.add(32).cast::<u64>() = LARGE;
                *start.add(40).cast::<u64>() = size as u64;
                let p = start.add(LARGE_HEADER);
                // Fresh pages are zero already; a kept block holds what
                // its last caller left in it.
                if !fresh && flags & HEAP_ZERO_MEMORY != 0 {
                    core::ptr::write_bytes(p, 0, size);
                }
                return p;
            }
        }
    };
    if flags & HEAP_ZERO_MEMORY != 0 {
        // SAFETY: `size` bytes were allocated.
        unsafe { core::ptr::write_bytes(p, 0, size) };
    }
    p
}

/// (tag, size asked for) of an allocated block.
fn header(p: *const u8) -> (u64, usize) {
    // SAFETY: allocated blocks are preceded by their header.
    unsafe { (*p.sub(HEADER).cast::<u64>(), *p.sub(8).cast::<u64>() as usize) }
}

/// RtlFreeHeap: TRUE (NULL frees nothing and succeeds).
#[unsafe(no_mangle)]
pub extern "system" fn RtlFreeHeap(h: *mut u8, _flags: u32, p: *mut u8) -> u8 {
    if p.is_null() {
        return 1;
    }
    let Some(heap) = heap(h) else { return 0 };
    let (tag, size) = header(p);
    if tag == LARGE {
        // SAFETY: a large block: its links precede the header, and the
        // lists are the heap's, under its lock.
        unsafe {
            let start = p.sub(LARGE_HEADER);
            with_lock(heap, |heap| {
                unlink(&mut heap.large, start);
                // Windows leaves a block of this size behind, so the
                // heap keeps it for the next caller rather than release
                // pages a program may still be writing into (KEEP).
                if size < KEEP {
                    link(&mut heap.kept, start);
                }
            });
            if size >= KEEP {
                free_pages(start);
            }
        }
        return 1;
    }
    if tag as usize >= CLASSES {
        return 0;
    }
    with_lock(heap, |heap| {
        // SAFETY: the block goes back on its free list.
        unsafe {
            let block = p.sub(HEADER);
            *p.cast::<*mut u8>() = heap.free[tag as usize];
            heap.free[tag as usize] = block;
        }
    });
    1
}

/// RtlSizeHeap: the size asked for at allocation, or (SIZE_T)-1.
#[unsafe(no_mangle)]
pub extern "system" fn RtlSizeHeap(h: *mut u8, _flags: u32, p: *const u8) -> usize {
    if heap(h).is_none() || p.is_null() {
        return usize::MAX;
    }
    header(p).1
}

/// RtlReAllocateHeap: the block resized (in place when it fits, else
/// moved unless HEAP_REALLOC_IN_PLACE_ONLY); growth is zeroed with
/// HEAP_ZERO_MEMORY.
#[unsafe(no_mangle)]
pub extern "system" fn RtlReAllocateHeap(
    h: *mut u8,
    flags: u32,
    p: *mut u8,
    size: usize,
) -> *mut u8 {
    if p.is_null() || heap(h).is_none() {
        return null_mut();
    }
    let (tag, old) = header(p);
    let capacity = if tag == LARGE {
        // SAFETY: a large block records what its allocation holds, which
        // is more than the size asked for when it is one the heap kept.
        unsafe { *p.sub(LARGE_HEADER).add(16).cast::<u64>() as usize }
    } else {
        class_size(tag as usize) - HEADER
    };
    if size <= capacity {
        // SAFETY: the block holds `capacity` bytes; its header records
        // the new size.
        unsafe {
            if size > old && flags & HEAP_ZERO_MEMORY != 0 {
                core::ptr::write_bytes(p.add(old), 0, size - old);
            }
            *p.sub(8).cast::<u64>() = size as u64;
        }
        return p;
    }
    if flags & HEAP_REALLOC_IN_PLACE_ONLY != 0 {
        return null_mut();
    }
    let q = RtlAllocateHeap(h, flags, size);
    if !q.is_null() {
        // SAFETY: both blocks hold at least `old` bytes.
        unsafe { core::ptr::copy_nonoverlapping(p, q, old) };
        RtlFreeHeap(h, 0, p);
    }
    q
}

/// RtlValidateHeap: TRUE for one of our heaps (blocks are not walked).
#[unsafe(no_mangle)]
pub extern "system" fn RtlValidateHeap(h: *mut u8, _flags: u32, _p: *const u8) -> u8 {
    u8::from(heap(h).is_some())
}

/// RtlCompactHeap: the largest free block, here what is left of the
/// current region (nothing is returned to the system).
#[unsafe(no_mangle)]
pub extern "system" fn RtlCompactHeap(h: *mut u8, _flags: u32) -> usize {
    heap(h).map_or(0, |heap| with_lock(heap, |heap| heap.end - heap.next))
}

/// PEB.ProcessHeap.
pub(crate) fn process_heap() -> *mut u8 {
    // SAFETY: PEB.ProcessHeap.
    unsafe { *((crate::peb() + crate::PEB_PROCESS_HEAP) as *const *mut u8) }
}

/// Creates the process heap (LdrInitializeThunk, before any DLL runs).
pub fn create_process_heap() {
    let h = RtlCreateHeap(0, null_mut(), 0, 0, null_mut(), null_mut());
    // SAFETY: the PEB is writable by its process.
    unsafe { *((crate::peb() + crate::PEB_PROCESS_HEAP) as *mut *mut u8) = h };
}
