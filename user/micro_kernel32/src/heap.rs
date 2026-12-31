//! The process heap: one region of address space, handed out from its
//! bottom, with a list of free blocks in address order. A page takes RAM
//! only once it is written, and zeroed memory never handed out before is
//! not written again.

use crate::{TRUE, fail, nt, set_error, state};
use core::ptr::{null_mut, write_bytes};
use core::sync::atomic::{AtomicU32, Ordering};

const REGION: usize = 16 << 20;
const HEADER: usize = 16;
const ZERO_MEMORY: u32 = 8;
const IN_PLACE_ONLY: u32 = 0x10;
const ERROR_NOT_ENOUGH_MEMORY: u32 = 8;
const ERROR_INVALID_ADDRESS: u32 = 487;

/// Before each block. `size` includes it.
struct Block {
    size: usize,
    /// While the block is free: the next free one. Else the size asked.
    next: usize,
}

pub struct Heap {
    lock: AtomicU32,
    free: *mut Block,
    top: usize,
    end: usize,
    /// Above it nothing was ever handed out: zeros.
    clean: usize,
}

impl Heap {
    pub const fn new() -> Self {
        Heap { lock: AtomicU32::new(0), free: null_mut(), top: 0, end: 0, clean: 0 }
    }

    /// SAFETY (all below): the caller holds the lock; blocks and the list
    /// are the heap's own.
    unsafe fn take(&mut self, size: usize) -> *mut Block {
        unsafe {
            let mut link = &raw mut self.free;
            while !(*link).is_null() {
                let b = *link;
                if (*b).size >= size {
                    let next = (*b).next as *mut Block;
                    if (*b).size >= size + 2 * HEADER {
                        let rest = b.byte_add(size);
                        *rest = Block { size: (*b).size - size, next: next as usize };
                        (*b).size = size;
                        *link = rest;
                    } else {
                        *link = next;
                    }
                    return b;
                }
                link = (&raw mut (*b).next).cast();
            }
            if self.top == 0 {
                let (mut base, mut length) = (0, REGION);
                if nt::allocate(nt::PROCESS, &mut base, 0, &mut length, 0x3000, 4) >> 31 != 0 {
                    return null_mut();
                }
                (self.top, self.end, self.clean) = (base, base + length, base);
            }
            if self.end - self.top < size {
                return null_mut();
            }
            let b = self.top as *mut Block;
            self.top += size;
            (*b).size = size;
            b
        }
    }

    unsafe fn give(&mut self, b: *mut Block) {
        unsafe {
            let mut before: *mut Block = null_mut();
            let mut link = &raw mut self.free;
            while !(*link).is_null() && *link < b {
                before = *link;
                link = (&raw mut (*before).next).cast();
            }
            let after = *link;
            (*b).next = after as usize;
            *link = b;
            if !after.is_null() && b.byte_add((*b).size) == after {
                (*b).size += (*after).size;
                (*b).next = (*after).next;
            }
            let mut last = b;
            if !before.is_null() && before.byte_add((*before).size) == b {
                (*before).size += (*b).size;
                (*before).next = (*b).next;
                last = before;
            }
            // The highest block goes back to the top.
            if last as usize + (*last).size == self.top {
                let mut link = &raw mut self.free;
                while *link != last {
                    link = (&raw mut (**link).next).cast();
                }
                *link = null_mut();
                self.top = last as usize;
            }
        }
    }
}

fn locked<T>(f: impl FnOnce(&mut Heap) -> T) -> T {
    // SAFETY: the lock makes this the only reference to the heap.
    unsafe {
        let heap = &raw mut (*state()).heap;
        while (*heap).lock.swap(1, Ordering::Acquire) != 0 {
            nt::yield_execution();
        }
        let result = f(&mut *heap);
        (*heap).lock.store(0, Ordering::Release);
        result
    }
}

fn rounded(size: usize) -> usize {
    size.saturating_add(HEADER + 15) & !15
}

#[unsafe(no_mangle)]
pub extern "system" fn GetProcessHeap() -> usize {
    1
}

#[unsafe(no_mangle)]
pub extern "system" fn HeapAlloc(_: usize, flags: u32, size: usize) -> *mut u8 {
    let p = locked(|heap| {
        // SAFETY: the block is ours until it is returned; what lies above
        // `clean` was never written.
        unsafe {
            let b = heap.take(rounded(size));
            if b.is_null() {
                return null_mut();
            }
            (*b).next = size;
            let data = b.add(1).cast::<u8>();
            let end = data as usize + size;
            if flags & ZERO_MEMORY != 0 {
                let dirty = heap.clean.saturating_sub(data as usize).min(size);
                write_bytes(data, 0, dirty);
            }
            heap.clean = heap.clean.max(end);
            data
        }
    });
    if p.is_null() {
        set_error(ERROR_NOT_ENOUGH_MEMORY);
    }
    p
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn HeapFree(_: usize, _: u32, p: *mut u8) -> i32 {
    if p.is_null() {
        return TRUE;
    }
    // SAFETY: `p` is a block of HeapAlloc's.
    locked(|heap| unsafe { heap.give(p.cast::<Block>().sub(1)) });
    TRUE
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn HeapSize(_: usize, _: u32, p: *const u8) -> usize {
    if p.is_null() {
        fail(ERROR_INVALID_ADDRESS);
        return usize::MAX;
    }
    // SAFETY: `p` is a block of HeapAlloc's.
    unsafe { (*p.cast::<Block>().sub(1)).next }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn HeapReAlloc(
    heap: usize,
    flags: u32,
    p: *mut u8,
    size: usize,
) -> *mut u8 {
    if p.is_null() {
        fail(ERROR_INVALID_ADDRESS);
        return null_mut();
    }
    let want = rounded(size);
    // SAFETY: `p` is a block of HeapAlloc's; the top block grows in place.
    unsafe {
        let b = p.cast::<Block>().sub(1);
        let old = (*b).next;
        let here = locked(|heap| {
            let grown = want.saturating_sub((*b).size);
            if grown > 0 {
                if b as usize + (*b).size != heap.top || heap.end - heap.top < grown {
                    return false;
                }
                heap.top += grown;
                (*b).size = want;
            }
            (*b).next = size;
            heap.clean = heap.clean.max(p as usize + size);
            true
        });
        if here {
            if flags & ZERO_MEMORY != 0 && size > old {
                write_bytes(p.add(old), 0, size - old);
            }
            return p;
        }
        if flags & IN_PLACE_ONLY != 0 {
            set_error(ERROR_NOT_ENOUGH_MEMORY);
            return null_mut();
        }
        let new = HeapAlloc(heap, flags, size);
        if !new.is_null() {
            core::ptr::copy_nonoverlapping(p, new, old.min(size));
            HeapFree(heap, 0, p);
        }
        new
    }
}
