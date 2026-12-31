//! The process heap: one region of address space. Blocks are handed out
//! from its bottom, with a list of the free ones in address order; many of
//! one small size come from pages of their own at its top, without a header
//! each. A page is committed when the heap grows to it and given back once
//! nothing is in it: there are about a hundred, and a program that asks for
//! more than are left is told so, as Windows tells it, with a null pointer.

use crate::{TRUE, fail, nt, set_error, state};
use core::ptr::{null_mut, write_bytes};
use core::sync::atomic::{AtomicU32, Ordering};

const REGION: usize = 16 << 20;
const PAGE: usize = 4096;
const HEADER: usize = size_of::<Block>();
/// The heap grows by so many pages, and gives so many back at once.
const STEP: usize = 4;
/// Pages the heap leaves for the stacks and the data of the program.
const KEEP: usize = 4;
const ZERO_MEMORY: u32 = 8;
const IN_PLACE_ONLY: u32 = 0x10;
const ERROR_NOT_ENOUGH_MEMORY: u32 = 8;
const ERROR_INVALID_ADDRESS: u32 = 487;

/// Before each block, which is at a multiple of 16.
#[derive(Clone, Copy)]
struct Block {
    /// With this header: a multiple of 16.
    size: u32,
    /// The size asked for.
    asked: u32,
}

/// The sizes that may get pages of their own: the multiples of 8 up to
/// `SMALL`. Each page has blocks of one, so that none needs its own noted.
const SMALL: usize = 64;
/// So many blocks of a size there are before it gets a page: a program with
/// few of them would only lose by it.
const MANY: u16 = 64;
/// The pages of small blocks: more than the board has.
const PAGES: usize = 128;

/// A page of small blocks.
#[derive(Clone, Copy)]
struct Small {
    /// The size asked for in 8 bytes; 0: the page is free.
    kind: u16,
    used: u16,
    /// The first free block's number and 1 (each holds the next one's), and
    /// how many were ever handed out.
    free: u16,
    fresh: u16,
}

impl Small {
    fn size(&self) -> usize {
        (8 * usize::from(self.kind)).next_multiple_of(16)
    }

    fn is_full(&self) -> bool {
        self.free == 0 && usize::from(self.fresh) == PAGE / self.size()
    }
}

pub struct Heap {
    lock: AtomicU32,
    /// The program was told that there is no RAM.
    told: bool,
    free: *mut Block,
    top: usize,
    /// Below it the region is committed.
    committed: usize,
    /// Above it nothing was ever handed out: zeros.
    clean: usize,
    /// The pages of small blocks end here, the first is the highest, and
    /// `small` begins there are.
    end: usize,
    small: usize,
    /// Of `PAGES`, on the heap itself; null until there is one.
    pages: *mut Small,
    /// For each small size: its blocks with a header, and the first page
    /// that may have room.
    few: [u16; SMALL / 8 + 1],
    hint: [u8; SMALL / 8 + 1],
}

/// The free block after `b`, kept in what was its first bytes.
/// SAFETY: `b` is a free block of the heap's.
unsafe fn next(b: *mut Block) -> *mut *mut Block {
    unsafe { b.add(1).cast() }
}

/// SAFETY: `b` is a block of the heap's.
unsafe fn after(b: *mut Block) -> *mut Block {
    unsafe { b.byte_add((*b).size as usize) }
}

/// The whole pages of a free block behind its header and link.
unsafe fn whole(b: *mut Block) -> (usize, usize) {
    // SAFETY: the caller's.
    let end = unsafe { after(b) } as usize;
    let first = (b as usize + 2 * HEADER).next_multiple_of(PAGE);
    (first, (end / PAGE * PAGE).saturating_sub(first) / PAGE)
}

/// Whether `pages` more can be used.
fn there_are(pages: usize) -> bool {
    pages.saturating_add(KEEP) <= nt::available_pages()
}

/// NtAllocateVirtualMemory: MEM_COMMIT, or MEM_RESET for pages whose bytes
/// nobody needs any more, which takes their RAM and leaves them committed.
fn allocate(mut base: usize, pages: usize, kind: u32) -> bool {
    let mut length = pages * PAGE;
    nt::allocate_at(&mut base, &mut length, kind)
}

const COMMIT: u32 = 0x1000;
const RESERVE: u32 = 0x2000;
const RESET: u32 = 0x8_0000;

impl Heap {
    pub const fn new() -> Self {
        Heap {
            lock: AtomicU32::new(0),
            told: false,
            free: null_mut(),
            top: 0,
            committed: 0,
            clean: 0,
            end: 0,
            small: 0,
            pages: null_mut(),
            few: [0; SMALL / 8 + 1],
            hint: [0; SMALL / 8 + 1],
        }
    }

    /// The region, before the first block. (Its first block is 8 bytes in,
    /// so that what follows a header is at a multiple of 16.)
    fn begin(&mut self) -> bool {
        if self.top != 0 {
            return true;
        }
        let (mut base, mut length) = (0, REGION);
        if !nt::allocate_at(&mut base, &mut length, RESERVE) {
            return false;
        }
        self.top = base + HEADER;
        (self.committed, self.clean, self.end) = (base, base, base + length);
        true
    }

    /// The top moves up to `to`, if there is RAM for it.
    fn grow(&mut self, to: usize) -> bool {
        if to > self.end - self.small * PAGE {
            return false;
        }
        if to > self.committed {
            let need = (to - self.committed).div_ceil(PAGE);
            let least = self.end - self.small * PAGE - self.committed;
            let pages = [need.next_multiple_of(STEP).min(least / PAGE), need];
            let Some(&pages) = pages.iter().find(|&&n| there_are(n)) else { return false };
            if !allocate(self.committed, pages, COMMIT) {
                return false;
            }
            self.committed += pages * PAGE;
        }
        self.top = to;
        true
    }

    /// SAFETY (all below): the caller holds the lock; blocks and the list
    /// are the heap's own.
    unsafe fn take(&mut self, size: usize) -> *mut Block {
        unsafe {
            let mut link = &raw mut self.free;
            while !(*link).is_null() {
                let b = *link;
                let room = (*b).size as usize;
                if room >= size {
                    // Its pages were given back: are there any now?
                    if whole(b).1 >= STEP && size > PAGE && !there_are(size / PAGE) {
                        return null_mut();
                    }
                    let following = *next(b);
                    if room >= size + 2 * HEADER {
                        (*b).size = size as u32;
                        let rest = after(b);
                        *rest = Block { size: (room - size) as u32, asked: 0 };
                        *next(rest) = following;
                        *link = rest;
                    } else {
                        *link = following;
                    }
                    return b;
                }
                link = next(b);
            }
            let b = self.top as *mut Block;
            if !self.grow(self.top.saturating_add(size)) {
                return null_mut();
            }
            (*b).size = size as u32;
            b
        }
    }

    unsafe fn give(&mut self, b: *mut Block) {
        unsafe {
            let mut before: *mut Block = null_mut();
            let mut link = &raw mut self.free;
            while !(*link).is_null() && *link < b {
                before = *link;
                link = next(before);
            }
            let mut given = 0;
            let behind = *link;
            *next(b) = behind;
            *link = b;
            if !behind.is_null() && after(b) == behind {
                given = whole(behind).1;
                (*b).size += (*behind).size;
                *next(b) = *next(behind);
            }
            let mut last = b;
            if !before.is_null() && after(before) == b {
                given = given.max(whole(before).1);
                (*before).size += (*b).size;
                *next(before) = *next(b);
                last = before;
            }
            // The highest block goes back to the top.
            if after(last) as usize == self.top {
                let mut link = &raw mut self.free;
                while *link != last {
                    link = next(*link);
                }
                *link = null_mut();
                self.top = last as usize;
                self.shrink();
                return;
            }
            let (first, pages) = whole(last);
            if pages >= STEP && pages > given {
                allocate(first, pages, RESET);
            }
        }
    }

    /// Pages above the top go back to the kernel, a few at a time.
    fn shrink(&mut self) {
        let first = self.top.next_multiple_of(PAGE);
        let pages = self.committed.saturating_sub(first) / PAGE;
        if pages >= 2 * STEP && nt::decommit(first, pages * PAGE) {
            self.committed = first;
            self.clean = self.clean.min(first); // they come back as zeros
        }
    }

    // --- Small blocks ---------------------------------------------------------

    /// Which small size this is, if it is one with many blocks.
    fn kind(&self, size: usize) -> Option<usize> {
        let kind = size / 8;
        (size.is_multiple_of(8) && (1..=SMALL / 8).contains(&kind)).then_some(kind)
    }

    unsafe fn take_small(&mut self, kind: usize) -> *mut u8 {
        unsafe {
            if self.pages.is_null() {
                let size = rounded(PAGES * size_of::<Small>());
                let b = self.take(size);
                if b.is_null() {
                    return null_mut();
                }
                self.pages = b.add(1).cast();
                write_bytes(self.pages, 0, PAGES);
                self.clean = self.clean.max(after(b) as usize);
            }
            let mut empty = None;
            let mut found = None;
            for n in usize::from(self.hint[kind])..PAGES {
                let page = &*self.pages.add(n);
                if usize::from(page.kind) == kind && !page.is_full() {
                    found = Some(n);
                    break;
                }
            }
            if found.is_none() {
                empty = (0..PAGES).find(|&n| (*self.pages.add(n)).kind == 0);
            }
            let Some(n) = found.or(empty) else { return null_mut() };
            let page = &mut *self.pages.add(n);
            let base = self.end - (n + 1) * PAGE;
            if found.is_none() {
                if !there_are(1) {
                    return null_mut();
                }
                if n >= self.small {
                    if base < self.committed || !allocate(base, 1, COMMIT) {
                        return null_mut();
                    }
                    self.small = n + 1;
                }
                *page = Small { kind: kind as u16, used: 0, free: 0, fresh: 0 };
            }
            self.hint[kind] = n as u8;
            page.used += 1;
            if page.free == 0 {
                page.fresh += 1;
                return (base + usize::from(page.fresh - 1) * page.size()) as *mut u8;
            }
            let p = (base + usize::from(page.free - 1) * page.size()) as *mut u8;
            page.free = p.cast::<u16>().read();
            p
        }
    }

    /// The page a small block is in: its number, or None for one with a
    /// header.
    fn small_page(&self, p: *const u8) -> Option<usize> {
        let below = self.end.checked_sub(p as usize + 1)?;
        (below / PAGE < self.small).then_some(below / PAGE)
    }

    unsafe fn give_small(&mut self, n: usize, p: *mut u8) {
        unsafe {
            let page = &mut *self.pages.add(n);
            let kind = usize::from(page.kind);
            if kind == 0 {
                return; // freed twice
            }
            let base = self.end - (n + 1) * PAGE;
            page.used -= 1;
            if page.used == 0 {
                // Its number is free for any size, and its RAM for anybody.
                page.kind = 0;
                allocate(base, 1, RESET);
            } else {
                p.cast::<u16>().write(page.free);
                page.free = ((p as usize - base) / page.size()) as u16 + 1;
            }
            self.hint[kind] = self.hint[kind].min(n as u8);
        }
    }

    // --- Any block --------------------------------------------------------------

    /// A block, and how much of it may not be zeros.
    unsafe fn block(&mut self, size: usize) -> (*mut u8, usize) {
        const NONE: (*mut u8, usize) = (null_mut(), 0);
        if size > REGION || !self.begin() {
            return NONE;
        }
        let kind = self.kind(size);
        unsafe {
            if let Some(kind) = kind.filter(|&k| self.few[k] >= MANY) {
                let p = self.take_small(kind);
                if !p.is_null() {
                    return (p, size);
                }
            }
            let b = self.take(rounded(size));
            if b.is_null() {
                return NONE;
            }
            if let Some(kind) = kind {
                self.few[kind] += 1;
            }
            (*b).asked = size as u32;
            let data = b.add(1).cast::<u8>();
            let dirty = self.clean.saturating_sub(data as usize).min(size);
            self.clean = self.clean.max(data as usize + size);
            (data, dirty)
        }
    }

    unsafe fn release(&mut self, p: *mut u8) {
        unsafe {
            if let Some(n) = self.small_page(p) {
                return self.give_small(n, p);
            }
            let b = p.cast::<Block>().sub(1);
            if let Some(kind) = self.kind((*b).asked as usize) {
                self.few[kind] = self.few[kind].saturating_sub(1);
            }
            self.give(b);
        }
    }

    unsafe fn asked(&self, p: *const u8) -> usize {
        unsafe {
            match self.small_page(p) {
                Some(n) => 8 * usize::from((*self.pages.add(n)).kind),
                None => (*p.cast::<Block>().sub(1)).asked as usize,
            }
        }
    }

    /// The same block with another size, if that needs no other place.
    unsafe fn resize(&mut self, p: *mut u8, size: usize) -> bool {
        unsafe {
            if self.small_page(p).is_some() {
                return size == self.asked(p);
            }
            let b = p.cast::<Block>().sub(1);
            let want = rounded(size);
            let have = (*b).size as usize;
            if want > have {
                if size > REGION || after(b) as usize != self.top || !self.grow(b as usize + want) {
                    return false;
                }
                (*b).size = want as u32;
            }
            for (size, more) in [((*b).asked as usize, false), (size, true)] {
                if let Some(kind) = self.kind(size) {
                    let n = &mut self.few[kind];
                    *n = if more { *n + 1 } else { n.saturating_sub(1) };
                }
            }
            (*b).asked = size as u32;
            self.clean = self.clean.max(p as usize + size);
            true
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
    (size.max(8) + HEADER).next_multiple_of(16)
}

#[unsafe(no_mangle)]
pub extern "system" fn GetProcessHeap() -> usize {
    1
}

#[unsafe(no_mangle)]
pub extern "system" fn HeapAlloc(_: usize, flags: u32, size: usize) -> *mut u8 {
    // SAFETY: under the lock.
    let (p, dirty) = locked(|heap| unsafe { heap.block(size) });
    if p.is_null() {
        set_error(ERROR_NOT_ENOUGH_MEMORY);
        // Said once, for what a program does then may tell nobody.
        if locked(|heap| !core::mem::replace(&mut heap.told, true)) {
            nt::no_ram("HeapAlloc", size);
        }
    } else if flags & ZERO_MEMORY != 0 {
        // SAFETY: the block is ours until it is returned.
        unsafe { write_bytes(p, 0, dirty) };
    }
    p
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn HeapFree(_: usize, _: u32, p: *mut u8) -> i32 {
    if !p.is_null() {
        // SAFETY: `p` is a block of HeapAlloc's.
        locked(|heap| unsafe { heap.release(p) });
    }
    TRUE
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn HeapSize(_: usize, _: u32, p: *const u8) -> usize {
    if p.is_null() {
        fail(ERROR_INVALID_ADDRESS);
        return usize::MAX;
    }
    // SAFETY: `p` is a block of HeapAlloc's.
    locked(|heap| unsafe { heap.asked(p) })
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
    // SAFETY: `p` is a block of HeapAlloc's.
    unsafe {
        let (old, here) = locked(|heap| (heap.asked(p), heap.resize(p, size)));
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
