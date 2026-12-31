//! The program's address space, translated in software.
//!
//! `Seg`s say what Windows would: which pages are reserved or committed,
//! with what protection. A page takes RAM only once it is written: until
//! then an image's page is read from the file (in flash) and private
//! memory reads as zero. `owner[i]` names the page frame `i` holds, so
//! there are no page tables; `tlb` makes the lookup fast. The pages of files
//! and sections, which views share, are `store`'s.
//!
//! Commit is not charged: more may be committed than there is RAM, and a
//! write with no frame left sets `out_of_memory` (the kernel then ends the
//! program). Windows would refuse the commit; its page file makes the
//! refusal rare, and there is none here.

use crate::jit::{Code, Translator};
use crate::pe::Image;
use x64emu::{Cpu, Decoded, MemFault};
use x64thumb::Jit;

pub mod linux;
mod store;
use store::{MAX_STORES, Store};
pub use store::{Use, View, view_allowed};

pub const PAGE: usize = 4096;
pub type Page = [u8; PAGE];

/// The first address past a program's space, as on x64 Windows.
pub const USER_TOP: u64 = 0x7fff_ffff_0000;
/// Page numbers are 31-bit: programs get addresses below 8 TiB. (The top
/// bit in `owner` marks a file's or a section's page: `store`.)
const MAX_VPN: u64 = 1 << 31;
const KUSER: u32 = 0x7ffe0;

pub const MAX_FRAMES: usize = 128;
const MAX_SEGS: usize = 64;
/// Few: `Near` answers before it.
const TLB: usize = 32;
/// Pages whose bytes are at hand for reads, and for writes (`Near`).
const NEAR: usize = 8;

/// In `owner`: the frame holds translated code (`jit`); no page's number
/// and no store's page.
const CODE: u32 = u32::MAX;
/// What reads as zeros, for generated code.
static ZEROS: Page = [0; PAGE];

/// Decoded instructions kept: 16 bytes of RAM each; a power of two or 0.
/// `BOARD_PAGES` makes room for them. Few: what runs often is generated
/// code (`jit`), and the translator finds here what the interpreter has
/// just decoded.
pub const CACHED: usize = if cfg!(feature = "graphics") { 64 } else { 128 };
/// The decoded instructions (`jit::Code`).
pub type CodeCache = x64emu::Cache<CACHED>;

pub const NOACCESS: u16 = 0x01;
pub const READONLY: u16 = 0x02;
pub const READWRITE: u16 = 0x04;
pub const WRITECOPY: u16 = 0x08;
pub const EXECUTE_READ: u16 = 0x20;
pub const EXECUTE_WRITECOPY: u16 = 0x80;
pub const GUARD: u16 = 0x100;
/// The four that allow execution.
const EXECUTABLE: u16 = 0xf0;

pub const MEM_COMMIT: u32 = 0x1000;
pub const MEM_RESERVE: u32 = 0x2000;
const MEM_DECOMMIT: u32 = 0x4000;
const MEM_RELEASE: u32 = 0x8000;
const MEM_FREE: u32 = 0x1_0000;
const MEM_RESET: u32 = 0x8_0000;
const MEM_TOP_DOWN: u32 = 0x10_0000;

use crate::kernel::status::*;
use core::fmt;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Private,
    /// A data view: `first` is its offset in 64 KiB.
    Data {
        store: u8,
        first: u16,
    },
    /// The image in a file: the program's, its ntdll's or a view of one.
    Image {
        store: u8,
    },
    /// A Linux program's file (`linux`).
    Elf,
}

/// Pages in a row with the same state.
#[derive(Clone, Copy)]
struct Seg {
    start: u32,
    pages: u32,
    /// The allocation's first page.
    alloc: u32,
    alloc_protect: u16,
    /// 0: reserved.
    protect: u16,
    kind: Kind,
}

impl Seg {
    fn end(&self) -> u32 {
        self.start + self.pages
    }
    fn same_state(&self, o: &Seg) -> bool {
        (self.alloc, self.protect, self.kind) == (o.alloc, o.protect, o.kind)
    }
}

/// Where a page's bytes are.
#[derive(Clone, Copy)]
enum Source<'a> {
    Frame(u8),
    /// An image's file; past these bytes, zeros.
    File(&'a [u8]),
    /// KUSER_SHARED_DATA: computed when read.
    Kuser,
}

#[derive(Clone, Copy)]
struct Mapping<'a> {
    vpn: u32,
    protect: u16,
    /// A write goes to the source's frame; else it gets a frame first.
    own: bool,
    source: Source<'a>,
}

/// A page the interpreter reaches without a look at the segments: its
/// protection was found to allow the access. In two halves, as a 32-bit
/// processor compares it.
#[derive(Clone, Copy)]
#[repr(C, align(16))]
struct Near {
    low: u32,
    high: u32,
    frame: u32,
}

impl Near {
    /// No page a program has; and no frame.
    const NONE: Self = Near { low: 0, high: u32::MAX, frame: u32::MAX };

    /// Where `addr` is in the page, if it and the `N` bytes there are.
    #[inline(always)]
    fn offset<const N: usize>(&self, addr: u64) -> Option<usize> {
        // The bits that differ: below a page's size, they are the offset.
        let offset = (addr as u32 ^ self.low) as usize;
        (offset <= PAGE - N && (addr >> 32) as u32 == self.high).then_some(offset)
    }
}

/// The same for a page of the file: its first address and its bytes.
#[derive(Clone, Copy)]
struct NearFile<'a> {
    base: u64,
    bytes: &'a [u8],
}

impl<'a> NearFile<'a> {
    const NONE: Self = NearFile { base: 0, bytes: &[] };

    fn get<const N: usize>(&self, addr: u64) -> Option<&'a [u8; N]> {
        let offset = usize::try_from(addr.checked_sub(self.base)?).ok()?;
        self.bytes.get(offset..)?.first_chunk()
    }
}

/// Pages of code at hand.
const NEAR_CODE: usize = 4;

fn near_slot(addr: u64) -> usize {
    (addr as u32 >> 12) as usize % NEAR
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Access {
    Read,
    Write,
    Execute,
}

/// MEMORY_BASIC_INFORMATION's fields.
pub struct Region {
    pub base: u64,
    pub alloc: u64,
    pub alloc_protect: u32,
    pub size: u64,
    pub state: u32,
    pub protect: u32,
    pub kind: u32,
}

pub struct Space<'a> {
    pub(crate) frames: &'a mut [Page],
    owner: [u32; MAX_FRAMES],
    /// Frames of image pages no write has reached: a bit each (`store`).
    clean: u128,
    stores: [Store<'a>; MAX_STORES],
    used: usize,
    pub peak: usize,
    segs: [Seg; MAX_SEGS],
    count: usize,
    tlb: [Option<Mapping<'a>>; TLB],
    reads: [Near; NEAR],
    /// Never a page that can be executed, here or in another view of its
    /// store: its writes go through `write`, which tells `cache`.
    writes: [Near; NEAR],
    /// The page of the file last read, and last executed.
    file: NearFile<'a>,
    code: [NearFile<'a>; NEAR_CODE],
    cache: Option<&'a mut CodeCache>,
    translator: Option<Translator<'a>>,
    /// Instructions decoded: those `cache` did not hold.
    pub decoded: u32,
    elf: Option<crate::elf::Image<'a>>,
    /// The time KUSER_SHARED_DATA shows (100 ns since the start).
    pub now: u64,
    pub out_of_memory: bool,
}

fn slot(vpn: u32) -> usize {
    // The last term: a program's pages and ntdll's differ from bit 18 on.
    ((vpn ^ (vpn >> 4) ^ (vpn >> 9) ^ (vpn >> 18)) as usize) % TLB
}

fn vpn(addr: u64) -> Option<u32> {
    let v = addr >> 12;
    (v < MAX_VPN).then_some(v as u32)
}

/// The protection of an image's section, from its flags.
fn section_protect(flags: u32) -> u16 {
    match (flags >> 29 & 1 != 0, flags >> 31 != 0) {
        (false, false) => READONLY,
        (false, true) => WRITECOPY,
        (true, false) => EXECUTE_READ,
        (true, true) => EXECUTE_WRITECOPY,
    }
}

/// A protection private memory may have.
fn valid_protect(p: u32) -> Option<u16> {
    let (base, modifiers) = (p & 0xff, p & !0xff);
    if !matches!(base, 0x01 | 0x02 | 0x04 | 0x10 | 0x20 | 0x40) || modifiers & !0x700 != 0 {
        return None;
    }
    // One modifier at most, and none on PAGE_NOACCESS.
    (modifiers.count_ones() <= 1 && (modifiers == 0 || base != 1)).then_some(p as u16)
}

impl<'a> Space<'a> {
    pub const fn new(frames: &'a mut [Page]) -> Self {
        const NONE: Seg =
            Seg { start: 0, pages: 0, alloc: 0, alloc_protect: 0, protect: 0, kind: Kind::Private };
        Space {
            frames,
            owner: [0; MAX_FRAMES],
            clean: 0,
            stores: [Store::FREE; MAX_STORES],
            used: 0,
            peak: 0,
            segs: [NONE; MAX_SEGS],
            count: 0,
            tlb: [None; TLB],
            reads: [Near::NONE; NEAR],
            writes: [Near::NONE; NEAR],
            file: NearFile::NONE,
            code: [NearFile::NONE; NEAR_CODE],
            cache: None,
            translator: None,
            decoded: 0,
            elf: None,
            now: 0,
            out_of_memory: false,
        }
    }

    pub fn frames(&self) -> usize {
        self.frames.len().min(MAX_FRAMES)
    }

    /// Page frames in use now; those of translated code are not.
    pub fn used(&self) -> usize {
        self.used
    }

    /// Who holds the frames in use, a line for each: an allocation or a view
    /// by its address, and at the end the files that no view shows.
    pub fn say_holders(&self, name: &str, log: &mut dyn fmt::Write) -> fmt::Result {
        let mut left = self.used;
        for (n, s) in self.segs().iter().enumerate() {
            if self.segs()[..n].iter().any(|o| o.alloc == s.alloc) {
                continue;
            }
            let (what, store) = match s.kind {
                Kind::Private => ("its memory", None),
                Kind::Data { store, .. } => ("a view", Some(store)),
                Kind::Image { store } => ("an image", Some(store)),
                Kind::Elf => ("the program", None),
            };
            let held = self.owner.iter().filter(|&&o| match store::store_of(o) {
                _ if o == 0 || o == CODE => false,
                None => self.seg(o).is_some_and(|o| o.alloc == s.alloc),
                of => of == store,
            });
            let held = held.count().min(left);
            left -= held;
            if held > 0 {
                let at = u64::from(s.alloc) << 12;
                write!(log, "micro: {name}: {held} pages: {what} at {at:#x}\r\n")?;
            }
        }
        if left > 0 {
            write!(log, "micro: {name}: {left} pages: files\r\n")?;
        }
        Ok(())
    }

    // --- Segments ------------------------------------------------------

    fn segs(&self) -> &[Seg] {
        &self.segs[..self.count]
    }

    /// The first segment that ends after `vpn`.
    fn first_after(&self, vpn: u32) -> usize {
        self.segs().partition_point(|s| s.end() <= vpn)
    }

    fn seg(&self, vpn: u32) -> Option<&Seg> {
        self.segs().get(self.first_after(vpn)).filter(|s| s.start <= vpn)
    }

    fn insert(&mut self, at: usize, seg: Seg) {
        self.segs.copy_within(at..self.count, at + 1);
        self.segs[at] = seg;
        self.count += 1;
    }

    fn remove(&mut self, at: usize) {
        self.segs.copy_within(at + 1..self.count, at);
        self.count -= 1;
    }

    /// Room for the segments a change of [start, end) adds, one at each
    /// end that is not a boundary already: it is checked before anything
    /// changes, so an operation happens whole or not at all, and freeing a
    /// whole allocation always finds room.
    fn room(&self, start: u32, end: u32) -> Result<(), u32> {
        let cut = |at| usize::from(self.seg(at).is_some_and(|s| s.start < at));
        self.room_for(cut(start) + cut(end))
    }

    fn room_for(&self, more: usize) -> Result<(), u32> {
        if self.count + more <= MAX_SEGS { Ok(()) } else { Err(STATUS_INSUFFICIENT_RESOURCES) }
    }

    /// A segment boundary at `vpn`.
    fn split(&mut self, vpn: u32) {
        let i = self.first_after(vpn);
        let Some(s) = self.segs().get(i).copied().filter(|s| s.start < vpn) else { return };
        self.segs[i].pages = vpn - s.start;
        self.insert(i + 1, Seg { start: vpn, pages: s.end() - vpn, ..s });
    }

    /// Before pages are unmapped, reprotected or lose their contents: only
    /// what could be executed was decoded.
    fn code_changes(&mut self, start: u32, end: u32) {
        let code = |s: &Seg| s.start < end && s.protect & EXECUTABLE != 0;
        let from = self.first_after(start);
        if self.segs()[from..].iter().any(code) {
            self.forget_code();
        }
    }

    /// Nothing decoded or translated is right any more.
    fn forget_code(&mut self) {
        if let Some(cache) = &mut self.cache {
            cache.clear();
        }
        if let Some(t) = &mut self.translator {
            t.jit.clear();
            for o in self.owner.iter_mut().filter(|o| **o == CODE) {
                *o = 0;
            }
        }
    }

    /// Sets the pages' protection (0: reserved, their contents gone).
    fn set(&mut self, start: u32, end: u32, protect: u16) {
        self.code_changes(start, end);
        self.split(start);
        self.split(end);
        for s in &mut self.segs[..self.count] {
            if s.start >= start && s.end() <= end {
                s.protect = protect;
            }
        }
        if protect == 0 {
            self.drop_frames(start, end);
        }
        self.changed();
    }

    /// Joins equal neighbours and forgets the translations.
    fn changed(&mut self) {
        let mut i = 1;
        while i < self.count {
            let (a, b) = (self.segs[i - 1], self.segs[i]);
            if a.end() == b.start && a.same_state(&b) {
                self.segs[i - 1].pages += b.pages;
                self.remove(i);
            } else {
                i += 1;
            }
        }
        self.forget_translations();
    }

    /// Forgets every translation.
    fn forget_translations(&mut self) {
        self.tlb = [None; TLB];
        self.forget_near();
    }

    /// Forgets the pages at hand: one of them shows another frame now.
    fn forget_near(&mut self) {
        self.reads = [Near::NONE; NEAR];
        self.writes = [Near::NONE; NEAR];
        self.file = NearFile::NONE;
        self.code = [NearFile::NONE; NEAR_CODE];
        if let Some(t) = &mut self.translator {
            t.jit.forget();
        }
    }

    fn drop_frames(&mut self, start: u32, end: u32) {
        for (i, o) in self.owner.iter_mut().enumerate() {
            if *o != 0 && (start..end).contains(o) {
                *o = 0;
                self.clean &= !(1 << i);
                self.used -= 1;
            }
        }
    }

    /// [start, end) lies in one allocation.
    fn in_one_allocation(&self, start: u32, end: u32) -> Option<Seg> {
        let first = *self.seg(start)?;
        let mut at = start;
        for s in &self.segs()[self.first_after(start)..] {
            if s.start > at || s.alloc != first.alloc {
                return None;
            }
            at = s.end();
            if at >= end {
                return Some(first);
            }
        }
        None
    }

    fn is_free(&self, start: u32, end: u32) -> bool {
        self.segs().get(self.first_after(start)).is_none_or(|s| s.start >= end)
    }

    /// The lowest free range of `pages` at an allocation boundary.
    fn find_free(&self, pages: u32) -> Option<u32> {
        let mut at = 0x10u32;
        for s in self.segs() {
            if s.start >= at && s.start - at >= pages {
                break;
            }
            at = at.max(s.end().checked_next_multiple_of(16)?);
        }
        let end = at.checked_add(pages)?;
        (u64::from(end) <= MAX_VPN).then_some(at)
    }

    /// What is always true of a space (tests and debug builds; it changes
    /// nothing).
    pub fn consistent(&self) -> Result<(), &'static str> {
        for (i, s) in self.segs().iter().enumerate() {
            let before = i.checked_sub(1).map(|i| &self.segs[i]);
            if s.pages == 0 || s.start == 0 || s.start.checked_add(s.pages).is_none() {
                return Err("a segment of no pages or outside the space");
            }
            if before.is_some_and(|b| b.end() > s.start) {
                return Err("segments out of order");
            }
            if before.is_some_and(|b| b.end() == s.start && b.same_state(s)) {
                return Err("equal neighbours not joined");
            }
            let joined = before.is_some_and(|b| b.end() == s.start && b.alloc == s.alloc);
            if s.start != s.alloc && !joined {
                return Err("a segment without its allocation");
            }
        }
        let held = |o: &&u32| !matches!(**o, 0 | CODE);
        if self.used != self.owner.iter().filter(held).count() {
            return Err("the count of frames in use is wrong");
        }
        let code = self.owner.iter().filter(|o| **o == CODE).count();
        if code != self.translator.as_ref().map_or(0, |t| t.jit.frames()) {
            return Err("the count of frames with code is wrong");
        }
        for (i, o) in self.owner.iter().enumerate().filter(|(_, o)| held(o)) {
            if self.owner[..i].contains(o) {
                return Err("a page with two frames");
            }
            if !store::is_page(*o) && self.seg(*o).is_none_or(|s| s.protect == 0) {
                return Err("a frame of a page that is not committed");
            }
        }
        for m in self.tlb.iter().flatten() {
            let frame = self.frame_of(m.vpn);
            let same = match m.source {
                Source::Frame(i) => frame == Some(i.into()),
                _ => frame.is_none(),
            };
            if !same || self.seg(m.vpn).is_none_or(|s| s.protect != m.protect) {
                return Err("a stale translation");
            }
        }
        let readable = |page: u32, frame: Option<usize>| {
            self.frame_of(page) == frame
                && self.seg(page).is_some_and(|s| s.protect != 0 && s.protect & GUARD == 0)
        };
        for n in self.reads.iter().chain(&self.writes).filter(|n| n.frame != u32::MAX) {
            let page = (u64::from(n.high) << 32 | u64::from(n.low)) >> 12;
            if !readable(page as u32, Some(n.frame as usize)) {
                return Err("a stale page at hand");
            }
        }
        for n in self.code.iter().chain([&self.file]).filter(|n| n.base != 0) {
            if !readable((n.base >> 12) as u32, None) {
                return Err("a stale page of the file at hand");
            }
        }
        Ok(())
    }

    // --- The memory system calls ----------------------------------------

    /// NtAllocateVirtualMemory: (base, size) as it rounds them.
    pub fn allocate(
        &mut self,
        base: u64,
        size: u64,
        kind: u32,
        protect: u32,
    ) -> Result<(u64, u64), u32> {
        let wanted = kind & !MEM_TOP_DOWN;
        let protect = valid_protect(protect).ok_or(STATUS_INVALID_PAGE_PROTECTION)?;
        if wanted == 0
            || wanted & !(MEM_COMMIT | MEM_RESERVE | MEM_RESET) != 0
            || (wanted & MEM_RESET != 0 && wanted != MEM_RESET)
        {
            let reset = wanted & MEM_RESET != 0; // it goes alone
            return Err(if reset { STATUS_INVALID_PARAMETER } else { STATUS_INVALID_PARAMETER_5 });
        }
        let end = base.checked_add(size).ok_or(STATUS_INVALID_PARAMETER_4)?;
        if size == 0 || end > USER_TOP {
            return Err(STATUS_INVALID_PARAMETER_4);
        }
        let end = vpn(end + 0xfff).ok_or(STATUS_NO_MEMORY)?;
        let committed = if wanted & MEM_COMMIT != 0 { protect } else { 0 };
        if wanted == MEM_RESET {
            let start = (base >> 12) as u32;
            let there = self.in_one_allocation(start, end);
            let there = there.filter(|_| base.is_multiple_of(PAGE as u64));
            let there = there.ok_or(STATUS_CONFLICTING_ADDRESSES)?;
            // Nobody needs the bytes any more: the frames are free, and the
            // pages, still committed, zeros.
            if there.kind == Kind::Private && there.alloc != KUSER {
                self.code_changes(start, end);
                self.drop_frames(start, end);
                self.forget_translations();
            }
            return Ok((base, u64::from(end - start) << 12));
        }
        if wanted & MEM_RESERVE != 0 || base == 0 {
            let (start, end) = if base == 0 {
                let start = self.find_free(end).ok_or(STATUS_NO_MEMORY)?;
                (start, start + end)
            } else {
                ((base >> 16 << 4) as u32, end)
            };
            if start < 0x10 {
                return Err(STATUS_INVALID_PARAMETER);
            }
            if !self.is_free(start, end) {
                return Err(STATUS_CONFLICTING_ADDRESSES);
            }
            self.room_for(1)?;
            self.map(start, end - start, start, protect, committed, Kind::Private);
            return Ok((u64::from(start) << 12, u64::from(end - start) << 12));
        }
        let start = (base >> 12) as u32;
        match self.in_one_allocation(start, end) {
            // KUSER_SHARED_DATA stays the kernel's.
            Some(s) if s.kind == Kind::Private && s.alloc != KUSER => {}
            Some(s) if s.kind != Kind::Private => return Err(self.commit_in_view(&s, protect)),
            _ => return Err(STATUS_CONFLICTING_ADDRESSES),
        }
        self.room(start, end)?;
        self.set(start, end, committed);
        Ok((u64::from(start) << 12, u64::from(end - start) << 12))
    }

    fn map(
        &mut self,
        start: u32,
        pages: u32,
        alloc: u32,
        alloc_protect: u16,
        protect: u16,
        kind: Kind,
    ) {
        let at = self.first_after(start);
        self.insert(at, Seg { start, pages, alloc, alloc_protect, protect, kind });
        self.forget_translations();
    }

    /// NtFreeVirtualMemory.
    pub fn free(&mut self, base: u64, size: u64, kind: u32) -> Result<(u64, u64), u32> {
        if kind != MEM_DECOMMIT && kind != MEM_RELEASE {
            return Err(STATUS_INVALID_PARAMETER_4);
        }
        let start = vpn(base).ok_or(STATUS_INVALID_PARAMETER)?;
        let seg = *self.seg(start).ok_or(STATUS_MEMORY_NOT_ALLOCATED)?;
        if seg.kind != Kind::Private || start == KUSER {
            return Err(STATUS_UNABLE_TO_DELETE_SECTION);
        }
        let end = if size == 0 {
            if start != seg.alloc {
                return Err(STATUS_FREE_VM_NOT_AT_BASE);
            }
            self.segs().iter().filter(|s| s.alloc == seg.alloc).map(Seg::end).max().unwrap_or(start)
        } else {
            let end = base.checked_add(size).and_then(|e| e.checked_add(0xfff));
            end.and_then(vpn).ok_or(STATUS_INVALID_PARAMETER)?
        };
        self.in_one_allocation(start, end).ok_or(STATUS_UNABLE_TO_FREE_VM)?;
        self.room(start, end)?;
        self.set(start, end, 0);
        if kind == MEM_RELEASE {
            self.split(start);
            self.split(end);
            while let Some(i) = self.segs().iter().position(|s| s.start >= start && s.end() <= end)
            {
                self.remove(i);
            }
            // What is left above is an allocation of its own.
            for s in &mut self.segs[..self.count] {
                if s.alloc == seg.alloc && s.start >= end {
                    s.alloc = end;
                }
            }
            self.changed();
        }
        Ok((u64::from(start) << 12, u64::from(end - start) << 12))
    }

    /// NtProtectVirtualMemory: (base, size, the first page's old protection).
    pub fn protect(&mut self, base: u64, size: u64, new: u32) -> Result<(u64, u64, u32), u32> {
        let private = valid_protect(new);
        let mut new = store::valid_in_view(new)?;
        let end = base.checked_add(size).and_then(|e| e.checked_add(0xfff));
        let end = end.and_then(vpn).ok_or(STATUS_INVALID_PARAMETER)?;
        let start = (base >> 12) as u32;
        if size == 0 {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let first = self.in_one_allocation(start, end).ok_or(STATUS_CONFLICTING_ADDRESSES)?;
        let from = self.first_after(start);
        if self.segs()[from..].iter().any(|s| s.start < end && s.protect == 0) {
            return Err(STATUS_NOT_COMMITTED);
        }
        // KUSER_SHARED_DATA stays the kernel's.
        if start <= KUSER && end > KUSER {
            return Err(STATUS_INVALID_PAGE_PROTECTION);
        }
        if first.kind == Kind::Private {
            private.ok_or(STATUS_INVALID_PAGE_PROTECTION)?;
        } else {
            new = store::view_protection(&first, new)?;
        }
        let old = self.shown_protect(&first, start);
        self.room(start, end)?;
        self.set(start, end, new);
        Ok((u64::from(start) << 12, u64::from(end - start) << 12, old.into()))
    }

    /// NtQueryVirtualMemory's MemoryBasicInformation.
    pub fn query(&self, addr: u64) -> Result<Region, u32> {
        if addr >= USER_TOP {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let base = addr >> 12 << 12;
        let page = (addr >> 12).min(u64::from(u32::MAX)) as u32;
        let i = self.first_after(page);
        let Some(s) = self.segs().get(i).filter(|s| s.start <= page) else {
            let end = self.segs().get(i).map_or(USER_TOP, |s| u64::from(s.start) << 12);
            return Ok(Region {
                base,
                alloc: 0,
                alloc_protect: 0,
                size: end - base,
                state: MEM_FREE,
                protect: NOACCESS.into(),
                kind: 0,
            });
        };
        // Neighbours in the same state are one segment (`changed`), but for
        // the pages of it that were copied on a write.
        Ok(Region {
            base,
            alloc: u64::from(s.alloc) << 12,
            alloc_protect: s.alloc_protect.into(),
            size: (u64::from(self.shown_end(s, page)) << 12) - base,
            state: if s.protect == 0 { MEM_RESERVE } else { MEM_COMMIT },
            protect: self.shown_protect(s, page).into(),
            kind: match s.kind {
                Kind::Private | Kind::Elf => 0x2_0000,
                Kind::Data { .. } => 0x4_0000,
                Kind::Image { .. } => 0x100_0000,
            },
        })
    }

    // --- What the kernel maps --------------------------------------------

    /// KUSER_SHARED_DATA, and the program's image next to it.
    pub fn load(&mut self, program: u8) -> Result<View, u32> {
        self.map(KUSER, 1, KUSER, READONLY, READONLY, Kind::Private);
        self.map_image(program, 0)
    }

    /// The page at `addr` was a guard page: it is an ordinary one from now
    /// on (Windows' one-shot guard). False: it was none.
    pub fn take_guard(&mut self, addr: u64) -> bool {
        let Some(page) = vpn(addr) else { return false };
        match self.seg(page).copied() {
            Some(s) if s.protect & GUARD != 0 && self.room(page, page + 1).is_ok() => {
                self.set(page, page + 1, s.protect & !GUARD);
                true
            }
            _ => false,
        }
    }

    // --- Access ------------------------------------------------------------

    fn mapping(&mut self, page: u32) -> Option<Mapping<'a>> {
        if let Some(m) = self.tlb[slot(page)]
            && m.vpn == page
        {
            return Some(m);
        }
        let seg = *self.seg(page).filter(|s| s.protect != 0)?;
        let (source, own) = if let Some(i) = self.owner.iter().position(|&o| o == page) {
            (Source::Frame(i as u8), self.clean >> i & 1 == 0)
        } else if page == KUSER && seg.alloc == KUSER {
            (Source::Kuser, false)
        } else {
            match seg.kind {
                Kind::Private => (Source::File(&[]), false),
                Kind::Elf => (Source::File(self.elf.as_ref().map_or(&[], |i| i.page(page))), false),
                _ => self.view_source(&seg, page)?,
            }
        };
        let m = Mapping { vpn: page, protect: seg.protect, own, source };
        self.tlb[slot(page)] = Some(m);
        Some(m)
    }

    fn check(&mut self, addr: u64, access: Access) -> Result<Mapping<'a>, MemFault> {
        let mapping = vpn(addr).filter(|&v| v != 0).and_then(|v| self.mapping(v));
        let allowed = |p: u16| {
            p & GUARD == 0
                && match access {
                    Access::Read => p & 0xff != NOACCESS,
                    Access::Write => p & 0xcc != 0,
                    Access::Execute => p & EXECUTABLE != 0,
                }
        };
        match mapping {
            Some(m) if allowed(m.protect) => Ok(m),
            m => Err(MemFault {
                addr,
                present: m.is_some(),
                write: access == Access::Write,
                fetch: access == Access::Execute,
            }),
        }
    }

    /// The frame of a page about to be written, its own copy, and whether
    /// it can be executed.
    fn frame_for_write(&mut self, addr: u64) -> Result<(usize, bool), MemFault> {
        let m = self.check(addr, Access::Write)?;
        let code = m.protect & EXECUTABLE != 0;
        let frame = match m.source {
            Source::Frame(i) if m.own => i.into(),
            _ => self.own_frame(addr, &m)?,
        };
        Ok((frame, code))
    }

    fn copy_from(&self, m: &Mapping<'a>, offset: usize, out: &mut [u8]) {
        match m.source {
            Source::Frame(i) => {
                out.copy_from_slice(&self.frames[usize::from(i)][offset..offset + out.len()]);
            }
            Source::File(file) => {
                let have = file.get(offset..).unwrap_or(&[]);
                let n = have.len().min(out.len());
                out[..n].copy_from_slice(&have[..n]);
                out[n..].fill(0);
            }
            Source::Kuser => crate::kernel::kuser(self.now, self.frames(), offset, out),
        }
    }

    pub fn read(&mut self, addr: u64, out: &mut [u8]) -> Result<(), MemFault> {
        self.read_as(addr, out, Access::Read).1.map_or(Ok(()), Err)
    }

    /// Reads up to `out.len()` bytes: how many, and the fault that ended it.
    fn read_as(&mut self, addr: u64, out: &mut [u8], how: Access) -> (usize, Option<MemFault>) {
        let mut done = 0;
        while done < out.len() {
            let at = addr.wrapping_add(done as u64);
            let m = match self.check(at, how) {
                Ok(m) => m,
                Err(f) => return (done, Some(f)),
            };
            let offset = at as usize % PAGE;
            let n = (PAGE - offset).min(out.len() - done);
            self.copy_from(&m, offset, &mut out[done..done + n]);
            done += n;
        }
        (done, None)
    }

    pub fn fetch(&mut self, addr: u64, out: &mut [u8]) -> (usize, Option<MemFault>) {
        self.read_as(addr, out, Access::Execute)
    }

    /// Writes all of `data` or, when any page refuses, nothing.
    pub fn write(&mut self, addr: u64, data: &[u8]) -> Result<(), MemFault> {
        let offset = addr as usize % PAGE;
        if offset + data.len() > PAGE {
            // The first page that refuses is the fault's.
            self.frame_for_write(addr)?;
            let mut at = PAGE - offset;
            while at < data.len() {
                self.frame_for_write(addr.wrapping_add(at as u64))?;
                at += PAGE;
            }
        }
        let mut done = 0;
        while done < data.len() {
            let at = addr.wrapping_add(done as u64);
            let (frame, code) = self.frame_for_write(at)?;
            let offset = at as usize % PAGE;
            let n = (PAGE - offset).min(data.len() - done);
            self.frames[frame][offset..offset + n].copy_from_slice(&data[done..done + n]);
            if code {
                if let Some(cache) = &mut self.cache {
                    cache.written(at, n);
                }
                if let Some(t) = &mut self.translator {
                    t.jit.written(self.frames, at, n);
                }
            }
            if let Some(store) = store::store_of(self.owner[frame]) {
                self.store_changes(store); // it shows elsewhere too
            }
            done += n;
        }
        Ok(())
    }

    // --- The interpreter's short way (`x64emu::Local`) ----------------------

    /// The bytes at `addr` if they lie in a row somewhere and may be read.
    /// No fault is lost: who gets None asks `read` (`write`, `fetch`).
    #[inline(always)]
    pub fn at<const N: usize>(&mut self, addr: u64) -> Option<&[u8; N]> {
        let near = self.reads[near_slot(addr)];
        let Some(offset) = near.offset::<N>(addr) else { return self.at_far(addr) };
        self.frames.get(near.frame as usize)?[offset..].first_chunk()
    }

    #[inline(never)]
    fn at_far<const N: usize>(&mut self, addr: u64) -> Option<&[u8; N]> {
        if let Some(bytes) = self.file.get(addr) {
            return Some(bytes);
        }
        let m = self.check(addr, Access::Read).ok()?;
        let base = addr & !(PAGE as u64 - 1);
        match m.source {
            Source::File(bytes) => {
                self.file = NearFile { base, bytes };
                self.file.get(addr)
            }
            Source::Frame(i) => {
                let near = Near { low: base as u32, high: (base >> 32) as u32, frame: i.into() };
                self.reads[near_slot(addr)] = near;
                self.frames.get(usize::from(i))?[near.offset::<N>(addr)?..].first_chunk()
            }
            Source::Kuser => None,
        }
    }

    #[inline(always)]
    pub fn at_mut<const N: usize>(&mut self, addr: u64) -> Option<&mut [u8; N]> {
        let near = self.writes[near_slot(addr)];
        let Some(offset) = near.offset::<N>(addr) else { return self.at_mut_far(addr) };
        self.frames.get_mut(near.frame as usize)?[offset..].first_chunk_mut()
    }

    #[inline(never)]
    fn at_mut_far<const N: usize>(&mut self, addr: u64) -> Option<&mut [u8; N]> {
        let m = self.check(addr, Access::Write).ok()?;
        let Source::Frame(i) = m.source else { return None };
        let shared = store::store_of(self.owner[usize::from(i)]);
        if m.protect & EXECUTABLE != 0 || !m.own || shared.is_some_and(|s| self.runs(s)) {
            return None;
        }
        let base = addr & !(PAGE as u64 - 1);
        let near = Near { low: base as u32, high: (base >> 32) as u32, frame: i.into() };
        self.writes[near_slot(addr)] = near;
        self.frames.get_mut(usize::from(i))?[near.offset::<N>(addr)?..].first_chunk_mut()
    }

    pub fn code<const N: usize>(&mut self, rip: u64) -> Option<&[u8; N]> {
        self.decoded = self.decoded.wrapping_add(1);
        let slot = near_slot(rip) % NEAR_CODE;
        if let Some(bytes) = self.code[slot].get(rip) {
            return Some(bytes);
        }
        let m = self.check(rip, Access::Execute).ok()?;
        match m.source {
            Source::File(bytes) => {
                self.code[slot] = NearFile { base: rip & !(PAGE as u64 - 1), bytes };
                self.code[slot].get(rip)
            }
            Source::Frame(i) => {
                self.frames.get(usize::from(i))?[rip as usize % PAGE..].first_chunk()
            }
            Source::Kuser => None,
        }
    }

    #[inline(always)]
    pub fn cached(&self, rip: u64) -> Option<&Decoded> {
        self.cache.as_ref()?.get(rip)
    }

    pub fn keep(&mut self, decoded: Decoded) {
        if let Some(cache) = &mut self.cache {
            cache.put(decoded);
        }
    }

    // --- Generated code (`x64thumb::Host`) ----------------------------------

    /// What the program's code is run with, from its start on.
    pub fn code_with(&mut self, code: Code<'a>) {
        (self.cache, self.translator) = (code.cache, code.translator);
        if let Some(cache) = &mut self.cache {
            cache.clear(); // another program's
        }
        if let Some(t) = &mut self.translator {
            let [pool, jit] = t.processor.places(self.frames, t.jit);
            if !t.jit.reset(pool, jit) {
                self.translator = None;
            } else {
                t.processor.prepare(t.jit);
            }
        }
    }

    #[inline(always)]
    pub fn jit(&mut self) -> Option<(&mut Jit, &mut [Page])> {
        self.translator.as_mut().map(|t| (&mut *t.jit, &mut *self.frames))
    }

    pub fn enter(&mut self, cpu: &mut Cpu) {
        if let Some(t) = &mut self.translator {
            t.processor.enter(t.jit, self.frames, cpu);
        }
    }

    /// A frame nothing uses, for code.
    pub fn code_frame(&mut self) -> Option<usize> {
        let i = self.owner[..self.frames()].iter().position(|&o| o == 0)?;
        self.owner[i] = CODE;
        Some(i)
    }

    /// Where the processor finds the page of `addr`: as `at` and `at_mut`
    /// would give it.
    pub fn reach(&mut self, addr: u64, write: bool) -> Option<u32> {
        let frame = if write {
            self.frame_at_hand(addr)?
        } else {
            match self.check(addr, Access::Read).ok()?.source {
                Source::Frame(i) => i.into(),
                Source::File(bytes) => {
                    // (Memory nobody has written.)
                    let bytes = if bytes.is_empty() { &ZEROS[..] } else { bytes };
                    let t = self.translator.as_ref().filter(|_| bytes.len() == PAGE)?;
                    return t.processor.place(bytes);
                }
                Source::Kuser => return None,
            }
        };
        let t = self.translator.as_ref()?;
        let [pool, _] = t.processor.places(self.frames, t.jit);
        Some(pool.wrapping_add((frame * PAGE) as u32))
    }

    /// The frame of a page `at_mut` gives.
    fn frame_at_hand(&mut self, addr: u64) -> Option<usize> {
        self.at_mut::<1>(addr)?;
        Some(self.writes[near_slot(addr)].frame as usize)
    }

    /// `x64emu::Bus::copy`: within a page on both sides, as far as the
    /// copy does not read what it wrote.
    pub fn copy(&mut self, to: u64, from: u64, len: usize, unit: usize) -> usize {
        let (at, offset) = (to as usize % PAGE, from as usize % PAGE);
        let mut n = len.min(PAGE - at).min(PAGE - offset);
        if to > from {
            n = n.min((to - from).min(PAGE as u64) as usize);
        }
        n = n / unit * unit;
        if n == 0 {
            return 0;
        }
        let Some(target) = self.frame_at_hand(to) else { return 0 };
        let Ok(m) = self.check(from, Access::Read) else { return 0 };
        match m.source {
            Source::Frame(i) => {
                let offset = usize::from(i) * PAGE + offset;
                let pool = self.frames.as_flattened_mut();
                pool.copy_within(offset..offset + n, target * PAGE + at);
            }
            Source::File(file) => {
                let Some(bytes) = file.get(offset..offset + n) else { return 0 };
                self.frames[target][at..at + n].copy_from_slice(bytes);
            }
            Source::Kuser => return 0,
        }
        n
    }

    /// `x64emu::Bus::fill`: within a page.
    pub fn fill(&mut self, to: u64, unit: &[u8], len: usize) -> usize {
        let at = to as usize % PAGE;
        let n = len.min(PAGE - at) / unit.len() * unit.len();
        let Some(target) = self.frame_at_hand(to).filter(|_| n != 0) else { return 0 };
        let target = &mut self.frames[target][at..at + n];
        if unit.iter().all(|b| *b == unit[0]) {
            target.fill(unit[0]);
        } else {
            target.chunks_exact_mut(unit.len()).for_each(|t| t.copy_from_slice(unit));
        }
        n
    }
}
