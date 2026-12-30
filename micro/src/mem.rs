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

use crate::pe::Image;
use x64emu::MemFault;

mod store;
use store::{MAX_STORES, Store};
pub use store::{Mapped, Use, View, view_allowed};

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
const TLB: usize = 32;

pub const NOACCESS: u16 = 0x01;
pub const READONLY: u16 = 0x02;
pub const READWRITE: u16 = 0x04;
pub const WRITECOPY: u16 = 0x08;
pub const EXECUTE_READ: u16 = 0x20;
pub const EXECUTE_WRITECOPY: u16 = 0x80;
pub const GUARD: u16 = 0x100;

pub const MEM_COMMIT: u32 = 0x1000;
pub const MEM_RESERVE: u32 = 0x2000;
const MEM_DECOMMIT: u32 = 0x4000;
const MEM_RELEASE: u32 = 0x8000;
const MEM_FREE: u32 = 0x1_0000;
const MEM_RESET: u32 = 0x8_0000;
const MEM_TOP_DOWN: u32 = 0x10_0000;

use crate::kernel::status::*;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Private,
    /// The program's own image.
    Image,
    /// A data view: `first` is its offset in 64 KiB.
    Data {
        store: u8,
        first: u16,
    },
    /// A view of the image in a file.
    ImageView {
        store: u8,
    },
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
    /// The program's file; past these bytes, zeros.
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
    frames: &'a mut [Page],
    owner: [u32; MAX_FRAMES],
    /// Frames of image pages no write has reached: a bit each (`store`).
    clean: u128,
    stores: [Store<'a>; MAX_STORES],
    used: usize,
    pub peak: usize,
    segs: [Seg; MAX_SEGS],
    count: usize,
    tlb: [Option<Mapping<'a>>; TLB],
    /// The program, then its DLL.
    images: [Option<Image<'a>>; 2],
    /// The time KUSER_SHARED_DATA shows (100 ns since the start).
    pub now: u64,
    pub out_of_memory: bool,
}

fn slot(vpn: u32) -> usize {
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
    pub fn new(frames: &'a mut [Page]) -> Self {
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
            images: [None; 2],
            now: 0,
            out_of_memory: false,
        }
    }

    pub fn frames(&self) -> usize {
        self.frames.len().min(MAX_FRAMES)
    }

    /// Page frames in use now.
    pub fn used(&self) -> usize {
        self.used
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

    /// Sets the pages' protection (0: reserved, their contents gone).
    fn set(&mut self, start: u32, end: u32, protect: u16) {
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
        self.tlb = [None; TLB];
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
        let held = |o: &&u32| **o != 0;
        if self.used != self.owner.iter().filter(held).count() {
            return Err("the count of frames in use is wrong");
        }
        for (i, o) in self.owner.iter().enumerate().filter(|(_, o)| held(o)) {
            if self.owner[..i].contains(o) {
                return Err("a page with two frames");
            }
            // (A store's pages are `audit`'s.)
            if *o & store::STORE == 0 && self.seg(*o).is_none_or(|s| s.protect == 0) {
                return Err("a frame of a page that is not committed");
            }
        }
        for m in self.tlb.iter().flatten() {
            let frame = self.owner.iter().position(|&o| o == m.vpn);
            let same = match m.source {
                Source::Frame(i) if self.owner[usize::from(i)] & store::STORE != 0 => {
                    frame.is_none()
                }
                Source::Frame(i) => frame == Some(i.into()),
                _ => frame.is_none(),
            };
            if !same || self.seg(m.vpn).is_none_or(|s| s.protect != m.protect) {
                return Err("a stale translation");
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
            if !base.is_multiple_of(PAGE as u64) || self.in_one_allocation(start, end).is_none() {
                return Err(STATUS_CONFLICTING_ADDRESSES);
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
            Some(s) if s.kind == Kind::Private => return Err(STATUS_CONFLICTING_ADDRESSES),
            Some(s) => return Err(self.commit_in_view(&s, protect)),
            None => return Err(STATUS_CONFLICTING_ADDRESSES),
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
        self.tlb = [None; TLB];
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
                Kind::Private => 0x2_0000,
                Kind::Data { .. } => 0x4_0000,
                Kind::Image | Kind::ImageView { .. } => 0x100_0000,
            },
        })
    }

    // --- What the kernel maps --------------------------------------------

    /// Maps an image where it asks to be: the program's (and
    /// KUSER_SHARED_DATA), then its DLL's.
    pub fn load(&mut self, image: Image<'a>) -> Result<(), &'static str> {
        const BAD: &str = "its image does not fit the address space";
        let start = vpn(image.base).ok_or(BAD)?;
        let pages = image.size.div_ceil(PAGE as u32);
        let end = start.checked_add(pages).filter(|&e| u64::from(e) <= MAX_VPN).ok_or(BAD)?;
        let slot = self.images.iter().position(Option::is_none).ok_or("one image too many")?;
        if slot == 0 {
            self.map(KUSER, 1, KUSER, READONLY, READONLY, Kind::Private);
        }
        if !self.is_free(start, end) {
            return Err(BAD);
        }
        self.room_for(1).map_err(|_| BAD)?;
        self.map(start, pages, start, EXECUTE_WRITECOPY, READONLY, Kind::Image);
        for s in image.sections() {
            self.room_for(2).map_err(|_| "it has too many sections")?;
            let from = start + (s.rva >> 12);
            self.set(from, from + s.size.div_ceil(PAGE as u32), section_protect(s.flags));
        }
        self.images[slot] = Some(image);
        Ok(())
    }

    /// The loader's: gives pages back the protection they had.
    pub fn reprotect(&mut self, base: u64, size: u64, old: u32) {
        let start = (base >> 12) as u32;
        self.set(start, start + (size >> 12) as u32, old as u16);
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
        } else if page == KUSER {
            (Source::Kuser, false)
        } else {
            match seg.kind {
                Kind::Private => (Source::File(&[]), false),
                Kind::Image => {
                    let base = u64::from(seg.alloc) << 12;
                    let image = self.images.iter().flatten().find(|i| i.base == base);
                    let bytes = image.map_or(&[][..], |i| i.page((page - seg.alloc) << 12));
                    (Source::File(bytes), false)
                }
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
                    Access::Execute => p & 0xf0 != 0,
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

    /// The frame of a page about to be written: its own copy.
    fn frame_for_write(&mut self, addr: u64) -> Result<usize, MemFault> {
        let m = self.check(addr, Access::Write)?;
        match m.source {
            Source::Frame(i) if m.own => Ok(i.into()),
            _ => self.own_frame(addr, &m),
        }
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
            let frame = self.frame_for_write(at)?;
            let offset = at as usize % PAGE;
            let n = (PAGE - offset).min(data.len() - done);
            self.frames[frame][offset..offset + n].copy_from_slice(&data[done..done + n]);
            done += n;
        }
        Ok(())
    }
}
