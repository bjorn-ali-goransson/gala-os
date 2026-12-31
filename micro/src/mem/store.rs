//! What files and sections hold, and the views of it.
//!
//! A `Store` is a run of bytes: a file's contents or a page-file section's.
//! Its first contents may be in flash; a page of it takes a frame of the
//! program's pool once it is written, through NtWriteFile or through any
//! view, and then every view and every read sees that frame. A copy-on-write
//! page a view has written is the view's own: a frame that belongs to the
//! address, as private memory's do.
//!
//! An image view's page is read from the file in place when the file has it
//! whole in flash and nothing in it depends on the address. Otherwise it is
//! put together in a frame of the view at its first touch (`clean`: the
//! view still shows it as not written).

use super::*;

/// In `owner`: a page of a store, not of the address space.
const STORE: u32 = 1 << 31;
pub(super) const MAX_STORES: usize = 32;
/// Frames that files do not take: a program whose disk is full can still
/// say so.
const SPARE: usize = 4;
/// The most sections of an image (Windows' own limit), and the longest
/// table of relocations that is read (it is walked for each page).
const MAX_SECTIONS: u16 = 96;
const MAX_RELOCS: u32 = 0x1_0000;

/// Who holds a store. It ends with the last of them.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Use {
    /// The file's name.
    File,
    /// A data section of so many bytes, or a view of one.
    Data(u32),
    /// An image section, or a view of one.
    Image,
}

#[derive(Clone, Copy)]
pub(super) struct Store<'a> {
    /// The contents in flash; the rest is zeros.
    base: &'a [u8],
    size: u32,
    /// The largest data section made of it: while one lives, the contents
    /// stay at least that long.
    floor: u32,
    /// A file's (it may outlive the name), not the page file's.
    file: bool,
    named: bool,
    maps: u8,
    images: u8,
}

impl Store<'_> {
    pub(super) const FREE: Self =
        Store { base: &[], size: 0, floor: 0, file: false, named: false, maps: 0, images: 0 };

    fn is_free(&self) -> bool {
        !self.named && self.maps == 0 && self.images == 0
    }
}

/// A view as it was mapped.
pub struct View {
    pub base: u64,
    pub size: u64,
    /// Success, or Windows' remark about an image.
    pub status: u32,
}

/// What is needed of the headers of an image in a store. They are read
/// again for each page: they take no RAM, and a file that changed under its
/// image cannot do harm.
struct Head {
    base: u64,
    size: u32,
    headers: u32,
    sections: u32,
    count: u16,
    relocs: (u32, u32),
    /// Where a 32-bit image's base is in the file, else 0.
    base32_at: u32,
    movable: bool,
}

fn key(store: u8, page: u32) -> u32 {
    STORE | u32::from(store) << 20 | page
}

/// Whether an `owner` is a store's page.
pub(super) fn is_page(owner: u32) -> bool {
    owner & STORE != 0
}

/// The store whose page an `owner` is.
pub(super) fn store_of(owner: u32) -> Option<u8> {
    is_page(owner).then_some((owner >> 20) as u8 & 0x7f)
}

fn page_of(at: u32) -> u32 {
    at / PAGE as u32
}

/// (read, write, execute) of a valid protection.
fn access_of(protect: u16) -> (bool, bool, bool) {
    (protect & 0xee != 0, protect & 0xcc != 0, protect & 0xf0 != 0)
}

fn copies(protect: u16) -> bool {
    matches!(protect & 0xff, WRITECOPY | EXECUTE_WRITECOPY)
}

/// Whether what `max` allows includes what `want` does.
pub(super) fn within(want: u16, max: u16) -> bool {
    let (want, have) = (access_of(want), access_of(max));
    (!want.0 || have.0 || have.2) && (!want.1 || have.1) && (!want.2 || have.2)
}

/// NtProtectVirtualMemory in a view: what it was mapped with is the most
/// its pages can be given, and the writable pages of an image are copies.
pub(super) fn view_protection(seg: &Seg, new: u16) -> Result<u16, u32> {
    if new & 0x600 != 0 {
        return Err(STATUS_INVALID_PARAMETER_4); // caching is for private memory
    }
    let writable = matches!(new & 0xff, 0x04 | 0x40);
    let copy = copies(seg.alloc_protect);
    let image = !matches!(seg.kind, Kind::Data { .. });
    if !within(new, seg.alloc_protect) || (copy && !image && writable) {
        return Err(STATUS_SECTION_PROTECTION);
    }
    Ok(if copy && writable { new & !0xff | (new & 0xff) << 1 } else { new })
}

impl<'a> Space<'a> {
    /// The frame that shows at `page`: its own, or its view's store's.
    pub(super) fn frame_of(&self, page: u32) -> Option<usize> {
        let own = self.owner.iter().position(|&o| o == page);
        own.or_else(|| match self.seg(page)?.kind {
            Kind::Data { store, first } => {
                self.store_frame(store, u32::from(first) * 16 + (page - self.seg(page)?.alloc))
            }
            _ => None,
        })
    }

    /// Whether every hold on a store is a section's or a view's; `sections`
    /// says how many hold it for its data and for an image.
    pub fn holds_consistent(
        &self,
        sections: impl Fn(u8) -> [usize; 2],
    ) -> Result<(), &'static str> {
        for (n, s) in (0..).zip(&self.stores) {
            let views = |image: bool| {
                let is = move |s: &&Seg| match s.kind {
                    Kind::Data { store, .. } => !image && store == n,
                    Kind::Image { store } => image && store == n,
                    Kind::Private | Kind::Elf => false,
                };
                self.segs().iter().filter(is).filter(|s| s.start == s.alloc).count()
            };
            let [data, image] = sections(n);
            if usize::from(s.maps) != data + views(false) {
                return Err("a store's data sections and views are miscounted");
            }
            if usize::from(s.images) != image + views(true) {
                return Err("a store's image sections and views are miscounted");
            }
            if s.is_free() && self.owner.iter().any(|&o| o >= key(n, 0) && o < key(n + 1, 0)) {
                return Err("a frame of a store that is gone");
            }
        }
        Ok(())
    }

    /// Whether a page of a store can be executed in some view of it.
    pub(super) fn runs(&self, of: u8) -> bool {
        self.segs().iter().any(|s| {
            s.protect & EXECUTABLE != 0
                && matches!(s.kind, Kind::Data { store, .. } | Kind::Image { store } if store == of)
        })
    }

    /// A store's bytes are others now: what was decoded of them is gone.
    pub(super) fn store_changes(&mut self, store: u8) {
        if (self.cache.is_some() || self.translator.is_some()) && self.runs(store) {
            self.forget_code();
        }
    }

    // --- Contents --------------------------------------------------------

    /// A store for a file (its bytes in flash) or a page-file section.
    pub fn new_store(&mut self, base: &'a [u8], size: u32, hold: Use) -> Option<u8> {
        let i = self.stores.iter().position(Store::is_free)?;
        self.stores[i] = Store { base, size, file: hold == Use::File, ..Store::FREE };
        self.hold(i as u8, hold);
        Some(i as u8)
    }

    pub fn hold(&mut self, store: u8, by: Use) {
        let s = &mut self.stores[usize::from(store)];
        match by {
            Use::File => s.named = true,
            // Sections are objects and views segments: far fewer than 255.
            Use::Data(size) => {
                s.maps += 1;
                s.floor = s.floor.max(size);
            }
            Use::Image => s.images += 1,
        }
    }

    pub fn let_go(&mut self, store: u8, by: Use) {
        let s = &mut self.stores[usize::from(store)];
        match by {
            Use::File => s.named = false,
            Use::Data(_) => {
                s.maps = s.maps.saturating_sub(1);
                if s.maps == 0 {
                    s.floor = 0;
                }
            }
            Use::Image => s.images = s.images.saturating_sub(1),
        }
        if s.is_free() {
            *s = Store::FREE;
            self.drop_frames(key(store, 0), key(store + 1, 0));
            self.forget_translations();
        }
    }

    pub fn store_size(&self, store: u8) -> u32 {
        self.stores[usize::from(store)].size
    }

    /// Whether an image section or view is made of it.
    pub fn is_image(&self, store: u8) -> bool {
        self.stores[usize::from(store)].images > 0
    }

    pub fn free_frames(&self) -> usize {
        self.frames() - self.used
    }

    fn store_frame(&self, store: u8, page: u32) -> Option<usize> {
        let key = key(store, page);
        self.owner.iter().position(|&o| o == key)
    }

    /// The bytes in flash of a page of it.
    fn store_flash(&self, store: u8, page: u32) -> &'a [u8] {
        let base = self.stores[usize::from(store)].base;
        let at = page as usize * PAGE;
        base.get(at..base.len().min(at + PAGE)).unwrap_or(&[])
    }

    /// Its bytes from `at` on; what is past its end reads as zeros.
    pub fn store_read(&self, store: u8, at: u32, out: &mut [u8]) {
        out.fill(0);
        let have = self.store_size(store).saturating_sub(at) as usize;
        let have = have.min(out.len());
        let out = &mut out[..have];
        let mut done = 0;
        while done < out.len() {
            let from = at + done as u32;
            let offset = from as usize % PAGE;
            let n = (PAGE - offset).min(out.len() - done);
            let to = &mut out[done..done + n];
            if let Some(i) = self.store_frame(store, page_of(from)) {
                to.copy_from_slice(&self.frames[i][offset..offset + n]);
            } else {
                let flash = self.store_flash(store, page_of(from));
                let flash = flash.get(offset..).unwrap_or(&[]);
                let n = n.min(flash.len());
                to[..n].copy_from_slice(&flash[..n]);
            }
            done += n;
        }
    }

    /// Makes sure `len` bytes at `at` can be written: a write to a file
    /// happens whole or fails with a full disk.
    pub fn store_room(&self, store: u8, at: u32, len: u32) -> Result<(), u32> {
        let end = at.checked_add(len).ok_or(STATUS_DISK_FULL)?;
        if len == 0 {
            return Ok(());
        }
        let (first, last) = (page_of(at), page_of(end - 1));
        let free = self.free_frames().saturating_sub(SPARE);
        let pages = (last - first) as usize + 1;
        if pages > free + self.used {
            return Err(STATUS_DISK_FULL);
        }
        let have = (first..=last).filter(|&p| self.store_frame(store, p).is_some()).count();
        if pages - have > free { Err(STATUS_DISK_FULL) } else { Ok(()) }
    }

    /// Writes at `at`; it grows with it. `store_room` said there is room.
    pub fn store_write(&mut self, store: u8, at: u32, data: &[u8]) -> Result<(), u32> {
        let end = u32::try_from(data.len()).ok().and_then(|n| at.checked_add(n));
        let end = end.ok_or(STATUS_DISK_FULL)?;
        self.store_changes(store);
        if end > self.store_size(store) {
            self.set_store_size(store, end)?;
        }
        let mut done = 0;
        while done < data.len() {
            let to = at + done as u32;
            let offset = to as usize % PAGE;
            let n = (PAGE - offset).min(data.len() - done);
            let page = page_of(to);
            let i = match self.store_frame(store, page) {
                Some(i) => i,
                None => {
                    let flash = self.store_flash(store, page);
                    let i = self.new_frame(key(store, page)).ok_or(STATUS_DISK_FULL)?;
                    self.fill_frame(i, flash);
                    self.forget_translations();
                    i
                }
            };
            self.frames[i][offset..offset + n].copy_from_slice(&data[done..done + n]);
            done += n;
        }
        Ok(())
    }

    /// Cuts or grows (with zeros) a file.
    pub fn set_store_size(&mut self, store: u8, size: u32) -> Result<(), u32> {
        let s = self.stores[usize::from(store)];
        if size < s.floor || (s.images > 0 && size < s.size) {
            return Err(STATUS_USER_MAPPED_FILE);
        }
        // What the last page has past the end: cut off now, or written
        // there through a view and no part of the file.
        let end = s.size.min(size);
        if !(end as usize).is_multiple_of(PAGE)
            && let Some(i) = self.store_frame(store, page_of(end))
        {
            self.frames[i][end as usize % PAGE..].fill(0);
        }
        if size < s.size {
            let page = size.div_ceil(PAGE as u32);
            self.drop_frames(key(store, 0) + page, key(store + 1, 0));
        }
        let s = &mut self.stores[usize::from(store)];
        s.size = size;
        s.base = &s.base[..s.base.len().min(size as usize)];
        self.store_changes(store);
        self.forget_translations();
        Ok(())
    }

    // --- Frames ------------------------------------------------------------

    /// A free frame for `owner`; its contents are the caller's to write.
    fn new_frame(&mut self, owner: u32) -> Option<usize> {
        let limit = self.frames();
        let free = self.owner[..limit].iter().position(|&o| o == 0);
        // Else translated code makes room.
        let code = || self.translator.as_mut()?.jit.evict(self.frames);
        let i = free.or_else(code)?;
        self.owner[i] = owner;
        self.clean &= !(1 << i);
        self.used += 1;
        self.peak = self.peak.max(self.used);
        Some(i)
    }

    /// Gives the last frame away for good, and the rest is the program's:
    /// what was in it moves to a free one. Translated code makes room, as in
    /// `new_frame`. None: every frame is a page's.
    pub fn give_frame(&mut self) -> Option<&'a mut Page> {
        let last = self.frames().checked_sub(1)?;
        // Code cannot move: what is older than the last frame's goes too.
        while self.owner[last] == CODE {
            self.free_code()?;
        }
        if self.owner[last] != 0 {
            let free = self.owner[..last].iter().position(|&o| o == 0);
            let free = free.or_else(|| self.free_code())?;
            self.frames.copy_within(last..last + 1, free);
            self.owner[free] = core::mem::replace(&mut self.owner[last], 0);
            self.clean = self.clean & !(1 << free) | (self.clean >> last & 1) << free;
            self.clean &= !(1 << last);
            self.forget_translations();
        }
        // More than MAX_FRAMES are of no use to anybody.
        let frames = core::mem::take(&mut self.frames);
        let (rest, page) = frames.split_at_mut(last);
        self.frames = rest;
        page.first_mut()
    }

    /// Takes the oldest frame of translated code: a free one now.
    fn free_code(&mut self) -> Option<usize> {
        let i = self.translator.as_mut()?.jit.evict(self.frames)?;
        self.owner[i] = 0;
        Some(i)
    }

    fn fill_frame(&mut self, i: usize, bytes: &[u8]) {
        let (head, tail) = self.frames[i].split_at_mut(bytes.len());
        head.copy_from_slice(bytes);
        tail.fill(0);
    }

    /// The frame for a write to a page that has none of its own yet: the
    /// store's where the view writes to it, else a private copy.
    pub(super) fn own_frame(&mut self, addr: u64, m: &Mapping<'a>) -> Result<usize, MemFault> {
        let fault = MemFault { addr, present: true, write: true, fetch: false };
        let seg = *self.seg(m.vpn).ok_or(fault)?;
        let owner = match seg.kind {
            Kind::Data { store, first } if !copies(seg.protect) => {
                key(store, u32::from(first) * 16 + (m.vpn - seg.alloc))
            }
            _ => m.vpn,
        };
        if let Source::Frame(i) = m.source
            && self.owner[usize::from(i)] == owner
        {
            // A clean page of an image: from now on written.
            self.clean &= !(1 << i);
            self.tlb[slot(m.vpn)] = Some(Mapping { own: true, ..*m });
            return Ok(i.into());
        }
        let Some(i) = self.new_frame(owner) else {
            self.out_of_memory = true;
            return Err(fault);
        };
        match m.source {
            Source::Frame(from) => {
                let from = usize::from(from);
                self.frames.copy_within(from..from + 1, i);
            }
            Source::File(bytes) => self.fill_frame(i, bytes),
            Source::Kuser => self.fill_frame(i, &[]),
        }
        self.forget_near();
        if owner != m.vpn {
            self.forget_translations(); // other views show the page too
        }
        self.tlb[slot(m.vpn)] = Some(Mapping { own: true, source: Source::Frame(i as u8), ..*m });
        Ok(i)
    }

    // --- Views ---------------------------------------------------------------

    /// Whether the page of a view or image was copied by a write.
    fn copied(&self, page: u32) -> bool {
        let i = self.owner.iter().position(|&o| o == page);
        i.is_some_and(|i| self.clean >> i & 1 == 0)
    }

    /// The protection Windows shows for a page: a copy-on-write page that
    /// was written is an ordinary writable one.
    pub(super) fn shown_protect(&self, s: &Seg, page: u32) -> u16 {
        if copies(s.protect) && self.copied(page) {
            s.protect & !0xff | (s.protect & 0xff) >> 1
        } else {
            s.protect
        }
    }

    /// Where the pages end that show what `page` shows.
    pub(super) fn shown_end(&self, s: &Seg, page: u32) -> u32 {
        if !copies(s.protect) {
            return s.end();
        }
        if self.copied(page) {
            // One frame a page: this ends.
            (page + 1..s.end()).find(|&p| !self.copied(p)).unwrap_or(s.end())
        } else {
            let later = self.owner.iter().filter(|&&o| o > page && o < s.end());
            later.copied().filter(|&o| self.copied(o)).min().unwrap_or(s.end())
        }
    }

    /// MEM_COMMIT in a view, which is committed whole: a refusal, but a
    /// page-file section's says first what the view cannot be given.
    pub(super) fn commit_in_view(&self, seg: &Seg, protect: u16) -> u32 {
        match seg.kind {
            Kind::Data { store, .. } if !self.stores[usize::from(store)].file => {
                view_protection(seg, protect).err().unwrap_or(STATUS_ALREADY_COMMITTED)
            }
            _ => STATUS_ALREADY_COMMITTED,
        }
    }

    /// A free range for a view: at `base`, or anywhere (0).
    fn place(&self, base: u64, pages: u32) -> Result<u32, u32> {
        if base == 0 {
            return self.find_free(pages).ok_or(STATUS_NO_MEMORY);
        }
        if !base.is_multiple_of(0x1_0000) {
            return Err(STATUS_MAPPED_ALIGNMENT);
        }
        let start = vpn(base).ok_or(STATUS_INVALID_PARAMETER)?;
        let end = start.checked_add(pages).filter(|&e| u64::from(e) <= MAX_VPN);
        let end = end.ok_or(STATUS_INVALID_PARAMETER)?;
        if self.is_free(start, end) { Ok(start) } else { Err(STATUS_CONFLICTING_ADDRESSES) }
    }

    /// Maps `size` bytes (some, within the store) from `offset`, a multiple
    /// of 64 KiB.
    pub fn map_data(
        &mut self,
        store: u8,
        base: u64,
        offset: u32,
        size: u32,
        protect: u32,
    ) -> Result<View, u32> {
        let protect = valid_in_view(protect)?;
        if protect & 0x600 != 0 {
            return Err(STATUS_INVALID_PAGE_PROTECTION); // caching is for private memory
        }
        let pages = size.div_ceil(PAGE as u32);
        self.room_for(1)?;
        let start = self.place(base, pages)?;
        let kind = Kind::Data { store, first: (offset >> 16) as u16 };
        self.map(start, pages, start, protect, protect, kind);
        self.hold(store, Use::Data(0));
        Ok(View { base: u64::from(start) << 12, size: u64::from(pages) << 12, status: 0 })
    }

    /// Maps the image in `store`: at `base`, else where it wants to be, else
    /// anywhere.
    pub fn map_image(&mut self, store: u8, base: u64) -> Result<View, u32> {
        let head = self.head(store)?;
        let pages = head.size.div_ceil(PAGE as u32);
        self.room_for(1)?;
        let start = match self.place(if base == 0 { head.base } else { base }, pages) {
            Err(_) if base == 0 && head.movable => self.place(0, pages)?,
            place => place?,
        };
        let kind = Kind::Image { store };
        self.map(start, pages, start, EXECUTE_WRITECOPY, READONLY, kind);
        self.hold(store, Use::Image);
        for i in 0..head.count {
            let s = self.section(store, &head, i);
            let end = s.rva.saturating_add(s.size).div_ceil(PAGE as u32).min(pages);
            let from = page_of(s.rva);
            if from >= end {
                continue;
            }
            if let Err(e) = self.room_for(2) {
                self.unmap_view(u64::from(start) << 12)?;
                return Err(e);
            }
            self.set(start + from, start + end, section_protect(s.flags));
        }
        let at = u64::from(start) << 12;
        let status = match (head.base32_at != 0, at != head.base) {
            (true, _) => STATUS_IMAGE_MACHINE_TYPE_MISMATCH,
            (false, true) => STATUS_IMAGE_NOT_AT_BASE,
            (false, false) => STATUS_SUCCESS,
        };
        Ok(View { base: at, size: u64::from(pages) << 12, status })
    }

    /// NtUnmapViewOfSection: the view at `addr`.
    pub fn unmap_view(&mut self, addr: u64) -> Result<(), u32> {
        let seg = vpn(addr).and_then(|page| self.seg(page)).copied();
        let seg = seg.filter(|s| s.kind != Kind::Private).ok_or(STATUS_NOT_MAPPED_VIEW)?;
        while let Some(i) = self.segs().iter().position(|s| s.alloc == seg.alloc) {
            let s = self.segs[i];
            self.code_changes(s.start, s.end());
            self.drop_frames(s.start, s.end());
            self.remove(i);
        }
        self.forget_translations();
        match seg.kind {
            Kind::Data { store, .. } => self.let_go(store, Use::Data(0)),
            Kind::Image { store } => self.let_go(store, Use::Image),
            Kind::Private | Kind::Elf => {}
        }
        Ok(())
    }

    /// The store that is mapped at `addr`.
    pub fn mapped(&self, addr: u64) -> Option<u8> {
        match self.seg(vpn(addr)?)?.kind {
            Kind::Private | Kind::Elf => None,
            Kind::Data { store, .. } | Kind::Image { store } => Some(store),
        }
    }

    /// Where the bytes are of a page of a view that has no frame of its own,
    /// and whether a write may go straight there.
    pub(super) fn view_source(&mut self, seg: &Seg, page: u32) -> Option<(Source<'a>, bool)> {
        match seg.kind {
            Kind::Data { store, first } => {
                let at = u32::from(first) * 16 + (page - seg.alloc);
                Some(match self.store_frame(store, at) {
                    Some(i) => (Source::Frame(i as u8), !copies(seg.protect)),
                    None => (Source::File(self.store_flash(store, at)), false),
                })
            }
            Kind::Image { store } => self.image_source(store, seg.alloc, page),
            Kind::Private | Kind::Elf => None,
        }
    }

    // --- Images in files -------------------------------------------------------

    fn store_u16(&self, store: u8, at: u32) -> u16 {
        let mut b = [0; 2];
        self.store_read(store, at, &mut b);
        u16::from_le_bytes(b)
    }

    fn store_u32(&self, store: u8, at: u32) -> u32 {
        let mut b = [0; 4];
        self.store_read(store, at, &mut b);
        u32::from_le_bytes(b)
    }

    /// The headers of the image in `store` ("PE Format"), as far as a view
    /// needs them. A field past the end of the file reads as 0.
    fn head(&self, store: u8) -> Result<Head, u32> {
        const BAD: u32 = STATUS_INVALID_IMAGE_FORMAT;
        if self.store_u16(store, 0) != u16::from_le_bytes(*b"MZ") {
            return Err(STATUS_INVALID_IMAGE_NOT_MZ);
        }
        let pe = self.store_u32(store, 0x3c);
        // Far more than the headers' length: the additions below hold.
        if pe > 0x1000_0000 || self.store_u32(store, pe) != u32::from_le_bytes(*b"PE\0\0") {
            return Err(BAD);
        }
        let optional = pe + 24;
        let (pe32, directories) =
            match (self.store_u16(store, pe + 4), self.store_u16(store, optional)) {
                (0x8664, 0x20b) => (false, optional + 112),
                (0x14c, 0x10b) => (true, optional + 96),
                _ => return Err(BAD),
            };
        let base = if pe32 {
            self.store_u32(store, optional + 28).into()
        } else {
            u64::from(self.store_u32(store, optional + 24))
                | u64::from(self.store_u32(store, optional + 28)) << 32
        };
        let relocs = if self.store_u32(store, directories - 4) > 5 {
            (self.store_u32(store, directories + 40), self.store_u32(store, directories + 44))
        } else {
            (0, 0)
        };
        let head = Head {
            base,
            size: self.store_u32(store, optional + 56),
            headers: self.store_u32(store, optional + 60),
            sections: optional + u32::from(self.store_u16(store, pe + 20)),
            count: self.store_u16(store, pe + 6),
            relocs,
            base32_at: if pe32 { optional + 28 } else { 0 },
            movable: relocs.1 != 0 && self.store_u16(store, pe + 22) & 1 == 0,
        };
        let alignment = self.store_u32(store, optional + 32);
        let fits = head.size != 0
            && head.base != 0
            && head.base.is_multiple_of(0x1_0000)
            && head.count <= MAX_SECTIONS
            && head.relocs.1 <= MAX_RELOCS
            && alignment != 0
            && alignment.is_multiple_of(PAGE as u32);
        if fits { Ok(head) } else { Err(BAD) }
    }

    fn section(&self, store: u8, head: &Head, i: u16) -> crate::pe::Section {
        let mut b = [0; 40];
        self.store_read(store, head.sections.saturating_add(40 * u32::from(i)), &mut b);
        crate::pe::Section::parse(&b)
    }

    /// Whether NtCreateSection makes an image section of `store`: the size
    /// of its views.
    pub fn check_image(&self, store: u8) -> Result<u32, u32> {
        let head = self.head(store)?;
        let size = self.store_size(store);
        let bad = (0..head.count).map(|i| self.section(store, &head, i)).any(|s| {
            !(s.rva as usize).is_multiple_of(PAGE)
                || s.rva.checked_add(s.size).is_none_or(|end| end > head.size)
                || s.raw_size != 0 && s.raw.checked_add(s.raw_size).is_none_or(|end| end > size)
        });
        if bad { Err(STATUS_INVALID_IMAGE_FORMAT) } else { Ok(head.size) }
    }

    /// Where the file has the page at `rva`, and how many bytes of it.
    fn raw_page(&self, store: u8, head: &Head, rva: u32) -> (u32, u32) {
        let (at, len) = if rva < head.headers {
            (rva, head.headers - rva)
        } else {
            let mut all = (0..head.count).map(|i| self.section(store, head, i));
            match all.find(|s| rva >= s.rva && rva - s.rva < s.size) {
                Some(s) => {
                    let at = rva - s.rva;
                    (s.raw.saturating_add(at), s.raw_size.min(s.size).saturating_sub(at))
                }
                None => (0, 0),
            }
        };
        (at, len.min(PAGE as u32))
    }

    /// The image's bytes at `rva` as the file has them.
    fn image_read(&self, store: u8, head: &Head, rva: u32, out: &mut [u8]) {
        out.fill(0);
        let mut done = 0;
        while done < out.len() {
            let Some(at) = rva.checked_add(done as u32) else { return };
            let offset = at % PAGE as u32;
            let n = (PAGE - offset as usize).min(out.len() - done);
            let (raw, len) = self.raw_page(store, head, at - offset);
            let have = (len.saturating_sub(offset) as usize).min(n);
            self.store_read(store, raw.saturating_add(offset), &mut out[done..done + have]);
            done += n;
        }
    }

    /// The bytes in flash of a stretch of a file, if they are all there.
    fn in_flash(&self, store: u8, at: u32, len: u32) -> Option<&'a [u8]> {
        if len == 0 {
            return Some(&[]);
        }
        let end = at.checked_add(len)?;
        let written =
            (page_of(at)..=page_of(end - 1)).any(|p| self.store_frame(store, p).is_some());
        let base = self.stores[usize::from(store)].base;
        if written { None } else { base.get(at as usize..end as usize) }
    }

    fn image_source(&mut self, store: u8, start: u32, page: u32) -> Option<(Source<'a>, bool)> {
        let rva = (page - start) << 12;
        // Nearly every image: x64, at its base, and in flash as it was.
        let s = &self.stores[usize::from(store)];
        let (first, last) = (key(store, 0), key(store + 1, 0));
        if s.size as usize == s.base.len()
            && !self.owner.iter().any(|o| (first..last).contains(o))
            && let Ok(image) = Image::parsed(s.base)
            && image.base == u64::from(start) << 12
        {
            return Some((Source::File(image.page(rva)), false));
        }
        let head = self.head(store).ok()?;
        let delta = (u64::from(start) << 12).wrapping_sub(head.base);
        let moved = delta != 0 && self.relocate(store, &head, rva, delta, None);
        let (raw, len) = self.raw_page(store, &head, rva);
        if !moved && let Some(flash) = self.in_flash(store, raw, len) {
            return Some((Source::File(flash), false));
        }
        let Some(i) = self.new_frame(page) else {
            self.out_of_memory = true;
            return None;
        };
        self.clean |= 1 << i;
        let mut chunk = [0u8; 128];
        for at in (0..PAGE).step_by(chunk.len()) {
            let have = (len as usize).saturating_sub(at).min(chunk.len());
            chunk[have..].fill(0);
            self.store_read(store, raw.saturating_add(at as u32), &mut chunk[..have]);
            self.frames[i][at..at + chunk.len()].copy_from_slice(&chunk);
        }
        if moved {
            self.relocate(store, &head, rva, delta, Some(i));
        }
        Some((Source::Frame(i as u8), false))
    }

    /// Relocates the page at `rva` in frame `to`; without a frame, only
    /// whether anything in it depends on the address.
    fn relocate(
        &mut self,
        store: u8,
        head: &Head,
        rva: u32,
        delta: u64,
        to: Option<usize>,
    ) -> bool {
        let mut any = false;
        if head.base32_at != 0 && rva == 0 {
            // A 32-bit image's header names the base it has (as Windows
            // maps it).
            any = true;
            if let Some(i) = to {
                let base = (head.base.wrapping_add(delta) as u32).to_le_bytes();
                self.patch(i, 0, head.base32_at, &base);
            }
        }
        let (table, len) = head.relocs;
        let mut at = 0;
        while len.saturating_sub(at) >= 8 {
            let mut block = [0; 8];
            self.image_read(store, head, table.saturating_add(at), &mut block);
            let block = u64::from_le_bytes(block);
            let (page, size) = (block as u32, ((block >> 32) as u32).min(len - at));
            if size < 8 {
                break;
            }
            // The page's own block, and the one below: its last entry can
            // reach into this page.
            if page == rva || page.checked_add(PAGE as u32) == Some(rva) {
                for n in (8..size - 1).step_by(2) {
                    let mut entry = [0; 2];
                    self.image_read(store, head, table.saturating_add(at + n), &mut entry);
                    let entry = u16::from_le_bytes(entry);
                    let width = match entry >> 12 {
                        3 => 4usize, // IMAGE_REL_BASED_HIGHLOW
                        10 => 8,     // IMAGE_REL_BASED_DIR64
                        _ => continue,
                    };
                    let Some(target) = page.checked_add(u32::from(entry & 0xfff)) else { continue };
                    if target.saturating_add(width as u32) <= rva {
                        continue;
                    }
                    any = true;
                    let Some(i) = to else { return true };
                    let mut value = [0; 8];
                    self.image_read(store, head, target, &mut value[..width]);
                    let value = u64::from_le_bytes(value).wrapping_add(delta).to_le_bytes();
                    self.patch(i, rva, target, &value[..width]);
                }
            }
            at += size;
        }
        any
    }

    /// Writes the bytes at `target` that lie in the page at `rva`.
    fn patch(&mut self, frame: usize, rva: u32, target: u32, bytes: &[u8]) {
        for (n, &b) in (target..).zip(bytes) {
            if let Some(o) = n.checked_sub(rva).and_then(|n| self.frames[frame].get_mut(n as usize))
            {
                *o = b;
            }
        }
    }
}

/// A protection a view's pages may have: private memory's, and
/// copy-on-write.
pub(super) fn valid_in_view(protect: u32) -> Result<u16, u32> {
    let base = match protect & 0xff {
        0x08 => 0x04,
        0x80 => 0x40,
        base => base,
    };
    valid_protect(protect & !0xff | base).ok_or(STATUS_INVALID_PAGE_PROTECTION)?;
    Ok(protect as u16)
}

/// Whether a section made with `section` can be mapped with `view`; both are
/// protections as a program gives them.
pub fn view_allowed(view: u32, section: u32) -> Result<(), u32> {
    if within(valid_in_view(view)?, valid_in_view(section)?) {
        Ok(())
    } else {
        Err(STATUS_SECTION_PROTECTION)
    }
}
