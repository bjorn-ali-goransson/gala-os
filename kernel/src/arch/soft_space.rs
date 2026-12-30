//! User address spaces in software, for the platforms with no page
//! tables of their own (`host_std`: gala-um, the browser): a process's
//! pages are a map from user page to frame and flags, frames are the
//! kernel's own (`mm`'s allocator over the platform's "physical memory",
//! the HHDM its one view), and reads and writes go through the map after
//! checking it, like the kernel's. Owned and borrowed frames, sections
//! sharing frames, KUSER_SHARED_DATA (one frame mapped read-only) and
//! copy-on-write (copy a frame, map the copy) work as in the kernel.
//!
//! A platform that also shows the pages to real code mirrors each change
//! (`Mirror`): gala-um maps the frame at the user address with mmap
//! (`hosted::memory::Mmap`); the browser has nothing to mirror
//! (`web::memory::Unmirrored`): its programs' code reads memory through
//! this map (the user-mode interpreter, ROADMAP WA milestone 2).

use alloc::collections::{BTreeMap, BTreeSet};
use core::marker::PhantomData;
use core::sync::atomic::{AtomicU64, Ordering};

use crate::arch::paging::{PagingError, UserFault};
use crate::mm::frame::Frame;
use crate::mm::heap::KArc;
use crate::mm::paging::{MapError, PageFlags, USER_END};
use crate::mm::{self, PAGE_SIZE};
use crate::sync::{IrqGuard, IrqMutex};

/// What a platform does when a space's pages change, besides the map.
pub trait Mirror {
    /// Held while the map's own collections allocate (gala-um: its
    /// `HostCode`, std's maps allocating infallibly; nothing elsewhere).
    type Bookkeeping;
    fn bookkeeping() -> Self::Bookkeeping;
    /// `page` shows `frame` with `flags` from now on; `ours`: this space
    /// placed something there before and may replace it.
    fn place(page: u64, frame: Frame, flags: PageFlags, ours: bool) -> Result<(), PagingError>;
    /// `page`'s access changed to `flags`.
    fn protect(page: u64, flags: PageFlags) -> Result<(), PagingError>;
    /// `page` shows nothing any more (it stays this space's).
    fn remove(page: u64);
    /// The space is gone: `page`, which it placed, is given back.
    fn release(page: u64);
}

/// The frame's bytes through the HHDM.
fn hhdm_ptr(frame: Frame) -> *mut u8 {
    (mm::hhdm_offset() + frame.start()) as usize as *mut u8
}

fn zeroed_frame(use_: mm::Use) -> Option<Frame> {
    let frame = mm::allocate_frame(use_)?;
    // SAFETY: a freshly allocated frame of the HHDM, owned by us.
    unsafe { hhdm_ptr(frame).write_bytes(0, PAGE_SIZE as usize) };
    Some(frame)
}

fn map_err() -> PagingError {
    PagingError::Map(MapError::OutOfMemory)
}

fn check_user(virt: u64) -> Result<u64, PagingError> {
    let page = virt / PAGE_SIZE * PAGE_SIZE;
    if page >= USER_END {
        return Err(PagingError::Map(MapError::BadAddress));
    }
    Ok(page)
}

struct Page {
    frame: Frame,
    flags: PageFlags,
    borrowed: bool,
}

/// A program's address space: the pages mapped there.
pub struct SoftSpace<M: Mirror> {
    pages: BTreeMap<u64, Page>,
    /// Every page this space has placed a mapping (or a placeholder) at.
    placed: BTreeSet<u64>,
    /// Moves with every change to a page that was mapped (replaced,
    /// protected, unmapped, moved): what the x86-64 interpreter's
    /// translations of this space are valid for (`arch::x64_interp`).
    generation: KArc<AtomicU64>,
    /// Pages the web platform's translator holds modules of
    /// (`guard_code`): read-only to the program's accesses (`host_page`),
    /// so its first write reaches `unguard_code` and drops them.
    #[cfg(feature = "web")]
    guarded: BTreeSet<u64>,
    /// The web platform's translations of this space (`web::jit`).
    #[cfg(feature = "web")]
    pub(crate) jit: crate::web::jit::Cache,
    mirror: PhantomData<M>,
}

/// The lock a process's threads share over its space.
pub struct SpaceLock<M: Mirror> {
    space: IrqMutex<SoftSpace<M>>,
    generation: KArc<AtomicU64>,
}

impl<M: Mirror> SpaceLock<M> {
    pub fn new(space: SoftSpace<M>) -> Self {
        let generation = space.generation.clone();
        SpaceLock { space: IrqMutex::new(space), generation }
    }

    pub fn lock(&self) -> IrqGuard<'_, SoftSpace<M>> {
        self.space.lock()
    }

    /// The space's generation (`SoftSpace::generation`), without the lock.
    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    /// The address of the generation's low half (little-endian), which
    /// translated code compares at each block's entry
    /// (`x64wasm::ctx::GEN_AT`); stable while the space lives.
    #[cfg(feature = "web")]
    pub fn generation_word(&self) -> usize {
        self.generation.as_ptr() as usize
    }
}

impl<M: Mirror> SoftSpace<M> {
    pub fn new() -> Result<Self, PagingError> {
        let generation = KArc::try_new(AtomicU64::new(0)).map_err(|_| map_err())?;
        Ok(Self {
            pages: BTreeMap::new(),
            placed: BTreeSet::new(),
            generation,
            #[cfg(feature = "web")]
            guarded: BTreeSet::new(),
            #[cfg(feature = "web")]
            jit: crate::web::jit::Cache::default(),
            mirror: PhantomData,
        })
    }

    /// A mapped page changed: translations made before are stale.
    fn changed(&self) {
        self.generation.fetch_add(1, Ordering::Release);
        // No thread still inside translated code entered before: what
        // changed is reached by no stale TLB entry once this returns.
        #[cfg(feature = "web")]
        crate::web::jit::shootdown(self.generation.as_ptr() as usize);
    }

    /// The mapping at `page` changed: translations of it are stale.
    fn page_changed(&mut self, page: u64) {
        #[cfg(feature = "web")]
        if self.guarded.remove(&page) {
            self.jit.page_changed(page);
        }
        let _ = page;
        self.changed();
    }

    /// The page at `virt` as the x86-64 interpreter reaches it: the
    /// address of its frame's bytes in the HHDM, and its flags (a page
    /// guarded for its translated code read-only: `guard_code`).
    pub fn host_page(&self, virt: u64) -> Option<(usize, PageFlags)> {
        let page = virt / PAGE_SIZE * PAGE_SIZE;
        let p = self.pages.get(&page)?;
        #[allow(unused_mut)]
        let mut flags = p.flags;
        #[cfg(feature = "web")]
        if self.guarded.contains(&page) {
            flags.writable = false;
        }
        Some((hhdm_ptr(p.frame) as usize, flags))
    }

    /// The web platform's translator made a module from `page`'s code:
    /// the page is read-only to the program from now on, until its first
    /// write (`unguard_code`). The generation moves, so no thread keeps
    /// a TLB entry that writes it (translated code compares it at each
    /// block's entry, the interpreter at each access).
    #[cfg(feature = "web")]
    pub fn guard_code(&mut self, page: u64) {
        if self.pages.contains_key(&page) && self.guarded.insert(page) {
            self.changed();
        }
    }

    /// A write found `page` read-only: if it is guarded for translated
    /// code, its modules are dropped and it is writable again (true:
    /// look again).
    #[cfg(feature = "web")]
    pub fn unguard_code(&mut self, virt: u64) -> bool {
        let page = virt / PAGE_SIZE * PAGE_SIZE;
        if !self.guarded.remove(&page) {
            return false;
        }
        self.jit.page_written(page);
        self.changed();
        true
    }

    /// Kernel API compatibility: there are no page tables.
    pub fn root(&self) -> u64 {
        0
    }

    fn insert(&mut self, page: u64, entry: Page) -> Result<(), PagingError> {
        M::place(page, entry.frame, entry.flags, self.placed.contains(&page))?;
        let _bookkeeping = M::bookkeeping();
        self.placed.insert(page);
        match self.pages.insert(page, entry) {
            Some(old) => {
                self.page_changed(page);
                if !old.borrowed {
                    // An interpreted thread may be inside an access to it
                    // (`mm::reach`).
                    mm::reach::free_user_frame(old.frame);
                }
            }
            // A page where there was none (demand paging): code cut off
            // by its absence can be translated now.
            #[cfg(feature = "web")]
            None => self.jit.page_mapped(page),
            #[cfg(not(feature = "web"))]
            None => {}
        }
        Ok(())
    }

    pub fn map_zero_page(&mut self, virt: u64, flags: PageFlags) -> Result<(), PagingError> {
        self.map_zeroed(virt / PAGE_SIZE * PAGE_SIZE, 1, flags)
    }

    pub fn look(&mut self, virt: u64) -> crate::mm::paging::Leaf {
        match self.is_mapped(virt) {
            true => crate::mm::paging::Leaf::Mapped,
            false => crate::mm::paging::Leaf::Absent,
        }
    }

    pub fn is_mapped(&mut self, virt: u64) -> bool {
        self.pages.contains_key(&(virt / PAGE_SIZE * PAGE_SIZE))
    }

    /// The first mapped page at or after `virt` and below `end`.
    pub fn next_mapped(&mut self, virt: u64, end: u64) -> Option<u64> {
        self.pages.range(virt / PAGE_SIZE * PAGE_SIZE..end).next().map(|(&p, _)| p)
    }

    /// NtFlushInstructionCache: the web platform's translations of
    /// `[base, base + len)` are dropped (code written through another
    /// mapping of its frames, which no guard sees); elsewhere nothing
    /// caches translations of code here (the processor's own fetch is
    /// coherent, the interpreter reads code afresh).
    pub fn flush_code(&mut self, base: u64, len: u64) {
        #[cfg(feature = "web")]
        self.jit.flush(base, len);
        let _ = (base, len);
    }

    /// An owned frame another space shares (a fork's copy-on-write
    /// page) stays read-only (the kernel's `set_flags`).
    pub fn set_flags(&mut self, virt: u64, mut flags: PageFlags) -> Result<(), PagingError> {
        let page = virt / PAGE_SIZE * PAGE_SIZE;
        let entry = self.pages.get_mut(&page).ok_or(PagingError::Map(MapError::BadAddress))?;
        if flags.writable && !entry.borrowed && mm::frame_shared(entry.frame) {
            flags.writable = false;
        }
        entry.flags = PageFlags { borrowed: entry.borrowed, ..flags };
        self.page_changed(page);
        M::protect(page, flags)
    }

    pub fn unmap_page(&mut self, virt: u64) -> bool {
        let page = virt / PAGE_SIZE * PAGE_SIZE;
        match self.pages.remove(&page) {
            Some(old) => {
                M::remove(page);
                self.page_changed(page);
                if !old.borrowed {
                    mm::reach::free_user_frame(old.frame);
                }
                true
            }
            None => false,
        }
    }

    pub fn map_zeroed(
        &mut self,
        virt: u64,
        pages: u64,
        mut flags: PageFlags,
    ) -> Result<(), PagingError> {
        flags.user = true;
        if !virt.is_multiple_of(PAGE_SIZE) {
            return Err(PagingError::Map(MapError::BadAddress));
        }
        for i in 0..pages {
            let page = check_user(virt + i * PAGE_SIZE)?;
            let frame = zeroed_frame(mm::Use::UserPage).ok_or_else(map_err)?;
            if let Err(e) = self.insert(page, Page { frame, flags, borrowed: false }) {
                let _ = mm::free_frame(frame);
                return Err(e);
            }
        }
        Ok(())
    }

    pub fn map_shared(
        &mut self,
        virt: u64,
        page: &SharedPage,
        flags: PageFlags,
    ) -> Result<(), PagingError> {
        self.map_borrowed(virt, page.frame(), flags)
    }

    pub fn map_borrowed(
        &mut self,
        virt: u64,
        frame: Frame,
        mut flags: PageFlags,
    ) -> Result<(), PagingError> {
        flags.user = true;
        flags.borrowed = true;
        let page = check_user(virt)?;
        self.insert(page, Page { frame, flags, borrowed: true })
    }

    /// A fault maps its own page alone: gala-um's every page is an mmap of
    /// its own, which costs what the fault it might save does and counts
    /// towards the host's limit of mappings.
    pub const FAULT_AROUND: usize = 1;

    /// Maps `frames`, a section's from the page at `virt` on, where nothing
    /// is (the kernel's `map_around`); returns how many.
    pub fn map_around(
        &mut self,
        virt: u64,
        frames: &[Option<Frame>],
        _touched: usize,
        flags: PageFlags,
    ) -> Result<u64, PagingError> {
        let mut count = 0;
        for (i, frame) in frames.iter().enumerate() {
            let page = virt + i as u64 * PAGE_SIZE;
            if let (Some(frame), false) = (*frame, self.is_mapped(page)) {
                self.map_borrowed(page, frame, flags)?;
                count += 1;
            }
        }
        Ok(count)
    }

    /// Kernel API compatibility (a kernel handover's page list; no host
    /// platform hands over): every page, `borrowed` in its flags.
    pub fn for_each_page(&mut self, mut f: impl FnMut(u64, Frame, PageFlags)) {
        for (&va, p) in &self.pages {
            f(va, p.frame, PageFlags { borrowed: p.borrowed, ..p.flags });
        }
    }

    /// Kernel API compatibility: maps `frame` as an owned page.
    pub fn map_adopted(
        &mut self,
        virt: u64,
        frame: Frame,
        mut flags: PageFlags,
    ) -> Result<(), PagingError> {
        flags.borrowed = false;
        let page = check_user(virt)?;
        self.insert(page, Page { frame, flags, borrowed: false })
    }

    /// The page file (`nt::pagefile`) needs a disk: host platforms have
    /// none. Nothing ages.
    pub fn age_page(&mut self, _virt: u64) -> crate::mm::paging::Age {
        crate::mm::paging::Age::Absent
    }

    pub fn copy_page(&mut self, _virt: u64, _frame: Frame, _buf: &mut [u8]) -> bool {
        false
    }

    pub fn reserve_frees(&mut self, _n: usize) -> bool {
        false
    }

    pub fn page_out(&mut self, _virt: u64, _frame: Frame, _token: u64) -> bool {
        false
    }

    pub fn swapped(&mut self, _virt: u64) -> Option<u64> {
        None
    }

    pub fn page_in(
        &mut self,
        _virt: u64,
        _token: u64,
        _data: &[u8],
        _flags: PageFlags,
    ) -> Result<bool, PagingError> {
        Ok(false)
    }

    pub fn mapping(&mut self, virt: u64) -> Option<(Frame, bool)> {
        self.pages.get(&(virt / PAGE_SIZE * PAGE_SIZE)).map(|p| (p.frame, p.borrowed))
    }

    /// The flags of the page at `virt`, if mapped.
    pub fn flags(&self, virt: u64) -> Option<PageFlags> {
        self.pages.get(&(virt / PAGE_SIZE * PAGE_SIZE)).map(|p| p.flags)
    }

    /// Moves the page at `from` to `to` (unmapped) with its frame and
    /// flags (the kernel's `move_page`). Returns whether `from` was mapped.
    pub fn move_page(&mut self, from: u64, to: u64) -> Result<bool, PagingError> {
        let from = from / PAGE_SIZE * PAGE_SIZE;
        let to = check_user(to)?;
        let Some(p) = self.pages.get(&from) else { return Ok(false) };
        let moved = Page { frame: p.frame, flags: p.flags, borrowed: p.borrowed };
        self.insert(to, moved)?;
        self.pages.remove(&from);
        M::remove(from);
        self.page_changed(from);
        Ok(true)
    }

    /// The kernel's `make_writable`: a shared owned frame is copied first.
    pub fn make_writable(&mut self, virt: u64, flags: PageFlags) -> Result<bool, PagingError> {
        match self.mapping(virt) {
            Some((frame, false)) if mm::frame_shared(frame) => {
                self.map_private_copy(virt, frame, flags)?;
                mm::COW_COPIES.fetch_add(1, Ordering::Relaxed);
                Ok(true)
            }
            _ => self.set_flags(virt, flags).map(|()| false),
        }
    }

    /// The kernel's `share_into` (a fork's pages).
    pub fn share_into(
        &mut self,
        child: &mut SoftSpace<M>,
        virt: u64,
    ) -> Result<crate::mm::paging::ForkedPage, PagingError> {
        use crate::mm::paging::ForkedPage;
        let page = virt / PAGE_SIZE * PAGE_SIZE;
        let Some(p) = self.pages.get(&page) else { return Ok(ForkedPage::Absent) };
        let (frame, flags, borrowed) = (p.frame, p.flags, p.borrowed);
        if borrowed {
            child.map_borrowed(page, frame, flags)?;
            return Ok(ForkedPage::Borrowed);
        }
        if !mm::share_frame(frame) {
            child.map_private_copy(page, frame, flags)?;
            return Ok(ForkedPage::Copied);
        }
        let read_only = PageFlags { writable: false, ..flags };
        if let Err(e) = child.insert(page, Page { frame, flags: read_only, borrowed: false }) {
            let _ = mm::free_frame(frame);
            return Err(e);
        }
        if flags.writable {
            let _ = self.set_flags(page, read_only);
        }
        Ok(ForkedPage::CopyOnWrite)
    }

    pub fn map_private_copy(
        &mut self,
        virt: u64,
        source: Frame,
        mut flags: PageFlags,
    ) -> Result<(), PagingError> {
        let page = check_user(virt)?;
        let frame = mm::allocate_frame(mm::Use::UserPage).ok_or_else(map_err)?;
        // SAFETY: two distinct frames of the HHDM.
        unsafe {
            core::ptr::copy_nonoverlapping(hhdm_ptr(source), hhdm_ptr(frame), PAGE_SIZE as usize)
        };
        flags.user = true;
        flags.borrowed = false;
        if let Err(e) = self.insert(page, Page { frame, flags, borrowed: false }) {
            let _ = mm::free_frame(frame);
            return Err(e);
        }
        Ok(())
    }

    /// Calls `f(frame pointer, len, offset)` for each page piece of the
    /// user range, checking user access (and writability if `write`).
    fn for_each_piece(
        &self,
        virt: u64,
        len: usize,
        write: bool,
        mut f: impl FnMut(*mut u8, usize, usize),
    ) -> Result<(), UserFault> {
        let end = virt
            .checked_add(len as u64)
            .filter(|&e| e <= USER_END)
            .ok_or(UserFault { address: virt })?;
        let mut addr = virt;
        while addr < end {
            let page = addr / PAGE_SIZE * PAGE_SIZE;
            let p = self.pages.get(&page).ok_or(UserFault { address: addr })?;
            if !p.flags.user || (write && !p.flags.writable) {
                return Err(UserFault { address: addr });
            }
            let n = (PAGE_SIZE - (addr - page)).min(end - addr) as usize;
            // SAFETY: inside the frame's page of the HHDM.
            let ptr = unsafe { hhdm_ptr(p.frame).add((addr - page) as usize) };
            f(ptr, n, (addr - virt) as usize);
            addr += n as u64;
        }
        Ok(())
    }

    pub fn read(&mut self, virt: u64, buf: &mut [u8]) -> Result<(), UserFault> {
        let dst = buf.as_mut_ptr();
        // SAFETY: `ptr..+n` is in a mapped frame, `dst+off..+n` in `buf`.
        self.for_each_piece(virt, buf.len(), false, |ptr, n, off| unsafe {
            core::ptr::copy_nonoverlapping(ptr, dst.add(off), n)
        })
    }

    pub fn write(&mut self, virt: u64, data: &[u8]) -> Result<(), UserFault> {
        self.copy_in(virt, data, true)
    }

    pub fn write_initial(&mut self, virt: u64, data: &[u8]) -> Result<(), UserFault> {
        self.copy_in(virt, data, false)
    }

    fn copy_in(&mut self, virt: u64, data: &[u8], check_writable: bool) -> Result<(), UserFault> {
        // The kernel writing translated code for the program (a loader's,
        // WriteProcessMemory's): its modules dropped first.
        #[cfg(feature = "web")]
        {
            let mut page = virt / PAGE_SIZE * PAGE_SIZE;
            while page < virt.saturating_add(data.len() as u64) {
                self.unguard_code(page);
                page += PAGE_SIZE;
            }
        }
        let src = data.as_ptr();
        // SAFETY: as in `read`, with source and destination swapped.
        self.for_each_piece(virt, data.len(), check_writable, |ptr, n, off| unsafe {
            core::ptr::copy_nonoverlapping(src.add(off), ptr, n)
        })
    }

    pub fn frame_with(data: &[u8]) -> Option<Frame> {
        let frame = zeroed_frame(mm::Use::SectionPage)?;
        let n = data.len().min(PAGE_SIZE as usize);
        // SAFETY: a fresh frame of the HHDM, owned by the caller.
        unsafe { core::ptr::copy_nonoverlapping(data.as_ptr(), hhdm_ptr(frame), n) };
        Some(frame)
    }

    pub fn zeroed_frame() -> Option<Frame> {
        zeroed_frame(mm::Use::SectionPage)
    }
}

impl<M: Mirror> Drop for SoftSpace<M> {
    fn drop(&mut self) {
        for (_, p) in core::mem::take(&mut self.pages) {
            if !p.borrowed {
                let _ = mm::free_frame(p.frame);
            }
        }
        for page in core::mem::take(&mut self.placed) {
            M::release(page);
        }
    }
}

/// A frame the NT layer writes and every process maps (KUSER_SHARED_DATA).
pub struct SharedPage {
    frame: Frame,
}

impl SharedPage {
    pub fn new() -> Result<Self, PagingError> {
        Ok(Self { frame: zeroed_frame(mm::Use::SectionPage).ok_or_else(map_err)? })
    }

    pub fn frame(&self) -> Frame {
        self.frame
    }

    pub fn write(&self, offset: usize, bytes: &[u8]) {
        if offset.checked_add(bytes.len()).is_none_or(|end| end > PAGE_SIZE as usize) {
            return;
        }
        for (i, &b) in bytes.iter().enumerate() {
            // SAFETY: in bounds of the owned frame; volatile because the
            // program reads it concurrently.
            unsafe { hhdm_ptr(self.frame).add(offset + i).write_volatile(b) };
        }
    }

    pub fn write_u32(&self, offset: usize, value: u32) {
        if !offset.is_multiple_of(4) || offset + 4 > PAGE_SIZE as usize {
            return;
        }
        // SAFETY: aligned and in bounds; a single volatile store.
        unsafe { hhdm_ptr(self.frame).add(offset).cast::<u32>().write_volatile(value) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    /// A mirror that records what it was told.
    struct Recorded;
    static SEEN: Mutex<alloc::vec::Vec<(&'static str, u64)>> = Mutex::new(alloc::vec::Vec::new());

    impl Mirror for Recorded {
        type Bookkeeping = ();
        fn bookkeeping() {}
        fn place(page: u64, _: Frame, _: PageFlags, ours: bool) -> Result<(), PagingError> {
            SEEN.lock().unwrap().push((if ours { "replace" } else { "place" }, page));
            Ok(())
        }
        fn protect(page: u64, _: PageFlags) -> Result<(), PagingError> {
            SEEN.lock().unwrap().push(("protect", page));
            Ok(())
        }
        fn remove(page: u64) {
            SEEN.lock().unwrap().push(("remove", page));
        }
        fn release(page: u64) {
            SEEN.lock().unwrap().push(("release", page));
        }
    }

    /// "Physical memory" for the frame allocator: 64 pages mapped at a
    /// fixed address, with the HHDM the identity, as the other host tests
    /// take it (once per test process).
    fn frames() {
        static ONCE: std::sync::Once = std::sync::Once::new();
        ONCE.call_once(|| {
            const BASE: u64 = 0x2000_0000;
            const SIZE: u64 = 64 * PAGE_SIZE;
            // SAFETY: a fresh anonymous mapping at an address nothing else
            // in the test process uses (NOREPLACE fails rather than
            // replacing one); kept for the process's life.
            let p = unsafe {
                libc::mmap(
                    BASE as usize as *mut libc::c_void,
                    SIZE as usize,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_FIXED_NOREPLACE,
                    -1,
                    0,
                )
            };
            assert_eq!(p as u64, BASE, "the test's physical memory at {BASE:#x}");
            let words = crate::mm::frame::FrameAllocator::words_for(BASE + SIZE);
            // No owner counts (`mm::init_sharing` logs, and a host unit
            // test's log is the kernel's serial port): a fork copies.
            mm::init_identity_for_tests(BASE, SIZE, alloc::vec![0u64; words].leak());
        });
    }

    fn rw() -> PageFlags {
        PageFlags { writable: true, ..ro() }
    }

    fn ro() -> PageFlags {
        PageFlags { user: true, global: false, ..PageFlags::KERNEL_RO }
    }

    #[test]
    fn pages_are_frames_read_and_written_through_the_map() {
        frames();
        let mut space = SoftSpace::<Recorded>::new().unwrap();
        let at = 0x10_0000;
        space.map_zeroed(at, 2, rw()).unwrap();
        // Across the page boundary.
        space.write(at + PAGE_SIZE - 2, b"abcd").unwrap();
        let mut back = [0u8; 4];
        space.read(at + PAGE_SIZE - 2, &mut back).unwrap();
        assert_eq!(&back, b"abcd");
        // Read-only: the write faults at the page, reading still works.
        space.set_flags(at + PAGE_SIZE, ro()).unwrap();
        assert_eq!(space.write(at + PAGE_SIZE, b"x"), Err(UserFault { address: at + PAGE_SIZE }));
        space.read(at + PAGE_SIZE, &mut back[..1]).unwrap();
        // Unmapped: a fault at the first missing byte.
        assert!(space.unmap_page(at));
        assert_eq!(space.read(at + 8, &mut back), Err(UserFault { address: at + 8 }));
        assert!(space.map_zeroed(USER_END, 1, rw()).is_err());
        drop(space);
        let seen = SEEN.lock().unwrap();
        for want in [("place", at), ("protect", at + PAGE_SIZE), ("remove", at), ("release", at)] {
            assert!(seen.contains(&want), "{want:?} not in {seen:?}");
        }
    }

    #[test]
    fn a_fork_copies_a_frame_it_cannot_share() {
        frames();
        let mut parent = SoftSpace::<Recorded>::new().unwrap();
        let mut child = SoftSpace::<Recorded>::new().unwrap();
        let at = 0x20_0000;
        parent.map_zeroed(at, 1, rw()).unwrap();
        parent.write(at, b"one").unwrap();
        let forked = parent.share_into(&mut child, at).unwrap();
        assert!(matches!(forked, crate::mm::paging::ForkedPage::Copied));
        child.write(at, b"two").unwrap();
        let mut back = [0u8; 3];
        parent.read(at, &mut back).unwrap();
        assert_eq!(&back, b"one");
        child.read(at, &mut back).unwrap();
        assert_eq!(&back, b"two");
        assert_ne!(parent.mapping(at).unwrap().0, child.mapping(at).unwrap().0);
    }
}
