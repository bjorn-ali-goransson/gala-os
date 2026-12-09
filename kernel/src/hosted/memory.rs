//! gala-um's memory: "physical memory" is one memfd. Frames are its pages
//! (handed out by the kernel's own frame allocator), the HHDM is one
//! shared view of the whole memfd, and a user page is that frame mapped
//! with `mmap(MAP_SHARED | MAP_FIXED)` at its user address (`Mmap`, the
//! mirror of `arch::soft_space`'s map of a space's pages), so the
//! kernel's model (owned and borrowed frames, sections sharing frames,
//! copy-on-write by copying a frame) carries over as it is.
//!
//! The user address space is the process's own lower half: gala-um runs
//! one NT process per Linux process.

use core::sync::atomic::{AtomicI32, Ordering};

use crate::arch::paging::PagingError;
use crate::arch::soft_space::{self, Mirror, SoftSpace};
use crate::mm::frame::Frame;
use crate::mm::paging::{MapError, PageFlags};
use crate::mm::{self, PAGE_SIZE};

/// Bytes of "physical memory" (sparse: the host only backs touched pages).
pub const MEMORY_SIZE: u64 = 1 << 30;

static MEMFD: AtomicI32 = AtomicI32::new(-1);

/// Creates the memfd, maps it as the HHDM and starts the frame allocator.
pub fn init() -> Result<(), &'static str> {
    // SAFETY: plain system calls; the view is never unmapped.
    unsafe {
        let fd = libc::memfd_create(c"gala-um-memory".as_ptr(), libc::MFD_CLOEXEC);
        if fd < 0 || libc::ftruncate(fd, MEMORY_SIZE as libc::off_t) != 0 {
            return Err("memfd");
        }
        let view = libc::mmap(
            core::ptr::null_mut(),
            MEMORY_SIZE as usize,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED | libc::MAP_NORESERVE,
            fd,
            0,
        );
        if view == libc::MAP_FAILED {
            return Err("mmap of the memfd");
        }
        MEMFD.store(fd, Ordering::Relaxed);
        let words = crate::mm::frame::FrameAllocator::words_for(MEMORY_SIZE);
        let bitmap = alloc::vec![0u64; words].leak();
        mm::init_hosted(view as u64, MEMORY_SIZE, bitmap);
    }
    mm::init_sharing();
    Ok(())
}

/// The global allocator of gala-um's binary: page-sized, page-aligned
/// allocations (ramfs file pages, which sections map into programs) are
/// memfd frames, as the kernel heap's page allocations are frames in the
/// HHDM; everything else comes from the host's allocator.
pub struct Allocator;

fn in_view(addr: u64) -> bool {
    let base = mm::hhdm_offset();
    base != 0 && (base..base + MEMORY_SIZE).contains(&addr)
}

// SAFETY: frames are exclusively owned page-sized, page-aligned memory
// while allocated; the rest is the system allocator's contract.
unsafe impl core::alloc::GlobalAlloc for Allocator {
    unsafe fn alloc(&self, layout: core::alloc::Layout) -> *mut u8 {
        // Fault injection: only the NT layer's allocations (see
        // `super::nt_code`); one relaxed load when not armed.
        if crate::failpoint::armed(crate::failpoint::Point::Heap)
            && super::in_nt_code()
            && crate::failpoint::hit(crate::failpoint::Point::Heap)
        {
            return core::ptr::null_mut();
        }
        if layout.size() == PAGE_SIZE as usize && layout.align() == PAGE_SIZE as usize {
            if let Some(frame) = mm::allocate_frame(mm::Use::Heap) {
                return hhdm_ptr(frame);
            }
            // The NT layer's page (a file page sections may map) must be a
            // frame, as the kernel heap's are: none is a failed
            // allocation, not a host page (`frame_of_heap_page` could not
            // map that). Host code falls back to the system allocator.
            if super::in_nt_code() {
                return core::ptr::null_mut();
            }
        }
        // SAFETY: forwarded.
        unsafe { std::alloc::System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: core::alloc::Layout) {
        if in_view(ptr as u64) {
            let _ = mm::free_frame(Frame::containing(ptr as u64 - mm::hhdm_offset()));
        } else {
            // SAFETY: forwarded; it came from the system allocator.
            unsafe { std::alloc::System.dealloc(ptr, layout) }
        }
    }
}

/// The frame of a heap page from `Allocator`'s frame path.
pub fn frame_of_heap_page(addr: usize) -> Option<Frame> {
    in_view(addr as u64).then(|| Frame::containing(addr as u64 - mm::hhdm_offset()))
}

fn hhdm_ptr(frame: Frame) -> *mut u8 {
    (mm::hhdm_offset() + frame.start()) as *mut u8
}

fn prot(flags: PageFlags) -> i32 {
    if !flags.user {
        return libc::PROT_NONE; // kernel-only: inaccessible to the program
    }
    let mut p = libc::PROT_READ;
    if flags.writable {
        p |= libc::PROT_WRITE;
    }
    if flags.executable {
        p |= libc::PROT_EXEC;
    }
    p
}

/// Maps `frame` at `virt` (one page). `ours`: gala-um placed something
/// there before and may replace it; otherwise the page must be free, so a
/// host mapping (the PEB area shares the 0x7f... band with the host's
/// libraries) is never replaced.
fn mmap_frame(virt: u64, frame: Frame, flags: PageFlags, ours: bool) -> Result<(), PagingError> {
    let fixed = if ours { libc::MAP_FIXED } else { libc::MAP_FIXED_NOREPLACE };
    // SAFETY: replaces at most a page gala-um mapped itself (see above).
    let p = unsafe {
        libc::mmap(
            virt as *mut libc::c_void,
            PAGE_SIZE as usize,
            prot(flags),
            libc::MAP_SHARED | fixed,
            MEMFD.load(Ordering::Relaxed),
            frame.start() as libc::off_t,
        )
    };
    if p == libc::MAP_FAILED || p as u64 != virt {
        crate::warn!("gala-um: cannot map {virt:#x}: {}", std::io::Error::last_os_error());
        return Err(PagingError::Map(MapError::AlreadyMapped));
    }
    Ok(())
}

/// Leaves `virt` reserved but inaccessible (so the host never places its
/// own mappings there).
fn unmap(virt: u64) {
    // SAFETY: a page gala-um mapped (callers check).
    unsafe {
        libc::mmap(
            virt as *mut libc::c_void,
            PAGE_SIZE as usize,
            libc::PROT_NONE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_FIXED | libc::MAP_NORESERVE,
            -1,
            0,
        );
    }
}

/// gala-um's mirror of a space's pages: each is its frame mapped from
/// the memfd at the user address (`arch::soft_space`), so the program's
/// own code reads and writes it.
pub struct Mmap;

impl Mirror for Mmap {
    /// The page table's bookkeeping is gala-um's (std's maps allocate
    /// infallibly); the kernel's tables come from fallible frames.
    type Bookkeeping = super::HostCode;
    fn bookkeeping() -> super::HostCode {
        super::HostCode::enter()
    }
    fn place(page: u64, frame: Frame, flags: PageFlags, ours: bool) -> Result<(), PagingError> {
        mmap_frame(page, frame, flags, ours)?;
        // Simulation: reading the time from KUSER_SHARED_DATA faults
        // (entry.rs, `hide_kuser`).
        if super::sim::on() && page == crate::nt::kuser::ADDRESS {
            super::entry::hide_kuser();
        }
        Ok(())
    }
    fn protect(page: u64, flags: PageFlags) -> Result<(), PagingError> {
        // SAFETY: a page of the program's half that gala-um mapped.
        let r =
            unsafe { libc::mprotect(page as *mut libc::c_void, PAGE_SIZE as usize, prot(flags)) };
        if r != 0 { Err(PagingError::Map(MapError::OutOfMemory)) } else { Ok(()) }
    }
    fn remove(page: u64) {
        unmap(page);
    }
    fn release(page: u64) {
        // SAFETY: a page gala-um mapped.
        unsafe { libc::munmap(page as *mut libc::c_void, PAGE_SIZE as usize) };
    }
}

/// The program's address space: the pages gala-um has mapped there.
pub type UserSpace = SoftSpace<Mmap>;
/// A user address space shared by the threads of a process.
pub type SharedUserSpace = crate::mm::heap::KArc<SpaceLock>;
pub type SpaceLock = soft_space::SpaceLock<Mmap>;
pub use crate::arch::soft_space::SharedPage;
