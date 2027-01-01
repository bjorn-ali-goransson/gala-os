//! Memory a device reads and writes itself (DMA): physically contiguous,
//! zeroed frames reached through the HHDM, with bounds-checked volatile
//! accessors, so drivers outside `arch` (virtio, AHCI, NVMe, xHCI) need
//! no `unsafe` of their own.
//!
//! The owner's invariant: the device is stopped (reset, its queue or
//! port disabled) before a region it was given is dropped, because the
//! frames go back to the allocator then.
//!
//! The DMA-mapping API: a driver whose device is in an IOMMU domain
//! (`iommu::attach`) allocates its device's memory with `for_device`,
//! which maps the region into the domain (at its physical address: the
//! device is programmed with `phys` either way); dropping it unmaps it
//! and waits for the IOMMUs to forget it before the frames are freed,
//! and a region whose unmapping was not confirmed keeps its frames
//! forever rather than give the device memory someone else will own.

use crate::iommu::DomainRef;
use crate::mm::frame::Frame;

const PAGE: usize = 4096;

/// Physically contiguous, zeroed, HHDM-mapped memory the device may access.
pub struct DmaRegion {
    start: Frame,
    pages: u64,
    /// The IOMMU domain it is mapped into, if any.
    domain: Option<DomainRef>,
}

impl DmaRegion {
    /// Memory for a device in no IOMMU domain (passthrough, or no IOMMU),
    /// or for an IOMMU's own tables.
    pub fn new(bytes: usize) -> Option<Self> {
        let pages = bytes.div_ceil(PAGE) as u64;
        let start = crate::mm::allocate_frames(pages, 1, crate::mm::Use::Device)?;
        let region = Self { start, pages, domain: None };
        // SAFETY: freshly allocated frames, HHDM-mapped, owned by `region`.
        unsafe { region.ptr(0).write_bytes(0, region.len()) };
        Some(region)
    }

    /// Memory for the device in `domain` (none: as `new`), mapped into
    /// the domain, readable and writable by the device; none if there is
    /// no memory for it or its page tables.
    pub fn for_device(bytes: usize, domain: Option<DomainRef>) -> Option<Self> {
        let mut region = Self::new(bytes)?;
        if let Some(d) = domain {
            if let Err(e) = crate::iommu::map(d, region.phys(), region.len()) {
                crate::warn!(
                    "dma: {} bytes at {:#x} not mapped into domain {}: {e:?}",
                    region.len(),
                    region.phys(),
                    d.id()
                );
                // Unmapping what may be half mapped: `drop` below.
                region.domain = Some(d);
                return None;
            }
            region.domain = Some(d);
        }
        Some(region)
    }

    /// Memory a previous kernel gave a device (a kernel handover), taken
    /// over with its contents: `bytes` at `phys`, page-aligned, frames
    /// that `mm::init` claimed for this and that nothing else owns
    /// (dropping the region frees them). Mapped into `domain` as
    /// `for_device` maps. None: not page-aligned, empty, or not mapped.
    pub fn adopt(phys: u64, bytes: u64, domain: Option<DomainRef>) -> Option<Self> {
        let page = PAGE as u64;
        if bytes == 0 || !phys.is_multiple_of(page) || !bytes.is_multiple_of(page) {
            return None;
        }
        let mut region =
            Self { start: Frame::from_number(phys / page), pages: bytes / page, domain: None };
        if let Some(d) = domain {
            if let Err(e) = crate::iommu::map(d, region.phys(), region.len()) {
                crate::warn!(
                    "dma: {} bytes at {:#x} (taken over) not mapped into domain {}: {e:?}",
                    region.len(),
                    region.phys(),
                    d.id()
                );
                region.domain = Some(d);
                return None;
            }
            region.domain = Some(d);
        }
        Some(region)
    }

    /// The domain it is mapped into.
    pub fn domain(&self) -> Option<DomainRef> {
        self.domain
    }

    /// Unmaps it from its domain now, keeping the memory: the device's
    /// next access to it faults (`pcitest=iommu_fault`). False if the
    /// IOMMU did not confirm, the region then kept mapped.
    pub fn revoke(&mut self) -> bool {
        match self.domain {
            Some(d) if crate::iommu::unmap(d, self.phys(), self.len()) => {
                self.domain = None;
                true
            }
            Some(_) => false,
            None => true,
        }
    }

    pub fn phys(&self) -> u64 {
        self.start.start()
    }

    pub fn len(&self) -> usize {
        self.pages as usize * PAGE
    }

    pub fn is_empty(&self) -> bool {
        self.pages == 0
    }

    fn ptr(&self, offset: usize) -> *mut u8 {
        assert!(offset <= self.len(), "DMA offset out of range");
        core::ptr::with_exposed_provenance_mut(
            (crate::mm::hhdm_offset() + self.phys()) as usize + offset,
        )
    }

    pub fn read<T: Copy>(&self, offset: usize) -> T {
        assert!(offset + size_of::<T>() <= self.len() && offset.is_multiple_of(align_of::<T>()));
        // SAFETY: in bounds and aligned (checked); the region is mapped and
        // owned; volatile because the device writes it concurrently.
        unsafe { self.ptr(offset).cast::<T>().read_volatile() }
    }

    pub fn write<T: Copy>(&mut self, offset: usize, value: T) {
        assert!(offset + size_of::<T>() <= self.len() && offset.is_multiple_of(align_of::<T>()));
        // SAFETY: as in `read`.
        unsafe { self.ptr(offset).cast::<T>().write_volatile(value) }
    }

    pub fn copy_out(&self, offset: usize, out: &mut [u8]) {
        assert!(offset + out.len() <= self.len());
        // SAFETY: in bounds (checked); the device does not write a slot
        // that is not posted (callers check), so the bytes are stable.
        unsafe { core::ptr::copy_nonoverlapping(self.ptr(offset), out.as_mut_ptr(), out.len()) };
    }

    pub fn copy_in(&mut self, offset: usize, data: &[u8]) {
        assert!(offset + data.len() <= self.len());
        // SAFETY: as in `copy_out`.
        unsafe { core::ptr::copy_nonoverlapping(data.as_ptr(), self.ptr(offset), data.len()) };
    }
}

impl Drop for DmaRegion {
    fn drop(&mut self) {
        if !self.revoke() {
            crate::warn!(
                "dma: {} page(s) at {:#x} kept: the IOMMU did not confirm they were unmapped",
                self.pages,
                self.phys()
            );
            return;
        }
        for i in 0..self.pages {
            let _ = crate::mm::free_frame(Frame::from_number(self.start.number() + i));
        }
    }
}
