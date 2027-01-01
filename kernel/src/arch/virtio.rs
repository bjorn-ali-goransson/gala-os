//! virtio over PCI (virtio 1.x specification, "Virtio Over PCI Bus";
//! OASIS, see THIRD_PARTY.md): the modern interface only, `ModernDevice`:
//! the common, notify and device configuration structures found through
//! vendor capabilities, in memory BARs, and split virtqueues. Every
//! driver uses it (disk, network, GPU) on every architecture: it needs no
//! port I/O, which aarch64 does not have. Transitional devices (QEMU's
//! defaults) offer it beside their legacy registers, which are not used.
//!
//! The device reads and writes guest memory (DMA) only through the buffers
//! posted here, which is why this lives in `arch`: the queues own their
//! memory, and the device is reset before that memory is freed. Drivers
//! (`net::virtio_net`) use the safe API: post a slot, notify, pop used.
//! Drivers poll (their queues ask for no interrupts); a queue can be
//! given an MSI-X entry (`ModernDevice::route_queue`, over `arch::msix`),
//! which also asks its device to interrupt.

use super::dma::DmaRegion;
use super::pci::Function;
use core::sync::atomic::{AtomicU64, Ordering, fence};

const STATUS_ACKNOWLEDGE: u8 = 1;
const STATUS_DRIVER: u8 = 2;
const STATUS_DRIVER_OK: u8 = 4;
const STATUS_FAILED: u8 = 0x80;

const DESC_F_NEXT: u16 = 1;
const DESC_F_WRITE: u16 = 2;
const AVAIL_F_NO_INTERRUPT: u16 = 1;
const USED_F_NO_NOTIFY: u16 = 1;
const PAGE: usize = 4096;

/// Queues per device (a sound card has four: control, event, tx, rx).
pub const MAX_QUEUES: usize = 4;

/// A split virtqueue whose descriptors each point at a fixed buffer slot:
/// slot `i` is descriptor `i`, or, in a chained queue, descriptors `2i`
/// (the device reads) and `2i + 1` (the device writes) over consecutive
/// parts of slot `i`.
pub struct Virtqueue {
    rings: DmaRegion,
    buffers: DmaRegion,
    size: u16,
    used_offset: usize,
    slot_size: usize,
    slots: u16,
    device_writes: bool,
    chained: bool,
    avail_idx: u16,
    last_used: u16,
    in_flight: u64,
}

/// The legacy layout of a queue of `size` entries: the offset of the used
/// ring (descriptors and the available ring come first, then padding to a
/// page) and the total size.
fn layout(size: u16) -> (usize, usize) {
    let n = usize::from(size);
    let used_offset = (16 * n + 6 + 2 * n).next_multiple_of(PAGE);
    (used_offset, used_offset + 6 + 8 * n)
}

impl Virtqueue {
    fn new(
        size: u16,
        slots: u16,
        slot_size: usize,
        device_writes: bool,
        chained: bool,
        domain: Option<crate::iommu::DomainRef>,
    ) -> Option<Self> {
        let n = usize::from(size);
        let (used_offset, total) = layout(size);
        let rings = DmaRegion::for_device(total, domain)?;
        let slots = slots.min(if chained { size / 2 } else { size }).min(64);
        let buffers = DmaRegion::for_device(usize::from(slots) * slot_size, domain)?;
        let mut queue = Self {
            rings,
            buffers,
            size,
            used_offset,
            slot_size,
            slots,
            device_writes,
            chained,
            avail_idx: 0,
            last_used: 0,
            in_flight: 0,
        };
        // We poll; ask the device not to interrupt.
        queue.rings.write(16 * n, AVAIL_F_NO_INTERRUPT);
        Some(queue)
    }

    pub fn slots(&self) -> u16 {
        self.slots
    }

    pub fn slot_size(&self) -> usize {
        self.slot_size
    }

    /// Asks the device to interrupt when it uses a buffer (`on`), or not
    /// (the default: the available ring's NO_INTERRUPT flag, a hint the
    /// device may ignore). Turned on, `has_used` must be asked once more:
    /// the device may have looked at the flag just before.
    pub fn set_interrupts(&mut self, on: bool) {
        let n = usize::from(self.size);
        self.rings.write(16 * n, if on { 0 } else { AVAIL_F_NO_INTERRUPT });
        fence(Ordering::SeqCst);
    }

    /// Whether the device asks to be told of new buffers (2.7.10: it looks
    /// again after it has turned this on, so buffers already on the ring
    /// are found either way).
    fn wants_notify(&self) -> bool {
        // What was made available before the device's flag.
        fence(Ordering::SeqCst);
        self.rings.read::<u16>(self.used_offset) & USED_F_NO_NOTIFY == 0
    }

    /// Whether the device has finished with a slot not taken back yet
    /// (`pop_used`).
    pub fn has_used(&self) -> bool {
        self.rings.read::<u16>(self.used_offset + 2) != self.last_used
    }

    /// Whether the device holds any slot (has not used it yet).
    pub fn busy(&self) -> bool {
        self.in_flight != 0
    }

    fn posted(&self, slot: u16) -> bool {
        self.in_flight & 1 << slot != 0
    }

    /// Where the buffer slots are (the device's address of slot 0).
    pub fn buffers_phys(&self) -> u64 {
        self.buffers.phys()
    }

    /// Takes the buffer slots out of the device's IOMMU domain, keeping
    /// them: the device's next access to one faults (the IO_PAGE_FAULT
    /// check, `pcitest=iommu_fault`). False if they were in no domain or
    /// the IOMMU did not confirm.
    pub fn revoke_buffers(&mut self) -> bool {
        self.buffers.domain().is_some() && self.buffers.revoke()
    }

    /// A slot the device does not own, if any.
    pub fn free_slot(&self) -> Option<u16> {
        (0..self.slots).find(|&s| !self.posted(s))
    }

    /// Copies `data` into a free slot at `offset`; false if the slot is
    /// posted or the data does not fit.
    pub fn write_slot(&mut self, slot: u16, offset: usize, data: &[u8]) -> bool {
        if slot >= self.slots || self.posted(slot) || offset + data.len() > self.slot_size {
            return false;
        }
        self.buffers.copy_in(usize::from(slot) * self.slot_size + offset, data);
        true
    }

    /// Copies a free slot's bytes at `offset` into `out`.
    pub fn read_slot(&self, slot: u16, offset: usize, out: &mut [u8]) -> bool {
        if slot >= self.slots || self.posted(slot) || offset + out.len() > self.slot_size {
            return false;
        }
        self.buffers.copy_out(usize::from(slot) * self.slot_size + offset, out);
        true
    }

    /// Gives slot `slot` (its first `len` bytes) to the device. The caller
    /// then notifies the device (`ModernDevice::notify`).
    pub fn post(&mut self, slot: u16, len: usize) -> bool {
        if self.chained || slot >= self.slots || self.posted(slot) || len > self.slot_size {
            return false;
        }
        let flags = if self.device_writes { DESC_F_WRITE } else { 0 };
        self.describe(slot, 0, len, flags, None);
        self.make_available(slot, slot)
    }

    /// Gives slot `slot` of a chained queue to the device: its first
    /// `readable` bytes for the device to read, the `writable` bytes after
    /// them for it to write.
    pub fn post_chain(&mut self, slot: u16, readable: usize, writable: usize) -> bool {
        if !self.chained
            || slot >= self.slots
            || self.posted(slot)
            || readable == 0
            || writable == 0
            || readable + writable > self.slot_size
        {
            return false;
        }
        let (head, tail) = (2 * slot, 2 * slot + 1);
        self.describe(head, 0, readable, DESC_F_NEXT, Some(tail));
        self.describe(tail, readable, writable, DESC_F_WRITE, None);
        self.make_available(slot, head)
    }

    /// Fills descriptor `desc` with `len` bytes at `offset` in the slot the
    /// descriptor belongs to.
    fn describe(&mut self, desc: u16, offset: usize, len: usize, flags: u16, next: Option<u16>) {
        let slot = if self.chained { desc / 2 } else { desc };
        let at = 16 * usize::from(desc);
        let addr = self.buffers.phys() + (usize::from(slot) * self.slot_size + offset) as u64;
        self.rings.write(at, addr);
        self.rings.write(at + 8, len as u32);
        self.rings.write(at + 12, flags);
        self.rings.write(at + 14, next.unwrap_or(0));
    }

    /// Puts descriptor (chain) `head` of slot `slot` on the available ring.
    fn make_available(&mut self, slot: u16, head: u16) -> bool {
        let avail = 16 * usize::from(self.size);
        let ring_entry = avail + 4 + 2 * usize::from(self.avail_idx % self.size);
        self.rings.write(ring_entry, head);
        // The descriptor and ring entry before the index the device reads.
        fence(Ordering::SeqCst);
        self.avail_idx = self.avail_idx.wrapping_add(1);
        self.rings.write(avail + 2, self.avail_idx);
        self.in_flight |= 1 << slot;
        true
    }

    /// Guest-physical addresses of the descriptor table, the available
    /// (driver) ring and the used (device) ring, and the queue's size.
    fn addresses(&self) -> (u64, u64, u64, u16) {
        let base = self.rings.phys();
        (base, base + 16 * u64::from(self.size), base + self.used_offset as u64, self.size)
    }

    /// The next slot the device has finished with, and how many bytes it
    /// wrote into it.
    pub fn pop_used(&mut self) -> Option<(u16, usize)> {
        let used_idx: u16 = self.rings.read(self.used_offset + 2);
        if used_idx == self.last_used {
            return None;
        }
        // Read the entry only after seeing the index that covers it.
        fence(Ordering::SeqCst);
        let entry = self.used_offset + 4 + 8 * usize::from(self.last_used % self.size);
        let id: u32 = self.rings.read(entry);
        let len: u32 = self.rings.read(entry + 4);
        self.last_used = self.last_used.wrapping_add(1);
        let head = u16::try_from(id).ok()?;
        let slot = if self.chained { head / 2 } else { head };
        let slot = Some(slot).filter(|&s| s < self.slots && self.posted(s))?;
        self.in_flight &= !(1 << slot);
        Some((slot, (len as usize).min(self.slot_size)))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InitError {
    NoQueue(u16),
    OutOfMemory,
    /// No common or notify structure among the capabilities.
    NoModernLayout,
    /// A structure's BAR is not an assigned memory BAR.
    NoMemoryBar,
    /// The status did not read 0 after a reset.
    ResetTimeout,
    /// The device does not offer VIRTIO_F_VERSION_1.
    NoVersion1,
    /// The device cleared FEATURES_OK.
    FeaturesRefused,
    /// A structure's capability puts it (offset, length) past the end of
    /// its BAR.
    OutsideBar {
        bar: u8,
        offset: u32,
        length: u32,
    },
    /// Queue `queue`'s notify address (queue_notify_off times the
    /// multiplier) is past the notify structure.
    NotifyOutside {
        queue: u16,
        offset: u64,
    },
    /// The device read back another MSI-X entry than the one written for
    /// queue `queue` (it has fewer, or could not use it): `read`.
    VectorRefused {
        queue: u16,
        read: u16,
    },
}

/// Whether a queue's notify address, `queue_notify_off` times the
/// notify capability's multiplier, leaves the 2 bytes written there
/// inside the notify structure of `len` bytes (virtio 1.2, 4.1.4.4).
fn notify_fits(queue_notify_off: u16, multiplier: u32, len: u32) -> bool {
    u64::from(queue_notify_off) * u64::from(multiplier) + 2 <= u64::from(len)
}

/// Whether a structure at `offset`, `len` bytes, lies inside a BAR of
/// `bar_len` bytes.
fn inside_bar(offset: u32, len: u64, bar_len: u64) -> bool {
    u64::from(offset).checked_add(len).is_some_and(|end| end <= bar_len)
}

/// Resets every virtio device on the PCI bus (status 0), whichever driver
/// owns it, so that none reads or writes memory any more: before a kernel
/// handover, when this kernel's memory is about to be reused. The drivers
/// are not told (no CPU runs them any more). Returns how many were reset.
/// Devices are reset through the status register their driver registered
/// (`MODERN_STATUS`): no mapping is made here.
pub fn reset_all() -> u32 {
    let mut count = 0;
    let keep = KEEP_RUNNING.load(Ordering::Acquire);
    for slot in &MODERN_STATUS {
        let status = slot.load(Ordering::Acquire);
        // The device left running for the next kernel (its memory kept;
        // `ModernDevice::keep_running_across_handover`).
        if status != 0 && status != keep {
            // SAFETY: a registered address is the device_status byte of a
            // live ModernDevice's common configuration (mapped uncached for
            // as long as the kernel runs: MMIO mappings are never removed);
            // writing 0 resets the device.
            unsafe {
                core::ptr::with_exposed_provenance_mut::<u8>(status as usize).write_volatile(0)
            };
            count += 1;
        }
    }
    count
}

// ---- The modern interface ------------------------------------------------

/// `VIRTIO_F_VERSION_1`: a modern device refuses a driver without it.
pub const F_VERSION_1: u64 = 1 << 32;
/// `VIRTIO_F_ACCESS_PLATFORM`: the device's DMA goes through the
/// platform's translation (an IOMMU) rather than reaching physical memory
/// directly; a device that offers it may refuse a driver without it. Always
/// accepted: without an IOMMU, or in passthrough, the translation is the
/// identity, and in a domain it is what the driver mapped.
pub const F_ACCESS_PLATFORM: u64 = 1 << 33;
const STATUS_FEATURES_OK: u8 = 8;
const STATUS_NEEDS_RESET: u8 = 0x40;

/// Vendor-specific PCI capability (`virtio_pci_cap`) and its types.
const CAP_VENDOR: u8 = 0x09;
const CAP_COMMON: u8 = 1;
const CAP_NOTIFY: u8 = 2;
const CAP_DEVICE: u8 = 4;

/// Offsets in the common configuration (`virtio_pci_common_cfg`).
const C_DEVICE_FEATURE_SELECT: usize = 0x00;
const C_DEVICE_FEATURE: usize = 0x04;
const C_DRIVER_FEATURE_SELECT: usize = 0x08;
const C_DRIVER_FEATURE: usize = 0x0c;
const C_NUM_QUEUES: usize = 0x12;
const C_DEVICE_STATUS: usize = 0x14;
const C_QUEUE_SELECT: usize = 0x16;
const C_QUEUE_SIZE: usize = 0x18;
const C_QUEUE_MSIX_VECTOR: usize = 0x1a;
const C_QUEUE_ENABLE: usize = 0x1c;
const C_QUEUE_NOTIFY_OFF: usize = 0x1e;
const C_QUEUE_DESC: usize = 0x20;
const C_QUEUE_DRIVER: usize = 0x28;
const C_QUEUE_DEVICE: usize = 0x30;
const COMMON_LEN: u64 = 0x38;

/// Where one structure is: BAR, offset in it, length.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CapRef {
    pub bar: u8,
    pub offset: u32,
    pub length: u32,
}

/// The structures a modern driver needs.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ModernLayout {
    pub common: CapRef,
    pub notify: CapRef,
    pub notify_multiplier: u32,
    pub device: Option<CapRef>,
}

/// Finds the modern structures among the capabilities (`caps`: offset and
/// id of each, `read` a configuration dword). The first of each type
/// counts, as the specification asks.
fn find_layout(caps: &[(u8, u8)], read: impl Fn(u8) -> u32) -> Option<ModernLayout> {
    let (mut common, mut notify, mut device) = (None, None, None);
    let mut multiplier = 0;
    for &(at, id) in caps {
        if id != CAP_VENDOR {
            continue;
        }
        let head = read(at);
        let (cap_len, kind) = ((head >> 16) as u8, (head >> 24) as u8);
        if cap_len < 16 {
            continue;
        }
        let bar = read(at + 4) as u8;
        let r = CapRef { bar, offset: read(at + 8), length: read(at + 12) };
        if bar > 5 {
            continue;
        }
        match kind {
            CAP_COMMON if common.is_none() => common = Some(r),
            CAP_NOTIFY if notify.is_none() && cap_len >= 20 => {
                notify = Some(r);
                multiplier = read(at + 16);
            }
            CAP_DEVICE if device.is_none() => device = Some(r),
            _ => {}
        }
    }
    Some(ModernLayout {
        common: common.filter(|c| u64::from(c.length) >= COMMON_LEN)?,
        notify: notify?,
        notify_multiplier: multiplier,
        device,
    })
}

/// Times devices were told of new buffers, and times they asked not to be.
pub static NOTIFIED: AtomicU64 = AtomicU64::new(0);
pub static SPARED: AtomicU64 = AtomicU64::new(0);

/// Modern devices' device_status addresses, for `reset_all` (0: free).
static MODERN_STATUS: [core::sync::atomic::AtomicU64; 8] =
    [const { core::sync::atomic::AtomicU64::new(0) }; 8];

/// The device_status address of the device a kernel handover leaves
/// running (0: none), which `reset_all` skips.
static KEEP_RUNNING: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// A virtio device driven through the modern PCI interface. The queues
/// are the same split virtqueues as the legacy ones (`Virtqueue`), their
/// three parts given to the device separately.
pub struct ModernDevice {
    common: u64,
    notify: u64,
    notify_multiplier: u32,
    /// The notify structure's length (at least 2).
    notify_len: u32,
    device: u64,
    device_len: u32,
    wanted: u64,
    features: u64,
    /// Our slot in MODERN_STATUS.
    registered: Option<usize>,
    queue_notify: [u16; MAX_QUEUES],
    // Dropped after `drop` has reset the device (fields drop last).
    queues: [Option<Virtqueue>; MAX_QUEUES],
    /// The device's IOMMU domain, which the queues are mapped into: let
    /// go after them (the device back in passthrough).
    iommu: Option<crate::iommu::Attachment>,
}

impl ModernDevice {
    /// Finds the device's structures, maps them, resets the device and
    /// negotiates `wanted & offered` features (VERSION_1 always); set up
    /// the queues with `setup_queue`/`setup_chained_queue`, then `start`.
    pub fn new(function: &Function, wanted: u64) -> Result<Self, InitError> {
        let mut caps = [(0u8, 0u8); 48];
        let mut n = 0;
        function.capabilities(|at, id| {
            if n < caps.len() {
                caps[n] = (at, id);
                n += 1;
            }
        });
        let layout =
            find_layout(&caps[..n], |o| function.config_u32(o)).ok_or(InitError::NoModernLayout)?;
        let map = |r: CapRef, min: u64| -> Result<u64, InitError> {
            let base = function.memory_bar(r.bar).ok_or(InitError::NoMemoryBar)?;
            let len = u64::from(r.length).max(min);
            // The capability is the device's word: what is mapped (and
            // later written) stays inside the BAR it names.
            let bar_len = function.memory_bar_len(r.bar).ok_or(InitError::NoMemoryBar)?;
            if !inside_bar(r.offset, len, bar_len) {
                return Err(InitError::OutsideBar {
                    bar: r.bar,
                    offset: r.offset,
                    length: r.length,
                });
            }
            super::paging::map_mmio(base + u64::from(r.offset), len)
                .map_err(|_| InitError::OutOfMemory)
        };
        let common = map(layout.common, COMMON_LEN)?;
        // Notify addresses: queue_notify_off * multiplier within the
        // structure (at least the 2 bytes of queue 0's).
        let notify = map(layout.notify, 2)?;
        let (device, device_len) = match layout.device {
            Some(r) => (map(r, 4)?, r.length),
            None => (0, 0),
        };
        // In a domain of its own before it is given any memory.
        let iommu = crate::iommu::attach(function);
        function.enable_memory_and_dma();
        let mut dev = Self {
            common,
            notify,
            notify_multiplier: layout.notify_multiplier,
            notify_len: layout.notify.length.max(2),
            device,
            device_len,
            wanted: wanted | F_VERSION_1 | F_ACCESS_PLATFORM,
            features: 0,
            registered: None,
            queue_notify: [0; MAX_QUEUES],
            queues: [const { None }; MAX_QUEUES],
            iommu,
        };
        dev.registered = MODERN_STATUS.iter().position(|s| {
            s.compare_exchange(
                0,
                common + C_DEVICE_STATUS as u64,
                Ordering::AcqRel,
                Ordering::Relaxed,
            )
            .is_ok()
        });
        dev.negotiate()?;
        Ok(dev)
    }

    fn reg<T>(&self, offset: usize) -> *mut T {
        core::ptr::with_exposed_provenance_mut((self.common as usize) + offset)
    }

    fn read<T: Copy>(&self, offset: usize) -> T {
        assert!(offset + size_of::<T>() <= COMMON_LEN as usize);
        // SAFETY: a register of the common configuration this value mapped
        // (uncached, COMMON_LEN bytes), naturally aligned (the offsets are
        // the specification's).
        unsafe { self.reg::<T>(offset).read_volatile() }
    }

    fn write<T: Copy>(&mut self, offset: usize, value: T) {
        assert!(offset + size_of::<T>() <= COMMON_LEN as usize);
        // SAFETY: as in `read`. Writes can make the device DMA, but only to
        // queues this value owns (their addresses are the only ones given).
        unsafe { self.reg::<T>(offset).write_volatile(value) }
    }

    fn status(&self) -> u8 {
        self.read(C_DEVICE_STATUS)
    }

    fn set_status(&mut self, status: u8) {
        self.write(C_DEVICE_STATUS, status);
    }

    /// Reset, ACKNOWLEDGE, DRIVER, features, FEATURES_OK.
    fn negotiate(&mut self) -> Result<(), InitError> {
        self.set_status(0);
        // The device is reset when the status reads 0 again.
        let mut spins = 0u32;
        while self.status() != 0 {
            spins += 1;
            if spins > 1_000_000 {
                return Err(InitError::ResetTimeout);
            }
            core::hint::spin_loop();
        }
        self.set_status(STATUS_ACKNOWLEDGE);
        self.set_status(STATUS_ACKNOWLEDGE | STATUS_DRIVER);
        let mut offered = 0u64;
        for half in 0..2u32 {
            self.write(C_DEVICE_FEATURE_SELECT, half);
            offered |= u64::from(self.read::<u32>(C_DEVICE_FEATURE)) << (32 * half);
        }
        let features = offered & self.wanted;
        if features & F_VERSION_1 == 0 {
            self.set_status(STATUS_FAILED);
            return Err(InitError::NoVersion1);
        }
        for half in 0..2u32 {
            self.write(C_DRIVER_FEATURE_SELECT, half);
            self.write(C_DRIVER_FEATURE, (features >> (32 * half)) as u32);
        }
        self.set_status(STATUS_ACKNOWLEDGE | STATUS_DRIVER | STATUS_FEATURES_OK);
        if self.status() & STATUS_FEATURES_OK == 0 {
            self.set_status(STATUS_FAILED);
            return Err(InitError::FeaturesRefused);
        }
        self.features = features;
        Ok(())
    }

    /// The device's IOMMU domain, for memory it is given besides its
    /// queues (`DmaBuffer::new`); none in passthrough.
    pub fn dma_domain(&self) -> Option<crate::iommu::DomainRef> {
        self.iommu.as_ref().map(|a| a.domain())
    }

    /// The negotiated features.
    pub fn features(&self) -> u64 {
        self.features
    }

    pub fn num_queues(&self) -> u16 {
        self.read(C_NUM_QUEUES)
    }

    /// Sets up queue `index` with up to `slots` buffers of `slot_size`
    /// bytes (`device_writes`: buffers the device fills).
    pub fn setup_queue(
        &mut self,
        index: u16,
        slots: u16,
        slot_size: usize,
        device_writes: bool,
    ) -> Result<(), InitError> {
        self.setup(index, slots, slot_size, device_writes, false)
    }

    /// Sets up queue `index` for requests the device reads and answers
    /// (`Virtqueue::post_chain`).
    pub fn setup_chained_queue(
        &mut self,
        index: u16,
        slots: u16,
        slot_size: usize,
    ) -> Result<(), InitError> {
        self.setup(index, slots, slot_size, false, true)
    }

    fn setup(
        &mut self,
        index: u16,
        slots: u16,
        slot_size: usize,
        device_writes: bool,
        chained: bool,
    ) -> Result<(), InitError> {
        let i = usize::from(index);
        if i >= MAX_QUEUES || index >= self.num_queues() {
            return Err(InitError::NoQueue(index));
        }
        self.write(C_QUEUE_SELECT, index);
        let max: u16 = self.read(C_QUEUE_SIZE);
        if max == 0 {
            return Err(InitError::NoQueue(index));
        }
        // Where `notify` will write, checked before the device is given
        // the queue.
        let notify_off: u16 = self.read(C_QUEUE_NOTIFY_OFF);
        if !notify_fits(notify_off, self.notify_multiplier, self.notify_len) {
            return Err(InitError::NotifyOutside {
                queue: index,
                offset: u64::from(notify_off) * u64::from(self.notify_multiplier),
            });
        }
        // A ring for the buffers asked for (a chained request takes two
        // descriptors), as far as the device allows: a power of two.
        let needed = if chained { slots.saturating_mul(2) } else { slots };
        let most = max.min(needed.max(1).checked_next_power_of_two().unwrap_or(1 << 15));
        let size = 1u16 << (15 - most.leading_zeros());
        let queue =
            Virtqueue::new(size, slots, slot_size, device_writes, chained, self.dma_domain())
                .ok_or(InitError::OutOfMemory)?;
        let (desc, driver, device, size) = queue.addresses();
        self.write(C_QUEUE_SIZE, size);
        for (offset, addr) in
            [(C_QUEUE_DESC, desc), (C_QUEUE_DRIVER, driver), (C_QUEUE_DEVICE, device)]
        {
            self.write(offset, addr as u32);
            self.write(offset + 4, (addr >> 32) as u32);
        }
        self.queue_notify[i] = notify_off;
        self.write(C_QUEUE_ENABLE, 1u16);
        self.queues[i] = Some(queue);
        Ok(())
    }

    /// Has queue `index` (set up) signal MSI-X table entry `entry` when
    /// the device uses a buffer, and asks it to (virtio 1.2, 4.1.4.3:
    /// queue_msix_vector, read back: a device that cannot use the entry
    /// answers NO_VECTOR). The function's MSI-X is the caller's
    /// (`arch::msix::Msix`, enabled and the entry routed).
    pub fn route_queue(&mut self, index: u16, entry: u16) -> Result<(), InitError> {
        let i = usize::from(index);
        if i >= MAX_QUEUES || self.queues[i].is_none() {
            return Err(InitError::NoQueue(index));
        }
        self.write(C_QUEUE_SELECT, index);
        self.write(C_QUEUE_MSIX_VECTOR, entry);
        let read: u16 = self.read(C_QUEUE_MSIX_VECTOR);
        if read != entry {
            return Err(InitError::VectorRefused { queue: index, read });
        }
        if let Some(q) = self.queues[i].as_mut() {
            q.set_interrupts(true);
        }
        Ok(())
    }

    /// Tells the device the driver is ready.
    pub fn start(&mut self) {
        self.set_status(STATUS_ACKNOWLEDGE | STATUS_DRIVER | STATUS_FEATURES_OK | STATUS_DRIVER_OK);
    }

    /// Whether the device gave up (DEVICE_NEEDS_RESET, FAILED).
    pub fn failed(&self) -> bool {
        self.status() & (STATUS_FAILED | STATUS_NEEDS_RESET) != 0
    }

    /// Whether the device must be set up again: it gave up
    /// (DEVICE_NEEDS_RESET, FAILED), or it was reset under the driver
    /// (DRIVER_OK gone: its queues are forgotten).
    pub fn needs_reset(&self) -> bool {
        let status = self.status();
        status & (STATUS_FAILED | STATUS_NEEDS_RESET) != 0 || status & STATUS_DRIVER_OK == 0
    }

    /// Leaves the device running across a kernel handover (`keep`):
    /// `reset_all` skips it, so what it shows stays shown; the memory it
    /// was given (`queue_memory`, and its driver's own) must then be kept
    /// for the next kernel, which resets it before it lets that memory
    /// go. `false`: reset with the others (a handover given up).
    pub fn keep_running_across_handover(&self, keep: bool) {
        let me = self.common + C_DEVICE_STATUS as u64;
        let value = if keep { me } else { 0 };
        let _ = KEEP_RUNNING.fetch_update(Ordering::AcqRel, Ordering::Acquire, |now| {
            (keep || now == me).then_some(value)
        });
    }

    /// The memory the device was given for its queues (their rings and
    /// buffer slots): each area's physical address and bytes.
    pub fn queue_memory(&self, mut f: impl FnMut(u64, u64)) {
        for q in self.queues.iter().flatten() {
            f(q.rings.phys(), q.rings.len() as u64);
            f(q.buffers.phys(), q.buffers.len() as u64);
        }
    }

    /// Sets the device up again in place (after it gave up or was reset):
    /// reset, the old queues freed (the device no longer uses them), the
    /// features negotiated again; set up the queues and `start` again.
    pub fn reinit(&mut self) -> Result<(), InitError> {
        self.set_status(0);
        self.queues = [const { None }; MAX_QUEUES];
        self.negotiate()
    }

    /// Resets the device now (status 0), as a recovery test does
    /// (`gpureset=`): what was in flight is lost.
    pub fn reset_now(&mut self) {
        self.set_status(0);
    }

    pub fn queue(&mut self, index: u16) -> Option<&mut Virtqueue> {
        self.queues.get_mut(usize::from(index))?.as_mut()
    }

    pub fn queue_ref(&self, index: u16) -> Option<&Virtqueue> {
        self.queues.get(usize::from(index))?.as_ref()
    }

    /// Tells the device that queue `index` has new buffers, unless it says
    /// that it is looking (`Virtqueue::wants_notify`): under a hypervisor
    /// each time told is an exit from the machine.
    pub fn notify(&mut self, index: u16) {
        let i = usize::from(index);
        let Some(queue) = self.queues.get(i).and_then(Option::as_ref) else { return };
        if !queue.wants_notify() {
            SPARED.fetch_add(1, Ordering::Relaxed);
            return;
        }
        NOTIFIED.fetch_add(1, Ordering::Relaxed);
        let at = u64::from(self.queue_notify[i]) * u64::from(self.notify_multiplier);
        let addr = core::ptr::with_exposed_provenance_mut::<u16>((self.notify + at) as usize);
        // SAFETY: the queue's notify address inside the notify structure
        // this value mapped (`setup` refused a queue_notify_off whose
        // address with the multiplier is outside); writing the queue's index
        // makes the device read that queue, which this value owns.
        unsafe { addr.write_volatile(index) };
    }

    /// The byte at `offset` of the device configuration (0 outside it).
    pub fn config_u8(&self, offset: u16) -> u8 {
        if self.device == 0 || u32::from(offset) + 1 > self.device_len.max(1) {
            return 0;
        }
        let addr =
            core::ptr::with_exposed_provenance::<u8>((self.device + u64::from(offset)) as usize);
        // SAFETY: inside the device configuration this value mapped.
        unsafe { addr.read_volatile() }
    }

    /// The little-endian u32 at `offset` of the device configuration (0
    /// outside it).
    pub fn config_u32(&self, offset: u16) -> u32 {
        if self.device == 0 || u32::from(offset) + 4 > self.device_len.max(4) {
            return 0;
        }
        let addr =
            core::ptr::with_exposed_provenance::<u32>((self.device + u64::from(offset)) as usize);
        // SAFETY: inside the device configuration this value mapped,
        // 4-byte aligned (callers' offsets are the specification's).
        unsafe { addr.read_volatile() }
    }

    /// Writes the byte at `offset` of the device configuration (nothing
    /// outside it): virtio-input selects what its configuration shows by
    /// its `select` and `subsel` bytes.
    pub fn set_config_u8(&mut self, offset: u16, value: u8) {
        if self.device == 0 || u32::from(offset) + 1 > self.device_len.max(1) {
            return;
        }
        let addr = core::ptr::with_exposed_provenance_mut::<u8>(
            (self.device + u64::from(offset)) as usize,
        );
        // SAFETY: as in `config_u8`.
        unsafe { addr.write_volatile(value) }
    }

    pub fn set_config_u32(&mut self, offset: u16, value: u32) {
        if self.device == 0 || u32::from(offset) + 4 > self.device_len.max(4) {
            return;
        }
        let addr = core::ptr::with_exposed_provenance_mut::<u32>(
            (self.device + u64::from(offset)) as usize,
        );
        // SAFETY: as in `config_u32`.
        unsafe { addr.write_volatile(value) }
    }
}

impl Drop for ModernDevice {
    fn drop(&mut self) {
        // Reset: the device stops using the queues before they are freed.
        self.set_status(0);
        self.keep_running_across_handover(false);
        if let Some(i) = self.registered {
            MODERN_STATUS[i].store(0, Ordering::Release);
        }
    }
}

// ---- Device-readable memory in chunks --------------------------------------

/// Zeroed memory the device may read and write, in physically contiguous
/// chunks (a GPU resource's backing: megabytes, so not one region). The
/// owner must make the device forget it (detach it, or reset the device)
/// before dropping it.
pub struct DmaBuffer {
    regions: alloc::vec::Vec<DmaRegion>,
    len: usize,
}

impl DmaBuffer {
    /// `bytes` in chunks of at most `max_chunk_pages` pages (fewer when
    /// that much contiguous memory is not free; at most `max_chunks`).
    /// Mapped into `domain` (the device's, `ModernDevice::dma_domain`).
    pub fn new(
        bytes: usize,
        max_chunk_pages: usize,
        max_chunks: usize,
        domain: Option<crate::iommu::DomainRef>,
    ) -> Option<Self> {
        use crate::mm::heap::TryVec;
        let mut regions = alloc::vec::Vec::new();
        regions.try_reserve_exact(max_chunks.min(bytes.div_ceil(PAGE))).ok()?;
        let mut left = bytes.div_ceil(PAGE);
        let mut chunk = max_chunk_pages.max(1);
        while left > 0 {
            if regions.len() == max_chunks {
                return None;
            }
            let pages = chunk.min(left);
            match DmaRegion::for_device(pages * PAGE, domain) {
                Some(r) => {
                    regions.try_push(r).ok()?;
                    left -= pages;
                }
                None if chunk > 1 => chunk /= 2,
                None => return None,
            }
        }
        Some(Self { regions, len: bytes })
    }

    /// Memory a previous kernel gave a device, taken over after a kernel
    /// handover (`handover::scanout`): `chunks` (physical address,
    /// bytes), page-aligned, in order, of which `bytes` are used; their
    /// contents kept. Mapped into `domain`. The frames must be ones
    /// `mm::init` claimed for this and that nothing else owns: dropping
    /// the buffer frees them. None: a chunk not page-aligned, too many,
    /// or no memory for the list (what was taken over is freed).
    pub fn adopt(
        chunks: impl Iterator<Item = (u64, u64)>,
        bytes: usize,
        max_chunks: usize,
        domain: Option<crate::iommu::DomainRef>,
    ) -> Option<Self> {
        use crate::mm::heap::TryVec;
        let mut regions = alloc::vec::Vec::new();
        for (phys, len) in chunks {
            if regions.len() == max_chunks {
                return None;
            }
            let region = DmaRegion::adopt(phys, len, domain)?;
            regions.try_push(region).ok()?;
        }
        let total: usize = regions.iter().map(DmaRegion::len).sum();
        (total >= bytes).then_some(Self { regions, len: bytes })
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn chunks(&self) -> usize {
        self.regions.len()
    }

    /// Chunk `index`: guest-physical address and bytes.
    pub fn chunk(&self, index: usize) -> (u64, u32) {
        self.regions.get(index).map_or((0, 0), |r| (r.phys(), r.len() as u32))
    }

    /// Stores `pixels` (as little-endian u32s) from byte `offset`; what
    /// falls past the end is dropped.
    pub fn write_u32s(&mut self, offset: usize, pixels: &[u32]) {
        // SAFETY: u32s are 4 initialized bytes each; x86 is little-endian,
        // so these are the bytes the device expects.
        let bytes =
            unsafe { core::slice::from_raw_parts(pixels.as_ptr().cast::<u8>(), pixels.len() * 4) };
        let bytes = &bytes[..bytes.len().min(self.len.saturating_sub(offset))];
        let mut base = 0;
        for region in &mut self.regions {
            let size = region.len();
            if let Some((at, from, n)) = overlap(base, size, offset, bytes.len()) {
                region.copy_in(at, &bytes[from..from + n]);
            }
            base += size;
        }
    }
}

/// The part of a write of `len` bytes at `offset` that falls in the chunk
/// of `size` bytes at `base`: (offset in the chunk, offset in the data,
/// bytes).
fn overlap(base: usize, size: usize, offset: usize, len: usize) -> Option<(usize, usize, usize)> {
    let (lo, hi) = (offset.max(base), (offset + len).min(base + size));
    (lo < hi).then(|| (lo - base, lo - offset, hi - lo))
}

#[cfg(test)]
mod tests {
    use super::{CapRef, ModernLayout, find_layout, inside_bar, layout, notify_fits, overlap};

    /// A device's queue_notify_off and multiplier, and its capabilities'
    /// offsets and lengths, are checked against what was mapped: a write
    /// to a notify address or a mapping past the structure is refused.
    #[test]
    fn notify_addresses_and_structures_stay_inside() {
        // QEMU's: 4-byte multiplier, a 0x1000-byte notify structure.
        assert!(notify_fits(0, 4, 0x1000));
        assert!(notify_fits(0x3ff, 4, 0x1000));
        assert!(!notify_fits(0x400, 4, 0x1000));
        assert!(!notify_fits(u16::MAX, u32::MAX, 0x1000));
        assert!(notify_fits(7, 0, 2), "multiplier 0: every queue at offset 0");
        assert!(inside_bar(0x3000, 0x1000, 0x4000));
        assert!(!inside_bar(0x3000, 0x1001, 0x4000));
        assert!(!inside_bar(u32::MAX, u64::MAX, u64::MAX));
    }

    #[test]
    fn modern_layout_from_capabilities() {
        // QEMU's virtio-pci layout: common, ISR, device, notify in BAR 4.
        let cfg = [
            (0x84u8, 0x0110_7009u32), // vendor, next 0x70, len 16, common
            (0x88, 4),
            (0x8c, 0x0000),
            (0x90, 0x1000),
            (0x70, 0x0310_6009), // ISR (3): ignored
            (0x74, 4),
            (0x60, 0x0410_5009), // device configuration
            (0x64, 4),
            (0x68, 0x2000),
            (0x6c, 0x1000),
            (0xa0, 0x0214_0009), // notify, cap_len 20
            (0xa4, 4),
            (0xa8, 0x3000),
            (0xac, 0x1000),
            (0xb0, 4), // notify_off_multiplier
        ];
        let read = |o: u8| cfg.iter().find(|d| d.0 == o).map_or(0, |d| d.1);
        let caps = [(0x84, 9), (0x70, 9), (0x60, 9), (0xa0, 9), (0x40, 0x11)];
        let layout = find_layout(&caps, read).unwrap();
        assert_eq!(
            layout,
            ModernLayout {
                common: CapRef { bar: 4, offset: 0, length: 0x1000 },
                notify: CapRef { bar: 4, offset: 0x3000, length: 0x1000 },
                notify_multiplier: 4,
                device: Some(CapRef { bar: 4, offset: 0x2000, length: 0x1000 }),
            }
        );
        // Without a notify structure there is no modern interface.
        assert_eq!(find_layout(&caps[..3], read), None);
    }

    #[test]
    fn writes_split_over_chunks() {
        // Chunks of 8, 8 and 16 bytes at 0, 8, 16; 12 bytes written at 6.
        let pieces: Vec<_> =
            [(0, 8), (8, 8), (16, 16)].iter().map(|&(b, s)| overlap(b, s, 6, 12)).collect();
        assert_eq!(pieces, [Some((6, 0, 2)), Some((0, 2, 8)), Some((0, 10, 2))]);
        assert_eq!(overlap(0, 8, 8, 8), None);
        assert_eq!(overlap(8, 8, 8, 8), Some((0, 0, 8)));
        assert_eq!(overlap(0, 8, 4, 0), None);
    }

    #[test]
    fn legacy_queue_layout() {
        // 256 entries: 4096 bytes of descriptors, 518 of available ring,
        // the used ring on the next page.
        assert_eq!(layout(256), (8192, 8192 + 6 + 8 * 256));
        assert_eq!(layout(16), (4096, 4096 + 6 + 128));
    }
}
