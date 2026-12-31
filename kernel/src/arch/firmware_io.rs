//! The accesses the firmware's AML asks for (ARCHITECTURE "ACPI: the AML
//! interpreter", its platform): its operation regions' SystemMemory and
//! SystemIO reads and writes. ACPI's contract is that the operating
//! system makes them for the firmware, so what they touch is the
//! firmware's business; what the kernel owns is not: an address in RAM
//! the kernel allocates from (usable, bootloader-reclaimable, the
//! kernel's image and modules, the framebuffer) is refused, whatever the
//! table says.
//!
//! - **Memory** the memory map gives the firmware (ACPI NVS, ACPI
//!   reclaimable, reserved-and-mapped) is reached through the HHDM, which
//!   maps it write-back: mapping it again uncached would alias one page
//!   with two memory types. Every other address (a hole in the map, or
//!   reserved) is device memory, mapped uncached a page at a time on
//!   first use and kept (at most `MAX_PAGES`).
//! - **I/O ports** (x86-64; refused elsewhere), 8, 16 or 32 bits.
//!
//! `init` takes the memory map once the heap is up; before it every
//! memory access is refused.

use crate::boot::BootMemoryMap;
use crate::mm::PAGE_SIZE;
use crate::mm::heap::TryVec;
use crate::mm::memmap::RegionKind;
use crate::sync::IrqMutex;
use alloc::vec::Vec;

/// An access not made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    /// The address is RAM the kernel owns (its region's kind).
    KernelMemory(&'static str),
    /// Not a width this access can take (memory: 8-64; ports: 8-32), or
    /// not aligned to it.
    Width,
    /// No more device pages can be mapped (`MAX_PAGES`), or the map failed.
    NoMapping,
    /// No I/O ports on this architecture.
    NoPorts,
    /// `init` has not run.
    NotReady,
}

/// Device pages mapped for the firmware at most.
pub const MAX_PAGES: usize = 64;

#[derive(Clone, Copy)]
struct Range {
    start: u64,
    end: u64,
    kind: RegionKind,
}

struct State {
    ranges: Vec<Range>,
    /// (physical page, its virtual address).
    pages: Vec<(u64, u64)>,
    hhdm: u64,
}

static STATE: IrqMutex<Option<State>> = IrqMutex::named("firmware_io", None);

/// Keeps the memory map's ranges; false (and every memory access refused)
/// when there is no memory for them.
pub fn init(map: &BootMemoryMap, hhdm: u64) -> bool {
    let mut ranges = Vec::new();
    for r in map.iter() {
        if ranges
            .try_push(Range { start: r.base, end: r.base.saturating_add(r.len), kind: r.kind })
            .is_err()
        {
            return false;
        }
    }
    *STATE.lock() = Some(State { ranges, pages: Vec::new(), hhdm });
    true
}

/// How an address is reached.
enum Way {
    Hhdm,
    Device,
}

fn way(state: &State, phys: u64, bytes: u64) -> Result<Way, Refused> {
    let end = phys.checked_add(bytes).ok_or(Refused::Width)?;
    let mut way = Way::Device;
    for r in state.ranges.iter().filter(|r| r.start < end && phys < r.end) {
        match r.kind {
            RegionKind::AcpiNvs | RegionKind::AcpiReclaimable | RegionKind::ReservedMapped => {
                // Wholly inside one such region, or refused: an access
                // straddling into the kernel's RAM is the kernel's.
                if r.start <= phys && end <= r.end {
                    way = Way::Hhdm;
                } else {
                    return Err(Refused::KernelMemory("a region's edge"));
                }
            }
            RegionKind::Reserved | RegionKind::BadMemory | RegionKind::Unknown(_) => {}
            kind @ (RegionKind::Usable
            | RegionKind::BootloaderReclaimable
            | RegionKind::ExecutableAndModules
            | RegionKind::Framebuffer) => return Err(Refused::KernelMemory(kind.name())),
        }
    }
    Ok(way)
}

/// The virtual address of `phys` (aligned to `bytes`, inside one page).
fn address(phys: u64, bytes: u64) -> Result<u64, Refused> {
    if !matches!(bytes, 1 | 2 | 4 | 8) || !phys.is_multiple_of(bytes) {
        return Err(Refused::Width);
    }
    let mut guard = STATE.lock();
    let state = guard.as_mut().ok_or(Refused::NotReady)?;
    match way(state, phys, bytes)? {
        Way::Hhdm => state.hhdm.checked_add(phys).ok_or(Refused::Width),
        Way::Device => {
            let page = phys & !(PAGE_SIZE - 1);
            if let Some(&(_, virt)) = state.pages.iter().find(|(p, _)| *p == page) {
                return Ok(virt + (phys - page));
            }
            if state.pages.len() >= MAX_PAGES {
                return Err(Refused::NoMapping);
            }
            state.pages.try_reserve(1).map_err(|_| Refused::NoMapping)?;
            let virt = super::paging::map_mmio(page, PAGE_SIZE).map_err(|_| Refused::NoMapping)?;
            let _ = state.pages.try_push((page, virt));
            Ok(virt + (phys - page))
        }
    }
}

/// Reads `bits` (8, 16, 32 or 64) of physical memory at `phys`.
pub fn memory_read(phys: u64, bits: u8) -> Result<u64, Refused> {
    let virt = address(phys, u64::from(bits / 8))? as usize;
    // SAFETY: `address` refused the kernel's RAM; `virt` maps `phys`
    // (the HHDM for the firmware's RAM, an uncached page kept for good
    // for device memory), aligned to the width. What the firmware's
    // region holds is its own: reading it changes no memory of the
    // kernel's.
    Ok(unsafe {
        match bits {
            8 => u64::from(core::ptr::with_exposed_provenance::<u8>(virt).read_volatile()),
            16 => u64::from(core::ptr::with_exposed_provenance::<u16>(virt).read_volatile()),
            32 => u64::from(core::ptr::with_exposed_provenance::<u32>(virt).read_volatile()),
            _ => core::ptr::with_exposed_provenance::<u64>(virt).read_volatile(),
        }
    })
}

/// Writes `bits` of `value` to physical memory at `phys`.
pub fn memory_write(phys: u64, bits: u8, value: u64) -> Result<(), Refused> {
    let virt = address(phys, u64::from(bits / 8))? as usize;
    // SAFETY: as in `memory_read`: memory the firmware owns (its RAM or a
    // device's registers), never the kernel's; a device the firmware
    // programs this way is the firmware's to program (ACPI's contract).
    unsafe {
        match bits {
            8 => core::ptr::with_exposed_provenance_mut::<u8>(virt).write_volatile(value as u8),
            16 => core::ptr::with_exposed_provenance_mut::<u16>(virt).write_volatile(value as u16),
            32 => core::ptr::with_exposed_provenance_mut::<u32>(virt).write_volatile(value as u32),
            _ => core::ptr::with_exposed_provenance_mut::<u64>(virt).write_volatile(value),
        }
    }
    Ok(())
}

/// Reads `bits` (8, 16 or 32) from I/O port `port`.
#[cfg(target_arch = "x86_64")]
pub fn io_read(port: u64, bits: u8) -> Result<u64, Refused> {
    use super::port::Port;
    let port = u16::try_from(port).map_err(|_| Refused::Width)?;
    // SAFETY: the firmware's AML reads its own registers (ACPI's
    // contract); a port read touches no memory.
    unsafe {
        match bits {
            8 => Ok(u64::from(Port::<u8>::new(port).read())),
            16 => Ok(u64::from(Port::<u16>::new(port).read())),
            32 => Ok(u64::from(Port::<u32>::new(port).read())),
            _ => Err(Refused::Width),
        }
    }
}

/// Writes `bits` of `value` to I/O port `port`.
#[cfg(target_arch = "x86_64")]
pub fn io_write(port: u64, bits: u8, value: u64) -> Result<(), Refused> {
    use super::port::Port;
    let port = u16::try_from(port).map_err(|_| Refused::Width)?;
    // SAFETY: as in `io_read`: the firmware's registers, written as its
    // AML says. A port write cannot reach the kernel's memory except by a
    // device's DMA, which the firmware's own devices do not aim at it.
    unsafe {
        match bits {
            8 => Port::<u8>::new(port).write(value as u8),
            16 => Port::<u16>::new(port).write(value as u16),
            32 => Port::<u32>::new(port).write(value as u32),
            _ => return Err(Refused::Width),
        }
    }
    Ok(())
}

#[cfg(not(target_arch = "x86_64"))]
pub fn io_read(_port: u64, _bits: u8) -> Result<u64, Refused> {
    Err(Refused::NoPorts)
}

#[cfg(not(target_arch = "x86_64"))]
pub fn io_write(_port: u64, _bits: u8, _value: u64) -> Result<(), Refused> {
    Err(Refused::NoPorts)
}
