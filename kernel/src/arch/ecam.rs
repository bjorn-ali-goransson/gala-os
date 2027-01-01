//! PCI configuration space through a host bridge's ECAM window (PCI
//! Express's enhanced configuration access mechanism), which the
//! firmware's MCFG names (`boot::acpi::parse_mcfg`): each function's 4 KiB
//! of configuration space (the 256 bytes of conventional PCI and PCI
//! Express's extended space, 0x100-0xfff) at `base + (bus << 20 | device
//! << 15 | function << 12)`, plain loads and stores of uncached device
//! memory. Shared by the architectures' `pci_config`: aarch64 reaches
//! configuration space only this way, x86-64 this way when the firmware
//! gave an MCFG (else through ports 0xcf8/0xcfc).

use core::sync::atomic::{AtomicU64, Ordering};

use crate::arch::pci::{Address, ecam_offset};
use crate::boot::acpi::Ecam;

/// The window's virtual address (0: none mapped) and its bus range.
static BASE: AtomicU64 = AtomicU64::new(0);
static BUSES: AtomicU64 = AtomicU64::new(0);

/// Maps `ecam`'s window (segment 0's buses); the caller logs the result.
pub fn map(ecam: Ecam) -> Result<(), super::paging::PagingError> {
    let virt = super::paging::map_mmio(ecam.base, window_len(ecam))?;
    BUSES.store(u64::from(ecam.start_bus) | u64::from(ecam.end_bus) << 8, Ordering::Relaxed);
    BASE.store(virt, Ordering::Release);
    Ok(())
}

/// The window's length in bytes for `ecam` (1 MiB a bus), for the log.
pub fn window_len(ecam: Ecam) -> u64 {
    (u64::from(ecam.end_bus - ecam.start_bus) + 1) << 20
}

/// Stops using the window (it stays mapped: the MMIO window is never
/// freed): configuration space goes back to the architecture's other
/// mechanism, if it has one.
pub fn forget() {
    BASE.store(0, Ordering::Release);
}

/// Whether a window is mapped (extended configuration space reachable).
pub fn mapped() -> bool {
    BASE.load(Ordering::Acquire) != 0
}

/// The buses the window covers, first and last (None: no window).
pub fn buses() -> Option<(u8, u8)> {
    let buses = BUSES.load(Ordering::Relaxed);
    mapped().then_some((buses as u8, (buses >> 8) as u8))
}

/// The mapped dword's virtual address, or None (no window, or a bus
/// outside it).
fn register(at: Address, offset: u16) -> Option<u64> {
    let base = BASE.load(Ordering::Acquire);
    if base == 0 {
        return None;
    }
    let buses = BUSES.load(Ordering::Relaxed);
    let ecam = Ecam { base, segment: 0, start_bus: buses as u8, end_bus: (buses >> 8) as u8 };
    ecam_offset(ecam, at, offset).map(|o| base + o)
}

/// The dword at `offset` (rounded down to 4, up to 0xffc), or None with
/// no window or for a bus outside it.
pub fn read_u32(at: Address, offset: u16) -> Option<u32> {
    let addr = register(at, offset)?;
    // SAFETY: a dword of the window `map` mapped uncached (`register`
    // keeps the offset inside the function's 4 KiB and the bus inside the
    // window); configuration reads have no side effect on memory.
    Some(unsafe { core::ptr::with_exposed_provenance::<u32>(addr as usize).read_volatile() })
}

/// Writes the 16-bit register at `offset` (even); false with no window
/// or for a bus outside it.
pub fn write_u16(at: Address, offset: u16, value: u16) -> bool {
    let Some(addr) = register(at, offset) else { return false };
    let addr = addr + u64::from(offset & 2);
    // SAFETY: as in `read_u32`; the halfword at `offset` of the dword
    // `register` found: a register `arch::pci` writes for the driver that
    // owns the function (command, a BAR being sized, MSI-X's control).
    unsafe { core::ptr::with_exposed_provenance_mut::<u16>(addr as usize).write_volatile(value) };
    true
}

/// Writes the byte at `offset`; false with no window or for a bus
/// outside it.
pub fn write_u8(at: Address, offset: u16, value: u8) -> bool {
    let Some(addr) = register(at, offset) else { return false };
    let addr = addr + u64::from(offset & 3);
    // SAFETY: as in `read_u32`; the byte at `offset` of the dword
    // `register` found: a register the firmware's AML writes through a
    // PCI_Config operation region (`acpi`), or a driver's.
    unsafe { core::ptr::with_exposed_provenance_mut::<u8>(addr as usize).write_volatile(value) };
    true
}

/// Writes the dword at `offset` (rounded down to 4); false with no
/// window or for a bus outside it.
pub fn write_u32(at: Address, offset: u16, value: u32) -> bool {
    let Some(addr) = register(at, offset) else { return false };
    // SAFETY: as in `write_u8`.
    unsafe { core::ptr::with_exposed_provenance_mut::<u32>(addr as usize).write_volatile(value) };
    true
}
