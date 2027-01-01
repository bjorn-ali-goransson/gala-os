//! PCI configuration space through the host bridge's ECAM window, which
//! the firmware's MCFG names (`arch::ecam`, shared with x86-64): `init`
//! maps segment 0's buses once, before the drivers enumerate; without an
//! MCFG (or before `init`) every read sees no device, and the first one
//! says why in the log, so a boot without disk or network says so.

use core::sync::atomic::{AtomicBool, Ordering};

use crate::arch::ecam;
use crate::arch::pci::Address;
use crate::boot::BootInfo;

static SAID: AtomicBool = AtomicBool::new(false);

/// Maps the MCFG's window (segment 0's buses).
pub fn init(info: &BootInfo) {
    let Some(e) = info.pci_ecam else {
        crate::warn!(
            "pci: no MCFG from the firmware: no configuration space, no PCI device is seen"
        );
        return;
    };
    match ecam::map(e) {
        Ok(()) => crate::info!(
            "pci: configuration space through the MCFG's ECAM at {:#x} (segment {}, buses {}-{}; extended configuration space reachable)",
            e.base,
            e.segment,
            e.start_bus,
            e.end_bus
        ),
        Err(err) => crate::warn!(
            "pci: the ECAM at {:#x} ({:#x} bytes) not mapped ({err:?})",
            e.base,
            ecam::window_len(e)
        ),
    }
}

/// Whether extended configuration space (0x100-0xfff) is reachable.
pub fn extended() -> bool {
    ecam::mapped()
}

/// The buses the mechanism reaches at no cost, first and last (the ECAM
/// window's), or None: the enumeration looks at those it has a reason to
/// (`pci::for_each`).
pub fn buses() -> Option<(u8, u8)> {
    ecam::buses()
}

pub fn read_u32(at: Address, offset: u16) -> u32 {
    match ecam::read_u32(at, offset) {
        Some(v) => v,
        None => {
            if !ecam::mapped() && !SAID.swap(true, Ordering::Relaxed) {
                crate::warn!(
                    "pci: configuration space read with no ECAM window mapped: no device seen"
                );
            }
            u32::MAX
        }
    }
}

/// Writes the 16-bit register at `offset` (even).
pub fn write_u16(at: Address, offset: u16, value: u16) {
    ecam::write_u16(at, offset, value);
}

/// Writes the byte at `offset` (the firmware's AML, `acpi`).
pub fn write_u8(at: Address, offset: u16, value: u8) {
    ecam::write_u8(at, offset, value);
}

/// Writes the dword at `offset` (rounded down to 4).
pub fn write_u32(at: Address, offset: u16, value: u32) {
    ecam::write_u32(at, offset, value);
}
