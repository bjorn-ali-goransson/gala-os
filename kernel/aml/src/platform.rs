//! What the interpreter needs from the machine: operation regions'
//! accesses (ACPI 6.5, 5.5.2.4 "Access to Operation Regions"), time, and
//! where the Debug object's stores go. The kernel's implementation maps
//! SystemMemory, uses port I/O for SystemIO and PCI configuration
//! cycles for PCI_Config; the host tests' is a model with registers of
//! their own.

use crate::namespace::PciAddress;

/// An access the platform would not or could not make.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Refused;

pub trait Platform {
    /// Reads `width` bits (8, 16, 32 or 64) at `address` in address
    /// space `space` (`namespace::space`); for PCI_Config, `address` is
    /// the offset in the function `pci` names.
    fn read(
        &mut self,
        space: u8,
        address: u64,
        pci: Option<PciAddress>,
        width: u8,
    ) -> Result<u64, Refused>;
    fn write(
        &mut self,
        space: u8,
        address: u64,
        pci: Option<PciAddress>,
        width: u8,
        value: u64,
    ) -> Result<(), Refused>;
    /// Stall (busy-waits) and Sleep (may yield).
    fn stall_us(&mut self, us: u64);
    fn sleep_ms(&mut self, ms: u64);
    /// Timer: a monotonic count of 100 ns units.
    fn timer_100ns(&mut self) -> u64;
    /// A store to the Debug object, as text.
    fn debug(&mut self, text: &[u8]);
}
