//! PCI configuration space (stub: the host bridge's ECAM window is not
//! found yet). Every read sees no device, so enumeration finds none.

use crate::arch::pci::Address;

pub fn read_u32(_at: Address, _offset: u16) -> u32 {
    u32::MAX
}

pub fn write_u16(_at: Address, _offset: u16, _value: u16) {}

/// No extended configuration space.
pub fn extended() -> bool {
    false
}

/// No window on any bus.
pub fn buses() -> Option<(u8, u8)> {
    None
}

pub fn init(_info: &crate::boot::BootInfo) {
    super::unported("pci_config::init")
}
