//! PCI configuration space through the legacy I/O mechanism (ports 0xcf8
//! and 0xcfc, "configuration mechanism #1" of the PCI Local Bus
//! specification): what `arch::pci` reads and writes it with.

use super::port::Port;
use crate::arch::pci::Address;
use crate::sync::IrqMutex;

const CONFIG_ADDRESS: u16 = 0xcf8;
const CONFIG_DATA: u16 = 0xcfc;

/// Serializes the address/data port pair.
static CONFIG: IrqMutex<()> = IrqMutex::named("pci.config", ());

const COMMAND: u8 = 0x04;

/// Nothing to set up: says which mechanism configuration space is reached
/// by. The ports, not the MCFG's ECAM (which q35 also has): a handover
/// boot gets no ACPI tables from the previous kernel, and the ports need
/// none.
pub fn init(info: &crate::boot::BootInfo) {
    match info.pci_ecam {
        Some(e) => crate::info!(
            "pci: configuration space through I/O ports 0xcf8/0xcfc (the MCFG's ECAM at {:#x} not used)",
            e.base
        ),
        None => crate::info!("pci: configuration space through I/O ports 0xcf8/0xcfc (no MCFG)"),
    }
}

fn config_address(at: Address, offset: u8) -> u32 {
    0x8000_0000
        | u32::from(at.bus) << 16
        | u32::from(at.device & 0x1f) << 11
        | u32::from(at.function & 7) << 8
        | u32::from(offset & 0xfc)
}

pub fn read_u32(at: Address, offset: u8) -> u32 {
    let _guard = CONFIG.lock();
    // SAFETY: the configuration ports only select and read configuration
    // registers; reads have no side effects on memory. The lock keeps the
    // address/data pair consistent.
    let (mut address, mut data) =
        unsafe { (Port::<u32>::new(CONFIG_ADDRESS), Port::<u32>::new(CONFIG_DATA)) };
    address.write(config_address(at, offset));
    data.read()
}

/// Writes the 16-bit register at `offset` (even): the command register
/// (decoding, bus mastering) and the halves of a BAR being sized
/// (`arch::pci`). The data port's halfword is the register's within its
/// dword (0xcfc or 0xcfe).
pub fn write_u16(at: Address, offset: u8, value: u16) {
    let _guard = CONFIG.lock();
    // SAFETY: `arch::pci` writes only the command register and the BARs
    // of a device whose driver owns it, before it uses them; the lock
    // keeps the address/data pair consistent.
    let (mut address, mut data) = unsafe {
        (Port::<u32>::new(CONFIG_ADDRESS), Port::<u16>::new(CONFIG_DATA + u16::from(offset & 2)))
    };
    debug_assert!(offset == COMMAND || (0x10..0x28).contains(&offset), "{offset:#x}");
    address.write(config_address(at, offset));
    data.write(value);
}

#[cfg(test)]
mod tests {
    use super::{Address, config_address};

    #[test]
    fn configuration_address() {
        let at = Address { bus: 1, device: 2, function: 3 };
        assert_eq!(config_address(at, 0x2e), 0x8001_132c);
        assert_eq!(format!("{at}"), "01:02.3");
    }
}
