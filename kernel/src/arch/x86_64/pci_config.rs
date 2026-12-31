//! PCI configuration space: through the MCFG's ECAM window (`arch::ecam`,
//! shared with aarch64: the 4 KiB of each function, PCI Express's
//! extended space 0x100-0xfff included) when the firmware gave an MCFG
//! (q35), else through the legacy I/O mechanism (ports 0xcf8 and 0xcfc,
//! "configuration mechanism #1" of the PCI Local Bus specification: the
//! first 256 bytes only), which i440fx has alone and which a kernel
//! handed over without the firmware's tables falls back to. Before `init`
//! (and after a failed map) the ports serve.

use super::port::Port;
use crate::arch::ecam;
use crate::arch::pci::Address;
use crate::sync::IrqMutex;

const CONFIG_ADDRESS: u16 = 0xcf8;
const CONFIG_DATA: u16 = 0xcfc;

/// Serializes the address/data port pair.
static CONFIG: IrqMutex<()> = IrqMutex::named("pci.config", ());

/// Maps the MCFG's ECAM window if there is one, and says which mechanism
/// configuration space is reached by.
pub fn init(info: &crate::boot::BootInfo) {
    let Some(e) = info.pci_ecam else {
        crate::info!(
            "pci: configuration space through I/O ports 0xcf8/0xcfc (no MCFG: no extended configuration space)"
        );
        return;
    };
    let host_bridge = Address { bus: e.start_bus, device: 0, function: 0 };
    let mapped = ecam::map(e);
    // The window must answer as the ports do: an MCFG that names no real
    // window (as on some old boards) would otherwise hide every device.
    let ports = port_read(host_bridge, 0);
    match (mapped, ecam::read_u32(host_bridge, 0)) {
        (Ok(()), window) if window != Some(ports) => {
            ecam::forget();
            crate::warn!(
                "pci: the MCFG's ECAM at {:#x} answers {host_bridge}'s ids as {window:#x?}, the ports as {ports:#x}: not used; configuration space through I/O ports 0xcf8/0xcfc, no extended configuration space",
                e.base
            );
        }
        (Ok(()), _) => crate::info!(
            "pci: configuration space through the MCFG's ECAM at {:#x} (segment {}, buses {}-{}; extended configuration space reachable)",
            e.base,
            e.segment,
            e.start_bus,
            e.end_bus
        ),
        (Err(err), _) => crate::warn!(
            "pci: the MCFG's ECAM at {:#x} ({:#x} bytes) not mapped ({err:?}): configuration space through I/O ports 0xcf8/0xcfc, no extended configuration space",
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

fn config_address(at: Address, offset: u8) -> u32 {
    0x8000_0000
        | u32::from(at.bus) << 16
        | u32::from(at.device & 0x1f) << 11
        | u32::from(at.function & 7) << 8
        | u32::from(offset & 0xfc)
}

/// The dword at `offset`; all ones for extended space the ports cannot
/// reach.
pub fn read_u32(at: Address, offset: u16) -> u32 {
    if let Some(v) = ecam::read_u32(at, offset) {
        return v;
    }
    match u8::try_from(offset) {
        Ok(offset) => port_read(at, offset),
        Err(_) => u32::MAX,
    }
}

/// The dword at `offset` through the ports.
fn port_read(at: Address, offset: u8) -> u32 {
    let _guard = CONFIG.lock();
    // SAFETY: the configuration ports only select and read configuration
    // registers; reads have no side effects on memory. The lock keeps the
    // address/data pair consistent.
    let (mut address, mut data) =
        unsafe { (Port::<u32>::new(CONFIG_ADDRESS), Port::<u32>::new(CONFIG_DATA)) };
    address.write(config_address(at, offset));
    data.read()
}

/// Writes the 16-bit register at `offset` (even): what `arch::pci` writes
/// for the driver that owns the function (the command register, the
/// halves of a BAR being sized, MSI-X's message control). The data port's
/// halfword is the register's within its dword (0xcfc or 0xcfe).
pub fn write_u16(at: Address, offset: u16, value: u16) {
    if ecam::write_u16(at, offset, value) {
        return;
    }
    let Ok(offset) = u8::try_from(offset) else { return };
    let _guard = CONFIG.lock();
    // SAFETY: `arch::pci` writes only registers of a device whose driver
    // owns it, before it uses them; the lock keeps the address/data pair
    // consistent.
    let (mut address, mut data) = unsafe {
        (Port::<u32>::new(CONFIG_ADDRESS), Port::<u16>::new(CONFIG_DATA + u16::from(offset & 2)))
    };
    address.write(config_address(at, offset));
    data.write(value);
}

/// Writes the byte at `offset`: the firmware's AML through a PCI_Config
/// operation region (`acpi`: PIIX's PIRQ routing registers, written by
/// i440fx's link devices' _SRS). The data port's byte is the register's
/// within its dword (0xcfc-0xcff).
pub fn write_u8(at: Address, offset: u16, value: u8) {
    if ecam::write_u8(at, offset, value) {
        return;
    }
    let Ok(offset) = u8::try_from(offset) else { return };
    let _guard = CONFIG.lock();
    // SAFETY: a configuration register the firmware's AML writes (ACPI's
    // contract) or a driver's own; the lock keeps the address/data pair
    // consistent.
    let (mut address, mut data) = unsafe {
        (Port::<u32>::new(CONFIG_ADDRESS), Port::<u8>::new(CONFIG_DATA + u16::from(offset & 3)))
    };
    address.write(config_address(at, offset));
    data.write(value);
}

/// Writes the dword at `offset` (rounded down to 4), as `write_u8`.
pub fn write_u32(at: Address, offset: u16, value: u32) {
    if ecam::write_u32(at, offset, value) {
        return;
    }
    let Ok(offset) = u8::try_from(offset) else { return };
    let _guard = CONFIG.lock();
    // SAFETY: as in `write_u8`.
    let (mut address, mut data) =
        unsafe { (Port::<u32>::new(CONFIG_ADDRESS), Port::<u32>::new(CONFIG_DATA)) };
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
