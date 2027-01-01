//! The machine as the AML interpreter sees it (`aml::Platform`): its
//! operation regions' SystemMemory and SystemIO through
//! `arch::firmware_io` (which refuses the kernel's own RAM), PCI_Config
//! through `arch::pci_config` (segment 0, the only one gala reaches),
//! EmbeddedControl through the embedded controller's driver once one is
//! found (`ec`: the ECDT's, or the EC device's), time through the
//! scheduler. Every refused access is logged once per
//! address space and reason, with the address.

use crate::arch::firmware_io::{self, Refused as Why};
use crate::arch::pci::Address;
use aml::namespace::{PciAddress, space};
use aml::{Platform, Refused};

pub struct Kernel {
    /// Refusals logged, a bit per (space, reason), so that a loop in AML
    /// does not flood the log.
    said: u64,
    /// Refused accesses, for the state dump.
    pub refused: u64,
    /// The embedded controller's driver, once one is found: the acpi
    /// thread's alone, as the interpreter is.
    pub ec: Option<aml::ec::Ec<super::ec::Transport>>,
    /// EC accesses that failed (logged: the first few).
    pub ec_failed: u64,
}

/// How many failed EC accesses are logged one by one.
const EC_FAILURES_LOGGED: u64 = 8;

impl Kernel {
    pub const fn new() -> Self {
        Kernel { said: 0, refused: 0, ec: None, ec_failed: 0 }
    }

    fn ec_failed(
        &mut self,
        write: bool,
        address: u64,
        width: u8,
        why: Option<aml::ec::Timeout>,
    ) -> Refused {
        self.ec_failed += 1;
        self.refused += 1;
        if self.ec_failed <= EC_FAILURES_LOGGED {
            let what = if write { "write" } else { "read" };
            match why {
                Some(t) => crate::warn!(
                    "acpi: AML {what} of {width} bits at EmbeddedControl {address:#x} failed: {t}"
                ),
                None => crate::warn!(
                    "acpi: AML {what} of {width} bits at EmbeddedControl {address:#x} refused (beyond the EC's 256 bytes)"
                ),
            }
        }
        Refused
    }

    fn refuse(
        &mut self,
        write: bool,
        space: u8,
        address: u64,
        width: u8,
        why: &str,
        bit: u32,
    ) -> Refused {
        self.refused += 1;
        let key = 1u64 << (u32::from(space.min(15)) * 4 + bit.min(3));
        if self.said & key == 0 {
            self.said |= key;
            crate::warn!(
                "acpi: AML {} of {width} bits at {} {address:#x} refused ({why}); later ones of the kind are counted, not logged",
                if write { "write" } else { "read" },
                space::name(space)
            );
        }
        Refused
    }

    fn refusal(&mut self, write: bool, sp: u8, address: u64, width: u8, why: Why) -> Refused {
        let (text, bit) = match why {
            Why::KernelMemory(kind) => (kind, 0),
            Why::Width => ("a width or alignment it cannot take", 1),
            Why::NoMapping => ("no more device pages can be mapped", 2),
            Why::NoPorts => ("no I/O ports on this architecture", 3),
            Why::NotReady => ("the memory map is not kept", 3),
        };
        self.refuse(write, sp, address, width, text, bit)
    }
}

fn pci_address(pci: Option<PciAddress>) -> Option<Address> {
    let p = pci?;
    (p.segment == 0).then_some(Address { bus: p.bus, device: p.device, function: p.function })
}

impl Platform for Kernel {
    fn read(
        &mut self,
        sp: u8,
        address: u64,
        pci: Option<PciAddress>,
        width: u8,
    ) -> Result<u64, Refused> {
        match sp {
            space::SYSTEM_MEMORY => firmware_io::memory_read(address, width)
                .map_err(|w| self.refusal(false, sp, address, width, w)),
            space::SYSTEM_IO => firmware_io::io_read(address, width)
                .map_err(|w| self.refusal(false, sp, address, width, w)),
            space::PCI_CONFIG => {
                let Some(at) = pci_address(pci) else {
                    return Err(self.refuse(
                        false,
                        sp,
                        address,
                        width,
                        "a PCI segment other than 0",
                        0,
                    ));
                };
                let Ok(offset) = u16::try_from(address).map(|o| o & 0xfff) else {
                    return Err(self.refuse(
                        false,
                        sp,
                        address,
                        width,
                        "beyond configuration space",
                        1,
                    ));
                };
                let dword = u64::from(crate::arch::pci_config::read_u32(at, offset & !3));
                let shift = u32::from(offset & 3) * 8;
                Ok(match width {
                    8 => (dword >> shift) & 0xff,
                    16 if offset & 1 == 0 => (dword >> shift) & 0xffff,
                    32 if offset & 3 == 0 => dword,
                    _ => {
                        return Err(self.refuse(
                            false,
                            sp,
                            address,
                            width,
                            "a width or alignment it cannot take",
                            2,
                        ));
                    }
                })
            }
            space::EMBEDDED_CONTROL => match self.ec.as_mut() {
                Some(ec) => match ec.read_bits(address, width) {
                    Ok(v) => Ok(v),
                    Err(t) => Err(self.ec_failed(false, address, width, t)),
                },
                None => Err(self.refuse(
                    false,
                    sp,
                    address,
                    width,
                    "no embedded controller found (no ECDT, no EC device)",
                    0,
                )),
            },
            _ => Err(self.refuse(
                false,
                sp,
                address,
                width,
                "an address space gala does not reach",
                3,
            )),
        }
    }

    fn write(
        &mut self,
        sp: u8,
        address: u64,
        pci: Option<PciAddress>,
        width: u8,
        value: u64,
    ) -> Result<(), Refused> {
        match sp {
            space::SYSTEM_MEMORY => firmware_io::memory_write(address, width, value)
                .map_err(|w| self.refusal(true, sp, address, width, w)),
            space::SYSTEM_IO => firmware_io::io_write(address, width, value)
                .map_err(|w| self.refusal(true, sp, address, width, w)),
            space::PCI_CONFIG => {
                let Some(at) = pci_address(pci) else {
                    return Err(self.refuse(
                        true,
                        sp,
                        address,
                        width,
                        "a PCI segment other than 0",
                        0,
                    ));
                };
                let Ok(offset) = u16::try_from(address).map(|o| o & 0xfff) else {
                    return Err(self.refuse(
                        true,
                        sp,
                        address,
                        width,
                        "beyond configuration space",
                        1,
                    ));
                };
                match width {
                    8 => crate::arch::pci_config::write_u8(at, offset, value as u8),
                    16 if offset & 1 == 0 => {
                        crate::arch::pci_config::write_u16(at, offset, value as u16)
                    }
                    32 if offset & 3 == 0 => {
                        crate::arch::pci_config::write_u32(at, offset, value as u32)
                    }
                    _ => {
                        return Err(self.refuse(
                            true,
                            sp,
                            address,
                            width,
                            "a width or alignment it cannot take",
                            2,
                        ));
                    }
                }
                Ok(())
            }
            space::EMBEDDED_CONTROL => match self.ec.as_mut() {
                Some(ec) => match ec.write_bits(address, width, value) {
                    Ok(()) => Ok(()),
                    Err(t) => Err(self.ec_failed(true, address, width, t)),
                },
                None => Err(self.refuse(
                    true,
                    sp,
                    address,
                    width,
                    "no embedded controller found (no ECDT, no EC device)",
                    0,
                )),
            },
            _ => Err(self.refuse(
                true,
                sp,
                address,
                width,
                "an address space gala does not reach",
                3,
            )),
        }
    }

    fn stall_us(&mut self, us: u64) {
        let until = crate::time::raw_monotonic_ns().saturating_add(us.saturating_mul(1000));
        while crate::time::raw_monotonic_ns() < until {
            core::hint::spin_loop();
        }
    }

    fn sleep_ms(&mut self, ms: u64) {
        crate::sched::sleep_ms(ms);
    }

    fn timer_100ns(&mut self) -> u64 {
        crate::time::raw_monotonic_ns() / 100
    }

    fn debug(&mut self, text: &[u8]) {
        crate::info!("acpi: AML Debug: {}", Printable(text));
    }
}

/// Bytes from a table shown as text: printable ASCII as it is, the rest
/// as `\xNN`.
pub struct Printable<'a>(pub &'a [u8]);

impl core::fmt::Display for Printable<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        use core::fmt::Write;
        for &b in self.0.iter().take(160) {
            if (0x20..0x7f).contains(&b) {
                f.write_char(char::from(b))?;
            } else {
                write!(f, "\\x{b:02x}")?;
            }
        }
        if self.0.len() > 160 {
            f.write_str("...")?;
        }
        Ok(())
    }
}
