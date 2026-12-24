//! PCI functions: their configuration space (read and written through
//! the architecture's `pci_config`: x86-64's legacy I/O mechanism,
//! aarch64's ECAM window from the MCFG), BARs, capabilities, and a
//! brute-force enumeration of bus 0-255.

use super::pci_config::{read_u32, write_u16};

/// A PCI function: bus, device, function.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Address {
    pub bus: u8,
    pub device: u8,
    pub function: u8,
}

impl core::fmt::Display for Address {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{:02x}:{:02x}.{}", self.bus, self.device, self.function)
    }
}

const COMMAND: u8 = 0x04;
const COMMAND_MEMORY: u16 = 1 << 1;
const COMMAND_BUS_MASTER: u16 = 1 << 2;
/// The status register's "capabilities list" bit (in the dword at 0x04).
const STATUS_CAPABILITIES: u32 = 1 << (16 + 4);
const CAPABILITIES_POINTER: u8 = 0x34;

/// What enumeration found about one function.
#[derive(Clone, Copy, Debug)]
pub struct Function {
    pub address: Address,
    pub vendor: u16,
    pub device: u16,
    pub class: u8,
    pub subclass: u8,
    pub subsystem: u16,
}

impl Function {
    /// Turns on memory decoding and bus mastering (DMA).
    pub fn enable_memory_and_dma(&self) {
        let command = read_u32(self.address, COMMAND) as u16;
        write_u16(self.address, COMMAND, command | COMMAND_MEMORY | COMMAND_BUS_MASTER);
    }

    /// The dword of configuration space at `offset` (rounded down to 4).
    pub fn config_u32(&self, offset: u8) -> u32 {
        read_u32(self.address, offset)
    }

    /// The physical base of memory BAR `index` (32- or 64-bit), if the
    /// firmware assigned one.
    pub fn memory_bar(&self, index: u8) -> Option<u64> {
        memory_bar(|o| read_u32(self.address, o), index)
    }

    /// The length in bytes of memory BAR `index` (PCI Local Bus
    /// specification, "Address Maps": all ones written, the size read
    /// back from the bits that stay clear, the BAR restored), with memory
    /// decoding off meanwhile; None for an I/O BAR or an unimplemented
    /// one. Only for a device whose driver owns it, before it uses the
    /// BAR.
    pub fn memory_bar_len(&self, index: u8) -> Option<u64> {
        let command = read_u32(self.address, COMMAND) as u16;
        write_u16(self.address, COMMAND, command & !COMMAND_MEMORY);
        let len =
            bar_len(|o| read_u32(self.address, o), |o, v| write_u16(self.address, o, v), index);
        write_u16(self.address, COMMAND, command);
        len
    }

    /// The capability list: (offset, id) of each capability, in order.
    pub fn capabilities(&self, f: impl FnMut(u8, u8)) {
        capabilities(|o| read_u32(self.address, o), f)
    }
}

/// Memory BAR `index` from configuration dwords read by `read`.
fn memory_bar(read: impl Fn(u8) -> u32, index: u8) -> Option<u64> {
    if index > 5 {
        return None;
    }
    let bar = read(0x10 + 4 * index);
    if bar & 1 != 0 {
        return None; // an I/O BAR
    }
    let mut base = u64::from(bar & !0xf);
    if (bar >> 1) & 3 == 2 {
        if index == 5 {
            return None;
        }
        base |= u64::from(read(0x10 + 4 * (index + 1))) << 32;
    }
    (base != 0).then_some(base)
}

/// Sizes memory BAR `index` through `read` (a dword) and `write` (a
/// halfword): `Function::memory_bar_len`.
fn bar_len(read: impl Fn(u8) -> u32, write: impl Fn(u8, u16), index: u8) -> Option<u64> {
    if index > 5 {
        return None;
    }
    let at = 0x10 + 4 * index;
    let low = read(at);
    if low & 1 != 0 {
        return None;
    }
    let wide = (low >> 1) & 3 == 2;
    if wide && index == 5 {
        return None;
    }
    let put = |o: u8, v: u32| {
        write(o, v as u16);
        write(o + 2, (v >> 16) as u16);
    };
    let sized = |o: u8| {
        let was = read(o);
        put(o, u32::MAX);
        let mask = read(o);
        put(o, was);
        mask
    };
    let low_mask = sized(at) & !0xf;
    let high_mask = if wide { sized(at + 4) } else { u32::MAX };
    let mask = u64::from(high_mask) << 32 | u64::from(low_mask);
    let len = (!mask).wrapping_add(1);
    // An unimplemented BAR keeps no bit set.
    let implemented = if wide { mask != 0 } else { low_mask != 0 };
    (implemented && len != 0).then_some(len)
}

/// Walks the capability list in the configuration dwords `read` returns.
fn capabilities(read: impl Fn(u8) -> u32, mut f: impl FnMut(u8, u8)) {
    if read(COMMAND) & STATUS_CAPABILITIES == 0 {
        return;
    }
    let mut at = (read(CAPABILITIES_POINTER) as u8) & 0xfc;
    // At most 48 capabilities fit in the 192 bytes after the header: a
    // bound against a looping list.
    for _ in 0..48 {
        if at < 0x40 {
            return;
        }
        let head = read(at);
        f(at, head as u8);
        at = ((head >> 8) as u8) & 0xfc;
    }
}

fn probe(address: Address) -> Option<Function> {
    let id = read_u32(address, 0);
    let vendor = id as u16;
    if vendor == 0xffff {
        return None;
    }
    let class = read_u32(address, 8);
    Some(Function {
        address,
        vendor,
        device: (id >> 16) as u16,
        class: (class >> 24) as u8,
        subclass: (class >> 16) as u8,
        subsystem: (read_u32(address, 0x2c) >> 16) as u16,
    })
}

/// The offset of `at`'s configuration register `offset` (dword aligned)
/// in ECAM window `ecam` (PCI Express's enhanced configuration access:
/// 1 MiB per bus from `start_bus`, 32 KiB per device, 4 KiB per
/// function), or None for a bus outside it.
pub fn ecam_offset(ecam: crate::boot::acpi::Ecam, at: Address, offset: u8) -> Option<u64> {
    if at.bus < ecam.start_bus || at.bus > ecam.end_bus {
        return None;
    }
    Some(
        u64::from(at.bus - ecam.start_bus) << 20
            | u64::from(at.device & 0x1f) << 15
            | u64::from(at.function & 7) << 12
            | u64::from(offset & 0xfc),
    )
}

/// The functions a driver took (`claim`): the hardware report's "driver"
/// column (ARCHITECTURE "The hardware report").
static CLAIMS: crate::sync::IrqMutex<[Option<(Address, &'static str)>; 32]> =
    crate::sync::IrqMutex::new([None; 32]);

/// Says that `driver` took function `at` (when it chose it, before it
/// set it up: whether that worked is the driver's log line).
pub fn claim(at: Address, driver: &'static str) {
    let mut claims = CLAIMS.lock();
    if claims.iter().flatten().any(|c| c.0 == at) {
        return;
    }
    if let Some(slot) = claims.iter_mut().find(|c| c.is_none()) {
        *slot = Some((at, driver));
    }
}

/// The driver that took function `at`, if one did.
pub fn claimed(at: Address) -> Option<&'static str> {
    CLAIMS.lock().iter().flatten().find(|c| c.0 == at).map(|c| c.1)
}

/// Calls `f` for every function on every bus.
pub fn for_each(mut f: impl FnMut(&Function)) {
    for bus in 0..=255u8 {
        for device in 0..32u8 {
            let Some(first) = probe(Address { bus, device, function: 0 }) else { continue };
            f(&first);
            let multifunction = read_u32(first.address, 0x0c) >> 16 & 0x80 != 0;
            if multifunction {
                for function in 1..8 {
                    if let Some(func) = probe(Address { bus, device, function }) {
                        f(&func);
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Address, bar_len, capabilities, ecam_offset, memory_bar};
    use crate::boot::acpi::Ecam;
    use core::cell::RefCell;

    #[test]
    fn ecam_offsets() {
        let ecam = Ecam { base: 0, segment: 0, start_bus: 0, end_bus: 255 };
        let at = Address { bus: 1, device: 2, function: 3 };
        assert_eq!(ecam_offset(ecam, at, 0x2e), Some(0x11_302c));
        let late = Ecam { start_bus: 4, end_bus: 7, ..ecam };
        let first = Address { bus: 5, device: 0, function: 0 };
        assert_eq!(ecam_offset(late, first, 4), Some(0x10_0004));
        assert_eq!(ecam_offset(late, at, 0), None);
        assert_eq!(ecam_offset(late, Address { bus: 8, device: 0, function: 0 }, 0), None);
    }

    /// A configuration space as dwords.
    fn space(dwords: &[(u8, u32)]) -> impl Fn(u8) -> u32 + '_ {
        move |o| dwords.iter().find(|d| d.0 == o).map_or(0, |d| d.1)
    }

    /// BARs sized as the specification says: the bits a write of all
    /// ones leaves clear are the size; the BAR keeps its address.
    #[test]
    fn bars_are_sized() {
        // A register file: BAR 0 32-bit memory of 16 KiB at 0xfebf_0000,
        // BAR 2 64-bit of 8 GiB at 0x8_0000_0000, BAR 4 I/O, BAR 5 none.
        let sizes: [u64; 6] = [16 << 10, 0, 8 << 30, 0, 0x100, 0];
        let regs = RefCell::new([0xfebf_0000u32, 0, 0x0000_000c, 0x8, 0xc001, 0]);
        let mask = |i: usize| -> u32 {
            match i {
                0 => !(sizes[0] as u32 - 1),
                2 => !(sizes[2] - 1) as u32,
                3 => (!(sizes[2] - 1) >> 32) as u32,
                4 => !(sizes[4] as u32 - 1),
                _ => 0,
            }
        };
        let flags = [0u32, 0, 0xc, 0, 1, 0];
        let read = |o: u8| regs.borrow()[usize::from((o - 0x10) / 4)];
        let write = |o: u8, v: u16| {
            let i = usize::from((o - 0x10) / 4);
            let mut r = regs.borrow_mut();
            let shift = 8 * u32::from(o & 2);
            let w = r[i] & !(0xffff << shift) | u32::from(v) << shift;
            r[i] = w & mask(i) & !0xf | flags[i] | if i == 3 { w & mask(i) } else { 0 };
        };
        assert_eq!(bar_len(read, write, 0), Some(16 << 10));
        assert_eq!(bar_len(read, write, 2), Some(8 << 30));
        assert_eq!(bar_len(read, write, 4), None);
        assert_eq!(bar_len(read, write, 5), None);
        assert_eq!(regs.borrow()[0], 0xfebf_0000);
        assert_eq!(regs.borrow()[3], 0x8);
    }

    #[test]
    fn bars_and_capabilities() {
        let cfg = [
            (0x04, 1 << 20),
            (0x10, 0xc001),      // BAR 0: I/O
            (0x14, 0xfebf_0000), // BAR 1: 32-bit memory
            (0x20, 0xfe00_000c), // BAR 4: 64-bit prefetchable
            (0x24, 0x1),         // its high half
            (0x34, 0x98),        // first capability
            (0x98, 0x0000_8409), // vendor (9), next 0x84
            (0x84, 0x0000_7011), // MSI-X (0x11), next 0x70
            (0x70, 0x0000_0009), // vendor, last
        ];
        let read = space(&cfg);
        assert_eq!(memory_bar(&read, 0), None);
        assert_eq!(memory_bar(&read, 1), Some(0xfebf_0000));
        assert_eq!(memory_bar(&read, 4), Some(0x1_fe00_0000));
        assert_eq!(memory_bar(&read, 2), None);
        let mut seen = Vec::new();
        capabilities(&read, |at, id| seen.push((at, id)));
        assert_eq!(seen, [(0x98, 9), (0x84, 0x11), (0x70, 9)]);
        // No list without the status bit; a loop ends.
        let mut n = 0;
        capabilities(space(&[(0x34, 0x40)]), |_, _| n += 1);
        assert_eq!(n, 0);
        capabilities(space(&[(0x04, 1 << 20), (0x34, 0x40), (0x40, 0x4009)]), |_, _| n += 1);
        assert_eq!(n, 48);
    }
}
