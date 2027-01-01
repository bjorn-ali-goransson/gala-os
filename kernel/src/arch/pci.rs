//! PCI functions: their configuration space (read and written through
//! the architecture's `pci_config`: the MCFG's ECAM window where the
//! firmware gave one, with PCI Express's extended space; x86-64's legacy
//! I/O ports otherwise), BARs (32- and 64-bit, sized), capabilities and
//! extended capabilities (resizable BAR read, MSI-X's layout: `msix`),
//! the enumeration of the buses, done once, and the boot log's inventory
//! of what it found.

use alloc::vec::Vec;

use super::pci_config::{read_u32, write_u16};
use crate::mm::heap::TryVec;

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
/// The command register's Interrupt Disable bit: set, the function does
/// not assert its INTx line (PCI Local Bus 3.0, 6.2.2).
const COMMAND_INTX_DISABLE: u16 = 1 << 10;
/// Interrupt Pin (configuration offset 0x3d): 0 none, 1-4 INTA-INTD.
const INTERRUPT_PIN: u8 = 0x3d;
/// The status register's "capabilities list" bit (in the dword at 0x04).
const STATUS_CAPABILITIES: u32 = 1 << (16 + 4);
const CAPABILITIES_POINTER: u8 = 0x34;
/// The first extended capability's offset (PCI Express).
const EXTENDED_START: u16 = 0x100;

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
    /// The INTx pin the function asserts, 0 for INTA to 3 for INTD;
    /// None for a function that uses none.
    pub fn interrupt_pin(&self) -> Option<u8> {
        let pin = (self.config_u32(INTERRUPT_PIN) >> 8) as u8;
        (1..=4).contains(&pin).then(|| pin - 1)
    }

    /// Lets the function assert its INTx line (clears Interrupt Disable,
    /// which a firmware or a previous kernel may have left set).
    pub fn enable_intx(&self) {
        let command = self.config_u32(COMMAND) as u16;
        write_u16(self.address, u16::from(COMMAND), command & !COMMAND_INTX_DISABLE);
    }

    /// Turns on memory decoding and bus mastering (DMA).
    pub fn enable_memory_and_dma(&self) {
        let command = self.config_u32(COMMAND) as u16;
        write_u16(self.address, u16::from(COMMAND), command | COMMAND_MEMORY | COMMAND_BUS_MASTER);
    }

    /// The dword of configuration space at `offset` (rounded down to 4).
    pub fn config_u32(&self, offset: u8) -> u32 {
        read_u32(self.address, u16::from(offset))
    }

    /// The dword at `offset` of the whole 4 KiB, PCI Express's extended
    /// space (0x100-0xfff) included: all ones where the mechanism cannot
    /// reach it (`extended_space`).
    pub fn config_ext_u32(&self, offset: u16) -> u32 {
        read_u32(self.address, offset & 0xffc)
    }

    /// Writes the 16-bit register at `offset` (even): only a capability's
    /// control register of a function whose driver owns it (MSI-X).
    pub(in crate::arch) fn write_config_u16(&self, offset: u16, value: u16) {
        write_u16(self.address, offset, value)
    }

    /// The physical base of memory BAR `index` (32- or 64-bit), if the
    /// firmware assigned one.
    pub fn memory_bar(&self, index: u8) -> Option<u64> {
        memory_bar(|o| self.config_u32(o), index)
    }

    /// BAR `index` as the firmware set it (not sized), or None for one
    /// that is not implemented or is a 64-bit BAR's high half.
    pub fn bar(&self, index: u8) -> Option<Bar> {
        decode_bar(|o| self.config_u32(o), index)
    }

    /// The length in bytes of memory BAR `index` (PCI Local Bus
    /// specification, "Address Maps": all ones written, the size read
    /// back from the bits that stay clear, the BAR restored), with memory
    /// decoding off meanwhile; None for an I/O BAR or an unimplemented
    /// one. Only for a device whose driver owns it, before it uses the
    /// BAR.
    pub fn memory_bar_len(&self, index: u8) -> Option<u64> {
        let command = self.config_u32(COMMAND) as u16;
        write_u16(self.address, u16::from(COMMAND), command & !COMMAND_MEMORY);
        let len =
            bar_len(|o| self.config_u32(o), |o, v| write_u16(self.address, u16::from(o), v), index);
        write_u16(self.address, u16::from(COMMAND), command);
        len
    }

    /// The capability list: (offset, id) of each capability, in order.
    pub fn capabilities(&self, f: impl FnMut(u8, u8)) {
        capabilities(|o| self.config_u32(o), f)
    }

    /// The offset of the first capability with `id`.
    pub fn find_capability(&self, id: u8) -> Option<u8> {
        let mut found = None;
        self.capabilities(|at, cap| {
            if cap == id && found.is_none() {
                found = Some(at);
            }
        });
        found
    }

    /// The extended capability list (PCI Express, from 0x100): (offset,
    /// id, version) of each, in order; nothing where extended space is
    /// not reachable or the function has none.
    pub fn extended_capabilities(&self, f: impl FnMut(u16, u16, u8)) {
        if super::pci_config::extended() {
            extended_capabilities(|o| self.config_ext_u32(o), f)
        }
    }

    /// The offset of the first extended capability with `id`.
    pub fn find_extended_capability(&self, id: u16) -> Option<u16> {
        let mut found = None;
        self.extended_capabilities(|at, cap, _| {
            if cap == id && found.is_none() {
                found = Some(at);
            }
        });
        found
    }

    /// The resizable BARs its Resizable BAR capability lists (read, never
    /// changed: moving a BAR means re-assigning the bridges' windows,
    /// which the firmware owns).
    pub fn resizable_bars(&self, f: impl FnMut(ResizableBar)) {
        if let Some(at) = self.find_extended_capability(EXT_RESIZABLE_BAR) {
            resizable_bars(|o| self.config_ext_u32(o), at, f)
        }
    }

    /// The header type (0 a device, 1 a PCI-to-PCI bridge, 2 CardBus).
    pub fn header_type(&self) -> u8 {
        (self.config_u32(0x0c) >> 16) as u8 & 0x7f
    }

    /// How many BARs its header has (6 for a device, 2 for a bridge).
    pub fn bar_count(&self) -> u8 {
        match self.header_type() {
            0 => 6,
            1 => 2,
            _ => 0,
        }
    }
}

/// What a BAR decodes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BarKind {
    Io,
    Memory32,
    /// A 64-bit memory BAR (it and the next BAR's register).
    Memory64,
}

/// A BAR as the firmware set it (`Function::bar`; its length is
/// `Function::memory_bar_len`'s).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bar {
    pub index: u8,
    pub kind: BarKind,
    pub prefetchable: bool,
    /// Its assigned address (0: none assigned).
    pub base: u64,
}

impl core::fmt::Display for Bar {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let kind = match self.kind {
            BarKind::Io => "io",
            BarKind::Memory32 => "mem32",
            BarKind::Memory64 => "mem64",
        };
        let pref = if self.prefetchable { " pref" } else { "" };
        write!(f, "BAR{} {kind}{pref} {:#x}", self.index, self.base)
    }
}

/// BAR `index` from configuration dwords read by `read` (`Function::bar`).
fn decode_bar(read: impl Fn(u8) -> u32, index: u8) -> Option<Bar> {
    if index > 5 {
        return None;
    }
    let low = read(0x10 + 4 * index);
    if low & 1 != 0 {
        let base = u64::from(low & !3);
        return (base != 0).then_some(Bar { index, kind: BarKind::Io, prefetchable: false, base });
    }
    let prefetchable = low & 8 != 0;
    let (kind, base) = match (low >> 1) & 3 {
        2 if index < 5 => (
            BarKind::Memory64,
            u64::from(low & !0xf) | u64::from(read(0x10 + 4 * (index + 1))) << 32,
        ),
        0 => (BarKind::Memory32, u64::from(low & !0xf)),
        _ => return None,
    };
    // A BAR the firmware left at 0 is either unimplemented or unassigned:
    // either way nothing decodes there.
    (base != 0 || low & 0xf != 0).then_some(Bar { index, kind, prefetchable, base })
}

/// A BAR the Resizable BAR extended capability lists.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResizableBar {
    pub bar: u8,
    /// Its size now, log2 of bytes (20: 1 MiB).
    pub current_log2: u8,
    /// The sizes it can take: bit k set for 2^k bytes (k from 20).
    pub supported: u64,
}

/// The Resizable BAR extended capability's id.
pub const EXT_RESIZABLE_BAR: u16 = 0x0015;

/// The BARs of the Resizable BAR capability at `at` (PCI Express Base
/// specification, "Resizable BAR Extended Capability": after the header,
/// a capability and a control dword per BAR; the first control's bits
/// 7:5 count them, each control's bits 2:0 name its BAR and bits 13:8 its
/// size (0 = 1 MiB); the capability's bits 31:4 list the sizes from
/// 1 MiB to 128 TiB, the control's bits 31:16 those from 256 TiB).
fn resizable_bars(read: impl Fn(u16) -> u32, at: u16, mut f: impl FnMut(ResizableBar)) {
    let count = (read(at + 8) >> 5) & 7;
    for i in 0..count.min(6) as u16 {
        let cap = read(at + 4 + 8 * i);
        let control = read(at + 8 + 8 * i);
        let mut supported = u64::from(cap >> 4) << 20;
        supported |= u64::from(control >> 16) << 48;
        f(ResizableBar {
            bar: (control & 7) as u8,
            current_log2: 20 + ((control >> 8) & 0x3f) as u8,
            supported,
        });
    }
}

/// Walks the extended capability list in the dwords `read` returns
/// (each header: id in bits 15:0, version 19:16, the next one's offset
/// 31:20; 0 ends it), from 0x100.
fn extended_capabilities(read: impl Fn(u16) -> u32, mut f: impl FnMut(u16, u16, u8)) {
    let mut at = EXTENDED_START;
    // At most (4096 - 256) / 4 headers fit: a bound against a loop.
    for _ in 0..960 {
        let head = read(at);
        // 0: no extended capabilities (a conventional PCI function);
        // all ones: nothing answers there.
        if head == 0 || head == u32::MAX {
            return;
        }
        f(at, head as u16, (head >> 16) as u8 & 0xf);
        let next = (head >> 20) as u16 & 0xffc;
        if next < EXTENDED_START {
            return;
        }
        at = next;
    }
}

/// A capability's name for the log.
pub fn capability_name(id: u8) -> &'static str {
    match id {
        0x01 => "PM",
        0x03 => "VPD",
        0x05 => "MSI",
        0x09 => "vendor",
        0x0d => "bridge-subsystem",
        0x10 => "PCIe",
        0x11 => "MSI-X",
        0x12 => "SATA",
        0x13 => "AF",
        _ => "?",
    }
}

/// An extended capability's name for the log.
pub fn extended_capability_name(id: u16) -> &'static str {
    match id {
        0x0001 => "AER",
        0x0002 | 0x0009 => "VC",
        0x0003 => "serial",
        0x0004 => "power-budget",
        0x000b => "VSEC",
        0x000d => "ACS",
        0x000e => "ARI",
        0x000f => "ATS",
        0x0010 => "SR-IOV",
        0x0013 => "PRI",
        0x0015 => "resizable-BAR",
        0x0017 => "TPH",
        0x0018 => "LTR",
        0x0019 => "secondary-PCIe",
        0x001b => "PASID",
        0x001e => "L1-PM",
        0x001f => "PTM",
        0x0023 => "DVSEC",
        0x0025 => "data-link",
        0x0026 => "16GT",
        0x0027 => "lane-margining",
        0x002a => "32GT",
        _ => "?",
    }
}

/// A size in the largest binary unit that divides it ("32 GiB").
pub struct Size(pub u64);

impl core::fmt::Display for Size {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let n = self.0;
        for (shift, unit) in [(40, "TiB"), (30, "GiB"), (20, "MiB"), (10, "KiB")] {
            if n >= 1 << shift && n.is_multiple_of(1 << shift) {
                return write!(f, "{} {unit}", n >> shift);
            }
        }
        write!(f, "{n} bytes")
    }
}

/// A resizable BAR's sizes for the log: "256 MiB now, 256 MiB-32 GiB".
pub struct Sizes(pub ResizableBar);

impl core::fmt::Display for Sizes {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let r = self.0;
        write!(f, "BAR{} {} now, sizes ", r.bar, Size(1 << r.current_log2))?;
        if r.supported == 0 {
            return write!(f, "none listed");
        }
        let low = r.supported.trailing_zeros();
        let high = 63 - r.supported.leading_zeros();
        let contiguous = r.supported >> low == (1u64 << (high - low + 1)).wrapping_sub(1);
        if low == high {
            write!(f, "{}", Size(1 << low))
        } else if contiguous {
            write!(f, "{}-{}", Size(1 << low), Size(1 << high))
        } else {
            let mut first = true;
            for k in low..=high {
                if r.supported >> k & 1 != 0 {
                    write!(f, "{}{}", if first { "" } else { "," }, Size(1 << k))?;
                    first = false;
                }
            }
            Ok(())
        }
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
pub fn ecam_offset(ecam: crate::boot::acpi::Ecam, at: Address, offset: u16) -> Option<u64> {
    if at.bus < ecam.start_bus || at.bus > ecam.end_bus {
        return None;
    }
    Some(
        u64::from(at.bus - ecam.start_bus) << 20
            | u64::from(at.device & 0x1f) << 15
            | u64::from(at.function & 7) << 12
            | u64::from(offset & 0xffc),
    )
}

/// The MSI-X capability's id.
pub const CAP_MSIX: u8 = 0x11;

/// What a function's MSI-X capability says (PCI Local Bus specification,
/// "MSI-X Capability and Table Structure"): the table of `table_size`
/// 16-byte entries at `table_offset` in BAR `table_bar`, the pending bits
/// at `pba_offset` in BAR `pba_bar`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MsixCapability {
    /// The capability's offset in configuration space.
    pub offset: u8,
    pub table_size: u16,
    pub table_bar: u8,
    pub table_offset: u32,
    pub pba_bar: u8,
    pub pba_offset: u32,
    pub enabled: bool,
    pub function_masked: bool,
}

impl MsixCapability {
    /// The table's length in bytes.
    pub fn table_len(&self) -> u64 {
        u64::from(self.table_size) * 16
    }

    /// The pending bit array's length in bytes (a bit per entry, in
    /// qwords).
    pub fn pba_len(&self) -> u64 {
        u64::from(self.table_size).div_ceil(64) * 8
    }
}

/// The MSI-X capability at `at` from the dwords `read` returns: message
/// control in the first dword's upper half (bits 10:0 the table size
/// less one, bit 14 the function mask, bit 15 enable), then the table's
/// and the pending bits' BAR indicator (bits 2:0) and offset (the rest).
fn parse_msix(read: impl Fn(u8) -> u32, at: u8) -> MsixCapability {
    let control = read(at) >> 16;
    let table = read(at + 4);
    let pba = read(at + 8);
    MsixCapability {
        offset: at,
        table_size: (control & 0x7ff) as u16 + 1,
        table_bar: (table & 7) as u8,
        table_offset: table & !7,
        pba_bar: (pba & 7) as u8,
        pba_offset: pba & !7,
        enabled: control & 1 << 15 != 0,
        function_masked: control & 1 << 14 != 0,
    }
}

impl Function {
    /// Its MSI-X capability, if it has one.
    pub fn msix(&self) -> Option<MsixCapability> {
        let at = self.find_capability(CAP_MSIX)?;
        Some(parse_msix(|o| self.config_u32(o), at))
    }
}

/// One function for the boot log's inventory (`log_inventory`): its ids
/// and class, its BARs as the firmware set them (not sized: sizing writes
/// to a device whose driver may not be gala's), its capabilities and
/// extended capabilities.
struct Inventory<'a>(&'a Function);

impl core::fmt::Display for Inventory<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let func = self.0;
        write!(
            f,
            "{} {:04x}:{:04x} class {:02x}.{:02x}",
            func.address, func.vendor, func.device, func.class, func.subclass
        )?;
        if func.header_type() == 1 {
            write!(f, " (bridge)")?;
        }
        let mut sep = ":";
        let mut index = 0;
        while index < func.bar_count() {
            match func.bar(index) {
                Some(bar) => {
                    write!(f, "{sep} {bar}")?;
                    sep = ",";
                    index += if bar.kind == BarKind::Memory64 { 2 } else { 1 };
                }
                None => index += 1,
            }
        }
        let mut first = true;
        let mut result = Ok(());
        func.capabilities(|at, id| {
            let lead = if first { "; caps" } else { "" };
            first = false;
            result = result.and_then(|()| write!(f, "{lead} {}@{at:#x}", capability_name(id)));
        });
        result?;
        let mut first = true;
        let mut result = Ok(());
        func.extended_capabilities(|at, id, _| {
            let lead = if first { "; extended" } else { "" };
            first = false;
            result = result.and_then(|()| match extended_capability_name(id) {
                "?" => write!(f, "{lead} {id:#06x}@{at:#x}"),
                name => write!(f, "{lead} {name}@{at:#x}"),
            });
        });
        result
    }
}

/// Logs every function (`pci: <bus:dev.fn> ...`), each resizable BAR
/// (`pci: <addr> resizable BAR<n> ...`) and each MSI-X table (`pci:
/// <addr> MSI-X: ...`), and the count: what the machine offers before a
/// driver takes any of it.
pub fn log_inventory() {
    let mut n = 0;
    let mut extended = 0;
    for_each(|func| {
        n += 1;
        crate::info!("pci: {}", Inventory(func));
        if let Some(m) = func.msix() {
            crate::info!(
                "pci: {} MSI-X: {} vector{}, table in BAR{} at {:#x}, pending bits in BAR{} at {:#x}{}",
                func.address,
                m.table_size,
                if m.table_size == 1 { "" } else { "s" },
                m.table_bar,
                m.table_offset,
                m.pba_bar,
                m.pba_offset,
                if m.enabled { " (enabled)" } else { "" }
            );
        }
        let mut any = false;
        func.extended_capabilities(|_, _, _| any = true);
        if any {
            extended += 1;
        }
        func.resizable_bars(|r| crate::info!("pci: {} resizable {}", func.address, Sizes(r)));
    });
    crate::info!(
        "pci: {n} functions, {extended} with extended capabilities{}",
        if super::pci_config::extended() {
            ""
        } else {
            " (extended configuration space not reachable)"
        }
    );
}

/// Turns bus mastering off on every function that has it on (a sleep's
/// last step before SLP_EN: no device writes memory from there, whichever
/// driver had it); how many.
#[cfg(target_arch = "x86_64")]
pub fn stop_bus_mastering() -> u32 {
    let mut n = 0;
    for_each(|f| {
        let command = f.config_u32(COMMAND) as u16;
        if command & COMMAND_BUS_MASTER != 0 {
            write_u16(f.address, u16::from(COMMAND), command & !COMMAND_BUS_MASTER);
            n += 1;
        }
    });
    n
}

/// Dwords of a function's configuration header a sleep keeps (0x00 to
/// 0x3f: ids, command, BARs, bridges' bus numbers and windows, interrupt
/// line), which S3 loses: the firmware wakes the machine with every
/// function reset and, as a rule, sets up only its chipset again.
pub const HEADER_DWORDS: usize = 16;

/// `at`'s header as it is now.
#[cfg(target_arch = "x86_64")]
pub fn save_header(at: Address) -> [u32; HEADER_DWORDS] {
    let mut h = [0u32; HEADER_DWORDS];
    for (i, d) in h.iter_mut().enumerate() {
        *d = read_u32(at, i as u16 * 4);
    }
    h
}

/// What `restore_header` found and did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Restored {
    /// Another function (or none) answers at the address: nothing written.
    NotThere(u32),
    /// Written back; the command register and the first BAR as the wake
    /// left them (what the firmware set up again).
    Done { command: u16, bar0: u32 },
}

/// Writes `saved` (`save_header`'s) back to `at` if the same function
/// answers there (its ids): a bridge's bus numbers first (the functions
/// behind it answer only then; `saved` headers go back in the order they
/// were found, bridges before what is behind them), then the BARs,
/// windows, expansion ROM and interrupt line (0x10 to 0x3c), the cache
/// line size and latency timer (bytes 0x0c and 0x0d only: 0x0f's BIST
/// would start a self test), and the command register last (decoding
/// and bus mastering on as before).
#[cfg(target_arch = "x86_64")]
pub fn restore_header(at: Address, saved: &[u32; HEADER_DWORDS]) -> Restored {
    use super::pci_config::{write_u8, write_u32};
    let ids = read_u32(at, 0);
    if ids != saved[0] {
        return Restored::NotThere(ids);
    }
    let command = read_u32(at, u16::from(COMMAND)) as u16;
    let bar0 = read_u32(at, 0x10);
    let bridge = (saved[3] >> 16) & 0x7f == 1;
    if bridge {
        write_u32(at, 0x18, saved[6]);
    }
    for (i, &d) in saved.iter().enumerate().skip(4) {
        if !(bridge && i == 6) {
            write_u32(at, i as u16 * 4, d);
        }
    }
    write_u8(at, 0x0c, saved[3] as u8);
    write_u8(at, 0x0d, (saved[3] >> 8) as u8);
    write_u16(at, u16::from(COMMAND), saved[1] as u16);
    Restored::Done { command, bar0 }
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

/// The functions the machine has, as the first enumeration found them
/// (None: no memory to keep them). A dozen drivers look for their device
/// at boot, and a virtual machine leaves its hypervisor for every read of
/// configuration space: finding the devices again for each took 0.8 s of
/// a 1 s boot. A device plugged in later is not seen.
static FOUND: spin::Once<Option<Vec<Address>>> = spin::Once::new();

/// Calls `f` for every function on every bus.
pub fn for_each(mut f: impl FnMut(&Function)) {
    let mut visit = |at| {
        if let Some(func) = probe(at) {
            f(&func);
        }
    };
    let found = FOUND.call_once(|| {
        let (mut found, mut fits) = (Vec::new(), true);
        walk(super::pci_config::buses(), read_u32, |at| fits &= found.try_push(at).is_ok());
        fits.then_some(found)
    });
    match found {
        // A plain loop, and `visit` itself: the alloc-audit takes an
        // iterator's fold and `&mut F`'s FnMut, both the library's, for
        // code that allocates when `f` does.
        Some(found) => {
            for &at in found {
                visit(at);
            }
        }
        None => walk(super::pci_config::buses(), read_u32, visit),
    }
}

/// Finds the functions that `read` (a dword of configuration space)
/// answers for, by bus: on every bus of `window`, those an ECAM window
/// covers, as a machine may have several root bridges, which only ACPI's
/// namespace names. Without one configuration space is behind two ports,
/// and only the buses there can be are looked at: bus 0, a bus for each
/// host bridge among the functions of 00:00, and the bus behind each
/// bridge found (its number the firmware's).
fn walk(
    window: Option<(u8, u8)>,
    read: impl Fn(Address, u16) -> u32,
    mut found: impl FnMut(Address),
) {
    const HOST_BRIDGE: u32 = 0x0600;
    const BRIDGE: u32 = 1;
    let (first, last) = window.unwrap_or((0, 0));
    let mut wanted = [false; 256];
    wanted[usize::from(first)..=usize::from(last)].fill(true);
    while let Some(at) = wanted.iter().position(|&w| w) {
        // Bus 0 again, as a bridge without a bus behind it says: it is
        // looked at already, as is every bus before the bridge's.
        wanted[at] = false;
        let bus = at as u8;
        for device in 0..32 {
            for function in 0..8 {
                let at = Address { bus, device, function };
                if read(at, 0) as u16 == 0xffff {
                    if function == 0 {
                        break;
                    }
                    continue;
                }
                found(at);
                let header = read(at, 0x0c) >> 16;
                if header & 0x7f == BRIDGE {
                    let behind = (read(at, 0x18) >> 8) as u8;
                    if behind > bus {
                        wanted[usize::from(behind)] = true;
                    }
                }
                let host = window.is_none() && bus == 0 && device == 0 && function != 0;
                if host && read(at, 8) >> 16 == HOST_BRIDGE {
                    wanted[usize::from(function)] = true;
                }
                if function == 0 && header & 0x80 == 0 {
                    break;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        Address, Bar, BarKind, MsixCapability, ResizableBar, Size, Sizes, bar_len, capabilities,
        decode_bar, ecam_offset, extended_capabilities, memory_bar, parse_msix, resizable_bars,
        walk,
    };
    use crate::boot::acpi::Ecam;
    use core::cell::RefCell;

    /// Configuration space with `functions`: (bus, device, function,
    /// dword 0x08, dword 0x0c, dword 0x18). What `walk` finds of them and
    /// how many reads that took.
    fn walked(
        window: Option<(u8, u8)>,
        functions: &[(u8, u8, u8, u32, u32, u32)],
    ) -> (Vec<String>, usize) {
        let reads = core::cell::Cell::new(0);
        let mut found = Vec::new();
        let read = |at: Address, offset: u16| {
            reads.set(reads.get() + 1);
            let f = functions.iter().find(|f| (f.0, f.1, f.2) == (at.bus, at.device, at.function));
            f.map_or(u32::MAX, |f| match offset {
                0 => 0x1041_1af4,
                0x08 => f.3,
                0x0c => f.4,
                0x18 => f.5,
                _ => panic!("offset {offset:#x}"),
            })
        };
        walk(window, read, |at| found.push(at.to_string()));
        (found, reads.get())
    }

    const HOST: u32 = 0x0600_0000;
    const SEVERAL: u32 = 0x80 << 16;
    const BRIDGE: u32 = 1 << 16;

    #[test]
    fn buses_are_followed_through_bridges() {
        // A host bridge; a device of functions 0 and 2; a bridge to bus 2,
        // behind it a device and a bridge to bus 5; and one the firmware
        // gave no bus (its secondary bus still 0).
        let machine = [
            (0, 0, 0, HOST, 0, 0),
            (0, 4, 0, 0, SEVERAL, 0),
            (0, 4, 2, 0, 0, 0),
            (0, 5, 0, 0x0604_0000, BRIDGE, 0x0005_0200),
            (0, 6, 0, 0x0604_0000, BRIDGE, 0),
            (2, 0, 0, 0, 0, 0),
            (2, 1, 0, 0x0604_0000, BRIDGE, 0x0005_0502),
            (5, 31, 0, 0, 0, 0),
            // Behind no bridge: nothing says that it is there.
            (9, 0, 0, 0, 0, 0),
        ];
        let behind = ["00:00.0", "00:04.0", "00:04.2", "00:05.0", "00:06.0"];
        let mut expect = behind.to_vec();
        expect.extend(["02:00.0", "02:01.0", "05:1f.0"]);
        let (found, reads) = walked(None, &machine);
        assert_eq!(found, expect);
        assert!(reads < 3 * 32 + 32, "{reads} reads for three buses");
        // Through a window every bus of it is looked at.
        expect.push("09:00.0");
        assert_eq!(walked(Some((0, 255)), &machine).0, expect);
        assert_eq!(walked(Some((2, 4)), &machine).0, ["02:00.0", "02:01.0", "05:1f.0"]);
        let (found, reads) = walked(None, &[]);
        assert_eq!((found.len(), reads), (0, 32));
    }

    #[test]
    fn each_host_bridge_has_its_bus() {
        // 00:00.1 is a second host bridge (bus 1's), 00:00.2 is not one.
        let machine = [
            (0, 0, 0, HOST, SEVERAL, 0),
            (0, 0, 1, HOST, 0, 0),
            (0, 0, 2, 0x0880_0000, 0, 0),
            (1, 3, 0, 0, 0, 0),
            (2, 3, 0, 0, 0, 0),
        ];
        assert_eq!(walked(None, &machine).0, ["00:00.0", "00:00.1", "00:00.2", "01:03.0"]);
    }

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
        // Extended space: the whole 4 KiB of the function.
        assert_eq!(ecam_offset(ecam, at, 0x100), Some(0x11_3100));
        assert_eq!(ecam_offset(ecam, at, 0xfff), Some(0x11_3ffc));
    }

    /// Extended configuration space as dwords.
    fn ext_space(dwords: &[(u16, u32)]) -> impl Fn(u16) -> u32 + '_ {
        move |o| dwords.iter().find(|d| d.0 == o).map_or(0, |d| d.1)
    }

    /// A header: id, version, next.
    fn head(id: u16, version: u32, next: u32) -> u32 {
        u32::from(id) | version << 16 | next << 20
    }

    #[test]
    fn extended_capabilities_are_walked() {
        // AER at 0x100, ACS at 0x148, resizable BAR at 0x200 (the last).
        let cfg =
            [(0x100, head(1, 2, 0x148)), (0x148, head(0xd, 1, 0x200)), (0x200, head(0x15, 1, 0))];
        let mut seen = Vec::new();
        extended_capabilities(ext_space(&cfg), |at, id, v| seen.push((at, id, v)));
        assert_eq!(seen, [(0x100, 1, 2), (0x148, 0xd, 1), (0x200, 0x15, 1)]);
        // None: a conventional function reads 0 there; no device all ones.
        let mut n = 0;
        extended_capabilities(ext_space(&[]), |_, _, _| n += 1);
        extended_capabilities(|_| u32::MAX, |_, _, _| n += 1);
        assert_eq!(n, 0);
        // A next pointer back into the header space ends the list, and a
        // loop is bounded.
        extended_capabilities(ext_space(&[(0x100, head(1, 1, 0x40))]), |_, _, _| n += 1);
        assert_eq!(n, 1);
        extended_capabilities(ext_space(&[(0x100, head(1, 1, 0x100))]), |_, _, _| n += 1);
        assert_eq!(n, 961);
    }

    #[test]
    fn resizable_bar_capability() {
        // Two BARs: BAR0 at 256 MiB of 256 MiB-32 GiB (as a Navi card
        // without resizable BAR turned on), BAR2 at 2 MiB of 2 MiB only.
        // Bits 12-19: 2^28 to 2^35 bytes.
        let sizes_256m_to_32g: u32 = 0xff << 12;
        let cfg = [
            (0x200, head(0x15, 1, 0)),
            (0x204, sizes_256m_to_32g),
            (0x208, 2 << 5 | 8 << 8),
            (0x20c, 1 << 5),
            (0x210, 2 | 1 << 8),
        ];
        let mut seen = Vec::new();
        resizable_bars(ext_space(&cfg), 0x200, |r| seen.push(r));
        assert_eq!(seen.len(), 2);
        assert_eq!(seen[0].bar, 0);
        assert_eq!(seen[0].current_log2, 28);
        assert_eq!(seen[0].supported, (1u64 << 36) - (1 << 28));
        assert_eq!(seen[1], ResizableBar { bar: 2, current_log2: 21, supported: 1 << 21 });
        assert_eq!(format!("{}", Sizes(seen[0])), "BAR0 256 MiB now, sizes 256 MiB-32 GiB");
        assert_eq!(format!("{}", Sizes(seen[1])), "BAR2 2 MiB now, sizes 2 MiB");
        // The control's upper half: 256 TiB (bit 16).
        let big = [(0x104, 1 << 4), (0x108, 1 << 5 | 1 << 16)];
        let mut got = None;
        resizable_bars(ext_space(&big), 0x100, |r| got = Some(r));
        let r = got.unwrap();
        assert_eq!(r.supported, 1 << 20 | 1 << 48);
        assert_eq!(format!("{}", Sizes(r)), "BAR0 1 MiB now, sizes 1 MiB,256 TiB");
    }

    #[test]
    fn bars_are_decoded() {
        let cfg = [
            (0x10, 0xc001),      // BAR 0: I/O at 0xc000
            (0x14, 0xfebf_0000), // BAR 1: 32-bit memory
            (0x18, 0x0000_000c), // BAR 2: 64-bit prefetchable above 4 GiB
            (0x1c, 0x80),        // its high half: 0x80_0000_0000
            (0x24, 0x4),         // BAR 5: 64-bit, but no next register
        ];
        let read = space(&cfg);
        assert_eq!(
            decode_bar(&read, 0),
            Some(Bar { index: 0, kind: BarKind::Io, prefetchable: false, base: 0xc000 })
        );
        assert_eq!(
            decode_bar(&read, 1),
            Some(Bar { index: 1, kind: BarKind::Memory32, prefetchable: false, base: 0xfebf_0000 })
        );
        let wide = decode_bar(&read, 2).unwrap();
        assert_eq!(
            wide,
            Bar { index: 2, kind: BarKind::Memory64, prefetchable: true, base: 0x80_0000_0000 }
        );
        assert_eq!(format!("{wide}"), "BAR2 mem64 pref 0x8000000000");
        assert_eq!(decode_bar(&read, 4), None);
        assert_eq!(decode_bar(&read, 5), None);
        assert_eq!(decode_bar(&read, 6), None);
    }

    #[test]
    fn msix_capability() {
        // virtio-net's as QEMU builds it: 3 vectors, the table at 0 and the
        // pending bits at 0x800 of BAR 1.
        let cfg = [(0x98, 0x0002_8411), (0x9c, 0x0000_0001), (0xa0, 0x0000_0801)];
        let m = parse_msix(space(&cfg), 0x98);
        assert_eq!(
            m,
            MsixCapability {
                offset: 0x98,
                table_size: 3,
                table_bar: 1,
                table_offset: 0,
                pba_bar: 1,
                pba_offset: 0x800,
                enabled: false,
                function_masked: false,
            }
        );
        assert_eq!(m.table_len(), 48);
        assert_eq!(m.pba_len(), 8);
        // 2048 vectors, enabled and masked, the table in BAR 4 at 0x2000.
        let cfg = [(0x70, 0xc7ff_0011), (0x74, 0x2004), (0x78, 0x3004)];
        let m = parse_msix(space(&cfg), 0x70);
        assert_eq!((m.table_size, m.table_bar, m.table_offset), (2048, 4, 0x2000));
        assert!(m.enabled && m.function_masked);
        assert_eq!(m.pba_len(), 256);
    }

    #[test]
    fn sizes_are_named() {
        assert_eq!(format!("{}", Size(32 << 30)), "32 GiB");
        assert_eq!(format!("{}", Size(16 << 10)), "16 KiB");
        assert_eq!(format!("{}", Size(3 << 20)), "3 MiB");
        assert_eq!(format!("{}", Size(100)), "100 bytes");
        assert_eq!(format!("{}", Size(1 << 40)), "1 TiB");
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
