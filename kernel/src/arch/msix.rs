//! MSI-X for a PCI function whose driver owns it (PCI Local Bus
//! specification, "MSI-X Capability and Table Structure"): the
//! capability parsed (`pci::MsixCapability`), the table and the pending
//! bits mapped from their BARs (checked to lie inside them), MSI-X
//! enabled with every entry masked, and entries routed one by one to a
//! vector the architecture lends (`arch::msi`: x86-64's local APIC;
//! aarch64 has no MSI target yet and refuses). Each table entry is 16
//! bytes: the message address (low, high), the message data, and the
//! vector control (bit 0 masks it).
//!
//! The owner's invariant, as for `dma`: the device stops signalling (it
//! is reset, or its own vector registers point elsewhere) before its
//! `Msix` is dropped; `drop` masks every entry, disables MSI-X and gives
//! the vectors back.
//!
//! The plain MSI capability too (`Msi`: one message, for a function that
//! has no MSI-X, such as an AMD-Vi IOMMU's own): address, data and mask
//! at the offsets its control word implies (`msi_layout`).
//!
//! A function whose interrupts an IOMMU remaps (a translated device,
//! `iommu::remap_interrupt`) is programmed with the message of an entry
//! of its domain's interrupt remapping table instead of the vector's own
//! (data: the entry's index), and the entry is given back when the
//! message is no longer routed (`iommu::release_interrupt`).

use super::mmio::Mmio;
use super::msi::{self, Message, MsiError};
use super::pci::{Function, MsixCapability};

/// Entries routed per function at most (a virtio device uses one per
/// queue and one for configuration; an AMD card's IH one or a few).
pub const MAX_ROUTED: usize = 8;

const ENTRY_BYTES: usize = 16;
const VECTOR_MASKED: u32 = 1;
const CONTROL_ENABLE: u16 = 1 << 15;
const CONTROL_FUNCTION_MASK: u16 = 1 << 14;

/// Why MSI-X could not be set up or an entry routed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MsixError {
    /// The function has no MSI-X capability.
    NoCapability,
    /// The table's or the pending bits' BAR is not an assigned memory BAR.
    NoMemoryBar(u8),
    /// The table or the pending bits lie past the end of their BAR.
    OutsideBar { bar: u8, offset: u32, len: u64, bar_len: u64 },
    /// The table could not be mapped.
    Map,
    /// The entry is past the table.
    NoEntry(u16),
    /// More than `MAX_ROUTED` entries.
    TooMany,
    /// The architecture lent no vector.
    Vector(MsiError),
    /// The function's interrupts are remapped and no entry of its
    /// interrupt remapping table could be given.
    Remap(crate::iommu::RemapError),
}

/// A routed entry: its index and the vector it raises, and the IRTE it
/// raises it through when the function's interrupts are remapped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Routed {
    pub entry: u16,
    pub message: Message,
    pub remapped: Option<crate::iommu::Remapped>,
}

/// A vector's message for `function`: through its IOMMU's interrupt
/// remapping table when its interrupts are remapped (the address and
/// data the device is programmed with), else the vector's own; the
/// vector is given back if no entry could be had.
fn message_for(
    function: &Function,
    message: Message,
) -> Result<(u64, u32, Option<crate::iommu::Remapped>), MsixError> {
    match crate::iommu::remap_interrupt(function, message.vector, message.destination) {
        Ok(Some(r)) => Ok((r.address, r.data, Some(r))),
        Ok(None) => Ok((message.address, message.data, None)),
        Err(e) => {
            msi::release(message.vector);
            Err(MsixError::Remap(e))
        }
    }
}

/// A function's MSI-X, enabled.
pub struct Msix {
    function: Function,
    cap: MsixCapability,
    table: Mmio,
    pba: Mmio,
    routed: [Option<Routed>; MAX_ROUTED],
}

/// The byte offset of entry `entry`'s dword `word` (0 address low, 1
/// address high, 2 data, 3 vector control) in the table.
pub fn entry_offset(entry: u16, word: usize) -> usize {
    usize::from(entry) * ENTRY_BYTES + 4 * word
}

/// Whether `len` bytes at `offset` lie inside a BAR of `bar_len` bytes.
fn inside(offset: u32, len: u64, bar_len: u64) -> bool {
    u64::from(offset).checked_add(len).is_some_and(|end| end <= bar_len)
}

impl Msix {
    /// Maps the table and the pending bits, masks every entry and enables
    /// MSI-X (which turns the function's INTx off). Only for a function
    /// whose driver owns it (its BARs are sized).
    pub fn new(function: &Function) -> Result<Self, MsixError> {
        let cap = function.msix().ok_or(MsixError::NoCapability)?;
        let map = |bar: u8, offset: u32, len: u64| -> Result<Mmio, MsixError> {
            let base = function.memory_bar(bar).ok_or(MsixError::NoMemoryBar(bar))?;
            let bar_len = function.memory_bar_len(bar).ok_or(MsixError::NoMemoryBar(bar))?;
            if !inside(offset, len, bar_len) {
                return Err(MsixError::OutsideBar { bar, offset, len, bar_len });
            }
            Mmio::map(base + u64::from(offset), len as usize).map_err(|_| MsixError::Map)
        };
        let mut table = map(cap.table_bar, cap.table_offset, cap.table_len())?;
        let pba = map(cap.pba_bar, cap.pba_offset, cap.pba_len())?;
        let control_at = u16::from(cap.offset) + 2;
        let control = (function.config_u32(cap.offset) >> 16) as u16;
        // Enabled with the function masked while the entries are masked
        // one by one, then the function mask cleared: no entry fires
        // before it is routed.
        function.write_config_u16(control_at, control | CONTROL_ENABLE | CONTROL_FUNCTION_MASK);
        for entry in 0..cap.table_size {
            let at = entry_offset(entry, 3);
            let v = table.read32(at);
            table.write32(at, v | VECTOR_MASKED);
        }
        function.enable_memory_and_dma();
        function.write_config_u16(control_at, (control | CONTROL_ENABLE) & !CONTROL_FUNCTION_MASK);
        crate::info!(
            "msix: {} {:04x}:{:04x}: MSI-X enabled, {} vector{} (table in BAR{} at {:#x}), all masked",
            function.address,
            function.vendor,
            function.device,
            cap.table_size,
            if cap.table_size == 1 { "" } else { "s" },
            cap.table_bar,
            cap.table_offset
        );
        Ok(Self { function: *function, cap, table, pba, routed: [None; MAX_ROUTED] })
    }

    /// The capability as read.
    pub fn capability(&self) -> MsixCapability {
        self.cap
    }

    /// Routes table entry `entry` to a vector the architecture lends
    /// (`callback` runs in its interrupt) and unmasks it.
    pub fn route(&mut self, entry: u16, callback: Option<fn()>) -> Result<Routed, MsixError> {
        if entry >= self.cap.table_size {
            return Err(MsixError::NoEntry(entry));
        }
        let slot = self.routed.iter().position(Option::is_none).ok_or(MsixError::TooMany)?;
        let message = msi::allocate(callback).map_err(MsixError::Vector)?;
        let (address, data, remapped) = message_for(&self.function, message)?;
        let control = entry_offset(entry, 3);
        let masked = self.table.read32(control) | VECTOR_MASKED;
        self.table.write32(control, masked);
        self.write_entry(entry, address, data);
        self.table.write32(control, masked & !VECTOR_MASKED);
        let routed = Routed { entry, message, remapped };
        self.routed[slot] = Some(routed);
        crate::info!(
            "msix: {}: entry {entry} -> vector {:#x} on APIC id {} (address {address:#x}, data {data:#x}{})",
            self.function.address,
            message.vector,
            message.destination,
            match remapped {
                Some(_) => ": remapped, the data an IRTE's index",
                None => "",
            }
        );
        Ok(routed)
    }

    fn write_entry(&mut self, entry: u16, address: u64, data: u32) {
        self.table.write32(entry_offset(entry, 0), address as u32);
        self.table.write32(entry_offset(entry, 1), (address >> 32) as u32);
        self.table.write32(entry_offset(entry, 2), data);
    }

    /// Rewrites table entry `entry`'s message as `address` and `data`,
    /// whatever was routed: a fault test's device made to send a message
    /// the kernel did not give it (`pcitest=intremap_fault`). The entry's
    /// mask is left as it is; route it again (or drop the `Msix`) to put
    /// it right.
    pub fn write_message(&mut self, entry: u16, address: u64, data: u32) {
        if entry < self.cap.table_size {
            self.write_entry(entry, address, data);
            crate::info!(
                "msix: {}: entry {entry} rewritten: address {address:#x}, data {data:#x} (a message not routed)",
                self.function.address
            );
        }
    }

    /// Masks (`masked`) or unmasks a routed entry: a masked entry's
    /// messages wait as its pending bit (`pending`) and are sent when it
    /// is unmasked.
    pub fn set_masked(&mut self, entry: u16, masked: bool) {
        if entry >= self.cap.table_size {
            return;
        }
        let at = entry_offset(entry, 3);
        let v = self.table.read32(at);
        self.table.write32(at, if masked { v | VECTOR_MASKED } else { v & !VECTOR_MASKED });
    }

    /// Whether entry `entry`'s pending bit is set.
    pub fn pending(&self, entry: u16) -> bool {
        if entry >= self.cap.table_size {
            return false;
        }
        let word = self.pba.read32(usize::from(entry / 32) * 4);
        word >> (entry % 32) & 1 != 0
    }

    /// The interrupts taken on routed entry `entry`'s vector.
    pub fn taken(&self, entry: u16) -> u64 {
        self.routed
            .iter()
            .flatten()
            .find(|r| r.entry == entry)
            .map_or(0, |r| msi::taken(r.message.vector))
    }
}

impl Drop for Msix {
    fn drop(&mut self) {
        for r in self.routed.iter().flatten() {
            let at = entry_offset(r.entry, 3);
            let v = self.table.read32(at);
            self.table.write32(at, v | VECTOR_MASKED);
        }
        let control_at = u16::from(self.cap.offset) + 2;
        let control = (self.function.config_u32(self.cap.offset) >> 16) as u16;
        self.function.write_config_u16(control_at, control & !CONTROL_ENABLE);
        for r in self.routed.iter().flatten() {
            if let Some(remapped) = r.remapped {
                crate::iommu::release_interrupt(remapped);
            }
            msi::release(r.message.vector);
        }
        crate::info!("msix: {}: MSI-X disabled, its vectors given back", self.function.address);
    }
}

/// The MSI capability's id (PCI Local Bus specification, "Message
/// Signaled Interrupts").
const CAP_MSI: u8 = 0x05;
const MSI_ENABLE: u16 = 1 << 0;
/// Multiple Message Enable (bits 6:4): 0, one message.
const MSI_MULTIPLE_ENABLE: u16 = 0b111 << 4;
const MSI_64BIT: u16 = 1 << 7;
const MSI_PER_VECTOR_MASK: u16 = 1 << 8;

/// Where an MSI capability's registers are, by its control word: the
/// address (low at +4, high at +8 if 64-bit), the data (+8 or +0xc) and
/// the mask bits (+0xc or +0x10, with per-vector masking), from the
/// capability's offset.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MsiLayout {
    pub data: u8,
    pub address_high: Option<u8>,
    pub mask: Option<u8>,
}

pub fn msi_layout(control: u16) -> MsiLayout {
    let wide = control & MSI_64BIT != 0;
    let data = if wide { 0x0c } else { 0x08 };
    MsiLayout {
        data,
        address_high: wide.then_some(0x08),
        mask: (control & MSI_PER_VECTOR_MASK != 0).then_some(data + 4),
    }
}

/// A function's MSI (the plain capability, one message), enabled and
/// routed to a vector the architecture lends: for a function with no
/// MSI-X (an IOMMU's own). Dropped, MSI is disabled and the vector given
/// back; the owner first stops the function signalling.
pub struct Msi {
    function: Function,
    offset: u8,
    pub message: Message,
    /// The IRTE it raises its vector through, when the function's
    /// interrupts are remapped.
    pub remapped: Option<crate::iommu::Remapped>,
}

impl Msi {
    /// Routes the first MSI capability of `function` to a vector
    /// (`callback` runs in its interrupt) and enables it with one message.
    pub fn new(function: &Function, callback: Option<fn()>) -> Result<Self, MsixError> {
        let offset = function.find_capability(CAP_MSI).ok_or(MsixError::NoCapability)?;
        let message = msi::allocate(callback).map_err(MsixError::Vector)?;
        let (address, data, remapped) = message_for(function, message)?;
        let control = (function.config_u32(offset) >> 16) as u16;
        let layout = msi_layout(control);
        let at = |o: u8| u16::from(offset) + u16::from(o);
        let off = control & !(MSI_ENABLE | MSI_MULTIPLE_ENABLE);
        function.write_config_u16(at(2), off);
        let write32 = |o: u8, v: u32| {
            function.write_config_u16(at(o), v as u16);
            function.write_config_u16(at(o) + 2, (v >> 16) as u16);
        };
        write32(4, address as u32);
        if let Some(high) = layout.address_high {
            write32(high, (address >> 32) as u32);
        }
        // The data register is 16 bits: a vector, or an IRTE index below
        // 64 (`iommu::format::IRT_ENTRIES`).
        function.write_config_u16(at(layout.data), data as u16);
        if let Some(mask) = layout.mask {
            write32(mask, 0);
        }
        // A message is a memory write the function makes: bus mastering on.
        function.enable_memory_and_dma();
        function.write_config_u16(at(2), off | MSI_ENABLE);
        crate::info!(
            "msi: {} {:04x}:{:04x}: MSI (capability at {offset:#x}, control {control:#06x}) -> vector {:#x} on APIC id {} (address {address:#x}, data {data:#x}{})",
            function.address,
            function.vendor,
            function.device,
            message.vector,
            message.destination,
            if remapped.is_some() { ": remapped, the data an IRTE's index" } else { "" }
        );
        Ok(Self { function: *function, offset, message, remapped })
    }

    /// The capability's offset in configuration space.
    pub fn offset(&self) -> u8 {
        self.offset
    }

    /// Whether the capability reads enabled (its control word's bit 0).
    pub fn enabled(&self) -> bool {
        (self.function.config_u32(self.offset) >> 16) as u16 & MSI_ENABLE != 0
    }

    /// The interrupts taken on its vector.
    pub fn taken(&self) -> u64 {
        msi::taken(self.message.vector)
    }
}

impl Drop for Msi {
    fn drop(&mut self) {
        let at = u16::from(self.offset) + 2;
        let control = (self.function.config_u32(self.offset) >> 16) as u16;
        self.function.write_config_u16(at, control & !MSI_ENABLE);
        if let Some(remapped) = self.remapped {
            crate::iommu::release_interrupt(remapped);
        }
        msi::release(self.message.vector);
        crate::info!(
            "msi: {}: MSI disabled, vector {:#x} given back",
            self.function.address,
            self.message.vector
        );
    }
}

#[cfg(test)]
mod tests {
    use super::{MsiLayout, entry_offset, inside, msi_layout};

    #[test]
    fn msi_registers_follow_the_control_word() {
        // 32-bit, no masking: data right after the address.
        assert_eq!(msi_layout(0), MsiLayout { data: 8, address_high: None, mask: None });
        // 64-bit (bit 7): the high address at 8, the data at 0xc.
        assert_eq!(msi_layout(0x80), MsiLayout { data: 0xc, address_high: Some(8), mask: None });
        // 64-bit with per-vector masking (bit 8): the mask after the data.
        assert_eq!(
            msi_layout(0x180),
            MsiLayout { data: 0xc, address_high: Some(8), mask: Some(0x10) }
        );
        assert_eq!(msi_layout(0x100), MsiLayout { data: 8, address_high: None, mask: Some(0xc) });
    }

    #[test]
    fn table_layout() {
        assert_eq!(entry_offset(0, 0), 0);
        assert_eq!(entry_offset(0, 3), 12);
        assert_eq!(entry_offset(2, 2), 40);
        assert_eq!(entry_offset(2047, 3), 2047 * 16 + 12);
        assert!(inside(0, 48, 0x1000));
        assert!(inside(0x800, 8, 0x1000));
        assert!(!inside(0xff8, 16, 0x1000));
        assert!(!inside(u32::MAX, u64::MAX, u64::MAX));
    }
}
