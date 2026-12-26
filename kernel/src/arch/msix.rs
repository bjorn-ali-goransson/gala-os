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
}

/// A routed entry: its index and the vector it raises.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Routed {
    pub entry: u16,
    pub message: Message,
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
        let control = entry_offset(entry, 3);
        let masked = self.table.read32(control) | VECTOR_MASKED;
        self.table.write32(control, masked);
        self.table.write32(entry_offset(entry, 0), message.address as u32);
        self.table.write32(entry_offset(entry, 1), (message.address >> 32) as u32);
        self.table.write32(entry_offset(entry, 2), message.data);
        self.table.write32(control, masked & !VECTOR_MASKED);
        let routed = Routed { entry, message };
        self.routed[slot] = Some(routed);
        crate::info!(
            "msix: {}: entry {entry} -> vector {:#x} on APIC id {} (address {:#x}, data {:#x})",
            self.function.address,
            message.vector,
            message.destination,
            message.address,
            message.data
        );
        Ok(routed)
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
            msi::release(r.message.vector);
        }
        crate::info!("msix: {}: MSI-X disabled, its vectors given back", self.function.address);
    }
}

#[cfg(test)]
mod tests {
    use super::{entry_offset, inside};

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
