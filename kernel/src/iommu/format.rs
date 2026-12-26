//! AMD-Vi's in-memory formats (AMD I/O Virtualization Technology (IOMMU)
//! Specification, document 48882, checked against revision 2.62): the registers' offsets and bits, the
//! device table entry (its translation half and its interrupt half), the
//! I/O page table's entries and walk, the interrupt remapping table's
//! entries and the message a remapped device sends, the commands and the
//! event log's entries. Pure encoding and decoding, host-tested; the
//! hardware is driven in `iommu::amd`.

use core::fmt;

// ---- Registers (MMIO offsets from the IVHD's base) -------------------------

pub const REG_DEVICE_TABLE: usize = 0x00;
pub const REG_COMMAND_BUFFER: usize = 0x08;
pub const REG_EVENT_LOG: usize = 0x10;
pub const REG_CONTROL: usize = 0x18;
pub const REG_EXTENDED_FEATURES: usize = 0x30;
pub const REG_COMMAND_HEAD: usize = 0x2000;
pub const REG_COMMAND_TAIL: usize = 0x2008;
pub const REG_EVENT_HEAD: usize = 0x2010;
pub const REG_EVENT_TAIL: usize = 0x2018;
pub const REG_STATUS: usize = 0x2020;
/// The registers' span mapped (the base 16 KiB every IOMMU has).
pub const MMIO_LEN: usize = 0x4000;

/// Control register bits.
pub const CONTROL_IOMMU_EN: u64 = 1 << 0;
pub const CONTROL_EVENT_LOG_EN: u64 = 1 << 2;
/// EventIntEn: an interrupt (the unit's MSI) when an entry is written
/// to the event log (EventLogInt) or it overflows.
pub const CONTROL_EVENT_INT_EN: u64 = 1 << 3;
pub const CONTROL_COHERENT: u64 = 1 << 10;
pub const CONTROL_CMD_BUF_EN: u64 = 1 << 12;

/// Status register bits (EventOverflow and EventLogInt are write 1 to
/// clear).
pub const STATUS_EVENT_OVERFLOW: u64 = 1 << 0;
pub const STATUS_EVENT_LOG_INT: u64 = 1 << 1;
pub const STATUS_EVENT_LOG_RUN: u64 = 1 << 3;
pub const STATUS_CMD_BUF_RUN: u64 = 1 << 4;

/// Device table entries: one per 16-bit device id (bus, device,
/// function), 32 bytes each: 2 MiB for all 65536.
pub const DTE_BYTES: usize = 32;
pub const DEVICE_IDS: usize = 65536;
pub const DEVICE_TABLE_BYTES: usize = DTE_BYTES * DEVICE_IDS;

/// The command buffer and the event log: 256 entries of 16 bytes (4 KiB,
/// the smallest size; the length field is log2 of the entries).
pub const RING_ENTRIES_LOG2: u64 = 8;
pub const RING_ENTRY_BYTES: usize = 16;
pub const RING_BYTES: usize = RING_ENTRY_BYTES << RING_ENTRIES_LOG2;

/// The Device Table Base Address register: the table's address and its
/// size in 4 KiB pages minus one.
pub fn device_table_register(phys: u64, bytes: usize) -> u64 {
    (phys & ADDR_MASK) | ((bytes / 4096) as u64 - 1) & 0x1ff
}

/// The Command Buffer and Event Log Base Address registers: the ring's
/// address and log2 of its entries in bits 59:56.
pub fn ring_register(phys: u64) -> u64 {
    (phys & ADDR_MASK) | RING_ENTRIES_LOG2 << 56
}

/// Bits 51:12: a 4 KiB-aligned physical address.
pub const ADDR_MASK: u64 = 0x000f_ffff_ffff_f000;

// ---- The extended feature register -----------------------------------------

/// The Extended Feature Register's capabilities gala reads or logs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Features(pub u64);

impl Features {
    pub fn prefetch(self) -> bool {
        self.0 & 1 != 0
    }
    pub fn ppr(self) -> bool {
        self.0 & 1 << 1 != 0
    }
    pub fn no_execute(self) -> bool {
        self.0 & 1 << 3 != 0
    }
    pub fn guest_translation(self) -> bool {
        self.0 & 1 << 4 != 0
    }
    /// INVALIDATE_IOMMU_ALL.
    pub fn invalidate_all(self) -> bool {
        self.0 & 1 << 6 != 0
    }
    pub fn guest_apic(self) -> bool {
        self.0 & 1 << 7 != 0
    }
    pub fn hardware_errors(self) -> bool {
        self.0 & 1 << 8 != 0
    }
    pub fn performance_counters(self) -> bool {
        self.0 & 1 << 9 != 0
    }
    /// The host page table levels supported (HATS: 4, 5 or 6).
    pub fn host_levels(self) -> u8 {
        4 + ((self.0 >> 10) & 3) as u8
    }
}

impl fmt::Display for Features {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "EFR {:#x}:", self.0)?;
        let named = [
            (self.prefetch(), "PreF"),
            (self.ppr(), "PPR"),
            (self.no_execute(), "NX"),
            (self.guest_translation(), "GT"),
            (self.invalidate_all(), "IA"),
            (self.guest_apic(), "GA"),
            (self.hardware_errors(), "HE"),
            (self.performance_counters(), "PC"),
        ];
        let mut any = false;
        for (on, name) in named {
            if on {
                write!(f, " {name}")?;
                any = true;
            }
        }
        if !any {
            write!(f, " none of PreF PPR NX GT IA GA HE PC")?;
        }
        write!(f, "; host page tables up to {} levels", self.host_levels())
    }
}

// ---- Device table entries --------------------------------------------------

/// What a device table entry says of a device's DMA.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dte {
    /// Translation off (mode 0), reads and writes allowed: the device's
    /// addresses are physical ones.
    Passthrough { domain: u16 },
    /// Translated through the host page table at `root` of `levels`
    /// levels, in `domain`.
    Translated { domain: u16, root: u64, levels: u8 },
}

const DTE_V: u64 = 1 << 0;
const DTE_TV: u64 = 1 << 1;
const DTE_IR: u64 = 1 << 61;
const DTE_IW: u64 = 1 << 62;

impl Dte {
    /// The entry's first two quadwords (bits 127:0: the translation half;
    /// the interrupt half is the third, `Interrupts::encode`, written on
    /// its own as the specification allows, 2.2.2.2).
    pub fn encode(self) -> [u64; 2] {
        let (mode, root, domain) = match self {
            Dte::Passthrough { domain } => (0, 0, domain),
            Dte::Translated { domain, root, levels } => (u64::from(levels & 7), root, domain),
        };
        [DTE_V | DTE_TV | mode << 9 | (root & ADDR_MASK) | DTE_IR | DTE_IW, u64::from(domain)]
    }

    /// The entry the quadwords hold, if it is one of gala's.
    pub fn decode(q: [u64; 2]) -> Option<Self> {
        if q[0] & (DTE_V | DTE_TV) != DTE_V | DTE_TV {
            return None;
        }
        let domain = q[1] as u16;
        match (q[0] >> 9) & 7 {
            0 => Some(Dte::Passthrough { domain }),
            levels => {
                Some(Dte::Translated { domain, root: q[0] & ADDR_MASK, levels: levels as u8 })
            }
        }
    }
}

// ---- Interrupt remapping ---------------------------------------------------

/// What a device table entry says of a device's interrupts: its third
/// quadword (bits 191:128, Table 7), which holds every interrupt field
/// and nothing else, so one 64-bit write changes it (2.2.2.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Interrupts {
    /// IV clear: every interrupt the device sends is forwarded without
    /// remapping (Table 9, Table 10): a device in passthrough, the I/O
    /// APIC and the HPET (the IVRS's special entries).
    Unmapped,
    /// IV set, IntCtl 10b: fixed and arbitrated interrupts remapped
    /// through the table at `table` (128-byte aligned) of
    /// 2^`entries_log2` entries; IG clear, so one the table refuses is an
    /// IO_PAGE_FAULT in the event log; every pass bit clear, so the
    /// device's NMI, INIT, ExtInt, LINT0 and LINT1 messages are target
    /// aborted (Table 10; SMI has no pass bit and passes, 1.3.8).
    Remapped { table: u64, entries_log2: u8 },
}

const DTE_IV: u64 = 1 << 0;
const DTE_INT_TAB_LEN_SHIFT: u32 = 1;
const DTE_IG: u64 = 1 << 5;
/// The interrupt table root pointer: address bits 51:6 in place.
const DTE_INT_ROOT_MASK: u64 = 0x000f_ffff_ffff_ffc0;
const DTE_INT_CTL_SHIFT: u32 = 60;
const INT_CTL_REMAPPED: u64 = 0b10;
/// InitPass, EIntPass, NMIPass (bits 186:184), Lint0Pass and Lint1Pass
/// (191:190), in the third quadword.
const DTE_PASS_BITS: u64 = 0b111 << 56 | 0b11 << 62;

impl Interrupts {
    pub fn encode(self) -> u64 {
        match self {
            Interrupts::Unmapped => 0,
            Interrupts::Remapped { table, entries_log2 } => {
                DTE_IV
                    | u64::from(entries_log2 & 0xf) << DTE_INT_TAB_LEN_SHIFT
                    | (table & DTE_INT_ROOT_MASK)
                    | INT_CTL_REMAPPED << DTE_INT_CTL_SHIFT
            }
        }
    }

    /// The interrupt half the quadword holds, if it is one gala writes.
    pub fn decode(q: u64) -> Option<Self> {
        if q & DTE_IV == 0 {
            return (q == 0).then_some(Interrupts::Unmapped);
        }
        let remapped =
            (q >> DTE_INT_CTL_SHIFT) & 3 == INT_CTL_REMAPPED && q & (DTE_IG | DTE_PASS_BITS) == 0;
        remapped.then_some(Interrupts::Remapped {
            table: q & DTE_INT_ROOT_MASK,
            entries_log2: ((q >> DTE_INT_TAB_LEN_SHIFT) & 0xf) as u8,
        })
    }
}

/// The entries of each interrupt remapping table gala gives a domain:
/// 64 (IntTabLen 6), as many as the devices that may share it route at
/// most (8 members, `arch::msix::MAX_ROUTED` each), and below 256, so an
/// index's bits 10:8, which are also the message's delivery mode, read
/// fixed (Table 19, Figure 14).
pub const IRT_ENTRIES_LOG2: u8 = 6;
pub const IRT_ENTRIES: usize = 1 << IRT_ENTRIES_LOG2;
/// An entry in the basic format (Figure 15): 32 bits, the format the
/// IOMMU uses while GAEn is clear (Table 21), which gala never sets.
pub const IRTE_BYTES: usize = 4;

/// An interrupt remapping table entry (basic format, Figure 15, Table
/// 20): a fixed interrupt, physical destination mode, no EOI asked,
/// RemapEn set. A zero entry (RemapEn clear) target aborts the interrupt
/// and, SupIOPF clear, logs it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Irte {
    pub vector: u8,
    /// The local APIC id (physical destination: 8 bits).
    pub destination: u8,
}

const IRTE_REMAP_EN: u32 = 1 << 0;
const IRTE_SUP_IOPF: u32 = 1 << 1;
/// IntType (4:2), RqEoi (5), DM (6), GuestMode (7): all zero in gala's.
const IRTE_CONTROL: u32 = 0xfc;

impl Irte {
    pub const BLOCKED: u32 = 0;

    pub fn encode(self) -> u32 {
        IRTE_REMAP_EN | u32::from(self.destination) << 8 | u32::from(self.vector) << 16
    }

    /// The entry, if it remaps (RemapEn) as gala's do; none for one that
    /// blocks.
    pub fn decode(v: u32) -> Option<Self> {
        if v & IRTE_REMAP_EN == 0 || v & (IRTE_CONTROL | IRTE_SUP_IOPF) != 0 || v >> 24 != 0 {
            return None;
        }
        Some(Irte { vector: (v >> 16) as u8, destination: (v >> 8) as u8 })
    }
}

/// The base of the interrupt address range (MSI addresses 0xfee0_0000 to
/// 0xfeef_ffff).
pub const MSI_ADDRESS_BASE: u64 = 0xfee0_0000;

/// The message (address, data) a device whose interrupts are remapped is
/// programmed with to raise the interrupt IRTE `index` names (Figure
/// 14): an address in the interrupt range naming no CPU (destination 0,
/// physical mode: the IRTE says where it goes), and the index as data
/// bits 10:0, whose bits 10:8 are the delivery mode, fixed for an index
/// below 256 (Table 19). None for an index past gala's tables.
pub fn remapped_message(index: u16) -> Option<(u64, u32)> {
    (usize::from(index) < IRT_ENTRIES).then_some((MSI_ADDRESS_BASE, u32::from(index)))
}

/// The IRTE a message reaches, as the IOMMU reads it: data bits 10:0
/// (Figure 14).
pub fn irte_index(data: u32) -> u16 {
    (data & 0x7ff) as u16
}

// ---- I/O page tables -------------------------------------------------------

/// The levels of gala's host page tables: 4 (48-bit I/O addresses), which
/// every AMD-Vi IOMMU supports (`Features::host_levels`).
pub const LEVELS: u8 = 4;
/// The I/O address space those levels cover.
pub const IOVA_BITS: u32 = 12 + 9 * LEVELS as u32;

const PTE_PRESENT: u64 = 1 << 0;
const PTE_IR: u64 = 1 << 61;
const PTE_IW: u64 = 1 << 62;

/// A page directory entry at `level` (2 and up) pointing at the table of
/// level - 1 at `table`, reads and writes allowed (the leaf decides).
pub fn pde(table: u64, level: u8) -> u64 {
    PTE_PRESENT | u64::from(level - 1) << 9 | (table & ADDR_MASK) | PTE_IR | PTE_IW
}

/// A level-1 entry mapping the 4 KiB page at `phys` (next level 0).
pub fn pte(phys: u64, write: bool) -> u64 {
    PTE_PRESENT | (phys & ADDR_MASK) | PTE_IR | if write { PTE_IW } else { 0 }
}

pub fn present(entry: u64) -> bool {
    entry & PTE_PRESENT != 0
}

pub fn entry_addr(entry: u64) -> u64 {
    entry & ADDR_MASK
}

/// The index of `iova` in a table of `level` (1 is the leaf table).
pub fn index(iova: u64, level: u8) -> usize {
    ((iova >> (12 + 9 * u32::from(level - 1))) & 0x1ff) as usize
}

/// The page tables' memory: 4 KiB tables of 512 entries, by physical
/// address (the kernel's are DMA regions; the tests' a map).
pub trait TableMemory {
    /// A zeroed table's physical address.
    fn alloc_table(&mut self) -> Option<u64>;
    fn read(&self, table: u64, index: usize) -> u64;
    fn write(&mut self, table: u64, index: usize, value: u64);
}

/// Why a page could not be mapped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MapError {
    /// No memory for a table.
    NoMemory,
    /// The address is past what the tables cover.
    OutOfRange,
    /// Already mapped (to `0`).
    Mapped(u64),
}

/// Maps the page at `iova` to `phys` under the root table `root`.
pub fn map_page(
    mem: &mut impl TableMemory,
    root: u64,
    iova: u64,
    phys: u64,
    write: bool,
) -> Result<(), MapError> {
    if iova >> IOVA_BITS != 0 {
        return Err(MapError::OutOfRange);
    }
    let mut table = root;
    for level in (2..=LEVELS).rev() {
        let i = index(iova, level);
        let entry = mem.read(table, i);
        table = if present(entry) {
            entry_addr(entry)
        } else {
            let next = mem.alloc_table().ok_or(MapError::NoMemory)?;
            mem.write(table, i, pde(next, level));
            next
        };
    }
    let i = index(iova, 1);
    let old = mem.read(table, i);
    if present(old) {
        return Err(MapError::Mapped(entry_addr(old)));
    }
    mem.write(table, i, pte(phys, write));
    Ok(())
}

/// Unmaps the page at `iova`; what it was mapped to, if it was. The
/// directories stay (freed with the domain).
pub fn unmap_page(mem: &mut impl TableMemory, root: u64, iova: u64) -> Option<u64> {
    let table = leaf_table(mem, root, iova)?;
    let i = index(iova, 1);
    let old = mem.read(table, i);
    if !present(old) {
        return None;
    }
    mem.write(table, i, 0);
    Some(entry_addr(old))
}

/// What the page at `iova` is mapped to, and whether the device may write
/// it.
pub fn lookup(mem: &impl TableMemory, root: u64, iova: u64) -> Option<(u64, bool)> {
    let table = leaf_table(mem, root, iova)?;
    let entry = mem.read(table, index(iova, 1));
    present(entry).then_some((entry_addr(entry), entry & PTE_IW != 0))
}

fn leaf_table(mem: &impl TableMemory, root: u64, iova: u64) -> Option<u64> {
    if iova >> IOVA_BITS != 0 {
        return None;
    }
    let mut table = root;
    for level in (2..=LEVELS).rev() {
        let entry = mem.read(table, index(iova, level));
        if !present(entry) {
            return None;
        }
        table = entry_addr(entry);
    }
    Some(table)
}

// ---- Commands --------------------------------------------------------------

/// A command buffer entry (two quadwords; the opcode in bits 63:60 of
/// the first).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Command {
    /// Stores `data` at `store` (8-byte aligned) once every earlier
    /// command has completed.
    CompletionWait { store: u64, data: u64 },
    /// The IOMMU rereads device `device`'s table entry.
    InvalidateDeviceEntry { device: u16 },
    /// Every page of `domain` the IOMMU caches, directories included.
    InvalidateDomainPages { domain: u16 },
    /// Every interrupt remapping entry the IOMMU caches for device
    /// `device` (2.4.5).
    InvalidateInterruptTable { device: u16 },
    /// Everything the IOMMU caches (when `Features::invalidate_all`).
    InvalidateAll,
}

impl Command {
    pub fn opcode(self) -> u64 {
        match self {
            Command::CompletionWait { .. } => 0x1,
            Command::InvalidateDeviceEntry { .. } => 0x2,
            Command::InvalidateDomainPages { .. } => 0x3,
            Command::InvalidateInterruptTable { .. } => 0x5,
            Command::InvalidateAll => 0x8,
        }
    }

    pub fn encode(self) -> [u64; 2] {
        let op = self.opcode() << 60;
        match self {
            // S (store) set; the store address in bits 51:3.
            Command::CompletionWait { store, data } => {
                [op | (store & 0x000f_ffff_ffff_fff8) | 1, data]
            }
            Command::InvalidateDeviceEntry { device } => [op | u64::from(device), 0],
            // DeviceID in bits 15:0 (Figure 45).
            Command::InvalidateInterruptTable { device } => [op | u64::from(device), 0],
            // DomainID in bits 47:32; S (a range: with every address bit
            // set below 63, all of it) and PDE (directories too).
            Command::InvalidateDomainPages { domain } => {
                [op | u64::from(domain) << 32, 0x7fff_ffff_ffff_f000 | 1 << 1 | 1]
            }
            Command::InvalidateAll => [op, 0],
        }
    }
}

// ---- Events ----------------------------------------------------------------

/// An event log entry, decoded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    /// A device's access the tables did not allow (IO_PAGE_FAULT).
    PageFault { device: u16, domain: u16, address: u64, flags: FaultFlags },
    /// A device table entry the IOMMU refused (ILLEGAL_DEV_TABLE_ENTRY).
    IllegalDeviceEntry { device: u16, address: u64, flags: FaultFlags },
    /// A command the IOMMU refused (ILLEGAL_COMMAND_ERROR), at `address`.
    IllegalCommand { address: u64 },
    /// Another event, by its code.
    Other { code: u8, words: [u64; 2] },
}

/// The flags of a page fault or an illegal entry (bits 27:16 of the
/// entry's second dword).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FaultFlags(pub u16);

impl FaultFlags {
    pub fn guest(self) -> bool {
        self.0 & 1 != 0
    }
    pub fn execute(self) -> bool {
        self.0 & 1 << 1 != 0
    }
    pub fn user(self) -> bool {
        self.0 & 1 << 2 != 0
    }
    pub fn interrupt(self) -> bool {
        self.0 & 1 << 3 != 0
    }
    pub fn present(self) -> bool {
        self.0 & 1 << 4 != 0
    }
    pub fn write(self) -> bool {
        self.0 & 1 << 5 != 0
    }
    pub fn permission(self) -> bool {
        self.0 & 1 << 6 != 0
    }
    pub fn reserved_bit(self) -> bool {
        self.0 & 1 << 7 != 0
    }
    pub fn translation_request(self) -> bool {
        self.0 & 1 << 8 != 0
    }
}

impl fmt::Display for FaultFlags {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:#x} ({}, {}",
            self.0,
            if self.write() { "write" } else { "read" },
            if self.present() { "page present" } else { "page not present" }
        )?;
        for (on, name) in [
            (self.permission(), "permission"),
            (self.reserved_bit(), "reserved bit"),
            (self.interrupt(), "interrupt"),
            (self.translation_request(), "translation request"),
            (self.user(), "user"),
            (self.execute(), "execute"),
            (self.guest(), "guest"),
        ] {
            if on {
                write!(f, ", {name}")?;
            }
        }
        write!(f, ")")
    }
}

impl Event {
    pub fn decode(words: [u64; 2]) -> Self {
        let code = (words[0] >> 60) as u8;
        let device = words[0] as u16;
        let flags = FaultFlags(((words[0] >> 48) & 0xfff) as u16);
        match code {
            0x1 => Event::IllegalDeviceEntry { device, address: words[1], flags },
            0x2 => Event::PageFault {
                device,
                domain: (words[0] >> 32) as u16,
                address: words[1],
                flags,
            },
            0x5 => Event::IllegalCommand { address: words[1] },
            code => Event::Other { code, words },
        }
    }
}

/// Whether an IO_PAGE_FAULT is an interrupt the device's table refused:
/// the I flag, and an address an interrupt is written to (the MSI range
/// 0xfee0_0000-0xfeef_ffff, or the HyperTransport interrupt range
/// 0xfd_f800_0000-0xfd_f8ff_ffff the IOMMU maps it to, Table 3). The
/// address too because QEMU sets the I flag's bit on its DMA faults,
/// whose address it leaves zero (WORKFLOW).
pub fn interrupt_fault(flags: FaultFlags, address: u64) -> bool {
    flags.interrupt()
        && ((0xfee0_0000..=0xfeef_ffff).contains(&address)
            || (0xfd_f800_0000..=0xfd_f8ff_ffff).contains(&address))
}

/// An event code's name in the specification.
pub fn event_name(code: u8) -> &'static str {
    match code {
        0x1 => "ILLEGAL_DEV_TABLE_ENTRY",
        0x2 => "IO_PAGE_FAULT",
        0x3 => "DEV_TAB_HARDWARE_ERROR",
        0x4 => "PAGE_TAB_HARDWARE_ERROR",
        0x5 => "ILLEGAL_COMMAND_ERROR",
        0x6 => "COMMAND_HARDWARE_ERROR",
        0x7 => "IOTLB_INV_TIMEOUT",
        0x8 => "INVALID_DEVICE_REQUEST",
        0x9 => "INVALID_PPR_REQUEST",
        0xa => "EVENT_COUNTER_ZERO",
        _ => "unknown event",
    }
}

/// A device id as bus:device.function.
pub struct Bdf(pub u16);

impl fmt::Display for Bdf {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:02x}:{:02x}.{}", self.0 >> 8, (self.0 >> 3) & 0x1f, self.0 & 7)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    struct Mem {
        tables: HashMap<u64, [u64; 512]>,
        next: u64,
        limit: usize,
    }

    impl Mem {
        fn new(limit: usize) -> (Self, u64) {
            let mut m = Mem { tables: HashMap::new(), next: 0x10_0000, limit };
            let root = m.alloc_table().unwrap();
            (m, root)
        }
    }

    impl TableMemory for Mem {
        fn alloc_table(&mut self) -> Option<u64> {
            if self.tables.len() >= self.limit {
                return None;
            }
            let at = self.next;
            self.next += 0x1000;
            self.tables.insert(at, [0; 512]);
            Some(at)
        }
        fn read(&self, table: u64, index: usize) -> u64 {
            self.tables[&table][index]
        }
        fn write(&mut self, table: u64, index: usize, value: u64) {
            self.tables.get_mut(&table).unwrap()[index] = value;
        }
    }

    #[test]
    fn registers() {
        // 2 MiB of device table: 512 pages, size field 511.
        assert_eq!(device_table_register(0x1234_5000, DEVICE_TABLE_BYTES), 0x1234_51ff);
        assert_eq!(ring_register(0x8000_0000), 0x0800_0000_8000_0000);
        assert_eq!(RING_BYTES, 4096);
    }

    #[test]
    fn device_entries() {
        let pt = Dte::Passthrough { domain: 0 }.encode();
        // V, TV, IR, IW; mode 0.
        assert_eq!(pt, [0x6000_0000_0000_0003, 0]);
        let tr = Dte::Translated { domain: 7, root: 0xabc_d000, levels: 4 }.encode();
        assert_eq!(tr[0], 0x6000_0000_0abc_d803);
        assert_eq!(tr[1], 7);
        assert_eq!(
            Dte::decode(tr),
            Some(Dte::Translated { domain: 7, root: 0xabc_d000, levels: 4 })
        );
        assert_eq!(Dte::decode(pt), Some(Dte::Passthrough { domain: 0 }));
        assert_eq!(Dte::decode([0; 2]), None);
    }

    #[test]
    fn interrupt_half_of_the_device_entry() {
        assert_eq!(Interrupts::Unmapped.encode(), 0);
        // A 64-entry table at 0x1234_5680 (128-byte aligned): IV (bit
        // 128), IntTabLen 6 (132:129), the root's bits 51:6 in place,
        // IntCtl 10b (189:188); IG and every pass bit clear.
        let q = Interrupts::Remapped { table: 0x1234_5680, entries_log2: 6 }.encode();
        assert_eq!(q, 0x2000_0000_1234_568d);
        assert_eq!(
            Interrupts::decode(q),
            Some(Interrupts::Remapped { table: 0x1234_5680, entries_log2: 6 })
        );
        assert_eq!(Interrupts::decode(0), Some(Interrupts::Unmapped));
        // IntCtl 01b (forwarded unmapped), NMIPass or IG: not gala's.
        assert_eq!(Interrupts::decode(0x1000_0000_0000_0001), None);
        assert_eq!(Interrupts::decode(q | 1 << 58), None);
        assert_eq!(Interrupts::decode(q | 1 << 5), None);
        // A table's address outside bits 51:6 is not written.
        let q = Interrupts::Remapped { table: 0xfff0_0000_0000_1000 | 0x3f, entries_log2: 0x16 }
            .encode();
        assert_eq!(q, 0x2000_0000_0000_100d);
    }

    #[test]
    fn interrupt_remapping_entries() {
        // Vector 0x51 to APIC id 2: RemapEn, destination in 15:8, the
        // vector in 23:16; fixed, physical, no EOI, not guest mode.
        let e = Irte { vector: 0x51, destination: 2 };
        assert_eq!(e.encode(), 0x0051_0201);
        assert_eq!(Irte::decode(0x0051_0201), Some(e));
        assert_eq!(Irte::decode(Irte::BLOCKED), None);
        // Arbitrated (IntType 001b), logical (DM), SupIOPF: not gala's.
        assert_eq!(Irte::decode(0x0051_0205), None);
        assert_eq!(Irte::decode(0x0051_0241), None);
        assert_eq!(Irte::decode(0x0051_0203), None);
        assert_eq!(IRT_ENTRIES * IRTE_BYTES, 256);
    }

    #[test]
    fn remapped_messages_carry_the_index() {
        // The address names no CPU; the data is the index (bits 10:0),
        // its bits 10:8 (the delivery mode) fixed.
        assert_eq!(remapped_message(0), Some((0xfee0_0000, 0)));
        assert_eq!(remapped_message(63), Some((0xfee0_0000, 63)));
        assert_eq!(remapped_message(64), None);
        assert_eq!(irte_index(remapped_message(5).unwrap().1), 5);
        // A message written as if there were no IOMMU (data: the vector)
        // reaches the IRTE its vector names, past a 64-entry table for
        // every vector gala lends (0x50-0xdf).
        assert_eq!(irte_index(0x51), 0x51);
        assert_eq!(irte_index(0xc051), 0x51);
    }

    #[test]
    fn page_entries() {
        assert_eq!(pde(0x5000, 4), 0x6000_0000_0000_5601);
        assert_eq!(pde(0x5000, 2), 0x6000_0000_0000_5201);
        assert_eq!(pte(0x7000, true), 0x6000_0000_0000_7001);
        assert_eq!(pte(0x7000, false), 0x2000_0000_0000_7001);
        assert_eq!(index(0x0000_7fff_ffff_f000, 4), 0xff);
        assert_eq!(index(0x20_1000, 2), 1);
        assert_eq!(index(0x20_1000, 1), 1);
    }

    #[test]
    fn map_walk_unmap() {
        let (mut m, root) = Mem::new(16);
        map_page(&mut m, root, 0x1234_5000, 0x1234_5000, true).unwrap();
        // Root, then a table each for levels 3, 2 and 1.
        assert_eq!(m.tables.len(), 4);
        map_page(&mut m, root, 0x1234_6000, 0x9999_9000, false).unwrap();
        assert_eq!(m.tables.len(), 4);
        assert_eq!(lookup(&m, root, 0x1234_5000), Some((0x1234_5000, true)));
        assert_eq!(lookup(&m, root, 0x1234_6000), Some((0x9999_9000, false)));
        assert_eq!(lookup(&m, root, 0x1234_7000), None);
        assert_eq!(lookup(&m, root, 0x8000_0000), None);
        assert_eq!(
            map_page(&mut m, root, 0x1234_5000, 0x1, true),
            Err(MapError::Mapped(0x1234_5000))
        );
        assert_eq!(map_page(&mut m, root, 1 << 48, 0, true), Err(MapError::OutOfRange));
        assert_eq!(unmap_page(&mut m, root, 0x1234_5000), Some(0x1234_5000));
        assert_eq!(unmap_page(&mut m, root, 0x1234_5000), None);
        assert_eq!(lookup(&m, root, 0x1234_5000), None);
        // Out of tables: the walk fails cleanly.
        let (mut small, root) = Mem::new(2);
        assert_eq!(map_page(&mut small, root, 0, 0, true), Err(MapError::NoMemory));
    }

    #[test]
    fn commands() {
        assert_eq!(
            Command::CompletionWait { store: 0x1234_5678, data: 0xfeed }.encode(),
            [0x1000_0000_1234_5679, 0xfeed]
        );
        assert_eq!(
            Command::InvalidateDeviceEntry { device: 0x0108 }.encode(),
            [0x2000_0000_0000_0108, 0]
        );
        assert_eq!(
            Command::InvalidateDomainPages { domain: 3 }.encode(),
            [0x3000_0003_0000_0000, 0x7fff_ffff_ffff_f003]
        );
        assert_eq!(Command::InvalidateAll.encode(), [0x8000_0000_0000_0000, 0]);
        assert_eq!(
            Command::InvalidateInterruptTable { device: 0x0108 }.encode(),
            [0x5000_0000_0000_0108, 0]
        );
    }

    #[test]
    fn events() {
        // An IO_PAGE_FAULT of 01:00.0 in domain 2, a write to a page not
        // present, at 0x1234_5000.
        let words = [0x2020_0002_0000_0100, 0x1234_5000];
        let e = Event::decode(words);
        assert_eq!(
            e,
            Event::PageFault {
                device: 0x100,
                domain: 2,
                address: 0x1234_5000,
                flags: FaultFlags(0x20)
            }
        );
        assert_eq!(FaultFlags(0x20).to_string(), "0x20 (write, page not present)");
        assert_eq!(FaultFlags(0x50).to_string(), "0x50 (read, page present, permission)");
        assert_eq!(Bdf(0x0108).to_string(), "01:01.0");
        assert_eq!(
            Event::decode([0x5000_0000_0000_0000, 0x40]),
            Event::IllegalCommand { address: 0x40 }
        );
        assert_eq!(event_name(0x2), "IO_PAGE_FAULT");
        // An interrupt 01:00.0's table refused (Table 46: I set, PR clear
        // for an entry with RemapEn clear), in domain 2, its message's
        // address in the address field.
        let words = [0x2008_0002_0000_0100, 0xfee0_0000];
        let Event::PageFault { device, domain, address, flags } = Event::decode(words) else {
            panic!("not a page fault: {:?}", Event::decode(words));
        };
        assert_eq!((device, domain, address), (0x100, 2, 0xfee0_0000));
        assert!(flags.interrupt() && !flags.present() && !flags.write());
        assert_eq!(flags.to_string(), "0x8 (read, page not present, interrupt)");
        assert!(interrupt_fault(flags, address));
        assert!(interrupt_fault(flags, 0xfd_f800_0510));
        // QEMU's DMA write fault: bit 3 set, the address zero.
        let Event::PageFault { flags, address, .. } = Event::decode([0x200a_0000_0000_0000, 0])
        else {
            panic!("not a page fault");
        };
        assert!(flags.interrupt() && !interrupt_fault(flags, address));
    }

    #[test]
    fn features() {
        let f = Features(1 << 6 | 1 << 1 | 1 << 10);
        assert!(f.invalidate_all() && f.ppr() && !f.prefetch());
        assert_eq!(f.host_levels(), 5);
        assert_eq!(f.to_string(), "EFR 0x442: PPR IA; host page tables up to 5 levels");
    }
}
