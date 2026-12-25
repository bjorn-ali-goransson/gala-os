//! The firmware's processor list: the ACPI MADT's processor entries
//! (ACPI specification, "Multiple APIC Description Table": x86-64's local
//! APIC and x2APIC entries, aarch64's GIC CPU interface (GICC) entries,
//! whichever the table has), so the kernel
//! knows how many CPUs the machine has even when the bootloader started
//! fewer (ARCHITECTURE "Processors": an AP that does not answer Limine in
//! time is left out of its MP response).
//!
//! It also finds the clock references the TSC is calibrated against (ARCHITECTURE
//! "Interrupts and time"): the HPET table's base address and the FADT's
//! ACPI PM timer port.
//!
//! And aarch64's devices: the GIC's addresses (the MADT's GICD and GICR
//! entries) and the console UART's (SPCR).
//!
//! And PCI's configuration space: the MCFG's ECAM window ("PCI Firmware
//! Specification", MCFG), how aarch64 reaches it.
//!
//! And x86-64's interrupt routing: the MADT's I/O APIC entries and its
//! interrupt source overrides (how an ISA interrupt reaches a global
//! system interrupt, and with which polarity and trigger), for
//! `arch::ioapic`.
//!
//! Parsing works on byte slices (host-tested); `read_madt` maps the tables
//! through the HHDM, where Limine (base revision >= 4) guarantees them.

/// At most this many processors are listed (as `arch::smp::MAX_CPUS`).
pub const MAX_FIRMWARE_CPUS: usize = 64;

/// The hardware ids of the processors the MADT lists as enabled (as
/// `boot::MpInfo::hw_id`: x86-64's local APIC ids, aarch64's MPIDR
/// affinity).
#[derive(Clone, Copy, Debug)]
pub struct FirmwareCpus {
    ids: [u64; MAX_FIRMWARE_CPUS],
    count: usize,
}

impl FirmwareCpus {
    pub const fn empty() -> Self {
        Self { ids: [0; MAX_FIRMWARE_CPUS], count: 0 }
    }

    pub fn len(&self) -> usize {
        self.count
    }

    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    pub fn ids(&self) -> &[u64] {
        &self.ids[..self.count]
    }

    fn push(&mut self, id: u64) {
        if self.count < MAX_FIRMWARE_CPUS && !self.ids().contains(&id) {
            self.ids[self.count] = id;
            self.count += 1;
        }
    }
}

/// Why the MADT could not be read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AcpiError {
    NoRsdp,
    BadRsdp,
    BadTable(&'static str),
    NoMadt,
}

const SDT_HEADER_LEN: usize = 36;
const MADT_ENTRIES: usize = SDT_HEADER_LEN + 8;
/// MADT local APIC flags: bit 0 enabled (bit 1, online capable, is a CPU
/// that may be hot-added later: not one that runs now).
const LAPIC_ENABLED: u32 = 1;
/// MADT GICC flags: bit 0 enabled.
const GICC_ENABLED: u32 = 1;
/// MPIDR_EL1's affinity fields (Aff3 at 32, Aff2-Aff0 at 16, 8, 0).
const MPIDR_AFFINITY: u64 = 0xff_00ff_ffff;

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

fn u64_at(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(at..at + 8)?.try_into().ok()?))
}

fn checksum_ok(b: &[u8]) -> bool {
    b.iter().fold(0u8, |a, &x| a.wrapping_add(x)) == 0
}

/// The RSDP's root table: (physical address, is XSDT).
pub fn parse_rsdp(rsdp: &[u8]) -> Result<(u64, bool), AcpiError> {
    if rsdp.get(..8) != Some(b"RSD PTR ") || !rsdp.get(..20).is_some_and(checksum_ok) {
        return Err(AcpiError::BadRsdp);
    }
    let revision = rsdp[15];
    if revision >= 2
        && let Some(xsdt) = u64_at(rsdp, 24).filter(|&a| a != 0)
    {
        return Ok((xsdt, true));
    }
    let rsdt = u32_at(rsdp, 16).ok_or(AcpiError::BadRsdp)?;
    Ok((u64::from(rsdt), false))
}

/// A table's length from its header (`None` if shorter than a header).
pub fn table_len(header: &[u8]) -> Option<usize> {
    let len = u32_at(header, 4)? as usize;
    (len >= SDT_HEADER_LEN).then_some(len)
}

/// The physical addresses of the tables a root table (RSDT or XSDT) lists.
pub fn root_entries(root: &[u8], xsdt: bool) -> Result<impl Iterator<Item = u64> + '_, AcpiError> {
    let want: &[u8; 4] = if xsdt { b"XSDT" } else { b"RSDT" };
    if root.get(..4) != Some(want) || !checksum_ok(root) {
        return Err(AcpiError::BadTable(if xsdt { "XSDT" } else { "RSDT" }));
    }
    let width = if xsdt { 8 } else { 4 };
    let body = root.get(SDT_HEADER_LEN..).unwrap_or(&[]);
    Ok(body.chunks_exact(width).map(move |c| {
        if xsdt { u64_at(c, 0).unwrap_or(0) } else { u64::from(u32_at(c, 0).unwrap_or(0)) }
    }))
}

/// A MADT's entries after its header: (type, the entry's bytes), up to
/// the first truncated or zero-length one.
fn madt_entries(madt: &[u8]) -> impl Iterator<Item = (u8, &[u8])> {
    let mut at = MADT_ENTRIES;
    core::iter::from_fn(move || {
        let (&kind, &len) = (madt.get(at)?, madt.get(at + 1)?);
        let len = usize::from(len);
        if len < 2 {
            return None;
        }
        let entry = madt.get(at..at + len)?;
        at += len;
        Some((kind, entry))
    })
}

fn madt_ok(madt: &[u8]) -> bool {
    madt.get(..4) == Some(b"APIC") && checksum_ok(madt)
}

/// The enabled processors of a MADT (types 0, local APIC, 9, local
/// x2APIC, and 0x0b, GIC CPU interface).
pub fn parse_madt(madt: &[u8]) -> Result<FirmwareCpus, AcpiError> {
    if !madt_ok(madt) {
        return Err(AcpiError::BadTable("MADT"));
    }
    let mut cpus = FirmwareCpus::empty();
    for (kind, entry) in madt_entries(madt) {
        let len = entry.len();
        match kind {
            // Processor UID (1), APIC id (1), flags (4).
            0 if len >= 8 => {
                if u32_at(entry, 4).is_some_and(|f| f & LAPIC_ENABLED != 0) {
                    cpus.push(u64::from(entry[3]));
                }
            }
            // Reserved (2), x2APIC id (4), flags (4), UID (4).
            9 if len >= 16 => {
                if let (Some(id), Some(flags)) = (u32_at(entry, 4), u32_at(entry, 8))
                    && flags & LAPIC_ENABLED != 0
                {
                    cpus.push(u64::from(id));
                }
            }
            // Reserved (2), CPU interface number (4), UID (4), flags (4:
            // bit 0 enabled), ..., MPIDR (8) at 68: its affinity fields.
            0x0b if len >= 76 => {
                if let (Some(flags), Some(mpidr)) = (u32_at(entry, 12), u64_at(entry, 68))
                    && flags & GICC_ENABLED != 0
                {
                    cpus.push(mpidr & MPIDR_AFFINITY);
                }
            }
            _ => {}
        }
    }
    Ok(cpus)
}

/// Where a GICv3 is, from the MADT (aarch64).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GicAddresses {
    /// The distributor's physical base (a GICD entry).
    pub distributor: Option<u64>,
    /// The redistributors' discovery range: base and length (a GICR
    /// entry).
    pub redistributors: Option<(u64, u32)>,
}

/// The MADT's first GIC distributor entry (type 0x0c: reserved (2), GIC
/// id (4), the base (8) at 8) and first redistributor range (type 0x0e:
/// reserved (2), the base (8) at 4, the length (4) at 12); None for a bad
/// table.
pub fn parse_madt_gic(madt: &[u8]) -> Option<GicAddresses> {
    if !madt_ok(madt) {
        return None;
    }
    let mut gic = GicAddresses::default();
    for (kind, entry) in madt_entries(madt) {
        match kind {
            0x0c if entry.len() >= 24 && gic.distributor.is_none() => {
                gic.distributor = u64_at(entry, 8).filter(|&a| a != 0);
            }
            0x0e if entry.len() >= 16 && gic.redistributors.is_none() => {
                gic.redistributors = u64_at(entry, 4)
                    .zip(u32_at(entry, 12))
                    .filter(|&(base, len)| base != 0 && len != 0);
            }
            _ => {}
        }
    }
    Some(gic)
}

/// At most this many I/O APICs and interrupt source overrides are kept.
pub const MAX_IOAPICS: usize = 4;
pub const MAX_OVERRIDES: usize = 16;

/// One I/O APIC (MADT type 1: its id (1) at 2, reserved (1), its
/// registers' physical address (4) at 4, the first global system
/// interrupt it carries (4) at 8).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IoApicEntry {
    pub id: u8,
    pub address: u32,
    pub gsi_base: u32,
}

/// An interrupt source override (MADT type 2: bus (1) at 2, always 0
/// for ISA; source (1) at 3, the ISA interrupt; the global system
/// interrupt (4) at 4; flags (2) at 8, MPS INTI flags: polarity in bits
/// 0-1, trigger mode in bits 2-3).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SourceOverride {
    pub source: u8,
    pub gsi: u32,
    pub flags: u16,
}

/// Where an ISA interrupt goes: its global system interrupt, and how it
/// signals (ISA's own: active high, edge, unless an override says
/// otherwise).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IsaRoute {
    pub gsi: u32,
    pub active_low: bool,
    pub level: bool,
    /// An override of the MADT's said so.
    pub overridden: bool,
}

/// The MADT's I/O APICs and ISA interrupt source overrides.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IoApics {
    pub apics: [IoApicEntry; MAX_IOAPICS],
    pub count: usize,
    pub overrides: [SourceOverride; MAX_OVERRIDES],
    pub override_count: usize,
    /// Entries beyond the arrays (not kept; logged).
    pub dropped: usize,
}

impl IoApics {
    pub fn apics(&self) -> &[IoApicEntry] {
        &self.apics[..self.count]
    }

    pub fn overrides(&self) -> &[SourceOverride] {
        &self.overrides[..self.override_count]
    }

    /// ISA interrupt `irq`'s route (ACPI "Interrupt Source Override
    /// Structure": without one, an ISA interrupt is identity-mapped to
    /// the global system interrupt of the same number, active high and
    /// edge-triggered). MPS INTI polarity 01 is active high, 11 active
    /// low, 00 the bus's (ISA: high); trigger 01 edge, 11 level, 00 the
    /// bus's (ISA: edge).
    pub fn isa(&self, irq: u8) -> IsaRoute {
        match self.overrides().iter().find(|o| o.source == irq) {
            Some(o) => IsaRoute {
                gsi: o.gsi,
                active_low: o.flags & 3 == 3,
                level: (o.flags >> 2) & 3 == 3,
                overridden: true,
            },
            None => {
                IsaRoute { gsi: u32::from(irq), active_low: false, level: false, overridden: false }
            }
        }
    }

    /// The I/O APIC carrying global system interrupt `gsi` and the pin
    /// on it, given how many pins each has (`pins(index)`).
    pub fn pin_of(&self, gsi: u32, pins: impl Fn(usize) -> u32) -> Option<(usize, u32)> {
        self.apics().iter().enumerate().find_map(|(i, a)| {
            let pin = gsi.checked_sub(a.gsi_base)?;
            (pin < pins(i)).then_some((i, pin))
        })
    }
}

/// The MADT's I/O APICs (type 1) and ISA interrupt source overrides
/// (type 2 with bus 0); None for a bad table.
pub fn parse_madt_ioapics(madt: &[u8]) -> Option<IoApics> {
    if !madt_ok(madt) {
        return None;
    }
    let mut out = IoApics::default();
    for (kind, entry) in madt_entries(madt) {
        match kind {
            1 if entry.len() >= 12 => {
                let (Some(address), Some(gsi_base)) = (u32_at(entry, 4), u32_at(entry, 8)) else {
                    continue;
                };
                match out.apics.get_mut(out.count) {
                    Some(slot) => {
                        *slot = IoApicEntry { id: entry[2], address, gsi_base };
                        out.count += 1;
                    }
                    None => out.dropped += 1,
                }
            }
            2 if entry.len() >= 10 && entry[2] == 0 => {
                let Some(gsi) = u32_at(entry, 4) else { continue };
                let flags = u16::from_le_bytes([entry[8], entry[9]]);
                match out.overrides.get_mut(out.override_count) {
                    Some(slot) => {
                        *slot = SourceOverride { source: entry[3], gsi, flags };
                        out.override_count += 1;
                    }
                    None => out.dropped += 1,
                }
            }
            _ => {}
        }
    }
    Some(out)
}

/// The MADT's I/O APICs and overrides, from the RSDP at virtual `rsdp`
/// (HHDM).
pub fn read_ioapics(hhdm_offset: u64, rsdp_virt: u64) -> Result<IoApics, AcpiError> {
    let madt = read_table(hhdm_offset, rsdp_virt, b"APIC")?.ok_or(AcpiError::NoMadt)?;
    parse_madt_ioapics(madt).ok_or(AcpiError::BadTable("MADT"))
}

/// The serial console the firmware names (SPCR, "Serial Port Console
/// Redirection Table").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConsoleUart {
    /// The interface type (byte 36): 0x03 an Arm PL011, 0x0d and 0x0e
    /// Arm's SBSA generic UART (PL011-compatible registers).
    pub interface: u8,
    /// The registers' physical base (the GAS at 40: memory space only).
    pub base: u64,
    /// Its interrupt on the GIC (the Global System Interrupt at 54, when
    /// the interrupt type at 52 has bit 3, "ARMH GIC interrupt").
    pub gsiv: Option<u32>,
}

/// The SPCR's console UART, if its registers are in memory space.
pub fn parse_spcr(t: &[u8]) -> Option<ConsoleUart> {
    if t.get(..4) != Some(b"SPCR") || !checksum_ok(t) || *t.get(40)? != 0 {
        return None;
    }
    let base = u64_at(t, 44).filter(|&a| a != 0)?;
    // Interrupt type (52), bit 3: the ARM GIC's; its GSIV (54).
    let gic = t.get(52).is_some_and(|ty| ty & (1 << 3) != 0);
    let gsiv = if gic { u32_at(t, 54) } else { None };
    Some(ConsoleUart { interface: *t.get(36)?, base, gsiv })
}

/// The ACPI PM timer (FADT PM_TMR_BLK / X_PM_TMR_BLK): an I/O port
/// counting at 3.579545 MHz, 24 bits wide (32 with TMR_VAL_EXT).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PmTimer {
    pub port: u16,
    pub bits32: bool,
}

/// The firmware's wall-clock references for calibration.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ClockTables {
    /// The HPET's physical MMIO base (HPET table, memory space).
    pub hpet: Option<u64>,
    pub pm_timer: Option<PmTimer>,
}

/// The HPET table's base address (a Generic Address Structure at offset
/// 40: space id 0 = memory, the address at 44).
pub fn parse_hpet(t: &[u8]) -> Option<u64> {
    if t.get(..4) != Some(b"HPET") || !checksum_ok(t) || *t.get(40)? != 0 {
        return None;
    }
    u64_at(t, 44).filter(|&a| a != 0)
}

/// The FADT's PM timer: X_PM_TMR_BLK (GAS at 208, space id 1 = I/O) when
/// the table is long enough and it is set, else PM_TMR_BLK (76) with
/// PM_TMR_LEN (91) 4; TMR_VAL_EXT is flag bit 8 (flags at 112).
pub fn parse_fadt(t: &[u8]) -> Option<PmTimer> {
    const TMR_VAL_EXT: u32 = 1 << 8;
    if t.get(..4) != Some(b"FACP") || !checksum_ok(t) {
        return None;
    }
    let bits32 = u32_at(t, 112).is_some_and(|f| f & TMR_VAL_EXT != 0);
    let extended = (t.get(208) == Some(&1)).then(|| u64_at(t, 212)).flatten().filter(|&a| a != 0);
    let legacy = (t.get(91) == Some(&4)).then(|| u32_at(t, 76)).flatten().map(u64::from);
    let port = extended.or(legacy).filter(|&p| p != 0)?;
    Some(PmTimer { port: u16::try_from(port).ok()?, bits32 })
}

/// A PCI segment's ECAM window: function `bus:device.function`'s 4 KiB of
/// configuration space at `base + ((bus - start_bus) << 20 | device << 15
/// | function << 12)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ecam {
    /// Physical address of `start_bus`'s configuration space.
    pub base: u64,
    pub segment: u16,
    pub start_bus: u8,
    pub end_bus: u8,
}

/// The MCFG's window for segment 0 (the only one `arch::pci` enumerates):
/// its 16-byte allocations start at 44 (after 8 reserved bytes), each the
/// base (u64), the segment (u16), the start and end bus, 4 reserved.
pub fn parse_mcfg(t: &[u8]) -> Option<Ecam> {
    if t.get(..4) != Some(b"MCFG") || !checksum_ok(t) {
        return None;
    }
    t.get(SDT_HEADER_LEN + 8..)?.chunks_exact(16).find_map(|e| {
        let ecam = Ecam {
            base: u64_at(e, 0)?,
            segment: u16::from_le_bytes([e[8], e[9]]),
            start_bus: e[10],
            end_bus: e[11],
        };
        (ecam.segment == 0 && ecam.base != 0 && ecam.start_bus <= ecam.end_bus).then_some(ecam)
    })
}

/// Reads `len` bytes at physical `phys` (HHDM-mapped).
///
/// # Safety
/// The range must be mapped in the HHDM and stay unchanged while used.
unsafe fn phys(hhdm_offset: u64, phys: u64, len: usize) -> &'static [u8] {
    // SAFETY: forwarded to the caller.
    unsafe { super::phys_bytes(hhdm_offset, phys, len as u64) }
}

/// The MADT's processors, from the RSDP at virtual `rsdp` (HHDM).
pub fn read_madt(hhdm_offset: u64, rsdp_virt: u64) -> Result<FirmwareCpus, AcpiError> {
    parse_madt(read_table(hhdm_offset, rsdp_virt, b"APIC")?.ok_or(AcpiError::NoMadt)?)
}

/// The HPET and PM timer, from the RSDP at virtual `rsdp` (HHDM); none
/// when the tables cannot be read.
pub fn read_clock_tables(hhdm_offset: u64, rsdp_virt: u64) -> ClockTables {
    let table = |sig| read_table(hhdm_offset, rsdp_virt, sig).ok().flatten();
    ClockTables {
        hpet: table(b"HPET").and_then(parse_hpet),
        pm_timer: table(b"FACP").and_then(parse_fadt),
    }
}

/// How PSCI is called (aarch64), from the FADT.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Psci {
    /// HVC, else SMC.
    pub hvc: bool,
}

/// The FADT's ARM_BOOT_ARCH flags (u16 at 129, ACPI 5.1 and later):
/// PSCI_COMPLIANT (bit 0), PSCI_USE_HVC (bit 1). None when the firmware
/// does not offer PSCI.
pub fn parse_fadt_psci(t: &[u8]) -> Option<Psci> {
    const PSCI_COMPLIANT: u16 = 1;
    const PSCI_USE_HVC: u16 = 2;
    if t.get(..4) != Some(b"FACP") || !checksum_ok(t) {
        return None;
    }
    let flags = u16::from_le_bytes([*t.get(129)?, *t.get(130)?]);
    (flags & PSCI_COMPLIANT != 0).then_some(Psci { hvc: flags & PSCI_USE_HVC != 0 })
}

/// PSCI's conduit, from the RSDP at virtual `rsdp` (HHDM).
pub fn read_psci(hhdm_offset: u64, rsdp_virt: u64) -> Option<Psci> {
    read_table(hhdm_offset, rsdp_virt, b"FACP").ok().flatten().and_then(parse_fadt_psci)
}

/// The MADT's GIC addresses, from the RSDP at virtual `rsdp` (HHDM).
pub fn read_gic(hhdm_offset: u64, rsdp_virt: u64) -> Option<GicAddresses> {
    read_table(hhdm_offset, rsdp_virt, b"APIC").ok().flatten().and_then(parse_madt_gic)
}

/// The SPCR's console UART, from the RSDP at virtual `rsdp` (HHDM).
pub fn read_spcr(hhdm_offset: u64, rsdp_virt: u64) -> Option<ConsoleUart> {
    read_table(hhdm_offset, rsdp_virt, b"SPCR").ok().flatten().and_then(parse_spcr)
}

/// The MCFG's segment-0 ECAM window, from the RSDP at virtual `rsdp`
/// (HHDM); none without the table (or without a readable one).
pub fn read_mcfg(hhdm_offset: u64, rsdp_virt: u64) -> Option<Ecam> {
    read_table(hhdm_offset, rsdp_virt, b"MCFG").ok().flatten().and_then(parse_mcfg)
}

/// An AMD-Vi IOMMU as an IVRS hardware definition block (IVHD) describes
/// it (AMD I/O Virtualization Technology specification, "IVRS"): the
/// block's type (0x10, 0x11 or 0x40: the same IOMMU may be described once
/// per type), its flags, the IOMMU's own PCI function (bus << 8 | device
/// << 3 | function), the offset of its capability block in that
/// function's configuration space, its registers' base, its segment, its
/// info word (MSI number, unit id) and how many device entries follow.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AmdIommu {
    pub block_type: u8,
    pub flags: u8,
    pub device_id: u16,
    pub capability_offset: u16,
    pub base: u64,
    pub segment: u16,
    pub info: u16,
    pub device_entries: u16,
}

/// The IVRS blocks kept (`Ivrs::iommus`).
pub const MAX_IVHD: usize = 4;

/// What the IVRS table says: its IVinfo word (bits 15:8 the physical,
/// 22:16 the virtual address size the IOMMUs translate), the hardware
/// definition blocks (the first `MAX_IVHD`; `ivhd_blocks` counts all)
/// and how many memory definition blocks (IVMD: ranges a device must
/// reach unremapped) follow.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Ivrs {
    pub info: u32,
    pub iommus: [Option<AmdIommu>; MAX_IVHD],
    pub ivhd_blocks: u16,
    pub ivmd_blocks: u16,
}

impl Ivrs {
    /// The physical address bits the IOMMUs translate.
    pub fn physical_bits(&self) -> u8 {
        (self.info >> 8) as u8 & 0x7f
    }

    /// The virtual (I/O) address bits.
    pub fn virtual_bits(&self) -> u8 {
        (self.info >> 16) as u8 & 0x7f
    }
}

/// The length of the IVHD device entry at the start of `e`: types below
/// 0x40 are 4 bytes, 0x40-0x7f 8 bytes, the ACPI device entry (0xf0) 22
/// bytes and its UID (whose length is its byte 21), others (0x80 and up)
/// carry no length the specification fixes: None ends the walk.
fn ivhd_entry_len(e: &[u8]) -> Option<usize> {
    match *e.first()? {
        0..=0x3f => Some(4),
        0x40..=0x7f => Some(8),
        0xf0 => Some(22 + usize::from(*e.get(21)?)),
        _ => None,
    }
}

/// The IVRS table: after the header, IVinfo (u32) and 8 reserved bytes,
/// blocks of type (u8), flags (u8) and length (u16): IVHD types 0x10
/// (device entries from 24), 0x11 and 0x40 (from 40); IVMD types 0x20 to
/// 0x22.
pub fn parse_ivrs(t: &[u8]) -> Option<Ivrs> {
    if t.get(..4) != Some(b"IVRS") || !checksum_ok(t) {
        return None;
    }
    let mut ivrs = Ivrs { info: u32_at(t, SDT_HEADER_LEN)?, ..Ivrs::default() };
    let mut at = SDT_HEADER_LEN + 12;
    while let Some(head) = t.get(at..at + 4) {
        let len = usize::from(u16::from_le_bytes([head[2], head[3]]));
        let block = t.get(at..at + len).filter(|_| len >= 4)?;
        match head[0] {
            kind @ (0x10 | 0x11 | 0x40) => {
                let entries_at = if kind == 0x10 { 24 } else { 40 };
                let mut iommu = AmdIommu {
                    block_type: kind,
                    flags: head[1],
                    device_id: u16::from_le_bytes([*block.get(4)?, *block.get(5)?]),
                    capability_offset: u16::from_le_bytes([*block.get(6)?, *block.get(7)?]),
                    base: u64_at(block, 8)?,
                    segment: u16::from_le_bytes([*block.get(16)?, *block.get(17)?]),
                    info: u16::from_le_bytes([*block.get(18)?, *block.get(19)?]),
                    device_entries: 0,
                };
                let mut e = entries_at;
                while let Some(n) = block.get(e..).and_then(ivhd_entry_len) {
                    iommu.device_entries += 1;
                    e += n;
                }
                if let Some(slot) = ivrs.iommus.get_mut(usize::from(ivrs.ivhd_blocks)) {
                    *slot = Some(iommu);
                }
                ivrs.ivhd_blocks += 1;
            }
            0x20..=0x22 => ivrs.ivmd_blocks += 1,
            _ => {}
        }
        at += len;
    }
    Some(ivrs)
}

/// The IVRS (AMD-Vi), from the RSDP at virtual `rsdp` (HHDM); none
/// without the table: no AMD IOMMU the firmware tells of.
pub fn read_ivrs(hhdm_offset: u64, rsdp_virt: u64) -> Option<Ivrs> {
    read_table(hhdm_offset, rsdp_virt, b"IVRS").ok().flatten().and_then(parse_ivrs)
}

/// The header (its first SDT_HEADER_LEN bytes) of every table the root
/// table lists, in its order, handed to `f`; then the root table's own
/// signature (RSDT or XSDT) is returned. For the hardware report.
pub fn read_headers(
    hhdm_offset: u64,
    rsdp_virt: u64,
    mut f: impl FnMut(&[u8]),
) -> Result<&'static [u8], AcpiError> {
    if rsdp_virt == 0 {
        return Err(AcpiError::NoRsdp);
    }
    let rsdp_phys = rsdp_virt.wrapping_sub(hhdm_offset);
    // SAFETY (all `phys` calls): as in `read_table`; only headers are read
    // past the root table.
    let rsdp = unsafe { phys(hhdm_offset, rsdp_phys, 36) };
    let (root_phys, xsdt) = parse_rsdp(rsdp)?;
    let header = unsafe { phys(hhdm_offset, root_phys, SDT_HEADER_LEN) };
    let len = table_len(header).ok_or(AcpiError::BadTable("root"))?;
    let root = unsafe { phys(hhdm_offset, root_phys, len) };
    for table in root_entries(root, xsdt)? {
        if table == 0 {
            continue;
        }
        f(unsafe { phys(hhdm_offset, table, SDT_HEADER_LEN) });
    }
    Ok(&header[..4])
}

/// The first table with signature `sig` the root table lists.
fn read_table(
    hhdm_offset: u64,
    rsdp_virt: u64,
    sig: &[u8; 4],
) -> Result<Option<&'static [u8]>, AcpiError> {
    if rsdp_virt == 0 {
        return Err(AcpiError::NoRsdp);
    }
    let rsdp_phys = rsdp_virt.wrapping_sub(hhdm_offset);
    // SAFETY (all `phys` calls): Limine (base revision >= 4) maps the RSDP,
    // the root table and every table it lists in the HHDM, in memory it
    // reports as ACPI or reserved-mapped, which nothing writes. Each table
    // is read with its header's length after the header itself.
    let rsdp = unsafe { phys(hhdm_offset, rsdp_phys, 36) };
    let (root_phys, xsdt) = parse_rsdp(rsdp)?;
    let header = unsafe { phys(hhdm_offset, root_phys, SDT_HEADER_LEN) };
    let len = table_len(header).ok_or(AcpiError::BadTable("root"))?;
    let root = unsafe { phys(hhdm_offset, root_phys, len) };
    for table in root_entries(root, xsdt)? {
        let header = unsafe { phys(hhdm_offset, table, SDT_HEADER_LEN) };
        if header.get(..4) != Some(sig) {
            continue;
        }
        let len = table_len(header).ok_or(AcpiError::BadTable("table length"))?;
        return Ok(Some(unsafe { phys(hhdm_offset, table, len) }));
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fix_checksum(b: &mut [u8], at: usize, range: core::ops::Range<usize>) {
        b[at] = 0;
        let sum = b[range].iter().fold(0u8, |a, &x| a.wrapping_add(x));
        b[at] = 0u8.wrapping_sub(sum);
    }

    fn table(sig: &[u8; 4], body: &[u8]) -> Vec<u8> {
        let mut t = vec![0u8; SDT_HEADER_LEN];
        t[..4].copy_from_slice(sig);
        t.extend_from_slice(body);
        let len = t.len() as u32;
        t[4..8].copy_from_slice(&len.to_le_bytes());
        let n = t.len();
        fix_checksum(&mut t, 9, 0..n);
        t
    }

    #[test]
    fn madt_lists_enabled_processors() {
        let mut body = vec![0u8; 8]; // local APIC address, flags
        body.extend_from_slice(&[0, 8, 0, 0, 1, 0, 0, 0]); // UID 0, id 0, enabled
        body.extend_from_slice(&[0, 8, 1, 1, 1, 0, 0, 0]); // id 1, enabled
        body.extend_from_slice(&[0, 8, 2, 2, 2, 0, 0, 0]); // id 2, online capable only
        body.extend_from_slice(&[1, 12, 0, 0, 0, 0, 0xc0, 0xfe, 0, 0, 0, 0]); // I/O APIC
        let mut x2 = vec![9, 16, 0, 0];
        x2.extend_from_slice(&300u32.to_le_bytes());
        x2.extend_from_slice(&1u32.to_le_bytes());
        x2.extend_from_slice(&3u32.to_le_bytes());
        body.extend_from_slice(&x2);
        body.extend_from_slice(&[0, 8, 3, 1, 1, 0, 0, 0]); // id 1 again: once
        let madt = table(b"APIC", &body);
        let cpus = parse_madt(&madt).unwrap();
        assert_eq!(cpus.ids(), &[0, 1, 300]);
        let mut bad = madt.clone();
        bad[40] ^= 1;
        assert_eq!(parse_madt(&bad).unwrap_err(), AcpiError::BadTable("MADT"));
    }

    #[test]
    fn madt_names_io_apics_and_isa_overrides() {
        let mut body = vec![0u8; 8];
        // I/O APIC id 0 at 0xfec00000, GSIs from 0.
        body.extend_from_slice(&[1, 12, 0, 0, 0, 0, 0xc0, 0xfe, 0, 0, 0, 0]);
        // IRQ 0 -> GSI 2, bus defaults.
        body.extend_from_slice(&[2, 10, 0, 0, 2, 0, 0, 0, 0, 0]);
        // IRQ 9 -> GSI 9, active high (01), level (11).
        body.extend_from_slice(&[2, 10, 0, 9, 9, 0, 0, 0, 0x0d, 0]);
        // IRQ 11 -> GSI 20, active low (11), edge (01).
        body.extend_from_slice(&[2, 10, 0, 11, 20, 0, 0, 0, 0x07, 0]);
        // An override of another bus: not ISA's.
        body.extend_from_slice(&[2, 10, 1, 3, 30, 0, 0, 0, 0x0f, 0]);
        // A second I/O APIC, id 1, GSIs from 24.
        body.extend_from_slice(&[1, 12, 1, 0, 0, 0x10, 0xc0, 0xfe, 24, 0, 0, 0]);
        let madt = table(b"APIC", &body);
        let io = parse_madt_ioapics(&madt).unwrap();
        assert_eq!(io.apics().len(), 2);
        assert_eq!(io.apics()[0], IoApicEntry { id: 0, address: 0xfec0_0000, gsi_base: 0 });
        assert_eq!(io.apics()[1], IoApicEntry { id: 1, address: 0xfec0_1000, gsi_base: 24 });
        assert_eq!(io.overrides().len(), 3);
        let identity = IsaRoute { gsi: 3, active_low: false, level: false, overridden: false };
        assert_eq!(io.isa(3), identity);
        assert_eq!(io.isa(0).gsi, 2);
        assert!(io.isa(0).overridden && !io.isa(0).level && !io.isa(0).active_low);
        let nine = io.isa(9);
        assert!(nine.level && !nine.active_low && nine.gsi == 9);
        let eleven = io.isa(11);
        assert!(!eleven.level && eleven.active_low && eleven.gsi == 20);
        // 24 pins each.
        assert_eq!(io.pin_of(3, |_| 24), Some((0, 3)));
        assert_eq!(io.pin_of(26, |_| 24), Some((1, 2)));
        assert_eq!(io.pin_of(48, |_| 24), None);
        let mut bad = madt.clone();
        bad[40] ^= 1;
        assert_eq!(parse_madt_ioapics(&bad), None);
    }

    #[test]
    fn madt_stops_at_a_truncated_entry() {
        let mut body = vec![0u8; 8];
        body.extend_from_slice(&[0, 8, 0, 0, 1, 0, 0, 0]);
        body.extend_from_slice(&[0, 0]); // zero length: stop
        let madt = table(b"APIC", &body);
        assert_eq!(parse_madt(&madt).unwrap().ids(), &[0]);
    }

    /// GICC entries (aarch64): enabled ones' MPIDR affinity.
    /// A MADT GICC entry (type 0x0b, 80 bytes).
    fn gicc(mpidr: u64, flags: u32) -> Vec<u8> {
        let mut e = vec![0u8; 80];
        e[0] = 0x0b;
        e[1] = 80;
        e[12..16].copy_from_slice(&flags.to_le_bytes());
        e[68..76].copy_from_slice(&mpidr.to_le_bytes());
        e
    }

    #[test]
    fn madt_lists_enabled_gic_cpu_interfaces() {
        let mut body = vec![0u8; 8];
        body.extend(gicc(0, 1));
        body.extend(gicc(0x1_0000_0101, 1)); // Aff3 1, Aff1 1, Aff0 1
        body.extend(gicc(2, 0)); // disabled
        let madt = table(b"APIC", &body);
        assert_eq!(parse_madt(&madt).unwrap().ids(), &[0, 0x1_0000_0101]);
    }

    #[test]
    fn madt_gic_addresses() {
        let mut body = vec![0u8; 8];
        let mut gicd = vec![0x0c, 24, 0, 0, 0, 0, 0, 0];
        gicd.extend_from_slice(&0x0800_0000u64.to_le_bytes());
        gicd.extend_from_slice(&[3, 0, 0, 0, 0, 0, 0, 0]); // vectors, version 3
        let mut gicr = vec![0x0e, 16, 0, 0];
        gicr.extend_from_slice(&0x080a_0000u64.to_le_bytes());
        gicr.extend_from_slice(&0x00f6_0000u32.to_le_bytes());
        body.extend(gicc(0, 1));
        body.extend(&gicd);
        body.extend(&gicr);
        let gic = parse_madt_gic(&table(b"APIC", &body)).unwrap();
        assert_eq!(gic.distributor, Some(0x0800_0000));
        assert_eq!(gic.redistributors, Some((0x080a_0000, 0x00f6_0000)));
        // Neither: an x86 MADT; a bad checksum: none at all.
        let x86 = table(b"APIC", &[0, 0, 0, 0, 0, 0, 0, 0, 0, 8, 0, 0, 1, 0, 0, 0]);
        assert_eq!(parse_madt_gic(&x86), Some(GicAddresses::default()));
        let mut bad = table(b"APIC", &body);
        bad[50] ^= 1;
        assert_eq!(parse_madt_gic(&bad), None);
    }

    #[test]
    fn fadt_psci() {
        let mut body = vec![0u8; 276 - SDT_HEADER_LEN];
        body[129 - 36] = 3; // compliant, HVC
        assert_eq!(parse_fadt_psci(&table(b"FACP", &body)), Some(Psci { hvc: true }));
        body[129 - 36] = 1; // compliant, SMC
        assert_eq!(parse_fadt_psci(&table(b"FACP", &body)), Some(Psci { hvc: false }));
        body[129 - 36] = 2; // HVC without PSCI: none
        assert_eq!(parse_fadt_psci(&table(b"FACP", &body)), None);
        // An ACPI 1 FADT (116 bytes, x86's): none.
        assert_eq!(parse_fadt_psci(&table(b"FACP", &[0u8; 80])), None);
    }

    #[test]
    fn spcr_console() {
        // Interface type (36), reserved (3), base address GAS (40).
        let mut body = vec![0u8; 80 - SDT_HEADER_LEN];
        body[0] = 3; // PL011
        body[4] = 0; // memory space
        body[5] = 32;
        body[8..16].copy_from_slice(&0x0900_0000u64.to_le_bytes());
        let spcr = table(b"SPCR", &body);
        // No GIC interrupt named (interrupt type 52: none).
        assert_eq!(
            parse_spcr(&spcr),
            Some(ConsoleUart { interface: 3, base: 0x0900_0000, gsiv: None })
        );
        // Interrupt type (52) bit 3: the ARM GIC's, its GSIV at 54.
        body[52 - 36] = 1 << 3;
        body[54 - 36..58 - 36].copy_from_slice(&33u32.to_le_bytes());
        assert_eq!(
            parse_spcr(&table(b"SPCR", &body)),
            Some(ConsoleUart { interface: 3, base: 0x0900_0000, gsiv: Some(33) })
        );
        // An I/O port UART (x86's 16550): not a memory base.
        let mut io = body.clone();
        io[0] = 0;
        io[4] = 1;
        io[8..16].copy_from_slice(&0x3f8u64.to_le_bytes());
        assert_eq!(parse_spcr(&table(b"SPCR", &io)), None);
        assert_eq!(parse_spcr(&table(b"SPCX", &body)), None);
    }

    #[test]
    fn clock_tables() {
        // HPET: event timer block id (4), base address GAS (12), ...
        let mut body = vec![0u8; 20];
        body[4] = 0; // memory space
        body[8..16].copy_from_slice(&0xfed0_0000u64.to_le_bytes());
        let hpet = table(b"HPET", &body);
        assert_eq!(parse_hpet(&hpet), Some(0xfed0_0000));
        let mut io = body.clone();
        io[4] = 1;
        assert_eq!(parse_hpet(&table(b"HPET", &io)), None);

        // FADT (ACPI 1 length 116): PM_TMR_BLK 0x608, length 4, 24 bits.
        let mut fadt = vec![0u8; 116 - SDT_HEADER_LEN];
        fadt[76 - 36..80 - 36].copy_from_slice(&0x608u32.to_le_bytes());
        fadt[91 - 36] = 4;
        let t = table(b"FACP", &fadt);
        assert_eq!(parse_fadt(&t), Some(PmTimer { port: 0x608, bits32: false }));
        // TMR_VAL_EXT and an X_PM_TMR_BLK in I/O space.
        let mut long = vec![0u8; 244 - SDT_HEADER_LEN];
        long[76 - 36..80 - 36].copy_from_slice(&0x608u32.to_le_bytes());
        long[91 - 36] = 4;
        long[112 - 36..116 - 36].copy_from_slice(&(1u32 << 8).to_le_bytes());
        long[208 - 36] = 1;
        long[212 - 36..220 - 36].copy_from_slice(&0x408u64.to_le_bytes());
        assert_eq!(parse_fadt(&table(b"FACP", &long)), Some(PmTimer { port: 0x408, bits32: true }));
        // No timer.
        assert_eq!(parse_fadt(&table(b"FACP", &[0u8; 80])), None);
    }

    #[test]
    fn ivrs_blocks() {
        // IVinfo: 48 physical, 64 virtual bits; a type 0x10 IVHD for the
        // IOMMU at 00:02.0 with two device entries (all, 4 bytes; an
        // alias select, 8), a type 0x11 one with an ACPI device entry
        // (22 bytes and a 3-byte UID), an IVMD.
        let mut body = Vec::new();
        body.extend_from_slice(&(48u32 << 8 | 64 << 16).to_le_bytes());
        body.extend_from_slice(&[0; 8]);
        let mut ivhd = vec![0x10, 0xb0, 0, 0];
        ivhd.extend_from_slice(&0x0010u16.to_le_bytes()); // 00:02.0
        ivhd.extend_from_slice(&0x40u16.to_le_bytes());
        ivhd.extend_from_slice(&0xfeb0_0000u64.to_le_bytes());
        ivhd.extend_from_slice(&0u16.to_le_bytes());
        ivhd.extend_from_slice(&0x1300u16.to_le_bytes());
        ivhd.extend_from_slice(&[0; 4]); // feature reporting
        ivhd.extend_from_slice(&[1, 0, 0, 0]);
        ivhd.extend_from_slice(&[0x42, 0, 0, 0, 0, 0x10, 0, 0]);
        let n = ivhd.len() as u16;
        ivhd[2..4].copy_from_slice(&n.to_le_bytes());
        body.extend_from_slice(&ivhd);
        let mut ivhd = vec![0x11, 0x30, 0, 0];
        ivhd.extend_from_slice(&0x0010u16.to_le_bytes());
        ivhd.extend_from_slice(&0x40u16.to_le_bytes());
        ivhd.extend_from_slice(&0xfeb0_0000u64.to_le_bytes());
        ivhd.extend_from_slice(&[0; 4 + 4 + 16]); // segment, info, attributes, EFR, reserved
        let mut acpi = vec![0xf0];
        acpi.extend_from_slice(&[0; 20]);
        acpi.push(3);
        acpi.extend_from_slice(b"UID");
        ivhd.extend_from_slice(&acpi);
        let n = ivhd.len() as u16;
        ivhd[2..4].copy_from_slice(&n.to_le_bytes());
        body.extend_from_slice(&ivhd);
        body.extend_from_slice(&[0x21, 0, 32, 0]);
        body.extend_from_slice(&[0; 28]);
        let ivrs = parse_ivrs(&table(b"IVRS", &body)).unwrap();
        assert_eq!((ivrs.physical_bits(), ivrs.virtual_bits()), (48, 64));
        assert_eq!((ivrs.ivhd_blocks, ivrs.ivmd_blocks), (2, 1));
        let first = ivrs.iommus[0].unwrap();
        assert_eq!(
            first,
            AmdIommu {
                block_type: 0x10,
                flags: 0xb0,
                device_id: 0x10,
                capability_offset: 0x40,
                base: 0xfeb0_0000,
                segment: 0,
                info: 0x1300,
                device_entries: 2,
            }
        );
        let second = ivrs.iommus[1].unwrap();
        assert_eq!((second.block_type, second.device_entries), (0x11, 1));
        assert_eq!(ivrs.iommus[2], None);
        // A block longer than the table, a bad checksum: no table.
        let mut cut = table(b"IVRS", &body);
        let len = cut.len();
        cut[SDT_HEADER_LEN + 14] = 0xff;
        fix_checksum(&mut cut, 9, 0..len);
        assert_eq!(parse_ivrs(&cut), None);
        let mut bad = table(b"IVRS", &body);
        bad[9] ^= 1;
        assert_eq!(parse_ivrs(&bad), None);
    }

    #[test]
    fn mcfg_segment_zero() {
        fn alloc(base: u64, segment: u16, start: u8, end: u8) -> Vec<u8> {
            let mut e = base.to_le_bytes().to_vec();
            e.extend_from_slice(&segment.to_le_bytes());
            e.extend_from_slice(&[start, end, 0, 0, 0, 0]);
            e
        }
        let mut body = vec![0u8; 8]; // reserved
        body.extend(alloc(0x80_0000_0000, 1, 0, 15)); // another segment
        body.extend(alloc(0x40_1000_0000, 0, 0, 255));
        let mcfg = table(b"MCFG", &body);
        let want = Ecam { base: 0x40_1000_0000, segment: 0, start_bus: 0, end_bus: 255 };
        assert_eq!(parse_mcfg(&mcfg), Some(want));
        // A truncated last entry is not read; a bad checksum, none.
        let mut cut = body.clone();
        cut.truncate(8 + 16 + 10);
        assert_eq!(parse_mcfg(&table(b"MCFG", &cut)), None);
        let mut bad = mcfg.clone();
        bad[50] ^= 1;
        assert_eq!(parse_mcfg(&bad), None);
        // No allocations; an inverted bus range.
        assert_eq!(parse_mcfg(&table(b"MCFG", &[0u8; 8])), None);
        let mut inverted = vec![0u8; 8];
        inverted.extend(alloc(0x3000_0000, 0, 5, 4));
        assert_eq!(parse_mcfg(&table(b"MCFG", &inverted)), None);
    }

    #[test]
    fn rsdp_and_root_tables() {
        let mut rsdp = vec![0u8; 36];
        rsdp[..8].copy_from_slice(b"RSD PTR ");
        rsdp[16..20].copy_from_slice(&0x1234u32.to_le_bytes());
        fix_checksum(&mut rsdp, 8, 0..20);
        assert_eq!(parse_rsdp(&rsdp), Ok((0x1234, false)));
        rsdp[15] = 2;
        rsdp[24..32].copy_from_slice(&0x5678u64.to_le_bytes());
        fix_checksum(&mut rsdp, 8, 0..20);
        assert_eq!(parse_rsdp(&rsdp), Ok((0x5678, true)));
        rsdp[0] = b'X';
        assert_eq!(parse_rsdp(&rsdp), Err(AcpiError::BadRsdp));

        let mut body = Vec::new();
        body.extend_from_slice(&0x1000u64.to_le_bytes());
        body.extend_from_slice(&0x2000u64.to_le_bytes());
        let xsdt = table(b"XSDT", &body);
        assert_eq!(table_len(&xsdt), Some(xsdt.len()));
        assert_eq!(root_entries(&xsdt, true).unwrap().collect::<Vec<_>>(), [0x1000, 0x2000]);
        let rsdt = table(b"RSDT", &[0, 0x30, 0, 0]);
        assert_eq!(root_entries(&rsdt, false).unwrap().collect::<Vec<_>>(), [0x3000]);
        assert!(root_entries(&rsdt, true).is_err());
    }
}
