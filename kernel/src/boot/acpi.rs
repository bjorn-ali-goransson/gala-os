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

/// A fixed-hardware register the FADT names (ACPI 6.5, 5.2.9 and its
/// Generic Address Structure, 5.2.3.2): system I/O or memory, its
/// address and width in bits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Register {
    /// 0: system memory, 1: system I/O (GAS address space ids).
    pub space: u8,
    pub address: u64,
    pub bits: u8,
}

impl Register {
    pub const MEMORY: u8 = 0;
    pub const IO: u8 = 1;
}

/// What the FADT says about power (ACPI 6.5, 5.2.9 Table 5.9): the DSDT,
/// the SCI, how ACPI mode is entered, the PM1 event and control blocks,
/// GPE block 0, the reset register.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Fadt {
    /// The FADT's revision (header byte 8).
    pub revision: u8,
    /// The DSDT's physical address (X_DSDT when set, else DSDT).
    pub dsdt: u64,
    /// The SCI's ISA interrupt (8259 mode) or GSI.
    pub sci_int: u16,
    /// SMI_CMD and the value that hands the SCI to the OS (ACPI_ENABLE);
    /// 0 when the machine is already in ACPI mode or has no SMM.
    pub smi_cmd: u32,
    pub acpi_enable: u8,
    pub pm1a_evt: Option<Register>,
    pub pm1b_evt: Option<Register>,
    /// PM1_EVT_LEN: bytes of each event block (status, then enable).
    pub pm1_evt_len: u8,
    pub pm1a_cnt: Option<Register>,
    pub pm1b_cnt: Option<Register>,
    pub gpe0: Option<Register>,
    /// GPE0_BLK_LEN: bytes of GPE block 0 (status, then enable).
    pub gpe0_len: u8,
    /// RESET_REG and RESET_VALUE, when RESET_REG_SUP says they work.
    pub reset: Option<(Register, u8)>,
    /// SLEEP_CONTROL_REG (offset 244, FADT revision 5 and later): where a
    /// hardware-reduced machine is put to sleep (SLP_TYP at bits 2-4,
    /// SLP_EN bit 5: 4.8.3.7).
    pub sleep_control: Option<Register>,
    /// The fixed feature flags (offset 112).
    pub flags: u32,
    /// The FACS's physical address (X_FIRMWARE_CTRL when set, else
    /// FIRMWARE_CTRL; 0: none).
    pub facs: u64,
}

impl Fadt {
    /// Flags: the power button is a control method device (not the fixed
    /// PM1 event), likewise the sleep button; the reset register works;
    /// hardware-reduced ACPI (no PM1 blocks, no SCI from them).
    pub const PWR_BUTTON: u32 = 1 << 4;
    pub const SLP_BUTTON: u32 = 1 << 5;
    pub const RESET_REG_SUP: u32 = 1 << 10;
    pub const HW_REDUCED_ACPI: u32 = 1 << 20;

    pub fn hardware_reduced(&self) -> bool {
        self.flags & Self::HW_REDUCED_ACPI != 0
    }
}

/// A Generic Address Structure at `at`, or None when absent (address 0)
/// or not in memory or I/O space.
fn gas(t: &[u8], at: usize) -> Option<Register> {
    let space = *t.get(at)?;
    let bits = *t.get(at + 1)?;
    let address = u64_at(t, at + 4)?;
    (address != 0 && (space == Register::MEMORY || space == Register::IO)).then_some(Register {
        space,
        address,
        bits,
    })
}

/// A legacy (32-bit I/O port) block of `len` bytes, or None.
fn legacy_block(t: &[u8], at: usize, len: u8) -> Option<Register> {
    let port = u32_at(t, at).filter(|&p| p != 0)?;
    Some(Register { space: Register::IO, address: u64::from(port), bits: len.saturating_mul(8) })
}

/// A block: the X_ field when the table has it and it is set (it
/// supersedes the legacy one, 5.2.9), else the legacy port.
fn block(t: &[u8], x_at: usize, legacy_at: usize, len: u8) -> Option<Register> {
    gas(t, x_at).or_else(|| legacy_block(t, legacy_at, len))
}

/// The FADT's power fields; None when it is not a FADT or its checksum
/// fails.
pub fn parse_fadt_power(t: &[u8]) -> Option<Fadt> {
    if t.get(..4) != Some(b"FACP") || !checksum_ok(t) {
        return None;
    }
    let byte = |at: usize| t.get(at).copied().unwrap_or(0);
    let flags = u32_at(t, 112).unwrap_or(0);
    let pm1_evt_len = byte(88);
    let pm1_cnt_len = byte(89);
    let gpe0_len = byte(92);
    let reset = gas(t, 116).filter(|_| flags & Fadt::RESET_REG_SUP != 0).map(|r| (r, byte(128)));
    let dsdt =
        u64_at(t, 140).filter(|&a| a != 0).or_else(|| u32_at(t, 40).map(u64::from)).unwrap_or(0);
    Some(Fadt {
        revision: byte(8),
        dsdt,
        sci_int: u16::from_le_bytes([byte(46), byte(47)]),
        smi_cmd: u32_at(t, 48).unwrap_or(0),
        acpi_enable: byte(52),
        pm1a_evt: block(t, 148, 56, pm1_evt_len),
        pm1b_evt: block(t, 160, 60, pm1_evt_len),
        pm1_evt_len,
        pm1a_cnt: block(t, 172, 64, pm1_cnt_len),
        pm1b_cnt: block(t, 184, 68, pm1_cnt_len),
        gpe0: block(t, 220, 80, gpe0_len),
        gpe0_len,
        reset,
        sleep_control: gas(t, 244),
        flags,
        facs: u64_at(t, 132)
            .filter(|&a| a != 0)
            .or_else(|| u32_at(t, 36).map(u64::from))
            .unwrap_or(0),
    })
}

/// The Firmware ACPI Control Structure (ACPI 6.5 5.2.10): where the
/// firmware jumps on waking from a sleep state (its waking vectors), and
/// the hardware signature that tells a wake from a new boot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Facs {
    pub length: u32,
    pub hardware_signature: u32,
    /// The real-mode waking vector (a physical address below 1 MiB).
    pub waking_vector: u32,
    pub flags: u32,
    /// The 64-bit waking vector (version 1 and later; 0: not used).
    pub x_waking_vector: u64,
    pub version: u8,
}

impl Facs {
    /// Flags: S4BIOS_F (bit 0), 64BIT_WAKE_SUPPORTED_F (bit 1).
    pub const S4BIOS: u32 = 1 << 0;
    pub const WAKE_64BIT: u32 = 1 << 1;
}

/// A FACS's fields; None when it is not one (no checksum: 5.2.10 has
/// none).
pub fn parse_facs(t: &[u8]) -> Option<Facs> {
    if t.get(..4) != Some(b"FACS") {
        return None;
    }
    let length = u32_at(t, 4)?;
    if length < 64 {
        return None;
    }
    Some(Facs {
        length,
        hardware_signature: u32_at(t, 8)?,
        waking_vector: u32_at(t, 12)?,
        flags: u32_at(t, 20)?,
        x_waking_vector: u64_at(t, 24)?,
        version: *t.get(32)?,
    })
}

/// The FACS at physical `at` (the FADT's), read through the HHDM.
pub fn read_facs(hhdm_offset: u64, at: u64) -> Option<Facs> {
    if at == 0 {
        return None;
    }
    // SAFETY: the FACS is in the firmware's ACPI NVS memory, which
    // Limine maps in the HHDM as it does the tables; 64 bytes is its
    // length (5.2.10), and it is read once at boot.
    parse_facs(unsafe { phys(hhdm_offset, at, 64) })
}

/// The FADT's bytes, from the RSDP at virtual `rsdp` (HHDM).
pub fn read_fadt(hhdm_offset: u64, rsdp_virt: u64) -> Option<&'static [u8]> {
    read_table(hhdm_offset, rsdp_virt, b"FACP").ok().flatten()
}

/// The definition blocks, in the order they are loaded (ACPI 6.5,
/// 5.2.11.2): the DSDT at physical `dsdt` (the FADT's), then every SSDT
/// the root table lists, in its order, each handed to `f` whole (its
/// header's length; a table whose header does not read as one is
/// skipped and named to `f` as `Err`). The bytes are the firmware's
/// (HHDM, ACPI memory nothing writes): copy them to keep them.
pub fn read_definition_blocks(
    hhdm_offset: u64,
    rsdp_virt: u64,
    dsdt: u64,
    mut f: impl FnMut(Result<&'static [u8], [u8; 4]>),
) -> Result<(), AcpiError> {
    if rsdp_virt == 0 {
        return Err(AcpiError::NoRsdp);
    }
    // SAFETY (all `phys` calls): as in `read_table`; the DSDT lies in ACPI
    // memory too (the FADT's pointer), read with its header's length
    // after the header itself.
    let whole = |phys_at: u64| -> Option<&'static [u8]> {
        let header = unsafe { phys(hhdm_offset, phys_at, SDT_HEADER_LEN) };
        let len = table_len(header)?;
        Some(unsafe { phys(hhdm_offset, phys_at, len) })
    };
    if dsdt != 0 {
        match whole(dsdt) {
            Some(t) if t.get(..4) == Some(b"DSDT") => f(Ok(t)),
            _ => f(Err(*b"DSDT")),
        }
    }
    let rsdp_phys = rsdp_virt.wrapping_sub(hhdm_offset);
    let rsdp = unsafe { phys(hhdm_offset, rsdp_phys, 36) };
    let (root_phys, xsdt) = parse_rsdp(rsdp)?;
    let header = unsafe { phys(hhdm_offset, root_phys, SDT_HEADER_LEN) };
    let len = table_len(header).ok_or(AcpiError::BadTable("root"))?;
    let root = unsafe { phys(hhdm_offset, root_phys, len) };
    for table in root_entries(root, xsdt)? {
        if table == 0 {
            continue;
        }
        let header = unsafe { phys(hhdm_offset, table, SDT_HEADER_LEN) };
        if header.get(..4) != Some(b"SSDT") {
            continue;
        }
        match whole(table) {
            Some(t) => f(Ok(t)),
            None => f(Err(*b"SSDT")),
        }
    }
    Ok(())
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
/// info word (MSI number, unit id), how many device entries follow and
/// whether they are the ones read for this IOMMU (`used`: the block of
/// the highest type among those describing the same unit, as the
/// specification asks of software that reads types 11h and 40h).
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
    pub used: bool,
}

/// The IVRS blocks kept (`Ivrs::iommus`): a unit is described by up to
/// three (types 0x10, 0x11, 0x40), and a Threadripper has four units.
pub const MAX_IVHD: usize = 16;
/// The device entries kept (`Ivrs::devices`), of the blocks read.
pub const MAX_IVHD_DEVICES: usize = 96;
/// The memory definition blocks kept (`Ivrs::memory`).
pub const MAX_IVMD: usize = 16;

/// What an IVHD device entry is (the specification's Tables 95, 97, 100).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum DeviceEntryKind {
    /// Type 1: every device id the IOMMU controls.
    All,
    /// Type 2: one device.
    #[default]
    Select,
    /// Types 3 and 4: a range, inclusive.
    Range,
    /// Type 0x42: one device whose requests carry another id.
    AliasSelect,
    /// Types 0x43 and 4: a range whose requests all carry another id.
    AliasRange,
    /// Type 0x46: one device, with extended settings.
    ExtendedSelect,
    /// Types 0x47 and 4: a range, with extended settings.
    ExtendedRange,
    /// Type 0x48: an I/O APIC (variety 1) or HPET (2) by its handle, the
    /// id its messages carry.
    Special { variety: u8, handle: u8 },
    /// Type 0xf0: a device named by its ACPI HID, the id it uses.
    Acpi,
}

/// One IVHD device entry of a block that is read (`AmdIommu::used`):
/// which device ids (`first` to `last`, inclusive) the IOMMU of block
/// `block` (an index into `Ivrs::iommus`) serves, the id their requests
/// carry if not their own (`alias`), the DTE setting byte (Table 96:
/// INIT, ExtInt, NMI, SysMgt, LINT0, LINT1 passed) and the extended one
/// (Table 98: bit 31 ATS disabled).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IvhdDevice {
    pub block: u8,
    pub kind: DeviceEntryKind,
    pub first: u16,
    pub last: u16,
    pub alias: Option<u16>,
    pub setting: u8,
    pub extended: u32,
}

/// An IVMD block (Tables 101-103): the device ids it applies to (type
/// 0x20 all of them, 0x21 one, 0x22 a range), its flags (bit 0 Unity,
/// 1 IR, 2 IW, 3 ExclusionRange) and the physical range.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Ivmd {
    pub block_type: u8,
    pub flags: u8,
    pub first: u16,
    pub last: u16,
    pub start: u64,
    pub length: u64,
}

impl Ivmd {
    pub const UNITY: u8 = 1 << 0;
    pub const READ: u8 = 1 << 1;
    pub const WRITE: u8 = 1 << 2;
    pub const EXCLUSION: u8 = 1 << 3;
}

/// What the IVRS table says: its IVinfo word (bits 14:8 the physical,
/// 21:15 the virtual address size the IOMMUs translate), the hardware
/// definition blocks (the first `MAX_IVHD`; `ivhd_blocks` counts all),
/// the device entries of the blocks read and the memory definition
/// blocks (IVMD: ranges a device must reach unremapped), each the first
/// so many with a count of those that did not fit, and the device
/// entries that made no sense (a range's end without its start, an
/// unknown type, which ends its block's walk).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ivrs {
    pub info: u32,
    pub iommus: [Option<AmdIommu>; MAX_IVHD],
    pub ivhd_blocks: u16,
    pub ivmd_blocks: u16,
    pub devices: [Option<IvhdDevice>; MAX_IVHD_DEVICES],
    pub devices_dropped: u16,
    pub memory: [Option<Ivmd>; MAX_IVMD],
    pub malformed: u16,
}

impl Default for Ivrs {
    fn default() -> Self {
        Self {
            info: 0,
            iommus: [None; MAX_IVHD],
            ivhd_blocks: 0,
            ivmd_blocks: 0,
            devices: [None; MAX_IVHD_DEVICES],
            devices_dropped: 0,
            memory: [None; MAX_IVMD],
            malformed: 0,
        }
    }
}

impl Ivrs {
    /// The physical address bits the IOMMUs translate.
    pub fn physical_bits(&self) -> u8 {
        (self.info >> 8) as u8 & 0x7f
    }

    /// The virtual (I/O) address bits.
    pub fn virtual_bits(&self) -> u8 {
        (self.info >> 15) as u8 & 0x7f
    }

    fn push_device(&mut self, d: IvhdDevice) {
        match self.devices.iter_mut().find(|s| s.is_none()) {
            Some(slot) => *slot = Some(d),
            None => self.devices_dropped += 1,
        }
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

/// Where a block of type `kind`'s device entries start.
fn ivhd_entries_at(kind: u8) -> usize {
    if kind == 0x10 { 24 } else { 40 }
}

/// Each block of the IVRS `t` (checked): (type, flags, the block's bytes).
fn ivrs_blocks(t: &[u8], mut f: impl FnMut(u8, u8, &[u8])) -> Option<()> {
    let mut at = SDT_HEADER_LEN + 12;
    while let Some(head) = t.get(at..at + 4) {
        let len = usize::from(u16::from_le_bytes([head[2], head[3]]));
        let block = t.get(at..at + len).filter(|_| len >= 4)?;
        f(head[0], head[1], block);
        at += len;
    }
    Some(())
}

/// The device entries of IVHD `block` (of type `kind`), read into `ivrs`
/// as block number `index`. A range's start (types 3, 0x43, 0x47) waits
/// for the type 4 entry that ends it.
fn read_ivhd_devices(ivrs: &mut Ivrs, index: u8, kind: u8, block: &[u8]) {
    let mut at = ivhd_entries_at(kind);
    let mut open: Option<IvhdDevice> = None;
    while let Some(n) = block.get(at..).and_then(ivhd_entry_len) {
        let Some(e) = block.get(at..at + n) else {
            ivrs.malformed += 1;
            break;
        };
        let id = u16::from_le_bytes([e[1], e[2]]);
        let setting = e[3];
        let id_at = |o: usize| e.get(o..o + 2).map(|b| u16::from_le_bytes([b[0], b[1]]));
        let one = |kind, alias, extended| IvhdDevice {
            block: index,
            kind,
            first: id,
            last: id,
            alias,
            setting,
            extended,
        };
        let extended = e.get(4..8).map_or(0, |b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]));
        let entry = match e[0] {
            0 => None,
            1 => Some(IvhdDevice { first: 0, last: 0xffff, ..one(DeviceEntryKind::All, None, 0) }),
            2 => Some(one(DeviceEntryKind::Select, None, 0)),
            3 | 0x43 | 0x47 => {
                if open.is_some() {
                    ivrs.malformed += 1;
                }
                open = Some(match e[0] {
                    3 => one(DeviceEntryKind::Range, None, 0),
                    0x43 => one(DeviceEntryKind::AliasRange, id_at(5), 0),
                    _ => one(DeviceEntryKind::ExtendedRange, None, extended),
                });
                None
            }
            4 => match open.take() {
                Some(start) if id >= start.first => Some(IvhdDevice { last: id, ..start }),
                _ => {
                    ivrs.malformed += 1;
                    None
                }
            },
            0x42 => Some(one(DeviceEntryKind::AliasSelect, id_at(5), 0)),
            0x46 => Some(one(DeviceEntryKind::ExtendedSelect, None, extended)),
            0x48 => id_at(5).map(|source| IvhdDevice {
                first: source,
                last: source,
                ..one(DeviceEntryKind::Special { variety: e[7], handle: e[4] }, None, 0)
            }),
            0xf0 => Some(one(DeviceEntryKind::Acpi, None, 0)),
            _ => {
                ivrs.malformed += 1;
                None
            }
        };
        if let Some(d) = entry {
            ivrs.push_device(d);
        }
        at += n;
    }
    // A range never ended; entries the walk could not step over.
    ivrs.malformed += u16::from(open.is_some()) + u16::from(at < block.len());
}

/// The IVRS table: after the header, IVinfo (u32) and 8 reserved bytes,
/// blocks of type (u8), flags (u8) and length (u16): IVHD types 0x10
/// (device entries from 24), 0x11 and 0x40 (from 40); IVMD types 0x20 to
/// 0x22 (32 bytes: device id at 4, the range's last at 6, the start at
/// 16, the length at 24). The device entries read are those of the block
/// of the highest type for each unit (told apart by its registers'
/// base).
pub fn parse_ivrs(t: &[u8]) -> Option<Ivrs> {
    let mut ivrs = Ivrs::default();
    parse_ivrs_into(t, &mut ivrs)?;
    Some(ivrs)
}

/// `parse_ivrs` into `ivrs` (a few KiB: the kernel's is on the heap, not
/// the boot stack).
pub fn parse_ivrs_into(t: &[u8], ivrs: &mut Ivrs) -> Option<()> {
    if !is_ivrs(t) {
        return None;
    }
    *ivrs = Ivrs { info: u32_at(t, SDT_HEADER_LEN)?, ..Ivrs::default() };
    let mut failed = false;
    ivrs_blocks(t, |kind, flags, block| match kind {
        0x10 | 0x11 | 0x40 => {
            let head = (|| {
                Some(AmdIommu {
                    block_type: kind,
                    flags,
                    device_id: u16::from_le_bytes([*block.get(4)?, *block.get(5)?]),
                    capability_offset: u16::from_le_bytes([*block.get(6)?, *block.get(7)?]),
                    base: u64_at(block, 8)?,
                    segment: u16::from_le_bytes([*block.get(16)?, *block.get(17)?]),
                    info: u16::from_le_bytes([*block.get(18)?, *block.get(19)?]),
                    device_entries: 0,
                    used: false,
                })
            })();
            let Some(mut iommu) = head else {
                failed = true;
                return;
            };
            let mut e = ivhd_entries_at(kind);
            while let Some(n) = block.get(e..).and_then(ivhd_entry_len) {
                iommu.device_entries += 1;
                e += n;
            }
            if let Some(slot) = ivrs.iommus.get_mut(usize::from(ivrs.ivhd_blocks)) {
                *slot = Some(iommu);
            }
            ivrs.ivhd_blocks += 1;
        }
        0x20..=0x22 => {
            let range = (|| {
                let id = u16::from_le_bytes([*block.get(4)?, *block.get(5)?]);
                let aux = u16::from_le_bytes([*block.get(6)?, *block.get(7)?]);
                let (first, last) = match kind {
                    0x20 => (0, 0xffff),
                    0x21 => (id, id),
                    _ => (id, aux),
                };
                Some(Ivmd {
                    block_type: kind,
                    flags,
                    first,
                    last,
                    start: u64_at(block, 16)?,
                    length: u64_at(block, 24)?,
                })
            })();
            match range {
                Some(m) if m.first <= m.last => {
                    if let Some(slot) = ivrs.memory.get_mut(usize::from(ivrs.ivmd_blocks)) {
                        *slot = Some(m);
                    }
                }
                _ => ivrs.malformed += 1,
            }
            ivrs.ivmd_blocks += 1;
        }
        _ => {}
    })?;
    if failed {
        return None;
    }
    // Each unit's block of the highest type is the one read.
    for i in 0..MAX_IVHD {
        let Some(me) = ivrs.iommus[i] else { continue };
        let best = ivrs
            .iommus
            .iter()
            .flatten()
            .all(|o| o.base != me.base || o.block_type <= me.block_type);
        let first_of_type = ivrs.iommus[..i]
            .iter()
            .flatten()
            .all(|o| o.base != me.base || o.block_type != me.block_type);
        if let Some(Some(slot)) = ivrs.iommus.get_mut(i) {
            slot.used = best && first_of_type;
        }
    }
    let mut index = 0u8;
    ivrs_blocks(t, |kind, _, block| {
        if matches!(kind, 0x10 | 0x11 | 0x40) {
            if ivrs.iommus.get(usize::from(index)).copied().flatten().is_some_and(|u| u.used) {
                read_ivhd_devices(ivrs, index, kind, block);
            }
            index = index.saturating_add(1);
        }
    })?;
    Some(())
}

/// Whether `t` is an IVRS table whose checksum holds.
fn is_ivrs(t: &[u8]) -> bool {
    t.get(..4) == Some(b"IVRS") && checksum_ok(t)
}

/// The IVRS (AMD-Vi) table's bytes, from the RSDP at virtual `rsdp`
/// (HHDM: ACPI memory nothing writes), parsed later (`parse_ivrs_into`:
/// what it says is a few KiB, more than the boot information should
/// carry on the bootloader's stack); none without the table (no AMD
/// IOMMU the firmware tells of) or with one whose checksum fails.
pub fn read_ivrs(hhdm_offset: u64, rsdp_virt: u64) -> Option<&'static [u8]> {
    read_table(hhdm_offset, rsdp_virt, b"IVRS").ok().flatten().filter(|t| is_ivrs(t))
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

/// The ECDT (ACPI 6.5 5.2.16, Table 5.30): the embedded controller's
/// command/status and data registers, its UID, its GPE and its path in
/// the namespace (EC_ID), so the EC works before the tables are loaded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ecdt {
    pub command: Register,
    pub data: Register,
    pub uid: u32,
    pub gpe: u8,
    /// EC_ID without its NUL (at most 64 bytes kept).
    pub id: [u8; 64],
    pub id_len: usize,
}

impl Ecdt {
    pub fn path(&self) -> &[u8] {
        &self.id[..self.id_len]
    }
}

/// The ECDT's fields; None when it is not one, its checksum fails or a
/// register is missing.
pub fn parse_ecdt(t: &[u8]) -> Option<Ecdt> {
    if t.get(..4) != Some(b"ECDT") || !checksum_ok(t) {
        return None;
    }
    let mut id = [0u8; 64];
    let name = t.get(65..).unwrap_or(&[]);
    let id_len = name.iter().position(|&b| b == 0).unwrap_or(name.len()).min(64);
    id[..id_len].copy_from_slice(&name[..id_len]);
    Some(Ecdt {
        command: gas(t, 36)?,
        data: gas(t, 48)?,
        uid: u32_at(t, 60)?,
        gpe: *t.get(64)?,
        id,
        id_len,
    })
}

/// The ECDT, from the RSDP at virtual `rsdp` (HHDM); None without one.
pub fn read_ecdt(hhdm_offset: u64, rsdp_virt: u64) -> Option<Ecdt> {
    read_table(hhdm_offset, rsdp_virt, b"ECDT").ok().flatten().and_then(parse_ecdt)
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

    /// A FACS as 5.2.10 lays it out: the signature, its length (64), the
    /// hardware signature, the real-mode waking vector, the global lock,
    /// the flags, the 64-bit waking vector, the version.
    #[test]
    fn the_facs_gives_its_waking_vectors() {
        let mut t = [0u8; 64];
        t[..4].copy_from_slice(b"FACS");
        t[4..8].copy_from_slice(&64u32.to_le_bytes());
        t[8..12].copy_from_slice(&0x1234_5678u32.to_le_bytes());
        t[12..16].copy_from_slice(&0x9a000u32.to_le_bytes());
        t[20..24].copy_from_slice(&Facs::WAKE_64BIT.to_le_bytes());
        t[24..32].copy_from_slice(&0x1_0000_0000u64.to_le_bytes());
        t[32] = 2;
        let f = parse_facs(&t).unwrap();
        assert_eq!(f.hardware_signature, 0x1234_5678);
        assert_eq!(f.waking_vector, 0x9a000);
        assert_eq!(f.x_waking_vector, 0x1_0000_0000);
        assert_eq!((f.flags, f.version, f.length), (Facs::WAKE_64BIT, 2, 64));
        t[4] = 32;
        assert_eq!(parse_facs(&t), None);
        t[0] = b'X';
        assert_eq!(parse_facs(&t), None);
    }

    /// gala's own ECDT (kernel/aml/fixtures/ecdt.asl, compiled by iasl).
    #[test]
    fn the_ecdt_names_the_ec_and_its_gpe() {
        let t = include_bytes!("../../aml/fixtures/ecdt.aml");
        let e = parse_ecdt(t).unwrap();
        assert_eq!(e.command, Register { space: Register::IO, address: 0x66, bits: 8 });
        assert_eq!(e.data, Register { space: Register::IO, address: 0x62, bits: 8 });
        assert_eq!((e.uid, e.gpe), (1, 0x17));
        assert_eq!(e.path(), b"\\_SB.EC0");
        let mut bad = t.to_vec();
        bad[40] ^= 1;
        assert_eq!(parse_ecdt(&bad), None, "a checksum that fails");
        assert_eq!(parse_ecdt(&t[..60]), None, "cut short");
    }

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
    fn fadt_power_fields() {
        // A revision 6 FADT as QEMU's q35 gives (276 bytes): legacy blocks
        // and their X_ twins, a reset register.
        let mut body = vec![0u8; 276 - SDT_HEADER_LEN];
        let at = |o: usize| o - SDT_HEADER_LEN;
        body[at(40)..at(44)].copy_from_slice(&0x7ffe_0040u32.to_le_bytes());
        body[at(46)] = 9;
        body[at(48)..at(52)].copy_from_slice(&0xb2u32.to_le_bytes());
        body[at(52)] = 0xf1;
        body[at(56)..at(60)].copy_from_slice(&0x600u32.to_le_bytes());
        body[at(64)..at(68)].copy_from_slice(&0x604u32.to_le_bytes());
        body[at(80)..at(84)].copy_from_slice(&0x620u32.to_le_bytes());
        body[at(88)] = 4;
        body[at(89)] = 2;
        body[at(92)] = 16;
        body[at(112)..at(116)].copy_from_slice(&(Fadt::RESET_REG_SUP | 1).to_le_bytes());
        body[at(116)] = 1;
        body[at(117)] = 8;
        body[at(120)..at(128)].copy_from_slice(&0xcf9u64.to_le_bytes());
        body[at(128)] = 0x0f;
        // X_PM1a_CNT_BLK in I/O space supersedes PM1a_CNT_BLK.
        body[at(172)] = 1;
        body[at(173)] = 16;
        body[at(176)..at(184)].copy_from_slice(&0x704u64.to_le_bytes());
        let mut t = table(b"FACP", &body);
        t[8] = 6;
        let n = t.len();
        fix_checksum(&mut t, 9, 0..n);
        let f = parse_fadt_power(&t).unwrap();
        assert_eq!(f.revision, 6);
        assert_eq!(f.dsdt, 0x7ffe_0040);
        assert_eq!(f.sci_int, 9);
        assert_eq!((f.smi_cmd, f.acpi_enable), (0xb2, 0xf1));
        assert_eq!(f.pm1a_evt, Some(Register { space: 1, address: 0x600, bits: 32 }));
        assert_eq!(f.pm1b_evt, None);
        assert_eq!(f.pm1a_cnt, Some(Register { space: 1, address: 0x704, bits: 16 }));
        assert_eq!(f.gpe0, Some(Register { space: 1, address: 0x620, bits: 128 }));
        assert_eq!(f.reset, Some((Register { space: 1, address: 0xcf9, bits: 8 }, 0x0f)));
        assert_eq!(f.sleep_control, None);
        assert!(!f.hardware_reduced());
        // A hardware-reduced machine's sleep control register.
        let mut t3 = t.clone();
        t3[244] = 1;
        t3[245] = 8;
        t3[248..256].copy_from_slice(&0x0e00u64.to_le_bytes());
        let n = t3.len();
        fix_checksum(&mut t3, 9, 0..n);
        assert_eq!(
            parse_fadt_power(&t3).unwrap().sleep_control,
            Some(Register { space: 1, address: 0xe00, bits: 8 })
        );
        // Without RESET_REG_SUP the register is not trusted.
        let mut t2 = t.clone();
        t2[112] &= !(Fadt::RESET_REG_SUP as u8);
        t2[113] &= !((Fadt::RESET_REG_SUP >> 8) as u8);
        let n = t2.len();
        fix_checksum(&mut t2, 9, 0..n);
        assert_eq!(parse_fadt_power(&t2).unwrap().reset, None);
        // A table with a wrong checksum is no FADT.
        t2[100] ^= 1;
        assert_eq!(parse_fadt_power(&t2), None);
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
        body.extend_from_slice(&(48u32 << 8 | 64 << 15).to_le_bytes());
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
                used: false,
            }
        );
        // The same unit's type 0x11 block is the one read: its ACPI
        // device entry alone.
        let second = ivrs.iommus[1].unwrap();
        assert_eq!((second.block_type, second.device_entries, second.used), (0x11, 1, true));
        assert_eq!(ivrs.iommus[2], None);
        assert_eq!(
            ivrs.devices[0],
            Some(IvhdDevice {
                block: 1,
                kind: DeviceEntryKind::Acpi,
                first: 0,
                last: 0,
                alias: None,
                setting: 0,
                extended: 0
            })
        );
        assert_eq!((ivrs.devices[1], ivrs.malformed), (None, 0));
        assert_eq!(
            ivrs.memory[0],
            Some(Ivmd { block_type: 0x21, flags: 0, first: 0, last: 0, start: 0, length: 0 })
        );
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

    /// An IVRS of two units, each with a type 0x10 and a type 0x40
    /// block whose entries differ: the 0x40 ones are read.
    fn ivhd(kind: u8, base: u64, entries: &[&[u8]]) -> Vec<u8> {
        let mut b = vec![kind, 0, 0, 0];
        b.extend_from_slice(&0x0010u16.to_le_bytes());
        b.extend_from_slice(&0x40u16.to_le_bytes());
        b.extend_from_slice(&base.to_le_bytes());
        b.extend_from_slice(&[0; 4]); // segment, info
        b.extend_from_slice(&[0; 4]); // feature reporting / attributes
        if kind != 0x10 {
            b.extend_from_slice(&[0; 16]); // EFR image, reserved
        }
        for e in entries {
            b.extend_from_slice(e);
        }
        let n = b.len() as u16;
        b[2..4].copy_from_slice(&n.to_le_bytes());
        b
    }

    fn ivmd(kind: u8, flags: u8, id: u16, aux: u16, start: u64, len: u64) -> Vec<u8> {
        let mut b = vec![kind, flags, 32, 0];
        b.extend_from_slice(&id.to_le_bytes());
        b.extend_from_slice(&aux.to_le_bytes());
        b.extend_from_slice(&[0; 8]);
        b.extend_from_slice(&start.to_le_bytes());
        b.extend_from_slice(&len.to_le_bytes());
        b
    }

    #[test]
    fn ivrs_device_entries() {
        let mut body = Vec::new();
        body.extend_from_slice(&(40u32 << 8 | 48 << 15).to_le_bytes());
        body.extend_from_slice(&[0; 8]);
        // Unit A: the 0x10 block says "all", the 0x40 one is precise.
        body.extend_from_slice(&ivhd(0x10, 0xfeb0_0000, &[&[1, 0, 0, 0]]));
        body.extend_from_slice(&ivhd(
            0x40,
            0xfeb0_0000,
            &[
                &[2, 0x10, 0x00, 0x00],                   // select 00:02.0
                &[3, 0x00, 0x01, 0xd7],                   // 01:00.0 ..
                &[4, 0xff, 0x01, 0x00],                   //   .. 01:1f.7
                &[0x42, 0x08, 0x03, 0, 0, 0x00, 0x02, 0], // 03:01.0 as 02:00.0
                &[0x43, 0x00, 0x04, 0, 0, 0x00, 0x02, 0], // 04:00.0 ..
                &[4, 0xff, 0x04, 0],                      //   .. 04:1f.7, as 02:00.0
                &[0x46, 0x00, 0x05, 0, 0, 0, 0, 0x80],    // 05:00.0, ATS disabled
                &[0x48, 0, 0, 0xd7, 0x21, 0xa0, 0x00, 1], // I/O APIC 0x21 as 00:14.0
            ],
        ));
        body.extend_from_slice(&ivmd(0x21, 0x07, 0x0100, 0, 0x7f00_0000, 0x2000));
        // Unit B: only a 0x10 block: read.
        body.extend_from_slice(&ivhd(0x10, 0xfec0_0000, &[&[3, 0, 0x40, 0], &[4, 0xff, 0x7f, 0]]));
        body.extend_from_slice(&ivmd(0x22, 0x06, 0x4000, 0x40ff, 0x8000_0000, 0x1001));
        body.extend_from_slice(&ivmd(0x20, 0x08, 0, 0, 0x9000_0000, 0x1000));
        let ivrs = parse_ivrs(&table(b"IVRS", &body)).unwrap();
        assert_eq!((ivrs.physical_bits(), ivrs.virtual_bits()), (40, 48));
        let used: Vec<_> = ivrs.iommus.iter().flatten().map(|u| (u.block_type, u.used)).collect();
        assert_eq!(used, [(0x10, false), (0x40, true), (0x10, true)]);
        let d: Vec<_> = ivrs.devices.iter().flatten().copied().collect();
        let e = |block, kind, first, last, alias, setting, extended| IvhdDevice {
            block,
            kind,
            first,
            last,
            alias,
            setting,
            extended,
        };
        use DeviceEntryKind::*;
        assert_eq!(
            d,
            [
                e(1, Select, 0x0010, 0x0010, None, 0, 0),
                e(1, Range, 0x0100, 0x01ff, None, 0xd7, 0),
                e(1, AliasSelect, 0x0308, 0x0308, Some(0x0200), 0, 0),
                e(1, AliasRange, 0x0400, 0x04ff, Some(0x0200), 0, 0),
                e(1, ExtendedSelect, 0x0500, 0x0500, None, 0, 0x8000_0000),
                e(1, Special { variety: 1, handle: 0x21 }, 0x00a0, 0x00a0, None, 0xd7, 0),
                e(2, Range, 0x4000, 0x7fff, None, 0, 0),
            ]
        );
        assert_eq!((ivrs.devices_dropped, ivrs.malformed), (0, 0));
        let m: Vec<_> = ivrs.memory.iter().flatten().copied().collect();
        assert_eq!(
            m,
            [
                Ivmd {
                    block_type: 0x21,
                    flags: 7,
                    first: 0x100,
                    last: 0x100,
                    start: 0x7f00_0000,
                    length: 0x2000
                },
                Ivmd {
                    block_type: 0x22,
                    flags: 6,
                    first: 0x4000,
                    last: 0x40ff,
                    start: 0x8000_0000,
                    length: 0x1001
                },
                Ivmd {
                    block_type: 0x20,
                    flags: 8,
                    first: 0,
                    last: 0xffff,
                    start: 0x9000_0000,
                    length: 0x1000
                },
            ]
        );
        // An end of range with no start, a start never ended, an
        // unknown type: counted, the rest still read.
        let mut body = Vec::new();
        body.extend_from_slice(&[0; 12]);
        body.extend_from_slice(&ivhd(
            0x11,
            0xfeb0_0000,
            &[&[4, 0, 1, 0], &[2, 8, 0, 0], &[3, 0, 2, 0], &[0x81, 0, 0, 0]],
        ));
        let ivrs = parse_ivrs(&table(b"IVRS", &body)).unwrap();
        assert_eq!(ivrs.devices[0].map(|d| (d.kind, d.first)), Some((Select, 8)));
        assert_eq!((ivrs.devices[1], ivrs.malformed), (None, 3));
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
