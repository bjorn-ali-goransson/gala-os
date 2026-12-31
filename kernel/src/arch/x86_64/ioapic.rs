//! The I/O APIC: how a device's interrupt line (here an ISA one, a PC
//! UART's) reaches a CPU (Intel's 82093AA I/O APIC data sheet: the
//! IOREGSEL/IOWIN register pair, the version register's count of
//! redirection entries, the 64-bit redirection entries). The machine's
//! I/O APICs and the ISA interrupts' global system interrupts, polarity
//! and trigger come from the ACPI MADT (`boot::acpi::parse_madt_ioapics`:
//! its I/O APIC entries and interrupt source overrides; without an
//! override an ISA interrupt is the GSI of its number, active high and
//! edge-triggered).
//!
//! Brought up on first use (`route_isa`): each I/O APIC's registers
//! mapped, every redirection entry masked (whatever a firmware or a
//! previous kernel left in them), and the two 8259 PICs masked (the
//! I/O APIC carries the ISA interrupts; nothing in gala uses the PICs).
//! A routed interrupt goes to the boot CPU (physical destination, fixed
//! delivery) on vector `ISA_VECTOR_BASE + irq`, and its entry stays
//! masked until its driver enables it (`set_enabled`), so an interrupt
//! is only delivered while someone handles it. Its handler ends it
//! (`apic::eoi`).
//!
//! A PCI function's interrupt line (INTx, its GSI from the ACPI `_PRT`:
//! `acpi::pci_interrupt`) is routed by `route_line`: level-triggered and
//! shareable, so its handler masks the entry before it ends the
//! interrupt and calls every driver on it, and each driver unmasks it
//! (`line_serviced`) once it has taken its device's news (cleared what
//! made the device assert the line); unmasked earlier, a level line
//! still asserted would be delivered again at once. A GSI that is an
//! ISA interrupt's keeps that interrupt's vector; any other borrows one
//! from the MSI vectors (`msi::allocate`).
//!
//! The log says what was found and each route (`ioapic:` lines); a
//! route's driver counts its interrupts (nt::serial's state dump, the
//! disks' `line_taken`).

use super::{apic, interrupts, paging, port::Port, smp};
use crate::boot::acpi::{self, AcpiError, IoApics, MAX_IOAPICS};
use crate::sync::IrqMutex;
use core::fmt;

/// ISA interrupt n is delivered on vector `ISA_VECTOR_BASE + n`.
pub const ISA_VECTOR_BASE: u8 = 0x40;

const IOREGSEL: u64 = 0x00;
const IOWIN: u64 = 0x10;
const REG_VERSION: u32 = 0x01;
const REG_REDIRECTION: u32 = 0x10;

/// A redirection entry's low dword: the vector (0-7), delivery mode
/// fixed (8-10 = 0), physical destination (11 = 0), polarity (13: 1 is
/// active low), trigger mode (15: 1 is level), mask (16).
const ENTRY_ACTIVE_LOW: u32 = 1 << 13;
const ENTRY_LEVEL: u32 = 1 << 15;
const ENTRY_MASKED: u32 = 1 << 16;

/// Why an interrupt is not routed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IoApicError {
    /// No MADT to read (no RSDP, a bad table).
    Acpi(AcpiError),
    /// The MADT lists no I/O APIC.
    None,
    /// Its registers could not be mapped.
    Map,
    /// No I/O APIC carries this global system interrupt.
    NoPin(u32),
    /// The boot CPU's APIC id does not fit a physical destination (8
    /// bits; beyond needs interrupt remapping).
    Destination(u32),
    /// Not an ISA interrupt (0-15).
    NotIsa(u8),
    /// A PCI line already shared by `SHARERS` drivers, or `LINES` lines
    /// routed.
    Full(u32),
    /// No vector left to lend (`msi::allocate`).
    NoVector,
}

impl fmt::Display for IoApicError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            IoApicError::Acpi(e) => write!(f, "the MADT cannot be read ({e:?})"),
            IoApicError::None => f.write_str("the MADT lists no I/O APIC"),
            IoApicError::Map => f.write_str("the I/O APIC's registers cannot be mapped"),
            IoApicError::NoPin(gsi) => write!(f, "no I/O APIC carries GSI {gsi}"),
            IoApicError::Destination(id) => {
                write!(f, "the boot CPU's APIC id {id} needs interrupt remapping")
            }
            IoApicError::NotIsa(irq) => write!(f, "{irq} is not an ISA interrupt"),
            IoApicError::Full(gsi) => write!(
                f,
                "GSI {gsi} cannot take one more driver ({SHARERS} per line, {LINES} lines at most)"
            ),
            IoApicError::NoVector => f.write_str("no vector left to lend"),
        }
    }
}

/// An ISA interrupt as routed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Route {
    pub irq: u8,
    pub gsi: u32,
    pub vector: u8,
    /// The I/O APIC's MADT id and the pin on it.
    pub ioapic: u8,
    pub pin: u32,
    pub level: bool,
    pub active_low: bool,
    /// The MADT has an override for it.
    pub overridden: bool,
    /// The local APIC id it is delivered to.
    pub destination: u32,
}

impl fmt::Display for Route {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "ISA IRQ {} -> GSI {} (I/O APIC {} pin {}{}), vector {:#x}, {}, active {}, to APIC id {}",
            self.irq,
            self.gsi,
            self.ioapic,
            self.pin,
            if self.overridden { ", the MADT's override" } else { "" },
            self.vector,
            if self.level { "level" } else { "edge" },
            if self.active_low { "low" } else { "high" },
            self.destination
        )
    }
}

struct Chip {
    /// The registers' virtual address.
    base: u64,
    /// Redirection entries.
    pins: u32,
}

struct State {
    madt: IoApics,
    chips: [Option<Chip>; MAX_IOAPICS],
}

impl State {
    fn read(&self, chip: usize, reg: u32) -> u32 {
        let Some(c) = &self.chips[chip] else { return 0 };
        // SAFETY: `base` maps the I/O APIC's register page uncached
        // (`paging::map_mmio`); IOREGSEL and IOWIN are its 32-bit
        // registers, accessed under STATE's lock so the selection and
        // the window go together.
        unsafe {
            core::ptr::with_exposed_provenance_mut::<u32>((c.base + IOREGSEL) as usize)
                .write_volatile(reg);
            core::ptr::with_exposed_provenance::<u32>((c.base + IOWIN) as usize).read_volatile()
        }
    }

    fn write(&self, chip: usize, reg: u32, value: u32) {
        let Some(c) = &self.chips[chip] else { return };
        // SAFETY: as `read`: the I/O APIC's two registers, under the lock;
        // they have no access to memory.
        unsafe {
            core::ptr::with_exposed_provenance_mut::<u32>((c.base + IOREGSEL) as usize)
                .write_volatile(reg);
            core::ptr::with_exposed_provenance_mut::<u32>((c.base + IOWIN) as usize)
                .write_volatile(value);
        }
    }

    fn pins(&self, chip: usize) -> u32 {
        self.chips[chip].as_ref().map_or(0, |c| c.pins)
    }
}

/// None until `route_isa` first runs; Err once bringing it up failed.
static STATE: IrqMutex<Option<Result<State, IoApicError>>> = IrqMutex::named("ioapic", None);

/// Brings the I/O APICs up: mapped, every entry masked, the 8259s
/// masked. Logs what it found.
fn bring_up() -> Result<State, IoApicError> {
    let (hhdm, _) = crate::boot::early_addresses().ok_or(IoApicError::Acpi(AcpiError::NoRsdp))?;
    let madt = acpi::read_ioapics(hhdm, crate::boot::early_rsdp()).map_err(IoApicError::Acpi)?;
    if madt.count == 0 {
        return Err(IoApicError::None);
    }
    let mut state = State { madt, chips: [const { None }; MAX_IOAPICS] };
    for (i, entry) in madt.apics().iter().enumerate() {
        let base =
            paging::map_mmio(u64::from(entry.address), 0x20).map_err(|_| IoApicError::Map)?;
        state.chips[i] = Some(Chip { base, pins: 0 });
        let version = state.read(i, REG_VERSION);
        let pins = ((version >> 16) & 0xff) + 1;
        if let Some(c) = state.chips[i].as_mut() {
            c.pins = pins;
        }
        for pin in 0..pins {
            state.write(i, REG_REDIRECTION + 2 * pin, ENTRY_MASKED);
            state.write(i, REG_REDIRECTION + 2 * pin + 1, 0);
        }
        crate::info!(
            "ioapic: I/O APIC {} at {:#x}: GSIs {} to {} (version {:#x}), all masked",
            entry.id,
            entry.address,
            entry.gsi_base,
            entry.gsi_base + pins - 1,
            version & 0xff
        );
    }
    for o in madt.overrides() {
        let r = madt.isa(o.source);
        crate::info!(
            "ioapic: the MADT routes ISA IRQ {} to GSI {} ({}, active {})",
            o.source,
            r.gsi,
            if r.level { "level" } else { "edge" },
            if r.active_low { "low" } else { "high" }
        );
    }
    if madt.dropped > 0 {
        crate::warn!(
            "ioapic: {} MADT entries beyond the {} I/O APICs and {} overrides kept",
            madt.dropped,
            MAX_IOAPICS,
            acpi::MAX_OVERRIDES
        );
    }
    // SAFETY: the 8259s' interrupt mask registers (OCW1 at 0x21 and
    // 0xa1): masking every line touches no memory, and nothing in gala
    // takes an interrupt through them.
    unsafe {
        Port::<u8>::new(0x21).write(0xff);
        Port::<u8>::new(0xa1).write(0xff);
    }
    crate::info!("ioapic: the 8259 PICs masked (the I/O APIC carries the ISA interrupts)");
    Ok(state)
}

/// Routes ISA interrupt `irq` to the boot CPU on vector
/// `ISA_VECTOR_BASE + irq`, handled by `handler` (which must end it with
/// `end_of_interrupt`); its entry stays masked until `set_enabled`.
pub fn route_isa(irq: u8, handler: interrupts::Handler) -> Result<Route, IoApicError> {
    if irq >= 16 {
        return Err(IoApicError::NotIsa(irq));
    }
    let destination = smp::boot_cpu_apic_id();
    if destination > 0xff {
        return Err(IoApicError::Destination(destination));
    }
    let mut guard = STATE.lock();
    if guard.is_none() {
        *guard = Some(bring_up());
    }
    let state = match guard.as_ref() {
        Some(Ok(s)) => s,
        Some(Err(e)) => return Err(*e),
        None => return Err(IoApicError::None),
    };
    let isa = state.madt.isa(irq);
    let (chip, pin) =
        state.madt.pin_of(isa.gsi, |i| state.pins(i)).ok_or(IoApicError::NoPin(isa.gsi))?;
    let vector = ISA_VECTOR_BASE + irq;
    interrupts::set_handler(vector, handler);
    let low = u32::from(vector)
        | if isa.active_low { ENTRY_ACTIVE_LOW } else { 0 }
        | if isa.level { ENTRY_LEVEL } else { 0 }
        | ENTRY_MASKED;
    state.write(chip, REG_REDIRECTION + 2 * pin + 1, destination << 24);
    state.write(chip, REG_REDIRECTION + 2 * pin, low);
    let route = Route {
        irq,
        gsi: isa.gsi,
        vector,
        ioapic: state.madt.apics()[chip].id,
        pin,
        level: isa.level,
        active_low: isa.active_low,
        overridden: isa.overridden,
        destination,
    };
    drop(guard);
    crate::info!("ioapic: {route} (masked until its driver enables it)");
    Ok(route)
}

/// Unmasks (`on`) or masks a routed interrupt's entry.
pub fn set_enabled(route: &Route, on: bool) {
    let guard = STATE.lock();
    let Some(Ok(state)) = guard.as_ref() else { return };
    let Some(chip) = state.madt.apics().iter().position(|a| a.id == route.ioapic) else { return };
    let reg = REG_REDIRECTION + 2 * route.pin;
    let low = state.read(chip, reg);
    state.write(chip, reg, if on { low & !ENTRY_MASKED } else { low | ENTRY_MASKED });
}

/// Ends a routed interrupt at the local APIC (edge or level: the local
/// APIC's EOI reaches the I/O APIC for a level one).
pub fn end_of_interrupt() {
    apic::eoi();
}

/// A PCI interrupt line (INTx) routed through the I/O APIC
/// (`route_line`): level-triggered and shareable, so its entry is masked
/// when it is delivered and unmasked by its driver once the device no
/// longer asserts it (`line_serviced`); otherwise a level line still
/// asserted after the EOI would be delivered again at once.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Line {
    pub gsi: u32,
    pub vector: u8,
    pub ioapic: u8,
    pub pin: u32,
    pub level: bool,
    pub active_low: bool,
    pub destination: u32,
}

impl fmt::Display for Line {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "GSI {} (I/O APIC {} pin {}), vector {:#x}, {}, active {}, to APIC id {}",
            self.gsi,
            self.ioapic,
            self.pin,
            self.vector,
            if self.level { "level" } else { "edge" },
            if self.active_low { "low" } else { "high" },
            self.destination
        )
    }
}

/// Drivers sharing one line at most.
const SHARERS: usize = 4;
/// Lines routed at most.
const LINES: usize = 16;

struct Routed {
    line: Line,
    chip: usize,
    callbacks: [Option<fn()>; SHARERS],
    taken: u64,
    /// Masked by `on_line` and not yet serviced.
    masked: bool,
}

/// The PCI lines routed. Lock order: ROUTED, then STATE (an entry is
/// masked and unmasked under ROUTED, so `masked` says the truth).
static ROUTED: IrqMutex<[Option<Routed>; LINES]> =
    IrqMutex::named("ioapic.lines", [const { None }; LINES]);

/// Routes GSI `gsi` (a PCI interrupt line, from the ACPI `_PRT`) to the
/// boot CPU; `callback` runs in its interrupt, after the entry is masked
/// and the interrupt ended. A line already routed (another function on
/// the same GSI) gains the callback and keeps its vector. Its entry stays
/// masked until `line_serviced`.
pub fn route_line(
    gsi: u32,
    level: bool,
    active_low: bool,
    callback: fn(),
) -> Result<Line, IoApicError> {
    let destination = smp::boot_cpu_apic_id();
    if destination > 0xff {
        return Err(IoApicError::Destination(destination));
    }
    let mut routed = ROUTED.lock();
    if let Some(r) = routed.iter_mut().flatten().find(|r| r.line.gsi == gsi) {
        let slot = r.callbacks.iter_mut().find(|c| c.is_none()).ok_or(IoApicError::Full(gsi))?;
        *slot = Some(callback);
        let line = r.line;
        drop(routed);
        crate::info!("ioapic: {line} shared by one more driver");
        return Ok(line);
    }
    let free = routed.iter().position(Option::is_none).ok_or(IoApicError::Full(gsi))?;
    let mut guard = STATE.lock();
    if guard.is_none() {
        *guard = Some(bring_up());
    }
    let state = match guard.as_ref() {
        Some(Ok(s)) => s,
        Some(Err(e)) => return Err(*e),
        None => return Err(IoApicError::None),
    };
    let (chip, pin) = state.madt.pin_of(gsi, |i| state.pins(i)).ok_or(IoApicError::NoPin(gsi))?;
    // An ISA interrupt's GSI keeps its ISA vector; any other borrows one
    // of the vectors MSIs are lent from.
    let vector = match (0..16u8).find(|&irq| state.madt.isa(irq).gsi == gsi) {
        Some(irq) => ISA_VECTOR_BASE + irq,
        None => super::msi::allocate(None).map_err(|_| IoApicError::NoVector)?.vector,
    };
    let line = Line {
        gsi,
        vector,
        ioapic: state.madt.apics()[chip].id,
        pin,
        level,
        active_low,
        destination,
    };
    routed[free] = Some(Routed {
        line,
        chip,
        callbacks: [Some(callback), None, None, None],
        taken: 0,
        masked: true,
    });
    interrupts::set_handler(vector, on_line);
    let low = u32::from(vector)
        | if active_low { ENTRY_ACTIVE_LOW } else { 0 }
        | if level { ENTRY_LEVEL } else { 0 }
        | ENTRY_MASKED;
    state.write(chip, REG_REDIRECTION + 2 * pin + 1, destination << 24);
    state.write(chip, REG_REDIRECTION + 2 * pin, low);
    drop(guard);
    drop(routed);
    crate::info!("ioapic: {line} (masked until its driver enables it)");
    Ok(line)
}

/// The ACPI SCI (the FADT's SCI_INT) routed to `callback`, masked until
/// `line_serviced`: SCI_INT is an ISA interrupt in the 8259's numbering,
/// which the MADT's override for it (if any) carries to its GSI, polarity
/// and trigger; with no override it is that GSI, level-triggered and
/// active low, as the specification has the SCI by default (ACPI 6.5,
/// 5.2.9: "a sharable, level, active low interrupt").
pub fn route_sci(sci_int: u16, callback: fn()) -> Result<Line, IoApicError> {
    let route = {
        let mut guard = STATE.lock();
        if guard.is_none() {
            *guard = Some(bring_up());
        }
        match guard.as_ref() {
            Some(Ok(s)) => (sci_int < 16).then(|| s.madt.isa(sci_int as u8)),
            Some(Err(e)) => return Err(*e),
            None => return Err(IoApicError::None),
        }
    };
    match route {
        Some(r) if r.overridden => route_line(r.gsi, r.level, r.active_low, callback),
        _ => route_line(u32::from(sci_int), true, true, callback),
    }
}

/// A routed line's interrupt: its entry masked (a level line), the
/// interrupt ended, every driver on it called.
fn on_line(frame: &mut interrupts::TrapFrame) {
    let vector = frame.vector as u8;
    let callbacks = {
        let mut routed = ROUTED.lock();
        let Some(r) = routed.iter_mut().flatten().find(|r| r.line.vector == vector) else {
            drop(routed);
            end_of_interrupt();
            return;
        };
        r.taken += 1;
        if r.line.level {
            r.masked = true;
            mask_pin(r.chip, r.line.pin, true);
        }
        r.callbacks
    };
    end_of_interrupt();
    for c in callbacks.into_iter().flatten() {
        c();
    }
}

/// Masks or unmasks entry `pin` of I/O APIC `chip` (under ROUTED).
fn mask_pin(chip: usize, pin: u32, masked: bool) {
    let guard = STATE.lock();
    let Some(Ok(state)) = guard.as_ref() else { return };
    let reg = REG_REDIRECTION + 2 * pin;
    let low = state.read(chip, reg);
    state.write(chip, reg, if masked { low | ENTRY_MASKED } else { low & !ENTRY_MASKED });
}

/// Unmasks a routed line if it is masked: its driver enabled it, or took
/// what the device asserted it for (a level line, masked when
/// delivered). Every driver calls it after each look at its device, so a
/// line masked by an interrupt that came after the look is unmasked by
/// the next one (a driver's waits look at the device before sleeping).
/// A line shared is unmasked by the first driver to look: one whose
/// device still asserts it takes it again at once.
pub fn line_serviced(line: &Line) {
    let mut routed = ROUTED.lock();
    let Some(r) = routed.iter_mut().flatten().find(|r| r.line.gsi == line.gsi) else { return };
    if r.masked {
        r.masked = false;
        mask_pin(r.chip, r.line.pin, false);
    }
}

/// The interrupts a routed line has taken.
pub fn line_taken(line: &Line) -> u64 {
    ROUTED.lock().iter().flatten().find(|r| r.line.gsi == line.gsi).map_or(0, |r| r.taken)
}
