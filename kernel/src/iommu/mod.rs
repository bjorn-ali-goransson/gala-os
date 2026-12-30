//! DMA remapping: AMD-Vi IOMMUs (AMD I/O Virtualization Technology
//! (IOMMU) Specification, document 48882) found through the firmware's
//! IVRS, brought up at boot with every device in passthrough, and the
//! DMA-mapping API drivers put their devices in a domain of their own
//! with (ARCHITECTURE "DMA remapping (AMD-Vi)").
//!
//! - One device table (65536 entries, 2 MiB) that every unit reads; each
//!   unit its own command buffer and event log (`amd::Unit`). Commands
//!   (invalidations, COMPLETION_WAIT) go to every unit.
//! - A device no driver attached is in passthrough (mode 0, reads and
//!   writes allowed: its addresses are physical). `attach` gives a
//!   device a domain: 4-level host page tables in which nothing is
//!   mapped; its driver's DMA memory is mapped into it as the memory is
//!   allocated (`arch::dma::DmaRegion::for_device`) and unmapped, the
//!   IOMMU's caches invalidated and the invalidation waited for, before
//!   the memory goes back to the allocator. I/O addresses are physical
//!   ones (an identity mapping): the domain decides which pages the
//!   device reaches, not where they appear to it, so drivers program
//!   the same addresses with or without an IOMMU.
//! - Which unit serves a device and the id its requests carry come from
//!   the IVRS's device entries (`ivrs`): a device behind a conventional
//!   PCI bridge reaches the IOMMU with its alias's id, so its domain is
//!   set on that id (and on its own), and devices sharing an alias share
//!   a domain. A device no unit's entries name is left in passthrough.
//!   The IVMD ranges that apply to a device are mapped one to one into
//!   its domain when it is given one.
//! - Events (IO_PAGE_FAULT and the rest) are read from each unit's log by
//!   the `iommu` thread, woken by the unit's MSI (its PCI function's MSI
//!   capability, EventIntEn), or every `POLL_MS` where a unit's interrupt
//!   could not be set up; and by `poll` (a test waiting for one, the
//!   state dump); and logged (`iommu: fault: ...`).
//! - Interrupts of a translated device are remapped: its domain has an
//!   interrupt remapping table (64 entries, `format::IRT_ENTRIES`) that
//!   its device table entries name (IV, IntCtl remapped), and each MSI or
//!   MSI-X message the kernel routes for it (`arch::msix`) is an entry
//!   there (`remap_interrupt`): the device is programmed with the entry's
//!   index, not a vector, so it raises only the vectors it was given; a
//!   message the table does not hold is refused and logged as an
//!   IO_PAGE_FAULT with the interrupt flag. A device in passthrough, the
//!   I/O APIC and the HPET (the IVRS's special entries), and the IOMMU's
//!   own MSI (never remapped, as the specification says) pass as they are
//!   (IV clear). `iommu=nointremap` leaves every entry's IV clear, as
//!   does an IVRS that names no I/O APIC (`ivrs::names_ioapic`).

pub mod amd;
pub mod format;
pub mod ivrs;

use crate::arch::dma::DmaRegion;
use crate::arch::msix::Msi;
use crate::arch::pci::Function;
use crate::boot::acpi::Ivrs;
use crate::mm::heap::TryVec;
use crate::sync::IrqMutex;
use alloc::boxed::Box;
use alloc::vec::Vec;
use core::fmt;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use format::{Bdf, Command, Dte, Event, FaultFlags, TableMemory};

/// The passthrough domain every device starts in.
const PASSTHROUGH_DOMAIN: u16 = 1;
/// The first translated domain's id (slot 0 of `State::domains`).
const FIRST_DOMAIN: u16 = 2;
/// Translated domains at most (one per attached device).
const MAX_DOMAINS: usize = 64;
/// How often the `iommu` thread reads the event logs when a unit's
/// interrupt could not be set up.
const POLL_MS: u64 = 100;
/// Devices sharing one domain at most (those behind one bridge, whose
/// requests carry the same alias).
const MAX_MEMBERS: usize = 8;
/// The events one `poll` logs; more wait for the next.
const POLL_BATCH: usize = 32;

/// What `iommu=` asks for of DMA (a comma list: `off`, `pt`, and
/// `nointremap` for interrupts, `intremap`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// `iommu=off`: found, not enabled.
    Off,
    /// `iommu=pt`: enabled, every device in passthrough (no domains).
    Passthrough,
    /// The default: enabled, drivers that ask put their devices in
    /// translated domains.
    Translate,
}

impl Mode {
    pub fn parse(value: Option<&str>) -> Self {
        let words = value.unwrap_or("").split(',');
        let mut mode = Mode::Translate;
        for w in words {
            match w {
                "off" => mode = Mode::Off,
                "pt" => mode = Mode::Passthrough,
                _ => {}
            }
        }
        mode
    }
}

/// Whether `iommu=` leaves translated devices' interrupts remapped (the
/// default) or not (`nointremap`).
pub fn intremap_wanted(value: Option<&str>) -> bool {
    !value.unwrap_or("").split(',').any(|w| w == "nointremap")
}

/// A translated domain, by id and the generation of its slot (a handle
/// to a domain freed since is told apart from its slot's next one).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DomainRef {
    id: u16,
    generation: u32,
}

impl DomainRef {
    pub fn id(self) -> u16 {
        self.id
    }
}

/// A device fault the event log reported.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fault {
    pub device: u16,
    pub domain: u16,
    pub address: u64,
    pub flags: FaultFlags,
}

struct Domain {
    generation: u32,
    /// Its interrupt remapping table (`format::IRT_ENTRIES` entries; none
    /// with `iommu=nointremap`), named by its devices' entries.
    irt: Option<DmaRegion>,
    /// The entries in use (bit `i`: IRTE `i`), and by which device for
    /// the log.
    irtes: u64,
    irte_devices: [u16; format::IRT_ENTRIES],
    /// Interrupts remapped through it over its life.
    remapped_total: u64,
    /// The id its devices' requests carry (the device table entry that
    /// names it; an alias's for devices behind a conventional bridge).
    requester: u16,
    /// The devices attached to it (their own ids).
    members: [Option<u16>; MAX_MEMBERS],
    /// The last device to leave it while its driver's memory was still
    /// mapped: it stays in the domain until that is unmapped.
    leaving: Option<u16>,
    /// The driver that attached it first (`pci::claimed`), for the log.
    owner: &'static str,
    root: DmaRegion,
    tables: Vec<DmaRegion>,
    /// Pages its drivers mapped now.
    pages: u64,
    /// Pages of IVMD ranges mapped one to one into it.
    unity_pages: u64,
    /// Pages mapped and unmapped over its life.
    mapped_total: u64,
    unmapped_total: u64,
}

struct State {
    units: Vec<amd::Unit>,
    device_table: DmaRegion,
    mode: Mode,
    /// Why translated devices' interrupts are not remapped, if so
    /// (`iommu=nointremap`, or an IVRS that names no I/O APIC).
    intremap_off: Option<&'static str>,
    /// What the firmware said: which unit serves which device, aliases,
    /// IVMD ranges.
    ivrs: Box<Ivrs>,
    /// The units' MSIs routed (one per unit whose interrupt is set up).
    msis: Vec<Msi>,
    /// Why no device is translated although `mode` asks (an IVRS gala
    /// does not read whole), if so.
    refuse: Option<&'static str>,
    domains: Vec<Option<Domain>>,
    generation: u32,
    events: u64,
    faults: u64,
    /// Of `faults`, the interrupts a device's table refused.
    interrupt_faults: u64,
    overflows: u64,
    last_fault: Option<Fault>,
    /// A unit stopped answering: nothing is mapped or freed through it
    /// any more (the frames involved are kept).
    stalled: Option<amd::Error>,
}

static STATE: IrqMutex<Option<State>> = IrqMutex::named("iommu", None);

/// The page tables of one domain, for `format`'s walk.
struct TablesMut<'a> {
    root: &'a mut DmaRegion,
    tables: &'a mut Vec<DmaRegion>,
}

impl TableMemory for TablesMut<'_> {
    fn alloc_table(&mut self) -> Option<u64> {
        let table = DmaRegion::new(4096)?;
        let phys = table.phys();
        self.tables.try_push(table).ok()?;
        Some(phys)
    }

    fn read(&self, table: u64, index: usize) -> u64 {
        if self.root.phys() == table {
            return self.root.read::<u64>(index * 8);
        }
        self.tables.iter().find(|t| t.phys() == table).map_or(0, |t| t.read::<u64>(index * 8))
    }

    fn write(&mut self, table: u64, index: usize, value: u64) {
        if self.root.phys() == table {
            self.root.write(index * 8, value);
        } else if let Some(t) = self.tables.iter_mut().find(|t| t.phys() == table) {
            t.write(index * 8, value);
        }
    }
}

impl State {
    /// The translation half of `device`'s entry (its first two
    /// quadwords); the interrupt half is `write_interrupts`'.
    fn write_dte(&mut self, device: u16, dte: Dte) {
        let q = dte.encode();
        let at = usize::from(device) * format::DTE_BYTES;
        // The second quadword (the domain) before the first (valid, mode,
        // root): an entry read between the writes is the old mode with
        // the new domain, never a new root with an old domain.
        self.device_table.write(at + 8, q[1]);
        self.device_table.write(at, q[0]);
    }

    /// The interrupt half of `device`'s entry: one 64-bit write of its
    /// third quadword, which holds every interrupt field (2.2.2.2); the
    /// caller invalidates the entry and its interrupt table.
    fn write_interrupts(&mut self, device: u16, interrupts: format::Interrupts) {
        let at = usize::from(device) * format::DTE_BYTES + 16;
        self.device_table.write(at, interrupts.encode());
    }

    /// `commands` on every unit, then a COMPLETION_WAIT on each: when it
    /// returns Ok they have all completed.
    fn broadcast(&mut self, commands: &[Command]) -> Result<(), amd::Error> {
        if let Some(e) = self.stalled {
            return Err(e);
        }
        for unit in self.units.iter_mut() {
            let done =
                commands.iter().try_for_each(|c| unit.command(*c)).and_then(|()| unit.wait());
            if let Err(e) = done {
                crate::warn!("iommu: {:#x}: stopped answering commands: {e:?}", unit.base);
                self.stalled = Some(e);
                return Err(e);
            }
        }
        Ok(())
    }

    fn domain_mut(&mut self, d: DomainRef) -> Option<&mut Domain> {
        let slot = usize::from(d.id.checked_sub(FIRST_DOMAIN)?);
        self.domains.get_mut(slot)?.as_mut().filter(|dom| dom.generation == d.generation)
    }

    fn owner_of(&self, domain: u16) -> &'static str {
        domain
            .checked_sub(FIRST_DOMAIN)
            .and_then(|s| self.domains.get(usize::from(s)))
            .and_then(|d| d.as_ref())
            .map_or(if domain == PASSTHROUGH_DOMAIN { "passthrough" } else { "no domain" }, |d| {
                d.owner
            })
    }
}

/// The units the IVRS lists, once each (an IOMMU is described by one
/// block per IVHD type).
fn units_of(ivrs: &Ivrs) -> [Option<u64>; crate::boot::acpi::MAX_IVHD] {
    let mut out = [None; crate::boot::acpi::MAX_IVHD];
    let mut n = 0;
    for iommu in ivrs.iommus.iter().flatten() {
        if iommu.base != 0 && !out.iter().flatten().any(|b| *b == iommu.base) {
            out[n] = Some(iommu.base);
            n += 1;
        }
    }
    out
}

/// Logs what the IVRS says and brings its IOMMUs up as `mode` asks
/// (`iommu=`): every device in passthrough, translation on, each unit's
/// event log on its interrupt (or polled); translated devices'
/// interrupts remapped unless `intremap` is false (`iommu=nointremap`)
/// or the IVRS names no I/O APIC.
pub fn init(table: Option<&'static [u8]>, mode: Mode, intremap: bool) {
    let Some(table) = table else {
        crate::info!("iommu: no IVRS: no AMD-Vi IOMMU the firmware tells of");
        return;
    };
    let Ok(mut ivrs) = crate::mm::heap::try_box(Ivrs::default()) else {
        crate::warn!("iommu: no memory to read the IVRS into: devices' DMA is not remapped");
        return;
    };
    if crate::boot::acpi::parse_ivrs_into(table, &mut ivrs).is_none() {
        crate::warn!(
            "iommu: the IVRS ({} bytes) does not parse (a block past its end): devices' DMA is not remapped",
            table.len()
        );
        return;
    }
    for iommu in ivrs.iommus.iter().flatten() {
        crate::info!(
            "iommu: AMD-Vi at {:#x} (IVRS block type {:#x}, flags {:#x}): PCI function {} of segment {}, its capability at {:#x}, {} device entries{}",
            iommu.base,
            iommu.block_type,
            iommu.flags,
            Bdf(iommu.device_id),
            iommu.segment,
            iommu.capability_offset,
            iommu.device_entries,
            if iommu.used { " (read)" } else { " (another block of the unit's is read)" }
        );
    }
    log_devices(&ivrs);
    crate::info!(
        "iommu: IVRS: {} IOMMU block(s), {} memory block(s), {}-bit physical addresses, {}",
        ivrs.ivhd_blocks,
        ivrs.ivmd_blocks,
        ivrs.physical_bits(),
        VirtualBits(ivrs.virtual_bits())
    );
    if usize::from(ivrs.ivhd_blocks) > ivrs.iommus.len() {
        crate::warn!(
            "iommu: IVRS: {} IOMMU blocks, the first {} kept: the units of the others stay off",
            ivrs.ivhd_blocks,
            ivrs.iommus.len()
        );
    }
    if ivrs.devices_dropped > 0 || ivrs.malformed > 0 {
        crate::warn!(
            "iommu: IVRS: {} device entries not kept (room for {}), {} that make no sense: the devices they name are left in passthrough",
            ivrs.devices_dropped,
            ivrs.devices.len(),
            ivrs.malformed
        );
    }
    if usize::from(ivrs.ivmd_blocks) > ivrs.memory.len() {
        crate::warn!(
            "iommu: IVRS: {} memory blocks, the first {} kept: no device is given a domain",
            ivrs.ivmd_blocks,
            ivrs.memory.len()
        );
    }
    if mode == Mode::Off {
        crate::info!("iommu: not enabled (iommu=off): devices' DMA is not remapped");
        return;
    }
    let refused = refusal(&ivrs);
    let specials = Specials(special_devices(&ivrs));
    let intremap_off = match (intremap, ivrs::names_ioapic(&ivrs)) {
        (false, _) => Some("iommu=nointremap"),
        // The specification has the IVRS name every I/O APIC (a special
        // entry: its interrupts reach the unit with that id); an IVRS
        // that names none describes no interrupt remapping. Measured:
        // QEMU's amd-iommu lists its I/O APIC only with intremap=on, and
        // without it does not remap (WORKFLOW).
        (true, false) => Some("the IVRS names no I/O APIC (special entry)"),
        (true, true) => None,
    };
    match bring_up(ivrs, mode, intremap_off) {
        Ok((units, polled)) => {
            let (sep, why) = match (mode, refused) {
                (Mode::Passthrough, _) => ("; none will: ", "iommu=pt"),
                (_, Some(why)) => ("; none will: ", why),
                _ => ("", ""),
            };
            crate::info!(
                "iommu: translation on ({units} unit(s)): every device in passthrough (domain {PASSTHROUGH_DOMAIN}) until its driver gives it a domain{sep}{why}"
            );
            match (intremap_off, mode, refused) {
                (None, Mode::Translate, None) => crate::info!(
                    "iommu: interrupt remapping on: each translated device's MSIs through its domain's table ({} entries; IV set, IntCtl remapped, no pass bit), every other device's unmapped (IV clear){specials}",
                    format::IRT_ENTRIES
                ),
                (Some(why), ..) => crate::info!(
                    "iommu: interrupt remapping off ({why}): every device's MSIs pass as they are (IV clear){specials}"
                ),
                _ => crate::info!(
                    "iommu: interrupt remapping off: no device is translated; every device's MSIs pass as they are (IV clear){specials}"
                ),
            }
            if let Err(e) = crate::sched::spawn("iommu", event_thread, usize::from(polled)) {
                crate::warn!(
                    "iommu: no event thread ({e:?}): faults are read only when something polls"
                );
            }
        }
        Err(why) => {
            crate::warn!("iommu: not enabled: {why}; devices' DMA is not remapped");
        }
    }
}

/// A line per device entry of the blocks read: which unit serves which
/// device ids, and the aliases.
fn log_devices(ivrs: &Ivrs) {
    for d in ivrs.devices.iter().flatten() {
        let unit = ivrs.iommus.get(usize::from(d.block)).copied().flatten().map_or(0, |u| u.base);
        let ids = Ids(d.first, d.last);
        let kind = ivrs::Kind(d.kind);
        match d.alias {
            Some(alias) => crate::info!(
                "iommu: {unit:#x} serves {ids} ({kind}): their requests carry {}'s id (behind a bridge)",
                Bdf(alias)
            ),
            None => crate::info!(
                "iommu: {unit:#x} serves {ids} ({kind}; DTE setting {:#04x}{})",
                d.setting,
                if d.extended >> 31 != 0 { ", ATS disabled" } else { "" }
            ),
        }
    }
    for m in ivrs.memory.iter().flatten() {
        crate::info!(
            "iommu: IVMD (type {:#x}, flags {:#x}: {}) for {}: {:#x}, {:#x} bytes",
            m.block_type,
            m.flags,
            Rule(ivrs::rule(m)),
            Ids(m.first, m.last),
            m.start,
            m.length
        );
    }
}

/// The IVRS's special devices (variety 1, an I/O APIC; 2, the HPET):
/// (id, variety, handle), the first four.
fn special_devices(ivrs: &Ivrs) -> [Option<(u16, u8, u8)>; 4] {
    let mut out = [None; 4];
    let specials = ivrs.devices.iter().flatten().filter_map(|d| match d.kind {
        crate::boot::acpi::DeviceEntryKind::Special { variety, handle } => {
            Some((d.first, variety, handle))
        }
        _ => None,
    });
    for (slot, s) in out.iter_mut().zip(specials) {
        *slot = Some(s);
    }
    out
}

/// The special devices for the interrupt remapping line: their
/// interrupts are the kernel's own (an I/O APIC's redirection entries,
/// the HPET's), left unmapped.
struct Specials([Option<(u16, u8, u8)>; 4]);

impl fmt::Display for Specials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut any = false;
        for (id, variety, handle) in self.0.iter().flatten() {
            let what = match variety {
                1 => "I/O APIC",
                2 => "HPET",
                _ => "special device",
            };
            write!(
                f,
                "{} {what} {handle} at {}",
                if any { "," } else { "; unmapped too:" },
                Bdf(*id)
            )?;
            any = true;
        }
        if !any {
            f.write_str("; the IVRS names no I/O APIC or HPET")?;
        }
        Ok(())
    }
}

/// Device ids `first` to `last` for the log.
struct Ids(u16, u16);

impl fmt::Display for Ids {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match (self.0, self.1) {
            (0, 0xffff) => f.write_str("every device"),
            (a, b) if a == b => write!(f, "{}", Bdf(a)),
            (a, b) => write!(f, "{}-{}", Bdf(a), Bdf(b)),
        }
    }
}

struct Rule(ivrs::MemoryRule);

impl fmt::Display for Rule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            ivrs::MemoryRule::Identity { write: true } => {
                f.write_str("mapped one to one, read and write")
            }
            ivrs::MemoryRule::Identity { write: false } => f.write_str("mapped one to one, read"),
            ivrs::MemoryRule::Never => f.write_str("never mapped"),
            ivrs::MemoryRule::Invalid => f.write_str("Unity without IR or IW: ignored"),
        }
    }
}

/// Why no device may be translated on this machine, if so: more IVMD
/// blocks than gala keeps (one of those it did not keep may be a range a
/// device must reach).
fn refusal(ivrs: &Ivrs) -> Option<&'static str> {
    (usize::from(ivrs.ivmd_blocks) > ivrs.memory.len())
        .then_some("the IVRS has more memory definition blocks (IVMD) than gala keeps")
}

/// Why bring-up stopped.
enum BringUpError {
    NoMemory,
    Unit(u64, amd::Error),
}

impl fmt::Display for BringUpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BringUpError::NoMemory => {
                write!(f, "no memory for the device table (2 MiB contiguous)")
            }
            BringUpError::Unit(base, e) => write!(f, "the unit at {base:#x}: {e:?}"),
        }
    }
}

/// Brings every unit up; how many, and whether a unit's event log is
/// polled (its interrupt could not be set up).
fn bring_up(
    ivrs: Box<Ivrs>,
    mode: Mode,
    intremap_off: Option<&'static str>,
) -> Result<(usize, bool), BringUpError> {
    let mut device_table =
        DmaRegion::new(format::DEVICE_TABLE_BYTES).ok_or(BringUpError::NoMemory)?;
    // Every entry passthrough with its interrupts unmapped (the third
    // and fourth quadwords zero, as the region is).
    let pt = Dte::Passthrough { domain: PASSTHROUGH_DOMAIN }.encode();
    for device in 0..format::DEVICE_IDS {
        for (i, q) in pt.iter().enumerate() {
            device_table.write(device * format::DTE_BYTES + 8 * i, *q);
        }
    }
    let mut units = Vec::new();
    for base in units_of(&ivrs).into_iter().flatten() {
        let unit = amd::Unit::new(base).map_err(|e| BringUpError::Unit(base, e))?;
        units.try_push(unit).map_err(|_| BringUpError::NoMemory)?;
    }
    let mut domains = Vec::new();
    for _ in 0..MAX_DOMAINS {
        domains.try_push(None).map_err(|_| BringUpError::NoMemory)?;
    }
    let mut kept = Vec::new();
    // Room for every unit first: one enabled is never dropped unseen.
    kept.try_reserve_exact(units.len()).map_err(|_| BringUpError::NoMemory)?;
    let mut failed = None;
    for mut unit in units {
        if failed.is_some() {
            continue;
        }
        unit.enable(&device_table);
        match settle(&mut unit) {
            Ok(took) => {
                let (commands, events) = unit.running();
                crate::info!(
                    "iommu: {:#x}: enabled: {}; device table at {:#x} ({} entries, all passthrough), command buffer at {:#x}, event log at {:#x} ({} entries each); COMPLETION_WAIT answered in {} us; command buffer {}, event log {}",
                    unit.base,
                    unit.features,
                    device_table.phys(),
                    format::DEVICE_IDS,
                    unit.commands_phys(),
                    unit.events_phys(),
                    1 << format::RING_ENTRIES_LOG2,
                    took / 1000,
                    if commands { "running" } else { "NOT running" },
                    if events { "running" } else { "NOT running" },
                );
            }
            Err(e) => failed = Some(BringUpError::Unit(unit.base, e)),
        }
        let _ = kept.try_push(unit);
    }
    if let Some(e) = failed {
        // Off again before the device table is freed.
        for unit in kept.iter_mut() {
            unit.disable();
        }
        return Err(e);
    }
    let count = kept.len();
    let mut msis = Vec::new();
    let mut polled = false;
    msis.try_reserve_exact(kept.len()).map_err(|_| BringUpError::NoMemory)?;
    for unit in kept.iter_mut() {
        match route_interrupt(&ivrs, unit) {
            Ok(msi) => {
                unit.set_event_interrupt(true);
                crate::info!(
                    "iommu: {:#x}: event log on its interrupt: MSI vector {:#x} on APIC id {} (PCI function {}, MSI capability at {:#x})",
                    unit.base,
                    msi.message.vector,
                    msi.message.destination,
                    msi_function(&ivrs, unit.base).map_or(Bdf(0), Bdf),
                    msi.offset()
                );
                let _ = msis.try_push(msi);
            }
            Err(why) => {
                polled = true;
                crate::warn!(
                    "iommu: {:#x}: event log polled every {POLL_MS} ms: its interrupt {why}",
                    unit.base
                );
            }
        }
    }
    *STATE.lock() = Some(State {
        units: kept,
        device_table,
        mode,
        intremap_off,
        refuse: refusal(&ivrs),
        ivrs,
        msis,
        domains,
        generation: 0,
        events: 0,
        faults: 0,
        interrupt_faults: 0,
        overflows: 0,
        last_fault: None,
        stalled: None,
    });
    Ok((count, polled))
}

/// The PCI function (its id) of the unit at `base`, from the block read
/// for it.
fn msi_function(ivrs: &Ivrs, base: u64) -> Option<u16> {
    ivrs.iommus.iter().flatten().find(|u| u.base == base && u.used).map(|u| u.device_id)
}

/// The unit's MSI routed to a vector whose interrupt wakes the event
/// thread; why not, if not.
fn route_interrupt(ivrs: &Ivrs, unit: &amd::Unit) -> Result<Msi, &'static str> {
    let id = msi_function(ivrs, unit.base).ok_or("has no PCI function the IVRS names")?;
    let mut function = None;
    crate::arch::pci::for_each(|f| {
        if bdf(f) == id && function.is_none() {
            function = Some(*f);
        }
    });
    let function = function.ok_or("has no PCI function on the bus (the IVRS's is not there)")?;
    crate::arch::pci::claim(function.address, "iommu");
    Msi::new(&function, Some(on_event_interrupt)).map_err(|e| match e {
        crate::arch::msix::MsixError::NoCapability => "has no MSI capability",
        _ => "has no vector to signal (none lent)",
    })
}

/// The event thread, once it runs (its id + 1; 0 before).
static EVENT_THREAD: AtomicUsize = AtomicUsize::new(0);
/// A unit interrupted since the event thread last looked.
static EVENT_PENDING: AtomicBool = AtomicBool::new(false);
/// The units' event-log interrupts taken.
static EVENT_INTERRUPTS: AtomicU64 = AtomicU64::new(0);

/// A unit's MSI: an entry in its event log (or an overflow). Counted, and
/// the event thread woken to read it (no lock taken here).
fn on_event_interrupt() {
    EVENT_INTERRUPTS.fetch_add(1, Ordering::Relaxed);
    EVENT_PENDING.store(true, Ordering::Release);
    let thread = EVENT_THREAD.load(Ordering::Acquire);
    if thread != 0 {
        crate::sched::wake(crate::sched::ThreadId::from_raw(thread - 1));
    }
}

/// The event-log interrupts taken, none when the logs are polled (a
/// unit's interrupt could not be set up) or no unit is up.
pub fn event_interrupts() -> Option<u64> {
    let guard = STATE.lock();
    let state = guard.as_ref()?;
    let all = !state.units.is_empty() && state.units.iter().all(|u| u.event_interrupt());
    all.then(|| EVENT_INTERRUPTS.load(Ordering::Relaxed))
}

/// Drops whatever a unit just enabled cached before (a kernel before a
/// handover left it on): everything, or every function on the bus and
/// the passthrough domain's pages; waited for, and the command head
/// checked. How long the wait took.
fn settle(unit: &mut amd::Unit) -> Result<u64, amd::Error> {
    if unit.features.invalidate_all() {
        unit.command(Command::InvalidateAll)?;
    } else {
        let mut result = Ok(());
        crate::arch::pci::for_each(|f| {
            if result.is_ok() {
                result = unit.command(Command::InvalidateDeviceEntry { device: bdf(f) });
            }
        });
        result?;
        unit.command(Command::InvalidateDomainPages { domain: PASSTHROUGH_DOMAIN })?;
    }
    let took = unit.wait()?;
    unit.check_head()?;
    Ok(took)
}

/// A function's 16-bit device id (bus, device, function).
pub fn bdf(f: &Function) -> u16 {
    u16::from(f.address.bus) << 8 | u16::from(f.address.device) << 3 | u16::from(f.address.function)
}

/// The id `function`'s requests reach its IOMMU with (its own, or its
/// alias's behind a bridge), if a unit the IVRS lists serves it.
pub fn requester(function: &Function) -> Option<u16> {
    let guard = STATE.lock();
    ivrs::serving(&guard.as_ref()?.ivrs, bdf(function)).map(|s| s.requester)
}

/// A device in a translated domain of its own, for as long as its driver
/// keeps this: dropped, the device goes back to passthrough and the
/// domain's tables are freed. The driver stops the device (reset) and
/// drops the memory it mapped first.
pub struct Attachment {
    domain: DomainRef,
    device: u16,
}

impl Attachment {
    pub fn domain(&self) -> DomainRef {
        self.domain
    }
}

impl Drop for Attachment {
    fn drop(&mut self) {
        detach(self.domain, self.device);
    }
}

/// Puts `function` in a translated domain of its own in which nothing is
/// mapped yet but the IVMD ranges that apply to it; none when no IOMMU
/// translates (or `iommu=pt`, or no unit the IVRS lists serves the
/// device, or no memory), the device then left in passthrough. A device
/// whose requests carry another id (an alias: behind a conventional PCI
/// bridge) gets the domain on that id, and joins the domain another
/// device with the same alias was given. Each outcome is logged with the
/// device's domain.
pub fn attach(function: &Function) -> Option<Attachment> {
    let device = bdf(function);
    let owner = crate::arch::pci::claimed(function.address).unwrap_or("a driver");
    let name = Named(device, function.vendor, function.device, owner);
    let mut guard = STATE.lock();
    let state = guard.as_mut()?;
    let served = ivrs::serving(&state.ivrs, device);
    let why = match (state.mode, state.refuse, state.stalled, served) {
        (Mode::Passthrough, ..) => Some("iommu=pt"),
        (_, Some(why), ..) => Some(why),
        (_, _, Some(_), _) => Some("a unit stopped answering commands"),
        (.., None) => Some(
            "no IOMMU serves it (no IVRS device entry names it): its DMA is not remapped whatever its entry says",
        ),
        _ => None,
    };
    let (Some(served), None) = (served, why) else {
        drop(guard);
        crate::info!(
            "iommu: {name}: passthrough (domain {PASSTHROUGH_DOMAIN}): {}",
            why.unwrap_or("")
        );
        return None;
    };
    let requester = served.requester;
    if let Some(at) = state
        .domains
        .iter()
        .position(|d| d.as_ref().is_some_and(|d| d.members.contains(&Some(device))))
    {
        drop(guard);
        crate::warn!(
            "iommu: {name}: attached already (domain {}): a second attachment is not given",
            FIRST_DOMAIN as usize + at
        );
        return None;
    }
    let shared =
        state.domains.iter().position(|d| d.as_ref().is_some_and(|d| d.requester == requester));
    let slot = match shared {
        Some(slot) => slot,
        None => {
            let Some(slot) = state.domains.iter().position(|d| d.is_none()) else {
                drop(guard);
                crate::warn!("iommu: {name}: passthrough: all {MAX_DOMAINS} domains in use");
                return None;
            };
            let Some(root) = DmaRegion::new(4096) else {
                drop(guard);
                crate::warn!("iommu: {name}: passthrough: no memory for its page table");
                return None;
            };
            let irt = if state.intremap_off.is_none() {
                let Some(t) = DmaRegion::new(format::IRT_ENTRIES * format::IRTE_BYTES) else {
                    drop(guard);
                    crate::warn!(
                        "iommu: {name}: passthrough: no memory for its interrupt remapping table"
                    );
                    return None;
                };
                Some(t)
            } else {
                None
            };
            state.generation = state.generation.wrapping_add(1);
            state.domains[slot] = Some(Domain {
                generation: state.generation,
                irt,
                irtes: 0,
                irte_devices: [0; format::IRT_ENTRIES],
                remapped_total: 0,
                requester,
                members: [None; MAX_MEMBERS],
                leaving: None,
                owner,
                root,
                tables: Vec::new(),
                pages: 0,
                unity_pages: 0,
                mapped_total: 0,
                unmapped_total: 0,
            });
            slot
        }
    };
    let id = FIRST_DOMAIN + slot as u16;
    let ivrs: &Ivrs = &state.ivrs;
    let d = state.domains[slot].as_mut()?;
    let others = d.members;
    let Some(member) = d.members.iter_mut().find(|m| m.is_none()) else {
        drop(guard);
        crate::warn!(
            "iommu: {name}: its requests carry {}'s id, whose domain {id} has {MAX_MEMBERS} devices already: it reaches what they were given",
            Bdf(requester)
        );
        return None;
    };
    *member = Some(device);
    // A device that left with its memory still mapped kept the domain
    // on its own id too: off it now that another holds the domain (the
    // last to leave is the one `teardown` resets).
    let stale = d.leaving.take().filter(|l| *l != device && *l != requester);
    let domain = DomainRef { id, generation: d.generation };
    let root_phys = d.root.phys();
    let irt_phys = d.irt.as_ref().map(DmaRegion::phys);
    let unity = map_memory_blocks(d, ivrs, device, requester);
    if let Err(e) = unity.result
        && shared.is_none()
    {
        // Never in the device table: freed at once.
        state.domains[slot] = None;
        drop(guard);
        crate::warn!("iommu: {name}: passthrough: its IVMD ranges could not be mapped ({e:?})");
        return None;
    }
    let dte = Dte::Translated { domain: id, root: root_phys, levels: format::LEVELS };
    let interrupts = irt_phys.map_or(format::Interrupts::Unmapped, |table| {
        format::Interrupts::Remapped { table, entries_log2: format::IRT_ENTRIES_LOG2 }
    });
    // The alias's entry is the one the IOMMU reads for the device's
    // requests (measured on QEMU: WORKFLOW); its own is set too, so that
    // a request a bridge forwards with the device's own id (PCI-X keeps
    // it) is confined the same way. Its interrupts go through the
    // domain's table on both ids too (the interrupt half of an entry is
    // one quadword: one write, which turns IV on last, 2.2.2.2).
    state.write_dte(requester, dte);
    state.write_dte(device, dte);
    state.write_interrupts(requester, interrupts);
    state.write_interrupts(device, interrupts);
    if let Some(l) = stale {
        state.write_dte(l, Dte::Passthrough { domain: PASSTHROUGH_DOMAIN });
        state.write_interrupts(l, format::Interrupts::Unmapped);
    }
    let stale_or_device = stale.unwrap_or(device);
    let state_off = state.intremap_off;
    let result = state.broadcast(&[
        Command::InvalidateDeviceEntry { device: requester },
        Command::InvalidateDeviceEntry { device },
        Command::InvalidateDeviceEntry { device: stale_or_device },
        Command::InvalidateDomainPages { domain: id },
        // What a unit cached of an earlier table on these ids.
        Command::InvalidateInterruptTable { device: requester },
        Command::InvalidateInterruptTable { device },
        Command::InvalidateInterruptTable { device: stale_or_device },
    ]);
    drop(guard);
    let route = Route(served, device);
    let shared_with = Members(others);
    let remap = InterruptLine(irt_phys, state_off);
    match (result, shared) {
        (Ok(()), None) => crate::info!(
            "iommu: {name}: domain {id}: translated ({}-level tables at {root_phys:#x}), {route}{unity}: its DMA reaches only what its driver maps{remap}",
            format::LEVELS
        ),
        (Ok(()), Some(_)) => crate::info!(
            "iommu: {name}: domain {id}, shared with {shared_with}: {route}{unity}: its DMA reaches what their drivers map too{remap}"
        ),
        (Err(e), _) => {
            // Left as written: the frames of its tables are kept.
            crate::warn!("iommu: {name}: domain {id} not confirmed: {e:?}");
        }
    }
    if let Err(e) = unity.result
        && shared.is_some()
    {
        crate::warn!("iommu: {name}: its IVMD ranges not all mapped into domain {id} ({e:?})");
    }
    Some(Attachment { domain, device })
}

/// A translated device's interrupts, for its attach line: its table, or
/// why it has none.
struct InterruptLine(Option<u64>, Option<&'static str>);

impl fmt::Display for InterruptLine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            Some(table) => write!(
                f,
                "; its interrupts remapped through the table at {table:#x} ({} entries, none in use yet): it raises only the vectors routed for it",
                format::IRT_ENTRIES
            ),
            None => write!(
                f,
                "; its interrupts not remapped ({})",
                self.1.unwrap_or("its domain has no interrupt table")
            ),
        }
    }
}

/// What the IVMD ranges for a device came to.
struct Unity {
    ranges: u32,
    pages: u64,
    ignored: u32,
    result: Result<(), MapError>,
}

impl fmt::Display for Unity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.ranges > 0 {
            write!(f, "; {} IVMD range(s) mapped one to one ({} pages)", self.ranges, self.pages)?;
        }
        if self.ignored > 0 {
            write!(f, "; {} IVMD block(s) ignored (Unity without IR or IW)", self.ignored)?;
        }
        Ok(())
    }
}

/// Maps the IVMD ranges for `device` (requests as `requester`) into `d`
/// one to one; a page mapped already (the range of a device that shares
/// the domain) is left as it is.
fn map_memory_blocks(d: &mut Domain, ivrs: &Ivrs, device: u16, requester: u16) -> Unity {
    let mut out = Unity { ranges: 0, pages: 0, ignored: 0, result: Ok(()) };
    let root = d.root.phys();
    let mut mem = TablesMut { root: &mut d.root, tables: &mut d.tables };
    for (m, rule) in ivrs::memory_for(ivrs, device, requester) {
        let write = match rule {
            ivrs::MemoryRule::Identity { write } => write,
            ivrs::MemoryRule::Never => continue,
            ivrs::MemoryRule::Invalid => {
                out.ignored += 1;
                continue;
            }
        };
        let Some((start, pages)) = ivrs::pages(&m) else {
            out.ignored += 1;
            continue;
        };
        out.ranges += 1;
        for i in 0..pages {
            let at = start + i * 4096;
            match format::map_page(&mut mem, root, at, at, write) {
                Ok(()) => {
                    out.pages += 1;
                    d.unity_pages += 1;
                }
                Err(format::MapError::NoMemory) => {
                    out.result = Err(MapError::NoMemory);
                    return out;
                }
                Err(_) => {}
            }
        }
    }
    out
}

/// A device for the log: id, vendor and device ids, its driver.
struct Named(u16, u16, u16, &'static str);

impl fmt::Display for Named {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {:04x}:{:04x} ({})", Bdf(self.0), self.1, self.2, self.3)
    }
}

/// How a device reaches its unit, for the log.
struct Route(ivrs::Served, u16);

impl fmt::Display for Route {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "served by {:#x} (IVRS {} entry)", self.0.unit, ivrs::Kind(self.0.entry.kind))?;
        if self.0.requester != self.1 {
            write!(f, ", its requests carrying {}'s id", Bdf(self.0.requester))?;
        }
        Ok(())
    }
}

/// A domain's devices, for the log.
struct Members([Option<u16>; MAX_MEMBERS]);

impl fmt::Display for Members {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, m) in self.0.iter().flatten().enumerate() {
            write!(f, "{}{}", if i > 0 { ", " } else { "" }, Bdf(*m))?;
        }
        Ok(())
    }
}

fn detach(domain: DomainRef, device: u16) {
    let mut guard = STATE.lock();
    let Some(state) = guard.as_mut() else { return };
    let Some(d) = state.domain_mut(domain) else { return };
    if let Some(m) = d.members.iter_mut().find(|m| **m == Some(device)) {
        *m = None;
    }
    let requester = d.requester;
    let left = d.members;
    let owner = d.owner;
    if left.iter().any(Option::is_some) {
        // The others keep the domain (and the requester's entry).
        let result = if device != requester {
            state.write_dte(device, Dte::Passthrough { domain: PASSTHROUGH_DOMAIN });
            state.write_interrupts(device, format::Interrupts::Unmapped);
            state.broadcast(&[
                Command::InvalidateDeviceEntry { device },
                Command::InvalidateInterruptTable { device },
            ])
        } else {
            Ok(())
        };
        drop(guard);
        crate::info!(
            "iommu: {}: left domain {}, which {} keep{}",
            Bdf(device),
            domain.id,
            Members(left),
            if result.is_err() { "; not confirmed" } else { "" }
        );
        return;
    }
    if d.pages > 0 {
        // Memory its driver gave it is still mapped (the driver lets its
        // regions go after its platform): the device stays confined to
        // it until the last of it is unmapped (`unmap`).
        d.leaving = Some(device);
        let pages = d.pages;
        drop(guard);
        crate::info!(
            "iommu: {} ({owner}): let go with {pages} page(s) still mapped: in domain {} until they are unmapped",
            Bdf(device),
            domain.id
        );
        return;
    }
    let slot = usize::from(domain.id - FIRST_DOMAIN);
    let routed = TableLeft(d.irt.is_some(), d.irtes.count_ones());
    let confirmed = teardown(state, slot, device);
    drop(guard);
    crate::info!(
        "iommu: {} ({owner}): back to passthrough, domain {} freed (0 page(s) still mapped){routed}{}",
        Bdf(device),
        domain.id,
        if confirmed { "" } else { "; its tables kept: the invalidation was not confirmed" }
    );
}

/// A domain's interrupt table as the domain goes, for its line: with it,
/// the entries still routed (their device was reset first; the `Msix`
/// that routed them finds nothing to give back).
struct TableLeft(bool, u32);

impl fmt::Display for TableLeft {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            TableLeft(false, _) => Ok(()),
            TableLeft(true, 0) => f.write_str(", its interrupt table with it"),
            TableLeft(true, n) => {
                write!(f, ", its interrupt table with it ({n} entry(ies) still routed)")
            }
        }
    }
}

/// Puts the domain in `slot`'s requester and `device` (its last device)
/// back in passthrough and frees its tables once every unit confirmed;
/// whether they did (if not, the tables are kept forever).
fn teardown(state: &mut State, slot: usize, device: u16) -> bool {
    let Some(d) = state.domains.get(slot).and_then(Option::as_ref) else { return true };
    let (requester, id) = (d.requester, FIRST_DOMAIN + slot as u16);
    state.write_dte(requester, Dte::Passthrough { domain: PASSTHROUGH_DOMAIN });
    state.write_dte(device, Dte::Passthrough { domain: PASSTHROUGH_DOMAIN });
    state.write_interrupts(requester, format::Interrupts::Unmapped);
    state.write_interrupts(device, format::Interrupts::Unmapped);
    // The interrupt table is freed with the domain: no unit may still
    // hold its entries.
    let result = state.broadcast(&[
        Command::InvalidateDeviceEntry { device: requester },
        Command::InvalidateDeviceEntry { device },
        Command::InvalidateDomainPages { domain: id },
        Command::InvalidateInterruptTable { device: requester },
        Command::InvalidateInterruptTable { device },
    ]);
    let Some(gone) = state.domains[slot].take() else { return true };
    if result.is_err() {
        // The unit may still walk these tables: never freed.
        core::mem::forget(gone);
        false
    } else {
        drop(gone);
        true
    }
}

/// Why a range could not be mapped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MapError {
    /// The domain is gone (its device detached).
    NoDomain,
    /// No memory for a page table.
    NoMemory,
    /// A page of the range is mapped already, or outside the tables'
    /// reach.
    Overlap,
    /// A unit did not confirm the invalidation.
    Stalled,
}

/// Maps `len` bytes of physical memory at `phys` (page-aligned) into
/// `domain` at the same I/O address, readable and writable by its device.
pub fn map(domain: DomainRef, phys: u64, len: usize) -> Result<(), MapError> {
    let pages = len.div_ceil(4096) as u64;
    let mut guard = STATE.lock();
    let state = guard.as_mut().ok_or(MapError::NoDomain)?;
    let d = state.domain_mut(domain).ok_or(MapError::NoDomain)?;
    let root = d.root.phys();
    let mut mem = TablesMut { root: &mut d.root, tables: &mut d.tables };
    for i in 0..pages {
        let at = phys + i * 4096;
        if let Err(e) = format::map_page(&mut mem, root, at, at, true) {
            for j in 0..i {
                format::unmap_page(&mut mem, root, phys + j * 4096);
            }
            return Err(match e {
                format::MapError::NoMemory => MapError::NoMemory,
                _ => MapError::Overlap,
            });
        }
    }
    d.pages += pages;
    d.mapped_total += pages;
    // A not-present entry may be cached as one: the domain's pages
    // invalidated before the device is given the addresses.
    state
        .broadcast(&[Command::InvalidateDomainPages { domain: domain.id }])
        .map_err(|_| MapError::Stalled)
}

/// Unmaps what `map` mapped and waits for the IOMMUs to forget it: true
/// once the device can no longer reach those pages through `domain` (or
/// the domain is gone), false if a unit did not confirm (the caller must
/// then never free the memory).
pub fn unmap(domain: DomainRef, phys: u64, len: usize) -> bool {
    let pages = len.div_ceil(4096) as u64;
    let mut guard = STATE.lock();
    let Some(state) = guard.as_mut() else { return true };
    let Some(d) = state.domain_mut(domain) else { return true };
    let root = d.root.phys();
    let mut mem = TablesMut { root: &mut d.root, tables: &mut d.tables };
    let mut gone = 0;
    for i in 0..pages {
        if format::unmap_page(&mut mem, root, phys + i * 4096).is_some() {
            gone += 1;
        }
    }
    d.pages -= gone;
    d.unmapped_total += gone;
    if d.pages == 0
        && d.members.iter().all(Option::is_none)
        && let Some(device) = d.leaving
    {
        // Its device was let go before this memory: its domain goes now.
        let owner = d.owner;
        let routed = TableLeft(d.irt.is_some(), d.irtes.count_ones());
        let slot = usize::from(domain.id - FIRST_DOMAIN);
        let confirmed = teardown(state, slot, device);
        drop(guard);
        crate::info!(
            "iommu: {} ({owner}): its last page unmapped: back to passthrough, domain {} freed{routed}{}",
            Bdf(device),
            domain.id,
            if confirmed { "" } else { "; its tables kept: the invalidation was not confirmed" }
        );
        return confirmed;
    }
    state.broadcast(&[Command::InvalidateDomainPages { domain: domain.id }]).is_ok()
}

/// What the page at `phys` is mapped to in `domain` (for checks).
pub fn translate(domain: DomainRef, iova: u64) -> Option<u64> {
    let mut guard = STATE.lock();
    let d = guard.as_mut()?.domain_mut(domain)?;
    let root = d.root.phys();
    format::lookup(&TablesMut { root: &mut d.root, tables: &mut d.tables }, root, iova)
        .map(|(p, _)| p)
}

/// An interrupt a device raises through an entry of its domain's
/// interrupt remapping table: the message it is programmed with
/// (`address`, `data`: the entry's index) instead of the vector's own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Remapped {
    domain: DomainRef,
    device: u16,
    pub index: u16,
    pub vector: u8,
    pub address: u64,
    pub data: u32,
}

/// Why an interrupt of a translated device could not be remapped (it is
/// then not routed at all: its device's table would refuse the vector's
/// own message).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RemapError {
    /// Every entry of its domain's table is in use.
    TableFull,
    /// The destination is past what a basic-format entry names (8 bits).
    Destination(u32),
    /// A unit did not confirm the invalidation.
    Stalled,
}

/// The message `function` is to send for `vector` on the CPU whose local
/// APIC id is `destination`: through a new entry of its domain's
/// interrupt remapping table when its interrupts are remapped (written,
/// invalidated and waited for before this returns), none when they are
/// not (no IOMMU, the device in passthrough, `iommu=nointremap`): the
/// caller then programs the vector's own message.
pub fn remap_interrupt(
    function: &Function,
    vector: u8,
    destination: u32,
) -> Result<Option<Remapped>, RemapError> {
    let device = bdf(function);
    let mut guard = STATE.lock();
    let Some(state) = guard.as_mut() else { return Ok(None) };
    let Some(slot) = state
        .domains
        .iter()
        .position(|d| d.as_ref().is_some_and(|d| d.members.contains(&Some(device))))
    else {
        return Ok(None);
    };
    let id = FIRST_DOMAIN + slot as u16;
    let Some(d) = state.domains[slot].as_mut() else { return Ok(None) };
    let owner = d.owner;
    let requester = d.requester;
    let generation = d.generation;
    let Some(irt) = d.irt.as_mut() else { return Ok(None) };
    let Ok(dest) = u8::try_from(destination) else {
        return Err(RemapError::Destination(destination));
    };
    let Some(index) = (0..format::IRT_ENTRIES).find(|i| d.irtes & 1 << i == 0) else {
        drop(guard);
        crate::warn!(
            "iommu: {} ({owner}): vector {vector:#x} not routed: all {} entries of domain {id}'s interrupt table in use",
            Bdf(device),
            format::IRT_ENTRIES
        );
        return Err(RemapError::TableFull);
    };
    irt.write(index * format::IRTE_BYTES, format::Irte { vector, destination: dest }.encode());
    d.irtes |= 1 << index;
    d.irte_devices[index] = device;
    d.remapped_total += 1;
    let table = irt.phys();
    let index = index as u16;
    // RemapEn set in one write; what a unit cached of the entry (blocked)
    // dropped before the device is given its message (2.4.5).
    let result = state.broadcast(&[
        Command::InvalidateInterruptTable { device: requester },
        Command::InvalidateInterruptTable { device },
    ]);
    drop(guard);
    let Some((address, data)) = format::remapped_message(index) else {
        return Err(RemapError::TableFull);
    };
    if result.is_err() {
        crate::warn!(
            "iommu: {} ({owner}): IRTE {index} of domain {id} written, not confirmed: vector {vector:#x} not routed",
            Bdf(device)
        );
        return Err(RemapError::Stalled);
    }
    crate::info!(
        "iommu: {} ({owner}): interrupt remapped: IRTE {index} of domain {id}'s table (at {table:#x}) -> vector {vector:#x} on APIC id {dest}; the device sends address {address:#x} data {data:#x}",
        Bdf(device)
    );
    Ok(Some(Remapped {
        domain: DomainRef { id, generation },
        device,
        index,
        vector,
        address,
        data,
    }))
}

/// Gives a remapped interrupt's entry back (RemapEn clear, invalidated):
/// the device's message is refused from then on. The caller stopped the
/// device using it first (its entry masked). Nothing if the domain is
/// gone (its table went with it).
pub fn release_interrupt(r: Remapped) {
    let mut guard = STATE.lock();
    let Some(state) = guard.as_mut() else { return };
    let Some(d) = state.domain_mut(r.domain) else { return };
    let index = usize::from(r.index);
    if index >= format::IRT_ENTRIES || d.irtes & 1 << index == 0 {
        return;
    }
    let requester = d.requester;
    let Some(irt) = d.irt.as_mut() else { return };
    irt.write(index * format::IRTE_BYTES, format::Irte::BLOCKED);
    d.irtes &= !(1 << index);
    let result = state.broadcast(&[
        Command::InvalidateInterruptTable { device: requester },
        Command::InvalidateInterruptTable { device: r.device },
    ]);
    drop(guard);
    crate::info!(
        "iommu: {}: IRTE {} of domain {} given back (vector {:#x}){}",
        Bdf(r.device),
        r.index,
        r.domain.id,
        r.vector,
        if result.is_err() { "; not confirmed" } else { "" }
    );
}

/// An event entry to log: its unit, its words, the owner of the domain it
/// names, how many times the same entry followed it.
type Logged = (u64, [u64; 2], &'static str, u64);

/// Reads every unit's event log and logs what it holds; the faults among
/// them are counted (`faults`).
pub fn poll() -> u64 {
    // An entry the same as the one before it (a device retrying the
    // same access) is counted on that one's line, not logged again.
    let mut batch: [Option<Logged>; POLL_BATCH] = [None; POLL_BATCH];
    let mut n: u64 = 0;
    let mut kept: usize = 0;
    let mut faults = 0;
    let mut interrupt_faults = 0;
    let mut last = None;
    let mut lost = false;
    {
        let mut guard = STATE.lock();
        let Some(state) = guard.as_mut() else { return 0 };
        for unit in state.units.iter_mut() {
            let base = unit.base;
            lost |= unit.take_events(|words| {
                n += 1;
                if let Event::PageFault { device, domain, address, flags } = Event::decode(words) {
                    faults += 1;
                    interrupt_faults += u64::from(format::interrupt_fault(flags, address));
                    last = Some(Fault { device, domain, address, flags });
                }
                if let Some(Some(prev)) = kept.checked_sub(1).and_then(|i| batch.get_mut(i))
                    && prev.0 == base
                    && prev.1 == words
                {
                    prev.3 += 1;
                    return;
                }
                if let Some(slot) = batch.get_mut(kept) {
                    *slot = Some((base, words, "", 0));
                    kept += 1;
                }
            });
        }
        if lost {
            state.overflows += 1;
        }
        state.events += n;
        state.faults += faults;
        state.interrupt_faults += interrupt_faults;
        if last.is_some() {
            state.last_fault = last;
        }
        for entry in batch.iter_mut().flatten() {
            if let Event::PageFault { domain, .. } = Event::decode(entry.1) {
                entry.2 = state.owner_of(domain);
            }
        }
    }
    let mut logged = 0;
    for (base, words, owner, repeats) in batch.iter().flatten() {
        log_event(*base, *words, owner, *repeats);
        logged += 1 + repeats;
    }
    if n > logged {
        crate::warn!("iommu: {} more event(s) read and not logged", n - logged);
    }
    if lost {
        crate::warn!("iommu: the event log overflowed: events were lost; restarted");
    }
    n
}

fn log_event(base: u64, words: [u64; 2], owner: &str, repeats: u64) {
    let entry = Entry(words, repeats);
    match Event::decode(words) {
        Event::PageFault { device, domain, address, flags }
            if format::interrupt_fault(flags, address) =>
        {
            // An interrupt the device's table refused (an index past its
            // end or an entry with RemapEn clear: Table 46), target
            // aborted: the device sent a message the kernel did not give
            // it.
            crate::warn!(
                "iommu: fault: IO_PAGE_FAULT from {} in domain {domain} ({owner}): an interrupt its interrupt remapping table refused (address {address:#x}): flags {flags} ({entry})",
                Bdf(device)
            );
            crate::events::emit(
                crate::events::Category::Fault,
                "iommu_fault",
                format_args!(
                    "\"device\":\"{}\",\"domain\":{domain},\"address\":{address},\"flags\":{},\"interrupt\":true",
                    Bdf(device),
                    flags.0
                ),
            );
        }
        Event::PageFault { device, domain, address, flags } => {
            crate::warn!(
                "iommu: fault: IO_PAGE_FAULT from {} in domain {domain} ({owner}) at {address:#x}: flags {flags} ({entry})",
                Bdf(device)
            );
            crate::events::emit(
                crate::events::Category::Fault,
                "iommu_fault",
                format_args!(
                    "\"device\":\"{}\",\"domain\":{domain},\"address\":{address},\"flags\":{},\"interrupt\":false",
                    Bdf(device),
                    flags.0
                ),
            );
        }
        Event::IllegalDeviceEntry { device, address, flags } => crate::warn!(
            "iommu: fault: ILLEGAL_DEV_TABLE_ENTRY from {} at {address:#x}: flags {flags} ({entry})",
            Bdf(device)
        ),
        Event::IllegalCommand { address } => {
            crate::warn!("iommu: {base:#x}: ILLEGAL_COMMAND_ERROR at {address:#x} ({entry})")
        }
        Event::Other { code, .. } => {
            crate::warn!("iommu: {base:#x}: event {code:#x} {} ({entry})", format::event_name(code))
        }
    }
}

/// An event log entry as the unit wrote it, and how many times the same
/// entry followed it.
struct Entry([u64; 2], u64);

impl fmt::Display for Entry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "entry {:#018x} {:#018x}", self.0[0], self.0[1])?;
        if self.1 > 0 {
            write!(f, "; {} more the same after it", self.1)?;
        }
        Ok(())
    }
}

/// Faults seen so far and the last one.
pub fn faults() -> (u64, Option<Fault>) {
    STATE.lock().as_ref().map_or((0, None), |s| (s.faults, s.last_fault))
}

/// Of the faults seen so far, the interrupts a device's table refused.
pub fn interrupt_faults() -> u64 {
    STATE.lock().as_ref().map_or(0, |s| s.interrupt_faults)
}

/// The `iommu` thread: reads the event logs when a unit interrupts, or
/// every `POLL_MS` when `polled` (a unit's interrupt could not be set up).
fn event_thread(polled: usize) {
    let me = crate::sched::current();
    EVENT_THREAD.store(me.as_usize() + 1, Ordering::Release);
    loop {
        if polled != 0 {
            crate::sched::sleep_ms(POLL_MS);
        } else {
            crate::sched::prepare_wait(None);
            // An interrupt since the last look: read again at once.
            if EVENT_PENDING.load(Ordering::Acquire) {
                crate::sched::wake(me);
            }
            crate::sched::wait();
            EVENT_PENDING.store(false, Ordering::Release);
        }
        poll();
    }
}

/// Turns every unit off (before a handover: the next kernel reuses the
/// memory of the tables); devices' DMA is untranslated from then on.
pub fn shutdown() {
    // The other CPUs are parked: one that held the lock never lets go.
    let Some(mut guard) = STATE.try_lock() else {
        crate::warn!("iommu: its lock is held at the handover: the IOMMUs are left on");
        return;
    };
    if let Some(state) = guard.as_mut() {
        for unit in state.units.iter_mut() {
            unit.disable();
        }
    }
}

/// The state dump's lines: each unit, each domain, the events.
pub fn dump() {
    poll();
    let guard = STATE.lock();
    let Some(state) = guard.as_ref() else { return };
    for unit in &state.units {
        let (commands, events) = unit.running();
        crate::info!(
            "statedump: iommu: {:#x}: control {:#x}, status {:#x} (command buffer {}, event log {}, {}); {} COMPLETION_WAIT(s), the slowest {} us",
            unit.base,
            unit.control(),
            unit.status(),
            if commands { "running" } else { "stopped" },
            if events { "running" } else { "stopped" },
            if unit.event_interrupt() { "on its interrupt" } else { "polled" },
            unit.waits,
            unit.slowest_wait_ns / 1000
        );
    }
    for (slot, d) in state.domains.iter().enumerate() {
        if let Some(d) = d {
            crate::info!(
                "statedump: iommu: domain {}: {} ({}; requests as {}): {} page(s) mapped ({} of IVMD ranges; {} mapped, {} unmapped in all), {} table(s); {}",
                FIRST_DOMAIN + slot as u16,
                Members(d.members),
                d.owner,
                Bdf(d.requester),
                d.pages,
                d.unity_pages,
                d.mapped_total,
                d.unmapped_total,
                d.tables.len() + 1,
                IrtState(d)
            );
        }
    }
    let msis: u64 = state.msis.iter().map(Msi::taken).sum();
    crate::info!(
        "statedump: iommu: {} event(s), {} fault(s) ({} of them interrupts refused), {} overflow(s), {} event-log interrupt(s) ({} on the units' vectors){}",
        state.events,
        state.faults,
        state.interrupt_faults,
        state.overflows,
        EVENT_INTERRUPTS.load(Ordering::Relaxed),
        msis,
        if state.stalled.is_some() { "; a unit stopped answering" } else { "" }
    );
}

/// A domain's interrupt remapping table for the state dump: the entries
/// in use, each with its device and vector as the table holds it.
struct IrtState<'a>(&'a Domain);

impl fmt::Display for IrtState<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let d = self.0;
        let Some(irt) = d.irt.as_ref() else {
            return f.write_str("interrupts not remapped");
        };
        write!(
            f,
            "interrupt table at {:#x}: {} of {} entries in use ({} remapped in all)",
            irt.phys(),
            d.irtes.count_ones(),
            format::IRT_ENTRIES,
            d.remapped_total
        )?;
        for i in (0..format::IRT_ENTRIES).filter(|i| d.irtes & 1 << i != 0) {
            let entry = irt.read::<u32>(i * format::IRTE_BYTES);
            match format::Irte::decode(entry) {
                Some(e) => write!(
                    f,
                    ", {i}: {} -> vector {:#x} on APIC id {}",
                    Bdf(d.irte_devices[i]),
                    e.vector,
                    e.destination
                )?,
                None => write!(f, ", {i}: {} -> entry {entry:#x}", Bdf(d.irte_devices[i]))?,
            }
        }
        Ok(())
    }
}

struct VirtualBits(u8);

impl fmt::Display for VirtualBits {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            0 => write!(f, "no virtual address size stated"),
            n => write!(f, "{n}-bit virtual addresses"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Mode, intremap_wanted};

    #[test]
    fn the_boot_option_is_a_list() {
        assert_eq!(Mode::parse(None), Mode::Translate);
        assert_eq!(Mode::parse(Some("off")), Mode::Off);
        assert_eq!(Mode::parse(Some("pt")), Mode::Passthrough);
        assert_eq!(Mode::parse(Some("nointremap")), Mode::Translate);
        assert_eq!(Mode::parse(Some("pt,nointremap")), Mode::Passthrough);
        assert!(intremap_wanted(None));
        assert!(intremap_wanted(Some("pt")));
        assert!(!intremap_wanted(Some("nointremap")));
        assert!(!intremap_wanted(Some("pt,nointremap")));
    }
}
