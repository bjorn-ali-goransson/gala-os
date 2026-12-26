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
//! - Events (IO_PAGE_FAULT and the rest) are read from each unit's log by
//!   the `iommu` thread every `POLL_MS`, and by `poll` (a test waiting
//!   for one, the state dump), and logged (`iommu: fault: ...`).
//! - Interrupts are not remapped (each entry's IV is clear): a device's
//!   MSIs pass as they are, as without an IOMMU.

pub mod amd;
pub mod format;

use crate::arch::dma::DmaRegion;
use crate::arch::pci::Function;
use crate::boot::acpi::Ivrs;
use crate::mm::heap::TryVec;
use crate::sync::IrqMutex;
use alloc::vec::Vec;
use core::fmt;
use format::{Bdf, Command, Dte, Event, FaultFlags, TableMemory};

/// The passthrough domain every device starts in.
const PASSTHROUGH_DOMAIN: u16 = 1;
/// The first translated domain's id (slot 0 of `State::domains`).
const FIRST_DOMAIN: u16 = 2;
/// Translated domains at most (one per attached device).
const MAX_DOMAINS: usize = 64;
/// How often the `iommu` thread reads the event logs.
const POLL_MS: u64 = 100;
/// The events one `poll` logs; more wait for the next.
const POLL_BATCH: usize = 32;

/// What `iommu=` asks for.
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
        match value {
            Some("off") => Mode::Off,
            Some("pt") => Mode::Passthrough,
            _ => Mode::Translate,
        }
    }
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
    device: u16,
    /// The driver that attached it (`pci::claimed`), for the log.
    owner: &'static str,
    root: DmaRegion,
    tables: Vec<DmaRegion>,
    /// Pages mapped now.
    pages: u64,
    /// Pages mapped and unmapped over its life.
    mapped_total: u64,
    unmapped_total: u64,
}

struct State {
    units: Vec<amd::Unit>,
    device_table: DmaRegion,
    mode: Mode,
    /// Why no device is translated although `mode` asks (an IVRS gala
    /// does not read whole), if so.
    refuse: Option<&'static str>,
    domains: Vec<Option<Domain>>,
    generation: u32,
    events: u64,
    faults: u64,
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
    fn write_dte(&mut self, device: u16, dte: Dte) {
        let q = dte.encode();
        let at = usize::from(device) * format::DTE_BYTES;
        // The upper quadwords (the domain) before the first (valid, mode,
        // root): an entry read between the writes is the old mode with
        // the new domain, never a new root with an old domain.
        for i in (0..4).rev() {
            self.device_table.write(at + 8 * i, q[i]);
        }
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
/// (`iommu=`): every device in passthrough, translation on.
pub fn init(ivrs: Option<Ivrs>, mode: Mode) {
    let Some(ivrs) = ivrs else {
        crate::info!("iommu: no IVRS: no AMD-Vi IOMMU the firmware tells of");
        return;
    };
    for iommu in ivrs.iommus.iter().flatten() {
        crate::info!(
            "iommu: AMD-Vi at {:#x} (IVRS block type {:#x}, flags {:#x}): PCI function {} of segment {}, its capability at {:#x}, {} device entries",
            iommu.base,
            iommu.block_type,
            iommu.flags,
            Bdf(iommu.device_id),
            iommu.segment,
            iommu.capability_offset,
            iommu.device_entries
        );
    }
    crate::info!(
        "iommu: IVRS: {} IOMMU block(s), {} memory block(s), {}-bit physical addresses, {}",
        ivrs.ivhd_blocks,
        ivrs.ivmd_blocks,
        ivrs.physical_bits(),
        VirtualBits(ivrs.virtual_bits())
    );
    if mode == Mode::Off {
        crate::info!("iommu: not enabled (iommu=off): devices' DMA is not remapped");
        return;
    }
    match bring_up(&ivrs, mode) {
        Ok(units) => {
            let (sep, why) = match (mode, refusal(&ivrs)) {
                (Mode::Passthrough, _) => ("; none will: ", "iommu=pt"),
                (_, Some(why)) => ("; none will: ", why),
                _ => ("", ""),
            };
            crate::info!(
                "iommu: translation on ({units} unit(s)): every device in passthrough (domain {PASSTHROUGH_DOMAIN}) until its driver gives it a domain{sep}{why}"
            );
            if let Err(e) = crate::sched::spawn("iommu", poll_thread, 0) {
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

/// Why no device may be translated on this machine, if so: ranges the
/// IVRS says devices must reach unremapped (IVMD blocks), which gala does
/// not read, would be cut off in a domain of their device's.
fn refusal(ivrs: &Ivrs) -> Option<&'static str> {
    (ivrs.ivmd_blocks > 0)
        .then_some("the IVRS has memory definition blocks (IVMD), whose ranges gala does not map")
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

fn bring_up(ivrs: &Ivrs, mode: Mode) -> Result<usize, BringUpError> {
    let mut device_table =
        DmaRegion::new(format::DEVICE_TABLE_BYTES).ok_or(BringUpError::NoMemory)?;
    let pt = Dte::Passthrough { domain: PASSTHROUGH_DOMAIN }.encode();
    for device in 0..format::DEVICE_IDS {
        for (i, q) in pt.iter().enumerate() {
            device_table.write(device * format::DTE_BYTES + 8 * i, *q);
        }
    }
    let mut units = Vec::new();
    for base in units_of(ivrs).into_iter().flatten() {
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
    *STATE.lock() = Some(State {
        units: kept,
        device_table,
        mode,
        refuse: refusal(ivrs),
        domains,
        generation: 0,
        events: 0,
        faults: 0,
        overflows: 0,
        last_fault: None,
        stalled: None,
    });
    Ok(count)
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
/// mapped yet; none when no IOMMU translates (or `iommu=pt`, or the
/// machine's IVRS refuses domains, or no memory), the device then left in
/// passthrough. Each outcome is logged with the device's domain.
pub fn attach(function: &Function) -> Option<Attachment> {
    let device = bdf(function);
    let owner = crate::arch::pci::claimed(function.address).unwrap_or("a driver");
    let mut guard = STATE.lock();
    let state = guard.as_mut()?;
    let why = match (state.mode, state.refuse, state.stalled) {
        (Mode::Passthrough, ..) => Some("iommu=pt"),
        (_, Some(why), _) => Some(why),
        (.., Some(_)) => Some("a unit stopped answering commands"),
        _ => None,
    };
    if let Some(why) = why {
        drop(guard);
        crate::info!(
            "iommu: {} {:04x}:{:04x} ({owner}): passthrough (domain {PASSTHROUGH_DOMAIN}): {why}",
            Bdf(device),
            function.vendor,
            function.device
        );
        return None;
    }
    let Some(slot) = state.domains.iter().position(|d| d.is_none()) else {
        drop(guard);
        crate::warn!(
            "iommu: {} ({owner}): passthrough: all {MAX_DOMAINS} domains in use",
            Bdf(device)
        );
        return None;
    };
    let Some(root) = DmaRegion::new(4096) else {
        drop(guard);
        crate::warn!("iommu: {} ({owner}): passthrough: no memory for its page table", Bdf(device));
        return None;
    };
    state.generation = state.generation.wrapping_add(1);
    let id = FIRST_DOMAIN + slot as u16;
    let root_phys = root.phys();
    let domain = DomainRef { id, generation: state.generation };
    state.domains[slot] = Some(Domain {
        generation: state.generation,
        device,
        owner,
        root,
        tables: Vec::new(),
        pages: 0,
        mapped_total: 0,
        unmapped_total: 0,
    });
    state
        .write_dte(device, Dte::Translated { domain: id, root: root_phys, levels: format::LEVELS });
    let result = state.broadcast(&[
        Command::InvalidateDeviceEntry { device },
        Command::InvalidateDomainPages { domain: id },
    ]);
    drop(guard);
    match result {
        Ok(()) => {
            crate::info!(
                "iommu: {} {:04x}:{:04x} ({owner}): domain {id}: translated ({}-level tables at {root_phys:#x}): its DMA reaches only what its driver maps",
                Bdf(device),
                function.vendor,
                function.device,
                format::LEVELS
            );
            Some(Attachment { domain, device })
        }
        Err(e) => {
            crate::warn!("iommu: {} ({owner}): domain {id} not confirmed: {e:?}", Bdf(device));
            // Left as written: the frames of its tables are kept.
            Some(Attachment { domain, device })
        }
    }
}

fn detach(domain: DomainRef, device: u16) {
    let mut guard = STATE.lock();
    let Some(state) = guard.as_mut() else { return };
    if state.domain_mut(domain).is_none() {
        return;
    }
    state.write_dte(device, Dte::Passthrough { domain: PASSTHROUGH_DOMAIN });
    let result = state.broadcast(&[
        Command::InvalidateDeviceEntry { device },
        Command::InvalidateDomainPages { domain: domain.id },
    ]);
    let slot = usize::from(domain.id - FIRST_DOMAIN);
    let Some(gone) = state.domains[slot].take() else { return };
    let pages = gone.pages;
    let owner = gone.owner;
    if result.is_err() {
        // The unit may still walk these tables: never freed.
        core::mem::forget(gone);
    } else {
        drop(gone);
    }
    drop(guard);
    crate::info!(
        "iommu: {} ({owner}): back to passthrough, domain {} freed ({pages} page(s) still mapped){}",
        Bdf(device),
        domain.id,
        if result.is_err() { "; its tables kept: the invalidation was not confirmed" } else { "" }
    );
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
        Event::PageFault { device, domain, address, flags } => {
            crate::warn!(
                "iommu: fault: IO_PAGE_FAULT from {} in domain {domain} ({owner}) at {address:#x}: flags {flags} ({entry})",
                Bdf(device)
            );
            crate::events::emit(
                crate::events::Category::Fault,
                "iommu_fault",
                format_args!(
                    "\"device\":\"{}\",\"domain\":{domain},\"address\":{address},\"flags\":{}",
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

fn poll_thread(_: usize) {
    loop {
        crate::sched::sleep_ms(POLL_MS);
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
            "statedump: iommu: {:#x}: control {:#x}, status {:#x} (command buffer {}, event log {}); {} COMPLETION_WAIT(s), the slowest {} us",
            unit.base,
            unit.control(),
            unit.status(),
            if commands { "running" } else { "stopped" },
            if events { "running" } else { "stopped" },
            unit.waits,
            unit.slowest_wait_ns / 1000
        );
    }
    for (slot, d) in state.domains.iter().enumerate() {
        if let Some(d) = d {
            crate::info!(
                "statedump: iommu: domain {}: {} ({}): {} page(s) mapped ({} mapped, {} unmapped in all), {} table(s)",
                FIRST_DOMAIN + slot as u16,
                Bdf(d.device),
                d.owner,
                d.pages,
                d.mapped_total,
                d.unmapped_total,
                d.tables.len() + 1
            );
        }
    }
    crate::info!(
        "statedump: iommu: {} event(s), {} fault(s), {} overflow(s){}",
        state.events,
        state.faults,
        state.overflows,
        if state.stalled.is_some() { "; a unit stopped answering" } else { "" }
    );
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
