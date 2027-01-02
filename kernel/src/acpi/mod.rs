//! ACPI's run-time side (ARCHITECTURE "ACPI: the AML interpreter", "ACPI
//! in the kernel"): the firmware's DSDT and SSDTs loaded into gala's
//! interpreter (`kernel/aml`) at boot, the devices initialized, the PCI
//! interrupt routing read out of `_PRT`, all on a thread of its own
//! ("acpi", with a 124 KiB stack: the interpreter recurses) which owns
//! the interpreter. Other threads ask it for work (`call`) and wait; the
//! results every driver needs at once (the PCI routes) are kept here,
//! read without it.
//!
//! The log: one line per table loaded, every interpreter error with the
//! table offset and method it stopped in, the `_OSI` strings the firmware
//! asked and gala's answers, one summary line (`acpi: AML: ...`), the
//! routing found. The state dump's `acpi:` lines: the namespace's size,
//! the error count and the last errors, the accesses refused.

mod backlight;
mod ec;
mod events;
mod platform;
mod power;
pub mod sleep;

use crate::boot::acpi::Fadt;
use crate::mm::heap::TryVec;
use crate::sched::{self, ThreadId};
use crate::sync::IrqMutex;
use crate::{info, warn};
use alloc::vec::Vec;
use aml::namespace::Object;
use aml::{Error, NodeId, ROOT, Value};
use core::fmt::{self, Write};
use core::sync::atomic::{AtomicBool, Ordering};

pub use platform::Printable;

type Aml = aml::Interpreter<platform::Kernel>;

/// The acpi thread's stack in pages: the interpreter's deepest
/// evaluation takes about 56 KiB (kernel/aml's
/// `the_limits_fit_a_kernel_stack`), twice that and an interrupt's frame.
const STACK_PAGES: usize = crate::arch::context::MAX_STACK_PAGES;

/// A PCI interrupt pin's route, from a root bridge's `_PRT`: the GSI it
/// reaches and how it signals; `link` is the link device that carries
/// it, if any.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PciInterrupt {
    pub bus: u8,
    pub device: u8,
    /// 0 is INTA.
    pub pin: u8,
    pub gsi: u32,
    pub level: bool,
    pub active_low: bool,
    pub link: Option<[u8; 4]>,
}

impl fmt::Display for PciInterrupt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:02x}:{:02x} INT{} -> GSI {} ({}, active {}",
            self.bus,
            self.device,
            char::from(b'A' + (self.pin & 3)),
            self.gsi,
            if self.level { "level" } else { "edge" },
            if self.active_low { "low" } else { "high" }
        )?;
        if let Some(l) = self.link {
            write!(f, ", link {}", Printable(&l))?;
        }
        f.write_str(")")
    }
}

/// The routes every root bridge's `_PRT` gave, resolved at boot.
static ROUTES: IrqMutex<Vec<PciInterrupt>> = IrqMutex::named("acpi.routes", Vec::new());

/// The FADT's power fields (None without a FADT).
static FADT: IrqMutex<Option<Fadt>> = IrqMutex::named("acpi.fadt", None);

/// The FACS the FADT names (None without one): the waking vectors.
static FACS: IrqMutex<Option<crate::boot::acpi::Facs>> = IrqMutex::named("acpi.facs", None);

/// The ECDT (None without one): the embedded controller before the
/// namespace is loaded.
static ECDT: IrqMutex<Option<crate::boot::acpi::Ecdt>> = IrqMutex::named("acpi.ecdt", None);

/// Whether the interpreter is up (loaded and initialized).
static READY: AtomicBool = AtomicBool::new(false);

/// The interrupt route of PCI function `bus:device`'s pin `pin` (0 is
/// INTA) through the I/O APIC, from the firmware's `_PRT`; None when the
/// firmware gave none (no AML, no `_PRT` entry for it, or a device behind
/// a bridge, which `_PRT`'s of the root bridges do not list).
pub fn pci_interrupt(bus: u8, device: u8, pin: u8) -> Option<PciInterrupt> {
    ROUTES.lock().iter().copied().find(|r| r.bus == bus && r.device == device && r.pin == pin)
}

/// The FADT's power fields.
fn facs() -> Option<crate::boot::acpi::Facs> {
    *FACS.lock()
}

pub fn fadt() -> Option<Fadt> {
    *FADT.lock()
}

/// What the state dump says, kept by the acpi thread after each piece of
/// work (the dump never waits for the interpreter).
struct Stats {
    tables: u32,
    nodes: usize,
    devices: u32,
    methods: u32,
    errors: u64,
    last: [Line; aml::KEPT_ERRORS],
    last_count: usize,
    methods_run: u64,
    max_steps: u64,
    refused: u64,
    ec: Option<aml::ec::Stats>,
    ec_failed: u64,
}

static STATS: IrqMutex<Option<Stats>> = IrqMutex::named("acpi.stats", None);

/// The work the acpi thread does for other threads.
#[derive(Clone, Copy, Debug)]
pub enum Request {
    /// Load the tables (`BOOT`'s), initialize, read the routing.
    Boot,
    /// Enter S5 (soft off): `\_TTS`, `\_PTS`, `\_S5`'s sleep types.
    PowerOff,
    /// Read the AC adapters and batteries again (`power_status`).
    Power,
    /// The panel's brightness (`nt::lcd`: `backlight`).
    Brightness(backlight::Ask),
    /// Sleep (S3), its first step (`sleep::begin`): asked by `cause`,
    /// with the screen on the framebuffer at `screen` (physical).
    SleepBegin { cause: &'static str, screen: Option<u64> },
    /// `\_PTS(3)` (`sleep::prepare`).
    SleepPrepare,
    /// The sleep begun will not happen (`sleep::abandon`; `pts`: after
    /// `SleepPrepare`).
    SleepAbandon { pts: bool },
    /// The machine woke from S3 (`sleep::woke`).
    Woke,
    /// Whether the machine offers S3 at all (`sleep::offered`): the FADT's
    /// registers, `\_S3`, the FACS.
    SleepOffered,
}

/// What a request came to: Err(why) for one that failed.
pub type Answer = Result<(), &'static str>;

struct Slot {
    request: Request,
    waiter: ThreadId,
    done: bool,
    answer: Answer,
}

const SLOTS: usize = 8;

struct Queue {
    thread: Option<ThreadId>,
    slots: [Option<Slot>; SLOTS],
}

static QUEUE: IrqMutex<Queue> =
    IrqMutex::named("acpi.queue", Queue { thread: None, slots: [const { None }; SLOTS] });

/// The definition blocks copied at boot, for the thread to load.
static BOOT: IrqMutex<Option<Vec<Vec<u8>>>> = IrqMutex::named("acpi.boot", None);

/// Hands `request` to the acpi thread and waits until it is done: its
/// answer; None when there is no thread or no room.
pub fn call(request: Request) -> Option<Answer> {
    let me = sched::current();
    let slot = {
        let mut q = QUEUE.lock();
        let thread = q.thread?;
        let i = q.slots.iter().position(Option::is_none)?;
        q.slots[i] = Some(Slot { request, waiter: me, done: false, answer: Ok(()) });
        drop(q);
        sched::wake(thread);
        i
    };
    loop {
        let mut q = QUEUE.lock();
        if q.slots[slot].as_ref().is_none_or(|s| s.done) {
            let answer = q.slots[slot].take().map_or(Err("the acpi thread ended"), |s| s.answer);
            return Some(answer);
        }
        sched::prepare_wait(None);
        drop(q);
        sched::wait();
    }
}

/// Reads the FADT, copies the DSDT and the SSDTs, starts the acpi thread
/// and has it load them (the boot waits: the drivers that follow read
/// the routing). `acpi=off` stops before the interpreter.
pub fn init(info: &crate::boot::BootInfo, off: bool, ec_sim: bool) {
    let hhdm = info.hhdm_offset;
    if info.rsdp == 0 {
        info!("acpi: no RSDP: no AML read (no PCI routing, no ACPI power)");
        return;
    }
    let fadt =
        crate::boot::acpi::read_fadt(hhdm, info.rsdp).and_then(crate::boot::acpi::parse_fadt_power);
    match &fadt {
        Some(f) => info!("acpi: {}", FadtLine(f)),
        None => warn!("acpi: no FADT (or one whose checksum fails): no DSDT, no ACPI power"),
    }
    *FADT.lock() = fadt;
    let facs = fadt.and_then(|f| crate::boot::acpi::read_facs(hhdm, f.facs));
    match (&facs, fadt.map_or(0, |f| f.facs)) {
        (Some(f), at) => info!(
            "acpi: FACS at {at:#x}: version {}, {} bytes, hardware signature {:#x}",
            f.version, f.length, f.hardware_signature
        ),
        (None, 0) => info!("acpi: the FADT names no FACS (no sleep states to wake from)"),
        (None, at) => warn!("acpi: the FADT's FACS at {at:#x} is not one (no waking vector)"),
    }
    *FACS.lock() = facs;
    let ecdt = crate::boot::acpi::read_ecdt(hhdm, info.rsdp);
    *ECDT.lock() = ecdt;
    ec::set_simulated(ec_sim);
    if ec_sim {
        info!("acpi: ec=sim: the embedded controller is gala's model, not the machine's ports");
    }
    if !crate::arch::firmware_io::init(&info.memory_map, hhdm) {
        warn!("acpi: no memory for the memory map's ranges: AML's SystemMemory accesses refused");
    }
    // A woken kernel: what woke the machine, read (through firmware_io) before anything clears
    // the status it left (ACPI mode, the events' start).
    #[cfg(all(metal, target_arch = "x86_64"))]
    if let Some(f) = &fadt
        && crate::handover::sleep::woken()
    {
        sleep::wake_source(f);
    }
    // An ACPI OS takes the machine into ACPI mode before it runs the
    // firmware's AML (the SCI and the sleep registers are then its).
    if let Some(f) = &fadt {
        power::enable_acpi_mode(f);
    }
    if off {
        info!("acpi: acpi=off: the DSDT and SSDTs are not loaded");
        return;
    }
    let mut tables: Vec<Vec<u8>> = Vec::new();
    let mut failed = false;
    let r = crate::boot::acpi::read_definition_blocks(
        hhdm,
        info.rsdp,
        fadt.map_or(0, |f| f.dsdt),
        |t| match t {
            Ok(bytes) => {
                let mut copy = Vec::new();
                if copy.try_reserve_exact(bytes.len()).is_err()
                    || copy.try_extend_from_slice(bytes).is_err()
                    || tables.try_reserve(1).is_err()
                {
                    failed = true;
                    return;
                }
                let _ = TryVec::try_push(&mut tables, copy);
            }
            Err(sig) => warn!("acpi: a {} whose header does not read: not loaded", Printable(&sig)),
        },
    );
    if let Err(e) = r {
        warn!("acpi: the root table cannot be read ({e:?}): only the DSDT is loaded");
    }
    if failed {
        warn!("acpi: out of memory copying the definition blocks: not loaded");
        return;
    }
    if tables.is_empty() {
        info!("acpi: no DSDT or SSDT: no AML");
        return;
    }
    *BOOT.lock() = Some(tables);
    match sched::spawn_with_stack("acpi", thread_main, 0, STACK_PAGES) {
        Ok(id) => QUEUE.lock().thread = Some(id),
        Err(e) => {
            warn!("acpi: the acpi thread cannot start ({e:?}): no AML");
            return;
        }
    }
    let _ = call(Request::Boot);
}

fn thread_main(_: usize) {
    let mut it = match Aml::new(platform::Kernel::new()) {
        Ok(it) => it,
        Err(e) => {
            warn!("acpi: the interpreter cannot start ({e}): no AML");
            QUEUE.lock().thread = None;
            finish_all();
            return;
        }
    };
    loop {
        // Decided under the queue's lock, which the SCI's interrupt takes
        // to mark it pending: a wait is prepared only when there is
        // neither, and a prepared wait is always waited for.
        let (next, sci) = {
            let q = QUEUE.lock();
            let sci = events::SCI_PENDING.swap(false, Ordering::AcqRel);
            let found = q.slots.iter().position(|s| s.as_ref().is_some_and(|s| !s.done));
            if found.is_none() && !sci {
                sched::prepare_wait(None);
            }
            (found.map(|i| (i, q.slots[i].as_ref().map(|s| s.request))), sci)
        };
        // An SCI first: its line stays masked until it is serviced.
        if sci {
            events::service(&mut it, fadt());
            note_stats(&mut it);
            continue;
        }
        match next {
            None => {
                sched::wait();
            }
            Some((i, Some(request))) => {
                let answer = serve(&mut it, request);
                note_stats(&mut it);
                let mut q = QUEUE.lock();
                if let Some(s) = q.slots[i].as_mut() {
                    s.done = true;
                    s.answer = answer;
                    let w = s.waiter;
                    drop(q);
                    sched::wake(w);
                }
            }
            Some((_, None)) => {}
        }
    }
}

/// Ends every waiting call (the thread is gone).
fn finish_all() {
    let mut q = QUEUE.lock();
    let mut waiters = [None; SLOTS];
    for (w, s) in waiters.iter_mut().zip(q.slots.iter_mut()) {
        if let Some(s) = s.as_mut() {
            s.done = true;
            s.answer = Err("the interpreter cannot start");
            *w = Some(s.waiter);
        }
    }
    drop(q);
    for w in waiters.into_iter().flatten() {
        sched::wake(w);
    }
}

fn serve(it: &mut Aml, request: Request) -> Answer {
    match request {
        Request::Boot => {
            boot(it);
            Ok(())
        }
        Request::PowerOff => Err(power::enter_s5(it, fadt())),
        Request::Power => {
            events::refresh_power(it, false);
            events::notifications(it);
            Ok(())
        }
        Request::Brightness(ask) => backlight::serve(it, ask, events::on_ac()),
        Request::SleepBegin { cause, screen } => sleep::begin(it, fadt(), facs(), cause, screen),
        Request::SleepPrepare => {
            sleep::prepare(it);
            Ok(())
        }
        Request::SleepOffered => sleep::note_offered(it, fadt(), facs().is_some()),
        Request::SleepAbandon { pts } => {
            sleep::abandon(it, pts);
            Ok(())
        }
        Request::Woke => {
            sleep::woke(it);
            events::refresh_power(it, true);
            events::notifications(it);
            Ok(())
        }
    }
}

/// The panel's backlight as last read (None: no panel with `_BCL`).
pub fn backlight() -> Option<crate::nt::platform::Backlight> {
    backlight::known()
}

/// Sets the panel's AC and battery levels (`policy` bit 0 AC, bit 1
/// battery) and moves the panel to the power source's; with `read`,
/// reads its level again instead. On the acpi thread.
pub fn set_backlight(policy: u8, ac: u8, dc: u8, read: bool) -> Answer {
    let ask = if read { backlight::Ask::Read } else { backlight::Ask::Set { policy, ac, dc } };
    call(Request::Brightness(ask)).unwrap_or(Err("no AML interpreter running"))
}

/// The AC adapters and batteries as the AML says now (read again on the
/// acpi thread); the default (AC, no battery) without AML.
pub fn power_status() -> crate::nt::platform::PowerStatus {
    if ready() {
        let _ = call(Request::Power);
    }
    events::power().unwrap_or_default()
}

/// The power status the acpi thread last read (at boot, on a battery's
/// or AC adapter's Notify, or for `power_status`), without asking it.
pub fn power_status_known() -> crate::nt::platform::PowerStatus {
    events::power().unwrap_or_default()
}

/// Turns the machine off by ACPI (S5, on the acpi thread: `\_TTS`,
/// `\_PTS`, the sleep registers); returns only when it did not, with
/// why (no AML, no `\_S5`, the registers did not do it).
pub fn power_off() -> &'static str {
    match call(Request::PowerOff) {
        Some(Err(why)) => why,
        Some(Ok(())) => "the machine is still on",
        None => "no AML interpreter running",
    }
}

/// Sleep (S3)'s steps on the acpi thread (`sleep`): Err(why) when there
/// is no interpreter to take them.
pub fn sleep_step(request: Request) -> Answer {
    call(request).unwrap_or(Err("no AML interpreter running"))
}

/// The FADT's reset register, written (logged); returns when there is
/// none or it did not restart the machine.
pub fn reset() {
    power::reset(fadt());
}

/// Loads, initializes, routes.
fn boot(it: &mut Aml) {
    let Some(tables) = BOOT.lock().take() else { return };
    // The ECDT's EC reaches its region before any table is loaded.
    let ecdt = *ECDT.lock();
    let ecdt_found = ecdt.and_then(|e| ec::from_ecdt(it, &e));
    let mut loaded = 0u32;
    for t in &tables {
        let before = it.error_count;
        match it.load_table(t) {
            Ok(s) => {
                loaded += 1;
                let table = it.tables().last();
                info!(
                    "acpi: {} \"{}\" (revision {}, {} bytes{}): {} objects, {} errors",
                    Printable(table.map_or(b"????", |t| &t.signature)),
                    Printable(table.map_or(&[][..], |t| trim(&t.oem_table_id))),
                    table.map_or(0, |t| t.revision),
                    t.len(),
                    if s.checksum_ok { "" } else { ", checksum wrong" },
                    s.nodes_after.saturating_sub(s.nodes_before),
                    s.errors
                );
            }
            Err(e) => warn!("acpi: a table not loaded: {}", ErrorLine(it, &e)),
        }
        log_errors(it, before);
    }
    // The interrupt model before anything reads _PRT (ACPI 6.5, 5.8.1
    // _PIC): 1, the APIC (x86-64's I/O APIC); 3, the GIC (aarch64).
    let model = if cfg!(target_arch = "x86_64") { 1 } else { 3 };
    let before = it.error_count;
    match it.evaluate("\\_PIC", &mut [Value::Integer(model)]) {
        Ok(Some(_)) => {
            info!("acpi: \\_PIC({model}) evaluated (interrupt model {})", ModelName(model))
        }
        Ok(None) => {
            info!("acpi: no \\_PIC (the firmware's _PRT does not depend on the interrupt model)")
        }
        Err(e) => warn!("acpi: \\_PIC({model}) failed: {}", ErrorLine(it, &e)),
    }
    log_errors(it, before);
    // The EC device, its _REG, before the _INI methods that may read it.
    let ec = ec::discover(it, ecdt_found);
    let before = it.error_count;
    let init = it.initialize();
    log_errors(it, before);
    let (nodes, devices, methods) = census(it);
    info!(
        "acpi: AML: {} definition block{} (the DSDT and {} SSDT{}), {nodes} objects ({devices} devices, {methods} methods); \
         {} devices and processors looked at, {} present, _INI run on {} ({} failed, {} _STA failed); \
         {} errors; {} steps at most in one evaluation",
        loaded,
        if loaded == 1 { "" } else { "s" },
        loaded.saturating_sub(1),
        if loaded == 2 { "" } else { "s" },
        init.devices,
        init.present,
        init.ini_run,
        init.ini_failed,
        init.sta_failed,
        it.error_count,
        it.max_steps
    );
    log_osi(it);
    route_pci(it);
    events::arm(it, fadt(), ec);
    backlight::find(it, events::on_ac());
    if ec::simulated() {
        ec::start_sim(ec.and_then(|e| e.gpe));
    }
    events::notifications(it);
    READY.store(true, Ordering::Release);
}

/// Every root bridge's `_PRT`, its links resolved (each link once).
fn route_pci(it: &mut Aml) {
    let before = it.error_count;
    let mut bridges = Vec::new();
    for id in [&b"PNP0A08"[..], &b"PNP0A03"[..]] {
        if let Ok(found) = it.find_devices(id) {
            for b in found {
                if !bridges.contains(&b) {
                    let _ = TryVec::try_push(&mut bridges, b);
                }
            }
        }
    }
    let mut routes = Vec::new();
    let mut links: Vec<(NodeId, Option<aml::PciIrq>)> = Vec::new();
    for bridge in bridges {
        let bus = match it.child(bridge, *b"_BBN") {
            Ok(Some(v)) => v.to_integer(true).unwrap_or(0) as u8,
            _ => 0,
        };
        let entries = match it.pci_routing(bridge) {
            Ok(e) => e,
            Err(e) => {
                warn!("acpi: {}'s _PRT cannot be read: {}", it.ns.path(bridge), ErrorLine(it, &e));
                continue;
            }
        };
        let mut set = 0u32;
        for e in &entries {
            let irq = match e.source {
                None => it.pci_irq(e).ok(),
                Some(link) => match links.iter().find(|(l, _)| *l == link) {
                    Some((_, irq)) => *irq,
                    None => {
                        let irq = match it.pci_irq(e) {
                            Ok(irq) => {
                                info!(
                                    "acpi: link {} {} GSI {} ({}, active {})",
                                    it.ns.path(link),
                                    if irq.assigned {
                                        "given (its _PRS's first, by _SRS)"
                                    } else {
                                        "set to"
                                    },
                                    irq.gsi,
                                    if irq.level { "level" } else { "edge" },
                                    if irq.active_low { "low" } else { "high" }
                                );
                                if irq.assigned {
                                    set += 1;
                                }
                                Some(irq)
                            }
                            Err(err) => {
                                warn!(
                                    "acpi: link {} not resolved: {}",
                                    it.ns.path(link),
                                    ErrorLine(it, &err)
                                );
                                None
                            }
                        };
                        let _ = TryVec::try_push(&mut links, (link, irq));
                        irq
                    }
                },
            };
            let Some(irq) = irq else { continue };
            let route = PciInterrupt {
                bus,
                device: (e.device & 0x1f) as u8,
                pin: e.pin & 3,
                gsi: irq.gsi,
                level: irq.level,
                active_low: irq.active_low,
                link: e.source.and_then(|l| it.ns.node(l)).map(|n| n.name),
            };
            let _ = TryVec::try_push(&mut routes, route);
        }
        info!(
            "acpi: {}'s _PRT (bus {bus}): {} entries, {} routed{}",
            it.ns.path(bridge),
            entries.len(),
            routes.iter().filter(|r| r.bus == bus).count(),
            if set > 0 { ", links given an interrupt by _SRS" } else { "" }
        );
    }
    log_errors(it, before);
    *ROUTES.lock() = routes;
}

/// (objects, devices, methods) in the namespace.
fn census(it: &Aml) -> (usize, u32, u32) {
    let (mut devices, mut methods) = (0, 0);
    it.ns.walk(ROOT, |n, _| {
        match it.ns.object(n) {
            Some(Object::Device) => devices += 1,
            Some(Object::Method(_)) => methods += 1,
            _ => {}
        }
        true
    });
    (it.ns.len(), devices, methods)
}

/// The `_OSI` strings asked and gala's answers, on one line.
fn log_osi(it: &Aml) {
    let q = it.osi_queries();
    if q.is_empty() {
        info!("acpi: the firmware asked no _OSI");
        return;
    }
    let mut line = Line::new();
    for (i, o) in q.iter().enumerate() {
        let _ = write!(
            line,
            "{}\"{}\" {}",
            if i > 0 { ", " } else { "" },
            Printable(o.text()),
            if o.answer { "yes" } else { "no" }
        );
    }
    info!("acpi: _OSI asked (answered as Windows 11): {}", line.as_str());
}

/// Logs the errors recorded since the count was `before`.
fn log_errors(it: &Aml, before: u64) {
    let new = it.error_count.saturating_sub(before);
    if new == 0 {
        return;
    }
    let kept: Vec<Error> = {
        let mut v = Vec::new();
        for e in it.last_errors() {
            let _ = TryVec::try_push(&mut v, *e);
        }
        v
    };
    let shown = (new as usize).min(kept.len());
    for e in &kept[kept.len() - shown..] {
        warn!("acpi: AML error: {}", ErrorLine(it, e));
    }
    if new as usize > shown {
        warn!("acpi: {} more AML errors not kept", new as usize - shown);
    }
}

fn note_stats(it: &mut Aml) {
    let (nodes, devices, methods) = census(it);
    let mut last = [const { Line::new() }; aml::KEPT_ERRORS];
    let mut n = 0;
    for (slot, e) in last.iter_mut().zip(it.last_errors()) {
        let _ = write!(slot, "{}", ErrorLine(it, e));
        n += 1;
    }
    *STATS.lock() = Some(Stats {
        tables: it.tables().len() as u32,
        nodes,
        devices,
        methods,
        errors: it.error_count,
        last,
        last_count: n,
        methods_run: it.methods_run,
        max_steps: it.max_steps,
        refused: it.platform.refused,
        ec: ec::stats(it),
        ec_failed: it.platform.ec_failed,
    });
}

/// The state dump's lines (never waits for the interpreter).
pub fn dump() {
    let Some(guard) = STATS.try_lock() else {
        info!("statedump: acpi: (its statistics are being written)");
        return;
    };
    let Some(s) = guard.as_ref() else {
        info!("statedump: acpi: no AML loaded");
        return;
    };
    info!(
        "statedump: acpi: {} tables, {} objects ({} devices, {} methods); {} methods run, {} steps at most; \
         {} errors; {} accesses refused; {} PCI routes",
        s.tables,
        s.nodes,
        s.devices,
        s.methods,
        s.methods_run,
        s.max_steps,
        s.errors,
        s.refused,
        ROUTES.try_lock().map_or(0, |r| r.len())
    );
    info!(
        "statedump: acpi: {} SCIs and GED interrupts ({} pending), {} fixed events, GPEs and GED events serviced, {} Notify operations",
        events::SCIS.load(Ordering::Relaxed),
        if events::SCI_PENDING.load(Ordering::Relaxed) { 1 } else { 0 },
        events::EVENTS.load(Ordering::Relaxed),
        events::NOTIFIES.load(Ordering::Relaxed)
    );
    if let Some(e) = s.ec {
        info!(
            "statedump: acpi: EC: {} reads, {} writes, {} queries, {} timeouts, {} stale bytes dropped, {} us the longest wait; {} region accesses failed{}",
            e.reads,
            e.writes,
            e.queries,
            e.timeouts,
            e.stale,
            e.max_wait_us,
            s.ec_failed,
            if ec::simulated() { " (ec=sim)" } else { "" }
        );
        if let Some(t) = e.last_timeout {
            info!("statedump: acpi: EC: the last timeout: {t}");
        }
    }
    backlight::dump();
    sleep::dump();
    for l in &s.last[..s.last_count] {
        info!("statedump: acpi: error {}", l.as_str());
    }
}

/// Whether the firmware's AML is loaded.
pub fn ready() -> bool {
    READY.load(Ordering::Acquire)
}

fn trim(b: &[u8]) -> &[u8] {
    let end = b.iter().rposition(|&c| c != b' ' && c != 0).map_or(0, |i| i + 1);
    &b[..end]
}

/// An interpreter error with its table's signature, offset and method.
struct ErrorLine<'a>(&'a Aml, &'a Error);

impl fmt::Display for ErrorLine<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (it, e) = (self.0, self.1);
        let sig = it.tables().get(usize::from(e.table)).map_or(*b"????", |t| t.signature);
        write!(f, "{} at {}+{:#x}", e.kind, Printable(&sig), e.offset)?;
        if let Some(m) = e.method {
            write!(f, " in {}", it.ns.path(m))?;
        }
        Ok(())
    }
}

struct ModelName(u64);

impl fmt::Display for ModelName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self.0 {
            0 => "PIC",
            1 => "APIC",
            2 => "SAPIC",
            3 => "GIC",
            _ => "?",
        })
    }
}

struct FadtLine<'a>(&'a Fadt);

impl fmt::Display for FadtLine<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let a = self.0;
        write!(f, "FADT revision {}: DSDT at {:#x}", a.revision, a.dsdt)?;
        if a.hardware_reduced() {
            return f.write_str(", hardware-reduced (no PM1 blocks, no SCI from them)");
        }
        write!(f, ", SCI {}", a.sci_int)?;
        let reg = |f: &mut fmt::Formatter<'_>,
                   name: &str,
                   r: Option<crate::boot::acpi::Register>| match r {
            Some(r) => write!(
                f,
                ", {name} {} {:#x}",
                if r.space == crate::boot::acpi::Register::IO { "port" } else { "memory" },
                r.address
            ),
            None => Ok(()),
        };
        reg(f, "PM1a_EVT", a.pm1a_evt)?;
        reg(f, "PM1b_EVT", a.pm1b_evt)?;
        reg(f, "PM1a_CNT", a.pm1a_cnt)?;
        reg(f, "PM1b_CNT", a.pm1b_cnt)?;
        reg(f, "GPE0", a.gpe0)?;
        if a.smi_cmd != 0 {
            write!(f, ", SMI_CMD {:#x} (ACPI_ENABLE {:#x})", a.smi_cmd, a.acpi_enable)?;
        }
        match a.reset {
            Some((r, v)) => write!(
                f,
                ", reset register {} {:#x} value {v:#x}",
                if r.space == crate::boot::acpi::Register::IO { "port" } else { "memory" },
                r.address
            ),
            None => f.write_str(", no reset register"),
        }
    }
}

/// A line of text that needs no heap (cut at 240 bytes).
pub(crate) struct Line {
    buf: [u8; 240],
    len: usize,
}

impl Line {
    pub(crate) const fn new() -> Self {
        Line { buf: [0; 240], len: 0 }
    }

    pub(crate) fn as_str(&self) -> &str {
        core::str::from_utf8(&self.buf[..self.len]).unwrap_or("")
    }
}

impl Write for Line {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let n = s.len().min(self.buf.len() - self.len);
        self.buf[self.len..self.len + n].copy_from_slice(&s.as_bytes()[..n]);
        self.len += n;
        Ok(())
    }
}
