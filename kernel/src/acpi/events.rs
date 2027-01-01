//! ACPI's events (ACPI 6.5 chapter 5's "ACPI Event Programming Model"):
//! the SCI and what raises it, the PM1 fixed events (the power button)
//! and the general-purpose events whose `\_GPE._Lxx`/`_Exx` methods the
//! firmware gives, and the Notify operations those methods (and any
//! other) make, on the power devices gala reads: batteries (PNP0C0A), AC
//! adapters (ACPI0003), lids (PNP0C0D) and control-method power and
//! sleep buttons (PNP0C0C, PNP0C0E).
//!
//! At boot (`arm`, after the AML is initialized): the power devices
//! found and logged with their state, the power status computed
//! (`POWER`), every GPE disabled and its status cleared, then those with
//! a method enabled; the fixed power button's enable set (unless the
//! FADT says the button is a control-method device); the SCI routed
//! (x86-64: `ioapic::route_sci`, level, shareable).
//!
//! The SCI's interrupt only marks it pending and wakes the acpi thread
//! (`on_sci`); the line stays masked (it is level-triggered) until the
//! thread has read and cleared what raised it (`service`), every fixed
//! event and GPE it found logged. A Notify is logged with its device and
//! value, and acted on: a battery's or adapter's status read again, a
//! lid's `_LID` read (closed: Windows' default is to sleep, which gala
//! does not do yet: said, nothing done), a power button's press handed to
//! `nt::power::power_button` (Windows' default: shut down).

use super::{Aml, ErrorLine, log_errors};
use crate::boot::acpi::{Fadt, Register};
use crate::mm::heap::TryVec;
use crate::nt::platform::PowerStatus;
use crate::sync::IrqMutex;
use crate::{info, warn};
use alloc::vec::Vec;
use aml::power::{self, BatteryInfo, BatteryStatus};
use aml::{NodeId, ROOT, sta};
use core::fmt::Write;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

/// PM1 status and enable bits (chapter 4's PM1 event registers): the
/// timer, the global lock's release, the power and sleep buttons, the
/// RTC alarm.
const TMR: u16 = 1 << 0;
const GBL: u16 = 1 << 5;
const PWRBTN: u16 = 1 << 8;
const SLPBTN: u16 = 1 << 9;
const RTC: u16 = 1 << 10;
const FIXED: u16 = TMR | GBL | PWRBTN | SLPBTN | RTC;

/// GPEs looked at (GPE0's at most 128 bytes would be 512; QEMU's and a
/// laptop's are far fewer).
const MAX_GPES: usize = 256;

/// The power devices found at boot.
#[derive(Default)]
struct Devices {
    batteries: Vec<NodeId>,
    adapters: Vec<NodeId>,
    lids: Vec<NodeId>,
    power_buttons: Vec<NodeId>,
    sleep_buttons: Vec<NodeId>,
    /// GPE n's method and whether it is level-triggered (`_Lxx`).
    gpes: Vec<(u16, NodeId, bool)>,
    /// The Generic Event Devices' interrupts (ACPI0013, 5.6.9): the GSIV
    /// and its device, in `GED_PENDING`'s bit order.
    ged: Vec<(u32, NodeId)>,
    /// The embedded controller's GPE and its device (`ec::discover`).
    ec_gpe: Option<(u16, Option<NodeId>)>,
}

/// GPEs raised by gala's model of an EC (`ec=sim`; `raise_gpe`), which
/// the GPE0 block never shows: a bit per GPE below 64.
static SIMULATED_GPES: AtomicU64 = AtomicU64::new(0);

/// `ec=sim`: the model's GPE line rose. Taken as GPE `n` firing (if it
/// is enabled) at the next service. (x86-64's: the host's events come
/// through pc-testdev.)
#[cfg(target_arch = "x86_64")]
pub(super) fn raise_gpe(n: u16) {
    if n < 64 {
        SIMULATED_GPES.fetch_or(1 << n, Ordering::AcqRel);
        wake_for_event();
    }
}

/// The most Generic Event Device interrupts taken (a bit each in
/// `GED_PENDING`).
const MAX_GED: usize = 64;

/// The GED interrupts that came and whose `_EVT` has not run, a bit per
/// entry of `Devices::ged`.
static GED_PENDING: AtomicU64 = AtomicU64::new(0);
/// Each entry's GSIV, for the interrupt's handler (which must not take
/// `DEVICES`' lock for long): 0 for none.
static GED_GSIV: [core::sync::atomic::AtomicU32; MAX_GED] =
    [const { core::sync::atomic::AtomicU32::new(0) }; MAX_GED];

static DEVICES: IrqMutex<Option<Devices>> = IrqMutex::named("acpi.devices", None);

/// The power status the AML last gave (`refresh_power`).
static POWER: IrqMutex<Option<PowerStatus>> = IrqMutex::named("acpi.power", None);

/// The SCI came and is not yet serviced.
pub(super) static SCI_PENDING: AtomicBool = AtomicBool::new(false);
/// SCIs taken, fixed events and GPEs serviced, Notify operations seen.
pub(super) static SCIS: AtomicU64 = AtomicU64::new(0);
pub(super) static EVENTS: AtomicU64 = AtomicU64::new(0);
pub(super) static NOTIFIES: AtomicU64 = AtomicU64::new(0);

#[cfg(target_arch = "x86_64")]
static SCI_LINE: IrqMutex<Option<crate::arch::ioapic::Line>> = IrqMutex::named("acpi.sci", None);

/// The SCI's interrupt: marks it pending and wakes the acpi thread (under
/// the queue's lock, which the thread holds while it decides to sleep).
#[cfg(target_arch = "x86_64")]
fn on_sci() {
    wake_for_event();
}

/// A Generic Event Device's interrupt (`gsiv`): its entry marked pending,
/// the acpi thread woken as for the SCI.
#[cfg(target_arch = "aarch64")]
fn on_ged(gsiv: u32) {
    for (i, g) in GED_GSIV.iter().enumerate() {
        if g.load(Ordering::Relaxed) == gsiv {
            GED_PENDING.fetch_or(1 << i, Ordering::AcqRel);
        }
    }
    wake_for_event();
}

fn wake_for_event() {
    let q = super::QUEUE.lock();
    SCI_PENDING.store(true, Ordering::Release);
    let thread = q.thread;
    drop(q);
    SCIS.fetch_add(1, Ordering::Relaxed);
    if let Some(t) = thread {
        crate::sched::wake(t);
    }
}

fn read(r: Register, offset: u64, bits: u8) -> Option<u64> {
    let at = Register { address: r.address + offset, ..r };
    super::power::read(at, bits).ok()
}

fn write(r: Register, offset: u64, bits: u8, value: u64) {
    let at = Register { address: r.address + offset, ..r };
    let _ = super::power::write(at, bits, value);
}

/// Finds the power devices and the GPE methods, logs them, computes the
/// power status, enables the events and routes the SCI.
pub(super) fn arm(it: &mut Aml, fadt: Option<Fadt>, ec: Option<super::ec::Found>) {
    let before = it.error_count;
    let mut d =
        Devices { ec_gpe: ec.and_then(|e| e.gpe.map(|g| (g, e.device))), ..Devices::default() };
    let find = |it: &mut Aml, id: &[u8], into: &mut Vec<NodeId>| {
        if let Ok(found) = it.find_devices(id) {
            *into = found;
        }
    };
    find(it, b"PNP0C0A", &mut d.batteries);
    find(it, b"ACPI0003", &mut d.adapters);
    find(it, b"PNP0C0D", &mut d.lids);
    find(it, b"PNP0C0C", &mut d.power_buttons);
    find(it, b"PNP0C0E", &mut d.sleep_buttons);
    let mut geds = Vec::new();
    find(it, b"ACPI0013", &mut geds);
    for g in geds {
        match it.event_interrupts(g) {
            Ok(list) => {
                for i in list {
                    for &gsiv in i.list() {
                        if d.ged.len() < MAX_GED {
                            GED_GSIV[d.ged.len()].store(gsiv, Ordering::Relaxed);
                            let _ = TryVec::try_push(&mut d.ged, (gsiv, g));
                        }
                    }
                    info!(
                        "acpi: Generic Event Device {}: interrupt{} {:?} ({}, active {})",
                        it.ns.path(g),
                        if i.count == 1 { "" } else { "s" },
                        i.list(),
                        if i.edge { "edge" } else { "level" },
                        if i.active_low { "low" } else { "high" }
                    );
                }
            }
            Err(e) => warn!(
                "acpi: Generic Event Device {}'s _CRS cannot be read: {}: its events are not taken",
                it.ns.path(g),
                ErrorLine(it, &e)
            ),
        }
    }
    if let Some(gpe) = it.ns.child(ROOT, *b"_GPE") {
        let mut children: Vec<NodeId> = Vec::new();
        for &c in it.ns.node(gpe).map_or(&[][..], |n| &n.children[..]) {
            let _ = TryVec::try_push(&mut children, c);
        }
        for c in children {
            let Some(name) = it.ns.node(c).map(|n| n.name) else { continue };
            let level = match name[1] {
                b'L' => true,
                b'E' => false,
                _ => continue,
            };
            if name[0] != b'_' {
                continue;
            }
            let hex = |b: u8| char::from(b).to_digit(16);
            if let (Some(hi), Some(lo)) = (hex(name[2]), hex(name[3])) {
                let n = (hi * 16 + lo) as u16;
                if usize::from(n) < MAX_GPES {
                    let _ = TryVec::try_push(&mut d.gpes, (n, c, level));
                }
            }
        }
    }
    let mut line = super::Line::new();
    let list = |what: &str, nodes: &[NodeId], line: &mut super::Line| {
        let _ = write!(line, "{}{} {what}", if line.len == 0 { "" } else { ", " }, nodes.len());
        for (i, n) in nodes.iter().enumerate() {
            let _ = write!(line, "{}{}", if i == 0 { " (" } else { ", " }, it.ns.path(*n));
        }
        if !nodes.is_empty() {
            let _ = line.write_str(")");
        }
    };
    list("batteries", &d.batteries, &mut line);
    list("AC adapters", &d.adapters, &mut line);
    list("lids", &d.lids, &mut line);
    list("power button devices", &d.power_buttons, &mut line);
    list("sleep button devices", &d.sleep_buttons, &mut line);
    let ged_count = d.ged.len();
    info!("acpi: power devices: {}", line.as_str());
    for &l in &d.lids {
        let _ = log_lid(it, l);
    }
    *DEVICES.lock() = Some(d);
    refresh_power(it, true);
    log_errors(it, before);
    if let Some(f) = fadt
        && !f.hardware_reduced()
    {
        enable_events(it, &f);
        route_sci(&f);
    }
    if ged_count > 0 {
        route_ged(it);
    }
}

/// Routes every Generic Event Device interrupt (ACPI's GSIV is the GIC's
/// INTID), edge or level as its descriptor says.
#[cfg(target_arch = "aarch64")]
fn route_ged(it: &mut Aml) {
    let list: Vec<(u32, NodeId)> = {
        let guard = DEVICES.lock();
        let mut v = Vec::new();
        for &x in guard.as_ref().map_or(&[][..], |d| &d.ged[..]) {
            let _ = TryVec::try_push(&mut v, x);
        }
        v
    };
    for (gsiv, node) in list {
        // The trigger as its descriptor says (read again: the list keeps
        // only the numbers).
        let edge = it
            .event_interrupts(node)
            .ok()
            .and_then(|l| l.into_iter().find(|i| i.list().contains(&gsiv)))
            .is_none_or(|i| i.edge);
        match crate::arch::gic::route_spi(gsiv, edge, on_ged) {
            Ok(()) => info!(
                "acpi: Generic Event Device {}: interrupt {gsiv} routed (GIC SPI, {}): its _EVT runs on the acpi thread",
                it.ns.path(node),
                if edge { "edge" } else { "level" }
            ),
            Err(e) => warn!(
                "acpi: Generic Event Device {}: interrupt {gsiv} not routed ({e}): its events are lost",
                it.ns.path(node)
            ),
        }
    }
}

#[cfg(not(target_arch = "aarch64"))]
fn route_ged(it: &mut Aml) {
    let _ = it;
    warn!(
        "acpi: a Generic Event Device's interrupts are not routed on this architecture (only aarch64's GIC): its events are lost"
    );
}

/// The Generic Event Device interrupts that came: each one's `_EVT` with
/// its GSIV, logged; a level one's SPI enabled again after it.
fn service_ged(it: &mut Aml) {
    let pending = GED_PENDING.swap(0, Ordering::AcqRel);
    if pending == 0 {
        return;
    }
    let list: Vec<(u32, NodeId)> = {
        let guard = DEVICES.lock();
        let mut v = Vec::new();
        for &x in guard.as_ref().map_or(&[][..], |d| &d.ged[..]) {
            let _ = TryVec::try_push(&mut v, x);
        }
        v
    };
    for (i, &(gsiv, node)) in list.iter().enumerate() {
        if pending & (1 << i) == 0 {
            continue;
        }
        EVENTS.fetch_add(1, Ordering::Relaxed);
        let before = it.error_count;
        let start = crate::time::raw_monotonic_ns();
        match it.generic_event(node, gsiv) {
            Ok(true) => info!(
                "acpi: Generic Event Device {}: interrupt {gsiv}: _EVT({gsiv}) evaluated in {} us",
                it.ns.path(node),
                (crate::time::raw_monotonic_ns() - start) / 1000
            ),
            Ok(false) => warn!(
                "acpi: Generic Event Device {}: interrupt {gsiv} came and it has no _EVT",
                it.ns.path(node)
            ),
            Err(e) => warn!(
                "acpi: Generic Event Device {}: _EVT({gsiv}) failed: {}",
                it.ns.path(node),
                ErrorLine(it, &e)
            ),
        }
        log_errors(it, before);
        #[cfg(target_arch = "aarch64")]
        crate::arch::gic::spi_serviced(gsiv);
    }
}

/// Every GPE disabled and cleared, then those with a method enabled; the
/// fixed power button enabled unless it is a control-method device.
fn enable_events(it: &Aml, f: &Fadt) {
    if let Some(g) = f.gpe0 {
        let half = u64::from(f.gpe0_len / 2);
        for i in 0..half {
            write(g, half + i, 8, 0);
            write(g, i, 8, 0xff);
        }
        let guard = DEVICES.lock();
        let gpes = guard.as_ref().map_or(&[][..], |d| &d.gpes[..]);
        let mut line = super::Line::new();
        for &(n, node, level) in gpes {
            let (byte, bit) = (u64::from(n / 8), n % 8);
            if byte >= half {
                continue;
            }
            let en = read(g, half + byte, 8).unwrap_or(0);
            write(g, half + byte, 8, en | 1 << bit);
            let _ = write!(
                line,
                "{}{n:#04x} ({}, {})",
                if line.len == 0 { "" } else { ", " },
                it.ns.path(node),
                if level { "level" } else { "edge" }
            );
        }
        if let Some((n, _)) = guard.as_ref().and_then(|d| d.ec_gpe) {
            let (byte, bit) = (u64::from(n / 8), n % 8);
            if byte < half {
                let en = read(g, half + byte, 8).unwrap_or(0);
                write(g, half + byte, 8, en | 1 << bit);
                let _ = write!(
                    line,
                    "{}{n:#04x} (the embedded controller's)",
                    if line.len == 0 { "" } else { ", " }
                );
            } else {
                warn!("acpi: the EC's GPE {n:#04x} is beyond GPE0 ({half} bytes): not enabled");
            }
        }
        if line.len == 0 {
            info!("acpi: no GPE has a method: none enabled");
        } else {
            info!("acpi: GPEs enabled: {}", line.as_str());
        }
    }
    let fixed_button = f.flags & Fadt::PWR_BUTTON == 0;
    for evt in [f.pm1a_evt, f.pm1b_evt].into_iter().flatten() {
        let half = u64::from(f.pm1_evt_len / 2);
        write(evt, half, 16, if fixed_button { u64::from(PWRBTN) } else { 0 });
        write(evt, 0, 16, u64::from(FIXED));
    }
    if fixed_button {
        info!("acpi: the fixed power button's event enabled (PM1 PWRBTN_EN)");
    } else {
        info!(
            "acpi: the power button is a control-method device (FADT PWR_BUTTON): its Notify is the press"
        );
    }
}

/// Routes the SCI and unmasks it.
#[cfg(target_arch = "x86_64")]
fn route_sci(f: &Fadt) {
    match crate::arch::ioapic::route_sci(f.sci_int, on_sci) {
        Ok(line) => {
            info!("acpi: the SCI (SCI_INT {}) on {line}", f.sci_int);
            crate::arch::ioapic::line_serviced(&line);
            *SCI_LINE.lock() = Some(line);
        }
        Err(e) => {
            warn!("acpi: the SCI (SCI_INT {}) cannot be routed ({e}): no ACPI events", f.sci_int)
        }
    }
}

#[cfg(not(target_arch = "x86_64"))]
fn route_sci(f: &Fadt) {
    warn!(
        "acpi: the SCI (SCI_INT {}) is not routed on this architecture: no ACPI events",
        f.sci_int
    );
}

/// The acpi thread's answer to an SCI: the fixed events and GPEs that
/// raised it read, logged, cleared and handled, then the line unmasked.
pub(super) fn service(it: &mut Aml, fadt: Option<Fadt>) {
    let button = match fadt {
        Some(f) if !f.hardware_reduced() => fixed_and_gpes(it, &f),
        _ => false,
    };
    service_ged(it);
    notifications(it);
    #[cfg(target_arch = "x86_64")]
    if let Some(line) = SCI_LINE.lock().as_ref() {
        crate::arch::ioapic::line_serviced(line);
    }
    if button {
        crate::nt::power::power_button();
    }
}

/// PM1's fixed events and GPE0's events that raised the SCI, cleared and
/// handled; whether the fixed power button was among them.
fn fixed_and_gpes(it: &mut Aml, f: &Fadt) -> bool {
    let mut button = false;
    for (name, evt) in [("PM1a", f.pm1a_evt), ("PM1b", f.pm1b_evt)] {
        let Some(evt) = evt else { continue };
        let half = u64::from(f.pm1_evt_len / 2);
        let status = read(evt, 0, 16).unwrap_or(0) as u16;
        let enabled = read(evt, half, 16).unwrap_or(0) as u16;
        let fired = status & enabled & FIXED;
        if fired == 0 {
            continue;
        }
        write(evt, 0, 16, u64::from(fired));
        EVENTS.fetch_add(u64::from(fired.count_ones()), Ordering::Relaxed);
        let mut what = super::Line::new();
        for (bit, text) in [
            (PWRBTN, "the power button"),
            (SLPBTN, "the sleep button"),
            (RTC, "the RTC alarm"),
            (GBL, "the global lock released"),
            (TMR, "the PM timer's carry"),
        ] {
            if fired & bit != 0 {
                let _ = write!(what, "{}{text}", if what.len == 0 { "" } else { ", " });
            }
        }
        info!("acpi: SCI: {name} status {status:#06x}: {}", what.as_str());
        button |= fired & PWRBTN != 0;
    }
    if let Some(g) = f.gpe0 {
        let half = u64::from(f.gpe0_len / 2);
        let gpes: Vec<(u16, NodeId, bool)> = {
            let guard = DEVICES.lock();
            let mut v = Vec::new();
            for &x in guard.as_ref().map_or(&[][..], |d| &d.gpes[..]) {
                let _ = TryVec::try_push(&mut v, x);
            }
            v
        };
        let ec_gpe = DEVICES.lock().as_ref().and_then(|d| d.ec_gpe);
        let simulated = SIMULATED_GPES.swap(0, Ordering::AcqRel);
        for i in 0..half {
            let enabled = read(g, half + i, 8).unwrap_or(0);
            let sim = if i < 8 { (simulated >> (8 * i)) & 0xff } else { 0 };
            let fired = (read(g, i, 8).unwrap_or(0) | sim) & enabled;
            for bit in (0..8).filter(|b| fired & 1 << b != 0) {
                let n = (i * 8 + bit) as u16;
                EVENTS.fetch_add(1, Ordering::Relaxed);
                if let Some((_, device)) = ec_gpe.filter(|e| e.0 == n) {
                    info!(
                        "acpi: SCI: GPE {n:#04x}: the embedded controller's{}",
                        if sim & 1 << bit != 0 { " (raised by ec=sim's model)" } else { "" }
                    );
                    // Cleared first: a query that follows may raise it again.
                    write(g, i, 8, 1 << bit);
                    super::ec::service(it, device);
                    continue;
                }
                let Some(&(_, node, level)) = gpes.iter().find(|g| g.0 == n) else {
                    warn!("acpi: SCI: GPE {n:#04x} enabled with no method: cleared");
                    write(g, i, 8, 1 << bit);
                    continue;
                };
                info!("acpi: SCI: GPE {n:#04x}: {}", it.ns.path(node));
                if !level {
                    write(g, i, 8, 1 << bit);
                }
                let before = it.error_count;
                if let Err(e) = it.evaluate_node(node, &mut []) {
                    warn!("acpi: GPE {n:#04x}'s method failed: {}", ErrorLine(it, &e));
                }
                log_errors(it, before);
                if level {
                    write(g, i, 8, 1 << bit);
                }
            }
        }
    }
    button
}

/// Every Notify made since the last look: logged, and acted on.
pub(super) fn notifications(it: &mut Aml) {
    let list = it.take_notifications();
    if list.is_empty() {
        return;
    }
    NOTIFIES.fetch_add(list.len() as u64, Ordering::Relaxed);
    let kind = |n: NodeId| {
        let guard = DEVICES.lock();
        let Some(d) = guard.as_ref() else { return Kind::Other };
        if d.batteries.contains(&n) {
            Kind::Battery
        } else if d.adapters.contains(&n) {
            Kind::Adapter
        } else if d.lids.contains(&n) {
            Kind::Lid
        } else if d.power_buttons.contains(&n) {
            Kind::PowerButton
        } else if d.sleep_buttons.contains(&n) {
            Kind::SleepButton
        } else if super::backlight::is_panel(n) {
            Kind::Panel
        } else {
            Kind::Other
        }
    };
    let mut power = false;
    let mut button = false;
    let mut sleep = None;
    for n in list {
        let k = kind(n.node);
        info!("acpi: Notify({}, {:#04x}){}", it.ns.path(n.node), n.value, k.what(n.value));
        match k {
            Kind::Battery | Kind::Adapter => power = true,
            Kind::Lid if n.value == 0x80 && log_lid(it, n.node) == Some(false) => {
                sleep = Some("the lid's close (Windows' default action: sleep)");
            }
            Kind::PowerButton if n.value == 0x80 => button = true,
            Kind::SleepButton if n.value == 0x80 => {
                sleep = Some("the sleep button (Windows' default action: sleep)");
            }
            Kind::Panel if n.value >= 0x85 => super::backlight::key(it, n.value, on_ac()),
            _ => {}
        }
    }
    if power {
        refresh_power(it, true);
        super::backlight::power_source(it, on_ac());
    }
    if button {
        crate::nt::power::power_button();
    }
    if let Some(cause) = sleep {
        let _ = super::sleep::sleep(it, super::fadt(), super::facs(), cause);
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Battery,
    Adapter,
    Lid,
    PowerButton,
    SleepButton,
    Panel,
    Other,
}

impl Kind {
    /// What a Notify value means for this kind of device (chapter 5's
    /// notification values: 0x80 a status change, 0x81 an information
    /// change; 0x00-0x7f are the device-independent ones).
    fn what(self, value: u8) -> &'static str {
        match (self, value) {
            (Kind::Battery, 0x80) => ": the battery's status changed",
            (Kind::Battery, 0x81) => ": the battery's information changed",
            (Kind::Adapter, 0x80) => ": the AC adapter's status changed",
            (Kind::Lid, 0x80) => ": the lid's status changed",
            (Kind::PowerButton, 0x80) => ": the power button pressed",
            (Kind::SleepButton, 0x80) => ": the sleep button pressed",
            (Kind::Panel, 0x85) => ": cycle the brightness",
            (Kind::Panel, 0x86) => ": the brightness-up key",
            (Kind::Panel, 0x87) => ": the brightness-down key",
            (Kind::Panel, 0x88) => ": brightness to zero",
            (Kind::Panel, 0x89) => ": the display off",
            (_, 0x00) => ": bus check",
            (_, 0x01) => ": device check",
            (_, 0x02) => ": device wake",
            (_, 0x03) => ": eject request",
            _ => "",
        }
    }
}

/// A lid's state, logged: open (Some(true)), closed, or not known.
fn log_lid(it: &mut Aml, lid: NodeId) -> Option<bool> {
    match it.lid_open(lid) {
        Ok(Some(open)) => {
            info!("acpi: lid {}: {}", it.ns.path(lid), if open { "open" } else { "closed" });
            Some(open)
        }
        Ok(None) => {
            warn!("acpi: lid {} has no _LID", it.ns.path(lid));
            None
        }
        Err(e) => {
            warn!("acpi: lid {}'s _LID failed: {}", it.ns.path(lid), ErrorLine(it, &e));
            None
        }
    }
}

/// Reads every AC adapter's `_PSR` and every present battery's
/// information and status into `POWER` (`log`: a line each).
pub(super) fn refresh_power(it: &mut Aml, log: bool) {
    let (batteries, adapters) = {
        let guard = DEVICES.lock();
        let Some(d) = guard.as_ref() else { return };
        let copy = |v: &[NodeId]| {
            let mut out = Vec::new();
            for &n in v {
                let _ = TryVec::try_push(&mut out, n);
            }
            out
        };
        (copy(&d.batteries), copy(&d.adapters))
    };
    let mut s = PowerStatus { ac_online: None, ..PowerStatus::default() };
    let mut adapter_seen = false;
    for a in adapters {
        match it.power_source(a) {
            Ok(Some(on)) => {
                adapter_seen = true;
                s.ac_online = Some(s.ac_online == Some(true) || on);
                if log {
                    info!(
                        "acpi: AC adapter {}: {}",
                        it.ns.path(a),
                        if on { "on line" } else { "off line" }
                    );
                }
            }
            Ok(None) => {}
            Err(e) => {
                warn!("acpi: AC adapter {}'s _PSR failed: {}", it.ns.path(a), ErrorLine(it, &e))
            }
        }
    }
    let mut rate: i64 = 0;
    for b in batteries {
        let present = it.status(b).map(|v| v & sta::BATTERY != 0).unwrap_or(false);
        if !present {
            if log {
                info!("acpi: battery {}: not present", it.ns.path(b));
            }
            continue;
        }
        let info = match it.battery_info(b) {
            Ok(Some(i)) => i,
            Ok(None) => {
                warn!("acpi: battery {} has neither _BIX nor _BIF", it.ns.path(b));
                continue;
            }
            Err(e) => {
                warn!("acpi: battery {}'s _BIX/_BIF failed: {}", it.ns.path(b), ErrorLine(it, &e));
                continue;
            }
        };
        let st = match it.battery_status(b) {
            Ok(Some(st)) => st,
            Ok(None) => BatteryStatus {
                state: 0,
                rate: power::UNKNOWN,
                remaining: power::UNKNOWN,
                voltage: power::UNKNOWN,
            },
            Err(e) => {
                warn!("acpi: battery {}'s _BST failed: {}", it.ns.path(b), ErrorLine(it, &e));
                continue;
            }
        };
        add_battery(&mut s, &mut rate, &info, &st);
        if log {
            info!("acpi: battery {}: {}", it.ns.path(b), BatteryLine(&info, &st));
        }
    }
    s.rate_mw = rate.clamp(i64::from(i32::MIN), i64::from(i32::MAX)) as i32;
    if s.discharging && rate < 0 && s.remaining_mwh > 0 {
        s.estimated_s = u32::try_from(u64::from(s.remaining_mwh) * 3600 / rate.unsigned_abs()).ok();
    }
    if !adapter_seen {
        // No adapter says: on AC unless a battery is discharging.
        s.ac_online = Some(!s.discharging);
    }
    *POWER.lock() = Some(s);
}

/// One battery's part of the machine's status.
fn add_battery(s: &mut PowerStatus, rate: &mut i64, info: &BatteryInfo, st: &BatteryStatus) {
    s.battery_present = true;
    let charging = st.state & power::state::CHARGING != 0;
    let discharging = st.state & power::state::DISCHARGING != 0;
    s.charging |= charging;
    s.discharging |= discharging;
    let mwh = |v: u32| info.to_milliwatts(v).unwrap_or(0);
    s.max_mwh = s.max_mwh.saturating_add(mwh(info.last_full));
    s.remaining_mwh = s.remaining_mwh.saturating_add(mwh(st.remaining));
    s.alert_low = s.alert_low.saturating_add(mwh(info.low));
    s.alert_warning = s.alert_warning.saturating_add(mwh(info.warning));
    let r = i64::from(mwh(st.rate));
    if discharging {
        *rate -= r;
    } else if charging {
        *rate += r;
    }
}

struct BatteryLine<'a>(&'a BatteryInfo, &'a BatteryStatus);

impl core::fmt::Display for BatteryLine<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let (i, s) = (self.0, self.1);
        let unit = if i.milliwatts { "mWh" } else { "mAh" };
        let state = if s.state & power::state::CHARGING != 0 {
            "charging"
        } else if s.state & power::state::DISCHARGING != 0 {
            "discharging"
        } else {
            "neither charging nor discharging"
        };
        write!(
            f,
            "{} of {} {unit} designed at its last full charge ({}); {state}",
            i.last_full,
            i.design,
            if i.extended { "_BIX" } else { "_BIF" }
        )?;
        if s.rate != power::UNKNOWN {
            write!(f, " at {} {}", s.rate, if i.milliwatts { "mW" } else { "mA" })?;
        }
        if s.remaining != power::UNKNOWN {
            write!(f, ", {} {unit} left", s.remaining)?;
            if i.last_full != 0 && i.last_full != power::UNKNOWN {
                write!(f, " ({}%)", u64::from(s.remaining) * 100 / u64::from(i.last_full))?;
            }
        }
        if s.state & power::state::CRITICAL != 0 {
            f.write_str(", critical")?;
        }
        Ok(())
    }
}

/// The power status last read (None before the AML was).
pub(super) fn power() -> Option<PowerStatus> {
    *POWER.lock()
}

/// Whether the machine is on AC power as last read (AC when it does not
/// say).
pub(super) fn on_ac() -> bool {
    power().and_then(|p| p.ac_online).unwrap_or(true)
}
