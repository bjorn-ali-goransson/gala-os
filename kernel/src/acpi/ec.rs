//! The kernel's embedded controller (ACPI 6.5 chapter 12; ARCHITECTURE
//! "ACPI in the kernel"): `aml::ec`'s driver on the EC's two I/O ports,
//! found in the ECDT at boot (before the namespace is loaded, 5.2.16) or
//! from the EC device (PNP0C09: its `_CRS`'s two I/O descriptors, the
//! data register first, and its `_GPE`) once it is. The driver belongs to
//! the acpi thread (it lives in the interpreter's platform): the
//! EmbeddedControl operation regions' accesses and the GPE's queries are
//! its alone, so no transaction is ever interleaved with another and
//! none is made with interrupts off.
//!
//! - **`_REG`**: once the EC is reachable the EC device's `_REG(3, 1)`
//!   runs (6.5.4), which firmware waits for before it touches the EC.
//! - **Its GPE** (`events`): enabled with the others; when it fires the
//!   status is cleared, then as long as SCI_EVT is set the EC is asked
//!   (QR_EC) and the query's `_Qxx` under the EC device is run, at most
//!   `aml::ec::MAX_QUERIES` a GPE; the Notify operations they make are
//!   acted on as any other (a battery's, an adapter's, a lid's).
//! - **`ec=sim`**: QEMU has no EC. gala's model of an EC's firmware
//!   (`aml::ec::model`) is put behind the ports the ECDT or `_CRS` name
//!   (nothing is written to the machine's), holding a laptop's battery,
//!   AC adapter and lid in the space gala's SSDT reads
//!   (`kernel/aml/fixtures/ec.asl`); what happens to them comes from the
//!   host (`sim_thread`: QEMU's pc-testdev's scratch port 0xe0, written
//!   with the monitor's `o` command), and the model's GPE line is taken
//!   as the GPE firing (`events::raise_gpe`): the real GPE0 block never
//!   shows it.

use super::{Aml, ErrorLine, log_errors};
use crate::arch::firmware_io;
use crate::sync::IrqMutex;
use crate::{info, warn};
use aml::ec::{self, Ec, Port, model::Model};
use aml::{NodeId, Value};
use core::sync::atomic::{AtomicBool, Ordering};

/// The EC's registers: the machine's ports, or the model (`ec=sim`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Transport {
    Ports { data: u16, command: u16 },
    Sim,
}

impl Port for Transport {
    fn status(&mut self) -> u8 {
        match *self {
            Transport::Ports { command, .. } => in8(command),
            Transport::Sim => SIM.lock().status(),
        }
    }

    fn command(&mut self, c: u8) {
        match *self {
            Transport::Ports { command, .. } => out8(command, c),
            Transport::Sim => SIM.lock().command(c),
        }
    }

    fn read_data(&mut self) -> u8 {
        match *self {
            Transport::Ports { data, .. } => in8(data),
            Transport::Sim => SIM.lock().read_data(),
        }
    }

    fn write_data(&mut self, byte: u8) {
        match *self {
            Transport::Ports { data, .. } => out8(data, byte),
            Transport::Sim => SIM.lock().write_data(byte),
        }
    }

    fn now_us(&mut self) -> u64 {
        crate::time::raw_monotonic_ns() / 1000
    }
}

fn in8(port: u16) -> u8 {
    firmware_io::io_read(u64::from(port), 8).map_or(0xff, |v| v as u8)
}

fn out8(port: u16, v: u8) {
    let _ = firmware_io::io_write(u64::from(port), 8, u64::from(v));
}

/// The EC as found: its transport, its GPE and its device (once the
/// namespace names it).
#[derive(Clone, Copy, Debug)]
pub struct Found {
    pub transport: Transport,
    pub gpe: Option<u16>,
    pub device: Option<NodeId>,
}

pub use crate::boot::acpi::Ecdt;

/// `ec=sim`: the model in place of the ports.
static SIMULATED: AtomicBool = AtomicBool::new(false);

/// The model (`ec=sim`): a laptop's EC with a battery, an AC adapter and
/// a lid (`sim_world`). A status read lets its firmware act after two.
static SIM: IrqMutex<Model> = IrqMutex::named("acpi.ecsim", Model::new(2));

pub fn set_simulated(on: bool) {
    SIMULATED.store(on, Ordering::Release);
}

pub fn simulated() -> bool {
    SIMULATED.load(Ordering::Acquire)
}

/// The ECDT's EC, at boot: the driver is put in the platform before any
/// table is loaded.
pub fn from_ecdt(it: &mut Aml, ecdt: &Ecdt) -> Option<Found> {
    use crate::boot::acpi::Register;
    if ecdt.command.space != Register::IO || ecdt.data.space != Register::IO {
        warn!(
            "acpi: EC: the ECDT's registers are not I/O ports (space {} and {}): not used",
            ecdt.command.space, ecdt.data.space
        );
        return None;
    }
    let (Ok(command), Ok(data)) =
        (u16::try_from(ecdt.command.address), u16::try_from(ecdt.data.address))
    else {
        warn!("acpi: EC: the ECDT's ports are beyond 0xffff: not used");
        return None;
    };
    let transport = transport(data, command);
    info!(
        "acpi: EC: the ECDT names {} (UID {}): data port {data:#x}, command/status port {command:#x}, GPE {:#04x}{}",
        super::Printable(ecdt.path()),
        ecdt.uid,
        ecdt.gpe,
        sim_words(transport)
    );
    install(it, transport);
    Some(Found { transport, gpe: Some(u16::from(ecdt.gpe)), device: None })
}

fn transport(data: u16, command: u16) -> Transport {
    if simulated() {
        sim_world_init();
        Transport::Sim
    } else {
        Transport::Ports { data, command }
    }
}

fn sim_words(t: Transport) -> &'static str {
    if t == Transport::Sim {
        " (ec=sim: gala's model of an EC's firmware behind them, not the machine's ports)"
    } else {
        ""
    }
}

fn install(it: &mut Aml, t: Transport) {
    it.platform.ec = Some(Ec::new(t));
}

/// After the tables are loaded: the EC device (PNP0C09) found, its ports
/// and GPE read (and checked against the ECDT's), the driver installed
/// if the ECDT gave none, and its `_REG(3, 1)` run.
pub fn discover(it: &mut Aml, ecdt: Option<Found>) -> Option<Found> {
    let before = it.error_count;
    let devices = it.find_devices(b"PNP0C09").unwrap_or_default();
    let mut found = ecdt;
    if devices.len() > 1 {
        warn!(
            "acpi: EC: {} embedded controllers (PNP0C09): the first, {}, driven; the others' regions refused",
            devices.len(),
            it.ns.path(devices[0])
        );
    }
    for &d in devices.iter().take(1) {
        let present = it.status(d).map(|s| s & aml::sta::PRESENT != 0).unwrap_or(true);
        if !present {
            info!("acpi: EC {}: not present (_STA)", it.ns.path(d));
            continue;
        }
        let ports = match it.child(d, *b"_CRS") {
            Ok(Some(Value::Buffer(b))) => {
                let mut p = aml::resource::io_ports(&b);
                p.next().zip(p.next())
            }
            Ok(_) => None,
            Err(e) => {
                warn!("acpi: EC {}'s _CRS failed: {}", it.ns.path(d), ErrorLine(it, &e));
                None
            }
        };
        let gpe = match it.child(d, *b"_GPE") {
            Ok(Some(v)) => v.to_integer(true).ok().map(|g| g as u16),
            Ok(None) => None,
            Err(e) => {
                warn!("acpi: EC {}'s _GPE failed: {}", it.ns.path(d), ErrorLine(it, &e));
                None
            }
        };
        match (&mut found, ports) {
            (Some(f), p) => {
                f.device = Some(d);
                if let (Some(((data, _), (command, _))), Transport::Ports { data: ed, command: ec }) =
                    (p, f.transport)
                    && (data, command) != (ed, ec)
                {
                    warn!(
                        "acpi: EC {}: _CRS says ports {data:#x}/{command:#x}, the ECDT {ed:#x}/{ec:#x}: the ECDT's kept",
                        it.ns.path(d)
                    );
                }
                if gpe.is_some() && gpe != f.gpe {
                    warn!(
                        "acpi: EC {}: _GPE {:?} differs from the ECDT's {:?}: _GPE taken",
                        it.ns.path(d),
                        gpe,
                        f.gpe
                    );
                    f.gpe = gpe;
                }
                info!("acpi: EC {}: the ECDT's EC", it.ns.path(d));
            }
            (None, Some(((data, _), (command, _)))) => {
                let t = transport(data, command);
                info!(
                    "acpi: EC {}: data port {data:#x}, command/status port {command:#x}, GPE {}{}",
                    it.ns.path(d),
                    GpeWords(gpe),
                    sim_words(t)
                );
                install(it, t);
                found = Some(Found { transport: t, gpe, device: Some(d) });
            }
            (None, None) => warn!(
                "acpi: EC {} has no two I/O ports in its _CRS: not driven (its regions refused)",
                it.ns.path(d)
            ),
        }
    }
    if let Some(Found { device: Some(d), .. }) = found {
        // 6.5.4: the EmbeddedControl space's handler is there.
        match it.call(d, *b"_REG", &mut [Value::Integer(3), Value::Integer(1)]) {
            Ok(Some(_)) => info!("acpi: EC {}: _REG(3, 1) evaluated", it.ns.path(d)),
            Ok(None) => info!("acpi: EC {}: no _REG", it.ns.path(d)),
            Err(e) => warn!("acpi: EC {}: _REG(3, 1) failed: {}", it.ns.path(d), ErrorLine(it, &e)),
        }
    } else if found.is_none() {
        info!("acpi: no embedded controller (no ECDT, no PNP0C09 device)");
    }
    log_errors(it, before);
    found
}

struct GpeWords(Option<u16>);

impl core::fmt::Display for GpeWords {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.0 {
            Some(g) => write!(f, "{g:#04x}"),
            None => f.write_str("none (no _GPE: its queries are never taken)"),
        }
    }
}

/// The EC's GPE fired: every query it has, its `_Qxx` run (logged).
pub fn service(it: &mut Aml, device: Option<NodeId>) {
    for _ in 0..ec::MAX_QUERIES {
        let Some(e) = it.platform.ec.as_mut() else { return };
        if !e.event_pending() {
            return;
        }
        let q = match e.query() {
            Ok(0) => {
                info!("acpi: EC: SCI_EVT set and the query says nothing (0)");
                return;
            }
            Ok(q) => q,
            Err(t) => {
                warn!("acpi: EC: the query failed: {t}");
                return;
            }
        };
        let hex = |n: u8| if n < 10 { b'0' + n } else { b'A' + n - 10 };
        let name = [b'_', b'Q', hex(q >> 4), hex(q & 15)];
        let Some(d) = device else {
            warn!("acpi: EC: query {q:#04x} and no EC device to run _Q{q:02X} under");
            continue;
        };
        let before = it.error_count;
        let start = crate::time::raw_monotonic_ns();
        match it.call(d, name, &mut []) {
            Ok(Some(_)) => info!(
                "acpi: EC: query {q:#04x}: {}._Q{q:02X} evaluated in {} us",
                it.ns.path(d),
                (crate::time::raw_monotonic_ns() - start) / 1000
            ),
            Ok(None) => info!("acpi: EC: query {q:#04x}: {} has no _Q{q:02X}", it.ns.path(d)),
            Err(e) => warn!("acpi: EC: query {q:#04x}: _Q{q:02X} failed: {}", ErrorLine(it, &e)),
        }
        log_errors(it, before);
    }
    warn!("acpi: EC: still SCI_EVT after {} queries: the rest on its next GPE", ec::MAX_QUERIES);
}

// ---- ec=sim: the model's world ------------------------------------------

/// The model's space, as `ec.asl` reads it.
mod space {
    pub const FLAGS: usize = 0x00;
    pub const STATE: usize = 0x01;
    pub const RATE: usize = 0x02;
    pub const REMAINING: usize = 0x04;
    pub const VOLTAGE: usize = 0x06;
    pub const FULL: usize = 0x08;
    pub const DESIGN: usize = 0x0a;
    pub const BACKLIGHT: usize = 0x10;
    #[cfg(target_arch = "x86_64")]
    pub const AC: u8 = 1 << 0;
    pub const BATTERY: u8 = 1 << 1;
    pub const LID_OPEN: u8 = 1 << 2;
}

/// The queries `ec.asl` answers.
#[cfg(target_arch = "x86_64")]
pub mod query {
    pub const AC: u8 = 0x50;
    pub const LID: u8 = 0x52;
    pub const BRIGHTNESS_UP: u8 = 0x53;
    pub const BRIGHTNESS_DOWN: u8 = 0x54;
}

/// What the host can make happen (the byte written to port 0xe0).
#[cfg(target_arch = "x86_64")]
pub mod event {
    pub const AC_IN: u8 = 0x01;
    pub const AC_OUT: u8 = 0x02;
    pub const LID_CLOSED: u8 = 0x03;
    pub const LID_OPEN: u8 = 0x04;
    pub const BRIGHTNESS_UP: u8 = 0x05;
    pub const BRIGHTNESS_DOWN: u8 = 0x06;
}

fn put16(ram: &mut [u8; 256], at: usize, v: u16) {
    ram[at..at + 2].copy_from_slice(&v.to_le_bytes());
}

/// The laptop at boot: on battery, 75 percent of 40000 mWh, 10000 mW
/// going out (3 hours), the lid open, the panel at 50 percent.
fn sim_world_init() {
    let mut m = SIM.lock();
    m.ram[space::FLAGS] = space::BATTERY | space::LID_OPEN;
    m.ram[space::STATE] = 1;
    put16(&mut m.ram, space::RATE, 1000);
    put16(&mut m.ram, space::REMAINING, 3000);
    put16(&mut m.ram, space::VOLTAGE, 11100);
    put16(&mut m.ram, space::FULL, 4000);
    put16(&mut m.ram, space::DESIGN, 5000);
    m.ram[space::BACKLIGHT] = 50;
}

/// What an event does to the model's laptop; the query it raises.
#[cfg(target_arch = "x86_64")]
pub fn apply(ram: &mut [u8; 256], event: u8) -> Option<(u8, &'static str)> {
    match event {
        event::AC_IN => {
            ram[space::FLAGS] |= space::AC;
            ram[space::STATE] = 2;
            put16(ram, space::RATE, 2000);
            Some((query::AC, "the AC adapter plugged in (charging at 20000 mW)"))
        }
        event::AC_OUT => {
            ram[space::FLAGS] &= !space::AC;
            ram[space::STATE] = 1;
            put16(ram, space::RATE, 1000);
            Some((query::AC, "the AC adapter unplugged (discharging at 10000 mW)"))
        }
        event::LID_CLOSED => {
            ram[space::FLAGS] &= !space::LID_OPEN;
            Some((query::LID, "the lid closed"))
        }
        event::LID_OPEN => {
            ram[space::FLAGS] |= space::LID_OPEN;
            Some((query::LID, "the lid opened"))
        }
        event::BRIGHTNESS_UP => Some((query::BRIGHTNESS_UP, "the brightness-up key")),
        event::BRIGHTNESS_DOWN => Some((query::BRIGHTNESS_DOWN, "the brightness-down key")),
        _ => None,
    }
}

/// pc-testdev's scratch port (QEMU's `-device pc-testdev`): a byte the
/// monitor's `o /b 0xe0 <n>` writes and the guest reads back.
#[cfg(target_arch = "x86_64")]
const MAILBOX: u64 = 0xe0;

/// `ec=sim`'s thread: every 50 ms the host's mailbox; an event there is
/// applied to the model's laptop, its query raised, the GPE taken as
/// fired.
#[cfg(target_arch = "x86_64")]
pub fn start_sim(gpe: Option<u16>) {
    let Some(g) = gpe else {
        warn!("acpi: EC: ec=sim with no GPE: the model's events are not taken");
        return;
    };
    SIM_GPE.store(u32::from(g), Ordering::Relaxed);
    let _ = firmware_io::io_write(MAILBOX, 8, 0);
    match crate::sched::spawn("ecsim", sim_thread, 0) {
        Ok(_) => info!(
            "acpi: EC: ec=sim: the host's events from pc-testdev's port {MAILBOX:#x} every 50 ms, raised on GPE {g:#04x}"
        ),
        Err(e) => warn!("acpi: EC: ec=sim: no thread for the host's events ({e:?})"),
    }
}

#[cfg(not(target_arch = "x86_64"))]
pub fn start_sim(_gpe: Option<u16>) {
    warn!("acpi: EC: ec=sim's host events need x86-64's pc-testdev: none taken");
}

#[cfg(target_arch = "x86_64")]
static SIM_GPE: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

#[cfg(target_arch = "x86_64")]
fn sim_thread(_: usize) {
    loop {
        crate::sched::sleep_ms(50);
        let e = firmware_io::io_read(MAILBOX, 8).unwrap_or(0) as u8;
        if e == 0 || e == 0xff {
            continue;
        }
        let _ = firmware_io::io_write(MAILBOX, 8, 0);
        let raised = {
            let mut m = SIM.lock();
            let mut ram = m.ram;
            let r = apply(&mut ram, e);
            m.ram = ram;
            r.map(|(q, what)| (q, what, m.raise(q)))
        };
        match raised {
            Some((q, what, true)) => {
                info!("acpi: EC: ec=sim: {what}: query {q:#04x} raised");
                super::events::raise_gpe(SIM_GPE.load(Ordering::Relaxed) as u16);
            }
            Some((q, what, false)) => {
                warn!(
                    "acpi: EC: ec=sim: {what}: query {q:#04x} dropped (the model's queue is full)"
                )
            }
            None => warn!("acpi: EC: ec=sim: event {e:#04x} from the host means nothing"),
        }
    }
}

/// The driver's numbers for the state dump.
pub fn stats(it: &Aml) -> Option<ec::Stats> {
    it.platform.ec.as_ref().map(|e| e.stats)
}
