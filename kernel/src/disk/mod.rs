//! Block storage (D1): the machine's disks, each an array of 512-byte
//! sectors on its controller (`Backend`: virtio-blk, NVMe or AHCI; an
//! NVMe controller's namespaces and an AHCI HBA's ports are disks of
//! their own), numbered at boot (`init`). A disk takes up to its queue
//! depth of requests at once (NVMe's queue, AHCI's NCQ; one on
//! virtio-blk and on a disk without NCQ), each in a slot of its own,
//! from as many threads; a caller waits for its request's completion
//! asleep, woken by the controller's interrupt (MSI-X, MSI), or polls it
//! where none could be set up. Design: docs/ARCHITECTURE.md, "Disk".

/// The kernel's log (host unit tests print to stderr instead).
macro_rules! log {
    ($level:ident, $($arg:tt)*) => {{
        #[cfg(not(test))]
        crate::$level!($($arg)*);
        #[cfg(test)]
        std::eprintln!($($arg)*);
    }};
}

pub mod ahci;
pub mod hw;
pub mod nvme;
pub mod virtio_blk;

use crate::sched;
use crate::sync::IrqMutex;
use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use virtio_blk::VirtioBlk;

/// Bytes per sector (virtio-blk's unit, the only format the AHCI and NVMe
/// drivers accept; also what Windows reports).
pub const SECTOR: usize = 512;

/// The most requests outstanding on one disk (its slots): NVMe's queue
/// and AHCI's NCQ take this many at most.
pub const DEPTH: usize = 8;

/// Why a transfer failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiskError {
    /// No disk, or not that many sectors.
    OutOfRange,
    /// Not a whole number of sectors.
    Unaligned,
    /// The device reported an error (or gave up).
    Device,
    /// The disk is read-only.
    ReadOnly,
}

/// What posting a request did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Post {
    /// It is on the device: wait for its slot.
    Posted,
    /// There was nothing to do (a flush without a write cache).
    Done,
    /// Not now: what is outstanding on the disk excludes it (ATA's rule
    /// between queued and non-queued commands); post it again later.
    Busy,
}

/// Where a slot's request is, as its driver sees it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlotState {
    /// Nothing posted.
    Idle,
    /// On the device.
    Pending,
    /// Finished, with or without an error: `finish` gives it.
    Done,
    /// The device was set up again under it: it never finishes and is
    /// posted again.
    Lost,
}

/// A virtio-blk function as a controller of one disk with one slot.
pub struct Virtio {
    dev: VirtioBlk,
    posted: bool,
    done: bool,
    lost: bool,
}

/// A controller of disks.
#[allow(clippy::large_enum_variant)] // one per controller, in a static, never moved
pub enum Backend {
    Virtio(Virtio),
    Ahci(ahci::Ahci<hw::KernelPlatform>),
    Nvme(nvme::Nvme<hw::KernelPlatform>),
}

impl Backend {
    /// The disks on it.
    fn units(&self) -> usize {
        match self {
            Backend::Virtio(_) => 1,
            Backend::Ahci(dev) => dev.units(),
            Backend::Nvme(dev) => dev.units(),
        }
    }
    fn depth(&self, unit: usize) -> usize {
        match self {
            Backend::Virtio(_) => 1,
            Backend::Ahci(dev) => dev.depth(unit),
            Backend::Nvme(dev) => dev.depth(unit),
        }
    }
    fn max_transfer(&self) -> usize {
        match self {
            Backend::Virtio(_) => virtio_blk::MAX_TRANSFER,
            Backend::Ahci(dev) => dev.max_transfer(),
            Backend::Nvme(dev) => dev.max_transfer(),
        }
    }
    fn sectors(&self, unit: usize) -> u64 {
        match self {
            Backend::Virtio(v) => v.dev.sectors,
            Backend::Ahci(dev) => dev.unit(unit).map_or(0, |p| p.identity.sectors),
            Backend::Nvme(dev) => dev.unit(unit).map_or(0, |ns| ns.sectors),
        }
    }
    fn identity(&self, unit: usize) -> (u32, hw::Text<40>) {
        match self {
            Backend::Virtio(_) => (BUS_UNKNOWN, hw::Text::new(b"Virtio Block Device")),
            Backend::Ahci(dev) => {
                (BUS_SATA, dev.unit(unit).map_or(hw::Text::new(b""), |p| p.identity.model))
            }
            Backend::Nvme(dev) => (BUS_NVME, dev.identity.model),
        }
    }
    fn start_read(
        &mut self,
        unit: usize,
        slot: usize,
        sector: u64,
        len: usize,
    ) -> Result<Post, DiskError> {
        match self {
            Backend::Virtio(v) => v.posted(|d| d.start_read(sector, len)),
            Backend::Ahci(dev) => dev.start_read(unit, slot, sector, len),
            Backend::Nvme(dev) => dev.start_read(unit, slot, sector, len),
        }
    }
    fn start_write(
        &mut self,
        unit: usize,
        slot: usize,
        sector: u64,
        data: &[u8],
    ) -> Result<Post, DiskError> {
        match self {
            Backend::Virtio(v) => v.posted(|d| d.start_write(sector, data)),
            Backend::Ahci(dev) => dev.start_write(unit, slot, sector, data),
            Backend::Nvme(dev) => dev.start_write(unit, slot, sector, data),
        }
    }
    fn start_flush(&mut self, unit: usize, slot: usize) -> Result<Post, DiskError> {
        match self {
            Backend::Virtio(v) => v.posted(VirtioBlk::start_flush),
            Backend::Ahci(dev) => dev.start_flush(unit, slot),
            Backend::Nvme(dev) => dev.start_flush(unit, slot),
        }
    }
    /// Takes disk `unit`'s completions; the slots that ended (a bit each).
    fn poll(&mut self, unit: usize) -> u32 {
        match self {
            Backend::Virtio(v) => {
                if v.posted && !v.done && !v.lost && v.dev.done() {
                    v.done = true;
                    return 1;
                }
                0
            }
            Backend::Ahci(dev) => dev.poll(unit),
            Backend::Nvme(dev) => dev.poll(unit),
        }
    }
    fn state(&self, unit: usize, slot: usize) -> SlotState {
        match self {
            Backend::Virtio(v) => match (v.posted, v.lost, v.done) {
                (false, ..) => SlotState::Idle,
                (_, true, _) => SlotState::Lost,
                (_, _, true) => SlotState::Done,
                _ => SlotState::Pending,
            },
            Backend::Ahci(dev) => dev.state(unit, slot),
            Backend::Nvme(dev) => dev.state(unit, slot),
        }
    }
    fn forget(&mut self, unit: usize, slot: usize) {
        match self {
            Backend::Virtio(v) => (v.posted, v.done, v.lost) = (false, false, false),
            Backend::Ahci(dev) => dev.forget(unit, slot),
            Backend::Nvme(dev) => dev.forget(unit, slot),
        }
    }
    fn failed(&self, unit: usize) -> bool {
        match self {
            Backend::Virtio(v) => v.dev.failed(),
            Backend::Ahci(dev) => dev.failed(unit),
            Backend::Nvme(dev) => dev.failed(),
        }
    }
    fn needs_reset(&self, unit: usize) -> bool {
        match self {
            Backend::Virtio(v) => v.dev.needs_reset(),
            Backend::Ahci(dev) => dev.needs_reset(unit),
            Backend::Nvme(dev) => dev.needs_reset(),
        }
    }
    /// Sets disk `unit`'s device up again (for NVMe the whole controller,
    /// for AHCI its port); what was outstanding there is lost. A failure
    /// is logged.
    fn reset(&mut self, unit: usize) -> Result<(), DiskError> {
        let ok = match self {
            Backend::Virtio(v) => {
                if v.posted && !v.done {
                    v.lost = true;
                }
                v.dev.reset().map_err(|e| warn!("disk: virtio-blk: {e:?}"))
            }
            Backend::Ahci(dev) => dev.reset(unit).map_err(|e| warn!("disk: AHCI: {e}")),
            Backend::Nvme(dev) => dev.reset().map_err(|e| warn!("disk: NVMe: {e}")),
        };
        ok.map_err(|()| DiskError::Device)
    }
    fn reset_now(&mut self) {
        match self {
            Backend::Virtio(v) => v.dev.reset_now(),
            Backend::Ahci(dev) => dev.reset_now(),
            Backend::Nvme(dev) => dev.reset_now(),
        }
    }
    fn finish(&mut self, unit: usize, slot: usize) -> Result<(), DiskError> {
        match self {
            Backend::Virtio(v) => {
                (v.posted, v.done, v.lost) = (false, false, false);
                v.dev.finish()
            }
            Backend::Ahci(dev) => dev.finish(unit, slot),
            Backend::Nvme(dev) => dev.finish(unit, slot),
        }
    }
    fn finish_read(&mut self, unit: usize, slot: usize, out: &mut [u8]) -> Result<(), DiskError> {
        match self {
            Backend::Virtio(v) => {
                (v.posted, v.done, v.lost) = (false, false, false);
                v.dev.finish_read(out)
            }
            Backend::Ahci(dev) => dev.finish_read(unit, slot, out),
            Backend::Nvme(dev) => dev.finish_read(unit, slot, out),
        }
    }
    /// Stops the controller for good (a handover).
    fn quiesce(&mut self) {
        match self {
            Backend::Virtio(_) => {}
            Backend::Ahci(dev) => dev.quiesce(),
            Backend::Nvme(dev) => dev.quiesce(),
        }
    }
}

impl Virtio {
    fn posted(
        &mut self,
        start: impl FnOnce(&mut VirtioBlk) -> Result<(), DiskError>,
    ) -> Result<Post, DiskError> {
        start(&mut self.dev)?;
        (self.posted, self.done, self.lost) = (true, false, false);
        Ok(Post::Posted)
    }
}

/// The most disks the kernel drives (`\\.\PhysicalDrive0` to 15, the
/// names installers look at), and so the most controllers.
pub const MAX_DISKS: usize = 16;

/// How a controller's completions are noticed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
enum Mode {
    Polled = 0,
    Msi = 1,
    Msix = 2,
    /// The function's INTx line, through the I/O APIC (its GSI from the
    /// ACPI `_PRT`).
    Line = 3,
}

impl Mode {
    fn name(self) -> &'static str {
        match self {
            Mode::Polled => "polled",
            Mode::Msi => "MSI",
            Mode::Msix => "MSI-X",
            Mode::Line => "INTx",
        }
    }
}

/// A controller's interrupt, kept while it is driven (`ahci::probe` gives
/// one).
#[cfg_attr(test, allow(dead_code))]
#[allow(clippy::large_enum_variant)] // one per controller, in a static, never moved
pub enum Interrupt {
    Msix(crate::arch::msix::Msix),
    Msi(crate::arch::msix::Msi),
    /// An INTx line (level-triggered, masked when delivered; `service`
    /// unmasks it once the ports' news are taken).
    #[cfg(target_arch = "x86_64")]
    Line(crate::arch::ioapic::Line),
}

impl Interrupt {
    /// The interrupts its vectors took (MSI-X: entries 1 to 8, the I/O
    /// completion queues').
    fn taken(&self) -> u64 {
        match self {
            Interrupt::Msix(m) => {
                (1..=crate::arch::msix::MAX_ROUTED as u16).map(|e| m.taken(e)).sum()
            }
            Interrupt::Msi(m) => m.taken(),
            #[cfg(target_arch = "x86_64")]
            Interrupt::Line(l) => crate::arch::ioapic::line_taken(l),
        }
    }
}

/// A controller and its disks (numbers `first` to `first + disks - 1`,
/// its units in order).
struct Controller {
    dev: IrqMutex<Option<Backend>>,
    interrupt: IrqMutex<Option<Interrupt>>,
    mode: AtomicU8,
    /// Interrupts taken.
    interrupts: AtomicU64,
    first: AtomicUsize,
    disks: AtomicUsize,
}

impl Controller {
    const fn new() -> Self {
        Self {
            dev: IrqMutex::new(None),
            interrupt: IrqMutex::new(None),
            mode: AtomicU8::new(Mode::Polled as u8),
            interrupts: AtomicU64::new(0),
            first: AtomicUsize::new(0),
            disks: AtomicUsize::new(0),
        }
    }

    fn mode(&self) -> Mode {
        match self.mode.load(Ordering::Relaxed) {
            1 => Mode::Msi,
            2 => Mode::Msix,
            3 => Mode::Line,
            _ => Mode::Polled,
        }
    }
}

/// One disk the kernel drives: where it is and what callers read without
/// taking its controller's lock; its slots and their waiters.
struct Disk {
    controller: AtomicUsize,
    unit: AtomicUsize,
    /// What the disk says it is: its bus (STORAGE_BUS_TYPE: BUS_*) and
    /// its model (an NVMe controller's or ATA disk's own; virtio-blk has
    /// none, so its kind).
    identity: IrqMutex<Option<(u32, hw::Text<40>)>>,
    sectors: AtomicU64,
    /// The most bytes one request moves (the controller's).
    max_transfer: AtomicU64,
    /// Its slots (at most DEPTH), and which are free (a bit each).
    depth: AtomicUsize,
    free: AtomicU32,
    /// The thread waiting on each slot (its id + 1; 0: none).
    waiters: [AtomicUsize; DEPTH],
    /// Requests on the device now, and the most at once.
    in_flight: AtomicU32,
    peak: AtomicU32,
    /// Requests finished, and their time on the device (post to
    /// completion seen), in total.
    done: AtomicU64,
    device_ns: AtomicU64,
    /// Completions a waiter found when its wait for an interrupt timed out
    /// (`WATCHDOG_MS`): an interrupt not taken, or one late.
    by_watchdog: AtomicU64,
    /// Times a request waited for a free slot or for the disk to take it
    /// (Busy).
    queued_waits: AtomicU64,
}

impl Disk {
    const fn new() -> Self {
        Self {
            controller: AtomicUsize::new(0),
            unit: AtomicUsize::new(0),
            identity: IrqMutex::new(None),
            sectors: AtomicU64::new(0),
            max_transfer: AtomicU64::new(virtio_blk::MAX_TRANSFER as u64),
            depth: AtomicUsize::new(1),
            free: AtomicU32::new(1),
            waiters: [const { AtomicUsize::new(0) }; DEPTH],
            in_flight: AtomicU32::new(0),
            peak: AtomicU32::new(0),
            done: AtomicU64::new(0),
            device_ns: AtomicU64::new(0),
            by_watchdog: AtomicU64::new(0),
            queued_waits: AtomicU64::new(0),
        }
    }

    fn wake(&self, mask: u32) {
        for (i, w) in self.waiters.iter().enumerate() {
            if mask & 1 << i == 0 {
                continue;
            }
            let id = w.load(Ordering::Acquire);
            if id != 0 {
                sched::wake(sched::ThreadId::from_raw(id - 1));
            }
        }
    }
}

/// The disks by number: virtio-blk functions, then NVMe controllers'
/// namespaces, then AHCI HBAs' ports, each kind in PCI order and each
/// controller's disks in namespace and port order (`init`). Numbers are
/// given once, at boot.
static DISKS: [Disk; MAX_DISKS] = [const { Disk::new() }; MAX_DISKS];
static CONTROLLERS: [Controller; MAX_DISKS] = [const { Controller::new() }; MAX_DISKS];
/// How many of DISKS are driven.
static COUNT: AtomicUsize = AtomicUsize::new(0);
/// How many of CONTROLLERS are.
static CONTROLLER_COUNT: AtomicUsize = AtomicUsize::new(0);
/// STORAGE_BUS_TYPE's BusTypeUnknown, BusTypeSata and BusTypeNvme.
pub const BUS_UNKNOWN: u32 = 0;
pub const BUS_SATA: u32 = 0x0b;
pub const BUS_NVME: u32 = 0x11;

/// `diskpoll`: no controller's interrupts are set up; every completion
/// is polled (the comparison the scenarios' numbers are against).
pub static FORCE_POLL: AtomicBool = AtomicBool::new(false);

/// `diskintx`: an AHCI HBA's completions come by its INTx line (routed
/// by the ACPI `_PRT`) even where it has MSI (QEMU's ich9-ahci always
/// has): the line's path, which real HBAs without MSI take, under test.
pub static FORCE_INTX: AtomicBool = AtomicBool::new(false);

/// How long a request waiting for its interrupt sleeps before it looks
/// at its device itself: what notices a device reset under the driver, a
/// command that never completes (each driver's COMMAND_TIMEOUT) and an
/// interrupt not taken (counted, `by_watchdog`).
const WATCHDOG_MS: u64 = 1000;

/// All disks' requests and bytes since boot.
pub static READS: AtomicU64 = AtomicU64::new(0);
pub static WRITES: AtomicU64 = AtomicU64::new(0);
/// Bytes read and written (the task manager's disk graph).
pub static READ_BYTES: AtomicU64 = AtomicU64::new(0);
pub static WRITE_BYTES: AtomicU64 = AtomicU64::new(0);

/// The kind of controller, as the log names it.
fn kind(dev: &Backend) -> &'static str {
    match dev {
        Backend::Virtio(_) => "virtio-blk",
        Backend::Ahci(_) => "AHCI",
        Backend::Nvme(_) => "NVMe",
    }
}

/// A controller's interrupt: counted, and every thread waiting on one of
/// its disks woken (each looks at the whole controller: `look`).
#[cfg_attr(test, allow(dead_code))]
fn on_interrupt(c: usize) {
    let Some(ctl) = CONTROLLERS.get(c) else { return };
    ctl.interrupts.fetch_add(1, Ordering::Relaxed);
    let first = ctl.first.load(Ordering::Acquire);
    let disks = ctl.disks.load(Ordering::Acquire);
    for disk in DISKS.iter().skip(first).take(disks) {
        disk.wake(!0);
    }
}

#[cfg_attr(test, allow(dead_code))]
fn on_interrupt_of<const C: usize>() {
    on_interrupt(C);
}

/// Each controller's interrupt callback (`arch::msi` calls a `fn()`).
#[cfg_attr(test, allow(dead_code))]
const CALLBACKS: [fn(); MAX_DISKS] = [
    on_interrupt_of::<0>,
    on_interrupt_of::<1>,
    on_interrupt_of::<2>,
    on_interrupt_of::<3>,
    on_interrupt_of::<4>,
    on_interrupt_of::<5>,
    on_interrupt_of::<6>,
    on_interrupt_of::<7>,
    on_interrupt_of::<8>,
    on_interrupt_of::<9>,
    on_interrupt_of::<10>,
    on_interrupt_of::<11>,
    on_interrupt_of::<12>,
    on_interrupt_of::<13>,
    on_interrupt_of::<14>,
    on_interrupt_of::<15>,
];

/// Finds the machine's disks and numbers them: every virtio-blk function,
/// then every NVMe controller's active namespaces, then every AHCI HBA's
/// ports with an ATA disk, each kind in PCI order, each controller's in
/// namespace or port order (a stable order for a machine whose devices do
/// not move). Each controller is logged with how its completions are
/// noticed, each disk found with its number and queue depth, and the
/// whole list once (`disk: N disks: ...`).
pub fn init() {
    let mut count = 0;
    let mut controllers = 0;
    probe(&mut |dev, interrupt| {
        let c = controllers;
        let units = dev.units();
        let mode = match &interrupt {
            Some(Interrupt::Msix(_)) => Mode::Msix,
            Some(Interrupt::Msi(_)) => Mode::Msi,
            #[cfg(target_arch = "x86_64")]
            Some(Interrupt::Line(_)) => Mode::Line,
            None => Mode::Polled,
        };
        let ctl = &CONTROLLERS[c];
        ctl.first.store(count, Ordering::Release);
        let mut taken = 0;
        for unit in 0..units {
            if count == MAX_DISKS {
                warn!(
                    "disk: a {} disk beyond the {MAX_DISKS} the kernel drives is left alone",
                    kind(&dev)
                );
                continue;
            }
            let disk = &DISKS[count];
            disk.controller.store(c, Ordering::Relaxed);
            disk.unit.store(unit, Ordering::Relaxed);
            disk.sectors.store(dev.sectors(unit), Ordering::Release);
            disk.max_transfer.store(dev.max_transfer() as u64, Ordering::Relaxed);
            let depth = dev.depth(unit).clamp(1, DEPTH);
            disk.depth.store(depth, Ordering::Relaxed);
            disk.free.store(((1u64 << depth) - 1) as u32, Ordering::Release);
            *disk.identity.lock() = Some(dev.identity(unit));
            count += 1;
            taken += 1;
        }
        ctl.disks.store(taken, Ordering::Release);
        ctl.mode.store(mode as u8, Ordering::Relaxed);
        *ctl.interrupt.lock() = interrupt;
        *ctl.dev.lock() = Some(dev);
        // An INTx line is routed masked: the controller is ready for it.
        #[cfg(target_arch = "x86_64")]
        if let Some(Interrupt::Line(line)) = ctl.interrupt.lock().as_ref() {
            crate::arch::ioapic::line_serviced(line);
        }
        controllers += 1;
        c
    });
    CONTROLLER_COUNT.store(controllers, Ordering::Release);
    COUNT.store(count, Ordering::Release);
    log_disks();
}

/// `disk: 2 disks: 0 virtio-blk (16 MiB), 1 NVMe (32 MiB)`, or `disk: no
/// disk`.
fn log_disks() {
    let count = count();
    if count == 0 {
        info!("disk: no disk");
        return;
    }
    let mut line = LogLine::default();
    for (n, disk) in DISKS.iter().enumerate().take(count) {
        let what = CONTROLLERS[disk.controller.load(Ordering::Relaxed)]
            .dev
            .lock()
            .as_ref()
            .map_or("?", kind);
        let mib = (disk.sectors.load(Ordering::Acquire) * SECTOR as u64) >> 20;
        let sep = if n == 0 { "" } else { ", " };
        let _ = core::fmt::write(&mut line, format_args!("{sep}{n} {what} ({mib} MiB)"));
    }
    let plural = if count == 1 { "disk" } else { "disks" };
    info!("disk: {count} {plural}: {}", line.as_str());
}

/// A log line's text in a fixed buffer (cut short if it does not fit).
struct LogLine {
    buf: [u8; 512],
    len: usize,
}

impl Default for LogLine {
    fn default() -> Self {
        Self { buf: [0; 512], len: 0 }
    }
}

impl LogLine {
    fn as_str(&self) -> &str {
        core::str::from_utf8(&self.buf[..self.len]).unwrap_or("")
    }
}

impl core::fmt::Write for LogLine {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let room = s.len().min(self.buf.len() - self.len);
        // Whole characters only.
        let n = (0..=room).rev().find(|&n| s.is_char_boundary(n)).unwrap_or(0);
        self.buf[self.len..self.len + n].copy_from_slice(&s.as_bytes()[..n]);
        self.len += n;
        Ok(())
    }
}

/// Gives `found` each usable controller and its interrupt, in the order
/// of `init` (which answers with the controller's index), each disk
/// logged with the number it gets; a device that is found but not usable
/// says why and gets none.
#[cfg(not(test))]
fn probe(found: &mut dyn FnMut(Backend, Option<Interrupt>) -> usize) {
    let mib = |sectors: u64| (sectors * SECTOR as u64) >> 20;
    let mut n = 0;
    let mut c = 0;
    for function in VirtioBlk::find::<MAX_DISKS>().iter().flatten() {
        match VirtioBlk::start(function) {
            Ok(dev) => {
                info!(
                    "disk: virtio-blk at {} (device {:#06x}, modern interface), {} sectors ({} MiB){}, polled, queue depth 1: disk {n}",
                    dev.at,
                    dev.device_id,
                    dev.sectors,
                    mib(dev.sectors),
                    if dev.read_only { ", read-only" } else { "" }
                );
                let v = Virtio { dev, posted: false, done: false, lost: false };
                c = found(Backend::Virtio(v), None) + 1;
                n += 1;
            }
            Err(e) => warn!("disk: virtio-blk at {} not usable ({e:?})", function.address),
        }
    }
    if crate::time::raw_monotonic_ns() == 0 {
        // The drivers' timeouts are on this clock.
        warn!("disk: no calibrated clock; NVMe and AHCI controllers are not looked for");
        return;
    }
    for function in nvme::find::<MAX_DISKS>().iter().flatten() {
        if c == MAX_DISKS {
            warn!("disk: NVMe at {}: beyond the {MAX_DISKS} controllers driven", function.address);
            continue;
        }
        let Some((dev, msix)) = nvme::probe(function, CALLBACKS[c]) else { continue };
        let id = &dev.identity;
        let vectors = match &msix {
            Some(_) => "completions by MSI-X",
            None => "completions polled",
        };
        info!(
            "disk: NVMe at {} (NVMe {}.{}), {} serial {} firmware {}{}, {} KiB per command, {} namespace{} driven, {vectors}",
            function.address,
            dev.version >> 16,
            dev.version >> 8 & 0xff,
            id.model,
            id.serial,
            id.firmware,
            if id.write_cache { ", write cache" } else { "" },
            dev.max_transfer() / 1024,
            dev.units(),
            if dev.units() == 1 { "" } else { "s" }
        );
        for unit in 0..dev.units() {
            let Some(ns) = dev.unit(unit) else { continue };
            let how = match dev.vector(unit) {
                Some(v) => VectorText::Entry(v),
                None => VectorText::Polled,
            };
            info!(
                "disk: NVMe at {} namespace {}, {} sectors ({} MiB), queue depth {}, {how}: disk {}",
                function.address,
                ns.nsid,
                ns.sectors,
                mib(ns.sectors),
                dev.depth(unit),
                n + unit
            );
        }
        n += dev.units();
        let interrupt = msix.map(Interrupt::Msix);
        c = found(Backend::Nvme(dev), interrupt) + 1;
    }
    for function in ahci::find::<MAX_DISKS>().iter().flatten() {
        if c == MAX_DISKS {
            warn!("disk: AHCI at {}: beyond the {MAX_DISKS} controllers driven", function.address);
            continue;
        }
        let Some((dev, interrupt)) = ahci::probe(function, CALLBACKS[c]) else { continue };
        info!(
            "disk: AHCI at {} (AHCI {}.{}), {} port{} driven, completions {}",
            function.address,
            dev.version >> 16,
            dev.version >> 8 & 0xff,
            dev.units(),
            if dev.units() == 1 { "" } else { "s" },
            match &interrupt {
                Some(Interrupt::Msi(_)) => "by MSI",
                Some(_) => "by INTx",
                None => "polled",
            }
        );
        for unit in 0..dev.units() {
            let Some(p) = dev.unit(unit) else { continue };
            let id = &p.identity;
            info!(
                "disk: AHCI at {} port {} (AHCI {}.{}), {} serial {} firmware {}, {} sectors ({} MiB), queue depth {}{}: disk {}",
                function.address,
                p.port,
                dev.version >> 16,
                dev.version >> 8 & 0xff,
                id.model,
                id.serial,
                id.firmware,
                id.sectors,
                mib(id.sectors),
                dev.depth(unit),
                if dev.queued(unit) { " (NCQ)" } else { " (no NCQ)" },
                n + unit
            );
        }
        n += dev.units();
        c = found(Backend::Ahci(dev), interrupt) + 1;
    }
}

/// How a namespace's completions are noticed, for its log line.
#[cfg(not(test))]
enum VectorText {
    Polled,
    Entry(u16),
}

#[cfg(not(test))]
impl core::fmt::Display for VectorText {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            VectorText::Polled => f.write_str("polled"),
            VectorText::Entry(e) => write!(f, "MSI-X entry {e}"),
        }
    }
}

#[cfg(test)]
fn probe(_: &mut dyn FnMut(Backend, Option<Interrupt>) -> usize) {}

/// How many disks the kernel drives (numbered from 0).
pub fn count() -> usize {
    COUNT.load(Ordering::Acquire)
}

fn disk(n: usize) -> Option<&'static Disk> {
    DISKS.get(n).filter(|_| n < count())
}

/// Disk `n`'s number of sectors (0 without that disk).
pub fn sectors(n: usize) -> u64 {
    disk(n).map_or(0, |d| d.sectors.load(Ordering::Acquire))
}

/// Disk `n`'s bus and model, if the machine has that disk.
pub fn identity(n: usize) -> Option<(u32, hw::Text<40>)> {
    disk(n).and_then(|d| *d.identity.lock())
}

/// Whether the machine has a disk the kernel drives.
pub fn present() -> bool {
    count() != 0
}

/// Holds one of a disk's slots, and the current thread as its waiter;
/// both let go when dropped.
struct SlotTurn(&'static Disk, usize);

impl SlotTurn {
    /// A free slot, waited for (yielding) when all are taken.
    fn take(disk: &'static Disk) -> Self {
        let mut waited = false;
        loop {
            if let Some(turn) = Self::try_take(disk) {
                if waited {
                    disk.queued_waits.fetch_add(1, Ordering::Relaxed);
                }
                return turn;
            }
            waited = true;
            sched::yield_now();
        }
    }

    /// A free slot, if there is one now.
    fn try_take(disk: &'static Disk) -> Option<Self> {
        let mut free = disk.free.load(Ordering::Acquire);
        while free != 0 {
            let slot = free.trailing_zeros() as usize;
            match disk.free.compare_exchange(
                free,
                free & !(1 << slot),
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Some(SlotTurn(disk, slot)),
                Err(now) => free = now,
            }
        }
        None
    }

    fn wait_here(&self) {
        let me = sched::current().as_usize() + 1;
        self.0.waiters[self.1].store(me, Ordering::Release);
    }
}

impl Drop for SlotTurn {
    fn drop(&mut self) {
        self.0.waiters[self.1].store(0, Ordering::Release);
        self.0.free.fetch_or(1 << self.1, Ordering::AcqRel);
    }
}

/// Checks that `len` bytes at sector `first` are whole sectors on a disk
/// of `sectors` sectors.
fn check(sectors: u64, first: u64, len: usize) -> Result<(), DiskError> {
    if !len.is_multiple_of(SECTOR) {
        return Err(DiskError::Unaligned);
    }
    let count = (len / SECTOR) as u64;
    match first.checked_add(count) {
        Some(end) if end <= sectors => Ok(()),
        _ => Err(DiskError::OutOfRange),
    }
}

/// `diskreset=<n>`: the n-th request (of all disks') has its device reset
/// under it just after it is posted (the driver's recovery test; 0:
/// never).
pub static RESET_AT: AtomicU64 = AtomicU64::new(0);
static REQUESTS: AtomicU64 = AtomicU64::new(0);
/// Times a device was set up again after a reset.
pub static RESETS: AtomicU64 = AtomicU64::new(0);
/// Times a request was posted again (its device set up again under it).
static REPOSTS: AtomicU64 = AtomicU64::new(0);

/// Under the controller's lock: sets disk `unit`'s device up again if it
/// must be (every thread waiting on the controller woken: their requests
/// may be lost), then takes every disk's completions on the controller
/// and wakes the threads whose requests ended.
fn service(ctl: &Controller, dev: &mut Backend, n: usize, unit: usize) -> Result<(), DiskError> {
    let first = ctl.first.load(Ordering::Acquire);
    let disks = ctl.disks.load(Ordering::Acquire);
    if dev.needs_reset(unit) {
        warn!("disk: the device was reset or gave up; setting it up again (disk {n})");
        let result = dev.reset(unit);
        RESETS.fetch_add(1, Ordering::Relaxed);
        for disk in DISKS.iter().skip(first).take(disks) {
            disk.wake(!0);
        }
        result?;
    }
    for (u, disk) in DISKS.iter().skip(first).take(disks).enumerate() {
        let ended = dev.poll(u);
        if ended != 0 {
            disk.wake(ended);
        }
    }
    // An INTx line, masked when it was delivered, is unmasked now that
    // what the device asserted it for is taken.
    #[cfg(target_arch = "x86_64")]
    if ctl.mode() == Mode::Line
        && let Some(Interrupt::Line(line)) = ctl.interrupt.lock().as_ref()
    {
        crate::arch::ioapic::line_serviced(line);
    }
    Ok(())
}

/// Posts a request on slot `slot` of disk `n` (`start`), again while the
/// disk answers Busy.
fn post(
    ctl: &Controller,
    n: usize,
    disk: &Disk,
    unit: usize,
    slot: usize,
    start: &impl Fn(&mut Backend, usize, usize) -> Result<Post, DiskError>,
) -> Result<Post, DiskError> {
    let mut waited = false;
    loop {
        {
            let mut guard = ctl.dev.lock();
            let dev = guard.as_mut().ok_or(DiskError::OutOfRange)?;
            if dev.needs_reset(unit) {
                service(ctl, dev, n, unit)?;
            }
            match start(dev, unit, slot)? {
                Post::Busy => {}
                posted => {
                    if waited {
                        disk.queued_waits.fetch_add(1, Ordering::Relaxed);
                    }
                    return Ok(posted);
                }
            }
        }
        waited = true;
        sched::yield_now();
    }
}

/// Waits for slot `slot` of disk `n` to end (Done or Lost): asleep until
/// an interrupt (or another thread's look) wakes it, looking at the device
/// itself every WATCHDOG_MS; polling, yielding between looks, on a
/// controller without interrupts.
fn wait_for_slot(
    ctl: &Controller,
    n: usize,
    disk: &Disk,
    unit: usize,
    slot: usize,
) -> Result<SlotState, DiskError> {
    let me = sched::current();
    let mut timed_out = false;
    loop {
        let asleep = ctl.mode() != Mode::Polled;
        if asleep {
            let ticks = (WATCHDOG_MS * crate::time::TICK_HZ / 1000).max(1);
            sched::prepare_wait(Some(crate::time::ticks() + ticks));
        }
        let seen = {
            let mut guard = ctl.dev.lock();
            match guard.as_mut() {
                None => Err(DiskError::Device),
                Some(dev) => service(ctl, dev, n, unit).map(|()| dev.state(unit, slot)),
            }
        };
        match seen {
            Ok(SlotState::Pending) => {
                if asleep {
                    timed_out = sched::wait() == sched::WakeReason::TimedOut;
                } else {
                    sched::yield_now();
                }
            }
            other => {
                if asleep {
                    // The prepared wait ends at once.
                    sched::wake(me);
                    sched::wait();
                }
                if timed_out && other == Ok(SlotState::Done) {
                    let missed = disk.by_watchdog.fetch_add(1, Ordering::Relaxed) + 1;
                    if missed <= 4 || missed.is_power_of_two() {
                        warn!(
                            "disk {n}: a completion found after {WATCHDOG_MS} ms without its interrupt ({} so far; the controller took {} interrupts)",
                            missed,
                            ctl.interrupts.load(Ordering::Relaxed)
                        );
                    }
                }
                return other;
            }
        }
    }
}

/// Runs one request on disk `n`: takes a slot, `start` posts it, then
/// waits for its end and lets `finish` read the result. A request whose
/// device was set up again under it (reset, gave up) is posted again
/// (ARCHITECTURE invariant 4), up to 3 times.
fn request<R>(
    n: usize,
    disk: &'static Disk,
    start: impl Fn(&mut Backend, usize, usize) -> Result<Post, DiskError>,
    finish: impl FnOnce(&mut Backend, usize, usize) -> Result<R, DiskError>,
) -> Result<R, DiskError> {
    // Fault injection: the request fails as a device error would.
    if crate::failpoint::hit(crate::failpoint::Point::DiskIo) {
        return Err(DiskError::Device);
    }
    // Added latency (`failpoint=disk_io:delay:<ms>`): a slow disk.
    let delay = crate::failpoint::delay_ms(crate::failpoint::Point::DiskIo);
    if delay > 0 {
        crate::sched::sleep_ms(delay);
    }
    let ctl = &CONTROLLERS[disk.controller.load(Ordering::Relaxed)];
    let unit = disk.unit.load(Ordering::Relaxed);
    let turn = SlotTurn::take(disk);
    turn.wait_here();
    let slot = turn.1;
    let number = REQUESTS.fetch_add(1, Ordering::Relaxed) + 1;
    let mut posts = 0;
    loop {
        posts += 1;
        let posted = post(ctl, n, disk, unit, slot, &start)?;
        let started = crate::time::raw_monotonic_ns();
        if posted == Post::Done {
            let mut guard = ctl.dev.lock();
            let dev = guard.as_mut().ok_or(DiskError::Device)?;
            return finish(dev, unit, slot);
        }
        let outstanding = disk.in_flight.fetch_add(1, Ordering::Relaxed) + 1;
        disk.peak.fetch_max(outstanding, Ordering::Relaxed);
        if RESET_AT.load(Ordering::Relaxed) == number
            && let Some(dev) = ctl.dev.lock().as_mut()
        {
            dev.reset_now();
        }
        let state = wait_for_slot(ctl, n, disk, unit, slot);
        disk.in_flight.fetch_sub(1, Ordering::Relaxed);
        let mut guard = ctl.dev.lock();
        let dev = guard.as_mut().ok_or(DiskError::Device)?;
        match state {
            Ok(SlotState::Done) => {
                let ns = crate::time::raw_monotonic_ns().saturating_sub(started);
                disk.done.fetch_add(1, Ordering::Relaxed);
                disk.device_ns.fetch_add(ns, Ordering::Relaxed);
                return finish(dev, unit, slot);
            }
            Ok(SlotState::Lost) if posts <= 3 => {
                REPOSTS.fetch_add(1, Ordering::Relaxed);
            }
            Ok(_) | Err(_) => {
                dev.forget(unit, slot);
                return Err(state.err().unwrap_or(DiskError::Device));
            }
        }
    }
}

/// Reads whole sectors of disk `n` from sector `first` into `buf`.
pub fn read(n: usize, first: u64, buf: &mut [u8]) -> Result<(), DiskError> {
    let disk = disk(n).ok_or(DiskError::OutOfRange)?;
    check(disk.sectors.load(Ordering::Acquire), first, buf.len())?;
    let max = disk.max_transfer.load(Ordering::Relaxed) as usize;
    let mut done = 0;
    while done < buf.len() {
        let len = (buf.len() - done).min(max);
        let sector = first + (done / SECTOR) as u64;
        let part = &mut buf[done..done + len];
        request(
            n,
            disk,
            |dev, unit, slot| dev.start_read(unit, slot, sector, len),
            |dev, unit, slot| dev.finish_read(unit, slot, part),
        )?;
        done += len;
    }
    READS.fetch_add(1, Ordering::Relaxed);
    READ_BYTES.fetch_add(buf.len() as u64, Ordering::Relaxed);
    Ok(())
}

/// Writes whole sectors from `data` to disk `n` at sector `first`.
pub fn write(n: usize, first: u64, data: &[u8]) -> Result<(), DiskError> {
    let disk = disk(n).ok_or(DiskError::OutOfRange)?;
    check(disk.sectors.load(Ordering::Acquire), first, data.len())?;
    let max = disk.max_transfer.load(Ordering::Relaxed) as usize;
    let mut done = 0;
    while done < data.len() {
        let len = (data.len() - done).min(max);
        let sector = first + (done / SECTOR) as u64;
        let part = &data[done..done + len];
        request(
            n,
            disk,
            |dev, unit, slot| dev.start_write(unit, slot, sector, part),
            Backend::finish,
        )?;
        done += len;
    }
    WRITES.fetch_add(1, Ordering::Relaxed);
    WRITE_BYTES.fetch_add(data.len() as u64, Ordering::Relaxed);
    Ok(())
}

/// From a panic: writes `data` at sector `first` and flushes, never
/// waiting for anything another CPU or thread may hold (a slot, the
/// controller's lock); spins on the device (no scheduling) a bounded time.
/// Err if no slot is free, the lock is held or the device does not
/// finish.
pub fn write_in_panic(n: usize, first: u64, data: &[u8]) -> Result<(), DiskError> {
    let disk = disk(n).ok_or(DiskError::OutOfRange)?;
    check(disk.sectors.load(Ordering::Acquire), first, data.len())?;
    let turn = SlotTurn::try_take(disk).ok_or(DiskError::Device)?;
    let (unit, slot) = (disk.unit.load(Ordering::Relaxed), turn.1);
    let ctl = &CONTROLLERS[disk.controller.load(Ordering::Relaxed)];
    let max = disk.max_transfer.load(Ordering::Relaxed) as usize;
    let run = |start: &dyn Fn(&mut Backend) -> Result<Post, DiskError>| {
        let mut guard = ctl.dev.try_lock().ok_or(DiskError::Device)?;
        let dev = guard.as_mut().ok_or(DiskError::Device)?;
        if start(dev)? != Post::Posted {
            // Done (nothing to do) or Busy (other requests outstanding:
            // not waited for here).
            return dev.finish(unit, slot);
        }
        drop(guard);
        for _ in 0..50_000_000u64 {
            let mut guard = ctl.dev.try_lock().ok_or(DiskError::Device)?;
            let dev = guard.as_mut().ok_or(DiskError::Device)?;
            dev.poll(unit);
            match dev.state(unit, slot) {
                SlotState::Done => return dev.finish(unit, slot),
                SlotState::Pending if !dev.failed(unit) => {}
                _ => {
                    dev.forget(unit, slot);
                    return Err(DiskError::Device);
                }
            }
            drop(guard);
            core::hint::spin_loop();
        }
        Err(DiskError::Device)
    };
    let mut done = 0;
    while done < data.len() {
        let len = (data.len() - done).min(max);
        let sector = first + (done / SECTOR) as u64;
        let part = &data[done..done + len];
        run(&|dev: &mut Backend| dev.start_write(unit, slot, sector, part))?;
        done += len;
    }
    run(&|dev: &mut Backend| dev.start_flush(unit, slot))
}

/// Makes what was written to disk `n` durable (the device's write cache).
pub fn flush(n: usize) -> Result<(), DiskError> {
    let disk = disk(n).ok_or(DiskError::OutOfRange)?;
    request(n, disk, |dev, unit, slot| dev.start_flush(unit, slot), Backend::finish)
}

/// Stops every controller for good (the handover, with the other CPUs
/// parked and interrupts off: a lock held now is never let go, and that
/// controller is left as it is, logged): no more DMA into this kernel's
/// memory, no more interrupts.
pub fn quiesce() {
    for ctl in CONTROLLERS.iter().take(CONTROLLER_COUNT.load(Ordering::Acquire)) {
        match ctl.dev.try_lock() {
            Some(mut guard) => {
                if let Some(dev) = guard.as_mut() {
                    dev.quiesce();
                }
            }
            None => warn!("disk: a controller's lock is held at the handover: it is left running"),
        }
    }
}

/// The end-of-run line per disk: how its completions were noticed, its
/// queue depth and the most requests it had at once, the requests and
/// their average time on the device, the interrupts its controller took
/// and the completions only the watchdog found.
pub fn log_stats() {
    for (n, disk) in DISKS.iter().enumerate().take(count()) {
        let ctl = &CONTROLLERS[disk.controller.load(Ordering::Relaxed)];
        let done = disk.done.load(Ordering::Relaxed);
        let avg_us = disk.device_ns.load(Ordering::Relaxed).checked_div(done).unwrap_or(0) / 1000;
        info!(
            "disk {n}: completions {}, queue depth {} (at most {} at once), {done} requests ({avg_us} us each on the device on average), {} waits for the disk, {} interrupts on its controller ({} counted on its vectors), {} completions found by the watchdog; {} device resets, {} requests posted again (all disks)",
            ctl.mode().name(),
            disk.depth.load(Ordering::Relaxed),
            disk.peak.load(Ordering::Relaxed),
            disk.queued_waits.load(Ordering::Relaxed),
            ctl.interrupts.load(Ordering::Relaxed),
            ctl.interrupt.lock().as_ref().map_or(0, Interrupt::taken),
            disk.by_watchdog.load(Ordering::Relaxed),
            RESETS.load(Ordering::Relaxed),
            REPOSTS.load(Ordering::Relaxed)
        );
    }
}

/// The state dump's lines: each disk's requests on the device now, its
/// free slots and the threads waiting on its slots.
pub fn dump() {
    for (n, disk) in DISKS.iter().enumerate().take(count()) {
        let ctl = &CONTROLLERS[disk.controller.load(Ordering::Relaxed)];
        let mut waiters = LogLine::default();
        for (slot, w) in disk.waiters.iter().enumerate() {
            let id = w.load(Ordering::Acquire);
            if id != 0 {
                let _ =
                    core::fmt::write(&mut waiters, format_args!(" slot {slot}: thread {}", id - 1));
            }
        }
        info!(
            "statedump: disk {n}: {} (completions {}), {} of {} slots free, {} on the device{}{}",
            ctl.dev.try_lock().map_or("(its lock is held)", |d| d.as_ref().map_or("?", kind)),
            ctl.mode().name(),
            disk.free.load(Ordering::Relaxed).count_ones(),
            disk.depth.load(Ordering::Relaxed),
            disk.in_flight.load(Ordering::Relaxed),
            if waiters.len == 0 { "" } else { "; waiting:" },
            waiters.as_str()
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transfers_are_whole_sectors_on_the_disk() {
        assert_eq!(check(8, 0, 512), Ok(()));
        assert_eq!(check(8, 7, 512), Ok(()));
        assert_eq!(check(8, 0, 8 * 512), Ok(()));
        assert_eq!(check(8, 0, 100), Err(DiskError::Unaligned));
        assert_eq!(check(8, 8, 512), Err(DiskError::OutOfRange));
        assert_eq!(check(8, u64::MAX, 512), Err(DiskError::OutOfRange));
        assert_eq!(check(0, 0, 512), Err(DiskError::OutOfRange));
    }

    #[test]
    fn no_disk_is_out_of_range() {
        let mut b = [0u8; 512];
        assert_eq!(read(0, 0, &mut b), Err(DiskError::OutOfRange));
        assert_eq!(write(MAX_DISKS, 0, &b), Err(DiskError::OutOfRange));
        assert_eq!(flush(3), Err(DiskError::OutOfRange));
        assert_eq!((sectors(0), identity(0).is_some(), present()), (0, false, false));
    }

    #[test]
    fn a_log_line_is_cut_on_a_character() {
        use core::fmt::Write;
        let mut l = LogLine::default();
        for _ in 0..170 {
            let _ = l.write_str("ab\u{e9}");
        }
        assert!(l.len <= 512 && !l.as_str().is_empty());
    }

    #[test]
    fn slots_are_taken_and_given_back() {
        static D: Disk = Disk::new();
        D.depth.store(3, Ordering::Relaxed);
        D.free.store(0b111, Ordering::Relaxed);
        let a = SlotTurn::try_take(&D).unwrap();
        let b = SlotTurn::try_take(&D).unwrap();
        let c = SlotTurn::try_take(&D).unwrap();
        assert_eq!((a.1, b.1, c.1), (0, 1, 2));
        assert!(SlotTurn::try_take(&D).is_none());
        drop(b);
        assert_eq!(SlotTurn::try_take(&D).map(|t| t.1), Some(1));
    }
}
