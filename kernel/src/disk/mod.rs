//! Block storage (D1): the machine's disks, each an array of 512-byte
//! sectors on its controller (`Backend`: virtio-blk, NVMe or AHCI),
//! numbered at boot (`init`). One request is on a device at a time;
//! callers wait for it with interrupts enabled (they yield while the
//! device works), and the disks work at once.
//! Design: docs/ARCHITECTURE.md, "Disk".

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
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use virtio_blk::VirtioBlk;

/// Bytes per sector (virtio-blk's unit, the only format the AHCI and NVMe
/// drivers accept; also what Windows reports).
pub const SECTOR: usize = 512;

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

/// A disk's controller.
pub enum Backend {
    Virtio(VirtioBlk),
    Ahci(ahci::Ahci<hw::KernelPlatform>),
    Nvme(nvme::Nvme<hw::KernelPlatform>),
}

/// Forwards a call to whichever driver the disk is on.
macro_rules! each {
    ($self:ident, $dev:ident => $e:expr) => {
        match $self {
            Backend::Virtio($dev) => $e,
            Backend::Ahci($dev) => $e,
            Backend::Nvme($dev) => $e,
        }
    };
}

impl Backend {
    fn max_transfer(&self) -> usize {
        match self {
            Backend::Virtio(_) => virtio_blk::MAX_TRANSFER,
            Backend::Ahci(dev) => dev.max_transfer(),
            Backend::Nvme(dev) => dev.max_transfer(),
        }
    }
    fn start_read(&mut self, sector: u64, len: usize) -> Result<(), DiskError> {
        each!(self, dev => dev.start_read(sector, len))
    }
    fn start_write(&mut self, sector: u64, data: &[u8]) -> Result<(), DiskError> {
        each!(self, dev => dev.start_write(sector, data))
    }
    fn start_flush(&mut self) -> Result<(), DiskError> {
        each!(self, dev => dev.start_flush())
    }
    fn done(&mut self) -> bool {
        each!(self, dev => dev.done())
    }
    fn failed(&self) -> bool {
        each!(self, dev => dev.failed())
    }
    fn needs_reset(&self) -> bool {
        each!(self, dev => dev.needs_reset())
    }
    /// Sets the controller up again; a failure is logged.
    fn reset(&mut self) -> Result<(), DiskError> {
        let ok = match self {
            Backend::Virtio(dev) => dev.reset().map_err(|e| warn!("disk: virtio-blk: {e:?}")),
            Backend::Ahci(dev) => dev.reset().map_err(|e| warn!("disk: AHCI: {e}")),
            Backend::Nvme(dev) => dev.reset().map_err(|e| warn!("disk: NVMe: {e}")),
        };
        ok.map_err(|()| DiskError::Device)
    }
    fn reset_now(&mut self) {
        each!(self, dev => dev.reset_now())
    }
    fn finish(&mut self) -> Result<(), DiskError> {
        each!(self, dev => dev.finish())
    }
    fn finish_read(&mut self, out: &mut [u8]) -> Result<(), DiskError> {
        each!(self, dev => dev.finish_read(out))
    }
}

/// The most disks the kernel drives (`\\.\PhysicalDrive0` to 15, the
/// names installers look at).
pub const MAX_DISKS: usize = 16;

/// One disk the kernel drives: its controller and what callers read
/// without taking its lock.
struct Disk {
    dev: IrqMutex<Option<Backend>>,
    /// What the disk says it is: its bus (STORAGE_BUS_TYPE: BUS_*) and
    /// its model (an NVMe controller's or ATA disk's own; virtio-blk has
    /// none, so its kind).
    identity: IrqMutex<Option<(u32, hw::Text<40>)>>,
    /// Set while a request is on the device (it has one slot).
    busy: AtomicBool,
    sectors: AtomicU64,
    /// The most bytes one request moves (the controller's).
    max_transfer: AtomicU64,
}

impl Disk {
    const fn new() -> Self {
        Self {
            dev: IrqMutex::new(None),
            identity: IrqMutex::new(None),
            busy: AtomicBool::new(false),
            sectors: AtomicU64::new(0),
            max_transfer: AtomicU64::new(virtio_blk::MAX_TRANSFER as u64),
        }
    }
}

/// The disks by number: virtio-blk functions, then NVMe controllers, then
/// AHCI HBAs, each kind in PCI order (`init`). Numbers are given once, at
/// boot.
static DISKS: [Disk; MAX_DISKS] = [const { Disk::new() }; MAX_DISKS];
/// How many of DISKS are driven.
static COUNT: AtomicUsize = AtomicUsize::new(0);
/// STORAGE_BUS_TYPE's BusTypeUnknown, BusTypeSata and BusTypeNvme.
pub const BUS_UNKNOWN: u32 = 0;
pub const BUS_SATA: u32 = 0x0b;
pub const BUS_NVME: u32 = 0x11;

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

/// Finds the machine's disks and numbers them: every virtio-blk function,
/// then every NVMe controller's namespace 1, then every AHCI HBA's first
/// ATA disk, each kind in PCI order (a stable order for a machine whose
/// devices do not move). Each disk found is logged with its number, and
/// the whole list once (`disk: N disks: ...`).
pub fn init() {
    let mut count = 0;
    probe(&mut |dev| {
        if count == MAX_DISKS {
            warn!(
                "disk: a {} disk beyond the {MAX_DISKS} the kernel drives is left alone",
                kind(&dev)
            );
            return;
        }
        let disk = &DISKS[count];
        let sectors = match &dev {
            Backend::Virtio(dev) => dev.sectors,
            Backend::Ahci(dev) => dev.identity.sectors,
            Backend::Nvme(dev) => dev.identity.sectors,
        };
        disk.sectors.store(sectors, Ordering::Release);
        disk.max_transfer.store(dev.max_transfer() as u64, Ordering::Relaxed);
        *disk.identity.lock() = Some(match &dev {
            Backend::Virtio(_) => (BUS_UNKNOWN, hw::Text::new(b"Virtio Block Device")),
            Backend::Ahci(dev) => (BUS_SATA, dev.identity.model),
            Backend::Nvme(dev) => (BUS_NVME, dev.identity.model),
        });
        *disk.dev.lock() = Some(dev);
        count += 1;
    });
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
        let what = disk.dev.lock().as_ref().map_or("?", kind);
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

/// Gives `found` each usable disk, in the order of `init`, each logged
/// with the number it gets; a device that is found but not usable says
/// why and gets none.
#[cfg(not(test))]
fn probe(found: &mut dyn FnMut(Backend)) {
    let mib = |sectors: u64| (sectors * SECTOR as u64) >> 20;
    let mut n = 0;
    for function in VirtioBlk::find::<MAX_DISKS>().iter().flatten() {
        match VirtioBlk::start(function) {
            Ok(dev) => {
                info!(
                    "disk: virtio-blk at {} (device {:#06x}, modern interface), {} sectors ({} MiB){}: disk {n}",
                    dev.at,
                    dev.device_id,
                    dev.sectors,
                    mib(dev.sectors),
                    if dev.read_only { ", read-only" } else { "" }
                );
                found(Backend::Virtio(dev));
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
        let Some(dev) = nvme::probe(function) else { continue };
        let id = &dev.identity;
        info!(
            "disk: NVMe at {} (NVMe {}.{}), {} serial {} firmware {}, namespace 1, {} sectors ({} MiB){}, {} KiB per command: disk {n}",
            function.address,
            dev.version >> 16,
            dev.version >> 8 & 0xff,
            id.model,
            id.serial,
            id.firmware,
            id.sectors,
            mib(id.sectors),
            if id.write_cache { ", write cache" } else { "" },
            dev.max_transfer() / 1024
        );
        found(Backend::Nvme(dev));
        n += 1;
    }
    for function in ahci::find::<MAX_DISKS>().iter().flatten() {
        let Some(dev) = ahci::probe(function) else { continue };
        let id = &dev.identity;
        info!(
            "disk: AHCI at {} port {} (AHCI {}.{}), {} serial {} firmware {}, {} sectors ({} MiB): disk {n}",
            function.address,
            dev.port,
            dev.version >> 16,
            dev.version >> 8 & 0xff,
            id.model,
            id.serial,
            id.firmware,
            id.sectors,
            mib(id.sectors)
        );
        found(Backend::Ahci(dev));
        n += 1;
    }
}

#[cfg(test)]
fn probe(_: &mut dyn FnMut(Backend)) {}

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

/// Holds a disk's request slot (see `Disk::busy`).
struct Turn(&'static Disk);

impl Turn {
    fn take(disk: &'static Disk) -> Self {
        while disk.busy.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed).is_err()
        {
            sched::yield_now();
        }
        Turn(disk)
    }
}

impl Drop for Turn {
    fn drop(&mut self) {
        self.0.busy.store(false, Ordering::Release);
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

/// Runs one request on disk `n`: `start` posts it, then waits for the
/// device and lets `finish` read the result. A device that gave up or was
/// reset under the driver is set up again and the request posted again
/// (ARCHITECTURE invariant 4), up to 3 times.
fn request<R>(
    n: usize,
    disk: &'static Disk,
    start: impl Fn(&mut Backend) -> Result<(), DiskError>,
    finish: impl FnOnce(&mut Backend) -> Result<R, DiskError>,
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
    let _turn = Turn::take(disk);
    let number = REQUESTS.fetch_add(1, Ordering::Relaxed) + 1;
    {
        let mut dev = disk.dev.lock();
        let dev = dev.as_mut().ok_or(DiskError::OutOfRange)?;
        start(dev)?;
        if RESET_AT.load(Ordering::Relaxed) == number {
            dev.reset_now();
        }
    }
    let mut resets = 0;
    loop {
        {
            let mut dev = disk.dev.lock();
            let dev = dev.as_mut().ok_or(DiskError::Device)?;
            if dev.needs_reset() {
                if resets == 3 {
                    return Err(DiskError::Device);
                }
                resets += 1;
                warn!("disk: the device was reset or gave up; setting it up again (disk {n})");
                dev.reset()?;
                RESETS.fetch_add(1, Ordering::Relaxed);
                start(dev)?;
                continue;
            }
            if dev.done() {
                return finish(dev);
            }
        }
        sched::yield_now();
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
        request(n, disk, |dev| dev.start_read(sector, len), |dev| dev.finish_read(part))?;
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
        request(n, disk, |dev| dev.start_write(sector, part), Backend::finish)?;
        done += len;
    }
    WRITES.fetch_add(1, Ordering::Relaxed);
    WRITE_BYTES.fetch_add(data.len() as u64, Ordering::Relaxed);
    Ok(())
}

/// From a panic: writes `data` at sector `first` and flushes, never
/// waiting for anything another CPU or thread may hold (the device's turn,
/// its lock); spins on the device (no scheduling) a bounded time. Err if
/// the device is busy or does not finish.
pub fn write_in_panic(n: usize, first: u64, data: &[u8]) -> Result<(), DiskError> {
    let disk = disk(n).ok_or(DiskError::OutOfRange)?;
    check(disk.sectors.load(Ordering::Acquire), first, data.len())?;
    if disk.busy.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed).is_err() {
        return Err(DiskError::Device);
    }
    let _turn = Turn(disk);
    let max = disk.max_transfer.load(Ordering::Relaxed) as usize;
    let run = |start: &dyn Fn(&mut Backend) -> Result<(), DiskError>| {
        start(disk.dev.try_lock().ok_or(DiskError::Device)?.as_mut().ok_or(DiskError::Device)?)?;
        for _ in 0..50_000_000u64 {
            let mut guard = disk.dev.try_lock().ok_or(DiskError::Device)?;
            let dev = guard.as_mut().ok_or(DiskError::Device)?;
            if dev.done() {
                return dev.finish();
            }
            if dev.failed() {
                return Err(DiskError::Device);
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
        run(&|dev: &mut Backend| dev.start_write(sector, part))?;
        done += len;
    }
    run(&|dev: &mut Backend| dev.start_flush())
}

/// Makes what was written to disk `n` durable (the device's write cache).
pub fn flush(n: usize) -> Result<(), DiskError> {
    let disk = disk(n).ok_or(DiskError::OutOfRange)?;
    request(n, disk, Backend::start_flush, Backend::finish)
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
}
