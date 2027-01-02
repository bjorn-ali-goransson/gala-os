//! The hardware report on the machine: what the boot notes (`note_boot`),
//! the `hwreport` thread that finds the stick and writes the file
//! (`start`, `stage`), and the report's text (`build`).

use super::{Ascii, DIR, Part, Text, copy_log, is_report_volume, log_len, partitions, put_log};
use crate::boot::{BootInfo, BootVolume, FirmwareType};
use crate::fs::fatwrite::{self, Io, Stamp, Writer};
use crate::mm::memmap::{MemorySummary, RegionKind};
use crate::sync::IrqMutex;
use crate::usb::Stick;
use crate::usb::storage;
use alloc::vec::Vec;
use core::fmt::Write;
use core::sync::atomic::{AtomicU8, AtomicU32, AtomicU64, Ordering};

/// How long the thread looks for the stick (a USB 3 stick's link can
/// train late), a try a second.
const LOOK_S: u32 = 30;
/// A write every PERIODIC_S while the log grows, at most PERIODIC_MAX
/// of them: a machine that stops later leaves the log up to the last.
const PERIODIC_S: u64 = 30;
const PERIODIC_MAX: u32 = 20;

const ACPI_MAX: usize = 64;

/// An ACPI table's header as kept: signature, revision, OEM id, OEM
/// table id, length.
type Table = ([u8; 4], u8, [u8; 6], [u8; 8], u32);

/// What the boot noted before the heap and the drivers (`note_boot`).
struct Facts {
    id: u32,
    firmware: Option<FirmwareType>,
    bootloader: Option<(&'static str, &'static str)>,
    smbios: Option<(u8, u8, u8)>,
    usable: u64,
    regions: usize,
    kinds: [(&'static str, u64); RegionKind::KNOWN.len()],
    unknown: u64,
    acpi_root: [u8; 4],
    acpi: [Table; ACPI_MAX],
    acpi_n: usize,
    acpi_error: Option<crate::boot::acpi::AcpiError>,
    acpi_more: usize,
    boot_volume: Option<BootVolume>,
    firmware_cpus: Option<usize>,
}

static FACTS: IrqMutex<Facts> = IrqMutex::new(Facts {
    id: 0,
    firmware: None,
    bootloader: None,
    smbios: None,
    usable: 0,
    regions: 0,
    kinds: [("", 0); RegionKind::KNOWN.len()],
    unknown: 0,
    acpi_root: [0; 4],
    acpi: [([0; 4], 0, [0; 6], [0; 8], 0); ACPI_MAX],
    acpi_n: 0,
    acpi_error: None,
    acpi_more: 0,
    boot_volume: None,
    firmware_cpus: None,
});

/// The stages asked for and written, and where the thread is: looking
/// (0), writing to the stick (1), without a stick (2).
static REQUEST: AtomicU32 = AtomicU32::new(0);
static DONE: AtomicU32 = AtomicU32::new(0);
static STAGE: IrqMutex<&'static str> = IrqMutex::new("");
static STATE: AtomicU8 = AtomicU8::new(0);
/// The report's number, its size last written, the stick's port.
static NUMBER: AtomicU32 = AtomicU32::new(0);
static SIZE: AtomicU64 = AtomicU64::new(0);
static PORT: AtomicU8 = AtomicU8::new(0);

/// Notes what the boot information says for the report: called once,
/// early (the ACPI tables are read before the boot's memory is taken
/// back; the framebuffer before the console takes it).
pub fn note_boot(info: &BootInfo, summary: &MemorySummary, id: u32) {
    let mut f = FACTS.lock();
    f.id = id;
    f.firmware = info.firmware;
    f.bootloader = info.bootloader;
    f.smbios = info.smbios.map(|e| (e.major, e.minor, e.docrev));
    f.usable = summary.usable_bytes;
    f.regions = summary.region_count;
    f.unknown = summary.unknown_bytes;
    for (slot, kind) in f.kinds.iter_mut().zip(RegionKind::KNOWN) {
        *slot = (kind.name(), summary.bytes_of(kind));
    }
    f.boot_volume = info.boot_volume;
    f.firmware_cpus = match &info.firmware_cpus {
        Some(Ok(c)) => Some(c.len()),
        _ => None,
    };
    let mut list: [Table; ACPI_MAX] = [([0; 4], 0, [0; 6], [0; 8], 0); ACPI_MAX];
    let mut n = 0;
    let mut more = 0;
    let r = crate::boot::acpi::read_headers(info.hhdm_offset, info.rsdp, |h| {
        if n == ACPI_MAX {
            more += 1;
            return;
        }
        let e = &mut list[n];
        e.0.copy_from_slice(&h[..4]);
        e.4 = u32::from_le_bytes([h[4], h[5], h[6], h[7]]);
        e.1 = h[8];
        e.2.copy_from_slice(&h[10..16]);
        e.3.copy_from_slice(&h[16..24]);
        n += 1;
    });
    match r {
        Ok(root) => f.acpi_root.copy_from_slice(root),
        Err(e) => f.acpi_error = Some(e),
    }
    f.acpi = list;
    f.acpi_n = n;
    f.acpi_more = more;
}

/// Starts the `hwreport` thread, which finds the stick and writes the
/// report at each stage asked for.
pub fn start() {
    match crate::runtime::spawn("hwreport", thread, 0) {
        Ok(_) => info!(
            "hwreport: looking for the USB stick with the report's volume {:08x} (\"{}\"); nothing is written to any other disk",
            FACTS.lock().id,
            Ascii(super::LABEL)
        ),
        Err(e) => {
            STATE.store(2, Ordering::Release);
            warn!(
                "hwreport: the hwreport thread could not start ({e:?}); the report is only on the screen"
            )
        }
    }
}

/// Asks for the report to be written now, as stage `name` of the boot.
pub fn stage(name: &'static str) {
    *STAGE.lock() = name;
    REQUEST.fetch_add(1, Ordering::AcqRel);
}

/// Waits up to `ms` for the stages asked for so far to be written: false
/// if they were not (no stick, or not in time).
pub fn wait_written(ms: u64) -> bool {
    let want = REQUEST.load(Ordering::Acquire);
    let start = crate::time::raw_monotonic_ns();
    loop {
        if DONE.load(Ordering::Acquire) >= want {
            return true;
        }
        if STATE.load(Ordering::Acquire) == 2
            || crate::time::raw_monotonic_ns().saturating_sub(start) > ms * 1_000_000
        {
            return false;
        }
        crate::runtime::sleep_ms(100);
    }
}

/// The report written last: its number, its size and the stick's port.
pub fn written() -> Option<(u32, u64, u8)> {
    (DONE.load(Ordering::Acquire) > 0 && NUMBER.load(Ordering::Acquire) > 0).then(|| {
        (NUMBER.load(Ordering::Acquire), SIZE.load(Ordering::Acquire), PORT.load(Ordering::Acquire))
    })
}

/// The stick's report partition, as `fs::fatwrite` reads it.
struct Volume<'a> {
    stick: &'a mut Stick,
    part: Part,
}

impl Io for Volume<'_> {
    type Error = storage::Error;
    fn read(&mut self, sector: u64, buf: &mut [u8]) -> Result<(), storage::Error> {
        if sector + (buf.len() / 512) as u64 > self.part.sectors {
            return Err(storage::Error::Range);
        }
        self.stick.read(self.part.start + sector, buf)
    }
    fn write(&mut self, sector: u64, data: &[u8]) -> Result<(), storage::Error> {
        if sector + (data.len() / 512) as u64 > self.part.sectors {
            return Err(storage::Error::Range);
        }
        self.stick.write(self.part.start + sector, data)
    }
}

/// The stick found, its partition, and the report being written.
struct Target {
    stick: Stick,
    part: Part,
    writer: Option<Writer>,
    dir: u32,
    number: u32,
}

/// A name built on the stack.
struct Name {
    b: [u8; 32],
    len: usize,
}

impl Write for Name {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let end = self.len + s.len();
        if end > self.b.len() {
            return Err(core::fmt::Error);
        }
        self.b[self.len..end].copy_from_slice(s.as_bytes());
        self.len = end;
        Ok(())
    }
}

impl Name {
    fn of(n: u32) -> Name {
        let mut name = Name { b: [0; 32], len: 0 };
        let _ = write!(name, "{}{n}{}", super::PREFIX, super::SUFFIX);
        name
    }
    fn as_str(&self) -> &str {
        core::str::from_utf8(&self.b[..self.len]).unwrap_or("report.txt")
    }
}

/// Looks at each USB stick for the report's volume: the first whose
/// partition table has a partition with the id and label is the one.
fn locate(id: u32, quiet: bool) -> Option<Target> {
    let boot = FACTS.lock().boot_volume;
    let mut found = None;
    crate::usb::sticks(|mut stick| {
        if found.is_some() {
            return;
        }
        let mut mbr = [0u8; 512];
        if let Err(e) = stick.read(0, &mut mbr) {
            warn!("hwreport: the stick on port {}: its first sector not read: {e}", stick.port);
            return;
        }
        let blocks = stick.info.blocks;
        let mut parts = [None; 16];
        let mut n = 0;
        let sig = partitions(
            &mbr,
            blocks,
            |s, b| stick.read(s, b),
            |p| {
                if n < parts.len() && !parts[..n].contains(&Some(p)) {
                    parts[n] = Some(p);
                    n += 1;
                }
            },
        );
        let sig = match sig {
            Ok(sig) => sig,
            Err(e) => {
                warn!(
                    "hwreport: the stick on port {}: its partition table not read: {e}",
                    stick.port
                );
                return;
            }
        };
        for p in parts.iter().flatten() {
            let mut b = [0u8; 512];
            if stick.read(p.start, &mut b).is_err() || !is_report_volume(&b, id) {
                continue;
            }
            // What the bootloader said it booted from, beside it.
            let same = match (boot, sig) {
                (Some(BootVolume::Mbr { disk_id, .. }), Some(s)) if disk_id == s => {
                    "the bootloader booted from this disk (its MBR signature)"
                }
                (Some(BootVolume::Gpt { disk, .. }), _) => {
                    let mut h = [0u8; 512];
                    if stick.read(1, &mut h).is_ok() && &h[..8] == b"EFI PART" && h[56..72] == disk
                    {
                        "the bootloader booted from this disk (its GPT disk GUID)"
                    } else {
                        "the bootloader names another GPT disk"
                    }
                }
                (Some(BootVolume::Optical), _) => "the bootloader read an optical disc",
                (None, _) => "the bootloader did not say what it booted from",
                _ => "the bootloader names another disk",
            };
            info!(
                "hwreport: the report's volume is on the stick on port {} ({:04x}:{:04x}), partition at sector {} ({} sectors); {same}",
                stick.port, stick.vendor, stick.product, p.start, p.sectors
            );
            found = Some(Target { stick, part: *p, writer: None, dir: 0, number: 0 });
            return;
        }
        if !quiet {
            info!(
                "hwreport: the stick on port {} ({:04x}:{:04x}) has no report volume {id:08x}; not written to",
                stick.port, stick.vendor, stick.product
            );
        }
    });
    found
}

fn thread(_: usize) {
    let id = FACTS.lock().id;
    let mut target = None;
    for k in 0..LOOK_S {
        target = locate(id, k > 0);
        if target.is_some() {
            break;
        }
        crate::runtime::sleep_ms(1000);
    }
    let Some(mut t) = target else {
        STATE.store(2, Ordering::Release);
        warn!(
            "hwreport: no USB stick with the report's volume {id:08x} after {LOOK_S} s (the sticks gala reads are on the first xHCI controller's root ports); the report is only on the screen"
        );
        return;
    };
    STATE.store(1, Ordering::Release);
    let mut done = 0;
    let mut writes = 0u32;
    let mut periodic = 0u32;
    let mut last = crate::time::raw_monotonic_ns();
    let mut last_len = 0usize;
    loop {
        let want = REQUEST.load(Ordering::Acquire);
        let now = crate::time::raw_monotonic_ns();
        let len = log_len().0;
        let stage = if want > done {
            Some(*STAGE.lock())
        } else if now.saturating_sub(last) >= PERIODIC_S * 1_000_000_000
            && len != last_len
            && periodic < PERIODIC_MAX
        {
            periodic += 1;
            Some("a periodic write while the log grows")
        } else {
            None
        };
        if let Some(stage) = stage {
            writes += 1;
            write(&mut t, stage, writes);
            done = want;
            DONE.store(want, Ordering::Release);
            last = crate::time::raw_monotonic_ns();
            // After the write: its own `written` line is not growth (or
            // every write would make the next one due).
            last_len = log_len().0;
        }
        crate::runtime::sleep_ms(250);
    }
}

/// Writes the report as it is now (stage `stage`, the boot's `writes`-th
/// write), and flushes the stick's cache.
fn write(t: &mut Target, stage: &'static str, writes: u32) {
    let mut vol = Volume { stick: &mut t.stick, part: t.part };
    if t.writer.is_none() {
        match open(&mut vol) {
            Ok((w, dir, number)) => {
                t.writer = Some(w);
                t.dir = dir;
                t.number = number;
            }
            Err(e) => {
                warn!("hwreport: the report's volume could not be opened: {e}");
                return;
            }
        }
    }
    let Some(w) = t.writer.as_mut() else { return };
    let text = build(stage, writes, t.number);
    let name = Name::of(t.number);
    let start = crate::time::raw_monotonic_ns();
    let r = w.put(&mut vol, t.dir, name.as_str(), &text.bytes, now_stamp());
    let r = r.and_then(|()| vol.stick.sync().map_err(fatwrite::Error::Write));
    match r {
        Ok(()) => {
            NUMBER.store(t.number, Ordering::Release);
            SIZE.store(text.bytes.len() as u64, Ordering::Release);
            PORT.store(vol.stick.port.port, Ordering::Release);
            info!(
                "hwreport: {DIR}/{} written ({} KiB{}; stage: {stage}) in {} ms",
                name.as_str(),
                text.bytes.len() / 1024,
                if text.full { ", cut short: no memory" } else { "" },
                crate::time::raw_monotonic_ns().saturating_sub(start) / 1_000_000
            );
        }
        Err(e) => {
            // The FAT held may no longer be the disk's: read again next time.
            t.writer = None;
            warn!(
                "hwreport: {DIR}/{} not written ({e}); tried again at the next stage",
                name.as_str()
            );
        }
    }
}

/// Opens the report's volume: the writer, the report directory and the
/// next report's number (one past the highest there).
fn open(vol: &mut Volume<'_>) -> Result<(Writer, u32, u32), fatwrite::Error<storage::Error>> {
    let mut w = Writer::open(vol, vol.part.sectors)?;
    let dir = w.directory(vol, DIR, now_stamp())?;
    let mut highest = 0;
    let mut count = 0;
    w.names(vol, dir, |name| {
        if let Some(n) = super::report_number(name) {
            highest = highest.max(n);
            count += 1;
        }
    })?;
    let g = w.geometry();
    info!(
        "hwreport: the report's volume: {} clusters of {} bytes, {} free; {count} report(s) there, this one is number {}",
        g.clusters,
        g.per_cluster * 512,
        w.free(),
        highest + 1
    );
    Ok((w, dir, highest + 1))
}

fn now_stamp() -> Stamp {
    let t = crate::nt::platform::system_time();
    if t == 0 {
        return Stamp::of(1980, 1, 1, 0, 0, 0);
    }
    let c = crate::calendar::Civil::from_filetime(t);
    Stamp::of(c.year, c.month.into(), c.day.into(), c.hour.into(), c.minute.into(), c.second.into())
}

/// The report's text as the machine is now.
fn build(stage: &str, writes: u32, number: u32) -> Text {
    let mut o = Text::new();
    let _ = writeln!(o, "gala hardware report {number}");
    let _ = writeln!(o, "========================");
    let _ = writeln!(
        o,
        "Written by gala-os {} on the machine it booted on. This is write {writes} of this boot (stage: {stage}); each write replaces the one before, so a boot that stopped leaves what it gathered up to its last write.",
        env!("CARGO_PKG_VERSION")
    );
    let _ = writeln!(
        o,
        "Serial numbers (of the machine, its boards, disks and sticks), the SMBIOS UUID and network (MAC) addresses are left out of this file. Nothing else in it is about you: it describes the hardware."
    );
    let up = crate::time::raw_monotonic_ns() / 1_000_000;
    let _ = writeln!(o, "Time since boot: {}.{:03} s.", up / 1000, up % 1000);
    let _ = writeln!(o);
    firmware(&mut o);
    cpu(&mut o);
    memory(&mut o);
    acpi(&mut o);
    pci(&mut o);
    usb(&mut o);
    disks(&mut o);
    screen(&mut o);
    input(&mut o);
    let mut log: Vec<u8> = Vec::new();
    let copied = copy_log(&mut log).is_ok();
    let _ = writeln!(
        o,
        "[sleep] the sleeps and wakes (the log's lines: a wake that did not finish, what woke the machine)"
    );
    let n = put_log(&mut o, &log, |l| {
        find(l, b"sleep: record:").is_some()
            || find(l, b"wake: the wake source:").is_some()
            || find(l, b"acpi: S3 refused").is_some()
    });
    if n == 0 {
        let _ = writeln!(o, "  none (no sleep, and no record of an unfinished wake)");
    }
    let _ = writeln!(o);
    let _ = writeln!(o, "[ledger] the gaps programs ran into (the log's ledger rows)");
    let n = put_log(&mut o, &log, |l| {
        find(l, b"ledger: ").is_some() || find(l, b"gapreport").is_some()
    });
    if n == 0 {
        let _ = writeln!(o, "  none (no program ran into a gap the ledger records)");
    }
    let _ = writeln!(o);
    let (len, dropped) = log_len();
    let _ = writeln!(
        o,
        "[log] the boot's log, {len} bytes{}{}",
        if dropped > 0 { ", the rest not kept: " } else { "" },
        if dropped > 0 { "the log outgrew what is kept" } else { "" }
    );
    if dropped > 0 {
        let _ = writeln!(o, "  ({dropped} bytes of log not kept)");
    }
    if !copied {
        let _ = writeln!(o, "  (no memory to copy the log)");
    }
    put_log(&mut o, &log, |_| true);
    let _ = writeln!(o);
    let _ = writeln!(o, "[end] write {writes} of this boot");
    o
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

fn firmware(o: &mut Text) {
    // Read before FACTS is locked (other locks).
    let installed = crate::fs::bootvol::installed();
    let on_disk = crate::fs::bootvol::staged_on_disk();
    let running = crate::trust::running().map_or(0, |m| m.release);
    let f = FACTS.lock();
    let _ = writeln!(o, "[firmware]");
    let kind = match f.firmware {
        Some(FirmwareType::Efi64) => "UEFI (64-bit)",
        Some(FirmwareType::Efi32) => "UEFI (32-bit)",
        Some(FirmwareType::X86Bios) => "BIOS (or UEFI's compatibility module)",
        Some(_) => "other",
        None => "not said",
    };
    let _ = writeln!(o, "  booted by: {kind}");
    if let Some((name, version)) = f.bootloader {
        let _ = writeln!(o, "  bootloader: {name} {version}");
    }
    let _ = match f.boot_volume {
        Some(BootVolume::Gpt { index, .. }) => writeln!(o, "  boot volume: GPT partition {index}"),
        Some(BootVolume::Mbr { disk_id, index }) => {
            writeln!(o, "  boot volume: MBR disk {disk_id:08x}, partition {index}")
        }
        Some(BootVolume::Optical) => writeln!(o, "  boot volume: optical"),
        Some(BootVolume::Network) => writeln!(o, "  boot volume: network"),
        None => writeln!(o, "  boot volume: not said"),
    };
    // gala's releases on the boot volume (fs::release): the one the
    // loader boots, one written beside it, the one that runs.
    if installed != 0 {
        let _ = match on_disk {
            0 => writeln!(
                o,
                "  release: {running} runs; installed {installed}, nothing staged; boots next: \
                 {installed}"
            ),
            n => match crate::nt::syscalls::update_waiting() {
                Some(why) => writeln!(
                    o,
                    "  release: {running} runs; installed {installed}, release {n} staged on \
                     the boot volume, waiting for a live handover: {why}; boots next: \
                     {installed}"
                ),
                None => writeln!(
                    o,
                    "  release: {running} runs; installed {installed}, release {n} staged on \
                     the boot volume; boots next: {installed} until `gala system update apply` \
                     hands over to it"
                ),
            },
        };
    }
    match f.smbios {
        Some((a, b, c)) => {
            let _ = writeln!(o, "  SMBIOS {a}.{b}.{c}");
        }
        None => {
            let _ = writeln!(o, "  SMBIOS: none");
        }
    }
    drop(f);
    if let Some(table) = crate::platform::smbios_table() {
        smbios(o, table);
    }
    let _ = writeln!(o);
}

/// SMBIOS's strings that say what the machine is (types 0-4 and 17),
/// serial numbers, UUID and asset tags left out.
fn smbios(o: &mut Text, table: &[u8]) {
    let mut dimms = 0;
    super::smbios_structures(table, |ty, f, s| {
        let at = |i: usize| f.get(i).copied().unwrap_or(0);
        let _ = match ty {
            0 => writeln!(
                o,
                "  BIOS: vendor \"{}\", version \"{}\", date \"{}\"",
                Ascii(s(at(4))),
                Ascii(s(at(5))),
                Ascii(s(at(8)))
            ),
            1 => writeln!(
                o,
                "  system: manufacturer \"{}\", product \"{}\", version \"{}\", family \"{}\"",
                Ascii(s(at(4))),
                Ascii(s(at(5))),
                Ascii(s(at(6))),
                Ascii(s(at(0x1a)))
            ),
            2 => writeln!(
                o,
                "  board: manufacturer \"{}\", product \"{}\", version \"{}\"",
                Ascii(s(at(4))),
                Ascii(s(at(5))),
                Ascii(s(at(6)))
            ),
            3 => writeln!(
                o,
                "  chassis: type {}, manufacturer \"{}\"",
                at(5) & 0x7f,
                Ascii(s(at(4)))
            ),
            4 => writeln!(
                o,
                "  processor: socket \"{}\", \"{}\" by \"{}\", {} cores, {} threads",
                Ascii(s(at(4))),
                Ascii(s(at(0x10))),
                Ascii(s(at(7))),
                at(0x23),
                at(0x25)
            ),
            17 => {
                let size = u16::from_le_bytes([at(0x0c), at(0x0d)]);
                if size != 0 && size != 0xffff {
                    dimms += 1;
                    let mib = if size & 0x8000 != 0 {
                        u32::from(size & 0x7fff) / 1024
                    } else {
                        u32::from(size)
                    };
                    writeln!(
                        o,
                        "  memory device \"{}\": {mib} MiB, {} MT/s, by \"{}\", part \"{}\"",
                        Ascii(s(at(0x10))),
                        u16::from_le_bytes([at(0x15), at(0x16)]),
                        Ascii(s(at(0x17))),
                        Ascii(s(at(0x1a)))
                    )
                } else {
                    Ok(())
                }
            }
            _ => Ok(()),
        };
    });
    if dimms == 0 {
        let _ = writeln!(o, "  memory devices: none listed");
    }
}

fn cpu(o: &mut Text) {
    let _ = writeln!(o, "[cpu]");
    #[cfg(target_arch = "x86_64")]
    {
        use crate::arch::cpu::cpuid;
        let v = crate::arch::cpu::vendor();
        let l1 = cpuid(1, 0);
        let max = cpuid(0, 0).eax;
        let ext = cpuid(0x8000_0000, 0).eax;
        let mut brand = [0u8; 48];
        if ext >= 0x8000_0004 {
            for (k, leaf) in (0x8000_0002..=0x8000_0004u32).enumerate() {
                let r = cpuid(leaf, 0);
                for (j, w) in [r.eax, r.ebx, r.ecx, r.edx].iter().enumerate() {
                    brand[k * 16 + j * 4..k * 16 + j * 4 + 4].copy_from_slice(&w.to_le_bytes());
                }
            }
        }
        let base_family = l1.eax >> 8 & 0xf;
        let family =
            if base_family == 0xf { base_family + (l1.eax >> 20 & 0xff) } else { base_family };
        let model = if base_family == 0x6 || base_family == 0xf {
            (l1.eax >> 4 & 0xf) | (l1.eax >> 16 & 0xf) << 4
        } else {
            l1.eax >> 4 & 0xf
        };
        let _ = writeln!(o, "  vendor: {}", Ascii(&v));
        let _ = writeln!(o, "  brand: {}", Ascii(&brand));
        let _ = writeln!(
            o,
            "  family {family:#x}, model {model:#x}, stepping {} (cpuid 1 eax {:#010x}); highest leaf {max:#x}, extended {ext:#x}",
            l1.eax & 0xf,
            l1.eax
        );
        let l7 = if max >= 7 { cpuid(7, 0) } else { cpuid(0, 0) };
        let l7 = if max >= 7 { [l7.ebx, l7.ecx, l7.edx] } else { [0; 3] };
        let e1 = if ext >= 0x8000_0001 { cpuid(0x8000_0001, 0) } else { cpuid(0, 0) };
        let e1 = if ext >= 0x8000_0001 { [e1.ecx, e1.edx] } else { [0; 2] };
        let e7 = if ext >= 0x8000_0007 { cpuid(0x8000_0007, 0).edx } else { 0 };
        let xsave = if max >= 0xd { cpuid(0xd, 0) } else { cpuid(0, 0) };
        // (name, register, bit): the features gala uses or looks at.
        let features: [(&str, u32, u32); 26] = [
            ("sse2", l1.edx, 26),
            ("sse3", l1.ecx, 0),
            ("ssse3", l1.ecx, 9),
            ("sse4.1", l1.ecx, 19),
            ("sse4.2", l1.ecx, 20),
            ("popcnt", l1.ecx, 23),
            ("aes", l1.ecx, 25),
            ("xsave", l1.ecx, 26),
            ("avx", l1.ecx, 28),
            ("rdrand", l1.ecx, 30),
            ("x2apic", l1.ecx, 21),
            ("tsc-deadline", l1.ecx, 24),
            ("pcid", l1.ecx, 17),
            ("hypervisor", l1.ecx, 31),
            ("apic", l1.edx, 9),
            ("fsgsbase", l7[0], 0),
            ("avx2", l7[0], 5),
            ("smep", l7[0], 7),
            ("invpcid", l7[0], 10),
            ("smap", l7[0], 20),
            ("rdseed", l7[0], 18),
            ("la57", l7[1], 16),
            ("nx", e1[1], 20),
            ("1g-pages", e1[1], 26),
            ("rdtscp", e1[1], 27),
            ("invariant-tsc", e7, 8),
        ];
        let _ = write!(o, "  features:");
        for (name, reg, bit) in features {
            let _ = write!(o, " {name}={}", if reg >> bit & 1 != 0 { "yes" } else { "no" });
        }
        let _ = writeln!(o);
        if max >= 0xd {
            let _ = writeln!(
                o,
                "  xsave: state components {:#x}, {} bytes for those enabled",
                u64::from(xsave.eax) | u64::from(xsave.edx) << 32,
                xsave.ebx
            );
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        let _ = writeln!(o, "  (an ARM64 processor: its identification registers are in the log)");
    }
    let firmware_cpus = FACTS.lock().firmware_cpus;
    let _ = writeln!(
        o,
        "  processors running: {}{}",
        crate::arch::smp::online_count(),
        match firmware_cpus {
            Some(n) => FmtCount(" (the firmware's MADT lists ", n, ")"),
            None => FmtCount("", 0, ""),
        }
    );
    let _ = writeln!(o);
}

/// " (... n ...)" or nothing.
struct FmtCount(&'static str, usize, &'static str);

impl core::fmt::Display for FmtCount {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        if self.0.is_empty() { Ok(()) } else { write!(f, "{}{}{}", self.0, self.1, self.2) }
    }
}

fn memory(o: &mut Text) {
    let f = FACTS.lock();
    let _ = writeln!(o, "[memory] the firmware's memory map");
    let _ = writeln!(o, "  {} entries, {} MiB usable", f.regions, f.usable >> 20);
    for (name, bytes) in f.kinds {
        if bytes != 0 {
            let _ = writeln!(o, "  {name}: {} KiB", bytes / 1024);
        }
    }
    if f.unknown != 0 {
        let _ = writeln!(o, "  of unknown types: {} KiB", f.unknown / 1024);
    }
    let _ = writeln!(o);
}

fn acpi(o: &mut Text) {
    let f = FACTS.lock();
    let _ = writeln!(o, "[acpi] the tables the root table lists");
    if let Some(e) = f.acpi_error {
        let _ = writeln!(o, "  not read: {e:?}");
    } else {
        let _ = writeln!(
            o,
            "  root: {} ({} tables; the DSDT is reached through the FACP)",
            Ascii(&f.acpi_root),
            f.acpi_n
        );
    }
    for (sig, rev, oem, table, len) in &f.acpi[..f.acpi_n] {
        let _ = writeln!(
            o,
            "  {} revision {rev}, {len} bytes, OEM \"{}\" table \"{}\"",
            Ascii(sig),
            Ascii(oem),
            Ascii(table)
        );
    }
    if f.acpi_more > 0 {
        let _ = writeln!(o, "  and {} more not kept", f.acpi_more);
    }
    let _ = writeln!(o);
}

fn class_name(class: u8, subclass: u8) -> &'static str {
    match (class, subclass) {
        (0x01, 0x01) => "IDE controller",
        (0x01, 0x06) => "SATA controller",
        (0x01, 0x08) => "NVM controller",
        (0x01, _) => "storage controller",
        (0x02, 0x00) => "Ethernet controller",
        (0x02, 0x80) => "network controller (often Wi-Fi)",
        (0x02, _) => "network controller",
        (0x03, _) => "display controller",
        (0x04, 0x03) => "audio device (HD Audio)",
        (0x04, _) => "multimedia controller",
        (0x05, _) => "memory controller",
        (0x06, 0x00) => "host bridge",
        (0x06, 0x01) => "ISA bridge",
        (0x06, 0x04) => "PCI bridge",
        (0x06, _) => "bridge",
        (0x07, _) => "communication controller",
        (0x08, _) => "system peripheral",
        (0x09, _) => "input controller",
        (0x0c, 0x03) => "USB controller",
        (0x0c, 0x05) => "SMBus",
        (0x0c, 0x80) => "serial bus controller",
        (0x0c, _) => "serial bus controller",
        (0x0d, _) => "wireless controller",
        (0x10, _) => "encryption controller",
        (0x11, _) => "signal processing controller",
        (0x12, _) => "processing accelerator",
        (0x13, _) => "non-essential instrumentation",
        _ => "other",
    }
}

fn usb_kind(prog_if: u32) -> &'static str {
    match prog_if {
        0x00 => "UHCI (USB 1.1)",
        0x10 => "OHCI (USB 1.1)",
        0x20 => "EHCI (USB 2.0)",
        0x30 => "xHCI (USB 3)",
        0x40 => "USB4",
        0xfe => "USB device",
        _ => "?",
    }
}

fn pci(o: &mut Text) {
    let _ = writeln!(
        o,
        "[pci] every function: bus:device.function vendor:device class.subclass.prog-if"
    );
    let mut n = 0;
    let mut xhci = 0;
    crate::arch::pci::for_each(|f| {
        n += 1;
        let class_word = f.config_u32(0x08);
        let prog_if = class_word >> 8 & 0xff;
        let rev = class_word & 0xff;
        let header = f.config_u32(0x0c) >> 16 & 0x7f;
        let _ = write!(
            o,
            "  {} {:04x}:{:04x} {:02x}.{:02x}.{prog_if:02x} rev {rev:02x} {}",
            f.address,
            f.vendor,
            f.device,
            f.class,
            f.subclass,
            class_name(f.class, f.subclass)
        );
        if f.class == 0x0c && f.subclass == 0x03 {
            let _ = write!(o, " {}", usb_kind(prog_if));
            if prog_if == 0x30 {
                xhci += 1;
            }
        }
        if header == 0 {
            let s = f.config_u32(0x2c);
            let _ = write!(o, ", subsystem {:04x}:{:04x}", s & 0xffff, s >> 16);
        } else {
            let _ = write!(o, ", header type {header}");
        }
        let driver = crate::arch::pci::claimed(f.address);
        let _ = match driver {
            Some(d) => writeln!(o, ", driver: {d}"),
            None if f.class == 0x03 => {
                writeln!(o, ", driver: none (the firmware's framebuffer is used)")
            }
            None if f.class == 0x06 => writeln!(o, ", driver: none needed"),
            None => writeln!(o, ", driver: none"),
        };
        // BARs of a type 0 header (6) or a bridge's (2), as the firmware
        // set them (not sized: sizing writes to a device gala may not own).
        let bars = match header {
            0 => 6,
            1 => 2,
            _ => 0,
        };
        let mut i = 0;
        let mut line = false;
        while i < bars {
            let lo = f.config_u32(0x10 + 4 * i as u8);
            if lo == 0 {
                i += 1;
                continue;
            }
            if !line {
                let _ = write!(o, "    BARs:");
                line = true;
            }
            if lo & 1 != 0 {
                let _ = write!(o, " {i}:io {:#x}", lo & !3);
                i += 1;
            } else if lo >> 1 & 3 == 2 && i + 1 < bars {
                let hi = f.config_u32(0x10 + 4 * (i as u8 + 1));
                let at = u64::from(lo & !0xf) | u64::from(hi) << 32;
                let pf = if lo & 8 != 0 { ",prefetchable" } else { "" };
                let _ = write!(o, " {i}:mem64{pf} {at:#x}");
                i += 2;
            } else {
                let pf = if lo & 8 != 0 { ",prefetchable" } else { "" };
                let _ = write!(o, " {i}:mem32{pf} {:#x}", lo & !0xf);
                i += 1;
            }
        }
        if line {
            let _ = writeln!(o);
        }
    });
    let _ = writeln!(
        o,
        "  {n} functions; {xhci} xHCI controller(s) (gala drives up to {}, and the hubs on them)",
        crate::usb::MAX_CONTROLLERS
    );
    let _ = writeln!(o);
}

fn usb(o: &mut Text) {
    let _ = writeln!(
        o,
        "[usb] the devices seen on every xHCI controller's ports and behind their hubs (port 2.3: hub port 3 of the hub on root port 2; 1-2.3: the same on the second controller)"
    );
    let mut n = 0;
    let lost = crate::usb::seen(|s| {
        n += 1;
        let _ = write!(o, "  port {} {}", s.port, s.speed_name());
        if s.vendor != 0 || s.product != 0 {
            let _ = write!(o, " {:04x}:{:04x} class {:02x}", s.vendor, s.product, s.class);
        }
        for k in 0..usize::from(s.n_interfaces) {
            let (c, sc, p) = s.interfaces[k];
            let _ =
                write!(o, "{}{c:02x}.{sc:02x}.{p:02x}", if k == 0 { " interfaces " } else { "," });
        }
        let _ = match (s.kind, s.error) {
            (Some(kind), _) => writeln!(o, ": {kind}"),
            (None, Some(e)) if s.class == 9 => {
                writeln!(o, ": a hub, not driven ({e}); what is behind it is not seen")
            }
            (None, Some(e)) => writeln!(o, ": not used ({e})"),
            (None, None) => writeln!(o, ": not used"),
        };
    });
    match lost {
        None => {
            let _ = writeln!(o, "  no xHCI controller in use");
        }
        Some(_) if n == 0 => {
            let _ = writeln!(o, "  none");
        }
        Some(0) => {}
        Some(lost) => {
            let _ = writeln!(o, "  and {lost} more not kept");
        }
    }
    let _ = writeln!(o);
}

fn disks(o: &mut Text) {
    let _ = writeln!(o, "[storage] the disks gala drives (AHCI, NVMe, virtio) and the stick");
    let count = crate::disk::count();
    for n in 0..count {
        let bus = match crate::disk::identity(n) {
            Some((bus, model)) => {
                let bus = match bus {
                    crate::disk::BUS_SATA => "SATA (AHCI)",
                    crate::disk::BUS_NVME => "NVMe",
                    _ => "virtio",
                };
                let _ = write!(o, "  disk {n}: {bus}, \"{model}\"");
                true
            }
            None => false,
        };
        if !bus {
            let _ = write!(o, "  disk {n}:");
        }
        let _ = writeln!(o, ", {} MiB", crate::disk::sectors(n) / 2048);
    }
    if count == 0 {
        let _ = writeln!(
            o,
            "  no disk on AHCI, NVMe or virtio (the log's \"disk:\" lines say what was looked at)"
        );
    }
    let _ = writeln!(
        o,
        "  (gala writes only to the report stick; the disks above are only read from to identify them)"
    );
    let _ = writeln!(o);
}

fn screen(o: &mut Text) {
    let _ = writeln!(o, "[display]");
    match &*crate::display::BOOT_SCREEN.lock() {
        Some(s) => {
            let _ = s.report(o);
        }
        None => {
            let _ = writeln!(o, "  no framebuffer from the firmware");
        }
    }
    let _ = writeln!(o);
}

fn input(o: &mut Text) {
    let _ = writeln!(o, "[input]");
    let mut n = 0;
    crate::usb::seen(|s| {
        if let Some(kind) = s.kind
            && matches!(kind, "keyboard" | "mouse" | "tablet" | "touch screen")
        {
            n += 1;
            let _ =
                writeln!(o, "  USB {kind} on port {} ({:04x}:{:04x})", s.port, s.vendor, s.product);
        }
    });
    if n == 0 {
        let _ = writeln!(o, "  no USB keyboard or mouse");
    }
    let _ = writeln!(
        o,
        "  PS/2 (a laptop's own keyboard and touchpad usually): probed when the desktop starts; the log's \"input:\" lines say what answered"
    );
    let mut log: Vec<u8> = Vec::new();
    if copy_log(&mut log).is_ok() {
        put_log(o, &log, |l| find(l, b"input: ").is_some());
    }
    let _ = writeln!(o);
}
