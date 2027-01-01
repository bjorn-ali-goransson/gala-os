//! Kernel handover (ROADMAP R9, ARCHITECTURE "Kernel handover"): the
//! running kernel writes a record of what the next kernel needs (instead
//! of the bootloader's answers), stops the machine at a safe point and
//! enters a fresh kernel image, which starts from that record.
//!
//! Milestone (a): the same build, no programs running. Carried: the memory
//! map (with what is in use), the HHDM and the new image's place, the
//! framebuffer, the command line, the boot modules, the clock, the parked
//! CPUs, the mounted volume's log position, the kernel file, and kept pages
//! (a marker page that survives every handover). The machine side (image
//! loading, page tables, trampoline, parking CPUs, the jump) is
//! `arch::handover`.
//!
//! Milestone (b): programs that are idle (every thread blocked in a wait)
//! come across and go on: `carry` collects and rebuilds them, `programs`
//! has their record formats. A program can ask for a handover
//! (GalaRequestHandover, with `handover=`).
//!
//! Milestone (c): busy programs and programs on gala's DLLs: threads are
//! brought to safe points (held on their way back to user mode, with
//! their full user context, or blocked in a call that can be made
//! again), DLL views are laid out again and checked by digest, pipes,
//! keyed events, tokens, APC queues and security descriptors are carried.
//!
//! Milestone (d): a newer kernel build with a changed state format.
//! `version` has what this build writes and reads of each section, in a
//! note in its image; before stopping anything the running kernel reads
//! the next kernel's note and refuses a handover whose record it could
//! not take (`version::agree`, then the record as written:
//! `version::check_record`), and readers convert older sections (new
//! fields take their defaults).
//!
//! Milestone (e): open network connections. The network is stopped with
//! the threads; listeners, connections (in gala's own terms, rebuilt
//! through the vendored smoltcp's `restore`) and AFD endpoints with their
//! pending requests are carried (`sockets` has the formats).

pub mod assist;
pub mod carry;
pub mod clipboard;
pub mod consoles;
pub mod desktop;
pub mod elf;
pub mod linux;
pub mod programs;
pub mod record;
pub mod registry;
pub mod scanout;
#[cfg(all(metal, target_arch = "x86_64"))]
pub mod sleep;
pub mod sockets;
pub mod version;
pub mod wifi;

use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use crate::arch::handover as machine;
use crate::boot::BootInfo;
use crate::cmdline::Cmdline;
use crate::mm::PAGE_SIZE;
use crate::mm::heap::{AllocError, TryVec};
use crate::mm::memmap::{self, MemoryRegion, RegionKind};
use record::{Range, purpose, tag};

/// The kernel's link address and the most virtual space its image may take.
const KERNEL_VIRT: u64 = 0xffff_ffff_8000_0000;
const KERNEL_MAX_SPAN: u64 = 1 << 30;

/// Handovers done before this kernel started (0 on a cold boot).
static GENERATION: AtomicU64 = AtomicU64::new(0);

pub fn generation() -> u64 {
    GENERATION.load(Ordering::Relaxed)
}

#[derive(Debug)]
pub enum HandoverError {
    NoKernelFile,
    Elf(elf::ElfError),
    OutOfMemory,
    /// CPU indices with a hole (a CPU that did not come up).
    CpuHoles,
    Machine(machine::HandoverError),
    RecordTooLarge,
    /// The programs cannot be carried (the reason); they run on.
    Refused(carry::Refusal),
    /// The next kernel cannot take this kernel's record (versions); the
    /// programs run on.
    Incompatible(version::Mismatch),
}

impl From<AllocError> for HandoverError {
    fn from(_: AllocError) -> Self {
        HandoverError::OutOfMemory
    }
}

impl From<machine::HandoverError> for HandoverError {
    fn from(e: machine::HandoverError) -> Self {
        HandoverError::Machine(e)
    }
}

/// The marker page: "GALAMARK", a value set at the first boot, the
/// handovers it has been through, and a CRC-32 of those 24 bytes.
const MARKER_MAGIC: [u8; 8] = *b"GALAMARK";

fn marker_bytes(value: u64, handovers: u64) -> [u8; 28] {
    let mut m = [0u8; 28];
    m[0..8].copy_from_slice(&MARKER_MAGIC);
    m[8..16].copy_from_slice(&value.to_le_bytes());
    m[16..24].copy_from_slice(&handovers.to_le_bytes());
    let crc = crate::fs::log::crc32(0, &m[..24]);
    m[24..28].copy_from_slice(&crc.to_le_bytes());
    m
}

/// (value, handovers) of a marker page's first bytes, if intact.
fn parse_marker(m: &[u8; 28]) -> Option<(u64, u64)> {
    let crc = u32::from_le_bytes(m[24..28].try_into().ok()?);
    (m[0..8] == MARKER_MAGIC && crc == crate::fs::log::crc32(0, &m[..24])).then(|| {
        (
            u64::from_le_bytes(m[8..16].try_into().unwrap_or([0; 8])),
            u64::from_le_bytes(m[16..24].try_into().unwrap_or([0; 8])),
        )
    })
}

/// The kept ranges the previous kernel listed.
fn received_kept(info: &BootInfo) -> impl Iterator<Item = Range> + '_ {
    let section = info.handover.as_ref().and_then(|r| r.record.section(tag::KEPT));
    section.into_iter().flat_map(|s| KeptList::from_iter(record::read_ranges(&s)))
}

/// A small fixed list (no allocation while reading the record).
struct KeptList {
    items: [Option<Range>; 16],
}

impl FromIterator<Range> for KeptList {
    fn from_iter<I: IntoIterator<Item = Range>>(iter: I) -> Self {
        let mut items = [None; 16];
        for (slot, r) in items.iter_mut().zip(iter) {
            *slot = Some(r);
        }
        KeptList { items }
    }
}

impl IntoIterator for KeptList {
    type Item = Range;
    type IntoIter = core::iter::Flatten<core::array::IntoIter<Option<Range>, 16>>;
    fn into_iter(self) -> Self::IntoIter {
        self.items.into_iter().flatten()
    }
}

/// Early in boot (console up): says where this kernel came from, which
/// build wrote the record and which sections were converted or skipped.
pub fn report(info: &BootInfo) {
    let Some(r) = &info.handover else { return };
    GENERATION.store(r.generation, Ordering::Relaxed);
    crate::info!(
        "handover: generation {} (from generation {}), record version {}, {} bytes at {:#x}",
        r.generation,
        r.generation.saturating_sub(1),
        r.version,
        r.record_len,
        r.record_phys
    );
    match r.record.section(tag::WRITER).map(|mut s| s.str()) {
        Some(writer) => crate::info!(
            "handover: this kernel is {}; the record was written by {writer}",
            version::BUILD
        ),
        None if version::known(tag::WRITER) => crate::info!(
            "handover: this kernel is {}; the record was written by an older kernel (no \
             WRITER section)",
            version::BUILD
        ),
        None => crate::info!(
            "handover: this kernel is {}; this build does not read the writer's name",
            version::BUILD
        ),
    }
    for section in r.record.sections().flatten() {
        match version::kind_of(section.tag) {
            None => {
                crate::warn!("handover: skipped section {} (unknown to this kernel)", section.tag)
            }
            Some(_) if !section.readable() => crate::warn!(
                "handover: skipped section {} version {} (it needs a reader of version {})",
                version::name(section.tag),
                section.version,
                section.must_read
            ),
            Some(k) if section.version < k.writes => crate::info!(
                "handover: section {} version {} read as version {} (new fields take their \
                 defaults)",
                k.name,
                section.version,
                k.writes
            ),
            Some(_) => {}
        }
    }
}

/// Before the clock starts: the cycle counter's and timer's rates the first kernel
/// calibrated (calibrating again gives other values, under an emulator
/// very different ones, and the tick count would then drift from the TSC:
/// the deadlines of carried waits are ticks).
pub fn carried_rates(info: &BootInfo, counter_hz: &mut u64, timer_hz: &mut u64) {
    let Some(r) = &info.handover else { return };
    let Some(mut s) = r.record.section(tag::CLOCK) else { return };
    let clock = record::Clock::read(&mut s);
    if clock.counter_hz() != 0 {
        *counter_hz = clock.counter_hz();
    }
    if clock.timer_hz() != 0 {
        *timer_hz = clock.timer_hz();
    }
}

/// After the clock started: checks it went on from the previous kernel's.
pub fn resume_clock(info: &BootInfo) {
    let Some(r) = &info.handover else { return };
    let Some(mut s) = r.record.section(tag::CLOCK) else {
        crate::warn!("handover: no clock in the record; time starts again at 0");
        return;
    };
    let clock = record::Clock::read(&mut s);
    // After a sleep, the clock goes on by the sleep's length.
    #[cfg(all(metal, target_arch = "x86_64"))]
    let clock = sleep::clock(clock);
    crate::time::resume(&clock);
    let now = crate::time::raw_monotonic_ns();
    if now < clock.monotonic_ns() {
        panic!("handover: the clock went back from {} ns to {now} ns", clock.monotonic_ns());
    }
    crate::info!(
        "handover: clock monotonic: {} ms at the record, {} ms now (+{} us)",
        clock.monotonic_ns() / 1_000_000,
        now / 1_000_000,
        (now - clock.monotonic_ns()) / 1000
    );
}

/// After the CPUs started: says how many came back, of the machine's (the
/// MADT's count where it was read: aarch64's CPUs power off at a handover
/// and are not in the record's parked list; else the parked list's).
pub fn report_cpus(info: &BootInfo, online: u32) {
    if let Some(r) = &info.handover {
        let of = match &info.firmware_cpus {
            Some(Ok(fw)) => fw.len().max(info.processors.len()),
            _ => info.processors.len(),
        };
        crate::info!("handover: generation {}: {online} of {of} CPUs online again", r.generation);
    }
}

/// After the volume is mounted (`persist`): checks it is where the
/// previous kernel left it.
pub fn check_volume(info: &BootInfo) {
    let Some(r) = &info.handover else { return };
    let Some(mut s) = r.record.section(tag::VOLUME) else { return };
    let before = record::Volume::read(&mut s);
    match crate::nt::persist::position() {
        Some(now) if now == before => crate::info!(
            "handover: volume continues: log generation {}, area {}, {} bytes (as handed over)",
            now.generation,
            now.area,
            now.tail
        ),
        Some(now) => crate::error!("handover: volume moved: {before:?} handed over, {now:?} found"),
        None => {
            crate::error!("handover: a volume was handed over ({before:?}) but none is mounted")
        }
    }
}

/// Checks the marker page the previous kernels kept (its handover count
/// must be this kernel's generation).
pub fn check_marker(info: &BootInfo) {
    let Some(r) = &info.handover else { return };
    let Some(page) = received_kept(info).find(|k| k.what == u64::from(purpose::MARKER)) else {
        return;
    };
    let mut m = [0u8; 28];
    machine::OwnedPages::kept(page.base, page.len).read(0, &mut m);
    match parse_marker(&m) {
        Some((value, handovers)) if handovers == r.generation => crate::info!(
            "handover: marker {value:#x} survived {handovers} handover(s) at {:#x}",
            page.base
        ),
        other => panic!("handover: the marker page at {:#x} is not intact: {other:?}", page.base),
    }
}

/// `handover=<n>`: whether this kernel should hand over (its generation is
/// below n).
pub fn wanted(cmdline: &Cmdline) -> bool {
    cmdline.value("handover").and_then(|v| v.parse::<u64>().ok()).is_some_and(|n| generation() < n)
}

/// The kernel image a handover goes to: a staged release's kernel (the
/// updater's, `trust::stage`), else the boot module `handover_image=`,
/// else this kernel's own file.
pub fn next_image(info: &BootInfo, cmdline: &Cmdline) -> Option<&'static [u8]> {
    if let Some(kernel) = crate::trust::staged_kernel() {
        return Some(kernel);
    }
    match cmdline.value("handover_image") {
        Some(name) => info.modules.find(name).map(|m| m.data),
        None => info.kernel_file,
    }
}

/// Hands the machine over to a fresh copy of the kernel (the kernel file,
/// or the boot module `handover_image=`), with the programs that run
/// (milestone (b): once each of their threads is blocked in a wait).
/// Returns only on failure, before the point of no return; the programs
/// then go on in this kernel.
pub fn go(info: &BootInfo, cmdline: &Cmdline) -> HandoverError {
    go_for(info, cmdline, Purpose::Handover)
}

/// What a handover is for.
#[derive(Clone, Copy, Debug)]
pub enum Purpose {
    /// A handover asked for (the updater's, a test's).
    Handover,
    /// A sleep (S3, `handover::sleep`): to this kernel's own file, with
    /// the waking entry's four pages below 1 MiB (`arch::sleep`).
    #[cfg_attr(not(all(metal, target_arch = "x86_64")), allow(dead_code))]
    Sleep { wake: [u64; 4] },
}

/// `go` for `purpose`.
pub fn go_for(info: &BootInfo, cmdline: &Cmdline, purpose: Purpose) -> HandoverError {
    // The next kernel: its file, checked as a kernel image, and what it
    // reads, before anything is stopped. A sleep wakes into this kernel's
    // own file (never a staged release's).
    let hhdm = info.hhdm_offset;
    let sleeping = matches!(purpose, Purpose::Sleep { .. });
    let file = if sleeping { info.kernel_file } else { next_image(info, cmdline) };
    let Some(file) = file else { return HandoverError::NoKernelFile };
    if let Err(m) = version::trusted(file) {
        return HandoverError::Incompatible(m);
    }
    let image = match elf::parse(file, KERNEL_VIRT, KERNEL_MAX_SPAN) {
        Ok(image) => image,
        Err(e) => return HandoverError::Elf(e),
    };
    let target = match version::of_image(&image) {
        Ok(t) => t,
        Err(m) => return HandoverError::Incompatible(m),
    };
    let running = match crate::nt::process::running() {
        Ok(p) => !p.is_empty(),
        Err(_) => return HandoverError::OutOfMemory,
    };
    crate::info!(
        "handover: {} hands over to {} (record framing {}-{}, image layout {}, extended state \
         {:#x}, {} section kinds{})",
        version::BUILD,
        target.build(),
        target.framing.0,
        target.framing.1,
        target.image_layout,
        target.xstate,
        target.kinds(),
        if running { "; with programs" } else { "" }
    );
    if let Err(m) = version::agree(&target, running) {
        return HandoverError::Incompatible(m);
    }
    let programs = match carry::collect(sleeping) {
        Ok(p) => p,
        Err(why) => return HandoverError::Refused(why),
    };
    if let Some(p) = &programs {
        crate::info!(
            "handover: carrying {} process(es), {} thread(s) ({} stopped in user mode), {} \
             object(s), {} user frame(s)",
            p.process_count(),
            p.thread_count(),
            p.user_mode_count(),
            p.object_count(),
            p.frame_count()
        );
        let (sockets, conns, listeners, udp) = p.socket_counts();
        if sockets != 0 {
            crate::info!(
                "handover: carrying {sockets} socket(s): {conns} TCP connection(s), {listeners} \
                 listener(s), {udp} UDP socket(s); the network is stopped"
            );
        }
    }
    let next = Next { file, image: &image, target: &target, hhdm, purpose };
    let e = match prepare_and_go(info, cmdline, &next, programs.as_ref()) {
        Err(e) => e,
        Ok(never) => match never {},
    };
    if programs.is_some() {
        carry::release();
    }
    crate::display::thaw_after_handover();
    e
}

/// The DHCP lease the previous kernel carried (its LEASE section), for
/// `net::init`: the card's client takes it over before it would ask.
pub fn carried_lease(info: &BootInfo) -> Option<crate::net::dhcp::Carried> {
    let r = info.handover.as_ref()?;
    r.record.section(tag::LEASE).map(|mut s| sockets::read_lease(&mut s))
}

/// The virtio-gpu the previous kernel left running (its SCANOUT section),
/// for `display::init`: taken over with its picture, or reset.
pub fn kept_scanout(info: &BootInfo) -> Option<scanout::Kept> {
    let r = info.handover.as_ref()?;
    let section = r.record.section(tag::SCANOUT)?;
    match scanout::read(section) {
        Ok(k) => k,
        Err(_) => {
            // The ranges stay claimed (lost memory, never a device's
            // memory given to others); the device is left as it is.
            crate::warn!("handover: no memory to read SCANOUT: the kept virtio-gpu stays as it is");
            None
        }
    }
}

/// After the files are there (`nt::init`, boot modules, `persist`): the
/// programs the previous kernel handed over resume.
/// Whether the previous kernel had the console's desktop on the screen
/// (DESKTOPS): the screen keeps its last frame through this boot until
/// the desktop is shown again, instead of the boot splash
/// (ARCHITECTURE "Desktops across a handover").
pub fn desktop_on_screen(info: &BootInfo) -> bool {
    let Some(r) = &info.handover else { return false };
    r.record.section(record::tag::DESKTOPS).is_some_and(desktop::on_screen)
}

pub fn resume_programs(info: &BootInfo) {
    if let Some(r) = &info.handover {
        carry::restore(&r.record);
    }
}

enum Never {}

/// The kernel to hand over to.
struct Next<'a> {
    file: &'a [u8],
    image: &'a elf::KernelImage<'a>,
    target: &'a version::Reads<'a>,
    hhdm: u64,
    purpose: Purpose,
}

fn prepare_and_go(
    info: &BootInfo,
    cmdline: &Cmdline,
    to: &Next<'_>,
    programs: Option<&carry::Programs>,
) -> Result<Never, HandoverError> {
    let (file, image, hhdm) = (to.file, to.image, to.hhdm);
    if let Some(p) = programs {
        version::agree_xstate(to.target, p.xstate()).map_err(HandoverError::Incompatible)?;
    }
    let next = generation() + 1;

    // The marker: made at the first handover, counted at each.
    let (mut marker, value) =
        match received_kept(info).find(|k| k.what == u64::from(purpose::MARKER)) {
            Some(page) => {
                let page = machine::OwnedPages::kept(page.base, page.len);
                let mut m = [0u8; 28];
                page.read(0, &mut m);
                let (value, _) = parse_marker(&m).unwrap_or((0, 0));
                (page, value)
            }
            None => {
                let page = machine::OwnedPages::allocate(1).ok_or(HandoverError::OutOfMemory)?;
                let value = crate::arch::cpu::cycles() ^ 0x6761_6c61_6d61_726b;
                crate::info!("handover: marker {value:#x} set at {:#x}", page.phys());
                (page, value)
            }
        };
    marker.write(0, &marker_bytes(value, next));

    // The disk: what is pending written (the registry's too), so the log
    // position is final.
    crate::nt::persist::flush(crate::nt::persist::Cause::Handover);
    let volume = crate::nt::persist::position();

    // All on the boot CPU from here.
    crate::sched::set_affinity(crate::sched::current(), 1);
    let cpus: Vec<(u32, u32)> = {
        let mut v = Vec::new();
        for c in crate::arch::smp::online_cpus() {
            v.try_push(c)?;
        }
        v
    };
    if cpus.iter().enumerate().any(|(i, c)| c.0 != i as u32)
        || crate::arch::percpu::cpu_index() != 0
    {
        return Err(HandoverError::CpuHoles);
    }
    let mut lapic_ids = Vec::new();
    for c in &cpus {
        lapic_ids.try_push(c.1)?;
    }

    // The memory map for the next kernel: what the previous handover kept
    // for this kernel only (scaffold, record, image) is free again.
    let mut map: Vec<MemoryRegion> = Vec::new();
    for r in info.memory_map.iter() {
        map.try_push(r)?;
    }
    for k in received_kept(info) {
        if matches!(
            k.what as u32,
            purpose::SCAFFOLD | purpose::RECORD | purpose::KERNEL_IMAGE | purpose::BITMAP
        ) {
            memmap::carve(&mut map, k.base, k.len, RegionKind::Usable)?;
        }
    }
    // The bootloader's memory this kernel took back is usable memory now
    // (its frames may hold the programs' pages, which USER_FRAMES lists).
    let mut taken_back: Vec<(u64, u64)> = Vec::new();
    let mut no_room = false;
    crate::mm::boot_memory_taken_back(|s, e| no_room |= taken_back.try_push((s, e)).is_err());
    if no_room {
        return Err(HandoverError::OutOfMemory);
    }
    for (s, e) in taken_back {
        memmap::carve(&mut map, s, e - s, RegionKind::Usable)?;
    }
    memmap::carve(&mut map, marker.phys(), marker.len(), RegionKind::ExecutableAndModules)?;
    // A staged release's manifest and kernel, and the manifest of the
    // release this kernel runs by an update: kept for good, as the
    // bootloader's modules are.
    for (base, len) in crate::trust::kept_ranges().into_iter().flatten() {
        let len = len.div_ceil(PAGE_SIZE) * PAGE_SIZE;
        memmap::carve(&mut map, base, len, RegionKind::ExecutableAndModules)?;
    }
    // Room for the next kernel's frame bitmap, from free frames (usable
    // memory holds the programs' pages, where `boot::take_frame_bitmap`
    // would otherwise put it).
    let bitmap_end = map
        .iter()
        .filter(|r| matches!(r.kind, RegionKind::Usable | RegionKind::BootloaderReclaimable))
        .map(|r| r.end())
        .max()
        .unwrap_or(0);
    let bitmap_bytes = crate::mm::frame::FrameAllocator::words_for(bitmap_end) as u64 * 8;
    let bitmap = machine::OwnedPages::allocate(bitmap_bytes.div_ceil(PAGE_SIZE))
        .ok_or(HandoverError::OutOfMemory)?;
    memmap::carve(&mut map, bitmap.phys(), bitmap.len(), RegionKind::BootloaderReclaimable)?;

    // The record as it will be (the placement of the new image and the
    // scaffold aside), checked against what the next kernel reads before
    // anything is allocated for it; its size sizes the record's frames.
    let file_phys = (file.as_ptr() as u64).wrapping_sub(hhdm);
    // A virtio-gpu showing the desktop is left running for the next
    // kernel to take over (no dark screen through the pause), its memory
    // kept: from here nothing draws (`display::thaw_after_handover` if
    // this handover is given up).
    // Never for a sleep: S3 powers the device down (`keep_for_handover`).
    let sleeping = matches!(to.purpose, Purpose::Sleep { .. });
    let scanout =
        crate::display::keep_for_handover(to.target.section(tag::SCANOUT).is_some(), sleeping);
    let mut state = State {
        info,
        cmdline,
        image,
        placed: Placed::default(),
        volume,
        marker: (marker.phys(), marker.len()),
        file: (file_phys, file.len() as u64),
        next,
        bsp_lapic_id: cpus.first().map_or(0, |c| c.1),
        bitmap: (bitmap.phys(), bitmap.len()),
        programs,
        lease: crate::net::tcp::carry_lease(),
        scanout,
        sleep: match to.purpose {
            Purpose::Sleep { wake } => Some(wake[0]),
            Purpose::Handover => None,
        },
    };
    if let Some(c) = &state.lease {
        let now_ns = crate::time::monotonic_ns();
        crate::info!(
            "handover: carrying the DHCP lease {}/{} ({} of {} s left)",
            crate::net::dhcp::Dotted(c.lease.address),
            c.lease.prefix,
            c.seconds_left(now_ns),
            c.lease.seconds
        );
    }
    let draft = state.encode(&map, (0, 0))?;
    if let Err(m) = version::check_record(&draft, to.target) {
        bitmap.free();
        return Err(HandoverError::Incompatible(m));
    }
    // Up to 4 more map entries come from the carving below.
    let estimate = draft.len() as u64 + 4 * 24;
    drop(draft);

    let wake_page = match to.purpose {
        Purpose::Sleep { wake } => Some(wake[0]),
        Purpose::Handover => None,
    };
    let prepared = machine::prepare(image, map.iter().copied(), &lapic_ids, wake_page)?;
    memmap::carve(&mut map, prepared.area.0, prepared.area.1, RegionKind::BootloaderReclaimable)?;
    memmap::carve(&mut map, prepared.image.0, prepared.image.1, RegionKind::ExecutableAndModules)?;
    // After a sleep no CPU is parked: the wake leaves the others waiting
    // for a startup IPI, and the next kernel starts them from the MADT.
    let parked = if wake_page.is_some() { (prepared.parked.0, 0) } else { prepared.parked };
    state.placed = Placed { area: prepared.area, image: prepared.image, parked };

    // The record, written for good into its own frames (which the map
    // then shows in use).
    let pages = (estimate + 2 * PAGE_SIZE).div_ceil(PAGE_SIZE);
    let mut record_pages =
        machine::OwnedPages::allocate(pages).ok_or(HandoverError::OutOfMemory)?;
    let record_at = (record_pages.phys(), record_pages.len());
    memmap::carve(&mut map, record_at.0, record_at.1, RegionKind::BootloaderReclaimable)?;
    let bytes = state.encode(&map, record_at)?;
    if !record_pages.write(0, &bytes) {
        return Err(HandoverError::RecordTooLarge);
    }

    crate::info!(
        "handover: generation {} -> {next}: record {} bytes at {:#x}, kernel image {} KiB at \
         {:#x} (entry {:#x}), scaffold at {:#x}; parking {} CPU(s)",
        generation(),
        bytes.len(),
        record_at.0,
        prepared.image.1 / 1024,
        prepared.image.0,
        image.entry,
        prepared.area.0,
        cpus.len() - 1
    );
    if let Some(ms) = carry::stopped_ms() {
        crate::info!("handover: the programs stopped {ms} ms before this line");
    }
    let others = &cpus[1..];
    drop(map);
    drop(bytes);
    let e = match to.purpose {
        Purpose::Handover => machine::quiesce_and_jump(&prepared, record_at.0, others),
        #[cfg(all(metal, target_arch = "x86_64"))]
        Purpose::Sleep { wake } => {
            sleep::prepared();
            machine::quiesce_and_sleep(
                &prepared,
                record_at.0,
                others,
                crate::arch::sleep::WakePages(wake),
                crate::acpi::sleep::enter,
            )
        }
        #[cfg(not(all(metal, target_arch = "x86_64")))]
        Purpose::Sleep { .. } => machine::quiesce_and_jump(&prepared, record_at.0, others),
    };
    // Abandoned with no CPU parked: nothing uses what was prepared.
    prepared.free();
    record_pages.free();
    bitmap.free();
    Err(e.into())
}

/// Where `arch::handover::prepare` put the new image and the scaffold
/// (zero in the draft record).
#[derive(Clone, Copy, Default)]
struct Placed {
    area: (u64, u64),
    image: (u64, u64),
    parked: (u64, u32),
}

/// What goes into the record.
struct State<'a> {
    info: &'a BootInfo,
    cmdline: &'a Cmdline<'a>,
    image: &'a elf::KernelImage<'a>,
    placed: Placed,
    volume: Option<record::Volume>,
    marker: (u64, u64),
    file: (u64, u64),
    next: u64,
    bsp_lapic_id: u32,
    bitmap: (u64, u64),
    programs: Option<&'a carry::Programs>,
    /// The card's DHCP lease, taken once (the draft and the record hold
    /// the same).
    lease: Option<crate::net::dhcp::Carried>,
    /// The virtio-gpu left running and its memory.
    scanout: Option<scanout::Kept>,
    /// A sleep's: the waking stub's page (the SLEEP section).
    sleep: Option<u64>,
}

impl State<'_> {
    fn encode(&self, map: &[MemoryRegion], record_at: (u64, u64)) -> Result<Vec<u8>, AllocError> {
        let info = self.info;
        let mut w = record::Writer::new(self.next)?;
        record::write_ranges(
            &mut w,
            tag::MEMORY_MAP,
            map.iter().map(|r| Range { base: r.base, len: r.len, what: r.kind.to_limine() }),
        )?;
        record::Platform {
            hhdm_offset: info.hhdm_offset,
            kernel_phys: self.placed.image.0,
            kernel_virt: self.image.base,
            kernel_len: self.placed.image.1,
            firmware: info.firmware.map_or(0, |f| f.to_limine() + 1),
            boot_unix_time: info.boot_unix_time.map_or(0, |t| t.max(0) as u64 + 1),
        }
        .write(&mut w)?;
        if let Some(fb) = info.framebuffer_facts {
            fb.write(&mut w)?;
        }
        w.section(tag::CMDLINE, 1, 0)?;
        w.bytes(self.cmdline.as_str().as_bytes())?;
        record::write_modules(
            &mut w,
            info.modules.iter().map(|m| record::ModuleEntry {
                phys: m.phys(info.hhdm_offset),
                len: m.data.len() as u64,
                path: m.path,
                cmdline: m.cmdline,
            }),
        )?;
        crate::time::snapshot().write(&mut w)?;
        record::Cpus {
            bsp_lapic_id: self.bsp_lapic_id,
            count: self.placed.parked.1,
            parked_phys: self.placed.parked.0,
        }
        .write(&mut w)?;
        if let Some(v) = self.volume {
            v.write(&mut w)?;
        }
        let kept = [
            (self.placed.area, purpose::SCAFFOLD),
            (record_at, purpose::RECORD),
            (self.placed.image, purpose::KERNEL_IMAGE),
            (self.marker, purpose::MARKER),
            (self.bitmap, purpose::BITMAP),
        ];
        record::write_ranges(
            &mut w,
            tag::KEPT,
            kept.iter().map(|&((base, len), p)| Range { base, len, what: u64::from(p) }),
        )?;
        record::write_ranges(
            &mut w,
            tag::KERNEL_FILE,
            core::iter::once(Range { base: self.file.0, len: self.file.1, what: 0 }),
        )?;
        if let Some(p) = self.programs {
            p.write(&mut w)?;
            if let Some(ticks) = carry::stopped_ticks() {
                w.section(tag::STOPPED, version::writes(tag::STOPPED), 0)?;
                w.u64(ticks)?;
            }
        }
        // The DHCP lease, programs or not (the next kernel's client goes
        // on with it).
        if let Some(c) = &self.lease {
            sockets::write_lease(&mut w, c)?;
        }
        if let Some(k) = &self.scanout {
            w.section(tag::SCANOUT, version::writes(tag::SCANOUT), record::REQUIRED)?;
            scanout::write(&mut w, k)?;
        }
        // Where the boot files came from: the next kernel serves an
        // installed disk's boot table from there too.
        if let Some(v) = info.boot_volume {
            v.record().write(&mut w)?;
        }
        // The firmware's tables, by physical address (each kernel's HHDM
        // offset is its own).
        if info.rsdp != 0 {
            w.section(tag::FIRMWARE, version::writes(tag::FIRMWARE), 0)?;
            w.u64(info.rsdp.wrapping_sub(info.hhdm_offset))?;
        }
        // The release the next kernel is part of, when an update staged
        // it (or this kernel runs one).
        if let Some((base, len)) = crate::trust::release_range() {
            record::write_ranges(
                &mut w,
                tag::RELEASE,
                core::iter::once(Range { base, len, what: 0 }),
            )?;
        }
        if version::known(tag::WRITER) {
            w.section(tag::WRITER, version::writes(tag::WRITER), 0)?;
            w.str(version::BUILD)?;
        }
        #[cfg(all(metal, target_arch = "x86_64"))]
        if let Some(stub) = self.sleep {
            sleep::write_section(&mut w, stub)?;
        }
        #[cfg(not(all(metal, target_arch = "x86_64")))]
        let _ = self.sleep;
        w.finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn marker_round_trip() {
        let m = marker_bytes(0x1234, 2);
        assert_eq!(parse_marker(&m), Some((0x1234, 2)));
        let mut bad = m;
        bad[9] ^= 1;
        assert_eq!(parse_marker(&bad), None);
    }
}
