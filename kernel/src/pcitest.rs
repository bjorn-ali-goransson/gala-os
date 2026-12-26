//! `pcitest=<check>[,<check>]`: boot checks of the PCI pieces a driver
//! for a large device stands on (ROADMAP AMD's prerequisites), run on
//! QEMU's test devices right after enumeration's inventory, each ending
//! in a `pcitest: <check>: ok` line or a `pcitest: <check>: FAILED ...`
//! one that says what was found:
//!
//! - `bar64`: QEMU's ivshmem-plain (1af4:1110), whose BAR 2 is 64-bit,
//!   prefetchable and as large as its memory backend (xtask gives it
//!   32 GiB, an R9700's VRAM): its BARs sized, the large one placed above
//!   4 GiB by the firmware,
//!   mapped whole uncached (in 1 GiB pages), written and read back at
//!   its start, past 4 GiB into it and at its end.
//! - `wc`: the same BAR mapped write-combining (the PAT's entry 5, as a
//!   VRAM aperture is), the mapping's memory type checked, a page written
//!   at each end, the buffers flushed, read back.
//! - `msix`: a virtio-rng (1af4:1005 or 1af4:1044), owned here alone: its
//!   MSI-X enabled, entry 0 routed to a lent vector and its request
//!   queue pointed at it; each request the device answers raises an
//!   interrupt, counted; one answered while the entry is masked waits as
//!   its pending bit and arrives when it is unmasked.
//! - `iommu_fault`: the same virtio-rng in an IOMMU domain of its own
//!   (`iommu::attach`, through `ModernDevice`): a request answered
//!   through the domain's tables, then the queue's buffers unmapped from
//!   the domain (kept) and a request posted again: the device's write
//!   faults, and the event log's IO_PAGE_FAULT names the device, its
//!   domain and the buffer's address (`iommu: fault: ...`), read by the
//!   `iommu` thread on the unit's interrupt (or by polling, where the
//!   interrupt is not set up). Every virtio-rng on the bus in turn: one
//!   behind a PCI bridge faults only if its domain is on the id its
//!   requests carry (the IVRS's alias).
//! - `iommu_shared`: two virtio-rngs behind one bridge, whose requests
//!   carry the same alias: the second is given the first's domain; each
//!   answers a request through it; the first let go (its queue unmapped),
//!   the second still answers.
//! - `intremap_fault`: a virtio-rng in an IOMMU domain with its
//!   interrupts remapped: its MSI-X entry routed through an IRTE of its
//!   domain's table interrupts; then the entry rewritten to messages the
//!   kernel did not give it, the vector's own message of another vector
//!   lent here (data: the vector, an index past the table's end), an
//!   index inside the table no entry was routed to (RemapEn clear) and an
//!   NMI (no pass bit is set): each answer's interrupt is refused, neither
//!   vector is raised and no NMI taken; an
//!   IO_PAGE_FAULT the event log holds for it must carry the interrupt
//!   flag (`iommu: fault: ...`; QEMU's amd-iommu logs none, and says so
//!   on its standard error); the routed message written back, the
//!   interrupt arrives again.

use crate::arch::mmio::Mmio;
use crate::arch::msix::Msix;
use crate::arch::pci::{self, BarKind, Function, Size};
use crate::arch::virtio::ModernDevice;
use crate::mm::paging::CacheMode;
use crate::{sched, time};

const TESTDEV: (u16, u16) = (0x1af4, 0x1110);
const VIRTIO_RNG: [(u16, u16); 2] = [(0x1af4, 0x1005), (0x1af4, 0x1044)];

/// Runs the checks `spec` names (comma separated).
pub fn run(spec: &str) {
    for check in spec.split(',') {
        match check {
            "bar64" => report(check, bar64(CacheMode::Uncached)),
            "wc" => report(check, bar64(CacheMode::WriteCombining)),
            "msix" => report(check, msix()),
            "iommu_fault" => report(check, iommu_fault()),
            "iommu_shared" => report(check, iommu_shared()),
            "intremap_fault" => report(check, intremap_fault()),
            other => crate::warn!(
                "pcitest: unknown check {other:?} (bar64, wc, msix, iommu_fault, iommu_shared, intremap_fault)"
            ),
        }
    }
}

/// A check's end: its failure was logged where it was found (`fail!`).
fn report(check: &str, result: Result<(), Failed>) {
    if result.is_ok() {
        crate::info!("pcitest: {check}: ok");
    }
}

/// A check failed; the line that says why is logged.
struct Failed;

/// Logs `pcitest: <check>: FAILED: <why>` and fails the check.
macro_rules! fail {
    ($check:expr, $($why:tt)+) => {{
        crate::warn!("pcitest: {}: FAILED: {}", $check, format_args!($($why)+));
        return Err(Failed);
    }};
}

fn find(ids: &[(u16, u16)]) -> Option<Function> {
    let mut found = None;
    pci::for_each(|f| {
        if found.is_none() && ids.contains(&(f.vendor, f.device)) {
            found = Some(*f);
        }
    });
    found
}

/// The offsets written and read: the start, 4 GiB in (when the BAR is
/// larger), the middle and the last dword.
fn probe_offsets(len: u64) -> [Option<u64>; 4] {
    [Some(0), (len > 4 << 30).then_some((4 << 30) + 0x1000), Some(len / 2), len.checked_sub(4)]
}

/// A pattern word for offset `offset` (never zero, differs per offset).
fn pattern(offset: u64) -> u32 {
    (offset.wrapping_add(1).wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 32) as u32 | 1
}

fn bar64(cache: CacheMode) -> Result<(), Failed> {
    let check = if cache == CacheMode::WriteCombining { "wc" } else { "bar64" };
    let Some(f) = find(&[TESTDEV]) else { fail!(check, "no ivshmem-plain (1af4:1110) on the bus") };
    pci::claim(f.address, "pcitest");
    // Every BAR sized (the function is ours), the largest 64-bit memory
    // one chosen.
    let mut chosen: Option<(u8, u64, u64)> = None;
    let mut index = 0;
    while index < f.bar_count() {
        let Some(bar) = f.bar(index) else {
            index += 1;
            continue;
        };
        let step = if bar.kind == BarKind::Memory64 { 2 } else { 1 };
        if bar.kind != BarKind::Io
            && let Some(len) = f.memory_bar_len(index)
        {
            crate::info!(
                "pcitest: {} {bar}: {}{}",
                f.address,
                Size(len),
                if bar.base >= 1 << 32 { ", above 4 GiB" } else { "" }
            );
            if bar.kind == BarKind::Memory64 && chosen.is_none_or(|c| len > c.2) {
                chosen = Some((index, bar.base, len));
            }
        }
        index += step;
    }
    let Some((index, base, len)) = chosen else { fail!(check, "no 64-bit memory BAR") };
    if base < 1 << 32 {
        fail!(check, "BAR{index} at {base:#x}: below 4 GiB (the firmware placed it low)");
    }
    f.enable_memory_and_dma();
    let started = time::monotonic_ns();
    let mapped = match cache {
        CacheMode::WriteCombining => Mmio::bar_write_combining(&f, index, len as usize),
        _ => Mmio::bar(&f, index, len as usize),
    };
    let mut window = match mapped {
        Ok(w) => w,
        Err(e) => fail!(check, "BAR{index} ({}) not mapped: {e:?}", Size(len)),
    };
    let pages = window.pages();
    crate::info!(
        "pcitest: BAR{index} mapped {} at {:#x}: {} 1 GiB, {} 2 MiB, {} 4 KiB pages ({} us)",
        if window.cache() == CacheMode::WriteCombining { "write-combining" } else { "uncached" },
        window.virt(0),
        pages[2],
        pages[1],
        pages[0],
        (time::monotonic_ns() - started) / 1000
    );
    // The mapping is what was asked for, at both ends.
    for at in [0, len - 4] {
        let Some(t) = crate::arch::paging::translate(window.virt(at as usize)) else {
            fail!(check, "offset {at:#x} not mapped")
        };
        if t.flags.cache != cache || t.phys != base + at {
            fail!(
                check,
                "offset {at:#x}: mapped {:?} at {:#x}, not {cache:?} at {:#x}",
                t.flags.cache,
                t.phys,
                base + at
            );
        }
    }
    if cache == CacheMode::WriteCombining {
        // A page at each end, written whole, flushed, then read.
        let pages_at = [0, len - 4096];
        for &at in &pages_at {
            for w in (0..4096).step_by(4) {
                window.write32((at + w) as usize, pattern(at + w));
            }
        }
        window.flush_writes();
        for &at in &pages_at {
            for w in (0..4096).step_by(4) {
                let read = window.read32((at + w) as usize);
                if read != pattern(at + w) {
                    fail!(
                        check,
                        "offset {:#x}: wrote {:#x}, read {read:#x}",
                        at + w,
                        pattern(at + w)
                    );
                }
            }
        }
        crate::info!("pcitest: wc: 2 pages written write-combining, flushed and read back");
    } else {
        let mut n = 0;
        for at in probe_offsets(len).into_iter().flatten() {
            window.write32(at as usize, pattern(at));
            let read = window.read32(at as usize);
            if read != pattern(at) {
                fail!(check, "offset {at:#x}: wrote {:#x}, read {read:#x}", pattern(at));
            }
            n += 1;
        }
        crate::info!(
            "pcitest: bar64: {n} dwords written and read back (the last at offset {:#x}, physical {:#x})",
            len - 4,
            base + len - 4
        );
    }
    Ok(())
}

fn msix() -> Result<(), Failed> {
    const CHECK: &str = "msix";
    let Some(f) = find(&VIRTIO_RNG) else {
        fail!(CHECK, "no virtio-rng (1af4:1005, 1af4:1044) on the bus")
    };
    pci::claim(f.address, "pcitest");
    let mut dev = match ModernDevice::new(&f, 0) {
        Ok(d) => d,
        Err(e) => fail!(CHECK, "virtio-rng: {e:?}"),
    };
    if let Err(e) = dev.setup_queue(0, 4, 64, true) {
        fail!(CHECK, "virtio-rng's queue: {e:?}");
    }
    let mut msix = match Msix::new(&f) {
        Ok(m) => m,
        Err(e) => fail!(CHECK, "MSI-X: {e:?}"),
    };
    let result = interrupts(&mut dev, &mut msix);
    // The device stops (reset) before its MSI-X is let go.
    drop(dev);
    drop(msix);
    result
}

/// Every virtio-rng on the bus (the first four).
fn rngs() -> [Option<Function>; 4] {
    let mut rngs: [Option<Function>; 4] = [None; 4];
    let mut n = 0;
    pci::for_each(|f| {
        if VIRTIO_RNG.contains(&(f.vendor, f.device))
            && let Some(slot) = rngs.get_mut(n)
        {
            *slot = Some(*f);
            n += 1;
        }
    });
    rngs
}

/// A virtio-rng set up with one queue of 4 buffers of 64 bytes.
fn rng(f: &Function, check: &str) -> Result<ModernDevice, Failed> {
    pci::claim(f.address, "pcitest");
    let mut dev = match ModernDevice::new(f, 0) {
        Ok(d) => d,
        Err(e) => fail!(check, "virtio-rng at {}: {e:?}", f.address),
    };
    if let Err(e) = dev.setup_queue(0, 4, 64, true) {
        fail!(check, "virtio-rng at {}: its queue: {e:?}", f.address);
    }
    dev.start();
    Ok(dev)
}

/// Posts a request on `dev`'s queue and waits (2 s) for its answer: the
/// bytes written.
fn request(dev: &mut ModernDevice) -> Option<usize> {
    if let Some(q) = dev.queue(0) {
        q.post(0, 64);
    }
    dev.notify(0);
    let until = time::monotonic_ns() + 2_000_000_000;
    loop {
        if let Some(used) = dev.queue(0).and_then(|q| q.pop_used()) {
            return Some(used.1);
        }
        if time::monotonic_ns() > until || dev.failed() {
            return None;
        }
        sched::sleep_ms(1);
    }
}

fn iommu_shared() -> Result<(), Failed> {
    const CHECK: &str = "iommu_shared";
    let all = rngs();
    let found = all.iter().flatten().enumerate().find_map(|(i, a)| {
        let r = crate::iommu::requester(a)?;
        let b = all.iter().flatten().skip(i + 1).find(|b| crate::iommu::requester(b) == Some(r))?;
        Some((*a, *b, r))
    });
    let Some((fa, fb, requester)) = found else {
        fail!(CHECK, "no two virtio-rngs whose requests carry the same id (behind one bridge)")
    };
    let mut a = rng(&fa, CHECK)?;
    let mut b = rng(&fb, CHECK)?;
    let (Some(da), Some(db)) = (a.dma_domain(), b.dma_domain()) else {
        fail!(CHECK, "{} and {}: not both in a domain", fa.address, fb.address)
    };
    if da != db {
        fail!(
            CHECK,
            "{} in domain {}, {} in domain {}: their requests both carry {}",
            fa.address,
            da.id(),
            fb.address,
            db.id(),
            crate::iommu::format::Bdf(requester)
        );
    }
    let (faults_before, _) = crate::iommu::faults();
    for (dev, f) in [(&mut a, fa), (&mut b, fb)] {
        if !request(dev).is_some_and(|n| n > 0) {
            fail!(CHECK, "{}: no answer through domain {} in 2 s", f.address, da.id());
        }
    }
    crate::info!(
        "pcitest: iommu_shared: {} and {} (both {}) answered through domain {}",
        fa.address,
        fb.address,
        crate::iommu::format::Bdf(requester),
        da.id()
    );
    // The first let go (reset, its queue unmapped): the second still
    // reaches its own.
    drop(a);
    if !request(&mut b).is_some_and(|n| n > 0) {
        fail!(CHECK, "{}: no answer once {} let go of domain {}", fb.address, fa.address, da.id());
    }
    let (faults, _) = crate::iommu::faults();
    if faults != faults_before {
        fail!(CHECK, "{} fault(s) meanwhile", faults - faults_before);
    }
    crate::info!(
        "pcitest: iommu_shared: {} still answered through domain {} after {} let go",
        fb.address,
        da.id(),
        fa.address
    );
    drop(b);
    Ok(())
}

/// The fault check on every virtio-rng on the bus (one behind a bridge
/// reaches the IOMMU with its alias's id: its domain must be on that id
/// for the fault to come).
fn iommu_fault() -> Result<(), Failed> {
    const CHECK: &str = "iommu_fault";
    let rngs = rngs();
    let n = rngs.iter().flatten().count();
    if n == 0 {
        fail!(CHECK, "no virtio-rng (1af4:1005, 1af4:1044) on the bus")
    }
    for f in rngs.iter().flatten() {
        iommu_fault_on(*f)?;
    }
    Ok(())
}

fn iommu_fault_on(f: Function) -> Result<(), Failed> {
    const CHECK: &str = "iommu_fault";
    pci::claim(f.address, "pcitest");
    let mut dev = match ModernDevice::new(&f, 0) {
        Ok(d) => d,
        Err(e) => fail!(CHECK, "virtio-rng: {e:?}"),
    };
    let Some(domain) = dev.dma_domain() else {
        fail!(CHECK, "virtio-rng at {}: in no IOMMU domain (passthrough)", f.address)
    };
    if dev.features() & crate::arch::virtio::F_ACCESS_PLATFORM == 0 {
        fail!(
            CHECK,
            "virtio-rng: VIRTIO_F_ACCESS_PLATFORM not negotiated (features {:#x}): its DMA bypasses the IOMMU",
            dev.features()
        );
    }
    if let Err(e) = dev.setup_queue(0, 4, 64, true) {
        fail!(CHECK, "virtio-rng's queue: {e:?}");
    }
    dev.start();
    let Some(buffers) = dev.queue(0).map(|q| q.buffers_phys()) else {
        fail!(CHECK, "virtio-rng: no queue 0")
    };
    if crate::iommu::translate(domain, buffers) != Some(buffers) {
        fail!(CHECK, "the buffers at {buffers:#x} are not mapped in domain {}", domain.id());
    }
    // Through the tables: answered, with random bytes written.
    let (faults_before, _) = crate::iommu::faults();
    let answered = |dev: &mut ModernDevice| {
        let until = time::monotonic_ns() + 2_000_000_000;
        loop {
            if let Some(used) = dev.queue(0).and_then(|q| q.pop_used()) {
                return Some(used.1);
            }
            if time::monotonic_ns() > until || dev.failed() {
                return None;
            }
            sched::sleep_ms(1);
        }
    };
    if let Some(q) = dev.queue(0) {
        q.post(0, 64);
    }
    dev.notify(0);
    let Some(written) = answered(&mut dev) else {
        fail!(CHECK, "the mapped request: the device answered nothing in 2 s")
    };
    crate::iommu::poll();
    let (faults, _) = crate::iommu::faults();
    if written == 0 || faults != faults_before {
        fail!(
            CHECK,
            "the mapped request: {written} bytes written, {} fault(s)",
            faults - faults_before
        );
    }
    crate::info!(
        "pcitest: iommu_fault: a request answered through domain {}'s tables ({written} bytes at {buffers:#x}), no fault",
        domain.id()
    );
    // The buffers out of the domain: the device's write faults.
    if !dev.queue(0).is_some_and(|q| q.revoke_buffers()) {
        fail!(CHECK, "the buffers could not be unmapped");
    }
    if let Some(q) = dev.queue(0) {
        q.post(0, 64);
    }
    // With the units' interrupts on, the fault is read by the `iommu`
    // thread their MSI wakes, never by a poll of this check's.
    let interrupts_before = crate::iommu::event_interrupts();
    dev.notify(0);
    let until = time::monotonic_ns() + 2_000_000_000;
    let fault = loop {
        if interrupts_before.is_none() {
            crate::iommu::poll();
        }
        if let (n, Some(last)) = crate::iommu::faults()
            && n > faults_before
        {
            break last;
        }
        if time::monotonic_ns() > until {
            match interrupts_before {
                Some(n) => fail!(
                    CHECK,
                    "no IO_PAGE_FAULT in 2 s after the device was given unmapped buffers (event log on the units' interrupt: {} interrupt(s) since)",
                    crate::iommu::event_interrupts().unwrap_or(n) - n
                ),
                None => fail!(
                    CHECK,
                    "no IO_PAGE_FAULT in 2 s after the device was given unmapped buffers (event log polled)"
                ),
            }
        }
        sched::sleep_ms(1);
    };
    // Behind a bridge the fault names the id the requests carry.
    let device = crate::iommu::requester(&f).unwrap_or(crate::iommu::bdf(&f));
    let named =
        fault.device == device && fault.domain == domain.id() && fault.address & !0xfff == buffers;
    // QEMU's amd-iommu writes IO_PAGE_FAULT entries with the domain and
    // the address zero and of the device id only its device and function
    // (the bus zero) (WORKFLOW pitfall): such an entry is the fault,
    // unnamed; any other is a wrong one.
    let unnamed = fault.device == device & 0xff && fault.domain == 0 && fault.address == 0;
    if !named && !unnamed {
        fail!(
            CHECK,
            "the fault is {} in domain {} at {:#x} (want {} in domain {} at {buffers:#x})",
            crate::iommu::format::Bdf(fault.device),
            fault.domain,
            fault.address,
            crate::iommu::format::Bdf(device),
            domain.id()
        );
    }
    let delivered = match (interrupts_before, crate::iommu::event_interrupts()) {
        (Some(before), Some(now)) if now > before => "read on the unit's interrupt",
        (Some(_), _) => fail!(CHECK, "the fault was read with no interrupt from the unit"),
        _ => "read by polling (no interrupt)",
    };
    crate::info!(
        "pcitest: iommu_fault: the device's write to the unmapped buffers at {buffers:#x} faulted: an IO_PAGE_FAULT {}, {delivered} (flags {}; the device {})",
        if named {
            "naming the device, its domain and the address"
        } else {
            "naming no domain or address and only the device's slot (QEMU's amd-iommu)"
        },
        fault.flags,
        if dev.failed() { "gave up, as it may" } else { "still running" }
    );
    // The state dump's lines for the domain, while it holds the rings.
    crate::iommu::dump();
    // Reset before its memory (and domain) is let go.
    drop(dev);
    Ok(())
}

/// The interrupt remapping fault check (`intremap_fault` in the module's
/// list).
fn intremap_fault() -> Result<(), Failed> {
    const CHECK: &str = "intremap_fault";
    let Some(f) = find(&VIRTIO_RNG) else {
        fail!(CHECK, "no virtio-rng (1af4:1005, 1af4:1044) on the bus")
    };
    pci::claim(f.address, "pcitest");
    let mut dev = match ModernDevice::new(&f, 0) {
        Ok(d) => d,
        Err(e) => fail!(CHECK, "virtio-rng: {e:?}"),
    };
    let Some(domain) = dev.dma_domain() else {
        fail!(CHECK, "virtio-rng at {}: in no IOMMU domain (passthrough)", f.address)
    };
    if let Err(e) = dev.setup_queue(0, 4, 64, true) {
        fail!(CHECK, "virtio-rng's queue: {e:?}");
    }
    let mut msix = match Msix::new(&f) {
        Ok(m) => m,
        Err(e) => fail!(CHECK, "MSI-X: {e:?}"),
    };
    // A vector of another's that the device is to try to raise.
    let victim = match crate::arch::msi::allocate(None) {
        Ok(m) => m,
        Err(e) => fail!(CHECK, "no second vector lent: {e:?}"),
    };
    let result = forged_interrupts(&mut dev, &mut msix, domain.id(), victim);
    // The device stops (reset) before its MSI-X and the vector go.
    drop(dev);
    drop(msix);
    crate::arch::msi::release(victim.vector);
    result
}

fn forged_interrupts(
    dev: &mut ModernDevice,
    msix: &mut Msix,
    domain: u16,
    victim: crate::arch::msi::Message,
) -> Result<(), Failed> {
    const CHECK: &str = "intremap_fault";
    let routed = match msix.route(0, None) {
        Ok(r) => r,
        Err(e) => fail!(CHECK, "MSI-X entry 0: {e:?}"),
    };
    let Some(remap) = routed.remapped else {
        fail!(
            CHECK,
            "MSI-X entry 0 not remapped (vector {:#x}, its own message): the device's interrupts are not remapped (iommu=nointremap?)",
            routed.message.vector
        )
    };
    if let Err(e) = dev.route_queue(0, 0) {
        fail!(CHECK, "virtio-rng's queue 0 on entry 0: {e:?}");
    }
    dev.start();
    let own = routed.message.vector;
    // A request answered (polled) within 2 s.
    let answered = |dev: &mut ModernDevice| {
        if let Some(q) = dev.queue(0) {
            q.post(0, 64);
        }
        dev.notify(0);
        let until = time::monotonic_ns() + 2_000_000_000;
        loop {
            if dev.queue(0).and_then(|q| q.pop_used()).is_some() {
                return true;
            }
            if time::monotonic_ns() > until {
                return false;
            }
            sched::sleep_ms(1);
        }
    };
    let taken = |vector: u8| crate::arch::msi::taken(vector);
    // Through its IRTE: the answer's interrupt arrives on its vector.
    if !answered(dev) {
        fail!(CHECK, "the routed request: the device answered nothing in 2 s");
    }
    let until = time::monotonic_ns() + 2_000_000_000;
    while taken(own) < 1 && time::monotonic_ns() < until {
        sched::sleep_ms(1);
    }
    if taken(own) != 1 {
        fail!(CHECK, "the routed request: {} interrupts on vector {own:#x} (want 1)", taken(own));
    }
    crate::info!(
        "pcitest: intremap_fault: the device's interrupt through IRTE {} of domain {domain} arrived on vector {own:#x}",
        remap.index
    );
    // Messages the kernel did not give it: the victim's own (as if there
    // were no IOMMU: its data the vector, an IRTE index past the table's
    // end), and the last entry of the table (RemapEn clear: the routed
    // entries are the first).
    let last = (crate::iommu::format::IRT_ENTRIES - 1) as u16;
    let Some((last_address, last_data)) = crate::iommu::format::remapped_message(last) else {
        fail!(CHECK, "no message for IRTE {last}")
    };
    let forged = [
        ("the vector's own message of another vector", victim.address, victim.data),
        ("an entry of its table no interrupt was routed to", last_address, last_data),
        // Delivery mode 100b in data bits 10:8: an NMI, which its
        // entry's NMIPass (clear) target aborts (Table 10).
        ("an NMI", crate::iommu::format::MSI_ADDRESS_BASE, 0x400),
    ];
    let nmis_before = crate::arch::interrupts::nmis();
    let mut logged = 0;
    for (what, address, data) in forged {
        let (faults_before, _) = crate::iommu::faults();
        let refused_before = crate::iommu::interrupt_faults();
        msix.write_message(0, address, data);
        if !answered(dev) {
            fail!(CHECK, "{what}: the device answered nothing in 2 s");
        }
        // The device sends its message after the answer it is about
        // (PCI's ordering), and the IOMMU logs a refusal as it handles
        // it: a fault is in the log by the time the message would have
        // been taken. The `iommu` thread reads it on the unit's
        // interrupt; this check reads the log as well.
        sched::sleep_ms(20);
        crate::iommu::poll();
        let nmis = crate::arch::interrupts::nmis() - nmis_before;
        if taken(victim.vector) != 0 || taken(own) != 1 || nmis != 0 {
            fail!(
                CHECK,
                "{what} (address {address:#x}, data {data:#x}): {} interrupt(s) on vector {:#x}, {} on vector {own:#x}, {nmis} NMI(s) (want 0, 1 and 0): the IOMMU let it through",
                taken(victim.vector),
                victim.vector,
                taken(own)
            );
        }
        let (faults, last) = crate::iommu::faults();
        let refused = crate::iommu::interrupt_faults() - refused_before;
        match last.filter(|_| faults > faults_before) {
            Some(fault) if refused > 0 => {
                logged += 1;
                crate::info!(
                    "pcitest: intremap_fault: {what} (address {address:#x}, data {data:#x}) refused: neither vector {:#x} nor {own:#x} raised, no NMI; an IO_PAGE_FAULT from {} in domain {} at {:#x}, flags {}",
                    victim.vector,
                    crate::iommu::format::Bdf(fault.device),
                    fault.domain,
                    fault.address,
                    fault.flags
                );
            }
            Some(fault) => fail!(
                CHECK,
                "{what}: a fault without the interrupt flag: {} in domain {} at {:#x}, flags {}",
                crate::iommu::format::Bdf(fault.device),
                fault.domain,
                fault.address,
                fault.flags
            ),
            // QEMU's amd-iommu refuses such an interrupt without an
            // event-log entry (WORKFLOW pitfall): its own standard error
            // names the refusal instead.
            None => crate::info!(
                "pcitest: intremap_fault: {what} (address {address:#x}, data {data:#x}) refused: neither vector {:#x} nor {own:#x} raised, no NMI; no event logged",
                victim.vector
            ),
        }
    }
    // The routed message back: the interrupt arrives again.
    msix.write_message(0, remap.address, remap.data);
    if !answered(dev) {
        fail!(CHECK, "the routed message again: the device answered nothing in 2 s");
    }
    let until = time::monotonic_ns() + 2_000_000_000;
    while taken(own) < 2 && time::monotonic_ns() < until {
        sched::sleep_ms(1);
    }
    if taken(own) != 2 {
        fail!(
            CHECK,
            "the routed message again: {} interrupts on vector {own:#x} (want 2)",
            taken(own)
        );
    }
    crate::info!(
        "pcitest: intremap_fault: the routed message written back: the interrupt arrived on vector {own:#x} again; {logged} of the {} refusals logged as events{}",
        forged.len(),
        if logged == 0 { " (QEMU's amd-iommu logs none)" } else { "" }
    );
    crate::iommu::dump();
    Ok(())
}

/// Requests whose answers raise MSI-X interrupts, counted; one answered
/// while masked.
fn interrupts(dev: &mut ModernDevice, msix: &mut Msix) -> Result<(), Failed> {
    const CHECK: &str = "msix";
    const REQUESTS: u64 = 8;
    let routed = match msix.route(0, None) {
        Ok(r) => r,
        Err(e) => fail!(CHECK, "MSI-X entry 0: {e:?}"),
    };
    if let Err(e) = dev.route_queue(0, 0) {
        fail!(CHECK, "virtio-rng's queue 0 on entry 0: {e:?}");
    }
    dev.start();
    match (routed.remapped, dev.dma_domain()) {
        (Some(r), _) => crate::info!(
            "pcitest: msix: entry 0 remapped by the IOMMU: IRTE {} -> vector {:#x} (the device sends data {:#x})",
            r.index,
            r.vector,
            r.data
        ),
        (None, Some(d)) => crate::info!(
            "pcitest: msix: entry 0 not remapped (the device in domain {}, its interrupts not remapped): it sends the vector's own message",
            d.id()
        ),
        (None, None) => {}
    }
    let request = |dev: &mut ModernDevice| {
        if let Some(q) = dev.queue(0) {
            q.post(0, 64);
        }
        dev.notify(0);
    };
    // The device's answer (polled), within 2 s.
    let answered = |dev: &mut ModernDevice| {
        let until = time::monotonic_ns() + 2_000_000_000;
        loop {
            if dev.queue(0).and_then(|q| q.pop_used()).is_some() {
                return true;
            }
            if time::monotonic_ns() > until {
                return false;
            }
            sched::sleep_ms(1);
        }
    };
    // The count once it reaches `n` (or after 2 s).
    let taken_by = |msix: &Msix, n: u64| {
        let until = time::monotonic_ns() + 2_000_000_000;
        while msix.taken(0) < n && time::monotonic_ns() < until {
            sched::sleep_ms(1);
        }
        msix.taken(0)
    };
    for i in 1..=REQUESTS {
        request(dev);
        if !answered(dev) {
            fail!(CHECK, "request {i}: the device answered nothing in 2 s");
        }
        let taken = taken_by(msix, i);
        if taken != i {
            fail!(
                CHECK,
                "request {i}: {taken} interrupts on vector {:#x} (want {i})",
                routed.message.vector
            );
        }
    }
    crate::info!(
        "pcitest: msix: {REQUESTS} requests answered, {} interrupts on vector {:#x}",
        msix.taken(0),
        routed.message.vector
    );
    // Masked: the answer's message waits as the pending bit.
    msix.set_masked(0, true);
    request(dev);
    if !answered(dev) {
        fail!(CHECK, "the masked request: the device answered nothing in 2 s");
    }
    sched::sleep_ms(20);
    let (held, pending) = (msix.taken(0), msix.pending(0));
    if held != REQUESTS || !pending {
        fail!(
            CHECK,
            "masked entry: {held} interrupts (want {REQUESTS}), pending bit {}",
            pending as u8
        );
    }
    msix.set_masked(0, false);
    let after = taken_by(msix, REQUESTS + 1);
    if after != REQUESTS + 1 || msix.pending(0) {
        fail!(
            CHECK,
            "unmasked: {after} interrupts (want {}), pending bit {}",
            REQUESTS + 1,
            msix.pending(0) as u8
        );
    }
    crate::info!(
        "pcitest: msix: a request answered while masked: pending, no interrupt; delivered when unmasked ({after} in all, {} stray)",
        crate::arch::msi::stray()
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{pattern, probe_offsets};

    #[test]
    fn offsets_cover_the_bar() {
        assert_eq!(
            probe_offsets(32 << 30),
            [Some(0), Some((4 << 30) + 0x1000), Some(16 << 30), Some((32 << 30) - 4)]
        );
        assert_eq!(probe_offsets(1 << 30), [Some(0), None, Some(1 << 29), Some((1 << 30) - 4)]);
        assert_ne!(pattern(0), pattern(4));
        assert_ne!(pattern(4 << 30), pattern(0));
        assert_ne!(pattern(0), 0);
        assert_ne!(pattern((32 << 30) - 4), pattern(16 << 30));
    }
}
