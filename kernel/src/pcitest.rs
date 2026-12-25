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
            other => crate::warn!("pcitest: unknown check {other:?} (bar64, wc, msix)"),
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
