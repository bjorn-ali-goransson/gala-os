//! Sleep, S3 (ACPI 6.5 chapter 16, "Waking and Sleeping"; 7.4.2's `\_S3`,
//! 7.3.2's `\_PTS`, 7.3.7's `\_WAK`; 5.2.10's FACS): what the lid's close
//! and the sleep button ask on Windows (its default action is to sleep).
//!
//! Sleeping is only sound when every part of the machine that loses its
//! state in S3 comes back on `\_WAK`: the processor's own state through
//! the FACS waking vector (a real-mode entry the firmware jumps to, which
//! must come back to the 64-bit kernel), the other processors, the
//! interrupt controllers and timers, and every driver's device. gala
//! does not yet save and restore any of them, so a sleep is refused
//! before anything is committed (no `\_TTS(3)`, no `\_PTS(3)`, no
//! SLP_EN): the refusal names each part that could not come back, and
//! the machine stays on. What is read on the way, with times: `\_S3`'s
//! sleep types and the FACS (its waking vectors and hardware signature),
//! which the waking path will use (ROADMAP HW step 5 (i)).

use super::{Aml, power};
use crate::boot::acpi::{Facs, Fadt};
use crate::{info, warn};
use core::sync::atomic::{AtomicU64, Ordering};

/// Sleeps asked and refused (the dump).
static ASKED: AtomicU64 = AtomicU64::new(0);

/// `cause` asks to sleep (on the acpi thread). Returns why the machine
/// did not sleep: every part that could not come back is logged before.
pub(super) fn sleep(
    it: &mut Aml,
    fadt: Option<Fadt>,
    facs: Option<Facs>,
    cause: &str,
) -> &'static str {
    let start = crate::time::raw_monotonic_ns();
    let us = || (crate::time::raw_monotonic_ns() - start) / 1000;
    let n = ASKED.fetch_add(1, Ordering::Relaxed) + 1;
    info!("acpi: sleep (S3) asked by {cause} (asked {n} time(s) this boot)");
    let refuse = |why: &'static str, us: u64| {
        warn!("acpi: S3 refused after {us} us: {why}; the machine stays on");
        crate::events::emit(
            crate::events::Category::Process,
            "sleep refused",
            format_args!(r#""by":"{cause}","why":"{why}""#),
        );
        why
    };
    let Some(fadt) = fadt else { return refuse("no FADT", us()) };
    if fadt.hardware_reduced() && fadt.sleep_control.is_none() {
        return refuse("hardware-reduced, and the FADT has no sleep control register", us());
    }
    match power::sleep_types(it, "\\_S3") {
        Ok((a, b)) => info!("acpi: S3: \\_S3 SLP_TYPa {a}, SLP_TYPb {b} ({} us)", us()),
        Err(why) => return refuse(why, us()),
    }
    let Some(f) = facs else {
        return refuse("no FACS (nowhere for the firmware's waking vector)", us());
    };
    info!(
        "acpi: S3: the FACS at {:#x}: version {}, hardware signature {:#x}, waking vector {:#x}, 64-bit waking vector {:#x}{} ({} us)",
        fadt.facs,
        f.version,
        f.hardware_signature,
        f.waking_vector,
        f.x_waking_vector,
        if f.flags & Facs::WAKE_64BIT != 0 { " (64-bit wake supported)" } else { "" },
        us()
    );
    let blockers = cannot_come_back();
    info!(
        "acpi: S3: {blockers} part(s) of the machine cannot come back from sleep (each above); \\_TTS(3) and \\_PTS(3) not called ({} us)",
        us()
    );
    refuse("parts of the machine cannot come back from sleep (see above)", us())
}

/// Logs each part that would not come back from S3; their count.
fn cannot_come_back() -> usize {
    let mut n = 0;
    let mut say = |what: core::fmt::Arguments| {
        n += 1;
        warn!("acpi: S3: {what}: cannot come back from sleep");
    };
    say(format_args!(
        "the processor (no real-mode entry for the FACS waking vector back to the 64-bit kernel yet)"
    ));
    #[cfg(target_arch = "x86_64")]
    {
        let cpus = crate::arch::smp::online_cpus().count();
        if cpus > 1 {
            say(format_args!(
                "the other processors ({} more: not parked and started again around a sleep yet)",
                cpus - 1
            ));
        }
        say(format_args!(
            "the interrupt controllers and timers (the local APICs, the I/O APIC, the HPET: not saved and restored on _WAK yet)"
        ));
    }
    crate::arch::pci::for_each(|f| {
        let prog_if = (f.config_u32(0x08) >> 8) & 0xff;
        let driver = match (f.class, f.subclass, prog_if) {
            (0x01, 0x06, _) => Some("AHCI (SATA)"),
            (0x01, 0x08, _) => Some("NVMe"),
            (0x0c, 0x03, 0x30) => Some("xHCI (USB)"),
            _ if f.vendor == 0x1af4 => Some("virtio"),
            (0x03, _, _) => Some("the display"),
            (0x02, _, _) => Some("the network card"),
            (0x04, _, _) => Some("sound"),
            _ => None,
        };
        if let Some(d) = driver {
            say(format_args!(
                "{d} at {} ({:04x}:{:04x}: its driver's state is not saved and restored on _WAK yet)",
                f.address, f.vendor, f.device
            ));
        }
    });
    n
}

/// The dump's line.
pub(super) fn dump() {
    let n = ASKED.load(Ordering::Relaxed);
    if n > 0 {
        info!("statedump: acpi: sleep (S3) asked {n} times, refused each (ROADMAP HW step 5 (i))");
    }
}
