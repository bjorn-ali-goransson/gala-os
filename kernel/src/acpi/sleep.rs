//! Sleep, S3 (ACPI 6.5 chapter 16, "Waking and Sleeping"; 7.4.2's `\_S3`,
//! 7.3.1's `\_TTS`, 7.3.2's `\_PTS`, 7.3.7's `\_WAK`; 5.2.10's FACS):
//! what the lid's close, the sleep button and a program's SetSuspendState
//! ask (Windows' default action for the first two is to sleep).
//!
//! S3 keeps memory and loses everything else. gala comes back through a
//! kernel handover (ARCHITECTURE "Sleep (S3)"): the running kernel writes
//! the programs, sockets and desktops down as for any handover, stops the
//! devices, and instead of jumping to the new kernel puts the machine to
//! sleep with the FACS's waking vector on a stub that goes on to that
//! jump after the wake; the fresh kernel sets up the processors, the
//! interrupt controllers, the timers and every driver itself, as after
//! any handover, and calls `\_WAK(3)`. So a part of the machine comes back
//! when a handover brings it back and the wake leaves it as a fresh boot
//! finds it; the PCI functions' headers and the display's mode, which the
//! firmware does not set up again, are restored by the woken kernel.
//!
//! The steps, each logged with its time: the request (`request`: from the
//! acpi thread's events or a system call) goes to the boot thread, which
//! owns handovers (`handover::sleep`). On the acpi thread: `begin`
//! (`\_S3`'s sleep types, the FACS, every driver that could not come
//! back, which refuses the sleep, then `\_TTS(3)`), later `prepare`
//! (`\_PTS(3)`, once the programs are stopped); `abandon` (`\_WAK(3)` and
//! `\_TTS(0)`) when the handover is refused after that. With interrupts
//! off at the point of no return, `enter`: the waking vector, WAK_STS
//! cleared, SLP_TYP, then SLP_TYP with SLP_EN. After the wake, `woke`
//! (`\_WAK(3)`, `\_TTS(0)`).

use super::power;
use super::{Aml, ErrorLine, log_errors};
use crate::boot::acpi::{Facs, Fadt, Register};
use crate::sync::IrqMutex;
use crate::{info, warn};
use aml::Value;
use core::sync::atomic::{AtomicU64, Ordering};

/// Sleeps asked, refused, and entered (the dump).
static ASKED: AtomicU64 = AtomicU64::new(0);
static REFUSED: AtomicU64 = AtomicU64::new(0);
static ENTERED: AtomicU64 = AtomicU64::new(0);

/// The cause of the sleep asked and not yet taken by the boot thread.
static PENDING: IrqMutex<Option<&'static str>> = IrqMutex::named("acpi.sleep", None);

/// What `enter` writes, as `begin` found it.
#[derive(Clone, Copy, Debug)]
#[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
pub struct Plan {
    typ_a: u64,
    typ_b: u64,
    pm1a_cnt: Option<Register>,
    pm1b_cnt: Option<Register>,
    pm1a_evt: Option<Register>,
    pm1b_evt: Option<Register>,
    /// A hardware-reduced machine's sleep control register (SLP_TYP and
    /// SLP_EN there, not in PM1).
    control: Option<Register>,
    facs: u64,
}

static PLAN: IrqMutex<Option<Plan>> = IrqMutex::named("acpi.sleep.plan", None);

/// PM1 control's SLP_TYP and SLP_EN; PM1 status's WAK_STS; the sleep
/// control register's (4.8.3.7).
#[cfg(target_arch = "x86_64")]
const SLP_TYP_SHIFT: u64 = 10;
#[cfg(target_arch = "x86_64")]
const SLP_TYP_MASK: u64 = 7 << SLP_TYP_SHIFT;
#[cfg(target_arch = "x86_64")]
const SLP_EN: u64 = 1 << 13;
#[cfg(target_arch = "x86_64")]
const WAK_STS: u64 = 1 << 15;
#[cfg(target_arch = "x86_64")]
const SLEEP_TYP_SHIFT: u64 = 2;
#[cfg(target_arch = "x86_64")]
const SLEEP_EN: u64 = 1 << 5;
/// How long the machine is given to go to sleep after SLP_EN.
#[cfg(target_arch = "x86_64")]
const ASLEEP_MS: u64 = 1000;
/// FACS offsets (5.2.10): FIRMWARE_WAKING_VECTOR (32-bit, real mode),
/// X_FIRMWARE_WAKING_VECTOR (64-bit; 0: the firmware uses the other).
#[cfg(target_arch = "x86_64")]
const FACS_WAKING_VECTOR: u64 = 12;
#[cfg(target_arch = "x86_64")]
const FACS_X_WAKING_VECTOR: u64 = 24;

/// Emits the refusal's event and logs it; `why`.
fn refused(cause: &str, why: &'static str) -> &'static str {
    REFUSED.fetch_add(1, Ordering::Relaxed);
    warn!("acpi: S3 refused: {why}; the machine stays on");
    crate::events::emit(
        crate::events::Category::Process,
        "sleep refused",
        format_args!(r#""by":"{cause}","why":"{why}""#),
    );
    why
}

/// `cause` asks to sleep: the boot thread is asked to (it owns
/// handovers, and a sleep is one). Err(why) when it cannot be asked.
pub fn request(cause: &'static str) -> Result<(), &'static str> {
    let n = ASKED.fetch_add(1, Ordering::Relaxed) + 1;
    info!("acpi: sleep (S3) asked by {cause} (asked {n} time(s) this boot)");
    if !cfg!(target_arch = "x86_64") {
        return Err(refused(
            cause,
            "this architecture has no sleep yet (aarch64: PSCI SYSTEM_SUSPEND is not used)",
        ));
    }
    *PENDING.lock() = Some(cause);
    if !crate::nt::syscalls::request_sleep() {
        PENDING.lock().take();
        return Err(refused(
            cause,
            "this boot takes no handover requests (handover=0), and a sleep is one",
        ));
    }
    Ok(())
}

/// The sleep asked for, once (the boot thread, woken by the request).
pub fn take_pending() -> Option<&'static str> {
    PENDING.lock().take()
}

/// Says the sleep `cause` asked for was refused (by the boot thread,
/// outside the acpi thread's steps), with why.
pub fn refuse(cause: &str, why: &'static str) -> &'static str {
    refused(cause, why)
}

/// Whether the machine offers S3 (on the acpi thread): Err(why not).
/// Nothing is called.
pub(super) fn offered(it: &mut Aml, fadt: Option<Fadt>, facs: bool) -> Result<(), &'static str> {
    let Some(fadt) = fadt else { return Err("no FADT") };
    if !super::ready() {
        return Err("no AML loaded");
    }
    if fadt.hardware_reduced() && fadt.sleep_control.is_none() {
        return Err("hardware-reduced, and the FADT has no sleep control register");
    }
    if !fadt.hardware_reduced() && fadt.pm1a_cnt.is_none() {
        return Err("the FADT has no PM1a_CNT");
    }
    power::sleep_types(it, "\\_S3")?;
    if !facs {
        return Err("no FACS (nowhere for the firmware's waking vector)");
    }
    Ok(())
}

/// The first step (on the acpi thread): the sleep types, the FACS, every
/// driver that could not come back (any refuses the sleep), then
/// `\_TTS(3)`. Nothing is committed: on Err the machine stays as it is.
/// `screen`: the framebuffer's physical address, if the screen is on one.
pub(super) fn begin(
    it: &mut Aml,
    fadt: Option<Fadt>,
    facs: Option<Facs>,
    cause: &'static str,
    screen: Option<u64>,
) -> Result<(), &'static str> {
    let start = crate::time::raw_monotonic_ns();
    let us = || (crate::time::raw_monotonic_ns() - start) / 1000;
    let Some(fadt) = fadt else { return Err(refused(cause, "no FADT")) };
    if !super::ready() {
        return Err(refused(cause, "no AML loaded (\\_S3 unknown)"));
    }
    let control = if fadt.hardware_reduced() { fadt.sleep_control } else { None };
    if fadt.hardware_reduced() && control.is_none() {
        return Err(refused(cause, "hardware-reduced, and the FADT has no sleep control register"));
    }
    if control.is_none() && fadt.pm1a_cnt.is_none() {
        return Err(refused(cause, "the FADT has no PM1a_CNT"));
    }
    let (typ_a, typ_b) = match power::sleep_types(it, "\\_S3") {
        Ok(t) => t,
        Err(why) => return Err(refused(cause, why)),
    };
    info!("acpi: S3: \\_S3 SLP_TYPa {typ_a}, SLP_TYPb {typ_b} ({} us)", us());
    let Some(f) = facs else {
        return Err(refused(cause, "no FACS (nowhere for the firmware's waking vector)"));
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
    let blockers = cannot_come_back(screen);
    if blockers != 0 {
        return Err(refused(
            cause,
            "parts of the machine in use cannot come back from sleep (see above)",
        ));
    }
    *PLAN.lock() = Some(Plan {
        typ_a,
        typ_b,
        pm1a_cnt: if control.is_some() { None } else { fadt.pm1a_cnt },
        pm1b_cnt: if control.is_some() { None } else { fadt.pm1b_cnt },
        pm1a_evt: fadt.pm1a_evt,
        pm1b_evt: fadt.pm1b_evt,
        control,
        facs: fadt.facs,
    });
    tell(it, "\\_TTS", 3);
    info!("acpi: S3: begun ({} us)", us());
    Ok(())
}

/// `\_PTS(3)` (on the acpi thread), once the programs are stopped.
pub(super) fn prepare(it: &mut Aml) {
    tell(it, "\\_PTS", 3);
}

/// The sleep will not happen after `begin` (and `prepare` when `pts`):
/// `\_WAK(3)` undoes `\_PTS`, then `\_TTS(0)` (7.3.7: OSPM calls `\_WAK`
/// when it aborts a sleep after `\_PTS`).
pub(super) fn abandon(it: &mut Aml, pts: bool) {
    PLAN.lock().take();
    if pts {
        wak(it);
    }
    tell(it, "\\_TTS", 0);
}

/// After the wake (on the woken kernel's acpi thread): `\_WAK(3)`, then
/// `\_TTS(0)`.
pub(super) fn woke(it: &mut Aml) {
    wak(it);
    tell(it, "\\_TTS", 0);
}

/// `\_WAK(3)`, its answer logged (7.3.7: a package of a status, bit 0 the
/// wake was signalled but failed, bit 1 the power supply failed, and the
/// power supply's S-state; older firmware returns nothing).
fn wak(it: &mut Aml) {
    let before = it.error_count;
    match it.evaluate("\\_WAK", &mut [Value::Integer(3)]) {
        Ok(Some(Value::Package(p))) => {
            let at = |i: usize| p.get(i).and_then(Value::as_integer);
            info!(
                "acpi: \\_WAK(3) evaluated: status {:#x}, power supply S-state {}",
                at(0).unwrap_or(0),
                at(1).unwrap_or(0)
            );
        }
        Ok(Some(_)) => info!("acpi: \\_WAK(3) evaluated"),
        Ok(None) => info!("acpi: no \\_WAK"),
        Err(e) => warn!("acpi: \\_WAK(3) failed: {}", ErrorLine(it, &e)),
    }
    log_errors(it, before);
}

/// Calls `name(arg)` when the firmware has it, logged.
fn tell(it: &mut Aml, name: &str, arg: u64) {
    let before = it.error_count;
    match it.evaluate(name, &mut [Value::Integer(arg)]) {
        Ok(Some(_)) => info!("acpi: {name}({arg}) evaluated"),
        Ok(None) => info!("acpi: no {name}"),
        Err(e) => warn!("acpi: {name}({arg}) failed (going on): {}", ErrorLine(it, &e)),
    }
    log_errors(it, before);
}

/// The point of no return (interrupts off, the other processors parked,
/// the devices stopped): the FACS's waking vector set to `vector`,
/// WAK_STS cleared, `note` called (the stub keeps the TSC, the clock and
/// the RTC; the caches are written back), SLP_TYP then SLP_TYP with
/// SLP_EN written. Returns only if the machine did not sleep, with why.
#[cfg(target_arch = "x86_64")]
pub fn enter(vector: u32, note: &dyn Fn(&crate::arch::sleep::StubState)) -> &'static str {
    let Some(plan) = *PLAN.lock() else { return "no sleep was begun" };
    use crate::arch::firmware_io::memory_write;
    if memory_write(plan.facs + FACS_WAKING_VECTOR, 32, u64::from(vector)).is_err()
        || memory_write(plan.facs + FACS_X_WAKING_VECTOR, 64, 0).is_err()
    {
        return "the FACS's waking vector cannot be written";
    }
    for evt in [plan.pm1a_evt, plan.pm1b_evt].into_iter().flatten() {
        let _ = power::write(evt, 16, WAK_STS);
    }
    let mut writes = [(None, 0u64, 0u64); 2];
    if let Some(r) = plan.control {
        writes[0] = (Some(r), plan.typ_a << SLEEP_TYP_SHIFT, SLEEP_EN);
    } else {
        for (i, (reg, typ)) in
            [(plan.pm1a_cnt, plan.typ_a), (plan.pm1b_cnt, plan.typ_b)].into_iter().enumerate()
        {
            let Some(r) = reg else { continue };
            let Ok(old) = power::read(r, 16) else {
                return "a PM1 control register cannot be read";
            };
            writes[i] = (Some(r), (old & !SLP_TYP_MASK) | (typ << SLP_TYP_SHIFT), SLP_EN);
        }
    }
    info!(
        "acpi: S3: FACS waking vector <- {vector:#x}; SLP_TYP {}/{}, then SLP_EN{}",
        plan.typ_a,
        plan.typ_b,
        if plan.control.is_some() { " (the sleep control register)" } else { " (PM1a/b_CNT)" }
    );
    ENTERED.fetch_add(1, Ordering::Relaxed);
    note(&crate::arch::sleep::StubState {
        reached: 0,
        tsc: crate::arch::cpu::cycles(),
        monotonic_ns: crate::time::raw_monotonic_ns(),
        rtc: crate::arch::refclock::rtc_unix_seconds().unwrap_or(0),
    });
    // The last line a machine that went to sleep leaves (xtask wakes the
    // machine once QEMU says it is suspended).
    info!("acpi: S3: SLP_EN");
    let width = |r: Register| if plan.control.is_some() { r.bits.clamp(8, 32) } else { 16 };
    for (r, typ, _) in writes {
        if let Some(r) = r {
            let _ = power::write(r, width(r), typ);
        }
    }
    for (r, typ, en) in writes {
        if let Some(r) = r
            && power::write(r, width(r), typ | en).is_err()
        {
            return "a sleep register cannot be written";
        }
    }
    let until = crate::time::raw_monotonic_ns() + ASLEEP_MS * 1_000_000;
    while crate::time::raw_monotonic_ns() < until {
        core::hint::spin_loop();
    }
    "the machine is still running 1 s after SLP_EN"
}

/// Logs each part of the machine in use that would not come back from
/// S3, and each that comes back and how; the count of the first.
///
/// What comes back: the processors (the handover's entry, then the
/// others started again), the interrupt controllers and timers, and
/// every virtio device, NVMe and AHCI controller, xHCI controller and
/// IOMMU (stopped for the handover, set up again by the fresh kernel as
/// at boot: USB devices are found again, as if plugged in), the QEMU and
/// Bochs standard VGA's mode (its DISPI registers, restored), and any
/// function no driver took (nothing of it is in use). What does not: a
/// display the screen is on whose mode nothing sets again (no driver of
/// gala's knows it), a PCI function another driver took (a test's).
fn cannot_come_back(screen: Option<u64>) -> usize {
    let mut n = 0;
    let mut say = |what: core::fmt::Arguments| {
        n += 1;
        warn!("acpi: S3: {what}: cannot come back from sleep");
    };
    crate::arch::pci::for_each(|f| {
        let driver = crate::arch::pci::claimed(f.address);
        let holds_screen = screen.is_some_and(|fb| {
            (0..6).any(|i| f.memory_bar(i).is_some_and(|b| fb >= b && fb < b + 0x1000_0000))
        });
        let how = match driver {
            Some(
                d @ ("virtio-net"
                | "virtio-blk"
                | "virtio-gpu"
                | "virtio-input"
                | "virtio-sound"
                | "virtio-console (the event stream)"
                | "ahci"
                | "nvme"
                | "xhci"
                | "iommu"),
            ) => Some(d),
            Some(d) => {
                say(format_args!(
                    "{} ({:04x}:{:04x}, taken by {d}): its driver does not stop it for a handover",
                    f.address, f.vendor, f.device
                ));
                None
            }
            None if f.class == 0x03 && holds_screen => {
                if (f.vendor, f.device) == (0x1234, 0x1111) {
                    Some(
                        "the screen (standard VGA: its mode set again through its DISPI registers)",
                    )
                } else {
                    say(format_args!(
                        "the screen at {} ({:04x}:{:04x}): nothing sets its mode again after a sleep (no driver of gala's knows it)",
                        f.address, f.vendor, f.device
                    ));
                    None
                }
            }
            None => None,
        };
        if let Some(how) = how {
            info!(
                "acpi: S3: {} ({:04x}:{:04x}) {how}: comes back (set up again after the wake)",
                f.address, f.vendor, f.device
            );
        }
    });
    n
}

/// The dump's line.
pub(super) fn dump() {
    let (asked, refused, entered) = (
        ASKED.load(Ordering::Relaxed),
        REFUSED.load(Ordering::Relaxed),
        ENTERED.load(Ordering::Relaxed),
    );
    if asked > 0 {
        info!(
            "statedump: acpi: sleep (S3) asked {asked} time(s), refused {refused}, SLP_EN written {entered}"
        );
    }
}
