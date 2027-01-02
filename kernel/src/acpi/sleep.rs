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
//! back, which refuses the sleep, then `\_TTS(3)`), later `prepare` (the
//! wake devices armed, then `\_PTS(3)`, once the programs are stopped);
//! `abandon` (the devices disarmed, `\_WAK(3)` and `\_TTS(0)`) when the
//! handover is refused after that. With interrupts off at the point of no
//! return, `enter`: the waking vector, the wake sources (the wake GPEs'
//! enables, PM1's PWRBTN_EN and, for the earliest wake timer, the RTC's
//! alarm and RTC_EN), WAK_STS cleared, SLP_TYP, then SLP_TYP with
//! SLP_EN. After the wake, `wake_source` (before ACPI mode: what woke the
//! machine, from PM1 status and GPE0 status), then `woke` (`\_WAK(3)`,
//! the GPE that woke it named by its device's `_PRW`, the devices
//! disarmed, `\_TTS(0)`).
//!
//! Wake sources (ACPI 6.5 4.8.2.1.1, 7.3.13 `_PRW`, 7.3.1 `_DSW`): the
//! fixed power button always (its PWRBTN_EN, where the FADT does not
//! make it a control-method device); each device with a `_PRW` that
//! wakes from S3 and is one whose wake Windows arms unasked (lids, power
//! and sleep buttons, keyboards and mice): its power resources turned on
//! (`_ON`), `_DSW(1, 3, 3)` (else `_PSW(1)`), its GPE's enable set and
//! every other GPE's cleared; the RTC's alarm for the earliest wake
//! timer (NtSetTimer's ResumeTimer) within a day, with PM1's RTC_EN.
//! SetSuspendState's bWakeupEventsDisabled arms none of them but the
//! power button.

use super::power;
use super::{Aml, ErrorLine, log_errors};
use crate::boot::acpi::{Facs, Fadt, Register};
use crate::sync::IrqMutex;
use crate::{info, warn};
use aml::Value;
use aml::power::{WakeEvent, WakeMethod};
use core::fmt::Write;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

/// Sleeps asked, refused, and entered (the dump).
static ASKED: AtomicU64 = AtomicU64::new(0);
static REFUSED: AtomicU64 = AtomicU64::new(0);
static ENTERED: AtomicU64 = AtomicU64::new(0);

/// The cause of the sleep asked and not yet taken by the boot thread.
static PENDING: IrqMutex<Option<&'static str>> = IrqMutex::named("acpi.sleep", None);
/// The sleep asked disables the wake events (SetSuspendState's
/// bWakeupEventsDisabled).
static WAKES_DISABLED: AtomicBool = AtomicBool::new(false);
/// Whether the machine offers S3 (`note_offered`, at boot): None before
/// the AML is read.
static OFFERED: IrqMutex<Option<Result<(), &'static str>>> =
    IrqMutex::named("acpi.sleep.offered", None);

/// The most GPEs a wake plan names (GPE0's first 256).
const WAKE_GPES: usize = 256;

/// The GPEs `prepare` armed for the sleep under way, a bit each, which
/// `enter` enables (and no other).
static ARMED_GPES: IrqMutex<[u8; WAKE_GPES / 8]> =
    IrqMutex::named("acpi.sleep.gpes", [0; WAKE_GPES / 8]);

/// What woke the machine (the woken kernel's `wake_source`, named further
/// by `woke`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WokenBy {
    Rtc,
    PowerButton,
    SleepButton,
    /// A GPE, and the kind of the device whose `_PRW` names it (once the
    /// AML is read; None: no device of a kind gala arms).
    Gpe(u16, Option<&'static str>),
    Unknown,
}

impl WokenBy {
    /// A person's wake (Windows sends PBT_APMRESUMESUSPEND at once): the
    /// power or sleep button, a lid, a keyboard or a mouse.
    pub fn person(self) -> bool {
        matches!(self, WokenBy::PowerButton | WokenBy::SleepButton | WokenBy::Gpe(_, Some(_)))
    }
}

impl core::fmt::Display for WokenBy {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            WokenBy::Rtc => f.write_str("the RTC alarm"),
            WokenBy::PowerButton => f.write_str("the power button"),
            WokenBy::SleepButton => f.write_str("the sleep button"),
            WokenBy::Gpe(n, Some(kind)) => write!(f, "{kind} (GPE {n:#04x})"),
            WokenBy::Gpe(n, None) => write!(f, "GPE {n:#04x}"),
            WokenBy::Unknown => f.write_str("a source not known"),
        }
    }
}

static WOKEN_BY: IrqMutex<Option<WokenBy>> = IrqMutex::named("acpi.sleep.woken", None);

/// What woke the machine, in the kernel a wake started (None: this kernel
/// did not wake from S3).
pub fn woken_by() -> Option<WokenBy> {
    *WOKEN_BY.lock()
}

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
    pm1_evt_len: u8,
    gpe0: Option<Register>,
    gpe0_len: u8,
    /// The power button is the fixed one (FADT PWR_BUTTON clear).
    fixed_button: bool,
    /// RTC_STS and RTC_EN are in PM1 (FADT FIX_RTC clear).
    rtc_in_pm1: bool,
}

static PLAN: IrqMutex<Option<Plan>> = IrqMutex::named("acpi.sleep.plan", None);

/// PM1 status's and enable's PWRBTN, SLPBTN and RTC bits (4.8.3.1).
#[cfg(target_arch = "x86_64")]
const PWRBTN: u64 = 1 << 8;
#[cfg(target_arch = "x86_64")]
const SLPBTN: u64 = 1 << 9;
#[cfg(target_arch = "x86_64")]
const RTC: u64 = 1 << 10;
/// FADT flags' FIX_RTC: the RTC's wake status is not in PM1 (5.2.9).
const FIX_RTC: u32 = 1 << 6;
/// The sleep state a wake device is armed for, and the device state it
/// is told it goes to (`_DSW`'s second and third arguments: S3, D3).
const SLEEP_STATE: u8 = 3;
const DEVICE_STATE: u8 = 3;
/// The RTC's alarm names a time of day: a wake timer a day or more away
/// is not armed (the FADT's day-of-month alarm is not used).
#[cfg(target_arch = "x86_64")]
const ALARM_MAX_S: u64 = 86_399;
/// The nearest the alarm is set (in the RTC's whole seconds: 1 to 2 s
/// from now): SLP_EN must come before it.
#[cfg(target_arch = "x86_64")]
const ALARM_MIN_S: u64 = 2;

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

/// `cause` asks to sleep (`wakes_disabled`: SetSuspendState's
/// bWakeupEventsDisabled): the boot thread is asked to (it owns
/// handovers, and a sleep is one). Err(why) when it cannot be asked.
pub fn request(cause: &'static str, wakes_disabled: bool) -> Result<(), &'static str> {
    let n = ASKED.fetch_add(1, Ordering::Relaxed) + 1;
    WAKES_DISABLED.store(wakes_disabled, Ordering::Relaxed);
    info!("acpi: sleep (S3) asked by {cause} (asked {n} time(s) this boot)");
    #[cfg(target_arch = "aarch64")]
    if let Err(why) = crate::arch::psci::system_suspend() {
        return Err(refused(cause, why));
    }
    if !cfg!(target_arch = "x86_64") {
        return Err(refused(cause, "this architecture has no sleep yet"));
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

/// Whether the machine offers S3 (`offered`), noted for `wake_timers`
/// (at boot, once the AML is read).
pub(super) fn note_offered(
    it: &mut Aml,
    fadt: Option<Fadt>,
    facs: bool,
) -> Result<(), &'static str> {
    let r = offered(it, fadt, facs);
    *OFFERED.lock() = Some(r);
    r
}

/// Whether a wake timer can wake this machine from sleep: it sleeps (S3),
/// and its RTC wakes it through PM1 (not hardware-reduced, FIX_RTC
/// clear). Err(why not).
pub fn wake_timers() -> Result<(), &'static str> {
    #[cfg(target_arch = "aarch64")]
    crate::arch::psci::system_suspend()?;
    if !cfg!(target_arch = "x86_64") {
        return Err("this architecture has no sleep yet");
    }
    match *OFFERED.lock() {
        Some(Ok(())) => {}
        Some(Err(why)) => return Err(why),
        None => return Err("the firmware's sleep states are not read yet"),
    }
    let Some(f) = super::fadt() else { return Err("no FADT") };
    if f.hardware_reduced() {
        return Err("a hardware-reduced machine: no RTC_EN in PM1");
    }
    if f.flags & FIX_RTC != 0 {
        return Err("the FADT says the RTC's wake is not in PM1 (FIX_RTC)");
    }
    Ok(())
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
        pm1_evt_len: fadt.pm1_evt_len,
        gpe0: fadt.gpe0,
        gpe0_len: fadt.gpe0_len,
        fixed_button: fadt.flags & Fadt::PWR_BUTTON == 0,
        rtc_in_pm1: fadt.flags & FIX_RTC == 0,
    });
    tell(it, "\\_TTS", 3);
    info!("acpi: S3: begun ({} us)", us());
    Ok(())
}

/// The wake devices armed, then `\_PTS(3)` (on the acpi thread), once
/// the programs are stopped.
pub(super) fn prepare(it: &mut Aml) {
    let disabled = WAKES_DISABLED.load(Ordering::Relaxed);
    let gpes = wake_devices(it, Some(disabled));
    *ARMED_GPES.lock() = gpes;
    tell(it, "\\_PTS", 3);
}

/// The sleep will not happen after `begin` (and `prepare` when `pts`):
/// the wake devices disarmed, `\_WAK(3)` undoes `\_PTS`, then `\_TTS(0)`
/// (7.3.7: OSPM calls `\_WAK` when it aborts a sleep after `\_PTS`).
pub(super) fn abandon(it: &mut Aml, pts: bool) {
    PLAN.lock().take();
    if pts {
        let _ = wake_devices(it, None);
        wak(it);
    }
    tell(it, "\\_TTS", 0);
}

/// After the wake (on the woken kernel's acpi thread): `\_WAK(3)`, the
/// GPE that woke the machine named by its device, the wake devices
/// disarmed, then `\_TTS(0)`.
pub(super) fn woke(it: &mut Aml) {
    wak(it);
    let _ = wake_devices(it, None);
    tell(it, "\\_TTS", 0);
}

/// The ids of the devices whose wake is armed (Windows arms a lid's, the
/// power and sleep buttons', keyboards' and mice's unasked), and what
/// each is: all of them a person's.
const WAKE_KINDS: &[(&[u8], &str)] = &[
    (b"PNP0C0D", "the lid"),
    (b"PNP0C0C", "a power button"),
    (b"PNP0C0E", "a sleep button"),
    (b"PNP0303", "a keyboard"),
    (b"PNP030B", "a keyboard"),
    (b"PNP0F03", "a mouse"),
    (b"PNP0F13", "a mouse"),
];

fn wake_kind(it: &mut Aml, dev: aml::NodeId) -> Option<&'static str> {
    WAKE_KINDS.iter().find(|(id, _)| it.has_id(dev, id).unwrap_or(false)).map(|&(_, what)| what)
}

/// Every device with a `_PRW`: `arm` Some(disabled) arms those that wake
/// from S3 and are of a kind gala arms (unless `disabled`, the wake
/// events disabled): their power resources on, `_DSW(1, 3, 3)` or
/// `_PSW(1)`; the GPEs armed, a bit each. None disarms the same devices
/// (`_DSW(0, 0, 0)` or `_PSW(0)`) and, in a kernel a GPE woke, names the
/// device whose `_PRW` it is. Each logged.
fn wake_devices(it: &mut Aml, arm: Option<bool>) -> [u8; WAKE_GPES / 8] {
    let mut gpes = [0u8; WAKE_GPES / 8];
    let before = it.error_count;
    let devices = match it.wake_devices() {
        Ok(d) => d,
        Err(e) => {
            warn!("acpi: S3: the wake devices cannot be found: {}", ErrorLine(it, &e));
            return gpes;
        }
    };
    let woken = *WOKEN_BY.lock();
    for dev in devices {
        let mut name = super::Line::new();
        let _ = write!(name, "{}", it.ns.path(dev));
        let path = name.as_str();
        let w = match it.wake_info(dev) {
            Ok(Some(w)) => w,
            Ok(None) => continue,
            Err(e) => {
                warn!("acpi: S3: wake: {path}'s _PRW cannot be read: {}", ErrorLine(it, &e));
                continue;
            }
        };
        let kind = wake_kind(it, dev);
        if let (None, Some(WokenBy::Gpe(n, None)), WakeEvent::Gpe(g)) = (arm, woken, w.event)
            && u32::from(n) == g
        {
            let named = WokenBy::Gpe(n, kind);
            info!("wake: GPE {n:#04x} woke the machine: {path}'s (_PRW): {named}");
            *WOKEN_BY.lock() = Some(named);
        }
        if arm == Some(true) {
            info!("acpi: S3: wake: {path}: not armed (wake events disabled)");
            continue;
        }
        if w.deepest < SLEEP_STATE {
            if arm.is_some() {
                info!("acpi: S3: wake: {path}: wakes from S{} at most: not armed", w.deepest);
            }
            continue;
        }
        let Some(kind) = kind else {
            if arm.is_some() {
                info!(
                    "acpi: S3: wake: {path}: not armed (gala arms lids, buttons, keyboards and mice, as Windows does unasked)"
                );
            }
            continue;
        };
        let gpe = match w.event {
            WakeEvent::Gpe(g) if (g as usize) < WAKE_GPES => g as u16,
            WakeEvent::Gpe(g) => {
                warn!("acpi: S3: wake: {path}: GPE {g:#x} is beyond the first 256: not armed");
                continue;
            }
            WakeEvent::Block { device, index } => {
                warn!(
                    "acpi: S3: wake: {path}: its GPE is {index} of the GPE block device {}, which gala does not read: not armed",
                    it.ns.path(device)
                );
                continue;
            }
        };
        let enable = arm.is_some();
        let mut on = super::Line::new();
        if enable {
            for &r in &w.resources {
                match it.power_resource_on(r) {
                    Ok(true) => {
                        let _ = write!(on, "; {} on (_ON)", it.ns.path(r));
                    }
                    Ok(false) => {
                        let _ = write!(on, "; {} not a power resource with _ON", it.ns.path(r));
                    }
                    Err(e) => warn!(
                        "acpi: S3: wake: {path}: power resource {}'s _ON failed: {}",
                        it.ns.path(r),
                        ErrorLine(it, &e)
                    ),
                }
            }
        }
        let (s, d) = if enable { (SLEEP_STATE, DEVICE_STATE) } else { (0, 0) };
        let method = match it.set_wake(dev, enable, s, d) {
            Ok(WakeMethod::Dsw) => "_DSW",
            Ok(WakeMethod::Psw) => "_PSW",
            Ok(WakeMethod::None) => "",
            Err(e) => {
                warn!(
                    "acpi: S3: wake: {path}: _DSW/_PSW({}) failed: {}",
                    u8::from(enable),
                    ErrorLine(it, &e)
                );
                continue;
            }
        };
        let mut told = super::Line::new();
        let _ = match (method, enable) {
            ("", _) => Ok(()),
            ("_DSW", true) => write!(told, "_DSW(1, {s}, {d}) evaluated"),
            ("_DSW", false) => told.write_str("_DSW(0, 0, 0) evaluated"),
            (m, e) => write!(told, "{m}({}) evaluated", u8::from(e)),
        };
        let told = told.as_str();
        if enable {
            gpes[usize::from(gpe / 8)] |= 1 << (gpe % 8);
            info!(
                "acpi: S3: wake: {path} armed ({kind}): GPE {gpe:#04x}, from S{}{} ({})",
                w.deepest,
                on.as_str(),
                if told.is_empty() { "neither _DSW nor _PSW" } else { told }
            );
        } else if !told.is_empty() {
            info!("acpi: wake: {path} disarmed ({told})");
        }
    }
    log_errors(it, before);
    gpes
}

#[cfg(target_arch = "x86_64")]
fn reg_read(r: Register, offset: u64, bits: u8) -> u64 {
    power::read(Register { address: r.address + offset, ..r }, bits).unwrap_or(0)
}

#[cfg(target_arch = "x86_64")]
fn reg_write(r: Register, offset: u64, bits: u8, value: u64) {
    let _ = power::write(Register { address: r.address + offset, ..r }, bits, value);
}

/// The woken kernel, before ACPI mode and before the events are enabled
/// (which clears their status): what woke the machine, from PM1 status
/// (WAK_STS with RTC_STS, PWRBTN_STS or SLPBTN_STS) and GPE0 status
/// (a GPE `woke` names by its device), logged; the RTC's alarm that a
/// wake timer set is cleared. The power button's status that woke the
/// machine is not a press: the events' start clears it unseen.
#[cfg(target_arch = "x86_64")]
#[cfg_attr(not(metal), allow(dead_code))]
pub(super) fn wake_source(f: &Fadt) {
    let mut pm1 = 0u64;
    let mut line = super::Line::new();
    for (name, evt) in [("PM1a", f.pm1a_evt), ("PM1b", f.pm1b_evt)] {
        let Some(evt) = evt else { continue };
        let s = reg_read(evt, 0, 16);
        pm1 |= s;
        let mut bits = super::Line::new();
        for (bit, text) in
            [(WAK_STS, "WAK_STS"), (RTC, "RTC_STS"), (PWRBTN, "PWRBTN_STS"), (SLPBTN, "SLPBTN_STS")]
        {
            if s & bit != 0 {
                let _ = write!(bits, "{}{text}", if bits.len == 0 { "" } else { ", " });
            }
        }
        let _ = write!(
            line,
            "{}{name} status {s:#06x}: {}",
            if line.len == 0 { "" } else { "; " },
            if bits.len == 0 { "none of the wake bits" } else { bits.as_str() }
        );
    }
    let mut gpe = None;
    if let Some(g) = f.gpe0 {
        let half = u64::from(f.gpe0_len / 2);
        let mut set = super::Line::new();
        for i in 0..half.min((WAKE_GPES / 8) as u64) {
            // The enables are lost with the sleep (the chipset is reset):
            // a status bit alone says which GPE woke the machine.
            let st = reg_read(g, i, 8);
            for bit in (0..8).filter(|b| st & 1 << b != 0) {
                let n = (i * 8 + bit) as u16;
                gpe.get_or_insert(n);
                let _ = write!(set, "{}{n:#04x}", if set.len == 0 { "" } else { ", " });
            }
        }
        let _ = write!(line, "; GPE0 status: {}", if set.len == 0 { "none" } else { set.as_str() });
    }
    let by = if pm1 & RTC != 0 {
        WokenBy::Rtc
    } else if pm1 & PWRBTN != 0 {
        WokenBy::PowerButton
    } else if pm1 & SLPBTN != 0 {
        WokenBy::SleepButton
    } else if let Some(n) = gpe {
        WokenBy::Gpe(n, None)
    } else {
        WokenBy::Unknown
    };
    *WOKEN_BY.lock() = Some(by);
    info!("wake: the wake source: {by} ({})", line.as_str());
    if crate::arch::refclock::rtc_clear_alarm() {
        info!("wake: the RTC's alarm (a wake timer's) cleared");
    }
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
    arm_wake_sources(&plan);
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

/// At the point of no return: the wake GPEs `prepare` armed enabled (and
/// every other GPE disabled), their status and PM1's cleared, PM1's
/// enables set to the power button's PWRBTN_EN (the fixed one) and, for
/// the earliest wake timer within a day, the RTC's alarm and RTC_EN;
/// what is armed logged in one line.
#[cfg(target_arch = "x86_64")]
fn arm_wake_sources(plan: &Plan) {
    let disabled = WAKES_DISABLED.load(Ordering::Relaxed);
    let armed = *ARMED_GPES.lock();
    let mut gpes = super::Line::new();
    if let Some(g) = plan.gpe0 {
        let half = u64::from(plan.gpe0_len / 2);
        for i in 0..half {
            let en = armed.get(i as usize).copied().unwrap_or(0);
            reg_write(g, half + i, 8, u64::from(en));
            reg_write(g, i, 8, 0xff);
            for bit in (0..8).filter(|b| en & 1 << b != 0) {
                let _ =
                    write!(gpes, "{}{:#04x}", if gpes.len == 0 { "" } else { ", " }, i * 8 + bit);
            }
        }
    }
    let timers = crate::nt::timer::earliest_resume();
    let mut alarm = super::Line::new();
    let mut pm1_en = if plan.fixed_button { PWRBTN } else { 0 };
    match timers {
        None => {
            let _ = alarm.write_str("no wake timer");
        }
        Some((_, n)) if disabled => {
            let _ = write!(alarm, "{n} wake timer(s) not armed");
        }
        Some((due, n)) if plan.rtc_in_pm1 => {
            let now = crate::time::system_time();
            // The RTC's second under way is part gone: the alarm at its
            // count + N comes N - 1 to N s from now, so one more second
            // keeps the wake from coming before the timer is due.
            let secs = (due.saturating_sub(now).div_ceil(10_000_000) + 1).max(ALARM_MIN_S);
            if secs > ALARM_MAX_S {
                let _ = write!(
                    alarm,
                    "the wake timer due in {secs} s not armed (the RTC's alarm reaches a day)"
                );
            } else if let Some((h, m, sec)) = crate::arch::refclock::rtc_set_alarm(secs as u32) {
                pm1_en |= RTC;
                let _ = write!(
                    alarm,
                    "the RTC alarm at {h:02}:{m:02}:{sec:02} (in {secs} s, the earliest of {n} wake timer(s); PM1 RTC_EN)"
                );
            } else {
                let _ = alarm.write_str("the RTC is updating: the wake timer not armed");
            }
        }
        Some((_, n)) => {
            let _ = write!(alarm, "{n} wake timer(s) not armed (the RTC's wake is not in PM1)");
        }
    }
    let half = u64::from(plan.pm1_evt_len / 2);
    for evt in [plan.pm1a_evt, plan.pm1b_evt].into_iter().flatten() {
        reg_write(evt, 0, 16, PWRBTN | SLPBTN | RTC);
        reg_write(evt, half, 16, pm1_en);
    }
    let button = if !plan.fixed_button {
        "the power button is a device's"
    } else if disabled {
        "the power button alone"
    } else {
        "the power button (PM1 PWRBTN_EN)"
    };
    let mut line = super::Line::new();
    let _ = write!(line, "{button}");
    if gpes.len != 0 {
        let _ = write!(line, ", GPEs {}", gpes.as_str());
    }
    if disabled {
        let _ = write!(line, " (wake events disabled: {})", alarm.as_str());
    } else if pm1_en & RTC != 0 {
        let _ = write!(line, ", {}", alarm.as_str());
    } else {
        let _ = write!(line, "; {}", alarm.as_str());
    }
    info!("acpi: S3: wake sources: {}", line.as_str());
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
