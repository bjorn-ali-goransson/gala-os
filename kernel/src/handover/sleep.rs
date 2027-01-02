//! Sleep (S3) as a kernel handover through the firmware (ROADMAP HW step
//! 5 (i); ARCHITECTURE "Sleep (S3)").
//!
//! The boot thread, which owns handovers, takes a sleep `acpi::sleep`
//! was asked for: the acpi thread's first step (`\_S3`, the FACS, every
//! driver that could not come back, `\_TTS(3)`), PBT_APMSUSPEND to every
//! top-level window (up to two seconds for the programs to take it, as
//! Windows gives them), then the handover to this kernel's own file as
//! any (`go_for`, `Purpose::Sleep`): the programs carried, the record
//! written with a SLEEP section (the waking stub's page, every PCI
//! function's header, the standard VGA's mode), `\_PTS(3)` once nothing
//! runs any more (`prepared`), and instead of the jump the machine put to
//! sleep (`arch::handover::quiesce_and_sleep`). A refusal on the way
//! (`\_S3`, a driver, a program) leaves the machine on, with `\_WAK(3)`
//! after a `\_PTS(3)` and `\_TTS(0)`, the reason logged and answered to
//! a program waiting in NtInitiatePowerAction.
//!
//! The woken kernel, a fresh copy started from the record: `wake_early`
//! (before it draws: the PCI headers and the display's mode back, and how
//! far the waking stub got), `clock` (the clock goes on by the sleep's
//! length: the TSC's if it counted on through the sleep and agrees with
//! the RTC, else the RTC's), `after_acpi` (`\_WAK(3)`, `\_TTS(0)`), and
//! `after_programs` (PBT_APMRESUMEAUTOMATIC).

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use super::record::{Writer, tag};
use super::{Purpose, version};
use crate::acpi::Request;
use crate::arch::sleep::{self as machine, StubState};
use crate::boot::BootInfo;
use crate::cmdline::Cmdline;
use crate::mm::heap::AllocError;

/// WM_POWERBROADCAST's events (winuser.h).
const PBT_APMSUSPEND: u64 = 0x4;
const PBT_APMRESUMEAUTOMATIC: u64 = 0x12;
/// How long the programs have to take PBT_APMSUSPEND (Windows gives an
/// application two seconds to answer it before it sleeps).
const SUSPEND_NOTICE_MS: u64 = 2000;
/// CR4.LA57: 5-level paging, which the waking entry's tables are not.
const CR4_LA57: u64 = 1 << 12;
/// STATUS_NOT_SUPPORTED: what a program waiting for a refused sleep gets.
const NOT_SUPPORTED: crate::nt::status::NtStatus = crate::nt::status::NtStatus::NOT_SUPPORTED;

/// When the boot thread took the sleep (raw monotonic ns).
static ASKED_AT: AtomicU64 = AtomicU64::new(0);
/// Whether `\_PTS(3)` was called for the sleep under way.
static PTS: AtomicBool = AtomicBool::new(false);
/// What asked for the sleep under way.
static CAUSE: crate::sync::IrqMutex<&'static str> = crate::sync::IrqMutex::named("sleep.cause", "");
/// Whether the sleep record is on the disk (to clear when the sleep is
/// refused after `prepared`, or the wake is done).
static RECORDED: AtomicBool = AtomicBool::new(false);
/// `waketest` (kernel command line): the woken kernel stops as if its
/// power went once it has marked the disk's record, unless the record is
/// of a sleep taken after a boot found a wake unfinished (so the test's
/// next boot, which reports it, sleeps and wakes to the end).
pub static WAKE_TEST: AtomicBool = AtomicBool::new(false);

fn ms_since_asked() -> u64 {
    crate::time::raw_monotonic_ns().saturating_sub(ASKED_AT.load(Ordering::Relaxed)) / 1_000_000
}

/// The sleep `cause` asked for (the boot thread). Returns only when the
/// machine did not sleep (refused before the point of no return): the
/// programs run on in this kernel.
pub fn sleep(info: &BootInfo, cmdline: &Cmdline, cause: &'static str) {
    ASKED_AT.store(crate::time::raw_monotonic_ns(), Ordering::Relaxed);
    PTS.store(false, Ordering::Relaxed);
    *CAUSE.lock() = cause;
    info!("sleep: S3 asked by {cause}: a handover to this kernel through the firmware");
    let screen = info.framebuffer_facts.map(|f| f.phys);
    if crate::acpi::sleep_step(Request::SleepBegin { cause, screen }).is_err() {
        // `begin` logged the refusal.
        crate::nt::power::sleep_refused(NOT_SUPPORTED);
        return;
    }
    let refuse = |why: &'static str| {
        let _ = crate::acpi::sleep_step(Request::SleepAbandon { pts: PTS.load(Ordering::Relaxed) });
        clear_record("the sleep was refused");
        crate::acpi::sleep::refuse(cause, why);
        crate::nt::power::sleep_refused(NOT_SUPPORTED);
    };
    if crate::arch::cpu::read_cr4() & CR4_LA57 != 0 {
        return refuse("5-level paging is on (the waking entry builds 4-level tables)");
    }
    let Some(wake) = machine::wake_pages(info.memory_map.iter()) else {
        return refuse(
            "fewer than 8 usable pages below 1 MiB (the waking entry's 4 and the processors' trampoline's 4)",
        );
    };
    let windows = crate::nt::desktop::power_broadcast(PBT_APMSUSPEND);
    if windows > 0 {
        let until = crate::time::raw_monotonic_ns() + SUSPEND_NOTICE_MS * 1_000_000;
        while crate::nt::desktop::broadcast_waiting() && crate::time::raw_monotonic_ns() < until {
            crate::sched::sleep_ms(10);
        }
        if crate::nt::desktop::broadcast_waiting() {
            warn!(
                "sleep: PBT_APMSUSPEND to {windows} window(s): not all taken within {SUSPEND_NOTICE_MS} ms; going on (as Windows does)"
            );
        } else {
            info!(
                "sleep: PBT_APMSUSPEND to {windows} window(s), taken ({} ms after the request)",
                ms_since_asked()
            );
        }
    }
    info!(
        "sleep: the handover begins ({} ms after the request); the waking entry at {:#x}",
        ms_since_asked(),
        wake.stub()
    );
    let e = super::go_for(info, cmdline, Purpose::Sleep { wake: wake.0 });
    warn!("sleep: the handover did not happen: {e:?}");
    refuse(match e {
        super::HandoverError::Refused(_) => "the programs cannot be carried (see above)",
        super::HandoverError::Incompatible(_) => "the kernel's record is refused (see above)",
        _ => "the handover failed (see above)",
    });
    if windows > 0 {
        crate::nt::desktop::power_broadcast(PBT_APMRESUMEAUTOMATIC);
    }
}

/// The programs are stopped and the record written (`prepare_and_go`,
/// just before the point of no return): `\_PTS(3)`.
pub fn prepared() {
    let _ = crate::acpi::sleep_step(Request::SleepPrepare);
    PTS.store(true, Ordering::Relaxed);
    write_record();
    info!(
        "sleep: \\_PTS(3) called; the devices stop now ({} ms after the request)",
        ms_since_asked()
    );
}

/// The sleep's record on the disk (`crash`'s area), while the disk is
/// still up: when and why the sleep was entered, and that the wake has
/// reached nothing the disk saw yet. A boot that finds it says the wake
/// did not finish.
fn write_record() {
    let mut entered = crate::acpi::Line::new();
    let _ = core::fmt::Write::write_fmt(
        &mut entered,
        format_args!(
            "S3 entered, asked by {}, at {} s (the RTC's Unix time){}",
            *CAUSE.lock(),
            crate::arch::refclock::rtc_unix_seconds().unwrap_or(0),
            if crate::crash::wake_unfinished() {
                core::str::from_utf8(crate::crash::AFTER_FAILED).unwrap_or("")
            } else {
                ""
            }
        ),
    );
    let reached = b"the wake reached: nothing the disk saw (the woken kernel never mounted it: the serial port's `gala: wake:` lines and the firmware's log say how far it got)";
    match crate::crash::write_sleep(entered.as_str().as_bytes(), reached) {
        Ok(at) => {
            RECORDED.store(true, Ordering::Relaxed);
            info!(
                "sleep: record: on the disk (sector {at}): a wake that does not finish is told by the next boot"
            );
        }
        Err(why) => info!(
            "sleep: record: not written ({why}): a wake that does not finish leaves no record"
        ),
    }
}

/// The sleep's record, cleared (`why`), if it was written.
fn clear_record(why: &str) {
    if !RECORDED.swap(false, Ordering::Relaxed) {
        return;
    }
    match crate::crash::clear_sleep() {
        Ok(()) => info!("sleep: record: cleared ({why})"),
        Err(e) => warn!("sleep: record: not cleared ({why}): {e}"),
    }
}

/// Whether this kernel started from a sleep's record (woken, or entered
/// directly when the machine did not sleep).
pub fn from_sleep() -> bool {
    FROM_SLEEP.load(Ordering::Relaxed)
}

/// The disk is mounted in a kernel that started from a sleep, its own
/// sleep's record there (`entered`: its first line): the record now says
/// the wake reached the mount (what woke the machine, when); cleared if
/// the machine did not sleep. `waketest` stops the machine here.
pub fn record_mounted(entered: &[u8], after_failed: bool) {
    RECORDED.store(true, Ordering::Relaxed);
    if WOKE.lock().is_none() {
        clear_record("the machine did not sleep");
        return;
    }
    let mut reached = crate::acpi::Line::new();
    let ms =
        crate::time::raw_monotonic_ns().saturating_sub(WOKE_NS.load(Ordering::Relaxed)) / 1_000_000;
    let by = crate::acpi::sleep::woken_by();
    let none: &dyn core::fmt::Display = &"a source not read";
    let named: &dyn core::fmt::Display = by.as_ref().map_or(none, |b| b);
    let _ = core::fmt::Write::write_fmt(
        &mut reached,
        format_args!(
            "the wake reached: the woken kernel mounted the disk (woken by {named}; {ms} ms after it read the firmware), and not the programs' resume"
        ),
    );
    match crate::crash::write_sleep(entered, reached.as_str().as_bytes()) {
        Ok(at) => {
            info!("wake: record: the disk's (sector {at}) says the wake reached the disk's mount")
        }
        Err(why) => warn!("wake: record: not updated ({why})"),
    }
    if WAKE_TEST.load(Ordering::Relaxed) && !after_failed {
        warn!(
            "waketest: the woken kernel stops here as if its power went (the disk's record says how far the wake got)"
        );
        crate::arch::qemu::exit(crate::arch::qemu::QemuExitCode::Failure);
    }
}

/// Chipset registers past the header that the firmware's resume leaves
/// as the wake reset them, set again by the woken kernel (in the order
/// given): q35's MCH (8086:29c0), PCIEXBAR's high and low dwords (0x64,
/// 0x60: the MCFG's ECAM window and its enable), which SeaBIOS's resume
/// does not set again (it only uses the window itself): without it the
/// woken kernel has no extended configuration space; and q35's LPC
/// bridge (ICH9, 8086:2918), PMBASE (0x40) before ACPI_CNTL (0x44, its
/// ACPI_EN and SCI line) and the PIRQ routes (0x60 A-D, 0x68 E-H), which
/// the wake resets to no PM I/O decode and no route: without them the
/// woken kernel's PM1 and GPE registers read 0xffff (no wake source, no
/// SCI, a false "ACPI mode already on") and the links' `_CRS` say
/// disabled.
const CHIPSET_REGISTERS: &[((u16, u16), &[u16])] =
    &[((0x8086, 0x29c0), &[0x64, 0x60]), ((0x8086, 0x2918), &[0x40, 0x44, 0x60, 0x68])];

/// The SLEEP section: the waking stub's page; each PCI function's address
/// and header (`arch::pci::HEADER_DWORDS` dwords), in the order they were
/// found; the standard VGA's DISPI registers if it answers (a count, 0 or
/// `arch::sleep::DISPI_REGS`, then the registers); the chipset's
/// registers (`CHIPSET_REGISTERS`: a count, then address, offset and
/// value of each).
pub fn write_section(w: &mut Writer, stub: u64) -> Result<(), AllocError> {
    w.section(tag::SLEEP, version::writes(tag::SLEEP), 0)?;
    w.u64(stub)?;
    let mut count = 0u32;
    crate::arch::pci::for_each(|_| count += 1);
    w.u32(count)?;
    let mut failed = None;
    crate::arch::pci::for_each(|f| {
        if failed.is_some() {
            return;
        }
        let a = f.address;
        let header = crate::arch::pci::save_header(a);
        let written =
            w.u32(u32::from(a.bus) << 16 | u32::from(a.device) << 8 | u32::from(a.function));
        failed = written.err().or_else(|| header.iter().find_map(|&d| w.u32(d).err()));
    });
    if let Some(e) = failed {
        return Err(e);
    }
    let vga = {
        let mut found = false;
        crate::arch::pci::for_each(|f| found |= (f.vendor, f.device) == (0x1234, 0x1111));
        found
    };
    match vga.then(machine::dispi_save).flatten() {
        Some(regs) => {
            w.u32(machine::DISPI_REGS as u32)?;
            for r in regs {
                w.u32(u32::from(r))?;
            }
        }
        None => w.u32(0)?,
    }
    let mut chipset = [(0u32, 0u16, 0u32); 8];
    let mut n = 0;
    crate::arch::pci::for_each(|f| {
        for (_, offsets) in CHIPSET_REGISTERS.iter().filter(|(ids, _)| *ids == (f.vendor, f.device))
        {
            for &o in offsets.iter() {
                if let Some(slot) = chipset.get_mut(n) {
                    *slot = (packed(f.address), o, crate::arch::pci_config::read_u32(f.address, o));
                    n += 1;
                }
            }
        }
    });
    w.u32(n as u32)?;
    for &(at, offset, value) in &chipset[..n] {
        w.u32(at)?;
        w.u32(u32::from(offset))?;
        w.u32(value)?;
    }
    Ok(())
}

fn packed(a: crate::arch::pci::Address) -> u32 {
    u32::from(a.bus) << 16 | u32::from(a.device) << 8 | u32::from(a.function)
}

fn unpacked(at: u32) -> crate::arch::pci::Address {
    crate::arch::pci::Address { bus: (at >> 16) as u8, device: (at >> 8) as u8, function: at as u8 }
}

/// What the woken kernel found of the sleep (`wake_early`).
#[derive(Clone, Copy, Debug)]
struct Woke {
    stub: StubState,
}

static WOKE: crate::sync::IrqMutex<Option<Woke>> = crate::sync::IrqMutex::named("sleep.woke", None);
/// The clock (ns) when the woken kernel first looked at the firmware
/// (`woken`): the wake's time for LastWakeTime.
static WOKE_NS: AtomicU64 = AtomicU64::new(0);

/// Whether this kernel woke from S3 (the acpi module, before ACPI mode:
/// what woke the machine is read then); notes the wake's time.
pub fn woken() -> bool {
    let woke = WOKE.lock().is_some();
    if woke && WOKE_NS.load(Ordering::Relaxed) == 0 {
        WOKE_NS.store(crate::time::raw_monotonic_ns().max(1), Ordering::Relaxed);
    }
    woke
}

/// The interrupt time (100 ns units) at SLP_EN and at the wake, in a
/// kernel a wake started: CallNtPowerInformation's LastSleepTime and
/// LastWakeTime. (0, 0) in any other kernel (a later plain handover does
/// not carry them).
pub fn times() -> (u64, u64) {
    let Some(w) = *WOKE.lock() else { return (0, 0) };
    (w.stub.monotonic_ns / 100, WOKE_NS.load(Ordering::Relaxed) / 100)
}
/// Whether this kernel starts from a sleep's record (woken, or entered
/// directly when the machine did not sleep).
static FROM_SLEEP: AtomicBool = AtomicBool::new(false);

/// After the record is read, before anything draws or a driver probes:
/// how far the waking stub got, and (after a wake) every PCI function's
/// header and the display's mode as they were before the sleep.
pub fn wake_early(info: &BootInfo) {
    let Some(r) = &info.handover else { return };
    let Some(mut s) = r.record.section(tag::SLEEP) else { return };
    FROM_SLEEP.store(true, Ordering::Relaxed);
    let stub = s.u64();
    let state = machine::stub_state(info.hhdm_offset, stub);
    if state.reached == 0 {
        warn!(
            "wake: the machine did not sleep (the waking stub at {stub:#x} never ran): entered directly, as a plain handover"
        );
        return;
    }
    info!(
        "wake: woke from S3: the waking stub at {stub:#x} reached {} (TSC {:#x} at SLP_EN)",
        match state.reached {
            1 => "real mode only",
            2 => "protected mode only",
            3 => "long mode only",
            _ => "the handover's trampoline",
        },
        state.tsc
    );
    *WOKE.lock() = Some(Woke { stub: state });
    let count = s.u32();
    let (mut restored, mut gone) = (0u32, 0u32);
    for _ in 0..count {
        let at = s.u32();
        let mut header = [0u32; crate::arch::pci::HEADER_DWORDS];
        for d in header.iter_mut() {
            *d = s.u32();
        }
        let a = unpacked(at);
        match crate::arch::pci::restore_header(a, &header) {
            crate::arch::pci::Restored::Done { command, bar0 } => {
                restored += 1;
                info!(
                    "wake: PCI {a} ({:04x}:{:04x}): header restored (the wake left command {command:#06x}, BAR0 {bar0:#x}; now {:#06x}, {:#x})",
                    header[0] as u16,
                    header[0] >> 16,
                    header[1] as u16,
                    header[4]
                );
            }
            crate::arch::pci::Restored::NotThere(ids) => {
                gone += 1;
                warn!(
                    "wake: PCI {a}: {ids:#010x} answers, not {:#010x} as before the sleep: not restored",
                    header[0]
                );
            }
        }
    }
    info!("wake: {restored} PCI function header(s) restored, {gone} not there");
    let regs = s.u32() as usize;
    if regs == machine::DISPI_REGS {
        let mut saved = [0u16; machine::DISPI_REGS];
        for r in saved.iter_mut() {
            *r = s.u32() as u16;
        }
        let (id, enabled) = machine::dispi_restore(&saved);
        info!(
            "wake: the standard VGA's mode set again: {}x{}x{} (DISPI id {id:#06x}, enable {enabled:#x})",
            saved[0], saved[1], saved[2]
        );
    }
    for _ in 0..s.u32() {
        let (a, offset, value) = (unpacked(s.u32()), s.u32() as u16, s.u32());
        let found = crate::arch::pci_config::read_u32(a, offset);
        crate::arch::pci_config::write_u32(a, offset, value);
        info!(
            "wake: PCI {a} chipset register {offset:#x}: {value:#x} set again (the wake left {found:#x}; now {:#x})",
            crate::arch::pci_config::read_u32(a, offset)
        );
    }
}

/// The record's clock for `time::resume` after a wake: the TSC's zero
/// moved so the clock goes on by the sleep's length. The TSC's own count
/// when it went on through the sleep (it did not restart, and agrees
/// with the RTC within `arch::sleep::RTC_SLACK_NS`), else the RTC's whole seconds
/// (a TSC the wake restarted), else nothing (no RTC: the clock goes on
/// from where it stopped). Unchanged when this kernel did not wake.
pub fn clock(clock: super::record::Clock) -> super::record::Clock {
    let Some(w) = *WOKE.lock() else { return clock };
    let hz = clock.counter_hz();
    if hz == 0 {
        return clock;
    }
    let tsc = crate::arch::cpu::cycles();
    let rtc = crate::arch::refclock::rtc_unix_seconds();
    let rtc_ns = match (rtc, w.stub.rtc) {
        (Some(now), before) if before != 0 && now >= before => Some((now - before) * 1_000_000_000),
        _ => None,
    };
    let ns_of = |cycles: u64| (u128::from(cycles) * 1_000_000_000 / u128::from(hz)) as u64;
    let cycles_of = |ns: u64| (u128::from(ns) * u128::from(hz) / 1_000_000_000) as u64;
    let counted = tsc.checked_sub(w.stub.tsc).map(ns_of);
    let slept = match machine::slept(counted, rtc_ns) {
        machine::Slept::Counted(c) => {
            match rtc_ns {
                Some(r) => info!(
                    "wake: the TSC counted on through the sleep: {} ms (the RTC: {} s); the clock keeps its zero",
                    c / 1_000_000,
                    r / 1_000_000_000
                ),
                None => warn!(
                    "wake: no RTC reading; the TSC says the sleep lasted {} ms: taken, the clock keeps its zero",
                    c / 1_000_000
                ),
            }
            return clock;
        }
        machine::Slept::ByRtc(r) => {
            info!(
                "wake: the TSC started again ({tsc:#x}, {:#x} at SLP_EN) or disagrees with the RTC: the clock goes on by the RTC's {} s",
                w.stub.tsc,
                r / 1_000_000_000
            );
            r
        }
        machine::Slept::Unknown => {
            warn!(
                "wake: the TSC started again and the RTC cannot be read: the clock goes on from SLP_EN, the sleep not counted"
            );
            0
        }
    };
    let now_ns = w.stub.monotonic_ns + slept;
    let zero = tsc.wrapping_sub(cycles_of(now_ns));
    super::record::Clock::new(
        hz,
        zero,
        clock.ticks(),
        clock.monotonic_ns(),
        clock.boot_system_time(),
        clock.timer_hz(),
    )
}

/// After the AML is loaded: `\_WAK(3)` and `\_TTS(0)` for a sleep's
/// record (woken, or entered directly after `\_PTS(3)`).
pub fn after_acpi() {
    if !FROM_SLEEP.load(Ordering::Relaxed) {
        return;
    }
    let t = crate::time::raw_monotonic_ns();
    match crate::acpi::sleep_step(Request::Woke) {
        Ok(()) => info!(
            "wake: \\_WAK(3) and \\_TTS(0) called ({} ms after this kernel's clock started again)",
            t / 1_000_000
        ),
        Err(why) => warn!("wake: \\_WAK(3) not called: {why}"),
    }
}

/// After the AML is loaded: the kernel's own file, kept from the
/// bootloader's memory for a sleep's handover (`take_back_boot_memory`),
/// freed when the machine offers no S3 and no `handover=` wants it
/// (`wanted`).
pub fn keep_kernel_file(info: &mut BootInfo, wanted: bool) {
    let Some(file) = info.kernel_file else { return };
    let why = match crate::acpi::sleep_step(Request::SleepOffered) {
        Ok(()) => {
            info!(
                "sleep: the machine offers S3: the kernel's file ({} KiB) kept for it",
                file.len() / 1024
            );
            return;
        }
        Err(why) => why,
    };
    if wanted {
        info!("sleep: the machine offers no S3 ({why}); the kernel's file kept for handover=");
        return;
    }
    let start = file.as_ptr() as u64 - info.hhdm_offset;
    info.kernel_file = None;
    match crate::mm::give_back_boot_memory(start, start + file.len() as u64) {
        Ok(pages) => info!(
            "sleep: the machine offers no S3 ({why}): the kernel's file freed ({pages} page(s))"
        ),
        Err(e) => {
            warn!("sleep: the machine offers no S3 ({why}); the kernel's file not freed: {e}")
        }
    }
}

/// After the programs are resumed: PBT_APMRESUMEAUTOMATIC to every
/// top-level window ("delivered every time the system resumes"), then
/// PBT_APMRESUMESUSPEND at once after a person's wake (the power button,
/// the lid, a keyboard), else at the first input (`nt::power::resumed`).
pub fn after_programs() {
    if !FROM_SLEEP.load(Ordering::Relaxed) {
        return;
    }
    let n = crate::nt::desktop::power_broadcast(PBT_APMRESUMEAUTOMATIC);
    let woke = WOKE.lock().is_some();
    info!(
        "wake: PBT_APMRESUMEAUTOMATIC to {n} window(s); the machine is {}",
        if woke { "awake again" } else { "on (it did not sleep)" }
    );
    // What woke it (texts of gala's own, no quote in them).
    let by = crate::acpi::sleep::woken_by();
    let none: &dyn core::fmt::Display = &"";
    let named: &dyn core::fmt::Display = by.as_ref().map_or(none, |b| b);
    crate::events::emit(
        crate::events::Category::Process,
        "woke",
        format_args!(r#""slept":{woke},"windows":{n},"by":"{named}""#),
    );
    clear_record("the wake is done: the programs resumed");
    if let (true, Some(by)) = (woke, by) {
        crate::nt::power::resumed(&by, by.person());
    }
}
