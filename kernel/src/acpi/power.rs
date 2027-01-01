//! ACPI's fixed hardware for power (ACPI 6.5: chapter 4's PM1 control
//! and status registers, the reset register and the sleep control
//! register; chapter 7's `\_TTS`, `\_PTS` and `\_Sx` objects; chapter
//! 16's "Transitioning from the Working to the Soft Off State"): ACPI
//! mode taken from the firmware at boot, S5 (soft off) entered for a
//! shutdown, the FADT's reset register for a restart.
//!
//! - **ACPI mode** (chapter 4, "Legacy/ACPI Select and the SCI
//!   Interrupt"; chapter 16, the OS's start-up): a machine whose PM1a_CNT
//!   has SCI_EN clear and whose FADT names SMI_CMD is handed over by
//!   writing ACPI_ENABLE to SMI_CMD; the OS then polls SCI_EN.
//!   Hardware-reduced machines have no such mode.
//! - **S5**: `\_TTS(5)` (called first on the way to any sleep state),
//!   then `\_PTS(5)`, then SLP_TYPa from `\_S5`'s package with SLP_EN
//!   written to PM1a_CNT and SLP_TYPb with SLP_EN to PM1b_CNT (WAK_STS
//!   cleared in PM1 status first); on a hardware-reduced machine SLP_TYP
//!   and SLP_EN go to SLEEP_CONTROL_REG instead. Every step is logged
//!   before it is taken: the line before the write is the last one a
//!   machine that turned off leaves.
//! - **Reset**: RESET_VALUE written to RESET_REG when the FADT says it
//!   works (RESET_REG_SUP), before the architecture's own ways.

use super::{Aml, ErrorLine, log_errors};
use crate::arch::firmware_io::{self, Refused};
use crate::boot::acpi::{Fadt, Register};
use crate::{info, warn};
use aml::Value;

/// PM1 control: SCI_EN (bit 0), SLP_TYP (bits 10-12), SLP_EN (bit 13).
const SCI_EN: u64 = 1;
const SLP_TYP_SHIFT: u64 = 10;
const SLP_TYP_MASK: u64 = 7 << SLP_TYP_SHIFT;
const SLP_EN: u64 = 1 << 13;
/// PM1 status: WAK_STS (bit 15), write 1 to clear.
const WAK_STS: u64 = 1 << 15;
/// The sleep control register: SLP_TYPx (bits 2-4), SLP_EN (bit 5).
const SLEEP_TYP_SHIFT: u64 = 2;
const SLEEP_EN: u64 = 1 << 5;
/// How long SCI_EN is waited for after ACPI_ENABLE.
const ACPI_ENABLE_MS: u64 = 1000;
/// How long the machine is given to turn off after SLP_EN.
const OFF_MS: u64 = 1000;

/// A register of `bits` bits at `r`'s address (`r.bits` is its block's).
pub(super) fn read(r: Register, bits: u8) -> Result<u64, Refused> {
    match r.space {
        Register::IO => firmware_io::io_read(r.address, bits),
        _ => firmware_io::memory_read(r.address, bits),
    }
}

pub(super) fn write(r: Register, bits: u8, value: u64) -> Result<(), Refused> {
    match r.space {
        Register::IO => firmware_io::io_write(r.address, bits, value),
        _ => firmware_io::memory_write(r.address, bits, value),
    }
}

/// `port 0x604` or `memory 0x...`.
struct At(Register);

impl core::fmt::Display for At {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let what = if self.0.space == Register::IO { "port" } else { "memory" };
        write!(f, "{what} {:#x}", self.0.address)
    }
}

/// Takes the machine into ACPI mode (SCI_EN set), logged; nothing on a
/// hardware-reduced machine or one without PM1a_CNT.
pub fn enable_acpi_mode(fadt: &Fadt) {
    if fadt.hardware_reduced() {
        return;
    }
    let Some(cnt) = fadt.pm1a_cnt else {
        warn!("acpi: no PM1a_CNT: ACPI mode not checked");
        return;
    };
    let sci_en = || read(cnt, 16).map(|v| v & SCI_EN != 0);
    match sci_en() {
        Ok(true) => {
            info!("acpi: ACPI mode already on (SCI_EN set)");
            return;
        }
        Ok(false) => {}
        Err(e) => {
            warn!("acpi: PM1a_CNT ({}) cannot be read ({e:?}): ACPI mode not checked", At(cnt));
            return;
        }
    }
    if fadt.smi_cmd == 0 || fadt.acpi_enable == 0 {
        warn!(
            "acpi: SCI_EN clear and no SMI_CMD/ACPI_ENABLE to hand ACPI mode over: the SCI stays the firmware's"
        );
        return;
    }
    if let Err(e) = firmware_io::io_write(u64::from(fadt.smi_cmd), 8, u64::from(fadt.acpi_enable)) {
        warn!("acpi: SMI_CMD {:#x} cannot be written ({e:?}): not in ACPI mode", fadt.smi_cmd);
        return;
    }
    let start = crate::time::raw_monotonic_ns();
    loop {
        let waited_us = (crate::time::raw_monotonic_ns() - start) / 1000;
        if sci_en() == Ok(true) {
            info!(
                "acpi: ACPI mode on: SMI_CMD {:#x} <- {:#x}, SCI_EN set after {waited_us} us",
                fadt.smi_cmd, fadt.acpi_enable
            );
            return;
        }
        if waited_us > ACPI_ENABLE_MS * 1000 {
            warn!(
                "acpi: SMI_CMD {:#x} <- {:#x}, and SCI_EN still clear after {ACPI_ENABLE_MS} ms: not in ACPI mode",
                fadt.smi_cmd, fadt.acpi_enable
            );
            return;
        }
        crate::sched::sleep_ms(1);
    }
}

/// `state`'s (`\_S5` or `\_S3`) SLP_TYPa and SLP_TYPb.
pub(super) fn sleep_types(it: &mut Aml, state: &str) -> Result<(u64, u64), &'static str> {
    let s3 = state == "\\_S3";
    let before = it.error_count;
    let r = it.evaluate(state, &mut []);
    log_errors(it, before);
    let package = match r {
        Ok(Some(Value::Package(p))) => p,
        Ok(Some(_)) if s3 => return Err("\\_S3 is not a package"),
        Ok(Some(_)) => return Err("\\_S5 is not a package"),
        Ok(None) if s3 => return Err("the firmware has no \\_S3 (sleep)"),
        Ok(None) => return Err("the firmware has no \\_S5 (soft off)"),
        Err(e) => {
            warn!("acpi: {state} cannot be read: {}", ErrorLine(it, &e));
            return Err(if s3 { "\\_S3 cannot be read" } else { "\\_S5 cannot be read" });
        }
    };
    let typ = |i: usize| package.get(i).and_then(Value::as_integer);
    match (typ(0), typ(1)) {
        (Some(a), Some(b)) => Ok((a & 7, b & 7)),
        _ if s3 => Err("\\_S3's package lacks SLP_TYPa and SLP_TYPb"),
        _ => Err("\\_S5's package lacks SLP_TYPa and SLP_TYPb"),
    }
}

/// Calls `\<name>(5)` when the firmware has it, logged.
fn notify_firmware(it: &mut Aml, name: &str) {
    let before = it.error_count;
    match it.evaluate(name, &mut [Value::Integer(5)]) {
        Ok(Some(_)) => info!("acpi: {name}(5) evaluated"),
        Ok(None) => info!("acpi: no {name}"),
        Err(e) => warn!("acpi: {name}(5) failed (going on to S5): {}", ErrorLine(it, &e)),
    }
    log_errors(it, before);
}

/// Enters S5 (on the acpi thread): returns only when the machine did not
/// turn off, with why. A hardware-reduced machine without a sleep
/// control register gets `\_TTS` and `\_PTS` and is left to the
/// architecture's own way (aarch64's PSCI SYSTEM_OFF).
pub fn enter_s5(it: &mut Aml, fadt: Option<Fadt>) -> &'static str {
    let Some(fadt) = fadt else { return "no FADT" };
    if !super::ready() {
        return "no AML loaded (\\_S5 unknown)";
    }
    let control = if fadt.hardware_reduced() { fadt.sleep_control } else { None };
    let registers = control.is_some() || !fadt.hardware_reduced();
    if registers && fadt.pm1a_cnt.is_none() && control.is_none() {
        return "the FADT has no PM1a_CNT";
    }
    let (a, b) = if registers {
        match sleep_types(it, "\\_S5") {
            Ok(t) => t,
            Err(why) => return why,
        }
    } else {
        (0, 0)
    };
    if registers {
        info!("acpi: entering S5 (soft off): \\_S5 SLP_TYPa {a}, SLP_TYPb {b}");
    } else {
        info!(
            "acpi: entering S5 (soft off) by the architecture's way (hardware-reduced, no sleep control register)"
        );
    }
    notify_firmware(it, "\\_TTS");
    notify_firmware(it, "\\_PTS");
    if !registers {
        return "hardware-reduced, and the FADT has no sleep control register";
    }
    if let Some(r) = control {
        let v = (a << SLEEP_TYP_SHIFT) | SLEEP_EN;
        info!("acpi: S5: sleep control register {} <- {v:#x}", At(r));
        if let Err(e) = write(r, r.bits.clamp(8, 32), v) {
            warn!("acpi: the sleep control register cannot be written ({e:?})");
            return "the sleep control register cannot be written";
        }
    } else {
        if let Some(evt) = fadt.pm1a_evt {
            let _ = write(evt, 16, WAK_STS);
        }
        if let Some(evt) = fadt.pm1b_evt {
            let _ = write(evt, 16, WAK_STS);
        }
        for (name, reg, typ) in [("PM1a_CNT", fadt.pm1a_cnt, a), ("PM1b_CNT", fadt.pm1b_cnt, b)] {
            let Some(r) = reg else { continue };
            let old = match read(r, 16) {
                Ok(v) => v,
                Err(e) => {
                    warn!("acpi: {name} ({}) cannot be read ({e:?})", At(r));
                    return "a PM1 control register cannot be read";
                }
            };
            let v = (old & !SLP_TYP_MASK) | (typ << SLP_TYP_SHIFT) | SLP_EN;
            info!("acpi: S5: {name} {} <- {v:#06x} (SLP_TYP {typ}, SLP_EN)", At(r));
            if let Err(e) = write(r, 16, v) {
                warn!("acpi: {name} cannot be written ({e:?})");
                return "a PM1 control register cannot be written";
            }
        }
    }
    crate::sched::sleep_ms(OFF_MS);
    "the machine is still on 1 s after SLP_EN"
}

/// Writes the FADT's reset register (when RESET_REG_SUP says it works),
/// logged; returns when the machine did not restart (or has none).
pub fn reset(fadt: Option<Fadt>) {
    let Some((r, value)) = fadt.and_then(|f| f.reset) else {
        info!("power: the FADT names no reset register (RESET_REG_SUP clear)");
        return;
    };
    info!("power: the FADT's reset register: {} <- {value:#x}", At(r));
    if let Err(e) = write(r, r.bits.clamp(8, 32), u64::from(value)) {
        warn!("power: the reset register cannot be written ({e:?})");
        return;
    }
    // The reset takes effect a little later on real chipsets.
    let until = crate::time::raw_monotonic_ns() + 100_000_000;
    while crate::time::raw_monotonic_ns() < until {
        core::hint::spin_loop();
    }
    warn!("power: the machine did not restart through the reset register");
}
