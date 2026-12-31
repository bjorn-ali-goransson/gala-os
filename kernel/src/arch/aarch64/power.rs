//! Restarting the machine (ACTION_RESTART: an unattended install's
//! `reboot = yes`): PSCI's SYSTEM_RESET (DEN0022 5.11), through the
//! conduit the FADT names. QEMU with `-no-reboot` (xtask's machines) ends
//! instead of restarting. Turning it off: PSCI's SYSTEM_OFF (5.10), what
//! a hardware-reduced machine without a sleep control register is turned
//! off by (after ACPI's `\_PTS`: `acpi::power_off`).

use super::{cpu, psci};

/// PSCI SYSTEM_OFF and SYSTEM_RESET.
const SYSTEM_OFF: u32 = 0x8400_0008;
const SYSTEM_RESET: u32 = 0x8400_0009;

/// Restarts the machine; halts, after saying why, if PSCI did not.
pub fn restart() -> ! {
    let result = psci::call(SYSTEM_RESET, 0, 0, 0);
    crate::console::emergency_line(format_args!(
        "power: the machine did not restart (PSCI SYSTEM_RESET: {} {result}); halting",
        psci::error_name(result)
    ));
    cpu::halt_forever()
}

/// Turns the machine off by PSCI SYSTEM_OFF; returns (logged) only when
/// PSCI did not.
pub fn power_off() -> &'static str {
    if !psci::available() {
        return "no PSCI to turn the machine off";
    }
    crate::info!("power: PSCI SYSTEM_OFF");
    let result = psci::call(SYSTEM_OFF, 0, 0, 0);
    crate::warn!("power: PSCI SYSTEM_OFF returned {} {result}", psci::error_name(result));
    "PSCI SYSTEM_OFF returned"
}
