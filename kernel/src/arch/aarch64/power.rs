//! Restarting the machine (ACTION_RESTART: an unattended install's
//! `reboot = yes`): PSCI's SYSTEM_RESET (DEN0022 5.11), through the
//! conduit the FADT names. QEMU with `-no-reboot` (xtask's machines) ends
//! instead of restarting.

use super::{cpu, psci};

/// PSCI SYSTEM_RESET.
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
