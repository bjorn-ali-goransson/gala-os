//! Restarting the machine (ACTION_RESTART: an unattended install's
//! `reboot = yes`). The PC's reset paths, tried in order: the Reset
//! Control Register at I/O port 0xCF9 (Intel's chipsets since the PIIX
//! and the ICH, QEMU's i440fx and q35: bit 1 a hard reset, bit 2 the
//! reset itself on its rising edge), then the keyboard controller's
//! pulse of the reset line (command 0xFE on port 0x64). QEMU with
//! `-no-reboot` (xtask's machines) ends instead of restarting. The FADT's
//! RESET_REG, ACPI's own way, is tried before these (`acpi::reset`).
//! Turning the machine off is ACPI's alone on a PC (S5, `acpi::power_off`):
//! there is no way of the architecture's own.

use super::cpu;
use super::port::Port;

const RESET_CONTROL: u16 = 0xcf9;
/// A hard reset (bit 1), then the same with the reset bit (bit 2) set.
const HARD_RESET: u8 = 0x02;
const HARD_RESET_NOW: u8 = 0x06;
const KBC_COMMAND: u16 = 0x64;
const KBC_PULSE_RESET: u8 = 0xfe;

/// Restarts the machine; halts, after saying so, if nothing answered.
pub fn restart() -> ! {
    // SAFETY: the reset control register and the keyboard controller's
    // command port; writing them resets the machine (or, on a machine
    // without them, is ignored) and touches no memory.
    unsafe {
        let mut reset = Port::<u8>::new(RESET_CONTROL);
        reset.write(HARD_RESET);
        reset.write(HARD_RESET_NOW);
        Port::<u8>::new(KBC_COMMAND).write(KBC_PULSE_RESET);
    }
    // The reset takes effect a little later on real chipsets.
    for _ in 0..1_000_000 {
        core::hint::spin_loop();
    }
    crate::console::emergency_line(format_args!(
        "power: the machine did not restart (no reset control register at {RESET_CONTROL:#x}, \
         no keyboard controller); halting"
    ));
    cpu::halt_forever()
}

/// The architecture's own way to turn the machine off: none on a PC
/// (only ACPI's S5). Says why it did not.
pub fn power_off() -> &'static str {
    "a PC has no way to turn off but ACPI's S5"
}
