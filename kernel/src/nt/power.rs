//! The machine turned off or restarted, for a program
//! (NtShutdownSystem, `syscalls::power_calls`) or for the power button
//! (`acpi`'s SCI: Windows' default action for it is to shut down), and
//! the power source and battery a program reads (NtPowerInformation's
//! SystemBatteryState, through `platform::power_status`). ARCHITECTURE
//! "ACPI in the kernel".

use super::platform;
use crate::events::{self, Category};

/// Who asks for the machine to go.
#[derive(Clone, Copy, Debug)]
pub enum Cause {
    /// A process (its id and name), through NtShutdownSystem's action.
    Process(u64, &'static str, u64),
    /// The power button (ACPI's fixed event or its control-method
    /// device's Notify 0x80).
    PowerButton,
}

impl core::fmt::Display for Cause {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Cause::Process(pid, name, _) => write!(f, "pid {pid} ({name})"),
            Cause::PowerButton => f.write_str("the power button"),
        }
    }
}

/// Writes C: back, emits the event and turns the machine off (`reboot`:
/// restarts it); returns only when the platform did not, with why
/// (logged).
pub fn shut_down(cause: Cause, reboot: bool, what: &str) -> &'static str {
    let kind = if reboot { "restart" } else { "shutdown" };
    match cause {
        Cause::Process(pid, _, action) => {
            events::emit(Category::Process, kind, format_args!(r#""pid":{pid},"action":{action}"#))
        }
        Cause::PowerButton => {
            events::emit(Category::Process, kind, format_args!(r#""by":"power button""#))
        }
    }
    // What programs wrote is on the disk before the machine goes.
    super::persist::flush(super::persist::Cause::Shutdown);
    crate::info!("power: {cause} asks to {what} the machine (C: written back)");
    if reboot {
        platform::restart();
        crate::error!("power: the machine did not restart");
        "the machine did not restart"
    } else {
        let why = platform::power_off();
        crate::error!("power: the machine did not turn off: {why}");
        why
    }
}

/// The power button was pressed: Windows' default action ("When I press
/// the power button: Shut down"), on a thread of its own (the caller is
/// the acpi thread, which turning off needs).
pub fn power_button() {
    if !platform::power_off_offered() {
        crate::warn!("power: the power button: this platform cannot turn the machine off");
        return;
    }
    crate::info!("power: the power button: shutting down (Windows' default action)");
    if let Err(e) = platform::spawn("shutdown", button_thread, 0) {
        crate::warn!("power: the power button: no thread to shut down on ({e:?})");
    }
}

fn button_thread(_: usize) {
    shut_down(Cause::PowerButton, false, "turn off");
}
