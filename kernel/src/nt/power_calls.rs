//! Power (ARCHITECTURE "ACPI in the kernel"): NtShutdownSystem, the
//! system call under user32's ExitWindowsEx (and advapi32's
//! InitiateSystemShutdown on Windows, through winlogon).
//!
//! NtShutdownSystem(Action): ShutdownNoReboot (0), ShutdownReboot (1),
//! ShutdownPowerOff (2), the SHUTDOWN_ACTION of the documented kernel
//! interface (Wine's winternl.h names it too). The caller needs
//! SeShutdownPrivilege enabled (STATUS_PRIVILEGE_NOT_HELD, as
//! ExitWindowsEx's documentation requires of its callers); any other
//! action is STATUS_INVALID_PARAMETER. C: is written back first, then
//! the machine restarts (the FADT's reset register, then the
//! architecture's ways) or turns off (ACPI's S5: `\_TTS`, `\_PTS`, the
//! sleep registers; aarch64's PSCI SYSTEM_OFF). ShutdownNoReboot turns
//! it off as well: an ACPI machine has nothing between a halted system
//! and soft off that a person would want. On success the call does not
//! return; where the platform cannot do it, STATUS_NOT_SUPPORTED, logged
//! with why. Each call is logged (`power:`) with an event (`shutdown` or
//! `restart`, category process).

use super::super::platform;
use super::super::status::NtStatus;
use super::Call;
use super::security_calls;
use crate::events::{self, Category};

/// SeShutdownPrivilege's LUID.
const SE_SHUTDOWN: u64 = 19;

const SHUTDOWN_NO_REBOOT: u64 = 0;
const SHUTDOWN_REBOOT: u64 = 1;
const SHUTDOWN_POWER_OFF: u64 = 2;

/// NtShutdownSystem(Action).
pub(super) fn nt_shutdown_system(call: &mut Call<'_>) -> NtStatus {
    let action = arg!(call, 0) as u32 as u64;
    let (pid, name) = (call.process.id, call.process.name);
    let what = match action {
        SHUTDOWN_NO_REBOOT => "shut down (no reboot: turned off)",
        SHUTDOWN_REBOOT => "restart",
        SHUTDOWN_POWER_OFF => "turn off",
        _ => return NtStatus::INVALID_PARAMETER,
    };
    if !security_calls::effective_privilege(call, SE_SHUTDOWN) {
        crate::warn!(
            "power: pid {pid} ({name}) asked to {what} the machine without SeShutdownPrivilege enabled: refused"
        );
        return NtStatus::PRIVILEGE_NOT_HELD;
    }
    let reboot = action == SHUTDOWN_REBOOT;
    let offered = if reboot { platform::restart_offered() } else { platform::power_off_offered() };
    if !offered {
        crate::warn!("power: pid {pid} ({name}) asked to {what} the machine: this platform cannot");
        return NtStatus::NOT_SUPPORTED;
    }
    events::emit(
        Category::Process,
        if reboot { "restart" } else { "shutdown" },
        format_args!(r#""pid":{pid},"action":{action}"#),
    );
    // What programs wrote is on the disk before the machine goes.
    super::super::persist::flush(super::super::persist::Cause::Shutdown);
    crate::info!("power: pid {pid} ({name}) asks to {what} the machine (C: written back)");
    if reboot {
        platform::restart();
        crate::error!("power: the machine did not restart");
    } else {
        let why = platform::power_off();
        crate::error!("power: the machine did not turn off: {why}");
    }
    NtStatus::NOT_SUPPORTED
}
