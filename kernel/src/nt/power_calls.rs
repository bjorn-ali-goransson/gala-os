//! Power (ARCHITECTURE "ACPI in the kernel"): NtShutdownSystem, the
//! system call under user32's ExitWindowsEx (and advapi32's
//! InitiateSystemShutdown on Windows, through winlogon), and
//! NtPowerInformation's SystemBatteryState, under kernel32's
//! GetSystemPowerStatus and powrprof's CallNtPowerInformation.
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
//! `restart`, category process): `nt::power::shut_down`, which the power
//! button takes too.
//!
//! NtInitiatePowerAction(SystemAction, LightestSystemState, Flags,
//! Asynchronous), under powrprof's SetSuspendState: POWER_ACTION's
//! PowerActionSleep (2) with a LightestSystemState of
//! PowerSystemSleeping1 to 3 (2 to 4: gala's machines offer S3, which
//! each allows) asks for a sleep (`nt::power::sleep`; ARCHITECTURE
//! "Sleep (S3)"). SeShutdownPrivilege enabled is required
//! (STATUS_PRIVILEGE_NOT_HELD), as SetSuspendState's documentation says.
//! A synchronous call returns once the machine woke (STATUS_SUCCESS: the
//! sleep's handover carries the caller as done) or the sleep was refused
//! (STATUS_NOT_SUPPORTED, the refusal logged with why); an asynchronous
//! one returns STATUS_SUCCESS once asked. PowerActionNone (0) is
//! STATUS_SUCCESS; hibernation (3) and the other actions are
//! STATUS_NOT_SUPPORTED, logged (gala has no S4; a shutdown is
//! NtShutdownSystem's); a value past PowerActionDisplayOff (8) or a state
//! that is not a sleeping one, STATUS_INVALID_PARAMETER.

use super::super::platform;
use super::super::status::NtStatus;
use super::Call;
use super::security_calls;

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
    super::super::power::shut_down(
        super::super::power::Cause::Process(pid, name, action),
        reboot,
        what,
    );
    NtStatus::NOT_SUPPORTED
}

const POWER_ACTION_NONE: u32 = 0;
const POWER_ACTION_SLEEP: u32 = 2;
const POWER_ACTION_DISPLAY_OFF: u32 = 8;
/// SYSTEM_POWER_STATE: PowerSystemSleeping1 to PowerSystemSleeping3.
const POWER_SYSTEM_SLEEPING: core::ops::RangeInclusive<u32> = 2..=4;

/// NtInitiatePowerAction(SystemAction, LightestSystemState, Flags,
/// Asynchronous).
pub(super) fn nt_initiate_power_action(call: &mut Call<'_>) -> NtStatus {
    let (action, state) = (arg!(call, 0) as u32, arg!(call, 1) as u32);
    let asynchronous = arg!(call, 3) as u8 != 0;
    let (pid, name) = (call.process.id, call.process.name);
    match action {
        POWER_ACTION_NONE => return NtStatus::SUCCESS,
        POWER_ACTION_SLEEP if POWER_SYSTEM_SLEEPING.contains(&state) => {}
        POWER_ACTION_SLEEP => return NtStatus::INVALID_PARAMETER_2,
        a if a > POWER_ACTION_DISPLAY_OFF => return NtStatus::INVALID_PARAMETER,
        a => {
            crate::warn!(
                "power: pid {pid} ({name}) asked for power action {a} (NtInitiatePowerAction): gala does only sleep (2)"
            );
            return NtStatus::NOT_SUPPORTED;
        }
    }
    if !security_calls::effective_privilege(call, SE_SHUTDOWN) {
        crate::warn!(
            "power: pid {pid} ({name}) asked the machine to sleep without SeShutdownPrivilege enabled: refused"
        );
        return NtStatus::PRIVILEGE_NOT_HELD;
    }
    let event = match super::super::power::sleep(pid, name) {
        Ok(e) => e,
        Err(why) => {
            crate::warn!("power: pid {pid} ({name}): no sleep: {why}");
            return NtStatus::NOT_SUPPORTED;
        }
    };
    if asynchronous {
        return NtStatus::SUCCESS;
    }
    let status = super::super::wait::wait_for(
        core::slice::from_ref(&event),
        false,
        super::super::wait::Timeout::Infinite,
    );
    if status != NtStatus::SUCCESS {
        return status;
    }
    super::super::power::sleep_answer()
}

/// POWER_INFORMATION_LEVEL's SystemBatteryState.
const SYSTEM_BATTERY_STATE: u32 = 5;
/// SYSTEM_BATTERY_STATE's size: four BOOLEANs, three spare, the tag,
/// six DWORDs.
const BATTERY_STATE_LEN: usize = 32;

/// NtPowerInformation(InformationLevel, InputBuffer, InputBufferLength,
/// OutputBuffer, OutputBufferLength): SystemBatteryState (5), the
/// documented SYSTEM_BATTERY_STATE: AcOnLine, BatteryPresent, Charging,
/// Discharging, the tag (0: no battery), MaxCapacity and
/// RemainingCapacity (mWh), Rate (mW, negative discharging),
/// EstimatedTime (seconds, discharging; 0xFFFFFFFF unknown),
/// DefaultAlert1 (low) and DefaultAlert2 (warning). A buffer shorter
/// than the structure is STATUS_BUFFER_TOO_SMALL; another level is
/// STATUS_NOT_IMPLEMENTED, logged once a level.
pub(super) fn nt_power_information(call: &mut Call<'_>) -> NtStatus {
    let (level, output, length) = (arg!(call, 0) as u32, arg!(call, 3), arg!(call, 4) as u32);
    if level != SYSTEM_BATTERY_STATE {
        static SAID: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
        let bit = 1u64 << (level % 64);
        if SAID.fetch_or(bit, core::sync::atomic::Ordering::Relaxed) & bit == 0 {
            crate::info!(
                "power: pid {} ({}) asks NtPowerInformation level {level}, which gala does not answer",
                call.process.id,
                call.process.name
            );
        }
        return NtStatus::NOT_IMPLEMENTED;
    }
    if output == 0 || (length as usize) < BATTERY_STATE_LEN {
        return NtStatus::BUFFER_TOO_SMALL;
    }
    let s = platform::power_status();
    let mut b = [0u8; BATTERY_STATE_LEN];
    b[0] = u8::from(s.ac_online == Some(true));
    b[1] = u8::from(s.battery_present);
    b[2] = u8::from(s.charging);
    b[3] = u8::from(s.discharging);
    b[7] = u8::from(s.battery_present);
    let dwords = [
        s.max_mwh,
        s.remaining_mwh,
        s.rate_mw as u32,
        s.estimated_s.unwrap_or(u32::MAX),
        s.alert_low,
        s.alert_warning,
    ];
    for (i, d) in dwords.iter().enumerate() {
        b[8 + 4 * i..12 + 4 * i].copy_from_slice(&d.to_le_bytes());
    }
    if call.process.write(output, &b).is_err() {
        return NtStatus::ACCESS_VIOLATION;
    }
    NtStatus::SUCCESS
}
