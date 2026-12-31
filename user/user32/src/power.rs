//! Power (winuser.h): ExitWindowsEx, and the notifications
//! RegisterSuspendResumeNotification and RegisterPowerSettingNotification,
//! which Chromium's power monitor calls at start-up. gala neither
//! suspends nor changes power settings, so a registration only has to be
//! kept until it is undone: no WM_POWERBROADCAST is ever sent for it.

use core::sync::atomic::{AtomicUsize, Ordering};

#[cfg_attr(
    target_arch = "x86",
    link(name = "ntdll", kind = "raw-dylib", import_name_type = "undecorated")
)]
#[cfg_attr(not(target_arch = "x86"), link(name = "ntdll", kind = "raw-dylib"))]
unsafe extern "system" {
    fn NtShutdownSystem(action: u32) -> u32;
    fn RtlNtStatusToDosError(status: u32) -> u32;
    fn GalaRecordMissing(name: *const u8, length: usize, what: u32, detail: u64) -> u32;
}

/// EWX_LOGOFF is 0; these choose a shutdown (winuser.h).
const EWX_SHUTDOWN: u32 = 0x1;
const EWX_REBOOT: u32 = 0x2;
const EWX_POWEROFF: u32 = 0x8;
/// NtShutdownSystem's SHUTDOWN_ACTION.
const SHUTDOWN_NO_REBOOT: u32 = 0;
const SHUTDOWN_REBOOT: u32 = 1;
const SHUTDOWN_POWER_OFF: u32 = 2;

/// ExitWindowsEx(uFlags, dwReason): EWX_SHUTDOWN, EWX_REBOOT and
/// EWX_POWEROFF end the session and the system (EWX_FORCE,
/// EWX_FORCEIFHUNG and the reason change nothing here: gala asks no
/// program whether it may end). The caller needs SeShutdownPrivilege
/// enabled (ERROR_PRIVILEGE_NOT_HELD), as the documentation says; gala
/// goes straight to NtShutdownSystem (Windows goes through winlogon,
/// which ends the session first), which writes C: back and does not
/// return when the machine goes. A logoff alone (no shutdown flag) is
/// reported to the ledger and fails with ERROR_CALL_NOT_IMPLEMENTED.
#[unsafe(no_mangle)]
pub extern "system" fn ExitWindowsEx(flags: u32, _reason: u32) -> i32 {
    let action = if flags & EWX_REBOOT != 0 {
        SHUTDOWN_REBOOT
    } else if flags & EWX_POWEROFF != 0 {
        SHUTDOWN_POWER_OFF
    } else if flags & EWX_SHUTDOWN != 0 {
        SHUTDOWN_NO_REBOOT
    } else {
        let name = b"user32.dll!ExitWindowsEx(logoff)";
        // SAFETY: a valid buffer.
        unsafe {
            GalaRecordMissing(name.as_ptr(), name.len(), 2, flags.into());
            super::SetLastError(120);
        }
        return 0;
    };
    // SAFETY: plain calls.
    unsafe {
        let status = NtShutdownSystem(action);
        if status == 0 {
            return 1;
        }
        super::SetLastError(RtlNtStatusToDosError(status));
    }
    0
}

/// Registrations not yet undone; each HPOWERNOTIFY is a distinct non-null
/// value.
static NEXT: AtomicUsize = AtomicUsize::new(0x5057_0000);
static LIVE: AtomicUsize = AtomicUsize::new(0);

fn register(recipient: usize) -> usize {
    if recipient == 0 {
        invalid();
        return 0;
    }
    LIVE.fetch_add(1, Ordering::Relaxed);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

fn unregister(handle: usize) -> i32 {
    if handle == 0 {
        invalid();
        return 0;
    }
    LIVE.fetch_sub(1, Ordering::Relaxed);
    1
}

/// RegisterSuspendResumeNotification(hRecipient, Flags): a window handle
/// (DEVICE_NOTIFY_WINDOW_HANDLE) or a callback (DEVICE_NOTIFY_CALLBACK).
#[unsafe(no_mangle)]
pub extern "system" fn RegisterSuspendResumeNotification(recipient: usize, _flags: u32) -> usize {
    register(recipient)
}

#[unsafe(no_mangle)]
pub extern "system" fn UnregisterSuspendResumeNotification(handle: usize) -> i32 {
    unregister(handle)
}

/// RegisterPowerSettingNotification(hRecipient, PowerSettingGuid, Flags).
#[unsafe(no_mangle)]
pub extern "system" fn RegisterPowerSettingNotification(
    recipient: usize,
    _setting: *const u8,
    _flags: u32,
) -> usize {
    register(recipient)
}

#[unsafe(no_mangle)]
pub extern "system" fn UnregisterPowerSettingNotification(handle: usize) -> i32 {
    unregister(handle)
}

/// Sets ERROR_INVALID_PARAMETER.
fn invalid() {
    // SAFETY: plain call.
    unsafe { super::SetLastError(87) };
}
