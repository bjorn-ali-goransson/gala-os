//! gala's powrprof.dll: CallNtPowerInformation for processor information
//! (the JVM reads processor frequencies), the battery's state and the
//! last sleep's and wake's times (ntdll's NtPowerInformation, the
//! firmware's AML in the kernel), and
//! SetSuspendState (ntdll's NtInitiatePowerAction: the kernel's sleep,
//! ARCHITECTURE "Sleep (S3)"). gala does no processor power management:
//! every processor runs at its base frequency, read from CPUID leaf 0x16
//! (0 where the processor does not report it).

#![no_std]
#![allow(non_snake_case)]
#![allow(clippy::not_unsafe_ptr_arg_deref)]

mod scheme;

// The 32-bit build (SysWOW64) takes the memory routines, 64-bit
// division helpers and unwind personality from ntrt's x86 runtime
// (ARCHITECTURE "Plan: WOW64").
#[cfg(target_arch = "x86")]
use ntrt as _;

#[cfg(not(target_arch = "x86"))]
#[allow(dead_code)]
#[link(name = "ntdll", kind = "raw-dylib")]
unsafe extern "C" {
    fn memcpy(dst: *mut u8, src: *const u8, n: usize) -> *mut u8;
    fn memmove(dst: *mut u8, src: *const u8, n: usize) -> *mut u8;
    fn memset(dst: *mut u8, value: i32, n: usize) -> *mut u8;
    fn memcmp(a: *const u8, b: *const u8, n: usize) -> i32;
    fn strlen(s: *const u8) -> usize;
    // MSVC-target unwind tables reference it (gala's ntdll provides it).
    fn __CxxFrameHandler3();
    // The stack probe for frames over a page (ntdll exports it).
    fn __chkstk();
}

/// MSVC-target codegen references this marker symbol directly, so it cannot
/// come from an import. (It becomes a harmless extra data export.)
#[cfg(not(target_arch = "x86"))]
#[unsafe(no_mangle)]
pub static _fltused: i32 = 0;

#[cfg_attr(
    target_arch = "x86",
    link(name = "ntdll", kind = "raw-dylib", import_name_type = "undecorated")
)]
#[cfg_attr(not(target_arch = "x86"), link(name = "ntdll", kind = "raw-dylib"))]
unsafe extern "system" {
    fn GalaRecordMissing(name: *const u8, length: usize, what: u32, detail: u64) -> u32;
    fn NtPowerInformation(
        level: u32,
        input: *const u8,
        input_length: u32,
        output: *mut u8,
        output_length: u32,
    ) -> u32;
    fn NtInitiatePowerAction(action: u32, lightest: u32, flags: u32, asynchronous: u8) -> u32;
    fn RtlNtStatusToDosError(status: u32) -> u32;
}

#[cfg_attr(
    target_arch = "x86",
    link(name = "kernel32", kind = "raw-dylib", import_name_type = "undecorated")
)]
#[cfg_attr(not(target_arch = "x86"), link(name = "kernel32", kind = "raw-dylib"))]
unsafe extern "system" {
    fn GetSystemInfo(info: *mut u8);
    fn SetLastError(error: u32);
}

/// POWER_ACTION's PowerActionSleep and PowerActionHibernate;
/// SYSTEM_POWER_STATE's PowerSystemSleeping1 and PowerSystemHibernate;
/// POWER_ACTION_DISABLE_WAKES and POWER_ACTION_CRITICAL (ntpoapi.h).
const POWER_ACTION_SLEEP: u32 = 2;
const POWER_ACTION_HIBERNATE: u32 = 3;
const POWER_SYSTEM_SLEEPING1: u32 = 2;
const POWER_SYSTEM_HIBERNATE: u32 = 5;
const POWER_ACTION_DISABLE_WAKES: u32 = 0x4000_0000;
const POWER_ACTION_CRITICAL: u32 = 0x8000_0000;

/// SetSuspendState(bHibernate, bForce, bWakeupEventsDisabled): sleeps (or
/// hibernates) the machine through NtInitiatePowerAction, synchronously:
/// TRUE once the machine woke again; FALSE with the last error the
/// status's (ERROR_PRIVILEGE_NOT_HELD without SeShutdownPrivilege
/// enabled, ERROR_NOT_SUPPORTED when the sleep is refused or for
/// hibernation, which gala does not have).
#[unsafe(no_mangle)]
pub extern "system" fn SetSuspendState(hibernate: u8, force: u8, wakes_disabled: u8) -> u8 {
    let (action, state) = if hibernate != 0 {
        (POWER_ACTION_HIBERNATE, POWER_SYSTEM_HIBERNATE)
    } else {
        (POWER_ACTION_SLEEP, POWER_SYSTEM_SLEEPING1)
    };
    let flags = if force != 0 { POWER_ACTION_CRITICAL } else { 0 }
        | if wakes_disabled != 0 { POWER_ACTION_DISABLE_WAKES } else { 0 };
    // SAFETY: plain values.
    let status = unsafe { NtInitiatePowerAction(action, state, flags, 0) };
    if status == STATUS_SUCCESS {
        return 1;
    }
    // SAFETY: plain values.
    unsafe { SetLastError(RtlNtStatusToDosError(status)) };
    0
}

#[cfg(target_arch = "x86")]
use core::arch::x86 as arch;
#[cfg(target_arch = "x86_64")]
use core::arch::x86_64 as arch;

const STATUS_SUCCESS: u32 = 0;
const STATUS_BUFFER_TOO_SMALL: u32 = 0xc000_0023;
const STATUS_INVALID_PARAMETER: u32 = 0xc000_000d;
const PROCESSOR_INFORMATION: u32 = 11;
const SYSTEM_BATTERY_STATE: u32 = 5;
const LAST_WAKE_TIME: u32 = 14;
const LAST_SLEEP_TIME: u32 = 15;

/// The base frequency in MHz (CPUID 0x16 EAX), or 0.
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
fn base_mhz() -> u32 {
    let max = arch::__cpuid(0).eax;
    if max < 0x16 {
        return 0;
    }
    // Leaf 0x16 exists (checked).
    arch::__cpuid(0x16).eax & 0xffff
}

/// The base frequency: unknown (0) on ARM64, which has no CPUID; where
/// it comes from there (the firmware's tables, the registry's ~MHz) is
/// the port's (ROADMAP AR).
#[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
fn base_mhz() -> u32 {
    0
}

/// CallNtPowerInformation: ProcessorInformation (11) gives one
/// PROCESSOR_POWER_INFORMATION (Number, MaxMhz, CurrentMhz, MhzLimit,
/// MaxIdleState, CurrentIdleState) per processor; STATUS_INVALID_PARAMETER
/// for no buffer, STATUS_BUFFER_TOO_SMALL for a shorter one.
/// SystemBatteryState (5) is the kernel's (NtPowerInformation: the AC
/// adapters' and batteries' AML), and so are LastWakeTime (14) and
/// LastSleepTime (15), the interrupt time at the last wake and sleep.
/// Other levels are reported.
#[unsafe(no_mangle)]
pub extern "system" fn CallNtPowerInformation(
    level: u32,
    input: *const u8,
    input_length: u32,
    output: *mut u32,
    output_length: u32,
) -> u32 {
    if level == SYSTEM_BATTERY_STATE || level == LAST_WAKE_TIME || level == LAST_SLEEP_TIME {
        // SAFETY: the caller's buffers, passed on as they came.
        return unsafe {
            NtPowerInformation(level, input, input_length, output.cast(), output_length)
        };
    }
    if level != PROCESSOR_INFORMATION {
        let name = b"powrprof.dll!CallNtPowerInformation(level)";
        // SAFETY: a valid buffer.
        unsafe { GalaRecordMissing(name.as_ptr(), name.len(), 2, level.into()) };
        return STATUS_INVALID_PARAMETER;
    }
    let mut info = [0u8; 48];
    // SAFETY: a SYSTEM_INFO buffer.
    unsafe { GetSystemInfo(info.as_mut_ptr()) };
    // dwNumberOfProcessors follows two WORDs, dwPageSize and three
    // pointer-sized fields: offset 32 on x64, 20 on x86.
    let at = 8 + 3 * core::mem::size_of::<usize>();
    let cpus = u32::from_le_bytes([info[at], info[at + 1], info[at + 2], info[at + 3]]);
    // No output buffer at all is a bad parameter (as Windows answers);
    // one too short for every processor is too small.
    if output.is_null() || output_length == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    if output_length < 24 * cpus {
        return STATUS_BUFFER_TOO_SMALL;
    }
    let mhz = base_mhz();
    for i in 0..cpus as usize {
        // SAFETY: the caller's buffer of at least 24 * cpus bytes.
        unsafe {
            let e = output.add(6 * i);
            for (j, v) in [i as u32, mhz, mhz, mhz, 0, 0].into_iter().enumerate() {
                *e.add(j) = v;
            }
        }
    }
    STATUS_SUCCESS
}

/// DllMain (the entry point our link flags name).
#[unsafe(no_mangle)]
pub extern "system" fn mainCRTStartup(_instance: usize, _reason: u32, _reserved: usize) -> i32 {
    1
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {
        core::hint::spin_loop();
    }
}
