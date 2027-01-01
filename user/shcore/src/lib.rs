//! gala's shcore.dll: the DPI scaling functions of
//! api-ms-win-shcore-scaling (shellscalingapi.h), which Chromium imports.
//! gala's one monitor is at the screen's DPI (the kernel's GalaDisplayDpi:
//! ARCHITECTURE "Display scaling (DPI)"), told to a thread by its
//! awareness, which is user32's (SetProcessDpiAwarenessContext, this
//! DLL's SetProcessDpiAwareness forwards to it).

#![no_std]
#![allow(non_snake_case)]
#![allow(clippy::not_unsafe_ptr_arg_deref)]

/// MSVC-target codegen references this marker symbol directly, so it cannot
/// come from an import.
#[unsafe(no_mangle)]
pub static _fltused: i32 = 0;

#[link(name = "user32", kind = "raw-dylib")]
unsafe extern "system" {
    fn SetProcessDpiAwarenessContext(context: isize) -> i32;
    fn GetThreadDpiAwarenessContext() -> isize;
    fn GetAwarenessFromDpiAwarenessContext(context: isize) -> i32;
    fn GetDpiForSystem() -> u32;
}

#[link(name = "ntdll", kind = "raw-dylib")]
unsafe extern "system" {
    fn GalaDisplayDpi(info: *mut [u32; 8], set: u32) -> u32;
}

/// The screen's DPI and the panel's density (pixels an inch; 0 unknown).
fn screen() -> (u32, u32) {
    let mut info = [0u32; 8];
    // SAFETY: our buffer of eight u32.
    if unsafe { GalaDisplayDpi(&mut info, 0) } != 0 || info[0] == 0 {
        return (96, 0);
    }
    (info[0], info[3] / 10)
}

/// The DPI the calling thread is told: 96 unaware, the system DPI
/// system-aware, the screen's per monitor.
fn effective() -> u32 {
    // SAFETY: plain calls.
    match unsafe { GetAwarenessFromDpiAwarenessContext(GetThreadDpiAwarenessContext()) } {
        2 => screen().0,
        1 => unsafe { GetDpiForSystem() },
        _ => 96,
    }
}

#[link(name = "kernel32", kind = "raw-dylib")]
unsafe extern "system" {
    fn GetLastError() -> u32;
}

const S_OK: i32 = 0;
const E_INVALIDARG: i32 = 0x8007_0057_u32 as i32;
const E_ACCESSDENIED: i32 = 0x8007_0005_u32 as i32;

/// GetDpiForMonitor(hmonitor, dpiType, *dpiX, *dpiY): MDT_EFFECTIVE_DPI
/// (0) and MDT_ANGULAR_DPI (1) the DPI the calling thread is told
/// (`effective`: 96 to a DPI-unaware one, as Windows virtualizes it);
/// MDT_RAW_DPI (2) the panel's own density from its EDID, or the
/// effective DPI where the screen gives no size.
#[unsafe(no_mangle)]
pub extern "system" fn GetDpiForMonitor(
    monitor: usize,
    kind: u32,
    x: *mut u32,
    y: *mut u32,
) -> i32 {
    if monitor == 0 || kind > 2 || x.is_null() || y.is_null() {
        return E_INVALIDARG;
    }
    let dpi = match kind {
        2 => match screen().1 {
            0 => effective(),
            raw => raw,
        },
        _ => effective(),
    };
    // SAFETY: the caller's outputs.
    unsafe {
        *x = dpi;
        *y = dpi;
    }
    S_OK
}

/// GetScaleFactorForMonitor(hMon, *pScale): the screen's scale in percent
/// (DEVICE_SCALE_FACTOR: 100, 125, 150, 175, 200), whatever the caller's
/// awareness, as Windows answers it.
#[unsafe(no_mangle)]
pub extern "system" fn GetScaleFactorForMonitor(monitor: usize, scale: *mut u32) -> i32 {
    if monitor == 0 || scale.is_null() {
        return E_INVALIDARG;
    }
    let percent = (screen().0 * 100 + 48) / 96;
    // SAFETY: the caller's output.
    unsafe { *scale = percent };
    S_OK
}

/// SetProcessDpiAwareness(value): PROCESS_DPI_UNAWARE (0), SYSTEM (1),
/// PER_MONITOR (2), as user32's awareness contexts -1, -2, -3;
/// E_ACCESSDENIED once one was set.
#[unsafe(no_mangle)]
pub extern "system" fn SetProcessDpiAwareness(value: u32) -> i32 {
    if value > 2 {
        return E_INVALIDARG;
    }
    // SAFETY: plain calls.
    unsafe {
        if SetProcessDpiAwarenessContext(-1 - value as isize) != 0 {
            S_OK
        } else if GetLastError() == 5 {
            E_ACCESSDENIED
        } else {
            E_INVALIDARG
        }
    }
}

/// GetProcessDpiAwareness(hprocess, *value): this process's awareness.
#[unsafe(no_mangle)]
pub extern "system" fn GetProcessDpiAwareness(_process: usize, value: *mut u32) -> i32 {
    if value.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: plain calls; the caller's output.
    unsafe {
        let a = GetAwarenessFromDpiAwarenessContext(GetThreadDpiAwarenessContext());
        *value = a.max(0) as u32;
    }
    S_OK
}

/// The DLL entry point: nothing to set up.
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
