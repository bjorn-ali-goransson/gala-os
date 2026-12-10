//! A tiny DLL that looks an export up on its caller's behalf: one call
//! into it makes a GetProcAddress call whose *caller's module* is this
//! DLL and not the program, which is what `getprocaddress_test` needs to
//! see a run's dynamic lookups grouped by the module that made them
//! (`tools/lookup_survey.py`). Every other test DLL calls nothing, so
//! none of them can stand in for this one.
//!
//! It also counts its calls, so the program can tell a lookup that went
//! through this DLL from one it made itself, and keeps the counter read
//! after the call: a tail jump straight into GetProcAddress would leave
//! no frame of this DLL's for the row to name, and the counter is what
//! makes the call a call.

#![no_std]

use core::ffi::c_void;

type Handle = *mut c_void;

#[cfg_attr(
    target_arch = "x86",
    link(name = "kernel32", kind = "raw-dylib", import_name_type = "undecorated")
)]
#[cfg_attr(not(target_arch = "x86"), link(name = "kernel32", kind = "raw-dylib"))]
unsafe extern "system" {
    fn GetProcAddress(module: Handle, name: *const u8) -> *mut c_void;
}

/// How many lookups have gone through [`gala_lookup`].
#[unsafe(no_mangle)]
pub static mut GALA_LOOKUPS: u64 = 0;

/// GetProcAddress(module, name) made from inside this DLL: the same
/// answer the caller would have got itself, from a frame of this DLL's.
///
/// # Safety
/// As for GetProcAddress: `name` is a NUL-terminated ANSI string or an
/// ordinal below 0x10000.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn gala_lookup(module: Handle, name: *const u8) -> *mut c_void {
    // SAFETY: the caller's arguments, passed on unchanged.
    let found = unsafe { GetProcAddress(module, name) };
    // SAFETY: a single-threaded test DLL; nothing else touches the
    // counter. Read after the call, so the call keeps its own frame.
    unsafe { GALA_LOOKUPS += 1 };
    found
}

/// Entry point required by our link flags.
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
