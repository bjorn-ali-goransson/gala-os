//! gala micro's kernel32.dll: the functions small console programs import,
//! over the NT system calls of gala micro's kernel (`micro/`). One file
//! answers to several DLL names (`micro/src/dll.rs`): kernel32.dll, the
//! ntdll.dll functions such programs import by name, the synchronization
//! API set, and what a program's start needs of the C runtime (`ucrt`).
//!
//! Written from Microsoft's documentation and the public NT layouts, as
//! gala's own kernel32 (`user/kernel32`), which is 600 KB and needs all of
//! ntdll. This one stays in flash but for one page of data (`State`) and
//! the loader's import tables.
//!
//! What it does not do fails with the documented error and is said once on
//! the console (`missing`).

#![no_std]
// The exports' safety is Windows' own: what each documents of its pointers.
#![allow(clippy::missing_safety_doc)]
#![allow(non_snake_case)]

#[cfg(feature = "graphics")]
mod ansi;
mod compiler;
mod console;
mod crt;
#[cfg(feature = "graphics")]
mod dialog;
mod file;
#[cfg(feature = "graphics")]
mod gdi32;
mod heap;
#[cfg(feature = "graphics")]
mod input;
#[cfg(feature = "graphics")]
mod menu;
mod misc;
mod nt;
#[cfg(feature = "graphics")]
mod object;
mod path;
mod startup;
#[cfg(feature = "graphics")]
mod stdio;
#[cfg(feature = "graphics")]
mod string;
#[cfg(feature = "graphics")]
mod title;
mod ucrt;
#[cfg(feature = "graphics")]
mod user32;

use core::cell::UnsafeCell;
#[cfg(feature = "graphics")]
use object::{all, delete, insert, object};

pub type Handle = usize;
pub type Bool = i32;
pub const TRUE: Bool = 1;
pub const FALSE: Bool = 0;
pub const INVALID_HANDLE: Handle = usize::MAX;

pub const ERROR_INVALID_HANDLE: u32 = 6;
pub const ERROR_NOT_SUPPORTED: u32 = 50;
pub const ERROR_INVALID_PARAMETER: u32 = 87;
pub const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
pub const ERROR_MOD_NOT_FOUND: u32 = 126;
pub const ERROR_PROC_NOT_FOUND: u32 = 127;
pub const ERROR_ENVVAR_NOT_FOUND: u32 = 203;
pub const ERROR_NO_UNICODE_TRANSLATION: u32 = 1113;

/// All the DLL's writable data: one page of RAM.
pub struct State {
    pub heap: heap::Heap,
    pub console: console::Console,
    pub crt: ucrt::Crt,
    pub startup: startup::Startup,
    /// Null until the program has something to do with windows.
    #[cfg(feature = "graphics")]
    pub gui: *mut user32::Gui,
    #[cfg(feature = "graphics")]
    pub handlers: console::Handlers,
    #[cfg(feature = "graphics")]
    pub files: [*mut stdio::File; 3],
}

pub struct Shared(UnsafeCell<State>);

// SAFETY: only the functions of a thread that holds the heap's lock touch
// `heap`; the console's modes are plain words, as racy as two programs
// setting a console's mode are.
unsafe impl Sync for Shared {}

static STATE: Shared = Shared(UnsafeCell::new(State {
    heap: heap::Heap::new(),
    console: console::Console::new(),
    crt: ucrt::Crt::new(),
    startup: startup::Startup::new(),
    #[cfg(feature = "graphics")]
    gui: core::ptr::null_mut(),
    #[cfg(feature = "graphics")]
    handlers: [0; 8],
    #[cfg(feature = "graphics")]
    files: [core::ptr::null_mut(); 3],
}));

pub fn state() -> *mut State {
    STATE.0.get()
}

pub fn set_error(code: u32) {
    // SAFETY: TEB.LastErrorValue, at gs:[0x68] on x64.
    unsafe {
        core::arch::asm!("mov gs:[0x68], {0:e}", in(reg) code, options(nostack, preserves_flags));
    }
}

pub fn fail(code: u32) -> Bool {
    set_error(code);
    FALSE
}

/// A status as a BOOL function's answer.
pub fn check(status: u32) -> Bool {
    if status >> 31 == 0 { TRUE } else { fail(misc::RtlNtStatusToDosError(status)) }
}

/// A gap: the kernel says it on the console and counts it.
pub fn missing(what: &str) {
    // SAFETY: the kernel reads `what`.
    unsafe { nt::record_missing(what.as_ptr(), what.len(), 2, 0) };
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    misc::ExitProcess(0xc000_0409)
}

/// The DLL's entry (its loader has nothing to tell it).
#[unsafe(no_mangle)]
extern "system" fn mainCRTStartup(_: usize, _: u32, _: usize) -> Bool {
    TRUE
}
