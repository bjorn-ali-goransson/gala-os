//! The system calls, shaped as ntdll's stubs (`user/ntrt`), and the PEB.
//! Numbers: the pinned build's (`kernel/src/nt/syscalls.rs`).

use core::arch::global_asm;

macro_rules! services {
    ($($number:literal $symbol:ident fn $name:ident($($arg:ident: $ty:ty),*);)*) => {
        global_asm!($(
            concat!(".globl ", stringify!($symbol)),
            concat!(stringify!($symbol), ":"),
            "mov r10, rcx",
            concat!("mov eax, ", stringify!($number)),
            "syscall",
            "ret",
        )*);
        unsafe extern "system" {
            $(#[link_name = stringify!($symbol)] pub fn $name($($arg: $ty),*) -> u32;)*
        }
    };
}

services! {
    0x04 gm_wait fn wait(handle: usize, alertable: u8, timeout: *const i64);
    0x06 gm_read fn read_file(h: usize, event: usize, apc: usize, context: usize, iosb: *mut Iosb,
        buffer: *mut u8, length: u32, offset: *const i64, key: *const u32);
    0x08 gm_write fn write_file(h: usize, event: usize, apc: usize, context: usize,
        iosb: *mut Iosb, buffer: *const u8, length: u32, offset: *const i64, key: *const u32);
    0x0f gm_close fn close(handle: usize);
    0x11 gm_query fn query_file(h: usize, iosb: *mut Iosb, out: *mut u8, length: u32, class: u32);
    0x18 gm_allocate fn allocate(process: usize, base: *mut usize, zero_bits: usize,
        size: *mut usize, kind: u32, protect: u32);
    0x1e gm_free fn free(process: usize, base: *mut usize, size: *mut usize, kind: u32);
    0x27 gm_set fn set_file(h: usize, iosb: *mut Iosb, data: *const u8, length: u32, class: u32);
    0x2c gm_exit fn terminate_process(process: usize, status: u32);
    0x31 gm_counter fn query_counter(counter: *mut i64, frequency: *mut i64);
    0x34 gm_delay fn delay(alertable: u8, interval: *const i64);
    0x35 gm_directory fn query_directory(h: usize, event: usize, apc: usize, context: usize,
        iosb: *mut Iosb, out: *mut u8, length: u32, class: u32, single: u8,
        pattern: *const UnicodeString, restart: u8);
    0x36 gm_system fn query_system(class: u32, out: *mut u32, length: u32, returned: *mut u32);
    0x46 gm_yield fn yield_execution();
    0x49 gm_volume fn query_volume(h: usize, iosb: *mut Iosb, out: *mut u8, length: u32,
        class: u32);
    0x55 gm_create fn create_file(h: *mut usize, access: u32, attributes: *const Attributes,
        iosb: *mut Iosb, size: *const i64, file_attributes: u32, share: u32, disposition: u32,
        options: u32, ea: usize, ea_length: u32);
    // gala's own: a gap a DLL ran into (GalaRecordMissing).
    0x7f00 gm_missing fn record_missing(name: *const u8, length: usize, what: u32, detail: u64);
}

#[cfg(feature = "graphics")]
pub use windows::gui;
#[cfg(feature = "graphics")]
mod windows {
    use super::global_asm;
    services! {
        // gala micro's own: drawing (GalaMicroGui, micro/src/kernel/gui.rs).
        0x7e00 gm_gui fn gui(what: u32, block: *mut [i32; 18], data: *const u8, count: u32);
    }
}

pub const PROCESS: usize = usize::MAX;
pub const THREAD: usize = usize::MAX - 1;

/// NtAllocateVirtualMemory of the process itself, readable and writable.
pub fn allocate_at(base: &mut usize, size: &mut usize, kind: u32) -> bool {
    // SAFETY: the two are the kernel's to read and write.
    unsafe { allocate(PROCESS, base, 0, size, kind, 4) >> 31 == 0 }
}

/// NtFreeVirtualMemory(MEM_DECOMMIT).
pub fn decommit(mut base: usize, mut size: usize) -> bool {
    // SAFETY: as above; the caller has nothing there any more.
    unsafe { free(PROCESS, &mut base, &mut size, 0x4000) >> 31 == 0 }
}

/// The pages of RAM nobody has: SYSTEM_PERFORMANCE_INFORMATION's
/// AvailablePages.
pub fn available_pages() -> usize {
    let mut info = [0u32; 0x158 / 4];
    // SAFETY: a buffer of that size.
    let status = unsafe { query_system(2, info.as_mut_ptr(), 0x158, core::ptr::null_mut()) };
    if status >> 31 == 0 { info[0x2c / 4] as usize } else { usize::MAX }
}

/// Says in the kernel's log that `what` told the program there is no RAM for
/// `size` bytes: no gap, but the reason for whatever it does next.
pub fn no_ram(what: &str, size: usize) {
    // SAFETY: the kernel reads `what`.
    unsafe { record_missing(what.as_ptr(), what.len(), NO_RAM, size as u64) };
}

/// GalaRecordMissing's code for it (`micro/src/kernel/exception.rs`).
const NO_RAM: u32 = 0x100;

/// IO_STATUS_BLOCK.
#[repr(C)]
#[derive(Default)]
pub struct Iosb {
    pub status: usize,
    pub information: usize,
}

#[repr(C)]
pub struct UnicodeString {
    pub length: u16,
    pub maximum: u16,
    pub buffer: *const u16,
}

impl UnicodeString {
    pub fn new(text: &[u16]) -> Self {
        let length = (text.len() * 2).min(0xfffe) as u16;
        UnicodeString { length, maximum: length, buffer: text.as_ptr() }
    }
}

/// OBJECT_ATTRIBUTES.
#[repr(C)]
pub struct Attributes {
    pub length: u32,
    pub root: usize,
    pub name: *const UnicodeString,
    pub flags: u32,
    pub security: usize,
    pub qos: usize,
}

pub fn peb() -> *mut u8 {
    let peb;
    // SAFETY: TEB.ProcessEnvironmentBlock, at gs:[0x60] on x64.
    unsafe {
        core::arch::asm!("mov {}, gs:[0x60]", out(reg) peb,
            options(nostack, readonly, preserves_flags));
    }
    peb
}

/// A field of the PEB's RTL_USER_PROCESS_PARAMETERS.
pub fn parameter<T: Copy>(offset: usize) -> T {
    // SAFETY: the kernel filled both before the program's first instruction.
    unsafe {
        let parameters: *const u8 = peb().add(0x20).cast::<*const u8>().read();
        parameters.add(offset).cast::<T>().read()
    }
}

/// A UNICODE_STRING of the process parameters.
pub fn parameter_text(offset: usize) -> &'static [u16] {
    let length = usize::from(parameter::<u16>(offset)) / 2;
    let text: *const u16 = parameter(offset + 8);
    if text.is_null() {
        return &[];
    }
    // SAFETY: the kernel's string, there as long as the process.
    unsafe { core::slice::from_raw_parts(text, length) }
}

/// The UTF-16 string at `s` without its terminator (null: empty).
pub unsafe fn wide<'a>(s: *const u16) -> &'a [u16] {
    if s.is_null() {
        return &[];
    }
    let mut n = 0;
    // SAFETY: the caller's string ends with a zero.
    unsafe {
        while *s.add(n) != 0 {
            n += 1;
        }
        core::slice::from_raw_parts(s, n)
    }
}

/// `text` and a zero to a caller's buffer of `room` units: the length
/// without the zero, or what it takes with it.
pub unsafe fn answer(text: &[u16], out: *mut u16, room: u32) -> u32 {
    let n = text.len();
    if out.is_null() || n >= room as usize {
        return n as u32 + 1;
    }
    // SAFETY: the caller's buffer has `room` units.
    unsafe {
        core::ptr::copy_nonoverlapping(text.as_ptr(), out, n);
        out.add(n).write(0);
    }
    n as u32
}
