//! kernel32's functions for narrow text, which is UTF-8 here (Latin 1 where
//! it is not), and the older memory and arithmetic of programs with windows.

use crate::nt::wide;
use crate::string::bytes;
use crate::*;
use core::ptr::{null, null_mut};

const MAX_PATH: usize = 260;

/// The UTF-16 units of narrow text.
pub fn units(text: &[u8]) -> impl Iterator<Item = u16> + Clone + '_ {
    text.utf8_chunks()
        .flat_map(|c| c.valid().encode_utf16().chain(c.invalid().iter().map(|&b| u16::from(b))))
}

/// A caller's path, widened. (One that is too long is cut, and not found.)
///
/// SAFETY: `s` is a string.
unsafe fn path(s: *const u8) -> [u16; MAX_PATH] {
    let mut out = [0; MAX_PATH];
    // SAFETY: the caller's string.
    let text = units(unsafe { bytes(s) });
    out[..MAX_PATH - 1].iter_mut().zip(text).for_each(|(to, u)| *to = u);
    out
}

/// Wide text as UTF-8 with a zero, cut to `room`: its length without it.
///
/// SAFETY: `out` has `room` bytes.
pub unsafe fn narrow(text: &[u16], out: *mut u8, room: usize) -> usize {
    let mut n = 0;
    if room == 0 {
        return 0;
    }
    // SAFETY: the caller's buffer.
    unsafe {
        for c in char::decode_utf16(text.iter().copied()) {
            let mut b = [0; 4];
            let b = c.unwrap_or('\u{fffd}').encode_utf8(&mut b).as_bytes();
            if n + b.len() >= room {
                break;
            }
            core::ptr::copy_nonoverlapping(b.as_ptr(), out.add(n), b.len());
            n += b.len();
        }
        out.add(n).write(0);
    }
    n
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn CreateFileA(
    name: *const u8,
    access: u32,
    share: u32,
    security: *const u8,
    disposition: u32,
    flags: u32,
    template: Handle,
) -> Handle {
    // SAFETY: the caller's string.
    unsafe {
        let name = path(name);
        file::CreateFileW(name.as_ptr(), access, share, security, disposition, flags, template)
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn CreateDirectoryA(name: *const u8, security: *const u8) -> Bool {
    // SAFETY: the caller's string.
    unsafe { file::CreateDirectoryW(path(name).as_ptr(), security) }
}

/// Opened with DELETE and FILE_FLAG_DELETE_ON_CLOSE, it goes at the close.
///
/// SAFETY: `name` is a string.
unsafe fn delete(name: *const u8, flags: u32) -> Bool {
    // SAFETY: the caller's string.
    let h = unsafe { CreateFileA(name, 0x1_0000, 7, null(), 3, flags | 0x0400_0000, 0) };
    if h == INVALID_HANDLE { FALSE } else { file::CloseHandle(h) }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn DeleteFileA(name: *const u8) -> Bool {
    // SAFETY: the caller's string.
    unsafe { delete(name, 0) }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn RemoveDirectoryA(name: *const u8) -> Bool {
    // SAFETY: the caller's string.
    unsafe { delete(name, 0x0200_0000) } // FILE_FLAG_BACKUP_SEMANTICS
}

#[unsafe(no_mangle)]
pub extern "system" fn MoveFileExA(_: *const u8, _: *const u8, _: u32) -> Bool {
    missing("kernel32.dll!MoveFileExA");
    fail(ERROR_NOT_SUPPORTED)
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetModuleFileNameA(module: usize, out: *mut u8, room: u32) -> u32 {
    let mut name = [0u16; MAX_PATH];
    // SAFETY: our buffer, then the caller's.
    unsafe {
        let n = misc::GetModuleFileNameW(module, name.as_mut_ptr(), MAX_PATH as u32) as usize;
        narrow(&name[..n], out, room as usize) as u32
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn LoadLibraryA(name: *const u8) -> usize {
    // SAFETY: the caller's string.
    unsafe { misc::GetModuleHandleW(path(name).as_ptr()) }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn FormatMessageA(
    flags: u32,
    source: *const u8,
    code: u32,
    language: u32,
    out: *mut u8,
    room: u32,
    arguments: *const u8,
) -> u32 {
    let mut text = [0u16; 128];
    // SAFETY: our buffer; the caller's, or the place for a pointer to ours
    // (FORMAT_MESSAGE_ALLOCATE_BUFFER, 0x100).
    unsafe {
        let to = text.as_mut_ptr();
        let own = flags & !0x100;
        let n = misc::FormatMessageW(own, source, code, language, to, 128, arguments) as usize;
        if n == 0 {
            return 0;
        }
        if flags & 0x100 == 0 {
            return narrow(&text[..n], out, room as usize) as u32;
        }
        let block = LocalAlloc(0, 3 * n + 1);
        out.cast::<*mut u8>().write_unaligned(block);
        if block.is_null() { 0 } else { narrow(&text[..n], block, 3 * n + 1) as u32 }
    }
}

/// SYSTEMTIME of the board's clock (it knows no time zone).
#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetLocalTime(out: *mut [u16; 8]) {
    let mut time = 0;
    // SAFETY: our word; the caller's SYSTEMTIME.
    unsafe {
        startup::GetSystemTimeAsFileTime(&mut time);
        let (days, ms) = (time / 10_000 / 86_400_000, time / 10_000 % 86_400_000);
        // From 1 March of the year 0 on, in eras of 400 years.
        let z = days + 584_694;
        let (era, day) = (z / 146_097, z % 146_097);
        let year = (day - day / 1460 + day / 36_524 - day / 146_096) / 365;
        let day = day - (365 * year + year / 4 - year / 100);
        let month = (5 * day + 2) / 153;
        let day = day - (153 * month + 2) / 5 + 1;
        let month = if month < 10 { month + 3 } else { month - 9 };
        let year = year + era * 400 + u64::from(month <= 2);
        // 1601-01-01 was a Monday.
        let date = [year, month, (days + 1) % 7, day];
        let clock = [ms / 3_600_000, ms / 60_000 % 60, ms / 1000 % 60, ms % 1000];
        for (n, v) in date.into_iter().chain(clock).enumerate() {
            out.cast::<u16>().add(n).write_unaligned(v as u16);
        }
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn GetTickCount() -> u32 {
    let mut now = 0;
    // SAFETY: our word, in units of 100 ns.
    unsafe { nt::query_counter(&mut now, null_mut()) };
    (now / 10_000) as u32
}

/// a * b / c, rounded.
#[unsafe(no_mangle)]
pub extern "system" fn MulDiv(a: i32, b: i32, c: i32) -> i32 {
    if c == 0 {
        return -1;
    }
    let (product, c) = (i64::from(a) * i64::from(b), i64::from(c));
    let v = (product.abs() + c.abs() / 2) / c.abs();
    i32::try_from(if (product < 0) != (c < 0) { -v } else { v }).unwrap_or(-1)
}

// --- GlobalAlloc and LocalAlloc: the heap's blocks. A handle is the address.

#[unsafe(no_mangle)]
pub extern "system" fn GlobalAlloc(flags: u32, size: usize) -> *mut u8 {
    heap::HeapAlloc(1, if flags & 0x40 != 0 { 8 } else { 0 }, size)
}

#[unsafe(no_mangle)]
pub extern "system" fn LocalAlloc(flags: u32, size: usize) -> *mut u8 {
    GlobalAlloc(flags, size)
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn GlobalFree(p: *mut u8) -> *mut u8 {
    // SAFETY: the caller's block, or null.
    unsafe { heap::HeapFree(1, 0, p) };
    null_mut()
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn LocalFree(p: *mut u8) -> *mut u8 {
    // SAFETY: the caller's block, or null.
    unsafe { GlobalFree(p) }
}

#[unsafe(no_mangle)]
pub extern "system" fn GlobalLock(p: *mut u8) -> *mut u8 {
    p
}

/// Nothing is locked any more, which is no error.
#[unsafe(no_mangle)]
pub extern "system" fn GlobalUnlock(_: *mut u8) -> Bool {
    fail(0)
}

// --- The program's start and its failures --------------------------------------------

/// The command line behind the program's name.
#[unsafe(no_mangle)]
pub extern "C" fn _get_narrow_winmain_command_line() -> *mut u8 {
    // SAFETY: the process's command line; a block with room for it.
    unsafe {
        let line = wide(misc::GetCommandLineW());
        let space = |c: u16| matches!(c, 0x20 | 9);
        let mut quoted = false;
        let mut end = line.iter().position(|&c| {
            quoted ^= c == 0x22;
            !quoted && space(c)
        });
        let end = end.get_or_insert(line.len());
        let rest = &line[*end..];
        let start = rest.iter().position(|&c| !space(c)).unwrap_or(rest.len());
        let room = 3 * (rest.len() - start) + 1;
        let out = ucrt::malloc(room);
        if !out.is_null() {
            narrow(&rest[start..], out, room);
        }
        out
    }
}

/// An assertion of the program's has failed: said, and it ends.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _wassert(message: *const u16, file: *const u16, line: u32) -> ! {
    let mut text = [0u8; 200];
    // SAFETY: the caller's strings.
    let (message, file) = unsafe { (wide(message), wide(file)) };
    let digits = [10_000, 1000, 100, 10, 1].map(|d| (line / d % 10) as u16 + 0x30);
    let parts = [file, &[0x3a], &digits, &[0x20], message];
    let all = parts.into_iter().flatten().map(|&c| if c < 0x80 { c as u8 } else { b'?' });
    let n =
        text.iter_mut().zip(b"assert: ".iter().copied().chain(all)).map(|(t, b)| *t = b).count();
    missing(core::str::from_utf8(&text[..n]).unwrap_or("assert"));
    ucrt::abort()
}

/// Handlers do not run here: the kernel ends a program at an exception.
#[unsafe(no_mangle)]
pub extern "C" fn __C_specific_handler(_: usize, _: usize, _: usize, _: usize) -> i32 {
    missing("vcruntime140.dll!__C_specific_handler");
    1 // ExceptionContinueSearch
}

/// No exception is being handled.
#[unsafe(no_mangle)]
pub extern "C" fn __current_exception() -> *const usize {
    static NONE: usize = 0;
    &raw const NONE
}

#[unsafe(no_mangle)]
pub extern "C" fn __current_exception_context() -> *const usize {
    __current_exception()
}
