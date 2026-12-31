//! The process, its environment, time, waits, modules, errors and text.

use crate::nt::{answer, parameter, parameter_text, peb, wide};
use crate::*;
use core::ptr::{null, null_mut};

// --- The process's start and end ------------------------------------------

/// Where the kernel starts a thread, as Windows' kernel32 (its name is in
/// every stack trace): the program's TLS callbacks, then its entry.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn BaseThreadInitThunk(
    _: u32,
    start: extern "system" fn(usize) -> u32,
    parameter: usize,
) -> ! {
    callbacks(1);
    ExitProcess(start(parameter))
}

/// Calls the program's TLS callbacks (PE format, ".tls Section").
fn callbacks(reason: u32) {
    // SAFETY: the program's image, whose headers the kernel checked.
    unsafe {
        let image: *const u8 = peb().add(0x10).cast::<*const u8>().read();
        let header = image.add(image.add(0x3c).cast::<u32>().read() as usize);
        let count = header.add(24 + 108).cast::<u32>().read();
        let directory = header.add(24 + 112 + 8 * 9).cast::<u32>().read() as usize;
        if count <= 9 || directory == 0 {
            return;
        }
        type Callback = extern "system" fn(*const u8, u32, usize);
        let mut list = image.add(directory + 24).cast::<*const Option<Callback>>().read();
        while !list.is_null()
            && let Some(callback) = list.read()
        {
            callback(image, reason, 0);
            list = list.add(1);
        }
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn ExitProcess(status: u32) -> ! {
    startup::end_of_fibers();
    callbacks(0);
    loop {
        // SAFETY: ends the process.
        unsafe { nt::terminate_process(nt::PROCESS, status) };
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn GetCurrentProcess() -> Handle {
    nt::PROCESS
}

#[unsafe(no_mangle)]
pub extern "system" fn GetCurrentThread() -> Handle {
    nt::THREAD
}

#[unsafe(no_mangle)]
pub extern "system" fn GetCommandLineW() -> *const u16 {
    parameter(0x78)
}

// --- The environment --------------------------------------------------------

/// The variables, each `name=value`.
pub fn environment() -> impl Iterator<Item = &'static [u16]> {
    let mut at: *const u16 = parameter(0x80);
    core::iter::from_fn(move || {
        // SAFETY: the kernel's block: strings, and an empty one at its end.
        let text = unsafe { wide(at) };
        if text.is_empty() {
            return None;
        }
        // SAFETY: past its zero.
        at = unsafe { at.add(text.len() + 1) };
        Some(text)
    })
}

fn upper(c: u16) -> u16 {
    if (0x61..0x7b).contains(&c) { c - 32 } else { c }
}

fn same(a: &[u16], b: &[u16]) -> bool {
    a.len() == b.len() && a.iter().zip(b).all(|(&a, &b)| upper(a) == upper(b))
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetEnvironmentVariableW(
    name: *const u16,
    out: *mut u16,
    room: u32,
) -> u32 {
    // SAFETY: the caller's string.
    let name = unsafe { wide(name) };
    for variable in environment() {
        let equals = variable.iter().skip(1).position(|&c| c == u16::from(b'='));
        if let Some(at) = equals
            && same(&variable[..at + 1], name)
        {
            // SAFETY: the caller's buffer.
            return unsafe { answer(&variable[at + 2..], out, room) };
        }
    }
    set_error(ERROR_ENVVAR_NOT_FOUND);
    0
}

// --- Time and waits -----------------------------------------------------------

#[unsafe(no_mangle)]
pub unsafe extern "system" fn QueryPerformanceCounter(out: *mut i64) -> Bool {
    // SAFETY: the caller's output.
    check(unsafe { nt::query_counter(out, null_mut()) })
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn QueryPerformanceFrequency(out: *mut i64) -> Bool {
    let mut now = 0;
    // SAFETY: the caller's output.
    check(unsafe { nt::query_counter(&mut now, out) })
}

/// Milliseconds as an NT interval (INFINITE: none).
fn interval(ms: u32) -> Option<i64> {
    (ms != u32::MAX).then(|| -10_000 * i64::from(ms))
}

#[unsafe(no_mangle)]
pub extern "system" fn WaitForSingleObject(h: Handle, ms: u32) -> u32 {
    let time = interval(ms);
    // SAFETY: the interval lives through the call.
    let status = unsafe { nt::wait(h, 0, time.as_ref().map_or(null(), |t| t)) };
    if status >> 31 != 0 {
        check(status);
        return u32::MAX;
    }
    status
}

/// WaitOnAddress may return although nothing changed, and its callers
/// look again: this looks every millisecond, so waking is nothing to do.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn WaitOnAddress(
    address: *const u8,
    compare: *const u8,
    size: usize,
    ms: u32,
) -> Bool {
    // SAFETY: the caller's `size` bytes at both.
    unsafe {
        for i in 0..size {
            if address.add(i).read_volatile() != compare.add(i).read() {
                return TRUE;
            }
        }
        if ms == 0 {
            return fail(1460); // ERROR_TIMEOUT
        }
        nt::delay(0, &-10_000);
    }
    TRUE
}

#[unsafe(no_mangle)]
pub extern "system" fn WakeByAddressSingle(_: *const u8) {}

#[unsafe(no_mangle)]
pub extern "system" fn WakeByAddressAll(_: *const u8) {}

// --- Memory ---------------------------------------------------------------------

#[unsafe(no_mangle)]
pub extern "system" fn VirtualAlloc(
    address: usize,
    size: usize,
    kind: u32,
    protect: u32,
) -> *mut u8 {
    let (mut base, mut size) = (address, size);
    // SAFETY: our words; new memory.
    let status = unsafe { nt::allocate(nt::PROCESS, &mut base, 0, &mut size, kind, protect) };
    if check(status) == TRUE { base as *mut u8 } else { null_mut() }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn VirtualFree(address: usize, size: usize, kind: u32) -> Bool {
    // MEM_RELEASE wants a size of zero.
    if kind & 0x8000 != 0 && size != 0 {
        return fail(ERROR_INVALID_PARAMETER);
    }
    let (mut base, mut size) = (address, size);
    // SAFETY: the caller gives the memory up.
    check(unsafe { nt::free(nt::PROCESS, &mut base, &mut size, kind) })
}

// --- Modules ----------------------------------------------------------------------

unsafe extern "C" {
    /// Where the linker put this DLL.
    static __ImageBase: u8;
}

pub fn this_module() -> usize {
    &raw const __ImageBase as usize
}

/// The DLL names this file answers to that programs look up.
fn is_this(name: &[u16]) -> bool {
    let start = name.iter().rposition(|&c| c == u16::from(b'\\')).map_or(0, |i| i + 1);
    let name = &name[start..];
    let dot = name.iter().position(|&c| c == u16::from(b'.')).unwrap_or(name.len());
    let base = &name[..dot];
    let ascii = |text: &str| {
        base.len() == text.len()
            && base.iter().zip(text.bytes()).all(|(&a, b)| upper(a) == u16::from(b))
    };
    // An API set's name, whatever it is a set of.
    let set = "API-MS-WIN-".bytes().map(u16::from);
    if base.len() > set.len() && base.iter().map(|&c| upper(c)).zip(set).all(|(a, b)| a == b) {
        return true;
    }
    if cfg!(feature = "graphics")
        && ["USER32", "GDI32", "COMCTL32", "COMDLG32", "VCRUNTIME140"].iter().any(|n| ascii(n))
    {
        return true;
    }
    ascii("KERNEL32") || ascii("KERNELBASE") || ascii("NTDLL")
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetModuleHandleW(name: *const u16) -> usize {
    if name.is_null() {
        // SAFETY: PEB.ImageBaseAddress.
        return unsafe { peb().add(0x10).cast::<usize>().read() };
    }
    // SAFETY: the caller's string.
    if is_this(unsafe { wide(name) }) {
        return this_module();
    }
    set_error(ERROR_MOD_NOT_FOUND);
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetModuleHandleA(name: *const u8) -> usize {
    let mut text = [0u16; 32];
    if name.is_null() {
        // SAFETY: a null name.
        return unsafe { GetModuleHandleW(null()) };
    }
    // SAFETY: the caller's string; the last unit stays zero.
    unsafe {
        for (i, unit) in text[..31].iter_mut().enumerate() {
            match name.add(i).read() {
                0 => break,
                c => *unit = c.into(),
            }
        }
        GetModuleHandleW(text.as_ptr())
    }
}

/// By name, or the image an address is in. Nothing is counted: no image is
/// ever unloaded here.
///
/// # Safety
/// `name` is null, a string or, with FROM_ADDRESS, any address; `module`
/// is null or can be written.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetModuleHandleExW(
    flags: u32,
    name: *const u16,
    module: *mut usize,
) -> Bool {
    const FROM_ADDRESS: u32 = 4;
    if module.is_null() {
        return fail(ERROR_INVALID_PARAMETER);
    }
    // SAFETY: the caller's string and output.
    unsafe {
        let found = if flags & FROM_ADDRESS != 0 {
            crate::startup::RtlPcToFileHeader(name as usize, null_mut())
        } else {
            GetModuleHandleW(name)
        };
        module.write(found);
        if found == 0 { fail(ERROR_MOD_NOT_FOUND) } else { TRUE }
    }
}

/// Loads nothing: the DLLs there are came with the program. A program that
/// asks for another one is told that it is not installed.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn LoadLibraryExW(name: *const u16, _: Handle, _: u32) -> usize {
    // SAFETY: the caller's string.
    unsafe { if name.is_null() { 0 } else { GetModuleHandleW(name) } }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetProcAddress(module: usize, name: *const u8) -> *const u8 {
    // Exports by name, sorted (PE format, ".edata Section").
    // SAFETY: this DLL's own headers; the caller's string.
    unsafe {
        if module != this_module() || (name as usize) < 0x1_0000 {
            set_error(ERROR_PROC_NOT_FOUND);
            return null();
        }
        let base = module as *const u8;
        let word = |at: usize| base.add(at).cast::<u32>().read() as usize;
        let exports = word(word(0x3c) + 24 + 112);
        let (functions, names, ordinals) =
            (word(exports + 28), word(exports + 32), word(exports + 36));
        let (mut low, mut high) = (0, word(exports + 24));
        while low < high {
            let middle = (low + high) / 2;
            let found = base.add(word(names + 4 * middle));
            let mut i = 0;
            while *found.add(i) == *name.add(i) && *found.add(i) != 0 {
                i += 1;
            }
            match (*found.add(i)).cmp(&*name.add(i)) {
                core::cmp::Ordering::Less => low = middle + 1,
                core::cmp::Ordering::Greater => high = middle,
                core::cmp::Ordering::Equal => {
                    let ordinal = base.add(ordinals + 2 * middle).cast::<u16>().read();
                    return base.add(word(functions + 4 * usize::from(ordinal)));
                }
            }
        }
    }
    set_error(ERROR_PROC_NOT_FOUND);
    null()
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetModuleFileNameW(module: usize, out: *mut u16, room: u32) -> u32 {
    if module != 0 && module == this_module() {
        missing("kernel32.dll!GetModuleFileNameW: of a DLL");
        set_error(ERROR_MOD_NOT_FOUND);
        return 0;
    }
    // SAFETY: the caller's buffer. ImagePathName.
    let n = unsafe { answer(parameter_text(0x60), out, room) };
    if n > room {
        set_error(ERROR_INSUFFICIENT_BUFFER);
        return room;
    }
    n
}

// --- Errors -------------------------------------------------------------------------

#[unsafe(no_mangle)]
pub extern "system" fn GetLastError() -> u32 {
    let code;
    // SAFETY: TEB.LastErrorValue.
    unsafe {
        core::arch::asm!("mov {0:e}, gs:[0x68]", out(reg) code,
            options(nostack, readonly, preserves_flags));
    }
    code
}

#[unsafe(no_mangle)]
pub extern "system" fn SetLastError(code: u32) {
    set_error(code);
}

/// The statuses gala micro's kernel answers with, as Win32 errors.
#[unsafe(no_mangle)]
pub extern "system" fn RtlNtStatusToDosError(status: u32) -> u32 {
    match status {
        0 => 0,
        0x103 => 997,                     // STATUS_PENDING
        0x8000_0005 => 234,               // STATUS_BUFFER_OVERFLOW
        0x8000_0006 => 18,                // STATUS_NO_MORE_FILES
        0xc000_0002 => 1,                 // STATUS_NOT_IMPLEMENTED
        0xc000_0003 => 87,                // STATUS_INVALID_INFO_CLASS
        0xc000_0004 => 24,                // STATUS_INFO_LENGTH_MISMATCH
        0xc000_0005 => 998,               // STATUS_ACCESS_VIOLATION
        0xc000_0008 => 6,                 // STATUS_INVALID_HANDLE
        0xc000_000d => 87,                // STATUS_INVALID_PARAMETER
        0xc000_000f | 0xc000_0034 => 2,   // STATUS_NO_SUCH_FILE, _OBJECT_NAME_NOT_FOUND
        0xc000_0010 | 0xc000_001c => 1,   // STATUS_INVALID_DEVICE_REQUEST, _SYSTEM_SERVICE
        0xc000_0011 => 38,                // STATUS_END_OF_FILE
        0xc000_0017 => 8,                 // STATUS_NO_MEMORY
        0xc000_0018 | 0xc000_0019 => 487, // STATUS_CONFLICTING_ADDRESSES
        0xc000_0022 | 0xc000_0056 => 5,   // STATUS_ACCESS_DENIED, _DELETE_PENDING
        0xc000_0023 => 122,               // STATUS_BUFFER_TOO_SMALL
        0xc000_0024 => 6,                 // STATUS_OBJECT_TYPE_MISMATCH
        0xc000_0033 => 123,               // STATUS_OBJECT_NAME_INVALID
        0xc000_0035 => 183,               // STATUS_OBJECT_NAME_COLLISION
        0xc000_003a => 3,                 // STATUS_OBJECT_PATH_NOT_FOUND
        0xc000_0043 => 32,                // STATUS_SHARING_VIOLATION
        0xc000_007f => 112,               // STATUS_DISK_FULL
        0xc000_009a => 1450,              // STATUS_INSUFFICIENT_RESOURCES
        0xc000_00a2 => 19,                // STATUS_MEDIA_WRITE_PROTECTED
        0xc000_00ba => 5,                 // STATUS_FILE_IS_A_DIRECTORY
        0xc000_00bb => 50,                // STATUS_NOT_SUPPORTED
        0xc000_0101 => 145,               // STATUS_DIRECTORY_NOT_EMPTY
        0xc000_0103 => 267,               // STATUS_NOT_A_DIRECTORY
        0xc000_012d => 1455,              // STATUS_COMMITMENT_LIMIT
        _ => 317,                         // ERROR_MR_MID_NOT_FOUND
    }
}

/// FormatMessageW of a system error (Microsoft's "System Error Codes").
#[unsafe(no_mangle)]
pub unsafe extern "system" fn FormatMessageW(
    flags: u32,
    _source: *const u8,
    code: u32,
    _language: u32,
    out: *mut u16,
    room: u32,
    _arguments: *const u8,
) -> u32 {
    let text = match code {
        1 => "Incorrect function.\r\n",
        2 => "The system cannot find the file specified.\r\n",
        3 => "The system cannot find the path specified.\r\n",
        5 => "Access is denied.\r\n",
        6 => "The handle is invalid.\r\n",
        50 => "The request is not supported.\r\n",
        87 => "The parameter is incorrect.\r\n",
        112 => "There is not enough space on the disk.\r\n",
        126 => "The specified module could not be found.\r\n",
        _ => "",
    };
    // From the system, not allocated.
    if flags & 0x1100 != 0x1000 || text.is_empty() || text.len() >= room as usize {
        set_error(317); // ERROR_MR_MID_NOT_FOUND
        return 0;
    }
    // SAFETY: the caller's buffer of `room` units.
    unsafe {
        for (i, b) in text.bytes().chain([0]).enumerate() {
            out.add(i).write(b.into());
        }
    }
    text.len() as u32
}

// --- Text ------------------------------------------------------------------------------

/// UTF-8 is what there is: the console's code page 437 has no table here.
fn utf8_only(page: u32) -> bool {
    if page != 65001 {
        missing("kernel32.dll!a code page other than UTF-8");
        set_error(ERROR_INVALID_PARAMETER);
    }
    page == 65001
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn WideCharToMultiByte(
    page: u32,
    _flags: u32,
    from: *const u16,
    length: i32,
    out: *mut u8,
    room: i32,
    _default: *const u8,
    _used: *mut Bool,
) -> i32 {
    if !utf8_only(page) {
        return 0;
    }
    // SAFETY: the caller's text and buffer.
    unsafe {
        let text = match usize::try_from(length) {
            Ok(n) => core::slice::from_raw_parts(from, n),
            Err(_) => core::slice::from_raw_parts(from, wide(from).len() + 1),
        };
        let mut n = 0;
        for c in char::decode_utf16(text.iter().copied()) {
            let mut bytes = [0; 4];
            let bytes = c.unwrap_or('\u{fffd}').encode_utf8(&mut bytes).as_bytes();
            if room > 0 {
                if n + bytes.len() > room as usize {
                    return fail(ERROR_INSUFFICIENT_BUFFER);
                }
                core::ptr::copy_nonoverlapping(bytes.as_ptr(), out.add(n), bytes.len());
            }
            n += bytes.len();
        }
        n as i32
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn MultiByteToWideChar(
    page: u32,
    flags: u32,
    from: *const u8,
    length: i32,
    out: *mut u16,
    room: i32,
) -> i32 {
    if !utf8_only(page) {
        return 0;
    }
    // SAFETY: the caller's text and buffer.
    unsafe {
        let length = usize::try_from(length).unwrap_or_else(|_| {
            let mut n = 0;
            while *from.add(n) != 0 {
                n += 1;
            }
            n + 1
        });
        let mut n = 0;
        for chunk in core::slice::from_raw_parts(from, length).utf8_chunks() {
            let bad = !chunk.invalid().is_empty();
            if bad && flags & 8 != 0 {
                return fail(ERROR_NO_UNICODE_TRANSLATION); // MB_ERR_INVALID_CHARS
            }
            let end = if bad { "\u{fffd}" } else { "" };
            for unit in chunk.valid().encode_utf16().chain(end.encode_utf16()) {
                if room > 0 {
                    if n >= room as usize {
                        return fail(ERROR_INSUFFICIENT_BUFFER);
                    }
                    out.add(n).write(unit);
                }
                n += 1;
            }
        }
        n as i32
    }
}

/// `en-US`, by name (MUI_LANGUAGE_NAME).
#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetUserPreferredUILanguages(
    flags: u32,
    count: *mut u32,
    out: *mut u16,
    room: *mut u32,
) -> Bool {
    const LANGUAGES: &[u8] = b"en-US\0\0";
    if flags & !8 != 0 {
        missing("kernel32.dll!GetUserPreferredUILanguages: flags");
        return fail(ERROR_INVALID_PARAMETER);
    }
    // SAFETY: the caller's outputs.
    unsafe {
        let had = room.read() as usize;
        room.write(LANGUAGES.len() as u32);
        count.write(1);
        if !out.is_null() {
            if had < LANGUAGES.len() {
                return fail(ERROR_INSUFFICIENT_BUFFER);
            }
            for (i, &b) in LANGUAGES.iter().enumerate() {
                out.add(i).write(b.into());
            }
        }
    }
    TRUE
}
