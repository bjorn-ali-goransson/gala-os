//! File mappings (sections) and the remaining functions Nginx imports:
//! ANSI variants, module and version queries, process exit codes, file
//! times and sizes, disk space.

use super::sync::ansi_to_wide;
use super::*;

#[cfg_attr(
    target_arch = "x86",
    link(name = "ntdll", kind = "raw-dylib", import_name_type = "undecorated")
)]
#[cfg_attr(not(target_arch = "x86"), link(name = "ntdll", kind = "raw-dylib"))]
unsafe extern "system" {
    fn NtCreateSection(
        handle: *mut Handle,
        access: u32,
        attributes: *const ObjectAttributes,
        size: *const i64,
        protect: u32,
        allocation: u32,
        file: Handle,
    ) -> u32;
    fn NtMapViewOfSection(
        section: Handle,
        process: isize,
        base: *mut *mut c_void,
        zero_bits: usize,
        commit: usize,
        offset: *const i64,
        size: *mut usize,
        inherit: u32,
        allocation: u32,
        protect: u32,
    ) -> u32;
    fn NtUnmapViewOfSection(process: isize, base: *mut c_void) -> u32;
    fn NtProtectVirtualMemory(
        process: isize,
        base: *mut *mut c_void,
        size: *mut usize,
        protect: u32,
        old: *mut u32,
    ) -> u32;
    fn NtQuerySystemTime(time: *mut i64) -> u32;
    fn LdrGetDllHandle(
        path: *const u16,
        flags: *const u32,
        name: *const UnicodeString,
        base: *mut Handle,
    ) -> u32;
}

const SEC_COMMIT: u32 = 0x800_0000;
const VIEW_SHARE: u32 = 1;
const ERROR_INSUFFICIENT_BUFFER: u32 = 122;

/// CreateFileMappingW: a section backed by the file, or by the page file
/// for INVALID_HANDLE_VALUE; optionally named. flProtect has the pages'
/// protection and what kind of section it is (SEC_IMAGE and the like;
/// none: SEC_COMMIT). The handle allows what the protection does, and no
/// more: a view that asks for more is refused by it, with
/// ERROR_ACCESS_DENIED (kernel32_system_test).
#[unsafe(no_mangle)]
pub extern "system" fn CreateFileMappingW(
    file: Handle,
    attributes: *mut c_void,
    protect: u32,
    size_high: u32,
    size_low: u32,
    name: *const u16,
) -> Handle {
    // SECURITY_ATTRIBUTES: only bInheritHandle matters here (OBJ_INHERIT).
    let inherit = if super::sync::inheritable(attributes) { 0x02 } else { 0 };
    // The SECURITY_ATTRIBUTES' descriptor (Chromium's sections have an
    // empty DACL, which keeps their read-only handles read-only).
    let descriptor = super::security_descriptor(attributes);
    let size = (i64::from(size_high) << 32) | i64::from(size_low);
    let size_ptr = if size == 0 { core::ptr::null() } else { &size as *const i64 };
    let file = if file == INVALID_HANDLE_VALUE { core::ptr::null_mut() } else { file };
    let mut h = core::ptr::null_mut();
    let mut path = [0u16; 300];
    let named = named_path(name, &mut path);
    let Some(len) = named else { return fail_with(ERROR_INVALID_PARAMETER, core::ptr::null_mut()) };
    let us = UnicodeString {
        length: (len * 2) as u16,
        maximum_length: (len * 2) as u16,
        buffer: path.as_ptr(),
    };
    let oa = ObjectAttributes {
        length: size_of::<ObjectAttributes>() as u32,
        root_directory: 0,
        object_name: &us,
        attributes: 0x80 | inherit, // OBJ_OPENIF
        security_descriptor: descriptor,
        security_quality_of_service: 0,
    };
    // Unnamed: attributes only for an inheritable handle or a descriptor.
    let unnamed = ObjectAttributes {
        length: size_of::<ObjectAttributes>() as u32,
        root_directory: 0,
        object_name: core::ptr::null(),
        attributes: inherit,
        security_descriptor: descriptor,
        security_quality_of_service: 0,
    };
    let oa_ptr = match (name.is_null(), inherit != 0 || descriptor != 0) {
        (false, _) => &oa as *const ObjectAttributes,
        (true, true) => &unnamed as *const ObjectAttributes,
        (true, false) => core::ptr::null(),
    };
    const SEC_FLAGS: u32 = 0xff00_0000;
    let kind = if protect & SEC_FLAGS == 0 { SEC_COMMIT } else { protect & SEC_FLAGS };
    let protect = protect & !SEC_FLAGS;
    let access = section_rights(protect);
    // SAFETY: valid pointers for the call.
    let status = unsafe { NtCreateSection(&mut h, access, oa_ptr, size_ptr, protect, kind, file) };
    match status {
        STATUS_SUCCESS => {
            SetLastError(0);
            h
        }
        STATUS_OBJECT_NAME_EXISTS => fail_with(ERROR_ALREADY_EXISTS, h),
        _ => fail(status, core::ptr::null_mut()),
    }
}

/// The access CreateFileMapping's handle has to a section whose pages are
/// `protect`: STANDARD_RIGHTS_REQUIRED, SECTION_QUERY and SECTION_MAP_READ,
/// with SECTION_MAP_WRITE where they may be written to and
/// SECTION_MAP_EXECUTE where they may run.
fn section_rights(protect: u32) -> u32 {
    let write = if matches!(protect & 0xff, 0x04 | 0x40) { 0x2 } else { 0 };
    let execute = if protect & 0xf0 != 0 { 0x8 } else { 0 };
    0xf_0005 | write | execute
}

/// The session path of an object name in `path`; Some(0) for no name.
fn named_path(name: *const u16, path: &mut [u16; 300]) -> Option<usize> {
    if name.is_null() {
        return Some(0);
    }
    super::sync::session_path(name, path)
}

#[cfg_attr(
    target_arch = "x86",
    link(name = "ntdll", kind = "raw-dylib", import_name_type = "undecorated")
)]
#[cfg_attr(not(target_arch = "x86"), link(name = "ntdll", kind = "raw-dylib"))]
unsafe extern "system" {
    fn NtOpenSection(handle: *mut Handle, access: u32, attributes: *const ObjectAttributes) -> u32;
}

/// OpenFileMappingW: a named section (FILE_MAP_* are the SECTION_*
/// rights; FILE_MAP_ALL_ACCESS is SECTION_ALL_ACCESS).
#[unsafe(no_mangle)]
pub extern "system" fn OpenFileMappingW(access: u32, inherit: Bool, name: *const u16) -> Handle {
    if name.is_null() {
        return fail_with(ERROR_INVALID_PARAMETER, core::ptr::null_mut());
    }
    let mut path = [0u16; 300];
    let Some(len) = named_path(name, &mut path) else {
        return fail_with(ERROR_INVALID_PARAMETER, core::ptr::null_mut());
    };
    let us = UnicodeString {
        length: (len * 2) as u16,
        maximum_length: (len * 2) as u16,
        buffer: path.as_ptr(),
    };
    let oa = ObjectAttributes {
        length: size_of::<ObjectAttributes>() as u32,
        root_directory: 0,
        object_name: &us,
        attributes: if inherit != 0 { 0x2 } else { 0 },
        security_descriptor: 0,
        security_quality_of_service: 0,
    };
    let mut h = core::ptr::null_mut();
    // SAFETY: valid output pointer and attributes.
    let status = unsafe { NtOpenSection(&mut h, access, &oa) };
    if status != STATUS_SUCCESS { fail(status, core::ptr::null_mut()) } else { h }
}

#[unsafe(no_mangle)]
pub extern "system" fn CreateFileMappingA(
    file: Handle,
    attributes: *mut c_void,
    protect: u32,
    size_high: u32,
    size_low: u32,
    name: *const u8,
) -> Handle {
    let mut buf = [0u16; 260];
    let wide = if name.is_null() {
        core::ptr::null()
    } else if ansi_to_wide(name, &mut buf).is_some() {
        buf.as_ptr()
    } else {
        return fail_with(ERROR_INVALID_PARAMETER, core::ptr::null_mut());
    };
    CreateFileMappingW(file, attributes, protect, size_high, size_low, wide)
}

/// MapViewOfFileEx: FILE_MAP_* access to page protection; at `base` if
/// given.
#[unsafe(no_mangle)]
pub extern "system" fn MapViewOfFileEx(
    section: Handle,
    access: u32,
    offset_high: u32,
    offset_low: u32,
    bytes: usize,
    base: *mut c_void,
) -> *mut c_void {
    // Writing wins over reading and reading over copying; without any of
    // them, FILE_MAP_EXECUTE alone included, the view has no access
    // (Windows 11: kernel32_system_test).
    let protect = match access {
        a if a & 2 != 0 => 0x04, // FILE_MAP_WRITE (and ALL_ACCESS): PAGE_READWRITE
        a if a & 4 != 0 => 0x02, // FILE_MAP_READ: PAGE_READONLY
        a if a & 1 != 0 => 0x08, // FILE_MAP_COPY: PAGE_WRITECOPY
        _ => 0x01,               // PAGE_NOACCESS
    };
    let execute = access & 0x20 != 0 && protect != 0x01; // FILE_MAP_EXECUTE
    let protect = if execute { protect << 4 } else { protect };
    let offset = (i64::from(offset_high) << 32) | i64::from(offset_low);
    let (mut at, mut size) = (base, bytes);
    // SAFETY: valid in/out pointers.
    let status = unsafe {
        NtMapViewOfSection(
            section,
            CURRENT_PROCESS,
            &mut at,
            0,
            0,
            &offset,
            &mut size,
            VIEW_SHARE,
            0,
            protect,
        )
    };
    if !matches!(status, STATUS_SUCCESS | 0x4000_0003 | 0x4000_000e) {
        // (STATUS_IMAGE_NOT_AT_BASE and STATUS_IMAGE_MACHINE_TYPE_MISMATCH
        // are successes: the view is mapped.)
        return fail(status, core::ptr::null_mut());
    }
    at
}

#[unsafe(no_mangle)]
pub extern "system" fn MapViewOfFile(
    section: Handle,
    access: u32,
    offset_high: u32,
    offset_low: u32,
    bytes: usize,
) -> *mut c_void {
    MapViewOfFileEx(section, access, offset_high, offset_low, bytes, core::ptr::null_mut())
}

#[unsafe(no_mangle)]
pub extern "system" fn UnmapViewOfFile(base: *mut c_void) -> Bool {
    // SAFETY: the kernel validates the address.
    let status = unsafe { NtUnmapViewOfSection(CURRENT_PROCESS, base) };
    if status != STATUS_SUCCESS { fail(status, FALSE) } else { TRUE }
}

#[unsafe(no_mangle)]
pub extern "system" fn VirtualProtect(
    address: *mut c_void,
    size: usize,
    protect: u32,
    old: *mut u32,
) -> Bool {
    let (mut base, mut len) = (address, size);
    // SAFETY: valid in/out pointers; `old` is the caller's.
    let status =
        unsafe { NtProtectVirtualMemory(CURRENT_PROCESS, &mut base, &mut len, protect, old) };
    if status != STATUS_SUCCESS { fail(status, FALSE) } else { TRUE }
}

/// VirtualProtectEx(process, ...): VirtualProtect in another process
/// (PROCESS_VM_OPERATION) or this one.
#[unsafe(no_mangle)]
pub extern "system" fn VirtualProtectEx(
    process: Handle,
    address: *mut c_void,
    size: usize,
    protect: u32,
    old: *mut u32,
) -> Bool {
    let (mut base, mut len) = (address, size);
    // SAFETY: valid in/out pointers; `old` is the caller's.
    let status =
        unsafe { NtProtectVirtualMemory(process as isize, &mut base, &mut len, protect, old) };
    if status != STATUS_SUCCESS { fail(status, FALSE) } else { TRUE }
}

// kernelbase's, which kernel32 imports as Windows' does: so kernelbase
// is loaded wherever kernel32 is, after it in load order and initialized
// before it (ARCHITECTURE "API sets").
#[cfg_attr(
    target_arch = "x86",
    link(name = "kernelbase", kind = "raw-dylib", import_name_type = "undecorated")
)]
#[cfg_attr(not(target_arch = "x86"), link(name = "kernelbase", kind = "raw-dylib"))]
unsafe extern "system" {
    fn QueryUnbiasedInterruptTimePrecise(time: *mut u64);
}

/// QueryUnbiasedInterruptTime: KUSER_SHARED_DATA's InterruptTime (100 ns
/// since boot; gala does not sleep, so biased and unbiased agree), as
/// kernelbase's QueryUnbiasedInterruptTimePrecise reads it (gala's clock
/// is not coarser than the precise one).
#[unsafe(no_mangle)]
pub extern "system" fn QueryUnbiasedInterruptTime(time: *mut u64) -> Bool {
    if time.is_null() {
        return fail_with(ERROR_INVALID_PARAMETER, FALSE);
    }
    // SAFETY: the caller's output, checked present.
    unsafe { QueryUnbiasedInterruptTimePrecise(time) };
    TRUE
}

/// GetSystemTimePreciseAsFileTime: the system time has the clock's full
/// precision here already.
#[unsafe(no_mangle)]
pub extern "system" fn GetSystemTimePreciseAsFileTime(time: *mut u64) {
    let mut t = 0i64;
    // SAFETY: valid output pointers.
    unsafe {
        NtQuerySystemTime(&mut t);
        core::ptr::write_unaligned(time, t as u64);
    }
}

/// KUSER_SHARED_DATA's TimeZoneBias (+0x20, a KSYSTEM_TIME): UTC minus
/// local time, in 100 ns units.
fn time_zone_bias() -> i64 {
    let p = 0x7ffe_0020 as *const u32;
    loop {
        // SAFETY: KUSER_SHARED_DATA is mapped read-only in every process.
        let (high1, low, high2) = unsafe {
            let high1 = core::ptr::read_volatile(p.add(1));
            let low = core::ptr::read_volatile(p);
            (high1, low, core::ptr::read_volatile(p.add(2)))
        };
        if high1 == high2 {
            return ((u64::from(high1) << 32) | u64::from(low)) as i64;
        }
    }
}

/// FileTimeToLocalFileTime: UTC to local time (the current bias).
#[unsafe(no_mangle)]
pub extern "system" fn FileTimeToLocalFileTime(utc: *const u64, local: *mut u64) -> Bool {
    if utc.is_null() || local.is_null() {
        return fail_with(ERROR_INVALID_PARAMETER, FALSE);
    }
    // SAFETY: the caller's FILETIMEs.
    unsafe { local.write_unaligned(utc.read_unaligned().wrapping_sub(time_zone_bias() as u64)) };
    TRUE
}

/// LocalFileTimeToFileTime: local time to UTC (the current bias).
#[unsafe(no_mangle)]
pub extern "system" fn LocalFileTimeToFileTime(local: *const u64, utc: *mut u64) -> Bool {
    if utc.is_null() || local.is_null() {
        return fail_with(ERROR_INVALID_PARAMETER, FALSE);
    }
    // SAFETY: the caller's FILETIMEs.
    unsafe { utc.write_unaligned(local.read_unaligned().wrapping_add(time_zone_bias() as u64)) };
    TRUE
}

/// CompareFileTime: -1, 0 or 1.
#[unsafe(no_mangle)]
pub extern "system" fn CompareFileTime(a: *const u64, b: *const u64) -> i32 {
    // SAFETY: the caller's FILETIMEs.
    let (a, b) = unsafe { (a.read_unaligned(), b.read_unaligned()) };
    a.cmp(&b) as i32
}

/// GetSystemTimeAsFileTime: 100 ns intervals since 1601 (UTC), as of the
/// last clock tick: KUSER_SHARED_DATA's SystemTime (a KSYSTEM_TIME at
/// +0x14, read until High1Time and High2Time agree), as on Windows. The
/// precise time is GetSystemTimePreciseAsFileTime's.
#[unsafe(no_mangle)]
pub extern "system" fn GetSystemTimeAsFileTime(time: *mut u64) {
    let p = 0x7ffe_0014 as *const u32;
    let t = loop {
        // SAFETY: KUSER_SHARED_DATA is mapped read-only in every process.
        let (high1, low, high2) = unsafe {
            let high1 = core::ptr::read_volatile(p.add(1));
            let low = core::ptr::read_volatile(p);
            (high1, low, core::ptr::read_volatile(p.add(2)))
        };
        if high1 == high2 {
            break (u64::from(high1) << 32) | u64::from(low);
        }
    };
    // SAFETY: the caller's output.
    unsafe { core::ptr::write_unaligned(time, t) };
}

#[unsafe(no_mangle)]
pub extern "system" fn TerminateProcess(process: Handle, code: u32) -> Bool {
    // SAFETY: the kernel validates the handle.
    let status = unsafe { NtTerminateProcess(process as isize, code) };
    if status != STATUS_SUCCESS { fail(status, FALSE) } else { TRUE }
}

/// GetExitCodeProcess: the exit status, or STILL_ACTIVE (259).
#[unsafe(no_mangle)]
pub extern "system" fn GetExitCodeProcess(process: Handle, code: *mut u32) -> Bool {
    let info = match process_basic(process) {
        Ok(b) => b,
        Err(status) => return fail(status, FALSE),
    };
    // SAFETY: the caller's output pointer.
    unsafe { *code = info.exit_status };
    TRUE
}

/// GetCommandLineA: the command line in the ANSI code page (UTF-8 on
/// gala), converted once.
#[unsafe(no_mangle)]
pub extern "system" fn GetCommandLineA() -> *const u8 {
    static LINE: core::sync::atomic::AtomicPtr<u8> =
        core::sync::atomic::AtomicPtr::new(core::ptr::null_mut());
    let have = LINE.load(core::sync::atomic::Ordering::Acquire);
    if !have.is_null() {
        return have;
    }
    let wide = wide_slice(GetCommandLineW());
    let size = wide.len() * 3 + 1;
    let buf = VirtualAlloc(core::ptr::null_mut(), size, 0x3000, 4).cast::<u8>();
    if buf.is_null() {
        return c"".as_ptr().cast();
    }
    let (n, _) = narrow_into(wide, buf, size);
    // SAFETY: n < size.
    unsafe { *buf.add(n) = 0 };
    match LINE.compare_exchange(
        core::ptr::null_mut(),
        buf,
        core::sync::atomic::Ordering::AcqRel,
        core::sync::atomic::Ordering::Acquire,
    ) {
        Ok(_) => buf,
        Err(other) => {
            VirtualFree(buf.cast(), 0, 0x8000);
            other
        }
    }
}

/// Writes `wide` as UTF-8 into `out` (at most `size - 1` bytes, never
/// part of a character); returns the byte count and whether all of
/// `wide` fit.
fn narrow_into(wide: &[u16], out: *mut u8, size: usize) -> (usize, bool) {
    let mut n = 0;
    for c in char::decode_utf16(wide.iter().copied()) {
        let mut b = [0u8; 4];
        let s = c.unwrap_or(char::REPLACEMENT_CHARACTER).encode_utf8(&mut b);
        if n + s.len() + 1 > size {
            return (n, false);
        }
        // SAFETY: within `size` bytes of the caller's buffer.
        unsafe { core::ptr::copy_nonoverlapping(s.as_ptr(), out.add(n), s.len()) };
        n += s.len();
    }
    (n, true)
}

/// The UTF-8 length of `wide` (unpaired surrogates as U+FFFD).
fn narrow_len(wide: &[u16]) -> usize {
    char::decode_utf16(wide.iter().copied())
        .map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER).len_utf8())
        .sum()
}

/// GetEnvironmentVariableA: as GetEnvironmentVariableW, in UTF-8: the
/// length without the NUL, or the size needed with it when `size` is too
/// small. Any value fits (up to the environment's 32767 characters).
#[unsafe(no_mangle)]
pub extern "system" fn GetEnvironmentVariableA(name: *const u8, buf: *mut u8, size: u32) -> u32 {
    let mut wname = [0u16; 260];
    let Some(n) = ansi_to_wide(name, &mut wname) else {
        return fail_with(ERROR_INVALID_PARAMETER, 0);
    };
    let found = with_env_value(&wname[..n], |value| {
        let len = narrow_len(value);
        if buf.is_null() || len + 1 > size as usize {
            return (len + 1) as u32;
        }
        let (written, _) = narrow_into(value, buf, size as usize);
        // SAFETY: the caller's buffer of `size` bytes; written < size.
        unsafe { *buf.add(written) = 0 };
        written as u32
    });
    found.unwrap_or_else(|| fail_with(ERROR_ENVVAR_NOT_FOUND, 0))
}

#[unsafe(no_mangle)]
pub extern "system" fn SetEnvironmentVariableA(name: *const u8, value: *const u8) -> Bool {
    let mut wname = [0u16; 260];
    if ansi_to_wide(name, &mut wname).is_none() {
        return fail_with(ERROR_INVALID_PARAMETER, FALSE);
    }
    if value.is_null() {
        return SetEnvironmentVariableW(wname.as_ptr(), core::ptr::null());
    }
    // The value in UTF-16 needs at most as many units as it has bytes:
    // a heap block of that size, so a value of any length converts.
    // SAFETY: the caller's NUL-terminated string.
    let units = unsafe { strlen(value) } + 1;
    let heap = super::heap::GetProcessHeap();
    let block = super::heap::HeapAlloc(heap, 0, units * size_of::<u16>()).cast::<u16>();
    if block.is_null() {
        return fail_with(ERROR_NOT_ENOUGH_MEMORY, FALSE);
    }
    // SAFETY: our block of `units` units.
    let wvalue = unsafe { core::slice::from_raw_parts_mut(block, units) };
    let result = if ansi_to_wide(value, wvalue).is_none() {
        fail_with(ERROR_INVALID_PARAMETER, FALSE)
    } else {
        SetEnvironmentVariableW(wname.as_ptr(), block)
    };
    super::heap::HeapFree(heap, 0, block.cast());
    result
}

/// The PEB's ImageBaseAddress.
pub(crate) fn image_base() -> Handle {
    // SAFETY: the PEB's ImageBaseAddress.
    unsafe { *((peb() + PEB_IMAGE_BASE) as *const Handle) }
}

/// Records a module `GetModuleHandle` did not find, with the name asked
/// for (the ledger's "other", the NTSTATUS as the detail). The miss is
/// not a gap in gala -- a program probing for a module that was never
/// loaded gets the same NULL on Windows -- but it is the only record of
/// the name: a missing export leaves `missing export` and 127, a load
/// that fails leaves `missing dll` or `load failed`, and this answer
/// (ERROR_MOD_NOT_FOUND, 126) left nothing at all, so a program that
/// gave up over a module nobody could name was invisible
/// (docs/OBSERVABILITY.md).
fn note_module_miss(name: *const u16, len: usize, status: u32) {
    let mut line = [0u8; 96];
    let head = b"kernel32.dll!GetModuleHandle(";
    line[..head.len()].copy_from_slice(head);
    let mut n = head.len();
    // SAFETY: `len` characters of the caller's name, measured above.
    for &c in unsafe { core::slice::from_raw_parts(name, len) } {
        if n + 1 >= line.len() {
            break;
        }
        // The ledger's names are printable ASCII without quotes or
        // backslashes (it writes them as JSON), so a module named by
        // path keeps its shape with forward slashes.
        let b = if (0x20..0x7f).contains(&c) { c as u8 } else { b'?' };
        line[n] = match b {
            b'\\' => b'/',
            b'"' => b'?',
            _ => b,
        };
        n += 1;
    }
    line[n] = b')';
    note(&line[..n + 1], status.into());
}

#[unsafe(no_mangle)]
pub extern "system" fn GetModuleHandleW(name: *const u16) -> Handle {
    if name.is_null() {
        return image_base();
    }
    let len = wide_len(name);
    let us =
        UnicodeString { length: (len * 2) as u16, maximum_length: (len * 2) as u16, buffer: name };
    let mut base = core::ptr::null_mut();
    // SAFETY: valid UNICODE_STRING and output pointer.
    let status = unsafe { LdrGetDllHandle(core::ptr::null(), core::ptr::null(), &us, &mut base) };
    if status != STATUS_SUCCESS {
        note_module_miss(name, len, status);
        return fail(status, core::ptr::null_mut());
    }
    base
}

#[unsafe(no_mangle)]
pub extern "system" fn GetModuleHandleA(name: *const u8) -> Handle {
    if name.is_null() {
        return image_base();
    }
    let mut wide = [0u16; 260];
    if ansi_to_wide(name, &mut wide).is_none() {
        return fail_with(ERROR_INVALID_PARAMETER, core::ptr::null_mut());
    }
    GetModuleHandleW(wide.as_ptr())
}

/// GetModuleFileNameA: the executable's path (other modules: reported).
#[unsafe(no_mangle)]
pub extern "system" fn GetModuleFileNameA(module: Handle, buf: *mut u8, size: u32) -> u32 {
    let (path, len) = match super::process::module_path(module) {
        Ok(p) => p,
        Err(e) => return fail_with(e, 0),
    };
    let path = &path[..len];
    if size == 0 {
        return fail_with(ERROR_INSUFFICIENT_BUFFER, 0);
    }
    let (n, whole) = narrow_into(path, buf, size as usize);
    // SAFETY: n < size.
    unsafe { *buf.add(n) = 0 };
    if !whole {
        // Truncated, as documented: the buffer size and this error (the
        // cut never splits a character, so fewer bytes may be written).
        return fail_with(ERROR_INSUFFICIENT_BUFFER, size);
    }
    n as u32
}

/// The version Windows reports to this program: the real one (from
/// KUSER_SHARED_DATA) if the executable's compatibility manifest
/// (RT_MANIFEST resource) declares Windows 10/11
/// ({8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}), 6.3.9600 if it declares
/// Windows 8.1 ({1f676c76-80e1-4239-95bb-83d0f6d0da78}), else 6.2.9200
/// (what Windows tells programs that declare neither). Found once.
pub(crate) fn reported_version() -> (u32, u32, u32) {
    use core::sync::atomic::{AtomicU64, Ordering};
    static CACHE: AtomicU64 = AtomicU64::new(0);
    let cached = CACHE.load(Ordering::Relaxed);
    if cached != 0 {
        return ((cached >> 48) as u32, (cached >> 32) as u32 & 0xffff, cached as u32);
    }
    let manifest = manifest_text(image_base() as usize);
    let has = |guid: &[u8]| {
        manifest
            .windows(guid.len())
            .any(|w| w.iter().zip(guid).all(|(a, b)| a.to_ascii_lowercase() == *b))
    };
    let v = if has(b"8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a") {
        let at = |o: usize| {
            // SAFETY: KUSER_SHARED_DATA is mapped read-only at 0x7ffe0000.
            unsafe { *((0x7ffe_0000 + o) as *const u32) }
        };
        (at(0x26c), at(0x270), at(0x260) & 0xffff)
    } else if has(b"1f676c76-80e1-4239-95bb-83d0f6d0da78") {
        (6, 3, 9600)
    } else {
        (6, 2, 9200)
    };
    CACHE.store(u64::from(v.0) << 48 | u64::from(v.1) << 32 | u64::from(v.2), Ordering::Relaxed);
    v
}

/// The text of the image's RT_MANIFEST resource 1 (empty if none).
fn manifest_text(base: usize) -> &'static [u8] {
    use crate::resource::{Key, find_resource, resource_bytes};
    find_resource(base, Key::Id(24), Key::Id(1), 0).map_or(&[], |e| resource_bytes(base, e))
}

/// GetVersionExA/W: the version reported to this program
/// (`reported_version`); OSVERSIONINFO(EX)A is 148/156 bytes, the W
/// forms 276/284.
#[unsafe(no_mangle)]
pub extern "system" fn GetVersionExA(info: *mut u8) -> Bool {
    version_info(info, 148, 156)
}

#[unsafe(no_mangle)]
pub extern "system" fn GetVersionExW(info: *mut u8) -> Bool {
    version_info(info, 276, 284)
}

fn version_info(info: *mut u8, plain: u32, ex: u32) -> Bool {
    if info.is_null() {
        return fail_with(ERROR_INVALID_PARAMETER, FALSE);
    }
    let (major, minor, build) = reported_version();
    // SAFETY: the caller's structure, its size in the first field.
    unsafe {
        let size = *(info as *const u32);
        if size != plain && size != ex {
            return fail_with(ERROR_INSUFFICIENT_BUFFER, FALSE);
        }
        core::ptr::write_bytes(info.add(4), 0, size as usize - 4);
        let fields = [major, minor, build, 2]; // VER_PLATFORM_WIN32_NT
        for (i, v) in fields.iter().enumerate() {
            core::ptr::write_unaligned(info.add(4 + 4 * i).cast::<u32>(), *v);
        }
        if size == ex {
            *info.add(size as usize - 2) = 1; // wProductType: VER_NT_WORKSTATION
        }
    }
    TRUE
}

/// SetStdHandle: replaces a standard handle in the process parameters.
#[unsafe(no_mangle)]
pub extern "system" fn SetStdHandle(which: u32, h: Handle) -> Bool {
    let Some(offset) = std_handle_offset(which) else {
        return fail_with(6, FALSE);
    };
    // SAFETY: the process parameters' standard handle.
    unsafe { *((process_parameters() + offset) as *mut Handle) = h };
    TRUE
}

#[cfg_attr(
    target_arch = "x86",
    link(name = "ntdll", kind = "raw-dylib", import_name_type = "undecorated")
)]
#[cfg_attr(not(target_arch = "x86"), link(name = "ntdll", kind = "raw-dylib"))]
unsafe extern "system" {
    fn RtlRaiseException(record: *mut u8);
}

/// EXCEPTION_MAXIMUM_PARAMETERS.
const EXCEPTION_MAXIMUM_PARAMETERS: u32 = 15;
const EXCEPTION_NONCONTINUABLE: u32 = 1;
const EXCEPTION_SOFTWARE_ORIGINATE: u32 = 0x80;

/// RaiseException(code, flags, count, arguments): raises a software
/// exception with at most EXCEPTION_MAXIMUM_PARAMETERS parameters
/// (more are cut, as documented). Returns if a handler continues
/// execution.
///
/// # Safety
/// `args` must hold `count` values (or be null with count 0).
#[unsafe(no_mangle)]
pub unsafe extern "system" fn RaiseException(
    code: u32,
    flags: u32,
    count: u32,
    args: *const usize,
) {
    // EXCEPTION_RECORD.
    #[repr(C)]
    struct ExceptionRecord {
        code: u32,
        flags: u32,
        record: usize,
        address: usize,
        count: u32,
        information: [usize; 15],
    }
    let count = if args.is_null() { 0 } else { count.min(EXCEPTION_MAXIMUM_PARAMETERS) };
    let mut record = ExceptionRecord {
        code,
        // EXCEPTION_SOFTWARE_ORIGINATE (0x80, current winnt.h): Windows 11
        // 25H2 marks the record RaiseException makes (measured with flags
        // 0; whether RtlRaiseException itself sets it is not known).
        flags: flags & EXCEPTION_NONCONTINUABLE | EXCEPTION_SOFTWARE_ORIGINATE,
        record: 0,
        address: 0,
        count,
        information: [0; 15],
    };
    for i in 0..count as usize {
        // SAFETY: the caller's array of `count` values.
        record.information[i] = unsafe { *args.add(i) };
    }
    // SAFETY: a complete EXCEPTION_RECORD; RtlRaiseException fills in
    // ExceptionAddress.
    unsafe { RtlRaiseException((&raw mut record).cast()) };
}

/// SetUnhandledExceptionFilter: remembered and returned (UnhandledExceptionFilter
/// calls it); gala's ntdll ends a process with an unhandled exception
/// without calling it (yet).
#[unsafe(no_mangle)]
pub extern "system" fn SetUnhandledExceptionFilter(filter: usize) -> usize {
    FILTER.swap(filter, core::sync::atomic::Ordering::AcqRel)
}

static FILTER: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

/// The filter SetUnhandledExceptionFilter set (0: none).
pub(crate) fn unhandled_filter() -> usize {
    FILTER.load(core::sync::atomic::Ordering::Acquire)
}

/// FILE_FS_FULL_SIZE_INFORMATION of the volume holding `path` (NULL: the
/// current directory's): (total, caller-available, free) allocation
/// units, sectors per unit, bytes per sector; or the error, set as
/// GetLastError (opening the path: a missing directory fails as
/// CreateFileW does, "" with ERROR_PATH_NOT_FOUND).
fn volume_size(path: *const u16) -> Option<(u64, u64, u64, u32, u32)> {
    let dot = [u16::from(b'.'), 0];
    let path = if path.is_null() { dot.as_ptr() } else { path };
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    let h = CreateFileW(
        path,
        0,
        7,
        core::ptr::null_mut(),
        3,
        FILE_FLAG_BACKUP_SEMANTICS,
        core::ptr::null_mut(),
    );
    if h == INVALID_HANDLE_VALUE {
        return None;
    }
    let (mut iosb, mut info) = ([0usize; 2], [0u8; 32]);
    // SAFETY: a 32-byte FILE_FS_FULL_SIZE_INFORMATION buffer (class 7).
    let status = unsafe { NtQueryVolumeInformationFile(h, &mut iosb, info.as_mut_ptr(), 32, 7) };
    CloseHandle(h);
    if status != STATUS_SUCCESS {
        return fail(status, None);
    }
    let u64_at = |at: usize| u64::from(u32_at(&info, at)) | u64::from(u32_at(&info, at + 4)) << 32;
    Some((u64_at(0), u64_at(8), u64_at(16), u32_at(&info, 24), u32_at(&info, 28)))
}

/// GetDiskFreeSpaceW: the volume's geometry and cluster counts
/// (FileFsFullSizeInformation of the root given, or of the current
/// directory's volume for NULL); counts past 32 bits are capped.
#[unsafe(no_mangle)]
pub extern "system" fn GetDiskFreeSpaceW(
    root: *const u16,
    sectors_per_cluster: *mut u32,
    bytes_per_sector: *mut u32,
    free_clusters: *mut u32,
    total_clusters: *mut u32,
) -> Bool {
    let Some((total, _, free, spc, bps)) = volume_size(root) else { return FALSE };
    let cap = |v: u64| u32::try_from(v).unwrap_or(u32::MAX);
    // SAFETY: the caller's optional output pointers.
    unsafe {
        for (p, v) in [
            (sectors_per_cluster, spc),
            (bytes_per_sector, bps),
            (free_clusters, cap(free)),
            (total_clusters, cap(total)),
        ] {
            if !p.is_null() {
                *p = v;
            }
        }
    }
    TRUE
}

/// GetDiskFreeSpaceA: GetDiskFreeSpaceW of the root converted to UTF-16.
#[unsafe(no_mangle)]
pub extern "system" fn GetDiskFreeSpaceA(
    root: *const u8,
    sectors_per_cluster: *mut u32,
    bytes_per_sector: *mut u32,
    free_clusters: *mut u32,
    total_clusters: *mut u32,
) -> Bool {
    let mut wroot = [0u16; 261];
    let root = if root.is_null() {
        core::ptr::null()
    } else {
        match ansi_to_wide(root, &mut wroot[..260]) {
            Some(n) => {
                wroot[n] = 0;
                wroot.as_ptr()
            }
            None => return fail_with(ERROR_INVALID_PARAMETER, FALSE),
        }
    };
    GetDiskFreeSpaceW(root, sectors_per_cluster, bytes_per_sector, free_clusters, total_clusters)
}

/// GetDiskFreeSpaceExW: bytes available to the caller, total and free on
/// the volume holding `directory` (any directory of it; NULL: the current
/// directory's), from FileFsFullSizeInformation. No quotas: what is
/// available to the caller is what is free.
#[unsafe(no_mangle)]
pub extern "system" fn GetDiskFreeSpaceExW(
    directory: *const u16,
    available: *mut u64,
    total: *mut u64,
    free: *mut u64,
) -> Bool {
    let Some((t, a, f, spc, bps)) = volume_size(directory) else { return FALSE };
    let unit = u64::from(spc) * u64::from(bps);
    // SAFETY: the caller's optional output pointers.
    unsafe {
        for (p, v) in [(available, a * unit), (total, t * unit), (free, f * unit)] {
            if !p.is_null() {
                core::ptr::write_unaligned(p, v);
            }
        }
    }
    TRUE
}

/// GetCompressedFileSizeW(lpFileName, lpFileSizeHigh): the bytes the
/// file takes on disk; nothing is compressed or sparse here, so its size.
/// INVALID_FILE_SIZE with the error of GetFileAttributesExW otherwise.
#[unsafe(no_mangle)]
pub extern "system" fn GetCompressedFileSizeW(path: *const u16, high: *mut u32) -> u32 {
    // WIN32_FILE_ATTRIBUTE_DATA: nFileSizeHigh at 28, nFileSizeLow at 32.
    let mut data = [0u32; 9];
    if crate::GetFileAttributesExW(path, 0, data.as_mut_ptr()) == 0 {
        return u32::MAX;
    }
    if !high.is_null() {
        // SAFETY: the caller's output.
        unsafe { *high = data[7] };
    }
    if data[8] == u32::MAX {
        // A real size of 0xFFFFFFFF: the caller tells by GetLastError.
        crate::SetLastError(0);
    }
    data[8]
}

/// GetShortPathNameW: gala's file system keeps no 8.3 names, so a path
/// of an existing file or directory is its own short form (as on a
/// Windows volume with short names disabled). A missing one fails as
/// GetFileAttributesW does (ERROR_FILE_NOT_FOUND); a short buffer gets the
/// size needed with the NUL.
#[unsafe(no_mangle)]
pub extern "system" fn GetShortPathNameW(long: *const u16, short: *mut u16, size: u32) -> u32 {
    if long.is_null() {
        return crate::fail_with(crate::ERROR_INVALID_PARAMETER, 0);
    }
    if crate::GetFileAttributesW(long) == u32::MAX {
        return 0;
    }
    let path = wide_slice(long);
    if path.len() + 1 > size as usize {
        return (path.len() + 1) as u32;
    }
    // SAFETY: the caller's buffer of `size` characters (it may be `long`).
    unsafe {
        core::ptr::copy(path.as_ptr(), short, path.len());
        *short.add(path.len()) = 0;
    }
    path.len() as u32
}

/// GetShortPathNameA: GetShortPathNameW in the ANSI code page (UTF-8);
/// the length in bytes, or the size needed with the NUL.
#[unsafe(no_mangle)]
pub extern "system" fn GetShortPathNameA(long: *const u8, short: *mut u8, size: u32) -> u32 {
    let mut wide = [0u16; 1024];
    let Some(path) = ansi_path_to_wide(long, &mut wide) else {
        return crate::fail_with(crate::ERROR_INVALID_PARAMETER, 0);
    };
    let mut out = [0u16; 1024];
    let n = GetShortPathNameW(path, out.as_mut_ptr(), out.len() as u32) as usize;
    if n == 0 || n >= out.len() {
        return 0;
    }
    let mut bytes = [0u8; 3 * 1024];
    let mut len = 0;
    for c in char::decode_utf16(out[..n].iter().copied()) {
        let mut b = [0u8; 4];
        for &x in c.unwrap_or(char::REPLACEMENT_CHARACTER).encode_utf8(&mut b).as_bytes() {
            bytes[len] = x;
            len += 1;
        }
    }
    if len + 1 > size as usize {
        return (len + 1) as u32;
    }
    // SAFETY: the caller's buffer of `size` bytes (len + 1 fit).
    unsafe {
        core::ptr::copy_nonoverlapping(bytes.as_ptr(), short, len);
        *short.add(len) = 0;
    }
    len as u32
}

/// A NUL-terminated ANSI (UTF-8) string as NUL-terminated UTF-16 in
/// `out`; None for NULL, invalid UTF-8 or a string too long.
fn ansi_path_to_wide(s: *const u8, out: &mut [u16; 1024]) -> Option<*const u16> {
    if s.is_null() {
        return None;
    }
    let mut n = 0;
    // SAFETY: the caller's NUL-terminated string.
    while unsafe { *s.add(n) } != 0 {
        n += 1;
    }
    // SAFETY: the `n` bytes just measured.
    let text = core::str::from_utf8(unsafe { core::slice::from_raw_parts(s, n) }).ok()?;
    let mut i = 0;
    for u in text.encode_utf16() {
        *out.get_mut(i)? = u;
        i += 1;
    }
    *out.get_mut(i)? = 0;
    Some(out.as_ptr())
}

/// GetLongPathNameW: gala has no short (8.3) names, so the path itself.
#[unsafe(no_mangle)]
pub extern "system" fn GetLongPathNameW(short: *const u16, long: *mut u16, size: u32) -> u32 {
    let path = wide_slice(short);
    if path.len() + 1 > size as usize {
        return (path.len() + 1) as u32;
    }
    // SAFETY: the caller's buffer of `size` characters.
    unsafe {
        core::ptr::copy(path.as_ptr(), long, path.len());
        *long.add(path.len()) = 0;
    }
    path.len() as u32
}

/// MoveFileW: renames a file or directory (not across volumes; an existing
/// target is an error).
#[unsafe(no_mangle)]
pub extern "system" fn MoveFileW(from: *const u16, to: *const u16) -> Bool {
    rename(from, to, false)
}

/// FILE_RENAME_INFORMATION's FileName: after ReplaceIfExists (padded),
/// RootDirectory (a HANDLE) and FileNameLength (20 on x64, 12 on x86).
pub(crate) const RENAME_HEADER: usize = 2 * size_of::<usize>() + 4;

/// Renames `from` to `to` in one step (FileRenameInformation); `replace`:
/// an existing `to` is replaced atomically (ReplaceIfExists).
pub(crate) fn rename(from: *const u16, to: *const u16, replace: bool) -> Bool {
    // DELETE | SYNCHRONIZE
    name_file(from, to, replace, 0x0001_0000 | 0x0010_0000, 10)
}

/// CreateHardLinkW's work: `to` becomes another name of file `from`
/// (FileLinkInformation; an existing `to` is an error). The file is
/// opened for SYNCHRONIZE only: a link needs no access to it.
pub(crate) fn hard_link(from: *const u16, to: *const u16) -> Bool {
    name_file(from, to, false, 0x0010_0000, 11)
}

/// Gives file `from` the name `to` through FILE_RENAME_INFORMATION or
/// FILE_LINK_INFORMATION (the same layout): NT class `class`, the file
/// opened with `access`.
fn name_file(from: *const u16, to: *const u16, replace: bool, access: u32, class: u32) -> Bool {
    let target = match nt_path(to) {
        Ok(p) => p,
        Err(e) => return fail_with(e, FALSE),
    };
    let h = match open_path(
        from,
        access,
        SHARE_ALL,
        1,
        FILE_OPEN_FOR_BACKUP_INTENT | FILE_SYNCHRONOUS_IO_NONALERT,
        0,
    ) {
        Ok((h, _)) => h,
        Err(e) => return fail_with(e, FALSE),
    };
    // FILE_RENAME_INFORMATION: ReplaceIfExists, RootDirectory,
    // FileNameLength, FileName.
    let mut info = [0u8; RENAME_HEADER + 2 * MAX_PATH_CHARS];
    info[0] = u8::from(replace);
    let name = target.as_slice();
    let length_at = RENAME_HEADER - 4;
    info[length_at..RENAME_HEADER].copy_from_slice(&((name.len() * 2) as u32).to_le_bytes());
    for (i, c) in name.iter().enumerate() {
        let at = RENAME_HEADER + 2 * i;
        info[at..at + 2].copy_from_slice(&c.to_le_bytes());
    }
    let mut iosb = [0usize; 2];
    let len = RENAME_HEADER + 2 * name.len();
    // SAFETY: a buffer of `len` bytes.
    let status = unsafe { NtSetInformationFile(h, &mut iosb, info.as_ptr(), len as u32, class) };
    CloseHandle(h);
    if status != STATUS_SUCCESS { fail(status, FALSE) } else { TRUE }
}

/// SetEndOfFile: the file ends at the current position.
#[unsafe(no_mangle)]
pub extern "system" fn SetEndOfFile(file: Handle) -> Bool {
    let mut position = 0i64;
    if SetFilePointerEx(file, 0, &mut position, 1) == FALSE {
        return FALSE;
    }
    let mut iosb = [0usize; 2];
    // SAFETY: an 8-byte FILE_END_OF_FILE_INFORMATION.
    let status =
        unsafe { NtSetInformationFile(file, &mut iosb, (&raw const position).cast(), 8, 20) };
    if status != STATUS_SUCCESS { fail(status, FALSE) } else { TRUE }
}

/// SetFileTime(file, created, accessed, written): FileBasicInformation
/// with the given times (a null pointer, or 0, keeps one).
#[unsafe(no_mangle)]
pub extern "system" fn SetFileTime(
    file: Handle,
    created: *const u64,
    accessed: *const u64,
    written: *const u64,
) -> Bool {
    let mut basic = [0u8; 40];
    for (at, t) in [(0, created), (8, accessed), (16, written)] {
        if !t.is_null() {
            // SAFETY: the caller's FILETIME (4-byte aligned).
            let v = unsafe { t.read_unaligned() };
            basic[at..at + 8].copy_from_slice(&v.to_le_bytes());
        }
    }
    match super::set_file(file, 4, &basic) {
        Ok(()) => TRUE,
        Err(e) => fail_with(e, FALSE),
    }
}

/// GetFileTime(file, created, accessed, written): from
/// FileBasicInformation; null pointers are skipped.
#[unsafe(no_mangle)]
pub extern "system" fn GetFileTime(
    file: Handle,
    created: *mut u64,
    accessed: *mut u64,
    written: *mut u64,
) -> Bool {
    let mut basic = [0u8; 40];
    if let Err(e) = super::query_file(file, 4, &mut basic) {
        return fail_with(e, FALSE);
    }
    for (at, t) in [(0, created), (8, accessed), (16, written)] {
        if !t.is_null() {
            let v = u64::from_le_bytes(basic[at..at + 8].try_into().unwrap_or([0; 8]));
            // SAFETY: the caller's FILETIME (4-byte aligned).
            unsafe { t.write_unaligned(v) };
        }
    }
    TRUE
}

/// Maps the PE file `path` as an image without loading it (no imports,
/// no DllMain, not a module, nothing in it runs): what LoadLibraryEx's
/// AS_DATAFILE and AS_IMAGE_RESOURCE give. Windows maps a plain data file
/// flat; gala maps both kinds in image layout (resources are found by RVA
/// either way). The base, or the error.
pub(crate) fn map_image_file(path: *const u16) -> Result<usize, u32> {
    // GENERIC_READ, share read/delete, OPEN_EXISTING.
    let file = CreateFileW(
        path,
        0x8000_0000,
        0x1 | 0x4,
        core::ptr::null_mut(),
        3,
        0,
        core::ptr::null_mut(),
    );
    if file == INVALID_HANDLE_VALUE {
        return Err(GetLastError());
    }
    let mut section = core::ptr::null_mut();
    // SAFETY: valid pointers; SEC_IMAGE_NO_EXECUTE, PAGE_READONLY.
    let status = unsafe {
        NtCreateSection(
            &mut section,
            section_rights(0x02),
            core::ptr::null(),
            core::ptr::null(),
            0x02,
            0x1100_0000,
            file,
        )
    };
    CloseHandle(file);
    if status != STATUS_SUCCESS {
        // SAFETY: plain call.
        return Err(unsafe { RtlNtStatusToDosError(status) });
    }
    let (mut at, mut size) = (core::ptr::null_mut(), 0usize);
    // SAFETY: valid in/out pointers.
    let status = unsafe {
        NtMapViewOfSection(
            section,
            CURRENT_PROCESS,
            &mut at,
            0,
            0,
            core::ptr::null(),
            &mut size,
            VIEW_SHARE,
            0,
            0x02,
        )
    };
    CloseHandle(section);
    // Mapped: STATUS_IMAGE_NOT_AT_BASE, STATUS_IMAGE_MACHINE_TYPE_MISMATCH.
    if !matches!(status, STATUS_SUCCESS | 0x4000_0003 | 0x4000_000e) {
        // SAFETY: plain call.
        return Err(unsafe { RtlNtStatusToDosError(status) });
    }
    Ok(at as usize)
}

/// Unmaps what `map_image_file` mapped.
pub(crate) fn unmap_image_file(base: usize) -> bool {
    // SAFETY: a view of ours.
    unsafe { NtUnmapViewOfSection(CURRENT_PROCESS, base as *mut c_void) == STATUS_SUCCESS }
}
