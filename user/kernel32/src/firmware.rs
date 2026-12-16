//! The firmware's tables: GetSystemFirmwareTable, which Office's shared
//! code (mso) asks the SMBIOS provider for the machine it runs on. The
//! table comes from NtQuerySystemInformation's
//! SystemFirmwareTableInformation, where the one buffer carries the
//! request in and the table out (ARCHITECTURE "Firmware tables").

use super::*;

/// SYSTEM_FIRMWARE_TABLE_INFORMATION: the provider's signature, the
/// action, the table's id and the length of the buffer after it, which
/// comes back as the length the table needs.
const HEADER: usize = 16;
const SYSTEM_FIRMWARE_TABLE_INFORMATION: u32 = 76;
/// SystemFirmwareTableGet.
const ACTION_GET: u32 = 1;
const STATUS_BUFFER_TOO_SMALL: u32 = 0xc000_0023;

unsafe extern "system" {
    fn NtQuerySystemInformation(class: u32, buf: *mut u8, len: u32, ret: *mut u32) -> u32;
}

/// GetSystemFirmwareTable(provider, id, buffer, size): a firmware table,
/// as much of it as fits, and the size it needs either way — which is how
/// a caller asks for the size first (a null buffer and 0). A provider the
/// machine has not got answers 0 with ERROR_INVALID_FUNCTION, and so does
/// a table it has not got (`office_k32_test`'s `firmware` measured both
/// on Windows).
#[unsafe(no_mangle)]
pub extern "system" fn GetSystemFirmwareTable(
    provider: u32,
    id: u32,
    buffer: *mut u8,
    size: u32,
) -> u32 {
    const MEM_COMMIT_RESERVE: u32 = 0x3000;
    const MEM_RELEASE: u32 = 0x8000;
    const PAGE_READWRITE: u32 = 4;
    const ERROR_NOT_ENOUGH_MEMORY: u32 = 8;
    // The request and the table share one buffer, so it holds the header
    // and whatever room the caller has.
    let total = HEADER + size as usize;
    let info =
        VirtualAlloc(core::ptr::null_mut(), total, MEM_COMMIT_RESERVE, PAGE_READWRITE).cast::<u8>();
    if info.is_null() {
        return fail_with(ERROR_NOT_ENOUGH_MEMORY, 0);
    }
    // SAFETY: our own buffer of `total` bytes, the header first.
    let (status, needed) = unsafe {
        for (at, value) in [(0, provider), (4, ACTION_GET), (8, id), (12, size)] {
            core::ptr::write_unaligned(info.add(at).cast::<u32>(), value);
        }
        let status = NtQuerySystemInformation(
            SYSTEM_FIRMWARE_TABLE_INFORMATION,
            info,
            total as u32,
            core::ptr::null_mut(),
        );
        // The length the table needs, which the call writes back whether
        // it fitted or not.
        (status, core::ptr::read_unaligned(info.add(12).cast::<u32>()))
    };
    if status == STATUS_SUCCESS && !buffer.is_null() && size != 0 {
        // SAFETY: the table the call wrote after the header, and the
        // caller's buffer, which has room for `size` bytes.
        unsafe {
            core::ptr::copy_nonoverlapping(info.add(HEADER), buffer, needed.min(size) as usize)
        };
    }
    VirtualFree(info.cast(), 0, MEM_RELEASE);
    match status {
        STATUS_SUCCESS => needed,
        // Too small is not a failure: the size is the answer.
        STATUS_BUFFER_TOO_SMALL => needed,
        _ => fail(status, 0),
    }
}

// ---- The firmware's variables --------------------------------------------
//
// GetFirmwareEnvironmentVariable(Ex)(A/W) and
// SetFirmwareEnvironmentVariable(Ex)(A/W) over
// NtQuerySystemEnvironmentValueEx and NtSetSystemEnvironmentValueEx
// (ARCHITECTURE "UEFI runtime services"). The namespace comes as a GUID
// in its registry form, "{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}". A
// machine without UEFI variables fails every call with
// ERROR_INVALID_FUNCTION (STATUS_NOT_IMPLEMENTED), a caller without
// SeSystemEnvironmentPrivilege enabled with ERROR_PRIVILEGE_NOT_HELD
// (`fwenv_test`).

#[cfg_attr(
    target_arch = "x86",
    link(name = "ntdll", kind = "raw-dylib", import_name_type = "undecorated")
)]
#[cfg_attr(not(target_arch = "x86"), link(name = "ntdll", kind = "raw-dylib"))]
unsafe extern "system" {
    fn NtQuerySystemEnvironmentValueEx(
        name: *const UnicodeString,
        guid: *const u8,
        value: *mut u8,
        length: *mut u32,
        attributes: *mut u32,
    ) -> u32;
    fn NtSetSystemEnvironmentValueEx(
        name: *const UnicodeString,
        guid: *const u8,
        value: *const u8,
        length: u32,
        attributes: u32,
    ) -> u32;
}

/// VARIABLE_ATTRIBUTE_NON_VOLATILE | BOOTSERVICE_ACCESS | RUNTIME_ACCESS:
/// what the functions without attributes write.
const DEFAULT_ATTRIBUTES: u32 = 7;
const STATUS_INVALID_PARAMETER: u32 = 0xc000_000d;
/// The longest name passed through the A forms, in characters.
const ANSI_NAME: usize = 512;

/// A GUID in its registry form, braces included, as its bytes (Data1,
/// Data2 and Data3 little-endian, Data4 as written); None for any other
/// text.
pub(crate) fn guid_from_text(text: &[u16]) -> Option<[u8; 16]> {
    if text.len() != 38 || text[0] != u16::from(b'{') || text[37] != u16::from(b'}') {
        return None;
    }
    let digits = &text[1..37];
    let mut hex = [0u8; 32];
    let mut n = 0;
    for (i, &c) in digits.iter().enumerate() {
        if matches!(i, 8 | 13 | 18 | 23) {
            if c != u16::from(b'-') {
                return None;
            }
            continue;
        }
        let d = char::from_u32(u32::from(c))?.to_digit(16)?;
        hex[n] = d as u8;
        n += 1;
    }
    let byte = |i: usize| (hex[2 * i] << 4) | hex[2 * i + 1];
    let mut g = [0u8; 16];
    // Data1 (bytes 0-3 of the text), Data2 (4-5), Data3 (6-7): stored
    // little-endian; Data4 (8-15) in the order written.
    for (k, &at) in [3, 2, 1, 0, 5, 4, 7, 6].iter().enumerate() {
        g[k] = byte(at);
    }
    for (k, out) in g[8..].iter_mut().enumerate() {
        *out = byte(8 + k);
    }
    Some(g)
}

/// The NUL-terminated wide string at `s` as a slice (empty for null).
fn wide_slice<'a>(s: *const u16) -> &'a [u16] {
    if s.is_null() {
        return &[];
    }
    let mut n = 0;
    // SAFETY: the caller's NUL-terminated string.
    unsafe {
        while *s.add(n) != 0 {
            n += 1;
        }
        core::slice::from_raw_parts(s, n)
    }
}

/// The name as a UNICODE_STRING and the namespace's bytes; Err: the
/// status to fail with.
fn variable(name: *const u16, guid: *const u16) -> Result<(UnicodeString, [u8; 16]), u32> {
    if name.is_null() || guid.is_null() {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let g = guid_from_text(wide_slice(guid)).ok_or(STATUS_INVALID_PARAMETER)?;
    let n = wide_slice(name).len().min(0x7fff);
    let us = UnicodeString { length: (n * 2) as u16, maximum_length: (n * 2) as u16, buffer: name };
    Ok((us, g))
}

/// GetFirmwareEnvironmentVariableExW(lpName, lpGuid, pBuffer, nSize,
/// pdwAttribubutes): the value's length (0 on failure), its attributes.
#[unsafe(no_mangle)]
pub extern "system" fn GetFirmwareEnvironmentVariableExW(
    name: *const u16,
    guid: *const u16,
    buffer: *mut u8,
    size: u32,
    attributes: *mut u32,
) -> u32 {
    let (us, g) = match variable(name, guid) {
        Ok(v) => v,
        Err(status) => return fail(status, 0),
    };
    let mut length = size;
    let mut got = 0u32;
    // SAFETY: a UNICODE_STRING over the caller's name, the GUID's bytes,
    // the caller's buffer of `size` bytes and our own outputs.
    let status =
        unsafe { NtQuerySystemEnvironmentValueEx(&us, g.as_ptr(), buffer, &mut length, &mut got) };
    if status != STATUS_SUCCESS {
        return fail(status, 0);
    }
    if !attributes.is_null() {
        // SAFETY: the caller's output.
        unsafe { *attributes = got };
    }
    length
}

/// GetFirmwareEnvironmentVariableW(lpName, lpGuid, pBuffer, nSize).
#[unsafe(no_mangle)]
pub extern "system" fn GetFirmwareEnvironmentVariableW(
    name: *const u16,
    guid: *const u16,
    buffer: *mut u8,
    size: u32,
) -> u32 {
    GetFirmwareEnvironmentVariableExW(name, guid, buffer, size, core::ptr::null_mut())
}

/// SetFirmwareEnvironmentVariableExW(lpName, lpGuid, pValue, nSize,
/// dwAttributes): a size of 0 deletes the variable.
#[unsafe(no_mangle)]
pub extern "system" fn SetFirmwareEnvironmentVariableExW(
    name: *const u16,
    guid: *const u16,
    value: *const u8,
    size: u32,
    attributes: u32,
) -> Bool {
    let (us, g) = match variable(name, guid) {
        Ok(v) => v,
        Err(status) => return fail(status, FALSE),
    };
    // SAFETY: a UNICODE_STRING over the caller's name, the GUID's bytes
    // and the caller's `size` bytes.
    let status = unsafe { NtSetSystemEnvironmentValueEx(&us, g.as_ptr(), value, size, attributes) };
    if status != STATUS_SUCCESS {
        return fail(status, FALSE);
    }
    TRUE
}

/// SetFirmwareEnvironmentVariableW(lpName, lpGuid, pValue, nSize): with
/// the attributes of the variables firmware and Windows keep
/// (non-volatile, boot-service and runtime access).
#[unsafe(no_mangle)]
pub extern "system" fn SetFirmwareEnvironmentVariableW(
    name: *const u16,
    guid: *const u16,
    value: *const u8,
    size: u32,
) -> Bool {
    SetFirmwareEnvironmentVariableExW(name, guid, value, size, DEFAULT_ATTRIBUTES)
}

/// `s` (the ANSI code page, UTF-8 here) as NUL-terminated UTF-16 in
/// `out`; null stays null; Err: too long.
fn ansi(s: *const u8, out: &mut [u16; ANSI_NAME]) -> Result<*const u16, ()> {
    if s.is_null() {
        return Ok(core::ptr::null());
    }
    let n = super::sync::ansi_to_wide(s, &mut out[..ANSI_NAME - 1]).ok_or(())?;
    out[n] = 0;
    Ok(out.as_ptr())
}

#[unsafe(no_mangle)]
pub extern "system" fn GetFirmwareEnvironmentVariableExA(
    name: *const u8,
    guid: *const u8,
    buffer: *mut u8,
    size: u32,
    attributes: *mut u32,
) -> u32 {
    let (mut wn, mut wg) = ([0u16; ANSI_NAME], [0u16; ANSI_NAME]);
    let (Ok(n), Ok(g)) = (ansi(name, &mut wn), ansi(guid, &mut wg)) else {
        return fail(STATUS_INVALID_PARAMETER, 0);
    };
    GetFirmwareEnvironmentVariableExW(n, g, buffer, size, attributes)
}

#[unsafe(no_mangle)]
pub extern "system" fn GetFirmwareEnvironmentVariableA(
    name: *const u8,
    guid: *const u8,
    buffer: *mut u8,
    size: u32,
) -> u32 {
    GetFirmwareEnvironmentVariableExA(name, guid, buffer, size, core::ptr::null_mut())
}

#[unsafe(no_mangle)]
pub extern "system" fn SetFirmwareEnvironmentVariableExA(
    name: *const u8,
    guid: *const u8,
    value: *const u8,
    size: u32,
    attributes: u32,
) -> Bool {
    let (mut wn, mut wg) = ([0u16; ANSI_NAME], [0u16; ANSI_NAME]);
    let (Ok(n), Ok(g)) = (ansi(name, &mut wn), ansi(guid, &mut wg)) else {
        return fail(STATUS_INVALID_PARAMETER, FALSE);
    };
    SetFirmwareEnvironmentVariableExW(n, g, value, size, attributes)
}

#[unsafe(no_mangle)]
pub extern "system" fn SetFirmwareEnvironmentVariableA(
    name: *const u8,
    guid: *const u8,
    value: *const u8,
    size: u32,
) -> Bool {
    SetFirmwareEnvironmentVariableExA(name, guid, value, size, DEFAULT_ATTRIBUTES)
}

/// What the machine's firmware is, as GetFirmwareType answers: asked the
/// way Microsoft's documentation tells a BIOS machine (an empty name in
/// the namespace of zeros): STATUS_NOT_IMPLEMENTED is a machine without
/// UEFI variables, FirmwareTypeBios (1); any other answer (the variable
/// not found, the privilege not held) is a UEFI machine,
/// FirmwareTypeUefi (2).
pub(crate) fn firmware_type() -> u32 {
    const STATUS_NOT_IMPLEMENTED: u32 = 0xc000_0002;
    let empty = [0u16; 1];
    let us = UnicodeString { length: 0, maximum_length: 2, buffer: empty.as_ptr() };
    let zero = [0u8; 16];
    let mut length = 0u32;
    let mut attributes = 0u32;
    // SAFETY: an empty name, the GUID of zeros, no buffer and our outputs.
    let status = unsafe {
        NtQuerySystemEnvironmentValueEx(
            &us,
            zero.as_ptr(),
            core::ptr::null_mut(),
            &mut length,
            &mut attributes,
        )
    };
    if status == STATUS_NOT_IMPLEMENTED { 1 } else { 2 }
}
