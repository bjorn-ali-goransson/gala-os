//! Files, over the NT file services.

use crate::misc::RtlNtStatusToDosError;
use crate::nt::{self, Attributes, Iosb, UnicodeString, wide};
use crate::path::Path;
use crate::*;
use core::ptr::{copy_nonoverlapping, null, null_mut, write_bytes};

const FILE_READ_ATTRIBUTES: u32 = 0x80;
const SYNCHRONIZE: u32 = 0x10_0000;
const DELETE: u32 = 0x1_0000;
const SYNCHRONOUS_IO_NONALERT: u32 = 0x20;
const DIRECTORY_FILE: u32 = 1;
const NON_DIRECTORY_FILE: u32 = 0x40;
const OPEN_FOR_BACKUP: u32 = 0x4000;
const DELETE_ON_CLOSE: u32 = 0x1000;
const CASE_INSENSITIVE: u32 = 0x40;
const ERROR_ALREADY_EXISTS: u32 = 183;
const ERROR_PATH_NOT_FOUND: u32 = 3;
const FILE_TYPE_DISK: u32 = 1;
const FILE_TYPE_CHAR: u32 = 2;
const FILE_TYPE_PIPE: u32 = 3;
const STATUS_NO_MORE_FILES: u32 = 0x8000_0006;
const STATUS_PENDING: u32 = 0x103;

/// Opens `name` (an NT path): its handle.
fn open(
    name: &UnicodeString,
    access: u32,
    attributes: u32,
    share: u32,
    disposition: u32,
    options: u32,
) -> Result<(Handle, Iosb), u32> {
    let object = Attributes {
        length: size_of::<Attributes>() as u32,
        root: 0,
        name,
        flags: CASE_INSENSITIVE,
        security: 0,
        qos: 0,
    };
    let (mut h, mut iosb) = (0, Iosb::default());
    let access = access | SYNCHRONIZE | FILE_READ_ATTRIBUTES;
    // SAFETY: the structures live through the call.
    let status = unsafe {
        nt::create_file(
            &mut h,
            access,
            &object,
            &mut iosb,
            null(),
            attributes,
            share,
            disposition,
            options | SYNCHRONOUS_IO_NONALERT,
            0,
            0,
        )
    };
    if status >> 31 != 0 { Err(status) } else { Ok((h, iosb)) }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn CreateFileW(
    name: *const u16,
    access: u32,
    share: u32,
    _security: *const u8,
    disposition: u32,
    flags: u32,
    _template: Handle,
) -> Handle {
    // SAFETY: the caller's string.
    let Some(path) = Path::new(unsafe { wide(name) }) else {
        set_error(ERROR_PATH_NOT_FOUND);
        return INVALID_HANDLE;
    };
    // CREATE_NEW, CREATE_ALWAYS, OPEN_EXISTING, OPEN_ALWAYS and
    // TRUNCATE_EXISTING as NT's dispositions.
    let nt = match disposition {
        1 => 2,
        2 => 5,
        3 => 1,
        4 => 3,
        5 => 4,
        _ => {
            set_error(ERROR_INVALID_PARAMETER);
            return INVALID_HANDLE;
        }
    };
    // FILE_FLAG_BACKUP_SEMANTICS (a directory may be opened) and
    // FILE_FLAG_DELETE_ON_CLOSE; the caching hints change nothing.
    let mut options = if flags & 0x0200_0000 != 0 { OPEN_FOR_BACKUP } else { NON_DIRECTORY_FILE };
    let mut access = access;
    if flags & 0x0400_0000 != 0 {
        options |= DELETE_ON_CLOSE;
        access |= DELETE;
    }
    if flags & 0x4000_0000 != 0 {
        missing("kernel32.dll!CreateFileW: overlapped");
        set_error(ERROR_NOT_SUPPORTED);
        return INVALID_HANDLE;
    }
    match open(&path.nt(), access, flags & 0xffff, share, nt, options) {
        Ok((h, iosb)) => {
            // FILE_OPENED or FILE_OVERWRITTEN where it might have been new.
            let existed = matches!(disposition, 2 | 4) && matches!(iosb.information, 1 | 3);
            set_error(if existed { ERROR_ALREADY_EXISTS } else { 0 });
            h
        }
        Err(status) => {
            set_error(RtlNtStatusToDosError(status));
            INVALID_HANDLE
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn CreateDirectoryW(name: *const u16, _security: *const u8) -> Bool {
    // SAFETY: the caller's string.
    let Some(path) = Path::new(unsafe { wide(name) }) else {
        return fail(ERROR_PATH_NOT_FOUND);
    };
    match open(&path.nt(), 1, 0x80, 3, 2, DIRECTORY_FILE) {
        Ok((h, _)) => check(nt_close(h)),
        // STATUS_OBJECT_NAME_COLLISION
        Err(0xc000_0035) => fail(ERROR_ALREADY_EXISTS),
        Err(status) => check(status),
    }
}

pub fn nt_close(h: Handle) -> u32 {
    // SAFETY: a plain call.
    unsafe { nt::close(h) }
}

#[unsafe(no_mangle)]
pub extern "system" fn CloseHandle(h: Handle) -> Bool {
    check(nt_close(h))
}

/// OVERLAPPED's offset for a synchronous file (null: the file's position).
unsafe fn offset(overlapped: *const u8) -> *const i64 {
    if overlapped.is_null() {
        return null();
    }
    // SAFETY: OVERLAPPED.Offset at +16.
    unsafe { overlapped.add(16).cast() }
}

/// What a finished read or write answers.
unsafe fn done(status: u32, iosb: &Iosb, count: *mut u32) -> Bool {
    if !count.is_null() {
        // SAFETY: the caller's output.
        unsafe { count.write(if status >> 31 == 0 { iosb.information as u32 } else { 0 }) };
    }
    check(status)
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn ReadFile(
    h: Handle,
    buffer: *mut u8,
    length: u32,
    count: *mut u32,
    overlapped: *const u8,
) -> Bool {
    // SAFETY: the caller's buffer and structures.
    unsafe {
        let mut iosb = Iosb::default();
        let at = offset(overlapped);
        let status = nt::read_file(h, 0, 0, 0, &mut iosb, buffer, length, at, null());
        // STATUS_END_OF_FILE: a read of nothing.
        if status == 0xc000_0011 && overlapped.is_null() {
            iosb.information = 0;
            return done(0, &iosb, count);
        }
        done(status, &iosb, count)
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn WriteFile(
    h: Handle,
    buffer: *const u8,
    length: u32,
    count: *mut u32,
    overlapped: *const u8,
) -> Bool {
    // SAFETY: the caller's buffer and structures.
    unsafe {
        let mut iosb = Iosb::default();
        let at = offset(overlapped);
        let status = nt::write_file(h, 0, 0, 0, &mut iosb, buffer, length, at, null());
        done(status, &iosb, count)
    }
}

// The ntdll.dll functions Rust's standard library imports by name.

#[unsafe(no_mangle)]
pub unsafe extern "system" fn NtReadFile(
    h: Handle,
    event: usize,
    apc: usize,
    context: usize,
    iosb: *mut Iosb,
    buffer: *mut u8,
    length: u32,
    offset: *const i64,
    key: *const u32,
) -> u32 {
    // SAFETY: the caller's.
    unsafe { nt::read_file(h, event, apc, context, iosb, buffer, length, offset, key) }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn NtWriteFile(
    h: Handle,
    event: usize,
    apc: usize,
    context: usize,
    iosb: *mut Iosb,
    buffer: *const u8,
    length: u32,
    offset: *const i64,
    key: *const u32,
) -> u32 {
    // SAFETY: the caller's.
    unsafe { nt::write_file(h, event, apc, context, iosb, buffer, length, offset, key) }
}

#[unsafe(no_mangle)]
pub extern "system" fn GetFileType(h: Handle) -> u32 {
    let (mut iosb, mut info) = (Iosb::default(), [0u32; 2]);
    // SAFETY: FILE_FS_DEVICE_INFORMATION: DeviceType, Characteristics.
    let status = unsafe { nt::query_volume(h, &mut iosb, info.as_mut_ptr().cast(), 8, 4) };
    if check(status) == FALSE {
        return 0;
    }
    match info[0] {
        0x07 | 0x08 => FILE_TYPE_DISK,
        0x11 => FILE_TYPE_PIPE,
        // FILE_DEVICE_CONSOLE and the other character devices.
        _ => FILE_TYPE_CHAR,
    }
}

/// An information class of `h` into `out`.
fn query(h: Handle, class: u32, out: &mut [u64]) -> Result<usize, u32> {
    let mut iosb = Iosb::default();
    let length = size_of_val(out) as u32;
    // SAFETY: `out` has `length` bytes.
    let status = unsafe { nt::query_file(h, &mut iosb, out.as_mut_ptr().cast(), length, class) };
    if status >> 31 != 0 { Err(status) } else { Ok(iosb.information) }
}

/// The volume's serial number.
fn serial(h: Handle) -> u32 {
    let (mut iosb, mut info) = (Iosb::default(), [0u32; 70]);
    let length = size_of_val(&info) as u32;
    // SAFETY: FILE_FS_VOLUME_INFORMATION: the serial number at +8.
    let status = unsafe { nt::query_volume(h, &mut iosb, info.as_mut_ptr().cast(), length, 1) };
    if status >> 31 != 0 { 0 } else { info[2] }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetFileInformationByHandle(h: Handle, out: *mut u32) -> Bool {
    // FILE_BASIC_, FILE_STANDARD_ and FILE_INTERNAL_INFORMATION.
    let (mut basic, mut standard, mut internal) = ([0u64; 5], [0u64; 3], [0u64; 1]);
    let asked = query(h, 4, &mut basic)
        .and_then(|_| query(h, 5, &mut standard))
        .and_then(|_| query(h, 6, &mut internal));
    if let Err(status) = asked {
        return check(status);
    }
    let halves = |v: u64| [v as u32, (v >> 32) as u32];
    let (created, read, written) = (halves(basic[0]), halves(basic[1]), halves(basic[2]));
    let (size, id) = (halves(standard[1]), halves(internal[0]));
    // BY_HANDLE_FILE_INFORMATION: 13 words.
    let words = [
        basic[4] as u32,
        created[0],
        created[1],
        read[0],
        read[1],
        written[0],
        written[1],
        serial(h),
        size[1],
        size[0],
        standard[2] as u32,
        id[1],
        id[0],
    ];
    // SAFETY: the caller's structure.
    unsafe { copy_nonoverlapping(words.as_ptr(), out, words.len()) };
    TRUE
}

/// FILE_INFO_BY_HANDLE_CLASS as NT's classes: (class, is it the volume's
/// identifier too).
#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetFileInformationByHandleEx(
    h: Handle,
    class: u32,
    out: *mut u8,
    room: u32,
) -> Bool {
    let nt = match class {
        0 => 4,   // FileBasicInfo
        1 => 5,   // FileStandardInfo
        9 => 35,  // FileAttributeTagInfo
        18 => 59, // FileIdInfo
        _ => {
            missing("kernel32.dll!GetFileInformationByHandleEx: a class");
            return fail(ERROR_INVALID_PARAMETER);
        }
    };
    let mut iosb = Iosb::default();
    // SAFETY: the caller's buffer has `room` bytes.
    check(unsafe { nt::query_file(h, &mut iosb, out, room, nt) })
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn SetFileInformationByHandle(
    h: Handle,
    class: u32,
    data: *const u8,
    length: u32,
) -> Bool {
    let nt = match class {
        0 => 4,  // FileBasicInfo
        4 => 13, // FileDispositionInfo
        5 => 19, // FileAllocationInfo
        6 => 20, // FileEndOfFileInfo
        _ => {
            missing("kernel32.dll!SetFileInformationByHandle: a class");
            return fail(ERROR_INVALID_PARAMETER);
        }
    };
    let mut iosb = Iosb::default();
    // SAFETY: the caller's buffer has `length` bytes.
    check(unsafe { nt::set_file(h, &mut iosb, data, length, nt) })
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn SetFileTime(
    h: Handle,
    created: *const u64,
    read: *const u64,
    written: *const u64,
) -> Bool {
    // Zero: unchanged.
    let time = |t: *const u64| {
        // SAFETY: the caller's FILETIME, aligned to 4.
        if t.is_null() { 0 } else { unsafe { t.read_unaligned() } }
    };
    let basic = [time(created), time(read), time(written), 0, 0];
    let mut iosb = Iosb::default();
    // SAFETY: FILE_BASIC_INFORMATION is ours.
    check(unsafe { nt::set_file(h, &mut iosb, basic.as_ptr().cast(), 40, 4) })
}

/// The path of an open file: `\\?\C:\...`, the one form asked for so far.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetFinalPathNameByHandleW(
    h: Handle,
    out: *mut u16,
    room: u32,
    flags: u32,
) -> u32 {
    if flags & 7 != 0 {
        missing("kernel32.dll!GetFinalPathNameByHandleW: another volume name");
        set_error(ERROR_NOT_SUPPORTED);
        return 0;
    }
    // FILE_NAME_INFORMATION: a length, then the path from the volume's root.
    let mut info = [0u64; 70];
    if let Err(status) = query(h, 9, &mut info) {
        set_error(RtlNtStatusToDosError(status));
        return 0;
    }
    let drive = parameter_drive();
    let mut text = [0u16; 290];
    let mut n = 0;
    for c in [b'\\', b'\\', b'?', b'\\'].map(u16::from).into_iter().chain([drive, b':'.into()]) {
        text[n] = c;
        n += 1;
    }
    let length = (info[0] as u32 as usize / 2).min(size_of_val(&info) / 2 - 2);
    let name = info.as_ptr().cast::<u16>();
    for i in 0..length {
        // SAFETY: inside `info`.
        let c = unsafe { name.add(2 + i).read() };
        if let Some(slot) = text.get_mut(n) {
            *slot = c;
            n += 1;
        }
    }
    // SAFETY: the caller's buffer.
    unsafe { nt::answer(text.get(..n).unwrap_or(&[]), out, room) }
}

/// The one drive's letter.
fn parameter_drive() -> u16 {
    nt::parameter_text(0x38).first().copied().unwrap_or(b'C'.into())
}

#[unsafe(no_mangle)]
pub extern "system" fn GetLogicalDrives() -> u32 {
    let letter = (parameter_drive() | 0x20).wrapping_sub(b'a'.into());
    if letter < 26 { 1 << letter } else { 0 }
}

// --- Directories ---------------------------------------------------------

/// One entry of a directory into a WIN32_FIND_DATAW (592 bytes).
unsafe fn next(h: Handle, pattern: Option<&UnicodeString>, out: *mut u8) -> u32 {
    // FILE_DIRECTORY_INFORMATION: 64 bytes, then the name.
    let mut info = [0u64; 72];
    let mut iosb = Iosb::default();
    // SAFETY: `info` is ours; the caller's structure has 592 bytes.
    unsafe {
        let mut status = nt::query_directory(
            h,
            0,
            0,
            0,
            &mut iosb,
            info.as_mut_ptr().cast(),
            size_of_val(&info) as u32,
            1,
            1,
            pattern.map_or(null(), |p| p),
            pattern.is_some().into(),
        );
        if status == STATUS_PENDING {
            status = iosb.status as u32;
        }
        if status != 0 {
            return if status >> 31 == 0 { STATUS_NO_MORE_FILES } else { status };
        }
        write_bytes(out, 0, 592);
        let from = info.as_ptr().cast::<u8>();
        out.cast::<u32>().write(info[7] as u32); // FileAttributes
        copy_nonoverlapping(from.add(8), out.add(4), 24); // created, read, written
        out.add(28).cast::<u32>().write((info[5] >> 32) as u32); // nFileSizeHigh
        out.add(32).cast::<u32>().write(info[5] as u32);
        let length = ((info[7] >> 32) as usize).min(518).min(size_of_val(&info) - 64);
        copy_nonoverlapping(from.add(64), out.add(44), length); // cFileName
    }
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn FindFirstFileExW(
    name: *const u16,
    _level: u32,
    out: *mut u8,
    _search: u32,
    _filter: *const u8,
    _flags: u32,
) -> Handle {
    // SAFETY: the caller's string and structure.
    unsafe {
        let Some(path) = Path::new(wide(name)) else {
            set_error(ERROR_PATH_NOT_FOUND);
            return INVALID_HANDLE;
        };
        let (directory, pattern) = path.split();
        let mut failed = open(&directory, 1, 0, 7, 1, DIRECTORY_FILE | OPEN_FOR_BACKUP);
        if let Ok((h, _)) = &failed {
            let h = *h;
            match next(h, Some(&UnicodeString::new(pattern)), out) {
                0 => return h,
                status => {
                    nt::close(h);
                    // Nothing matches: ERROR_FILE_NOT_FOUND.
                    let none = status == STATUS_NO_MORE_FILES;
                    failed = Err(if none { 0xc000_000f } else { status });
                }
            }
        }
        set_error(RtlNtStatusToDosError(failed.err().unwrap_or(0)));
        INVALID_HANDLE
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn FindFirstFileW(name: *const u16, out: *mut u8) -> Handle {
    // SAFETY: as above.
    unsafe { FindFirstFileExW(name, 0, out, 0, null(), 0) }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn FindNextFileW(h: Handle, out: *mut u8) -> Bool {
    // SAFETY: the caller's structure.
    check(unsafe { next(h, None, out) })
}

#[unsafe(no_mangle)]
pub extern "system" fn FindClose(h: Handle) -> Bool {
    check(nt_close(h))
}

#[unsafe(no_mangle)]
pub extern "system" fn CancelIoEx(_: Handle, _: *const u8) -> Bool {
    // Every read here is synchronous: there is nothing to cancel.
    fail(1168) // ERROR_NOT_FOUND
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn SetFilePointerEx(
    h: Handle,
    distance: i64,
    new: *mut i64,
    method: u32,
) -> Bool {
    let mut position = [0u64; 1];
    let mut standard = [0u64; 3];
    let from = match method {
        0 => Ok(0),
        1 => query(h, 14, &mut position).map(|_| position[0] as i64),
        2 => query(h, 5, &mut standard).map(|_| standard[1] as i64),
        _ => return fail(ERROR_INVALID_PARAMETER),
    };
    let to = match from {
        Ok(from) => from.wrapping_add(distance),
        Err(status) => return check(status),
    };
    if to < 0 {
        return fail(131); // ERROR_NEGATIVE_SEEK
    }
    let mut iosb = Iosb::default();
    // SAFETY: FILE_POSITION_INFORMATION is ours; the caller's output.
    unsafe {
        let status = nt::set_file(h, &mut iosb, (&raw const to).cast(), 8, 14);
        if status >> 31 == 0 && new != null_mut() {
            new.write(to);
        }
        check(status)
    }
}
