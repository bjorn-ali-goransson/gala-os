//! RTL_USER_PROCESS_PARAMETERS for a new process, built as bytes to copy
//! into its address space (normalized: string buffers hold absolute
//! addresses). Layout from the public x64 definition (see `layout::params`);
//! a WOW64 process also gets the x86 one (`build32`, the same fields with
//! 4-byte pointers and handles: ARCHITECTURE "Plan: WOW64").

use super::platform;
use alloc::vec::Vec;

use super::layout::{self, params};
use crate::mm::heap::AllocError;

/// What goes into a process's parameters block.
pub struct ProcessParameters<'a> {
    pub image_path: &'a str,
    pub command_line: &'a str,
    /// With a trailing backslash, as Windows keeps it.
    pub current_directory: &'a str,
    pub current_directory_handle: u64,
    pub dll_path: &'a str,
    pub std_handles: [u64; 3],
    /// `NAME=value` strings.
    pub environment: &'a [&'a str],
    /// RuntimeData: STARTUPINFO's lpReserved2 bytes (empty: none).
    pub runtime_data: &'a [u8],
}

fn put(b: &mut [u8], off: u64, v: &[u8]) {
    let off = off as usize;
    b[off..off + v.len()].copy_from_slice(v);
}

/// Where the fields are: the x64 or the x86 structure.
struct Shape {
    /// Pointer (and handle, SIZE_T) size: 8 or 4.
    ptr: u64,
    struct_size: u64,
    standard_input: u64,
    current_directory: u64,
    current_directory_handle: u64,
    dll_path: u64,
    image_path_name: u64,
    command_line: u64,
    environment: u64,
    window_title: u64,
    runtime_data: u64,
    environment_size: u64,
}

const X64: Shape = Shape {
    ptr: 8,
    struct_size: params::STRUCT_SIZE,
    standard_input: params::STANDARD_INPUT,
    current_directory: params::CURRENT_DIRECTORY,
    current_directory_handle: params::CURRENT_DIRECTORY_HANDLE,
    dll_path: params::DLL_PATH,
    image_path_name: params::IMAGE_PATH_NAME,
    command_line: params::COMMAND_LINE,
    environment: params::ENVIRONMENT,
    window_title: params::WINDOW_TITLE,
    runtime_data: params::RUNTIME_DATA,
    environment_size: params::ENVIRONMENT_SIZE,
};

/// The x86 RTL_USER_PROCESS_PARAMETERS: the x64 fields with 4-byte
/// pointers (UNICODE_STRING32 is 8 bytes, RTL_DRIVE_LETTER_CURDIR 16).
const X86: Shape = Shape {
    ptr: 4,
    struct_size: 0x2c0,
    standard_input: 0x18,
    current_directory: 0x24,
    current_directory_handle: 0x2c,
    dll_path: 0x30,
    image_path_name: 0x38,
    command_line: 0x40,
    environment: 0x48,
    window_title: 0x70,
    runtime_data: 0x88,
    environment_size: 0x290,
};

impl Shape {
    /// A pointer-sized value (a pointer, handle or SIZE_T) at `off`.
    fn put_ptr(&self, b: &mut [u8], off: u64, v: u64) {
        if self.ptr == 8 {
            put(b, off, &v.to_le_bytes());
        } else {
            put(b, off, &(v as u32).to_le_bytes());
        }
    }
}

/// Characters CurrentDirectory's buffer holds (MAX_PATH, as Windows
/// reserves it): SetCurrentDirectory writes the new path in place.
const CURRENT_DIRECTORY_CHARS: u64 = 260;

/// Appends `s` as a null-terminated UTF-16 string at `*cursor` (in a
/// buffer of at least `capacity` characters with the NUL) and stores its
/// UNICODE_STRING at `field`.
fn put_string(
    shape: &Shape,
    b: &mut Vec<u8>,
    base: u64,
    field: u64,
    cursor: &mut u64,
    s: &str,
    capacity: u64,
) -> Option<()> {
    // The kernel keeps them as UTF-8; the process reads UTF-16.
    let units = s.encode_utf16().count() as u64;
    let room = (units + 1).max(capacity);
    let end = *cursor + 2 * room;
    if room * 2 > u64::from(u16::MAX) {
        return None;
    }
    grow(b, end).ok()?;
    for (i, c) in s.encode_utf16().enumerate() {
        put(b, *cursor + 2 * i as u64, &c.to_le_bytes());
    }
    put(b, field, &((units * 2) as u16).to_le_bytes()); // Length
    put(b, field + 2, &((room * 2) as u16).to_le_bytes()); // MaximumLength
    shape.put_ptr(b, field + shape.ptr, base + *cursor);
    *cursor = end.next_multiple_of(8);
    Some(())
}

#[derive(Debug, PartialEq, Eq)]
pub enum ParamsError {
    TooLarge,
    NoMemory,
}

impl From<AllocError> for ParamsError {
    fn from(_: AllocError) -> Self {
        ParamsError::NoMemory
    }
}

/// The most the block may take (it must end below the first TEB).
pub const MAX_SIZE: u64 = layout::FIRST_TEB_ADDRESS - layout::PARAMS_ADDRESS;

/// Makes `b` at least `len` bytes long (zeroed), within MAX_SIZE.
fn grow(b: &mut Vec<u8>, len: u64) -> Result<(), ParamsError> {
    if len > MAX_SIZE {
        return Err(ParamsError::TooLarge);
    }
    let len = len as usize;
    if b.len() < len {
        b.try_reserve(len - b.len()).map_err(|_| ParamsError::NoMemory)?;
        b.resize(len, 0);
    }
    Ok(())
}

/// Builds the block to be placed at user address `base`: the structure,
/// its strings, then the environment; a whole number of pages, as large
/// as they need (each string within a UNICODE_STRING's 32767 characters,
/// as on Windows, where a command line may be that long).
pub fn build(p: &ProcessParameters<'_>, base: u64) -> Result<Vec<u8>, ParamsError> {
    build_shaped(&X64, p, base)
}

/// The x86 block of a WOW64 process (`base` below 4 GiB), as `build`.
pub fn build32(p: &ProcessParameters<'_>, base: u64) -> Result<Vec<u8>, ParamsError> {
    if base > u64::from(u32::MAX) {
        return Err(ParamsError::TooLarge);
    }
    build_shaped(&X86, p, base)
}

fn build_shaped(
    shape: &Shape,
    p: &ProcessParameters<'_>,
    base: u64,
) -> Result<Vec<u8>, ParamsError> {
    let mut b = Vec::new();
    grow(&mut b, shape.struct_size)?;
    let mut cursor = shape.struct_size;
    let strings = [
        (shape.current_directory, p.current_directory, CURRENT_DIRECTORY_CHARS),
        (shape.dll_path, p.dll_path, 0),
        (shape.image_path_name, p.image_path, 0),
        (shape.command_line, p.command_line, 0),
        (shape.window_title, p.image_path, 0),
    ];
    for (field, s, capacity) in strings {
        put_string(shape, &mut b, base, field, &mut cursor, s, capacity)
            .ok_or(ParamsError::TooLarge)?;
    }
    if !p.runtime_data.is_empty() {
        let n = p.runtime_data.len() as u64;
        if n > u64::from(u16::MAX) {
            return Err(ParamsError::TooLarge);
        }
        grow(&mut b, cursor + n)?;
        put(&mut b, cursor, p.runtime_data);
        put(&mut b, shape.runtime_data, &(n as u16).to_le_bytes());
        put(&mut b, shape.runtime_data + 2, &(n as u16).to_le_bytes());
        shape.put_ptr(&mut b, shape.runtime_data + shape.ptr, base + cursor);
        cursor = (cursor + n).next_multiple_of(8);
    }
    put(&mut b, params::MAXIMUM_LENGTH, &(cursor as u32).to_le_bytes());
    put(&mut b, params::LENGTH, &(cursor as u32).to_le_bytes());
    put(&mut b, params::FLAGS, &params::FLAG_NORMALIZED.to_le_bytes());
    for (i, &h) in p.std_handles.iter().enumerate() {
        shape.put_ptr(&mut b, shape.standard_input + shape.ptr * i as u64, h);
    }
    shape.put_ptr(&mut b, shape.current_directory_handle, p.current_directory_handle);

    // Environment, after the strings: each string null-terminated, then
    // an empty string.
    let start = cursor.next_multiple_of(16);
    let mut at = start;
    for var in p.environment {
        let end = at + 2 * (var.encode_utf16().count() as u64 + 1);
        grow(&mut b, end + 2)?;
        for (i, c) in var.encode_utf16().enumerate() {
            put(&mut b, at + 2 * i as u64, &c.to_le_bytes());
        }
        at = end;
    }
    grow(&mut b, at + 2)?;
    let env_size = at + 2 - start;
    shape.put_ptr(&mut b, shape.environment, base + start);
    shape.put_ptr(&mut b, shape.environment_size, env_size);
    // Whole pages: the block is mapped as it is.
    let whole = (b.len() as u64).next_multiple_of(platform::PAGE_SIZE);
    grow(&mut b, whole)?;
    Ok(b)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn u16_at(b: &[u8], off: u64) -> u16 {
        u16::from_le_bytes([b[off as usize], b[off as usize + 1]])
    }

    fn u64_at(b: &[u8], off: u64) -> u64 {
        u64::from_le_bytes(b[off as usize..off as usize + 8].try_into().unwrap())
    }

    /// Reads the UNICODE_STRING at `field` of a block placed at `base`.
    fn string(b: &[u8], base: u64, field: u64) -> String {
        let len = u64::from(u16_at(b, field));
        let ptr = u64_at(b, field + 8) - base;
        assert_eq!(u16_at(b, ptr + len), 0, "null-terminated");
        assert!(u64::from(u16_at(b, field + 2)) >= len + 2);
        let units: Vec<u16> = (0..len / 2).map(|i| u16_at(b, ptr + 2 * i)).collect();
        String::from_utf16(&units).unwrap()
    }

    #[test]
    fn strings_that_are_not_ascii_are_utf16() {
        // The kernel's strings are UTF-8; each character is one UTF-16
        // unit (two for one outside the BMP), never one per byte.
        let base = 0x7ff0_0001_0000;
        let p = ProcessParameters {
            image_path: "C:\\gala ps \u{fc}\\x.exe",
            command_line: "C:\\gala ps \u{fc}\\x \u{1f600}",
            current_directory: "C:\\\u{444}\\",
            current_directory_handle: 0,
            dll_path: "",
            std_handles: [0; 3],
            environment: &["\u{e9}=\u{fc}"],
            runtime_data: &[],
        };
        let b = build(&p, base).unwrap();
        assert_eq!(string(&b, base, params::IMAGE_PATH_NAME), "C:\\gala ps \u{fc}\\x.exe");
        assert_eq!(u16_at(&b, params::COMMAND_LINE), 2 * 17);
        assert_eq!(string(&b, base, params::COMMAND_LINE), "C:\\gala ps \u{fc}\\x \u{1f600}");
        assert_eq!(string(&b, base, params::CURRENT_DIRECTORY), "C:\\\u{444}\\");
        let env = u64_at(&b, params::ENVIRONMENT) - base;
        let units: Vec<u16> = (0..4).map(|i| u16_at(&b, env + 2 * i)).collect();
        assert_eq!(units, [0xe9, u16::from(b'='), 0xfc, 0]);
    }

    #[test]
    fn strings_environment_and_handles() {
        let base = 0x7ff0_0001_0000;
        let p = ProcessParameters {
            image_path: "C:\\gala\\x.exe",
            command_line: "C:\\gala\\x.exe arg",
            current_directory: "C:\\gala\\",
            current_directory_handle: 0x20,
            dll_path: "",
            std_handles: [4, 8, 0xc],
            environment: &["A=1", "SystemRoot=C:\\Windows"],
            runtime_data: &[1, 0, 0, 0, 0x41, 0x2c, 0, 0, 0, 0, 0, 0, 0],
        };
        let b = build(&p, base).unwrap();
        assert_eq!(string(&b, base, params::IMAGE_PATH_NAME), "C:\\gala\\x.exe");
        assert_eq!(string(&b, base, params::COMMAND_LINE), "C:\\gala\\x.exe arg");
        assert_eq!(string(&b, base, params::CURRENT_DIRECTORY), "C:\\gala\\");
        // MAX_PATH characters, for SetCurrentDirectory to write in place.
        assert_eq!(u16_at(&b, params::CURRENT_DIRECTORY + 2), 520);
        // RuntimeData: the bytes, with their length.
        assert_eq!(u16_at(&b, params::RUNTIME_DATA), 13);
        let at = (u64_at(&b, params::RUNTIME_DATA + 8) - base) as usize;
        assert_eq!(&b[at..at + 13], &[1, 0, 0, 0, 0x41, 0x2c, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(u64_at(&b, params::CURRENT_DIRECTORY_HANDLE), 0x20);
        assert_eq!(u64_at(&b, params::STANDARD_OUTPUT), 8);
        let length = u32::from_le_bytes(b[4..8].try_into().unwrap());
        assert!(u64::from(length) > params::STRUCT_SIZE);
        let env = u64_at(&b, params::ENVIRONMENT) - base;
        let units: Vec<u16> = (0..u64_at(&b, params::ENVIRONMENT_SIZE) / 2)
            .map(|i| u16_at(&b, env + 2 * i))
            .collect();
        let text: String =
            units.iter().map(|&c| if c == 0 { '|' } else { c as u8 as char }).collect();
        assert_eq!(text, "A=1|SystemRoot=C:\\Windows||");
    }

    #[test]
    fn the_x86_block_has_4_byte_pointers() {
        let base = 0x7ff8_0000;
        let p = ProcessParameters {
            image_path: "C:\\gala\\x.exe",
            command_line: "C:\\gala\\x.exe arg",
            current_directory: "C:\\gala\\",
            current_directory_handle: 0x20,
            dll_path: "",
            std_handles: [4, 8, 0xc],
            environment: &["A=1"],
            runtime_data: &[],
        };
        let b = build32(&p, base).unwrap();
        let u32_at =
            |off: u64| u64::from(u32::from_le_bytes(b[off as usize..][..4].try_into().unwrap()));
        let string32 = |field: u64| -> String {
            let len = u64::from(u16_at(&b, field));
            let ptr = u32_at(field + 4) - base;
            (0..len / 2).map(|i| u16_at(&b, ptr + 2 * i) as u8 as char).collect()
        };
        assert_eq!(string32(0x38), "C:\\gala\\x.exe");
        assert_eq!(string32(0x40), "C:\\gala\\x.exe arg");
        assert_eq!(string32(0x24), "C:\\gala\\");
        assert_eq!(u32_at(0x2c), 0x20);
        assert_eq!((u32_at(0x18), u32_at(0x1c), u32_at(0x20)), (4, 8, 0xc));
        assert_eq!(u32_at(0x08), u64::from(params::FLAG_NORMALIZED));
        let env = u32_at(0x48) - base;
        assert!(env >= 0x2c0);
        assert_eq!(u16_at(&b, env), u16::from(b'A'));
        assert_eq!(u32_at(0x290), 10);
        assert_eq!(build32(&p, 0x1_0000_0000).unwrap_err(), ParamsError::TooLarge);
    }

    #[test]
    fn long_command_lines_fit() {
        // Elasticsearch starts its server with a ~5000-character command
        // line; Windows allows 32767 characters.
        let line = "y".repeat(32_000);
        let p = ProcessParameters {
            image_path: "C:\\a.exe",
            command_line: &line,
            current_directory: "C:\\",
            current_directory_handle: 0,
            dll_path: "",
            std_handles: [0; 3],
            environment: &["A=1"],
            runtime_data: &[],
        };
        let base = 0x7ff0_0001_0000;
        let b = build(&p, base).unwrap();
        assert_eq!(b.len() as u64 % platform::PAGE_SIZE, 0);
        assert_eq!(string(&b, base, params::COMMAND_LINE).len(), 32_000);
        let env = u64_at(&b, params::ENVIRONMENT) - base;
        assert!(env >= 2 * 32_000);
        assert_eq!(u16_at(&b, env), u16::from(b'A'));
    }

    #[test]
    fn oversized_strings_are_rejected() {
        let long = "x".repeat(40_000);
        let p = ProcessParameters {
            image_path: &long,
            command_line: "",
            current_directory: "C:\\",
            current_directory_handle: 0,
            dll_path: "",
            std_handles: [0; 3],
            environment: &[],
            runtime_data: &[],
        };
        assert_eq!(build(&p, 0).unwrap_err(), ParamsError::TooLarge);
    }
}
