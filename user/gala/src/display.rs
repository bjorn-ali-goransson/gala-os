//! `gala display` and `gala display scale` (ARCHITECTURE "Display
//! scaling (DPI)"): the screen's scale, the one recommended for the
//! panel, and the user's choice, kept where Windows keeps it
//! (`HKCU\Control Panel\Desktop`: `LogPixels`, applied with
//! `Win8DpiScaling` 1) and applied at once through GalaDisplayDpi.

use alloc::format;
use alloc::vec::Vec;
use core::ffi::c_void;

#[link(name = "ntdll", kind = "raw-dylib")]
unsafe extern "system" {
    fn GalaDisplayDpi(info: *mut [u32; 8], set: u32) -> u32;
}

#[link(name = "kernel32", kind = "raw-dylib")]
unsafe extern "system" {
    fn LoadLibraryW(name: *const u16) -> *mut c_void;
    fn GetProcAddress(module: *mut c_void, name: *const u8) -> *mut c_void;
}

type RegCreateKeyExW = unsafe extern "system" fn(
    isize,
    *const u16,
    u32,
    *const u16,
    u32,
    u32,
    *mut c_void,
    *mut isize,
    *mut u32,
) -> u32;
type RegSetValueExW = unsafe extern "system" fn(isize, *const u16, u32, u32, *const u8, u32) -> u32;
type RegDeleteValueW = unsafe extern "system" fn(isize, *const u16) -> u32;
type RegCloseKey = unsafe extern "system" fn(isize) -> u32;

const HKEY_CURRENT_USER: isize = 0x8000_0001u32 as i32 as isize;
const KEY_WRITE: u32 = 0x2_0006;
const REG_DWORD: u32 = 4;
const ERROR_FILE_NOT_FOUND: u32 = 2;
/// GalaDisplayDpi's `set` for the recommended scale.
const SET_RECOMMENDED: u32 = u32::MAX;

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

/// The kernel's record: [dpi, system dpi, recommended, ppi x10, source].
fn info(set: u32) -> Result<[u32; 8], u32> {
    let mut info = [0u32; 8];
    // SAFETY: our buffer of eight u32.
    match unsafe { GalaDisplayDpi(&mut info, set) } {
        0 => Ok(info),
        status => Err(status),
    }
}

fn percent(dpi: u32) -> u32 {
    (dpi * 100 + 48) / 96
}

fn failed(status: u32) -> u32 {
    if status == super::STATUS_NOT_SUPPORTED {
        return super::fail(
            super::EXIT_NOT_SUPPORTED,
            &["no screen here (a server, or a session the screen does not show)"],
        );
    }
    super::status_error(status, "the scale set")
}

/// `gala display`.
pub fn show() -> u32 {
    let i = match info(0) {
        Ok(i) => i,
        Err(status) => return failed(status),
    };
    let source = match i[4] {
        1 => "recommended for the panel",
        2 => "the user's (HKCU\\Control Panel\\Desktop LogPixels)",
        _ => "no panel size known (100%)",
    };
    let density = match i[3] {
        0 => alloc::string::String::from("unknown"),
        p => format!("{}.{} pixels an inch", p / 10, p % 10),
    };
    super::out(&format!(
        "scale:       {}% (DPI {}), {source}\r\nrecommended: {}% (DPI {})\r\npanel:       {density}\r\nsystem DPI:  {} (what system-aware programs were started with)\r\n",
        percent(i[0]),
        i[0],
        percent(i[2]),
        i[2],
        i[1]
    ));
    0
}

/// HKCU\Control Panel\Desktop: LogPixels and Win8DpiScaling written
/// (`Some(dpi)`) or LogPixels removed and Win8DpiScaling 0 (None).
fn keep(dpi: Option<u32>) -> Result<(), u32> {
    let name = wide("advapi32.dll");
    // SAFETY: plain calls; each pointer is the export of that name, whose
    // signature is the documented one the type spells; our key handle is
    // closed.
    unsafe {
        let m = LoadLibraryW(name.as_ptr());
        if m.is_null() {
            return Err(ERROR_FILE_NOT_FOUND);
        }
        let f = |n: &[u8]| {
            let p = GetProcAddress(m, n.as_ptr());
            (!p.is_null()).then_some(p)
        };
        let (Some(create), Some(set), Some(delete), Some(close)) = (
            f(b"RegCreateKeyExW\0"),
            f(b"RegSetValueExW\0"),
            f(b"RegDeleteValueW\0"),
            f(b"RegCloseKey\0"),
        ) else {
            return Err(ERROR_FILE_NOT_FOUND);
        };
        let create = core::mem::transmute::<*mut c_void, RegCreateKeyExW>(create);
        let set = core::mem::transmute::<*mut c_void, RegSetValueExW>(set);
        let delete = core::mem::transmute::<*mut c_void, RegDeleteValueW>(delete);
        let close = core::mem::transmute::<*mut c_void, RegCloseKey>(close);
        let path = wide("Control Panel\\Desktop");
        let mut key = 0isize;
        let e = create(
            HKEY_CURRENT_USER,
            path.as_ptr(),
            0,
            core::ptr::null(),
            0,
            KEY_WRITE,
            core::ptr::null_mut(),
            &mut key,
            core::ptr::null_mut(),
        );
        if e != 0 {
            return Err(e);
        }
        let dword = |name: &str, v: u32| {
            let n = wide(name);
            set(key, n.as_ptr(), 0, REG_DWORD, v.to_le_bytes().as_ptr(), 4)
        };
        let e = match dpi {
            Some(dpi) => match dword("LogPixels", dpi) {
                0 => dword("Win8DpiScaling", 1),
                e => e,
            },
            None => {
                let n = wide("LogPixels");
                match delete(key, n.as_ptr()) {
                    0 | ERROR_FILE_NOT_FOUND => dword("Win8DpiScaling", 0),
                    e => e,
                }
            }
        };
        close(key);
        if e != 0 { Err(e) } else { Ok(()) }
    }
}

/// `gala display scale <100|125|150|175|200|recommended>`.
pub fn scale(word: &str) -> u32 {
    let dpi = match word {
        "recommended" => None,
        p => match p.parse::<u32>() {
            Ok(p @ (100 | 125 | 150 | 175 | 200)) => Some(p * 96 / 100),
            _ => {
                return super::fail(
                    super::EXIT_USAGE,
                    &["the scale is 100, 125, 150, 175, 200 or recommended"],
                );
            }
        },
    };
    if let Err(e) = keep(dpi) {
        return super::fail(
            super::EXIT_FAILED,
            &[&format!("HKCU\\Control Panel\\Desktop not written (error {e})")],
        );
    }
    let i = match info(dpi.unwrap_or(SET_RECOMMENDED)) {
        Ok(i) => i,
        Err(status) => return failed(status),
    };
    super::out(&format!("scale: {}% (DPI {})\r\n", percent(i[0]), i[0]));
    0
}
