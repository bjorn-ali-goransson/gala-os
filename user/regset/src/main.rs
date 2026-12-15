//! `regset <key> <name> <dword:N|sz:text>`: sets one registry value and
//! says so, for a scenario that must start a program on a machine in a
//! known state -- the way an administrator seeds a profile before a
//! program's first run. `office_word` uses it to mark Office's first
//! run done (`ShownFirstRunOptin`), which a machine someone has already
//! run Word on carries and a freshly installed one does not; without it
//! Word puts its first-run privacy wizard up and then refuses to close
//! while that dialog is open (ROADMAP OF).
//!
//! A harness tool, not a measurement: what it calls (RegCreateKeyExW,
//! RegSetValueExW) is what `registry_test` holds to Windows' behaviour.
//!
//! Prints `regset: <key>\<name> = <value>` and exits 0, or
//! `regset: <step> failed: error E` and exits 1 (2: not enough
//! arguments).

#![no_std]
#![no_main]

use core::ffi::c_void;

use ntrt as _;

type Handle = *mut c_void;

const HKEY_CLASSES_ROOT: Handle = 0x8000_0000u32 as usize as Handle;
const HKEY_CURRENT_USER: Handle = 0x8000_0001u32 as usize as Handle;
const HKEY_LOCAL_MACHINE: Handle = 0x8000_0002u32 as usize as Handle;
const HKEY_USERS: Handle = 0x8000_0003u32 as usize as Handle;

const KEY_WRITE: u32 = 0x2_0006;
const REG_SZ: u32 = 1;
const REG_DWORD: u32 = 4;

#[link(name = "kernel32", kind = "raw-dylib")]
unsafe extern "system" {
    fn GetCommandLineW() -> *const u16;
}

#[link(name = "advapi32", kind = "raw-dylib")]
unsafe extern "system" {
    fn RegCreateKeyExW(
        root: Handle,
        path: *const u16,
        reserved: u32,
        class: *const u16,
        options: u32,
        access: u32,
        security: *const c_void,
        key: *mut Handle,
        disposition: *mut u32,
    ) -> u32;
    fn RegSetValueExW(
        key: Handle,
        name: *const u16,
        reserved: u32,
        kind: u32,
        data: *const u8,
        len: u32,
    ) -> u32;
    fn RegCloseKey(key: Handle) -> u32;
}

/// The command line as UTF-16, without its terminator.
fn command_line() -> &'static [u16] {
    // SAFETY: the PEB's command line, which outlives the process's code.
    let p = unsafe { GetCommandLineW() };
    let mut n = 0;
    // SAFETY: a NUL-terminated string from the system.
    while unsafe { *p.add(n) } != 0 {
        n += 1;
    }
    // SAFETY: n characters, counted above.
    unsafe { core::slice::from_raw_parts(p, n) }
}

/// The `n`th space-separated word of the command line (0 is the
/// program's own name). Quotes are not taken apart: these arguments
/// hold none.
fn word(line: &[u16], n: usize) -> Option<&[u16]> {
    let mut at = 0;
    for _ in 0..n {
        while at < line.len() && line[at] != u16::from(b' ') {
            at += 1;
        }
        while at < line.len() && line[at] == u16::from(b' ') {
            at += 1;
        }
    }
    let start = at;
    while at < line.len() && line[at] != u16::from(b' ') {
        at += 1;
    }
    if at == start { None } else { Some(&line[start..at]) }
}

/// ASCII bytes of a UTF-16 word, into `out`; the length written.
fn ascii(word: &[u16], out: &mut [u8]) -> usize {
    let mut n = 0;
    for &c in word {
        if n < out.len() {
            out[n] = if c < 0x80 { c as u8 } else { b'?' };
            n += 1;
        }
    }
    n
}

/// `HKCU\Path\To\Key` taken apart into its root and the path under it.
fn split_root(key: &[u16]) -> Option<(Handle, &[u16])> {
    let mut at = 0;
    while at < key.len() && key[at] != u16::from(b'\\') {
        at += 1;
    }
    let (head, rest) = (&key[..at], &key[(at + 1).min(key.len())..]);
    let mut name = [0u8; 32];
    let n = ascii(head, &mut name);
    let root: Handle = match &name[..n] {
        b"HKCU" | b"HKEY_CURRENT_USER" => HKEY_CURRENT_USER,
        b"HKLM" | b"HKEY_LOCAL_MACHINE" => HKEY_LOCAL_MACHINE,
        b"HKCR" | b"HKEY_CLASSES_ROOT" => HKEY_CLASSES_ROOT,
        b"HKU" | b"HKEY_USERS" => HKEY_USERS,
        _ => return None,
    };
    Some((root, rest))
}

/// A UTF-16 word with a NUL after it, for the registry calls.
fn terminated(word: &[u16], out: &mut [u16]) -> usize {
    let n = word.len().min(out.len() - 1);
    out[..n].copy_from_slice(&word[..n]);
    out[n] = 0;
    n
}

fn say(parts: &[&[u8]]) {
    let mut line = [0u8; 256];
    let mut n = 0;
    for part in parts {
        for &b in *part {
            if n < line.len() {
                line[n] = b;
                n += 1;
            }
        }
    }
    ntrt::write_file(ntrt::stdout(), &line[..n]);
}

/// `error E` as decimal, into `out`; the length written.
fn number(mut v: u32, out: &mut [u8]) -> usize {
    let mut digits = [0u8; 10];
    let mut n = 0;
    loop {
        digits[n] = b'0' + (v % 10) as u8;
        v /= 10;
        n += 1;
        if v == 0 {
            break;
        }
    }
    for i in 0..n {
        out[i] = digits[n - 1 - i];
    }
    n
}

fn failed(step: &[u8], error: u32) -> u32 {
    let mut num = [0u8; 10];
    let n = number(error, &mut num);
    say(&[b"regset: ", step, b" failed: error ", &num[..n], b"\r\n"]);
    1
}

fn main() -> u32 {
    let line = command_line();
    let Some(_) = word(line, 1) else {
        say(&[b"regset: <key> <name> <dword:N|sz:text> [<key> <name> <value>...]\r\n"]);
        return 2;
    };
    // The arguments are triples: one call sets the handful of values
    // that put a machine in the state a scenario starts from.
    let mut at = 1;
    while let Some(key) = word(line, at) {
        let (Some(name), Some(value)) = (word(line, at + 1), word(line, at + 2)) else {
            say(&[b"regset: a key without a name and a value\r\n"]);
            return 2;
        };
        let status = set_one(key, name, value);
        if status != 0 {
            return status;
        }
        at += 3;
    }
    0
}

/// One value, named as it was asked for; the exit status.
fn set_one(key: &[u16], name: &[u16], value: &[u16]) -> u32 {
    let Some((root, path)) = split_root(key) else {
        say(&[b"regset: the key names no root (HKCU, HKLM, HKCR, HKU)\r\n"]);
        return 2;
    };

    let mut value_bytes = [0u8; 160];
    let n = ascii(value, &mut value_bytes);
    let spelled = &value_bytes[..n];
    let mut data = [0u8; 160];
    let (kind, len) = if let Some(digits) = spelled.strip_prefix(b"dword:") {
        let mut v: u32 = 0;
        for &b in digits {
            if !b.is_ascii_digit() {
                say(&[b"regset: the value is no number\r\n"]);
                return 2;
            }
            v = v.wrapping_mul(10).wrapping_add(u32::from(b - b'0'));
        }
        data[..4].copy_from_slice(&v.to_le_bytes());
        (REG_DWORD, 4u32)
    } else if let Some(text) = spelled.strip_prefix(b"sz:") {
        let mut at = 0;
        for &b in text {
            data[at] = b;
            data[at + 1] = 0;
            at += 2;
        }
        (REG_SZ, at as u32 + 2)
    } else {
        say(&[b"regset: the value is neither dword: nor sz:\r\n"]);
        return 2;
    };

    let mut path_w = [0u16; 320];
    terminated(path, &mut path_w);
    let mut name_w = [0u16; 160];
    terminated(name, &mut name_w);
    let mut handle: Handle = core::ptr::null_mut();
    // SAFETY: RegCreateKeyExW's signature, with NUL-terminated strings
    // and a handle to fill in.
    let status = unsafe {
        RegCreateKeyExW(
            root,
            path_w.as_ptr(),
            0,
            core::ptr::null(),
            0,
            KEY_WRITE,
            core::ptr::null(),
            &raw mut handle,
            core::ptr::null_mut(),
        )
    };
    if status != 0 {
        return failed(b"RegCreateKeyEx", status);
    }
    // SAFETY: the key just opened, and `len` bytes of `data`.
    let status = unsafe { RegSetValueExW(handle, name_w.as_ptr(), 0, kind, data.as_ptr(), len) };
    // SAFETY: our own key.
    unsafe { RegCloseKey(handle) };
    if status != 0 {
        return failed(b"RegSetValueEx", status);
    }

    let mut key_bytes = [0u8; 200];
    let k = ascii(key, &mut key_bytes);
    let mut name_bytes = [0u8; 160];
    let m = ascii(name, &mut name_bytes);
    say(&[b"regset: ", &key_bytes[..k], b"\\", &name_bytes[..m], b" = ", spelled, b"\r\n"]);
    0
}

ntrt::entry!(main);
