//! The recycle store (ROADMAP EX; ARCHITECTURE "The Recycle Bin"): where
//! SHFileOperationW's FOF_ALLOWUNDO puts a deleted item and where the
//! Recycle Bin folder of shell32's namespace reads it back.
//!
//! The store is laid out where Windows' is and under the same names, so
//! the same paths answer and a deleted item's file-system path is the one
//! Windows gives (measured: `C:\$Recycle.Bin\<user SID>\$R<tag><ext>`,
//! with a `$I<tag><ext>` beside it holding where the item came from).
//! The record inside `$I` is gala's own (NT's is not documented): a
//! version, the item's size, when it was deleted and the path it was
//! deleted from, which is what the namespace needs to answer
//! System.Recycle.DeletedFrom, System.Recycle.DateDeleted and the item's
//! display name.
//!
//! Each step that fails is a ledger line of its own
//! (`shell32.dll!recycle(...)`), because a delete that silently became a
//! permanent one is the failure that matters here.

use alloc::vec::Vec;
use core::ffi::c_void;

use shellns::{Item, RECYCLE_DATA, RECYCLE_DIR, RECYCLE_INFO};

use super::unsupported;

#[cfg_attr(
    target_arch = "x86",
    link(name = "kernel32", kind = "raw-dylib", import_name_type = "undecorated")
)]
#[cfg_attr(not(target_arch = "x86"), link(name = "kernel32", kind = "raw-dylib"))]
unsafe extern "system" {
    fn CreateFileW(
        name: *const u16,
        access: u32,
        share: u32,
        security: *const c_void,
        disposition: u32,
        flags: u32,
        template: usize,
    ) -> usize;
    fn ReadFile(h: usize, buf: *mut u8, n: u32, read: *mut u32, overlapped: *mut c_void) -> i32;
    fn WriteFile(h: usize, buf: *const u8, n: u32, written: *mut u32, overlapped: usize) -> i32;
    fn CloseHandle(h: usize) -> i32;
    fn CreateDirectoryW(path: *const u16, security: *const c_void) -> i32;
    fn MoveFileExW(from: *const u16, to: *const u16, flags: u32) -> i32;
    fn DeleteFileW(path: *const u16) -> i32;
    fn GetFileAttributesW(path: *const u16) -> u32;
    fn GetSystemTimeAsFileTime(out: *mut u64);
    fn GetLastError() -> u32;
    fn GetCurrentProcess() -> usize;
    fn LocalFree(p: *mut u16) -> *mut u16;
}

const INVALID_HANDLE: usize = usize::MAX;
const INVALID_ATTRIBUTES: u32 = u32::MAX;
const GENERIC_READ: u32 = 0x8000_0000;
const GENERIC_WRITE: u32 = 0x4000_0000;
const OPEN_EXISTING: u32 = 3;
const CREATE_NEW: u32 = 1;
const ERROR_FILE_NOT_FOUND: u32 = 2;

/// The record's version (gala's own format).
const VERSION: u64 = 2;
/// The fixed part of a record: version, size, time, name length.
const HEADER: usize = 8 + 8 + 8 + 4;

/// `s` with a NUL.
fn z(s: &[u16]) -> Vec<u16> {
    let mut v = Vec::new();
    if v.try_reserve_exact(s.len() + 1).is_ok() {
        v.extend_from_slice(s);
        v.push(0);
    }
    v
}

fn w(s: &str) -> impl Iterator<Item = u16> + '_ {
    s.encode_utf16()
}

fn last_error() -> u32 {
    // SAFETY: plain call.
    unsafe { GetLastError() }
}

fn attributes(path: &[u16]) -> u32 {
    let p = z(path);
    // SAFETY: a NUL-terminated path.
    unsafe { GetFileAttributesW(p.as_ptr()) }
}

/// The current user's SID as text ("S-1-5-21-..."): the name of their
/// own directory in the store, as Windows names it.
pub(crate) fn user_sid() -> Vec<u16> {
    type GetInfo = extern "system" fn(usize, u32, *mut u8, u32, *mut u32) -> i32;
    type ToText = extern "system" fn(*const u8, *mut *mut u16) -> i32;
    type OpenToken = extern "system" fn(usize, u32, *mut usize) -> i32;
    const TOKEN_QUERY: u32 = 8;
    const TOKEN_USER: u32 = 1;
    // All three are advapi32's, loaded when the store is first named:
    // a static import of any of them is an entry point shell32 cannot
    // bind, and the whole DLL then fails to load where advapi32 is not
    // in the image (STATUS_ENTRYPOINT_NOT_FOUND, taking every program
    // that loads shell32 with it -- the desktop's own, so the
    // notification area and the tray tests with them).
    let (Some(info), Some(to_text), Some(open_token)) = (
        import!("advapi32.dll", "GetTokenInformation", GetInfo),
        import!("advapi32.dll", "ConvertSidToStringSidW", ToText),
        import!("advapi32.dll", "OpenProcessToken", OpenToken),
    ) else {
        unsupported(b"shell32.dll!recycle(advapi32)", 0);
        return Vec::new();
    };
    let mut token = 0usize;
    // SAFETY: plain calls with our out pointer.
    if unsafe { open_token(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        unsupported(b"shell32.dll!recycle(token)", u64::from(last_error()));
        return Vec::new();
    }
    let mut buf = [0u8; 128];
    let mut n = 0u32;
    let got = info(token, TOKEN_USER, buf.as_mut_ptr(), 128, &mut n) != 0;
    // SAFETY: our handle.
    unsafe { CloseHandle(token) };
    if !got || (n as usize) < core::mem::size_of::<usize>() {
        unsupported(b"shell32.dll!recycle(TokenUser)", u64::from(n));
        return Vec::new();
    }
    // TOKEN_USER is a SID_AND_ATTRIBUTES: the SID's address first.
    let mut sid = [0u8; core::mem::size_of::<usize>()];
    sid.copy_from_slice(&buf[..core::mem::size_of::<usize>()]);
    let sid = usize::from_le_bytes(sid) as *const u8;
    let mut text = core::ptr::null_mut();
    if sid.is_null() || to_text(sid, &mut text) == 0 || text.is_null() {
        unsupported(b"shell32.dll!recycle(SID text)", 0);
        return Vec::new();
    }
    // SAFETY: a NUL-terminated string advapi32 allocated.
    let out = unsafe {
        let mut len = 0;
        while *text.add(len) != 0 {
            len += 1;
        }
        core::slice::from_raw_parts(text, len).to_vec()
    };
    // SAFETY: that allocation.
    unsafe { LocalFree(text) };
    out
}

/// `X:\$Recycle.Bin\<SID>`, the user's own directory of the store on
/// drive `letter` (empty when the SID is unknown).
pub(crate) fn store_dir(letter: u8, sid: &[u16]) -> Vec<u16> {
    if sid.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    out.extend([u16::from(letter), u16::from(b':'), u16::from(b'\\')]);
    out.extend(w(RECYCLE_DIR));
    out.push(u16::from(b'\\'));
    out.extend_from_slice(sid);
    out
}

/// The store's directory on the drive of `path`, made if it is missing.
fn ensure_store(path: &[u16]) -> Option<Vec<u16>> {
    let letter = u8::try_from(*path.first()?).ok()?;
    if path.get(1) != Some(&u16::from(b':')) || !letter.is_ascii_alphabetic() {
        // A deleted item outside a drive (a distribution's tree) has no
        // store: ROADMAP EX names it.
        unsupported(b"shell32.dll!recycle(not a drive)", 0);
        return None;
    }
    let sid = user_sid();
    let dir = store_dir(letter.to_ascii_uppercase(), &sid);
    if dir.is_empty() {
        return None;
    }
    // `X:\$Recycle.Bin`, then the user's own directory below it.
    let parent = shellns::parent_path(&dir).to_vec();
    for level in [&parent, &dir] {
        if attributes(level) == INVALID_ATTRIBUTES {
            let p = z(level);
            // SAFETY: a NUL-terminated path.
            if unsafe { CreateDirectoryW(p.as_ptr(), core::ptr::null()) } == 0
                && attributes(level) == INVALID_ATTRIBUTES
            {
                unsupported(b"shell32.dll!recycle(store directory)", u64::from(last_error()));
                return None;
            }
        }
    }
    Some(dir)
}

/// Six characters of [0-9A-Z] from `seed`, as the tag of a store file.
fn tag(seed: u64) -> Vec<u16> {
    const ALPHABET: &[u8; 36] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    let mut v = seed;
    (0..6)
        .map(|_| {
            let c = ALPHABET[(v % 36) as usize];
            v /= 36;
            u16::from(c)
        })
        .collect()
}

/// `dir\$R<tag><extension>` and `dir\$I<tag><extension>`.
fn store_names(dir: &[u16], tag: &[u16], extension: &[u16]) -> (Vec<u16>, Vec<u16>) {
    let name = |prefix: &str| {
        let mut out = dir.to_vec();
        out.push(u16::from(b'\\'));
        out.extend(w(prefix));
        out.extend_from_slice(tag);
        out.extend_from_slice(extension);
        out
    };
    (name(RECYCLE_DATA), name(RECYCLE_INFO))
}

/// The extension of a name, with its dot (empty without one).
fn extension(name: &[u16]) -> &[u16] {
    match name.iter().rposition(|&c| c == u16::from(b'.')) {
        Some(i) if i > 0 => &name[i..],
        _ => &[],
    }
}

/// The whole of a file (at most `limit` bytes), or the error.
fn read_file(path: &[u16], limit: usize) -> Result<Vec<u8>, u32> {
    let p = z(path);
    // SAFETY: a NUL-terminated path.
    let h = unsafe {
        CreateFileW(p.as_ptr(), GENERIC_READ, 7, core::ptr::null_mut(), OPEN_EXISTING, 0, 0)
    };
    if h == INVALID_HANDLE {
        return Err(last_error());
    }
    let mut out = Vec::new();
    if out.try_reserve_exact(limit).is_err() {
        // SAFETY: our handle.
        unsafe { CloseHandle(h) };
        return Err(8);
    }
    out.resize(limit, 0);
    let mut got = 0u32;
    // SAFETY: our handle and buffer.
    let ok =
        unsafe { ReadFile(h, out.as_mut_ptr(), limit as u32, &mut got, core::ptr::null_mut()) };
    // SAFETY: our handle.
    unsafe { CloseHandle(h) };
    if ok == 0 {
        return Err(last_error());
    }
    out.truncate(got as usize);
    Ok(out)
}

/// Writes `bytes` to a file that must not exist yet.
fn write_new(path: &[u16], bytes: &[u8]) -> Result<(), u32> {
    let p = z(path);
    // SAFETY: a NUL-terminated path.
    let h = unsafe {
        CreateFileW(p.as_ptr(), GENERIC_WRITE, 0, core::ptr::null_mut(), CREATE_NEW, 0, 0)
    };
    if h == INVALID_HANDLE {
        return Err(last_error());
    }
    let mut written = 0u32;
    // SAFETY: our handle and buffer.
    let ok = unsafe { WriteFile(h, bytes.as_ptr(), bytes.len() as u32, &mut written, 0) };
    // SAFETY: our handle.
    unsafe { CloseHandle(h) };
    if ok == 0 || written as usize != bytes.len() {
        return Err(last_error());
    }
    Ok(())
}

/// The record of an item deleted from `origin`, `size` bytes, at `when`.
fn record(origin: &[u16], size: u64, when: u64) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&VERSION.to_le_bytes());
    out.extend_from_slice(&size.to_le_bytes());
    out.extend_from_slice(&when.to_le_bytes());
    out.extend_from_slice(&((origin.len() + 1) as u32).to_le_bytes());
    for &c in origin {
        out.extend_from_slice(&c.to_le_bytes());
    }
    out.extend_from_slice(&[0, 0]);
    out
}

/// The path a record names, and when the item was deleted.
fn read_record(bytes: &[u8]) -> Option<(Vec<u16>, u64)> {
    if bytes.len() < HEADER {
        return None;
    }
    let number = |at: usize| -> Option<u64> {
        Some(u64::from_le_bytes(bytes.get(at..at + 8)?.try_into().ok()?))
    };
    let version = number(0)?;
    if version != VERSION {
        unsupported(b"shell32.dll!recycle(record version)", version);
        return None;
    }
    let when = number(16)?;
    let units = u32::from_le_bytes(bytes.get(24..28)?.try_into().ok()?) as usize;
    let text = bytes.get(HEADER..HEADER + 2 * units)?;
    let mut path: Vec<u16> =
        text.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
    while path.last() == Some(&0) {
        path.pop();
    }
    Some((path, when))
}

/// Moves the item at `path` into the recycle store and writes its
/// record. The Win32 error on failure.
pub(crate) fn put_away(path: &[u16]) -> Result<(), u32> {
    let found = super::namespace::find_one(path)?;
    let Some(dir) = ensure_store(path) else { return Err(5) };
    let name = shellns::base_name(path);
    let extension = extension(name).to_vec();
    let mut when = 0u64;
    // SAFETY: our out pointer.
    unsafe { GetSystemTimeAsFileTime(&mut when) };
    // A tag no file of the store has yet (the time, then the next one).
    let mut seed = when;
    let (data, info) = loop {
        let (data, info) = store_names(&dir, &tag(seed), &extension);
        if attributes(&data) == INVALID_ATTRIBUTES && attributes(&info) == INVALID_ATTRIBUTES {
            break (data, info);
        }
        seed = seed.wrapping_add(1);
        if seed == when.wrapping_sub(1) {
            unsupported(b"shell32.dll!recycle(no free tag)", 0);
            return Err(80);
        }
    };
    let size = u64::from(found.size_low) | u64::from(found.size_high) << 32;
    write_new(&info, &record(path, size, when))?;
    let (from, to) = (z(path), z(&data));
    // SAFETY: NUL-terminated paths (no MOVEFILE_COPY_ALLOWED: the store
    // is on the item's own drive, so this is a rename).
    if unsafe { MoveFileExW(from.as_ptr(), to.as_ptr(), 0) } == 0 {
        let e = last_error();
        let p = z(&info);
        // SAFETY: the record we just wrote.
        unsafe { DeleteFileW(p.as_ptr()) };
        unsupported(b"shell32.dll!recycle(move)", u64::from(e));
        return Err(e);
    }
    Ok(())
}

/// Everything the store holds, on every drive, as items of the Recycle
/// Bin folder.
pub(crate) fn items(drives: &[u8]) -> Vec<Item> {
    let sid = user_sid();
    let mut out = Vec::new();
    for &letter in drives {
        let dir = store_dir(letter, &sid);
        if dir.is_empty() {
            break;
        }
        let mut pattern = dir.clone();
        pattern.push(u16::from(b'\\'));
        pattern.extend(w(RECYCLE_INFO));
        pattern.push(u16::from(b'*'));
        for name in super::namespace::names_matching(&pattern) {
            let mut info = dir.clone();
            info.push(u16::from(b'\\'));
            info.extend_from_slice(&name);
            // The item's own file is the same name with $R for $I.
            let mut data = dir.clone();
            data.push(u16::from(b'\\'));
            data.extend(w(RECYCLE_DATA));
            data.extend_from_slice(&name[RECYCLE_INFO.len().min(name.len())..]);
            let Ok(bytes) = read_file(&info, 4096) else {
                unsupported(b"shell32.dll!recycle(record)", 0);
                continue;
            };
            let Some((origin, _when)) = read_record(&bytes) else { continue };
            let found = match super::namespace::find_one(&data) {
                Ok(found) => found,
                Err(ERROR_FILE_NOT_FOUND) => {
                    // A record whose item is gone: Windows does not list
                    // it either.
                    continue;
                }
                Err(e) => {
                    unsupported(b"shell32.dll!recycle(item)", u64::from(e));
                    continue;
                }
            };
            out.push(Item::Recycled { attributes: found.attributes, store: data, origin });
        }
    }
    out
}
