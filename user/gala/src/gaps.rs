//! `gala gaps` (ROADMAP GR step 3, the local half): the gap reports this
//! machine has kept, one of them in full, and the removal of one.
//!
//! A report is written by the kernel when a program hits a gap or does
//! not end well, into `C:\gala\reports\<id>.json`, already redacted
//! (ARCHITECTURE "Gap reports"). This command reads those files and
//! nothing else -- in particular **it sends nothing anywhere**: there is
//! no network path here, not behind a flag, because sending a report
//! needs the machine owner's consent and a design of its own (GR steps
//! 2-4). The listing says so, so that nobody has to read this comment
//! to find out.
//!
//! `show <id>` renders the report; `show <id> --json` writes the file
//! through unchanged, which is what a sender would one day post, so the
//! two can be compared by eye.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::ffi::c_void;

use crate::{Args, EXIT_FAILED, EXIT_NOT_FOUND, EXIT_USAGE, Line, fail, out, write_to};

type Bool = i32;
type Handle = *mut c_void;

#[link(name = "kernel32", kind = "raw-dylib")]
unsafe extern "system" {
    fn CreateFileW(
        name: *const u16,
        access: u32,
        share: u32,
        sa: *mut c_void,
        disposition: u32,
        flags: u32,
        template: Handle,
    ) -> Handle;
    fn ReadFile(h: Handle, buf: *mut u8, len: u32, read: *mut u32, ov: *mut c_void) -> Bool;
    fn GetFileSizeEx(h: Handle, size: *mut i64) -> Bool;
    fn CloseHandle(h: Handle) -> Bool;
    fn DeleteFileW(name: *const u16) -> Bool;
    fn FindFirstFileW(name: *const u16, data: *mut u32) -> Handle;
    fn FindNextFileW(h: Handle, data: *mut u32) -> Bool;
    fn FindClose(h: Handle) -> Bool;
}

const INVALID_HANDLE: Handle = -1isize as Handle;
const GENERIC_READ: u32 = 0x8000_0000;
const FILE_SHARE_ALL: u32 = 7;
const OPEN_EXISTING: u32 = 3;
/// `cFileName` in WIN32_FIND_DATAW, in u32s from its start.
const FIND_NAME_AT: usize = 44 / 4;
/// The characters of that name (MAX_PATH).
const FIND_NAME_LEN: usize = 260;

/// Where the reports are, as a program sees it.
pub const DIRECTORY: &str = "C:\\gala\\reports";

/// The sentence that keeps `gala gaps` honest: a reader must not have to
/// guess whether listing a report also sent it.
const NOT_SENT: &str = "Nothing has been sent anywhere: sending a report needs your consent and is not built yet (ROADMAP GR).\r\n";

const USAGE: &str = "usage: gala gaps [show <id> [--json] | rm <id>|--all]";

/// A NUL-terminated UTF-16 copy of `text`.
fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(core::iter::once(0)).collect()
}

/// The whole of a file, or None if it cannot be read.
fn read_file(path: &str) -> Option<Vec<u8>> {
    let name = wide(path);
    // SAFETY: a NUL-terminated name and our own buffers; the handle is
    // closed on every path out.
    unsafe {
        let h = CreateFileW(
            name.as_ptr(),
            GENERIC_READ,
            FILE_SHARE_ALL,
            core::ptr::null_mut(),
            OPEN_EXISTING,
            0,
            core::ptr::null_mut(),
        );
        if h == INVALID_HANDLE {
            return None;
        }
        let mut size = 0i64;
        let sized = GetFileSizeEx(h, &mut size) != 0 && (0..=16 << 20).contains(&size);
        let mut data = Vec::new();
        if sized && data.try_reserve(size as usize).is_ok() {
            data.resize(size as usize, 0);
            let mut read = 0u32;
            let ok =
                ReadFile(h, data.as_mut_ptr(), size as u32, &mut read, core::ptr::null_mut()) != 0;
            data.truncate(read as usize);
            CloseHandle(h);
            return ok.then_some(data);
        }
        CloseHandle(h);
        None
    }
}

/// The ids of the reports the machine has, in order.
fn ids() -> Vec<u32> {
    let pattern = wide(&format!("{DIRECTORY}\\*.json"));
    let mut data = [0u32; 148]; // WIN32_FIND_DATAW
    let mut found: Vec<u32> = Vec::new();
    // SAFETY: our own pattern and buffer; the search handle is closed.
    unsafe {
        let h = FindFirstFileW(pattern.as_ptr(), data.as_mut_ptr());
        if h == INVALID_HANDLE {
            return found;
        }
        loop {
            let name = core::slice::from_raw_parts(
                data.as_ptr().add(FIND_NAME_AT) as *const u16,
                FIND_NAME_LEN,
            );
            let end = name.iter().position(|&c| c == 0).unwrap_or(0);
            if let Some(id) = report_id(&name[..end]) {
                found.push(id);
            }
            if FindNextFileW(h, data.as_mut_ptr()) == 0 {
                break;
            }
        }
        FindClose(h);
    }
    found.sort_unstable();
    found
}

/// The id in the file name `<id>.json`.
fn report_id(name: &[u16]) -> Option<u32> {
    let suffix: Vec<u16> = ".json".encode_utf16().collect();
    if name.len() <= suffix.len() || !name.ends_with(&suffix) {
        return None;
    }
    let digits = &name[..name.len() - suffix.len()];
    let mut id: u32 = 0;
    for &c in digits {
        let digit = u32::from(c).checked_sub(u32::from(b'0')).filter(|d| *d < 10)?;
        id = id.checked_mul(10)?.checked_add(digit)?;
    }
    Some(id)
}

/// The text of the JSON string that follows `key`, which the kernel
/// writes without escapes (every value is plain ASCII with no quote or
/// backslash in it: `gapreport::string`), so the value ends at the next
/// quote.
fn text_field<'a>(json: &'a str, key: &str) -> Option<&'a str> {
    let at = json.find(key)? + key.len();
    let rest = json.get(at..)?.strip_prefix('"')?;
    rest.split('"').next()
}

/// The number that follows `key`.
fn number_field(json: &str, key: &str) -> Option<u64> {
    let at = json.find(key)? + key.len();
    let rest = json.get(at..)?;
    let digits: &str = rest.split(|c: char| !c.is_ascii_digit()).next()?;
    digits.parse().ok()
}

/// One report's head, as the listing and `show` read it.
struct Head {
    id: u32,
    program: String,
    how: String,
    status: String,
    gaps: u64,
    bytes: usize,
}

fn head(id: u32, json: &str, bytes: usize) -> Head {
    Head {
        id,
        program: String::from(text_field(json, "\"program\":").unwrap_or("?")),
        how: String::from(text_field(json, "\"how\":").unwrap_or("?")),
        status: String::from(text_field(json, "\"status\":").unwrap_or("")),
        gaps: number_field(json, "\"gaps\":").unwrap_or(0),
        bytes,
    }
}

/// `gala gaps`: what this machine has kept.
fn list() -> u32 {
    let ids = ids();
    if ids.is_empty() {
        out("no gap reports on this machine\r\n");
        out(
            "A report is kept when a program hits a gap gala has not filled, or does not end well.\r\n",
        );
        out(NOT_SENT);
        return 0;
    }
    let mut shown = 0;
    for id in &ids {
        let Some(bytes) = read_file(&report_path(*id)) else { continue };
        let json = String::from_utf8_lossy(&bytes);
        let h = head(*id, &json, bytes.len());
        let mut l = Line::new();
        l.dec(i64::from(h.id)).s("  ").s(&h.program).s("  ").s(&h.how);
        if !h.status.is_empty() {
            l.s(" ").s(&h.status);
        }
        l.s("  ").dec(h.gaps as i64).s(" gaps  ").dec(h.bytes as i64).s(" bytes\r\n");
        write_to(-11i32 as u32, &l.b[..l.n]);
        shown += 1;
    }
    let mut l = Line::new();
    l.dec(shown).s(" report(s) in ").s(DIRECTORY);
    l.s("; `gala gaps show <id>` shows one, `gala gaps rm <id>` removes it.\r\n");
    write_to(-11i32 as u32, &l.b[..l.n]);
    out(NOT_SENT);
    0
}

fn report_path(id: u32) -> String {
    format!("{DIRECTORY}\\{id}.json")
}

/// `gala gaps show <id>`: the report, rendered; `--json`, the file as it
/// is, which is what a sender would post.
fn show(id: u32, json_only: bool) -> u32 {
    let Some(bytes) = read_file(&report_path(id)) else {
        return fail(EXIT_NOT_FOUND, &["no such gap report (gala gaps lists them)"]);
    };
    if json_only {
        write_to(-11i32 as u32, &bytes);
        return 0;
    }
    let json = String::from_utf8_lossy(&bytes);
    let h = head(id, &json, bytes.len());
    let mut l = Line::new();
    l.s("report ").dec(i64::from(h.id));
    l.s(", gala ").s(text_field(&json, "\"gala\":").unwrap_or("?"));
    l.s(", ").dec(number_field(&json, "\"uptime_ms\":").unwrap_or(0) as i64);
    l.s(" ms into the boot\r\n");
    l.s("program   ").s(&h.program).s("\r\n");
    l.s("outcome   ").s(&h.how);
    if !h.status.is_empty() {
        l.s(" ").s(&h.status);
    }
    l.s("\r\n");
    write_to(-11i32 as u32, &l.b[..l.n]);
    let mut l = Line::new();
    l.s("machine   ").dec(number_field(&json, "\"cpus\":").unwrap_or(0) as i64).s(" cpus, ");
    l.dec(number_field(&json, "\"memory_mib\":").unwrap_or(0) as i64).s(" MiB, ");
    l.s(text_field(&json, "\"firmware\":").unwrap_or("?")).s("\r\n");
    l.s("gaps      ").dec(h.gaps as i64).s(" of the rows below; ");
    l.dec(number_field(&json, "\"rows_left_out\":").unwrap_or(0) as i64);
    l.s(" rows left out, ").dec(number_field(&json, "\"dropped\":").unwrap_or(0) as i64);
    l.s(" older reports dropped to make room\r\n");
    write_to(-11i32 as u32, &l.b[..l.n]);
    redacted(&json);
    out(NOT_SENT);
    out("\r\n  hits  first   last  kind                 gap\r\n");
    for line in json.lines().filter(|line| line.starts_with("{\"service\":")) {
        let mut l = Line::new();
        pad(&mut l, number_field(line, "\"hits\":").unwrap_or(0), 6);
        pad(&mut l, number_field(line, "\"first\":").unwrap_or(0), 7);
        pad(&mut l, number_field(line, "\"last\":").unwrap_or(0), 7);
        l.s("  ");
        let what = text_field(line, "\"what\":").unwrap_or("?");
        l.s(what);
        for _ in what.len()..21 {
            l.s(" ");
        }
        l.s(text_field(line, "\"service\":").unwrap_or("?"));
        l.s("  detail ").s(detail(line)).s("\r\n");
        write_to(-11i32 as u32, &l.b[..l.n]);
    }
    0
}

/// A row's detail, as the file writes it: a number, or a quoted
/// placeholder where the detail was an address.
fn detail(line: &str) -> &str {
    const KEY: &str = "\"detail\":";
    let Some(at) = line.find(KEY) else { return "?" };
    let rest = &line[at + KEY.len()..];
    match rest.strip_prefix('"') {
        Some(quoted) => quoted.split('"').next().unwrap_or("?"),
        None => rest.split(',').next().unwrap_or("?"),
    }
}

/// What redaction took out of the report, which is why a row may read
/// thinner than the call that made it.
fn redacted(json: &str) {
    let mut l = Line::new();
    l.s("redacted  ");
    let list = json.split("\"redacted\":[").nth(1).and_then(|rest| rest.split(']').next());
    let mut any = false;
    for item in list.unwrap_or("").split('{').skip(1) {
        if any {
            l.s(", ");
        }
        any = true;
        l.dec(number_field(item, "\"count\":").unwrap_or(0) as i64);
        l.s(" ").s(text_field(item, "\"kind\":").unwrap_or("?"));
    }
    if !any {
        l.s("nothing: no row of this report named the machine or its owner");
    }
    l.s("\r\n");
    write_to(-11i32 as u32, &l.b[..l.n]);
}

/// `value` right-aligned in `width` columns.
fn pad(l: &mut Line, value: u64, width: usize) {
    let mut digits = Line::new();
    digits.dec(value as i64);
    for _ in digits.n..width {
        l.s(" ");
    }
    l.bytes(&digits.b[..digits.n]);
}

/// `gala gaps rm <id>`, or `--all`.
fn remove(ids: &[u32]) -> u32 {
    let mut gone = 0;
    for id in ids {
        let name = wide(&report_path(*id));
        // SAFETY: a NUL-terminated name of our own.
        if unsafe { DeleteFileW(name.as_ptr()) } != 0 {
            gone += 1;
        } else {
            return fail(EXIT_FAILED, &["the report could not be removed"]);
        }
    }
    let mut l = Line::new();
    l.dec(gone).s(" gap report(s) removed\r\n");
    write_to(-11i32 as u32, &l.b[..l.n]);
    0
}

pub fn run(a: &Args) -> u32 {
    if a.count == 2 {
        return list();
    }
    let id = crate::number(a.get(3)).and_then(|n| u32::try_from(n).ok());
    if a.is(2, "show") {
        let json_only = a.is(4, "--json");
        if a.count < 4 || (a.count > 4 && !json_only) {
            return fail(EXIT_USAGE, &["gala gaps show <id> [--json]"]);
        }
        let Some(id) = id else {
            return fail(EXIT_USAGE, &["which report? (a number, as `gala gaps` prints it)"]);
        };
        return show(id, json_only);
    }
    if a.is(2, "rm") {
        if a.is(3, "--all") {
            let held = ids();
            if held.is_empty() {
                out("no gap reports on this machine\r\n");
                return 0;
            }
            return remove(&held);
        }
        let Some(id) = id else {
            return fail(EXIT_USAGE, &["which report? (gala gaps rm <id>, or --all)"]);
        };
        if read_file(&report_path(id)).is_none() {
            return fail(EXIT_NOT_FOUND, &["no such gap report (gala gaps lists them)"]);
        }
        return remove(&[id]);
    }
    fail(EXIT_USAGE, &[USAGE])
}
