//! GetProcAddress, the one way a program reaches an export no import
//! table of its names: by name and by ordinal, found and not, with the
//! answers real Windows gives (measured on the pinned build; the same
//! program is run there by `user/windows/run-all.ps1`).
//!
//! The lookups and their answers:
//! - a name that is exported gives its address and leaves the thread's
//!   last error exactly as it was -- a successful lookup sets no error,
//!   so a program that reads GetLastError afterwards sees its own;
//! - the low word of the argument, with the high bits zero, is an
//!   ordinal, not a pointer: testdll's #1 and #3 are `gala_add` and
//!   `gala_get_value` and give the same addresses as those names;
//! - a name that is not exported is NULL with ERROR_PROC_NOT_FOUND
//!   (127), and so is the empty name and a name whose case is wrong:
//!   the lookup is case-sensitive, because an export table's names are;
//! - an ordinal with no export -- testdll's #2, whose export address
//!   table slot is 0, and #65535, past the table -- is NULL with
//!   ERROR_INVALID_ORDINAL (182), a different error from a missing
//!   name, so a program can tell which of the two it asked;
//! - ordinal 0, which a null name pointer is, is NULL with
//!   ERROR_INVALID_PARAMETER (87): no export table numbers from 0, and
//!   Windows refuses it rather than looking. (Limit: for a module with
//!   no export directory at all Windows answers ERROR_INVALID_ORDINAL
//!   there instead -- measured on an executable -- which gala does not
//!   tell apart. A program asks this of a DLL, which has a directory.)
//! - a handle the loader does not know is NULL with
//!   ERROR_MOD_NOT_FOUND (126) whatever the name is, decided before the
//!   name is looked at: a bad handle and a bad name are told apart;
//! - a null module handle is the executable, which exports nothing
//!   here, so a name is ERROR_PROC_NOT_FOUND;
//! - there is no GetProcAddressW and no GetProcAddressA: the argument is
//!   ANSI and nothing else, which kernel32's own export table says --
//!   `GetProcAddress` is there and neither of the other two is.
//!
//! The observability half: on gala every one of those lookups leaves a
//! row in the missing-features ledger, `<module>!<name>(looked up by
//! <caller>)` with `: not found` and the status as the detail when
//! nothing was handed back, so that a run lists a program's dynamic
//! imports the way its import table lists the static ones
//! (`tools/lookup_survey.py`, which the `getprocaddress_test` scenario's
//! expectations spell out row by row). The caller's module is what
//! groups them by program, so the test asks for one export through
//! testgpa.dll (`gala_lookup`), whose row must name testgpa.dll and not
//! this program. Two rows the loader leaves beside them are checked by
//! the scenario too: the `missing export` and `stub refused` gaps, which
//! say what work a lookup that found nothing asks for.
//!
//! testdll.dll's `gala_no_body` is the one lookup whose answer differs:
//! its body is in a `.gstub` section, which gala's loader refuses like an
//! absent export so that a program probing for an optional function takes
//! its fallback, while on Windows the section is an ordinary one and the
//! address is real. Both answers are checked, each where it holds.
//!
//! Prints `getprocaddress_test: ok` or exits with the number of the
//! failing check.

#![no_std]
#![no_main]

use core::ffi::c_void;

use ntrt::*;

type Handle = *mut c_void;

const ERROR_INVALID_PARAMETER: u32 = 87;
const ERROR_MOD_NOT_FOUND: u32 = 126;
const ERROR_PROC_NOT_FOUND: u32 = 127;
const ERROR_INVALID_ORDINAL: u32 = 182;
/// An error of this program's own, to leave in the thread's last-error
/// slot before a lookup that must succeed: a successful GetProcAddress
/// leaves it there.
const OURS: u32 = 0x1234;
/// A handle no module is loaded at. Nothing is read through it: the
/// loader's own list is what says there is no module there, which is why
/// an address that is in no mapping is safe to ask about.
const UNKNOWN_MODULE: usize = 0xdead_beef;

#[link(name = "kernel32", kind = "raw-dylib")]
unsafe extern "system" {
    fn LoadLibraryW(name: *const u16) -> Handle;
    fn GetModuleHandleW(name: *const u16) -> Handle;
    fn GetProcAddress(module: Handle, name: *const u8) -> *mut c_void;
    fn GetLastError() -> u32;
    fn SetLastError(error: u32);
}

// testgpa.dll makes a GetProcAddress call of its own, so that one row
// of the run names a caller that is not this program.
#[link(name = "testgpa", kind = "raw-dylib")]
unsafe extern "system" {
    fn gala_lookup(module: Handle, name: *const u8) -> *mut c_void;
    static GALA_LOOKUPS: u64;
}

struct Checks(u32);

impl Checks {
    #[track_caller]
    fn eq(&mut self, got: u64, want: u64) -> Result<(), u32> {
        self.ok(got == want, got)
    }

    #[track_caller]
    fn ok(&mut self, cond: bool, got: u64) -> Result<(), u32> {
        self.0 += 1;
        if cond {
            return Ok(());
        }
        print("getprocaddress_test: check ");
        write_file(stdout(), &hex32(self.0));
        print(" got ");
        write_file(stdout(), &hex32(got as u32));
        check_line(core::panic::Location::caller().line());
        print("\r\n");
        Err(self.0)
    }
}

/// A lookup by name, with the last error it left.
fn by_name(module: Handle, name: &[u8]) -> (usize, u32) {
    // SAFETY: `name` is one of this program's NUL-terminated literals.
    unsafe {
        SetLastError(OURS);
        let found = GetProcAddress(module, name.as_ptr()) as usize;
        (found, GetLastError())
    }
}

/// A lookup by ordinal (the low word of the argument, the high bits
/// zero), with the last error it left.
fn by_ordinal(module: Handle, ordinal: usize) -> (usize, u32) {
    // SAFETY: an ordinal below 0x10000 is not read as a pointer.
    unsafe {
        SetLastError(OURS);
        let found = GetProcAddress(module, ordinal as *const u8) as usize;
        (found, GetLastError())
    }
}

fn run() -> Result<(), u32> {
    let mut c = Checks(0);
    let path = utf16(b"testdll.dll");
    // SAFETY: a NUL-terminated UTF-16 name next to the executable.
    let dll = unsafe { LoadLibraryW(path.as_ptr()) };
    c.ok(!dll.is_null(), 0)?;

    // By name: the address, and the last error left as it was.
    let (add, error) = by_name(dll, b"gala_add\0");
    c.ok(add != 0, 0)?;
    c.eq(u64::from(error), u64::from(OURS))?;
    let (value, error) = by_name(dll, b"gala_get_value\0");
    c.ok(value != 0, 0)?;
    c.eq(u64::from(error), u64::from(OURS))?;

    // By ordinal: testdll numbers gala_add #1 and gala_get_value #3.
    let (ordinal_add, error) = by_ordinal(dll, 1);
    c.eq(ordinal_add as u64, add as u64)?;
    c.eq(u64::from(error), u64::from(OURS))?;
    let (ordinal_value, _) = by_ordinal(dll, 3);
    c.eq(ordinal_value as u64, value as u64)?;

    // A name that is not exported, the empty name, and a name whose case
    // is wrong: all ERROR_PROC_NOT_FOUND.
    for name in [&b"gala_absent_from_exe\0"[..], b"\0", b"GALA_ADD\0"] {
        let (found, error) = by_name(dll, name);
        c.eq(found as u64, 0)?;
        c.eq(u64::from(error), u64::from(ERROR_PROC_NOT_FOUND))?;
    }

    // An ordinal with no export: testdll's #2 (its export address table
    // slot is 0) and #65535, past the table. A different error from a
    // missing name.
    for ordinal in [2, 0xffff] {
        let (found, error) = by_ordinal(dll, ordinal);
        c.eq(found as u64, 0)?;
        c.eq(u64::from(error), u64::from(ERROR_INVALID_ORDINAL))?;
    }

    // Ordinal 0, and the null name pointer that is the same argument.
    let (found, error) = by_ordinal(dll, 0);
    c.eq(found as u64, 0)?;
    c.eq(u64::from(error), u64::from(ERROR_INVALID_PARAMETER))?;
    // SAFETY: a null name is ordinal 0, which GetProcAddress refuses.
    let (found, error) = unsafe {
        SetLastError(OURS);
        let found = GetProcAddress(dll, core::ptr::null()) as usize;
        (found, GetLastError())
    };
    c.eq(found as u64, 0)?;
    c.eq(u64::from(error), u64::from(ERROR_INVALID_PARAMETER))?;

    // A handle no module was loaded at: ERROR_MOD_NOT_FOUND, whatever
    // the name, and before the name is looked at (a name that is
    // exported somewhere gives the same answer as one that is nowhere).
    for name in [&b"gala_add\0"[..], b"gala_absent_from_exe\0"] {
        let (found, error) = by_name(UNKNOWN_MODULE as Handle, name);
        c.eq(found as u64, 0)?;
        c.eq(u64::from(error), u64::from(ERROR_MOD_NOT_FOUND))?;
    }

    // A null module handle is the executable, which exports nothing.
    let (found, error) = by_name(core::ptr::null_mut(), b"gala_add\0");
    c.eq(found as u64, 0)?;
    c.eq(u64::from(error), u64::from(ERROR_PROC_NOT_FOUND))?;

    // There is no GetProcAddressW and no GetProcAddressA: kernel32's own
    // export table is what says the argument is ANSI and nothing else.
    let k32 = utf16(b"kernel32.dll");
    // SAFETY: a NUL-terminated UTF-16 name; kernel32 is loaded.
    let kernel32 = unsafe { GetModuleHandleW(k32.as_ptr()) };
    c.ok(!kernel32.is_null(), 0)?;
    let (itself, _) = by_name(kernel32, b"GetProcAddress\0");
    c.ok(itself != 0, 0)?;
    for name in [&b"GetProcAddressW\0"[..], b"GetProcAddressA\0"] {
        let (found, error) = by_name(kernel32, name);
        c.eq(found as u64, 0)?;
        c.eq(u64::from(error), u64::from(ERROR_PROC_NOT_FOUND))?;
    }

    // Through another module: the same answers, from a caller whose own
    // module is testgpa.dll. What that buys is in the ledger rows, which
    // the scenario reads; here it is only that the call is a call.
    // SAFETY: testgpa's export, with this program's own literals.
    let through = unsafe { gala_lookup(dll, c"gala_get_value".as_ptr().cast()) } as usize;
    c.eq(through as u64, value as u64)?;
    // SAFETY: testgpa's counter, written only by the call above.
    c.eq(unsafe { core::ptr::read_volatile(&raw const GALA_LOOKUPS) }, 1)?;
    // SAFETY: as above, with a name testdll does not export.
    let through = unsafe {
        SetLastError(OURS);
        let found = gala_lookup(dll, c"gala_absent_from_dll".as_ptr().cast()) as usize;
        (found, GetLastError())
    };
    c.eq(through.0 as u64, 0)?;
    c.eq(u64::from(through.1), u64::from(ERROR_PROC_NOT_FOUND))?;
    // SAFETY: as above.
    c.eq(unsafe { core::ptr::read_volatile(&raw const GALA_LOOKUPS) }, 2)?;

    // An export whose body is a `.gstub` stub. gala's loader refuses it
    // like an absent one, so that a program probing for an optional
    // function takes its fallback and the ledger can say the body is
    // what is missing and not the export; on Windows the section is an
    // ordinary one and the address is real.
    let (stub, error) = by_name(dll, b"gala_no_body\0");
    if on_gala() {
        c.eq(stub as u64, 0)?;
        c.eq(u64::from(error), u64::from(ERROR_PROC_NOT_FOUND))?;
    } else {
        c.ok(stub != 0, 0)?;
    }
    Ok(())
}

/// A NUL-terminated UTF-16 copy of an ASCII name.
fn utf16(name: &[u8]) -> [u16; 32] {
    let mut out = [0u16; 32];
    for (slot, &b) in out.iter_mut().zip(name) {
        *slot = u16::from(b);
    }
    out
}

fn main() -> u32 {
    match run() {
        Ok(()) => {
            print("getprocaddress_test: ok\r\n");
            0
        }
        Err(id) => id,
    }
}

entry!(main);

/// ` (line L)`: the source line of the failing check, from
/// `#[track_caller]` on Checks' methods (so a report names the line
/// without anyone counting checks).
fn check_line(line: u32) {
    let mut b = *b" (line 0000000000)";
    let mut digits = [0u8; 10];
    let (mut n, mut len) = (line, 0);
    loop {
        digits[len] = b'0' + (n % 10) as u8;
        len += 1;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    for i in 0..len {
        b[7 + i] = digits[len - 1 - i];
    }
    b[7 + len] = b')';
    print(core::str::from_utf8(&b[..8 + len]).unwrap_or(""));
}
