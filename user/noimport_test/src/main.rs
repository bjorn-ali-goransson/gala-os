//! A program whose import table is empty still gets kernel32.dll and
//! kernelbase.dll: on Windows the process's startup loads kernel32 into
//! every process but a native one (subsystem NATIVE), whatever its
//! executable imports, and kernel32 brings kernelbase, which it imports.
//! Like every ntrt program this one imports nothing (checked first: its
//! import directory is empty) and makes its system calls itself, so what
//! it finds is what the startup gave it:
//!
//! - PEB.Ldr's load order begins with the program, ntdll, kernel32 and
//!   kernelbase, in that order (the layouts winternl.h documents);
//! - its initialization order begins with ntdll, has kernelbase before
//!   kernel32, and never the program;
//! - kernel32's DllMain ran: it gives ntdll its UnhandledExceptionFilter
//!   for unhandled exceptions, which calls the filter
//!   SetUnhandledExceptionFilter set. The program sets one through
//!   kernel32's export (found by walking kernel32's export directory,
//!   following a forwarder to another loaded module or to an API set's
//!   host among them), raises an exception
//!   nothing handles with ntdll's RtlRaiseException, and its filter,
//!   which only a kernel32 that initialized can reach, continues
//!   execution (EXCEPTION_CONTINUE_EXECUTION).
//!
//! Expected results are those of real Windows 11 (build 26100). Prints
//! `noimport_test: ok` or exits with the number of the failing check.

#![no_std]
#![no_main]

use core::sync::atomic::{AtomicU32, Ordering};
use ntrt::*;

unsafe extern "C" {
    /// The linker-defined start of this image.
    static __ImageBase: u8;
}

// PEB (64-bit).
const PEB_LDR: usize = 0x18;
const PEB_IMAGE_SUBSYSTEM: usize = 0x128;
// PEB_LDR_DATA: the list heads.
const LDR_LOAD_ORDER: usize = 0x10;
const LDR_INIT_ORDER: usize = 0x30;
// LDR_DATA_TABLE_ENTRY: where each list's links sit, DllBase, BaseDllName.
const ENTRY_LOAD_LINKS: usize = 0x00;
const ENTRY_INIT_LINKS: usize = 0x20;
const ENTRY_DLL_BASE: usize = 0x30;
const ENTRY_BASE_NAME: usize = 0x58;
const IMAGE_SUBSYSTEM_WINDOWS_CUI: u32 = 3;
/// The exception the program raises and its filter continues past (an
/// application's code: bit 29 set).
const TEST_CODE: u32 = 0xe04e_4931;
const EXCEPTION_CONTINUE_EXECUTION: i32 = -1;
const EXCEPTION_CONTINUE_SEARCH: i32 = 0;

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
        print("noimport_test: check ");
        write_file(stdout(), &hex32(self.0));
        print(" got ");
        write_file(stdout(), &hex32(got as u32));
        check_line(core::panic::Location::caller().line());
        print("\r\n");
        Err(self.0)
    }
}

fn rd<T: Copy>(addr: usize) -> T {
    // SAFETY: callers pass addresses inside the PEB, the loader's data or
    // a mapped image's headers and export directory.
    unsafe { (addr as *const T).read_unaligned() }
}

/// One module of a PEB.Ldr list: its DllBase and its BaseDllName.
#[derive(Clone, Copy)]
struct Module {
    base: usize,
    name: &'static [u16],
}

const NONE: Module = Module { base: 0, name: &[] };

/// The modules of the PEB.Ldr list whose head is `head` bytes into
/// PEB_LDR_DATA and whose links are `links` bytes into an entry, in
/// order; how many there are (at most 32 are kept).
fn ldr_list(head: usize, links: usize, out: &mut [Module; 32]) -> usize {
    let head = rd::<usize>(peb() as usize + PEB_LDR) + head;
    let (mut n, mut cur) = (0, rd::<usize>(head));
    while cur != head && cur != 0 && n < out.len() {
        let entry = cur - links;
        let len = usize::from(rd::<u16>(entry + ENTRY_BASE_NAME)) / 2;
        let buffer = rd::<usize>(entry + ENTRY_BASE_NAME + 8);
        let name = if buffer == 0 {
            &[][..]
        } else {
            // SAFETY: the entry's BaseDllName, `len` units at its buffer.
            unsafe { core::slice::from_raw_parts(buffer as *const u16, len) }
        };
        out[n] = Module { base: rd(entry + ENTRY_DLL_BASE), name };
        n += 1;
        cur = rd(cur);
    }
    n
}

/// Whether UTF-16 `name` is ASCII `want`, case ignored (Windows lists
/// `KERNEL32.DLL` and `KERNELBASE.dll`).
fn is(name: &[u16], want: &str) -> bool {
    name.len() == want.len()
        && name.iter().zip(want.bytes()).all(|(&a, b)| {
            let lower = |c: u16| if (65..=90).contains(&c) { c + 32 } else { c };
            lower(a) == lower(u16::from(b))
        })
}

/// The export `name` of the image at `base`, a forwarder (`DLL.Name`,
/// an address inside the export directory) followed to the module of
/// that name in `modules`, up to four times.
fn export(modules: &[Module], base: usize, name: &[u8], depth: u32) -> Option<usize> {
    let pe = base + rd::<u32>(base + 0x3c) as usize;
    let (rva, size) = (rd::<u32>(pe + 24 + 112) as usize, rd::<u32>(pe + 24 + 116) as usize);
    if rva == 0 || depth > 4 {
        return None;
    }
    let dir = base + rva;
    let count = rd::<u32>(dir + 24) as usize;
    let functions = base + rd::<u32>(dir + 28) as usize;
    let names = base + rd::<u32>(dir + 32) as usize;
    let ordinals = base + rd::<u32>(dir + 36) as usize;
    let c_str = |addr: usize| {
        let mut n = 0;
        while rd::<u8>(addr + n) != 0 {
            n += 1;
        }
        // SAFETY: a NUL-terminated string of `n` bytes in the image.
        unsafe { core::slice::from_raw_parts(addr as *const u8, n) }
    };
    let i = (0..count).find(|&i| c_str(base + rd::<u32>(names + 4 * i) as usize) == name)?;
    let ordinal = usize::from(rd::<u16>(ordinals + 2 * i));
    let target = rd::<u32>(functions + 4 * ordinal) as usize;
    if !(rva..rva + size).contains(&target) {
        return Some(base + target);
    }
    // A forwarder: "DLL.Name", the DLL a loaded module's name without
    // its extension, or an API set (`api-ms-win-core-...`), which names
    // a contract rather than a file: its host is one of the modules the
    // startup loaded, so each is asked in turn, kernelbase first.
    let forward = c_str(base + target);
    let dot = forward.iter().rposition(|&b| b == b'.')?;
    let (dll, function) = (&forward[..dot], &forward[dot + 1..]);
    let named = |m: &&Module| {
        let stem = m.name.len().checked_sub(4).map_or(m.name, |n| &m.name[..n]);
        stem.len() == dll.len()
            && stem.iter().zip(dll).all(|(&a, &b)| {
                let lower = |c: u16| if (65..=90).contains(&c) { c + 32 } else { c };
                lower(a) == lower(u16::from(b))
            })
    };
    if let Some(module) = modules.iter().find(named) {
        return export(modules, module.base, function, depth + 1);
    }
    if !(dll.starts_with(b"api-") || dll.starts_with(b"ext-")) {
        return None;
    }
    ["kernelbase.dll", "kernel32.dll", "ntdll.dll"]
        .iter()
        .filter_map(|host| modules.iter().find(|m| is(m.name, host)))
        .find_map(|m| export(modules, m.base, function, depth + 1))
}

/// What the program's top-level filter saw: the code of each exception
/// it was given (the last one), and how many.
static FILTER_CODE: AtomicU32 = AtomicU32::new(0);
static FILTER_CALLS: AtomicU32 = AtomicU32::new(0);

/// The LPTOP_LEVEL_EXCEPTION_FILTER this program sets: the exception it
/// raises is continued past, any other left to the system.
extern "system" fn filter(pointers: *const [usize; 2]) -> i32 {
    // SAFETY: EXCEPTION_POINTERS, whose ExceptionRecord starts with the
    // code.
    let code = unsafe { ((*pointers)[0] as *const u32).read_unaligned() };
    FILTER_CODE.store(code, Ordering::SeqCst);
    FILTER_CALLS.fetch_add(1, Ordering::SeqCst);
    if code == TEST_CODE { EXCEPTION_CONTINUE_EXECUTION } else { EXCEPTION_CONTINUE_SEARCH }
}

fn run() -> Result<(), u32> {
    let mut c = Checks(0);
    let image = &raw const __ImageBase as usize;

    // The premise: no import directory, and a console (Win32) program.
    let pe = image + rd::<u32>(image + 0x3c) as usize;
    c.eq(rd::<u32>(pe + 24 + 112 + 8).into(), 0)?; // DataDirectory[1].VirtualAddress
    c.eq(rd::<u32>(pe + 24 + 112 + 12).into(), 0)?; // and its Size
    c.eq(
        rd::<u32>(peb() as usize + PEB_IMAGE_SUBSYSTEM).into(),
        IMAGE_SUBSYSTEM_WINDOWS_CUI.into(),
    )?;

    // Load order: the program, ntdll, kernel32, kernelbase. Read in one
    // go, before anything else could load a DLL (nothing does: no thread
    // but this one runs code of the program's).
    let mut load = [NONE; 32];
    let loads = ldr_list(LDR_LOAD_ORDER, ENTRY_LOAD_LINKS, &mut load);
    c.ok(loads >= 4, loads as u64)?;
    c.eq(load[0].base as u64, image as u64)?;
    c.ok(is(load[1].name, "ntdll.dll"), load[1].name.len() as u64)?;
    c.ok(is(load[2].name, "kernel32.dll"), load[2].name.len() as u64)?;
    c.ok(is(load[3].name, "kernelbase.dll"), load[3].name.len() as u64)?;
    let (ntdll, k32, kb) = (load[1].base, load[2].base, load[3].base);
    c.ok(ntdll != 0 && k32 != 0 && kb != 0, 0)?;

    // Initialization order: ntdll first, kernelbase before kernel32, the
    // program never.
    let mut init = [NONE; 32];
    let inits = ldr_list(LDR_INIT_ORDER, ENTRY_INIT_LINKS, &mut init);
    let at = |base: usize| init[..inits].iter().position(|m| m.base == base);
    c.ok(inits >= 3, inits as u64)?;
    c.eq(init[0].base as u64, ntdll as u64)?;
    c.ok(matches!((at(kb), at(k32)), (Some(b), Some(k)) if b < k), inits as u64)?;
    c.ok(at(image).is_none(), 0)?;

    // kernel32's DllMain ran: an exception nothing handles reaches the
    // filter set through kernel32's SetUnhandledExceptionFilter, which
    // goes there only through the UnhandledExceptionFilter kernel32 gave
    // ntdll as it initialized.
    let set = export(&load[..loads], k32, b"SetUnhandledExceptionFilter", 0);
    c.ok(set.is_some(), 0)?;
    let raise = export(&load[..loads], ntdll, b"RtlRaiseException", 0);
    c.ok(raise.is_some(), 0)?;
    // SAFETY: SetUnhandledExceptionFilter's and RtlRaiseException's
    // documented signatures; the record is a 64-bit EXCEPTION_RECORD
    // (152 bytes), zeroed but for its code.
    unsafe {
        let set: extern "system" fn(usize) -> usize = core::mem::transmute(set.unwrap_or(0));
        let raise: extern "system" fn(*mut u8) = core::mem::transmute(raise.unwrap_or(0));
        set(filter as *const () as usize);
        let mut record = [0u8; 152];
        record[..4].copy_from_slice(&TEST_CODE.to_le_bytes());
        raise(record.as_mut_ptr());
    }
    c.eq(FILTER_CALLS.load(Ordering::SeqCst).into(), 1)?;
    c.eq(FILTER_CODE.load(Ordering::SeqCst).into(), TEST_CODE.into())?;
    Ok(())
}

fn main() -> u32 {
    match run() {
        Ok(()) => {
            print("noimport_test: ok\r\n");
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
