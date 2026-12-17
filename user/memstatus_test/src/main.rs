//! How much of the machine's memory the system has for programs (ROADMAP
//! MEM; ARCHITECTURE "The bootloader's memory"), with the results real
//! Windows gives:
//!
//! - GlobalMemoryStatusEx succeeds, its ullAvailPhys no more than its
//!   ullTotalPhys;
//! - GetPhysicallyInstalledSystemMemory is the memory the firmware's
//!   SMBIOS memory devices (type 17) add up to, which the test reads
//!   itself through GetSystemFirmwareTable('RSMB'): Microsoft's
//!   documentation says the function reads that table;
//! - the installed memory is at least ullTotalPhys (Task Manager's
//!   "Hardware reserved" is the difference);
//! - ullTotalPhys is at least 90% of the installed memory: Windows takes
//!   every page the firmware leaves it, its boot loader's included, and
//!   only the firmware's own reservations are missing (a few percent; the
//!   framebuffer and firmware areas of a virtual machine with 192 MiB come
//!   to about 6%).
//!
//! Prints `memstatus_test: ok` or exits with the number of the failing
//! check; an `info` line gives the figures in KiB.

#![no_std]
#![no_main]

use core::ffi::c_void;

type Bool = i32;
type Handle = *mut c_void;

const RSMB: u32 = u32::from_be_bytes(*b"RSMB");
const MEM_COMMIT_RESERVE: u32 = 0x3000;
const MEM_RELEASE: u32 = 0x8000;
const PAGE_READWRITE: u32 = 0x04;

#[repr(C)]
#[derive(Default)]
struct MemoryStatusEx {
    length: u32,
    load: u32,
    total_phys: u64,
    avail_phys: u64,
    total_page_file: u64,
    avail_page_file: u64,
    total_virtual: u64,
    avail_virtual: u64,
    avail_extended_virtual: u64,
}

#[link(name = "kernel32", kind = "raw-dylib")]
unsafe extern "system" {
    fn GlobalMemoryStatusEx(status: *mut MemoryStatusEx) -> Bool;
    fn GetPhysicallyInstalledSystemMemory(kilobytes: *mut u64) -> Bool;
    fn GetSystemFirmwareTable(provider: u32, id: u32, buffer: *mut u8, size: u32) -> u32;
    fn VirtualAlloc(at: *mut c_void, size: usize, kind: u32, protect: u32) -> *mut c_void;
    fn VirtualFree(at: *mut c_void, size: usize, kind: u32) -> Bool;
    fn GetLastError() -> u32;
    fn GetStdHandle(which: u32) -> Handle;
    fn WriteFile(h: Handle, buf: *const u8, len: u32, written: *mut u32, ov: *mut c_void) -> Bool;
    fn ExitProcess(code: u32) -> !;
}

// What the compiler's own code calls (no CRT here).
#[allow(dead_code)]
#[link(name = "ntdll", kind = "raw-dylib")]
unsafe extern "C" {
    fn memcpy(dst: *mut u8, src: *const u8, n: usize) -> *mut u8;
    fn memset(dst: *mut u8, value: i32, n: usize) -> *mut u8;
    fn memcmp(a: *const u8, b: *const u8, n: usize) -> i32;
}

fn out(s: &[u8]) {
    let mut written = 0;
    // SAFETY: writes `s` to the standard output.
    unsafe {
        WriteFile(
            GetStdHandle(-11i32 as u32),
            s.as_ptr(),
            s.len() as u32,
            &mut written,
            core::ptr::null_mut(),
        );
    }
}

fn hex(mut v: u64) {
    let mut buf = [0u8; 18];
    buf[0] = b'0';
    buf[1] = b'x';
    for i in (2..18).rev() {
        buf[i] = b"0123456789abcdef"[(v & 15) as usize];
        v >>= 4;
    }
    out(&buf);
}

fn dec(mut v: u64) {
    let mut buf = [0u8; 20];
    let mut i = buf.len();
    loop {
        i -= 1;
        buf[i] = b'0' + (v % 10) as u8;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    out(&buf[i..]);
}

struct Checks(u32);

impl Checks {
    #[track_caller]
    fn ok(&mut self, cond: bool, got: u64) -> Result<(), u32> {
        self.0 += 1;
        if cond {
            return Ok(());
        }
        out(b"memstatus_test: check ");
        hex(self.0.into());
        out(b" failed, got ");
        hex(got);
        out(b" (line ");
        dec(core::panic::Location::caller().line().into());
        out(b")\r\n");
        Err(self.0)
    }
}

/// The memory the SMBIOS memory devices (type 17) add up to, in KiB, from
/// a RawSMBIOSData (`GetSystemFirmwareTable('RSMB')`); None if the table
/// does not read as structures. Per DMTF DSP0134: Size (offset 0x0c) is
/// in MiB, or KiB with bit 15 set; 0 is an empty socket, 0xffff unknown;
/// 0x7fff means Extended Size (offset 0x1c, MiB, bits 0-30).
fn smbios_installed_kib(raw: &[u8]) -> Option<u64> {
    let len = u32::from_le_bytes(raw.get(4..8)?.try_into().ok()?) as usize;
    let table = raw.get(8..8 + len)?;
    let mut at = 0;
    let mut kib = 0u64;
    while at + 4 <= table.len() {
        let kind = table[at];
        let formatted = table[at + 1] as usize;
        let s = table.get(at..at + formatted)?;
        if kind == 17 && formatted >= 0x0e {
            let size = u16::from_le_bytes([s[0x0c], s[0x0d]]);
            kib += match size {
                0 | 0xffff => 0,
                0x7fff if formatted >= 0x20 => {
                    u64::from(u32::from_le_bytes(s[0x1c..0x20].try_into().ok()?) & 0x7fff_ffff)
                        * 1024
                }
                _ if size & 0x8000 != 0 => u64::from(size & 0x7fff),
                _ => u64::from(size) * 1024,
            };
        }
        if kind == 127 {
            break;
        }
        // The strings: up to the first double NUL.
        let mut p = at + formatted;
        while p + 1 < table.len() && !(table[p] == 0 && table[p + 1] == 0) {
            p += 1;
        }
        at = p + 2;
    }
    Some(kib)
}

fn run() -> Result<(), u32> {
    let mut c = Checks(0);
    let mut s = MemoryStatusEx { length: 64, ..Default::default() };
    // SAFETY: a MEMORYSTATUSEX.
    let ok = unsafe { GlobalMemoryStatusEx(&mut s) };
    c.ok(ok != 0, 0)?;
    c.ok(s.total_phys > 0 && s.avail_phys <= s.total_phys, s.avail_phys)?;

    // The firmware's table, read here.
    // SAFETY: asks for the size only.
    let need = unsafe { GetSystemFirmwareTable(RSMB, 0, core::ptr::null_mut(), 0) };
    c.ok(need > 8, unsafe { GetLastError() }.into())?;
    // SAFETY: a fresh read-write allocation of `need` bytes.
    let buf = unsafe {
        VirtualAlloc(core::ptr::null_mut(), need as usize, MEM_COMMIT_RESERVE, PAGE_READWRITE)
    }
    .cast::<u8>();
    c.ok(!buf.is_null(), 0)?;
    // SAFETY: `buf` holds `need` bytes.
    let got = unsafe { GetSystemFirmwareTable(RSMB, 0, buf, need) };
    c.ok(got == need, got.into())?;
    // SAFETY: the `got` bytes just written.
    let raw = unsafe { core::slice::from_raw_parts(buf, got as usize) };
    let table_kib = smbios_installed_kib(raw);
    c.ok(table_kib.is_some_and(|k| k > 0), table_kib.unwrap_or(0))?;
    let table_kib = table_kib.unwrap_or(0);
    // SAFETY: our own allocation.
    unsafe { VirtualFree(buf.cast(), 0, MEM_RELEASE) };

    let mut installed_kib = 0u64;
    // SAFETY: a ULONGLONG.
    let ok = unsafe { GetPhysicallyInstalledSystemMemory(&mut installed_kib) };
    c.ok(ok != 0, unsafe { GetLastError() }.into())?;
    out(b"memstatus_test: info: installed ");
    dec(installed_kib);
    out(b" KiB (SMBIOS ");
    dec(table_kib);
    out(b"), total ");
    dec(s.total_phys / 1024);
    out(b" KiB, available ");
    dec(s.avail_phys / 1024);
    out(b" KiB\r\n");
    c.ok(installed_kib == table_kib, installed_kib)?;
    c.ok(installed_kib * 1024 >= s.total_phys, installed_kib)?;
    c.ok(s.total_phys / 1024 * 100 >= installed_kib * 90, s.total_phys / 1024)?;
    Ok(())
}

#[unsafe(no_mangle)]
pub extern "C" fn mainCRTStartup() -> ! {
    let code = match run() {
        Ok(()) => {
            out(b"memstatus_test: ok\r\n");
            0
        }
        Err(n) => n,
    };
    // SAFETY: ends the process.
    unsafe { ExitProcess(code) }
}

#[unsafe(no_mangle)]
pub static _fltused: i32 = 0;

#[unsafe(no_mangle)]
pub extern "C" fn __CxxFrameHandler3() -> ! {
    // SAFETY: ends the process.
    unsafe { ExitProcess(0xdeac) }
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    // SAFETY: ends the process.
    unsafe { ExitProcess(0xdead) }
}
