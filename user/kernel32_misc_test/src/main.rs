//! The rest of what the Go runtime imports from kernel32, with the results
//! real Windows gives: I/O completion ports (CreateIoCompletionPort,
//! PostQueuedCompletionStatus, GetQueuedCompletionStatusEx removing
//! several entries, WAIT_TIMEOUT when empty), waitable timers
//! (CreateWaitableTimerExW/A/W, SetWaitableTimer with a relative due time,
//! CancelWaitableTimer),
//! vectored exception and continue handlers (AddVectoredExceptionHandler
//! sees a breakpoint and continues past it, and RaiseException's record),
//! RtlPcToFileHeader, and RtlLookupFunctionEntry
//! (the unwind entry of a function in this image), FormatMessageW's
//! allocated buffers, strings with inserts and IGNORE_INSERTS, and its
//! system messages (English text with a CRLF, an SSPI status's too;
//! ERROR_MR_MID_NOT_FOUND for
//! a number without one; ERROR_INSUFFICIENT_BUFFER); heaps (GetProcessHeap
//! is the PEB's ProcessHeap; HeapAlloc with HEAP_ZERO_MEMORY, HeapSize as
//! asked, HeapReAlloc keeping the contents and zeroing the growth,
//! HEAP_REALLOC_IN_PLACE_ONLY failing, a private heap from HeapCreate,
//! HeapValidate, HeapDestroy); global and local memory, fixed and
//! moveable (`global.rs`); GetDriveTypeW, GetLogicalDriveStringsW,
//! AreFileApisANSI; winmm's
//! timeBeginPeriod/timeEndPeriod/timeGetTime; ntdll's
//! RtlGetNtVersionNumbers (10.0, build 26100 with the high bits); advapi32
//! RegOpenKeyExW/A of a key that does not exist, RegCloseKey of a
//! predefined key; GetComputerNameW/ExW (too small a buffer:
//! ERROR_BUFFER_OVERFLOW and ERROR_MORE_DATA, each with the size needed);
//! FormatMessageW of a 6000-character format; ncrypt's NCryptFreeObject of a
//! null handle, the software key storage provider (opened, no such key,
//! freed); initialization files (`profile.rs`); what Inno Setup's IDE
//! imports: FileTimeToDosDateTime and FindStringOrdinal (`ide.rs`). Prints
//! `kernel32_misc_test: ok` or exits with the number of the failing check.

#![no_std]
#![no_main]

use core::ffi::c_void;
use core::sync::atomic::{AtomicU64, Ordering};

mod global;
mod ide;
mod profile;

type Bool = i32;
type Handle = *mut c_void;

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct OverlappedEntry {
    completion_key: usize,
    overlapped: usize,
    internal: usize,
    bytes: u32,
}

#[repr(C)]
struct ExceptionPointers {
    record: *const u32,
    context: *mut u8,
}

/// RUNTIME_FUNCTION: x64's (begin, end, unwind info).
#[cfg(target_arch = "x86_64")]
#[repr(C)]
struct RuntimeFunction {
    begin: u32,
    end: u32,
    unwind: u32,
}

/// ARM64's (begin, then packed unwind data or an .xdata RVA: the low two
/// bits say which).
#[cfg(target_arch = "aarch64")]
#[repr(C)]
struct RuntimeFunction {
    begin: u32,
    unwind: u32,
}

impl RuntimeFunction {
    /// The function's end RVA.
    #[cfg(target_arch = "x86_64")]
    fn end(&self, _image: u64) -> u32 {
        self.end
    }

    /// ARM64's: the function length in 4-byte units, in the packed data
    /// (bits 2-12) or the .xdata header (bits 0-17).
    #[cfg(target_arch = "aarch64")]
    fn end(&self, image: u64) -> u32 {
        let words = if self.unwind & 3 != 0 {
            (self.unwind >> 2) & 0x7ff
        } else {
            // SAFETY: the .xdata header of an entry of this image.
            unsafe { ((image + u64::from(self.unwind)) as *const u32).read() & 0x3_ffff }
        };
        self.begin + 4 * words
    }
}

type VectoredHandler = extern "system" fn(*mut ExceptionPointers) -> i32;

#[link(name = "kernel32", kind = "raw-dylib")]
unsafe extern "system" {
    fn SetThreadExecutionState(flags: u32) -> u32;
    fn GetProcessHeap() -> Handle;
    fn HeapCreate(options: u32, initial: usize, maximum: usize) -> Handle;
    fn HeapDestroy(heap: Handle) -> Bool;
    fn HeapAlloc(heap: Handle, flags: u32, bytes: usize) -> *mut u8;
    fn HeapReAlloc(heap: Handle, flags: u32, p: *mut u8, bytes: usize) -> *mut u8;
    fn HeapFree(heap: Handle, flags: u32, p: *mut u8) -> Bool;
    fn HeapSize(heap: Handle, flags: u32, p: *const u8) -> usize;
    fn HeapValidate(heap: Handle, flags: u32, p: *const u8) -> Bool;
    fn GetDriveTypeW(root: *const u16) -> u32;
    fn GetLogicalDriveStringsW(size: u32, buf: *mut u16) -> u32;
    fn GetComputerNameExW(kind: u32, buf: *mut u16, size: *mut u32) -> Bool;
    fn GetComputerNameW(buf: *mut u16, size: *mut u32) -> Bool;
    fn AreFileApisANSI() -> Bool;
    fn FormatMessageW(
        flags: u32,
        source: *const c_void,
        message: u32,
        language: u32,
        buffer: *mut u16,
        size: u32,
        args: *mut c_void,
    ) -> u32;
    fn LocalFree(p: *mut c_void) -> *mut c_void;
    fn GetStdHandle(which: u32) -> Handle;
    fn WriteFile(h: Handle, buf: *const u8, len: u32, written: *mut u32, ov: *mut c_void) -> Bool;
    fn GetLastError() -> u32;
    fn SetLastError(code: u32);
    fn CreateIoCompletionPort(file: Handle, port: Handle, key: usize, threads: u32) -> Handle;
    fn PostQueuedCompletionStatus(port: Handle, bytes: u32, key: usize, overlapped: usize) -> Bool;
    fn GetQueuedCompletionStatusEx(
        port: Handle,
        entries: *mut OverlappedEntry,
        count: u32,
        removed: *mut u32,
        ms: u32,
        alertable: Bool,
    ) -> Bool;
    fn CreateWaitableTimerA(attrs: *mut c_void, manual: Bool, name: *const u8) -> Handle;
    fn CreateWaitableTimerW(attrs: *mut c_void, manual: Bool, name: *const u16) -> Handle;
    fn CreateWaitableTimerExW(
        attrs: *mut c_void,
        name: *const u16,
        flags: u32,
        access: u32,
    ) -> Handle;
    fn CancelWaitableTimer(h: Handle) -> Bool;
    fn SetWaitableTimer(
        h: Handle,
        due: *const i64,
        period: i32,
        routine: *mut c_void,
        arg: *mut c_void,
        resume: Bool,
    ) -> Bool;
    fn AddVectoredExceptionHandler(first: u32, handler: VectoredHandler) -> *mut c_void;
    fn AddVectoredContinueHandler(first: u32, handler: VectoredHandler) -> *mut c_void;
    fn RtlLookupFunctionEntry(
        pc: u64,
        base: *mut u64,
        history: *mut c_void,
    ) -> *const RuntimeFunction;
    fn RaiseException(code: u32, flags: u32, count: u32, args: *const usize);
    fn RtlPcToFileHeader(pc: u64, base: *mut u64) -> u64;
    fn GetModuleHandleW(name: *const u16) -> u64;
    fn WaitForSingleObject(h: Handle, ms: u32) -> u32;
    fn GetTickCount64() -> u64;
    fn QueryPerformanceCounter(count: *mut i64) -> Bool;
    fn QueryPerformanceFrequency(freq: *mut i64) -> Bool;
    fn GetModuleHandleA(name: *const u8) -> Handle;
    fn GetVersionExW(info: *mut u32) -> Bool;
    fn GetVersion() -> u32;
    fn FreeLibrary(module: Handle) -> Bool;
    fn CloseHandle(h: Handle) -> Bool;
    fn CreateToolhelp32Snapshot(flags: u32, process: u32) -> Handle;
    fn Module32FirstW(snapshot: Handle, entry: *mut ModuleEntry) -> Bool;
    fn Module32NextW(snapshot: Handle, entry: *mut ModuleEntry) -> Bool;
    fn Module32First(snapshot: Handle, entry: *mut ModuleEntryA) -> Bool;
    fn Module32Next(snapshot: Handle, entry: *mut ModuleEntryA) -> Bool;
    fn ExitProcess(code: u32) -> !;
}

#[link(name = "advapi32", kind = "raw-dylib")]
unsafe extern "system" {
    fn RegOpenKeyExW(
        key: usize,
        subkey: *const u16,
        options: u32,
        access: u32,
        out: *mut usize,
    ) -> i32;
    fn RegOpenKeyExA(
        key: usize,
        subkey: *const u8,
        options: u32,
        access: u32,
        out: *mut usize,
    ) -> i32;
    fn RegCloseKey(key: usize) -> i32;
}

#[link(name = "ncrypt", kind = "raw-dylib")]
unsafe extern "system" {
    fn NCryptFreeObject(object: usize) -> i32;
    fn NCryptOpenStorageProvider(provider: *mut usize, name: *const u16, flags: u32) -> i32;
    fn NCryptOpenKey(
        provider: usize,
        key: *mut usize,
        name: *const u16,
        spec: u32,
        flags: u32,
    ) -> i32;
}

#[link(name = "winmm", kind = "raw-dylib")]
unsafe extern "system" {
    fn timeBeginPeriod(period: u32) -> u32;
    fn timeEndPeriod(period: u32) -> u32;
    fn timeGetTime() -> u32;
}

#[link(name = "ntdll", kind = "raw-dylib")]
unsafe extern "system" {
    fn RtlGetNtVersionNumbers(major: *mut u32, minor: *mut u32, build: *mut u32);
}

#[allow(dead_code)]
#[link(name = "ntdll", kind = "raw-dylib")]
unsafe extern "C" {
    fn memcpy(dst: *mut u8, src: *const u8, n: usize) -> *mut u8;
    fn memset(dst: *mut u8, value: i32, n: usize) -> *mut u8;
    fn memcmp(a: *const u8, b: *const u8, n: usize) -> i32;
}

unsafe extern "C" {
    static __ImageBase: u8;
}

#[unsafe(no_mangle)]
pub static _fltused: i32 = 0;

#[unsafe(no_mangle)]
pub extern "C" fn __CxxFrameHandler3() -> ! {
    // SAFETY: ends the process.
    unsafe { ExitProcess(0xdeac) }
}

const INVALID_HANDLE_VALUE: Handle = -1isize as Handle;
const WAIT_TIMEOUT: u32 = 258;
const TIMER_ALL_ACCESS: u32 = 0x1f_0003;
const STATUS_BREAKPOINT: u32 = 0x8000_0003;
const EXCEPTION_CONTINUE_EXECUTION: i32 = -1;
const EXCEPTION_CONTINUE_SEARCH: i32 = 0;
/// The CONTEXT's program counter (x64's Rip, ARM64's Pc) and the
/// breakpoint instruction's length (int3, brk #0xf000).
#[cfg(target_arch = "x86_64")]
const CTX_PC: usize = 0xf8;
#[cfg(target_arch = "x86_64")]
const BREAKPOINT_LEN: u64 = 1;
#[cfg(target_arch = "aarch64")]
const CTX_PC: usize = 0x108;
#[cfg(target_arch = "aarch64")]
const BREAKPOINT_LEN: u64 = 4;

fn out(text: &[u8]) {
    let mut written = 0;
    // SAFETY: valid buffer and output pointer.
    unsafe {
        WriteFile(
            GetStdHandle(-11i32 as u32),
            text.as_ptr(),
            text.len() as u32,
            &mut written,
            core::ptr::null_mut(),
        )
    };
}

fn hex(v: u32) -> [u8; 8] {
    let mut s = [0u8; 8];
    for (i, c) in s.iter_mut().enumerate() {
        let d = (v >> (28 - 4 * i)) & 0xf;
        *c = if d < 10 { b'0' + d as u8 } else { b'a' + d as u8 - 10 };
    }
    s
}

/// Windows' default tick (15.625 ms), the most a due time counted from
/// the last tick's interrupt time can be early by, in microseconds.
const TICK_US: i64 = 15_625;

/// The performance counter in microseconds.
fn qpc_us() -> i64 {
    let (mut count, mut freq) = (0i64, 0i64);
    // SAFETY: valid output pointers.
    unsafe {
        QueryPerformanceCounter(&mut count);
        QueryPerformanceFrequency(&mut freq);
    }
    if freq == 0 { 0 } else { (count as i128 * 1_000_000 / freq as i128) as i64 }
}

/// Prints `v` in decimal.
fn dec(v: u64) {
    let mut b = [0u8; 20];
    let (mut n, mut at) = (v, b.len());
    loop {
        at -= 1;
        b[at] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    out(&b[at..]);
}

/// Waits for `h` with no limit of the clock (a timer fires when the
/// machine gets to it; Windows promises only that it is not early),
/// saying every 10 s how long it has waited. WaitForSingleObject's result.
fn wait_long(h: Handle, what: &[u8]) -> u32 {
    let mut waited = 0;
    loop {
        // SAFETY: a handle of ours.
        match unsafe { WaitForSingleObject(h, 10_000) } {
            0x102 => {
                waited += 10;
                out(b"kernel32_misc_test: ");
                out(what);
                out(b" not signaled after ");
                dec(waited);
                out(b" s\r\n");
            }
            r => return r,
        }
    }
}

struct Checks(u32);

impl Checks {
    #[track_caller]
    fn ok(&mut self, cond: bool, got: u64) -> Result<(), u32> {
        self.0 += 1;
        if cond {
            return Ok(());
        }
        out(b"kernel32_misc_test: check ");
        out(&hex(self.0));
        out(b" got ");
        out(&hex(got as u32));
        check_line(core::panic::Location::caller().line());
        out(b"\r\n");
        Err(self.0)
    }

    #[track_caller]
    fn eq(&mut self, got: u64, want: u64) -> Result<(), u32> {
        self.ok(got == want, got)
    }
}

static BREAKPOINTS: AtomicU64 = AtomicU64::new(0);
/// The code RaiseException raises in this test.
const CODE_RAISED: u32 = 0xe000_0123;
/// What the handler saw of it: flags, ExceptionAddress, parameter count,
/// the first and the last parameter.
static RAISED: [AtomicU64; 5] = [const { AtomicU64::new(0) }; 5];

/// Continues past breakpoints (rip points at the int3) and after
/// CODE_RAISED (RaiseException returns).
extern "system" fn on_exception(pointers: *mut ExceptionPointers) -> i32 {
    // SAFETY: the dispatcher passes valid EXCEPTION_POINTERS.
    unsafe {
        let record = (*pointers).record;
        if *record == CODE_RAISED {
            let r = record as *const u8;
            let rd = |off: usize| (r.add(off) as *const u64).read_unaligned();
            let count = rd(0x18) & 0xffff_ffff;
            let values = [
                rd(0x04) & 0xffff_ffff,
                rd(0x10),
                count,
                rd(0x20),
                rd(0x20 + 8 * (count as usize).saturating_sub(1)),
            ];
            for (slot, v) in RAISED.iter().zip(values) {
                slot.store(v, Ordering::SeqCst);
            }
            return EXCEPTION_CONTINUE_EXECUTION;
        }
        if *record != STATUS_BREAKPOINT {
            return EXCEPTION_CONTINUE_SEARCH;
        }
        BREAKPOINTS.fetch_add(1, Ordering::SeqCst);
        // Past the breakpoint (the CONTEXT's pc is at it).
        let pc = (*pointers).context.add(CTX_PC) as *mut u64;
        *pc += BREAKPOINT_LEN;
    }
    EXCEPTION_CONTINUE_EXECUTION
}

extern "system" fn on_continue(_: *mut ExceptionPointers) -> i32 {
    EXCEPTION_CONTINUE_SEARCH
}

#[inline(never)]
extern "C" fn some_function() -> u64 {
    core::hint::black_box(7)
}

const HEAP_ZERO_MEMORY: u32 = 0x8;
const HEAP_REALLOC_IN_PLACE_ONLY: u32 = 0x10;
const DRIVE_FIXED: u32 = 3;
const DRIVE_NO_ROOT_DIR: u32 = 1;

/// Heaps: the process heap and a private one.
fn heaps(c: &mut Checks) -> Result<(), u32> {
    // SAFETY: documented kernel32 calls; the blocks are used within their
    // sizes.
    unsafe {
        let process = GetProcessHeap();
        let peb = teb_field(0x60);
        c.ok(!process.is_null(), 0)?;
        c.eq(process as u64, *((peb + 0x30) as *const u64))?; // PEB.ProcessHeap
        let p = HeapAlloc(process, HEAP_ZERO_MEMORY, 100);
        c.ok(!p.is_null() && (p as usize).is_multiple_of(16), p as u64)?;
        c.ok((0..100).all(|i| *p.add(i) == 0), 0)?;
        c.eq(HeapSize(process, 0, p) as u64, 100)?;
        for i in 0..100 {
            *p.add(i) = i as u8;
        }
        let q = HeapReAlloc(process, HEAP_ZERO_MEMORY, p, 5000);
        c.ok(!q.is_null(), 0)?;
        c.eq(HeapSize(process, 0, q) as u64, 5000)?;
        c.ok((0..100).all(|i| *q.add(i) == i as u8) && (100..5000).all(|i| *q.add(i) == 0), 0)?;
        c.ok(HeapReAlloc(process, HEAP_REALLOC_IN_PLACE_ONLY, q, 1 << 20).is_null(), 0)?;
        c.ok(HeapValidate(process, 0, q) != 0, 0)?;
        c.ok(HeapFree(process, 0, q) != 0, 0)?;
        c.ok(HeapFree(process, 0, core::ptr::null_mut()) != 0, 0)?;

        let private = HeapCreate(0, 0, 0);
        c.ok(!private.is_null() && private != process, private as u64)?;
        let mut blocks = [core::ptr::null_mut(); 64];
        for (i, b) in blocks.iter_mut().enumerate() {
            *b = HeapAlloc(private, 0, 16 << (i % 12)); // up to 32 KiB
            c.ok(!b.is_null(), i as u64)?;
            **b = i as u8;
        }
        let big = HeapAlloc(private, 0, 3 << 20);
        c.ok(!big.is_null(), 0)?;
        *big.add((3 << 20) - 1) = 7;
        c.eq(HeapSize(private, 0, big) as u64, 3 << 20)?;
        c.ok(blocks.iter().enumerate().all(|(i, &b)| *b == i as u8), 0)?;
        c.ok(HeapValidate(private, 0, core::ptr::null()) != 0, 0)?;
        c.ok(HeapDestroy(private) != 0, GetLastError().into())?;

        let c_root: [u16; 4] = [b'C' as u16, b':' as u16, b'\\' as u16, 0];
        let q_root: [u16; 4] = [b'Q' as u16, b':' as u16, b'\\' as u16, 0];
        c.eq(GetDriveTypeW(c_root.as_ptr()).into(), DRIVE_FIXED.into())?;
        c.eq(GetDriveTypeW(q_root.as_ptr()).into(), DRIVE_NO_ROOT_DIR.into())?;
        c.ok(AreFileApisANSI() != 0, 0)?;
        // GetLogicalDriveStringsW: "C:\\" and a second NUL; the length
        // without the last NUL, or (buffer too small) the size needed.
        let mut drives = [0xffffu16; 8];
        c.eq(GetLogicalDriveStringsW(8, drives.as_mut_ptr()).into(), 4)?;
        c.ok(drives[..5] == [b'C' as u16, b':' as u16, b'\\' as u16, 0, 0], 0)?;
        c.eq(GetLogicalDriveStringsW(2, drives.as_mut_ptr()).into(), 5)?;

        // winmm: timer resolution requests and the millisecond clock.
        const TIMERR_NOCANDO: u32 = 97;
        c.eq(timeBeginPeriod(1).into(), 0)?;
        c.eq(timeEndPeriod(1).into(), 0)?;
        c.eq(timeBeginPeriod(0).into(), TIMERR_NOCANDO.into())?;
        // timeGetTime does not go back, and agrees with the tick count
        // read on each side of it (within a second: the two clocks are
        // Windows' interrupt time and tick count). Bracketed reads, not a
        // span of the clock: a loaded host may pause anywhere in between.
        let before = GetTickCount64() as u32;
        let (t1, t2) = (timeGetTime(), timeGetTime());
        let after = GetTickCount64() as u32;
        c.ok(t2.wrapping_sub(t1) < 0x8000_0000, u64::from(t2.wrapping_sub(t1)))?;
        c.ok(
            t1.wrapping_sub(before.wrapping_sub(1000)) <= after.wrapping_sub(before) + 2000,
            u64::from(t1),
        )?;
        // Without a compatibility manifest: version 6.2, build 9200 (as
        // Windows answers programs that do not declare Windows 10).
        let mut v = [0u32; 71];
        v[0] = 284;
        c.ok(GetVersionExW(v.as_mut_ptr()) != 0, 0)?;
        c.ok(v[1] == 6 && v[2] == 2 && v[3] == 9200, v[1].into())?;
        c.eq(GetVersion().into(), (9200 << 16) | (2 << 8) | 6)?;

        // A DLL loaded at startup as a static import stays for the
        // process's lifetime: FreeLibrary on its handle does not unload it.
        let winmm = GetModuleHandleA(c"winmm.dll".as_ptr().cast());
        c.ok(!winmm.is_null(), 0)?;
        FreeLibrary(winmm);
        FreeLibrary(winmm);
        c.eq(GetModuleHandleA(c"winmm.dll".as_ptr().cast()) as u64, winmm as u64)?;
        c.ok(timeGetTime().wrapping_sub(t2) < 1000, 0)?;

        // The computer's names: the DNS host name (what Go's os.Hostname
        // asks for, ComputerNamePhysicalDnsHostname) is the NetBIOS name up
        // to case; too small a buffer gets the size needed.
        let (mut dns, mut netbios) = ([0u16; 64], [0u16; 64]);
        let (mut n_dns, mut n_bios) = (64u32, 64u32);
        c.ok(GetComputerNameExW(5, dns.as_mut_ptr(), &mut n_dns) != 0, GetLastError().into())?;
        c.ok(GetComputerNameW(netbios.as_mut_ptr(), &mut n_bios) != 0, GetLastError().into())?;
        c.ok(n_dns > 0 && n_bios > 0 && n_bios <= 15, u64::from(n_dns))?;
        let upper = |c: u16| if (97..=122).contains(&c) { c - 32 } else { c };
        let same = dns[..n_bios as usize].iter().zip(&netbios).all(|(&a, &b)| upper(a) == b);
        c.ok(same && dns[n_dns as usize] == 0, 0)?;
        let mut small = 1u32;
        c.ok(GetComputerNameExW(5, dns.as_mut_ptr(), &mut small) == 0, 0)?;
        c.eq(GetLastError().into(), 234)?; // ERROR_MORE_DATA
        c.eq(small.into(), u64::from(n_dns) + 1)?;
        // GetComputerNameW's own error for too small a buffer:
        // ERROR_BUFFER_OVERFLOW, with the size needed (its NUL included).
        let mut small = 1u32;
        SetLastError(0);
        c.ok(GetComputerNameW(netbios.as_mut_ptr(), &mut small) == 0, 0)?;
        c.eq(GetLastError().into(), 111)?;
        c.eq(small.into(), u64::from(n_bios) + 1)?;

        // ncrypt: no object behind a null handle (NTE_INVALID_HANDLE).
        c.eq(NCryptFreeObject(0) as u32 as u64, 0x8009_0026)?;
        // The software key storage provider (by name, and as the default),
        // with no key of that name (NTE_BAD_KEYSET); freed.
        let mut provider = 0;
        let ksp = wide("Microsoft Software Key Storage Provider");
        c.eq(NCryptOpenStorageProvider(&mut provider, ksp.as_ptr(), 0) as u64, 0)?;
        c.ok(provider != 0, 0)?;
        let mut key = 0;
        let name = wide("gala-no-such-key");
        c.eq(NCryptOpenKey(provider, &mut key, name.as_ptr(), 0, 0) as u32 as u64, 0x8009_0016)?;
        c.eq(NCryptFreeObject(provider) as u64, 0)?;
        c.eq(NCryptOpenStorageProvider(&mut provider, core::ptr::null(), 0) as u64, 0)?;
        c.eq(NCryptFreeObject(provider) as u64, 0)?;

        // The registry: a key that does not exist, closing a predefined key.
        // As the SDK's HKEY on x64: sign-extended (RegCloseKey takes only
        // that form as the predefined key).
        const HKEY_LOCAL_MACHINE: usize = 0xffff_ffff_8000_0002;
        const KEY_READ: u32 = 0x2_0019;
        let name: [u16; 28] = (*b"SOFTWARE\\gala-os-no-such-ke\0").map(u16::from);
        let mut key = 0usize;
        c.eq(RegOpenKeyExW(HKEY_LOCAL_MACHINE, name.as_ptr(), 0, KEY_READ, &mut key) as u64, 2)?;
        let name_a = b"SOFTWARE\\gala-os-no-such-key\0";
        c.eq(RegOpenKeyExA(HKEY_LOCAL_MACHINE, name_a.as_ptr(), 0, KEY_READ, &mut key) as u64, 2)?;
        c.eq(RegCloseKey(HKEY_LOCAL_MACHINE) as u64, 0)?;

        // ntdll: the version numbers, build with 0xF0000000 (a free build).
        let (mut major, mut minor, mut build) = (0, 0, 0);
        RtlGetNtVersionNumbers(&mut major, &mut minor, &mut build);
        c.ok(major == 10 && minor == 0 && build == 0xf000_0000 | 26100, u64::from(build))?;
    }
    Ok(())
}

fn run() -> Result<(), u32> {
    let mut c = Checks(0);
    // SAFETY: documented kernel32 calls with valid arguments.
    unsafe {
        // I/O completion ports.
        let port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, core::ptr::null_mut(), 0, 1);
        c.ok(!port.is_null(), 0)?;
        let mut entries = [OverlappedEntry::default(); 4];
        let mut removed = 0;
        SetLastError(0);
        c.eq(
            GetQueuedCompletionStatusEx(port, entries.as_mut_ptr(), 4, &mut removed, 0, 0) as u64,
            0,
        )?;
        c.eq(GetLastError().into(), WAIT_TIMEOUT.into())?;
        for i in 0..3 {
            c.ok(
                PostQueuedCompletionStatus(port, 10 + i, 7 + i as usize, 0x1000 * (i as usize + 1))
                    != 0,
                0,
            )?;
        }
        c.ok(
            GetQueuedCompletionStatusEx(port, entries.as_mut_ptr(), 4, &mut removed, 1000, 0) != 0,
            0,
        )?;
        c.eq(removed.into(), 3)?;
        c.eq(entries[0].completion_key as u64, 7)?;
        c.eq(entries[0].overlapped as u64, 0x1000)?;
        c.eq(entries[0].bytes.into(), 10)?;
        c.eq(entries[2].completion_key as u64, 9)?;
        c.eq(entries[2].bytes.into(), 12)?;
        c.ok(CloseHandle(port) != 0, 0)?;

        // A waitable timer, relative due time (never early).
        let timer =
            CreateWaitableTimerExW(core::ptr::null_mut(), core::ptr::null(), 0, TIMER_ALL_ACCESS);
        c.ok(!timer.is_null(), 0)?;
        // Never early is the promise (less a tick: Windows counts a
        // relative due time from the last tick's interrupt time, and the
        // tick count moves in ticks); how late is the machine's.
        let start = GetTickCount64();
        let due = -300_000i64; // 30 ms
        c.ok(
            SetWaitableTimer(timer, &due, 0, core::ptr::null_mut(), core::ptr::null_mut(), 0) != 0,
            0,
        )?;
        c.eq(wait_long(timer, b"the 30 ms timer").into(), 0)?;
        let elapsed = GetTickCount64() - start;
        if elapsed < 10 {
            out(b"kernel32_misc_test: a 30 ms timer fired after ");
            dec(elapsed);
            out(b" ms of the tick count\r\n");
        }
        c.ok(elapsed >= 10, elapsed)?;
        CloseHandle(timer);
        // CreateWaitableTimerA/W: a manual-reset timer stays signaled.
        let timer = CreateWaitableTimerA(core::ptr::null_mut(), 1, core::ptr::null());
        c.ok(!timer.is_null(), GetLastError().into())?;
        let due = -10_000i64; // 1 ms
        c.ok(
            SetWaitableTimer(timer, &due, 0, core::ptr::null_mut(), core::ptr::null_mut(), 0) != 0,
            0,
        )?;
        c.eq(wait_long(timer, b"the 1 ms timer").into(), 0)?;
        c.eq(WaitForSingleObject(timer, 0).into(), 0)?; // still signaled
        CloseHandle(timer);
        let timer = CreateWaitableTimerW(core::ptr::null_mut(), 0, core::ptr::null());
        c.ok(!timer.is_null(), GetLastError().into())?;
        // CancelWaitableTimer: a set timer cancelled before its due time
        // never fires (nor does the cancel reset one that already fired).
        // Whether the cancel came first is read from the performance
        // counter on each side, not assumed of 20 ms: a 20 ms timer fires
        // first when a loaded host (or x64jit=diff's speed) holds this
        // thread between the two calls, on Windows as here.
        let due = -200_000i64; // 20 ms
        let set_at = qpc_us();
        c.ok(
            SetWaitableTimer(timer, &due, 0, core::ptr::null_mut(), core::ptr::null_mut(), 0) != 0,
            0,
        )?;
        c.ok(CancelWaitableTimer(timer) != 0, GetLastError().into())?;
        let cancelled = qpc_us() - set_at;
        let fired = WaitForSingleObject(timer, 300);
        // The due time can have passed only after 20 ms less a tick
        // (Windows counts it from the last tick's interrupt time).
        let could_fire = cancelled + TICK_US >= 20_000;
        if fired != 0x102 {
            out(b"kernel32_misc_test: a 20 ms timer fired though cancelled ");
            dec(cancelled as u64);
            out(b" us after it was set\r\n");
        }
        c.ok(fired == 0x102 || (fired == 0 && could_fire), fired.into())?; // WAIT_TIMEOUT
        CloseHandle(timer);

        // Vectored handlers: a breakpoint handled, execution continues.
        c.ok(!AddVectoredExceptionHandler(1, on_exception).is_null(), 0)?;
        c.ok(!AddVectoredContinueHandler(1, on_continue).is_null(), 0)?;
        #[cfg(target_arch = "x86_64")]
        core::arch::asm!("int3");
        #[cfg(target_arch = "aarch64")]
        core::arch::asm!("brk #0xf000");
        c.eq(BREAKPOINTS.load(Ordering::SeqCst), 1)?;

        // RaiseException: the record as given (more than
        // EXCEPTION_MAXIMUM_PARAMETERS = 15 parameters are cut to 15), the
        // address inside kernel32 (where it raised), continued.
        let args: [usize; 17] = core::array::from_fn(|i| 100 + i);
        RaiseException(CODE_RAISED, 0, 17, args.as_ptr());
        let raised = |i: usize| RAISED[i].load(Ordering::SeqCst);
        // ExceptionFlags: EXCEPTION_SOFTWARE_ORIGINATE (0x80), which
        // Windows 11 25H2 sets on a raised exception.
        c.eq(raised(0), 0x80)?;
        c.eq(raised(2), 15)?;
        c.eq(raised(3), 100)?;
        c.eq(raised(4), 114)?;
        let mut name = [0u16; 13];
        for (d, &b) in name.iter_mut().zip(b"kernel32.dll") {
            *d = b.into();
        }
        let kernel32 = GetModuleHandleW(name.as_ptr());
        let mut base = 0;
        c.eq(RtlPcToFileHeader(raised(1), &mut base), kernel32)?;
        c.eq(base, kernel32)?;

        // The unwind entry covering a function of this image.
        let image = &raw const __ImageBase as u64;
        let pc = some_function as *const () as u64;
        let mut base = 0;
        let entry = RtlLookupFunctionEntry(pc, &mut base, core::ptr::null_mut());
        c.ok(!entry.is_null(), 0)?;
        c.eq(base, image)?;
        let rva = (pc - image) as u32;
        c.ok((*entry).begin <= rva && rva < (*entry).end(image), (*entry).begin.into())?;
        c.eq(some_function(), 7)?;

        // FormatMessageW: system messages.
        const FROM_SYSTEM_IGNORE_INSERTS: u32 = 0x1000 | 0x200;
        let expect = |text: &[u8], got: &[u16]| {
            text.len() == got.len() && text.iter().zip(got).all(|(&a, &b)| u16::from(a) == b)
        };
        let mut buf = [0u16; 256];
        let n = FormatMessageW(
            FROM_SYSTEM_IGNORE_INSERTS,
            core::ptr::null(),
            2,
            0,
            buf.as_mut_ptr(),
            256,
            core::ptr::null_mut(),
        );
        c.ok(
            expect(b"The system cannot find the file specified.\r\n", &buf[..n as usize]),
            n.into(),
        )?;
        let n = FormatMessageW(
            FROM_SYSTEM_IGNORE_INSERTS,
            core::ptr::null(),
            10061,
            0,
            buf.as_mut_ptr(),
            256,
            core::ptr::null_mut(),
        );
        let refused =
            b"No connection could be made because the target machine actively refused it.\r\n";
        c.ok(expect(refused, &buf[..n as usize]), n.into())?;
        // An SSPI status (SEC_E_UNTRUSTED_ROOT), as curl shows it.
        let n = FormatMessageW(
            FROM_SYSTEM_IGNORE_INSERTS,
            core::ptr::null(),
            0x8009_0325,
            0,
            buf.as_mut_ptr(),
            256,
            core::ptr::null_mut(),
        );
        let untrusted =
            b"The certificate chain was issued by an authority that is not trusted.\r\n";
        c.ok(expect(untrusted, &buf[..n as usize]), n.into())?;
        // A number with no message.
        let n = FormatMessageW(
            FROM_SYSTEM_IGNORE_INSERTS,
            core::ptr::null(),
            0x2fff_fff0,
            0,
            buf.as_mut_ptr(),
            256,
            core::ptr::null_mut(),
        );
        c.eq(n.into(), 0)?;
        c.eq(GetLastError().into(), 317)?; // ERROR_MR_MID_NOT_FOUND
        // Too small a buffer.
        let n = FormatMessageW(
            FROM_SYSTEM_IGNORE_INSERTS,
            core::ptr::null(),
            2,
            0,
            buf.as_mut_ptr(),
            8,
            core::ptr::null_mut(),
        );
        c.eq(n.into(), 0)?;
        c.eq(GetLastError().into(), 122)?; // ERROR_INSUFFICIENT_BUFFER

        // FORMAT_MESSAGE_ALLOCATE_BUFFER: a LocalAlloc'ed message.
        let mut p: *mut u16 = core::ptr::null_mut();
        let n = FormatMessageW(
            0x1000 | 0x200 | 0x100 | 0xff, // FROM_SYSTEM, IGNORE_INSERTS, ALLOCATE, one line
            core::ptr::null(),
            5,
            0,
            (&mut p as *mut *mut u16).cast(),
            0,
            core::ptr::null_mut(),
        );
        c.ok(
            !p.is_null()
                && expect(b"Access is denied.", core::slice::from_raw_parts(p, n as usize)),
            n.into(),
        )?;
        LocalFree(p.cast());
        // FORMAT_MESSAGE_FROM_STRING with an argument array: inserts with
        // their formats, %% and %n.
        let fmt = wide("%1 has %2!d! items (%3!x!)%%%n");
        let name = wide("list");
        let args: [usize; 3] = [name.as_ptr() as usize, 42, 255];
        let n = FormatMessageW(
            0x400 | 0x2000, // FROM_STRING, ARGUMENT_ARRAY
            fmt.as_ptr().cast(),
            0,
            0,
            buf.as_mut_ptr(),
            256,
            args.as_ptr() as *mut c_void,
        );
        c.ok(expect(b"list has 42 items (ff)%\r\n", &buf[..n as usize]), n.into())?;
        // IGNORE_INSERTS keeps them as they are.
        let n = FormatMessageW(
            0x400 | 0x200,
            fmt.as_ptr().cast(),
            0,
            0,
            buf.as_mut_ptr(),
            256,
            core::ptr::null_mut(),
        );
        c.ok(expect(b"%1 has %2!d! items (%3!x!)%%%n", &buf[..n as usize]), n.into())?;
        // A format of 6000 characters (the limit is the 64K-byte output
        // buffer), its insert at the end: all of it, into an allocated
        // buffer and into the caller's.
        const LONG: usize = 6000;
        let heap = GetProcessHeap();
        let fmt = HeapAlloc(heap, 0, 2 * (LONG + 1)).cast::<u16>();
        let into = HeapAlloc(heap, 0, 2 * 8192).cast::<u16>();
        c.ok(!fmt.is_null() && !into.is_null(), 0)?;
        for i in 0..LONG - 2 {
            *fmt.add(i) = u16::from(b'a' + (i % 26) as u8);
        }
        *fmt.add(LONG - 2) = u16::from(b'%');
        *fmt.add(LONG - 1) = u16::from(b'1');
        *fmt.add(LONG) = 0;
        let end = wide("end");
        let args: [usize; 1] = [end.as_ptr() as usize];
        let whole = |got: *const u16, n: u32| {
            let got = core::slice::from_raw_parts(got, n as usize + 1);
            n as usize == LONG + 1
                && got[..LONG - 2] == *core::slice::from_raw_parts(fmt, LONG - 2)
                && expect(b"end\0", &got[LONG - 2..])
        };
        let mut p: *mut u16 = core::ptr::null_mut();
        let n = FormatMessageW(
            0x400 | 0x2000 | 0x100, // FROM_STRING, ARGUMENT_ARRAY, ALLOCATE_BUFFER
            fmt.cast(),
            0,
            0,
            (&mut p as *mut *mut u16).cast(),
            0,
            args.as_ptr() as *mut c_void,
        );
        c.ok(!p.is_null() && whole(p, n), n.into())?;
        LocalFree(p.cast());
        let n = FormatMessageW(
            0x400 | 0x2000,
            fmt.cast(),
            0,
            0,
            into,
            8192,
            args.as_ptr() as *mut c_void,
        );
        c.ok(whole(into, n), n.into())?;
        HeapFree(heap, 0, fmt.cast());
        HeapFree(heap, 0, into.cast());
    }
    heaps(&mut c)?;
    global::global_memory(&mut c)?;
    profile::profiles(&mut c)?;
    ide::ide(&mut c)?;
    modules(&mut c)?;
    Ok(())
}

/// MODULEENTRY32W (1080 bytes on x64).
#[repr(C)]
struct ModuleEntry {
    size: u32,
    module_id: u32,
    process_id: u32,
    global_usage: u32,
    process_usage: u32,
    base: usize,
    base_size: u32,
    module: usize,
    name: [u16; 256],
    path: [u16; 260],
}

/// MODULEENTRY32 (568 bytes on x64).
#[repr(C)]
struct ModuleEntryA {
    size: u32,
    module_id: u32,
    process_id: u32,
    global_usage: u32,
    process_usage: u32,
    base: usize,
    base_size: u32,
    module: usize,
    name: [u8; 256],
    path: [u8; 260],
}

/// A Toolhelp module snapshot of this process: the executable first, with
/// its base, size and names; kernel32.dll among the rest; then
/// ERROR_NO_MORE_FILES. A too-small dwSize is ERROR_BAD_LENGTH. The ANSI
/// Module32First/Next walk the same modules (curl imports them).
fn modules(c: &mut Checks) -> Result<(), u32> {
    // SAFETY: Toolhelp calls with an entry of ours.
    unsafe {
        c.eq(size_of::<ModuleEntry>() as u64, 1080)?;
        let snapshot = CreateToolhelp32Snapshot(8, 0); // TH32CS_SNAPMODULE
        c.ok(snapshot as isize != -1, GetLastError().into())?;
        let mut e: ModuleEntry = core::mem::zeroed();
        e.size = 8;
        c.eq(Module32FirstW(snapshot, &mut e) as u64, 0)?;
        c.eq(GetLastError().into(), 24)?; // ERROR_BAD_LENGTH
        e.size = 1080;
        c.ok(Module32FirstW(snapshot, &mut e) != 0, GetLastError().into())?;
        let me = GetModuleHandleW(core::ptr::null());
        c.eq(e.module as u64, me)?;
        c.eq(e.base as u64, me)?;
        c.ok(e.base_size >= 0x1000, e.base_size.into())?;
        let exe = wide("kernel32_misc_test.exe");
        c.ok(e.name[..23] == exe[..23], e.name[0].into())?;
        c.ok(e.path[0] == u16::from(b'C') && e.path[2] == u16::from(b'\\'), e.path[0].into())?;
        let k32 = wide("kernel32.dll");
        let mut seen = false;
        let mut n = 1;
        while Module32NextW(snapshot, &mut e) != 0 {
            seen |= e.name[..13].iter().map(|&u| u | 0x20).eq(k32[..13].iter().map(|&u| u | 0x20));
            n += 1;
        }
        c.eq(GetLastError().into(), 18)?; // ERROR_NO_MORE_FILES
        c.ok(seen && n >= 3, n)?;
        // The same snapshot through the ANSI functions.
        c.eq(size_of::<ModuleEntryA>() as u64, 568)?;
        let mut a: ModuleEntryA = core::mem::zeroed();
        a.size = 8;
        c.eq(Module32First(snapshot, &mut a) as u64, 0)?;
        c.eq(GetLastError().into(), 24)?; // ERROR_BAD_LENGTH
        a.size = 568;
        c.ok(Module32First(snapshot, &mut a) != 0, GetLastError().into())?;
        c.eq(a.module as u64, me)?;
        c.eq(a.base as u64, me)?;
        c.ok(&a.name[..23] == b"kernel32_misc_test.exe\0", a.name[0].into())?;
        c.ok(a.path[0] == b'C' && a.path[2] == b'\\', a.path[0].into())?;
        let mut m = 1;
        while Module32Next(snapshot, &mut a) != 0 {
            m += 1;
        }
        c.eq(GetLastError().into(), 18)?; // ERROR_NO_MORE_FILES
        c.eq(m, n)?;
        c.ok(CloseHandle(snapshot) != 0, 0)?;

        // SetThreadExecutionState: the previous state (ES_CONTINUOUS keeps
        // the new one until changed).
        const ES_CONTINUOUS: u32 = 0x8000_0000;
        const ES_SYSTEM_REQUIRED: u32 = 0x1;
        c.ok(SetThreadExecutionState(ES_CONTINUOUS | ES_SYSTEM_REQUIRED) != 0, 0)?;
        c.eq(
            SetThreadExecutionState(ES_CONTINUOUS).into(),
            (ES_CONTINUOUS | ES_SYSTEM_REQUIRED).into(),
        )?;
    }
    Ok(())
}

/// A NUL-terminated UTF-16 copy of an ASCII string.
fn wide(s: &str) -> [u16; 64] {
    let mut b = [0u16; 64];
    for (d, ch) in b.iter_mut().zip(s.bytes()) {
        *d = ch.into();
    }
    b
}

#[unsafe(no_mangle)]
pub extern "C" fn mainCRTStartup() -> ! {
    let code = match run() {
        Ok(()) => {
            out(b"kernel32_misc_test: ok\r\n");
            0
        }
        Err(id) => id,
    };
    // SAFETY: ends the process.
    unsafe { ExitProcess(code) }
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    // SAFETY: ends the process.
    unsafe { ExitProcess(0xdead) }
}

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
    out(&b[..8 + len]);
}

/// A pointer-sized field of the current thread's TEB (x64: `gs:[offset]`;
/// ARM64: x18 is the TEB).
fn teb_field(offset: usize) -> usize {
    let v: usize;
    // SAFETY: the TEB is mapped for the thread's life; `offset` is one of
    // its pointer-sized fields.
    #[cfg(target_arch = "x86_64")]
    unsafe {
        core::arch::asm!("mov {}, gs:[{}]", out(reg) v, in(reg) offset, options(nostack, readonly))
    };
    // SAFETY: as above (x18 holds the TEB on ARM64 Windows).
    #[cfg(target_arch = "aarch64")]
    unsafe {
        core::arch::asm!("ldr {}, [x18, {}]", out(reg) v, in(reg) offset, options(nostack, readonly))
    };
    v
}
