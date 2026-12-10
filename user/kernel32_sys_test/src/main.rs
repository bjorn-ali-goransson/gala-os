//! More of kernel32, the process-level functions the Go runtime calls at
//! startup, with the results real Windows gives when standard output is
//! redirected (as `run-all.ps1` runs it, and as gala's serial console is):
//! console mode fails with ERROR_INVALID_HANDLE, and WriteConsoleW (unless
//! the handle is a character device: gala's serial console) fails with
//! ERROR_INVALID_FUNCTION on a pipe and ERROR_INVALID_HANDLE on a file
//! (also on a pipe and a file made here, and WriteConsoleA the same);
//! error modes,
//! WER flags, priority boost and console control handlers are kept;
//! GetSystemInfo, GetSystemDirectoryA, GetProcessAffinityMask,
//! GetEnvironmentStringsW, CreateEventA, LoadLibraryW/LoadLibraryExW (with
//! LOAD_LIBRARY_SEARCH_SYSTEM32, with every LOAD_LIBRARY_SEARCH_* flag and
//! LOAD_LIBRARY_REQUIRE_SIGNED_TARGET as Office loads its own DLLs; a path
//! with forward slashes), DuplicateHandle (also through a process
//! handle, which needs PROCESS_DUP_HANDLE), VirtualQuery,
//! WaitForMultipleObjects and SwitchToThread; GetSystemTimeAsFileTime
//! (KUSER_SHARED_DATA's tick-updated SystemTime) and the precise time.
//! Prints `kernel32_sys_test:
//! ok` or exits with the number of the failing check.

#![no_std]
#![no_main]

use core::ffi::c_void;

type Bool = i32;
type Handle = *mut c_void;
const INVALID_HANDLE_VALUE: Handle = usize::MAX as Handle;

#[repr(C)]
#[derive(Default)]
struct SystemInfo {
    processor_architecture: u16,
    reserved: u16,
    page_size: u32,
    minimum_application_address: usize,
    maximum_application_address: usize,
    active_processor_mask: usize,
    number_of_processors: u32,
    processor_type: u32,
    allocation_granularity: u32,
    processor_level: u16,
    processor_revision: u16,
}

#[repr(C)]
#[derive(Default)]
struct MemoryBasicInformation {
    base_address: usize,
    allocation_base: usize,
    allocation_protect: u32,
    partition_id: u16,
    region_size: usize,
    state: u32,
    protect: u32,
    kind: u32,
}

#[link(name = "kernel32", kind = "raw-dylib")]
unsafe extern "system" {
    fn GetSystemTimeAsFileTime(time: *mut u64);
    fn GetSystemTimePreciseAsFileTime(time: *mut u64);
    fn GetStdHandle(which: u32) -> Handle;
    fn WriteFile(h: Handle, buf: *const u8, len: u32, written: *mut u32, ov: *mut c_void) -> Bool;
    fn GetConsoleMode(h: Handle, mode: *mut u32) -> Bool;
    fn WriteConsoleA(
        h: Handle,
        buf: *const u8,
        len: u32,
        written: *mut u32,
        reserved: *mut c_void,
    ) -> Bool;
    fn WriteConsoleW(
        h: Handle,
        buf: *const u16,
        len: u32,
        written: *mut u32,
        reserved: *mut c_void,
    ) -> Bool;
    fn GetLastError() -> u32;
    fn OpenProcess(access: u32, inherit: Bool, id: u32) -> Handle;
    fn GetCurrentProcessId() -> u32;
    fn SetLastError(code: u32);
    fn SetErrorMode(mode: u32) -> u32;
    fn GetErrorMode() -> u32;
    fn WerSetFlags(flags: u32) -> i32;
    fn WerGetFlags(process: Handle, flags: *mut u32) -> i32;
    fn SetProcessPriorityBoost(process: Handle, disable: Bool) -> Bool;
    fn SetConsoleCtrlHandler(handler: Option<extern "system" fn(u32) -> Bool>, add: Bool) -> Bool;
    fn GetCurrentProcess() -> Handle;
    fn GetSystemInfo(info: *mut SystemInfo);
    fn GetSystemDirectoryA(buf: *mut u8, len: u32) -> u32;
    fn GetProcessAffinityMask(
        process: Handle,
        process_mask: *mut usize,
        system_mask: *mut usize,
    ) -> Bool;
    fn GetEnvironmentStringsW() -> *mut u16;
    fn FreeEnvironmentStringsW(block: *mut u16) -> Bool;
    fn CreateEventA(attrs: *mut c_void, manual: Bool, initial: Bool, name: *const u8) -> Handle;
    fn WaitForSingleObject(h: Handle, ms: u32) -> u32;
    fn WaitForMultipleObjects(count: u32, handles: *const Handle, all: Bool, ms: u32) -> u32;
    fn SetEvent(h: Handle) -> Bool;
    fn CloseHandle(h: Handle) -> Bool;
    fn LoadLibraryW(name: *const u16) -> Handle;
    fn LoadLibraryExW(name: *const u16, file: Handle, flags: u32) -> Handle;
    fn FreeLibrary(module: Handle) -> Bool;
    fn DuplicateHandle(
        source_process: Handle,
        source: Handle,
        target_process: Handle,
        target: *mut Handle,
        access: u32,
        inherit: Bool,
        options: u32,
    ) -> Bool;
    fn VirtualAlloc(addr: *mut c_void, size: usize, kind: u32, protect: u32) -> *mut c_void;
    fn VirtualFree(addr: *mut c_void, size: usize, kind: u32) -> Bool;
    fn VirtualQuery(addr: *const c_void, info: *mut MemoryBasicInformation, len: usize) -> usize;
    fn SwitchToThread() -> Bool;
    fn GetFileType(h: Handle) -> u32;
    fn GetModuleFileNameW(module: Handle, buf: *mut u16, len: u32) -> u32;
    fn CreatePipe(read: *mut Handle, write: *mut Handle, sa: *const c_void, size: u32) -> Bool;
    fn GetTempPathW(n: u32, buf: *mut u16) -> u32;
    fn CreateFileW(
        name: *const u16,
        access: u32,
        share: u32,
        sa: *const c_void,
        disposition: u32,
        flags: u32,
        template: Handle,
    ) -> Handle;
    fn GetCommandLineW() -> *const u16;
    fn ExitProcess(code: u32) -> !;
}

#[link(name = "ntdll", kind = "raw-dylib")]
unsafe extern "system" {
    fn RtlGetVersion(info: *mut u32) -> u32;
    fn RtlGetCurrentPeb() -> usize;
    fn RtlGetDeviceFamilyInfoEnum(uap_info: *mut u64, family: *mut u32, form: *mut u32);
}

// C helpers the compiler calls; ntdll exports them (on Windows too).
#[allow(dead_code)]
#[link(name = "ntdll", kind = "raw-dylib")]
unsafe extern "C" {
    fn memcpy(dst: *mut u8, src: *const u8, n: usize) -> *mut u8;
    fn memset(dst: *mut u8, value: i32, n: usize) -> *mut u8;
    fn memcmp(a: *const u8, b: *const u8, n: usize) -> i32;
}

/// MSVC's marker that floating point is used (referenced by codegen).
#[unsafe(no_mangle)]
pub static _fltused: i32 = 0;

/// Referenced by the MSVC target's unwind tables; panics abort here.
#[unsafe(no_mangle)]
pub extern "C" fn __CxxFrameHandler3() -> ! {
    // SAFETY: ends the process.
    unsafe { ExitProcess(0xdeac) }
}

const PROCESS_DUP_HANDLE: u32 = 0x40;
const ERROR_ACCESS_DENIED: u32 = 5;
const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
const STD_OUTPUT_HANDLE: u32 = -11i32 as u32;
const ERROR_INVALID_HANDLE: u32 = 6;
const ERROR_INVALID_FUNCTION: u32 = 1;
const ERROR_MOD_NOT_FOUND: u32 = 126;
const WAIT_TIMEOUT: u32 = 258;
const LOAD_LIBRARY_SEARCH_SYSTEM32: u32 = 0x800;
/// Every LOAD_LIBRARY_SEARCH_* flag: the DLL's own directory, the
/// application's, LdrAddDllDirectory's, System32 and the default set.
const LOAD_LIBRARY_SEARCH_FLAGS: u32 = 0x1f00;
const LOAD_LIBRARY_REQUIRE_SIGNED_TARGET: u32 = 0x80;

/// UTF-16 for an ASCII literal, NUL-terminated.
macro_rules! w {
    ($s:literal) => {{
        const S: &str = concat!($s, "\0");
        const N: usize = S.len();
        const W: [u16; N] = {
            let b = S.as_bytes();
            let mut w = [0u16; N];
            let mut i = 0;
            while i < N {
                w[i] = b[i] as u16;
                i += 1;
            }
            w
        };
        W.as_ptr()
    }};
}

fn out(text: &[u8]) {
    let mut written = 0;
    // SAFETY: valid buffer and output pointer.
    unsafe {
        WriteFile(
            GetStdHandle(STD_OUTPUT_HANDLE),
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

struct Checks(u32);

impl Checks {
    #[track_caller]
    fn ok(&mut self, cond: bool, got: u64) -> Result<(), u32> {
        self.0 += 1;
        if cond {
            return Ok(());
        }
        out(b"kernel32_sys_test: check ");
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

extern "system" fn ctrl_handler(_: u32) -> Bool {
    0
}

fn run() -> Result<(), u32> {
    let mut c = Checks(0);
    // SAFETY: documented kernel32 functions with valid arguments (or
    // deliberately rejected ones).
    unsafe {
        // Redirected output is not a console.
        let stdout = GetStdHandle(STD_OUTPUT_HANDLE);
        let mut mode = 0;
        SetLastError(0);
        c.eq(GetConsoleMode(stdout, &mut mode) as u64, 0)?;
        c.eq(GetLastError().into(), ERROR_INVALID_HANDLE.into())?;
        // WriteConsoleW fails on redirected output: ERROR_INVALID_FUNCTION
        // on a pipe, ERROR_INVALID_HANDLE on a file (what Windows gives).
        // gala's serial console is a character device, which it writes to.
        let kind = GetFileType(stdout);
        if kind != 2 {
            let mut written = 0;
            SetLastError(0);
            c.eq(WriteConsoleW(stdout, w!("x"), 1, &mut written, core::ptr::null_mut()) as u64, 0)?;
            let expected = if kind == 3 { ERROR_INVALID_FUNCTION } else { ERROR_INVALID_HANDLE };
            c.eq(GetLastError().into(), expected.into())?;
        }
        // The same on handles made here, whatever standard output is.
        let (mut read, mut write) = (0 as Handle, 0 as Handle);
        c.ok(CreatePipe(&mut read, &mut write, core::ptr::null(), 0) != 0, GetLastError().into())?;
        let mut written = 0;
        SetLastError(0);
        c.eq(WriteConsoleW(write, w!("x"), 1, &mut written, core::ptr::null_mut()) as u64, 0)?;
        c.eq(GetLastError().into(), ERROR_INVALID_FUNCTION.into())?;
        // WriteConsoleA: the same (the error follows the handle's type).
        SetLastError(0);
        c.eq(
            WriteConsoleA(write, b"x".as_ptr(), 1, &mut written, core::ptr::null_mut()) as u64,
            0,
        )?;
        c.eq(GetLastError().into(), ERROR_INVALID_FUNCTION.into())?;
        CloseHandle(read);
        CloseHandle(write);
        let mut path = [0u16; 300];
        let n = GetTempPathW(260, path.as_mut_ptr()) as usize;
        c.ok(n > 0 && n < 260, GetLastError().into())?;
        for (i, ch) in "gala_wc.tmp\0".encode_utf16().enumerate() {
            path[n + i] = ch;
        }
        // FILE_FLAG_DELETE_ON_CLOSE: nothing is left behind.
        let file = CreateFileW(
            path.as_ptr(),
            0x4000_0000,
            0,
            core::ptr::null(),
            2,
            0x0400_0000,
            0 as Handle,
        );
        c.ok(file != INVALID_HANDLE_VALUE, GetLastError().into())?;
        SetLastError(0);
        c.eq(WriteConsoleW(file, w!("x"), 1, &mut written, core::ptr::null_mut()) as u64, 0)?;
        c.eq(GetLastError().into(), ERROR_INVALID_HANDLE.into())?;
        SetLastError(0);
        c.eq(WriteConsoleA(file, b"x".as_ptr(), 1, &mut written, core::ptr::null_mut()) as u64, 0)?;
        c.eq(GetLastError().into(), ERROR_INVALID_HANDLE.into())?;
        CloseHandle(file);

        // Process settings that are kept.
        let old = SetErrorMode(0x8003);
        c.eq(GetErrorMode().into(), 0x8003)?;
        c.eq(SetErrorMode(old).into(), 0x8003)?;
        c.eq(WerSetFlags(0x20) as u64, 0)?; // WER_FAULT_REPORTING_NO_UI
        let mut flags = 0;
        c.eq(WerGetFlags(GetCurrentProcess(), &mut flags) as u64, 0)?;
        c.ok(flags & 0x20 != 0, flags.into())?;
        c.ok(SetProcessPriorityBoost(GetCurrentProcess(), 1) != 0, 0)?;
        c.ok(SetConsoleCtrlHandler(Some(ctrl_handler), 1) != 0, 0)?;

        // System information.
        let mut info = SystemInfo::default();
        GetSystemInfo(&mut info);
        let cpus = core::ptr::read_volatile(0x7ffe_03c0 as *const u32); // KUSER ActiveProcessorCount
        // PROCESSOR_ARCHITECTURE_AMD64 (9), ARM64's (12).
        let arch = if cfg!(target_arch = "aarch64") { 12 } else { 9 };
        c.eq(info.processor_architecture.into(), arch)?;
        c.eq(info.page_size.into(), 4096)?;
        c.eq(info.allocation_granularity.into(), 0x10000)?;
        c.eq(info.minimum_application_address as u64, 0x10000)?;
        c.eq(info.number_of_processors.into(), cpus.into())?;
        c.eq(info.active_processor_mask.count_ones().into(), cpus.into())?;
        let mut dir = [0u8; 64];
        let n = GetSystemDirectoryA(dir.as_mut_ptr(), dir.len() as u32) as usize;
        let suffix = b":\\windows\\system32";
        let ends = n >= suffix.len() && dir[n - suffix.len()..n].eq_ignore_ascii_case(suffix);
        c.ok(n > 9 && dir[n] == 0 && ends, n as u64)?;
        let (mut process_mask, mut system_mask) = (0usize, 0usize);
        c.ok(
            GetProcessAffinityMask(GetCurrentProcess(), &mut process_mask, &mut system_mask) != 0,
            0,
        )?;
        c.eq(process_mask as u64, system_mask as u64)?;
        c.eq(process_mask.count_ones().into(), cpus.into())?;

        // The environment block: NAME=value strings, an empty one ends it.
        let env = GetEnvironmentStringsW();
        c.ok(!env.is_null(), 0)?;
        let (mut i, mut found, mut strings) = (0, false, 0);
        loop {
            let start = i;
            while *env.add(i) != 0 {
                i += 1;
            }
            if i == start {
                break;
            }
            strings += 1;
            let s = core::slice::from_raw_parts(env.add(start), i - start);
            let key = b"systemroot=";
            if s.len() > key.len()
                && s[..key.len()]
                    .iter()
                    .zip(key)
                    .all(|(&a, &b)| (a as u8).to_ascii_lowercase() == b)
            {
                found = true;
            }
            i += 1;
        }
        c.ok(found && strings > 1, strings)?;
        c.ok(FreeEnvironmentStringsW(env) != 0, 0)?;

        // CreateEventA: an auto-reset event, initially signaled.
        let e = CreateEventA(core::ptr::null_mut(), 0, 1, core::ptr::null());
        c.ok(!e.is_null(), 0)?;
        c.eq(WaitForSingleObject(e, 0).into(), 0)?;
        c.eq(WaitForSingleObject(e, 0).into(), WAIT_TIMEOUT.into())?;

        // WaitForMultipleObjects: any (index of the signaled one), all.
        let e2 = CreateEventA(core::ptr::null_mut(), 1, 0, core::ptr::null());
        let both = [e, e2];
        c.eq(WaitForMultipleObjects(2, both.as_ptr(), 0, 0).into(), WAIT_TIMEOUT.into())?;
        SetEvent(e2);
        c.eq(WaitForMultipleObjects(2, both.as_ptr(), 0, 0).into(), 1)?;
        c.eq(WaitForMultipleObjects(2, both.as_ptr(), 1, 0).into(), WAIT_TIMEOUT.into())?;
        SetEvent(e);
        c.eq(WaitForMultipleObjects(2, both.as_ptr(), 1, 0).into(), 0)?;

        // DuplicateHandle (DUPLICATE_SAME_ACCESS): a second, working handle.
        let mut dup = core::ptr::null_mut();
        c.ok(
            DuplicateHandle(GetCurrentProcess(), e2, GetCurrentProcess(), &mut dup, 0, 0, 2) != 0,
            0,
        )?;
        c.ok(!dup.is_null() && dup != e2, dup as u64)?;
        c.eq(WaitForSingleObject(dup, 0).into(), 0)?; // e2 is manual-reset, still set
        // Through a real process handle: it needs PROCESS_DUP_HANDLE.
        let me = OpenProcess(PROCESS_DUP_HANDLE, 0, GetCurrentProcessId());
        c.ok(!me.is_null(), GetLastError().into())?;
        let mut dup2 = core::ptr::null_mut();
        c.ok(DuplicateHandle(me, e2, me, &mut dup2, 0, 0, 2) != 0, GetLastError().into())?;
        c.eq(WaitForSingleObject(dup2, 0).into(), 0)?;
        let limited = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, GetCurrentProcessId());
        c.ok(!limited.is_null(), GetLastError().into())?;
        let mut dup3 = core::ptr::null_mut();
        c.eq(DuplicateHandle(limited, e2, me, &mut dup3, 0, 0, 2) as u64, 0)?;
        c.eq(GetLastError().into(), ERROR_ACCESS_DENIED.into())?;
        for h in [me, limited, dup2] {
            c.ok(CloseHandle(h) != 0, h as u64)?;
        }
        for h in [e, e2, dup] {
            c.ok(CloseHandle(h) != 0, h as u64)?;
        }

        // LoadLibraryW, and LoadLibraryExW searching System32 only.
        // By a full path with forward slashes first (PostgreSQL loads its
        // modules so), then by name: the same module.
        // The DLL next to this program (C:\gala on gala, user\bin on
        // Windows), its path written with forward slashes.
        let mut path = [0u16; 300];
        let n = GetModuleFileNameW(core::ptr::null_mut(), path.as_mut_ptr(), 260) as usize;
        c.ok(n > 0 && n < 260, GetLastError().into())?;
        let dir = path[..n].iter().rposition(|&ch| ch == u16::from(b'\\')).map_or(0, |i| i + 1);
        for ch in &mut path[..dir] {
            if *ch == u16::from(b'\\') {
                *ch = u16::from(b'/');
            }
        }
        for (i, ch) in "testdll.dll\0".encode_utf16().enumerate() {
            path[dir + i] = ch;
        }
        let by_path = LoadLibraryW(path.as_ptr());
        c.ok(!by_path.is_null(), GetLastError().into())?;
        let dll = LoadLibraryW(w!("testdll.dll"));
        c.ok(dll == by_path, 0)?;
        c.ok(FreeLibrary(by_path) != 0, 0)?;
        c.ok(FreeLibrary(dll) != 0, 0)?;
        let k32 =
            LoadLibraryExW(w!("kernel32.dll"), core::ptr::null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32);
        c.ok(!k32.is_null(), 0)?;
        SetLastError(0);
        c.ok(
            LoadLibraryExW(w!("testdll.dll"), core::ptr::null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32)
                .is_null(),
            0,
        )?;
        c.eq(GetLastError().into(), ERROR_MOD_NOT_FOUND.into())?;

        // LOAD_LIBRARY_REQUIRE_SIGNED_TARGET, with the whole search set:
        // the flags Office loads its own DLLs with. Windows takes the
        // flag and gives the module already loaded. An unsigned target
        // is ERROR_INVALID_IMAGE_HASH there, which gala's loader --
        // which verifies no signature (ROADMAP OF) -- cannot answer, so
        // it is measured and not asked for here.
        let signed = LoadLibraryExW(
            w!("kernel32.dll"),
            core::ptr::null_mut(),
            LOAD_LIBRARY_REQUIRE_SIGNED_TARGET | LOAD_LIBRARY_SEARCH_FLAGS,
        );
        c.eq(signed as u64, k32 as u64)?;
        c.ok(FreeLibrary(signed) != 0, 0)?;

        // VirtualQuery, for each of the three answers an address has:
        // committed, reserved and free. What a crash report says about
        // a faulting address is read out of this
        // (nt::crashreport::Region), so the difference between the
        // three is a contract and not a detail.
        let p = VirtualAlloc(core::ptr::null_mut(), 0x10000, 0x3000, 4);
        let mut mbi = MemoryBasicInformation::default();
        let size = core::mem::size_of::<MemoryBasicInformation>();
        c.eq(VirtualQuery(p, &mut mbi, size) as u64, size as u64)?;
        c.eq(mbi.base_address as u64, p as u64)?;
        c.eq(mbi.allocation_base as u64, p as u64)?;
        c.eq(mbi.region_size as u64, 0x10000)?;
        c.eq(mbi.state.into(), 0x1000)?; // MEM_COMMIT
        c.eq(mbi.protect.into(), 4)?;
        c.eq(mbi.allocation_protect.into(), 4)?;
        c.eq(mbi.kind.into(), 0x20000)?; // MEM_PRIVATE
        VirtualFree(p, 0, 0x8000);

        // A reservation with nothing committed in it reports no
        // protection at all -- 0, not the protection it was reserved
        // for, which stays in allocation_protect (measured on the
        // pinned build). Nothing is mapped at such a page, so a
        // protection for it would say a write could be allowed there.
        let r = VirtualAlloc(core::ptr::null_mut(), 0x10000, 0x2000, 4); // MEM_RESERVE
        c.eq(VirtualQuery(r, &mut mbi, size) as u64, size as u64)?;
        c.eq(mbi.state.into(), 0x2000)?; // MEM_RESERVE
        c.eq(mbi.protect.into(), 0)?;
        c.eq(mbi.allocation_protect.into(), 4)?;
        c.eq(mbi.kind.into(), 0x20000)?; // MEM_PRIVATE
        // Released, the same address is free again: no allocation base,
        // no type, and PAGE_NOACCESS for a page that is not there.
        VirtualFree(r, 0, 0x8000);
        c.eq(VirtualQuery(r, &mut mbi, size) as u64, size as u64)?;
        c.eq(mbi.state.into(), 0x10000)?; // MEM_FREE
        c.eq(mbi.protect.into(), 1)?; // PAGE_NOACCESS
        c.eq(mbi.allocation_base as u64, 0)?;
        c.eq(mbi.allocation_protect.into(), 0)?;
        c.eq(mbi.kind.into(), 0)?;

        SwitchToThread();

        // GetCommandLineW: the PEB's command line, NUL-terminated, naming
        // this program.
        let line = GetCommandLineW();
        let peb = teb_field(0x60);
        let params = *((peb + 0x20) as *const usize);
        c.eq(line as u64, *((params + 0x78) as *const u64))?;
        let len = usize::from(*((params + 0x70) as *const u16)) / 2;
        c.eq((*line.add(len)).into(), 0)?;
        let text = core::slice::from_raw_parts(line, len);
        let name = b"kernel32_sys_test";
        c.ok(
            text.windows(name.len())
                .any(|w| w.iter().zip(name).all(|(&a, &b)| (a as u8).to_ascii_lowercase() == b)),
            len as u64,
        )?;

        // GetFileType: standard output is a character device, pipe or file
        // depending on where it goes (gala: the console, a character
        // device); a bad handle is FILE_TYPE_UNKNOWN with
        // ERROR_INVALID_HANDLE.
        let kind = GetFileType(stdout);
        c.ok((1..=3).contains(&kind), kind.into())?;
        SetLastError(0);
        c.eq(GetFileType(0x1234 as Handle).into(), 0)?;
        c.eq(GetLastError().into(), ERROR_INVALID_HANDLE.into())?;

        // ntdll: RtlGetVersion (OSVERSIONINFOW: size, major, minor, build,
        // platform, CSD string) agrees with KUSER_SHARED_DATA; the PEB.
        let mut version = [0u32; 69]; // 276 bytes
        version[0] = 276;
        c.eq(RtlGetVersion(version.as_mut_ptr()).into(), 0)?;
        c.eq(version[1].into(), 10)?;
        c.eq(version[2].into(), 0)?;
        c.eq(version[3].into(), core::ptr::read_volatile(0x7ffe_0260 as *const u32).into())?;
        c.eq(version[4].into(), 2)?; // VER_PLATFORM_WIN32_NT
        // RtlGetDeviceFamilyInfoEnum: the same version in 16-bit fields
        // (major highest), the desktop family (3); outputs optional.
        let (mut uap, mut family) = (0u64, 0u32);
        RtlGetDeviceFamilyInfoEnum(&mut uap, &mut family, core::ptr::null_mut());
        c.eq(uap >> 48, 10)?;
        c.eq((uap >> 32) & 0xffff, 0)?;
        c.eq((uap >> 16) & 0xffff, u64::from(version[3]))?;
        c.eq(family.into(), 3)?;
        let peb = teb_field(0x60);
        c.eq(RtlGetCurrentPeb() as u64, peb as u64)?;

        // GetSystemTimeAsFileTime is KUSER_SHARED_DATA's SystemTime
        // (+0x14, updated each clock tick); the precise time is at least it.
        // Its value lies between the field's reads before and after it
        // (equal to both when no tick came between), however many ticks
        // passed while the thread was paused in between.
        let kuser_time = || {
            let p = 0x7ffe_0014 as *const u32;
            loop {
                let high1 = core::ptr::read_volatile(p.add(1));
                let low = core::ptr::read_volatile(p);
                if core::ptr::read_volatile(p.add(2)) == high1 {
                    return (u64::from(high1) << 32) | u64::from(low);
                }
            }
        };
        for _ in 0..100 {
            let before = kuser_time();
            let mut t = 0;
            GetSystemTimeAsFileTime(&mut t);
            let after = kuser_time();
            c.ok(before <= t && t <= after, t)?;
            let mut precise = 0;
            GetSystemTimePreciseAsFileTime(&mut precise);
            c.ok(precise >= t, precise)?;
        }
    }
    Ok(())
}

#[unsafe(no_mangle)]
pub extern "C" fn mainCRTStartup() -> ! {
    let code = match run() {
        Ok(()) => {
            out(b"kernel32_sys_test: ok\r\n");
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
