//! kernel32.dll basics, as a normal Windows program uses them (imported,
//! bound by the loader): kernelbase.dll loaded with kernel32 (PEB.Ldr's
//! load order the program, ntdll, kernel32, kernelbase; kernelbase
//! initialized before kernel32; GetModuleHandle and GetProcAddress find
//! it and its SetThreadDescription/GetThreadDescription), console output, last-error, process and thread
//! ids, virtual memory, events and waits, sleeping and tick counts, the
//! performance counter, LoadLibrary/GetProcAddress/FreeLibrary,
//! GetModuleHandleW/A/ExW (a loaded module's base, and NULL with
//! ERROR_MOD_NOT_FOUND for one that is not loaded), the module graph a
//! program reads that way (advapi32, oleaut32 and msi import rpcrt4, so
//! loading one of them maps rpcrt4 too),
//! SetDllDirectoryW/GetDllDirectoryW (a copy of testdll2.dll in %TEMP%),
//! which names kernel32 and kernelbase each export (`export_split`: the
//! PathCch, address-wait and interrupt-time functions are kernelbase's
//! alone, MapUserPhysicalPagesScatter kernel32's, FlsGetValue2 and
//! TlsGetValue2 one function behind both), and ExitProcess. Expected results, last-error codes included, are those of
//! real Windows (its kernel32); on gala the test runs against gala's own
//! kernel32.dll. Prints `kernel32_test: ok` and ends with ExitProcess(0),
//! or exits with the number of the failing check.

#![no_std]
#![no_main]

use core::ffi::{CStr, c_void};

mod export_split;

type Bool = i32;
type Handle = *mut c_void;

#[link(name = "kernel32", kind = "raw-dylib")]
unsafe extern "system" {
    fn GetStdHandle(which: u32) -> Handle;
    fn WriteFile(h: Handle, buf: *const u8, len: u32, written: *mut u32, ov: *mut c_void) -> Bool;
    fn GetLastError() -> u32;
    fn SetLastError(code: u32);
    fn GetCurrentProcessId() -> u32;
    fn GetCurrentThreadId() -> u32;
    fn VirtualAlloc(addr: *mut c_void, size: usize, kind: u32, protect: u32) -> *mut c_void;
    fn VirtualFree(addr: *mut c_void, size: usize, kind: u32) -> Bool;
    fn CreateEventW(attrs: *mut c_void, manual: Bool, initial: Bool, name: *const u16) -> Handle;
    fn SetEvent(h: Handle) -> Bool;
    fn WaitForSingleObject(h: Handle, ms: u32) -> u32;
    fn CloseHandle(h: Handle) -> Bool;
    fn Sleep(ms: u32);
    fn GetTickCount64() -> u64;
    fn QueryPerformanceCounter(count: *mut i64) -> Bool;
    fn QueryPerformanceFrequency(freq: *mut i64) -> Bool;
    fn LoadLibraryA(name: *const u8) -> Handle;
    fn GetModuleHandleW(name: *const u16) -> Handle;
    fn GetModuleHandleA(name: *const u8) -> Handle;
    fn GetModuleHandleExW(flags: u32, name: *const u16, module: *mut Handle) -> Bool;
    fn GetProcAddress(module: Handle, name: *const u8) -> *mut c_void;
    fn FreeLibrary(module: Handle) -> Bool;
    fn SetDllDirectoryW(dir: *const u16) -> Bool;
    fn GetDllDirectoryW(size: u32, buffer: *mut u16) -> u32;
    fn GetModuleFileNameW(module: Handle, buf: *mut u16, size: u32) -> u32;
    fn GetTempPathW(size: u32, buf: *mut u16) -> u32;
    fn CreateDirectoryW(path: *const u16, attrs: *mut c_void) -> Bool;
    fn CopyFileW(from: *const u16, to: *const u16, fail_if_exists: Bool) -> Bool;
    fn DeleteFileW(path: *const u16) -> Bool;
    fn GetFileAttributesW(path: *const u16) -> u32;
    fn RemoveDirectoryW(path: *const u16) -> Bool;
    fn ExitProcess(code: u32) -> !;
    fn LocalFree(mem: *mut c_void) -> *mut c_void;
}

// The loader lock, held while PEB.Ldr's lists are read (Windows' loader
// has threads of its own that change them under it).
#[link(name = "ntdll", kind = "raw-dylib")]
unsafe extern "system" {
    fn LdrLockLoaderLock(flags: u32, disposition: *mut u32, cookie: *mut usize) -> u32;
    fn LdrUnlockLoaderLock(flags: u32, cookie: usize) -> u32;
}

/// SetThreadDescription(hThread, lpThreadDescription) -> HRESULT.
type SetDescription = unsafe extern "system" fn(Handle, *const u16) -> i32;
/// GetThreadDescription(hThread, ppszThreadDescription) -> HRESULT.
type GetDescription = unsafe extern "system" fn(Handle, *mut *mut u16) -> i32;

// What the compiler's code calls (path buffers are copied and zeroed):
// ntdll's exports, as other tests take them.
#[allow(dead_code)]
#[link(name = "ntdll", kind = "raw-dylib")]
unsafe extern "C" {
    fn memcpy(dst: *mut u8, src: *const u8, n: usize) -> *mut u8;
    fn __chkstk();
    fn memset(dst: *mut u8, value: i32, n: usize) -> *mut u8;
    fn memcmp(a: *const u8, b: *const u8, n: usize) -> i32;
}

#[unsafe(no_mangle)]
pub static _fltused: i32 = 0;

#[unsafe(no_mangle)]
pub extern "C" fn __CxxFrameHandler3() -> ! {
    // SAFETY: ends the process.
    unsafe { ExitProcess(0xdeac) }
}

const STD_OUTPUT_HANDLE: u32 = -11i32 as u32;
const MEM_COMMIT: u32 = 0x1000;
const MEM_RESERVE: u32 = 0x2000;
const MEM_RELEASE: u32 = 0x8000;
const PAGE_READWRITE: u32 = 0x04;
const WAIT_OBJECT_0: u32 = 0;
const WAIT_TIMEOUT: u32 = 258;
const ERROR_INVALID_HANDLE: u32 = 6;
const ERROR_MOD_NOT_FOUND: u32 = 126;
const ERROR_PROC_NOT_FOUND: u32 = 127;
const ERROR_INVALID_ADDRESS: u32 = 487;

fn teb_u32(offset: usize) -> u32 {
    teb_field(offset) as u32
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
        out(b"kernel32_test: check ");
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

type Add = extern "C" fn(u64, u64) -> u64;

fn run() -> Result<(), u32> {
    let mut c = Checks(0);
    // SAFETY: plain calls of documented kernel32 functions with valid
    // arguments (or deliberately invalid handles/names, which they reject).
    unsafe {
        // Console output and its byte count.
        let h = GetStdHandle(STD_OUTPUT_HANDLE);
        c.ok(!h.is_null(), 0)?;
        let text = b"kernel32_test: hello from kernel32\r\n";
        let mut written = 0;
        c.eq(
            WriteFile(h, text.as_ptr(), text.len() as u32, &mut written, core::ptr::null_mut())
                as u64,
            1,
        )?;
        c.eq(written.into(), text.len() as u64)?;

        // kernelbase.dll is in every process, as on Windows, where
        // kernel32 imports it: before anything loads it, a program that
        // imports kernel32 and ntdll has, in load order, itself, ntdll,
        // kernel32 and kernelbase, and in initialization order ntdll
        // first and kernelbase before kernel32. GetModuleHandle finds it
        // and GetProcAddress its exports: winpthreads (mingw) names its
        // threads with GetProcAddress(GetModuleHandleW(L"kernelbase.dll"),
        // "SetThreadDescription").
        let image = GetModuleHandleW(core::ptr::null()) as usize;
        let ntdll = GetModuleHandleW(wide("ntdll.dll").as_ptr()) as usize;
        let k32 = GetModuleHandleW(wide("kernel32.dll").as_ptr()) as usize;
        SetLastError(0);
        let kb = GetModuleHandleW(wide("kernelbase.dll").as_ptr()) as usize;
        c.ok(kb != 0, GetLastError().into())?;
        c.eq(GetModuleHandleA(c"KERNELBASE".as_ptr().cast()) as usize as u64, kb as u64)?;
        let (mut load, mut init) = ([0usize; 64], [0usize; 64]);
        let (mut disposition, mut cookie) = (0, 0);
        c.eq(LdrLockLoaderLock(0, &mut disposition, &mut cookie).into(), 0)?;
        let loads = ldr_bases(0x10, 0, &mut load);
        let inits = ldr_bases(0x30, 0x20, &mut init);
        c.eq(LdrUnlockLoaderLock(0, cookie).into(), 0)?;
        c.ok(loads >= 4, loads as u64)?;
        c.eq(load[0] as u64, image as u64)?;
        c.eq(load[1] as u64, ntdll as u64)?;
        c.eq(load[2] as u64, k32 as u64)?;
        c.eq(load[3] as u64, kb as u64)?;
        let at = |base: usize| init[..inits].iter().position(|&b| b == base);
        c.eq(init[0] as u64, ntdll as u64)?;
        c.ok(matches!((at(kb), at(k32)), (Some(b), Some(k)) if b < k), inits as u64)?;
        let set = GetProcAddress(kb as Handle, c"SetThreadDescription".as_ptr().cast());
        let get = GetProcAddress(kb as Handle, c"GetThreadDescription".as_ptr().cast());
        c.ok(!set.is_null() && !get.is_null(), 0)?;
        let set: SetDescription = core::mem::transmute(set);
        let get: GetDescription = core::mem::transmute(get);
        let this_thread = -2isize as Handle; // GetCurrentThread()
        // SUCCEEDED (Windows 11 25H2 answers HRESULT_FROM_NT(STATUS_SUCCESS),
        // 0x10000000, for both).
        let hr = set(this_thread, wide("k32 main").as_ptr());
        c.ok(hr >= 0, hr as u64)?;
        let mut name = core::ptr::null_mut();
        let hr = get(this_thread, &mut name);
        c.ok(hr >= 0, hr as u64)?;
        c.ok(!name.is_null(), 0)?;
        let want = wide("k32 main");
        c.ok((0..9).all(|i| *name.add(i) == want[i]), u64::from(*name))?;
        LocalFree(name.cast());

        // Last error lives in the TEB.
        SetLastError(1234);
        c.eq(GetLastError().into(), 1234)?;
        c.eq(teb_u32(0x68).into(), 1234)?;

        // Ids come from the TEB's ClientId.
        c.eq(GetCurrentProcessId().into(), teb_u32(0x40).into())?;
        c.eq(GetCurrentThreadId().into(), teb_u32(0x48).into())?;
        c.ok(GetCurrentProcessId() != 0 && GetCurrentThreadId() != 0, 0)?;

        // Virtual memory.
        let p =
            VirtualAlloc(core::ptr::null_mut(), 0x10000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        c.ok(!p.is_null(), 0)?;
        (p as *mut u64).write_volatile(0x1234);
        c.eq((p as *const u64).read_volatile(), 0x1234)?;
        c.eq(VirtualFree(p, 0, MEM_RELEASE) as u64, 1)?;
        SetLastError(0);
        c.eq(VirtualFree(p, 0, MEM_RELEASE) as u64, 0)?;
        c.eq(GetLastError().into(), ERROR_INVALID_ADDRESS.into())?;

        // Events and waits.
        let e = CreateEventW(core::ptr::null_mut(), 1, 0, core::ptr::null());
        c.ok(!e.is_null(), 0)?;
        c.eq(WaitForSingleObject(e, 0).into(), WAIT_TIMEOUT.into())?;
        c.eq(SetEvent(e) as u64, 1)?;
        c.eq(WaitForSingleObject(e, 1000).into(), WAIT_OBJECT_0.into())?;
        c.eq(CloseHandle(e) as u64, 1)?;
        SetLastError(0);
        c.eq(CloseHandle(0x1234 as Handle) as u64, 0)?;
        c.eq(GetLastError().into(), ERROR_INVALID_HANDLE.into())?;

        // Time.
        let t0 = GetTickCount64();
        Sleep(50);
        let t1 = GetTickCount64();
        c.ok(t1 >= t0 + 30 && t1 < t0 + 5000, t1 - t0)?;
        let (mut f, mut q0, mut q1) = (0i64, 0i64, 0i64);
        c.eq(QueryPerformanceFrequency(&mut f) as u64, 1)?;
        c.ok(f > 0, f as u64)?;
        c.eq(QueryPerformanceCounter(&mut q0) as u64, 1)?;
        Sleep(1);
        c.eq(QueryPerformanceCounter(&mut q1) as u64, 1)?;
        c.ok(q1 > q0, (q1 - q0) as u64)?;

        // Dynamic loading.
        let dll = LoadLibraryA(c"testdll.dll".as_ptr().cast());
        c.ok(!dll.is_null(), 0)?;
        let add = GetProcAddress(dll, c"gala_add".as_ptr().cast());
        c.ok(!add.is_null(), 0)?;
        c.eq(core::mem::transmute::<*mut c_void, Add>(add)(40, 2), 42)?;
        SetLastError(0);
        c.ok(GetProcAddress(dll, c"no_such_function".as_ptr().cast()).is_null(), 0)?;
        c.eq(GetLastError().into(), ERROR_PROC_NOT_FOUND.into())?;
        c.eq(FreeLibrary(dll) as u64, 1)?;
        // A null module is the executable (a failed LoadLibrary's result
        // passed on): this one exports nothing.
        SetLastError(0);
        c.ok(GetProcAddress(core::ptr::null_mut(), c"gala_add".as_ptr().cast()).is_null(), 0)?;
        c.eq(GetLastError().into(), ERROR_PROC_NOT_FOUND.into())?;
        SetLastError(0);
        c.ok(LoadLibraryA(c"no_such_dll.dll".as_ptr().cast()).is_null(), 0)?;
        c.eq(GetLastError().into(), ERROR_MOD_NOT_FOUND.into())?;

        // GetModuleHandle asks about a module already loaded and loads
        // nothing: a loaded one gives the same base LoadLibrary does,
        // and one that is not loaded gives NULL with the same
        // ERROR_MOD_NOT_FOUND (126) a failed load gives -- by name (W and
        // A) and through GetModuleHandleEx, which also writes a null
        // handle. (Under gala each miss leaves its name in the ledger,
        // `kernel32.dll!GetModuleHandle(<name>)`; Windows records
        // nothing, so only the answers are checked here.)
        let loaded = LoadLibraryA(c"kernel32.dll".as_ptr().cast());
        c.ok(!loaded.is_null(), 0)?;
        c.eq(GetModuleHandleW(wide("kernel32.dll").as_ptr()) as u64, loaded as u64)?;
        c.eq(FreeLibrary(loaded) as u64, 1)?;
        let absent = wide("no_such_module.dll");
        SetLastError(0);
        c.ok(GetModuleHandleW(absent.as_ptr()).is_null(), 0)?;
        c.eq(GetLastError().into(), ERROR_MOD_NOT_FOUND.into())?;
        SetLastError(0);
        c.ok(GetModuleHandleA(c"no_such_module.dll".as_ptr().cast()).is_null(), 0)?;
        c.eq(GetLastError().into(), ERROR_MOD_NOT_FOUND.into())?;
        let mut module: Handle = core::ptr::null_mut();
        SetLastError(0);
        c.eq(GetModuleHandleExW(0, absent.as_ptr(), &mut module) as u64, 0)?;
        c.ok(module.is_null(), 0)?;
        c.eq(GetLastError().into(), ERROR_MOD_NOT_FOUND.into())?;

        // Windows' module graph, which a program reads with
        // GetModuleHandle: advapi32.dll, oleaut32.dll, msi.dll and
        // combase.dll import rpcrt4.dll (their import tables, measured
        // on 26100), so rpcrt4 is mapped in every process that loads one
        // of them, before anything asks for its handle. Click-to-Run's
        // AppV ISV server asks exactly that way and gives up with
        // ERROR_MOD_NOT_FOUND (0x7e at `swrpcserver.cpp : 552`) when the
        // answer is NULL (ROADMAP OF), so which system DLL brings which
        // dependency is part of what a program sees.
        for name in [c"advapi32.dll", c"oleaut32.dll", c"msi.dll", c"combase.dll"] {
            SetLastError(0);
            let dll = LoadLibraryA(name.as_ptr().cast());
            c.ok(!dll.is_null(), GetLastError().into())?;
            c.ok(imports(dll as usize, b"rpcrt4.dll"), dll as u64)?;
        }
        c.ok(!GetModuleHandleW(wide("rpcrt4.dll").as_ptr()).is_null(), 0)?;

        // Which names kernel32 and kernelbase export (Windows 11 25H2).
        let k32 = LoadLibraryA(c"kernel32.dll".as_ptr().cast());
        let kb = LoadLibraryA(c"kernelbase.dll".as_ptr().cast());
        c.ok(!k32.is_null() && !kb.is_null(), 0)?;
        let find = |m: Handle| {
            move |name: &CStr| export_split::Found {
                address: GetProcAddress(m, name.as_ptr().cast()) as usize,
                exported: export_split::exported(m as usize, name),
            }
        };
        let mismatch = export_split::first_mismatch(find(k32), find(kb));
        if let Some((name, a, b)) = mismatch {
            out(b"kernel32_test: ");
            out(name.to_bytes());
            for (dll, f) in [(&b": kernel32 "[..], a), (&b", kernelbase "[..], b)] {
                out(dll);
                out(&hex((f.address as u64 >> 32) as u32));
                out(&hex(f.address as u32));
                out(if f.exported { b" exported" } else { b" absent  " });
            }
            out(b"\r\n");
        }
        c.ok(mismatch.is_none(), 0)?;

        // SetDllDirectoryW adds a directory to the search, after the
        // executable's: a copy of testdll2.dll under a name found nowhere
        // else, in %TEMP%\gala-kernel32-test (testdll2.dll itself sits in
        // the exe's directory when run from user/bin on Windows; gala's
        // scenario ships it in <exe dir>\lib).
        let (lib, n) = join(&temp(), "gala-kernel32-test");
        let (dll_path, _) = join(&lib, "\\gala_k32_dll.dll");
        DeleteFileW(dll_path.as_ptr());
        CreateDirectoryW(lib.as_ptr(), core::ptr::null_mut());
        let (mut exe, mut exe_n) = ([0u16; 192], 0);
        let got = GetModuleFileNameW(core::ptr::null_mut(), exe.as_mut_ptr(), 160) as usize;
        for (i, &ch) in exe[..got].iter().enumerate() {
            if ch == u16::from(b'\\') {
                exe_n = i + 1;
            }
        }
        exe[exe_n..].fill(0);
        let (in_lib, _) = join(&exe, "lib\\testdll2.dll");
        let (beside, _) = join(&exe, "testdll2.dll");
        c.ok(
            CopyFileW(in_lib.as_ptr(), dll_path.as_ptr(), 0) != 0
                || CopyFileW(beside.as_ptr(), dll_path.as_ptr(), 0) != 0,
            GetLastError().into(),
        )?;
        // A program file is not read-only (Windows' have
        // FILE_ATTRIBUTE_ARCHIVE; their descriptor protects them), so
        // the copy, which keeps the attributes, is deleted below.
        let attributes = GetFileAttributesW(dll_path.as_ptr());
        c.ok(attributes != u32::MAX && attributes & 1 == 0, attributes.into())?;
        let mut buf = [0u16; 192];
        c.eq(GetDllDirectoryW(192, buf.as_mut_ptr()).into(), 0)?;
        c.ok(LoadLibraryA(c"gala_k32_dll.dll".as_ptr().cast()).is_null(), 0)?;
        c.eq(SetDllDirectoryW(lib.as_ptr()) as u64, 1)?;
        c.eq(GetDllDirectoryW(192, buf.as_mut_ptr()).into(), n as u64)?;
        c.ok(buf[..=n] == lib[..=n], buf[0].into())?;
        c.eq(GetDllDirectoryW(4, buf.as_mut_ptr()).into(), n as u64 + 1)?; // too small: the size needed
        let dll2 = LoadLibraryA(c"gala_k32_dll.dll".as_ptr().cast());
        c.ok(!dll2.is_null(), GetLastError().into())?;
        c.ok(!GetProcAddress(dll2, c"gala2_add3".as_ptr().cast()).is_null(), 0)?;
        c.eq(FreeLibrary(dll2) as u64, 1)?;
        // NULL restores the default search.
        c.eq(SetDllDirectoryW(core::ptr::null()) as u64, 1)?;
        c.eq(GetDllDirectoryW(192, buf.as_mut_ptr()).into(), 0)?;
        c.ok(DeleteFileW(dll_path.as_ptr()) != 0, GetLastError().into())?;
        c.ok(RemoveDirectoryW(lib.as_ptr()) != 0, GetLastError().into())?;
    }
    Ok(())
}

/// The DllBase of each entry of one of PEB.Ldr's lists, in order (the
/// layouts winternl.h documents): the list whose head is `head` bytes
/// into PEB_LDR_DATA and whose links sit `links` bytes into an
/// LDR_DATA_TABLE_ENTRY (0x10 and 0 for load order, 0x30 and 0x20 for
/// initialization order); how many there are. Called holding the loader
/// lock.
fn ldr_bases(head: usize, links: usize, out: &mut [usize; 64]) -> usize {
    let at = |addr: usize| {
        // SAFETY: the loader's data in this process, read under its lock.
        unsafe { (addr as *const usize).read_unaligned() }
    };
    // TEB+0x60 is the PEB, PEB+0x18 its Ldr.
    let head = at(teb_field(0x60) + 0x18) + head;
    let (mut n, mut cur) = (0, at(head));
    while cur != head && cur != 0 && n < out.len() {
        out[n] = at(cur - links + 0x30); // DllBase
        n += 1;
        cur = at(cur);
    }
    n
}

/// Whether the image at `base` imports `dll` (given in lowercase): a
/// descriptor of its import directory names it. The loader compares DLL
/// names without case, so this does too.
fn imports(base: usize, dll: &[u8]) -> bool {
    // SAFETY: a loaded image, read inside its own headers.
    unsafe {
        let pe = base + ((base + 0x3c) as *const u32).read_unaligned() as usize;
        let magic = ((pe + 24) as *const u16).read_unaligned();
        // DataDirectory[1] of the optional header (PE32+ or PE32).
        let dirs = pe + 24 + if magic == 0x20b { 112 } else { 96 };
        let dir = ((dirs + 8) as *const u32).read_unaligned() as usize;
        if dir == 0 {
            return false;
        }
        let mut desc = base + dir;
        loop {
            // The Name of an IMPORT_DESCRIPTOR (20 bytes); 0 ends the table.
            let name = ((desc + 12) as *const u32).read_unaligned() as usize;
            if name == 0 {
                return false;
            }
            let mut n = 0;
            while *((base + name + n) as *const u8) != 0 {
                n += 1;
            }
            let got = core::slice::from_raw_parts((base + name) as *const u8, n);
            if got.len() == dll.len()
                && got.iter().zip(dll).all(|(a, b)| a.to_ascii_lowercase() == *b)
            {
                return true;
            }
            desc += 20;
        }
    }
}

/// `text` (ASCII) as a NUL-terminated wide string.
fn wide(text: &str) -> [u16; 64] {
    let mut b = [0u16; 64];
    for (i, ch) in text.bytes().enumerate() {
        b[i] = ch.into();
    }
    b
}

/// The user's temporary directory (with its trailing backslash),
/// NUL-terminated.
fn temp() -> [u16; 192] {
    let mut b = [0u16; 192];
    // SAFETY: the buffer holds 128 characters.
    unsafe { GetTempPathW(128, b.as_mut_ptr()) };
    b
}

/// `base` (NUL-terminated) followed by `rest`, and its length.
fn join(base: &[u16; 192], rest: &str) -> ([u16; 192], usize) {
    let mut b = *base;
    let mut n = b.iter().position(|&c| c == 0).unwrap_or(0);
    for ch in rest.bytes() {
        b[n] = ch.into();
        n += 1;
    }
    b[n] = 0;
    (b, n)
}

#[unsafe(no_mangle)]
pub extern "C" fn mainCRTStartup() -> ! {
    let code = match run() {
        Ok(()) => {
            out(b"kernel32_test: ok\r\n");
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
