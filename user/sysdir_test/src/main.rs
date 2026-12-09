//! Where a 64-bit program finds the system directory and its DLLs, with
//! the results of Windows -- on x86-64 Windows and, for an x64 program,
//! on Windows on ARM, which answer the same.
//!
//! On Windows on ARM an x64 program has no directory of its own for the
//! system's DLLs: System32's are ARM64X images (Microsoft's "Arm64X PE
//! files"), one file with ARM64 code for native processes and ARM64EC
//! code for an x64 process, loaded from System32 by both. There is no
//! file system redirection for an x64 process (WOW64's SysWOW64 is for
//! x86 programs only), IsWow64Process2 reports it as no WOW64 process
//! (IMAGE_FILE_MACHINE_UNKNOWN) with the ARM64 machine as the native
//! one, and the image header an x64 process sees of such a DLL is its
//! x64 view (Machine AMD64: the ARM64X documentation's header fixups).
//! So what a program sees is x86-64 Windows' answer:
//!
//! - GetSystemDirectoryW is `<Windows>\system32`.
//! - ntdll and kernel32 are loaded from it: GetModuleFileNameW, the
//!   mapped file name (K32GetMappedFileNameW) and the image's machine
//!   (the process's own).
//! - LoadLibraryW of a DLL in it, by its full path and by its name, maps
//!   the process's own machine's code from that path.
//! - A file opened there reports that path (GetFinalPathNameByHandleW),
//!   and what only System32 has (`drivers\etc\hosts`, `config`) is
//!   found.
//!
//! On gala's aarch64 kernel an x64 process's view of System32 gives it
//! gala's x64 DLLs (ARCHITECTURE "x64 programs on ARM64"); the twin
//! `arm_x64_sysdir_test` runs this program there. Prints
//! `sysdir_test: ok`, or the failing check and exits with its number.

#![no_std]
#![no_main]

use core::ffi::c_void;
use core::ptr::null_mut;

use ntrt as _;

type Handle = *mut c_void;
type Bool = i32;

const NAME: &str = "sysdir_test";

const GENERIC_READ: u32 = 0x8000_0000;
const SHARE_ALL: u32 = 7;
const OPEN_EXISTING: u32 = 3;
const INVALID_HANDLE: isize = -1;
const INVALID_FILE_ATTRIBUTES: u32 = u32::MAX;
const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;
const IMAGE_FILE_MACHINE_UNKNOWN: u16 = 0;
const IMAGE_FILE_MACHINE_AMD64: u16 = 0x8664;
const IMAGE_FILE_MACHINE_ARM64: u16 = 0xaa64;

#[link(name = "kernel32", kind = "raw-dylib")]
unsafe extern "system" {
    fn GetStdHandle(which: u32) -> Handle;
    fn WriteFile(h: Handle, buf: *const u8, len: u32, written: *mut u32, ov: *mut c_void) -> Bool;
    fn ExitProcess(code: u32) -> !;
    fn GetLastError() -> u32;
    fn GetCurrentProcess() -> Handle;
    fn GetSystemDirectoryW(buf: *mut u16, size: u32) -> u32;
    fn GetWindowsDirectoryW(buf: *mut u16, size: u32) -> u32;
    fn GetModuleHandleW(name: *const u16) -> Handle;
    fn GetModuleFileNameW(module: Handle, buf: *mut u16, len: u32) -> u32;
    fn K32GetMappedFileNameW(process: Handle, addr: *mut c_void, buf: *mut u16, len: u32) -> u32;
    fn LoadLibraryW(name: *const u16) -> Handle;
    fn FreeLibrary(module: Handle) -> Bool;
    fn CreateFileW(
        name: *const u16,
        access: u32,
        share: u32,
        security: *mut c_void,
        disposition: u32,
        flags: u32,
        template: Handle,
    ) -> Handle;
    fn GetFinalPathNameByHandleW(h: Handle, buf: *mut u16, len: u32, flags: u32) -> u32;
    fn GetFileAttributesW(path: *const u16) -> u32;
    fn CloseHandle(h: Handle) -> Bool;
    fn IsWow64Process2(process: Handle, machine: *mut u16, native: *mut u16) -> Bool;
}

#[allow(dead_code)]
#[link(name = "ntdll", kind = "raw-dylib")]
unsafe extern "C" {
    fn memcpy(dst: *mut u8, src: *const u8, n: usize) -> *mut u8;
    fn memset(dst: *mut u8, value: i32, n: usize) -> *mut u8;
    fn memcmp(a: *const u8, b: *const u8, n: usize) -> i32;
    fn __chkstk();
}

struct Line {
    buf: [u8; 400],
    n: usize,
}

impl Line {
    fn new() -> Self {
        Self { buf: [0; 400], n: 0 }
    }

    fn s(mut self, s: &[u8]) -> Self {
        for &b in s {
            if self.n < self.buf.len() {
                self.buf[self.n] = b;
                self.n += 1;
            }
        }
        self
    }

    /// A UTF-16 path (ASCII here; anything else as `?`).
    fn w(self, s: &[u16]) -> Self {
        let mut line = self;
        for &c in s {
            line = line.s(&[u8::try_from(c).unwrap_or(b'?')]);
        }
        line
    }

    fn hex(self, v: u64) -> Self {
        let mut d = [0u8; 16];
        let mut i = d.len();
        let mut v = v;
        loop {
            i -= 1;
            d[i] = b"0123456789abcdef"[(v & 15) as usize];
            v >>= 4;
            if v == 0 {
                break;
            }
        }
        self.s(b"0x").s(&d[i..])
    }

    fn print(self) {
        let mut written = 0;
        // SAFETY: a valid buffer and output pointer.
        unsafe {
            WriteFile(
                GetStdHandle(-11i32 as u32),
                self.buf.as_ptr(),
                self.n as u32,
                &mut written,
                null_mut(),
            );
        }
    }
}

/// A NUL-terminated UTF-16 path built from parts.
struct Path {
    buf: [u16; 300],
    n: usize,
}

impl Path {
    fn new() -> Self {
        Path { buf: [0; 300], n: 0 }
    }

    fn wide(mut self, s: &[u16]) -> Self {
        for &c in s {
            if self.n + 1 < self.buf.len() {
                self.buf[self.n] = c;
                self.n += 1;
            }
        }
        self.buf[self.n] = 0;
        self
    }

    fn s(mut self, s: &str) -> Self {
        for b in s.bytes() {
            if self.n + 1 < self.buf.len() {
                self.buf[self.n] = u16::from(b);
                self.n += 1;
            }
        }
        self.buf[self.n] = 0;
        self
    }

    fn ptr(&self) -> *const u16 {
        self.buf.as_ptr()
    }

    fn text(&self) -> &[u16] {
        &self.buf[..self.n]
    }
}

/// A failed check: its name, what was seen, and its number as the exit
/// status.
fn fail(check: u32, what: &str, seen: &[u16]) -> u32 {
    Line::new()
        .s(NAME.as_bytes())
        .s(b": check ")
        .hex(u64::from(check))
        .s(b": ")
        .s(what.as_bytes())
        .s(b": ")
        .w(seen)
        .s(b"\r\n")
        .print();
    check
}

fn fold(c: u16) -> u16 {
    if (u16::from(b'a')..=u16::from(b'z')).contains(&c) { c - 32 } else { c }
}

/// Whether `a` and `b` are the same path, case-insensitively (NTFS's
/// names: Windows reports `C:\WINDOWS\SYSTEM32\ntdll.dll` and
/// `C:\WINDOWS\System32\KERNEL32.DLL`, in the case they were asked by).
fn same(a: &[u16], b: &[u16]) -> bool {
    a.len() == b.len() && a.iter().zip(b).all(|(&x, &y)| fold(x) == fold(y))
}

fn ends_with(a: &[u16], suffix: &[u16]) -> bool {
    a.len() >= suffix.len() && same(&a[a.len() - suffix.len()..], suffix)
}

/// The machine of the image mapped at `base` (its PE header's Machine).
fn machine_of(base: Handle) -> u16 {
    // SAFETY: `base` is a loaded module: its DOS header's e_lfanew at
    // 0x3c, the PE signature and then IMAGE_FILE_HEADER.Machine.
    unsafe {
        let base = base as *const u8;
        let pe = (base.add(0x3c) as *const u32).read_unaligned() as usize;
        (base.add(pe + 4) as *const u16).read_unaligned()
    }
}

/// A module's file name (GetModuleFileNameW).
fn module_file(module: Handle, out: &mut [u16; 300]) -> &[u16] {
    // SAFETY: a valid buffer of its length.
    let n = unsafe { GetModuleFileNameW(module, out.as_mut_ptr(), out.len() as u32) } as usize;
    &out[..n.min(out.len())]
}

/// The NT path of the file mapped at `base` (K32GetMappedFileNameW:
/// `\Device\HarddiskVolumeN\...`).
fn mapped_file(base: Handle, out: &mut [u16; 300]) -> &[u16] {
    // SAFETY: a valid buffer of its length.
    let n = unsafe { K32GetMappedFileNameW(GetCurrentProcess(), base, out.as_mut_ptr(), 300) };
    &out[..(n as usize).min(out.len())]
}

/// A system DLL already loaded: from System32 by every name for it.
fn loaded_from_system32(
    check: u32,
    dll: &str,
    system: &[u16],
    machine: u16,
) -> Result<Handle, u32> {
    let name = Path::new().s(dll);
    // SAFETY: a NUL-terminated name.
    let module = unsafe { GetModuleHandleW(name.ptr()) };
    if module.is_null() {
        return Err(fail(check, "GetModuleHandleW", name.text()));
    }
    let want = Path::new().wide(system).s("\\").s(dll);
    let mut buf = [0u16; 300];
    let file = module_file(module, &mut buf);
    if !same(file, want.text()) {
        return Err(fail(check + 1, "GetModuleFileNameW", file));
    }
    // The mapped file's NT path ends with System32's path on the volume
    // (`\Windows\System32\<dll>`: GetSystemDirectoryW without its drive).
    let mut buf = [0u16; 300];
    let mapped = mapped_file(module, &mut buf);
    if !ends_with(mapped, &want.text()[2..]) {
        return Err(fail(check + 2, "K32GetMappedFileNameW", mapped));
    }
    let seen = machine_of(module);
    if seen != machine {
        let mut text = [0u16; 4];
        for (i, slot) in text.iter_mut().enumerate() {
            *slot = u16::from(b"0123456789abcdef"[usize::from(seen >> (12 - 4 * i)) & 15]);
        }
        return Err(fail(check + 3, "its machine", &text));
    }
    Ok(module)
}

fn run() -> Result<(), u32> {
    // The process's own machine, from its own image: what the system DLLs
    // it is given must be.
    // SAFETY: NULL names the executable.
    let machine = machine_of(unsafe { GetModuleHandleW(core::ptr::null()) });

    Line::new().s(NAME.as_bytes()).s(b": the system directory\r\n").print();
    let mut system = [0u16; 300];
    // SAFETY: a valid buffer of its length.
    let n = unsafe { GetSystemDirectoryW(system.as_mut_ptr(), 300) } as usize;
    let system = &system[..n.min(300)];
    let mut windows = [0u16; 300];
    // SAFETY: a valid buffer of its length.
    let n = unsafe { GetWindowsDirectoryW(windows.as_mut_ptr(), 300) } as usize;
    let windows = Path::new().wide(&windows[..n.min(300)]).s("\\system32");
    if !same(system, windows.text()) || system.len() < 3 {
        return Err(fail(1, "GetSystemDirectoryW", system));
    }
    Line::new().s(NAME.as_bytes()).s(b": system directory ").w(system).s(b"\r\n").print();

    // IsWow64Process2: an x64 process on ARM64 is no WOW64 process; the
    // native machine is the system's own.
    let (mut process_machine, mut native) = (0xffffu16, 0u16);
    // SAFETY: valid outputs.
    if unsafe { IsWow64Process2(GetCurrentProcess(), &mut process_machine, &mut native) } == 0 {
        return Err(fail(2, "IsWow64Process2", &[]));
    }
    if process_machine != IMAGE_FILE_MACHINE_UNKNOWN
        || !(native == IMAGE_FILE_MACHINE_AMD64 || native == IMAGE_FILE_MACHINE_ARM64)
    {
        return Err(fail(3, "IsWow64Process2's machines", &[process_machine, native]));
    }
    Line::new()
        .s(NAME.as_bytes())
        .s(b": machine ")
        .hex(u64::from(machine))
        .s(b" on ")
        .hex(u64::from(native))
        .s(b"\r\n")
        .print();

    Line::new().s(NAME.as_bytes()).s(b": ntdll and kernel32\r\n").print();
    loaded_from_system32(0x10, "ntdll.dll", system, machine)?;
    let kernel32 = loaded_from_system32(0x20, "kernel32.dll", system, machine)?;

    Line::new().s(NAME.as_bytes()).s(b": LoadLibraryW\r\n").print();
    // By its full path in System32: the process's machine's code, and
    // the path it was asked by.
    let path = Path::new().wide(system).s("\\version.dll");
    // SAFETY: a NUL-terminated path.
    let version = unsafe { LoadLibraryW(path.ptr()) };
    if version.is_null() {
        // SAFETY: no pointers.
        let e = unsafe { GetLastError() };
        return Err(fail(0x30, "LoadLibraryW by path", &[e as u16, (e >> 16) as u16]));
    }
    let mut buf = [0u16; 300];
    let file = module_file(version, &mut buf);
    if !same(file, path.text()) {
        return Err(fail(0x31, "GetModuleFileNameW", file));
    }
    if machine_of(version) != machine {
        return Err(fail(0x32, "the machine of version.dll", &[machine_of(version)]));
    }
    // By its name: the same module.
    let name = Path::new().s("version.dll");
    // SAFETY: a NUL-terminated name.
    let again = unsafe { LoadLibraryW(name.ptr()) };
    if again != version {
        return Err(fail(0x33, "LoadLibraryW by name", &[]));
    }
    // And kernel32 by its name is the one the program imports.
    let name = Path::new().s("kernel32.dll");
    // SAFETY: a NUL-terminated name.
    let k32 = unsafe { LoadLibraryW(name.ptr()) };
    if k32 != kernel32 {
        return Err(fail(0x34, "LoadLibraryW of kernel32", &[]));
    }
    // SAFETY: the modules loaded above.
    unsafe {
        FreeLibrary(k32);
        FreeLibrary(again);
        FreeLibrary(version);
    }

    Line::new().s(NAME.as_bytes()).s(b": files in System32\r\n").print();
    // A DLL opened as a file reports System32's path.
    let path = Path::new().wide(system).s("\\kernel32.dll");
    // SAFETY: a NUL-terminated path.
    let h = unsafe {
        CreateFileW(path.ptr(), GENERIC_READ, SHARE_ALL, null_mut(), OPEN_EXISTING, 0, null_mut())
    };
    if h as isize == INVALID_HANDLE {
        // SAFETY: no pointers.
        let e = unsafe { GetLastError() };
        return Err(fail(0x40, "opening kernel32.dll", &[e as u16]));
    }
    let mut buf = [0u16; 300];
    // SAFETY: a valid buffer of its length; VOLUME_NAME_DOS.
    let n = unsafe { GetFinalPathNameByHandleW(h, buf.as_mut_ptr(), 300, 0) } as usize;
    // SAFETY: the handle opened above.
    unsafe { CloseHandle(h) };
    let final_path = &buf[..n.min(300)];
    if !ends_with(final_path, &path.text()[2..]) {
        return Err(fail(0x41, "GetFinalPathNameByHandleW", final_path));
    }
    // What System32 alone has: a data file and a directory.
    let hosts = Path::new().wide(system).s("\\drivers\\etc\\hosts");
    // SAFETY: a NUL-terminated path.
    let h = unsafe {
        CreateFileW(hosts.ptr(), GENERIC_READ, SHARE_ALL, null_mut(), OPEN_EXISTING, 0, null_mut())
    };
    if h as isize == INVALID_HANDLE {
        // SAFETY: no pointers.
        let e = unsafe { GetLastError() };
        return Err(fail(0x42, "opening drivers\\etc\\hosts", &[e as u16]));
    }
    // SAFETY: the handle opened above.
    unsafe { CloseHandle(h) };
    let config = Path::new().wide(system).s("\\config");
    // SAFETY: a NUL-terminated path.
    let attributes = unsafe { GetFileAttributesW(config.ptr()) };
    if attributes == INVALID_FILE_ATTRIBUTES || attributes & FILE_ATTRIBUTE_DIRECTORY == 0 {
        return Err(fail(0x43, "System32\\config", config.text()));
    }
    Ok(())
}

#[unsafe(no_mangle)]
pub extern "C" fn mainCRTStartup() -> ! {
    let code = match run() {
        Ok(()) => {
            Line::new().s(NAME.as_bytes()).s(b": ok\r\n").print();
            0
        }
        Err(n) => n,
    };
    // SAFETY: ends the process.
    unsafe { ExitProcess(code) }
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    // SAFETY: ends the process.
    unsafe { ExitProcess(0xc000_0409) }
}
