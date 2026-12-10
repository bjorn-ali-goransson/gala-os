//! The file explorer (ROADMAP EX): `\\wsl.localhost` paths for every
//! Windows program, shell32's namespace over gala's file systems, and
//! gala's `explorer.exe` browsing from C: into a WSL distribution.
//!
//! Expectations are Windows 11's with WSL installed (the paths' answers
//! are WSL's documented behaviour; the namespace's are Microsoft's
//! documentation and Wine's shell32 conformance tests, `shlfolder.c` and
//! `shellpath.c`, which pass on Windows: THIRD_PARTY.md). Where Windows'
//! answer is not known yet (the Linux node's names, FileStatLxInformation
//! over the 9P redirector) gala's answer is checked on gala and printed as
//! an `info` line on Windows. Without the `bb-rootfs.tar` beside this
//! program, or with a `bb` distribution already registered, the WSL parts
//! are skipped (`SKIP` lines), as wsl_test does.
//!
//! Part A, the plumbing (one file system, no 9P):
//! - the distribution `bb` is imported with `wsl --import`;
//! - `\\wsl.localhost\bb\etc\passwd` and `\\wsl$\bb\...` read the file
//!   the distribution has; the server name's case does not matter, the
//!   tree's does (Linux names: `ETC` is not `etc`);
//! - a Linux symbolic link is followed inside the distribution
//!   (`/bin/sh` -> `busybox`, an ELF file);
//! - FindFirstFileW lists the distribution's root;
//! - a file written from Windows through `\\wsl.localhost` is the file
//!   `cat` reads inside the distribution, and one written there is read
//!   here;
//! - an unknown distribution is ERROR_BAD_NET_NAME;
//! - GetFullPathNameW keeps the share as the root (`..` stops there) and
//!   a UNC current directory works for relative names;
//! - FileStatLxInformation shows the Linux mode, uid and gid.
//!
//! Part B, shell32's namespace: SHGetDesktopFolder and ParseDisplayName,
//! GetDisplayNameOf, SHBindToParent, EnumObjects, the item ID list
//! functions (ILClone, ILCombine, ILFindLastID, ILRemoveLastID,
//! ILIsEqual, SHGetPathFromIDListW), SHGetFolderLocation(CSIDL_DESKTOP)
//! (the empty list), SHGetKnownFolderIDList and SHGetKnownFolderItem,
//! SHCreateItemFromParsingName and IShellItem (GetDisplayName in its
//! forms, GetAttributes, GetParent, BindToHandler for the folder and its
//! items), "This PC" (`::{20D04FE0-...}`) with C:, its display name from
//! the volume's label, and the Linux node listing `bb`.
//!
//! Part D (`rest ok`) is the namespace's rest: the desktop's own files,
//! the Recycle Bin and what a delete with FOF_ALLOWUNDO puts in it,
//! property stores (IShellItem2, IPropertyStore,
//! SHGetPropertyStoreFromParsingName) and GetUIObjectOf's context menus
//! and data objects.
//! Then (`explorer_test: ready`) the screen check (scenario `explorer`)
//! drives gala's explorer.exe; this program follows what it does: the
//! file copied from C: into the distribution (`explorer_test: copied`),
//! the copy opened with its association (this program's `open` mode
//! writes what it got: `explorer_test: opened`), and Explorer closed.
//!
//! Prints `explorer_test: ok`, or exits with the number of the failing
//! check.

#![no_std]
#![no_main]

extern crate alloc;

use gala_heap as _;

use alloc::string::String;
use alloc::vec::Vec;
use core::ffi::c_void;
use core::fmt::Write;

type Bool = i32;
type Handle = *mut c_void;
type HResult = i32;
type Guid = [u8; 16];

#[repr(C)]
struct SecurityAttributes {
    length: u32,
    descriptor: *mut c_void,
    inherit: Bool,
}

#[repr(C)]
struct FindData {
    attributes: u32,
    times: [u32; 6],
    size_high: u32,
    size_low: u32,
    reserved: [u32; 2],
    name: [u16; 260],
    alt: [u16; 14],
    extra: [u32; 2],
}

#[link(name = "kernel32", kind = "raw-dylib")]
unsafe extern "system" {
    fn GetStdHandle(which: u32) -> Handle;
    fn WriteFile(h: Handle, buf: *const u8, len: u32, written: *mut u32, ov: *mut c_void) -> Bool;
    fn ReadFile(h: Handle, buf: *mut u8, len: u32, read: *mut u32, ov: *mut c_void) -> Bool;
    fn ExitProcess(code: u32) -> !;
    fn CloseHandle(h: Handle) -> Bool;
    fn GetModuleFileNameW(module: Handle, name: *mut u16, size: u32) -> u32;
    fn GetModuleHandleA(name: *const u8) -> Handle;
    fn GetProcAddress(module: Handle, name: *const u8) -> *mut c_void;
    fn GetEnvironmentVariableW(name: *const u16, buf: *mut u16, size: u32) -> u32;
    fn GetCommandLineW() -> *const u16;
    fn CreateDirectoryW(name: *const u16, sa: *mut c_void) -> Bool;
    fn RemoveDirectoryW(name: *const u16) -> Bool;
    fn GetTempPathW(size: u32, buf: *mut u16) -> u32;
    fn GlobalLock(mem: *mut c_void) -> *mut u8;
    fn GlobalUnlock(mem: *mut c_void) -> Bool;
    fn WaitForSingleObject(h: Handle, ms: u32) -> u32;
    fn GetExitCodeProcess(h: Handle, code: *mut u32) -> Bool;
    fn CreatePipe(
        read: *mut Handle,
        write: *mut Handle,
        sa: *const SecurityAttributes,
        size: u32,
    ) -> Bool;
    fn SetHandleInformation(h: Handle, mask: u32, flags: u32) -> Bool;
    fn Sleep(ms: u32);
    fn GetTickCount() -> u32;
    fn GetLastError() -> u32;
    fn GetFileAttributesW(name: *const u16) -> u32;
    fn DeleteFileW(name: *const u16) -> Bool;
    fn CreateFileW(
        name: *const u16,
        access: u32,
        share: u32,
        sa: *mut c_void,
        disposition: u32,
        flags: u32,
        template: Handle,
    ) -> Handle;
    fn FindFirstFileW(pattern: *const u16, data: *mut FindData) -> Handle;
    fn FindNextFileW(h: Handle, data: *mut FindData) -> Bool;
    fn FindClose(h: Handle) -> Bool;
    fn GetFullPathNameW(name: *const u16, size: u32, buf: *mut u16, part: *mut *mut u16) -> u32;
    fn SetCurrentDirectoryW(name: *const u16) -> Bool;
    fn GetCurrentDirectoryW(size: u32, buf: *mut u16) -> u32;
    fn GetWindowsDirectoryW(buf: *mut u16, size: u32) -> u32;
    fn GetVolumeInformationW(
        root: *const u16,
        label: *mut u16,
        label_size: u32,
        serial: *mut u32,
        max_component: *mut u32,
        flags: *mut u32,
        fs_name: *mut u16,
        fs_name_size: u32,
    ) -> Bool;
    #[allow(clippy::too_many_arguments)]
    fn CreateProcessW(
        application: *const u16,
        command_line: *mut u16,
        process_attributes: *mut c_void,
        thread_attributes: *mut c_void,
        inherit: Bool,
        flags: u32,
        environment: *mut c_void,
        directory: *const u16,
        startup: *const u8,
        info: *mut [usize; 3],
    ) -> Bool;
}

#[link(name = "ntdll", kind = "raw-dylib")]
unsafe extern "system" {
    fn NtQueryInformationFile(
        h: Handle,
        iosb: *mut [u64; 2],
        buf: *mut u8,
        len: u32,
        class: u32,
    ) -> u32;
}

#[link(name = "advapi32", kind = "raw-dylib")]
unsafe extern "system" {
    #[allow(clippy::too_many_arguments)]
    fn RegCreateKeyExW(
        key: usize,
        sub: *const u16,
        reserved: u32,
        class: *const u16,
        options: u32,
        access: u32,
        sa: *mut c_void,
        out: *mut usize,
        disposition: *mut u32,
    ) -> u32;
    fn RegSetValueExW(
        key: usize,
        name: *const u16,
        reserved: u32,
        kind: u32,
        data: *const u8,
        size: u32,
    ) -> u32;
    fn RegCloseKey(key: usize) -> u32;
}

#[link(name = "user32", kind = "raw-dylib")]
unsafe extern "system" {
    fn FindWindowW(class: *const u16, title: *const u16) -> Handle;
    fn CreatePopupMenu() -> Handle;
    fn DestroyMenu(menu: Handle) -> Bool;
    fn GetMenuItemCount(menu: Handle) -> i32;
    fn GetMenuItemInfoW(
        menu: Handle,
        item: u32,
        by_position: Bool,
        info: *mut MenuItemInfo,
    ) -> Bool;
    fn GetMenuDefaultItem(menu: Handle, by_position: u32, flags: u32) -> i32;
    fn RegisterClipboardFormatW(name: *const u16) -> u32;
}

#[link(name = "ole32", kind = "raw-dylib")]
unsafe extern "system" {
    fn CoInitializeEx(reserved: *mut c_void, flags: u32) -> HResult;
    fn CoTaskMemFree(p: *mut c_void);
    fn ReleaseStgMedium(medium: *mut StgMedium);
}

#[link(name = "shell32", kind = "raw-dylib")]
unsafe extern "system" {
    fn SHGetDesktopFolder(out: *mut *mut c_void) -> HResult;
    fn SHParseDisplayName(
        name: *const u16,
        bc: *mut c_void,
        out: *mut *mut u8,
        sfgao_in: u32,
        sfgao_out: *mut u32,
    ) -> HResult;
    fn SHGetPathFromIDListW(list: *const u8, path: *mut u16) -> Bool;
    fn SHGetNameFromIDList(list: *const u8, sigdn: u32, out: *mut *mut u16) -> HResult;
    fn SHGetPropertyStoreFromParsingName(
        name: *const u16,
        bc: *mut c_void,
        flags: u32,
        riid: *const Guid,
        out: *mut *mut c_void,
    ) -> HResult;
    fn SHFileOperationW(op: *mut FileOp) -> i32;
    fn DragQueryFileW(drop: *mut c_void, file: u32, name: *mut u16, size: u32) -> u32;
    fn SHGetFolderLocation(
        hwnd: Handle,
        csidl: i32,
        token: Handle,
        reserved: u32,
        out: *mut *mut u8,
    ) -> HResult;
    fn SHGetKnownFolderIDList(
        id: *const Guid,
        flags: u32,
        token: Handle,
        out: *mut *mut u8,
    ) -> HResult;
    fn SHGetKnownFolderItem(
        id: *const Guid,
        flags: u32,
        token: Handle,
        riid: *const Guid,
        out: *mut *mut c_void,
    ) -> HResult;
    fn SHCreateItemFromParsingName(
        name: *const u16,
        bc: *mut c_void,
        riid: *const Guid,
        out: *mut *mut c_void,
    ) -> HResult;
    fn SHBindToParent(
        list: *const u8,
        riid: *const Guid,
        out: *mut *mut c_void,
        last: *mut *const u8,
    ) -> HResult;
    fn ILClone(list: *const u8) -> *mut u8;
    fn ILCombine(a: *const u8, b: *const u8) -> *mut u8;
    fn ILFindLastID(list: *const u8) -> *mut u8;
    fn ILRemoveLastID(list: *mut u8) -> Bool;
    fn ILIsEqual(a: *const u8, b: *const u8) -> Bool;
    fn ILGetSize(list: *const u8) -> u32;
    fn ILFree(list: *mut u8);
}

#[allow(dead_code)]
#[link(name = "ntdll", kind = "raw-dylib")]
unsafe extern "C" {
    fn memcpy(dst: *mut u8, src: *const u8, n: usize) -> *mut u8;
    fn memmove(dst: *mut u8, src: *const u8, n: usize) -> *mut u8;
    fn __chkstk();
    fn memset(dst: *mut u8, value: i32, n: usize) -> *mut u8;
    fn memcmp(a: *const u8, b: *const u8, n: usize) -> i32;
    fn strlen(s: *const u8) -> usize;
}

#[unsafe(no_mangle)]
pub static _fltused: i32 = 0;

#[unsafe(no_mangle)]
pub extern "C" fn __CxxFrameHandler3() -> ! {
    // SAFETY: ends the process.
    unsafe { ExitProcess(0xdeac) }
}

const NAME: &str = "explorer_test";
const STARTF_USESTDHANDLES: u32 = 0x100;
const HANDLE_FLAG_INHERIT: u32 = 1;
const INVALID: u32 = u32::MAX;
const GENERIC_READ: u32 = 0x8000_0000;
const GENERIC_WRITE: u32 = 0x4000_0000;
const OPEN_EXISTING: u32 = 3;
const CREATE_ALWAYS: u32 = 2;
const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;
const ERROR_PATH_NOT_FOUND: u32 = 3;
const ERROR_BAD_NET_NAME: u32 = 67;
const HKEY_CURRENT_USER: usize = 0x8000_0001;
const S_OK: HResult = 0;

const OLE: [u8; 8] = [0xc0, 0, 0, 0, 0, 0, 0, 0x46];
const fn guid(d1: u32, d2: u16, d3: u16, d4: [u8; 8]) -> Guid {
    let a = d1.to_le_bytes();
    let b = d2.to_le_bytes();
    let c = d3.to_le_bytes();
    [
        a[0], a[1], a[2], a[3], b[0], b[1], c[0], c[1], d4[0], d4[1], d4[2], d4[3], d4[4], d4[5],
        d4[6], d4[7],
    ]
}
const IID_ISHELLFOLDER: Guid = guid(0x0002_14e6, 0, 0, OLE);
const IID_ISHELLITEM: Guid =
    guid(0x4382_6d1e, 0xe718, 0x42ee, [0xbc, 0x55, 0xa1, 0xe2, 0x61, 0xc3, 0x7b, 0xfe]);
const IID_IENUMSHELLITEMS: Guid =
    guid(0x7062_9033, 0xe363, 0x4a28, [0xa5, 0x67, 0x0d, 0xb7, 0x80, 0x06, 0xe6, 0xd7]);
const BHID_ENUMITEMS: Guid =
    guid(0x94f6_0519, 0x2850, 0x4924, [0xaa, 0x5a, 0xd1, 0x5e, 0x84, 0x86, 0x80, 0x39]);
const FOLDERID_WINDOWS: Guid =
    guid(0xf38b_f404, 0x1d43, 0x42f2, [0x93, 0x05, 0x67, 0xde, 0x0b, 0x28, 0xfc, 0x23]);

const SIGDN_NORMALDISPLAY: u32 = 0;
const SIGDN_PARENTRELATIVEPARSING: u32 = 0x8001_8001;
const SIGDN_DESKTOPABSOLUTEPARSING: u32 = 0x8002_8000;
const SIGDN_FILESYSPATH: u32 = 0x8005_8000;
const SHGDN_NORMAL: u32 = 0;
const SHGDN_INFOLDER: u32 = 1;
const SHGDN_FORPARSING: u32 = 0x8000;
const SFGAO_FOLDER: u32 = 0x2000_0000;
const SFGAO_FILESYSTEM: u32 = 0x4000_0000;
const SHCONTF_FOLDERS: u32 = 0x20;
const SHCONTF_NONFOLDERS: u32 = 0x40;
const CSIDL_DESKTOP: i32 = 0;

// ---- Output ----------------------------------------------------------------

fn print(text: &str) {
    let mut written = 0;
    // SAFETY: a valid buffer and out pointer.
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

fn line(text: &str) {
    let mut s = String::from(NAME);
    s.push_str(": ");
    s.push_str(text);
    s.push_str("\r\n");
    print(&s);
}

struct Checks {
    n: u32,
    gala: bool,
}

impl Checks {
    #[track_caller]
    fn ok(&mut self, cond: bool, what: &str) -> Result<(), u32> {
        self.n += 1;
        if cond {
            return Ok(());
        }
        let mut s = String::new();
        let _ = write!(
            s,
            "check {} failed (line {}): {what}",
            self.n,
            core::panic::Location::caller().line()
        );
        line(&s);
        Err(self.n)
    }

    #[track_caller]
    fn eq(&mut self, got: &str, want: &str, what: &str) -> Result<(), u32> {
        let mut s = String::from(what);
        let _ = write!(s, ": got {got:?}, want {want:?}");
        self.ok(got == want, &s)
    }

    /// gala's answer where Windows' is not recorded yet: checked on gala,
    /// an `info` line on Windows.
    #[track_caller]
    fn gala_answer(&mut self, cond: bool, what: &str) -> Result<(), u32> {
        if self.gala {
            return self.ok(cond, what);
        }
        let mut s = String::from("info: ");
        s.push_str(what);
        s.push_str(if cond { ": as on gala" } else { ": differs from gala" });
        line(&s);
        Ok(())
    }
}

// ---- Text, files and processes ---------------------------------------------

fn wide(s: &str) -> Vec<u16> {
    let mut v: Vec<u16> = s.encode_utf16().collect();
    v.push(0);
    v
}

fn text(w: &[u16]) -> String {
    let n = w.iter().position(|&c| c == 0).unwrap_or(w.len());
    String::from_utf16_lossy(&w[..n])
}

fn env(name: &str) -> Option<String> {
    let mut buf = [0u16; 512];
    let n = wide(name);
    // SAFETY: a valid buffer of its stated size.
    let len = unsafe { GetEnvironmentVariableW(n.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) };
    (len > 0 && (len as usize) < buf.len()).then(|| String::from_utf16_lossy(&buf[..len as usize]))
}

/// This program's path.
fn me() -> String {
    let mut b = [0u16; 260];
    // SAFETY: our buffer.
    let n = unsafe { GetModuleFileNameW(core::ptr::null_mut(), b.as_mut_ptr(), 260) } as usize;
    String::from_utf16_lossy(&b[..n])
}

/// This program's directory, with its trailing backslash.
fn here() -> String {
    let path = me();
    match path.rfind('\\') {
        Some(i) => String::from(&path[..=i]),
        None => String::new(),
    }
}

fn attributes(path: &str) -> (u32, u32) {
    let p = wide(path);
    // SAFETY: a NUL-terminated path; plain calls.
    unsafe {
        let a = GetFileAttributesW(p.as_ptr());
        (a, if a == INVALID { GetLastError() } else { 0 })
    }
}

/// The whole file at `path`, or the error.
fn read_file(path: &str) -> Result<Vec<u8>, u32> {
    let p = wide(path);
    // SAFETY: a NUL-terminated path.
    let h = unsafe {
        CreateFileW(
            p.as_ptr(),
            GENERIC_READ,
            7,
            core::ptr::null_mut(),
            OPEN_EXISTING,
            0,
            core::ptr::null_mut(),
        )
    };
    if h as isize == -1 {
        // SAFETY: plain call.
        return Err(unsafe { GetLastError() });
    }
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let mut got = 0;
        // SAFETY: a valid buffer and out pointer.
        let ok = unsafe { ReadFile(h, buf.as_mut_ptr(), 4096, &mut got, core::ptr::null_mut()) };
        if ok == 0 || got == 0 {
            break;
        }
        out.extend_from_slice(&buf[..got as usize]);
    }
    // SAFETY: our handle.
    unsafe { CloseHandle(h) };
    Ok(out)
}

fn write_file(path: &str, data: &[u8]) -> Result<(), u32> {
    let p = wide(path);
    // SAFETY: a NUL-terminated path.
    let h = unsafe {
        CreateFileW(
            p.as_ptr(),
            GENERIC_WRITE,
            0,
            core::ptr::null_mut(),
            CREATE_ALWAYS,
            0,
            core::ptr::null_mut(),
        )
    };
    if h as isize == -1 {
        // SAFETY: plain call.
        return Err(unsafe { GetLastError() });
    }
    let mut n = 0;
    // SAFETY: our buffer and handle.
    let ok =
        unsafe { WriteFile(h, data.as_ptr(), data.len() as u32, &mut n, core::ptr::null_mut()) };
    // SAFETY: our handle.
    unsafe { CloseHandle(h) };
    if ok == 0 { Err(1) } else { Ok(()) }
}

/// The names FindFirstFileW lists for `pattern`.
fn list(pattern: &str) -> Vec<String> {
    let p = wide(pattern);
    // SAFETY: zeroed plain data.
    let mut fd: FindData = unsafe { core::mem::zeroed() };
    // SAFETY: a NUL-terminated pattern and our buffer.
    let h = unsafe { FindFirstFileW(p.as_ptr(), &mut fd) };
    let mut out = Vec::new();
    if h as isize == -1 {
        return out;
    }
    loop {
        out.push(text(&fd.name));
        // SAFETY: our handle and buffer.
        if unsafe { FindNextFileW(h, &mut fd) } == 0 {
            break;
        }
    }
    // SAFETY: our handle.
    unsafe { FindClose(h) };
    out
}

fn full_path(name: &str) -> String {
    let p = wide(name);
    let mut b = [0u16; 520];
    // SAFETY: a NUL-terminated name and our buffer.
    let n = unsafe { GetFullPathNameW(p.as_ptr(), 520, b.as_mut_ptr(), core::ptr::null_mut()) };
    String::from_utf16_lossy(&b[..(n as usize).min(520)])
}

/// A pipe; (read, write), neither inherited.
fn pipe() -> (Handle, Handle) {
    let sa = SecurityAttributes {
        length: core::mem::size_of::<SecurityAttributes>() as u32,
        descriptor: core::ptr::null_mut(),
        inherit: 0,
    };
    let (mut r, mut w) = (core::ptr::null_mut(), core::ptr::null_mut());
    // SAFETY: valid out pointers.
    unsafe { CreatePipe(&mut r, &mut w, &sa, 65536) };
    (r, w)
}

/// Starts `exe` with `args`; with `stdio` its standard handles (made
/// inheritable for it). The process handle.
fn start(exe: &str, args: &str, stdio: Option<[Handle; 3]>) -> Option<Handle> {
    let mut cmd = String::from("\"");
    cmd.push_str(exe);
    cmd.push_str("\" ");
    cmd.push_str(args);
    let mut cmd = wide(&cmd);
    let app = wide(exe);
    let mut startup = [0u8; 104];
    startup[0] = 104;
    if let Some(handles) = stdio {
        startup[60..64].copy_from_slice(&STARTF_USESTDHANDLES.to_le_bytes());
        for (i, h) in handles.iter().enumerate() {
            // SAFETY: a handle this program holds.
            unsafe { SetHandleInformation(*h, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) };
            startup[80 + 8 * i..88 + 8 * i].copy_from_slice(&(*h as u64).to_le_bytes());
        }
    }
    let mut info = [0usize; 3];
    let null = core::ptr::null_mut();
    // SAFETY: valid strings, STARTUPINFOW and PROCESS_INFORMATION.
    let ok = unsafe {
        CreateProcessW(
            app.as_ptr(),
            cmd.as_mut_ptr(),
            null,
            null,
            i32::from(stdio.is_some()),
            0,
            null,
            core::ptr::null(),
            startup.as_ptr(),
            &mut info,
        )
    };
    if ok == 0 {
        return None;
    }
    // SAFETY: the thread handle is not needed.
    unsafe { CloseHandle(info[1] as Handle) };
    Some(info[0] as Handle)
}

/// Runs `exe args` to its end: (exit code, standard output).
fn run(exe: &str, args: &str) -> (u32, Vec<u8>) {
    let (out_r, out_w) = pipe();
    // SAFETY: plain calls.
    let stdin = unsafe { GetStdHandle(-10i32 as u32) };
    let Some(h) = start(exe, args, Some([stdin, out_w, out_w])) else {
        return (0xdead_0000, Vec::new());
    };
    // SAFETY: our write end (the child has its own).
    unsafe { CloseHandle(out_w) };
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let mut got = 0;
        // SAFETY: a valid buffer and out pointer.
        let ok =
            unsafe { ReadFile(out_r, buf.as_mut_ptr(), 4096, &mut got, core::ptr::null_mut()) };
        if ok == 0 || got == 0 {
            break;
        }
        out.extend_from_slice(&buf[..got as usize]);
    }
    let mut code = 0xdead_0001;
    // SAFETY: handles this program holds.
    unsafe {
        if WaitForSingleObject(h, 120_000) == 0 {
            GetExitCodeProcess(h, &mut code);
        }
        CloseHandle(h);
        CloseHandle(out_r);
    }
    (code, out)
}

fn is_gala() -> bool {
    // SAFETY: plain calls with NUL-terminated names.
    unsafe {
        !GetProcAddress(
            GetModuleHandleA(c"ntdll.dll".as_ptr().cast()),
            c"GalaTasks".as_ptr().cast(),
        )
        .is_null()
    }
}

// ---- COM -----------------------------------------------------------------------

/// Method `slot` of interface `this`.
fn method<F: Copy>(this: *mut c_void, slot: usize) -> F {
    // SAFETY: a COM interface pointer: its first word is the vtable; the
    // caller names the method's signature.
    unsafe {
        let vtable = *(this as *const *const usize);
        core::mem::transmute_copy::<usize, F>(&*vtable.add(slot))
    }
}

fn release(this: *mut c_void) {
    if !this.is_null() {
        let f: extern "system" fn(*mut c_void) -> u32 = method(this, 2);
        f(this);
    }
}

/// A task-allocated string, freed.
fn take_string(p: *mut u16) -> String {
    if p.is_null() {
        return String::from("(null)");
    }
    // SAFETY: a NUL-terminated string the callee allocated.
    let s = unsafe {
        let mut n = 0;
        while *p.add(n) != 0 {
            n += 1;
        }
        String::from_utf16_lossy(core::slice::from_raw_parts(p, n))
    };
    // SAFETY: the callee's allocation.
    unsafe { CoTaskMemFree(p.cast()) };
    s
}

/// IShellItem::GetDisplayName.
fn item_name(item: *mut c_void, sigdn: u32) -> String {
    let f: extern "system" fn(*mut c_void, u32, *mut *mut u16) -> HResult = method(item, 5);
    let mut p = core::ptr::null_mut();
    if f(item, sigdn, &mut p) != S_OK {
        return String::from("(failed)");
    }
    take_string(p)
}

/// IShellItem::GetAttributes of `mask`.
fn item_attributes(item: *mut c_void, mask: u32) -> u32 {
    let f: extern "system" fn(*mut c_void, u32, *mut u32) -> HResult = method(item, 6);
    let mut a = 0;
    f(item, mask, &mut a);
    a
}

fn item_parent(item: *mut c_void) -> *mut c_void {
    let f: extern "system" fn(*mut c_void, *mut *mut c_void) -> HResult = method(item, 4);
    let mut p = core::ptr::null_mut();
    f(item, &mut p);
    p
}

fn item_from(name: &str) -> *mut c_void {
    let n = wide(name);
    let mut p = core::ptr::null_mut();
    // SAFETY: a NUL-terminated name and an out pointer.
    let hr = unsafe {
        SHCreateItemFromParsingName(n.as_ptr(), core::ptr::null_mut(), &IID_ISHELLITEM, &mut p)
    };
    if hr != S_OK { core::ptr::null_mut() } else { p }
}

/// The FILESYSPATH (else desktop-absolute) names of an item's children,
/// through BindToHandler(BHID_EnumItems).
fn children(item: *mut c_void) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let bind: extern "system" fn(
        *mut c_void,
        *mut c_void,
        *const Guid,
        *const Guid,
        *mut *mut c_void,
    ) -> HResult = method(item, 3);
    let mut e = core::ptr::null_mut();
    if bind(item, core::ptr::null_mut(), &BHID_ENUMITEMS, &IID_IENUMSHELLITEMS, &mut e) != S_OK {
        return out;
    }
    let next: extern "system" fn(*mut c_void, u32, *mut *mut c_void, *mut u32) -> HResult =
        method(e, 3);
    loop {
        let mut child = core::ptr::null_mut();
        let mut got = 0;
        if next(e, 1, &mut child, &mut got) != S_OK || got != 1 {
            break;
        }
        out.push((
            item_name(child, SIGDN_DESKTOPABSOLUTEPARSING),
            item_name(child, SIGDN_NORMALDISPLAY),
        ));
        release(child);
    }
    release(e);
    out
}

/// STRRET's text (STRRET_WSTR, STRRET_OFFSET into `list`, STRRET_CSTR).
fn strret(s: &[u8; 272], list: *const u8) -> String {
    match u32::from_le_bytes([s[0], s[1], s[2], s[3]]) {
        0 => take_string(usize::from_le_bytes(s[8..16].try_into().unwrap_or([0; 8])) as *mut u16),
        1 => {
            let off = u32::from_le_bytes([s[8], s[9], s[10], s[11]]) as usize;
            // SAFETY: an ANSI string inside the caller's list.
            unsafe {
                let p = list.add(off);
                let mut n = 0;
                while *p.add(n) != 0 {
                    n += 1;
                }
                String::from_utf8_lossy(core::slice::from_raw_parts(p, n)).into_owned()
            }
        }
        _ => {
            let n = s[8..].iter().position(|&b| b == 0).unwrap_or(0);
            String::from_utf8_lossy(&s[8..8 + n]).into_owned()
        }
    }
}

/// IShellFolder::GetDisplayNameOf.
fn folder_name(folder: *mut c_void, child: *const u8, flags: u32) -> String {
    let f: extern "system" fn(*mut c_void, *const u8, u32, *mut [u8; 272]) -> HResult =
        method(folder, 11);
    let mut s = [0u8; 272];
    if f(folder, child, flags, &mut s) != S_OK {
        return String::from("(failed)");
    }
    strret(&s, child)
}

fn parse(name: &str) -> *mut u8 {
    let n = wide(name);
    let mut list = core::ptr::null_mut();
    // SAFETY: a NUL-terminated name and an out pointer.
    let hr = unsafe {
        SHParseDisplayName(n.as_ptr(), core::ptr::null_mut(), &mut list, 0, core::ptr::null_mut())
    };
    if hr != S_OK { core::ptr::null_mut() } else { list }
}

fn path_of(list: *const u8) -> String {
    let mut b = [0u16; 260];
    // SAFETY: a list and a MAX_PATH buffer.
    if unsafe { SHGetPathFromIDListW(list, b.as_mut_ptr()) } == 0 {
        return String::from("(failed)");
    }
    text(&b)
}

// ---- The tests ------------------------------------------------------------------

/// Part A: `\\wsl.localhost` and `\\wsl$` for Windows programs.
fn plumbing(c: &mut Checks, wsl: &str) -> Result<(), u32> {
    let (a, _) = attributes("\\\\wsl.localhost\\bb\\etc");
    c.ok(
        a != INVALID && a & FILE_ATTRIBUTE_DIRECTORY != 0,
        "\\\\wsl.localhost\\bb\\etc a directory",
    )?;
    let passwd = read_file("\\\\wsl.localhost\\bb\\etc\\passwd");
    c.ok(passwd.as_ref().is_ok_and(|d| d.starts_with(b"root:x:0:0:")), "read /etc/passwd")?;
    let again = read_file("\\\\wsl$\\bb\\etc\\passwd");
    c.ok(again == passwd, "\\\\wsl$ reads the same file")?;
    let upper = read_file("\\\\WSL.LOCALHOST\\bb\\etc\\passwd");
    c.ok(upper == passwd, "the server's name in any case")?;
    let (a, e) = attributes("\\\\wsl.localhost\\bb\\ETC\\passwd");
    c.ok(a == INVALID && e == ERROR_PATH_NOT_FOUND, "Linux names keep their case")?;
    let sh = read_file("\\\\wsl.localhost\\bb\\bin\\sh");
    c.ok(sh.is_ok_and(|d| d.starts_with(b"\x7fELF")), "a Linux symbolic link followed")?;
    let root = list("\\\\wsl.localhost\\bb\\*");
    c.ok(root.iter().any(|n| n == "etc") && root.iter().any(|n| n == "tmp"), "the root listed")?;
    // Both ways through one file system.
    c.ok(
        write_file("\\\\wsl.localhost\\bb\\tmp\\from-windows.txt", b"hello from windows").is_ok(),
        "write",
    )?;
    let (code, out) = run(wsl, "-d bb --exec /bin/cat /tmp/from-windows.txt");
    c.ok(code == 0 && out == b"hello from windows", "cat reads what Windows wrote")?;
    let (code, _) = run(wsl, "-d bb -- echo from linux > /tmp/from-linux.txt");
    c.ok(code == 0, "a file written in the distribution")?;
    let got = read_file("\\\\wsl.localhost\\bb\\tmp\\from-linux.txt");
    c.ok(got.is_ok_and(|d| d == b"from linux\n"), "read here")?;
    let (a, e) = attributes("\\\\wsl.localhost\\nosuch\\etc");
    c.ok(a == INVALID && e == ERROR_BAD_NET_NAME, "an unknown distribution: ERROR_BAD_NET_NAME")?;
    // Paths: the share is the root.
    c.eq(
        &full_path("\\\\wsl.localhost\\bb\\etc\\..\\tmp"),
        "\\\\wsl.localhost\\bb\\tmp",
        "GetFullPathNameW",
    )?;
    c.eq(
        &full_path("//wsl.localhost/bb/etc/passwd"),
        "\\\\wsl.localhost\\bb\\etc\\passwd",
        "slashes",
    )?;
    let mut saved = [0u16; 260];
    // SAFETY: our buffer.
    unsafe { GetCurrentDirectoryW(260, saved.as_mut_ptr()) };
    let cd = wide("\\\\wsl.localhost\\bb\\etc");
    // SAFETY: a NUL-terminated path.
    c.ok(unsafe { SetCurrentDirectoryW(cd.as_ptr()) } != 0, "a UNC current directory")?;
    c.eq(&full_path("passwd"), "\\\\wsl.localhost\\bb\\etc\\passwd", "relative to it")?;
    c.ok(read_file("passwd") == passwd, "opened relative to it")?;
    // SAFETY: the saved directory, NUL-terminated.
    unsafe { SetCurrentDirectoryW(saved.as_ptr()) };
    // FileStatLxInformation (70): the Linux mode, uid and gid.
    let p = wide("\\\\wsl.localhost\\bb\\etc\\passwd");
    // SAFETY: a NUL-terminated path (FILE_READ_ATTRIBUTES).
    let h = unsafe {
        CreateFileW(
            p.as_ptr(),
            0x80,
            7,
            core::ptr::null_mut(),
            OPEN_EXISTING,
            0,
            core::ptr::null_mut(),
        )
    };
    let mut info = [0u8; 96];
    let mut iosb = [0u64; 2];
    // SAFETY: our handle and buffer.
    let status = unsafe { NtQueryInformationFile(h, &mut iosb, info.as_mut_ptr(), 96, 70) };
    // SAFETY: our handle.
    unsafe { CloseHandle(h) };
    let at = |o: usize| u32::from_le_bytes([info[o], info[o + 1], info[o + 2], info[o + 3]]);
    let (flags, mode) = (at(72), at(84));
    let mut s = String::new();
    let _ = write!(
        s,
        "FileStatLxInformation: status {status:#x} flags {flags:#x} mode {mode:o} uid {}",
        at(76)
    );
    line(&s);
    c.gala_answer(
        status == 0 && flags & 7 == 7 && mode == 0o100644,
        "Linux mode 100644 in FileStatLxInformation",
    )?;
    Ok(())
}

/// Part B: shell32's namespace.
fn namespace(c: &mut Checks, wsl_ready: bool) -> Result<(), u32> {
    let mut windir = [0u16; 260];
    // SAFETY: our buffer.
    unsafe { GetWindowsDirectoryW(windir.as_mut_ptr(), 260) };
    let windir = text(&windir);
    let mut system32 = windir.clone();
    system32.push_str("\\System32");
    // The desktop folder and a parse below it.
    let mut desktop = core::ptr::null_mut();
    // SAFETY: an out pointer.
    c.ok(
        unsafe { SHGetDesktopFolder(&mut desktop) } == S_OK && !desktop.is_null(),
        "SHGetDesktopFolder",
    )?;
    let parse_fn: extern "system" fn(
        *mut c_void,
        Handle,
        *mut c_void,
        *const u16,
        *mut u32,
        *mut *mut u8,
        *mut u32,
    ) -> HResult = method(desktop, 3);
    let name = wide(&windir);
    let mut list = core::ptr::null_mut();
    let hr = parse_fn(
        desktop,
        core::ptr::null_mut(),
        core::ptr::null_mut(),
        name.as_ptr(),
        core::ptr::null_mut(),
        &mut list,
        core::ptr::null_mut(),
    );
    c.ok(hr == S_OK && !list.is_null(), "IShellFolder::ParseDisplayName")?;
    c.eq(&folder_name(desktop, list, SHGDN_FORPARSING), &windir, "GetDisplayNameOf(FORPARSING)")?;
    c.eq(&path_of(list), &windir, "SHGetPathFromIDListW")?;
    // SAFETY: our list.
    unsafe { ILFree(list) };
    // The item ID list functions.
    let sys = parse(&system32);
    c.ok(!sys.is_null(), "SHParseDisplayName")?;
    let win = parse(&windir);
    // SAFETY: lists shell32 made.
    unsafe {
        let copy = ILClone(sys);
        c.ok(ILIsEqual(copy, sys) != 0, "ILClone")?;
        c.ok(ILRemoveLastID(copy) != 0 && ILIsEqual(copy, win) != 0, "ILRemoveLastID")?;
        let last = ILFindLastID(sys);
        let joined = ILCombine(copy, last);
        c.ok(ILIsEqual(joined, sys) != 0, "ILCombine(parent, ILFindLastID)")?;
        c.ok(ILGetSize(joined) == ILGetSize(sys), "ILGetSize")?;
        ILFree(joined);
        ILFree(copy);
        // SHBindToParent: the folder and the last item.
        let mut parent = core::ptr::null_mut();
        let mut child = core::ptr::null();
        c.ok(
            SHBindToParent(sys, &IID_ISHELLFOLDER, &mut parent, &mut child) == S_OK,
            "SHBindToParent",
        )?;
        c.ok(core::ptr::eq(child, last), "SHBindToParent's last item")?;
        c.eq(
            &folder_name(parent, child, SHGDN_INFOLDER | SHGDN_FORPARSING),
            "System32",
            "INFOLDER|FORPARSING",
        )?;
        c.eq(&folder_name(parent, child, SHGDN_FORPARSING), &system32, "FORPARSING")?;
        // EnumObjects of C:\Windows finds System32 among its folders.
        let enum_fn: extern "system" fn(*mut c_void, Handle, u32, *mut *mut c_void) -> HResult =
            method(parent, 4);
        let mut e = core::ptr::null_mut();
        c.ok(
            enum_fn(parent, core::ptr::null_mut(), SHCONTF_FOLDERS | SHCONTF_NONFOLDERS, &mut e)
                == S_OK,
            "EnumObjects",
        )?;
        let next: extern "system" fn(*mut c_void, u32, *mut *mut u8, *mut u32) -> HResult =
            method(e, 3);
        let mut found = false;
        let mut n = 0;
        loop {
            let mut item = core::ptr::null_mut();
            let mut got = 0;
            if next(e, 1, &mut item, &mut got) != S_OK || got != 1 {
                break;
            }
            n += 1;
            found |= folder_name(parent, item, SHGDN_NORMAL | SHGDN_INFOLDER)
                .eq_ignore_ascii_case("System32");
            ILFree(item);
        }
        release(e);
        c.ok(found && n > 1, "EnumObjects lists System32")?;
        release(parent);
        ILFree(sys);
        ILFree(win);
        // The desktop's list is empty.
        let mut d = core::ptr::null_mut();
        c.ok(
            SHGetFolderLocation(
                core::ptr::null_mut(),
                CSIDL_DESKTOP,
                core::ptr::null_mut(),
                0,
                &mut d,
            ) == S_OK,
            "SHGetFolderLocation(CSIDL_DESKTOP)",
        )?;
        c.ok(ILGetSize(d) == 2, "the desktop: the empty list")?;
        ILFree(d);
        // Known folders.
        let mut k = core::ptr::null_mut();
        c.ok(
            SHGetKnownFolderIDList(&FOLDERID_WINDOWS, 0, core::ptr::null_mut(), &mut k) == S_OK,
            "SHGetKnownFolderIDList",
        )?;
        c.eq(&path_of(k), &windir, "FOLDERID_Windows' list")?;
        ILFree(k);
        let mut item = core::ptr::null_mut();
        c.ok(
            SHGetKnownFolderItem(
                &FOLDERID_WINDOWS,
                0,
                core::ptr::null_mut(),
                &IID_ISHELLITEM,
                &mut item,
            ) == S_OK,
            "SHGetKnownFolderItem",
        )?;
        c.eq(&item_name(item, SIGDN_FILESYSPATH), &windir, "its FILESYSPATH")?;
        release(item);
    }
    release(desktop);
    // IShellItem.
    let item = item_from(&system32);
    c.ok(!item.is_null(), "SHCreateItemFromParsingName")?;
    c.eq(&item_name(item, SIGDN_FILESYSPATH), &system32, "SIGDN_FILESYSPATH")?;
    c.eq(&item_name(item, SIGDN_NORMALDISPLAY), "System32", "SIGDN_NORMALDISPLAY")?;
    c.eq(&item_name(item, SIGDN_PARENTRELATIVEPARSING), "System32", "SIGDN_PARENTRELATIVEPARSING")?;
    let a = item_attributes(item, SFGAO_FOLDER | SFGAO_FILESYSTEM);
    c.ok(a == SFGAO_FOLDER | SFGAO_FILESYSTEM, "GetAttributes: a file-system folder")?;
    let parent = item_parent(item);
    c.eq(&item_name(parent, SIGDN_FILESYSPATH), &windir, "GetParent")?;
    release(parent);
    let kids = children(item);
    c.ok(
        kids.iter().any(|(p, _)| p.to_ascii_lowercase().ends_with("\\system32\\kernel32.dll")),
        "BHID_EnumItems lists kernel32.dll",
    )?;
    release(item);
    // This PC and its drives.
    let pc = item_from("::{20D04FE0-3AEA-1069-A2D8-08002B30309D}");
    c.ok(!pc.is_null(), "This PC parsed")?;
    c.eq(
        &item_name(pc, SIGDN_DESKTOPABSOLUTEPARSING),
        "::{20D04FE0-3AEA-1069-A2D8-08002B30309D}",
        "This PC's parsing name",
    )?;
    c.eq(&item_name(pc, SIGDN_NORMALDISPLAY), "This PC", "This PC's name")?;
    let mut label = [0u16; 64];
    let root = wide("C:\\");
    let null = core::ptr::null_mut();
    // SAFETY: our buffers.
    unsafe {
        GetVolumeInformationW(
            root.as_ptr(),
            label.as_mut_ptr(),
            64,
            null,
            null,
            null,
            core::ptr::null_mut(),
            0,
        )
    };
    let label = text(&label);
    let mut want = if label.is_empty() { String::from("Local Disk") } else { label };
    want.push_str(" (C:)");
    let drives = children(pc);
    let c_drive = drives.iter().find(|(p, _)| p == "C:\\");
    c.ok(c_drive.is_some(), "This PC lists C:\\")?;
    c.eq(&c_drive.map_or(String::new(), |(_, d)| d.clone()), &want, "C:'s name")?;
    release(pc);
    let drive = item_from("C:\\");
    c.eq(&item_name(drive, SIGDN_PARENTRELATIVEPARSING), "C:\\", "C:\\ within This PC")?;
    let up = item_parent(drive);
    c.eq(&item_name(up, SIGDN_NORMALDISPLAY), "This PC", "C:\\'s parent")?;
    release(up);
    release(drive);
    if !wsl_ready {
        line("SKIP: the Linux node (no bb distribution)");
        return Ok(());
    }
    // A distribution's tree.
    let etc = item_from("\\\\wsl.localhost\\bb\\etc");
    c.ok(!etc.is_null(), "\\\\wsl.localhost\\bb\\etc parsed")?;
    c.eq(&item_name(etc, SIGDN_FILESYSPATH), "\\\\wsl.localhost\\bb\\etc", "its FILESYSPATH")?;
    c.eq(&item_name(etc, SIGDN_NORMALDISPLAY), "etc", "its name")?;
    let a = item_attributes(etc, SFGAO_FOLDER | SFGAO_FILESYSTEM);
    c.ok(a == SFGAO_FOLDER | SFGAO_FILESYSTEM, "a file-system folder")?;
    let kids = children(etc);
    c.ok(kids.iter().any(|(p, _)| p == "\\\\wsl.localhost\\bb\\etc\\passwd"), "its files listed")?;
    let bb = item_parent(etc);
    let bb_name = item_name(bb, SIGDN_NORMALDISPLAY);
    let mut s = String::from("the distribution's name: ");
    s.push_str(&bb_name);
    line(&s);
    c.gala_answer(bb_name == "bb", "a distribution shown by its name")?;
    let linux = item_parent(bb);
    let linux_name = if linux.is_null() {
        String::from("(none)")
    } else {
        item_name(linux, SIGDN_NORMALDISPLAY)
    };
    c.gala_answer(linux_name == "Linux", "the distributions' parent: Linux")?;
    release(linux);
    release(bb);
    release(etc);
    let linux = item_from("::{B2B4A4D1-2754-4140-A2EB-9A76D9D7CDC6}");
    let distros = if linux.is_null() { Vec::new() } else { children(linux) };
    c.gala_answer(
        distros.iter().any(|(p, d)| p == "\\\\wsl.localhost\\bb" && d == "bb"),
        "Linux lists bb",
    )?;
    release(linux);
    Ok(())
}

/// Imports `bb` (None: skipped).
fn import(c: &mut Checks, wsl: &str) -> Result<bool, u32> {
    let tar = {
        let mut t = here();
        t.push_str("bb-rootfs.tar");
        t
    };
    if attributes(&tar).0 == INVALID {
        line("SKIP: no bb-rootfs.tar beside this program");
        return Ok(false);
    }
    if attributes("\\\\wsl.localhost\\bb\\etc").0 != INVALID {
        line("SKIP: a bb distribution is already registered");
        return Ok(false);
    }
    let dir = wide("C:\\explorer.d");
    // SAFETY: a valid path.
    unsafe { CreateDirectoryW(dir.as_ptr(), core::ptr::null_mut()) };
    let mut args = String::from("--import bb C:\\explorer.d\\bb ");
    args.push_str(&tar);
    let (code, _) = run(wsl, &args);
    c.ok(code == 0, "wsl --import bb")?;
    Ok(true)
}

/// Waits up to `ms` for `f` to hold, checking every 250 ms.
fn wait(ms: u32, mut f: impl FnMut() -> bool) -> bool {
    // SAFETY: plain calls.
    let start = unsafe { GetTickCount() };
    loop {
        if f() {
            return true;
        }
        // SAFETY: plain calls.
        if unsafe { GetTickCount() }.wrapping_sub(start) > ms {
            return false;
        }
        // SAFETY: plain call.
        unsafe { Sleep(250) };
    }
}

/// HKCU\Software\Classes\`key`'s default value `value`.
fn set_class(key: &str, value: &str) -> bool {
    let mut path = String::from("Software\\Classes\\");
    path.push_str(key);
    let p = wide(&path);
    let mut h = 0usize;
    let mut disposition = 0;
    // SAFETY: valid strings and out pointers; KEY_ALL_ACCESS.
    let r = unsafe {
        RegCreateKeyExW(
            HKEY_CURRENT_USER,
            p.as_ptr(),
            0,
            core::ptr::null(),
            0,
            0xf003f,
            core::ptr::null_mut(),
            &mut h,
            &mut disposition,
        )
    };
    if r != 0 {
        return false;
    }
    let v = wide(value);
    // SAFETY: our key; REG_SZ with its NUL.
    let r = unsafe {
        RegSetValueExW(h, core::ptr::null(), 0, 1, v.as_ptr().cast(), (2 * v.len()) as u32)
    };
    // SAFETY: our key.
    unsafe { RegCloseKey(h) };
    r == 0
}

const NOTES: &str = "C:\\explorer.d\\files\\notes.galatxt";
const COPY: &str = "\\\\wsl.localhost\\bb\\tmp\\notes.galatxt";
const OPENED: &str = "C:\\explorer.d\\opened.txt";
const NOTES_TEXT: &[u8] = b"notes from C:";

/// Part C, after `ready`: what the screen check does with explorer.exe,
/// seen from here.
fn screen(c: &mut Checks, wsl: &str) -> Result<(), u32> {
    // A file on C: and its association: this program's `open` mode.
    let dir = wide("C:\\explorer.d\\files");
    // SAFETY: a valid path.
    unsafe { CreateDirectoryW(dir.as_ptr(), core::ptr::null_mut()) };
    c.ok(write_file(NOTES, NOTES_TEXT).is_ok(), "the file to copy")?;
    let mut command = String::from("\"");
    command.push_str(&me());
    command.push_str("\" open \"%1\"");
    c.ok(set_class(".galatxt", "GalaTestNotes"), "the extension's class")?;
    c.ok(set_class("GalaTestNotes\\shell\\open\\command", &command), "its open command")?;
    // The desktop on the screen before any window (its start menu's
    // programs, `gala programs`'s action), so that Win+E reaches it.
    // SAFETY: plain calls with NUL-terminated names.
    let action = unsafe {
        GetProcAddress(
            GetModuleHandleA(c"ntdll.dll".as_ptr().cast()),
            c"GalaDesktopAction".as_ptr().cast(),
        )
    };
    if !action.is_null() {
        type Action = unsafe extern "system" fn(*const u8, u32, *mut u8, u32, *mut u32) -> u32;
        // SAFETY: GalaDesktopAction's signature.
        let action = unsafe { core::mem::transmute::<*mut c_void, Action>(action) };
        let mut request = [0u8; 40];
        request[0] = 1; // version
        request[4] = 11; // ACTION_PROGRAMS
        let mut listing = alloc::vec![0u8; 4096];
        let mut returned = 0;
        // SAFETY: our buffers with their lengths.
        let status =
            unsafe { action(request.as_ptr(), 40, listing.as_mut_ptr(), 4096, &mut returned) };
        c.ok(status == 0, "the desktop brought up (the start menu's programs)")?;
    }
    line("ready");
    // Explorer copies the file from C: into the distribution.
    let copied = wait(600_000, || read_file(COPY).is_ok_and(|d| d == NOTES_TEXT));
    c.ok(copied, "the copy in the distribution")?;
    line("copied");
    // ... and opens the copy with its association.
    let opened = wait(600_000, || read_file(OPENED).is_ok());
    let got = read_file(OPENED).unwrap_or_default();
    let mut want = Vec::from(COPY.as_bytes());
    want.push(b'\n');
    want.extend_from_slice(NOTES_TEXT);
    let mut s = String::from("opened ");
    s.push_str(&String::from_utf8_lossy(&got));
    line(&s.replace('\n', " | "));
    c.ok(opened && got == want, "the association opened the copy")?;
    // A file a Linux process makes appears in Explorer without a refresh
    // (its log says so: `explorer: changed ...`).
    let (code, _) = run(wsl, "-d bb -- echo live > /tmp/live.txt");
    c.ok(code == 0, "a file made in the distribution")?;
    line("linux wrote live.txt");
    // Explorer is closed last (Alt+F4).
    let class = wide("CabinetWClass");
    // SAFETY: a NUL-terminated class name.
    let closed =
        wait(600_000, || unsafe { FindWindowW(class.as_ptr(), core::ptr::null()) }.is_null());
    c.ok(closed, "Explorer closed")?;
    line("explorer closed");
    Ok(())
}

/// `open <path>`: what the association runs: writes the path and the
/// file's contents to OPENED.
fn open_mode(cmd: &str) -> u32 {
    let path = cmd.rsplit(" open ").next().unwrap_or("").trim().trim_matches('"');
    let data = read_file(path).unwrap_or_default();
    let mut out = Vec::from(path.as_bytes());
    out.push(b'\n');
    out.extend_from_slice(&data);
    let mut s = String::from("open mode: ");
    s.push_str(path);
    line(&s);
    if write_file(OPENED, &out).is_ok() { 0 } else { 1 }
}

// ---- Part D: the namespace's rest ---------------------------------------------

const CLSID_RECYCLE_BIN_TEXT: &str = "::{645FF040-5081-101B-9F08-00AA002F954E}";
const FOLDERID_DESKTOP: Guid =
    guid(0xb4bf_cc3a, 0xdb2c, 0x424c, [0xb0, 0x29, 0x7f, 0xe9, 0x9a, 0x87, 0xc6, 0x41]);
const FOLDERID_RECYCLE_BIN: Guid =
    guid(0xb753_4046, 0x3ecb, 0x4c18, [0xbe, 0x4e, 0x64, 0xcd, 0x4c, 0xb7, 0xd6, 0xac]);
const IID_ISHELLITEM2: Guid =
    guid(0x7e9f_b0d3, 0x919f, 0x4307, [0xab, 0x2e, 0x9b, 0x18, 0x60, 0x31, 0x0c, 0x93]);
const IID_IPROPERTYSTORE: Guid =
    guid(0x886d_8eeb, 0x8cf2, 0x4446, [0x8d, 0x02, 0xcd, 0xba, 0x1d, 0xbd, 0xcf, 0x99]);
const IID_ICONTEXTMENU: Guid = guid(0x0002_14e4, 0, 0, OLE);
const IID_IDATAOBJECT: Guid = guid(0x0000_010e, 0, 0, OLE);
const IID_IEXTRACTICONW: Guid = guid(0x0002_14fa, 0, 0, OLE);
const BHID_PROPERTYSTORE: Guid =
    guid(0x0384_e1a4, 0x1523, 0x439c, [0xa4, 0xc8, 0xab, 0x91, 0x10, 0x52, 0xf5, 0x86]);
const BHID_DATAOBJECT: Guid =
    guid(0xb8c0_bd9f, 0xed24, 0x455c, [0x83, 0xe6, 0xd5, 0x39, 0x0c, 0x4f, 0xe8, 0xc4]);

const S_FALSE: HResult = 1;
const E_NOINTERFACE: HResult = 0x8000_4002u32 as i32;
const E_NOT_FOUND: HResult = 0x8007_0490u32 as i32;
const TYPE_E_TYPEMISMATCH: HResult = 0x8002_8ca0u32 as i32;
const STG_E_ACCESSDENIED: HResult = 0x8003_0005u32 as i32;
const E_INVALIDARG: HResult = 0x8007_0057u32 as i32;

const SIGDN_PARENTRELATIVEEDITING: u32 = 0x8003_1001;
const SFGAO_CANCOPY: u32 = 0x1;
const SFGAO_CANMOVE: u32 = 0x2;
const SFGAO_CANLINK: u32 = 0x4;
const SFGAO_CANRENAME: u32 = 0x10;
const SFGAO_CANDELETE: u32 = 0x20;
const SFGAO_HASPROPSHEET: u32 = 0x40;
const SFGAO_DROPTARGET: u32 = 0x100;
const SFGAO_STREAM: u32 = 0x40_0000;
const SFGAO_STORAGE: u32 = 0x8;
const SFGAO_STORAGEANCESTOR: u32 = 0x80_0000;
const SFGAO_FILESYSANCESTOR: u32 = 0x1000_0000;
const SFGAO_HASSUBFOLDER: u32 = 0x8000_0000;

const CF_HDROP: u16 = 15;
const TYMED_HGLOBAL: u32 = 1;
const DVASPECT_CONTENT: u32 = 1;
const MIIM_STATE: u32 = 1;
const MIIM_ID: u32 = 2;
const MIIM_STRING: u32 = 0x40;
const MIIM_FTYPE: u32 = 0x100;
const MFT_SEPARATOR: u32 = 0x800;
const GCS_VERBW: u32 = 4;
const GCS_HELPTEXTW: u32 = 5;
const FO_DELETE: u32 = 3;
const FOF_NOCONFIRMATION: u16 = 0x10;
const FOF_ALLOWUNDO: u16 = 0x40;
const FOF_SILENT: u16 = 0x4;
const FOF_NOERRORUI: u16 = 0x400;

#[repr(C)]
struct PropertyKey {
    fmtid: Guid,
    pid: u32,
}

#[repr(C)]
struct PropVariant {
    vt: u16,
    reserved: [u16; 3],
    value: [usize; 2],
}

#[repr(C)]
struct FormatEtc {
    format: u16,
    device: *mut c_void,
    aspect: u32,
    index: i32,
    tymed: u32,
}

#[repr(C)]
struct StgMedium {
    tymed: u32,
    handle: *mut c_void,
    release: *mut c_void,
}

#[repr(C)]
struct MenuItemInfo {
    size: u32,
    mask: u32,
    kind: u32,
    state: u32,
    id: u32,
    submenu: Handle,
    checked: Handle,
    unchecked: Handle,
    item_data: usize,
    type_data: *mut u16,
    cch: u32,
    bitmap: Handle,
}

#[repr(C)]
struct FileOp {
    window: Handle,
    func: u32,
    from: *const u16,
    to: *const u16,
    flags: u16,
    aborted: Bool,
    mappings: *mut c_void,
    title: *const u16,
}

const fn pkey(fmtid: Guid, pid: u32) -> PropertyKey {
    PropertyKey { fmtid, pid }
}

const FMTID_STORAGE: Guid =
    guid(0xb725_f130, 0x47ef, 0x101a, [0xa5, 0xf1, 0x02, 0x60, 0x8c, 0x9e, 0xeb, 0xac]);
const FMTID_DETAILS: Guid =
    guid(0x2863_6aa6, 0x953d, 0x11d2, [0xb5, 0xd6, 0x00, 0xc0, 0x4f, 0xd9, 0x18, 0xd0]);
const PKEY_ITEM_TYPE_TEXT: PropertyKey = pkey(FMTID_STORAGE, 4);
const PKEY_ITEM_NAME_DISPLAY: PropertyKey = pkey(FMTID_STORAGE, 10);
const PKEY_SIZE: PropertyKey = pkey(FMTID_STORAGE, 12);
const PKEY_FILE_ATTRIBUTES: PropertyKey = pkey(FMTID_STORAGE, 13);
const PKEY_DATE_MODIFIED: PropertyKey = pkey(FMTID_STORAGE, 14);
const PKEY_ITEM_TYPE: PropertyKey = pkey(FMTID_DETAILS, 11);
const PKEY_PARSING_PATH: PropertyKey = pkey(FMTID_DETAILS, 30);
const PKEY_IS_FOLDER: PropertyKey =
    pkey(guid(0x0932_9b74, 0x40a3, 0x4c68, [0xbf, 0x07, 0xaf, 0x9a, 0x57, 0x2f, 0x60, 0x7c]), 100);
const PKEY_RECYCLE_DELETED_FROM: PropertyKey =
    pkey(guid(0x9b17_4b33, 0x40ff, 0x11d2, [0xa2, 0x7e, 0x00, 0xc0, 0x4f, 0xc3, 0x08, 0x71]), 2);
/// A key no item of a file system has a value for (System.Music.Artist).
const PKEY_MUSIC_ARTIST: PropertyKey =
    pkey(guid(0x56a3_372e, 0xce9c, 0x11d2, [0x9f, 0x0e, 0x00, 0x60, 0x97, 0xc6, 0x86, 0xf6]), 2);

/// IShellItem::GetDisplayName's HRESULT (for the names an item has not).
fn item_name_hr(item: *mut c_void, sigdn: u32) -> HResult {
    let f: extern "system" fn(*mut c_void, u32, *mut *mut u16) -> HResult = method(item, 5);
    let mut p = core::ptr::null_mut();
    let hr = f(item, sigdn, &mut p);
    if !p.is_null() {
        // SAFETY: the callee's allocation.
        unsafe { CoTaskMemFree(p.cast()) };
    }
    hr
}

/// IShellItem::GetAttributes of every bit.
fn all_attributes(item: *mut c_void) -> u32 {
    item_attributes(item, u32::MAX)
}

/// An item of `folder`'s children whose NORMALDISPLAY is `name` (NULL
/// when there is none); the caller releases it.
fn child_named(folder: *mut c_void, name: &str) -> *mut c_void {
    let bind: extern "system" fn(
        *mut c_void,
        *mut c_void,
        *const Guid,
        *const Guid,
        *mut *mut c_void,
    ) -> HResult = method(folder, 3);
    let mut e = core::ptr::null_mut();
    if bind(folder, core::ptr::null_mut(), &BHID_ENUMITEMS, &IID_IENUMSHELLITEMS, &mut e) != S_OK {
        return core::ptr::null_mut();
    }
    let next: extern "system" fn(*mut c_void, u32, *mut *mut c_void, *mut u32) -> HResult =
        method(e, 3);
    let mut found = core::ptr::null_mut();
    loop {
        let mut child = core::ptr::null_mut();
        let mut got = 0;
        if next(e, 1, &mut child, &mut got) != S_OK || got != 1 {
            break;
        }
        if item_name(child, SIGDN_NORMALDISPLAY) == name {
            found = child;
            break;
        }
        release(child);
    }
    release(e);
    found
}

/// IPropertyStore::GetCount.
fn store_count(store: *mut c_void) -> u32 {
    let f: extern "system" fn(*mut c_void, *mut u32) -> HResult = method(store, 3);
    let mut n = 0;
    f(store, &mut n);
    n
}

/// IPropertyStore::GetValue of `key`.
fn store_value(store: *mut c_void, key: &PropertyKey) -> (HResult, PropVariant) {
    let f: extern "system" fn(*mut c_void, *const PropertyKey, *mut PropVariant) -> HResult =
        method(store, 5);
    let mut v = PropVariant { vt: 0, reserved: [0; 3], value: [0, 0] };
    let hr = f(store, key, &mut v);
    (hr, v)
}

/// A PROPVARIANT's string: VT_LPWSTR, or the VT_BSTR that Windows'
/// BHID_PropertyStore store answers with (gala's is always VT_LPWSTR).
fn variant_text(v: &PropVariant) -> String {
    if v.vt != 31 && v.vt != 8 {
        let mut s = String::from("vt=");
        let _ = write!(s, "{}", v.vt);
        return s;
    }
    if v.vt == 8 {
        // A BSTR is not the task allocator's: read it and leave it
        // (a handful of bytes, and the test is about to end).
        return peek_string(v.value[0] as *const u16);
    }
    take_string(v.value[0] as *mut u16)
}

/// A NUL-terminated wide string, copied and not freed.
fn peek_string(p: *const u16) -> String {
    if p.is_null() {
        return String::new();
    }
    // SAFETY: a NUL-terminated string the callee gave.
    unsafe {
        let mut n = 0;
        while *p.add(n) != 0 {
            n += 1;
        }
        String::from_utf16_lossy(core::slice::from_raw_parts(p, n))
    }
}

/// A PROPVARIANT's number (VT_UI4, VT_UI8, VT_FILETIME, VT_BOOL).
fn variant_number(v: &PropVariant) -> u64 {
    #[cfg(target_pointer_width = "64")]
    let n = v.value[0] as u64;
    #[cfg(target_pointer_width = "32")]
    let n = u64::from(v.value[0] as u32) | u64::from(v.value[1] as u32) << 32;
    n
}

fn store_text(store: *mut c_void, key: &PropertyKey) -> String {
    let (hr, v) = store_value(store, key);
    if hr != S_OK {
        return String::from("(failed)");
    }
    variant_text(&v)
}

fn store_number(store: *mut c_void, key: &PropertyKey) -> (u16, u64) {
    let (hr, v) = store_value(store, key);
    if hr != S_OK {
        return (0xffff, 0);
    }
    (v.vt, variant_number(&v))
}

/// IShellItem2::GetString.
fn item2_text(item: *mut c_void, key: &PropertyKey) -> (HResult, String) {
    let f: extern "system" fn(*mut c_void, *const PropertyKey, *mut *mut u16) -> HResult =
        method(item, 17);
    let mut p = core::ptr::null_mut();
    let hr = f(item, key, &mut p);
    if hr != S_OK {
        return (hr, String::new());
    }
    (hr, take_string(p))
}

/// IShellItem2::GetUInt32 (slot 18), GetUInt64 (19) and GetFileTime (15).
fn item2_u32(item: *mut c_void, key: &PropertyKey) -> (HResult, u32) {
    let f: extern "system" fn(*mut c_void, *const PropertyKey, *mut u32) -> HResult =
        method(item, 18);
    let mut v = 0;
    (f(item, key, &mut v), v)
}
fn item2_u64(item: *mut c_void, key: &PropertyKey) -> (HResult, u64) {
    let f: extern "system" fn(*mut c_void, *const PropertyKey, *mut u64) -> HResult =
        method(item, 19);
    let mut v = 0;
    (f(item, key, &mut v), v)
}
fn item2_time(item: *mut c_void, key: &PropertyKey) -> (HResult, u64) {
    let f: extern "system" fn(*mut c_void, *const PropertyKey, *mut u64) -> HResult =
        method(item, 15);
    let mut v = 0;
    (f(item, key, &mut v), v)
}
/// IShellItem2::GetPropertyStore (slot 8).
fn item2_store(item: *mut c_void) -> *mut c_void {
    let f: extern "system" fn(*mut c_void, u32, *const Guid, *mut *mut c_void) -> HResult =
        method(item, 8);
    let mut p = core::ptr::null_mut();
    if f(item, 0, &IID_IPROPERTYSTORE, &mut p) != S_OK {
        return core::ptr::null_mut();
    }
    p
}

/// IShellItem2 of a parsing name.
fn item2_from(name: &str) -> *mut c_void {
    let n = wide(name);
    let mut p = core::ptr::null_mut();
    // SAFETY: a NUL-terminated name and an out pointer.
    let hr = unsafe {
        SHCreateItemFromParsingName(n.as_ptr(), core::ptr::null_mut(), &IID_ISHELLITEM2, &mut p)
    };
    if hr != S_OK { core::ptr::null_mut() } else { p }
}

/// IShellFolder::GetUIObjectOf of one child.
fn ui_object(folder: *mut c_void, child: *const u8, riid: &Guid) -> (HResult, *mut c_void) {
    let f: extern "system" fn(
        *mut c_void,
        Handle,
        u32,
        *const *const u8,
        *const Guid,
        *mut u32,
        *mut *mut c_void,
    ) -> HResult = method(folder, 10);
    let lists = [child];
    let mut p = core::ptr::null_mut();
    let hr =
        f(folder, core::ptr::null_mut(), 1, lists.as_ptr(), riid, core::ptr::null_mut(), &mut p);
    (hr, p)
}

/// The canonical verbs of a context menu, in the order its items are in,
/// then the verb of its default item and that item's offset.
fn menu_verbs(cm: *mut c_void) -> (Vec<String>, String, usize) {
    let query: extern "system" fn(*mut c_void, Handle, u32, u32, u32, u32) -> HResult =
        method(cm, 3);
    let string: extern "system" fn(*mut c_void, usize, u32, *mut u32, *mut u16, u32) -> HResult =
        method(cm, 5);
    let mut verbs = Vec::new();
    let mut default = String::new();
    let mut offset = usize::MAX;
    // SAFETY: plain user32 calls with our structures.
    unsafe {
        let hmenu = CreatePopupMenu();
        if hmenu.is_null() {
            return (verbs, default, offset);
        }
        const FIRST: u32 = 1;
        if query(cm, hmenu, 0, FIRST, 0x7fff, 0) < 0 {
            DestroyMenu(hmenu);
            return (verbs, default, offset);
        }
        let default_id = GetMenuDefaultItem(hmenu, 0, 0);
        for i in 0..GetMenuItemCount(hmenu).max(0) {
            let mut label = [0u16; 128];
            let mut info = MenuItemInfo {
                size: core::mem::size_of::<MenuItemInfo>() as u32,
                mask: MIIM_STATE | MIIM_ID | MIIM_STRING | MIIM_FTYPE,
                kind: 0,
                state: 0,
                id: 0,
                submenu: core::ptr::null_mut(),
                checked: core::ptr::null_mut(),
                unchecked: core::ptr::null_mut(),
                item_data: 0,
                type_data: label.as_mut_ptr(),
                cch: 128,
                bitmap: core::ptr::null_mut(),
            };
            if GetMenuItemInfoW(hmenu, i as u32, 1, &mut info) == 0
                || info.kind & MFT_SEPARATOR != 0
                || info.id < FIRST
            {
                continue;
            }
            let mut verb = [0u16; 64];
            if string(
                cm,
                (info.id - FIRST) as usize,
                GCS_VERBW,
                core::ptr::null_mut(),
                verb.as_mut_ptr(),
                64,
            ) != S_OK
            {
                continue;
            }
            let name = text(&verb);
            if default_id >= 0 && info.id == default_id as u32 {
                default = name.clone();
                offset = (info.id - FIRST) as usize;
            }
            verbs.push(name);
        }
        DestroyMenu(hmenu);
    }
    (verbs, default, offset)
}

/// Whether `wanted` is a subsequence of `verbs` (Windows' menu also
/// holds the verbs of whatever shell extensions the machine has).
fn in_order(verbs: &[String], wanted: &[&str]) -> bool {
    let mut at = 0;
    for v in verbs {
        if at < wanted.len() && v == wanted[at] {
            at += 1;
        }
    }
    at == wanted.len()
}

/// IDataObject::GetData of `format` as an HGLOBAL.
fn data_block(object: *mut c_void, format: u16) -> (HResult, *mut c_void) {
    let f: extern "system" fn(*mut c_void, *const FormatEtc, *mut StgMedium) -> HResult =
        method(object, 3);
    let want = FormatEtc {
        format,
        device: core::ptr::null_mut(),
        aspect: DVASPECT_CONTENT,
        index: -1,
        tymed: TYMED_HGLOBAL,
    };
    let mut medium =
        StgMedium { tymed: 0, handle: core::ptr::null_mut(), release: core::ptr::null_mut() };
    let hr = f(object, &want, &mut medium);
    (hr, medium.handle)
}

/// IDataObject::QueryGetData of `format`.
fn data_has(object: *mut c_void, format: u16) -> HResult {
    let f: extern "system" fn(*mut c_void, *const FormatEtc) -> HResult = method(object, 5);
    let want = FormatEtc {
        format,
        device: core::ptr::null_mut(),
        aspect: DVASPECT_CONTENT,
        index: -1,
        tymed: TYMED_HGLOBAL,
    };
    f(object, &want)
}

/// The formats IDataObject::EnumFormatEtc lists for DATADIR_GET.
fn data_formats(object: *mut c_void) -> Vec<u16> {
    let f: extern "system" fn(*mut c_void, u32, *mut *mut c_void) -> HResult = method(object, 8);
    let mut e = core::ptr::null_mut();
    let mut out = Vec::new();
    if f(object, 1, &mut e) != S_OK {
        return out;
    }
    let next: extern "system" fn(*mut c_void, u32, *mut FormatEtc, *mut u32) -> HResult =
        method(e, 3);
    loop {
        let mut one =
            FormatEtc { format: 0, device: core::ptr::null_mut(), aspect: 0, index: 0, tymed: 0 };
        let mut got = 0;
        if next(e, 1, &mut one, &mut got) != S_OK || got != 1 {
            break;
        }
        out.push(one.format);
    }
    release(e);
    out
}

/// A temporary directory of this test's own, emptied first.
fn scratch() -> String {
    let mut buf = [0u16; 300];
    // SAFETY: our buffer.
    let n = unsafe { GetTempPathW(300, buf.as_mut_ptr()) } as usize;
    let mut dir = String::from_utf16_lossy(&buf[..n.min(300)]);
    if !dir.ends_with('\\') {
        dir.push('\\');
    }
    dir.push_str("gala-explorer-test");
    let w = wide(&dir);
    // SAFETY: a NUL-terminated path.
    unsafe { CreateDirectoryW(w.as_ptr(), core::ptr::null_mut()) };
    dir.push('\\');
    dir
}

fn remove(path: &str) {
    let w = wide(path);
    // SAFETY: a NUL-terminated path.
    unsafe { DeleteFileW(w.as_ptr()) };
}

/// SHFileOperationW's FO_DELETE, to the Recycle Bin with `undo`.
fn delete_file(path: &str, undo: bool) -> i32 {
    let mut from: Vec<u16> = path.encode_utf16().collect();
    from.push(0);
    from.push(0);
    let mut flags = FOF_NOCONFIRMATION | FOF_SILENT | FOF_NOERRORUI;
    if undo {
        flags |= FOF_ALLOWUNDO;
    }
    let mut op = FileOp {
        window: core::ptr::null_mut(),
        func: FO_DELETE,
        from: from.as_ptr(),
        to: core::ptr::null(),
        flags,
        aborted: 0,
        mappings: core::ptr::null_mut(),
        title: core::ptr::null(),
    };
    // SAFETY: a filled SHFILEOPSTRUCTW.
    unsafe { SHFileOperationW(&mut op) }
}

/// The desktop as a namespace item: it holds This PC, the Recycle Bin
/// and the files of the user's own Desktop directory.
fn desktop_items(c: &mut Checks) -> Result<(), u32> {
    let mut desktop = core::ptr::null_mut();
    // SAFETY: an out pointer.
    c.ok(
        unsafe {
            SHGetKnownFolderItem(
                &FOLDERID_DESKTOP,
                0,
                core::ptr::null_mut(),
                &IID_ISHELLITEM,
                &mut desktop,
            )
        } == S_OK,
        "SHGetKnownFolderItem(FOLDERID_Desktop)",
    )?;
    c.eq(&item_name(desktop, SIGDN_NORMALDISPLAY), "Desktop", "the desktop's name")?;
    c.eq(
        &item_name(desktop, SIGDN_PARENTRELATIVEPARSING),
        "Desktop",
        "the desktop's name in its parent",
    )?;
    // Every bit of the desktop's and This PC's own answers.
    let want = SFGAO_FOLDER
        | SFGAO_HASSUBFOLDER
        | SFGAO_FILESYSANCESTOR
        | SFGAO_FILESYSTEM
        | SFGAO_STORAGE
        | SFGAO_STORAGEANCESTOR
        | SFGAO_HASPROPSHEET;
    let got = all_attributes(desktop);
    let mut s = String::new();
    let _ = write!(s, "the desktop's attributes: got {got:#x}, want {want:#x}");
    c.ok(got == want, &s)?;
    let computer = item_from("::{20D04FE0-3AEA-1069-A2D8-08002B30309D}");
    c.ok(!computer.is_null(), "This PC")?;
    let want = SFGAO_FOLDER
        | SFGAO_HASSUBFOLDER
        | SFGAO_FILESYSANCESTOR
        | SFGAO_HASPROPSHEET
        | SFGAO_DROPTARGET
        | SFGAO_CANLINK
        | SFGAO_CANRENAME
        | SFGAO_CANDELETE;
    let got = all_attributes(computer);
    let mut s = String::new();
    let _ = write!(s, "This PC's attributes: got {got:#x}, want {want:#x}");
    release(computer);
    c.ok(got == want, &s)?;
    let dir = item_name(desktop, SIGDN_FILESYSPATH);
    c.ok(dir.ends_with("\\Desktop"), "the desktop is the user's Desktop directory")?;
    c.ok(
        item_name(desktop, SIGDN_DESKTOPABSOLUTEPARSING) == dir,
        "its parsing name is that directory",
    )?;
    // The roots it holds, in Windows' order.
    let kids = children(desktop);
    let roots: Vec<&String> = kids
        .iter()
        .map(|(p, _)| p)
        .filter(|p| p.starts_with("::{20D04FE0") || p.starts_with("::{645FF040"))
        .collect();
    c.ok(
        roots.len() == 2
            && roots[0].starts_with("::{20D04FE0")
            && roots[1].starts_with("::{645FF040"),
        "the desktop holds This PC and then the Recycle Bin",
    )?;
    c.ok(
        kids.iter().any(|(p, d)| p.starts_with("::{645FF040") && d == "Recycle Bin"),
        "the Recycle Bin is one of them",
    )?;
    // A file of the user's own Desktop directory.
    let w = wide(&dir);
    // SAFETY: a NUL-terminated path.
    unsafe { CreateDirectoryW(w.as_ptr(), core::ptr::null_mut()) };
    let mut path = dir.clone();
    path.push_str("\\gala-explorer-test.galaprop");
    let wrote = write_file(&path, b"desktop\n").is_ok();
    if !wrote {
        line("SKIP: the user's Desktop directory takes no file");
        release(desktop);
        return Ok(());
    }
    let kids = children(desktop);
    let own = kids.iter().find(|(_, d)| d == "gala-explorer-test.galaprop");
    let found = own.is_some();
    let parsing_is_the_path = own.is_some_and(|(p, _)| *p == path);
    // The desktop's IShellFolder parses the bare name as its own child.
    let mut folder = core::ptr::null_mut();
    // SAFETY: an out pointer.
    let got_folder = unsafe { SHGetDesktopFolder(&mut folder) } == S_OK;
    let mut parsed_name = String::new();
    if got_folder {
        let parse_fn: extern "system" fn(
            *mut c_void,
            Handle,
            *mut c_void,
            *const u16,
            *mut u32,
            *mut *mut u8,
            *mut u32,
        ) -> HResult = method(folder, 3);
        let name = wide("gala-explorer-test.galaprop");
        let mut list = core::ptr::null_mut();
        if parse_fn(
            folder,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            name.as_ptr(),
            core::ptr::null_mut(),
            &mut list,
            core::ptr::null_mut(),
        ) == S_OK
        {
            parsed_name = folder_name(folder, list, SHGDN_FORPARSING);
            // SAFETY: a list shell32 made.
            unsafe { ILFree(list) };
        }
        release(folder);
    }
    // Its parent is the desktop itself.
    let mut parent_name = String::new();
    if let Some((p, _)) = own {
        let item = item_from(p);
        if !item.is_null() {
            let parent = item_parent(item);
            parent_name = item_name(parent, SIGDN_NORMALDISPLAY);
            release(parent);
            release(item);
        }
    }
    remove(&path);
    release(desktop);
    c.ok(found, "the desktop lists a file of the user's Desktop directory")?;
    c.ok(parsing_is_the_path, "its parsing name is that file's path")?;
    c.ok(parsed_name == path, "the desktop parses the bare name as its own child")?;
    c.eq(&parent_name, "Desktop", "the file's parent")?;
    Ok(())
}

/// The Recycle Bin as a namespace item.
fn recycle_bin_item(c: &mut Checks) -> Result<(), u32> {
    let bin = item_from(CLSID_RECYCLE_BIN_TEXT);
    c.ok(!bin.is_null(), "the Recycle Bin parsed")?;
    c.eq(&item_name(bin, SIGDN_NORMALDISPLAY), "Recycle Bin", "its name")?;
    c.eq(
        &item_name(bin, SIGDN_PARENTRELATIVEPARSING),
        CLSID_RECYCLE_BIN_TEXT,
        "its name in the desktop",
    )?;
    c.eq(
        &item_name(bin, SIGDN_DESKTOPABSOLUTEPARSING),
        CLSID_RECYCLE_BIN_TEXT,
        "its parsing name",
    )?;
    c.eq(&item_name(bin, SIGDN_PARENTRELATIVEEDITING), "Recycle Bin", "its editing name")?;
    c.ok(item_name_hr(bin, SIGDN_FILESYSPATH) == E_INVALIDARG, "it has no file-system path")?;
    let want =
        SFGAO_FOLDER | SFGAO_HASPROPSHEET | SFGAO_DROPTARGET | SFGAO_CANLINK | SFGAO_CANRENAME;
    let got = all_attributes(bin);
    let mut s = String::new();
    let _ = write!(s, "its attributes: got {got:#x}, want {want:#x}");
    c.ok(got == want, &s)?;
    release(bin);
    // Its own item ID list, through the known folder it is.
    let mut list = core::ptr::null_mut();
    // SAFETY: an out pointer.
    c.ok(
        unsafe {
            SHGetKnownFolderIDList(&FOLDERID_RECYCLE_BIN, 0, core::ptr::null_mut(), &mut list)
        } == S_OK,
        "SHGetKnownFolderIDList(FOLDERID_RecycleBinFolder)",
    )?;
    let mut buf = [0u16; 260];
    // SAFETY: a list and a MAX_PATH buffer.
    let path = unsafe { SHGetPathFromIDListW(list, buf.as_mut_ptr()) };
    let mut name = core::ptr::null_mut();
    // SAFETY: a list and an out pointer.
    let named = unsafe { SHGetNameFromIDList(list, SIGDN_DESKTOPABSOLUTEPARSING, &mut name) };
    // SAFETY: a list shell32 made.
    unsafe { ILFree(list) };
    c.ok(path == 0, "SHGetPathFromIDListW: the Recycle Bin has no path")?;
    c.ok(named == S_OK, "its parsing name")?;
    c.eq(&take_string(name), CLSID_RECYCLE_BIN_TEXT, "which is its CLSID")?;
    Ok(())
}

/// Property stores: the one a parsing name gives and the item's own.
fn property_stores(c: &mut Checks, dir: &str) -> Result<(), u32> {
    let mut path = String::from(dir);
    path.push_str("props.galaprop");
    c.ok(write_file(&path, b"hello gala\n").is_ok(), "a file to read the properties of")?;
    let name = wide(&path);
    let mut from_name = core::ptr::null_mut();
    // SAFETY: a NUL-terminated name and an out pointer.
    let hr = unsafe {
        SHGetPropertyStoreFromParsingName(
            name.as_ptr(),
            core::ptr::null_mut(),
            0,
            &IID_IPROPERTYSTORE,
            &mut from_name,
        )
    };
    c.ok(hr == S_OK && !from_name.is_null(), "SHGetPropertyStoreFromParsingName")?;
    let item = item2_from(&path);
    c.ok(!item.is_null(), "SHCreateItemFromParsingName(IID_IShellItem2)")?;
    let own = item2_store(item);
    c.ok(!own.is_null(), "IShellItem2::GetPropertyStore")?;
    let (n1, n2) = (store_count(from_name), store_count(own));
    let mut s = String::new();
    let _ = write!(s, "the two stores hold the same keys: {n1} and {n2}");
    c.ok(n1 == n2 && n1 > 0, &s)?;
    // The values, from the store a parsing name gave.
    c.eq(
        &store_text(from_name, &PKEY_ITEM_NAME_DISPLAY),
        "props.galaprop",
        "System.ItemNameDisplay",
    )?;
    c.eq(&store_text(from_name, &PKEY_ITEM_TYPE), ".galaprop", "System.ItemType")?;
    c.eq(&store_text(from_name, &PKEY_ITEM_TYPE_TEXT), "GALAPROP File", "System.ItemTypeText")?;
    c.ok(store_text(from_name, &PKEY_PARSING_PATH) == path, "System.ParsingPath is its path")?;
    let (vt, size) = store_number(from_name, &PKEY_SIZE);
    let mut s = String::new();
    let _ = write!(s, "System.Size: vt {vt}, {size}");
    c.ok(vt == 21 && size == 11, &s)?;
    let (vt, attrs) = store_number(from_name, &PKEY_FILE_ATTRIBUTES);
    c.ok(vt == 19 && attrs as u32 == attributes(&path).0, "System.FileAttributes")?;
    let (vt, when) = store_number(from_name, &PKEY_DATE_MODIFIED);
    c.ok(vt == 64 && when > 0, "System.DateModified is a FILETIME")?;
    let (vt, folder) = store_number(from_name, &PKEY_IS_FOLDER);
    c.ok(vt == 11 && folder == 0, "System.IsFolder: not a folder")?;
    // A key no file has a value for answers, as Windows' store does.
    let (hr, v) = store_value(from_name, &PKEY_MUSIC_ARTIST);
    c.ok(hr == S_OK && v.vt == 0, "a key the store has not: S_OK and VT_EMPTY")?;
    // The store is read-only.
    let set: extern "system" fn(*mut c_void, *const PropertyKey, *const PropVariant) -> HResult =
        method(from_name, 6);
    let value = PropVariant { vt: 19, reserved: [0; 3], value: [7, 0] };
    c.ok(
        set(from_name, &PKEY_FILE_ATTRIBUTES, &value) == STG_E_ACCESSDENIED,
        "SetValue: STG_E_ACCESSDENIED",
    )?;
    let commit: extern "system" fn(*mut c_void) -> HResult = method(from_name, 7);
    c.ok(commit(from_name) == STG_E_ACCESSDENIED, "Commit: STG_E_ACCESSDENIED")?;
    release(own);
    release(from_name);
    // IShellItem2's typed getters.
    let (hr, got) = item2_text(item, &PKEY_ITEM_NAME_DISPLAY);
    c.ok(hr == S_OK, "IShellItem2::GetString")?;
    c.eq(&got, "props.galaprop", "its System.ItemNameDisplay")?;
    let (hr, size) = item2_u64(item, &PKEY_SIZE);
    c.ok(hr == S_OK && size == 11, "GetUInt64(System.Size)")?;
    let (hr, got) = item2_u32(item, &PKEY_FILE_ATTRIBUTES);
    c.ok(hr == S_OK && got == attributes(&path).0, "GetUInt32(System.FileAttributes)")?;
    let (hr, when) = item2_time(item, &PKEY_DATE_MODIFIED);
    c.ok(hr == S_OK && when > 0, "GetFileTime(System.DateModified)")?;
    // A number asked for as text is written out; text asked for as a
    // number is a type mismatch.
    let (hr, got) = item2_text(item, &PKEY_FILE_ATTRIBUTES);
    let mut want = String::new();
    let _ = write!(want, "{}", attributes(&path).0);
    c.ok(hr == S_OK, "GetString of a number")?;
    c.eq(&got, &want, "which is the number written out")?;
    let (hr, _) = item2_u32(item, &PKEY_ITEM_NAME_DISPLAY);
    c.ok(hr == TYPE_E_TYPEMISMATCH, "GetUInt32 of a string: TYPE_E_TYPEMISMATCH")?;
    // The store through BindToHandler.
    let bind: extern "system" fn(
        *mut c_void,
        *mut c_void,
        *const Guid,
        *const Guid,
        *mut *mut c_void,
    ) -> HResult = method(item, 3);
    let mut bound = core::ptr::null_mut();
    c.ok(
        bind(item, core::ptr::null_mut(), &BHID_PROPERTYSTORE, &IID_IPROPERTYSTORE, &mut bound)
            == S_OK,
        "BindToHandler(BHID_PropertyStore)",
    )?;
    let got = store_text(bound, &PKEY_ITEM_NAME_DISPLAY);
    c.eq(&got, "props.galaprop", "the same item's properties")?;
    release(bound);
    release(item);
    // A folder: no size, and its own type.
    let folder = item2_from(dir.trim_end_matches('\\'));
    c.ok(!folder.is_null(), "the folder as an IShellItem2")?;
    let store = item2_store(folder);
    c.ok(!store.is_null(), "its store")?;
    let (hr, v) = store_value(store, &PKEY_SIZE);
    c.ok(hr == S_OK && v.vt == 0, "a folder's System.Size is VT_EMPTY")?;
    c.eq(&store_text(store, &PKEY_ITEM_TYPE), "Directory", "a folder's System.ItemType")?;
    c.eq(&store_text(store, &PKEY_ITEM_TYPE_TEXT), "File folder", "its System.ItemTypeText")?;
    let (vt, is_folder) = store_number(store, &PKEY_IS_FOLDER);
    c.ok(vt == 11 && is_folder != 0, "its System.IsFolder")?;
    let (hr, _) = item2_u64(folder, &PKEY_SIZE);
    c.ok(hr == E_NOT_FOUND, "GetUInt64 of a value it has not: ERROR_NOT_FOUND")?;
    release(store);
    release(folder);
    remove(&path);
    Ok(())
}

/// Context menus and data objects through GetUIObjectOf.
fn ui_objects(c: &mut Checks, dir: &str) -> Result<(), u32> {
    // A directory: every Windows has the shell's own verbs for one,
    // whatever it has registered for a file's extension.
    let mut path = String::from(dir);
    path.push_str("menu.d");
    let w = wide(&path);
    // SAFETY: a NUL-terminated path.
    unsafe { CreateDirectoryW(w.as_ptr(), core::ptr::null_mut()) };
    c.ok(attributes(&path).0 != INVALID, "a folder to make a menu for")?;
    let list = parse(&path);
    c.ok(!list.is_null(), "its item ID list")?;
    let mut folder = core::ptr::null_mut();
    let mut child = core::ptr::null();
    // SAFETY: a list shell32 made and out pointers.
    c.ok(
        unsafe { SHBindToParent(list, &IID_ISHELLFOLDER, &mut folder, &mut child) } == S_OK,
        "its folder",
    )?;
    // The context menu.
    let (hr, cm) = ui_object(folder, child, &IID_ICONTEXTMENU);
    c.ok(hr == S_OK && !cm.is_null(), "GetUIObjectOf(IID_IContextMenu)")?;
    let (verbs, default, open_at) = menu_verbs(cm);
    let mut s = String::from("the menu's verbs:");
    for v in &verbs {
        s.push(' ');
        s.push_str(v);
    }
    line(&s);
    c.ok(
        in_order(&verbs, &["open", "cut", "copy", "delete", "properties"]),
        "the shell's own verbs, in Windows' order",
    )?;
    // Windows has a Rename item, but GetCommandString names no verb for
    // it; gala's menu answers "rename" there.
    c.gala_answer(verbs.iter().any(|v| v == "rename"), "a rename verb")?;
    c.eq(&default, "open", "the default verb")?;
    c.ok(open_at != usize::MAX, "which has an offset")?;
    let string: extern "system" fn(*mut c_void, usize, u32, *mut u32, *mut u16, u32) -> HResult =
        method(cm, 5);
    let mut help = [0u16; 128];
    let hr = string(cm, open_at, GCS_HELPTEXTW, core::ptr::null_mut(), help.as_mut_ptr(), 128);
    c.ok(hr == S_OK && !text(&help).is_empty(), "GetCommandString(GCS_HELPTEXTW)")?;
    release(cm);
    // The data object.
    let (hr, object) = ui_object(folder, child, &IID_IDATAOBJECT);
    c.ok(hr == S_OK && !object.is_null(), "GetUIObjectOf(IID_IDataObject)")?;
    let cida = clipboard_format("Shell IDList Array");
    let formats = data_formats(object);
    c.ok(formats.contains(&CF_HDROP), "EnumFormatEtc lists CF_HDROP")?;
    c.ok(cida != 0 && formats.contains(&(cida as u16)), "EnumFormatEtc lists CFSTR_SHELLIDLIST")?;
    c.ok(data_has(object, CF_HDROP) == S_OK, "QueryGetData(CF_HDROP)")?;
    // A format nobody offers (one of this test's own).
    let mine = clipboard_format("gala-explorer-test") as u16;
    c.ok(data_has(object, mine) == S_FALSE, "QueryGetData of another format: S_FALSE")?;
    let (hr, drop) = data_block(object, CF_HDROP);
    c.ok(hr == S_OK && !drop.is_null(), "GetData(CF_HDROP)")?;
    // SAFETY: an HDROP the data object gave.
    let count = unsafe { DragQueryFileW(drop, u32::MAX, core::ptr::null_mut(), 0) };
    let mut dropped = [0u16; 300];
    // SAFETY: as above, with our buffer.
    unsafe { DragQueryFileW(drop, 0, dropped.as_mut_ptr(), 300) };
    c.ok(count == 1 && text(&dropped) == path, "which holds the file's path")?;
    let mut medium =
        StgMedium { tymed: TYMED_HGLOBAL, handle: drop, release: core::ptr::null_mut() };
    // SAFETY: the medium GetData filled.
    unsafe { ReleaseStgMedium(&mut medium) };
    let (hr, ids) = data_block(object, cida as u16);
    c.ok(hr == S_OK && !ids.is_null(), "GetData(CFSTR_SHELLIDLIST)")?;
    // SAFETY: a CIDA block the data object gave.
    let selected = unsafe {
        let p = GlobalLock(ids);
        let n = if p.is_null() { 0 } else { p.cast::<u32>().read_unaligned() };
        if !p.is_null() {
            GlobalUnlock(ids);
        }
        n
    };
    c.ok(selected == 1, "whose CIDA names one item")?;
    let mut medium =
        StgMedium { tymed: TYMED_HGLOBAL, handle: ids, release: core::ptr::null_mut() };
    // SAFETY: as above.
    unsafe { ReleaseStgMedium(&mut medium) };
    release(object);
    // The same object through the item's own BindToHandler.
    let item = item_from(&path);
    c.ok(!item.is_null(), "the file as an IShellItem")?;
    let bind: extern "system" fn(
        *mut c_void,
        *mut c_void,
        *const Guid,
        *const Guid,
        *mut *mut c_void,
    ) -> HResult = method(item, 3);
    let mut bound = core::ptr::null_mut();
    c.ok(
        bind(item, core::ptr::null_mut(), &BHID_DATAOBJECT, &IID_IDATAOBJECT, &mut bound) == S_OK,
        "BindToHandler(BHID_DataObject)",
    )?;
    c.ok(data_has(bound, CF_HDROP) == S_OK, "which offers CF_HDROP too")?;
    release(bound);
    release(item);
    // An interface the namespace has no object for.
    let (hr, icon) = ui_object(folder, child, &IID_IEXTRACTICONW);
    c.gala_answer(hr == E_NOINTERFACE && icon.is_null(), "GetUIObjectOf of an icon handler")?;
    if !icon.is_null() {
        release(icon);
    }
    release(folder);
    // SAFETY: a list shell32 made.
    unsafe { ILFree(list) };
    let w = wide(&path);
    // SAFETY: a NUL-terminated path.
    unsafe { RemoveDirectoryW(w.as_ptr()) };
    Ok(())
}

/// Deleting to the Recycle Bin, and what the bin then holds.
fn recycling(c: &mut Checks, dir: &str) -> Result<(), u32> {
    let mut path = String::from(dir);
    path.push_str("recycled.galaprop");
    c.ok(write_file(&path, b"recycle me\n").is_ok(), "a file to delete")?;
    c.ok(delete_file(&path, true) == 0, "SHFileOperationW(FO_DELETE | FOF_ALLOWUNDO)")?;
    c.ok(attributes(&path).0 == INVALID, "the file is gone from its folder")?;
    let bin = item_from(CLSID_RECYCLE_BIN_TEXT);
    c.ok(!bin.is_null(), "the Recycle Bin")?;
    let deleted = child_named(bin, &path);
    release(bin);
    c.ok(!deleted.is_null(), "which lists it by the path it came from")?;
    let store_path = item_name(deleted, SIGDN_FILESYSPATH);
    c.ok(
        store_path.contains("$Recycle.Bin") && store_path.contains("\\$R"),
        "its file is in the recycle store",
    )?;
    c.ok(
        item_name(deleted, SIGDN_DESKTOPABSOLUTEPARSING) == store_path,
        "its parsing name is that file",
    )?;
    c.eq(
        &item_name(deleted, SIGDN_PARENTRELATIVEEDITING),
        "recycled.galaprop",
        "its editing name",
    )?;
    let want =
        SFGAO_FILESYSTEM | SFGAO_HASPROPSHEET | SFGAO_CANMOVE | SFGAO_CANDELETE | SFGAO_STREAM;
    let got = all_attributes(deleted);
    let mut s = String::new();
    let _ = write!(s, "a deleted item's attributes: got {got:#x}, want {want:#x}");
    c.ok(got == want, &s)?;
    c.ok(got & (SFGAO_CANCOPY | SFGAO_CANRENAME) == 0, "it cannot be copied or renamed")?;
    // Where it came from, in its property store.
    let mut as_item2 = core::ptr::null_mut();
    let qi: extern "system" fn(*mut c_void, *const Guid, *mut *mut c_void) -> HResult =
        method(deleted, 0);
    c.ok(qi(deleted, &IID_ISHELLITEM2, &mut as_item2) == S_OK, "it is an IShellItem2")?;
    let store = item2_store(as_item2);
    c.ok(!store.is_null(), "its property store")?;
    let from = store_text(store, &PKEY_RECYCLE_DELETED_FROM);
    c.ok(from == dir.trim_end_matches('\\'), "System.Recycle.DeletedFrom")?;
    c.eq(
        &store_text(store, &PKEY_ITEM_NAME_DISPLAY),
        "recycled.galaprop",
        "its System.ItemNameDisplay",
    )?;
    release(store);
    release(as_item2);
    release(deleted);
    // The store's two files, taken away again (the test leaves nothing
    // in the user's Recycle Bin).
    let cut = store_path.rfind("\\$R").map(|i| i + 3);
    if let Some(at) = cut {
        let mut record = String::from(&store_path[..at - 2]);
        record.push_str("$I");
        record.push_str(&store_path[at..]);
        remove(&record);
    }
    remove(&store_path);
    // Without FOF_ALLOWUNDO a delete is for good: nothing reaches the bin.
    let mut gone = String::from(dir);
    gone.push_str("forgood.galaprop");
    c.ok(write_file(&gone, b"for good\n").is_ok(), "another file")?;
    c.ok(delete_file(&gone, false) == 0, "SHFileOperationW(FO_DELETE)")?;
    let bin = item_from(CLSID_RECYCLE_BIN_TEXT);
    let found = child_named(bin, &gone);
    release(bin);
    if !found.is_null() {
        release(found);
    }
    c.ok(found.is_null(), "a delete for good puts nothing in the Recycle Bin")?;
    Ok(())
}

/// Part D: the namespace's rest (the desktop's own files, the Recycle
/// Bin, property stores, context menus and data objects).
fn rest(c: &mut Checks) -> Result<(), u32> {
    let dir = scratch();
    recycle_bin_item(c)?;
    desktop_items(c)?;
    property_stores(c, &dir)?;
    ui_objects(c, &dir)?;
    recycling(c, &dir)?;
    let w = wide(dir.trim_end_matches('\\'));
    // SAFETY: a NUL-terminated path.
    unsafe { RemoveDirectoryW(w.as_ptr()) };
    Ok(())
}

/// A clipboard format registered by name (CFSTR_SHELLIDLIST).
fn clipboard_format(name: &str) -> u32 {
    let w = wide(name);
    // SAFETY: a NUL-terminated name.
    unsafe { RegisterClipboardFormatW(w.as_ptr()) }
}

fn test() -> Result<(), u32> {
    let mut c = Checks { n: 0, gala: is_gala() };
    // SAFETY: plain call (COINIT_APARTMENTTHREADED).
    unsafe { CoInitializeEx(core::ptr::null_mut(), 2) };
    let root = env("SystemRoot").unwrap_or(String::from("C:\\Windows"));
    let mut wsl = root.clone();
    wsl.push_str("\\System32\\wsl.exe");
    let wsl_ready = import(&mut c, &wsl)?;
    if wsl_ready {
        plumbing(&mut c, &wsl)?;
        line("plumbing ok");
    }
    namespace(&mut c, wsl_ready)?;
    line("namespace ok");
    rest(&mut c)?;
    line("rest ok");
    if wsl_ready && c.gala {
        // gala's explorer.exe, driven by the screen check.
        screen(&mut c, &wsl)?;
    }
    Ok(())
}

#[unsafe(no_mangle)]
pub extern "C" fn mainCRTStartup() -> ! {
    // SAFETY: the process's command line.
    let cmd = unsafe {
        let p = GetCommandLineW();
        let mut n = 0;
        while *p.add(n) != 0 {
            n += 1;
        }
        String::from_utf16_lossy(core::slice::from_raw_parts(p, n))
    };
    if cmd.contains("\" open ") {
        // SAFETY: ends the process.
        unsafe { ExitProcess(open_mode(&cmd)) };
    }
    let code = match test() {
        Ok(()) => {
            line("ok");
            0
        }
        Err(n) => n,
    };
    // SAFETY: ends the process.
    unsafe { ExitProcess(code) }
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    line("panic");
    // SAFETY: ends the process.
    unsafe { ExitProcess(0xdead) }
}
