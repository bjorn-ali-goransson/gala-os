//! The system's files and keys have Windows' DACLs (docs/SECURITY.md
//! "Security descriptors on objects"), with the results of Windows: what
//! the caller may write depends on who it is, as Microsoft documents the
//! defaults ("How User Account Control works", "Registry Key Security
//! and Access Rights", the folders' DACLs as `icacls` shows them on
//! Windows 11).
//!
//! The program finds out who it is from its token (SYSTEM; an elevated
//! administrator, TokenElevation 1; anyone else, the boot user's
//! filtered token included) and checks, for each:
//!
//! - `C:\Windows\System32`, `C:\Program Files` (a file and a folder) and
//!   the root `C:\` (a file): only an elevated administrator or SYSTEM
//!   makes one; anyone else gets ERROR_ACCESS_DENIED. On the root,
//!   anyone makes a folder (Authenticated Users' "create folders"), and
//!   a file in the folder they made.
//! - `C:\ProgramData`, `C:\Windows\Temp` and the temporary directory:
//!   anyone makes a file.
//! - `C:\Windows\System32\config` (the registry's files): only an
//!   administrator or SYSTEM lists it.
//! - HKLM\SOFTWARE and HKLM\SYSTEM: everyone reads; only an elevated
//!   administrator or SYSTEM opens them for setting values or creates a
//!   subkey (one level or several at once).
//! - HKLM\SAM and HKLM\SECURITY: only SYSTEM opens them for reading; an
//!   elevated administrator gets READ_CONTROL (to change the DACL) and
//!   nothing more; anyone else nothing.
//! - HKCU: anyone makes a subkey of their own Software key.
//! - `C:\gala` (gala's run directory, when there is one: a folder made
//!   at the root, as a user's own working folder there is): anyone makes
//!   a file.
//!
//! Prints `acl_test: as <who>: <n> checks`, then `acl_test: ok` and exits
//! with 0, or prints `acl_test: check N (<what>) got X, expected Y` and
//! exits with N.

#![no_std]
#![no_main]

use core::ffi::c_void;

use ntrt as _;

type Handle = usize;

#[link(name = "kernel32", kind = "raw-dylib")]
unsafe extern "system" {
    fn GetStdHandle(which: u32) -> Handle;
    fn WriteFile(h: Handle, buf: *const u8, len: u32, written: *mut u32, overlapped: usize) -> i32;
    fn ExitProcess(code: u32) -> !;
    fn CloseHandle(h: Handle) -> i32;
    fn CreateFileW(
        name: *const u16,
        access: u32,
        share: u32,
        sa: *const c_void,
        disposition: u32,
        flags: u32,
        template: Handle,
    ) -> Handle;
    fn DeleteFileW(name: *const u16) -> i32;
    fn CreateDirectoryW(name: *const u16, sa: *const c_void) -> i32;
    fn RemoveDirectoryW(name: *const u16) -> i32;
    fn GetFileAttributesW(name: *const u16) -> u32;
    fn GetTempPathW(length: u32, buffer: *mut u16) -> u32;
    fn GetLastError() -> u32;
    fn GetCurrentProcess() -> Handle;
}

#[link(name = "advapi32", kind = "raw-dylib")]
unsafe extern "system" {
    fn OpenProcessToken(process: Handle, access: u32, token: *mut Handle) -> i32;
    fn GetTokenInformation(
        token: Handle,
        class: u32,
        info: *mut c_void,
        length: u32,
        returned: *mut u32,
    ) -> i32;
    fn RegOpenKeyExW(
        key: usize,
        sub: *const u16,
        options: u32,
        access: u32,
        out: *mut usize,
    ) -> u32;
    fn RegCreateKeyExW(
        key: usize,
        sub: *const u16,
        reserved: u32,
        class: *const u16,
        options: u32,
        access: u32,
        sa: *const c_void,
        out: *mut usize,
        disposition: *mut u32,
    ) -> u32;
    fn RegDeleteKeyW(key: usize, sub: *const u16) -> u32;
    fn RegCloseKey(key: usize) -> u32;
}

const TOKEN_QUERY: u32 = 8;
const TOKEN_USER: u32 = 1;
const TOKEN_ELEVATION: u32 = 20;
const ERROR_ACCESS_DENIED: u64 = 5;
const GENERIC_WRITE: u32 = 0x4000_0000;
const FILE_LIST_DIRECTORY: u32 = 1;
const CREATE_NEW: u32 = 1;
const OPEN_EXISTING: u32 = 3;
const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
const INVALID_FILE_ATTRIBUTES: u32 = u32::MAX;
const HKEY_CURRENT_USER: usize = 0x8000_0001;
const HKEY_LOCAL_MACHINE: usize = 0x8000_0002;
const KEY_READ: u32 = 0x2_0019;
const KEY_SET_VALUE: u32 = 2;
const KEY_ALL_ACCESS: u32 = 0xf_003f;
const READ_CONTROL: u32 = 0x2_0000;

// ---- Output and checks ---------------------------------------------------

fn print(text: &[u8]) {
    let mut written = 0;
    // SAFETY: valid arguments.
    unsafe {
        WriteFile(GetStdHandle(-11i32 as u32), text.as_ptr(), text.len() as u32, &mut written, 0)
    };
}

struct Line {
    buf: [u8; 200],
    n: usize,
}

impl Line {
    fn new() -> Self {
        Self { buf: [0; 200], n: 0 }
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

    fn dec(self, v: u64) -> Self {
        let mut d = [0u8; 20];
        let mut i = d.len();
        let mut v = v;
        loop {
            i -= 1;
            d[i] = b'0' + (v % 10) as u8;
            v /= 10;
            if v == 0 {
                break;
            }
        }
        self.s(&d[i..])
    }

    fn print(self) {
        print(&self.buf[..self.n]);
    }
}

struct Checks(u32);

impl Checks {
    /// Win32 error `got` (0: success) of `what` is `want`.
    fn eq(&mut self, what: &str, got: u64, want: u64) -> Result<(), u32> {
        self.0 += 1;
        if got == want {
            return Ok(());
        }
        Line::new()
            .s(b"acl_test: check ")
            .dec(u64::from(self.0))
            .s(b" (")
            .s(what.as_bytes())
            .s(b") got ")
            .dec(got)
            .s(b", expected ")
            .dec(want)
            .s(b"\r\n")
            .print();
        Err(self.0)
    }
}

/// `s` as NUL-terminated UTF-16 (at most N - 1 units).
fn wide<const N: usize>(s: &str) -> [u16; N] {
    let mut b = [0u16; N];
    for (slot, c) in b.iter_mut().take(N - 1).zip(s.encode_utf16()) {
        *slot = c;
    }
    b
}

type Path = [u16; 300];

// ---- Files and keys --------------------------------------------------------

/// Creates file `path` (it must not exist) for writing and closes it:
/// 0 or the error. A file made is deleted again.
fn make_file(path: &Path) -> u64 {
    // SAFETY: our NUL-terminated path; the handle is ours.
    unsafe {
        let h = CreateFileW(path.as_ptr(), GENERIC_WRITE, 0, core::ptr::null(), CREATE_NEW, 0, 0);
        if h as isize == -1 {
            return u64::from(GetLastError());
        }
        CloseHandle(h);
        if DeleteFileW(path.as_ptr()) == 0 {
            return 1_000_000 + u64::from(GetLastError());
        }
    }
    0
}

/// Creates directory `path`: 0 or the error (it stays, for `remove`).
fn make_dir(path: &Path) -> u64 {
    // SAFETY: our NUL-terminated path.
    if unsafe { CreateDirectoryW(path.as_ptr(), core::ptr::null()) } == 0 {
        // SAFETY: plain call.
        return u64::from(unsafe { GetLastError() });
    }
    0
}

/// Removes directory `path`: 0 or the error.
fn remove_dir(path: &Path) -> u64 {
    // SAFETY: our NUL-terminated path.
    if unsafe { RemoveDirectoryW(path.as_ptr()) } == 0 {
        // SAFETY: plain call.
        return u64::from(unsafe { GetLastError() });
    }
    0
}

/// Opens directory `path` for listing: 0 or the error.
fn list_dir(path: &Path) -> u64 {
    // SAFETY: our NUL-terminated path; the handle is ours.
    unsafe {
        let h = CreateFileW(
            path.as_ptr(),
            FILE_LIST_DIRECTORY,
            7,
            core::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            0,
        );
        if h as isize == -1 {
            return u64::from(GetLastError());
        }
        CloseHandle(h);
    }
    0
}

/// Opens key `sub` of `root` with `access`: 0 or the error.
fn open_key(root: usize, sub: &str, access: u32) -> u64 {
    let name = wide::<128>(sub);
    let mut key = 0;
    // SAFETY: our NUL-terminated name; the key is ours.
    let e = unsafe { RegOpenKeyExW(root, name.as_ptr(), 0, access, &mut key) };
    if e == 0 {
        // SAFETY: the key just opened.
        unsafe { RegCloseKey(key) };
    }
    u64::from(e)
}

/// Creates key `sub` of `root` (with any missing parents), then deletes
/// it and the parents it named after `keep` (the part that existed): 0 or
/// the error.
fn make_key(root: usize, sub: &str, keep: &str) -> u64 {
    let name = wide::<128>(sub);
    let (mut key, mut disposition) = (0, 0);
    // SAFETY: our NUL-terminated name; the key is ours.
    let e = unsafe {
        RegCreateKeyExW(
            root,
            name.as_ptr(),
            0,
            core::ptr::null(),
            0,
            KEY_ALL_ACCESS,
            core::ptr::null(),
            &mut key,
            &mut disposition,
        )
    };
    if e != 0 {
        return u64::from(e);
    }
    // SAFETY: the key just made.
    unsafe { RegCloseKey(key) };
    // Delete from the deepest up to `keep`.
    let mut end = sub.len();
    while end > keep.len() {
        let name = wide::<128>(&sub[..end]);
        // SAFETY: our NUL-terminated name.
        let e = unsafe { RegDeleteKeyW(root, name.as_ptr()) };
        if e != 0 {
            return 1_000_000 + u64::from(e);
        }
        end = sub[..end].rfind('\\').unwrap_or(0);
    }
    0
}

// ---- Who we are -----------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
enum Who {
    User,
    Admin,
    System,
}

fn who() -> Option<Who> {
    let mut token = 0;
    // SAFETY: our process's token, into our variable.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return None;
    }
    let mut user = [0u64; 16];
    let mut n = 0u32;
    // SAFETY: TOKEN_USER into our buffer.
    let ok =
        unsafe { GetTokenInformation(token, TOKEN_USER, user.as_mut_ptr().cast(), 128, &mut n) };
    let mut elevated = 0u32;
    // SAFETY: TOKEN_ELEVATION (a DWORD) into our variable.
    let ok2 = unsafe {
        GetTokenInformation(token, TOKEN_ELEVATION, (&raw mut elevated).cast(), 4, &mut n)
    };
    // SAFETY: our handle.
    unsafe { CloseHandle(token) };
    if ok == 0 || ok2 == 0 {
        return None;
    }
    // SID_AND_ATTRIBUTES: the SID's address first.
    let sid = user[0] as *const u8;
    // S-1-5-18: revision 1, one sub-authority, authority 5, 18.
    const SYSTEM: [u8; 12] = [1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0];
    let mut bytes = [0u8; 12];
    for (i, b) in bytes.iter_mut().enumerate() {
        // SAFETY: a SID is at least 12 bytes long.
        *b = unsafe { sid.add(i).read() };
    }
    Some(if bytes == SYSTEM {
        Who::System
    } else if elevated != 0 {
        Who::Admin
    } else {
        Who::User
    })
}

fn run(c: &mut Checks) -> Result<(), u32> {
    let Some(me) = who() else {
        print(b"acl_test: cannot query the token\r\n");
        return Err(1000);
    };
    let admin = me != Who::User;
    // What only an administrator (elevated) or SYSTEM may do.
    let only_admin = if admin { 0 } else { ERROR_ACCESS_DENIED };

    c.eq(
        "a file in System32",
        make_file(&wide("C:\\Windows\\System32\\acl_test.tmp")),
        only_admin,
    )?;
    c.eq(
        "a file in Program Files",
        make_file(&wide("C:\\Program Files\\acl_test.tmp")),
        only_admin,
    )?;
    let dir = wide("C:\\Program Files\\acl_test");
    c.eq("a folder in Program Files", make_dir(&dir), only_admin)?;
    if admin {
        c.eq("removing it", remove_dir(&dir), 0)?;
    }
    c.eq("a file in C:\\", make_file(&wide("C:\\acl_test.tmp")), only_admin)?;
    let dir = wide("C:\\acl_test");
    c.eq("a folder in C:\\", make_dir(&dir), 0)?;
    c.eq("a file in it", make_file(&wide("C:\\acl_test\\a.tmp")), 0)?;
    c.eq("removing it", remove_dir(&dir), 0)?;
    c.eq("a file in ProgramData", make_file(&wide("C:\\ProgramData\\acl_test.tmp")), 0)?;
    c.eq("a file in Windows\\Temp", make_file(&wide("C:\\Windows\\Temp\\acl_test.tmp")), 0)?;
    let mut temp: Path = [0; 300];
    // SAFETY: our buffer, its length in characters.
    let n = unsafe { GetTempPathW(260, temp.as_mut_ptr()) } as usize;
    for (slot, c) in temp[n..].iter_mut().zip("acl_test.tmp".encode_utf16()) {
        *slot = c;
    }
    c.eq("a file in the temporary directory", make_file(&temp), 0)?;
    c.eq("listing System32\\config", list_dir(&wide("C:\\Windows\\System32\\config")), only_admin)?;
    // gala's program directory, where there is one.
    let gala = wide::<300>("C:\\gala");
    // SAFETY: our NUL-terminated path.
    if unsafe { GetFileAttributesW(gala.as_ptr()) } != INVALID_FILE_ATTRIBUTES {
        c.eq("a file in C:\\gala", make_file(&wide("C:\\gala\\acl_test.tmp")), 0)?;
    }

    // The machine's keys.
    c.eq("reading HKLM\\SOFTWARE", open_key(HKEY_LOCAL_MACHINE, "SOFTWARE", KEY_READ), 0)?;
    c.eq(
        "setting values in HKLM\\SOFTWARE",
        open_key(HKEY_LOCAL_MACHINE, "SOFTWARE", KEY_SET_VALUE),
        only_admin,
    )?;
    c.eq(
        "setting values in HKLM\\SYSTEM\\CurrentControlSet",
        open_key(HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet", KEY_SET_VALUE),
        only_admin,
    )?;
    c.eq(
        "a subkey of HKLM\\SOFTWARE",
        make_key(HKEY_LOCAL_MACHINE, "SOFTWARE\\acl_test", "SOFTWARE"),
        only_admin,
    )?;
    c.eq(
        "two levels below HKLM\\SOFTWARE",
        make_key(HKEY_LOCAL_MACHINE, "SOFTWARE\\acl_test_vendor\\product", "SOFTWARE"),
        only_admin,
    )?;
    let secrets = if me == Who::System { 0 } else { ERROR_ACCESS_DENIED };
    for key in ["SAM", "SECURITY"] {
        c.eq("reading a secret hive", open_key(HKEY_LOCAL_MACHINE, key, KEY_READ), secrets)?;
        c.eq(
            "a secret hive's descriptor",
            open_key(HKEY_LOCAL_MACHINE, key, READ_CONTROL),
            only_admin,
        )?;
    }
    if me != Who::System {
        c.eq(
            "a subkey of HKCU\\Software",
            make_key(HKEY_CURRENT_USER, "Software\\acl_test", "Software"),
            0,
        )?;
    }
    let name: &[u8] = match me {
        Who::User => b"a user (not elevated)",
        Who::Admin => b"an elevated administrator",
        Who::System => b"SYSTEM",
    };
    Line::new().s(b"acl_test: as ").s(name).s(b": ").dec(u64::from(c.0)).s(b" checks\r\n").print();
    Ok(())
}

#[unsafe(no_mangle)]
pub extern "C" fn mainCRTStartup() -> ! {
    let mut c = Checks(0);
    let code = match run(&mut c) {
        Ok(()) => {
            print(b"acl_test: ok\r\n");
            0
        }
        Err(n) => n,
    };
    // SAFETY: plain call.
    unsafe { ExitProcess(code) }
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    // SAFETY: ends the process.
    unsafe { ExitProcess(0xc000_0409) }
}
