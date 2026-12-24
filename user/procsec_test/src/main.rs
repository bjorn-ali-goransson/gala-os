//! Access checks on processes, threads and tokens, and the rules for
//! impersonation (docs/SECURITY.md, phase S3), with the results Windows
//! gives by its documented contracts ("Process Security and Access
//! Rights", "Thread Security and Access Rights", "Mandatory Integrity
//! Control", "Privilege Constants" (SeDebugPrivilege), CreateProcess's and
//! DuplicateTokenEx's "default security descriptor", DuplicateHandle,
//! OpenProcessToken, ImpersonateLoggedOnUser's three conditions).
//!
//! It runs as SYSTEM (gala's boot option `as=system`; on Windows `psexec
//! -s`; any other account's run says "skipped") and needs the second
//! local account `galatest` (see access_test).
//!
//! As SYSTEM, with the objects' default descriptors (no attributes given
//! anywhere):
//! - A process it starts suspended, whose DACL it then empties, opens for
//!   PROCESS_VM_READ while SeDebugPrivilege is enabled (SYSTEM's token has
//!   it enabled) and not once it is disabled (ERROR_ACCESS_DENIED).
//! - It logs `galatest` on and starts two children with that token: `B`
//!   at the High integrity level (SetTokenInformation(TokenIntegrityLevel)
//!   raising it, which SYSTEM's SeTcbPrivilege allows), which only waits,
//!   and `A` at Medium, the standard user's own, which inherits three
//!   handles: one to this process with PROCESS_QUERY_LIMITED_INFORMATION
//!   only, an impersonation token of SYSTEM's and one of B's
//!   (SecurityImpersonation, TOKEN_IMPERSONATE | TOKEN_QUERY).
//!
//! A, a standard user at Medium:
//! - OpenProcess of SYSTEM's process is ERROR_ACCESS_DENIED for
//!   PROCESS_VM_WRITE and for PROCESS_QUERY_LIMITED_INFORMATION (SYSTEM's
//!   default DACL grants SYSTEM and Administrators only); OpenThread of
//!   its thread for THREAD_QUERY_LIMITED_INFORMATION too.
//! - OpenProcessToken through the inherited QUERY_LIMITED handle is
//!   ERROR_ACCESS_DENIED (the token's descriptor is SYSTEM's).
//! - DuplicateHandle of that handle asking for PROCESS_VM_READ is
//!   ERROR_ACCESS_DENIED; with DUPLICATE_SAME_ACCESS, or asking for
//!   PROCESS_QUERY_LIMITED_INFORMATION only, it works, and the copy still
//!   reads no memory (ReadProcessMemory: ERROR_ACCESS_DENIED).
//! - (A runs in session 1, B in session 2: TokenSessionId.) Hosting
//!   SYSTEM's pseudo console by its id (GalaConsoleHost, gala's conhost's
//!   call) is STATUS_ACCESS_DENIED; creating an event in
//!   `\Sessions\2\BaseNamedObjects` is STATUS_ACCESS_DENIED; a file
//!   mapping `Global\...` is ERROR_ACCESS_DENIED without
//!   SeCreateGlobalPrivilege (CreateFileMapping's remark), `Local\...`
//!   is made.
//! - NtOpenSymbolicLinkObject of a link whose DACL grants SYSTEM only is
//!   STATUS_ACCESS_DENIED; CreateProcessW of a copy of this program whose
//!   DACL grants everyone FILE_GENERIC_READ but not FILE_EXECUTE is
//!   ERROR_ACCESS_DENIED.
//! - B (the same user, High): OpenProcess for
//!   PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE works (the DACL grants
//!   the user everything; the label leaves those); PROCESS_VM_WRITE (no
//!   write up), PROCESS_VM_READ and PROCESS_QUERY_INFORMATION (the process
//!   label's no read up) are ERROR_ACCESS_DENIED; OpenThread of its thread
//!   for THREAD_GET_CONTEXT too, for SYNCHRONIZE |
//!   THREAD_QUERY_LIMITED_INFORMATION it works.
//! - SetThreadToken with SYSTEM's impersonation token succeeds, but A
//!   holds no SeImpersonatePrivilege, the token is another user's and no
//!   logon of A's made it: the thread gets it at identification level, so
//!   CreateFileW is ERROR_BAD_IMPERSONATION_LEVEL. The same for B's token
//!   (A's user, but above A's integrity level).
//! - ImpersonateSelf(SecurityImpersonation), and a token of its own
//!   LogonUserW (explicit credentials, A's own logon), impersonate fully:
//!   CreateFileW opens.
//!
//! With the argument `linux` (scenario `procsec_lx`; needs busybox in
//! `C:\lx`), kill(2)'s permission rule instead ("Permissions" in
//! kill(2)): as SYSTEM (root, uid 0) it starts a Linux `busybox sleep`
//! (GalaLxSpawn, gala's WSL facade), then a child as `galatest` (a
//! standard user, uid 1001) whose `busybox kill -0` and `busybox kill
//! -TERM` of root's process fail (EPERM: busybox exits with 1), while
//! the same of a sleep of its own succeed (0); root's sleep is still
//! running afterwards.
//!
//! Prints `procsec_test: ok` (or `skipped`) and exits with 0, or prints
//! `procsec_test: check N got X (line L)` and exits with N (A's failing
//! check is A's own line, and the parent's check of A's exit code fails).

#![no_std]
#![no_main]

use core::ffi::c_void;

use ntrt as _;

type Bool = i32;
type Handle = *mut c_void;

#[repr(C)]
struct SecurityAttributes {
    length: u32,
    descriptor: *mut c_void,
    inherit: Bool,
}

#[link(name = "ntdll", kind = "raw-dylib")]
unsafe extern "system" {
    fn GalaLxSpawn(record: *const u8, length: usize, process: *mut Handle) -> u32;
    fn NtCreateSymbolicLinkObject(
        link: *mut Handle,
        access: u32,
        attributes: *const ObjectAttributes,
        target: *const UnicodeString,
    ) -> u32;
    fn NtCreateEvent(
        event: *mut Handle,
        access: u32,
        attributes: *const ObjectAttributes,
        kind: u32,
        initial: u8,
    ) -> u32;
    fn GalaConsoleCreate(flags: u32, size: u32, info: *mut [u32; 2]) -> u32;
    fn GalaConsoleHost(id: u32, event: Handle) -> u32;
    fn NtOpenSymbolicLinkObject(
        link: *mut Handle,
        access: u32,
        attributes: *const ObjectAttributes,
    ) -> u32;
}

#[repr(C)]
struct UnicodeString {
    length: u16,
    maximum: u16,
    buffer: *const u16,
}

#[repr(C)]
struct ObjectAttributes {
    length: u32,
    root: Handle,
    name: *const UnicodeString,
    attributes: u32,
    descriptor: *const c_void,
    qos: *const c_void,
}

/// A symbolic link only SYSTEM may open (its descriptor's DACL), made by
/// the parent for A to fail to open (NtOpenSymbolicLinkObject checks the
/// link's descriptor).
const LINK_NAME: &str = "\\BaseNamedObjects\\procsec-link";
/// A copy of this program whose DACL grants reading but not executing
/// (FILE_GENERIC_READ for everyone): CreateProcess of it is denied.
const NOEXEC_NAME: &str = "C:\\gala\\procsec-noexec.exe";

/// The UTF-16 of `s` (at most 63 units) and its length in bytes.
fn unicode(s: &str, b: &mut [u16; 64]) -> UnicodeString {
    let mut n = 0;
    for c in s.encode_utf16().take(63) {
        b[n] = c;
        n += 1;
    }
    UnicodeString { length: (2 * n) as u16, maximum: (2 * n + 2) as u16, buffer: b.as_ptr() }
}

/// OBJECT_ATTRIBUTES for `name` (case-insensitive) with `descriptor`.
fn attributes(name: &UnicodeString, descriptor: *const c_void) -> ObjectAttributes {
    ObjectAttributes {
        length: core::mem::size_of::<ObjectAttributes>() as u32,
        root: core::ptr::null_mut(),
        name,
        attributes: 0x40,
        descriptor,
        qos: core::ptr::null(),
    }
}

#[link(name = "kernel32", kind = "raw-dylib")]
unsafe extern "system" {
    fn GetLastError() -> u32;
    fn SetLastError(e: u32);
    fn GetStdHandle(which: u32) -> Handle;
    fn WriteFile(h: Handle, buf: *const u8, len: u32, written: *mut u32, ov: *mut c_void) -> Bool;
    fn ExitProcess(code: u32) -> !;
    fn CloseHandle(h: Handle) -> Bool;
    fn GetCurrentProcess() -> Handle;
    fn GetCurrentProcessId() -> u32;
    fn GetCurrentThreadId() -> u32;
    fn GetCommandLineW() -> *const u16;
    fn GetModuleFileNameW(module: Handle, name: *mut u16, size: u32) -> u32;
    fn WaitForSingleObject(h: Handle, ms: u32) -> u32;
    fn GetExitCodeProcess(h: Handle, code: *mut u32) -> Bool;
    fn GetProcessId(h: Handle) -> u32;
    fn CreateEventW(sa: *const c_void, manual: Bool, initial: Bool, name: *const u16) -> Handle;
    fn CreateFileMappingW(
        file: Handle,
        sa: *const c_void,
        protect: u32,
        high: u32,
        low: u32,
        name: *const u16,
    ) -> Handle;
    fn CopyFileW(from: *const u16, to: *const u16, fail_if_exists: Bool) -> Bool;
    fn DeleteFileW(name: *const u16) -> Bool;
    fn TerminateProcess(h: Handle, code: u32) -> Bool;
    fn Sleep(ms: u32);
    fn OpenProcess(access: u32, inherit: Bool, pid: u32) -> Handle;
    fn OpenThread(access: u32, inherit: Bool, tid: u32) -> Handle;
    fn DuplicateHandle(
        source_process: Handle,
        source: Handle,
        target_process: Handle,
        target: *mut Handle,
        access: u32,
        inherit: Bool,
        options: u32,
    ) -> Bool;
    fn ReadProcessMemory(
        process: Handle,
        address: *const c_void,
        buffer: *mut c_void,
        size: usize,
        read: *mut usize,
    ) -> Bool;
    fn CreateFileW(
        name: *const u16,
        access: u32,
        share: u32,
        sa: *const SecurityAttributes,
        disposition: u32,
        flags: u32,
        template: Handle,
    ) -> Handle;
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

#[link(name = "advapi32", kind = "raw-dylib")]
unsafe extern "system" {
    fn LogonUserW(
        user: *const u16,
        domain: *const u16,
        password: *const u16,
        kind: u32,
        provider: u32,
        token: *mut Handle,
    ) -> Bool;
    fn OpenProcessToken(process: Handle, access: u32, token: *mut Handle) -> Bool;
    fn DuplicateTokenEx(
        token: Handle,
        access: u32,
        attributes: *const SecurityAttributes,
        level: u32,
        kind: u32,
        out: *mut Handle,
    ) -> Bool;
    fn SetTokenInformation(token: Handle, class: u32, info: *const u8, length: u32) -> Bool;
    fn GetTokenInformation(
        token: Handle,
        class: u32,
        out: *mut u8,
        len: u32,
        ret: *mut u32,
    ) -> Bool;
    fn AdjustTokenPrivileges(
        token: Handle,
        disable_all: Bool,
        new: *const u32,
        length: u32,
        previous: *mut u8,
        ret: *mut u32,
    ) -> Bool;
    fn EqualSid(a: *const u8, b: *const u8) -> Bool;
    fn SetThreadToken(thread: *mut Handle, token: Handle) -> Bool;
    fn RevertToSelf() -> Bool;
    fn ImpersonateSelf(level: u32) -> Bool;
    fn ImpersonateLoggedOnUser(token: Handle) -> Bool;
    fn SetKernelObjectSecurity(h: Handle, info: u32, sd: *const c_void) -> Bool;
    fn SetFileSecurityW(name: *const u16, info: u32, sd: *const c_void) -> Bool;
    fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
        text: *const u16,
        revision: u32,
        sd: *mut *mut c_void,
        size: *mut u32,
    ) -> Bool;
    #[allow(clippy::too_many_arguments)]
    fn CreateProcessAsUserW(
        token: Handle,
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

const GENERIC_READ: u32 = 0x8000_0000;
const SYNCHRONIZE: u32 = 0x0010_0000;
const PROCESS_VM_READ: u32 = 0x0010;
const PROCESS_VM_WRITE: u32 = 0x0020;
const PROCESS_QUERY_INFORMATION: u32 = 0x0400;
const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
const THREAD_GET_CONTEXT: u32 = 0x0008;
const THREAD_QUERY_LIMITED_INFORMATION: u32 = 0x0800;
const TOKEN_QUERY: u32 = 0x0008;
const TOKEN_IMPERSONATE: u32 = 0x0004;
const TOKEN_DUPLICATE: u32 = 0x0002;
const TOKEN_ADJUST_PRIVILEGES: u32 = 0x0020;
const TOKEN_ALL_ACCESS: u32 = 0x000f_01ff;
const DUPLICATE_SAME_ACCESS: u32 = 2;
const CREATE_SUSPENDED: u32 = 4;
const DACL_SECURITY_INFORMATION: u32 = 4;
const SECURITY_IMPERSONATION: u32 = 2;
const TOKEN_PRIMARY: u32 = 1;
const TOKEN_IMPERSONATION: u32 = 2;
const TOKEN_INTEGRITY_LEVEL: u32 = 25;
const TOKEN_SESSION_ID: u32 = 12;
const PAGE_READWRITE: u32 = 4;
const SE_GROUP_INTEGRITY: u32 = 0x20;
const SE_PRIVILEGE_ENABLED: u32 = 2;
const SE_DEBUG: u32 = 20;
const ERROR_ACCESS_DENIED: u32 = 5;
const ERROR_BAD_IMPERSONATION_LEVEL: u32 = 1346;

const SYSTEM: [u8; 12] = [1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0];
/// The High mandatory level, S-1-16-12288.
const HIGH_LABEL: [u8; 12] = [1, 1, 0, 0, 0, 0, 0, 16, 0, 0x30, 0, 0];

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

fn dec(mut v: u64, b: &mut [u8; 20]) -> &[u8] {
    let mut i = b.len();
    loop {
        i -= 1;
        b[i] = b'0' + (v % 10) as u8;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    &b[i..]
}

fn hex(v: u32) -> [u8; 8] {
    let mut s = [0u8; 8];
    for (i, c) in s.iter_mut().enumerate() {
        let d = (v >> (28 - 4 * i)) & 0xf;
        *c = if d < 10 { b'0' + d as u8 } else { b'a' + d as u8 - 10 };
    }
    s
}

struct Checks {
    n: core::cell::Cell<u32>,
    who: &'static [u8],
}

impl Checks {
    #[track_caller]
    fn ok(&self, cond: bool, got: u64) -> Result<(), u32> {
        self.n.set(self.n.get() + 1);
        if cond {
            return Ok(());
        }
        let mut b = [0u8; 20];
        out(b"procsec_test: ");
        out(self.who);
        out(b"check ");
        out(dec(self.n.get().into(), &mut b));
        out(b" got 0x");
        out(&hex(got as u32));
        out(b" (line ");
        out(dec(core::panic::Location::caller().line().into(), &mut b));
        out(b")\r\n");
        Err(self.n.get())
    }

    #[track_caller]
    fn eq(&self, got: u64, want: u64) -> Result<(), u32> {
        self.ok(got == want, got)
    }

    /// A call that returned `failed` (its failure value) with last error
    /// `error`.
    #[track_caller]
    fn fails(&self, failed: bool, error: u32) -> Result<(), u32> {
        let e = last_error();
        self.ok(failed && e == u64::from(error), if failed { e } else { 0x5ecce55 })
    }
}

fn last_error() -> u64 {
    // SAFETY: a plain call.
    u64::from(unsafe { GetLastError() })
}

fn w<const N: usize>(s: &str) -> [u16; N] {
    let mut b = [0u16; N];
    for (slot, c) in b.iter_mut().zip(s.encode_utf16()) {
        *slot = c;
    }
    b
}

#[repr(C, align(8))]
struct Buf([u8; 512]);

/// The process's command line's words after the program's name.
fn words() -> ([u64; 8], usize, [u16; 16], usize) {
    let mut numbers = [0u64; 8];
    let mut count = 0;
    let mut verb = [0u16; 16];
    let mut verb_len = 0;
    // SAFETY: the process's command line, NUL-terminated.
    let line = unsafe {
        let p = GetCommandLineW();
        let mut n = 0;
        while *p.add(n) != 0 {
            n += 1;
        }
        core::slice::from_raw_parts(p, n)
    };
    // Skip the quoted program name.
    let mut i = 0;
    if line.first() == Some(&u16::from(b'"')) {
        i = 1 + line[1..].iter().position(|&c| c == u16::from(b'"')).map_or(line.len(), |p| p + 1);
    } else {
        while i < line.len() && line[i] != u16::from(b' ') {
            i += 1;
        }
    }
    let mut word = 0;
    while i < line.len() {
        while i < line.len() && line[i] == u16::from(b' ') {
            i += 1;
        }
        let start = i;
        while i < line.len() && line[i] != u16::from(b' ') {
            i += 1;
        }
        if start == i {
            break;
        }
        if word == 0 {
            verb_len = (i - start).min(16);
            verb[..verb_len].copy_from_slice(&line[start..start + verb_len]);
        } else if count < numbers.len() {
            numbers[count] =
                line[start..i].iter().fold(0u64, |v, &c| v * 10 + u64::from(c.wrapping_sub(48)));
            count += 1;
        }
        word += 1;
    }
    (numbers, count, verb, verb_len)
}

/// Whether `token`'s privilege `luid` was set to `on`.
fn set_privilege(token: Handle, luid: u32, on: bool) -> bool {
    let new = [1u32, luid, 0, if on { SE_PRIVILEGE_ENABLED } else { 0 }];
    // SAFETY: our TOKEN_PRIVILEGES and token handle.
    unsafe {
        SetLastError(0xdead);
        AdjustTokenPrivileges(
            token,
            0,
            new.as_ptr(),
            0,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
        ) != 0
            && GetLastError() == 0
    }
}

/// Opens this program's own file for reading (what the impersonation
/// checks try), closing it again; whether it opened.
fn open_own_file() -> bool {
    let mut exe = [0u16; 260];
    // SAFETY: our buffer; the handle is closed.
    unsafe {
        if GetModuleFileNameW(core::ptr::null_mut(), exe.as_mut_ptr(), 260) == 0 {
            return false;
        }
        let h = CreateFileW(
            exe.as_ptr(),
            GENERIC_READ,
            7,
            core::ptr::null(),
            3,
            0x80,
            core::ptr::null_mut(),
        );
        if h as isize == -1 {
            return false;
        }
        CloseHandle(h);
        true
    }
}

/// Child A: a standard user at Medium, given this process's id and
/// thread, a QUERY_LIMITED handle to it, SYSTEM's impersonation token, B's
/// id and thread and B's impersonation token.
fn child_a(arg: &[u64; 8]) -> Result<(), u32> {
    let c = Checks { n: core::cell::Cell::new(0), who: b"child A: " };
    let null = core::ptr::null_mut();
    let [system_pid, system_tid, limited, system_token, b_pid, b_tid, b_token, console] = *arg;
    let (limited, system_token, b_token) =
        (limited as Handle, system_token as Handle, b_token as Handle);
    // SAFETY: plain calls with our buffers and handles throughout.
    unsafe {
        // SYSTEM's process and thread: nothing for a standard user.
        c.fails(
            OpenProcess(PROCESS_VM_WRITE, 0, system_pid as u32).is_null(),
            ERROR_ACCESS_DENIED,
        )?;
        c.fails(
            OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, system_pid as u32).is_null(),
            ERROR_ACCESS_DENIED,
        )?;
        c.fails(
            OpenThread(THREAD_QUERY_LIMITED_INFORMATION, 0, system_tid as u32).is_null(),
            ERROR_ACCESS_DENIED,
        )?;
        // Its token, through the handle it was given: denied.
        let mut token = null;
        c.fails(OpenProcessToken(limited, TOKEN_QUERY, &mut token) == 0, ERROR_ACCESS_DENIED)?;
        // Duplication grants no more than the handle has.
        let me = GetCurrentProcess();
        let mut copy = null;
        c.fails(
            DuplicateHandle(me, limited, me, &mut copy, PROCESS_VM_READ, 0, 0) == 0,
            ERROR_ACCESS_DENIED,
        )?;
        c.ok(
            DuplicateHandle(me, limited, me, &mut copy, 0, 0, DUPLICATE_SAME_ACCESS) != 0,
            last_error(),
        )?;
        let mut byte = 0u8;
        let mut read = 0usize;
        c.fails(
            ReadProcessMemory(copy, (&raw const read).cast(), (&raw mut byte).cast(), 1, &mut read)
                == 0,
            ERROR_ACCESS_DENIED,
        )?;
        CloseHandle(copy);
        c.ok(
            DuplicateHandle(me, limited, me, &mut copy, PROCESS_QUERY_LIMITED_INFORMATION, 0, 0)
                != 0,
            last_error(),
        )?;
        CloseHandle(copy);

        // SYSTEM's pseudo console: not ours to host (its id alone is no
        // handle to it).
        let event = CreateEventW(core::ptr::null(), 1, 0, core::ptr::null());
        c.ok(!event.is_null(), last_error())?;
        c.eq(GalaConsoleHost(console as u32, event).into(), 0xc000_0022)?;
        CloseHandle(event);
        // Session 2's objects (B's session) are not ours to create; a
        // global file mapping takes SeCreateGlobalPrivilege from session 1
        // (ours), a local one does not.
        let mut b = [0u16; 64];
        let name = unicode("\\Sessions\\2\\BaseNamedObjects\\procsec-event", &mut b);
        let oa = attributes(&name, core::ptr::null());
        let mut h = null;
        c.eq(NtCreateEvent(&mut h, 0x001f_0003, &oa, 0, 0).into(), 0xc000_0022)?;
        let global = w::<32>("Global\\procsec-map");
        let invalid = -1isize as Handle;
        c.fails(
            CreateFileMappingW(
                invalid,
                core::ptr::null(),
                PAGE_READWRITE,
                0,
                4096,
                global.as_ptr(),
            )
            .is_null(),
            ERROR_ACCESS_DENIED,
        )?;
        let local = w::<32>("Local\\procsec-map");
        let h =
            CreateFileMappingW(invalid, core::ptr::null(), PAGE_READWRITE, 0, 4096, local.as_ptr());
        c.ok(!h.is_null(), last_error())?;
        CloseHandle(h);

        // A symbolic link only SYSTEM may open.
        let mut b = [0u16; 64];
        let name = unicode(LINK_NAME, &mut b);
        let oa = attributes(&name, core::ptr::null());
        let mut link = null;
        c.eq(NtOpenSymbolicLinkObject(&mut link, 1, &oa).into(), 0xc000_0022)?; // SYMBOLIC_LINK_QUERY
        // A program it may read but not execute.
        let noexec = w::<64>(NOEXEC_NAME);
        let mut startup = [0u8; 104];
        startup[0] = 104;
        let mut info = [0usize; 3];
        c.fails(
            CreateProcessW(
                noexec.as_ptr(),
                null.cast(),
                null,
                null,
                0,
                0,
                null,
                core::ptr::null(),
                startup.as_ptr(),
                &mut info,
            ) == 0,
            ERROR_ACCESS_DENIED,
        )?;

        // B: the same user, above A's level.
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, 0, b_pid as u32);
        c.ok(!h.is_null(), last_error())?;
        c.eq(WaitForSingleObject(h, 0).into(), 0x102)?; // running: timeout
        CloseHandle(h);
        c.fails(OpenProcess(PROCESS_VM_WRITE, 0, b_pid as u32).is_null(), ERROR_ACCESS_DENIED)?;
        c.fails(OpenProcess(PROCESS_VM_READ, 0, b_pid as u32).is_null(), ERROR_ACCESS_DENIED)?;
        c.fails(
            OpenProcess(PROCESS_QUERY_INFORMATION, 0, b_pid as u32).is_null(),
            ERROR_ACCESS_DENIED,
        )?;
        c.fails(OpenThread(THREAD_GET_CONTEXT, 0, b_tid as u32).is_null(), ERROR_ACCESS_DENIED)?;
        let h = OpenThread(SYNCHRONIZE | THREAD_QUERY_LIMITED_INFORMATION, 0, b_tid as u32);
        c.ok(!h.is_null(), last_error())?;
        CloseHandle(h);

        // Impersonation: our own file opens as ourselves.
        c.ok(open_own_file(), last_error())?;
        // SYSTEM's token: identification level only.
        c.ok(SetThreadToken(null.cast(), system_token) != 0, last_error())?;
        c.fails(!open_own_file(), ERROR_BAD_IMPERSONATION_LEVEL)?;
        c.ok(RevertToSelf() != 0, last_error())?;
        // Our own user's, above our level: the same.
        c.ok(SetThreadToken(null.cast(), b_token) != 0, last_error())?;
        c.fails(!open_own_file(), ERROR_BAD_IMPERSONATION_LEVEL)?;
        c.ok(RevertToSelf() != 0, last_error())?;
        // Ourselves: fully.
        c.ok(ImpersonateSelf(SECURITY_IMPERSONATION) != 0, last_error())?;
        c.ok(open_own_file(), last_error())?;
        c.ok(RevertToSelf() != 0, last_error())?;
        // A logon of our own (explicit credentials): fully.
        let mut logon = null;
        let (user, dot, password) = (w::<16>("galatest"), w::<4>("."), w::<16>("Gala-Test-1"));
        c.ok(
            LogonUserW(user.as_ptr(), dot.as_ptr(), password.as_ptr(), 2, 0, &mut logon) != 0,
            last_error(),
        )?;
        c.ok(ImpersonateLoggedOnUser(logon) != 0, last_error())?;
        c.ok(open_own_file(), last_error())?;
        c.ok(RevertToSelf() != 0, last_error())?;
        CloseHandle(logon);
    }
    Ok(())
}

/// The command line `"<exe>" <verb> <numbers...>`.
fn command_line(exe: &[u16], verb: &str, numbers: &[u64]) -> [u16; 400] {
    let mut line = [0u16; 400];
    let mut n = 0;
    let mut push = |c: u16| {
        if n < line.len() - 1 {
            line[n] = c;
            n += 1;
        }
    };
    push(u16::from(b'"'));
    exe.iter().copied().for_each(&mut push);
    push(u16::from(b'"'));
    push(u16::from(b' '));
    verb.encode_utf16().for_each(&mut push);
    for &v in numbers {
        push(u16::from(b' '));
        let mut b = [0u8; 20];
        dec(v, &mut b).iter().for_each(|&d| push(u16::from(d)));
    }
    line
}

/// Starts `busybox <args>` (NUL-separated, each NUL-terminated) on the
/// Linux personality rooted at C:\ (its `/lx/busybox`), with this
/// process's standard output as its fds 0-2: its process handle, or the
/// NTSTATUS.
fn busybox(args: &[u8]) -> Result<Handle, u32> {
    const FILE_TRAVERSE: u32 = 0x20;
    const BACKUP_SEMANTICS: u32 = 0x0200_0000;
    let root_name = w::<4>("C:\\");
    let path = b"/lx/busybox";
    // SAFETY: our buffers; the handles are ours.
    unsafe {
        let root = CreateFileW(
            root_name.as_ptr(),
            FILE_TRAVERSE,
            7,
            core::ptr::null(),
            3,
            BACKUP_SEMANTICS,
            core::ptr::null_mut(),
        );
        if root as isize == -1 {
            return Err(GetLastError());
        }
        let std = GetStdHandle(-11i32 as u32) as u64;
        let mut r = [0u8; 120];
        r[0..4].copy_from_slice(&1u32.to_le_bytes());
        let fields: [u64; 14] = [
            root as u64,
            std,
            std,
            std,
            path.as_ptr() as u64,
            path.len() as u64,
            args.as_ptr() as u64,
            args.len() as u64,
            0,
            0,
            0,
            0,
            0,
            0,
        ];
        for (i, v) in fields.iter().enumerate() {
            r[8 + 8 * i..16 + 8 * i].copy_from_slice(&v.to_le_bytes());
        }
        let mut process = core::ptr::null_mut();
        let status = GalaLxSpawn(r.as_ptr(), r.len(), &mut process);
        CloseHandle(root);
        if status != 0 { Err(status) } else { Ok(process) }
    }
}

/// `busybox <args>`'s exit code once it ends.
fn busybox_code(args: &[u8]) -> Result<u64, u32> {
    let h = busybox(args)?;
    let mut code = 0xdead;
    // SAFETY: our process handle, closed.
    unsafe {
        WaitForSingleObject(h, 60_000);
        GetExitCodeProcess(h, &mut code);
        CloseHandle(h);
    }
    Ok(code.into())
}

/// `kill <signal> <pid>` as busybox's arguments.
fn kill_args(signal: &[u8], pid: u32, b: &mut [u8; 48]) -> usize {
    let mut n = 0;
    let mut digits = [0u8; 20];
    for part in [&b"busybox"[..], b"kill", signal, dec(pid.into(), &mut digits)] {
        b[n..n + part.len()].copy_from_slice(part);
        b[n + part.len()] = 0;
        n += part.len() + 1;
    }
    n
}

/// The standard user's side of `linux`: root's sleep `root_pid` may not
/// be signalled, its own may.
fn linux_child(root_pid: u32) -> Result<(), u32> {
    let c = Checks { n: core::cell::Cell::new(0), who: b"linux child: " };
    let mut b = [0u8; 48];
    for signal in [&b"-0"[..], b"-TERM"] {
        let n = kill_args(signal, root_pid, &mut b);
        c.eq(busybox_code(&b[..n]).unwrap_or_else(|s| 1 << 32 | u64::from(s)), 1)?;
    }
    let mine = busybox(b"busybox\0sleep\x0060\0");
    c.ok(mine.is_ok(), u64::from(mine.err().unwrap_or(0)))?;
    let mine = mine.unwrap_or(core::ptr::null_mut());
    // SAFETY: our process handle.
    let pid = unsafe { GetProcessId(mine) };
    for signal in [&b"-0"[..], b"-KILL"] {
        let n = kill_args(signal, pid, &mut b);
        c.eq(busybox_code(&b[..n]).unwrap_or_else(|s| 1 << 32 | u64::from(s)), 0)?;
    }
    // SAFETY: our process handle, closed.
    unsafe {
        c.eq(WaitForSingleObject(mine, 30_000).into(), 0)?;
        CloseHandle(mine);
    }
    Ok(())
}

/// `linux`: root's sleep, then the standard user's child.
fn run_linux() -> Result<(), u32> {
    let c = Checks { n: core::cell::Cell::new(0), who: b"" };
    let null = core::ptr::null_mut();
    // SAFETY: plain calls with our buffers and handles throughout.
    unsafe {
        let mut token = null;
        c.ok(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) != 0, last_error())?;
        let mut b = Buf([0; 512]);
        let mut n = 0;
        c.ok(GetTokenInformation(token, 1, b.0.as_mut_ptr(), 512, &mut n) != 0, last_error())?;
        if EqualSid(b.0.as_ptr().cast::<*const u8>().read(), SYSTEM.as_ptr()) == 0 {
            return Err(SKIPPED);
        }
        CloseHandle(token);
        let root = busybox(b"busybox\0sleep\x00120\0");
        c.ok(root.is_ok(), u64::from(root.err().unwrap_or(0)))?;
        let root = root.unwrap_or(null);
        let root_pid = GetProcessId(root);
        let mut user = null;
        let (name, dot, password) = (w::<16>("galatest"), w::<4>("."), w::<16>("Gala-Test-1"));
        c.ok(
            LogonUserW(name.as_ptr(), dot.as_ptr(), password.as_ptr(), 2, 0, &mut user) != 0,
            last_error(),
        )?;
        let mut exe = [0u16; 260];
        let len = GetModuleFileNameW(null, exe.as_mut_ptr(), 260) as usize;
        c.ok(len > 0, 0)?;
        let mut line = command_line(&exe[..len], "lxchild", &[root_pid.into()]);
        let mut startup = [0u8; 104];
        startup[0] = 104;
        let mut info = [0usize; 3];
        c.ok(
            CreateProcessAsUserW(
                user,
                exe.as_ptr(),
                line.as_mut_ptr(),
                null,
                null,
                0,
                0,
                null,
                core::ptr::null(),
                startup.as_ptr(),
                &mut info,
            ) != 0,
            last_error(),
        )?;
        c.eq(u64::from(WaitForSingleObject(info[0] as Handle, 120_000)), 0)?;
        let mut code = 0;
        c.ok(GetExitCodeProcess(info[0] as Handle, &mut code) != 0, last_error())?;
        c.eq(code.into(), 0)?;
        // Root's sleep was not ended by the refused SIGTERM.
        c.eq(WaitForSingleObject(root, 0).into(), 0x102)?;
        TerminateProcess(root, 0);
        for h in [info[0] as Handle, info[1] as Handle, root, user] {
            CloseHandle(h);
        }
    }
    Ok(())
}

/// What a skipped run returns: the machine lacks what the test needs.
const SKIPPED: u32 = u32::MAX;

fn run() -> Result<(), u32> {
    let c = Checks { n: core::cell::Cell::new(0), who: b"" };
    let null = core::ptr::null_mut();
    // SAFETY: plain calls with our buffers and handles throughout.
    unsafe {
        let mut token = null;
        c.ok(
            OpenProcessToken(
                GetCurrentProcess(),
                TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_ADJUST_PRIVILEGES,
                &mut token,
            ) != 0,
            last_error(),
        )?;
        let mut b = Buf([0; 512]);
        let mut n = 0;
        c.ok(GetTokenInformation(token, 1, b.0.as_mut_ptr(), 512, &mut n) != 0, last_error())?;
        if EqualSid(b.0.as_ptr().cast::<*const u8>().read(), SYSTEM.as_ptr()) == 0 {
            return Err(SKIPPED);
        }
        let mut exe = [0u16; 260];
        let len = GetModuleFileNameW(null, exe.as_mut_ptr(), 260) as usize;
        c.ok(len > 0, 0)?;
        let exe = &exe[..len];
        let mut startup = [0u8; 104];
        startup[0] = 104;

        // SeDebugPrivilege: a process whose DACL grants nothing.
        let mut line = command_line(exe, "wait", &[]);
        let mut info = [0usize; 3];
        c.ok(
            CreateProcessW(
                exe.as_ptr(),
                line.as_mut_ptr(),
                null,
                null,
                0,
                CREATE_SUSPENDED,
                null,
                core::ptr::null(),
                startup.as_ptr(),
                &mut info,
            ) != 0,
            last_error(),
        )?;
        let (process, pid) = (info[0] as Handle, info[2] as u32);
        let (mut sd, text) = (null, w::<4>("D:"));
        c.ok(
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                text.as_ptr(),
                1,
                &mut sd,
                null.cast(),
            ) != 0,
            last_error(),
        )?;
        c.ok(SetKernelObjectSecurity(process, DACL_SECURITY_INFORMATION, sd) != 0, last_error())?;
        let h = OpenProcess(PROCESS_VM_READ, 0, pid);
        c.ok(!h.is_null(), last_error())?;
        CloseHandle(h);
        c.ok(set_privilege(token, SE_DEBUG, false), last_error())?;
        c.fails(OpenProcess(PROCESS_VM_READ, 0, pid).is_null(), ERROR_ACCESS_DENIED)?;
        c.ok(set_privilege(token, SE_DEBUG, true), last_error())?;
        TerminateProcess(process, 0);
        CloseHandle(info[1] as Handle);
        CloseHandle(process);

        // galatest's logon, and B: the same user at High.
        let mut user = null;
        let (name, dot, password) = (w::<16>("galatest"), w::<4>("."), w::<16>("Gala-Test-1"));
        c.ok(
            LogonUserW(name.as_ptr(), dot.as_ptr(), password.as_ptr(), 2, 0, &mut user) != 0,
            last_error(),
        )?;
        let mut high = null;
        c.ok(
            DuplicateTokenEx(
                user,
                TOKEN_ALL_ACCESS,
                core::ptr::null(),
                SECURITY_IMPERSONATION,
                TOKEN_PRIMARY,
                &mut high,
            ) != 0,
            last_error(),
        )?;
        // TOKEN_MANDATORY_LABEL: the SID's pointer and attributes, the SID
        // after them.
        let mut label = [0u8; 32];
        label[16..28].copy_from_slice(&HIGH_LABEL);
        let sid_at = label.as_ptr().add(16) as usize;
        label[..8].copy_from_slice(&sid_at.to_le_bytes());
        label[8..12].copy_from_slice(&SE_GROUP_INTEGRITY.to_le_bytes());
        c.ok(
            SetTokenInformation(high, TOKEN_INTEGRITY_LEVEL, label.as_ptr(), 28) != 0,
            last_error(),
        )?;
        // B runs in session 2 and A in session 1 (TokenSessionId, which
        // SeTcbPrivilege allows SYSTEM to set).
        let two = 2u32.to_le_bytes();
        c.ok(SetTokenInformation(high, TOKEN_SESSION_ID, two.as_ptr(), 4) != 0, last_error())?;
        let mut line = command_line(exe, "wait", &[]);
        let mut b_info = [0usize; 3];
        c.ok(
            CreateProcessAsUserW(
                high,
                exe.as_ptr(),
                line.as_mut_ptr(),
                null,
                null,
                0,
                0,
                null,
                core::ptr::null(),
                startup.as_ptr(),
                &mut b_info,
            ) != 0,
            last_error(),
        )?;
        let (b_pid, b_tid) = (b_info[2] as u32, (b_info[2] >> 32) as u32);

        // A pseudo console of SYSTEM's (GalaConsoleCreate, as
        // CreatePseudoConsole makes one), for A to fail to host.
        let mut console = [0u32; 2];
        c.eq(GalaConsoleCreate(1, 80 | (25 << 16), &mut console).into(), 0)?;

        // What A inherits.
        let inherit = SecurityAttributes { length: 24, descriptor: null, inherit: 1 };
        let limited = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 1, GetCurrentProcessId());
        c.ok(!limited.is_null(), last_error())?;
        let (mut system_token, mut b_token) = (null, null);
        c.ok(
            DuplicateTokenEx(
                token,
                TOKEN_IMPERSONATE | TOKEN_QUERY,
                &inherit,
                SECURITY_IMPERSONATION,
                TOKEN_IMPERSONATION,
                &mut system_token,
            ) != 0,
            last_error(),
        )?;
        c.ok(
            DuplicateTokenEx(
                high,
                TOKEN_IMPERSONATE | TOKEN_QUERY,
                &inherit,
                SECURITY_IMPERSONATION,
                TOKEN_IMPERSONATION,
                &mut b_token,
            ) != 0,
            last_error(),
        )?;
        let numbers = [
            u64::from(GetCurrentProcessId()),
            u64::from(GetCurrentThreadId()),
            limited as u64,
            system_token as u64,
            u64::from(b_pid),
            u64::from(b_tid),
            b_token as u64,
            u64::from(console[0]),
        ];
        // The link and the program A may not use.
        let (mut sd, text) = (null, w::<16>("D:(A;;GA;;;SY)"));
        c.ok(
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                text.as_ptr(),
                1,
                &mut sd,
                null.cast(),
            ) != 0,
            last_error(),
        )?;
        let (mut b1, mut b2) = ([0u16; 64], [0u16; 64]);
        let (name, target) = (unicode(LINK_NAME, &mut b1), unicode("\\??\\C:", &mut b2));
        let oa = attributes(&name, sd);
        let mut link = null;
        c.eq(NtCreateSymbolicLinkObject(&mut link, 0x000f_0001, &oa, &target).into(), 0)?;
        let mut exe_z = [0u16; 261];
        exe_z[..exe.len()].copy_from_slice(exe);
        let noexec = w::<64>(NOEXEC_NAME);
        c.ok(CopyFileW(exe_z.as_ptr(), noexec.as_ptr(), 0) != 0, last_error())?;
        let (mut sd, text) = (null, w::<16>("D:(A;;FR;;;WD)"));
        c.ok(
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                text.as_ptr(),
                1,
                &mut sd,
                null.cast(),
            ) != 0,
            last_error(),
        )?;
        c.ok(SetFileSecurityW(noexec.as_ptr(), DACL_SECURITY_INFORMATION, sd) != 0, last_error())?;

        let one = 1u32.to_le_bytes();
        c.ok(SetTokenInformation(user, TOKEN_SESSION_ID, one.as_ptr(), 4) != 0, last_error())?;
        let mut line = command_line(exe, "child", &numbers);
        let mut a_info = [0usize; 3];
        c.ok(
            CreateProcessAsUserW(
                user,
                exe.as_ptr(),
                line.as_mut_ptr(),
                null,
                null,
                1,
                0,
                null,
                core::ptr::null(),
                startup.as_ptr(),
                &mut a_info,
            ) != 0,
            last_error(),
        )?;
        c.eq(u64::from(WaitForSingleObject(a_info[0] as Handle, 60_000)), 0)?;
        let mut code = 0;
        c.ok(GetExitCodeProcess(a_info[0] as Handle, &mut code) != 0, last_error())?;
        c.eq(code.into(), 0)?;
        TerminateProcess(b_info[0] as Handle, 0);
        for h in [a_info[0], a_info[1], b_info[0], b_info[1]] {
            CloseHandle(h as Handle);
        }
        DeleteFileW(noexec.as_ptr());
        for h in [limited, system_token, b_token, high, user, token, link] {
            CloseHandle(h);
        }
    }
    Ok(())
}

#[unsafe(no_mangle)]
pub extern "C" fn mainCRTStartup() -> ! {
    let (numbers, _, verb, verb_len) = words();
    let verb = &verb[..verb_len];
    let code = if verb == w::<4>("wait") {
        // B and the SeDebugPrivilege target: wait to be ended.
        // SAFETY: plain calls.
        unsafe {
            Sleep(120_000);
            ExitProcess(0)
        }
    } else if verb == w::<5>("child") {
        child_a(&numbers).err().unwrap_or(0)
    } else if verb == w::<7>("lxchild") {
        linux_child(numbers[0] as u32).err().unwrap_or(0)
    } else {
        let result = if verb == w::<5>("linux") { run_linux() } else { run() };
        match result {
            Ok(()) => {
                out(b"procsec_test: ok\r\n");
                0
            }
            Err(SKIPPED) => {
                out(b"procsec_test: skipped (needs SYSTEM)\r\n");
                0
            }
            Err(id) => id,
        }
    };
    // SAFETY: ends the process.
    unsafe { ExitProcess(code) }
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    // SAFETY: ends the process.
    unsafe { ExitProcess(0xc000_0409) }
}
