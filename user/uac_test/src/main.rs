//! User Account Control's split token (docs/SECURITY.md "Elevation",
//! ROADMAP UAC), with the results of Windows. An administrator who logs on
//! with UAC on gets two tokens in two logon sessions, linked to each
//! other: a filtered one its programs run with, and the full one an
//! elevation starts a program with.
//!
//! Expected values come from Microsoft's documentation (TOKEN_ELEVATION,
//! TOKEN_ELEVATION_TYPE, TOKEN_LINKED_TOKEN, GetTokenInformation, "How
//! User Account Control works", DuplicateTokenEx):
//!
//! - TokenElevationType 3 (limited: the filtered token) has
//!   TokenElevation 0, BUILTIN\Administrators deny-only
//!   (SE_GROUP_USE_FOR_DENY_ONLY, not enabled; CheckTokenMembership
//!   FALSE) and the Medium integrity level; type 2 (full) has
//!   TokenElevation 1, Administrators enabled (CheckTokenMembership TRUE)
//!   and the High level (or above).
//! - TokenLinkedToken gives the other token of the pair: the other
//!   elevation type and the other side of each of the above, the same
//!   user, another logon session (TokenStatistics' AuthenticationId), and
//!   its own TokenLinkedToken leads back (to our elevation type). Without
//!   SeTcbPrivilege it is an impersonation token at identification level
//!   (TokenType 2, TokenImpersonationLevel 1), which cannot become a
//!   primary token (DuplicateTokenEx: ERROR_BAD_IMPERSONATION_LEVEL), so
//!   the filtered side cannot start a program with the full token.
//!   Nor can the filtered side use the full token's privileges through
//!   it: enabled (AdjustTokenPrivileges) and set on the thread
//!   (SetThreadToken), an identification-level token holds no privilege
//!   for the system's checks, so SetPriorityClass(REALTIME_PRIORITY_CLASS),
//!   which needs SeIncreaseBasePriorityPrivilege, still gives
//!   HIGH_PRIORITY_CLASS (as for any caller without it).
//! - A token that is not split (type 1: a standard user, SYSTEM) has no
//!   linked token: ERROR_NO_SUCH_LOGON_SESSION.
//!
//! gala's boot user is an administrator with UAC on, so its programs see
//! type 3; CI's run-all.ps1 runs the programs elevated (type 2); both are
//! checked by the same rules. Prints what it saw, then `uac_test: ok` and
//! exits with 0, or prints `uac_test: check N got X (line L)` and exits
//! with N.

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
    fn GetLastError() -> u32;
    fn GetCurrentProcess() -> Handle;
    fn SetPriorityClass(process: Handle, class: u32) -> i32;
    fn GetPriorityClass(process: Handle) -> u32;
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
    fn CheckTokenMembership(token: Handle, sid: *const u8, member: *mut i32) -> i32;
    fn AdjustTokenPrivileges(
        token: Handle,
        disable_all: i32,
        new: *const u32,
        length: u32,
        previous: *mut c_void,
        returned: *mut u32,
    ) -> i32;
    fn SetThreadToken(thread: *mut Handle, token: Handle) -> i32;
    fn RevertToSelf() -> i32;
    fn DuplicateTokenEx(
        token: Handle,
        access: u32,
        attributes: *const c_void,
        level: u32,
        kind: u32,
        out: *mut Handle,
    ) -> i32;
}

const TOKEN_QUERY: u32 = 8;
const TOKEN_DUPLICATE: u32 = 2;
const MAXIMUM_ALLOWED: u32 = 0x0200_0000;
const TOKEN_USER: u32 = 1;
const TOKEN_GROUPS: u32 = 2;
const TOKEN_TYPE: u32 = 8;
const TOKEN_IMPERSONATION_LEVEL: u32 = 9;
const TOKEN_STATISTICS: u32 = 10;
const TOKEN_ELEVATION_TYPE: u32 = 18;
const TOKEN_LINKED_TOKEN: u32 = 19;
const TOKEN_ELEVATION: u32 = 20;
const TOKEN_INTEGRITY_LEVEL: u32 = 25;
const SE_GROUP_ENABLED: u32 = 4;
const SE_GROUP_USE_FOR_DENY_ONLY: u32 = 0x10;
const SECURITY_IDENTIFICATION: u32 = 1;
const SECURITY_IMPERSONATION: u32 = 2;
const TOKEN_PRIMARY: u32 = 1;
const ERROR_NO_SUCH_LOGON_SESSION: u32 = 1312;
const ERROR_BAD_IMPERSONATION_LEVEL: u32 = 1346;
const SE_INCREASE_BASE_PRIORITY: u32 = 14;
const SE_PRIVILEGE_ENABLED: u32 = 2;
const NORMAL_PRIORITY_CLASS: u32 = 0x20;
const HIGH_PRIORITY_CLASS: u32 = 0x80;
const REALTIME_PRIORITY_CLASS: u32 = 0x100;
/// SECURITY_MANDATORY_MEDIUM_RID and _HIGH_RID.
const MEDIUM: u32 = 0x2000;
const HIGH: u32 = 0x3000;

/// BUILTIN\Administrators, S-1-5-32-544, as a SID's bytes.
const ADMINISTRATORS: [u8; 16] = [1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x20, 2, 0, 0];

// ---- Output and checks ---------------------------------------------------

fn print(text: &[u8]) {
    let mut written = 0;
    // SAFETY: valid arguments.
    unsafe {
        WriteFile(GetStdHandle(-11i32 as u32), text.as_ptr(), text.len() as u32, &mut written, 0)
    };
}

struct Line {
    buf: [u8; 160],
    n: usize,
}

impl Line {
    fn new() -> Self {
        Self { buf: [0; 160], n: 0 }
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

    fn hex(self, v: u64) -> Self {
        let mut d = [0u8; 18];
        d[0] = b'0';
        d[1] = b'x';
        for i in 0..16 {
            d[2 + i] = b"0123456789abcdef"[((v >> (60 - 4 * i)) & 0xf) as usize];
        }
        self.s(&d)
    }

    fn print(self) {
        print(&self.buf[..self.n]);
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
        Line::new()
            .s(b"uac_test: check ")
            .dec(u64::from(self.0))
            .s(b" got ")
            .hex(got)
            .s(b" (line ")
            .dec(u64::from(core::panic::Location::caller().line()))
            .s(b")\r\n")
            .print();
        Err(self.0)
    }

    #[track_caller]
    fn eq(&mut self, got: u64, want: u64) -> Result<(), u32> {
        self.ok(got == want, got)
    }
}

// ---- Token queries -----------------------------------------------------------

/// A DWORD-sized class of `token` (None: the query failed).
fn dword(token: Handle, class: u32) -> Option<u32> {
    let (mut v, mut n) = (0u32, 0u32);
    // SAFETY: a 4-byte result into our variable.
    let ok = unsafe { GetTokenInformation(token, class, (&raw mut v).cast(), 4, &mut n) };
    (ok != 0).then_some(v)
}

/// `class` of `token` into `buf` (its length, or None).
fn query(token: Handle, class: u32, buf: &mut [u64; 128]) -> Option<usize> {
    let mut n = 0u32;
    // SAFETY: our buffer of its size.
    let ok = unsafe { GetTokenInformation(token, class, buf.as_mut_ptr().cast(), 1024, &mut n) };
    (ok != 0).then_some(n as usize)
}

/// The bytes of the SID at `p` (in a buffer GetTokenInformation filled).
///
/// # Safety
/// `p` points at a valid SID.
unsafe fn sid_bytes<'a>(p: *const u8) -> &'a [u8] {
    // SAFETY: the caller's SID: 8 bytes, then 4 per subauthority.
    unsafe { core::slice::from_raw_parts(p, 8 + 4 * usize::from(*p.add(1))) }
}

/// The attributes of BUILTIN\Administrators in `token`'s groups (None:
/// not among them).
fn administrators(token: Handle) -> Option<u32> {
    let mut buf = [0u64; 128];
    query(token, TOKEN_GROUPS, &mut buf)?;
    let count = buf[0] as u32 as usize;
    // TOKEN_GROUPS: the count, then SID_AND_ATTRIBUTES (pointer, u32) of
    // 16 bytes each from offset 8.
    (0..count).find_map(|i| {
        let sid = buf[1 + 2 * i] as *const u8;
        let attributes = buf[2 + 2 * i] as u32;
        // SAFETY: GetTokenInformation's pointer into our buffer.
        (unsafe { sid_bytes(sid) } == ADMINISTRATORS).then_some(attributes)
    })
}

/// The RID of `token`'s integrity level.
fn integrity(token: Handle) -> Option<u32> {
    let mut buf = [0u64; 128];
    query(token, TOKEN_INTEGRITY_LEVEL, &mut buf)?;
    // TOKEN_MANDATORY_LABEL: SID_AND_ATTRIBUTES; the level is the last
    // subauthority.
    // SAFETY: GetTokenInformation's pointer into our buffer.
    let sid = unsafe { sid_bytes(buf[0] as *const u8) };
    let at = sid.len() - 4;
    Some(u32::from_le_bytes([sid[at], sid[at + 1], sid[at + 2], sid[at + 3]]))
}

/// `token`'s user SID, copied (its length first).
fn user(token: Handle) -> Option<([u8; 68], usize)> {
    let mut buf = [0u64; 128];
    query(token, TOKEN_USER, &mut buf)?;
    // SAFETY: GetTokenInformation's pointer into our buffer.
    let sid = unsafe { sid_bytes(buf[0] as *const u8) };
    let mut out = [0u8; 68];
    out[..sid.len()].copy_from_slice(sid);
    Some((out, sid.len()))
}

/// `token`'s logon session (TokenStatistics' AuthenticationId).
fn logon(token: Handle) -> Option<u64> {
    let mut buf = [0u64; 128];
    query(token, TOKEN_STATISTICS, &mut buf)?;
    Some(buf[1])
}

/// The linked token of `token` (or the error).
fn linked(token: Handle) -> Result<Handle, u32> {
    let mut h: Handle = 0;
    let mut n = 0u32;
    // SAFETY: TOKEN_LINKED_TOKEN is one handle.
    let ok = unsafe {
        GetTokenInformation(
            token,
            TOKEN_LINKED_TOKEN,
            (&raw mut h).cast(),
            size_of::<Handle>() as u32,
            &mut n,
        )
    };
    // SAFETY: a plain call.
    if ok == 0 { Err(unsafe { GetLastError() }) } else { Ok(h) }
}

/// Whether `token` is a member of Administrators by CheckTokenMembership
/// (which wants an impersonation token).
fn member(c: &mut Checks, token: Handle) -> Result<bool, u32> {
    let mut is = 0;
    // SAFETY: an impersonation token handle, our SID and output.
    let ok = unsafe { CheckTokenMembership(token, ADMINISTRATORS.as_ptr(), &mut is) };
    c.ok(ok != 0, u64::from(unsafe { GetLastError() }))?;
    Ok(is != 0)
}

/// One side of the pair: type 3 (filtered) or 2 (full), its elevation,
/// Administrators and level as that type says.
fn side(c: &mut Checks, token: Handle, kind: u32) -> Result<(), u32> {
    c.eq(dword(token, TOKEN_ELEVATION_TYPE).unwrap_or(0).into(), kind.into())?;
    let full = kind == 2;
    c.eq(dword(token, TOKEN_ELEVATION).unwrap_or(9).into(), u64::from(full))?;
    let admins = administrators(token).unwrap_or(0);
    if full {
        c.ok(admins & SE_GROUP_ENABLED != 0, admins.into())?;
        c.ok(admins & SE_GROUP_USE_FOR_DENY_ONLY == 0, admins.into())?;
        c.ok(integrity(token).unwrap_or(0) >= HIGH, integrity(token).unwrap_or(0).into())?;
    } else {
        c.ok(admins & SE_GROUP_USE_FOR_DENY_ONLY != 0, admins.into())?;
        c.ok(admins & SE_GROUP_ENABLED == 0, admins.into())?;
        c.eq(integrity(token).unwrap_or(0).into(), MEDIUM.into())?;
    }
    Ok(())
}

fn run(c: &mut Checks) -> Result<(), u32> {
    let mut token: Handle = 0;
    // SAFETY: our process's token.
    let ok =
        unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE, &mut token) };
    c.ok(ok != 0, 0)?;
    let kind = dword(token, TOKEN_ELEVATION_TYPE).unwrap_or(0);
    c.ok((1..=3).contains(&kind), kind.into())?;
    if kind == 1 {
        // Not a split token: no linked one.
        c.eq(linked(token).err().unwrap_or(0).into(), ERROR_NO_SUCH_LOGON_SESSION.into())?;
        print(b"uac_test: not a split token (type 1): no linked token\r\n");
        return Ok(());
    }
    side(c, token, kind)?;
    // Our own membership, through an impersonation copy of our token.
    let mut own: Handle = 0;
    // SAFETY: our token handle, our output.
    let ok = unsafe {
        DuplicateTokenEx(
            token,
            MAXIMUM_ALLOWED,
            core::ptr::null(),
            SECURITY_IMPERSONATION,
            2,
            &mut own,
        )
    };
    c.ok(ok != 0, 0)?;
    let is = member(c, own)?;
    c.eq(u64::from(is), u64::from(kind == 2))?;

    // The linked token: the other side, an identification token.
    let other = linked(token);
    c.ok(other.is_ok(), other.err().unwrap_or(0).into())?;
    let other = other.unwrap_or(0);
    let other_kind = 5 - kind;
    side(c, other, other_kind)?;
    c.eq(dword(other, TOKEN_TYPE).unwrap_or(0).into(), 2)?;
    c.eq(
        dword(other, TOKEN_IMPERSONATION_LEVEL).unwrap_or(9).into(),
        SECURITY_IDENTIFICATION.into(),
    )?;
    let is = member(c, other)?;
    c.eq(u64::from(is), u64::from(other_kind == 2))?;
    let (mine, theirs) = (user(token), user(other));
    c.ok(mine.is_some() && mine == theirs, 0)?;
    let (a, b) = (logon(token).unwrap_or(0), logon(other).unwrap_or(0));
    c.ok(a != 0 && b != 0 && a != b, b)?;
    // Its own linked token leads back to our side.
    let back = linked(other);
    c.ok(back.is_ok(), back.err().unwrap_or(0).into())?;
    let back = back.unwrap_or(0);
    c.eq(dword(back, TOKEN_ELEVATION_TYPE).unwrap_or(0).into(), kind.into())?;
    c.eq(logon(back).unwrap_or(0), a)?;
    // An identification token cannot become a primary token.
    let mut primary: Handle = 0;
    // SAFETY: the linked token's handle, our output.
    let ok = unsafe {
        DuplicateTokenEx(
            other,
            MAXIMUM_ALLOWED,
            core::ptr::null(),
            SECURITY_IMPERSONATION,
            TOKEN_PRIMARY,
            &mut primary,
        )
    };
    c.eq(u64::from(ok != 0), 0)?;
    // SAFETY: a plain call.
    c.eq(unsafe { GetLastError() }.into(), ERROR_BAD_IMPERSONATION_LEVEL.into())?;
    if kind == 3 {
        // The full token's privileges, enabled and impersonated at
        // identification level, count for nothing.
        let enable = [1u32, SE_INCREASE_BASE_PRIORITY, 0, SE_PRIVILEGE_ENABLED];
        // SAFETY: our TOKEN_PRIVILEGES, the linked token, our process.
        unsafe {
            AdjustTokenPrivileges(
                other,
                0,
                enable.as_ptr(),
                0,
                core::ptr::null_mut(),
                core::ptr::null_mut(),
            );
            c.ok(SetThreadToken(core::ptr::null_mut(), other) != 0, GetLastError().into())?;
            let set = SetPriorityClass(GetCurrentProcess(), REALTIME_PRIORITY_CLASS);
            let class = GetPriorityClass(GetCurrentProcess());
            c.ok(RevertToSelf() != 0, GetLastError().into())?;
            SetPriorityClass(GetCurrentProcess(), NORMAL_PRIORITY_CLASS);
            c.ok(set != 0, GetLastError().into())?;
            c.eq(class.into(), HIGH_PRIORITY_CLASS.into())?;
        }
    }
    Line::new()
        .s(b"uac_test: split token: elevation type ")
        .dec(kind.into())
        .s(b", linked type ")
        .dec(other_kind.into())
        .s(b" at identification level, another logon session\r\n")
        .print();
    // SAFETY: our handles.
    unsafe {
        CloseHandle(back);
        CloseHandle(other);
        CloseHandle(own);
        CloseHandle(token);
    }
    Ok(())
}

#[unsafe(no_mangle)]
pub extern "C" fn mainCRTStartup() -> ! {
    let mut c = Checks(0);
    let code = match run(&mut c) {
        Ok(()) => {
            print(b"uac_test: ok\r\n");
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
