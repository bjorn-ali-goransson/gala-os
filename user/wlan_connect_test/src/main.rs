//! wlanapi's connecting and profile functions (ROADMAP WF layer 2):
//! WlanConnect, WlanDisconnect, WlanGetProfile, WlanSetProfile,
//! WlanDeleteProfile and WlanSetProfileList, and the ACM notifications a
//! connection sends.
//!
//! **It changes nothing on a machine by default.** With no argument it
//! only makes calls that change nothing: parameter checks, profiles that
//! do not exist, a profile the schema refuses, and reading the saved
//! profiles (their keys protected; a key is never printed). The rest
//! needs an argument:
//!
//! - `profiles`: creates, reads, reorders and deletes profiles of its own,
//!   every one named `gala-test-...` (and only those are ever deleted,
//!   leftovers of an earlier run included). Their SSIDs are
//!   `gala-test-net-...` and their connection mode manual, so nothing
//!   connects with them.
//! - `connect <profile>`: connects with the saved profile the user names,
//!   after an attempt with that profile's network and a wrong pass-phrase
//!   (a temporary profile, never saved), then disconnects, and
//!   reconnects to the profile the interface was connected with before,
//!   if any.
//! - `keep`: the persistence check (the `wlan_persist` scenario). The
//!   first run saves `gala-test-kept` and prints `wlan_connect_test:
//!   profile kept`; the next finds it with its key, deletes it and prints
//!   `wlan_connect_test: profile found again`.
//!
//! Every line is one fact: `info: ...` for an observed value, `ok: ...`
//! and `FAIL: ... (line L)` for checks. A check's expectation is
//! Microsoft's documentation (learn.microsoft.com: wlanapi.h's functions,
//! WLAN_CONNECTION_PARAMETERS, WLAN_NOTIFICATION_ACM, the WLAN profile
//! schema); what it leaves open is an `info:` line.
//!
//! - WlanConnect: ERROR_INVALID_PARAMETER for a NULL GUID or parameters
//!   and for wlan_connection_mode_invalid; ERROR_INVALID_HANDLE for a
//!   handle not open. With a saved profile (or a temporary profile's XML)
//!   it returns ERROR_SUCCESS at once and the attempt goes on:
//!   wlan_notification_acm_connection_start, then zero or more
//!   _connection_attempt_fail, then _connection_complete, whose
//!   WLAN_CONNECTION_NOTIFICATION_DATA's wlanReasonCode is
//!   WLAN_REASON_CODE_SUCCESS for a connection and another code for a
//!   failure (a wrong pass-phrase must fail). After a connection,
//!   wlan_intf_opcode_current_connection names the profile, connected.
//! - WlanDisconnect: ERROR_INVALID_PARAMETER for a NULL GUID; it sends
//!   wlan_notification_acm_disconnecting, then _disconnected, and the
//!   interface is disconnected.
//! - WlanGetProfile: ERROR_INVALID_PARAMETER for a NULL GUID, name or XML
//!   pointer or a non-NULL reserved pointer; ERROR_NOT_FOUND for a name
//!   not saved, names compared case-sensitively. A saved profile's XML
//!   is a WLANProfile named as asked; its key is protected (encrypted)
//!   unless WLAN_PROFILE_GET_PLAINTEXT_KEY is asked by an elevated caller
//!   (Administrators, elevated, or LocalSystem), and asking for it
//!   without the right is no error (the key is still protected).
//! - WlanSetProfile: ERROR_INVALID_PARAMETER for a NULL GUID, XML or
//!   reason pointer; ERROR_BAD_PROFILE (a reason code set) for XML the
//!   schema refuses, a pass-phrase too short included; a profile of the
//!   same name is ERROR_ALREADY_EXISTS without bOverwrite and replaced
//!   with it; a new profile goes at the top of the list after the Group
//!   Policy profiles; a profile with its protected key, as WlanGetProfile
//!   gave it, is taken back.
//! - WlanDeleteProfile: ERROR_INVALID_PARAMETER for a NULL name;
//!   ERROR_NOT_FOUND for a name not saved.
//! - WlanSetProfileList: ERROR_INVALID_PARAMETER for a NULL list;
//!   ERROR_NOT_FOUND for a name not saved; otherwise the profiles are in
//!   the order given.
//!
//! Ends with `wlan_connect_test: ok`, or `wlan_connect_test: N checks
//! failed` and exits with the number of the first failing check.

#![no_std]
#![no_main]

use core::ffi::c_void;
use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering};

use ntrt as _;

#[link(name = "kernel32", kind = "raw-dylib")]
unsafe extern "system" {
    fn GetStdHandle(which: u32) -> *mut c_void;
    fn WriteFile(
        h: *mut c_void,
        buf: *const u8,
        len: u32,
        written: *mut u32,
        ov: *mut c_void,
    ) -> i32;
    fn ExitProcess(code: u32) -> !;
    fn LoadLibraryW(name: *const u16) -> *mut c_void;
    fn GetProcAddress(module: *mut c_void, name: *const u8) -> *mut c_void;
    fn GetLastError() -> u32;
    fn CreateEventW(attr: *mut c_void, manual: i32, initial: i32, name: *const u16) -> *mut c_void;
    fn SetEvent(h: *mut c_void) -> i32;
    fn ResetEvent(h: *mut c_void) -> i32;
    fn WaitForSingleObject(h: *mut c_void, ms: u32) -> u32;
    fn GetCommandLineW() -> *const u16;
    fn GetCurrentProcess() -> *mut c_void;
    fn CloseHandle(h: *mut c_void) -> i32;
}

#[link(name = "advapi32", kind = "raw-dylib")]
unsafe extern "system" {
    fn OpenProcessToken(process: *mut c_void, access: u32, token: *mut *mut c_void) -> i32;
    fn GetTokenInformation(
        token: *mut c_void,
        class: u32,
        info: *mut u8,
        len: u32,
        returned: *mut u32,
    ) -> i32;
}

type Handle = *mut c_void;
type Guid = [u8; 16];
type Callback = unsafe extern "system" fn(*const u8, *mut c_void);

type OpenHandle = unsafe extern "system" fn(u32, *mut c_void, *mut u32, *mut Handle) -> u32;
type CloseWlan = unsafe extern "system" fn(Handle, *mut c_void) -> u32;
type EnumInterfaces = unsafe extern "system" fn(Handle, *mut c_void, *mut *mut u8) -> u32;
type QueryInterface = unsafe extern "system" fn(
    Handle,
    *const Guid,
    u32,
    *mut c_void,
    *mut u32,
    *mut *mut u8,
    *mut u32,
) -> u32;
type RegisterNotification = unsafe extern "system" fn(
    Handle,
    u32,
    i32,
    Option<Callback>,
    *mut c_void,
    *mut c_void,
    *mut u32,
) -> u32;
type GetProfileList =
    unsafe extern "system" fn(Handle, *const Guid, *mut c_void, *mut *mut u8) -> u32;
type FreeMemory = unsafe extern "system" fn(*mut c_void);
type Connect =
    unsafe extern "system" fn(Handle, *const Guid, *const ConnectionParameters, *mut c_void) -> u32;
type Disconnect = unsafe extern "system" fn(Handle, *const Guid, *mut c_void) -> u32;
type GetProfile = unsafe extern "system" fn(
    Handle,
    *const Guid,
    *const u16,
    *mut c_void,
    *mut *mut u16,
    *mut u32,
    *mut u32,
) -> u32;
type SetProfile = unsafe extern "system" fn(
    Handle,
    *const Guid,
    u32,
    *const u16,
    *const u16,
    i32,
    *mut c_void,
    *mut u32,
) -> u32;
type DeleteProfile = unsafe extern "system" fn(Handle, *const Guid, *const u16, *mut c_void) -> u32;
type SetProfileList =
    unsafe extern "system" fn(Handle, *const Guid, u32, *const *const u16, *mut c_void) -> u32;

/// WLAN_CONNECTION_PARAMETERS.
#[repr(C)]
struct ConnectionParameters {
    mode: u32,
    profile: *const u16,
    ssid: *const u8,
    bssids: *const u8,
    bss_type: u32,
    flags: u32,
}

const ERROR_INVALID_HANDLE: u32 = 6;
const ERROR_INVALID_PARAMETER: u32 = 87;
const ERROR_ALREADY_EXISTS: u32 = 183;
const ERROR_NOT_FOUND: u32 = 1168;
const ERROR_BAD_PROFILE: u32 = 1206;

const WLAN_NOTIFICATION_SOURCE_NONE: u32 = 0;
const WLAN_NOTIFICATION_SOURCE_ACM: u32 = 8;
const ACM_CONNECTION_START: u32 = 9;
const ACM_CONNECTION_COMPLETE: u32 = 10;
const ACM_CONNECTION_ATTEMPT_FAIL: u32 = 11;
const ACM_DISCONNECTING: u32 = 20;
const ACM_DISCONNECTED: u32 = 21;

const MODE_PROFILE: u32 = 0;
const MODE_TEMPORARY_PROFILE: u32 = 1;
const MODE_AUTO: u32 = 4;
const MODE_INVALID: u32 = 5;
const BSS_ANY: u32 = 3;
const WLAN_PROFILE_GROUP_POLICY: u32 = 1;
const WLAN_PROFILE_GET_PLAINTEXT_KEY: u32 = 4;

const OP_INTERFACE_STATE: u32 = 6;
const OP_CURRENT_CONNECTION: u32 = 7;
const STATE_CONNECTED: u32 = 1;
const STATE_DISCONNECTED: u32 = 4;

/// WLAN_PROFILE_INFO: name (256 WCHAR), flags; 516 bytes.
const PROFILE: usize = 516;

/// The prefix of every profile this program saves (and the only ones it
/// deletes).
const PREFIX: &str = "gala-test-";
/// How long a connection, an attempt or a disconnection may take.
const WAIT_MS: u32 = 20_000;

// ---------------------------------------------------------------- output

fn write(text: &[u8]) {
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

/// One output line, written whole (so lines never interleave).
struct Line {
    buf: [u8; 1536],
    len: usize,
}

impl Line {
    fn new(prefix: &str) -> Self {
        let mut l = Line { buf: [0; 1536], len: 0 };
        l.s(prefix);
        l
    }

    fn b(&mut self, bytes: &[u8]) -> &mut Self {
        for &x in bytes {
            if self.len < self.buf.len() - 2 {
                self.buf[self.len] = x;
                self.len += 1;
            }
        }
        self
    }

    fn s(&mut self, text: &str) -> &mut Self {
        self.b(text.as_bytes())
    }

    fn dec(&mut self, v: u64) -> &mut Self {
        let mut d = [0u8; 20];
        let (mut n, mut i) = (v, d.len());
        loop {
            i -= 1;
            d[i] = b'0' + (n % 10) as u8;
            n /= 10;
            if n == 0 {
                break;
            }
        }
        self.b(&d[i..])
    }

    fn hex_digits(&mut self, v: u64, digits: u32) -> &mut Self {
        for i in (0..digits).rev() {
            let d = ((v >> (4 * i)) & 0xf) as u8;
            self.b(&[if d < 10 { b'0' + d } else { b'a' + d - 10 }]);
        }
        self
    }

    fn hex(&mut self, v: u32) -> &mut Self {
        self.s("0x").hex_digits(v.into(), 8)
    }

    /// A return code: decimal, and its name when it is one this test meets.
    fn rc(&mut self, v: u32) -> &mut Self {
        self.dec(v.into());
        let name = match v {
            0 => " (ERROR_SUCCESS)",
            5 => " (ERROR_ACCESS_DENIED)",
            6 => " (ERROR_INVALID_HANDLE)",
            8 => " (ERROR_NOT_ENOUGH_MEMORY)",
            50 => " (ERROR_NOT_SUPPORTED)",
            87 => " (ERROR_INVALID_PARAMETER)",
            126 => " (ERROR_MOD_NOT_FOUND)",
            127 => " (ERROR_PROC_NOT_FOUND)",
            170 => " (ERROR_BUSY)",
            1062 => " (ERROR_SERVICE_NOT_ACTIVE)",
            183 => " (ERROR_ALREADY_EXISTS)",
            1168 => " (ERROR_NOT_FOUND)",
            1169 => " (ERROR_NO_MATCH)",
            1206 => " (ERROR_BAD_PROFILE)",
            1220 => " (ERROR_REMOTE_SESSION_LIMIT_EXCEEDED)",
            1717 => " (RPC_S_UNKNOWN_IF)",
            5023 => " (ERROR_INVALID_STATE)",
            _ => "",
        };
        self.s(name)
    }

    fn guid(&mut self, g: &Guid) -> &mut Self {
        let d1 = u32::from_le_bytes([g[0], g[1], g[2], g[3]]);
        let d2 = u16::from_le_bytes([g[4], g[5]]);
        let d3 = u16::from_le_bytes([g[6], g[7]]);
        self.s("{").hex_digits(d1.into(), 8).s("-").hex_digits(d2.into(), 4).s("-");
        self.hex_digits(d3.into(), 4).s("-");
        self.hex_digits(g[8].into(), 2).hex_digits(g[9].into(), 2).s("-");
        for &x in &g[10..16] {
            self.hex_digits(x.into(), 2);
        }
        self.s("}")
    }

    /// A NUL-terminated UTF-16 string of at most `max` units in quotes,
    /// ASCII: a character outside printable ASCII as `\u{hex}` (the
    /// module comment says why), an unpaired surrogate as itself.
    fn wide(&mut self, p: *const u8, max: usize) -> &mut Self {
        self.s("\"");
        let mut i = 0;
        while i < max {
            let u = u16_at(p, 2 * i);
            if u == 0 {
                break;
            }
            i += 1;
            let mut c = u32::from(u);
            if (0xd800..0xdc00).contains(&u) && i < max {
                let lo = u16_at(p, 2 * i);
                if (0xdc00..0xe000).contains(&lo) {
                    c = 0x10000 + ((c - 0xd800) << 10) + (u32::from(lo) - 0xdc00);
                    i += 1;
                }
            }
            if c == u32::from(b'"') || c == u32::from(b'\\') {
                self.s("\\").b(&[c as u8]);
            } else if (0x20..0x7f).contains(&c) {
                self.b(&[c as u8]);
            } else {
                let digits = (32 - c.leading_zeros()).div_ceil(4).max(1);
                self.s("\\u{").hex_digits(c.into(), digits).s("}");
            }
        }
        self.s("\"")
    }

    fn end(&mut self) {
        self.buf[self.len] = b'\r';
        self.buf[self.len + 1] = b'\n';
        write(&self.buf[..self.len + 2]);
    }
}

fn info(text: &str) {
    Line::new("info: ").s(text).end();
}

// ---------------------------------------------------------------- memory

fn u16_at(p: *const u8, off: usize) -> u16 {
    // SAFETY: callers read inside buffers wlanapi returned or of ours.
    unsafe { p.add(off).cast::<u16>().read_unaligned() }
}

fn u32_at(p: *const u8, off: usize) -> u32 {
    // SAFETY: as above.
    unsafe { p.add(off).cast::<u32>().read_unaligned() }
}

fn bytes_at<'a>(p: *const u8, off: usize, len: usize) -> &'a [u8] {
    // SAFETY: as above.
    unsafe { core::slice::from_raw_parts(p.add(off), len) }
}

fn guid_at(p: *const u8, off: usize) -> Guid {
    let mut g = [0u8; 16];
    g.copy_from_slice(bytes_at(p, off, 16));
    g
}

// ---------------------------------------------------------------- checks

struct Checks {
    n: u32,
    failed: u32,
    first: u32,
}

impl Checks {
    #[track_caller]
    fn ok(&mut self, cond: bool, what: &str, got: u64) {
        self.n += 1;
        if cond {
            Line::new("ok: ").s(what).end();
            return;
        }
        self.failed += 1;
        if self.first == 0 {
            self.first = self.n;
        }
        Line::new("FAIL: ")
            .s(what)
            .s(" got ")
            .dec(got)
            .s(" (check ")
            .dec(self.n.into())
            .s(", line ")
            .dec(core::panic::Location::caller().line().into())
            .s(")")
            .end();
    }

    #[track_caller]
    fn rc(&mut self, got: u32, want: u32, what: &str) {
        self.n += 1;
        if got == want {
            Line::new("ok: ").s(what).s(" = ").rc(got).end();
            return;
        }
        self.failed += 1;
        if self.first == 0 {
            self.first = self.n;
        }
        Line::new("FAIL: ")
            .s(what)
            .s(" = ")
            .rc(got)
            .s(", want ")
            .rc(want)
            .s(" (check ")
            .dec(self.n.into())
            .s(", line ")
            .dec(core::panic::Location::caller().line().into())
            .s(")")
            .end();
    }
}

// ---------------------------------------------------------------- text

/// A NUL-terminated UTF-16 string of ours.
struct Text {
    u: [u16; 4096],
    n: usize,
}

impl Text {
    fn new() -> Text {
        Text { u: [0; 4096], n: 0 }
    }

    fn s(&mut self, text: &str) -> &mut Text {
        for c in text.encode_utf16() {
            self.w(&[c]);
        }
        self
    }

    fn w(&mut self, units: &[u16]) -> &mut Text {
        for &c in units {
            if self.n < self.u.len() - 1 {
                self.u[self.n] = c;
                self.n += 1;
            }
        }
        self.u[self.n] = 0;
        self
    }

    fn z(&self) -> *const u16 {
        self.u.as_ptr()
    }

    fn units(&self) -> &[u16] {
        &self.u[..self.n]
    }
}

fn text(s: &str) -> Text {
    let mut t = Text::new();
    t.s(s);
    t
}

/// A NUL-terminated UTF-16 string wlanapi returned, up to `max` units.
fn wide_slice<'a>(p: *const u16, max: usize) -> &'a [u16] {
    let mut n = 0;
    // SAFETY: wlanapi's string, read up to its NUL.
    while n < max && unsafe { p.add(n).read_unaligned() } != 0 {
        n += 1;
    }
    // SAFETY: the `n` units just read.
    unsafe { core::slice::from_raw_parts(p, n) }
}

fn eq(units: &[u16], s: &str) -> bool {
    units.len() == s.len() && units.iter().zip(s.bytes()).all(|(&u, b)| u == u16::from(b))
}

fn find(h: &[u16], needle: &str) -> Option<usize> {
    let n = needle.len();
    (0..=h.len().checked_sub(n)?).find(|&i| eq(&h[i..i + n], needle))
}

/// What lies between the first `open` and the `close` after it.
fn between<'a>(h: &'a [u16], open: &str, close: &str) -> Option<&'a [u16]> {
    let start = find(h, open)? + open.len();
    let len = find(&h[start..], close)?;
    Some(&h[start..start + len])
}

fn starts_with(units: &[u16], s: &str) -> bool {
    units.len() >= s.len() && eq(&units[..s.len()], s)
}

/// FNV-1a over UTF-16 units: how the callback tells profile names apart
/// without keeping them.
fn name_hash(units: &[u16]) -> u32 {
    let mut h = 0x811c_9dc5u32;
    for &u in units {
        h = (h ^ u32::from(u)).wrapping_mul(0x0100_0193);
    }
    h
}

/// A profile's XML: WPA2-Personal (AES, a pass-phrase) or open, manual
/// connection mode.
fn profile_xml(name: &str, ssid: &str, passphrase: Option<&str>) -> Text {
    let mut t = text("<?xml version=\"1.0\"?>\r\n");
    t.s("<WLANProfile xmlns=\"http://www.microsoft.com/networking/WLAN/profile/v1\">");
    t.s("<name>").s(name).s("</name><SSIDConfig><SSID><name>").s(ssid);
    t.s("</name></SSID></SSIDConfig><connectionType>ESS</connectionType>");
    t.s("<connectionMode>manual</connectionMode><MSM><security><authEncryption>");
    match passphrase {
        Some(key) => {
            t.s("<authentication>WPA2PSK</authentication><encryption>AES</encryption>");
            t.s("<useOneX>false</useOneX></authEncryption><sharedKey><keyType>passPhrase");
            t.s("</keyType><protected>false</protected><keyMaterial>").s(key);
            t.s("</keyMaterial></sharedKey>");
        }
        None => {
            t.s("<authentication>open</authentication><encryption>none</encryption>");
            t.s("<useOneX>false</useOneX></authEncryption>");
        }
    }
    t.s("</security></MSM></WLANProfile>");
    t
}

// ---------------------------------------------------------------- the API

struct Api {
    open: OpenHandle,
    close: CloseWlan,
    enum_interfaces: EnumInterfaces,
    query: QueryInterface,
    register: RegisterNotification,
    profiles: GetProfileList,
    free: FreeMemory,
    connect: Connect,
    disconnect: Disconnect,
    get: GetProfile,
    set: SetProfile,
    delete: DeleteProfile,
    set_list: SetProfileList,
}

fn load(c: &mut Checks) -> Option<Api> {
    let name = text("wlanapi.dll");
    // SAFETY: a NUL-terminated name.
    let module = unsafe { LoadLibraryW(name.z()) };
    if module.is_null() {
        // SAFETY: no arguments.
        let err = unsafe { GetLastError() };
        Line::new("info: LoadLibraryW(wlanapi.dll) failed, GetLastError = ").rc(err).end();
        c.ok(false, "wlanapi.dll loads", err.into());
        return None;
    }
    let mut missing = false;
    let mut get = |sym: &core::ffi::CStr| {
        // SAFETY: a loaded module and a NUL-terminated name.
        let p = unsafe { GetProcAddress(module, sym.as_ptr().cast()) };
        if p.is_null() {
            missing = true;
            Line::new("info: missing export ").b(sym.to_bytes()).end();
        }
        p
    };
    let p = [
        get(c"WlanOpenHandle"),
        get(c"WlanCloseHandle"),
        get(c"WlanEnumInterfaces"),
        get(c"WlanQueryInterface"),
        get(c"WlanRegisterNotification"),
        get(c"WlanGetProfileList"),
        get(c"WlanFreeMemory"),
        get(c"WlanConnect"),
        get(c"WlanDisconnect"),
        get(c"WlanGetProfile"),
        get(c"WlanSetProfile"),
        get(c"WlanDeleteProfile"),
        get(c"WlanSetProfileList"),
    ];
    c.ok(!missing, "wlanapi.dll exports the functions used", 0);
    if missing {
        return None;
    }
    // SAFETY: each pointer is the export of that name, whose signature is
    // wlanapi.h's.
    unsafe {
        use core::mem::transmute as t;
        Some(Api {
            open: t::<*mut c_void, OpenHandle>(p[0]),
            close: t::<*mut c_void, CloseWlan>(p[1]),
            enum_interfaces: t::<*mut c_void, EnumInterfaces>(p[2]),
            query: t::<*mut c_void, QueryInterface>(p[3]),
            register: t::<*mut c_void, RegisterNotification>(p[4]),
            profiles: t::<*mut c_void, GetProfileList>(p[5]),
            free: t::<*mut c_void, FreeMemory>(p[6]),
            connect: t::<*mut c_void, Connect>(p[7]),
            disconnect: t::<*mut c_void, Disconnect>(p[8]),
            get: t::<*mut c_void, GetProfile>(p[9]),
            set: t::<*mut c_void, SetProfile>(p[10]),
            delete: t::<*mut c_void, DeleteProfile>(p[11]),
            set_list: t::<*mut c_void, SetProfileList>(p[12]),
        })
    }
}

/// One client handle and the interface it works on.
struct Wlan<'a> {
    api: &'a Api,
    h: Handle,
    guid: Guid,
}

const NULL: *mut c_void = core::ptr::null_mut();

impl Wlan<'_> {
    /// WlanGetProfile: (rc, XML, flags, granted access).
    fn get(&self, name: &Text, flags: u32) -> (u32, Text, u32, u32) {
        let mut xml: *mut u16 = core::ptr::null_mut();
        let (mut f, mut access) = (flags, 0u32);
        // SAFETY: our buffers and outputs.
        let r = unsafe {
            (self.api.get)(self.h, &self.guid, name.z(), NULL, &mut xml, &mut f, &mut access)
        };
        let mut t = Text::new();
        if r == 0 && !xml.is_null() {
            t.w(wide_slice(xml, 4095));
            // SAFETY: memory wlanapi returned.
            unsafe { (self.api.free)(xml.cast()) };
        }
        (r, t, f, access)
    }

    /// WlanSetProfile (an all-user profile): (rc, reason code).
    fn set(&self, xml: &Text, overwrite: bool) -> (u32, u32) {
        let mut reason = 0xffff_ffffu32;
        // SAFETY: our XML and output.
        let r = unsafe {
            (self.api.set)(
                self.h,
                &self.guid,
                0,
                xml.z(),
                core::ptr::null(),
                i32::from(overwrite),
                NULL,
                &mut reason,
            )
        };
        (r, reason)
    }

    fn delete(&self, name: &Text) -> u32 {
        // SAFETY: our name.
        unsafe { (self.api.delete)(self.h, &self.guid, name.z(), NULL) }
    }

    fn connect(&self, mode: u32, profile: &Text) -> u32 {
        let p = ConnectionParameters {
            mode,
            profile: profile.z(),
            ssid: core::ptr::null(),
            bssids: core::ptr::null(),
            bss_type: BSS_ANY,
            flags: 0,
        };
        // SAFETY: our parameters.
        unsafe { (self.api.connect)(self.h, &self.guid, &p, NULL) }
    }

    /// The saved profiles' names and flags, in order (at most 64).
    fn profile_list(&self, names: &mut [Text], flags: &mut [u32]) -> usize {
        let mut list: *mut u8 = core::ptr::null_mut();
        // SAFETY: our output.
        if unsafe { (self.api.profiles)(self.h, &self.guid, NULL, &mut list) } != 0 {
            return 0;
        }
        let n = (u32_at(list, 0) as usize).min(names.len());
        for i in 0..n {
            let at = 8 + i * PROFILE;
            names[i] = Text::new();
            // SAFETY: inside the list wlanapi returned.
            names[i].w(wide_slice(unsafe { list.add(at) }.cast(), 255));
            flags[i] = u32_at(list, at + 512);
        }
        // SAFETY: memory wlanapi returned.
        unsafe { (self.api.free)(list.cast()) };
        n
    }

    /// The query's u32 and its rc.
    fn query(&self, opcode: u32, out: &mut [u8]) -> u32 {
        let (mut size, mut data, mut vt) = (0u32, core::ptr::null_mut::<u8>(), 0u32);
        // SAFETY: our outputs.
        let r = unsafe {
            (self.api.query)(self.h, &self.guid, opcode, NULL, &mut size, &mut data, &mut vt)
        };
        if r == 0 {
            let n = (size as usize).min(out.len());
            out[..n].copy_from_slice(bytes_at(data, 0, n));
            // SAFETY: memory wlanapi returned.
            unsafe { (self.api.free)(data.cast()) };
        }
        r
    }
}

fn names(list: &[Text]) -> [*const u16; 64] {
    let mut p = [core::ptr::null(); 64];
    for (i, t) in list.iter().enumerate().take(64) {
        p[i] = t.z();
    }
    p
}

// ---------------------------------------------------------------- notifications

static EVENT: AtomicUsize = AtomicUsize::new(0);
static GUID0: AtomicU32 = AtomicU32::new(0);
static SEEN: AtomicUsize = AtomicUsize::new(0);
const LOG_LEN: usize = 128;
static LOG_CODE: [AtomicU32; LOG_LEN] = [const { AtomicU32::new(0) }; LOG_LEN];
static LOG_REASON: [AtomicU32; LOG_LEN] = [const { AtomicU32::new(0) }; LOG_LEN];
static LOG_NAME: [AtomicU32; LOG_LEN] = [const { AtomicU32::new(0) }; LOG_LEN];
static LOG_MODE: [AtomicU32; LOG_LEN] = [const { AtomicU32::new(0) }; LOG_LEN];

/// WLAN_CONNECTION_NOTIFICATION_DATA's size (its wlanReasonCode at 560).
const CONNECTION_DATA: u32 = 572;

/// WLAN_NOTIFICATION_DATA (x64): NotificationSource 0, NotificationCode
/// 4, InterfaceGuid 8, dwDataSize 24, pData 32. The ACM's connection
/// notifications carry WLAN_CONNECTION_NOTIFICATION_DATA: the mode, the
/// profile name and the reason are kept.
unsafe extern "system" fn on_notification(data: *const u8, _ctx: *mut c_void) {
    if data.is_null()
        || u32_at(data, 0) != WLAN_NOTIFICATION_SOURCE_ACM
        || u32_at(data, 8) != GUID0.load(Ordering::SeqCst)
    {
        return;
    }
    let code = u32_at(data, 4);
    let size = u32_at(data, 24);
    // SAFETY: pData is a pointer in the structure wlanapi passed.
    let p = unsafe { data.add(32).cast::<*const u8>().read_unaligned() };
    let (mut mode, mut reason, mut name) = (0xffff_ffff, 0xffff_ffff, 0);
    let connection = matches!(
        code,
        ACM_CONNECTION_START
            | ACM_CONNECTION_COMPLETE
            | ACM_CONNECTION_ATTEMPT_FAIL
            | ACM_DISCONNECTING
            | ACM_DISCONNECTED
    );
    if connection && size >= CONNECTION_DATA && !p.is_null() {
        mode = u32_at(p, 0);
        reason = u32_at(p, 560);
        // SAFETY: strProfileName, WCHAR[256], inside the data.
        name = name_hash(wide_slice(unsafe { p.add(4) }.cast(), 256));
    }
    let i = SEEN.load(Ordering::SeqCst);
    if i < LOG_LEN {
        LOG_REASON[i].store(reason, Ordering::SeqCst);
        LOG_NAME[i].store(name, Ordering::SeqCst);
        LOG_MODE[i].store(mode, Ordering::SeqCst);
        LOG_CODE[i].store(code, Ordering::SeqCst);
        SEEN.store(i + 1, Ordering::SeqCst);
    }
    let ev = EVENT.load(Ordering::SeqCst);
    if ev != 0 {
        // SAFETY: the event this program created.
        unsafe { SetEvent(ev as Handle) };
    }
}

fn acm_name(code: u32) -> &'static str {
    match code {
        7 => "scan_complete",
        8 => "scan_fail",
        9 => "connection_start",
        10 => "connection_complete",
        11 => "connection_attempt_fail",
        15 => "profile_change",
        18 => "network_not_available",
        19 => "network_available",
        20 => "disconnecting",
        21 => "disconnected",
        _ => "?",
    }
}

/// Waits for an ACM notification `code` at or after log index `from`:
/// its index.
fn wait_for(code: u32, from: usize) -> Option<usize> {
    let ev = EVENT.load(Ordering::SeqCst) as Handle;
    let mut waited = 0;
    loop {
        let seen = SEEN.load(Ordering::SeqCst).min(LOG_LEN);
        if let Some(i) = (from..seen).find(|&i| LOG_CODE[i].load(Ordering::SeqCst) == code) {
            return Some(i);
        }
        if waited >= WAIT_MS {
            return None;
        }
        // SAFETY: our event (auto-reset).
        unsafe { WaitForSingleObject(ev, 250) };
        waited += 250;
    }
}

/// The notifications from `from` on, one line each.
fn print_log(from: usize, names: &[(&str, u32)]) {
    let seen = SEEN.load(Ordering::SeqCst).min(LOG_LEN);
    for i in from..seen {
        let code = LOG_CODE[i].load(Ordering::SeqCst);
        let mut l = Line::new("info: notification ");
        l.dec(i as u64).s(": acm ").dec(code.into()).s(" (").s(acm_name(code)).s(")");
        let reason = LOG_REASON[i].load(Ordering::SeqCst);
        if reason != 0xffff_ffff {
            l.s(" mode ").dec(LOG_MODE[i].load(Ordering::SeqCst).into()).s(" reason ").hex(reason);
            let hash = LOG_NAME[i].load(Ordering::SeqCst);
            match names.iter().find(|(_, h)| *h == hash) {
                Some((n, _)) => l.s(" profile ").s(n),
                None => l.s(" profile (another)"),
            };
        }
        l.end();
    }
}

// ---------------------------------------------------------------- arguments

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    ReadOnly,
    Profiles,
    Connect,
    Keep,
}

/// The command line's words after the program's name.
fn args() -> ([&'static [u16]; 4], usize) {
    // SAFETY: GetCommandLineW's string is NUL-terminated and stays.
    let cmd = wide_slice(unsafe { GetCommandLineW() }, 4096);
    let quote = u16::from(b'"');
    let start = if cmd.first() == Some(&quote) {
        cmd[1..].iter().position(|&ch| ch == quote).map_or(cmd.len(), |i| i + 2)
    } else {
        cmd.iter().position(|&ch| ch == u16::from(b' ')).unwrap_or(cmd.len())
    };
    let mut words = [&cmd[..0]; 4];
    let mut n = 0;
    for w in cmd[start..].split(|&ch| ch == u16::from(b' ')).filter(|w| !w.is_empty()) {
        if n == words.len() {
            break;
        }
        words[n] = w;
        n += 1;
    }
    (words, n)
}

/// Whether this process's token is elevated (TokenElevation).
fn elevated() -> bool {
    let mut token: Handle = NULL;
    // SAFETY: our process, TOKEN_QUERY, our output.
    if unsafe { OpenProcessToken(GetCurrentProcess(), 8, &mut token) } == 0 {
        return false;
    }
    let mut v = [0u8; 4];
    let mut n = 0;
    // SAFETY: TokenElevation (20) into our 4 bytes.
    let ok = unsafe { GetTokenInformation(token, 20, v.as_mut_ptr(), 4, &mut n) } != 0;
    // SAFETY: the token just opened.
    unsafe { CloseHandle(token) };
    ok && u32::from_le_bytes(v) != 0
}

// ---------------------------------------------------------------- the tests

/// What changes nothing: parameter checks, absent profiles, refused XML,
/// and reading the saved profiles.
fn read_only(c: &mut Checks, w: &Wlan<'_>) {
    let (api, h, guid) = (w.api, w.h, &w.guid);
    let absent = text("gala-test-absent");
    let p = ConnectionParameters {
        mode: MODE_PROFILE,
        profile: absent.z(),
        ssid: core::ptr::null(),
        bssids: core::ptr::null(),
        bss_type: BSS_ANY,
        flags: 0,
    };
    // SAFETY: our parameters; the invalid ones are what is checked.
    unsafe {
        c.rc(
            (api.connect)(h, core::ptr::null(), &p, NULL),
            ERROR_INVALID_PARAMETER,
            "WlanConnect(NULL GUID)",
        );
        c.rc(
            (api.connect)(h, guid, core::ptr::null(), NULL),
            ERROR_INVALID_PARAMETER,
            "WlanConnect(NULL parameters)",
        );
        let bad = ConnectionParameters { mode: MODE_INVALID, ..p };
        c.rc(
            (api.connect)(h, guid, &bad, NULL),
            ERROR_INVALID_PARAMETER,
            "WlanConnect(wlan_connection_mode_invalid)",
        );
        let auto = ConnectionParameters { mode: MODE_AUTO, ..p };
        Line::new("info: WlanConnect(wlan_connection_mode_auto) = ")
            .rc((api.connect)(h, guid, &auto, NULL))
            .end();
        c.rc(
            (api.connect)(0x7777 as Handle, guid, &p, NULL),
            ERROR_INVALID_HANDLE,
            "WlanConnect(a handle not open)",
        );
        c.rc(
            (api.disconnect)(h, core::ptr::null(), NULL),
            ERROR_INVALID_PARAMETER,
            "WlanDisconnect(NULL GUID)",
        );
        c.rc(
            (api.disconnect)(0x7777 as Handle, guid, NULL),
            ERROR_INVALID_HANDLE,
            "WlanDisconnect(a handle not open)",
        );

        let mut xml: *mut u16 = core::ptr::null_mut();
        let mut f = 0;
        let mut spare = 0u32;
        let reserved = (&raw mut spare).cast::<c_void>();
        c.rc(
            (api.get)(h, core::ptr::null(), absent.z(), NULL, &mut xml, &mut f, &mut f),
            ERROR_INVALID_PARAMETER,
            "WlanGetProfile(NULL GUID)",
        );
        c.rc(
            (api.get)(h, guid, core::ptr::null(), NULL, &mut xml, &mut f, &mut f),
            ERROR_INVALID_PARAMETER,
            "WlanGetProfile(NULL name)",
        );
        c.rc(
            (api.get)(h, guid, absent.z(), NULL, core::ptr::null_mut(), &mut f, &mut f),
            ERROR_INVALID_PARAMETER,
            "WlanGetProfile(NULL XML pointer)",
        );
        c.rc(
            (api.get)(h, guid, absent.z(), reserved, &mut xml, &mut f, &mut f),
            ERROR_INVALID_PARAMETER,
            "WlanGetProfile(reserved not NULL)",
        );

        let mut reason = 0;
        let some = profile_xml("gala-test-never", "gala-test-net-never", None);
        c.rc(
            (api.set)(h, guid, 0, some.z(), core::ptr::null(), 0, NULL, core::ptr::null_mut()),
            ERROR_INVALID_PARAMETER,
            "WlanSetProfile(NULL reason pointer)",
        );
        c.rc(
            (api.set)(h, guid, 0, core::ptr::null(), core::ptr::null(), 0, NULL, &mut reason),
            ERROR_INVALID_PARAMETER,
            "WlanSetProfile(NULL XML)",
        );
        c.rc(
            (api.set)(h, core::ptr::null(), 0, some.z(), core::ptr::null(), 0, NULL, &mut reason),
            ERROR_INVALID_PARAMETER,
            "WlanSetProfile(NULL GUID)",
        );
        c.rc(
            (api.delete)(h, guid, core::ptr::null(), NULL),
            ERROR_INVALID_PARAMETER,
            "WlanDeleteProfile(NULL name)",
        );
        c.rc(
            (api.set_list)(h, guid, 1, core::ptr::null(), NULL),
            ERROR_INVALID_PARAMETER,
            "WlanSetProfileList(NULL list)",
        );
    }
    c.rc(w.get(&absent, 0).0, ERROR_NOT_FOUND, "WlanGetProfile(a name not saved)");
    c.rc(w.delete(&absent), ERROR_NOT_FOUND, "WlanDeleteProfile(a name not saved)");

    let (r, reason) = w.set(&text("<WLANProfile><name>gala-test-bad</name></WLANProfile>"), false);
    c.rc(r, ERROR_BAD_PROFILE, "WlanSetProfile(a profile with no SSIDConfig or MSM)");
    Line::new("info: its reason code ").hex(reason).end();
    let (r, reason) = w.set(&text("this is not XML"), false);
    c.rc(r, ERROR_BAD_PROFILE, "WlanSetProfile(text that is not XML)");
    Line::new("info: its reason code ").hex(reason).end();
    c.rc(w.get(&text("gala-test-bad"), 0).0, ERROR_NOT_FOUND, "the refused profile is not saved");

    // The saved profiles, their keys protected.
    let mut list = [const { Text { u: [0; 4096], n: 0 } }; 8];
    let mut flags = [0u32; 8];
    let n = w.profile_list(&mut list, &mut flags);
    Line::new("info: ").dec(n as u64).s(" saved profiles").end();
    for i in 0..n {
        let (r, xml, f, access) = w.get(&list[i], 0);
        let mut l = Line::new("WlanGetProfile(");
        l.wide(list[i].z().cast(), 256).s(")");
        let what = core::str::from_utf8(&l.buf[..l.len]).unwrap_or("WlanGetProfile");
        c.rc(r, 0, what);
        if r != 0 {
            continue;
        }
        let x = xml.units();
        Line::new("info: ")
            .dec(x.len() as u64)
            .s(" characters, flags ")
            .hex(f)
            .s(", granted access ")
            .hex(access)
            .end();
        c.ok(find(x, "<WLANProfile").is_some(), "  it is a WLANProfile", 0);
        c.ok(between(x, "<name>", "</name>") == Some(list[i].units()), "  named as asked", 0);
        c.ok(f == flags[i], "  its flags are the profile list's", f.into());
        if find(x, "<keyMaterial>").is_some() {
            c.ok(find(x, "<protected>true</protected>").is_some(), "  its key is protected", 0);
        } else {
            info("  no key (open, or 802.1X)");
        }
    }
    // A list naming a profile not saved.
    let mut all = [const { Text { u: [0; 4096], n: 0 } }; 9];
    for i in 0..n {
        all[i] = Text::new();
        all[i].w(list[i].units());
    }
    all[n] = text("gala-test-absent");
    let p = names(&all[..n + 1]);
    // SAFETY: our names.
    let r = unsafe { (api.set_list)(h, guid, n as u32 + 1, p.as_ptr(), NULL) };
    c.rc(r, ERROR_NOT_FOUND, "WlanSetProfileList(the saved profiles and one not saved)");
}

/// Deletes the profiles an earlier run left (named PREFIX...).
fn clean(w: &Wlan<'_>) {
    let mut list = [const { Text { u: [0; 4096], n: 0 } }; 8];
    let mut flags = [0u32; 8];
    let n = w.profile_list(&mut list, &mut flags);
    for t in list.iter().take(n) {
        if starts_with(t.units(), PREFIX) {
            let r = w.delete(t);
            Line::new("info: deleted a leftover ").wide(t.z().cast(), 256).s(": ").rc(r).end();
        }
    }
}

fn position(list: &[Text], name: &str) -> Option<usize> {
    list.iter().position(|t| eq(t.units(), name))
}

/// Profiles of its own: saved, refused, read, reordered, deleted.
fn profiles(c: &mut Checks, w: &Wlan<'_>, elevated: bool) {
    clean(w);
    let mut list = [const { Text { u: [0; 4096], n: 0 } }; 8];
    let mut flags = [0u32; 8];
    let n = w.profile_list(&mut list, &mut flags);
    if n > 6 {
        info("more than six profiles saved: the profile test needs room for two");
        return;
    }
    let top = flags[..n].iter().take_while(|&&f| f & WLAN_PROFILE_GROUP_POLICY != 0).count();
    Line::new("info: ").dec(top as u64).s(" Group Policy profiles first").end();

    let (a, b) = (text("gala-test-a"), text("gala-test-b"));
    let a_xml = profile_xml("gala-test-a", "gala-test-net-a", Some("gala-test-passphrase"));
    let (r, reason) = w.set(&a_xml, false);
    c.rc(r, 0, "WlanSetProfile(gala-test-a, WPA2-Personal)");
    c.ok(reason == 0, "  reason code 0", reason.into());
    c.rc(
        w.set(&a_xml, false).0,
        ERROR_ALREADY_EXISTS,
        "WlanSetProfile(gala-test-a again, no overwrite)",
    );
    c.rc(w.set(&a_xml, true).0, 0, "WlanSetProfile(gala-test-a again, overwrite)");
    let b_xml = profile_xml("gala-test-b", "gala-test-net-b", None);
    c.rc(w.set(&b_xml, false).0, 0, "WlanSetProfile(gala-test-b, open)");
    let n = w.profile_list(&mut list, &mut flags);
    c.ok(
        position(&list[..n], "gala-test-b") == Some(top),
        "a new profile is at the top after Group Policy's",
        0,
    );
    c.ok(position(&list[..n], "gala-test-a") == Some(top + 1), "  the one before it next", 0);

    let (r, xml, f, _) = w.get(&a, 0);
    c.rc(r, 0, "WlanGetProfile(gala-test-a)");
    let x = xml.units();
    c.ok(
        between(x, "<name>", "</name>").is_some_and(|n| eq(n, "gala-test-a")),
        "  named gala-test-a",
        0,
    );
    c.ok(f == 0, "  an all-user profile (flags 0)", f.into());
    c.ok(find(x, "<protected>true</protected>").is_some(), "  its key protected", 0);
    c.ok(find(x, "gala-test-passphrase").is_none(), "  the pass-phrase not in it", 0);
    c.ok(find(x, "gala-test-net-a").is_some(), "  its SSID in it", 0);

    let (r, plain, _, _) = w.get(&a, WLAN_PROFILE_GET_PLAINTEXT_KEY);
    c.rc(r, 0, "WlanGetProfile(gala-test-a, WLAN_PROFILE_GET_PLAINTEXT_KEY)");
    let p = plain.units();
    if elevated {
        c.ok(
            find(p, "<protected>false</protected>").is_some(),
            "  elevated: the key not protected",
            0,
        );
        c.ok(
            between(p, "<keyMaterial>", "</keyMaterial>")
                .is_some_and(|k| eq(k, "gala-test-passphrase")),
            "  elevated: the pass-phrase given",
            0,
        );
    } else {
        c.ok(
            find(p, "<protected>true</protected>").is_some(),
            "  not elevated: the key still protected",
            0,
        );
        c.ok(
            find(p, "gala-test-passphrase").is_none(),
            "  not elevated: the pass-phrase not given",
            0,
        );
    }
    c.rc(
        w.get(&text("GALA-TEST-A"), 0).0,
        ERROR_NOT_FOUND,
        "WlanGetProfile(GALA-TEST-A: names are case-sensitive)",
    );

    // The protected XML is taken back, the key kept.
    let (r, reason) = w.set(&xml, true);
    c.rc(r, 0, "WlanSetProfile(gala-test-a as WlanGetProfile gave it, key protected)");
    if r != 0 {
        Line::new("info: its reason code ").hex(reason).end();
    }
    if elevated {
        let (_, again, _, _) = w.get(&a, WLAN_PROFILE_GET_PLAINTEXT_KEY);
        c.ok(
            between(again.units(), "<keyMaterial>", "</keyMaterial>")
                .is_some_and(|k| eq(k, "gala-test-passphrase")),
            "  the same pass-phrase in it",
            0,
        );
    }

    let (r, reason) =
        w.set(&profile_xml("gala-test-short", "gala-test-net-s", Some("short")), false);
    c.rc(r, ERROR_BAD_PROFILE, "WlanSetProfile(a pass-phrase of 5 characters)");
    c.ok(reason != 0, "  with a reason code", 0);
    Line::new("info: its reason code ").hex(reason).end();
    c.rc(w.get(&text("gala-test-short"), 0).0, ERROR_NOT_FOUND, "  not saved");

    // gala-test-a and -b swapped, every other profile where it was.
    let n = w.profile_list(&mut list, &mut flags);
    if let (Some(i), Some(j)) =
        (position(&list[..n], "gala-test-a"), position(&list[..n], "gala-test-b"))
    {
        list.swap(i, j);
        let p = names(&list[..n]);
        // SAFETY: our names.
        let r = unsafe { (w.api.set_list)(w.h, &w.guid, n as u32, p.as_ptr(), NULL) };
        c.rc(r, 0, "WlanSetProfileList(gala-test-a and -b swapped)");
        let mut after = [const { Text { u: [0; 4096], n: 0 } }; 8];
        let m = w.profile_list(&mut after, &mut flags);
        c.ok(
            m == n && (0..n).all(|k| after[k].units() == list[k].units()),
            "  the profiles are in that order",
            m as u64,
        );
    }

    c.rc(w.delete(&a), 0, "WlanDeleteProfile(gala-test-a)");
    c.rc(w.get(&a, 0).0, ERROR_NOT_FOUND, "  then WlanGetProfile(gala-test-a)");
    c.rc(w.delete(&a), ERROR_NOT_FOUND, "  and WlanDeleteProfile(gala-test-a) again");
    c.rc(w.delete(&b), 0, "WlanDeleteProfile(gala-test-b)");
    let n = w.profile_list(&mut list, &mut flags);
    c.ok(
        !list[..n].iter().any(|t| starts_with(t.units(), PREFIX)),
        "no gala-test- profile left",
        0,
    );
}

/// The current connection: (state, profile name), or None.
fn current(w: &Wlan<'_>) -> Option<(u32, Text)> {
    let mut out = [0u8; 604];
    if w.query(OP_CURRENT_CONNECTION, &mut out) != 0 {
        return None;
    }
    let mut name = Text::new();
    name.w(wide_slice(out[8..].as_ptr().cast(), 256));
    Some((u32_at(out.as_ptr(), 0), name))
}

/// Checks one attempt's notifications from `from`: start, then
/// attempt_fail(s), then complete. The complete's index and reason.
fn attempt(c: &mut Checks, from: usize, what: &str) -> Option<(usize, u32)> {
    let start = wait_for(ACM_CONNECTION_START, from);
    let done = wait_for(ACM_CONNECTION_COMPLETE, start.unwrap_or(from));
    c.ok(start.is_some(), "  wlan_notification_acm_connection_start", 0);
    c.ok(done.is_some(), "  then wlan_notification_acm_connection_complete", 0);
    let (start, done) = (start?, done?);
    let fails = (start..done)
        .filter(|&i| LOG_CODE[i].load(Ordering::SeqCst) == ACM_CONNECTION_ATTEMPT_FAIL)
        .count();
    Line::new("info: ")
        .s(what)
        .s(": ")
        .dec(fails as u64)
        .s(" connection_attempt_fail between")
        .end();
    let late = (done..SEEN.load(Ordering::SeqCst).min(LOG_LEN))
        .any(|i| LOG_CODE[i].load(Ordering::SeqCst) == ACM_CONNECTION_ATTEMPT_FAIL && i > done);
    c.ok(!late, "  no connection_attempt_fail after connection_complete", 0);
    Some((done, LOG_REASON[done].load(Ordering::SeqCst)))
}

/// Connects with the profile the user named (after a wrong
/// pass-phrase), disconnects, and puts the old connection back.
fn connect(c: &mut Checks, w: &Wlan<'_>, name: &Text) {
    let (r, xml, _, _) = w.get(name, 0);
    c.rc(r, 0, "WlanGetProfile(the profile named)");
    if r != 0 {
        return;
    }
    let x = xml.units();
    let (Some(ssid), Some(auth), Some(enc)) = (
        between(x, "<SSIDConfig>", "</SSIDConfig>"),
        between(x, "<authentication>", "</authentication>"),
        between(x, "<encryption>", "</encryption>"),
    ) else {
        c.ok(false, "the profile has SSIDConfig, authentication and encryption", 0);
        return;
    };
    let before = current(w);
    match &before {
        Some((state, p)) => {
            Line::new("info: connected before (state ")
                .dec((*state).into())
                .s(") with ")
                .wide(p.z().cast(), 256)
                .end();
        }
        None => info("not connected before"),
    }
    let hash = name_hash(name.units());
    let wrong_hash = name_hash(text("gala-test-wrong").units());
    let labels = [("(the profile named)", hash), ("gala-test-wrong", wrong_hash)];

    // SAFETY: our callback, which stays.
    let r = unsafe {
        (w.api.register)(
            w.h,
            WLAN_NOTIFICATION_SOURCE_ACM,
            0,
            Some(on_notification),
            NULL,
            NULL,
            core::ptr::null_mut(),
        )
    };
    c.rc(r, 0, "WlanRegisterNotification(ACM)");
    if r != 0 {
        return;
    }

    if !eq(auth, "open") {
        let mut t = text(
            "<?xml version=\"1.0\"?>\r\n<WLANProfile xmlns=\"http://www.microsoft.com/networking/WLAN/profile/v1\">",
        );
        t.s("<name>gala-test-wrong</name><SSIDConfig>").w(ssid).s("</SSIDConfig>");
        t.s("<connectionType>ESS</connectionType><connectionMode>manual</connectionMode>");
        t.s("<MSM><security><authEncryption><authentication>")
            .w(auth)
            .s("</authentication><encryption>")
            .w(enc);
        t.s("</encryption><useOneX>false</useOneX></authEncryption><sharedKey><keyType>passPhrase</keyType>");
        t.s("<protected>false</protected><keyMaterial>gala-test-wrong-passphrase</keyMaterial>");
        t.s("</sharedKey></security></MSM></WLANProfile>");
        let from = SEEN.load(Ordering::SeqCst);
        c.rc(
            w.connect(MODE_TEMPORARY_PROFILE, &t),
            0,
            "WlanConnect(a temporary profile, its network with a wrong pass-phrase)",
        );
        if let Some((_, reason)) = attempt(c, from, "the wrong pass-phrase") {
            c.ok(reason != 0, "  connection_complete's reason is not WLAN_REASON_CODE_SUCCESS", 0);
            Line::new("info: its reason code ").hex(reason).end();
        }
        print_log(from, &labels);
        c.rc(
            w.get(&text("gala-test-wrong"), 0).0,
            ERROR_NOT_FOUND,
            "  the temporary profile is not saved",
        );
    }

    let from = SEEN.load(Ordering::SeqCst);
    c.rc(w.connect(MODE_PROFILE, name), 0, "WlanConnect(the profile named)");
    if let Some((done, reason)) = attempt(c, from, "the profile named") {
        c.ok(
            reason == 0,
            "  connection_complete's reason is WLAN_REASON_CODE_SUCCESS",
            reason.into(),
        );
        c.ok(
            LOG_NAME[done].load(Ordering::SeqCst) == hash,
            "  connection_complete names the profile",
            0,
        );
        c.ok(
            LOG_MODE[done].load(Ordering::SeqCst) == MODE_PROFILE,
            "  in wlan_connection_mode_profile",
            0,
        );
    }
    print_log(from, &labels);
    let now = current(w);
    c.ok(
        now.as_ref().is_some_and(|(s, _)| *s == STATE_CONNECTED),
        "the current connection is connected",
        0,
    );
    c.ok(
        now.as_ref().is_some_and(|(_, p)| p.units() == name.units()),
        "  with the profile named",
        0,
    );

    let from = SEEN.load(Ordering::SeqCst);
    // SAFETY: our GUID.
    c.rc(unsafe { (w.api.disconnect)(w.h, &w.guid, NULL) }, 0, "WlanDisconnect");
    let going = wait_for(ACM_DISCONNECTING, from);
    let gone = wait_for(ACM_DISCONNECTED, from);
    c.ok(going.is_some(), "  wlan_notification_acm_disconnecting", 0);
    c.ok(gone.is_some(), "  wlan_notification_acm_disconnected", 0);
    c.ok(matches!((going, gone), (Some(a), Some(b)) if a < b), "  in that order", 0);
    print_log(from, &labels);
    let mut state = [0u8; 4];
    c.rc(w.query(OP_INTERFACE_STATE, &mut state), 0, "WlanQueryInterface(interface state)");
    c.ok(
        u32::from_le_bytes(state) == STATE_DISCONNECTED,
        "  wlan_interface_state_disconnected",
        u32::from_le_bytes(state).into(),
    );

    // The connection there was, back.
    if let Some((_, p)) = before
        && p.n > 0
    {
        let from = SEEN.load(Ordering::SeqCst);
        let r = w.connect(MODE_PROFILE, &p);
        let done = wait_for(ACM_CONNECTION_COMPLETE, from);
        Line::new("info: reconnecting with ")
            .wide(p.z().cast(), 256)
            .s(": ")
            .rc(r)
            .s(", reason ")
            .hex(done.map_or(0xffff_ffff, |i| LOG_REASON[i].load(Ordering::SeqCst)))
            .end();
    }
    // SAFETY: as above.
    let r = unsafe {
        (w.api.register)(
            w.h,
            WLAN_NOTIFICATION_SOURCE_NONE,
            0,
            None,
            NULL,
            NULL,
            core::ptr::null_mut(),
        )
    };
    c.rc(r, 0, "WlanRegisterNotification(NONE)");
}

/// The persistence check: the first run keeps a profile, the next finds
/// it (and its key) and deletes it.
fn keep(c: &mut Checks, w: &Wlan<'_>, elevated: bool) {
    let name = text("gala-test-kept");
    let (r, xml, _, _) = w.get(&name, 0);
    if r == ERROR_NOT_FOUND {
        let x =
            profile_xml("gala-test-kept", "gala-test-net-kept", Some("gala-test-kept-passphrase"));
        c.rc(w.set(&x, false).0, 0, "WlanSetProfile(gala-test-kept)");
        c.rc(w.get(&name, 0).0, 0, "  then WlanGetProfile(gala-test-kept)");
        Line::new("wlan_connect_test: profile kept").end();
        return;
    }
    c.rc(r, 0, "WlanGetProfile(gala-test-kept, saved in an earlier boot)");
    c.ok(find(xml.units(), "gala-test-net-kept").is_some(), "  its SSID", 0);
    c.ok(find(xml.units(), "<protected>true</protected>").is_some(), "  its key protected", 0);
    if elevated {
        let (r, plain, _, _) = w.get(&name, WLAN_PROFILE_GET_PLAINTEXT_KEY);
        c.rc(r, 0, "WlanGetProfile(gala-test-kept, WLAN_PROFILE_GET_PLAINTEXT_KEY)");
        c.ok(
            between(plain.units(), "<keyMaterial>", "</keyMaterial>")
                .is_some_and(|k| eq(k, "gala-test-kept-passphrase")),
            "  its pass-phrase, as saved",
            0,
        );
    } else {
        info("not elevated: the key is not read back");
    }
    c.rc(w.delete(&name), 0, "WlanDeleteProfile(gala-test-kept)");
    Line::new("wlan_connect_test: profile found again").end();
}

fn run(c: &mut Checks) {
    let (words, n) = args();
    let word = |i: usize, s: &str| i < n && eq(words[i], s);
    let (mode, profile) = if word(0, "profiles") {
        (Mode::Profiles, None)
    } else if word(0, "connect") && n >= 2 {
        (Mode::Connect, Some(words[1]))
    } else if word(0, "keep") {
        (Mode::Keep, None)
    } else {
        (Mode::ReadOnly, None)
    };
    // Both `profiles connect <name>` in one run.
    let (also_connect, profile) = if mode == Mode::Profiles && word(1, "connect") && n >= 3 {
        (true, Some(words[2]))
    } else {
        (mode == Mode::Connect, profile)
    };
    info(match mode {
        Mode::ReadOnly => {
            "read-only (pass `profiles`, `connect <profile>` or `keep` to change things)"
        }
        Mode::Profiles => "profiles: saves and deletes gala-test- profiles of its own",
        Mode::Connect => "connect: connects with the profile named, then disconnects",
        Mode::Keep => "keep: the persistence check",
    });
    let elevated = elevated();
    Line::new("info: elevated ").s(if elevated { "yes" } else { "no" }).end();

    let Some(api) = load(c) else { return };
    let mut version = 0;
    let mut h: Handle = NULL;
    // SAFETY: our outputs.
    let r = unsafe { (api.open)(2, NULL, &mut version, &mut h) };
    c.rc(r, 0, "WlanOpenHandle(2)");
    if r != 0 {
        return;
    }
    let mut list: *mut u8 = core::ptr::null_mut();
    // SAFETY: our output.
    let r = unsafe { (api.enum_interfaces)(h, NULL, &mut list) };
    c.rc(r, 0, "WlanEnumInterfaces");
    if r != 0 || u32_at(list, 0) == 0 {
        info("no wireless interface: nothing more to do");
    } else {
        let guid = guid_at(list, 8);
        // SAFETY: the first WLAN_INTERFACE_INFO's description.
        let description = unsafe { list.add(8 + 16) };
        Line::new("info: interface ").guid(&guid).s(" ").wide(description, 256).end();
        GUID0.store(u32_at(list, 8), Ordering::SeqCst);
        // SAFETY: an auto-reset event, unnamed.
        let ev = unsafe { CreateEventW(NULL, 0, 0, core::ptr::null()) };
        EVENT.store(ev as usize, Ordering::SeqCst);
        let w = Wlan { api: &api, h, guid };
        read_only(c, &w);
        if mode == Mode::Profiles {
            profiles(c, &w, elevated);
        }
        if mode == Mode::Keep {
            keep(c, &w, elevated);
        }
        if also_connect && let Some(p) = profile {
            let mut name = Text::new();
            name.w(p);
            connect(c, &w, &name);
        }
        // SAFETY: our event.
        unsafe { ResetEvent(ev) };
    }
    if !list.is_null() {
        // SAFETY: memory wlanapi returned.
        unsafe { (api.free)(list.cast()) };
    }
    // SAFETY: our handle.
    c.rc(unsafe { (api.close)(h, NULL) }, 0, "WlanCloseHandle");
}

#[unsafe(no_mangle)]
pub extern "C" fn mainCRTStartup() -> ! {
    let mut c = Checks { n: 0, failed: 0, first: 0 };
    run(&mut c);
    let code = if c.failed == 0 {
        Line::new("wlan_connect_test: ok (").dec(c.n.into()).s(" checks)").end();
        0
    } else {
        Line::new("wlan_connect_test: ")
            .dec(c.failed.into())
            .s(" of ")
            .dec(c.n.into())
            .s(" checks failed, first ")
            .dec(c.first.into())
            .end();
        c.first
    };
    // SAFETY: ends the process.
    unsafe { ExitProcess(code) }
}

#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    ntrt::report_panic(info);
    // SAFETY: ends the process.
    unsafe { ExitProcess(0xdead) }
}
