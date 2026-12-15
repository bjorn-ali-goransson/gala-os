//! wlanapi's client surface (ROADMAP WF layer 2), measured on real Windows
//! first: what a program sees of the Wi-Fi interfaces, the networks in
//! range and the saved profiles. Read-only: it scans and lists, and never
//! connects, disconnects, writes or deletes a profile.
//!
//! wlanapi.dll is loaded at run time (LoadLibraryW / GetProcAddress), so
//! the program starts where there is none (gala today) and says so.
//!
//! Every line is one fact: `info: ...` for an observed value (what real
//! Windows gives, to be folded back into expectations), `ok: ...` and
//! `FAIL: ... (line L)` for checks whose expectation is Microsoft's
//! documentation (learn.microsoft.com, wlanapi.h, wlantypes.h,
//! windot11.h):
//!
//! - WlanOpenHandle: client version 2 succeeds and negotiates 2 (Windows
//!   Vista and later); NULL negotiated-version or handle pointer, or a
//!   non-NULL reserved pointer, is ERROR_INVALID_PARAMETER. Versions 1
//!   and 3 are only reported.
//! - WlanEnumInterfaces: success; NULL handle or out pointer is
//!   ERROR_INVALID_PARAMETER, an unknown handle ERROR_INVALID_HANDLE.
//!   Each interface's GUID, description and state are reported.
//! - WlanQueryInterface per interface: autoconf enabled, BSS type, radio
//!   state, interface state, current connection (where connected),
//!   channel number, RSSI, current operation mode; the return codes and
//!   values are reported. NULL GUID, NULL data size or data pointer is
//!   ERROR_INVALID_PARAMETER; an unknown GUID is reported.
//! - WlanRegisterNotification (WLAN_NOTIFICATION_SOURCE_ACM), WlanScan
//!   (NULL GUID is ERROR_INVALID_PARAMETER), then a wait of at most
//!   10 s for wlan_notification_acm_scan_complete or _scan_fail for that
//!   interface; every ACM notification seen is reported.
//! - WlanGetAvailableNetworkList: count, and per network SSID, BSS type,
//!   BSSID count, connectable flag (and reason), signal quality (checked
//!   0..=100), security, auth and cipher algorithms, flags (connected,
//!   has profile) and profile name. NULL GUID or out pointer is
//!   ERROR_INVALID_PARAMETER.
//! - WlanGetNetworkBssList (any SSID, dot11_BSS_type_any): count, and
//!   the first entries' SSID, BSSID, RSSI, link quality and centre
//!   frequency (kHz); the list's dwTotalSize covers the entries (360
//!   bytes each, x64) and their IEs.
//! - WlanGetProfileList: names and flags only (never the profile XML or
//!   keys). NULL out pointer is ERROR_INVALID_PARAMETER.
//! - WlanFreeMemory on each returned buffer; WlanCloseHandle succeeds,
//!   a second close of the same handle is ERROR_INVALID_HANDLE, a NULL
//!   handle ERROR_INVALID_PARAMETER.
//!
//! ERROR_ACCESS_DENIED from the scan or the lists (Windows 11's location
//! privacy setting can refuse desktop apps) is reported, not failed.
//!
//! Ends with `wlan_test: ok`, or `wlan_test: N checks failed` and exits
//! with the number of the first failing check.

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
    fn WaitForSingleObject(h: *mut c_void, ms: u32) -> u32;
    fn GetTickCount64() -> u64;
}

type Handle = *mut c_void;
type Guid = [u8; 16];
type Callback = unsafe extern "system" fn(*const u8, *mut c_void);

type OpenHandle = unsafe extern "system" fn(u32, *mut c_void, *mut u32, *mut Handle) -> u32;
type CloseHandle = unsafe extern "system" fn(Handle, *mut c_void) -> u32;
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
type Scan =
    unsafe extern "system" fn(Handle, *const Guid, *const u8, *const u8, *mut c_void) -> u32;
type RegisterNotification = unsafe extern "system" fn(
    Handle,
    u32,
    i32,
    Option<Callback>,
    *mut c_void,
    *mut c_void,
    *mut u32,
) -> u32;
type GetAvailableNetworkList =
    unsafe extern "system" fn(Handle, *const Guid, u32, *mut c_void, *mut *mut u8) -> u32;
type GetNetworkBssList = unsafe extern "system" fn(
    Handle,
    *const Guid,
    *const u8,
    u32,
    i32,
    *mut c_void,
    *mut *mut u8,
) -> u32;
type GetProfileList =
    unsafe extern "system" fn(Handle, *const Guid, *mut c_void, *mut *mut u8) -> u32;
type FreeMemory = unsafe extern "system" fn(*mut c_void);

const ERROR_ACCESS_DENIED: u32 = 5;
const ERROR_INVALID_HANDLE: u32 = 6;
const ERROR_INVALID_PARAMETER: u32 = 87;

const WLAN_NOTIFICATION_SOURCE_NONE: u32 = 0;
const WLAN_NOTIFICATION_SOURCE_ACM: u32 = 8;
const ACM_SCAN_COMPLETE: u32 = 7;
const ACM_SCAN_FAIL: u32 = 8;

// WLAN_INTF_OPCODE (wlanapi.h).
const OP_AUTOCONF_ENABLED: u32 = 1;
const OP_BACKGROUND_SCAN_ENABLED: u32 = 2;
const OP_RADIO_STATE: u32 = 4;
const OP_BSS_TYPE: u32 = 5;
const OP_INTERFACE_STATE: u32 = 6;
const OP_CURRENT_CONNECTION: u32 = 7;
const OP_CHANNEL_NUMBER: u32 = 8;
const OP_CURRENT_OPERATION_MODE: u32 = 12;
const OP_RSSI: u32 = 0x1000_0102;

/// WLAN_INTERFACE_INFO (x64): GUID 0, description 16, state 528; 532.
const IF_INFO: usize = 532;
/// WLAN_AVAILABLE_NETWORK (x64): 628 bytes.
const AVAIL: usize = 628;
/// WLAN_BSS_ENTRY (x64): 360 bytes.
const BSS: usize = 360;
/// WLAN_PROFILE_INFO: name (256 WCHAR), flags; 516 bytes.
const PROFILE: usize = 516;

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

    fn sdec(&mut self, v: i64) -> &mut Self {
        if v < 0 { self.s("-").dec(v.unsigned_abs()) } else { self.dec(v as u64) }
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
            1168 => " (ERROR_NOT_FOUND)",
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

    fn mac(&mut self, m: &[u8]) -> &mut Self {
        for (i, &x) in m.iter().enumerate() {
            if i > 0 {
                self.s(":");
            }
            self.hex_digits(x.into(), 2);
        }
        self
    }

    /// Bytes as text in quotes, anything not printable ASCII as `\xNN`
    /// (an SSID is octets, not necessarily UTF-8).
    fn quoted(&mut self, bytes: &[u8]) -> &mut Self {
        self.s("\"");
        for &x in bytes {
            if (0x20..0x7f).contains(&x) && x != b'"' && x != b'\\' {
                self.b(&[x]);
            } else {
                self.s("\\x").hex_digits(x.into(), 2);
            }
        }
        self.s("\"")
    }

    /// A NUL-terminated UTF-16 string of at most `max` units, as UTF-8
    /// in quotes.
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
            let ch = char::from_u32(c).unwrap_or('\u{fffd}');
            if ch == '"' || ch == '\\' {
                self.s("\\");
            }
            let mut enc = [0u8; 4];
            self.s(ch.encode_utf8(&mut enc));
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

    /// A success the documentation promises, except that
    /// ERROR_ACCESS_DENIED (location privacy) is reported, not failed.
    #[track_caller]
    fn success_or_denied(&mut self, got: u32, what: &str) -> bool {
        if got == ERROR_ACCESS_DENIED {
            Line::new("info: ")
                .s(what)
                .s(" = ")
                .rc(got)
                .s(" (location access for desktop apps off?)")
                .end();
            return false;
        }
        self.rc(got, 0, what);
        got == 0
    }
}

// ---------------------------------------------------------------- the API

struct Api {
    open: OpenHandle,
    close: CloseHandle,
    enum_interfaces: EnumInterfaces,
    query: QueryInterface,
    scan: Scan,
    register: RegisterNotification,
    available: GetAvailableNetworkList,
    bss: GetNetworkBssList,
    profiles: GetProfileList,
    free: FreeMemory,
}

fn wide_z<const N: usize>(text: &str) -> [u16; N] {
    let mut w = [0u16; N];
    for (i, b) in text.bytes().enumerate().take(N - 1) {
        w[i] = b.into();
    }
    w
}

fn load(c: &mut Checks) -> Option<Api> {
    let name = wide_z::<16>("wlanapi.dll");
    // SAFETY: a NUL-terminated name.
    let module = unsafe { LoadLibraryW(name.as_ptr()) };
    if module.is_null() {
        // SAFETY: no arguments.
        let err = unsafe { GetLastError() };
        Line::new("info: LoadLibraryW(wlanapi.dll) failed, GetLastError = ").rc(err).end();
        c.ok(false, "wlanapi.dll loads", err.into());
        return None;
    }
    c.ok(true, "wlanapi.dll loads", 0);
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
    let ptrs = [
        get(c"WlanOpenHandle"),
        get(c"WlanCloseHandle"),
        get(c"WlanEnumInterfaces"),
        get(c"WlanQueryInterface"),
        get(c"WlanScan"),
        get(c"WlanRegisterNotification"),
        get(c"WlanGetAvailableNetworkList"),
        get(c"WlanGetNetworkBssList"),
        get(c"WlanGetProfileList"),
        get(c"WlanFreeMemory"),
    ];
    c.ok(!missing, "wlanapi.dll exports the functions used", 0);
    if missing {
        return None;
    }
    // SAFETY: each pointer is the export of that name, whose signature is
    // wlanapi.h's.
    unsafe {
        Some(Api {
            open: core::mem::transmute::<*mut c_void, OpenHandle>(ptrs[0]),
            close: core::mem::transmute::<*mut c_void, CloseHandle>(ptrs[1]),
            enum_interfaces: core::mem::transmute::<*mut c_void, EnumInterfaces>(ptrs[2]),
            query: core::mem::transmute::<*mut c_void, QueryInterface>(ptrs[3]),
            scan: core::mem::transmute::<*mut c_void, Scan>(ptrs[4]),
            register: core::mem::transmute::<*mut c_void, RegisterNotification>(ptrs[5]),
            available: core::mem::transmute::<*mut c_void, GetAvailableNetworkList>(ptrs[6]),
            bss: core::mem::transmute::<*mut c_void, GetNetworkBssList>(ptrs[7]),
            profiles: core::mem::transmute::<*mut c_void, GetProfileList>(ptrs[8]),
            free: core::mem::transmute::<*mut c_void, FreeMemory>(ptrs[9]),
        })
    }
}

// ---------------------------------------------------------------- notifications

/// The scan-complete event, and a log of the ACM notifications seen
/// (source << 16 | code, then the scan-fail reason), written by the
/// callback's thread and read after the wait.
static EVENT: AtomicUsize = AtomicUsize::new(0);
static WANT_GUID0: AtomicU32 = AtomicU32::new(0);
static SEEN: AtomicUsize = AtomicUsize::new(0);
const LOG_LEN: usize = 64;
static LOG: [AtomicU32; LOG_LEN] = [const { AtomicU32::new(0) }; LOG_LEN];
static LOG_DATA: [AtomicU32; LOG_LEN] = [const { AtomicU32::new(0) }; LOG_LEN];
static LOG_GUID0: [AtomicU32; LOG_LEN] = [const { AtomicU32::new(0) }; LOG_LEN];

/// WLAN_NOTIFICATION_DATA (L2_NOTIFICATION_DATA, x64): NotificationSource
/// 0, NotificationCode 4, InterfaceGuid 8, dwDataSize 24, pData 32.
unsafe extern "system" fn on_notification(data: *const u8, _ctx: *mut c_void) {
    if data.is_null() {
        return;
    }
    let source = u32_at(data, 0);
    let code = u32_at(data, 4);
    let guid0 = u32_at(data, 8);
    let size = u32_at(data, 24);
    // SAFETY: pData is a pointer in the structure wlanapi passed.
    let pdata = unsafe { data.add(32).cast::<*const u8>().read_unaligned() };
    let extra = if size >= 4 && !pdata.is_null() { u32_at(pdata, 0) } else { 0 };
    let i = SEEN.fetch_add(1, Ordering::SeqCst);
    if i < LOG_LEN {
        LOG_DATA[i].store(extra, Ordering::SeqCst);
        LOG_GUID0[i].store(guid0, Ordering::SeqCst);
        LOG[i].store((source << 16) | (code & 0xffff), Ordering::SeqCst);
    }
    if source == WLAN_NOTIFICATION_SOURCE_ACM
        && (code == ACM_SCAN_COMPLETE || code == ACM_SCAN_FAIL)
        && guid0 == WANT_GUID0.load(Ordering::SeqCst)
    {
        let ev = EVENT.load(Ordering::SeqCst);
        if ev != 0 {
            // SAFETY: the event handle this program created.
            unsafe { SetEvent(ev as Handle) };
        }
    }
}

fn acm_name(code: u32) -> &'static str {
    const NAMES: [&str; 28] = [
        "start",
        "autoconf_enabled",
        "autoconf_disabled",
        "background_scan_enabled",
        "background_scan_disabled",
        "bss_type_change",
        "power_setting_change",
        "scan_complete",
        "scan_fail",
        "connection_start",
        "connection_complete",
        "connection_attempt_fail",
        "filter_list_change",
        "interface_arrival",
        "interface_removal",
        "profile_change",
        "profile_name_change",
        "profiles_exhausted",
        "network_not_available",
        "network_available",
        "disconnecting",
        "disconnected",
        "adhoc_network_state_change",
        "profile_unblocked",
        "screen_power_change",
        "profile_blocked",
        "scan_list_refresh",
        "operational_state_change",
    ];
    NAMES.get(code as usize).copied().unwrap_or("?")
}

fn print_log(from: usize) {
    let seen = SEEN.load(Ordering::SeqCst).min(LOG_LEN);
    for i in from..seen {
        let v = LOG[i].load(Ordering::SeqCst);
        let (source, code) = (v >> 16, v & 0xffff);
        let mut l = Line::new("info: notification source ");
        l.hex(source).s(" code ").dec(code.into());
        if source == WLAN_NOTIFICATION_SOURCE_ACM {
            l.s(" wlan_notification_acm_").s(acm_name(code));
        }
        l.s(" guid.Data1 ").hex(LOG_GUID0[i].load(Ordering::SeqCst));
        l.s(" data[0] ").hex(LOG_DATA[i].load(Ordering::SeqCst));
        l.end();
    }
}

// ---------------------------------------------------------------- the test

fn state_name(s: u32) -> &'static str {
    match s {
        0 => "not_ready",
        1 => "connected",
        2 => "ad_hoc_network_formed",
        3 => "disconnecting",
        4 => "disconnected",
        5 => "associating",
        6 => "discovering",
        7 => "authenticating",
        _ => "?",
    }
}

fn bss_type_name(t: u32) -> &'static str {
    match t {
        1 => "infrastructure",
        2 => "independent",
        3 => "any",
        _ => "?",
    }
}

fn auth_name(a: u32) -> &'static str {
    match a {
        1 => "80211_OPEN",
        2 => "80211_SHARED_KEY",
        3 => "WPA",
        4 => "WPA_PSK",
        5 => "WPA_NONE",
        6 => "RSNA",
        7 => "RSNA_PSK",
        8 => "WPA3 (WPA3_ENT_192)",
        9 => "WPA3_SAE",
        10 => "OWE",
        11 => "WPA3_ENT",
        _ => "?",
    }
}

fn cipher_name(c: u32) -> &'static str {
    match c {
        0 => "NONE",
        1 => "WEP40",
        2 => "TKIP",
        4 => "CCMP",
        5 => "WEP104",
        6 => "BIP",
        8 => "GCMP",
        9 => "GCMP_256",
        10 => "CCMP_256",
        11 => "BIP_GMAC_128",
        12 => "BIP_GMAC_256",
        13 => "BIP_CMAC_256",
        0x100 => "WPA_USE_GROUP/RSN_USE_GROUP",
        0x101 => "WEP",
        _ => "?",
    }
}

fn run(c: &mut Checks) {
    let Some(api) = load(c) else {
        return;
    };
    let null = core::ptr::null_mut();
    let mut neg = 0u32;
    let mut h: Handle = null;

    // SAFETY (this block and those below): wlanapi calls with pointers to
    // locals of ours, or the NULLs and bogus values the cases name; the
    // buffers read are those wlanapi returned, at wlanapi.h's x64
    // offsets.
    unsafe {
        // WlanOpenHandle's parameter cases.
        c.rc(
            (api.open)(2, null, core::ptr::null_mut(), &mut h),
            ERROR_INVALID_PARAMETER,
            "WlanOpenHandle(2, pdwNegotiatedVersion NULL)",
        );
        c.rc(
            (api.open)(2, null, &mut neg, core::ptr::null_mut()),
            ERROR_INVALID_PARAMETER,
            "WlanOpenHandle(2, phClientHandle NULL)",
        );
        let mut dummy = 0u32;
        c.rc(
            (api.open)(2, (&raw mut dummy).cast(), &mut neg, &mut h),
            ERROR_INVALID_PARAMETER,
            "WlanOpenHandle(2, pReserved not NULL)",
        );
        for v in [1u32, 3, 0] {
            let (mut n, mut hh): (u32, Handle) = (0xffff_ffff, null);
            let r = (api.open)(v, null, &mut n, &mut hh);
            Line::new("info: WlanOpenHandle(")
                .dec(v.into())
                .s(") = ")
                .rc(r)
                .s(" negotiated ")
                .hex(n)
                .end();
            if r == 0 && !hh.is_null() {
                (api.close)(hh, null);
            }
        }

        let r = (api.open)(2, null, &mut neg, &mut h);
        c.rc(r, 0, "WlanOpenHandle(2)");
        if r != 0 {
            return;
        }
        c.ok(neg == 2, "negotiated version is 2", neg.into());
        c.ok(!h.is_null(), "client handle not NULL", 0);
        Line::new("info: client handle ").hex_digits(h as u64, 16).end();

        // WlanEnumInterfaces.
        let mut list: *mut u8 = core::ptr::null_mut();
        c.rc(
            (api.enum_interfaces)(null, null, &mut list),
            ERROR_INVALID_PARAMETER,
            "WlanEnumInterfaces(hClientHandle NULL)",
        );
        c.rc(
            (api.enum_interfaces)(h, null, core::ptr::null_mut()),
            ERROR_INVALID_PARAMETER,
            "WlanEnumInterfaces(ppInterfaceList NULL)",
        );
        let r = (api.enum_interfaces)(0x1234_5678 as Handle, null, &mut list);
        c.rc(r, ERROR_INVALID_HANDLE, "WlanEnumInterfaces(unknown handle)");
        let r = (api.enum_interfaces)(h, null, &mut list);
        c.rc(r, 0, "WlanEnumInterfaces");
        if r == 0 && !list.is_null() {
            let count = u32_at(list, 0) as usize;
            Line::new("info: interfaces ")
                .dec(count as u64)
                .s(" dwIndex ")
                .dec(u32_at(list, 4).into())
                .end();
            for i in 0..count {
                let e = list.add(8 + i * IF_INFO);
                let g = guid_at(e, 0);
                let state = u32_at(e, 528);
                Line::new("info: interface ")
                    .dec(i as u64)
                    .s(" guid ")
                    .guid(&g)
                    .s(" description ")
                    .wide(e.add(16), 256)
                    .s(" state ")
                    .dec(state.into())
                    .s(" (wlan_interface_state_")
                    .s(state_name(state))
                    .s(")")
                    .end();
                c.ok(state <= 7, "interface state is a WLAN_INTERFACE_STATE", state.into());
            }
            for i in 0..count {
                let g = guid_at(list.add(8 + i * IF_INFO), 0);
                interface(c, &api, h, i, &g);
            }
            if count == 0 {
                info("no Wi-Fi interface: per-interface parts skipped");
            }
            (api.free)(list.cast());
        }

        // WlanGetProfileList with NULL out.
        let zero: Guid = [0; 16];
        c.rc(
            (api.profiles)(h, &zero, null, core::ptr::null_mut()),
            ERROR_INVALID_PARAMETER,
            "WlanGetProfileList(ppProfileList NULL)",
        );

        // Close.
        c.rc((api.close)(null, null), ERROR_INVALID_PARAMETER, "WlanCloseHandle(NULL)");
        c.rc((api.close)(h, null), 0, "WlanCloseHandle");
        c.rc((api.close)(h, null), ERROR_INVALID_HANDLE, "WlanCloseHandle(closed handle)");
    }
}

/// The per-interface queries, the scan and the lists.
fn interface(c: &mut Checks, api: &Api, h: Handle, i: usize, g: &Guid) {
    let null = core::ptr::null_mut();
    Line::new("info: --- interface ").dec(i as u64).s(" ").guid(g).end();
    // SAFETY: as in `run`.
    unsafe {
        // WlanQueryInterface.
        let query = |op: u32, label: &str| -> Option<(*mut u8, u32)> {
            let (mut size, mut data, mut vt) = (0u32, core::ptr::null_mut::<u8>(), 0xffu32);
            let r = (api.query)(h, g, op, null, &mut size, &mut data, &mut vt);
            let mut l = Line::new("info: WlanQueryInterface(");
            l.s(label).s(") = ").rc(r);
            if r == 0 {
                l.s(" size ").dec(size.into()).s(" value type ").dec(vt.into());
            }
            l.end();
            if r == 0 && !data.is_null() { Some((data, size)) } else { None }
        };
        let dword = |op: u32, label: &str| {
            if let Some((d, size)) = query(op, label) {
                if size >= 4 {
                    Line::new("info:   ")
                        .s(label)
                        .s(" = ")
                        .sdec(i64::from(u32_at(d, 0) as i32))
                        .end();
                }
                (api.free)(d.cast());
            }
        };
        dword(OP_AUTOCONF_ENABLED, "autoconf_enabled");
        dword(OP_BACKGROUND_SCAN_ENABLED, "background_scan_enabled");
        if let Some((d, size)) = query(OP_BSS_TYPE, "bss_type") {
            if size >= 4 {
                let t = u32_at(d, 0);
                Line::new("info:   bss_type = ")
                    .dec(t.into())
                    .s(" (dot11_BSS_type_")
                    .s(bss_type_name(t))
                    .s(")")
                    .end();
            }
            (api.free)(d.cast());
        }
        if let Some((d, size)) = query(OP_INTERFACE_STATE, "interface_state") {
            if size >= 4 {
                let s = u32_at(d, 0);
                Line::new("info:   interface_state = ").dec(s.into()).s(" ").s(state_name(s)).end();
            }
            (api.free)(d.cast());
        }
        if let Some((d, size)) = query(OP_RADIO_STATE, "radio_state") {
            // WLAN_RADIO_STATE: dwNumberOfPhys, then 64 WLAN_PHY_RADIO_STATE
            // {dwPhyIndex, software, hardware} (DOT11_RADIO_STATE: 1 on,
            // 2 off).
            c.ok(
                size as usize >= 4 + 64 * 12,
                "radio_state size is WLAN_RADIO_STATE's",
                size.into(),
            );
            let n = (u32_at(d, 0) as usize).min(64);
            Line::new("info:   radio phys ").dec(n as u64).end();
            for p in 0..n {
                let e = d.add(4 + p * 12);
                Line::new("info:   radio phy ")
                    .dec(u32_at(e, 0).into())
                    .s(" software ")
                    .dec(u32_at(e, 4).into())
                    .s(" hardware ")
                    .dec(u32_at(e, 8).into())
                    .s(" (1 on, 2 off)")
                    .end();
            }
            (api.free)(d.cast());
        }
        if let Some((d, size)) = query(OP_CURRENT_CONNECTION, "current_connection") {
            // WLAN_CONNECTION_ATTRIBUTES (x64): isState 0, mode 4, profile
            // 8, association 520 {SSID 520, BSS type 556, BSSID 560, PHY
            // type 568, PHY index 572, signal 576, rx 580, tx 584},
            // security 588 {enabled, 1X, auth 596, cipher 600}; 604.
            c.ok(
                size == 604,
                "current_connection size is WLAN_CONNECTION_ATTRIBUTES' (604)",
                size.into(),
            );
            let ssid_len = (u32_at(d, 520) as usize).min(32);
            let state = u32_at(d, 0);
            Line::new("info:   connection state ")
                .dec(state.into())
                .s(" ")
                .s(state_name(state))
                .s(" mode ")
                .dec(u32_at(d, 4).into())
                .s(" profile ")
                .wide(d.add(8), 256)
                .end();
            let auth = u32_at(d, 596);
            let cipher = u32_at(d, 600);
            Line::new("info:   connection ssid ")
                .quoted(bytes_at(d, 524, ssid_len))
                .s(" bss type ")
                .dec(u32_at(d, 556).into())
                .s(" bssid ")
                .mac(bytes_at(d, 560, 6))
                .s(" phy type ")
                .dec(u32_at(d, 568).into())
                .s(" phy index ")
                .dec(u32_at(d, 572).into())
                .s(" signal ")
                .dec(u32_at(d, 576).into())
                .s(" rx ")
                .dec(u32_at(d, 580).into())
                .s(" tx ")
                .dec(u32_at(d, 584).into())
                .s(" kbps")
                .end();
            Line::new("info:   connection security ")
                .dec(u32_at(d, 588).into())
                .s(" 1x ")
                .dec(u32_at(d, 592).into())
                .s(" auth ")
                .dec(auth.into())
                .s(" ")
                .s(auth_name(auth))
                .s(" cipher ")
                .dec(cipher.into())
                .s(" ")
                .s(cipher_name(cipher))
                .end();
            c.ok(
                u32_at(d, 576) <= 100,
                "connection signal quality is 0..=100",
                u32_at(d, 576).into(),
            );
            (api.free)(d.cast());
        }
        dword(OP_CHANNEL_NUMBER, "channel_number");
        dword(OP_RSSI, "rssi");
        dword(OP_CURRENT_OPERATION_MODE, "current_operation_mode");

        // WlanQueryInterface's parameter cases.
        let (mut size, mut data, mut vt) = (0u32, core::ptr::null_mut::<u8>(), 0u32);
        c.rc(
            (api.query)(h, core::ptr::null(), OP_BSS_TYPE, null, &mut size, &mut data, &mut vt),
            ERROR_INVALID_PARAMETER,
            "WlanQueryInterface(pInterfaceGuid NULL)",
        );
        c.rc(
            (api.query)(h, g, OP_BSS_TYPE, null, core::ptr::null_mut(), &mut data, &mut vt),
            ERROR_INVALID_PARAMETER,
            "WlanQueryInterface(pdwDataSize NULL)",
        );
        c.rc(
            (api.query)(h, g, OP_BSS_TYPE, null, &mut size, core::ptr::null_mut(), &mut vt),
            ERROR_INVALID_PARAMETER,
            "WlanQueryInterface(ppData NULL)",
        );
        c.rc(
            (api.query)(null, g, OP_BSS_TYPE, null, &mut size, &mut data, &mut vt),
            ERROR_INVALID_PARAMETER,
            "WlanQueryInterface(hClientHandle NULL)",
        );
        let bogus: Guid = *b"gala-wlan-test!!";
        let r = (api.query)(h, &bogus, OP_BSS_TYPE, null, &mut size, &mut data, &mut vt);
        Line::new("info: WlanQueryInterface(unknown GUID, bss_type) = ").rc(r).end();
        if r == 0 && !data.is_null() {
            (api.free)(data.cast());
        }
        let r = (api.query)(h, g, 0x0fff_fff0, null, &mut size, &mut data, &mut vt);
        Line::new("info: WlanQueryInterface(unknown opcode 0x0ffffff0) = ").rc(r).end();
        if r == 0 && !data.is_null() {
            (api.free)(data.cast());
        }

        // Notifications, then the scan.
        let ev = CreateEventW(null, 1, 0, core::ptr::null());
        EVENT.store(ev as usize, Ordering::SeqCst);
        WANT_GUID0.store(u32::from_le_bytes([g[0], g[1], g[2], g[3]]), Ordering::SeqCst);
        let from = SEEN.load(Ordering::SeqCst).min(LOG_LEN);
        let mut prev = 0xffff_ffffu32;
        let r = (api.register)(
            h,
            WLAN_NOTIFICATION_SOURCE_ACM,
            0,
            Some(on_notification),
            null,
            null,
            &mut prev,
        );
        c.rc(r, 0, "WlanRegisterNotification(ACM)");
        Line::new("info: previous notification source ").hex(prev).end();
        let registered = r == 0;

        c.rc(
            (api.scan)(h, core::ptr::null(), core::ptr::null(), core::ptr::null(), null),
            ERROR_INVALID_PARAMETER,
            "WlanScan(pInterfaceGuid NULL)",
        );
        let t0 = GetTickCount64();
        let r = (api.scan)(h, g, core::ptr::null(), core::ptr::null(), null);
        let scanned = c.success_or_denied(r, "WlanScan");
        if scanned && registered {
            let w = WaitForSingleObject(ev, 10_000);
            let ms = GetTickCount64() - t0;
            let mut l = Line::new("info: scan wait ");
            l.s(if w == 0 { "signalled" } else { "timed out (10 s)" })
                .s(" after ")
                .dec(ms)
                .s(" ms");
            l.end();
        }
        print_log(from);
        let seen = SEEN.load(Ordering::SeqCst).min(LOG_LEN);
        let want0 = WANT_GUID0.load(Ordering::SeqCst);
        let outcome = (from..seen).map(|k| (LOG[k].load(Ordering::SeqCst), k)).find(|&(v, k)| {
            (v == (WLAN_NOTIFICATION_SOURCE_ACM << 16) | ACM_SCAN_COMPLETE
                || v == (WLAN_NOTIFICATION_SOURCE_ACM << 16) | ACM_SCAN_FAIL)
                && LOG_GUID0[k].load(Ordering::SeqCst) == want0
        });
        match outcome {
            Some((v, _)) if v & 0xffff == ACM_SCAN_COMPLETE => info("scan outcome: scan_complete"),
            Some((_, k)) => Line::new("info: scan outcome: scan_fail, WLAN_REASON_CODE ")
                .hex(LOG_DATA[k].load(Ordering::SeqCst))
                .end(),
            None => info("scan outcome: no scan notification"),
        }
        if scanned && registered {
            c.ok(outcome.is_some(), "scan_complete or scan_fail notified within 10 s", 0);
        }

        // WlanGetAvailableNetworkList.
        let mut list: *mut u8 = core::ptr::null_mut();
        c.rc(
            (api.available)(h, core::ptr::null(), 0, null, &mut list),
            ERROR_INVALID_PARAMETER,
            "WlanGetAvailableNetworkList(pInterfaceGuid NULL)",
        );
        c.rc(
            (api.available)(h, g, 0, null, core::ptr::null_mut()),
            ERROR_INVALID_PARAMETER,
            "WlanGetAvailableNetworkList(ppAvailableNetworkList NULL)",
        );
        let r = (api.available)(h, g, 0, null, &mut list);
        if c.success_or_denied(r, "WlanGetAvailableNetworkList") && !list.is_null() {
            let n = u32_at(list, 0) as usize;
            Line::new("info: available networks ")
                .dec(n as u64)
                .s(" dwIndex ")
                .dec(u32_at(list, 4).into())
                .end();
            let mut quality_ok = true;
            for k in 0..n {
                let e = list.add(8 + k * AVAIL);
                let ssid_len = u32_at(e, 512) as usize;
                let quality = u32_at(e, 604);
                quality_ok &= quality <= 100 && ssid_len <= 32;
                let flags = u32_at(e, 620);
                let auth = u32_at(e, 612);
                let cipher = u32_at(e, 616);
                Line::new("info: network ")
                    .dec(k as u64)
                    .s(" ssid ")
                    .quoted(bytes_at(e, 516, ssid_len.min(32)))
                    .s(" bss type ")
                    .dec(u32_at(e, 548).into())
                    .s(" bssids ")
                    .dec(u32_at(e, 552).into())
                    .s(" connectable ")
                    .dec(u32_at(e, 556).into())
                    .s(" reason ")
                    .hex(u32_at(e, 560))
                    .s(" phys ")
                    .dec(u32_at(e, 564).into())
                    .s(" signal ")
                    .dec(quality.into())
                    .end();
                Line::new("info:   security ")
                    .dec(u32_at(e, 608).into())
                    .s(" auth ")
                    .dec(auth.into())
                    .s(" ")
                    .s(auth_name(auth))
                    .s(" cipher ")
                    .dec(cipher.into())
                    .s(" ")
                    .s(cipher_name(cipher))
                    .s(" flags ")
                    .hex(flags)
                    .s(if flags & 1 != 0 { " connected" } else { "" })
                    .s(if flags & 2 != 0 { " has_profile" } else { "" })
                    .s(" profile ")
                    .wide(e, 256)
                    .end();
            }
            c.ok(quality_ok, "every network's SSID is <= 32 bytes and signal 0..=100", 0);
            (api.free)(list.cast());
        }

        // WlanGetNetworkBssList (any SSID, dot11_BSS_type_any).
        let mut list: *mut u8 = core::ptr::null_mut();
        let r = (api.bss)(h, g, core::ptr::null(), 3, 0, null, &mut list);
        if c.success_or_denied(r, "WlanGetNetworkBssList(NULL SSID, any)") && !list.is_null() {
            let total = u32_at(list, 0) as usize;
            let n = u32_at(list, 4) as usize;
            Line::new("info: bss entries ").dec(n as u64).s(" total size ").dec(total as u64).end();
            c.ok(
                total >= 8 + n * BSS,
                "WLAN_BSS_LIST dwTotalSize covers its entries",
                total as u64,
            );
            let mut ies_inside = true;
            for k in 0..n {
                let e = list.add(8 + k * BSS);
                let ie_off = u32_at(e, 352) as usize;
                let ie_size = u32_at(e, 356) as usize;
                ies_inside &= 8 + k * BSS + ie_off + ie_size <= total;
                if k < 8 {
                    let ssid_len = (u32_at(e, 0) as usize).min(32);
                    Line::new("info: bss ")
                        .dec(k as u64)
                        .s(" ssid ")
                        .quoted(bytes_at(e, 4, ssid_len))
                        .s(" bssid ")
                        .mac(bytes_at(e, 40, 6))
                        .s(" type ")
                        .dec(u32_at(e, 48).into())
                        .s(" phy ")
                        .dec(u32_at(e, 52).into())
                        .s(" rssi ")
                        .sdec(i64::from(u32_at(e, 56) as i32))
                        .s(" link quality ")
                        .dec(u32_at(e, 60).into())
                        .s(" freq ")
                        .dec(u32_at(e, 92).into())
                        .s(" kHz beacon ")
                        .dec(u16_at(e, 66).into())
                        .s(" ie ")
                        .dec(ie_off as u64)
                        .s("+")
                        .dec(ie_size as u64)
                        .end();
                }
            }
            c.ok(ies_inside, "every BSS entry's IEs lie inside dwTotalSize", 0);
            (api.free)(list.cast());
        }

        // WlanGetProfileList: names and flags only.
        let mut list: *mut u8 = core::ptr::null_mut();
        let r = (api.profiles)(h, g, null, &mut list);
        c.rc(r, 0, "WlanGetProfileList");
        if r == 0 && !list.is_null() {
            let n = u32_at(list, 0) as usize;
            Line::new("info: profiles ").dec(n as u64).end();
            for k in 0..n {
                let e = list.add(8 + k * PROFILE);
                let flags = u32_at(e, 512);
                Line::new("info: profile ")
                    .dec(k as u64)
                    .s(" name ")
                    .wide(e, 256)
                    .s(" flags ")
                    .hex(flags)
                    .s(if flags & 1 != 0 { " group_policy" } else { "" })
                    .s(if flags & 2 != 0 { " user" } else { "" })
                    .end();
            }
            (api.free)(list.cast());
        }

        // Stop the notifications.
        if registered {
            let r = (api.register)(
                h,
                WLAN_NOTIFICATION_SOURCE_NONE,
                0,
                None,
                null,
                null,
                core::ptr::null_mut(),
            );
            c.rc(r, 0, "WlanRegisterNotification(NONE)");
        }
        EVENT.store(0, Ordering::SeqCst);
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn mainCRTStartup() -> ! {
    let mut c = Checks { n: 0, failed: 0, first: 0 };
    info("wlan_test: read-only (no connect, disconnect or profile change)");
    run(&mut c);
    let code = if c.failed == 0 {
        Line::new("wlan_test: ok (").dec(c.n.into()).s(" checks)").end();
        0
    } else {
        Line::new("wlan_test: ")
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
