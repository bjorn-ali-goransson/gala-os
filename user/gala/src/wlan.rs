//! `gala wifi`: the Wi-Fi adapter through wlanapi.dll, as a Windows
//! program asks (ROADMAP WF layer 2, the UI; ARCHITECTURE "The gala
//! command", "The taskbar's network icon"). wlanapi is loaded at run
//! time (LoadLibraryW, GetProcAddress): gala.exe imports kernel32 and
//! ntdll and nothing else, and a wlanapi without one of the functions a
//! subcommand needs is a clear error (ERROR_PROC_NOT_FOUND), not a
//! program that cannot start. What the bytes mean is `gala::wifi`'s
//! (host-tested); this file makes the calls.
//!
//! Every action tells the kernel its outcome (GalaDesktopAction's
//! WifiNote: a `wifi:` line and a `wifi` event). No password is ever
//! printed, logged or put in a note: it goes from where it was read to
//! the profile's XML and WlanSetProfile, and every copy is wiped.

use super::{
    Args, EXIT_FAILED, EXIT_NOT_FOUND, EXIT_USAGE, Line, STATUS_ACCESS_DENIED,
    STATUS_NOT_SUPPORTED, STATUS_SUCCESS, fail, out, request,
};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::ffi::c_void;
use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use gala::commands::{Id, Parsed};
use gala::wifi::{self, Network, PasswordFrom, View};

#[link(name = "kernel32", kind = "raw-dylib")]
unsafe extern "system" {
    fn LoadLibraryW(name: *const u16) -> *mut c_void;
    fn GetProcAddress(module: *mut c_void, name: *const u8) -> *mut c_void;
    fn CreateEventW(sa: *mut c_void, manual: i32, initial: i32, name: *const u16) -> *mut c_void;
    fn SetEvent(h: *mut c_void) -> i32;
    fn WaitForSingleObject(h: *mut c_void, ms: u32) -> u32;
    fn GetStdHandle(which: u32) -> *mut c_void;
    fn ReadFile(h: *mut c_void, buf: *mut u8, len: u32, read: *mut u32, ov: *mut c_void) -> i32;
    fn GetTickCount() -> u32;
    fn Sleep(ms: u32);
}

/// GalaDesktopAction's Wi-Fi actions (kernel/src/nt/action.rs).
const ACTION_WIFI_STATE: u32 = 18;
const ACTION_WIFI_NOTE: u32 = 19;
const ACTION_WIFI_SECRET: u32 = 20;

/// How long a connect or disconnect waits for its notification, and a
/// scan for its end (Microsoft: a scan completes within 4 seconds).
const CONNECT_WAIT_MS: u32 = 30_000;
/// How often a trial's state is read.
const TRIAL_POLL_MS: u32 = 250;
const SCAN_WAIT_MS: u32 = 10_000;

const WLAN_CONNECTION_MODE_PROFILE: u32 = 0;
const WLAN_PROFILE_FLAGS_ALL_USER: u32 = 0;

// ---- wlanapi, loaded at run time -----------------------------------------

type Callback = unsafe extern "system" fn(*const NotificationData, *mut c_void);

#[repr(C)]
struct NotificationData {
    source: u32,
    code: u32,
    guid: [u8; 16],
    data_size: u32,
    data: *const u8,
}

type Open = unsafe extern "system" fn(u32, *mut c_void, *mut u32, *mut usize) -> u32;
type CloseH = unsafe extern "system" fn(usize, *mut c_void) -> u32;
type EnumIfs = unsafe extern "system" fn(usize, *mut c_void, *mut *mut u8) -> u32;
type Scan = unsafe extern "system" fn(
    usize,
    *const [u8; 16],
    *const c_void,
    *const c_void,
    *mut c_void,
) -> u32;
type Register = unsafe extern "system" fn(
    usize,
    u32,
    i32,
    Option<Callback>,
    *mut c_void,
    *mut c_void,
    *mut u32,
) -> u32;
type Available =
    unsafe extern "system" fn(usize, *const [u8; 16], u32, *mut c_void, *mut *mut u8) -> u32;
type Query = unsafe extern "system" fn(
    usize,
    *const [u8; 16],
    u32,
    *mut c_void,
    *mut u32,
    *mut *mut u8,
    *mut u32,
) -> u32;
type ProfileList =
    unsafe extern "system" fn(usize, *const [u8; 16], *mut c_void, *mut *mut u8) -> u32;
type Connect = unsafe extern "system" fn(
    usize,
    *const [u8; 16],
    *const ConnectionParameters,
    *mut c_void,
) -> u32;
type Disconnect = unsafe extern "system" fn(usize, *const [u8; 16], *mut c_void) -> u32;
type SetProfile = unsafe extern "system" fn(
    usize,
    *const [u8; 16],
    u32,
    *const u16,
    *const u16,
    i32,
    *mut c_void,
    *mut u32,
) -> u32;
type DeleteProfile =
    unsafe extern "system" fn(usize, *const [u8; 16], *const u16, *mut c_void) -> u32;
type Free = unsafe extern "system" fn(*mut c_void);
/// gala's own exports (user/wlanapi): a trial connection and its state.
type TrialConnect = unsafe extern "system" fn(usize, *const [u8; 16], *const u16, u32, u32) -> u32;
type TrialStatus = unsafe extern "system" fn(usize, *const [u8; 16], *mut u8) -> u32;

/// WLAN_CONNECTION_PARAMETERS (x64: 40 bytes).
#[repr(C)]
struct ConnectionParameters {
    mode: u32,
    profile: *const u16,
    ssid: *const c_void,
    bssids: *const c_void,
    bss_type: u32,
    flags: u32,
}

/// A failure: the Windows error and what failed.
struct Failure {
    code: u32,
    what: String,
}

fn failure(code: u32, what: &str) -> Failure {
    Failure { code, what: what.into() }
}

/// wlanapi's functions this program calls.
struct Api {
    open: Open,
    close: CloseH,
    enum_ifs: EnumIfs,
    available: Available,
    query: Query,
    free: Free,
    module: *mut c_void,
}

impl Api {
    fn load() -> Result<Api, Failure> {
        let name: Vec<u16> = "wlanapi.dll\0".encode_utf16().collect();
        // SAFETY: a NUL-terminated name.
        let module = unsafe { LoadLibraryW(name.as_ptr()) };
        if module.is_null() {
            return Err(failure(wifi::ERROR_MOD_NOT_FOUND, "wlanapi.dll is not on this machine"));
        }
        // SAFETY: each pointer is wlanapi's export of that name, whose
        // signature is the type it is turned into (wlanapi.h).
        unsafe {
            Ok(Api {
                open: core::mem::transmute::<*mut c_void, Open>(proc_of(module, "WlanOpenHandle")?),
                close: core::mem::transmute::<*mut c_void, CloseH>(proc_of(
                    module,
                    "WlanCloseHandle",
                )?),
                enum_ifs: core::mem::transmute::<*mut c_void, EnumIfs>(proc_of(
                    module,
                    "WlanEnumInterfaces",
                )?),
                available: core::mem::transmute::<*mut c_void, Available>(proc_of(
                    module,
                    "WlanGetAvailableNetworkList",
                )?),
                query: core::mem::transmute::<*mut c_void, Query>(proc_of(
                    module,
                    "WlanQueryInterface",
                )?),
                free: core::mem::transmute::<*mut c_void, Free>(proc_of(module, "WlanFreeMemory")?),
                module,
            })
        }
    }

    /// An export a subcommand needs; ERROR_PROC_NOT_FOUND names it.
    fn get(&self, name: &str) -> Result<*mut c_void, Failure> {
        proc_of(self.module, name)
    }
}

fn proc_of(module: *mut c_void, name: &str) -> Result<*mut c_void, Failure> {
    let mut z: Vec<u8> = name.as_bytes().to_vec();
    z.push(0);
    // SAFETY: a module handle and a NUL-terminated name.
    let p = unsafe { GetProcAddress(module, z.as_ptr()) };
    if p.is_null() {
        return Err(Failure {
            code: wifi::ERROR_PROC_NOT_FOUND,
            what: format!("wlanapi.dll has no {name}"),
        });
    }
    Ok(p)
}

/// A wlanapi buffer, copied out and freed.
fn take(api: &Api, p: *mut u8, len: usize) -> Vec<u8> {
    let mut v = Vec::new();
    if !p.is_null() {
        // SAFETY: wlanapi's buffer of at least `len` bytes.
        v.extend_from_slice(unsafe { core::slice::from_raw_parts(p, len) });
        // SAFETY: wlanapi's own allocation.
        unsafe { (api.free)(p.cast()) };
    }
    v
}

/// A list wlanapi hands over (a count first, entries of `entry` bytes
/// from offset 8), copied out and freed.
fn take_list(api: &Api, p: *mut u8, entry: usize) -> Vec<u8> {
    if p.is_null() {
        return Vec::new();
    }
    // SAFETY: the list's first field, its count.
    let n = unsafe { (p as *const u32).read_unaligned() } as usize;
    take(api, p, 8 + n.min(4096) * entry)
}

/// An open client handle and the first wireless interface.
struct Session {
    api: Api,
    h: usize,
    iface: wifi::Interface,
}

impl Session {
    /// None: no wireless adapter.
    fn open() -> Result<Option<Session>, Failure> {
        let api = Api::load()?;
        let (mut version, mut h) = (0u32, 0usize);
        // SAFETY: our outputs.
        let e = unsafe { (api.open)(2, core::ptr::null_mut(), &mut version, &mut h) };
        if e != 0 {
            return Err(failure(e, "WlanOpenHandle"));
        }
        let mut list = core::ptr::null_mut();
        // SAFETY: our handle and output.
        let e = unsafe { (api.enum_ifs)(h, core::ptr::null_mut(), &mut list) };
        if e != 0 {
            // SAFETY: our handle.
            unsafe { (api.close)(h, core::ptr::null_mut()) };
            return Err(failure(e, "WlanEnumInterfaces"));
        }
        let bytes = take_list(&api, list, wifi::INTERFACE_INFO);
        match wifi::parse_interfaces(&bytes).into_iter().next() {
            Some(iface) => Ok(Some(Session { api, h, iface })),
            None => {
                // SAFETY: our handle.
                unsafe { (api.close)(h, core::ptr::null_mut()) };
                Ok(None)
            }
        }
    }

    fn guid(&self) -> *const [u8; 16] {
        &self.iface.guid
    }

    /// The interface's state now (WlanEnumInterfaces again).
    fn state(&self) -> u32 {
        let mut list = core::ptr::null_mut();
        // SAFETY: our handle and output.
        if unsafe { (self.api.enum_ifs)(self.h, core::ptr::null_mut(), &mut list) } != 0 {
            return 0;
        }
        let bytes = take_list(&self.api, list, wifi::INTERFACE_INFO);
        wifi::parse_interfaces(&bytes)
            .into_iter()
            .find(|i| i.guid == self.iface.guid)
            .map_or(0, |i| i.state)
    }

    /// A query's answer (None: wlanapi's error, as for the connection's
    /// opcodes while disconnected).
    fn query(&self, opcode: u32) -> Option<Vec<u8>> {
        let (mut size, mut data, mut vt) = (0u32, core::ptr::null_mut(), 0u32);
        // SAFETY: our handle, GUID and outputs.
        let e = unsafe {
            (self.api.query)(
                self.h,
                self.guid(),
                opcode,
                core::ptr::null_mut(),
                &mut size,
                &mut data,
                &mut vt,
            )
        };
        (e == 0).then(|| take(&self.api, data, size as usize))
    }

    fn connection(&self) -> Option<wifi::Connection> {
        self.query(wifi::OPCODE_CURRENT_CONNECTION).and_then(|b| wifi::parse_connection(&b))
    }

    /// The networks in range, one row each, in the list's order.
    fn networks(&self) -> Result<Vec<Network>, Failure> {
        let mut list = core::ptr::null_mut();
        // SAFETY: our handle, GUID and output.
        let e = unsafe {
            (self.api.available)(self.h, self.guid(), 0, core::ptr::null_mut(), &mut list)
        };
        if e != 0 {
            return Err(failure(e, "WlanGetAvailableNetworkList"));
        }
        let bytes = take_list(&self.api, list, wifi::AVAILABLE_NETWORK);
        Ok(wifi::networks(&wifi::parse_available(&bytes)))
    }

    /// The saved profiles' names.
    fn profiles(&self) -> Result<Vec<String>, Failure> {
        // SAFETY: wlanapi's WlanGetProfileList.
        let f = unsafe {
            core::mem::transmute::<*mut c_void, ProfileList>(self.api.get("WlanGetProfileList")?)
        };
        let mut list = core::ptr::null_mut();
        // SAFETY: our handle, GUID and output.
        let e = unsafe { f(self.h, self.guid(), core::ptr::null_mut(), &mut list) };
        if e != 0 {
            return Err(failure(e, "WlanGetProfileList"));
        }
        let bytes = take_list(&self.api, list, wifi::PROFILE_INFO);
        Ok(wifi::parse_profiles(&bytes))
    }

    /// Registers for ACM's (and MSM's) notifications into NOTES.
    fn watch(&self) -> Result<(), Failure> {
        // SAFETY: wlanapi's WlanRegisterNotification.
        let f = unsafe {
            core::mem::transmute::<*mut c_void, Register>(self.api.get("WlanRegisterNotification")?)
        };
        notes_init();
        let sources = wifi::WLAN_NOTIFICATION_SOURCE_ACM | wifi::WLAN_NOTIFICATION_SOURCE_MSM;
        // SAFETY: our handle; the callback only stores and signals.
        let e = unsafe {
            f(
                self.h,
                sources,
                1,
                Some(on_note),
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                core::ptr::null_mut(),
            )
        };
        if e != 0 {
            return Err(failure(e, "WlanRegisterNotification"));
        }
        Ok(())
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        // SAFETY: our handle (closing it ends its registration).
        unsafe { (self.api.close)(self.h, core::ptr::null_mut()) };
    }
}

// ---- Notifications ---------------------------------------------------------

/// The ACM and MSM notifications seen, in a ring the callback (wlanapi's
/// notification thread) writes and the main thread reads: code, reason
/// (a connection's) and SSID (8 words: length first, then up to 28
/// octets kept).
const RING: usize = 64;
static NOTE_CODE: [AtomicU32; RING] = [const { AtomicU32::new(0) }; RING];
static NOTE_SOURCE: [AtomicU32; RING] = [const { AtomicU32::new(0) }; RING];
static NOTE_REASON: [AtomicU32; RING] = [const { AtomicU32::new(u32::MAX) }; RING];
static NOTE_SSID: [[AtomicU32; 9]; RING] = [const { [const { AtomicU32::new(0) }; 9] }; RING];
static WRITTEN: AtomicUsize = AtomicUsize::new(0);
static EVENT: AtomicUsize = AtomicUsize::new(0);

fn notes_init() {
    if EVENT.load(Ordering::SeqCst) == 0 {
        // SAFETY: an unnamed auto-reset event.
        let e = unsafe { CreateEventW(core::ptr::null_mut(), 0, 0, core::ptr::null()) };
        EVENT.store(e as usize, Ordering::SeqCst);
    }
}

unsafe extern "system" fn on_note(n: *const NotificationData, _: *mut c_void) {
    // SAFETY: wlanapi's notification, valid for the call.
    let n = unsafe { &*n };
    let data = if n.data.is_null() {
        &[][..]
    } else {
        // SAFETY: its data, data_size bytes.
        unsafe { core::slice::from_raw_parts(n.data, n.data_size as usize) }
    };
    let i = WRITTEN.load(Ordering::SeqCst) % RING;
    NOTE_SOURCE[i].store(n.source, Ordering::SeqCst);
    NOTE_CODE[i].store(n.code, Ordering::SeqCst);
    let (ssid, reason) = wifi::connection_note(data).unwrap_or((Vec::new(), u32::MAX));
    NOTE_REASON[i].store(reason, Ordering::SeqCst);
    NOTE_SSID[i][0].store(ssid.len() as u32, Ordering::SeqCst);
    for k in 0..8 {
        let mut w = [0u8; 4];
        for (j, b) in w.iter_mut().enumerate() {
            *b = ssid.get(4 * k + j).copied().unwrap_or(0);
        }
        NOTE_SSID[i][1 + k].store(u32::from_le_bytes(w), Ordering::SeqCst);
    }
    WRITTEN.fetch_add(1, Ordering::SeqCst);
    // SAFETY: the event notes_init made.
    unsafe { SetEvent(EVENT.load(Ordering::SeqCst) as *mut c_void) };
}

/// A notification as read back.
struct Note {
    source: u32,
    code: u32,
    /// A connection notification's reason (None: not one).
    reason: Option<u32>,
    ssid: Vec<u8>,
}

/// The notifications after the first `*read`; how many were lost to the
/// ring's wrap goes in the second.
fn notes_since(read: &mut usize) -> (Vec<Note>, usize) {
    let written = WRITTEN.load(Ordering::SeqCst);
    let lost = written.saturating_sub(*read + RING);
    let from = (*read).max(written.saturating_sub(RING));
    let mut out = Vec::new();
    for k in from..written {
        let i = k % RING;
        let n = (NOTE_SSID[i][0].load(Ordering::SeqCst) as usize).min(32);
        let mut ssid = Vec::new();
        for w in 0..8 {
            ssid.extend_from_slice(&NOTE_SSID[i][1 + w].load(Ordering::SeqCst).to_le_bytes());
        }
        ssid.truncate(n);
        let reason = NOTE_REASON[i].load(Ordering::SeqCst);
        out.push(Note {
            source: NOTE_SOURCE[i].load(Ordering::SeqCst),
            code: NOTE_CODE[i].load(Ordering::SeqCst),
            reason: (reason != u32::MAX).then_some(reason),
            ssid,
        });
    }
    *read = written;
    (out, lost)
}

/// Waits up to `ms` for an ACM notification `pick` accepts, after the
/// first `*read`.
fn wait_for(read: &mut usize, ms: u32, mut pick: impl FnMut(&Note) -> bool) -> Option<Note> {
    // SAFETY: plain calls.
    let start = unsafe { GetTickCount() };
    loop {
        let (notes, _) = notes_since(read);
        if let Some(n) =
            notes.into_iter().find(|n| n.source == wifi::WLAN_NOTIFICATION_SOURCE_ACM && pick(n))
        {
            return Some(n);
        }
        // SAFETY: as above.
        let spent = unsafe { GetTickCount() }.wrapping_sub(start);
        if spent >= ms {
            return None;
        }
        // SAFETY: the event notes_init made.
        unsafe { WaitForSingleObject(EVENT.load(Ordering::SeqCst) as *mut c_void, ms - spent) };
    }
}

// ---- Telling the kernel ----------------------------------------------------

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().collect()
}

/// A `wifi:` line and event in the kernel (GalaDesktopAction's
/// WifiNote): what was done, its Windows error and reason. Never holds a
/// password.
fn note(text: &str, error: u32, reason: u32) {
    let w = wide(text);
    let _ = request(ACTION_WIFI_NOTE, 0, [error as i32, reason as i32, 0, 0], &w, &mut []);
}

/// The error line on stderr and the note; the exit code.
fn failed(code: u32, action: &str, f: &Failure) -> u32 {
    let text = format!("{action} failed: {}: {}", wifi::error_text(f.code), f.what);
    note(&text, f.code, 0);
    fail(code, &["wifi: ", &text])
}

/// No adapter: said, and exit code 2.
fn no_adapter(action: &str) -> u32 {
    note(&format!("{action}: no wireless adapter"), 0, 0);
    fail(EXIT_NOT_FOUND, &["wifi: no wireless adapter"])
}

fn open(action: &str) -> Result<Session, u32> {
    match Session::open() {
        Ok(Some(s)) => Ok(s),
        Ok(None) => Err(no_adapter(action)),
        Err(f) => Err(failed(EXIT_FAILED, action, &f)),
    }
}

// ---- The subcommands -------------------------------------------------------

pub fn run(a: &Args, p: &Parsed) -> u32 {
    match p.command.id {
        Id::WifiScan => scan(),
        Id::WifiConnect => connect(a, p),
        Id::WifiDisconnect => disconnect(),
        Id::WifiForget => forget(a, p),
        Id::WifiAgent => agent(),
        _ => status(),
    }
}

/// The words of argument `name`, joined by spaces (an SSID may have
/// them).
fn words(a: &Args, p: &Parsed, name: &str) -> String {
    let Some((from, to)) = p.span(name) else { return String::new() };
    let mut s = String::new();
    for i in from..to {
        if i > from {
            s.push(' ');
        }
        s.push_str(&String::from_utf16_lossy(a.get(i)));
    }
    s
}

fn row(l: &mut Line, key: &str, value: &str) {
    l.s(key).to(9).bytes(value.as_bytes()).print();
}

/// `gala wifi`, `gala wifi status`.
fn status() -> u32 {
    let s = match open("status") {
        Ok(s) => s,
        Err(code) => return code,
    };
    let mut l = Line::new();
    row(&mut l, "adapter", &s.iface.description);
    row(&mut l, "guid", &wifi::guid_text(&s.iface.guid));
    let state = s.state();
    row(&mut l, "state", wifi::state_name(state));
    if let Some(c) = s.connection().filter(|_| state == wifi::STATE_CONNECTED) {
        let b = wifi::bars(c.quality);
        row(&mut l, "ssid", &wifi::ssid_text(&c.ssid));
        row(&mut l, "profile", &c.profile);
        row(&mut l, "bssid", &wifi::mac_text(&c.bssid));
        row(&mut l, "signal", &format!("{}% {}", c.quality, wifi::bar_text(b)));
        row(&mut l, "security", wifi::security_name(c.auth, c.secured));
        let channel = s.query(wifi::OPCODE_CHANNEL_NUMBER).filter(|b| b.len() >= 4).map_or_else(
            || String::from("unknown"),
            |b| format!("{}", u32::from_le_bytes([b[0], b[1], b[2], b[3]])),
        );
        row(&mut l, "channel", &channel);
        row(&mut l, "speed", &format!("{} Mb/s", c.rx_kbps / 1000));
    }
    row(&mut l, "address", &address(&s.iface.guid));
    0
}

/// The adapter's IPv4 address (iphlpapi's GetAdaptersAddresses, the
/// adapter whose name is the interface's GUID), or "none".
fn address(guid: &[u8; 16]) -> String {
    type GetAdaptersAddresses =
        unsafe extern "system" fn(u32, u32, *mut c_void, *mut u8, *mut u32) -> u32;
    let name: Vec<u16> = "iphlpapi.dll\0".encode_utf16().collect();
    // SAFETY: a NUL-terminated name.
    let module = unsafe { LoadLibraryW(name.as_ptr()) };
    let Ok(f) = (!module.is_null())
        .then_some(())
        .ok_or(())
        .and_then(|_| proc_of(module, "GetAdaptersAddresses").map_err(|_| ()))
    else {
        return "none".into();
    };
    // SAFETY: iphlpapi's GetAdaptersAddresses.
    let f = unsafe { core::mem::transmute::<*mut c_void, GetAdaptersAddresses>(f) };
    let mut size = 16 * 1024u32;
    let mut buf = alloc::vec![0u8; size as usize];
    // AF_INET, GAA_FLAG_SKIP_ANYCAST | _MULTICAST | _DNS_SERVER.
    // SAFETY: our buffer and its size.
    let e = unsafe { f(2, 0xe, core::ptr::null_mut(), buf.as_mut_ptr(), &mut size) };
    if e != 0 {
        return "none".into();
    }
    let want = wifi::guid_text(guid).to_ascii_uppercase();
    // IP_ADAPTER_ADDRESSES (x64): Next at 8, AdapterName (char*) at 16,
    // FirstUnicastAddress at 24; IP_ADAPTER_UNICAST_ADDRESS: Next at 8,
    // Address.lpSockaddr at 16.
    let mut a = buf.as_ptr();
    // SAFETY: walks the list iphlpapi wrote into our buffer.
    unsafe {
        while !a.is_null() {
            let name = *(a.add(16) as *const *const u8);
            let mut n = 0;
            while !name.is_null() && *name.add(n) != 0 && n < 64 {
                n += 1;
            }
            let text = core::slice::from_raw_parts(name, n);
            if text.eq_ignore_ascii_case(want.as_bytes()) {
                let u = *(a.add(24) as *const *const u8);
                if u.is_null() {
                    return "none".into();
                }
                let sa = *(u.add(16) as *const *const u8);
                if sa.is_null() {
                    return "none".into();
                }
                let ip = core::slice::from_raw_parts(sa.add(4), 4);
                return format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3]);
            }
            a = *(a.add(8) as *const *const u8);
        }
    }
    "none".into()
}

/// Asks for a scan and waits for its end (scan_complete or scan_fail);
/// whether it completed.
fn scan_and_wait(s: &Session) -> Result<bool, Failure> {
    // SAFETY: wlanapi's WlanScan.
    let f = unsafe { core::mem::transmute::<*mut c_void, Scan>(s.api.get("WlanScan")?) };
    s.watch()?;
    let mut read = WRITTEN.load(Ordering::SeqCst);
    // SAFETY: our handle and GUID; no SSID, no IEs.
    let e =
        unsafe { f(s.h, s.guid(), core::ptr::null(), core::ptr::null(), core::ptr::null_mut()) };
    if e != 0 {
        return Err(failure(e, "WlanScan"));
    }
    let end = wait_for(&mut read, SCAN_WAIT_MS, |n| {
        n.code == wifi::ACM_SCAN_COMPLETE || n.code == wifi::ACM_SCAN_FAIL
    });
    Ok(end.is_some_and(|n| n.code == wifi::ACM_SCAN_COMPLETE))
}

/// `gala wifi scan`.
fn scan() -> u32 {
    let s = match open("scan") {
        Ok(s) => s,
        Err(code) => return code,
    };
    let completed = match scan_and_wait(&s) {
        Ok(c) => c,
        Err(f) => return failed(EXIT_FAILED, "scan", &f),
    };
    let list = match s.networks() {
        Ok(l) => l,
        Err(f) => return failed(EXIT_FAILED, "scan", &f),
    };
    if !completed {
        fail(0, &["wifi: the scan did not complete; the list is the last one"]);
    }
    let mut l = Line::new();
    l.s("SSID").to(33).s("SIGNAL").to(43).s("SECURITY").to(58).s("STATE").print();
    for n in &list {
        let mut state = String::new();
        if n.connected {
            state.push_str("connected");
        }
        if n.profile.is_some() {
            if !state.is_empty() {
                state.push_str(", ");
            }
            state.push_str("saved");
        }
        let signal = format!("{}% {}", n.quality, wifi::bar_text(n.bars()));
        l.bytes(wifi::ssid_text(&n.ssid).as_bytes()).to(33).s(&signal).to(43).s(n.security());
        if !state.is_empty() {
            l.to(58).s(&state);
        }
        l.print();
    }
    note(&format!("scan: {} networks", list.len()), 0, 0);
    0
}

/// The password, from where `from` says; usage errors as exit codes.
/// The caller wipes it.
fn password(a: &Args, p: &Parsed, from: PasswordFrom, ssid: &str) -> Result<String, u32> {
    match from {
        PasswordFrom::None => Ok(String::new()),
        PasswordFrom::Argument => {
            fail(
                0,
                &[
                    "wifi: warning: a password on the command line is visible to other processes; --password-stdin reads it from standard input instead",
                ],
            );
            Ok(words(a, p, "password"))
        }
        PasswordFrom::Stdin => {
            let mut buf = [0u8; 128];
            let mut n = 0usize;
            // SAFETY: our buffer; standard input.
            unsafe {
                let h = GetStdHandle(-10i32 as u32);
                loop {
                    let mut got = 0u32;
                    if n == buf.len()
                        || ReadFile(h, buf.as_mut_ptr().add(n), 1, &mut got, core::ptr::null_mut())
                            == 0
                        || got == 0
                        || buf[n] == b'\n'
                    {
                        break;
                    }
                    n += 1;
                }
            }
            let line = &buf[..n];
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            let mut s = String::with_capacity(64);
            s.push_str(&String::from_utf8_lossy(line));
            for b in buf.iter_mut() {
                // SAFETY: a byte of our buffer.
                unsafe { core::ptr::write_volatile(b, 0) };
            }
            Ok(s)
        }
        PasswordFrom::Flyout => {
            let mut out = [0u8; 2 * 64];
            let w = wide(ssid);
            let (status, n) = request(ACTION_WIFI_SECRET, 0, [0; 4], &w, &mut out);
            if status != STATUS_SUCCESS {
                return Err(fail(
                    EXIT_FAILED,
                    &["wifi: the shell has no password for this process"],
                ));
            }
            let mut units = [0u16; 64];
            for (k, u) in units.iter_mut().enumerate().take(n / 2) {
                *u = u16::from_le_bytes([out[2 * k], out[2 * k + 1]]);
            }
            let mut s = String::with_capacity(64);
            s.push_str(&String::from_utf16_lossy(&units[..(n / 2).min(64)]));
            for b in out.iter_mut() {
                // SAFETY: a byte of our buffer.
                unsafe { core::ptr::write_volatile(b, 0) };
            }
            for u in units.iter_mut() {
                // SAFETY: a unit of our buffer.
                unsafe { core::ptr::write_volatile(u, 0) };
            }
            Ok(s)
        }
    }
}

/// `text` as NUL-terminated UTF-16 in a buffer made big enough first (no
/// reallocation leaves a copy behind); wiped by `wipe_wide`.
fn wide_z(text: &str) -> Vec<u16> {
    let mut w = Vec::with_capacity(text.len() + 1);
    w.extend(text.encode_utf16());
    w.push(0);
    w
}

fn wipe_wide(w: &mut [u16]) {
    for u in w.iter_mut() {
        // SAFETY: a unit of the buffer.
        unsafe { core::ptr::write_volatile(u, 0) };
    }
    core::sync::atomic::compiler_fence(Ordering::SeqCst);
}

/// `gala wifi connect <ssid> [--password p | --password-stdin |
/// --password-from-flyout]`.
fn connect(a: &Args, p: &Parsed) -> u32 {
    let name = words(a, p, "ssid");
    let action = format!("connect {name}");
    let from = match wifi::password_from(
        p.has("password"),
        p.has("password-stdin"),
        p.has("password-from-flyout"),
    ) {
        Ok(f) => f,
        Err(e) => return fail(EXIT_USAGE, &["wifi: ", &e]),
    };
    // A trial: its seconds and endpoint.
    let trial = match p.at("trial").map(|i| super::number(a.get(i))) {
        None => None,
        Some(Some(n)) if (1..=wifi::TRIAL_MAX_S).contains(&n) => Some(n as u32),
        Some(_) => {
            return fail(
                EXIT_USAGE,
                &["wifi: --trial is a number of seconds, 1 to ", &format!("{}", wifi::TRIAL_MAX_S)],
            );
        }
    };
    let endpoint = match words(a, p, "endpoint") {
        e if e.is_empty() => [0; 4],
        e => match wifi::parse_ipv4(&e) {
            Some(ip) if trial.is_some() => ip,
            Some(_) => return fail(EXIT_USAGE, &["wifi: --endpoint is for a --trial connect"]),
            None => return fail(EXIT_USAGE, &["wifi: --endpoint is an IPv4 address: ", &e]),
        },
    };
    let s = match open(&action) {
        Ok(s) => s,
        Err(code) => return code,
    };
    let list = match s.networks() {
        Ok(l) => l,
        Err(f) => return failed(EXIT_FAILED, &action, &f),
    };
    let Some(n) = wifi::find(&list, &name).cloned() else {
        note(&format!("{action}: not in range"), wifi::ERROR_NOT_FOUND, 0);
        return fail(
            EXIT_NOT_FOUND,
            &["wifi: no network ", &name, " in range (gala wifi scan lists them)"],
        );
    };
    let ssid = wifi::ssid_text(&n.ssid);
    let action = format!("connect {ssid}");
    if n.secured && n.profile.is_none() && from == PasswordFrom::None {
        return fail(
            EXIT_USAGE,
            &["wifi: ", &ssid, " is secured: give its password (--password-stdin reads it)"],
        );
    }
    if wifi::profile_auth(n.auth, n.secured).is_none() && n.profile.is_none() {
        note(&format!("{action}: {} is not supported", n.security()), wifi::ERROR_NOT_SUPPORTED, 0);
        return fail(
            EXIT_FAILED,
            &["wifi: ", &ssid, " uses ", n.security(), ", which gala cannot save a profile for"],
        );
    }
    let mut pass = match password(a, p, from, &ssid) {
        Ok(pass) => pass,
        Err(code) => return code,
    };
    // A new profile when there is none or a password was given.
    let mut made = false;
    let profile = match (&n.profile, from) {
        (Some(profile), PasswordFrom::None) => profile.clone(),
        _ => {
            if n.secured
                && let Err(why) = wifi::check_passphrase(pass.as_bytes())
            {
                wifi::wipe(&mut pass);
                return fail(EXIT_USAGE, &["wifi: ", why]);
            }
            let xml = wifi::profile_xml(&n, n.secured.then_some(pass.as_str()));
            wifi::wipe(&mut pass);
            let Some(mut xml) = xml else {
                return fail(EXIT_FAILED, &["wifi: no profile for ", n.security()]);
            };
            let mut w = wide_z(&xml);
            wifi::wipe(&mut xml);
            let saved = set_profile(&s, &w);
            wipe_wide(&mut w);
            if let Err((f, reason)) = saved {
                let text = format!(
                    "{action} failed: the profile was refused: {} ({})",
                    wifi::error_text(f.code),
                    wifi::reason_text(reason)
                );
                note(&text, f.code, reason);
                return fail(EXIT_FAILED, &["wifi: ", &text]);
            }
            made = n.profile.is_none();
            ssid.clone()
        }
    };
    wifi::wipe(&mut pass);
    if let Err(f) = s.watch() {
        return failed(EXIT_FAILED, &action, &f);
    }
    if let Some(seconds) = trial {
        let before = s.connection().map(|c| wifi::ssid_text(&c.ssid));
        return trial_connect(&s, &action, &ssid, &profile, made, seconds, endpoint, before);
    }
    let mut read = WRITTEN.load(Ordering::SeqCst);
    if let Err(f) = connect_profile(&s, &profile) {
        if made {
            let _ = delete_profile(&s, &profile);
        }
        return failed(EXIT_FAILED, &action, &f);
    }
    let done = wait_for(&mut read, CONNECT_WAIT_MS, |m| {
        m.code == wifi::ACM_CONNECTION_COMPLETE && m.ssid == n.ssid
    });
    let Some(done) = done else {
        let f = failure(wifi::ERROR_TIMEOUT, "no connection_complete came");
        return failed(EXIT_FAILED, &action, &f);
    };
    let reason = done.reason.unwrap_or(0);
    if reason == wifi::REASON_SUCCESS {
        let text = format!("connected to {ssid}");
        out(&format!("{text}\r\n"));
        note(&format!("{action}: connected"), 0, 0);
        return 0;
    }
    // A profile this connect saved goes again: Windows keeps none for a
    // network it could not join.
    if made {
        let _ = delete_profile(&s, &profile);
    }
    let text = format!("couldn't connect to {ssid}: {}", wifi::reason_text(reason));
    note(&format!("{action}: {text}"), 0, reason);
    fail(EXIT_FAILED, &["wifi: ", &text])
}

/// The state of the last trial (GalaWlanTrialStatus).
fn trial_status(s: &Session, f: TrialStatus) -> Result<wifi::Trial, Failure> {
    let mut b = [0u8; wifi::TRIAL_STATUS];
    // SAFETY: our handle, GUID and TRIAL_STATUS bytes.
    let e = unsafe { f(s.h, s.guid(), b.as_mut_ptr()) };
    if e != 0 {
        return Err(failure(e, "GalaWlanTrialStatus"));
    }
    Ok(wifi::parse_trial(&b))
}

/// `gala wifi connect --trial`: the kernel joins `profile`, probes the
/// endpoint and keeps it or goes back to the network before (whatever
/// becomes of this process: the trial is the kernel's); this follows
/// it, a line per probe, and says the outcome. Exit 0 kept, 1 rolled
/// back.
#[allow(clippy::too_many_arguments)]
fn trial_connect(
    s: &Session,
    action: &str,
    ssid: &str,
    profile: &str,
    made: bool,
    seconds: u32,
    endpoint: [u8; 4],
    before: Option<String>,
) -> u32 {
    let start = match s.api.get("GalaWlanTrialConnect") {
        // SAFETY: gala's wlanapi's GalaWlanTrialConnect.
        Ok(f) => unsafe { core::mem::transmute::<*mut c_void, TrialConnect>(f) },
        Err(f) => return failed(EXIT_FAILED, action, &f),
    };
    let status = match s.api.get("GalaWlanTrialStatus") {
        // SAFETY: gala's wlanapi's GalaWlanTrialStatus.
        Ok(f) => unsafe { core::mem::transmute::<*mut c_void, TrialStatus>(f) },
        Err(f) => return failed(EXIT_FAILED, action, &f),
    };
    let last = match trial_status(s, status) {
        Ok(t) => t.id,
        Err(f) => return failed(EXIT_FAILED, action, &f),
    };
    let name = wide_z(profile);
    // SAFETY: our handle, GUID and NUL-terminated name.
    let e = unsafe { start(s.h, s.guid(), name.as_ptr(), seconds, u32::from_le_bytes(endpoint)) };
    if e != 0 {
        if made {
            let _ = delete_profile(s, profile);
        }
        return failed(EXIT_FAILED, action, &failure(e, "GalaWlanTrialConnect"));
    }
    let ep = wifi::endpoint_text(endpoint);
    let text = format!(
        "trial: {ssid} for {seconds} s: kept if {ep} answers, else back to {}",
        before.as_deref().unwrap_or("no network")
    );
    out(&format!("{text}\r\n"));
    note(&format!("{action}: {text}"), 0, 0);
    // The kernel ends it by its deadline; this waits that long and the
    // longest a join and a rollback's join may take.
    let limit = seconds * 1000 + 2 * CONNECT_WAIT_MS;
    // SAFETY: a plain call.
    let began = unsafe { GetTickCount() };
    let mut probes = 0;
    let t = loop {
        let t = match trial_status(s, status) {
            Ok(t) => t,
            Err(f) => return failed(EXIT_FAILED, action, &f),
        };
        if t.id != last {
            while probes < t.probes {
                probes += 1;
                // The last probe of a kept trial is the one answered.
                if !(t.state == wifi::TRIAL_KEPT && probes == t.probes) {
                    out(&format!("trial: probe {probes}: no answer from {ep}\r\n"));
                }
            }
            if t.state != wifi::TRIAL_PENDING {
                break t;
            }
        }
        // SAFETY: a plain call.
        if unsafe { GetTickCount() }.wrapping_sub(began) > limit {
            let f = failure(wifi::ERROR_TIMEOUT, "the trial did not end in time");
            return failed(EXIT_FAILED, action, &f);
        }
        // SAFETY: a plain call.
        unsafe { Sleep(TRIAL_POLL_MS) };
    };
    let text = wifi::trial_text(&t, ssid, before.as_deref().filter(|_| t.previous));
    out(&format!("{text}\r\n"));
    note(&format!("{action}: trial: {text}"), 0, t.reason);
    if t.state == wifi::TRIAL_KEPT {
        return 0;
    }
    if made {
        let _ = delete_profile(s, profile);
    }
    fail(EXIT_FAILED, &["wifi: trial: ", &text])
}

/// WlanSetProfile (all users, overwriting): the error and reason code.
fn set_profile(s: &Session, xml: &[u16]) -> Result<(), (Failure, u32)> {
    let f = s.api.get("WlanSetProfile").map_err(|f| (f, 0))?;
    // SAFETY: wlanapi's WlanSetProfile.
    let f = unsafe { core::mem::transmute::<*mut c_void, SetProfile>(f) };
    let mut reason = 0u32;
    // SAFETY: our handle, GUID, NUL-terminated XML and output.
    let e = unsafe {
        f(
            s.h,
            s.guid(),
            WLAN_PROFILE_FLAGS_ALL_USER,
            xml.as_ptr(),
            core::ptr::null(),
            1,
            core::ptr::null_mut(),
            &mut reason,
        )
    };
    if e != 0 {
        return Err((failure(e, "WlanSetProfile"), reason));
    }
    Ok(())
}

fn connect_profile(s: &Session, profile: &str) -> Result<(), Failure> {
    // SAFETY: wlanapi's WlanConnect.
    let f = unsafe { core::mem::transmute::<*mut c_void, Connect>(s.api.get("WlanConnect")?) };
    let name = wide_z(profile);
    let params = ConnectionParameters {
        mode: WLAN_CONNECTION_MODE_PROFILE,
        profile: name.as_ptr(),
        ssid: core::ptr::null(),
        bssids: core::ptr::null(),
        bss_type: wifi::BSS_INFRASTRUCTURE,
        flags: 0,
    };
    // SAFETY: our handle, GUID and parameters.
    let e = unsafe { f(s.h, s.guid(), &params, core::ptr::null_mut()) };
    if e != 0 {
        return Err(failure(e, "WlanConnect"));
    }
    Ok(())
}

fn delete_profile(s: &Session, profile: &str) -> Result<(), Failure> {
    // SAFETY: wlanapi's WlanDeleteProfile.
    let f = unsafe {
        core::mem::transmute::<*mut c_void, DeleteProfile>(s.api.get("WlanDeleteProfile")?)
    };
    let name = wide_z(profile);
    // SAFETY: our handle, GUID and name.
    let e = unsafe { f(s.h, s.guid(), name.as_ptr(), core::ptr::null_mut()) };
    if e != 0 {
        return Err(failure(e, "WlanDeleteProfile"));
    }
    Ok(())
}

/// `gala wifi disconnect`.
fn disconnect() -> u32 {
    let s = match open("disconnect") {
        Ok(s) => s,
        Err(code) => return code,
    };
    let connected = s.connection().filter(|_| s.state() == wifi::STATE_CONNECTED);
    let Some(c) = connected else {
        out("not connected\r\n");
        note("disconnect: not connected", 0, 0);
        return 0;
    };
    let ssid = wifi::ssid_text(&c.ssid);
    let f = match s.api.get("WlanDisconnect") {
        // SAFETY: wlanapi's WlanDisconnect.
        Ok(f) => unsafe { core::mem::transmute::<*mut c_void, Disconnect>(f) },
        Err(f) => return failed(EXIT_FAILED, "disconnect", &f),
    };
    if let Err(f) = s.watch() {
        return failed(EXIT_FAILED, "disconnect", &f);
    }
    let mut read = WRITTEN.load(Ordering::SeqCst);
    // SAFETY: our handle and GUID.
    let e = unsafe { f(s.h, s.guid(), core::ptr::null_mut()) };
    if e != 0 {
        return failed(EXIT_FAILED, "disconnect", &failure(e, "WlanDisconnect"));
    }
    if wait_for(&mut read, CONNECT_WAIT_MS, |n| n.code == wifi::ACM_DISCONNECTED).is_none() {
        let f = failure(wifi::ERROR_TIMEOUT, "no disconnected notification came");
        return failed(EXIT_FAILED, "disconnect", &f);
    }
    let text = format!("disconnected from {ssid}");
    out(&format!("{text}\r\n"));
    note(&format!("disconnect: {text}"), 0, 0);
    0
}

/// `gala wifi forget <ssid>`.
fn forget(a: &Args, p: &Parsed) -> u32 {
    let name = words(a, p, "ssid");
    let action = format!("forget {name}");
    let s = match open(&action) {
        Ok(s) => s,
        Err(code) => return code,
    };
    let profiles = match s.profiles() {
        Ok(l) => l,
        Err(f) => return failed(EXIT_FAILED, &action, &f),
    };
    let Some(profile) = wifi::find_profile(&profiles, &name).map(String::from) else {
        note(&format!("{action}: no such profile"), wifi::ERROR_NOT_FOUND, 0);
        return fail(EXIT_NOT_FOUND, &["wifi: no saved network ", &name]);
    };
    let action = format!("forget {profile}");
    if let Err(f) = delete_profile(&s, &profile) {
        return failed(EXIT_FAILED, &action, &f);
    }
    out(&format!("forgot {profile}\r\n"));
    note(&format!("{action}: forgotten"), 0, 0);
    0
}

// ---- The agent -------------------------------------------------------------

/// What the shell is told: read through wlanapi now.
fn view(s: &Session, status: &str) -> View {
    let networks = s.networks().unwrap_or_default();
    let connected = networks.iter().find(|n| n.connected).cloned().or_else(|| {
        let c = s.connection().filter(|_| s.state() == wifi::STATE_CONNECTED)?;
        Some(Network {
            ssid: c.ssid,
            quality: c.quality,
            secured: c.secured,
            auth: c.auth,
            profile: Some(c.profile),
            connected: true,
        })
    });
    View { present: true, connected, networks, status: status.into() }
}

/// Tells the shell; false when it will not listen (no shell, or this
/// process is not its agent).
fn push(v: &View) -> bool {
    let m = wide(&wifi::message(v));
    let (status, _) = request(ACTION_WIFI_STATE, 0, [0; 4], &m, &mut []);
    match status {
        STATUS_SUCCESS => true,
        STATUS_NOT_SUPPORTED => {
            fail(0, &["wifi agent: no shell here to show the network icon"]);
            false
        }
        STATUS_ACCESS_DENIED => {
            fail(0, &["wifi agent: the shell has another agent (it starts its own)"]);
            false
        }
        other => {
            let mut l = Line::new();
            l.s("gala: wifi agent: the shell refused the state: status ").hex(u64::from(other), 8);
            l.print();
            true
        }
    }
}

/// `gala wifi agent`: follows the notifications and tells the shell what
/// its icon and flyout show, until the shell will not listen.
fn agent() -> u32 {
    let s = match Session::open() {
        Ok(Some(s)) => s,
        Ok(None) => {
            push(&View::default());
            return no_adapter("agent");
        }
        Err(f) => return failed(EXIT_FAILED, "agent", &f),
    };
    if let Err(f) = s.watch() {
        return failed(EXIT_FAILED, "agent", &f);
    }
    out(&format!("gala wifi agent: watching {}\r\n", wifi::guid_text(&s.iface.guid)));
    let mut status = String::new();
    let mut read = WRITTEN.load(Ordering::SeqCst);
    if !push(&view(&s, &status)) {
        return EXIT_FAILED;
    }
    loop {
        // SAFETY: the event notes_init made.
        unsafe { WaitForSingleObject(EVENT.load(Ordering::SeqCst) as *mut c_void, u32::MAX) };
        let (notes, lost) = notes_since(&mut read);
        if lost > 0 {
            out(&format!("gala wifi agent: {lost} notifications lost (the ring is {RING})\r\n"));
        }
        for n in &notes {
            let ssid = wifi::ssid_text(&n.ssid);
            if n.source == wifi::WLAN_NOTIFICATION_SOURCE_ACM
                && let Some(line) = wifi::status_for(n.code, n.reason, &ssid)
            {
                status = line;
            }
        }
        if !notes.is_empty() && !push(&view(&s, &status)) {
            return EXIT_FAILED;
        }
    }
}
