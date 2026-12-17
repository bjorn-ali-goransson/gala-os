//! `gala wifi`'s parts without system calls (ROADMAP WF layer 2, the
//! UI; ARCHITECTURE "Wireless interfaces and wlanapi", "The taskbar's
//! network icon"): reading wlanapi.h's structures out of the bytes
//! wlanapi hands over, one row per network from the available-network
//! list, the order the command and the taskbar's flyout both list them
//! in, the bars a signal quality is drawn with, the profile XML a
//! connect saves, what an ACM notification says on the flyout's status
//! line, and the message the agent hands the shell. The program
//! (`src/wlan.rs`) makes the calls; the shell (`nt::desktop::wifi`)
//! only draws what the agent tells it, so the command and the flyout
//! never disagree about a network.
//!
//! Constants are wlanapi.h's, wlantypes.h's, l2cmn.h's and winerror.h's
//! (mingw-w64's headers; Microsoft's "Native Wifi" documentation).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write;

// ---- wlanapi.h -----------------------------------------------------------

pub const WLAN_NOTIFICATION_SOURCE_ACM: u32 = 0x08;
pub const WLAN_NOTIFICATION_SOURCE_MSM: u32 = 0x10;

/// wlan_notification_acm_*.
pub const ACM_SCAN_COMPLETE: u32 = 7;
pub const ACM_SCAN_FAIL: u32 = 8;
pub const ACM_CONNECTION_START: u32 = 9;
pub const ACM_CONNECTION_COMPLETE: u32 = 10;
pub const ACM_CONNECTION_ATTEMPT_FAIL: u32 = 11;
pub const ACM_INTERFACE_ARRIVAL: u32 = 13;
pub const ACM_INTERFACE_REMOVAL: u32 = 14;
pub const ACM_PROFILE_CHANGE: u32 = 15;
pub const ACM_DISCONNECTING: u32 = 20;
pub const ACM_DISCONNECTED: u32 = 21;
/// wlan_notification_msm_*.
pub const MSM_CONNECTED: u32 = 4;
pub const MSM_SIGNAL_QUALITY_CHANGE: u32 = 8;
pub const MSM_DISCONNECTED: u32 = 10;

/// WLAN_INTERFACE_STATE.
pub const STATE_CONNECTED: u32 = 1;
pub const STATE_DISCONNECTED: u32 = 4;

/// WLAN_INTF_OPCODE.
pub const OPCODE_CURRENT_CONNECTION: u32 = 7;
pub const OPCODE_CHANNEL_NUMBER: u32 = 8;

/// WLAN_CONNECTION_MODE.
pub const CONNECTION_MODE_PROFILE: u32 = 0;
/// DOT11_BSS_TYPE.
pub const BSS_INFRASTRUCTURE: u32 = 1;

/// WLAN_AVAILABLE_NETWORK's dwFlags.
pub const NETWORK_CONNECTED: u32 = 0x1;
pub const NETWORK_HAS_PROFILE: u32 = 0x2;

/// DOT11_AUTH_ALGORITHM.
pub const AUTH_OPEN: u32 = 1;
pub const AUTH_SHARED_KEY: u32 = 2;
pub const AUTH_WPA: u32 = 3;
pub const AUTH_WPA_PSK: u32 = 4;
pub const AUTH_RSNA: u32 = 6;
pub const AUTH_RSNA_PSK: u32 = 7;
pub const AUTH_WPA3_ENT_192: u32 = 8;
pub const AUTH_WPA3_SAE: u32 = 9;
pub const AUTH_OWE: u32 = 10;
pub const AUTH_WPA3_ENT: u32 = 11;

/// The sizes of the structures the lists hold.
pub const INTERFACE_INFO: usize = 532;
pub const AVAILABLE_NETWORK: usize = 628;
pub const CONNECTION_ATTRIBUTES: usize = 604;
/// WLAN_CONNECTION_NOTIFICATION_DATA's wlanReasonCode and the size up to
/// it (its profile name, SSID, BSS type and security flag come first).
pub const CONNECTION_NOTE_REASON: usize = 560;
/// Its DOT11_SSID.
pub const CONNECTION_NOTE_SSID: usize = 516;
/// WLAN_PROFILE_INFO's size.
pub const PROFILE_INFO: usize = 516;

// ---- Reason codes (wlanapi.h over l2cmn.h's bases) ------------------------

const AC_CONNECT_BASE: u32 = 0x2_0000 + 0x8000;
const MSM_CONNECT_BASE: u32 = 0x3_0000 + 0x8000;
const MSMSEC_CONNECT_BASE: u32 = 0x4_0000 + 0x8000;
pub const REASON_SUCCESS: u32 = 0;
pub const REASON_NETWORK_NOT_AVAILABLE: u32 = AC_CONNECT_BASE + 11;
pub const REASON_KEY_MISMATCH: u32 = AC_CONNECT_BASE + 13;
pub const REASON_USER_CANCELLED: u32 = MSM_CONNECT_BASE + 1;
pub const REASON_ASSOCIATION_FAILURE: u32 = MSM_CONNECT_BASE + 2;
pub const REASON_ASSOCIATION_TIMEOUT: u32 = MSM_CONNECT_BASE + 3;
pub const REASON_SECURITY_FAILURE: u32 = MSM_CONNECT_BASE + 6;
pub const REASON_SECURITY_TIMEOUT: u32 = MSM_CONNECT_BASE + 7;
pub const REASON_PRE_SECURITY_FAILURE: u32 = MSM_CONNECT_BASE + 4;
pub const REASON_KEY_START_TIMEOUT: u32 = MSMSEC_CONNECT_BASE + 4;
pub const REASON_PSK_MISMATCH_SUSPECTED: u32 = MSMSEC_CONNECT_BASE + 20;

/// What a connection's reason code says, for the command's line and the
/// flyout's status ("Couldn't connect: wrong password").
pub fn reason_text(code: u32) -> String {
    match code {
        REASON_SUCCESS => "connected".into(),
        REASON_KEY_MISMATCH | REASON_PSK_MISMATCH_SUSPECTED => "wrong password".into(),
        REASON_NETWORK_NOT_AVAILABLE => "the network is not in range".into(),
        REASON_USER_CANCELLED => "cancelled".into(),
        REASON_ASSOCIATION_FAILURE | REASON_ASSOCIATION_TIMEOUT => {
            "the access point did not take the association".into()
        }
        REASON_SECURITY_FAILURE | REASON_SECURITY_TIMEOUT | REASON_PRE_SECURITY_FAILURE => {
            "the security handshake failed".into()
        }
        REASON_KEY_START_TIMEOUT => "the access point did not start the key handshake".into(),
        other => format!("reason 0x{other:x}"),
    }
}

// ---- Trial connections (gala's own: GalaWlanTrialConnect) -----------------

/// GalaWlanTrialStatus's answer's size and states.
pub const TRIAL_STATUS: usize = 32;
pub const TRIAL_NONE: u32 = 0;
pub const TRIAL_PENDING: u32 = 1;
pub const TRIAL_KEPT: u32 = 2;
pub const TRIAL_ROLLED_BACK: u32 = 3;
pub const TRIAL_ROLLBACK_FAILED: u32 = 4;
/// The longest trial (the kernel's TRIAL_MAX_S).
pub const TRIAL_MAX_S: i64 = 600;

/// A trial connection's state, as GalaWlanTrialStatus gives it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Trial {
    pub state: u32,
    pub id: u32,
    pub seconds: u32,
    pub ms: u32,
    pub probes: u32,
    /// The reason the trial's join failed with (0: it joined).
    pub reason: u32,
    pub endpoint: [u8; 4],
    pub previous: bool,
}

pub fn parse_trial(b: &[u8]) -> Trial {
    let mut endpoint = [0; 4];
    if let Some(e) = b.get(24..28) {
        endpoint.copy_from_slice(e);
    }
    Trial {
        state: u32_at(b, 0),
        id: u32_at(b, 4),
        seconds: u32_at(b, 8),
        ms: u32_at(b, 12),
        probes: u32_at(b, 16),
        reason: u32_at(b, 20),
        endpoint,
        previous: u32_at(b, 28) != 0,
    }
}

/// A dotted IPv4 address.
pub fn parse_ipv4(text: &str) -> Option<[u8; 4]> {
    let mut out = [0u8; 4];
    let mut parts = text.split('.');
    for o in &mut out {
        let p = parts.next()?;
        if p.is_empty() || p.len() > 3 || !p.bytes().all(|c| c.is_ascii_digit()) {
            return None;
        }
        *o = p.parse().ok()?;
    }
    parts.next().is_none().then_some(out)
}

/// The endpoint a trial probes, as its lines say it.
pub fn endpoint_text(ip: [u8; 4]) -> String {
    if ip == [0; 4] {
        "the network's gateway".into()
    } else {
        format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3])
    }
}

/// What a finished trial's outcome says ("kept gala-open: 10.0.2.2
/// answered after 250 ms").
pub fn trial_text(t: &Trial, ssid: &str, before: Option<&str>) -> String {
    let ep = endpoint_text(t.endpoint);
    let back = match before {
        Some(b) => format!("back on {b}"),
        None if t.previous => "back on the network before".into(),
        None => "disconnected (there was no saved network before)".into(),
    };
    match t.state {
        TRIAL_KEPT => format!("kept {ssid}: {ep} answered after {} ms", t.ms),
        _ if t.reason != REASON_SUCCESS => {
            format!("couldn't connect to {ssid}: {}; {back}", reason_text(t.reason))
        }
        TRIAL_ROLLED_BACK => format!(
            "{ep} did not answer over {ssid} in {} s ({} probes); {back}",
            t.seconds, t.probes
        ),
        TRIAL_ROLLBACK_FAILED => format!(
            "{ep} did not answer over {ssid} in {} s, and the network before did not connect again",
            t.seconds
        ),
        _ => format!("trial state {}", t.state),
    }
}

// ---- Errors (winerror.h) ---------------------------------------------------

pub const ERROR_ACCESS_DENIED: u32 = 5;
pub const ERROR_INVALID_HANDLE: u32 = 6;
pub const ERROR_NOT_ENOUGH_MEMORY: u32 = 8;
pub const ERROR_INVALID_DATA: u32 = 13;
pub const ERROR_NOT_SUPPORTED: u32 = 50;
pub const ERROR_INVALID_PARAMETER: u32 = 87;
pub const ERROR_MOD_NOT_FOUND: u32 = 126;
pub const ERROR_PROC_NOT_FOUND: u32 = 127;
pub const ERROR_ALREADY_EXISTS: u32 = 183;
pub const ERROR_SERVICE_NOT_ACTIVE: u32 = 1062;
pub const ERROR_NOT_FOUND: u32 = 1168;
pub const ERROR_NO_MATCH: u32 = 1169;
pub const ERROR_BAD_PROFILE: u32 = 1206;
pub const ERROR_REMOTE_SESSION_LIMIT_EXCEEDED: u32 = 1220;
pub const ERROR_CANCELLED: u32 = 1223;
pub const ERROR_TIMEOUT: u32 = 1460;
pub const ERROR_NOT_CONNECTED: u32 = 2250;
pub const ERROR_INVALID_STATE: u32 = 5023;

/// A Win32 error's name, for "connect failed: error 127
/// (ERROR_PROC_NOT_FOUND)"; the errors wlanapi documents and the loader's.
pub fn error_name(code: u32) -> &'static str {
    match code {
        ERROR_ACCESS_DENIED => "ERROR_ACCESS_DENIED",
        ERROR_INVALID_HANDLE => "ERROR_INVALID_HANDLE",
        ERROR_NOT_ENOUGH_MEMORY => "ERROR_NOT_ENOUGH_MEMORY",
        ERROR_INVALID_DATA => "ERROR_INVALID_DATA",
        ERROR_NOT_SUPPORTED => "ERROR_NOT_SUPPORTED",
        ERROR_INVALID_PARAMETER => "ERROR_INVALID_PARAMETER",
        ERROR_MOD_NOT_FOUND => "ERROR_MOD_NOT_FOUND",
        ERROR_PROC_NOT_FOUND => "ERROR_PROC_NOT_FOUND",
        ERROR_ALREADY_EXISTS => "ERROR_ALREADY_EXISTS",
        ERROR_SERVICE_NOT_ACTIVE => "ERROR_SERVICE_NOT_ACTIVE",
        ERROR_NOT_FOUND => "ERROR_NOT_FOUND",
        ERROR_NO_MATCH => "ERROR_NO_MATCH",
        ERROR_BAD_PROFILE => "ERROR_BAD_PROFILE",
        ERROR_REMOTE_SESSION_LIMIT_EXCEEDED => "ERROR_REMOTE_SESSION_LIMIT_EXCEEDED",
        ERROR_CANCELLED => "ERROR_CANCELLED",
        ERROR_TIMEOUT => "ERROR_TIMEOUT",
        ERROR_NOT_CONNECTED => "ERROR_NOT_CONNECTED",
        ERROR_INVALID_STATE => "ERROR_INVALID_STATE",
        _ => "an error wlanapi does not document",
    }
}

/// "error 127 (ERROR_PROC_NOT_FOUND)".
pub fn error_text(code: u32) -> String {
    format!("error {code} ({})", error_name(code))
}

// ---- Signal and security -------------------------------------------------

/// The bars a signal quality (WLAN_SIGNAL_QUALITY: 0 at -100 dBm, 100 at
/// -50 dBm) is drawn with, 0 to 4: a quarter of the scale each from 40
/// up (gala's own steps: Microsoft documents none).
pub fn bars(quality: u32) -> u8 {
    match quality {
        0 => 0,
        1..=39 => 1,
        40..=59 => 2,
        60..=79 => 3,
        _ => 4,
    }
}

/// "▂▄▆█" as ASCII for a terminal: one character a bar, lit `#` and
/// unlit `.`.
pub fn bar_text(bars: u8) -> String {
    (1..=4).map(|b| if b <= bars { '#' } else { '.' }).collect()
}

/// The security a network's default authentication algorithm stands for.
pub fn security_name(auth: u32, secured: bool) -> &'static str {
    match auth {
        AUTH_OPEN if !secured => "Open",
        AUTH_OPEN | AUTH_SHARED_KEY => "WEP",
        AUTH_WPA => "WPA-Enterprise",
        AUTH_WPA_PSK => "WPA-Personal",
        AUTH_RSNA => "WPA2-Enterprise",
        AUTH_RSNA_PSK => "WPA2-Personal",
        AUTH_WPA3_ENT_192 | AUTH_WPA3_ENT => "WPA3-Enterprise",
        AUTH_WPA3_SAE => "WPA3-Personal",
        AUTH_OWE => "OWE",
        _ => "Unknown",
    }
}

/// The profile XML's authentication and encryption for an algorithm the
/// command can save a profile for (a pass-phrase or none), else None.
pub fn profile_auth(auth: u32, secured: bool) -> Option<(&'static str, &'static str)> {
    match auth {
        AUTH_OPEN if !secured => Some(("open", "none")),
        AUTH_WPA_PSK => Some(("WPAPSK", "TKIP")),
        AUTH_RSNA_PSK => Some(("WPA2PSK", "AES")),
        AUTH_WPA3_SAE => Some(("WPA3SAE", "AES")),
        _ => None,
    }
}

// ---- Bytes ---------------------------------------------------------------

fn u32_at(b: &[u8], at: usize) -> u32 {
    b.get(at..at + 4).map_or(0, |w| u32::from_le_bytes([w[0], w[1], w[2], w[3]]))
}

/// A NUL-terminated UTF-16 field of `units` units at `at`.
fn wide_at(b: &[u8], at: usize, units: usize) -> String {
    let mut w = Vec::new();
    for i in 0..units {
        let c = b.get(at + 2 * i..at + 2 * i + 2).map_or(0, |c| u16::from_le_bytes([c[0], c[1]]));
        if c == 0 {
            break;
        }
        w.push(c);
    }
    String::from_utf16_lossy(&w)
}

/// A DOT11_SSID at `at`: its octets (at most 32).
fn ssid_at(b: &[u8], at: usize) -> Vec<u8> {
    let n = (u32_at(b, at) as usize).min(32);
    b.get(at + 4..at + 4 + n).map_or_else(Vec::new, <[u8]>::to_vec)
}

/// An SSID as text: UTF-8 where it is, other octets and controls `?`.
pub fn ssid_text(ssid: &[u8]) -> String {
    String::from_utf8_lossy(ssid)
        .chars()
        .map(|c| if c.is_control() || c == '\u{fffd}' { '?' } else { c })
        .collect()
}

/// An interface of WLAN_INTERFACE_INFO_LIST.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Interface {
    pub guid: [u8; 16],
    pub description: String,
    pub state: u32,
}

/// WLAN_INTERFACE_INFO_LIST's interfaces.
pub fn parse_interfaces(b: &[u8]) -> Vec<Interface> {
    let n = u32_at(b, 0) as usize;
    let mut out = Vec::new();
    for i in 0..n {
        let e = 8 + i * INTERFACE_INFO;
        let Some(guid) = b.get(e..e + 16) else { break };
        let mut g = [0u8; 16];
        g.copy_from_slice(guid);
        out.push(Interface {
            guid: g,
            description: wide_at(b, e + 16, 256),
            state: u32_at(b, e + 16 + 512),
        });
    }
    out
}

/// A GUID as text: {67616c61-0057-4669-8000-000000000001}.
pub fn guid_text(g: &[u8; 16]) -> String {
    let mut s = format!(
        "{{{:08x}-{:04x}-{:04x}-",
        u32::from_le_bytes([g[0], g[1], g[2], g[3]]),
        u16::from_le_bytes([g[4], g[5]]),
        u16::from_le_bytes([g[6], g[7]])
    );
    for (i, b) in g[8..].iter().enumerate() {
        if i == 2 {
            s.push('-');
        }
        let _ = write!(s, "{b:02x}");
    }
    s.push('}');
    s
}

/// An interface state's name, as netsh shows it.
pub fn state_name(state: u32) -> &'static str {
    match state {
        0 => "not ready",
        STATE_CONNECTED => "connected",
        2 => "ad hoc network formed",
        3 => "disconnecting",
        STATE_DISCONNECTED => "disconnected",
        5 => "associating",
        6 => "discovering",
        7 => "authenticating",
        _ => "unknown",
    }
}

/// One entry of WLAN_AVAILABLE_NETWORK_LIST.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Available {
    pub profile: String,
    pub ssid: Vec<u8>,
    pub bss_type: u32,
    pub quality: u32,
    pub secured: bool,
    pub auth: u32,
    pub flags: u32,
}

/// WLAN_AVAILABLE_NETWORK_LIST's entries.
pub fn parse_available(b: &[u8]) -> Vec<Available> {
    let n = u32_at(b, 0) as usize;
    let mut out = Vec::new();
    for i in 0..n {
        let e = 8 + i * AVAILABLE_NETWORK;
        if b.len() < e + AVAILABLE_NETWORK {
            break;
        }
        out.push(Available {
            profile: wide_at(b, e, 256),
            ssid: ssid_at(b, e + 512),
            bss_type: u32_at(b, e + 548),
            quality: u32_at(b, e + 604),
            secured: u32_at(b, e + 608) != 0,
            auth: u32_at(b, e + 612),
            flags: u32_at(b, e + 620),
        });
    }
    out
}

/// WLAN_CONNECTION_ATTRIBUTES (wlan_intf_opcode_current_connection).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Connection {
    pub state: u32,
    pub profile: String,
    pub ssid: Vec<u8>,
    pub bssid: [u8; 6],
    pub quality: u32,
    pub rx_kbps: u32,
    pub secured: bool,
    pub auth: u32,
}

pub fn parse_connection(b: &[u8]) -> Option<Connection> {
    if b.len() < CONNECTION_ATTRIBUTES {
        return None;
    }
    let mut bssid = [0u8; 6];
    bssid.copy_from_slice(&b[560..566]);
    Some(Connection {
        state: u32_at(b, 0),
        profile: wide_at(b, 8, 256),
        ssid: ssid_at(b, 520),
        bssid,
        quality: u32_at(b, 576),
        rx_kbps: u32_at(b, 580),
        secured: u32_at(b, 588) != 0,
        auth: u32_at(b, 596),
    })
}

/// WLAN_PROFILE_INFO_LIST's profile names (WLAN_PROFILE_INFO: the name,
/// 256 units, and dwFlags: 516 bytes), in their order of preference.
pub fn parse_profiles(b: &[u8]) -> Vec<String> {
    let n = u32_at(b, 0) as usize;
    let mut out = Vec::new();
    for i in 0..n {
        let e = 8 + i * PROFILE_INFO;
        if b.len() < e + PROFILE_INFO {
            break;
        }
        out.push(wide_at(b, e, 256));
    }
    out
}

/// The saved profile called `name`: exactly, else the only one whose
/// name matches without case (as [`find`]).
pub fn find_profile<'a>(list: &'a [String], name: &str) -> Option<&'a str> {
    if let Some(p) = list.iter().find(|p| *p == name) {
        return Some(p);
    }
    let mut same = list.iter().filter(|p| p.eq_ignore_ascii_case(name));
    match (same.next(), same.next()) {
        (Some(p), None) => Some(p),
        _ => None,
    }
}

/// A connection notification's data (WLAN_CONNECTION_NOTIFICATION_DATA:
/// the profile's name at 4, the SSID at 516, wlanReasonCode at 560): the
/// SSID and the reason; None when the data is too short to be one.
pub fn connection_note(b: &[u8]) -> Option<(Vec<u8>, u32)> {
    (b.len() >= CONNECTION_NOTE_REASON + 4)
        .then(|| (ssid_at(b, CONNECTION_NOTE_SSID), u32_at(b, CONNECTION_NOTE_REASON)))
}

/// "02:67:61:6c:61:01".
pub fn mac_text(m: &[u8; 6]) -> String {
    let mut s = String::new();
    for (i, b) in m.iter().enumerate() {
        if i > 0 {
            s.push(':');
        }
        let _ = write!(s, "{b:02x}");
    }
    s
}

// ---- The networks in range ---------------------------------------------

/// A network as the command and the flyout list it: one per SSID.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Network {
    pub ssid: Vec<u8>,
    pub quality: u32,
    pub secured: bool,
    pub auth: u32,
    /// The profile it is saved under, if any.
    pub profile: Option<String>,
    pub connected: bool,
}

impl Network {
    pub fn bars(&self) -> u8 {
        bars(self.quality)
    }

    pub fn security(&self) -> &'static str {
        security_name(self.auth, self.secured)
    }
}

/// The available-network list as one row per infrastructure network (an
/// SSID): Windows lists a network once per profile it has and once more
/// without one; the row keeps the strongest signal, the first profile
/// and whether any entry is the connected one. Sorted ([`sort`]).
pub fn networks(entries: &[Available]) -> Vec<Network> {
    let mut out: Vec<Network> = Vec::new();
    for a in entries.iter().filter(|a| a.bss_type == BSS_INFRASTRUCTURE && !a.ssid.is_empty()) {
        let profile = (a.flags & NETWORK_HAS_PROFILE != 0 && !a.profile.is_empty())
            .then(|| a.profile.clone());
        let connected = a.flags & NETWORK_CONNECTED != 0;
        match out.iter_mut().find(|n| n.ssid == a.ssid) {
            Some(n) => {
                n.quality = n.quality.max(a.quality);
                n.connected |= connected;
                if n.profile.is_none() {
                    n.profile = profile;
                }
            }
            None => out.push(Network {
                ssid: a.ssid.clone(),
                quality: a.quality,
                secured: a.secured,
                auth: a.auth,
                profile,
                connected,
            }),
        }
    }
    sort(&mut out);
    out
}

/// The order the command and the flyout list networks in: the connected
/// one first, then by signal, strongest first, then by name.
pub fn sort(list: &mut [Network]) {
    list.sort_by(|a, b| {
        b.connected
            .cmp(&a.connected)
            .then(b.quality.cmp(&a.quality))
            .then_with(|| a.ssid.cmp(&b.ssid))
    });
}

/// The network called `name` (its SSID as text, exactly; else the only
/// one whose name matches without case).
pub fn find<'a>(list: &'a [Network], name: &str) -> Option<&'a Network> {
    if let Some(n) = list.iter().find(|n| n.ssid == name.as_bytes()) {
        return Some(n);
    }
    let mut same = list.iter().filter(|n| ssid_text(&n.ssid).eq_ignore_ascii_case(name));
    match (same.next(), same.next()) {
        (Some(n), None) => Some(n),
        _ => None,
    }
}

// ---- Passwords and profiles -----------------------------------------------

/// Where `gala wifi connect` takes the password from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PasswordFrom {
    None,
    /// `--password <p>`: on the command line, which other processes can
    /// read (the command warns).
    Argument,
    /// `--password-stdin`: the first line of standard input.
    Stdin,
    /// `--password-from-flyout`: the taskbar's flyout typed it, and the
    /// shell hands it to this process alone (ACTION_WIFI_SECRET).
    Flyout,
}

/// Which of the password options were given: at most one.
pub fn password_from(argument: bool, stdin: bool, flyout: bool) -> Result<PasswordFrom, String> {
    match (argument, stdin, flyout) {
        (false, false, false) => Ok(PasswordFrom::None),
        (true, false, false) => Ok(PasswordFrom::Argument),
        (false, true, false) => Ok(PasswordFrom::Stdin),
        (false, false, true) => Ok(PasswordFrom::Flyout),
        _ => {
            Err("give the password one way: --password, --password-stdin or --password-from-flyout"
                .into())
        }
    }
}

/// A WPA pass-phrase (802.11's Annex J.4.1: 8 to 63 characters, ASCII 32
/// to 126): what is wrong with `p`, if anything.
pub fn check_passphrase(p: &[u8]) -> Result<(), &'static str> {
    if p.len() < 8 || p.len() > 63 {
        return Err("a Wi-Fi password is 8 to 63 characters");
    }
    if !p.iter().all(|&c| (32..=126).contains(&c)) {
        return Err("a Wi-Fi password is printable ASCII (letters, digits, spaces, punctuation)");
    }
    Ok(())
}

/// `text` with XML's five special characters escaped.
fn xml_escape(out: &mut String, text: &str) {
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c => out.push(c),
        }
    }
}

/// The WLAN profile (Microsoft's WLANProfile schema, version 1) a connect
/// saves for network `n`: its SSID by hex and name, an ESS connected
/// automatically, and its security with the pass-phrase as plain key
/// material (`protected` false: the service protects it once saved).
/// None for a network whose security takes no pass-phrase profile.
/// The result holds the password: it is handed to WlanSetProfile and
/// wiped, never printed or logged.
pub fn profile_xml(n: &Network, password: Option<&str>) -> Option<String> {
    let (auth, encryption) = profile_auth(n.auth, n.secured)?;
    let name = ssid_text(&n.ssid);
    // Room for all of it at once: a reallocation would leave a copy of
    // the pass-phrase behind in the freed buffer.
    let mut x = String::with_capacity(1024 + 6 * password.map_or(0, str::len));
    x.push_str("<?xml version=\"1.0\"?>\r\n");
    x.push_str("<WLANProfile xmlns=\"http://www.microsoft.com/networking/WLAN/profile/v1\">");
    x.push_str("<name>");
    xml_escape(&mut x, &name);
    x.push_str("</name><SSIDConfig><SSID><hex>");
    for b in &n.ssid {
        let _ = write!(x, "{b:02X}");
    }
    x.push_str("</hex><name>");
    xml_escape(&mut x, &name);
    x.push_str("</name></SSID></SSIDConfig>");
    x.push_str("<connectionType>ESS</connectionType><connectionMode>auto</connectionMode>");
    x.push_str("<MSM><security><authEncryption><authentication>");
    x.push_str(auth);
    x.push_str("</authentication><encryption>");
    x.push_str(encryption);
    x.push_str("</encryption><useOneX>false</useOneX></authEncryption>");
    if let Some(p) = password.filter(|_| n.secured) {
        x.push_str(
            "<sharedKey><keyType>passPhrase</keyType><protected>false</protected><keyMaterial>",
        );
        xml_escape(&mut x, p);
        x.push_str("</keyMaterial></sharedKey>");
    }
    x.push_str("</security></MSM></WLANProfile>");
    Some(x)
}

/// Overwrites `s` before it is freed (a password, a profile with one).
pub fn wipe(s: &mut String) {
    let mut bytes = core::mem::take(s).into_bytes();
    for b in bytes.iter_mut() {
        // SAFETY: a byte of the buffer this function owns.
        unsafe { core::ptr::write_volatile(b, 0) };
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

// ---- What the agent tells the shell -------------------------------------

/// What the taskbar's icon and flyout show, as the agent (`gala wifi
/// agent`) has read it through wlanapi.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct View {
    /// There is a wireless interface (else no icon).
    pub present: bool,
    pub connected: Option<Network>,
    /// The networks in range, in [`sort`]'s order.
    pub networks: Vec<Network>,
    /// The status line (an ACM notification's word); empty: none.
    pub status: String,
}

/// The longest message the shell takes (GalaDesktopAction's text:
/// `MAX_TEXT` UTF-16 units).
pub const MESSAGE_MAX: usize = 520;

/// A field of the message: tabs, line ends and other controls as `?`.
fn field(out: &mut String, text: &str) {
    for c in text.chars() {
        out.push(if c.is_control() { '?' } else { c });
    }
}

/// The message GalaDesktopAction's WifiState carries: lines of fields
/// split by tabs (ARCHITECTURE "The taskbar's network icon"):
///
/// - `wifi\t1\t<present 0|1>\t<bars>\t<quality>\t<connected SSID>`
/// - `status\t<text>`
/// - `net\t<bars>\t<quality>\t<flags>\t<SSID>` per network, flags `c`
///   connected, `s` saved, `l` secured.
///
/// Networks that would take it past [`MESSAGE_MAX`] are left out (the
/// weakest: the list is sorted).
pub fn message(v: &View) -> String {
    let mut m = String::new();
    let (b, q, name) = match &v.connected {
        Some(n) => (n.bars(), n.quality, ssid_text(&n.ssid)),
        None => (0, 0, String::new()),
    };
    let _ = write!(m, "wifi\t1\t{}\t{b}\t{q}\t", u8::from(v.present));
    field(&mut m, &name);
    m.push_str("\nstatus\t");
    field(&mut m, &v.status);
    m.push('\n');
    for n in &v.networks {
        let mut line = format!("net\t{}\t{}\t", n.bars(), n.quality);
        if n.connected {
            line.push('c');
        }
        if n.profile.is_some() {
            line.push('s');
        }
        if n.secured {
            line.push('l');
        }
        line.push('\t');
        field(&mut line, &ssid_text(&n.ssid));
        line.push('\n');
        if m.encode_utf16().count() + line.encode_utf16().count() > MESSAGE_MAX {
            break;
        }
        m.push_str(&line);
    }
    m
}

/// What an ACM notification puts on the status line (None: it leaves the
/// line as it is). `ssid` is the network the notification is about.
pub fn status_for(code: u32, reason: Option<u32>, ssid: &str) -> Option<String> {
    match code {
        ACM_CONNECTION_START => Some(format!("Connecting to {ssid}...")),
        ACM_CONNECTION_COMPLETE if reason.is_none_or(|r| r == REASON_SUCCESS) => {
            Some(format!("Connected to {ssid}"))
        }
        ACM_CONNECTION_COMPLETE | ACM_CONNECTION_ATTEMPT_FAIL => Some(format!(
            "Couldn't connect to {ssid}: {}",
            reason.map_or_else(|| String::from("the attempt failed"), reason_text)
        )),
        ACM_DISCONNECTED => Some(format!("Disconnected from {ssid}")),
        ACM_SCAN_FAIL => Some("The scan failed".into()),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn net(ssid: &str, quality: u32, connected: bool, saved: bool) -> Network {
        Network {
            ssid: ssid.as_bytes().to_vec(),
            quality,
            secured: true,
            auth: AUTH_RSNA_PSK,
            profile: saved.then(|| ssid.into()),
            connected,
        }
    }

    #[test]
    fn profiles_and_connection_notes() {
        let mut b = vec![0u8; 8 + 2 * PROFILE_INFO];
        b[0] = 2;
        for (i, name) in ["gala-wpa2", "Home"].iter().enumerate() {
            for (k, c) in name.encode_utf16().enumerate() {
                b[8 + i * PROFILE_INFO + 2 * k..][..2].copy_from_slice(&c.to_le_bytes());
            }
        }
        let list = parse_profiles(&b);
        assert_eq!(list, vec![String::from("gala-wpa2"), String::from("Home")]);
        assert_eq!(find_profile(&list, "home"), Some("Home"));
        assert_eq!(find_profile(&list, "GALA-WPA2"), Some("gala-wpa2"));
        assert_eq!(find_profile(&list, "nope"), None);
        let mut n = vec![0u8; 572];
        n[516] = 4;
        n[520..524].copy_from_slice(b"abcd");
        n[560..564].copy_from_slice(&REASON_PSK_MISMATCH_SUSPECTED.to_le_bytes());
        assert_eq!(connection_note(&n), Some((b"abcd".to_vec(), REASON_PSK_MISMATCH_SUSPECTED)));
        assert_eq!(connection_note(&n[..100]), None);
    }

    #[test]
    fn bars_from_quality() {
        let got: Vec<u8> = [0, 1, 39, 40, 52, 59, 60, 66, 79, 80, 90, 100].map(bars).to_vec();
        assert_eq!(got, vec![0, 1, 1, 2, 2, 2, 3, 3, 3, 4, 4, 4]);
        assert_eq!(bar_text(3), "###.");
        assert_eq!(bar_text(0), "....");
    }

    #[test]
    fn the_connected_network_first_then_by_signal() {
        let mut l = vec![
            net("weak", 30, false, false),
            net("strong", 95, false, false),
            net("mine", 50, true, true),
            net("also-95", 95, false, true),
        ];
        sort(&mut l);
        let names: Vec<String> = l.iter().map(|n| ssid_text(&n.ssid)).collect();
        assert_eq!(names, ["mine", "also-95", "strong", "weak"]);
    }

    /// An available-network list as gala's (and Windows') wlanapi gives
    /// it: the saved network once with its profile and once without.
    fn list(entries: &[(&str, &str, u32, u32, u32, bool)]) -> Vec<u8> {
        let mut b = vec![0u8; 8 + entries.len() * AVAILABLE_NETWORK];
        b[0..4].copy_from_slice(&(entries.len() as u32).to_le_bytes());
        for (i, (profile, ssid, quality, flags, auth, secured)) in entries.iter().enumerate() {
            let e = 8 + i * AVAILABLE_NETWORK;
            for (k, c) in profile.encode_utf16().enumerate() {
                b[e + 2 * k..e + 2 * k + 2].copy_from_slice(&c.to_le_bytes());
            }
            b[e + 512..e + 516].copy_from_slice(&(ssid.len() as u32).to_le_bytes());
            b[e + 516..e + 516 + ssid.len()].copy_from_slice(ssid.as_bytes());
            b[e + 548..e + 552].copy_from_slice(&BSS_INFRASTRUCTURE.to_le_bytes());
            b[e + 604..e + 608].copy_from_slice(&quality.to_le_bytes());
            b[e + 608..e + 612].copy_from_slice(&u32::from(*secured).to_le_bytes());
            b[e + 612..e + 616].copy_from_slice(&auth.to_le_bytes());
            b[e + 620..e + 624].copy_from_slice(&flags.to_le_bytes());
        }
        b
    }

    #[test]
    fn one_row_per_network_from_the_available_list() {
        let b = list(&[
            ("gala-wpa2", "gala-wpa2", 90, NETWORK_CONNECTED | NETWORK_HAS_PROFILE, 7, true),
            ("", "gala-wpa2", 90, 0, 7, true),
            ("", "gala-open", 52, 0, 1, false),
            ("", "gala-wpa3", 66, 0, 9, true),
        ]);
        let rows = networks(&parse_available(&b));
        let names: Vec<String> = rows.iter().map(|n| ssid_text(&n.ssid)).collect();
        assert_eq!(names, ["gala-wpa2", "gala-wpa3", "gala-open"]);
        assert!(rows[0].connected && rows[0].profile.as_deref() == Some("gala-wpa2"));
        assert_eq!((rows[1].bars(), rows[1].security()), (3, "WPA3-Personal"));
        assert_eq!((rows[2].bars(), rows[2].security()), (2, "Open"));
        assert!(find(&rows, "GALA-OPEN").is_some_and(|n| !n.secured));
        assert!(find(&rows, "gala").is_none());
    }

    #[test]
    fn password_options_one_at_a_time() {
        assert_eq!(password_from(false, false, false), Ok(PasswordFrom::None));
        assert_eq!(password_from(true, false, false), Ok(PasswordFrom::Argument));
        assert_eq!(password_from(false, true, false), Ok(PasswordFrom::Stdin));
        assert_eq!(password_from(false, false, true), Ok(PasswordFrom::Flyout));
        assert!(password_from(true, true, false).is_err());
        assert!(check_passphrase(b"short").is_err());
        assert!(check_passphrase(b"long enough").is_ok());
        assert!(check_passphrase(&[b'a'; 64]).is_err());
        assert!(check_passphrase(b"tab\there!").is_err());
    }

    #[test]
    fn a_profile_escapes_and_carries_the_pass_phrase() {
        let mut n = net("a&b", 90, false, false);
        let x = profile_xml(&n, Some("p<w>\"d'&")).unwrap();
        assert!(x.contains("<name>a&amp;b</name>"), "{x}");
        assert!(x.contains("<hex>612662</hex>"), "{x}");
        assert!(x.contains("<authentication>WPA2PSK</authentication><encryption>AES"), "{x}");
        assert!(x.contains("<keyMaterial>p&lt;w&gt;&quot;d&apos;&amp;</keyMaterial>"), "{x}");
        n.auth = AUTH_WPA3_SAE;
        assert!(profile_xml(&n, Some("x")).unwrap().contains(">WPA3SAE<"));
        n.auth = AUTH_OPEN;
        n.secured = false;
        let open = profile_xml(&n, None).unwrap();
        assert!(open.contains(">open<") && !open.contains("sharedKey"), "{open}");
        n.auth = AUTH_RSNA;
        n.secured = true;
        assert!(profile_xml(&n, Some("x")).is_none(), "802.1X takes no pass-phrase");
        let mut s = String::from("secret");
        wipe(&mut s);
        assert!(s.is_empty());
    }

    #[test]
    fn the_message_the_shell_reads() {
        let v = View {
            present: true,
            connected: Some(net("gala-wpa2", 90, true, true)),
            networks: vec![net("gala-wpa2", 90, true, true), {
                let mut o = net("gala\topen", 52, false, false);
                o.secured = false;
                o
            }],
            status: "Connected to gala-wpa2".into(),
        };
        assert_eq!(
            message(&v),
            "wifi\t1\t1\t4\t90\tgala-wpa2\nstatus\tConnected to gala-wpa2\nnet\t4\t90\tcsl\tgala-wpa2\nnet\t2\t52\t\tgala?open\n"
        );
        // Past the shell's limit the weakest go.
        let many = View {
            present: true,
            networks: (0..40)
                .map(|i| net(&format!("network-{i:02}"), 99 - i, false, false))
                .collect(),
            ..View::default()
        };
        let m = message(&many);
        assert!(m.encode_utf16().count() <= MESSAGE_MAX);
        assert!(m.contains("network-00") && !m.contains("network-39"));
    }

    #[test]
    fn notifications_on_the_status_line() {
        assert_eq!(status_for(ACM_CONNECTION_START, None, "x").unwrap(), "Connecting to x...");
        assert_eq!(
            status_for(ACM_CONNECTION_COMPLETE, Some(REASON_KEY_MISMATCH), "x").unwrap(),
            "Couldn't connect to x: wrong password"
        );
        assert_eq!(status_for(ACM_CONNECTION_COMPLETE, Some(0), "x").unwrap(), "Connected to x");
        assert_eq!(
            status_for(ACM_CONNECTION_ATTEMPT_FAIL, Some(0x2_8001), "x").unwrap(),
            "Couldn't connect to x: reason 0x28001"
        );
        assert_eq!(status_for(ACM_SCAN_COMPLETE, None, ""), None);
        assert_eq!(error_text(127), "error 127 (ERROR_PROC_NOT_FOUND)");
    }

    #[test]
    fn interfaces_and_guids() {
        let mut b = vec![0u8; 8 + INTERFACE_INFO];
        b[0] = 1;
        let g = [0x61, 0x6c, 0x61, 0x67, 0x57, 0, 0x69, 0x46, 0x80, 0, 0, 0, 0, 0, 0, 1];
        b[8..24].copy_from_slice(&g);
        for (k, c) in "sim".encode_utf16().enumerate() {
            b[24 + 2 * k..26 + 2 * k].copy_from_slice(&c.to_le_bytes());
        }
        b[8 + 16 + 512] = 1;
        let i = parse_interfaces(&b);
        assert_eq!(i.len(), 1);
        assert_eq!((i[0].description.as_str(), i[0].state), ("sim", 1));
        assert_eq!(guid_text(&i[0].guid), "{67616c61-0057-4669-8000-000000000001}");
        assert_eq!(mac_text(&[2, 0x67, 0x61, 0x6c, 0x61, 1]), "02:67:61:6c:61:01");
    }

    #[test]
    fn trial_status_and_text() {
        let mut b = [0u8; TRIAL_STATUS];
        b[0] = 3;
        b[4] = 7;
        b[8] = 3;
        b[12..16].copy_from_slice(&3010u32.to_le_bytes());
        b[16] = 12;
        b[24..28].copy_from_slice(&[10, 0, 2, 2]);
        b[28] = 1;
        let t = parse_trial(&b);
        assert_eq!((t.state, t.id, t.seconds, t.ms, t.probes), (3, 7, 3, 3010, 12));
        assert_eq!(t.endpoint, [10, 0, 2, 2]);
        assert_eq!(
            trial_text(&t, "gala-open", Some("gala-wpa2")),
            "10.0.2.2 did not answer over gala-open in 3 s (12 probes); back on gala-wpa2"
        );
        let kept = Trial { state: TRIAL_KEPT, ms: 250, endpoint: [0; 4], ..t.clone() };
        assert_eq!(
            trial_text(&kept, "gala-wpa3", None),
            "kept gala-wpa3: the network's gateway answered after 250 ms"
        );
        let wrong = Trial { reason: REASON_PSK_MISMATCH_SUSPECTED, ..t };
        assert_eq!(
            trial_text(&wrong, "gala-wpa3", None),
            "couldn't connect to gala-wpa3: wrong password; back on the network before"
        );
        assert_eq!(parse_ipv4("10.0.2.2"), Some([10, 0, 2, 2]));
        assert_eq!(parse_ipv4("10.0.2"), None);
        assert_eq!(parse_ipv4("10.0.2.256"), None);
        assert_eq!(parse_ipv4("10.0.2.2.1"), None);
        assert_eq!(parse_ipv4("a.b.c.d"), None);
    }
}
