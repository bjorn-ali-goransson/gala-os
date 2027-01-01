//! The wireless interfaces, `\Device\GalaWlan`: what gala's wlanapi.dll
//! asks about the Wi-Fi adapters, the networks in range and the saved
//! profiles, and where it waits for the notifications Windows' WLAN
//! service (wlansvc) sends its clients (ROADMAP WF layer 2; ARCHITECTURE
//! "Wireless interfaces and wlanapi").
//!
//! **The device is gala's own.** Windows' wlanapi talks to wlansvc over
//! an RPC interface that is not documented; gala's talks to this device
//! with requests of its own (vendor function codes 0x800 and up), whose
//! answers are already the structures wlanapi.h documents: they hold no
//! pointers, so one layout serves 32- and 64-bit callers, and the DLL
//! only copies them into memory of its own (WlanAllocateMemory's).
//!
//! **The adapter is simulated** (`wlan=sim` on the command line): an
//! interface with scripted access points, as USB's host tests run
//! against a fake controller, so every layer above the radio is
//! finished and tested before there is a card (WF layer 3's MLME and
//! layer 4's driver will feed the same records). It looks like the
//! adapter `wlan_test` was measured on: connected to "gala-wpa2" over
//! RSNA-PSK with CCMP on 2.4 GHz channel 6, a WPA3-SAE network on 5 GHz
//! channel 36 and an open one on channel 11 in range, five phys (802.11a,
//! b, g, n, ac), one saved profile. Without `wlan=sim` there is no
//! wireless interface: the list is empty, as on a machine whose WLAN
//! service runs with no adapter.
//!
//! **Sessions.** Each open of the device is one client of the service
//! (WlanOpenHandle's handle is one): the notification sources it is
//! registered for and its queue of notifications. A scan queues
//! wlan_notification_acm_scan_complete for every session registered for
//! ACM, due when the simulated radio has dwelt on its channels
//! (`SCAN_MS`); the DLL's notification thread takes them with
//! IOCTL_WAIT, which blocks until one is due, and is let go by a
//! registration for no source (STATUS_CANCELLED). Sessions, their queues
//! and a notification's data are bounded: past a bound a request is
//! refused or a notification dropped, and the log says which.
//!
//! **Connecting and profiles.** WlanConnect, WlanDisconnect and the
//! profile requests (WlanGetProfile, WlanSetProfile, WlanDeleteProfile,
//! WlanSetProfileList) are requests here too. Profiles are the
//! WLANProfile schema's XML (`profile`, over `xml`), kept in the registry
//! (`store`) with their keys sealed under the machine's wlan key, and
//! handed out in plaintext only to an elevated caller that asks
//! (WLAN_PROFILE_GET_PLAINTEXT_KEY). A connection is a state of the
//! interface's (`Link`): WlanConnect joins the network over the
//! simulated air (`air`: `wpa::mlme`'s station against `wpa::ap`'s
//! access point, real 802.11 frames, the 4-way handshake, CCMP), then
//! queues connection_start at once and the attempt's end (connection_
//! complete, after connection_attempt_fail when it failed, with the
//! WLAN_REASON_CODE the MLME's failure maps to) as far ahead as the
//! exchange took on the air's virtual clock; the interface is associating
//! until then, and the state moves on when it is next looked at
//! (`Iface::settle`), so no timer is needed.
//!
//! **A trial connection** (IOCTL_TRIAL, `gala wifi connect --trial`):
//! the kernel joins a saved profile's network, sends ICMP echo requests
//! over it to a management endpoint until one is answered or the
//! deadline passes, and in that case connects the previous profile
//! again: a remote change of network that cuts the machine off undoes
//! itself, whatever happens to the program that asked.

mod profile;
mod store;
mod xml;

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

use zeroize::Zeroize;

use super::object::{Event, EventType, KObject, ObjectBody, ObjectRef};
use super::status::NtStatus;
use super::wait::{self, Dispatcher, Timeout};
use crate::mm::heap::TryVec;
use crate::sync::IrqMutex;
use profile::{Auth, Profile, Refusal};
use wpa::mlme::{self, Credential, Failure};

/// The device wlanapi.dll opens.
pub const DEVICE: &str = "\\Device\\GalaWlan";

const fn ctl_code(device: u32, function: u32, method: u32, access: u32) -> u32 {
    (device << 16) | (access << 14) | (function << 2) | method
}

const FILE_DEVICE_NETWORK: u32 = 0x12;
const METHOD_BUFFERED: u32 = 0;
const FILE_ANY_ACCESS: u32 = 0;

const fn gala_ioctl(function: u32) -> u32 {
    ctl_code(FILE_DEVICE_NETWORK, function, METHOD_BUFFERED, FILE_ANY_ACCESS)
}

/// No input; out WLAN_INTERFACE_INFO_LIST.
pub const IOCTL_ENUM_INTERFACES: u32 = gala_ioctl(0x800);
/// In {GUID, opcode}; out {WLAN_OPCODE_VALUE_TYPE, the opcode's data}.
pub const IOCTL_QUERY: u32 = gala_ioctl(0x801);
/// In {GUID}: a scan, whose end is notified.
pub const IOCTL_SCAN: u32 = gala_ioctl(0x802);
/// In {GUID, flags}; out WLAN_AVAILABLE_NETWORK_LIST.
pub const IOCTL_AVAILABLE: u32 = gala_ioctl(0x803);
/// In {GUID, has SSID, DOT11_SSID, DOT11_BSS_TYPE, security}; out
/// WLAN_BSS_LIST.
pub const IOCTL_BSS_LIST: u32 = gala_ioctl(0x804);
/// In {GUID}; out WLAN_PROFILE_INFO_LIST.
pub const IOCTL_PROFILES: u32 = gala_ioctl(0x805);
/// In {sources}; out {the previous sources}.
pub const IOCTL_REGISTER: u32 = gala_ioctl(0x806);
/// No input; out a notification (`Note::encode`), when one is due.
pub const IOCTL_WAIT: u32 = gala_ioctl(0x807);
/// In {GUID, mode, flags, BSS type, has SSID, DOT11_SSID, BSSID count, 16
/// BSSIDs, text length, text (a profile's name or XML, UTF-16)}; out
/// {Win32 error}: WlanConnect (`CONNECT_*` are the offsets).
pub const IOCTL_CONNECT: u32 = gala_ioctl(0x808);
/// In {GUID}: WlanDisconnect.
pub const IOCTL_DISCONNECT: u32 = gala_ioctl(0x809);
/// In {GUID, flags, name length, name}; out {flags, granted access, the
/// XML (UTF-16, no NUL)}: WlanGetProfile.
pub const IOCTL_GET_PROFILE: u32 = gala_ioctl(0x80a);
/// In {GUID, flags, overwrite, XML length, XML}; out {Win32 error, reason
/// code}: WlanSetProfile.
pub const IOCTL_SET_PROFILE: u32 = gala_ioctl(0x80b);
/// In {GUID, name length, name}: WlanDeleteProfile.
pub const IOCTL_DELETE_PROFILE: u32 = gala_ioctl(0x80c);
/// In {GUID, count, then each name's length and name}: WlanSetProfileList.
pub const IOCTL_SET_PROFILE_LIST: u32 = gala_ioctl(0x80d);
/// {GUID, seconds, endpoint (IPv4, 0.0.0.0 the network's gateway),
/// counted profile name} -> {Win32 error}: a trial connection (gala's
/// own, no wlanapi function is one).
pub const IOCTL_TRIAL: u32 = gala_ioctl(0x80e);
/// {GUID} -> the trial's state (`TRIAL_STATUS` bytes).
pub const IOCTL_TRIAL_STATUS: u32 = gala_ioctl(0x80f);

/// The longest input any request takes: a profile's XML (32 Ki UTF-16
/// units) with its header. Inputs past 256 bytes are read into the heap.
pub const INPUT_MAX: usize = 28 + 2 * XML_MAX;
/// A profile's XML, at most (UTF-16 units; the DLL refuses longer as a
/// bad profile).
pub const XML_MAX: usize = 32 * 1024;
/// IOCTL_CONNECT's offsets: mode 16, flags 20, BSS type 24, has SSID 28,
/// DOT11_SSID 32, BSSID count 68, BSSIDs 72, text length 168, text 172.
pub const CONNECT_BSSIDS: usize = 16;
pub const CONNECT_TEXT: usize = 172;
/// IOCTL_BSS_LIST's input: GUID 0, has SSID 16, DOT11_SSID 20 (length,
/// 32 bytes), BSS type 56, security 60.
pub const BSS_INPUT: usize = 64;

/// How long the simulated radio takes over a scan (Windows' took about
/// 6.4 s on the measured laptop; the driver's dwell is the hardware's,
/// and a simulation has none to wait for, so this is short).
pub const SCAN_MS: u64 = 250;

/// A trial connection's bounds: its deadline (seconds), and the time
/// between its probes.
pub const TRIAL_MAX_S: u32 = 600;
pub const TRIAL_PROBE_MS: u64 = 250;
/// IOCTL_TRIAL_STATUS's answer: state, trial id, seconds, milliseconds
/// since it started, probes sent, the reason its join failed with (or
/// 0), the endpoint (IPv4), whether there was a previous profile to go
/// back to.
pub const TRIAL_STATUS: usize = 32;
pub const TRIAL_NONE: u32 = 0;
pub const TRIAL_PENDING: u32 = 1;
pub const TRIAL_KEPT: u32 = 2;
pub const TRIAL_ROLLED_BACK: u32 = 3;
/// Rolled back, and the previous profile did not connect again.
pub const TRIAL_ROLLBACK_FAILED: u32 = 4;

/// Sessions at once, notifications queued on one, and the data one
/// carries (WLAN_CONNECTION_NOTIFICATION_DATA's 572 octets, the largest
/// sent): what a program can make the kernel hold is bounded.
const SESSION_MAX: usize = 64;
const QUEUE_MAX: usize = 32;
pub const NOTE_DATA_MAX: usize = CONNECTION_NOTIFICATION_DATA;
/// Saved profiles per interface.
const PROFILE_MAX: usize = 128;

// wlanapi.h, wlantypes.h, windot11.h.
pub const WLAN_NOTIFICATION_SOURCE_ACM: u32 = 0x8;
pub const WLAN_NOTIFICATION_SOURCE_ALL: u32 = 0xffff;
pub const ACM_SCAN_COMPLETE: u32 = 7;
pub const ACM_CONNECTION_START: u32 = 9;
pub const ACM_CONNECTION_COMPLETE: u32 = 10;
pub const ACM_CONNECTION_ATTEMPT_FAIL: u32 = 11;
pub const ACM_PROFILE_CHANGE: u32 = 15;
pub const ACM_DISCONNECTING: u32 = 20;
pub const ACM_DISCONNECTED: u32 = 21;

// WLAN_CONNECTION_MODE.
pub const CONNECTION_MODE_PROFILE: u32 = 0;
pub const CONNECTION_MODE_TEMPORARY_PROFILE: u32 = 1;

// WlanGetProfile and WlanSetProfile's flags, and the profile access
// rights (wlanapi.h: WLAN_READ_ACCESS is STANDARD_RIGHTS_READ |
// FILE_READ_DATA, EXECUTE adds FILE_EXECUTE, WRITE adds FILE_WRITE_DATA,
// DELETE and WRITE_DAC).
pub const WLAN_PROFILE_GROUP_POLICY: u32 = 1;
pub const WLAN_PROFILE_USER: u32 = 2;
pub const WLAN_PROFILE_GET_PLAINTEXT_KEY: u32 = 4;
pub const WLAN_WRITE_ACCESS: u32 = 0x0002_0001 | 0x20 | 0x2 | 0x0001_0000 | 0x0004_0000;

// Win32 errors the profile and connect requests answer with.
pub const ERROR_ACCESS_DENIED: u32 = 5;
pub const ERROR_NOT_ENOUGH_MEMORY: u32 = 8;
pub const ERROR_INVALID_PARAMETER: u32 = 87;
pub const ERROR_ALREADY_EXISTS: u32 = 183;
pub const ERROR_INVALID_STATE: u32 = 5023;
pub const ERROR_NO_MATCH: u32 = 1169;
pub const ERROR_BAD_PROFILE: u32 = 1206;

// The connection's reason codes (wlanapi.h).
pub const REASON_SUCCESS: u32 = 0;
pub const REASON_NETWORK_NOT_AVAILABLE: u32 = 0x0002_800b;
pub const REASON_PROFILE_CHANGED_OR_DELETED: u32 = 0x0002_800c;
pub const REASON_UNSUPPORTED_SECURITY_SET: u32 = 0x0003_0002;
pub const REASON_USER_CANCELLED: u32 = 0x0003_8001;
pub const REASON_ASSOCIATION_FAILURE: u32 = 0x0003_8002;
pub const REASON_ASSOCIATION_TIMEOUT: u32 = 0x0003_8003;
pub const REASON_PRE_SECURITY_FAILURE: u32 = 0x0003_8004;
pub const REASON_SECURITY_FAILURE: u32 = 0x0003_8006;
pub const REASON_MSMSEC_UI_REQUEST_FAILURE: u32 = 0x0004_8001;
pub const REASON_MSMSEC_KEY_START_TIMEOUT: u32 = 0x0004_8004;
pub const REASON_MSMSEC_M3_MISSING_GRP_KEY: u32 = 0x0004_8008;
pub const REASON_MSMSEC_PR_IE_MATCHING: u32 = 0x0004_8009;
pub const REASON_MSMSEC_SEC_IE_MATCHING: u32 = 0x0004_800a;
pub const REASON_MSMSEC_KEY_FORMAT: u32 = 0x0004_8012;
pub const REASON_MSMSEC_PSK_MISMATCH_SUSPECTED: u32 = 0x0004_8014;

const VT_QUERY_ONLY: u32 = 0;
const VT_SET_BY_USER: u32 = 2;

const STATE_CONNECTED: u32 = 1;
const STATE_DISCONNECTED: u32 = 4;
const STATE_ASSOCIATING: u32 = 5;
const BSS_INFRASTRUCTURE: u32 = 1;
const BSS_ANY: u32 = 3;
const AUTH_OPEN: u32 = 1;
const AUTH_RSNA_PSK: u32 = 7;
const AUTH_WPA3_SAE: u32 = 9;
const CIPHER_NONE: u32 = 0;
const CIPHER_CCMP: u32 = 4;
const PHY_OFDM: u32 = 4;
const PHY_HRDSSS: u32 = 5;
const PHY_ERP: u32 = 6;
const PHY_HT: u32 = 7;
const PHY_VHT: u32 = 8;
const RADIO_ON: u32 = 1;
const CONNECTION_MODE_AUTO: u32 = 4;
const OPERATION_MODE_EXTENSIBLE_STATION: u32 = 4;
const NETWORK_CONNECTED: u32 = 1;
const NETWORK_HAS_PROFILE: u32 = 2;

// WLAN_INTF_OPCODE.
const OP_AUTOCONF_ENABLED: u32 = 1;
const OP_BACKGROUND_SCAN_ENABLED: u32 = 2;
const OP_MEDIA_STREAMING_MODE: u32 = 3;
const OP_RADIO_STATE: u32 = 4;
const OP_BSS_TYPE: u32 = 5;
const OP_INTERFACE_STATE: u32 = 6;
const OP_CURRENT_CONNECTION: u32 = 7;
const OP_CHANNEL_NUMBER: u32 = 8;
const OP_CURRENT_OPERATION_MODE: u32 = 12;
const OP_STATISTICS: u32 = 0x1000_0101;
const OP_RSSI: u32 = 0x1000_0102;

// The structures' sizes (x64 and x86 alike: no pointers).
pub const INTERFACE_INFO: usize = 532;
pub const RADIO_STATE: usize = 4 + 64 * 12;
pub const CONNECTION_ATTRIBUTES: usize = 604;
pub const AVAILABLE_NETWORK: usize = 628;
pub const BSS_ENTRY: usize = 360;
pub const PROFILE_INFO: usize = 516;
/// WLAN_CONNECTION_NOTIFICATION_DATA: mode 0, profile name 4, DOT11_SSID
/// 516, BSS type 552, security 556, reason 560, flags 564, the profile
/// XML's one WCHAR 568; 572 with its padding.
pub const CONNECTION_NOTIFICATION_DATA: usize = 572;

/// The kernel log (host unit tests have no console: the arguments are
/// only evaluated).
macro_rules! log {
    ($level:ident, $($arg:tt)*) => {
        #[cfg(not(test))]
        $level!($($arg)*);
        #[cfg(test)]
        let _ = format_args!($($arg)*);
    };
}

mod air;

// ---------------------------------------------------------------- the adapter

/// One access point the simulated radio hears.
pub struct Bss {
    pub ssid: &'static [u8],
    pub bssid: [u8; 6],
    pub channel: u32,
    /// Centre frequency, kHz.
    pub freq_khz: u32,
    pub rssi: i32,
    /// DOT11_PHY_TYPE it is heard on.
    pub phy: u32,
    pub auth: u32,
    pub cipher: u32,
    /// The network's pass-phrase ("" for an open network).
    pub passphrase: &'static str,
    /// Its PSK (Annex J.4.1: PBKDF2 of the pass-phrase and SSID), hex:
    /// what a profile's network key must be to join it (checked against
    /// `kernel/wpa`'s PBKDF2 by `the_scripted_psks_are_the_pass_phrases`).
    pub psk: &'static str,
    /// The network's gateway (its /24 is the network's), which answers
    /// ICMP echo requests (`air`).
    pub gateway: [u8; 4],
    /// Whether the network routes beyond its /24 (an isolated network's
    /// gateway answers only for itself).
    pub uplink: bool,
}

impl Bss {
    /// WLAN_BSS_ENTRY's uLinkQuality and WLAN_AVAILABLE_NETWORK's
    /// wlanSignalQuality: Microsoft documents 0 as -100 dBm, 100 as
    /// -50 dBm and the values between by linear interpolation.
    pub fn quality(&self) -> u32 {
        (2 * (self.rssi + 100)).clamp(0, 100) as u32
    }

    fn security(&self) -> bool {
        self.auth != AUTH_OPEN || self.cipher != CIPHER_NONE
    }

    fn five_ghz(&self) -> bool {
        self.freq_khz > 4_000_000
    }

    /// The Supported Rates element's rates (500 kb/s, the top bit a basic
    /// rate): 802.11b's and g's on 2.4 GHz, a's on 5 GHz.
    fn rates(&self) -> &'static [u8] {
        if self.five_ghz() {
            &[0x8c, 0x12, 0x98, 0x24, 0xb0, 0x48, 0x60, 0x6c]
        } else {
            &[0x82, 0x84, 0x8b, 0x96, 0x0c, 0x12, 0x18, 0x24]
        }
    }

    /// The beacon's information elements (the simulated AP's, built by
    /// `wpa::ap`, are these; a host test checks it): SSID, Supported Rates, DS
    /// Parameter Set (the channel) and, secured, the RSN element (CCMP-128
    /// group and pairwise, AKM PSK or SAE; SAE with MFP required).
    #[cfg(test)]
    fn ies(&self, out: &mut [u8]) -> usize {
        let mut n = 0;
        let mut put = |bytes: &[u8]| {
            out[n..n + bytes.len()].copy_from_slice(bytes);
            n += bytes.len();
        };
        put(&[0, self.ssid.len() as u8]);
        put(self.ssid);
        put(&[1, self.rates().len() as u8]);
        put(self.rates());
        put(&[3, 1, self.channel as u8]);
        if self.security() {
            let akm = if self.auth == AUTH_WPA3_SAE { 8 } else { 2 };
            let caps = if self.auth == AUTH_WPA3_SAE { 0xc0 } else { 0 };
            put(&[48, 20, 1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, 4, 1, 0]);
            put(&[0x00, 0x0f, 0xac, akm, caps, 0]);
        }
        n
    }

    /// Whether a profile is for this network: its SSID, and the
    /// authentication the network uses.
    fn takes(&self, p: &Profile) -> bool {
        self.ssid == p.ssid() && self.auth == p.auth.algorithm()
    }
}

/// The IEs' room: an SSID's, eight rates', the channel's and an RSNE's.
#[cfg(test)]
const IES_MAX: usize = 2 + 32 + 2 + 8 + 3 + 22;

/// One wireless interface: what it is and what it hears (its profiles
/// and connection are `Iface`'s).
pub struct Adapter {
    pub guid: [u8; 16],
    /// The station's MAC address on the air.
    pub mac: [u8; 6],
    pub description: &'static str,
    /// DOT11_PHY_TYPE of each phy, by index.
    pub phys: &'static [u32],
    pub bsses: &'static [Bss],
    /// The profiles a fresh machine has (their XML, the key in
    /// plaintext): put in the store the first time the interface is
    /// used.
    pub seed: &'static [&'static str],
}

/// The simulated adapter (`wlan=sim`). The GUID's first field spells
/// "gala"; the BSSIDs are locally administered addresses.
pub static SIM: Adapter = Adapter {
    guid: [
        0x61, 0x6c, 0x61, 0x67, 0x57, 0x00, 0x69, 0x46, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x01,
    ],
    mac: [0x02, 0x67, 0x61, 0x6c, 0x61, 0x10],
    description: "gala simulated Wi-Fi adapter",
    phys: &[PHY_OFDM, PHY_HRDSSS, PHY_ERP, PHY_HT, PHY_VHT],
    bsses: &[
        Bss {
            ssid: b"gala-wpa2",
            bssid: [0x02, 0x67, 0x61, 0x6c, 0x61, 0x01],
            channel: 6,
            freq_khz: 2_437_000,
            rssi: -55,
            phy: PHY_HT,
            auth: AUTH_RSNA_PSK,
            cipher: CIPHER_CCMP,
            passphrase: "gala-wpa2-passphrase",
            psk: "33caf6f96899ed2f5c19b1b21b68f1a46fe8e94bb957a85f9eb933a10ac5c0c8",
            gateway: [192, 168, 2, 1],
            uplink: true,
        },
        Bss {
            ssid: b"gala-wpa3",
            bssid: [0x02, 0x67, 0x61, 0x6c, 0x61, 0x02],
            channel: 36,
            freq_khz: 5_180_000,
            rssi: -67,
            phy: PHY_VHT,
            auth: AUTH_WPA3_SAE,
            cipher: CIPHER_CCMP,
            passphrase: "gala-wpa3-passphrase",
            psk: "",
            gateway: [192, 168, 3, 1],
            uplink: true,
        },
        Bss {
            ssid: b"gala-open",
            bssid: [0x02, 0x67, 0x61, 0x6c, 0x61, 0x03],
            channel: 11,
            freq_khz: 2_462_000,
            rssi: -74,
            phy: PHY_HT,
            auth: AUTH_OPEN,
            cipher: CIPHER_NONE,
            passphrase: "",
            psk: "",
            // A guest network that reaches nothing beyond its gateway.
            gateway: [192, 168, 4, 1],
            uplink: false,
        },
    ],
    seed: &[SEED_WPA2],
};

/// The profile a fresh machine has: "gala-wpa2", all-user, automatic,
/// with the network's pass-phrase.
const SEED_WPA2: &str = "<?xml version=\"1.0\"?><WLANProfile \
    xmlns=\"http://www.microsoft.com/networking/WLAN/profile/v1\"><name>gala-wpa2</name>\
    <SSIDConfig><SSID><name>gala-wpa2</name></SSID></SSIDConfig>\
    <connectionType>ESS</connectionType><connectionMode>auto</connectionMode><MSM><security>\
    <authEncryption><authentication>WPA2PSK</authentication><encryption>AES</encryption>\
    <useOneX>false</useOneX></authEncryption><sharedKey><keyType>passPhrase</keyType>\
    <protected>false</protected><keyMaterial>gala-wpa2-passphrase</keyMaterial></sharedKey>\
    </security></MSM></WLANProfile>";

static SIMULATED: AtomicBool = AtomicBool::new(false);

/// `wlan=<mode>`: `sim` gives the simulated adapter, `off` (the default)
/// none. False for a mode there is not.
pub fn configure(mode: &str) -> bool {
    match mode {
        "sim" => SIMULATED.store(true, Ordering::SeqCst),
        "off" => SIMULATED.store(false, Ordering::SeqCst),
        _ => return false,
    }
    log!(info, "wlan: {mode} ({} interface)", if mode == "sim" { 1 } else { 0 });
    true
}

/// Whether there is a wireless interface (the shell's network icon is
/// for one).
pub fn has_adapter() -> bool {
    !adapters().is_empty()
}

/// The interfaces there are.
fn adapters() -> &'static [Adapter] {
    if SIMULATED.load(Ordering::SeqCst) { core::slice::from_ref(&SIM) } else { &[] }
}

fn adapter(guid: &[u8; 16]) -> Result<&'static Adapter, NtStatus> {
    adapters().iter().find(|a| &a.guid == guid).ok_or(NtStatus::NOT_FOUND)
}

// ---------------------------------------------------------------- the connection

/// A connection, or an attempt at one: what its notifications and
/// WLAN_CONNECTION_ATTRIBUTES say.
pub struct Attempt {
    /// WLAN_CONNECTION_MODE: profile, temporary profile or auto.
    pub mode: u32,
    /// The profile's name.
    pub profile: Vec<u16>,
    pub ssid: [u8; 32],
    pub ssid_len: usize,
    pub secured: bool,
    /// The BSS (an index in the adapter's) and the phy it is on; None
    /// for an attempt that found no network.
    pub bss: Option<(usize, u32)>,
    /// The association on the simulated air, its keys installed at both
    /// ends: there once the join succeeded (`air`).
    pub assoc: Option<Box<air::Assoc>>,
}

impl Attempt {
    fn ssid(&self) -> &[u8] {
        &self.ssid[..self.ssid_len]
    }
}

/// The interface's connection.
pub enum Link {
    Disconnected,
    /// An attempt under way: at tick `due` it is connected (`ok`) or has
    /// failed, and its end is notified then.
    Connecting {
        due: u64,
        ok: bool,
        attempt: Attempt,
    },
    Connected(Attempt),
}

/// What changes on an interface: its saved profiles, in preference order,
/// and its connection.
pub struct Iface {
    pub profiles: Vec<Profile>,
    pub link: Link,
    /// The BSSes the last scan heard (Beacons and Probe Responses, as
    /// the MLME read them): what the lists and connections go by.
    pub heard: Vec<mlme::Bss>,
}

impl Iface {
    const fn new() -> Iface {
        Iface { profiles: Vec::new(), link: Link::Disconnected, heard: Vec::new() }
    }

    fn heard(&self, bssid: &[u8; 6]) -> Option<&mlme::Bss> {
        self.heard.iter().find(|h| &h.bssid == bssid)
    }

    /// Moves an attempt whose time has come to its end.
    pub fn settle(&mut self, now: u64) {
        if let Link::Connecting { due, ok, .. } = self.link
            && now >= due
        {
            let Link::Connecting { attempt, .. } =
                core::mem::replace(&mut self.link, Link::Disconnected)
            else {
                return;
            };
            if ok {
                self.link = Link::Connected(attempt);
            }
        }
    }

    fn profile(&self, name: &[u16]) -> Option<usize> {
        self.profiles.iter().position(|p| p.name == name)
    }
}

/// An adapter with its interface's state: what the queries and lists
/// answer from.
pub struct View<'a> {
    pub a: &'static Adapter,
    pub i: &'a Iface,
}

// ---------------------------------------------------------------- the structures

fn put(out: &mut [u8], at: usize, v: &[u8]) {
    out[at..at + v.len()].copy_from_slice(v);
}

fn put32(out: &mut [u8], at: usize, v: u32) {
    put(out, at, &v.to_le_bytes());
}

/// An ASCII string into a WCHAR array of 256.
fn put_wide(out: &mut [u8], at: usize, text: &str) {
    for (i, b) in text.bytes().take(255).enumerate() {
        put(out, at + 2 * i, &u16::from(b).to_le_bytes());
    }
}

/// UTF-16 into a WCHAR array of 256 (at most 255 and the NUL).
fn put_units(out: &mut [u8], at: usize, units: &[u16]) {
    for (i, c) in units.iter().take(255).enumerate() {
        put(out, at + 2 * i, &c.to_le_bytes());
    }
}

/// A DOT11_SSID (length, 32 bytes).
fn put_ssid(out: &mut [u8], at: usize, ssid: &[u8]) {
    put32(out, at, ssid.len() as u32);
    put(out, at + 4, ssid);
}

pub fn zeroed(len: usize) -> Result<Vec<u8>, NtStatus> {
    let mut v = Vec::new();
    v.try_reserve_exact(len).map_err(|_| NtStatus::NO_MEMORY)?;
    v.resize(len, 0);
    Ok(v)
}

/// WLAN_INTERFACE_INFO_LIST: count, index 0, then per interface its GUID,
/// description and state.
pub fn interface_list(list: &[View<'_>]) -> Result<Vec<u8>, NtStatus> {
    let mut out = zeroed(8 + list.len() * INTERFACE_INFO)?;
    put32(&mut out, 0, list.len() as u32);
    for (i, v) in list.iter().enumerate() {
        let e = 8 + i * INTERFACE_INFO;
        put(&mut out, e, &v.a.guid);
        put_wide(&mut out, e + 16, v.a.description);
        put32(&mut out, e + 528, v.state());
    }
    Ok(out)
}

impl View<'_> {
    fn state(&self) -> u32 {
        match self.i.link {
            Link::Connected(_) => STATE_CONNECTED,
            Link::Connecting { .. } => STATE_ASSOCIATING,
            Link::Disconnected => STATE_DISCONNECTED,
        }
    }

    fn connection(&self) -> Option<(&Bss, u32, &Attempt)> {
        match &self.i.link {
            Link::Connected(at) => at.bss.map(|(b, phy)| (&self.a.bsses[b], phy, at)),
            _ => None,
        }
    }

    /// WlanQueryInterface's answer: the value type, then the data.
    /// STATUS_NOT_SUPPORTED for an opcode there is no answer to (an
    /// unknown one: ERROR_NOT_SUPPORTED as Windows answers, measured;
    /// a known one gala does not answer yet is the ledger's too),
    /// STATUS_INVALID_DEVICE_STATE for the connection's own opcodes while
    /// there is none (ERROR_INVALID_STATE).
    pub fn query(&self, opcode: u32) -> Result<(u32, Vec<u8>), NtStatus> {
        let dword = |vt: u32, v: u32| -> Result<(u32, Vec<u8>), NtStatus> {
            let mut out = zeroed(4)?;
            put32(&mut out, 0, v);
            Ok((vt, out))
        };
        match opcode {
            OP_AUTOCONF_ENABLED | OP_BACKGROUND_SCAN_ENABLED => dword(VT_SET_BY_USER, 1),
            OP_MEDIA_STREAMING_MODE => dword(VT_SET_BY_USER, 0),
            OP_BSS_TYPE => dword(VT_SET_BY_USER, BSS_ANY),
            OP_INTERFACE_STATE => dword(VT_QUERY_ONLY, self.state()),
            OP_CURRENT_OPERATION_MODE => dword(VT_SET_BY_USER, OPERATION_MODE_EXTENSIBLE_STATION),
            OP_RADIO_STATE => {
                // WLAN_RADIO_STATE: the phys, each {index, software,
                // hardware}.
                let mut out = zeroed(RADIO_STATE)?;
                put32(&mut out, 0, self.a.phys.len() as u32);
                for i in 0..self.a.phys.len() {
                    put32(&mut out, 4 + i * 12, i as u32);
                    put32(&mut out, 8 + i * 12, RADIO_ON);
                    put32(&mut out, 12 + i * 12, RADIO_ON);
                }
                Ok((VT_SET_BY_USER, out))
            }
            OP_CURRENT_CONNECTION => {
                let (bss, phy_index, at) =
                    self.connection().ok_or(NtStatus::INVALID_DEVICE_STATE)?;
                let mut out = zeroed(CONNECTION_ATTRIBUTES)?;
                put32(&mut out, 0, STATE_CONNECTED);
                put32(&mut out, 4, at.mode);
                put_units(&mut out, 8, &at.profile);
                put_ssid(&mut out, 520, bss.ssid);
                put32(&mut out, 556, BSS_INFRASTRUCTURE);
                put(&mut out, 560, &bss.bssid);
                put32(&mut out, 568, bss.phy);
                put32(&mut out, 572, phy_index);
                put32(&mut out, 576, bss.quality());
                // Rates, kb/s: MCS 15 at 20 MHz with a short guard
                // interval (n), MCS 9 at 80 MHz (ac).
                let rate = if bss.phy == PHY_VHT { 866_700 } else { 144_400 };
                put32(&mut out, 580, rate);
                put32(&mut out, 584, rate);
                put32(&mut out, 588, u32::from(bss.security()));
                put32(&mut out, 592, 0);
                put32(&mut out, 596, bss.auth);
                put32(&mut out, 600, bss.cipher);
                Ok((VT_QUERY_ONLY, out))
            }
            OP_CHANNEL_NUMBER => {
                let (bss, _, _) = self.connection().ok_or(NtStatus::INVALID_DEVICE_STATE)?;
                dword(VT_QUERY_ONLY, bss.channel)
            }
            OP_RSSI => {
                let (bss, _, _) = self.connection().ok_or(NtStatus::INVALID_DEVICE_STATE)?;
                dword(VT_QUERY_ONLY, bss.rssi as u32)
            }
            9..=11 | 13..=18 | OP_STATISTICS => {
                super::ledger::record("wlanapi.dll!WlanQueryInterface", "opcode", opcode.into());
                Err(NtStatus::NOT_SUPPORTED)
            }
            _ => Err(NtStatus::NOT_SUPPORTED),
        }
    }

    /// The networks heard: each distinct (SSID, BSS type) with its
    /// BSSes.
    fn networks(&self) -> impl Iterator<Item = (usize, &'static Bss)> + '_ {
        let bsses = self.a.bsses;
        let heard = |b: &Bss| self.i.heard(&b.bssid).is_some();
        bsses.iter().enumerate().filter(move |&(i, b)| {
            heard(b) && !bsses[..i].iter().any(|o| o.ssid == b.ssid && heard(o))
        })
    }

    /// WLAN_AVAILABLE_NETWORK_LIST. A network with saved profiles is
    /// listed once per profile (its name, HAS_PROFILE, and CONNECTED for
    /// the one connected), then every network once more with no profile
    /// and neither flag: what Windows answered with flags 0 (measured,
    /// `wlan_test`). No ad hoc or hidden-network profiles are saved, so
    /// the flags that would add them add nothing.
    pub fn available_networks(&self) -> Result<Vec<u8>, NtStatus> {
        let profiled: usize = self
            .networks()
            .map(|(_, b)| self.i.profiles.iter().filter(|p| b.takes(p)).count())
            .sum();
        let count = profiled + self.networks().count();
        let mut out = zeroed(8 + count * AVAILABLE_NETWORK)?;
        put32(&mut out, 0, count as u32);
        let connected = self.connection().map(|(b, _, at)| (b.ssid, &at.profile[..]));
        let mut k = 0;
        let mut entry = |out: &mut [u8], bss: &Bss, profile: Option<&Profile>| {
            let e = 8 + k * AVAILABLE_NETWORK;
            k += 1;
            if let Some(p) = profile {
                put_units(out, e, &p.name);
            }
            put_ssid(out, e + 512, bss.ssid);
            put32(out, e + 548, BSS_INFRASTRUCTURE);
            let same = self
                .a
                .bsses
                .iter()
                .filter(|o| o.ssid == bss.ssid && self.i.heard(&o.bssid).is_some());
            put32(out, e + 552, same.clone().count() as u32);
            put32(out, e + 556, 1);
            put32(out, e + 564, 1);
            put32(out, e + 568, bss.phy);
            put32(out, e + 604, same.map(Bss::quality).max().unwrap_or(0));
            put32(out, e + 608, u32::from(bss.security()));
            put32(out, e + 612, bss.auth);
            put32(out, e + 616, bss.cipher);
            let mut flags = 0;
            if let Some(p) = profile {
                flags |= NETWORK_HAS_PROFILE;
                if connected == Some((bss.ssid, &p.name[..])) {
                    flags |= NETWORK_CONNECTED;
                }
            }
            put32(out, e + 620, flags);
        };
        for (_, bss) in self.networks() {
            for p in self.i.profiles.iter().filter(|p| bss.takes(p)) {
                entry(&mut out, bss, Some(p));
            }
        }
        for (_, bss) in self.networks() {
            entry(&mut out, bss, None);
        }
        Ok(out)
    }

    /// WLAN_PROFILE_INFO_LIST: names and flags.
    pub fn profile_list(&self) -> Result<Vec<u8>, NtStatus> {
        let n = self.i.profiles.len();
        let mut out = zeroed(8 + n * PROFILE_INFO)?;
        put32(&mut out, 0, n as u32);
        for (k, p) in self.i.profiles.iter().enumerate() {
            let e = 8 + k * PROFILE_INFO;
            put_units(&mut out, e, &p.name);
            put32(&mut out, e + 512, p.flags);
        }
        Ok(out)
    }
}

impl Adapter {
    /// WLAN_BSS_LIST: the BSSes `filter` keeps, the IEs of each after all
    /// the entries (ulIeOffset is from the entry's start). `tsf_us` is
    /// the time the beacons were heard by the APs' clocks (they started
    /// with the adapter), `host_time` by the system's (100 ns).
    pub fn bss_list(
        &self,
        heard: &[mlme::Bss],
        filter: impl Fn(&Bss) -> bool,
        tsf_us: u64,
        host_time: u64,
    ) -> Result<Vec<u8>, NtStatus> {
        let list = || {
            self.bsses
                .iter()
                .filter(|b| filter(b))
                .filter_map(|b| heard.iter().find(|h| h.bssid == b.bssid).map(|h| (b, h)))
        };
        let n = list().count();
        let ie_total: usize = list().map(|(_, h)| h.ies().len()).sum();
        let total = 8 + n * BSS_ENTRY + ie_total;
        let mut out = zeroed(total)?;
        put32(&mut out, 0, total as u32);
        put32(&mut out, 4, n as u32);
        let mut ie_at = 8 + n * BSS_ENTRY;
        for (k, (bss, h)) in list().enumerate() {
            let e = 8 + k * BSS_ENTRY;
            put_ssid(&mut out, e, bss.ssid);
            let phy_id = self.phys.iter().position(|&p| p == bss.phy).unwrap_or(0);
            put32(&mut out, e + 36, phy_id as u32);
            put(&mut out, e + 40, &bss.bssid);
            put32(&mut out, e + 48, BSS_INFRASTRUCTURE);
            put32(&mut out, e + 52, bss.phy);
            put32(&mut out, e + 56, bss.rssi as u32);
            put32(&mut out, e + 60, bss.quality());
            out[e + 64] = 1;
            // 100 TU, the beacon interval access points default to.
            put(&mut out, e + 66, &h.interval.to_le_bytes());
            put(&mut out, e + 72, &tsf_us.to_le_bytes());
            put(&mut out, e + 80, &host_time.to_le_bytes());
            put(&mut out, e + 88, &h.capability.to_le_bytes());
            put32(&mut out, e + 92, bss.freq_khz);
            // WLAN_RATE_SET: the rates in 500 kb/s, 0x8000 a basic one.
            let rates = bss.rates();
            put32(&mut out, e + 96, (rates.len() * 2) as u32);
            for (r, &rate) in rates.iter().enumerate() {
                let v = u16::from(rate & 0x7f) | if rate & 0x80 != 0 { 0x8000 } else { 0 };
                put(&mut out, e + 100 + 2 * r, &v.to_le_bytes());
            }
            let len = h.ies().len();
            put(&mut out, ie_at, h.ies());
            put32(&mut out, e + 352, (ie_at - e) as u32);
            put32(&mut out, e + 356, len as u32);
            ie_at += len;
        }
        Ok(out)
    }

    /// The BSS a profile connects to: the strongest of its network's
    /// the last scan heard (within `bssids`, if any are given), the phy
    /// index it is on, and what was heard of it.
    fn pick(
        &self,
        heard: &[mlme::Bss],
        p: &Profile,
        bssids: &[[u8; 6]],
    ) -> Option<(usize, u32, mlme::Bss)> {
        let (i, h) = self
            .bsses
            .iter()
            .enumerate()
            .filter(|(_, b)| b.takes(p) && (bssids.is_empty() || bssids.contains(&b.bssid)))
            .filter_map(|(i, b)| Some((i, heard.iter().find(|h| h.bssid == b.bssid)?)))
            .max_by_key(|(i, _)| self.bsses[*i].rssi)?;
        let phy = self.phys.iter().position(|&x| x == self.bsses[i].phy).unwrap_or(0);
        Some((i, phy as u32, h.clone()))
    }

    /// Autoconfig: the first profile, in preference order, set to connect
    /// automatically whose network is in range and joins (each over the
    /// air, outside the locks).
    fn autoconnect(
        &'static self,
        heard: &[mlme::Bss],
        profiles: &[Profile],
        machine: &[u8; 32],
    ) -> Option<Attempt> {
        profiles.iter().filter(|p| !p.manual).find_map(|p| {
            let chosen = self.pick(heard, p, &[])?;
            let bss = Some((chosen.0, chosen.1));
            let joined = try_join(self, Some(chosen), p, machine, 0, 0).ok()?;
            let mut at = attempt(CONNECTION_MODE_AUTO, p, bss).ok()?;
            at.assoc = Some(joined.assoc?);
            Some(at)
        })
    }
}

/// The attempt a profile makes.
fn attempt(mode: u32, p: &Profile, bss: Option<(usize, u32)>) -> Result<Attempt, NtStatus> {
    let mut profile = Vec::new();
    profile.try_extend_from_slice(&p.name).map_err(|_| NtStatus::NO_MEMORY)?;
    Ok(Attempt {
        mode,
        profile,
        ssid: p.ssid,
        ssid_len: p.ssid_len,
        secured: p.auth != Auth::Open,
        bss,
        assoc: None,
    })
}

/// The station's secret for a profile, its key opened (WLAN_REASON_CODE
/// when there is none to use): an open network's none, a pass-phrase, or
/// the PSK a 64-hex-digit network key is.
fn credential(p: &Profile, machine: &[u8; 32]) -> Result<Credential, u32> {
    if p.auth == Auth::Open {
        return Ok(Credential::open());
    }
    let key = p.key.as_ref().ok_or(REASON_MSMSEC_UI_REQUEST_FAILURE)?;
    let mut plain = [0u8; profile::KEY_MAX];
    // A seal that does not open (another machine's key) is a key that is
    // not the network's.
    let n = profile::open(machine, &key.sealed, &mut plain)
        .ok_or(REASON_MSMSEC_PSK_MISMATCH_SUSPECTED)?;
    let cred = if key.network_key {
        let units: [u16; 64] = core::array::from_fn(|i| u16::from(plain[i]));
        let mut psk = [0u8; 32];
        let c = (n == 64 && profile::hex_decode(&units, &mut psk) == Some(32))
            .then(|| Credential::psk(&psk))
            .ok_or(REASON_MSMSEC_KEY_FORMAT);
        psk.zeroize();
        c
    } else {
        Credential::passphrase(&plain[..n]).map_err(|_| REASON_MSMSEC_KEY_FORMAT)
    };
    plain.zeroize();
    cred
}

/// The WLAN_REASON_CODE (wlanapi.h) a join's failure is reported with:
/// the MSM's for the 802.11 exchanges (authentication, association), the
/// security module's (MSMSEC) for the 4-way handshake. Not measured on
/// Windows: chosen from the codes' documented names.
pub fn failure_reason(f: &Failure) -> u32 {
    use wpa::Reject;
    use wpa::sae::SaeReject;
    match f {
        Failure::UnsupportedSecurity => REASON_UNSUPPORTED_SECURITY_SET,
        Failure::NoCredential => REASON_MSMSEC_UI_REQUEST_FAILURE,
        Failure::Credential(_) => REASON_MSMSEC_KEY_FORMAT,
        Failure::AuthTimeout | Failure::AssocTimeout | Failure::SaeTimeout => {
            REASON_ASSOCIATION_TIMEOUT
        }
        Failure::AuthRefused(_)
        | Failure::AssocRefused(_)
        | Failure::Deauthenticated(_)
        | Failure::Config(_) => REASON_ASSOCIATION_FAILURE,
        // SAE's confirm not verifying is its wrong password.
        Failure::Sae(SaeReject::ConfirmMismatch) => REASON_MSMSEC_PSK_MISMATCH_SUSPECTED,
        Failure::Sae(_) => REASON_PRE_SECURITY_FAILURE,
        Failure::KeyStartTimeout => REASON_MSMSEC_KEY_START_TIMEOUT,
        Failure::PskMismatchSuspected => REASON_MSMSEC_PSK_MISMATCH_SUSPECTED,
        Failure::Handshake(Reject::RsneMismatch) => REASON_MSMSEC_PR_IE_MATCHING,
        Failure::Handshake(Reject::PairwiseCipher) => REASON_MSMSEC_SEC_IE_MATCHING,
        Failure::Handshake(Reject::NoGtk) => REASON_MSMSEC_M3_MISSING_GRP_KEY,
        Failure::Handshake(_) => REASON_SECURITY_FAILURE,
    }
}

/// A join's outcome: the association, or the reason it failed; the
/// virtual milliseconds the exchange took on the air.
struct Outcome {
    assoc: Option<Box<air::Assoc>>,
    reason: u32,
    ms: u64,
}

/// Joins `chosen` (none: the network is not in range) with profile `p`'s
/// key, over the air, outside the locks. A failure is told as a `wifi:`
/// line and an `assoc_failed` event, with the MLME's reason and the
/// WLAN_REASON_CODE it maps to.
fn try_join(
    a: &'static Adapter,
    chosen: Option<(usize, u32, mlme::Bss)>,
    p: &Profile,
    machine: &[u8; 32],
    session: u32,
    pid: u64,
) -> Result<Outcome, NtStatus> {
    let Some((b, _, heard)) = chosen else {
        return Ok(Outcome { assoc: None, reason: REASON_NETWORK_NOT_AVAILABLE, ms: 0 });
    };
    let bss = &a.bsses[b];
    let failed = |why: &str, reason: u32| {
        log!(
            info,
            "wifi: association with {} ({}) failed: {why} (reason {reason:#x}: {})",
            SsidText(bss.ssid),
            MacText(&bss.bssid),
            reason_name(reason)
        );
        event("assoc_failed", session, pid, format_args!(r#","why":"{why}","reason":{reason}"#));
    };
    let cred = match credential(p, machine) {
        Ok(c) => c,
        Err(reason) => {
            failed("the profile's key cannot be used", reason);
            return Ok(Outcome { assoc: None, reason, ms: 0 });
        }
    };
    let joined = air::join(a, b, &heard, cred)?;
    match joined.assoc {
        Some(assoc) => {
            log!(
                info,
                "wlan: mlme: joined {} ({}): AID {}, {}{} frames, {} ms on the air",
                SsidText(bss.ssid),
                MacText(&bss.bssid),
                joined.t.aid,
                if joined.t.mfp { "MFP in use, " } else { "" },
                joined.frames,
                joined.ms
            );
            Ok(Outcome { assoc: Some(assoc), reason: REASON_SUCCESS, ms: joined.ms })
        }
        None => {
            let f = joined.t.failure.unwrap_or(Failure::AssocTimeout);
            let reason = failure_reason(&f);
            failed(f.reason(), reason);
            if let Some(code) = joined.t.ap_deauth {
                log!(
                    info,
                    "wifi: the access point deauthenticated the station: reason {code} ({})",
                    wpa::frame::reason_text(code)
                );
            }
            Ok(Outcome { assoc: None, reason, ms: joined.ms })
        }
    }
}

fn guid_of(input: &[u8]) -> Result<[u8; 16], NtStatus> {
    input.get(..16).and_then(|g| g.try_into().ok()).ok_or(NtStatus::INVALID_PARAMETER)
}

fn u32_of(input: &[u8], at: usize) -> Result<u32, NtStatus> {
    input
        .get(at..at + 4)
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
        .ok_or(NtStatus::INVALID_PARAMETER)
}

/// A counted UTF-16 string at `at` (its length in units, then the
/// units): the units and where it ends.
fn units_of(input: &[u8], at: usize, max: usize) -> Result<(Vec<u16>, usize), NtStatus> {
    let n = u32_of(input, at)? as usize;
    if n > max {
        return Err(NtStatus::INVALID_PARAMETER);
    }
    let bytes = input.get(at + 4..at + 4 + 2 * n).ok_or(NtStatus::INVALID_PARAMETER)?;
    let mut v = Vec::new();
    v.try_reserve_exact(n).map_err(|_| NtStatus::NO_MEMORY)?;
    for pair in bytes.chunks_exact(2) {
        let _ = v.try_push(u16::from_le_bytes([pair[0], pair[1]]));
    }
    Ok((v, at + 4 + 2 * n))
}

/// The name of a status a request here fails with, for the log.
fn status_name(status: NtStatus) -> &'static str {
    match status {
        NtStatus::NOT_FOUND => " (STATUS_NOT_FOUND: no such interface or profile)",
        NtStatus::NOT_SUPPORTED => " (STATUS_NOT_SUPPORTED: no answer to that opcode)",
        NtStatus::INVALID_DEVICE_STATE => " (STATUS_INVALID_DEVICE_STATE: not connected)",
        NtStatus::INVALID_PARAMETER => " (STATUS_INVALID_PARAMETER)",
        NtStatus::NO_MEMORY => " (STATUS_NO_MEMORY)",
        _ => "",
    }
}

/// What a reason code is, for the log.
fn reason_name(reason: u32) -> &'static str {
    match reason {
        REASON_SUCCESS => "success",
        REASON_NETWORK_NOT_AVAILABLE => "the network is not in range",
        REASON_PROFILE_CHANGED_OR_DELETED => "its profile was changed or deleted",
        REASON_USER_CANCELLED => "cancelled by another request",
        REASON_UNSUPPORTED_SECURITY_SET => "the network's security is not supported",
        REASON_ASSOCIATION_FAILURE => "the access point refused the station",
        REASON_ASSOCIATION_TIMEOUT => "the access point did not answer",
        REASON_PRE_SECURITY_FAILURE => "SAE failed",
        REASON_SECURITY_FAILURE => "the 4-way handshake failed",
        REASON_MSMSEC_UI_REQUEST_FAILURE => "the profile has no key",
        REASON_MSMSEC_KEY_START_TIMEOUT => "the 4-way handshake did not start",
        REASON_MSMSEC_M3_MISSING_GRP_KEY => "message 3 had no group key",
        REASON_MSMSEC_PR_IE_MATCHING => "message 3's RSNE is not the beacon's",
        REASON_MSMSEC_SEC_IE_MATCHING => "message 3's second RSNE is not usable",
        REASON_MSMSEC_KEY_FORMAT => "the key is not a pass-phrase or PSK",
        REASON_MSMSEC_PSK_MISMATCH_SUSPECTED => "the key is not the network's",
        _ => "a profile the schema refuses",
    }
}

/// `{a1b2c3d4-...}` of a GUID's bytes, for the log.
pub struct GuidText<'a>(pub &'a [u8; 16]);

impl core::fmt::Display for GuidText<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let g = self.0;
        let d1 = u32::from_le_bytes([g[0], g[1], g[2], g[3]]);
        let d2 = u16::from_le_bytes([g[4], g[5]]);
        let d3 = u16::from_le_bytes([g[6], g[7]]);
        write!(f, "{{{d1:08x}-{d2:04x}-{d3:04x}-{:02x}{:02x}-", g[8], g[9])?;
        for b in &g[10..] {
            write!(f, "{b:02x}")?;
        }
        f.write_str("}")
    }
}

/// UTF-16 (a profile's name) for the log, quoted; what is not a
/// character as U+FFFD.
pub struct Wide<'a>(pub &'a [u16]);

impl core::fmt::Display for Wide<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("\"")?;
        for c in char::decode_utf16(self.0.iter().copied()) {
            let c = c.unwrap_or(char::REPLACEMENT_CHARACTER);
            if c == '"' || c.is_control() {
                write!(f, "\\u{{{:x}}}", c as u32)?;
            } else {
                write!(f, "{c}")?;
            }
        }
        f.write_str("\"")
    }
}

/// An SSID's octets for the log, quoted, what is not printable ASCII as
/// `\xNN`.
pub struct SsidText<'a>(pub &'a [u8]);

impl core::fmt::Display for SsidText<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("\"")?;
        for &b in self.0 {
            if (0x20..0x7f).contains(&b) && b != b'"' && b != b'\\' {
                write!(f, "{}", b as char)?;
            } else {
                write!(f, "\\x{b:02x}")?;
            }
        }
        f.write_str("\"")
    }
}

/// A MAC address (a BSSID) for the log.
pub struct MacText<'a>(pub &'a [u8; 6]);

impl core::fmt::Display for MacText<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let m = self.0;
        write!(f, "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}", m[0], m[1], m[2], m[3], m[4], m[5])
    }
}

// ---------------------------------------------------------------- sessions

/// One notification: due at a tick, for a source, with its code, the
/// interface and up to NOTE_DATA_MAX bytes of data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Note {
    pub due: u64,
    pub source: u32,
    pub code: u32,
    pub guid: [u8; 16],
    pub data_len: u32,
    pub data: [u8; NOTE_DATA_MAX],
}

/// IOCTL_WAIT's answer: source, code, GUID, data size, data.
pub const NOTE_LEN: usize = 28 + NOTE_DATA_MAX;

impl Note {
    pub fn encode(&self) -> [u8; NOTE_LEN] {
        let mut out = [0u8; NOTE_LEN];
        put32(&mut out, 0, self.source);
        put32(&mut out, 4, self.code);
        put(&mut out, 8, &self.guid);
        put32(&mut out, 24, self.data_len);
        put(&mut out, 28, &self.data);
        out
    }
}

/// A session's notifications: what it is registered for and what is
/// queued, in due order (equal due ticks in the order queued). Its room
/// is reserved when the session opens, so queuing a notification never
/// allocates: a scan's end cannot be lost to a full heap, only to a
/// queue a client let fill (counted in `dropped`).
pub struct Queue {
    pub sources: u32,
    notes: Vec<Note>,
    /// Notifications dropped because the queue was full.
    pub dropped: u64,
}

/// What `Queue::take` found.
#[derive(Debug, PartialEq, Eq)]
// A note (600 bytes) is moved out once per notification, on the stack:
// boxing it would make taking one an allocation that can fail.
#[allow(clippy::large_enum_variant)]
pub enum Take {
    /// A notification due now.
    Due(Note),
    /// None yet: the tick the next is due at, if any.
    Wait(Option<u64>),
    /// Registered for nothing: the waiter is let go.
    Stopped,
}

impl Queue {
    /// An empty queue registered for nothing, with room for QUEUE_MAX.
    pub fn with_room() -> Result<Queue, NtStatus> {
        let mut notes = Vec::new();
        notes.try_reserve_exact(QUEUE_MAX).map_err(|_| NtStatus::NO_MEMORY)?;
        Ok(Queue { sources: 0, notes, dropped: 0 })
    }

    /// Queues `note` if the session is registered for its source: Ok(true)
    /// if it did, Ok(false) if not registered, Err when full (counted).
    pub fn push(&mut self, note: Note) -> Result<bool, NtStatus> {
        if self.sources & note.source == 0 {
            return Ok(false);
        }
        if self.notes.len() >= QUEUE_MAX.min(self.notes.capacity()) {
            self.dropped += 1;
            return Err(NtStatus::INSUFFICIENT_RESOURCES);
        }
        let at = self.notes.iter().position(|n| n.due > note.due).unwrap_or(self.notes.len());
        // Within the room reserved: no allocation.
        self.notes.try_push(note).map_err(|_| NtStatus::NO_MEMORY)?;
        self.notes[at..].rotate_right(1);
        Ok(true)
    }

    /// The first notification due at `now`, or how long to wait.
    pub fn take(&mut self, now: u64) -> Take {
        if self.sources == 0 {
            return Take::Stopped;
        }
        match self.notes.first() {
            Some(n) if n.due <= now => Take::Due(self.notes.remove(0)),
            Some(n) => Take::Wait(Some(n.due)),
            None => Take::Wait(None),
        }
    }

    /// Registers for `sources` (0: none, which also drops what is
    /// queued). Gives the previous sources.
    pub fn register(&mut self, sources: u32) -> u32 {
        let previous = self.sources;
        self.sources = sources & WLAN_NOTIFICATION_SOURCE_ALL;
        if self.sources == 0 {
            self.notes.clear();
        }
        // A source no longer registered for keeps nothing queued.
        let kept = self.sources;
        self.notes.retain(|n| n.source & kept != 0);
        previous
    }

    /// The notifications queued.
    pub fn queued(&self) -> usize {
        self.notes.len()
    }

    /// Takes back the queued notifications `f` picks (those of an attempt
    /// that will not end as announced); how many.
    pub fn cancel(&mut self, f: impl Fn(&Note) -> bool) -> usize {
        let before = self.notes.len();
        self.notes.retain(|n| !f(n));
        before - self.notes.len()
    }
}

struct Session {
    id: u32,
    pid: u64,
    queue: Queue,
    /// Set when a notification is queued or the registration changes;
    /// IOCTL_WAIT sleeps on it.
    wake: ObjectRef,
    /// Whether a thread is inside IOCTL_WAIT.
    waiting: bool,
}

struct Table {
    sessions: Vec<Session>,
    /// Sessions opened so far (their ids count up from 1).
    opened: u32,
}

static TABLE: IrqMutex<Table> =
    IrqMutex::named("wlan.sessions", Table { sessions: Vec::new(), opened: 0 });

impl Table {
    fn find(&mut self, id: u32) -> Result<&mut Session, NtStatus> {
        self.sessions.iter_mut().find(|s| s.id == id).ok_or(NtStatus::INVALID_HANDLE)
    }
}

/// One open of the device: a client session.
pub struct File {
    id: u32,
    pub dispatcher: Dispatcher,
}

impl Drop for File {
    fn drop(&mut self) {
        let mut table = TABLE.lock();
        if let Some(i) = table.sessions.iter().position(|s| s.id == self.id) {
            let s = table.sessions.remove(i);
            drop(table);
            log!(
                info,
                "wlan: session {} (pid {}) closed, {} notifications undelivered, {} dropped",
                s.id,
                s.pid,
                s.queue.queued(),
                s.queue.dropped
            );
            event("close", self.id, s.pid, format_args!(""));
        }
    }
}

fn event(what: &str, session: u32, pid: u64, rest: core::fmt::Arguments) {
    crate::events::emit(
        crate::events::Category::Net,
        "wlan",
        format_args!(r#""what":"{what}","session":{session},"pid":{pid}{rest}"#),
    );
}

/// Creates the device.
pub fn init() -> Result<(), NtStatus> {
    let device =
        KObject::with_permanence(ObjectBody::WlanDevice, true).map_err(|_| NtStatus::NO_MEMORY)?;
    *device.security.lock() = Some(super::disk::open_device_descriptor(false)?);
    let mut name = Vec::new();
    for c in DEVICE.encode_utf16() {
        name.try_push(c).map_err(|_| NtStatus::NO_MEMORY)?;
    }
    super::namespace::create(None, &name, device, false, false)?;
    Ok(())
}

/// An open of the device by process `pid`: a new session.
pub fn open(pid: u64) -> Result<ObjectRef, NtStatus> {
    ensure_loaded()?;
    let notify = Event { kind: EventType::Notification, dispatcher: Dispatcher::new(0) };
    let wake = KObject::new(ObjectBody::Event(notify)).map_err(|_| NtStatus::NO_MEMORY)?;
    let queue = Queue::with_room()?;
    let id = {
        let mut table = TABLE.lock();
        if table.sessions.len() >= SESSION_MAX {
            drop(table);
            log!(warn, "wlan: pid {pid}: {SESSION_MAX} sessions open, refused");
            return Err(NtStatus::INSUFFICIENT_RESOURCES);
        }
        table.opened += 1;
        let id = table.opened;
        let session = Session { id, pid, queue, wake, waiting: false };
        table.sessions.try_push(session).map_err(|_| NtStatus::NO_MEMORY)?;
        id
    };
    let file = File { id, dispatcher: Dispatcher::new(1) };
    let object = KObject::new(ObjectBody::WlanFile(file)).map_err(|_| NtStatus::NO_MEMORY)?;
    log!(info, "wlan: session {id} opened by pid {pid} ({} interfaces)", adapters().len());
    event("open", id, pid, format_args!(r#","interfaces":{}"#, adapters().len()));
    Ok(object)
}

fn session_pid(id: u32) -> u64 {
    TABLE.lock().find(id).map_or(0, |s| s.pid)
}

/// IOCTL_ENUM_INTERFACES.
pub fn enum_interfaces(file: &File) -> Result<Vec<u8>, NtStatus> {
    let out = {
        let mut w = WLAN.lock();
        w.iface.settle(super::platform::ticks());
        let views: [View<'_>; 1] = [View { a: &SIM, i: &w.iface }];
        interface_list(&views[..adapters().len()])?
    };
    log!(info, "wlan: session {}: {} interfaces", file.id, adapters().len());
    Ok(out)
}

/// IOCTL_QUERY.
pub fn query(file: &File, input: &[u8]) -> Result<Vec<u8>, NtStatus> {
    let guid = guid_of(input)?;
    let opcode = u32_of(input, 16)?;
    let answer = with_view(&guid, |v| v.query(opcode));
    let pid = session_pid(file.id);
    match &answer {
        Ok((vt, data)) => {
            log!(
                info,
                "wlan: session {} query {} opcode {opcode:#x}: {} bytes, value type {vt}",
                file.id,
                GuidText(&guid),
                data.len()
            );
            event(
                "query",
                file.id,
                pid,
                format_args!(r#","opcode":{opcode},"size":{}"#, data.len()),
            );
        }
        Err(status) => {
            log!(
                info,
                "wlan: session {} query {} opcode {opcode:#x}: status {:#010x}{}",
                file.id,
                GuidText(&guid),
                status.0,
                status_name(*status)
            );
            event(
                "query",
                file.id,
                pid,
                format_args!(r#","opcode":{opcode},"status":{}"#, status.0),
            );
        }
    }
    let (vt, data) = answer?;
    let mut out = zeroed(4 + data.len())?;
    put32(&mut out, 0, vt);
    put(&mut out, 4, &data);
    Ok(out)
}

/// IOCTL_SCAN: the scan of the interface `input` names; its end is
/// notified to every session registered for ACM, SCAN_MS later.
pub fn scan(file: &File, input: &[u8]) -> Result<(), NtStatus> {
    let guid = guid_of(input)?;
    let a = adapter(&guid)?;
    ensure_loaded()?;
    // The scan over the air: each AP's Beacon and its Probe Response to
    // the station's wildcard Probe Request.
    let heard = air::scan(a)?;
    let n = heard.len();
    WLAN.lock().iface.heard = heard;
    let due = super::platform::ticks() + (SCAN_MS * super::platform::TICK_HZ).div_ceil(1000);
    let note = Note {
        due,
        source: WLAN_NOTIFICATION_SOURCE_ACM,
        code: ACM_SCAN_COMPLETE,
        guid,
        data_len: 0,
        data: [0; NOTE_DATA_MAX],
    };
    let (told, full) = notify(&note);
    let pid = session_pid(file.id);
    log!(
        info,
        "wlan: session {} scan {}: {n} BSSes heard, scan_complete in {SCAN_MS} ms to {told} sessions{}",
        file.id,
        GuidText(&guid),
        if full > 0 { " (some queues full: dropped)" } else { "" }
    );
    event("scan", file.id, pid, format_args!(r#","bsses":{n},"told":{told},"full":{full}"#));
    Ok(())
}

/// IOCTL_AVAILABLE.
pub fn available(file: &File, input: &[u8]) -> Result<Vec<u8>, NtStatus> {
    let guid = guid_of(input)?;
    let out = with_view(&guid, |v| v.available_networks())?;
    log!(
        info,
        "wlan: session {} available networks {}: {} entries",
        file.id,
        GuidText(&guid),
        u32_of(&out, 0)?
    );
    Ok(out)
}

/// IOCTL_BSS_LIST: with an SSID, only its BSSes of that type and
/// security; without, every BSS (the type and security ignored, as
/// Microsoft documents for a NULL pDot11Ssid).
pub fn bss_list(file: &File, input: &[u8]) -> Result<Vec<u8>, NtStatus> {
    if input.len() < BSS_INPUT {
        return Err(NtStatus::INVALID_PARAMETER);
    }
    let guid = guid_of(input)?;
    let a = adapter(&guid)?;
    let has_ssid = u32_of(input, 16)? != 0;
    let ssid_len = (u32_of(input, 20)? as usize).min(32);
    let ssid = &input[24..24 + ssid_len];
    let bss_type = u32_of(input, 56)?;
    let security = u32_of(input, 60)? != 0;
    if has_ssid && bss_type != BSS_INFRASTRUCTURE && bss_type != 2 {
        return Err(NtStatus::INVALID_PARAMETER);
    }
    let keep = |b: &Bss| {
        !has_ssid || (b.ssid == ssid && bss_type == BSS_INFRASTRUCTURE && b.security() == security)
    };
    ensure_loaded()?;
    let tsf_us = super::platform::ticks() * 1_000_000 / super::platform::TICK_HZ;
    let out = {
        let w = WLAN.lock();
        a.bss_list(&w.iface.heard, keep, tsf_us, super::platform::system_time())?
    };
    log!(
        info,
        "wlan: session {} bss list {}: {} entries",
        file.id,
        GuidText(&guid),
        u32_of(&out, 4)?
    );
    Ok(out)
}

/// IOCTL_PROFILES.
pub fn profiles(file: &File, input: &[u8]) -> Result<Vec<u8>, NtStatus> {
    let guid = guid_of(input)?;
    let out = with_view(&guid, |v| v.profile_list())?;
    log!(info, "wlan: session {} profiles {}: {}", file.id, GuidText(&guid), u32_of(&out, 0)?);
    Ok(out)
}

/// IOCTL_REGISTER: the sources the session is told about; the previous
/// ones. A thread waiting on it is woken (and let go if now none).
pub fn register(file: &File, input: &[u8]) -> Result<u32, NtStatus> {
    let sources = u32_of(input, 0)?;
    let (previous, pid, wake, waiting) = {
        let mut table = TABLE.lock();
        let s = table.find(file.id)?;
        (s.queue.register(sources), s.pid, s.wake.clone(), s.waiting)
    };
    wait::set_signal(&wake, 1);
    log!(
        info,
        "wlan: session {} notifications {previous:#x} -> {:#x}{}",
        file.id,
        sources & WLAN_NOTIFICATION_SOURCE_ALL,
        if waiting { " (its waiter woken)" } else { "" }
    );
    event("register", file.id, pid, format_args!(r#","sources":{sources},"previous":{previous}"#));
    Ok(previous)
}

/// IOCTL_WAIT: the next notification, once due; STATUS_CANCELLED once
/// the session is registered for nothing.
pub fn wait_note(file: &File) -> Result<[u8; NOTE_LEN], NtStatus> {
    loop {
        let (wake, due) = {
            let mut table = TABLE.lock();
            let s = table.find(file.id)?;
            match s.queue.take(super::platform::ticks()) {
                Take::Due(note) => {
                    s.waiting = false;
                    let pid = s.pid;
                    drop(table);
                    log!(
                        info,
                        "wlan: session {} notified: source {:#x} code {} {}",
                        file.id,
                        note.source,
                        note.code,
                        GuidText(&note.guid)
                    );
                    event(
                        "notify",
                        file.id,
                        pid,
                        format_args!(r#","source":{},"code":{}"#, note.source, note.code),
                    );
                    return Ok(note.encode());
                }
                Take::Stopped => {
                    s.waiting = false;
                    return Err(NtStatus::CANCELLED);
                }
                Take::Wait(due) => {
                    s.waiting = true;
                    // lint(event-reset): cleared under the table's lock
                    // before the queue is looked at again, and every
                    // change to the queue sets it after taking that lock,
                    // so a change after this is never missed.
                    wait::set_signal(&s.wake, 0);
                    (s.wake.clone(), due)
                }
            }
        };
        let timeout = due.map_or(Timeout::Infinite, Timeout::Tick);
        let status = wait::wait_for_alertable(
            core::slice::from_ref(&wake),
            false,
            timeout,
            false,
            wait::WaitReason::Executive,
        );
        if status == NtStatus::THREAD_IS_TERMINATING {
            if let Ok(s) = TABLE.lock().find(file.id) {
                s.waiting = false;
            }
            return Err(status);
        }
    }
}

// ---------------------------------------------------------------- connecting and profiles

/// The simulated interface's profiles and connection, and the machine's
/// wlan key, once loaded from the store (at the first open of the
/// device). Lock order: this, then the session table, then the registry.
struct Wlan {
    loaded: bool,
    machine: [u8; 32],
    iface: Iface,
    /// The last trial connection (IOCTL_TRIAL), and how many there were.
    trial: Option<Trial>,
    trials: u32,
}

static WLAN: IrqMutex<Wlan> = IrqMutex::named(
    "wlan.state",
    Wlan { loaded: false, machine: [0; 32], iface: Iface::new(), trial: None, trials: 0 },
);

/// Runs `f` on the view of interface `guid`, its connection settled.
fn with_view<R>(
    guid: &[u8; 16],
    f: impl FnOnce(&View<'_>) -> Result<R, NtStatus>,
) -> Result<R, NtStatus> {
    let a = adapter(guid)?;
    let mut w = WLAN.lock();
    w.iface.settle(super::platform::ticks());
    f(&View { a, i: &w.iface })
}

/// Queues `note` for every session registered for its source, waking
/// each: (told, dropped because full). Each is woken under the table's
/// lock, as `wait_note` clears its event under it (the table before the
/// dispatcher, in both).
fn notify(note: &Note) -> (u32, u32) {
    let (mut told, mut full) = (0, 0);
    let mut table = TABLE.lock();
    for s in &mut table.sessions {
        match s.queue.push(*note) {
            Ok(true) => {
                told += 1;
                wait::set_signal(&s.wake, 1);
            }
            Ok(false) => {}
            Err(_) => full += 1,
        }
    }
    (told, full)
}

fn ms_ticks(ms: u64) -> u64 {
    (ms * super::platform::TICK_HZ).div_ceil(1000)
}

/// An ACM notification about an attempt, with its
/// WLAN_CONNECTION_NOTIFICATION_DATA.
fn conn_note(due: u64, code: u32, guid: [u8; 16], at: &Attempt, reason: u32) -> Note {
    let mut data = [0u8; NOTE_DATA_MAX];
    put32(&mut data, 0, at.mode);
    put_units(&mut data, 4, &at.profile);
    put_ssid(&mut data, 516, at.ssid());
    put32(&mut data, 552, BSS_INFRASTRUCTURE);
    put32(&mut data, 556, u32::from(at.secured));
    put32(&mut data, 560, reason);
    Note {
        due,
        source: WLAN_NOTIFICATION_SOURCE_ACM,
        code,
        guid,
        data_len: CONNECTION_NOTIFICATION_DATA as u32,
        data,
    }
}

/// An ACM notification with no data.
fn plain_note(due: u64, code: u32, guid: [u8; 16]) -> Note {
    Note {
        due,
        source: WLAN_NOTIFICATION_SOURCE_ACM,
        code,
        guid,
        data_len: 0,
        data: [0; NOTE_DATA_MAX],
    }
}

/// Sixteen bytes of the machine's entropy (a nonce for sealing a key).
fn nonce() -> [u8; 16] {
    let mut n = [0u8; 16];
    if !super::platform::fill_entropy(&mut n) {
        // Without the entropy source a nonce still never repeats in a
        // boot; it is not a secret.
        n[..8].copy_from_slice(&super::platform::ticks().to_le_bytes());
        n[8..].copy_from_slice(&super::platform::system_time().to_le_bytes());
    }
    n
}

/// Loads the simulated interface's profiles from the store, the first
/// time (a fresh machine gets the adapter's scripted ones, stored then),
/// and connects the first automatic one that can be (autoconfig at
/// boot). Without a registry (none to keep them in) the scripted ones
/// are used and nothing is kept.
fn ensure_loaded() -> Result<(), NtStatus> {
    load(None).map(|_| ())
}

/// `ensure_loaded`, or (`carried`, a kernel handover) the same with the
/// connection the previous kernel had instead of autoconfig's: that
/// profile joins that BSS again over the air. Whether a carried
/// connection could not be made again.
fn load(carried: Option<Option<&CarriedLink>>) -> Result<bool, NtStatus> {
    if adapters().is_empty() || WLAN.lock().loaded {
        return Ok(false);
    }
    let now = super::platform::system_time();
    let mut fresh = [0u8; 32];
    let _ = super::platform::fill_entropy(&mut fresh);
    if fresh == [0; 32] {
        fresh[..16].copy_from_slice(&nonce());
    }
    let kept = super::registry::with(|r| {
        let machine = store::machine_key(r, &fresh, now)?;
        Ok((machine, store::load(r, &SIM.guid)?))
    });
    let kept_ok = kept.is_ok();
    let (machine, stored) = match kept {
        Ok(k) => k,
        Err(e) => {
            log!(
                warn,
                "wlan: no profile store (status {:#010x}): profiles kept in memory only",
                e.0
            );
            (fresh, None)
        }
    };
    fresh.zeroize();
    let mut profiles = Vec::new();
    let seeded = stored.is_none();
    let mut dropped = 0;
    match stored {
        Some(list) => {
            for s in list {
                match Profile::from_xml(&s.xml, s.flags, &machine, &nonce()) {
                    Ok(p) if profiles.len() < PROFILE_MAX => {
                        profiles.try_push(p).map_err(|_| NtStatus::NO_MEMORY)?;
                    }
                    Ok(_) | Err(Refusal::Bad(_) | Refusal::NoMatch(_)) => dropped += 1,
                    Err(Refusal::NoMemory) => return Err(NtStatus::NO_MEMORY),
                }
            }
        }
        None => {
            for xml in SIM.seed {
                let mut units = Vec::new();
                units.try_reserve_exact(xml.len()).map_err(|_| NtStatus::NO_MEMORY)?;
                for c in xml.encode_utf16() {
                    let _ = units.try_push(c);
                }
                let p = Profile::from_xml(&units, 0, &machine, &nonce())
                    .map_err(|_| NtStatus::NO_MEMORY)?;
                profiles.try_push(p).map_err(|_| NtStatus::NO_MEMORY)?;
            }
        }
    }
    // The first scan, then autoconfig's join over the air (outside the
    // lock: PBKDF2 or SAE).
    let heard = air::scan(&SIM)?;
    let mut lost = false;
    let link = match carried {
        None => match SIM.autoconnect(&heard, &profiles, &machine) {
            Some(at) => Link::Connected(at),
            None => Link::Disconnected,
        },
        Some(None) => Link::Disconnected,
        Some(Some(l)) => match rejoin(&heard, &profiles, &machine, l)? {
            Some(at) => Link::Connected(at),
            None => {
                lost = true;
                Link::Disconnected
            }
        },
    };
    let mut w = WLAN.lock();
    if w.loaded {
        // Another thread loaded it first; this join's association is
        // dropped with its simulated access point.
        return Ok(false);
    }
    if seeded
        && kept_ok
        && let Err(e) = super::registry::with(|r| store::save(r, &SIM.guid, &profiles, now))
    {
        log!(warn, "wlan: the scripted profiles not stored (status {:#010x})", e.0);
    }
    let connected = match &link {
        Link::Connected(at) => Some(at.bss.map_or(0, |(b, _)| b)),
        _ => None,
    };
    w.machine = machine;
    w.iface = Iface { profiles, link, heard };
    w.loaded = true;
    let n = w.iface.profiles.len();
    drop(w);
    log!(
        info,
        "wlan: {} {n} profiles{}{}",
        if seeded { "a fresh machine: stored the adapter's" } else { "loaded" },
        if dropped > 0 { " (some unreadable, dropped)" } else { "" },
        match (carried, connected) {
            (None, Some(_)) => ", autoconfig connected",
            (None, None) => ", autoconfig found nothing to connect",
            (Some(_), Some(_)) => ", the connection the handover carried made again",
            (Some(_), None) => ", no connection carried",
        }
    );
    if let Some(b) = connected {
        let how = if carried.is_some() { "carried by the handover" } else { "autoconfig" };
        log!(info, "wlan: connected to {} ({how})", SsidText(SIM.bsses[b].ssid));
    }
    event(
        "load",
        0,
        0,
        format_args!(
            r#","profiles":{n},"fresh":{seeded},"dropped":{dropped},"connected":{}"#,
            connected.is_some()
        ),
    );
    Ok(lost)
}

/// Ends the interface's connection or attempt: a connection is notified
/// disconnecting then disconnected, an attempt under way gets its end
/// taken back and connection_complete with `reason` instead. Whether
/// there was one.
fn end_link(iface: &mut Iface, guid: [u8; 16], now: u64, reason: u32) -> bool {
    let mut link = core::mem::replace(&mut iface.link, Link::Disconnected);
    // The station leaves the BSS it is associated with: a
    // Deauthentication, "leaving" (protected under MFP).
    if let Link::Connected(at) | Link::Connecting { attempt: at, .. } = &mut link
        && let Some(assoc) = at.assoc.as_mut()
        && let Ok(a) = adapter(&guid)
    {
        assoc.leave(a, wpa::frame::reason::DEAUTH_LEAVING);
    }
    match link {
        Link::Disconnected => false,
        Link::Connecting { attempt, .. } => {
            let pending = |n: &Note| {
                n.guid == guid
                    && n.due > now
                    && matches!(n.code, ACM_CONNECTION_COMPLETE | ACM_CONNECTION_ATTEMPT_FAIL)
            };
            {
                let mut table = TABLE.lock();
                for s in &mut table.sessions {
                    s.queue.cancel(pending);
                }
            }
            notify(&conn_note(now, ACM_CONNECTION_COMPLETE, guid, &attempt, reason));
            true
        }
        Link::Connected(at) => {
            notify(&conn_note(now, ACM_DISCONNECTING, guid, &at, reason));
            notify(&conn_note(now, ACM_DISCONNECTED, guid, &at, reason));
            log!(
                info,
                "wlan: disconnected from {} (profile {}): reason {reason:#x} ({})",
                SsidText(at.ssid()),
                Wide(&at.profile),
                reason_name(reason)
            );
            true
        }
    }
}

/// Stores the interface's profiles (under the state's lock: the order of
/// the stores is the order of the changes).
fn save(iface: &Iface, guid: &[u8; 16]) -> Result<(), NtStatus> {
    let now = super::platform::system_time();
    super::registry::with(|r| store::save(r, guid, &iface.profiles, now)).inspect_err(|e| {
        log!(warn, "wlan: profiles not stored (status {:#010x})", e.0);
    })
}

/// A request's {Win32 error, reason code} answer.
fn answer2(error: u32, reason: u32) -> [u8; 8] {
    let mut out = [0u8; 8];
    put32(&mut out, 0, error);
    put32(&mut out, 4, reason);
    out
}

/// IOCTL_CONNECT (WlanConnect): an attempt with a saved profile (mode
/// profile) or one given as XML (temporary profile), joined over the
/// air (`start_attempt`). Answers ERROR_BAD_PROFILE (ERROR_NO_MATCH) for a
/// temporary profile the schema refuses (that the adapter cannot do);
/// STATUS_NOT_FOUND for a profile not saved, STATUS_INVALID_PARAMETER for
/// a BSS type or SSID the profile does not have.
pub fn connect(file: &File, input: &[u8]) -> Result<[u8; 4], NtStatus> {
    let guid = guid_of(input)?;
    let mode = u32_of(input, 16)?;
    let bss_type = u32_of(input, 24)?;
    let has_ssid = u32_of(input, 28)? != 0;
    let ssid_len = (u32_of(input, 32)? as usize).min(32);
    let ssid = input.get(36..36 + ssid_len).ok_or(NtStatus::INVALID_PARAMETER)?;
    let bssid_count = (u32_of(input, 68)? as usize).min(CONNECT_BSSIDS);
    let mut bssids = [[0u8; 6]; CONNECT_BSSIDS];
    for (i, b) in bssids.iter_mut().enumerate().take(bssid_count) {
        b.copy_from_slice(input.get(72 + 6 * i..78 + 6 * i).ok_or(NtStatus::INVALID_PARAMETER)?);
    }
    let (text, _) = units_of(input, 168, XML_MAX)?;
    let a = adapter(&guid)?;
    ensure_loaded()?;
    let pid = session_pid(file.id);
    let mut machine = WLAN.lock().machine;
    let target = match mode {
        CONNECTION_MODE_PROFILE => {
            let w = WLAN.lock();
            let i = w.iface.profile(&text).ok_or(NtStatus::NOT_FOUND)?;
            w.iface.profiles[i].try_clone().map_err(|_| NtStatus::NO_MEMORY)?
        }
        CONNECTION_MODE_TEMPORARY_PROFILE => {
            match Profile::from_xml(&text, 0, &machine, &nonce()) {
                Ok(p) => p,
                Err(Refusal::NoMemory) => return Err(NtStatus::NO_MEMORY),
                Err(refusal @ (Refusal::Bad(reason) | Refusal::NoMatch(reason))) => {
                    machine.zeroize();
                    let error = if let Refusal::NoMatch(_) = refusal {
                        ERROR_NO_MATCH
                    } else {
                        ERROR_BAD_PROFILE
                    };
                    log!(
                        info,
                        "wlan: session {} connect {}: temporary profile refused, error {error}, reason {reason:#x}",
                        file.id,
                        GuidText(&guid)
                    );
                    event(
                        "connect",
                        file.id,
                        pid,
                        format_args!(r#","error":{error},"reason":{reason}"#),
                    );
                    return Ok(error.to_le_bytes());
                }
            }
        }
        _ => return Err(NtStatus::INVALID_PARAMETER),
    };
    // The BSS type must be the profile's (an ESS: infrastructure, or any).
    if bss_type != BSS_INFRASTRUCTURE && bss_type != BSS_ANY {
        machine.zeroize();
        return Err(NtStatus::INVALID_PARAMETER);
    }
    if has_ssid && ssid != target.ssid() {
        machine.zeroize();
        return Err(NtStatus::INVALID_PARAMETER);
    }
    let r = start_attempt(a, guid, mode, &target, &bssids[..bssid_count], &machine, file.id, pid);
    machine.zeroize();
    r?;
    Ok([0; 4])
}

/// Joins `target`'s network (a BSS of `bssids`, if any) over the air,
/// outside the locks, then ends the interface's connection there was
/// and makes this one the interface's attempt: connection_start now, its
/// end as far ahead as the join took on the air. The attempt's reason.
#[allow(clippy::too_many_arguments)]
fn start_attempt(
    a: &'static Adapter,
    guid: [u8; 16],
    mode: u32,
    target: &Profile,
    bssids: &[[u8; 6]],
    machine: &[u8; 32],
    session: u32,
    pid: u64,
) -> Result<u32, NtStatus> {
    let chosen = a.pick(&WLAN.lock().iface.heard, target, bssids);
    let bss = chosen.as_ref().map(|c| (c.0, c.1));
    let outcome = try_join(a, chosen, target, machine, session, pid)?;
    let mut at = attempt(mode, target, bss)?;
    at.assoc = outcome.assoc;
    let reason = outcome.reason;
    let ok = reason == REASON_SUCCESS;
    let now = super::platform::ticks();
    let due = now + ms_ticks(outcome.ms).max(1);
    let mut w = WLAN.lock();
    w.iface.settle(now);
    let replaced = end_link(&mut w.iface, guid, now, REASON_USER_CANCELLED);
    let (told, _) = notify(&conn_note(now, ACM_CONNECTION_START, guid, &at, REASON_SUCCESS));
    if !ok {
        notify(&conn_note(due, ACM_CONNECTION_ATTEMPT_FAIL, guid, &at, reason));
    }
    notify(&conn_note(due, ACM_CONNECTION_COMPLETE, guid, &at, reason));
    w.iface.link = Link::Connecting { due, ok, attempt: at };
    drop(w);
    log!(
        info,
        "wlan: session {session} connect {}: profile {} ({}) to {}{}: {} in {} ms, reason {reason:#x} ({}); {told} sessions told",
        GuidText(&guid),
        Wide(&target.name),
        match mode {
            CONNECTION_MODE_PROFILE => "saved",
            CONNECTION_MODE_TEMPORARY_PROFILE => "temporary",
            _ => "auto",
        },
        SsidText(target.ssid()),
        if replaced { ", ending the connection there was" } else { "" },
        if ok { "connects" } else { "fails" },
        outcome.ms,
        reason_name(reason)
    );
    if let Some((b, _)) = bss {
        log!(info, "wlan: session {session} connect: bss {}", MacText(&a.bsses[b].bssid));
    }
    event(
        "connect",
        session,
        pid,
        format_args!(r#","mode":{mode},"ok":{ok},"reason":{reason},"replaced":{replaced}"#),
    );
    Ok(reason)
}

/// IOCTL_DISCONNECT (WlanDisconnect): the connection (or the attempt)
/// ended; none is no error.
pub fn disconnect(file: &File, input: &[u8]) -> Result<(), NtStatus> {
    let guid = guid_of(input)?;
    adapter(&guid)?;
    ensure_loaded()?;
    let now = super::platform::ticks();
    let was = {
        let mut w = WLAN.lock();
        w.iface.settle(now);
        end_link(&mut w.iface, guid, now, REASON_SUCCESS)
    };
    log!(
        info,
        "wlan: session {} disconnect {}: {}",
        file.id,
        GuidText(&guid),
        if was { "disconnected" } else { "was not connected" }
    );
    event("disconnect", file.id, session_pid(file.id), format_args!(r#","was":{was}"#));
    Ok(())
}

/// IOCTL_GET_PROFILE (WlanGetProfile): {flags, granted access, XML}. The
/// key in plaintext only for WLAN_PROFILE_GET_PLAINTEXT_KEY from an
/// `elevated` caller (an enabled Administrators group, or SYSTEM: what
/// Microsoft documents as the members of the Administrators group);
/// otherwise sealed, with no error, as documented.
pub fn get_profile(file: &File, input: &[u8], elevated: bool) -> Result<Vec<u8>, NtStatus> {
    let guid = guid_of(input)?;
    let flags = u32_of(input, 16)?;
    let (name, _) = units_of(input, 20, 255)?;
    adapter(&guid)?;
    ensure_loaded()?;
    let want_plain = flags & WLAN_PROFILE_GET_PLAINTEXT_KEY != 0;
    let (xml, out_flags, plain) = {
        let w = WLAN.lock();
        let Some(i) = w.iface.profile(&name) else {
            drop(w);
            log!(info, "wlan: session {} get profile {}: not found", file.id, Wide(&name));
            return Err(NtStatus::NOT_FOUND);
        };
        let p = &w.iface.profiles[i];
        match (&p.key, want_plain && elevated) {
            (Some(key), true) => {
                let mut material = [0u8; profile::KEY_MAX];
                let n = profile::open(&w.machine, &key.sealed, &mut material).unwrap_or(0);
                let xml = p.to_xml(Some(&material[..n]));
                material.zeroize();
                (xml, p.flags, true)
            }
            _ => (p.to_xml(None), p.flags, false),
        }
    };
    let mut xml = xml.map_err(|_| NtStatus::NO_MEMORY)?;
    let mut out = zeroed(8 + 2 * xml.len())?;
    put32(&mut out, 0, out_flags);
    put32(&mut out, 4, WLAN_WRITE_ACCESS);
    for (i, c) in xml.iter().enumerate() {
        put(&mut out, 8 + 2 * i, &c.to_le_bytes());
    }
    if plain {
        xml.zeroize();
    }
    log!(
        info,
        "wlan: session {} get profile {}: {} characters, key {}",
        file.id,
        Wide(&name),
        xml.len(),
        match (want_plain, plain) {
            (_, true) => "in plaintext (elevated caller asked)",
            (true, false) => "sealed (plaintext asked by a caller not elevated, or no key)",
            (false, _) => "sealed",
        }
    );
    event(
        "get_profile",
        file.id,
        session_pid(file.id),
        format_args!(r#","plaintext_asked":{want_plain},"plaintext":{plain}"#),
    );
    // With a plaintext key the answer is wiped by `wlan_control` once
    // copied to the caller.
    Ok(out)
}

/// IOCTL_SET_PROFILE (WlanSetProfile): {Win32 error, reason code}.
/// A profile of the same name is replaced in place with `overwrite` (not
/// one of another type: ERROR_ALREADY_EXISTS, as documented); a new one
/// goes at the top of the list after the Group Policy profiles, as
/// documented.
pub fn set_profile(file: &File, input: &[u8]) -> Result<[u8; 8], NtStatus> {
    let guid = guid_of(input)?;
    let flags = u32_of(input, 16)?;
    let overwrite = u32_of(input, 20)? != 0;
    let (xml, _) = units_of(input, 24, XML_MAX)?;
    adapter(&guid)?;
    ensure_loaded()?;
    let pid = session_pid(file.id);
    if flags & !(WLAN_PROFILE_GROUP_POLICY | WLAN_PROFILE_USER) != 0
        || flags == WLAN_PROFILE_GROUP_POLICY | WLAN_PROFILE_USER
    {
        return Ok(answer2(ERROR_INVALID_PARAMETER, 0));
    }
    if flags & WLAN_PROFILE_GROUP_POLICY != 0 {
        // Group Policy's own profiles: no program sets one.
        super::ledger::record("wlanapi.dll!WlanSetProfile", "group policy profile", 1);
        return Ok(answer2(ERROR_ACCESS_DENIED, 0));
    }
    let mut machine = WLAN.lock().machine;
    let parsed = Profile::from_xml(&xml, flags, &machine, &nonce());
    machine.zeroize();
    let p = match parsed {
        Ok(p) => p,
        Err(Refusal::NoMemory) => return Err(NtStatus::NO_MEMORY),
        Err(Refusal::Bad(reason)) | Err(Refusal::NoMatch(reason)) => {
            let error = if matches!(parsed, Err(Refusal::NoMatch(_))) {
                ERROR_NO_MATCH
            } else {
                ERROR_BAD_PROFILE
            };
            log!(
                info,
                "wlan: session {} set profile: refused, error {error}, reason {reason:#x}",
                file.id
            );
            event(
                "set_profile",
                file.id,
                pid,
                format_args!(r#","error":{error},"reason":{reason}"#),
            );
            return Ok(answer2(error, reason));
        }
    };
    let mut name = Vec::new();
    name.try_extend_from_slice(&p.name).map_err(|_| NtStatus::NO_MEMORY)?;
    if p.skipped > 0 {
        log!(info, "wlan: set profile {}: {} elements read past", Wide(&name), p.skipped);
    }
    let now = super::platform::ticks();
    let mut w = WLAN.lock();
    w.iface.settle(now);
    let (error, replaced, position) = match w.iface.profile(&p.name) {
        Some(i) if !overwrite || w.iface.profiles[i].flags != p.flags => {
            (ERROR_ALREADY_EXISTS, false, i)
        }
        Some(i) => {
            // A connection with the old one goes on (Windows reconnects
            // only when the network's security changed; this keeps it).
            w.iface.profiles[i] = p;
            (0, true, i)
        }
        None if w.iface.profiles.len() >= PROFILE_MAX => {
            (ERROR_NOT_ENOUGH_MEMORY, false, w.iface.profiles.len())
        }
        None => {
            // At the top, after the Group Policy profiles (documented).
            let top = w
                .iface
                .profiles
                .iter()
                .take_while(|p| p.flags & WLAN_PROFILE_GROUP_POLICY != 0)
                .count();
            w.iface.profiles.try_insert(top, p).map_err(|_| NtStatus::NO_MEMORY)?;
            (0, false, top)
        }
    };
    if error == 0 {
        let _ = save(&w.iface, &guid);
        notify(&plain_note(now, ACM_PROFILE_CHANGE, guid));
    }
    drop(w);
    log!(
        info,
        "wlan: session {} set profile {} at {position}: {}",
        file.id,
        Wide(&name),
        match error {
            0 if replaced => "replaced in place",
            0 => "added at the top",
            ERROR_ALREADY_EXISTS =>
                "ERROR_ALREADY_EXISTS (one of that name, no overwrite or another type)",
            _ => "ERROR_NOT_ENOUGH_MEMORY (too many profiles)",
        }
    );
    event(
        "set_profile",
        file.id,
        pid,
        format_args!(r#","error":{error},"replaced":{replaced},"position":{position}"#),
    );
    Ok(answer2(error, 0))
}

/// IOCTL_DELETE_PROFILE (WlanDeleteProfile). A connection made with it
/// ends (reason PROFILE_CHANGED_OR_DELETED).
pub fn delete_profile(file: &File, input: &[u8]) -> Result<(), NtStatus> {
    let guid = guid_of(input)?;
    let (name, _) = units_of(input, 16, 255)?;
    adapter(&guid)?;
    ensure_loaded()?;
    let now = super::platform::ticks();
    let mut w = WLAN.lock();
    w.iface.settle(now);
    let Some(i) = w.iface.profile(&name) else {
        drop(w);
        log!(info, "wlan: session {} delete profile {}: not found", file.id, Wide(&name));
        return Err(NtStatus::NOT_FOUND);
    };
    w.iface.profiles.remove(i);
    let in_use = match &w.iface.link {
        Link::Connected(at) | Link::Connecting { attempt: at, .. } => {
            at.mode != CONNECTION_MODE_TEMPORARY_PROFILE && at.profile == name
        }
        Link::Disconnected => false,
    };
    if in_use {
        end_link(&mut w.iface, guid, now, REASON_PROFILE_CHANGED_OR_DELETED);
    }
    let _ = save(&w.iface, &guid);
    notify(&plain_note(now, ACM_PROFILE_CHANGE, guid));
    let left = w.iface.profiles.len();
    drop(w);
    log!(
        info,
        "wlan: session {} delete profile {}: deleted, {left} left{}",
        file.id,
        Wide(&name),
        if in_use { ", its connection ended" } else { "" }
    );
    event(
        "delete_profile",
        file.id,
        session_pid(file.id),
        format_args!(r#","in_use":{in_use},"left":{left}"#),
    );
    Ok(())
}

/// IOCTL_SET_PROFILE_LIST (WlanSetProfileList): the profiles in the
/// order given, which must name each saved one once: STATUS_NOT_FOUND for
/// a name not saved, STATUS_INVALID_PARAMETER for a repeat or a list that
/// leaves one out.
pub fn set_profile_list(file: &File, input: &[u8]) -> Result<(), NtStatus> {
    let guid = guid_of(input)?;
    let count = u32_of(input, 16)? as usize;
    adapter(&guid)?;
    ensure_loaded()?;
    if count > PROFILE_MAX {
        return Err(NtStatus::INVALID_PARAMETER);
    }
    let mut names: Vec<Vec<u16>> = Vec::new();
    names.try_reserve_exact(count).map_err(|_| NtStatus::NO_MEMORY)?;
    let mut at = 20;
    for _ in 0..count {
        let (name, next) = units_of(input, at, 255)?;
        let _ = names.try_push(name);
        at = next;
    }
    let now = super::platform::ticks();
    let mut w = WLAN.lock();
    let mut order = Vec::new();
    order.try_reserve_exact(count).map_err(|_| NtStatus::NO_MEMORY)?;
    let mut status = Ok(());
    for name in &names {
        match w.iface.profile(name) {
            None => {
                status = Err(NtStatus::NOT_FOUND);
                break;
            }
            Some(i) if order.contains(&i) => status = Err(NtStatus::INVALID_PARAMETER),
            Some(i) => {
                let _ = order.try_push(i);
            }
        }
    }
    if status.is_ok() && order.len() != w.iface.profiles.len() {
        status = Err(NtStatus::INVALID_PARAMETER);
    }
    if let Err(e) = status {
        drop(w);
        log!(
            info,
            "wlan: session {} set profile list ({count} names): status {:#010x}{}",
            file.id,
            e.0,
            status_name(e)
        );
        return Err(e);
    }
    let mut old = core::mem::take(&mut w.iface.profiles);
    let mut fresh = Vec::new();
    if fresh.try_reserve_exact(old.len()).is_err() {
        w.iface.profiles = old;
        return Err(NtStatus::NO_MEMORY);
    }
    // Taken out in the order given: each index once (checked above).
    let mut slots: Vec<Option<Profile>> = Vec::new();
    if slots.try_reserve_exact(old.len()).is_err() {
        w.iface.profiles = old;
        return Err(NtStatus::NO_MEMORY);
    }
    for p in old.drain(..) {
        let _ = slots.try_push(Some(p));
    }
    for &i in &order {
        if let Some(p) = slots[i].take() {
            let _ = fresh.try_push(p);
        }
    }
    w.iface.profiles = fresh;
    let _ = save(&w.iface, &guid);
    notify(&plain_note(now, ACM_PROFILE_CHANGE, guid));
    drop(w);
    log!(info, "wlan: session {} set profile list: {count} profiles reordered", file.id);
    event("set_profile_list", file.id, session_pid(file.id), format_args!(r#","count":{count}"#));
    Ok(())
}

// ---------------------------------------------------------------- trial connections

/// A trial connection: a saved profile joined, kept only if a management
/// endpoint answers over it before the deadline; otherwise the previous
/// profile is connected again. Run by a kernel thread (`trial_thread`),
/// so the program that asked can be gone (its SSH session cut by the
/// change) and the rollback still happens.
#[derive(Debug, PartialEq, Eq)]
pub struct Trial {
    pub id: u32,
    pub guid: [u8; 16],
    /// TRIAL_PENDING, then KEPT, ROLLED_BACK or ROLLBACK_FAILED.
    pub state: u32,
    pub profile: Vec<u16>,
    /// The profile connected when it started (none: it disconnects on
    /// rollback). A temporary profile has nothing to go back to.
    pub previous: Option<Vec<u16>>,
    pub seconds: u32,
    /// The address probed: None the network's gateway.
    pub endpoint: Option<[u8; 4]>,
    pub started: u64,
    pub ended: u64,
    pub probes: u32,
    /// The trial join's reason (REASON_SUCCESS when it joined).
    pub reason: u32,
}

impl Trial {
    /// A copy (a handover carries the last one).
    pub fn try_clone(&self) -> Result<Trial, crate::mm::heap::AllocError> {
        let mut profile = Vec::new();
        profile.try_extend_from_slice(&self.profile)?;
        let previous = match &self.previous {
            Some(p) => {
                let mut v = Vec::new();
                v.try_extend_from_slice(p)?;
                Some(v)
            }
            None => None,
        };
        Ok(Trial { profile, previous, ..*self })
    }

    fn encode(&self, now: u64) -> [u8; TRIAL_STATUS] {
        let mut out = [0u8; TRIAL_STATUS];
        let end = if self.state == TRIAL_PENDING { now } else { self.ended };
        let ms = (end.saturating_sub(self.started)) * 1000 / super::platform::TICK_HZ;
        put32(&mut out, 0, self.state);
        put32(&mut out, 4, self.id);
        put32(&mut out, 8, self.seconds);
        put32(&mut out, 12, ms.min(u64::from(u32::MAX)) as u32);
        put32(&mut out, 16, self.probes);
        put32(&mut out, 20, self.reason);
        put(&mut out, 24, &self.endpoint.unwrap_or([0; 4]));
        put32(&mut out, 28, u32::from(self.previous.is_some()));
        out
    }
}

/// What a trial's state is, for the log.
fn trial_state_name(state: u32) -> &'static str {
    match state {
        TRIAL_NONE => "none",
        TRIAL_PENDING => "pending",
        TRIAL_KEPT => "kept",
        TRIAL_ROLLED_BACK => "rolled back",
        _ => "rolled back, the previous network did not connect",
    }
}

/// The endpoint a trial probes, for the log.
struct EndpointText(Option<[u8; 4]>);

impl core::fmt::Display for EndpointText {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.0 {
            Some(ip) => write!(f, "{}", air::Ip(ip)),
            None => f.write_str("the network's gateway"),
        }
    }
}

fn trial_event(t: &Trial, step: &str) {
    crate::events::emit(
        crate::events::Category::Net,
        "wlan",
        format_args!(
            r#""what":"trial","id":{},"step":"{step}","state":{},"probes":{},"reason":{}"#,
            t.id, t.state, t.probes, t.reason
        ),
    );
}

/// IOCTL_TRIAL: starts a trial connection with saved profile `name`
/// ({Win32 error}): ERROR_INVALID_STATE while one is under way;
/// STATUS_NOT_FOUND for a profile not saved, STATUS_INVALID_PARAMETER for
/// a deadline of 0 or past TRIAL_MAX_S.
pub fn trial(file: &File, input: &[u8]) -> Result<[u8; 4], NtStatus> {
    let guid = guid_of(input)?;
    let seconds = u32_of(input, 16)?;
    let ip: [u8; 4] =
        input.get(20..24).and_then(|b| b.try_into().ok()).ok_or(NtStatus::INVALID_PARAMETER)?;
    let (name, _) = units_of(input, 24, 255)?;
    adapter(&guid)?;
    ensure_loaded()?;
    if seconds == 0 || seconds > TRIAL_MAX_S {
        return Err(NtStatus::INVALID_PARAMETER);
    }
    let endpoint = (ip != [0; 4]).then_some(ip);
    let pid = session_pid(file.id);
    let now = super::platform::ticks();
    let mut w = WLAN.lock();
    w.iface.settle(now);
    if w.trial.as_ref().is_some_and(|t| t.state == TRIAL_PENDING) {
        drop(w);
        log!(info, "wifi: trial: refused, a trial is under way (session {})", file.id);
        return Ok(ERROR_INVALID_STATE.to_le_bytes());
    }
    if w.iface.profile(&name).is_none() {
        drop(w);
        log!(info, "wifi: trial: profile {} is not saved", Wide(&name));
        return Err(NtStatus::NOT_FOUND);
    }
    let previous = match &w.iface.link {
        Link::Connected(at) | Link::Connecting { attempt: at, ok: true, .. }
            if at.mode != CONNECTION_MODE_TEMPORARY_PROFILE =>
        {
            let mut v = Vec::new();
            v.try_extend_from_slice(&at.profile).map_err(|_| NtStatus::NO_MEMORY)?;
            Some(v)
        }
        _ => None,
    };
    w.trials += 1;
    let t = Trial {
        id: w.trials,
        guid,
        state: TRIAL_PENDING,
        profile: name,
        previous,
        seconds,
        endpoint,
        started: now,
        ended: now,
        probes: 0,
        reason: REASON_SUCCESS,
    };
    log!(
        info,
        "wifi: trial {}: joining {} for {seconds} s (session {}, pid {pid}): kept if {} answers, else {}{}",
        t.id,
        Wide(&t.profile),
        file.id,
        EndpointText(endpoint),
        if t.previous.is_some() {
            "back to "
        } else {
            "disconnected (no saved connection to go back to)"
        },
        Wide(t.previous.as_deref().unwrap_or(&[]))
    );
    trial_event(&t, "start");
    w.trial = Some(t);
    drop(w);
    if super::platform::spawn("wlan-trial", trial_thread, 0).is_err() {
        let mut w = WLAN.lock();
        w.trial = None;
        drop(w);
        log!(warn, "wifi: trial: no thread for it (no memory): not started");
        return Err(NtStatus::NO_MEMORY);
    }
    Ok([0; 4])
}

/// IOCTL_TRIAL_STATUS: the last trial's state (all zero: none yet).
pub fn trial_status(input: &[u8]) -> Result<[u8; TRIAL_STATUS], NtStatus> {
    let guid = guid_of(input)?;
    adapter(&guid)?;
    let w = WLAN.lock();
    Ok(w.trial.as_ref().map_or([0; TRIAL_STATUS], |t| t.encode(super::platform::ticks())))
}

/// Connects saved profile `name` (`start_attempt`) and waits for the
/// attempt's end: its reason.
fn connect_saved(a: &'static Adapter, guid: [u8; 16], name: &[u16]) -> Result<u32, NtStatus> {
    let mut machine = WLAN.lock().machine;
    let target = {
        let w = WLAN.lock();
        let i = w.iface.profile(name).ok_or(NtStatus::NOT_FOUND)?;
        w.iface.profiles[i].try_clone().map_err(|_| NtStatus::NO_MEMORY)?
    };
    let r = start_attempt(a, guid, CONNECTION_MODE_PROFILE, &target, &[], &machine, 0, 0);
    machine.zeroize();
    let reason = r?;
    loop {
        let due = match &WLAN.lock().iface.link {
            Link::Connecting { due, .. } => *due,
            _ => break,
        };
        let now = super::platform::ticks();
        if due > now {
            super::platform::sleep_ms(((due - now) * 1000).div_ceil(super::platform::TICK_HZ));
        }
        WLAN.lock().iface.settle(super::platform::ticks());
    }
    Ok(reason)
}

/// One probe of a trial: an ICMP echo over the connection, if there is
/// one and it is the trial's; whether it was answered.
fn trial_probe(a: &'static Adapter, profile: &[u16], endpoint: Option<[u8; 4]>) -> bool {
    let mut w = WLAN.lock();
    w.iface.settle(super::platform::ticks());
    let Link::Connected(at) = &mut w.iface.link else { return false };
    if at.profile != profile {
        return false;
    }
    let Some(assoc) = at.assoc.as_mut() else { return false };
    assoc.probe(a, endpoint)
}

/// Updates the trial under the lock and tells the step.
fn trial_step(step: &str, f: impl FnOnce(&mut Trial)) {
    let mut w = WLAN.lock();
    if let Some(t) = w.trial.as_mut() {
        f(t);
        trial_event(t, step);
    }
}

/// The trial's thread: join, probe every TRIAL_PROBE_MS until answered or
/// the deadline, keep or roll back.
fn trial_thread(_: usize) {
    let Some((guid, profile, previous, endpoint, seconds, id, started)) =
        WLAN.lock().trial.as_ref().and_then(|t| {
            let mut p = Vec::new();
            p.try_extend_from_slice(&t.profile).ok()?;
            let prev = match &t.previous {
                Some(v) => {
                    let mut c = Vec::new();
                    c.try_extend_from_slice(v).ok()?;
                    Some(c)
                }
                None => None,
            };
            Some((t.guid, p, prev, t.endpoint, t.seconds, t.id, t.started))
        })
    else {
        log!(warn, "wifi: trial: no memory for its thread's copy: left pending");
        return;
    };
    let Ok(a) = adapter(&guid) else { return };
    let deadline = started + u64::from(seconds) * super::platform::TICK_HZ;
    let reason = connect_saved(a, guid, &profile).unwrap_or(REASON_ASSOCIATION_FAILURE);
    trial_step("joined", |t| t.reason = reason);
    let mut reached = false;
    if reason == REASON_SUCCESS {
        log!(
            info,
            "wifi: trial {id}: connected to {}, probing {}",
            Wide(&profile),
            EndpointText(endpoint)
        );
        loop {
            reached = trial_probe(a, &profile, endpoint);
            let now = super::platform::ticks();
            let n = {
                let mut w = WLAN.lock();
                w.trial.as_mut().map_or(0, |t| {
                    t.probes += 1;
                    t.probes
                })
            };
            let ms = (now - started) * 1000 / super::platform::TICK_HZ;
            if reached {
                log!(
                    info,
                    "wifi: trial {id}: probe {n}: {} answered after {ms} ms",
                    EndpointText(endpoint)
                );
                break;
            }
            log!(
                info,
                "wifi: trial {id}: probe {n}: {} did not answer ({ms} ms of {seconds} s)",
                EndpointText(endpoint)
            );
            if now + ms_ticks(TRIAL_PROBE_MS) >= deadline {
                break;
            }
            super::platform::sleep_ms(TRIAL_PROBE_MS);
        }
    } else {
        log!(
            info,
            "wifi: trial {id}: {} did not connect: reason {reason:#x} ({})",
            Wide(&profile),
            reason_name(reason)
        );
    }
    if reached {
        log!(info, "wifi: trial {id}: kept {}", Wide(&profile));
        trial_step("kept", |t| {
            t.state = TRIAL_KEPT;
            t.ended = super::platform::ticks();
        });
        return;
    }
    // Back to where it was.
    let state = match &previous {
        Some(prev) => {
            log!(info, "wifi: trial {id}: rolling back to {}", Wide(prev));
            match connect_saved(a, guid, prev) {
                Ok(REASON_SUCCESS) => TRIAL_ROLLED_BACK,
                Ok(r) => {
                    log!(
                        warn,
                        "wifi: trial {id}: {} did not connect again: reason {r:#x} ({})",
                        Wide(prev),
                        reason_name(r)
                    );
                    TRIAL_ROLLBACK_FAILED
                }
                Err(e) => {
                    log!(
                        warn,
                        "wifi: trial {id}: {} not connected again: status {:#010x}{}",
                        Wide(prev),
                        e.0,
                        status_name(e)
                    );
                    TRIAL_ROLLBACK_FAILED
                }
            }
        }
        None => {
            log!(info, "wifi: trial {id}: rolling back: there was no connection, disconnecting");
            let now = super::platform::ticks();
            let mut w = WLAN.lock();
            w.iface.settle(now);
            end_link(&mut w.iface, guid, now, REASON_SUCCESS);
            TRIAL_ROLLED_BACK
        }
    };
    log!(info, "wifi: trial {id}: {}", trial_state_name(state));
    trial_step("rolled_back", |t| {
        t.state = state;
        t.ended = super::platform::ticks();
    });
}

/// The state dump's line: sessions, their registrations and queues.
pub struct Summary;

impl core::fmt::Display for Summary {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // The state's lock before the table's (the lock order), each let
        // go before the next is taken.
        let state = WLAN.try_lock().map(|w| {
            let link = match &w.iface.link {
                Link::Disconnected => "disconnected",
                Link::Connecting { .. } => "connecting",
                Link::Connected(_) => "connected",
            };
            // The MLME's side of the connection: state, MFP, AID, frames.
            let mlme = match &w.iface.link {
                Link::Connected(at) | Link::Connecting { attempt: at, .. } => at
                    .assoc
                    .as_ref()
                    .map(|s| (s.sta.state(), s.sta.mfp(), s.sta.aid(), s.frames, s.probes)),
                Link::Disconnected => None,
            };
            let trial = w.trial.as_ref().map(|t| (t.id, t.state, t.probes));
            (w.iface.profiles.len(), link, w.iface.heard.len(), mlme, trial)
        });
        let Some(table) = TABLE.try_lock() else { return f.write_str("(lock held)") };
        write!(f, "{} interfaces, {} sessions", adapters().len(), table.sessions.len())?;
        if let Some((profiles, link, heard, mlme, trial)) = state
            && !adapters().is_empty()
        {
            write!(f, ", {profiles} profiles, {heard} BSSes heard, {link}")?;
            if let Some((st, mfp, aid, frames, probes)) = mlme {
                write!(
                    f,
                    " (mlme {st:?}, AID {aid}, mfp {mfp}, {frames} frames, {probes} probes)"
                )?;
            }
            if let Some((id, st, probes)) = trial {
                write!(f, ", trial {id} {} after {probes} probes", trial_state_name(st))?;
            }
        }
        for s in &table.sessions {
            write!(
                f,
                "; session {} pid {} sources {:#x} queued {} dropped {}{}",
                s.id,
                s.pid,
                s.queue.sources,
                s.queue.queued(),
                s.queue.dropped,
                if s.waiting { " waiting" } else { "" }
            )?;
        }
        Ok(())
    }
}

/// Whether any session is open (statedump, and the handover's refusal).
pub fn any_open() -> bool {
    let trial =
        WLAN.try_lock().is_none_or(|w| w.trial.as_ref().is_some_and(|t| t.state == TRIAL_PENDING));
    trial || TABLE.try_lock().is_none_or(|t| !t.sessions.is_empty())
}

#[cfg(test)]
#[allow(clippy::disallowed_methods, clippy::disallowed_macros)]
mod tests {
    use super::*;

    fn u32_at(b: &[u8], at: usize) -> u32 {
        u32::from_le_bytes(b[at..at + 4].try_into().unwrap())
    }

    fn wide_at(b: &[u8], at: usize) -> alloc::string::String {
        let units: Vec<u16> = (0..256)
            .map(|i| u16::from_le_bytes([b[at + 2 * i], b[at + 2 * i + 1]]))
            .take_while(|&u| u != 0)
            .collect();
        alloc::string::String::from_utf16(&units).unwrap()
    }

    const MACHINE: [u8; 32] = [0x5a; 32];

    fn w(s: &str) -> Vec<u16> {
        s.encode_utf16().collect()
    }

    fn parse(xml: &str) -> Profile {
        Profile::from_xml(&w(xml), 0, &MACHINE, &[1; 16]).unwrap()
    }

    /// The simulated interface as a fresh machine has it: the scripted
    /// profile, connected by autoconfig.
    fn fresh() -> Iface {
        let profiles = alloc::vec![parse(SEED_WPA2)];
        let heard = air::scan(&SIM).unwrap();
        let at =
            SIM.autoconnect(&heard, &profiles, &MACHINE).expect("autoconfig connects gala-wpa2");
        Iface { profiles, link: Link::Connected(at), heard }
    }

    fn heard() -> Vec<mlme::Bss> {
        air::scan(&SIM).unwrap()
    }

    fn pick(p: &Profile, bssids: &[[u8; 6]]) -> Option<(usize, u32)> {
        SIM.pick(&heard(), p, bssids).map(|c| (c.0, c.1))
    }

    /// A join of `p`'s network over the air: its reason, and the
    /// association.
    fn join(p: &Profile) -> (u32, Option<Box<air::Assoc>>) {
        let o = try_join(&SIM, SIM.pick(&heard(), p, &[]), p, &MACHINE, 0, 0).unwrap();
        (o.reason, o.assoc)
    }

    fn sim(i: &Iface) -> View<'_> {
        View { a: &SIM, i }
    }

    #[test]
    fn ioctl_codes_are_buffered_network_vendor_codes() {
        assert_eq!(IOCTL_ENUM_INTERFACES, 0x0012_2000);
        assert_eq!(IOCTL_WAIT, 0x0012_201c);
        assert_eq!(IOCTL_ENUM_INTERFACES & 3, METHOD_BUFFERED);
    }

    #[test]
    fn interface_list_is_wlanapi_h_s() {
        let i = fresh();
        let out = interface_list(&[sim(&i)]).unwrap();
        assert_eq!(out.len(), 8 + INTERFACE_INFO);
        assert_eq!(u32_at(&out, 0), 1);
        assert_eq!(u32_at(&out, 4), 0);
        assert_eq!(&out[8..24], &SIM.guid);
        assert_eq!(wide_at(&out, 24), "gala simulated Wi-Fi adapter");
        assert_eq!(u32_at(&out, 8 + 528), STATE_CONNECTED);
        assert_eq!(interface_list(&[]).unwrap(), [0u8; 8]);
    }

    #[test]
    fn queries_have_the_measured_sizes_and_value_types() {
        let i = fresh();
        let v = sim(&i);
        // (opcode, size, value type) as wlan_test measured them.
        for (op, size, vt) in [
            (OP_AUTOCONF_ENABLED, 4, 2),
            (OP_BACKGROUND_SCAN_ENABLED, 4, 2),
            (OP_BSS_TYPE, 4, 2),
            (OP_INTERFACE_STATE, 4, 0),
            (OP_RADIO_STATE, 772, 2),
            (OP_CURRENT_CONNECTION, 604, 0),
            (OP_CHANNEL_NUMBER, 4, 0),
            (OP_RSSI, 4, 0),
            (OP_CURRENT_OPERATION_MODE, 4, 2),
        ] {
            let (got_vt, data) = v.query(op).unwrap();
            assert_eq!((data.len(), got_vt), (size, vt), "opcode {op:#x}");
        }
        assert_eq!(u32_at(&v.query(OP_BSS_TYPE).unwrap().1, 0), BSS_ANY);
        assert_eq!(u32_at(&v.query(OP_CURRENT_OPERATION_MODE).unwrap().1, 0), 4);
        assert_eq!(v.query(OP_RSSI).unwrap().1, (-55i32).to_le_bytes());
        assert_eq!(u32_at(&v.query(OP_CHANNEL_NUMBER).unwrap().1, 0), 6);
        assert_eq!(v.query(0x0fff_fff0), Err(NtStatus::NOT_SUPPORTED));
    }

    #[test]
    fn radio_state_lists_five_phys_on() {
        let i = fresh();
        let (_, r) = sim(&i).query(OP_RADIO_STATE).unwrap();
        assert_eq!(u32_at(&r, 0), 5);
        for i in 0..5 {
            assert_eq!(
                (u32_at(&r, 4 + i * 12), u32_at(&r, 8 + i * 12), u32_at(&r, 12 + i * 12)),
                (i as u32, 1, 1)
            );
        }
        assert!(r[4 + 5 * 12..].iter().all(|&b| b == 0));
    }

    #[test]
    fn current_connection_is_rsna_psk_ccmp_on_gala_wpa2() {
        let i = fresh();
        let (_, c) = sim(&i).query(OP_CURRENT_CONNECTION).unwrap();
        assert_eq!(u32_at(&c, 0), STATE_CONNECTED);
        assert_eq!(u32_at(&c, 4), CONNECTION_MODE_AUTO);
        assert_eq!(wide_at(&c, 8), "gala-wpa2");
        assert_eq!(u32_at(&c, 520), 9);
        assert_eq!(&c[524..533], b"gala-wpa2");
        assert_eq!(u32_at(&c, 556), BSS_INFRASTRUCTURE);
        assert_eq!(&c[560..566], &SIM.bsses[0].bssid);
        assert_eq!(u32_at(&c, 572), 3);
        assert_eq!(SIM.phys[3], u32_at(&c, 568));
        assert_eq!(u32_at(&c, 576), 90);
        assert_eq!((u32_at(&c, 588), u32_at(&c, 592)), (1, 0));
        assert_eq!((u32_at(&c, 596), u32_at(&c, 600)), (AUTH_RSNA_PSK, CIPHER_CCMP));
    }

    #[test]
    fn a_disconnected_adapter_has_no_connection_opcodes() {
        let mut i = fresh();
        i.link = Link::Disconnected;
        let a = sim(&i);
        assert_eq!(a.query(OP_CURRENT_CONNECTION), Err(NtStatus::INVALID_DEVICE_STATE));
        assert_eq!(a.query(OP_RSSI), Err(NtStatus::INVALID_DEVICE_STATE));
        assert_eq!(a.query(OP_CHANNEL_NUMBER), Err(NtStatus::INVALID_DEVICE_STATE));
        assert_eq!(u32_at(&a.query(OP_INTERFACE_STATE).unwrap().1, 0), 4);
    }

    #[test]
    fn available_networks_list_a_profiled_network_twice() {
        let i = fresh();
        let out = sim(&i).available_networks().unwrap();
        let n = u32_at(&out, 0) as usize;
        assert_eq!(n, 4);
        assert_eq!(out.len(), 8 + n * AVAILABLE_NETWORK);
        let entry = |k: usize| {
            let e = 8 + k * AVAILABLE_NETWORK;
            let ssid_len = u32_at(&out, e + 512) as usize;
            (
                wide_at(&out, e),
                out[e + 516..e + 516 + ssid_len].to_vec(),
                u32_at(&out, e + 620),
                u32_at(&out, e + 604),
                u32_at(&out, e + 612),
            )
        };
        assert_eq!(entry(0), ("gala-wpa2".into(), b"gala-wpa2".to_vec(), 3, 90, AUTH_RSNA_PSK));
        assert_eq!(entry(1), ("".into(), b"gala-wpa2".to_vec(), 0, 90, AUTH_RSNA_PSK));
        assert_eq!(entry(2), ("".into(), b"gala-wpa3".to_vec(), 0, 66, AUTH_WPA3_SAE));
        assert_eq!(entry(3), ("".into(), b"gala-open".to_vec(), 0, 52, AUTH_OPEN));
        // The open network: no security, no cipher.
        let e = 8 + 3 * AVAILABLE_NETWORK;
        assert_eq!((u32_at(&out, e + 608), u32_at(&out, e + 616)), (0, CIPHER_NONE));
    }

    #[test]
    fn bss_list_puts_the_ies_after_the_entries() {
        let out = SIM.bss_list(&heard(), |_| true, 123, 456).unwrap();
        let total = u32_at(&out, 0) as usize;
        let n = u32_at(&out, 4) as usize;
        assert_eq!((total, n), (out.len(), 3));
        let mut expect_at = 8 + n * BSS_ENTRY;
        for (k, bss) in SIM.bsses.iter().enumerate() {
            let e = 8 + k * BSS_ENTRY;
            assert_eq!(u32_at(&out, e + 92), bss.freq_khz);
            assert_eq!(u32_at(&out, e + 56) as i32, bss.rssi);
            assert_eq!(u16::from_le_bytes([out[e + 66], out[e + 67]]), 100);
            let (off, size) = (u32_at(&out, e + 352) as usize, u32_at(&out, e + 356) as usize);
            assert_eq!(e + off, expect_at);
            // The first element is the SSID.
            assert_eq!(out[e + off], 0);
            assert_eq!(&out[e + off + 2..e + off + 2 + bss.ssid.len()], bss.ssid);
            expect_at += size;
        }
        assert_eq!(expect_at, total);
        // WPA3's RSNE names SAE (00-0F-AC:8) and requires MFP.
        let e = 8 + BSS_ENTRY;
        let (off, size) = (u32_at(&out, e + 352) as usize, u32_at(&out, e + 356) as usize);
        let ies = &out[e + off..e + off + size];
        let rsne = ies.windows(2).position(|w| w == [48, 20]).unwrap();
        assert_eq!(&ies[rsne + 16..rsne + 20], &[0x00, 0x0f, 0xac, 8]);
        assert_eq!(ies[rsne + 20], 0xc0);
        // The rates in 500 kb/s, basic ones flagged.
        let first = u16::from_le_bytes([out[8 + 100], out[8 + 101]]);
        // 1 Mb/s, basic.
        assert_eq!(first, 0x8002);
    }

    #[test]
    fn bss_list_filters_by_ssid_type_and_security() {
        let wanted = |b: &Bss| b.ssid == b"gala-open" && !b.security();
        let out = SIM.bss_list(&heard(), wanted, 0, 0).unwrap();
        assert_eq!(u32_at(&out, 4), 1);
        assert_eq!(&out[8 + 4..8 + 13], b"gala-open");
    }

    #[test]
    fn profile_list_names_the_one_profile() {
        let i = fresh();
        let out = sim(&i).profile_list().unwrap();
        assert_eq!(out.len(), 8 + PROFILE_INFO);
        assert_eq!(u32_at(&out, 0), 1);
        assert_eq!(wide_at(&out, 8), "gala-wpa2");
        assert_eq!(u32_at(&out, 8 + 512), 0);
    }

    #[test]
    fn link_quality_is_microsofts_interpolation() {
        let at = |rssi| Bss { rssi, ..SIM_BSS }.quality();
        assert_eq!((at(-100), at(-50), at(-75), at(-120), at(-30)), (0, 100, 50, 0, 100));
    }

    const SIM_BSS: Bss = Bss {
        passphrase: "",
        psk: "",
        ssid: b"x",
        bssid: [0; 6],
        channel: 1,
        freq_khz: 2_412_000,
        rssi: -60,
        phy: PHY_HT,
        auth: AUTH_OPEN,
        cipher: CIPHER_NONE,
        gateway: [192, 168, 9, 1],
        uplink: false,
    };

    fn note(due: u64, code: u32) -> Note {
        Note {
            due,
            source: WLAN_NOTIFICATION_SOURCE_ACM,
            code,
            guid: [1; 16],
            data_len: 0,
            data: [0; NOTE_DATA_MAX],
        }
    }

    #[test]
    fn a_queue_hands_out_notes_when_due_in_due_order() {
        let mut q = Queue::with_room().unwrap();
        // Not registered: nothing is queued, and a waiter is let go.
        assert_eq!(q.push(note(5, 1)), Ok(false));
        assert_eq!(q.take(0), Take::Stopped);
        assert_eq!(q.register(WLAN_NOTIFICATION_SOURCE_ACM), 0);
        assert_eq!(q.push(note(20, 1)), Ok(true));
        assert_eq!(q.push(note(10, 2)), Ok(true));
        assert_eq!(q.push(note(10, 3)), Ok(true));
        assert_eq!(q.take(5), Take::Wait(Some(10)));
        assert_eq!(q.take(10), Take::Due(note(10, 2)));
        assert_eq!(q.take(10), Take::Due(note(10, 3)));
        assert_eq!(q.take(15), Take::Wait(Some(20)));
        assert_eq!(q.take(25), Take::Due(note(20, 1)));
        assert_eq!(q.take(25), Take::Wait(None));
    }

    #[test]
    fn registering_for_nothing_drops_the_queue_and_stops_the_waiter() {
        let mut q = Queue::with_room().unwrap();
        q.register(WLAN_NOTIFICATION_SOURCE_ACM);
        q.push(note(1, 7)).unwrap();
        assert_eq!(q.register(0), WLAN_NOTIFICATION_SOURCE_ACM);
        assert_eq!(q.queued(), 0);
        assert_eq!(q.take(100), Take::Stopped);
        // Another source keeps only what is its own.
        q.register(WLAN_NOTIFICATION_SOURCE_ACM);
        q.push(note(1, 7)).unwrap();
        assert_eq!(q.register(0x10), WLAN_NOTIFICATION_SOURCE_ACM);
        assert_eq!(q.queued(), 0);
    }

    #[test]
    fn a_full_queue_drops_and_counts() {
        let mut q = Queue::with_room().unwrap();
        q.register(WLAN_NOTIFICATION_SOURCE_ALL);
        for i in 0..QUEUE_MAX {
            assert_eq!(q.push(note(i as u64, 7)), Ok(true));
        }
        assert_eq!(q.push(note(0, 7)), Err(NtStatus::INSUFFICIENT_RESOURCES));
        assert_eq!((q.queued(), q.dropped), (QUEUE_MAX, 1));
    }

    #[test]
    fn a_note_encodes_as_the_dll_reads_it() {
        let mut n = note(0, ACM_SCAN_COMPLETE);
        n.data_len = 4;
        n.data[..4].copy_from_slice(&0x8002u32.to_le_bytes());
        let e = n.encode();
        assert_eq!(u32_at(&e, 0), WLAN_NOTIFICATION_SOURCE_ACM);
        assert_eq!(u32_at(&e, 4), ACM_SCAN_COMPLETE);
        assert_eq!(&e[8..24], &[1; 16]);
        assert_eq!(u32_at(&e, 24), 4);
        assert_eq!(u32_at(&e, 28), 0x8002);
    }

    #[test]
    fn guid_text_is_registry_format() {
        let s = alloc::format!("{}", GuidText(&SIM.guid));
        assert_eq!(s, "{67616c61-0057-4669-8000-000000000001}");
    }

    #[test]
    fn a_connect_is_associating_until_it_is_due() {
        let mut i = fresh();
        let p = parse(SEED_WPA2);
        let at = attempt(CONNECTION_MODE_PROFILE, &p, pick(&p, &[])).unwrap();
        i.link = Link::Connecting { due: 10, ok: true, attempt: at };
        assert_eq!(u32_at(&sim(&i).query(OP_INTERFACE_STATE).unwrap().1, 0), STATE_ASSOCIATING);
        assert_eq!(sim(&i).query(OP_CURRENT_CONNECTION), Err(NtStatus::INVALID_DEVICE_STATE));
        i.settle(9);
        assert!(matches!(i.link, Link::Connecting { .. }));
        i.settle(10);
        let (_, c) = sim(&i).query(OP_CURRENT_CONNECTION).unwrap();
        assert_eq!(u32_at(&c, 4), CONNECTION_MODE_PROFILE);
        // A failed one ends disconnected.
        let at = attempt(CONNECTION_MODE_PROFILE, &p, None).unwrap();
        i.link = Link::Connecting { due: 20, ok: false, attempt: at };
        i.settle(20);
        assert!(matches!(i.link, Link::Disconnected));
    }

    fn with_key(ssid: &str, auth: &str, key: &str, kind: &str) -> Profile {
        parse(&alloc::format!(
            "<WLANProfile><name>t</name><SSIDConfig><SSID><name>{ssid}</name></SSID></SSIDConfig>\
             <connectionType>ESS</connectionType><MSM><security><authEncryption>\
             <authentication>{auth}</authentication><encryption>AES</encryption></authEncryption>\
             <sharedKey><keyType>{kind}</keyType><protected>false</protected>\
             <keyMaterial>{key}</keyMaterial></sharedKey></security></MSM></WLANProfile>"
        ))
    }

    #[test]
    fn the_access_points_take_their_keys_and_refuse_others() {
        let wpa2 = &SIM.bsses[0];
        let ok = with_key("gala-wpa2", "WPA2PSK", "gala-wpa2-passphrase", "passPhrase");
        let (reason, assoc) = join(&ok);
        assert_eq!(reason, REASON_SUCCESS);
        let assoc = assoc.unwrap();
        assert_eq!(assoc.sta.state(), mlme::State::Connected);
        assert!(!assoc.sta.mfp());
        // A wrong pass-phrase: the AP cannot verify message 2's MIC.
        let wrong = with_key("gala-wpa2", "WPA2PSK", "not-the-passphrase", "passPhrase");
        let (reason, assoc) = join(&wrong);
        assert_eq!(reason, REASON_MSMSEC_PSK_MISMATCH_SUSPECTED);
        assert!(assoc.is_none());
        // The PSK itself, in either case.
        let psk = with_key("gala-wpa2", "WPA2PSK", &wpa2.psk.to_uppercase(), "networkKey");
        assert_eq!(join(&psk).0, REASON_SUCCESS);
        // SAE, with MFP; a wrong password fails SAE's confirm.
        let wpa3 = &SIM.bsses[1];
        let sae = with_key("gala-wpa3", "WPA3SAE", "gala-wpa3-passphrase", "passPhrase");
        let (reason, assoc) = join(&sae);
        assert_eq!(reason, REASON_SUCCESS);
        assert!(assoc.unwrap().sta.mfp());
        let sae_wrong = with_key("gala-wpa3", "WPA3SAE", "not-the-passphrase", "passPhrase");
        assert_eq!(join(&sae_wrong).0, REASON_MSMSEC_PSK_MISMATCH_SUSPECTED);
        assert!(wpa3.takes(&sae) && !wpa2.takes(&sae));
        // A WPA2 profile is not for the WPA3 network of the same SSID.
        assert_eq!(pick(&with_key("gala-wpa3", "WPA2PSK", "12345678", "passPhrase"), &[]), None);
        // The desired BSSID list narrows the choice.
        assert_eq!(pick(&ok, &[[9; 6]]), None);
        assert_eq!(pick(&ok, &[wpa2.bssid]), Some((0, 3)));
        // Not heard: not in range.
        assert!(SIM.pick(&[], &ok, &[]).is_none());
        let o = try_join(&SIM, None, &ok, &MACHINE, 0, 0).unwrap();
        assert_eq!(o.reason, REASON_NETWORK_NOT_AVAILABLE);
    }

    #[test]
    fn a_profile_without_a_usable_key_fails_before_the_air() {
        let mut none = with_key("gala-wpa2", "WPA2PSK", "gala-wpa2-passphrase", "passPhrase");
        none.key = None;
        assert_eq!(join(&none).0, REASON_MSMSEC_UI_REQUEST_FAILURE);
        // A key sealed under another machine's key does not open.
        let ok = with_key("gala-wpa2", "WPA2PSK", "gala-wpa2-passphrase", "passPhrase");
        let o = try_join(&SIM, SIM.pick(&heard(), &ok, &[]), &ok, &[1; 32], 0, 0).unwrap();
        assert_eq!(o.reason, REASON_MSMSEC_PSK_MISMATCH_SUSPECTED);
    }

    #[test]
    fn failures_map_to_wlanapi_reason_codes() {
        use wpa::sae::SaeReject;
        let cases = [
            (Failure::AuthTimeout, 0x38003),
            (Failure::AssocRefused(17), 0x38002),
            (Failure::Sae(SaeReject::ConfirmMismatch), 0x48014),
            (Failure::Sae(SaeReject::GroupRefused), 0x38004),
            (Failure::KeyStartTimeout, 0x48004),
            (Failure::PskMismatchSuspected, 0x48014),
            (Failure::Handshake(wpa::Reject::RsneMismatch), 0x48009),
            (Failure::Handshake(wpa::Reject::Mic), 0x38006),
            (Failure::UnsupportedSecurity, 0x30002),
        ];
        for (f, code) in cases {
            assert_eq!(failure_reason(&f), code, "{f:?}");
            assert_ne!(reason_name(code), "a profile the schema refuses");
        }
    }

    #[test]
    fn the_scan_hears_what_the_access_points_beacon() {
        let heard = heard();
        assert_eq!(heard.len(), SIM.bsses.len());
        for (b, h) in SIM.bsses.iter().zip(&heard) {
            assert_eq!(h.bssid, b.bssid);
            assert!(h.probe_response);
            assert_eq!(u32::from(h.channel), b.channel);
            let mut ies = [0u8; IES_MAX];
            let n = b.ies(&mut ies);
            assert_eq!(h.ies(), &ies[..n]);
        }
        assert_eq!(heard[1].security(), mlme::Security::Sae);
        assert_eq!(heard[2].security(), mlme::Security::Open);
    }

    #[test]
    fn a_probe_reaches_what_the_network_routes() {
        let mut i = fresh();
        let Link::Connected(at) = &mut i.link else { panic!("connected") };
        let assoc = at.assoc.as_mut().unwrap();
        // gala-wpa2 has an uplink: its gateway and beyond answer, a host
        // inside its /24 that is not there does not.
        assert!(assoc.probe(&SIM, None));
        assert!(assoc.probe(&SIM, Some([10, 0, 2, 2])));
        assert!(!assoc.probe(&SIM, Some([192, 168, 2, 77])));
        assert_eq!(assoc.probes, 3);
        // gala-open is isolated: only its gateway.
        let open = parse(
            "<WLANProfile><name>o</name><SSIDConfig><SSID><name>gala-open</name></SSID>\
             </SSIDConfig><connectionType>ESS</connectionType><MSM><security><authEncryption>\
             <authentication>open</authentication><encryption>none</encryption>\
             </authEncryption></security></MSM></WLANProfile>",
        );
        let (reason, assoc) = join(&open);
        assert_eq!(reason, REASON_SUCCESS);
        let mut assoc = assoc.unwrap();
        assert!(assoc.probe(&SIM, None));
        assert!(!assoc.probe(&SIM, Some([10, 0, 2, 2])));
        // Leaving sends a Deauthentication the AP takes.
        assoc.leave(&SIM, wpa::frame::reason::DEAUTH_LEAVING);
        assert_eq!(assoc.sta.state(), mlme::State::Idle);
        assert!(assoc.ap.secured_station().is_none());
        assert!(!assoc.probe(&SIM, None));
    }

    #[test]
    fn the_scripted_psks_are_the_pass_phrases() {
        for b in SIM.bsses.iter().filter(|b| !b.psk.is_empty()) {
            let mut pmk = [0u8; 32];
            wpa::crypto::pbkdf2_hmac_sha1(b.passphrase.as_bytes(), b.ssid, 4096, &mut pmk);
            let hex: alloc::string::String =
                pmk.iter().map(|x| alloc::format!("{x:02x}")).collect();
            assert_eq!(b.psk, hex, "{:?}", core::str::from_utf8(b.ssid));
        }
    }

    #[test]
    fn autoconfig_skips_manual_profiles_and_wrong_keys() {
        let manual = parse(&SEED_WPA2.replace("<connectionMode>auto", "<connectionMode>manual"));
        assert!(SIM.autoconnect(&heard(), &[manual], &MACHINE).is_none());
        let wrong = with_key("gala-wpa2", "WPA2PSK", "wrong-passphrase", "passPhrase");
        let open = parse(
            "<WLANProfile><name>o</name><SSIDConfig><SSID><name>gala-open</name></SSID>\
             </SSIDConfig><connectionType>ESS</connectionType><MSM><security><authEncryption>\
             <authentication>open</authentication><encryption>none</encryption>\
             </authEncryption></security></MSM></WLANProfile>",
        );
        let at = SIM.autoconnect(&heard(), &[wrong, open], &MACHINE).unwrap();
        assert_eq!(at.ssid(), b"gala-open");
        assert_eq!(at.mode, CONNECTION_MODE_AUTO);
    }

    #[test]
    fn connection_notes_carry_wlan_connection_notification_data() {
        let p = parse(SEED_WPA2);
        let at = attempt(CONNECTION_MODE_TEMPORARY_PROFILE, &p, None).unwrap();
        let n = conn_note(5, ACM_CONNECTION_ATTEMPT_FAIL, [2; 16], &at, 0x48014);
        let e = n.encode();
        assert_eq!(u32_at(&e, 4), ACM_CONNECTION_ATTEMPT_FAIL);
        assert_eq!(u32_at(&e, 24), 572);
        let d = &e[28..];
        assert_eq!(u32_at(d, 0), CONNECTION_MODE_TEMPORARY_PROFILE);
        assert_eq!(wide_at(d, 4), "gala-wpa2");
        assert_eq!(u32_at(d, 516), 9);
        assert_eq!(&d[520..529], b"gala-wpa2");
        assert_eq!((u32_at(d, 552), u32_at(d, 556), u32_at(d, 560)), (1, 1, 0x48014));
    }

    #[test]
    fn a_cancelled_attempt_takes_back_only_its_pending_notes() {
        let mut q = Queue::with_room().unwrap();
        q.register(WLAN_NOTIFICATION_SOURCE_ACM);
        let mut n = note(30, ACM_CONNECTION_COMPLETE);
        q.push(n).unwrap();
        n.code = ACM_SCAN_COMPLETE;
        q.push(n).unwrap();
        let taken = q.cancel(|n| n.code == ACM_CONNECTION_COMPLETE && n.due > 10);
        assert_eq!((taken, q.queued()), (1, 1));
    }
}

// ---------------------------------------------------------------- across a kernel handover

/// The interface's connection as a kernel handover carries it
/// (`handover::wifi`): a saved profile's, by name, on the BSS it joined
/// (its index in the adapter's and its phy). The association is not
/// carried: both of its ends are this kernel's (the simulated air), so
/// the next kernel joins again, a new 4-way handshake, and tells no one
/// (its sessions saw no disconnection).
#[derive(Debug, PartialEq, Eq)]
pub struct CarriedLink {
    pub mode: u32,
    pub profile: Vec<u16>,
    pub bss: u32,
    pub phy: u32,
}

/// A session as a handover carries it: who opened it, what it is
/// registered for and what is queued (due ticks: the tick count goes on
/// across the handover).
#[derive(Debug, PartialEq, Eq)]
pub struct CarriedSession {
    pub id: u32,
    pub pid: u64,
    pub sources: u32,
    pub dropped: u64,
    pub notes: Vec<Note>,
}

/// The wireless state a handover carries beside the sessions.
#[derive(Debug, PartialEq, Eq)]
pub struct CarriedWlan {
    /// The profiles were loaded (the device was opened): the next kernel
    /// loads them at once, with `link` instead of autoconfig's join.
    pub loaded: bool,
    /// Sessions opened so far (ids go on counting from there).
    pub opened: u32,
    pub link: Option<CarriedLink>,
    /// The last trial connection (ended), and how many there were.
    pub trial: Option<Trial>,
    pub trials: u32,
}

/// What the wireless interfaces hold that a handover cannot carry now:
/// a connection being made (its end is due on the air's clock), a trial
/// under way (its probes), a connection on a temporary profile (its XML
/// is not kept). Each is short-lived; None when there is none.
pub fn handover_refusal() -> Option<&'static str> {
    let mut w = WLAN.lock();
    w.iface.settle(super::platform::ticks());
    if w.trial.as_ref().is_some_and(|t| t.state == TRIAL_PENDING) {
        return Some("a trial Wi-Fi connection under way (gala wifi connect --trial)");
    }
    match &w.iface.link {
        Link::Connecting { .. } => Some("a Wi-Fi connection being made"),
        Link::Connected(at) if at.mode == CONNECTION_MODE_TEMPORARY_PROFILE => {
            Some("a Wi-Fi connection on a temporary profile (not carried yet)")
        }
        Link::Connected(at) if w.iface.profile(&at.profile).is_none() || at.bss.is_none() => {
            Some("a Wi-Fi connection whose profile is gone")
        }
        _ => None,
    }
}

/// The interfaces' state for a handover (every program stopped); None
/// when the device was never opened.
pub fn carry() -> Result<Option<CarriedWlan>, NtStatus> {
    let opened = TABLE.lock().opened;
    let w = WLAN.lock();
    if !w.loaded && opened == 0 {
        return Ok(None);
    }
    let link = match &w.iface.link {
        Link::Connected(at) => {
            let (bss, phy) = at.bss.ok_or(NtStatus::INVALID_DEVICE_STATE)?;
            let mut profile = Vec::new();
            profile.try_extend_from_slice(&at.profile).map_err(|_| NtStatus::NO_MEMORY)?;
            Some(CarriedLink { mode: at.mode, profile, bss: bss as u32, phy })
        }
        Link::Disconnected => None,
        Link::Connecting { .. } => return Err(NtStatus::INVALID_DEVICE_STATE),
    };
    let trial = match &w.trial {
        Some(t) => Some(t.try_clone().map_err(|_| NtStatus::NO_MEMORY)?),
        None => None,
    };
    Ok(Some(CarriedWlan { loaded: w.loaded, opened, link, trial, trials: w.trials }))
}

/// Session `file` for a handover.
pub fn carry_session(file: &File) -> Result<CarriedSession, NtStatus> {
    let mut table = TABLE.lock();
    let s = table.find(file.id)?;
    let mut notes = Vec::new();
    notes.try_extend_from_slice(&s.queue.notes).map_err(|_| NtStatus::NO_MEMORY)?;
    Ok(CarriedSession {
        id: s.id,
        pid: s.pid,
        sources: s.queue.sources,
        dropped: s.queue.dropped,
        notes,
    })
}

/// A carried session as a file object again (the next kernel, before the
/// programs' threads start): its registration and queue as they were; a
/// thread that was in IOCTL_WAIT makes the call again
/// (`syscalls::restart_as`).
pub fn adopt_session(c: CarriedSession) -> Result<ObjectRef, NtStatus> {
    let notify = Event { kind: EventType::Notification, dispatcher: Dispatcher::new(0) };
    let wake = KObject::new(ObjectBody::Event(notify)).map_err(|_| NtStatus::NO_MEMORY)?;
    let mut queue = Queue::with_room()?;
    if c.notes.len() > QUEUE_MAX {
        return Err(NtStatus::INVALID_PARAMETER);
    }
    queue.sources = c.sources & WLAN_NOTIFICATION_SOURCE_ALL;
    queue.dropped = c.dropped;
    queue.notes.try_extend_from_slice(&c.notes).map_err(|_| NtStatus::NO_MEMORY)?;
    let queued = queue.queued();
    {
        let mut table = TABLE.lock();
        if table.sessions.len() >= SESSION_MAX || table.sessions.iter().any(|s| s.id == c.id) {
            return Err(NtStatus::INVALID_PARAMETER);
        }
        table.opened = table.opened.max(c.id);
        let session = Session { id: c.id, pid: c.pid, queue, wake, waiting: false };
        table.sessions.try_push(session).map_err(|_| NtStatus::NO_MEMORY)?;
    }
    let file = File { id: c.id, dispatcher: Dispatcher::new(1) };
    let object = KObject::new(ObjectBody::WlanFile(file)).map_err(|_| NtStatus::NO_MEMORY)?;
    log!(
        info,
        "wlan: session {} (pid {}) carried by the handover: sources {:#x}, {queued} queued",
        c.id,
        c.pid,
        c.sources
    );
    event("adopt", c.id, c.pid, format_args!(r#","queued":{queued}"#));
    Ok(object)
}

/// Takes the carried state, after the sessions (`adopt_session`): the
/// profiles loaded and the carried connection joined again. One that
/// cannot be joined again is told to the sessions as a disconnection
/// (REASON_NETWORK_NOT_AVAILABLE), as it would be at the network's loss.
pub fn adopt(c: CarriedWlan) -> Result<(), NtStatus> {
    if c.loaded && adapters().is_empty() {
        log!(warn, "wlan: the handover carried a wireless interface this boot does not have");
        return Err(NtStatus::INVALID_PARAMETER);
    }
    {
        let mut table = TABLE.lock();
        table.opened = table.opened.max(c.opened);
    }
    {
        let mut w = WLAN.lock();
        w.trials = c.trials;
        w.trial = c.trial;
    }
    if !c.loaded {
        return Ok(());
    }
    let lost = load(Some(c.link.as_ref()))?;
    if lost && let Some(l) = &c.link {
        let a = &SIM;
        let b = a.bsses.get(l.bss as usize).ok_or(NtStatus::INVALID_PARAMETER)?;
        log!(
            warn,
            "wlan: the connection to {} (profile {}) the handover carried could not be made \
             again: disconnected",
            SsidText(b.ssid),
            Wide(&l.profile)
        );
        let mut at = Attempt {
            mode: l.mode,
            profile: Vec::new(),
            ssid: [0; 32],
            ssid_len: b.ssid.len().min(32),
            secured: false,
            bss: Some((l.bss as usize, l.phy)),
            assoc: None,
        };
        at.profile.try_extend_from_slice(&l.profile).map_err(|_| NtStatus::NO_MEMORY)?;
        at.ssid[..at.ssid_len].copy_from_slice(&b.ssid[..at.ssid_len]);
        let now = super::platform::ticks();
        notify(&conn_note(now, ACM_DISCONNECTED, a.guid, &at, REASON_NETWORK_NOT_AVAILABLE));
    }
    Ok(())
}

/// The carried connection joined again: its profile on its BSS; None
/// when either is gone or the join fails (the reason is logged by
/// `try_join`).
fn rejoin(
    heard: &[mlme::Bss],
    profiles: &[Profile],
    machine: &[u8; 32],
    l: &CarriedLink,
) -> Result<Option<Attempt>, NtStatus> {
    let Some(p) = profiles.iter().find(|p| p.name == l.profile) else { return Ok(None) };
    let b = l.bss as usize;
    let Some(bss) = SIM.bsses.get(b) else { return Ok(None) };
    let Some(h) = heard.iter().find(|h| h.bssid == bss.bssid) else { return Ok(None) };
    let joined = try_join(&SIM, Some((b, l.phy, h.clone())), p, machine, 0, 0)?;
    let Some(assoc) = joined.assoc else { return Ok(None) };
    let mut at = attempt(l.mode, p, Some((b, l.phy)))?;
    at.assoc = Some(assoc);
    Ok(Some(at))
}
