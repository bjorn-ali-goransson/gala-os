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

use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

use super::object::{Event, EventType, KObject, ObjectBody, ObjectRef};
use super::status::NtStatus;
use super::wait::{self, Dispatcher, Timeout};
use crate::mm::heap::TryVec;
use crate::sync::IrqMutex;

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

/// The longest input any request takes (IOCTL_BSS_LIST's).
pub const INPUT_MAX: usize = BSS_INPUT;
/// IOCTL_BSS_LIST's input: GUID 0, has SSID 16, DOT11_SSID 20 (length,
/// 32 bytes), BSS type 56, security 60.
pub const BSS_INPUT: usize = 64;

/// How long the simulated radio takes over a scan (Windows' took about
/// 6.4 s on the measured laptop; the driver's dwell is the hardware's,
/// and a simulation has none to wait for, so this is short).
pub const SCAN_MS: u64 = 250;

/// Sessions at once, notifications queued on one, and the data one
/// carries: what a program can make the kernel hold is bounded.
const SESSION_MAX: usize = 64;
const QUEUE_MAX: usize = 32;
pub const NOTE_DATA_MAX: usize = 16;

// wlanapi.h, wlantypes.h, windot11.h.
pub const WLAN_NOTIFICATION_SOURCE_ACM: u32 = 0x8;
pub const WLAN_NOTIFICATION_SOURCE_ALL: u32 = 0xffff;
pub const ACM_SCAN_COMPLETE: u32 = 7;

const VT_QUERY_ONLY: u32 = 0;
const VT_SET_BY_USER: u32 = 2;

const STATE_CONNECTED: u32 = 1;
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

    /// 802.11's capability information: ESS, privacy, short slot time
    /// (2.4 GHz).
    fn capability(&self) -> u16 {
        let mut c = 0x0001;
        if self.security() {
            c |= 0x0010;
        }
        if !self.five_ghz() {
            c |= 0x0400;
        }
        c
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

    /// The beacon's information elements: SSID, Supported Rates, DS
    /// Parameter Set (the channel) and, secured, the RSN element (CCMP-128
    /// group and pairwise, AKM PSK or SAE; SAE with MFP required).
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
}

/// The IEs' room: an SSID's, eight rates', the channel's and an RSNE's.
const IES_MAX: usize = 2 + 32 + 2 + 8 + 3 + 22;

/// One saved profile.
pub struct Profile {
    /// Its name (ASCII), which is also its network's SSID.
    pub name: &'static str,
    /// WLAN_PROFILE_INFO's flags: 0 for an all-user profile.
    pub flags: u32,
}

/// One wireless interface.
pub struct Adapter {
    pub guid: [u8; 16],
    pub description: &'static str,
    /// DOT11_PHY_TYPE of each phy, by index.
    pub phys: &'static [u32],
    pub bsses: &'static [Bss],
    pub profiles: &'static [Profile],
    /// The BSS it is associated with, if any (an index in `bsses`), and
    /// the phy index the connection is on.
    pub connected: Option<(usize, u32)>,
}

/// The simulated adapter (`wlan=sim`). The GUID's first field spells
/// "gala"; the BSSIDs are locally administered addresses.
pub static SIM: Adapter = Adapter {
    guid: [
        0x61, 0x6c, 0x61, 0x67, 0x57, 0x00, 0x69, 0x46, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x01,
    ],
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
        },
    ],
    profiles: &[Profile { name: "gala-wpa2", flags: 0 }],
    connected: Some((0, 3)),
};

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

/// The interfaces there are.
fn adapters() -> &'static [Adapter] {
    if SIMULATED.load(Ordering::SeqCst) { core::slice::from_ref(&SIM) } else { &[] }
}

fn adapter(guid: &[u8; 16]) -> Result<&'static Adapter, NtStatus> {
    adapters().iter().find(|a| &a.guid == guid).ok_or(NtStatus::NOT_FOUND)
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

/// A DOT11_SSID (length, 32 bytes).
fn put_ssid(out: &mut [u8], at: usize, ssid: &[u8]) {
    put32(out, at, ssid.len() as u32);
    put(out, at + 4, ssid);
}

fn zeroed(len: usize) -> Result<Vec<u8>, NtStatus> {
    let mut v = Vec::new();
    v.try_reserve_exact(len).map_err(|_| NtStatus::NO_MEMORY)?;
    v.resize(len, 0);
    Ok(v)
}

/// WLAN_INTERFACE_INFO_LIST: count, index 0, then per interface its GUID,
/// description and state.
pub fn interface_list(list: &[Adapter]) -> Result<Vec<u8>, NtStatus> {
    let mut out = zeroed(8 + list.len() * INTERFACE_INFO)?;
    put32(&mut out, 0, list.len() as u32);
    for (i, a) in list.iter().enumerate() {
        let e = 8 + i * INTERFACE_INFO;
        put(&mut out, e, &a.guid);
        put_wide(&mut out, e + 16, a.description);
        put32(&mut out, e + 528, a.state());
    }
    Ok(out)
}

impl Adapter {
    fn state(&self) -> u32 {
        if self.connected.is_some() { STATE_CONNECTED } else { 4 }
    }

    fn connection(&self) -> Option<(&Bss, u32)> {
        self.connected.map(|(i, phy)| (&self.bsses[i], phy))
    }

    /// The profile for an SSID, if one is saved.
    fn profile_for(&self, ssid: &[u8]) -> Option<&Profile> {
        self.profiles.iter().find(|p| p.name.as_bytes() == ssid)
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
                put32(&mut out, 0, self.phys.len() as u32);
                for i in 0..self.phys.len() {
                    put32(&mut out, 4 + i * 12, i as u32);
                    put32(&mut out, 8 + i * 12, RADIO_ON);
                    put32(&mut out, 12 + i * 12, RADIO_ON);
                }
                Ok((VT_SET_BY_USER, out))
            }
            OP_CURRENT_CONNECTION => {
                let (bss, phy_index) = self.connection().ok_or(NtStatus::INVALID_DEVICE_STATE)?;
                let mut out = zeroed(CONNECTION_ATTRIBUTES)?;
                let profile = self.profile_for(bss.ssid).map_or("", |p| p.name);
                put32(&mut out, 0, STATE_CONNECTED);
                put32(&mut out, 4, CONNECTION_MODE_AUTO);
                put_wide(&mut out, 8, profile);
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
                let (bss, _) = self.connection().ok_or(NtStatus::INVALID_DEVICE_STATE)?;
                dword(VT_QUERY_ONLY, bss.channel)
            }
            OP_RSSI => {
                let (bss, _) = self.connection().ok_or(NtStatus::INVALID_DEVICE_STATE)?;
                dword(VT_QUERY_ONLY, bss.rssi as u32)
            }
            9..=11 | 13..=18 | OP_STATISTICS => {
                super::ledger::record("wlanapi.dll!WlanQueryInterface", "opcode", opcode.into());
                Err(NtStatus::NOT_SUPPORTED)
            }
            _ => Err(NtStatus::NOT_SUPPORTED),
        }
    }

    /// The networks: each distinct (SSID, BSS type) with its BSSes.
    fn networks(&self) -> impl Iterator<Item = (usize, &Bss)> {
        self.bsses
            .iter()
            .enumerate()
            .filter(|&(i, b)| !self.bsses[..i].iter().any(|o| o.ssid == b.ssid))
    }

    /// WLAN_AVAILABLE_NETWORK_LIST. A network with a saved profile is
    /// listed once per profile (its name, HAS_PROFILE, and CONNECTED for
    /// the one connected), then every network once more with no profile
    /// and neither flag: what Windows answered with flags 0 (measured,
    /// `wlan_test`). No ad hoc or hidden-network profiles are saved, so
    /// the flags that would add them add nothing.
    pub fn available_networks(&self) -> Result<Vec<u8>, NtStatus> {
        let with_profile = self.networks().filter(|(_, b)| self.profile_for(b.ssid).is_some());
        let count = with_profile.count() + self.networks().count();
        let mut out = zeroed(8 + count * AVAILABLE_NETWORK)?;
        put32(&mut out, 0, count as u32);
        let connected_ssid = self.connection().map(|(b, _)| b.ssid);
        let mut k = 0;
        let mut entry = |out: &mut [u8], bss: &Bss, profile: Option<&Profile>| {
            let e = 8 + k * AVAILABLE_NETWORK;
            k += 1;
            if let Some(p) = profile {
                put_wide(out, e, p.name);
            }
            put_ssid(out, e + 512, bss.ssid);
            put32(out, e + 548, BSS_INFRASTRUCTURE);
            let same = self.bsses.iter().filter(|o| o.ssid == bss.ssid);
            put32(out, e + 552, same.clone().count() as u32);
            put32(out, e + 556, 1);
            put32(out, e + 564, 1);
            put32(out, e + 568, bss.phy);
            put32(out, e + 604, same.map(Bss::quality).max().unwrap_or(0));
            put32(out, e + 608, u32::from(bss.security()));
            put32(out, e + 612, bss.auth);
            put32(out, e + 616, bss.cipher);
            let mut flags = 0;
            if profile.is_some() {
                flags |= NETWORK_HAS_PROFILE;
                if connected_ssid == Some(bss.ssid) {
                    flags |= NETWORK_CONNECTED;
                }
            }
            put32(out, e + 620, flags);
        };
        for (_, bss) in self.networks() {
            if let Some(p) = self.profile_for(bss.ssid) {
                entry(&mut out, bss, Some(p));
            }
        }
        for (_, bss) in self.networks() {
            entry(&mut out, bss, None);
        }
        Ok(out)
    }

    /// WLAN_BSS_LIST: the BSSes `filter` keeps, the IEs of each after all
    /// the entries (ulIeOffset is from the entry's start). `tsf_us` is
    /// the time the beacons were heard by the APs' clocks (they started
    /// with the adapter), `host_time` by the system's (100 ns).
    pub fn bss_list(
        &self,
        filter: impl Fn(&Bss) -> bool,
        tsf_us: u64,
        host_time: u64,
    ) -> Result<Vec<u8>, NtStatus> {
        let n = self.bsses.iter().filter(|b| filter(b)).count();
        let mut ies = [0u8; IES_MAX];
        let ie_total: usize =
            self.bsses.iter().filter(|b| filter(b)).map(|b| b.ies(&mut ies)).sum();
        let total = 8 + n * BSS_ENTRY + ie_total;
        let mut out = zeroed(total)?;
        put32(&mut out, 0, total as u32);
        put32(&mut out, 4, n as u32);
        let mut ie_at = 8 + n * BSS_ENTRY;
        for (k, bss) in self.bsses.iter().filter(|b| filter(b)).enumerate() {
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
            put(&mut out, e + 66, &100u16.to_le_bytes());
            put(&mut out, e + 72, &tsf_us.to_le_bytes());
            put(&mut out, e + 80, &host_time.to_le_bytes());
            put(&mut out, e + 88, &bss.capability().to_le_bytes());
            put32(&mut out, e + 92, bss.freq_khz);
            // WLAN_RATE_SET: the rates in 500 kb/s, 0x8000 a basic one.
            let rates = bss.rates();
            put32(&mut out, e + 96, (rates.len() * 2) as u32);
            for (r, &rate) in rates.iter().enumerate() {
                let v = u16::from(rate & 0x7f) | if rate & 0x80 != 0 { 0x8000 } else { 0 };
                put(&mut out, e + 100 + 2 * r, &v.to_le_bytes());
            }
            let len = bss.ies(&mut ies);
            put(&mut out, ie_at, &ies[..len]);
            put32(&mut out, e + 352, (ie_at - e) as u32);
            put32(&mut out, e + 356, len as u32);
            ie_at += len;
        }
        Ok(out)
    }

    /// WLAN_PROFILE_INFO_LIST: names and flags.
    pub fn profile_list(&self) -> Result<Vec<u8>, NtStatus> {
        let n = self.profiles.len();
        let mut out = zeroed(8 + n * PROFILE_INFO)?;
        put32(&mut out, 0, n as u32);
        for (k, p) in self.profiles.iter().enumerate() {
            let e = 8 + k * PROFILE_INFO;
            put_wide(&mut out, e, p.name);
            put32(&mut out, e + 512, p.flags);
        }
        Ok(out)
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

/// The name of a status a request here fails with, for the log.
fn status_name(status: NtStatus) -> &'static str {
    match status {
        NtStatus::NOT_FOUND => " (STATUS_NOT_FOUND: no such interface)",
        NtStatus::NOT_SUPPORTED => " (STATUS_NOT_SUPPORTED: no answer to that opcode)",
        NtStatus::INVALID_DEVICE_STATE => " (STATUS_INVALID_DEVICE_STATE: not connected)",
        NtStatus::INVALID_PARAMETER => " (STATUS_INVALID_PARAMETER)",
        NtStatus::NO_MEMORY => " (STATUS_NO_MEMORY)",
        _ => "",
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
    let mut name = Vec::new();
    for c in DEVICE.encode_utf16() {
        name.try_push(c).map_err(|_| NtStatus::NO_MEMORY)?;
    }
    super::namespace::create(None, &name, device, false, false)?;
    Ok(())
}

/// An open of the device by process `pid`: a new session.
pub fn open(pid: u64) -> Result<ObjectRef, NtStatus> {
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
    let out = interface_list(adapters())?;
    log!(info, "wlan: session {}: {} interfaces", file.id, adapters().len());
    Ok(out)
}

/// IOCTL_QUERY.
pub fn query(file: &File, input: &[u8]) -> Result<Vec<u8>, NtStatus> {
    let guid = guid_of(input)?;
    let opcode = u32_of(input, 16)?;
    let answer = adapter(&guid).and_then(|a| a.query(opcode));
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
    let due = super::platform::ticks() + (SCAN_MS * super::platform::TICK_HZ).div_ceil(1000);
    let note = Note {
        due,
        source: WLAN_NOTIFICATION_SOURCE_ACM,
        code: ACM_SCAN_COMPLETE,
        guid,
        data_len: 0,
        data: [0; NOTE_DATA_MAX],
    };
    let (mut told, mut full) = (0, 0);
    {
        // Each session told is woken under the table's lock, as
        // `wait_note` clears its event under it (the table before the
        // dispatcher, in both).
        let mut table = TABLE.lock();
        for s in &mut table.sessions {
            match s.queue.push(note) {
                Ok(true) => {
                    told += 1;
                    wait::set_signal(&s.wake, 1);
                }
                Ok(false) => {}
                Err(_) => full += 1,
            }
        }
    }
    let pid = session_pid(file.id);
    log!(
        info,
        "wlan: session {} scan {}: {} BSSes, scan_complete in {SCAN_MS} ms to {told} sessions{}",
        file.id,
        GuidText(&guid),
        a.bsses.len(),
        if full > 0 { " (some queues full: dropped)" } else { "" }
    );
    event(
        "scan",
        file.id,
        pid,
        format_args!(r#","bsses":{},"told":{told},"full":{full}"#, a.bsses.len()),
    );
    Ok(())
}

/// IOCTL_AVAILABLE.
pub fn available(file: &File, input: &[u8]) -> Result<Vec<u8>, NtStatus> {
    let guid = guid_of(input)?;
    let out = adapter(&guid)?.available_networks()?;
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
    let tsf_us = super::platform::ticks() * 1_000_000 / super::platform::TICK_HZ;
    let out = a.bss_list(keep, tsf_us, super::platform::system_time())?;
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
    let out = adapter(&guid)?.profile_list()?;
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

/// The state dump's line: sessions, their registrations and queues.
pub struct Summary;

impl core::fmt::Display for Summary {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let Some(table) = TABLE.try_lock() else { return f.write_str("(lock held)") };
        write!(f, "{} interfaces, {} sessions", adapters().len(), table.sessions.len())?;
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
    TABLE.try_lock().is_none_or(|t| !t.sessions.is_empty())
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

    #[test]
    fn ioctl_codes_are_buffered_network_vendor_codes() {
        assert_eq!(IOCTL_ENUM_INTERFACES, 0x0012_2000);
        assert_eq!(IOCTL_WAIT, 0x0012_201c);
        assert_eq!(IOCTL_ENUM_INTERFACES & 3, METHOD_BUFFERED);
    }

    #[test]
    fn interface_list_is_wlanapi_h_s() {
        let out = interface_list(core::slice::from_ref(&SIM)).unwrap();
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
            let (got_vt, data) = SIM.query(op).unwrap();
            assert_eq!((data.len(), got_vt), (size, vt), "opcode {op:#x}");
        }
        assert_eq!(u32_at(&SIM.query(OP_BSS_TYPE).unwrap().1, 0), BSS_ANY);
        assert_eq!(u32_at(&SIM.query(OP_CURRENT_OPERATION_MODE).unwrap().1, 0), 4);
        assert_eq!(SIM.query(OP_RSSI).unwrap().1, (-55i32).to_le_bytes());
        assert_eq!(u32_at(&SIM.query(OP_CHANNEL_NUMBER).unwrap().1, 0), 6);
        assert_eq!(SIM.query(0x0fff_fff0), Err(NtStatus::NOT_SUPPORTED));
    }

    #[test]
    fn radio_state_lists_five_phys_on() {
        let (_, r) = SIM.query(OP_RADIO_STATE).unwrap();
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
        let (_, c) = SIM.query(OP_CURRENT_CONNECTION).unwrap();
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
        let a = Adapter { connected: None, ..SIM_COPY };
        assert_eq!(a.query(OP_CURRENT_CONNECTION), Err(NtStatus::INVALID_DEVICE_STATE));
        assert_eq!(a.query(OP_RSSI), Err(NtStatus::INVALID_DEVICE_STATE));
        assert_eq!(a.query(OP_CHANNEL_NUMBER), Err(NtStatus::INVALID_DEVICE_STATE));
        assert_eq!(u32_at(&a.query(OP_INTERFACE_STATE).unwrap().1, 0), 4);
    }

    const SIM_COPY: Adapter = Adapter {
        guid: [7; 16],
        description: "copy",
        phys: &[PHY_HT],
        bsses: &[],
        profiles: &[],
        connected: None,
    };

    #[test]
    fn available_networks_list_a_profiled_network_twice() {
        let out = SIM.available_networks().unwrap();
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
        let out = SIM.bss_list(|_| true, 123, 456).unwrap();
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
        let out = SIM.bss_list(wanted, 0, 0).unwrap();
        assert_eq!(u32_at(&out, 4), 1);
        assert_eq!(&out[8 + 4..8 + 13], b"gala-open");
    }

    #[test]
    fn profile_list_names_the_one_profile() {
        let out = SIM.profile_list().unwrap();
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
        ssid: b"x",
        bssid: [0; 6],
        channel: 1,
        freq_khz: 2_412_000,
        rssi: -60,
        phy: PHY_HT,
        auth: AUTH_OPEN,
        cipher: CIPHER_NONE,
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
}
