//! WLAN profiles (ROADMAP WF layer 2; ARCHITECTURE "Wireless interfaces
//! and wlanapi"): the XML of Microsoft's WLANProfile schema
//! (learn.microsoft.com, "WLAN_profile Schema") read into what gala's
//! simulated adapter connects with, checked as the schema says, and
//! written back the way WlanGetProfile gives it.
//!
//! The elements read: `name`; `SSIDConfig/SSID` with `hex` (which wins
//! when both are there) or `name`, and `nonBroadcast`; `connectionType`
//! (ESS; IBSS is ERROR_NO_MATCH: the adapter does no ad hoc networks);
//! `connectionMode` (auto, the default, or manual); `MSM/security`'s
//! `authEncryption` (`authentication`, `encryption`, `useOneX`) and
//! `sharedKey` (`keyType`, `protected`, `keyMaterial`). Any other
//! element is read past and not kept (logged by the caller: what gala's
//! adapter has no use for yet).
//!
//! **The key is kept protected**, in memory as on the disk: a profile
//! holds its key material only as a blob sealed with the machine's wlan
//! key (`seal`/`open`), and it is opened only to connect and for
//! WlanGetProfile's plaintext key, into a buffer wiped after use. The
//! sealing is HMAC-SHA256 (the kernel's own SHA-256, `trust::sha256`) as
//! a PRF in counter mode, encrypt-then-MAC: the kernel uses no vector
//! registers, and RustCrypto's AES and SHA crates choose AES-NI, SHA-NI
//! and AVX2 code at run time (WORKFLOW "Vector state").

use alloc::vec::Vec;

use zeroize::Zeroize;

use super::xml::{self, Doc, Writer, XmlError};
use crate::mm::heap::TryVec;
use crate::trust::sha256;

// wlanapi.h's reason codes a profile is refused with (the
// L2_REASON_CODE_PROFILE_BASE and _DOT11_SECURITY_BASE ranges).
pub const REASON_INVALID_PROFILE_SCHEMA: u32 = 0x0008_0001;
pub const REASON_INVALID_PROFILE_NAME: u32 = 0x0008_0003;
pub const REASON_INVALID_BSS_TYPE: u32 = 0x0008_000d;
pub const REASON_PROFILE_SSID_INVALID: u32 = 0x0008_0013;
pub const REASON_MSMSEC_PROFILE_PSK_PRESENT: u32 = 0x0004_0002;
pub const REASON_MSMSEC_PROFILE_KEY_LENGTH: u32 = 0x0004_0003;
pub const REASON_MSMSEC_PROFILE_PSK_LENGTH: u32 = 0x0004_0004;
pub const REASON_MSMSEC_PROFILE_NO_AUTH_CIPHER_SPECIFIED: u32 = 0x0004_0005;
pub const REASON_MSMSEC_PROFILE_INVALID_AUTH_CIPHER: u32 = 0x0004_0009;
pub const REASON_MSMSEC_PROFILE_PASSPHRASE_CHAR: u32 = 0x0004_0016;
pub const REASON_MSMSEC_PROFILE_KEYMATERIAL_CHAR: u32 = 0x0004_0017;
pub const REASON_MSMSEC_PROFILE_WRONG_KEYTYPE: u32 = 0x0004_0018;
pub const REASON_MSMSEC_PROFILE_UNSUPPORTED_AUTH: u32 = 0x0004_0023;
pub const REASON_MSMSEC_PROFILE_UNSUPPORTED_CIPHER: u32 = 0x0004_0024;

/// What a profile could not be made from: wlanapi's reason code, or no
/// memory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// ERROR_BAD_PROFILE with this reason code.
    Bad(u32),
    /// ERROR_NO_MATCH: the adapter cannot do what it asks (ad hoc).
    NoMatch(u32),
    NoMemory,
}

impl From<XmlError> for Refusal {
    fn from(e: XmlError) -> Refusal {
        match e {
            XmlError::NoMemory => Refusal::NoMemory,
            _ => Refusal::Bad(REASON_INVALID_PROFILE_SCHEMA),
        }
    }
}

/// The authentication the profile names (the schema's `authentication`
/// values gala's adapter connects with; the others are refused with
/// UNSUPPORTED_AUTH and recorded).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Auth {
    Open,
    Wpa2Psk,
    Wpa3Sae,
}

impl Auth {
    pub fn schema_name(self) -> &'static str {
        match self {
            Auth::Open => "open",
            Auth::Wpa2Psk => "WPA2PSK",
            Auth::Wpa3Sae => "WPA3SAE",
        }
    }

    /// Its DOT11_AUTH_ALGORITHM (windot11.h).
    pub fn algorithm(self) -> u32 {
        match self {
            Auth::Open => 1,
            Auth::Wpa2Psk => 7,
            Auth::Wpa3Sae => 9,
        }
    }
}

/// A sealed key: what kind it is, and the blob.
pub struct Key {
    /// `networkKey` (64 hex digits, the PSK itself) rather than
    /// `passPhrase`.
    pub network_key: bool,
    pub sealed: [u8; SEALED_LEN],
}

/// One profile.
pub struct Profile {
    /// Its name (case-sensitive, as Microsoft documents profile names).
    pub name: Vec<u16>,
    /// WLAN_PROFILE_USER, or 0 for an all-user profile.
    pub flags: u32,
    pub ssid: [u8; 32],
    pub ssid_len: usize,
    pub non_broadcast: bool,
    /// connectionMode manual (else auto: autoconfig may connect it).
    pub manual: bool,
    pub auth: Auth,
    /// The key, for a secured network; None for an open one, or a
    /// secured one saved without a key (connecting it then fails as
    /// Windows' would asking the user for one).
    pub key: Option<Key>,
    /// Elements read past (for the log).
    pub skipped: u32,
}

impl Profile {
    pub fn ssid(&self) -> &[u8] {
        &self.ssid[..self.ssid_len]
    }

    /// A copy (fallible: the name is on the heap).
    pub fn try_clone(&self) -> Result<Profile, Refusal> {
        let mut name = Vec::new();
        name.try_extend_from_slice(&self.name).map_err(|_| Refusal::NoMemory)?;
        Ok(Profile {
            name,
            flags: self.flags,
            ssid: self.ssid,
            ssid_len: self.ssid_len,
            non_broadcast: self.non_broadcast,
            manual: self.manual,
            auth: self.auth,
            key: self.key.as_ref().map(|k| Key { network_key: k.network_key, sealed: k.sealed }),
            skipped: self.skipped,
        })
    }

    /// Reads a profile from its XML. A key in plaintext is sealed with
    /// `machine` and `nonce`; a protected one must be a blob sealed with
    /// `machine` (what WlanGetProfile gave on this machine).
    pub fn from_xml(
        src: &[u16],
        flags: u32,
        machine: &[u8; 32],
        nonce: &[u8; 16],
    ) -> Result<Profile, Refusal> {
        let doc = Doc::parse(src)?;
        if !xml::eq_ascii(doc.name(0), "WLANProfile") {
            return Err(Refusal::Bad(REASON_INVALID_PROFILE_SCHEMA));
        }
        let mut skipped = 0;
        for c in doc.children(0) {
            let known = ["name", "SSIDConfig", "connectionType", "connectionMode", "MSM"];
            if !known.iter().any(|k| xml::eq_ascii(doc.name(c), k)) {
                skipped += 1;
            }
        }
        // The name: 1 to 255 characters (WLAN_MAX_NAME_LENGTH with its
        // NUL is 256).
        let name_node = doc.child(0, "name").ok_or(Refusal::Bad(REASON_INVALID_PROFILE_SCHEMA))?;
        let name_text = doc.text(name_node);
        if name_text.is_empty() || name_text.len() > 255 || name_text.contains(&0) {
            return Err(Refusal::Bad(REASON_INVALID_PROFILE_NAME));
        }
        let mut name = Vec::new();
        name.try_extend_from_slice(name_text).map_err(|_| Refusal::NoMemory)?;

        // The SSID: hex if given, else the name's UTF-8 octets.
        let ssid_node = doc
            .path(0, &["SSIDConfig", "SSID"])
            .ok_or(Refusal::Bad(REASON_INVALID_PROFILE_SCHEMA))?;
        let (ssid, ssid_len) = if let Some(hex) = doc.child(ssid_node, "hex") {
            let hex = doc.text(hex);
            let mut out = [0u8; 32];
            let n = hex_decode(hex, &mut out).ok_or(Refusal::Bad(REASON_PROFILE_SSID_INVALID))?;
            (out, n)
        } else if let Some(text) = doc.child(ssid_node, "name") {
            utf8_ssid(doc.text(text)).ok_or(Refusal::Bad(REASON_PROFILE_SSID_INVALID))?
        } else {
            return Err(Refusal::Bad(REASON_INVALID_PROFILE_SCHEMA));
        };
        if ssid_len == 0 {
            return Err(Refusal::Bad(REASON_PROFILE_SSID_INVALID));
        }
        let non_broadcast = match doc.path(0, &["SSIDConfig", "nonBroadcast"]) {
            Some(n) => boolean(doc.text(n))?,
            None => false,
        };

        let kind =
            doc.child(0, "connectionType").ok_or(Refusal::Bad(REASON_INVALID_PROFILE_SCHEMA))?;
        match doc.text(kind) {
            t if xml::eq_ascii(t, "ESS") => {}
            t if xml::eq_ascii(t, "IBSS") => return Err(Refusal::NoMatch(REASON_INVALID_BSS_TYPE)),
            _ => return Err(Refusal::Bad(REASON_INVALID_BSS_TYPE)),
        }
        let manual = match doc.child(0, "connectionMode").map(|n| doc.text(n)) {
            None => false,
            Some(t) if xml::eq_ascii(t, "auto") => false,
            Some(t) if xml::eq_ascii(t, "manual") => true,
            Some(_) => return Err(Refusal::Bad(REASON_INVALID_PROFILE_SCHEMA)),
        };

        let security =
            doc.path(0, &["MSM", "security"]).ok_or(Refusal::Bad(REASON_INVALID_PROFILE_SCHEMA))?;
        let ae = doc
            .child(security, "authEncryption")
            .ok_or(Refusal::Bad(REASON_MSMSEC_PROFILE_NO_AUTH_CIPHER_SPECIFIED))?;
        let (Some(auth), Some(cipher)) =
            (doc.child(ae, "authentication"), doc.child(ae, "encryption"))
        else {
            return Err(Refusal::Bad(REASON_MSMSEC_PROFILE_NO_AUTH_CIPHER_SPECIFIED));
        };
        let (auth, cipher) = (doc.text(auth), doc.text(cipher));
        let documented_auth = [
            "open",
            "shared",
            "WPA",
            "WPAPSK",
            "WPA2",
            "WPA2PSK",
            "WPA3",
            "WPA3ENT192",
            "WPA3ENT",
            "WPA3SAE",
            "OWE",
        ];
        let documented_cipher = ["none", "WEP", "TKIP", "AES", "GCMP", "GCMP256"];
        let auth = match auth {
            a if xml::eq_ascii(a, "open") => Auth::Open,
            a if xml::eq_ascii(a, "WPA2PSK") => Auth::Wpa2Psk,
            a if xml::eq_ascii(a, "WPA3SAE") => Auth::Wpa3Sae,
            a if documented_auth.iter().any(|d| xml::eq_ascii(a, d)) => {
                return Err(Refusal::Bad(REASON_MSMSEC_PROFILE_UNSUPPORTED_AUTH));
            }
            _ => return Err(Refusal::Bad(REASON_MSMSEC_PROFILE_INVALID_AUTH_CIPHER)),
        };
        let aes = xml::eq_ascii(cipher, "AES");
        let none = xml::eq_ascii(cipher, "none");
        if !aes && !none {
            return Err(Refusal::Bad(
                if documented_cipher.iter().any(|d| xml::eq_ascii(cipher, d)) {
                    REASON_MSMSEC_PROFILE_UNSUPPORTED_CIPHER
                } else {
                    REASON_MSMSEC_PROFILE_INVALID_AUTH_CIPHER
                },
            ));
        }
        // open goes with none, the PSK and SAE with AES (CCMP).
        if (auth == Auth::Open) != none {
            return Err(Refusal::Bad(REASON_MSMSEC_PROFILE_INVALID_AUTH_CIPHER));
        }
        if let Some(one_x) = doc.child(ae, "useOneX")
            && boolean(doc.text(one_x))?
        {
            return Err(Refusal::Bad(REASON_MSMSEC_PROFILE_UNSUPPORTED_AUTH));
        }

        let key = match doc.child(security, "sharedKey") {
            None => None,
            Some(_) if auth == Auth::Open => {
                return Err(Refusal::Bad(REASON_MSMSEC_PROFILE_PSK_PRESENT));
            }
            Some(sk) => Some(read_key(&doc, sk, auth, machine, nonce)?),
        };
        Ok(Profile { name, flags, ssid, ssid_len, non_broadcast, manual, auth, key, skipped })
    }

    /// The profile's XML as WlanGetProfile gives it: the key protected
    /// (`plain` None) or in plaintext.
    pub fn to_xml(&self, plain: Option<&[u8]>) -> Result<Vec<u16>, Refusal> {
        let mut w = Writer::new();
        w.raw("<?xml version=\"1.0\"?>\r\n")?;
        w.raw("<WLANProfile xmlns=\"http://www.microsoft.com/networking/WLAN/profile/v1\">\r\n")?;
        w.element(1, "name", &self.name)?;
        w.start(1, "SSIDConfig")?;
        w.start(2, "SSID")?;
        let mut hex = [0u8; 64];
        let n = hex_encode(self.ssid(), &mut hex);
        w.element_ascii(3, "hex", core::str::from_utf8(&hex[..n]).unwrap_or(""))?;
        // The name element only for an SSID that is text.
        if let Ok(text) = core::str::from_utf8(self.ssid())
            && !text.chars().any(char::is_control)
        {
            let mut units = [0u16; 32];
            let mut k = 0;
            for c in text.encode_utf16() {
                units[k] = c;
                k += 1;
            }
            w.element(3, "name", &units[..k])?;
        }
        w.end(2, "SSID")?;
        if self.non_broadcast {
            w.element_ascii(2, "nonBroadcast", "true")?;
        }
        w.end(1, "SSIDConfig")?;
        w.element_ascii(1, "connectionType", "ESS")?;
        w.element_ascii(1, "connectionMode", if self.manual { "manual" } else { "auto" })?;
        w.start(1, "MSM")?;
        w.start(2, "security")?;
        w.start(3, "authEncryption")?;
        w.element_ascii(4, "authentication", self.auth.schema_name())?;
        w.element_ascii(4, "encryption", if self.auth == Auth::Open { "none" } else { "AES" })?;
        w.element_ascii(4, "useOneX", "false")?;
        w.end(3, "authEncryption")?;
        if let Some(key) = &self.key {
            w.start(3, "sharedKey")?;
            w.element_ascii(
                4,
                "keyType",
                if key.network_key { "networkKey" } else { "passPhrase" },
            )?;
            match plain {
                Some(material) => {
                    w.element_ascii(4, "protected", "false")?;
                    w.element_ascii(
                        4,
                        "keyMaterial",
                        core::str::from_utf8(material).unwrap_or(""),
                    )?;
                }
                None => {
                    w.element_ascii(4, "protected", "true")?;
                    let mut hex = [0u8; 2 * SEALED_LEN];
                    let n = hex_encode(&key.sealed, &mut hex);
                    w.element_ascii(
                        4,
                        "keyMaterial",
                        core::str::from_utf8(&hex[..n]).unwrap_or(""),
                    )?;
                }
            }
            w.end(3, "sharedKey")?;
        }
        w.end(2, "security")?;
        w.end(1, "MSM")?;
        w.raw("</WLANProfile>\r\n")?;
        Ok(w.out)
    }
}

/// The schema's xs:boolean.
fn boolean(t: &[u16]) -> Result<bool, Refusal> {
    if xml::eq_ascii(t, "true") || xml::eq_ascii(t, "1") {
        Ok(true)
    } else if xml::eq_ascii(t, "false") || xml::eq_ascii(t, "0") {
        Ok(false)
    } else {
        Err(Refusal::Bad(REASON_INVALID_PROFILE_SCHEMA))
    }
}

/// An SSID's `name`: its UTF-8 octets, 1 to 32 of them.
fn utf8_ssid(units: &[u16]) -> Option<([u8; 32], usize)> {
    let mut out = [0u8; 32];
    let mut n = 0;
    for c in char::decode_utf16(units.iter().copied()) {
        let mut b = [0u8; 4];
        let bytes = c.ok()?.encode_utf8(&mut b).as_bytes();
        out.get_mut(n..n + bytes.len())?.copy_from_slice(bytes);
        n += bytes.len();
    }
    Some((out, n))
}

/// Hex digits (either case) into `out`: the octets written, None if not
/// hex or too long.
pub fn hex_decode(units: &[u16], out: &mut [u8]) -> Option<usize> {
    if !units.len().is_multiple_of(2) || units.len() / 2 > out.len() {
        return None;
    }
    let digit = |c: u16| char::from_u32(c.into()).and_then(|c| c.to_digit(16));
    for (i, pair) in units.chunks_exact(2).enumerate() {
        out[i] = (digit(pair[0])? * 16 + digit(pair[1])?) as u8;
    }
    Some(units.len() / 2)
}

/// Upper-case hex of `bytes` into `out` (twice as long); its length.
pub fn hex_encode(bytes: &[u8], out: &mut [u8]) -> usize {
    const DIGITS: &[u8; 16] = b"0123456789ABCDEF";
    for (i, b) in bytes.iter().enumerate() {
        out[2 * i] = DIGITS[usize::from(b >> 4)];
        out[2 * i + 1] = DIGITS[usize::from(b & 15)];
    }
    2 * bytes.len()
}

/// `sharedKey`: the key type, and the material checked as the schema
/// says (a pass-phrase 8 to 63 ASCII characters 32 to 126, a network key
/// 64 hex digits; SAE takes only a pass-phrase), then sealed.
fn read_key(
    doc: &Doc<'_>,
    sk: usize,
    auth: Auth,
    machine: &[u8; 32],
    nonce: &[u8; 16],
) -> Result<Key, Refusal> {
    let kind = doc.child(sk, "keyType").ok_or(Refusal::Bad(REASON_INVALID_PROFILE_SCHEMA))?;
    let network_key = match doc.text(kind) {
        t if xml::eq_ascii(t, "passPhrase") => false,
        t if xml::eq_ascii(t, "networkKey") => true,
        _ => return Err(Refusal::Bad(REASON_MSMSEC_PROFILE_WRONG_KEYTYPE)),
    };
    if network_key && auth == Auth::Wpa3Sae {
        return Err(Refusal::Bad(REASON_MSMSEC_PROFILE_WRONG_KEYTYPE));
    }
    let protected = match doc.child(sk, "protected") {
        Some(p) => boolean(doc.text(p))?,
        None => false,
    };
    let material = doc.child(sk, "keyMaterial").map_or(&[][..], |m| doc.text(m));
    if protected {
        // A blob of this machine's: it must open, and what it holds must
        // be a key of the kind named.
        let mut blob = [0u8; SEALED_LEN];
        if hex_decode(material, &mut blob) != Some(SEALED_LEN) {
            return Err(Refusal::Bad(REASON_MSMSEC_PROFILE_KEYMATERIAL_CHAR));
        }
        let mut plain = [0u8; KEY_MAX];
        let n = open(machine, &blob, &mut plain)
            .ok_or(Refusal::Bad(REASON_MSMSEC_PROFILE_KEYMATERIAL_CHAR))?;
        let ok = check_material(&plain[..n], network_key);
        plain.zeroize();
        ok?;
        return Ok(Key { network_key, sealed: blob });
    }
    let mut plain = [0u8; KEY_MAX];
    if material.len() > KEY_MAX {
        return Err(Refusal::Bad(if network_key {
            REASON_MSMSEC_PROFILE_KEY_LENGTH
        } else {
            REASON_MSMSEC_PROFILE_PSK_LENGTH
        }));
    }
    for (i, &c) in material.iter().enumerate() {
        if !(32..=126).contains(&c) {
            plain.zeroize();
            return Err(Refusal::Bad(if network_key {
                REASON_MSMSEC_PROFILE_KEYMATERIAL_CHAR
            } else {
                REASON_MSMSEC_PROFILE_PASSPHRASE_CHAR
            }));
        }
        plain[i] = c as u8;
    }
    let checked = check_material(&plain[..material.len()], network_key);
    let sealed = checked.map(|()| seal(machine, nonce, &plain[..material.len()]));
    plain.zeroize();
    Ok(Key { network_key, sealed: sealed? })
}

fn check_material(m: &[u8], network_key: bool) -> Result<(), Refusal> {
    if network_key {
        if m.len() != 64 {
            return Err(Refusal::Bad(REASON_MSMSEC_PROFILE_KEY_LENGTH));
        }
        if !m.iter().all(u8::is_ascii_hexdigit) {
            return Err(Refusal::Bad(REASON_MSMSEC_PROFILE_KEYMATERIAL_CHAR));
        }
    } else {
        if !(8..=63).contains(&m.len()) {
            return Err(Refusal::Bad(REASON_MSMSEC_PROFILE_PSK_LENGTH));
        }
        if !m.iter().all(|c| (32..=126).contains(c)) {
            return Err(Refusal::Bad(REASON_MSMSEC_PROFILE_PASSPHRASE_CHAR));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------- sealing

/// The longest key material: a network key's 64 hex digits.
pub const KEY_MAX: usize = 64;
/// The sealed plaintext: the length, the material, zeros (always the
/// same size: a blob does not tell how long its key is).
const PLAIN_LEN: usize = 80;
/// A blob: version 1, nonce 16, ciphertext 80, tag 32.
pub const SEALED_LEN: usize = 1 + 16 + PLAIN_LEN + 32;
const VERSION: u8 = 1;

/// HMAC-SHA256 (RFC 2104) of the parts' concatenation (at most 192
/// octets: what sealing needs).
pub fn hmac_sha256(key: &[u8; 32], parts: &[&[u8]]) -> [u8; 32] {
    let mut inner = [0u8; 64 + 192];
    let mut outer = [0u8; 64 + 32];
    for i in 0..64 {
        let k = if i < 32 { key[i] } else { 0 };
        inner[i] = k ^ 0x36;
        outer[i] = k ^ 0x5c;
    }
    let mut n = 64;
    for p in parts {
        let take = p.len().min(inner.len() - n);
        inner[n..n + take].copy_from_slice(&p[..take]);
        n += take;
    }
    let h = sha256::digest(&inner[..n]);
    outer[64..].copy_from_slice(&h);
    let mac = sha256::digest(&outer);
    inner.zeroize();
    outer.zeroize();
    mac
}

fn subkeys(machine: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
    (
        hmac_sha256(machine, &[b"gala wlan key encryption"]),
        hmac_sha256(machine, &[b"gala wlan key authentication"]),
    )
}

/// XORs the keystream for `nonce` into `data`: HMAC(K_enc, nonce ||
/// block counter), 32 octets a block.
fn keystream(enc: &[u8; 32], nonce: &[u8], data: &mut [u8; PLAIN_LEN]) {
    for (i, chunk) in data.chunks_mut(32).enumerate() {
        let mut block = hmac_sha256(enc, &[nonce, &[i as u8]]);
        for (d, k) in chunk.iter_mut().zip(block.iter()) {
            *d ^= k;
        }
        block.zeroize();
    }
}

/// Seals key material (at most KEY_MAX octets) under the machine key.
pub fn seal(machine: &[u8; 32], nonce: &[u8; 16], material: &[u8]) -> [u8; SEALED_LEN] {
    let (mut enc, mut mac) = subkeys(machine);
    let mut plain = [0u8; PLAIN_LEN];
    let n = material.len().min(KEY_MAX);
    plain[0] = n as u8;
    plain[1..1 + n].copy_from_slice(&material[..n]);
    keystream(&enc, nonce, &mut plain);
    let mut out = [0u8; SEALED_LEN];
    out[0] = VERSION;
    out[1..17].copy_from_slice(nonce);
    out[17..17 + PLAIN_LEN].copy_from_slice(&plain);
    let tag = hmac_sha256(&mac, &[&out[..17 + PLAIN_LEN]]);
    out[17 + PLAIN_LEN..].copy_from_slice(&tag);
    enc.zeroize();
    mac.zeroize();
    out
}

/// Opens a blob sealed under the machine key into `out`: the material's
/// length, None if the blob is not this machine's or was changed.
pub fn open(machine: &[u8; 32], blob: &[u8; SEALED_LEN], out: &mut [u8; KEY_MAX]) -> Option<usize> {
    let (mut enc, mut mac) = subkeys(machine);
    let tag = hmac_sha256(&mac, &[&blob[..17 + PLAIN_LEN]]);
    // Compared in constant time.
    let diff = tag.iter().zip(&blob[17 + PLAIN_LEN..]).fold(0u8, |d, (a, b)| d | (a ^ b));
    mac.zeroize();
    if blob[0] != VERSION || diff != 0 {
        enc.zeroize();
        return None;
    }
    let mut plain = [0u8; PLAIN_LEN];
    plain.copy_from_slice(&blob[17..17 + PLAIN_LEN]);
    keystream(&enc, &blob[1..17], &mut plain);
    enc.zeroize();
    let n = usize::from(plain[0]);
    let got = (n <= KEY_MAX).then(|| {
        out[..n].copy_from_slice(&plain[1..1 + n]);
        n
    });
    plain.zeroize();
    got
}

/// Compares two byte strings in time that depends only on their lengths.
pub fn same_secret(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |d, (x, y)| d | (x ^ y)) == 0
}

#[cfg(test)]
#[allow(clippy::disallowed_methods, clippy::disallowed_macros)]
pub(super) mod tests {
    use super::*;
    use alloc::string::String;

    const MACHINE: [u8; 32] = [7; 32];
    const NONCE: [u8; 16] = [9; 16];

    fn w(s: &str) -> Vec<u16> {
        s.encode_utf16().collect()
    }

    pub fn profile_xml(
        name: &str,
        ssid: &str,
        auth: &str,
        cipher: &str,
        key: Option<&str>,
    ) -> String {
        let key = key.map_or(String::new(), |k| {
            alloc::format!(
                "<sharedKey><keyType>passPhrase</keyType><protected>false</protected>\
                 <keyMaterial>{k}</keyMaterial></sharedKey>"
            )
        });
        alloc::format!(
            "<?xml version=\"1.0\"?><WLANProfile \
             xmlns=\"http://www.microsoft.com/networking/WLAN/profile/v1\"><name>{name}</name>\
             <SSIDConfig><SSID><name>{ssid}</name></SSID></SSIDConfig>\
             <connectionType>ESS</connectionType><connectionMode>manual</connectionMode>\
             <MSM><security><authEncryption><authentication>{auth}</authentication>\
             <encryption>{cipher}</encryption><useOneX>false</useOneX></authEncryption>{key}\
             </security></MSM></WLANProfile>"
        )
    }

    fn parse(xml: &str) -> Result<Profile, Refusal> {
        Profile::from_xml(&w(xml), 0, &MACHINE, &NONCE)
    }

    #[test]
    fn a_wpa2_profile_reads_and_its_key_is_sealed() {
        let p = parse(&profile_xml("home", "net", "WPA2PSK", "AES", Some("secret-pass"))).unwrap();
        assert_eq!(p.name, w("home"));
        assert_eq!(p.ssid(), b"net");
        assert!(p.manual);
        assert_eq!(p.auth, Auth::Wpa2Psk);
        let key = p.key.as_ref().unwrap();
        assert!(!key.network_key);
        let mut out = [0u8; KEY_MAX];
        let n = open(&MACHINE, &key.sealed, &mut out).unwrap();
        assert_eq!(&out[..n], b"secret-pass");
        // Another machine's key opens nothing.
        assert_eq!(open(&[8; 32], &key.sealed, &mut out), None);
    }

    #[test]
    fn the_protected_xml_reads_back_and_never_holds_the_key() {
        let p = parse(&profile_xml("home", "net", "WPA2PSK", "AES", Some("secret-pass"))).unwrap();
        let xml = String::from_utf16(&p.to_xml(None).unwrap()).unwrap();
        assert!(xml.contains("<protected>true</protected>"));
        assert!(!xml.contains("secret-pass"));
        assert!(xml.contains("<name>net</name>") && xml.contains("<hex>6E6574</hex>"));
        let again = parse(&xml).unwrap();
        let mut out = [0u8; KEY_MAX];
        let n = open(&MACHINE, &again.key.unwrap().sealed, &mut out).unwrap();
        assert_eq!(&out[..n], b"secret-pass");
        let plain = String::from_utf16(&p.to_xml(Some(b"secret-pass")).unwrap()).unwrap();
        assert!(plain.contains("<protected>false</protected>"));
        assert!(plain.contains("<keyMaterial>secret-pass</keyMaterial>"));
    }

    #[test]
    fn a_changed_blob_does_not_open() {
        let mut blob = seal(&MACHINE, &NONCE, b"12345678");
        blob[20] ^= 1;
        assert_eq!(open(&MACHINE, &blob, &mut [0; KEY_MAX]), None);
    }

    #[test]
    fn bad_profiles_have_their_reasons() {
        let cases = [
            (
                profile_xml("a", "n", "WPA2PSK", "AES", Some("short")),
                REASON_MSMSEC_PROFILE_PSK_LENGTH,
            ),
            (
                profile_xml("a", "n", "WPA2PSK", "AES", Some("caf\u{e9}-caf\u{e9}")),
                REASON_MSMSEC_PROFILE_PASSPHRASE_CHAR,
            ),
            (
                profile_xml("a", "n", "open", "none", Some("12345678")),
                REASON_MSMSEC_PROFILE_PSK_PRESENT,
            ),
            (
                profile_xml("a", "n", "WPA2PSK", "none", None),
                REASON_MSMSEC_PROFILE_INVALID_AUTH_CIPHER,
            ),
            (profile_xml("a", "n", "WPA2", "AES", None), REASON_MSMSEC_PROFILE_UNSUPPORTED_AUTH),
            (
                profile_xml("a", "n", "WPA2PSK", "TKIP", None),
                REASON_MSMSEC_PROFILE_UNSUPPORTED_CIPHER,
            ),
            (
                profile_xml("a", "n", "bogus", "AES", None),
                REASON_MSMSEC_PROFILE_INVALID_AUTH_CIPHER,
            ),
            (profile_xml("", "n", "open", "none", None), REASON_INVALID_PROFILE_NAME),
            (profile_xml("a", &"x".repeat(33), "open", "none", None), REASON_PROFILE_SSID_INVALID),
            ("<WLANProfile>".into(), REASON_INVALID_PROFILE_SCHEMA),
            ("<other/>".into(), REASON_INVALID_PROFILE_SCHEMA),
        ];
        for (xml, reason) in cases {
            assert_eq!(parse(&xml).err(), Some(Refusal::Bad(reason)), "{xml}");
        }
        let ibss = profile_xml("a", "n", "open", "none", None).replace("ESS", "IBSS");
        assert_eq!(parse(&ibss).err(), Some(Refusal::NoMatch(REASON_INVALID_BSS_TYPE)));
    }

    #[test]
    fn a_network_key_is_64_hex_digits_and_not_for_sae() {
        let nk = |auth: &str, k: &str| {
            profile_xml("a", "n", auth, "AES", Some(k)).replace("passPhrase", "networkKey")
        };
        assert!(parse(&nk("WPA2PSK", &"ab".repeat(32))).is_ok());
        assert_eq!(
            parse(&nk("WPA2PSK", &"ab".repeat(31))).err(),
            Some(Refusal::Bad(REASON_MSMSEC_PROFILE_KEY_LENGTH))
        );
        assert_eq!(
            parse(&nk("WPA2PSK", &"zz".repeat(32))).err(),
            Some(Refusal::Bad(REASON_MSMSEC_PROFILE_KEYMATERIAL_CHAR))
        );
        assert_eq!(
            parse(&nk("WPA3SAE", &"ab".repeat(32))).err(),
            Some(Refusal::Bad(REASON_MSMSEC_PROFILE_WRONG_KEYTYPE))
        );
    }

    #[test]
    fn hex_wins_over_the_name_and_unknown_elements_are_counted() {
        let xml = profile_xml("a", "ignored", "open", "none", None)
            .replace("<name>ignored</name>", "<hex>4142</hex><name>ignored</name>")
            .replace("<connectionType>", "<MacRandomization/><connectionType>");
        let p = parse(&xml).unwrap();
        assert_eq!(p.ssid(), b"AB");
        assert_eq!(p.skipped, 1);
    }

    #[test]
    fn hmac_sha256_is_rfc_4231s() {
        // RFC 4231 test case 2 has a 4-octet key; case 1's 20 octets of
        // 0x0b, zero-padded to the 32 this takes, is the same key.
        let mut key = [0u8; 32];
        key[..20].fill(0x0b);
        let mac = hmac_sha256(&key, &[b"Hi ", b"There"]);
        assert_eq!(
            mac[..8],
            [0xb0, 0x34, 0x4c, 0x61, 0xd8, 0xdb, 0x38, 0x53],
            "RFC 4231 4.2's HMAC-SHA-256"
        );
    }
}
