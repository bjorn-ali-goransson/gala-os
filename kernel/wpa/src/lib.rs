//! The WPA2-PSK supplicant's core (ROADMAP WF layer 3; ARCHITECTURE "The
//! WPA2 supplicant"), from IEEE 802.11-2020 and the RFCs (CLEAN_ROOM.md):
//!
//! - [`Pmk::from_passphrase`]: the PSK from a pass-phrase and SSID
//!   (12.7.1.3, Annex J.4.1): PBKDF2-HMAC-SHA1, 4096 iterations, 256 bits.
//! - [`Ptk::derive`]: the pairwise key hierarchy (12.7.1.3, 12.7.1.7):
//!   "Pairwise key expansion" over Min/Max(AA, SPA) and Min/Max(ANonce,
//!   SNonce), with PRF-384 (AKM 00-0F-AC:2, PSK) or KDF-SHA256-384 (AKM
//!   00-0F-AC:6, PSK-SHA256, and 00-0F-AC:8, SAE); split into KCK, KEK
//!   and TK (CCMP-128).
//! - [`eapol`]: EAPOL-Key frames (12.7.2) and their MIC.
//! - [`Supplicant`]: the supplicant's side of the 4-way handshake
//!   (12.7.6): message 1 answered with message 2, message 3 checked
//!   (replay counter, ANonce, MIC, the RSNE against the Beacon's, a
//!   second RSNE's pairwise cipher assignment, the GTK unwrapped from the
//!   Key Data) and answered with message 4, the keys handed over to
//!   install. Then the group key handshake (12.7.7, `group`): group
//!   message 1 answered with group message 2 and its GTK handed over.
//!   Every refusal is a [`Reject`] with a reason.
//! - [`ccm`] and [`ccmp`]: CCM (RFC 3610) and CCMP-128 (12.5.3) for data
//!   frames, with the receive replay counters per key and TID
//!   (12.5.3.4.4).
//! - [`sae`]: WPA3-Personal's SAE (12.4) on group 19, whose PMK feeds the
//!   4-way handshake under AKM 00-0F-AC:8 ([`Akm::Sae`]).
//! - Protected management frames (802.11w): [`mfp`] negotiates them from
//!   the RSNEs' MFPC and MFPR and tells the robust management frames;
//!   with MFP the IGTK KDE of message 3 and group message 1 is required
//!   and its [`Igtk`] handed over; [`bip`] is BIP-CMAC-128 for
//!   group-addressed robust management frames with the IPN replay
//!   counter, and [`ccmp`] protects the individually addressed ones.
//!
//! - [`frame`], [`mlme`] and [`ap`]: WF layer 3's MLME over 802.11's
//!   frames: the station's scanning, authentication (open system, SAE),
//!   association, handshakes, data path, deauthentication and SA Query
//!   ([`mlme::Station`]), and a small access point playing the other
//!   side of each ([`ap::Ap`]), both sans-IO; [`link`] holds an
//!   association's CCMP keys in use.
//!
//! Invariants: nothing here panics on a peer's bytes; nothing allocates;
//! no `unsafe`; a MIC is compared in constant time; a frame that fails its
//! MIC or integrity check changes no state and leaves no plaintext behind;
//! a key is handed over once (a retransmitted message 3 or group message 1
//! is answered without installing it again, which would reset its receive
//! counters); the PMK, PTK, GTK and IGTK are wiped when dropped (`wipe`).
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]
#![cfg_attr(test, allow(clippy::disallowed_methods, clippy::disallowed_macros))]

pub mod ap;
pub mod bip;
pub mod ccm;
pub mod ccmp;
pub mod crypto;
pub mod eapol;
pub mod frame;
mod group;
mod kde;
pub mod link;
pub mod mfp;
pub mod mlme;
pub mod sae;
#[cfg(test)]
mod tests;
mod wipe;

use core::fmt;
use crypto::{kdf_sha256, pbkdf2_hmac_sha1, prf_sha1};
pub use eapol::KeyInfo;
use eapol::{KeyFrame, MAX_FRAME, ParseError};
use zeroize::Zeroize;

/// The authentication and key management suite (9.4.2.24.3, Table 9-151).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Akm {
    /// 00-0F-AC:2, PSK: PRF-384 with SHA-1, MIC HMAC-SHA1-128, Key
    /// Descriptor Version 2.
    Psk,
    /// 00-0F-AC:6, PSK-SHA256: KDF-SHA256, MIC AES-128-CMAC, Key
    /// Descriptor Version 3.
    PskSha256,
    /// 00-0F-AC:8, SAE (12.4): the PMK from SAE, KDF-SHA256, MIC
    /// AES-128-CMAC, Key Descriptor Version 0 (the AKM defines the
    /// algorithms, 12.7.2 b) 1)).
    Sae,
}

impl Akm {
    /// The Key Descriptor Version its EAPOL-Key frames carry.
    pub const fn descriptor_version(self) -> u16 {
        match self {
            Akm::Psk => 2,
            Akm::PskSha256 => 3,
            Akm::Sae => 0,
        }
    }

    /// Its suite selector's type (OUI 00-0F-AC).
    pub const fn suite_type(self) -> u8 {
        match self {
            Akm::Psk => 2,
            Akm::PskSha256 => 6,
            Akm::Sae => 8,
        }
    }
}

/// The PMK: with PSK, the PSK itself (12.7.1.3). Wiped when dropped.
#[derive(Clone, PartialEq, Eq)]
pub struct Pmk(pub [u8; 32]);

impl fmt::Debug for Pmk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Pmk(..)")
    }
}

/// Why a pass-phrase and SSID give no PSK.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PskError {
    /// Not 8 to 63 characters (J.4.1).
    PassphraseLength,
    /// A character outside ASCII 32 to 126 (J.4.1).
    PassphraseCharacter,
    /// Not 1 to 32 octets (9.4.2.2).
    SsidLength,
}

impl Pmk {
    /// PSK = PBKDF2(PassPhrase, ssid, 4096, 256) (Annex J.4.1).
    pub fn from_passphrase(passphrase: &[u8], ssid: &[u8]) -> Result<Pmk, PskError> {
        if !(8..=63).contains(&passphrase.len()) {
            return Err(PskError::PassphraseLength);
        }
        if passphrase.iter().any(|c| !(32..=126).contains(c)) {
            return Err(PskError::PassphraseCharacter);
        }
        if !(1..=32).contains(&ssid.len()) {
            return Err(PskError::SsidLength);
        }
        let mut pmk = Pmk([0; 32]);
        pbkdf2_hmac_sha1(passphrase, ssid, 4096, &mut pmk.0);
        Ok(pmk)
    }
}

/// The PTK for CCMP-128 (12.7.1.3): KCK, KEK and TK, 128 bits each.
/// Wiped when dropped.
#[derive(Clone, PartialEq, Eq)]
pub struct Ptk {
    /// Authenticates EAPOL-Key frames (their MIC).
    pub kck: [u8; 16],
    /// Wraps message 3's Key Data.
    pub kek: [u8; 16],
    /// The temporal key: CCMP's.
    pub tk: [u8; 16],
}

impl fmt::Debug for Ptk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Ptk(..)")
    }
}

/// The label of the pairwise key expansion (12.7.1.3).
const PAIRWISE_LABEL: &[u8] = b"Pairwise key expansion";

impl Ptk {
    /// PTK = PRF-384 or KDF-SHA256-384(PMK, "Pairwise key expansion",
    /// Min(AA, SPA) || Max(AA, SPA) || Min(ANonce, SNonce) || Max(ANonce,
    /// SNonce)) (12.7.1.3), with the octet strings compared as unsigned
    /// big-endian integers: PRF-384 for PSK, KDF-SHA256-384 for PSK-SHA256
    /// and SAE.
    pub fn derive(
        akm: Akm,
        pmk: &Pmk,
        aa: &[u8; 6],
        spa: &[u8; 6],
        anonce: &[u8; 32],
        snonce: &[u8; 32],
    ) -> Ptk {
        let mut data = [0u8; 76];
        let (a_lo, a_hi) = if aa <= spa { (aa, spa) } else { (spa, aa) };
        let (n_lo, n_hi) = if anonce <= snonce { (anonce, snonce) } else { (snonce, anonce) };
        data[..6].copy_from_slice(a_lo);
        data[6..12].copy_from_slice(a_hi);
        data[12..44].copy_from_slice(n_lo);
        data[44..].copy_from_slice(n_hi);
        let mut ptk = [0u8; 48];
        match akm {
            Akm::Psk => prf_sha1(&pmk.0, PAIRWISE_LABEL, &data, &mut ptk),
            Akm::PskSha256 | Akm::Sae => kdf_sha256(&pmk.0, PAIRWISE_LABEL, &data, &mut ptk),
        }
        let mut p = Ptk { kck: [0; 16], kek: [0; 16], tk: [0; 16] };
        p.kck.copy_from_slice(&ptk[..16]);
        p.kek.copy_from_slice(&ptk[16..32]);
        p.tk.copy_from_slice(&ptk[32..]);
        ptk.zeroize();
        p
    }
}

/// The group key message 3 or group message 1 carries (the GTK KDE, 12.7.2
/// Figure 12-37). Its key is wiped when dropped.
#[derive(Clone, PartialEq, Eq)]
pub struct Gtk {
    key: [u8; 32],
    len: u8,
    /// The Key ID it is used under (1 to 3; 0 is allowed by the KDE).
    pub key_id: u8,
    /// Whether the STA transmits with it (the KDE's Tx bit).
    pub tx: bool,
    /// Its receive sequence counter's start (the Key RSC of the message
    /// that carried it; [`Gtk::rx_counters`]).
    pub rsc: [u8; 8],
}

impl Gtk {
    pub fn key(&self) -> &[u8] {
        &self.key[..self.len as usize]
    }
}

impl fmt::Debug for Gtk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Gtk")
            .field("len", &self.len)
            .field("key_id", &self.key_id)
            .field("tx", &self.tx)
            .field("rsc", &self.rsc)
            .finish_non_exhaustive()
    }
}

/// The integrity group key of BIP-CMAC-128, from an IGTK KDE (12.7.2):
/// it protects group-addressed robust management frames (`bip`). Its key
/// is wiped when dropped.
#[derive(Clone, PartialEq, Eq)]
pub struct Igtk {
    key: [u8; 16],
    /// 4 or 5.
    pub key_id: u16,
    /// Its receive replay counter's start, the least significant octet
    /// first ([`Igtk::rx_counter`]).
    pub ipn: [u8; 6],
}

impl Igtk {
    pub fn new(key_id: u16, key: [u8; 16], ipn: [u8; 6]) -> Igtk {
        Igtk { key, key_id, ipn }
    }

    pub fn key(&self) -> &[u8; 16] {
        &self.key
    }

    /// The BIP replay counter this IGTK starts with: the KDE's IPN.
    pub fn rx_counter(&self) -> bip::ReplayCounter {
        bip::ReplayCounter::from_ipn(&self.ipn)
    }

    /// The same key under the same Key ID (the key compared in constant
    /// time).
    pub(crate) fn same_key(&self, other: &Igtk) -> bool {
        self.key_id == other.key_id && crypto::ct_eq(&self.key, &other.key)
    }
}

impl fmt::Debug for Igtk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Igtk")
            .field("key_id", &self.key_id)
            .field("ipn", &self.ipn)
            .finish_non_exhaustive()
    }
}

/// The keys to install once the handshake completes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Keys {
    pub ptk: Ptk,
    /// Message 3's GTK; none when it is the GTK already installed (a PTK
    /// rekey): installing it again would reset its receive counters.
    pub gtk: Option<Gtk>,
    /// Message 3's IGTK when MFP is negotiated; none without MFP or when
    /// it is the IGTK already installed.
    pub igtk: Option<Igtk>,
}

/// The group keys a group message 1 brings that are not installed yet
/// (at least one is there).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupKeys {
    pub gtk: Option<Gtk>,
    pub igtk: Option<Igtk>,
}

/// A frame to send to the authenticator.
#[derive(Clone)]
pub struct Frame {
    buf: [u8; MAX_FRAME],
    len: usize,
}

impl Frame {
    pub fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

impl fmt::Debug for Frame {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Frame({} octets)", self.len)
    }
}

/// What the supplicant does with an accepted frame.
#[derive(Debug)]
pub enum Step {
    /// Send this frame (message 2, or message 4 for a retransmitted
    /// message 3 whose keys are already installed).
    Send(Frame),
    /// Send message 4, then install the keys (12.7.6.4: the PTK is
    /// installed once message 4 is queued).
    SendAndInstall(Frame, Keys),
    /// Send group message 2 and install the new GTK, IGTK or both
    /// (12.7.7.3).
    SendAndInstallGroup(Frame, GroupKeys),
}

/// Why a frame was refused: each is an `events=net` reason (ROADMAP WF
/// "Done when"). A refused frame changes nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reject {
    /// Not an RSN EAPOL-Key frame.
    Malformed(ParseError),
    /// The Key Descriptor Version is not the AKM's.
    DescriptorVersion { got: u16, want: u16 },
    /// A group key handshake message (Key Type 0) before a 4-way
    /// handshake installed a PTK to check it with.
    NoPairwiseKey,
    /// A frame the authenticator does not send in this state: no Key Ack,
    /// Request or Error set, message 3 before message 1, a MIC-carrying
    /// frame without Install.
    Unexpected,
    /// The replay counter is not larger than `last` (12.7.2 c), 12.7.6.2,
    /// 12.7.6.4).
    Replay { counter: u64, last: u64 },
    /// Message 3's ANonce is not message 1's (12.7.6.4).
    AnonceChanged,
    /// The MIC does not verify under the PTK (12.7.6.4).
    Mic,
    /// Message 3's Key Length is not the pairwise cipher's (16, CCMP).
    KeyLength(u16),
    /// Message 3's Key Data is not encrypted (Encrypted Key Data clear).
    KeyDataNotEncrypted,
    /// The Key Data did not unwrap (RFC 3394's integrity check, or a
    /// length not a multiple of 8 or over [`MAX_KEY_DATA`]).
    KeyDataUnwrap,
    /// An element or KDE in the Key Data runs past it, or a GTK of a
    /// length no cipher has.
    KeyDataFormat,
    /// Message 3's RSNE is not the one in the Beacon or Probe Response
    /// (12.7.6.4: the association is to be refused).
    RsneMismatch,
    /// Message 3's second RSNE (12.7.6.4) assigns a pairwise cipher the
    /// STA cannot use (not exactly one suite, CCMP-128, offered in the
    /// STA's own RSNE): the association is to be refused.
    PairwiseCipher,
    /// Message 3 or group message 1 carries no GTK KDE.
    NoGtk,
    /// MFP is negotiated and message 3 or group message 1 carries no
    /// IGTK KDE.
    NoIgtk,
}

impl Reject {
    /// A short reason, as an `events=net` entry says it.
    pub fn reason(&self) -> &'static str {
        match self {
            Reject::Malformed(_) => "malformed EAPOL-Key frame",
            Reject::DescriptorVersion { .. } => "key descriptor version not the AKM's",
            Reject::NoPairwiseKey => "group key message before the pairwise key",
            Reject::Unexpected => "unexpected message",
            Reject::Replay { .. } => "replayed counter",
            Reject::AnonceChanged => "ANonce differs from message 1",
            Reject::Mic => "MIC failure",
            Reject::KeyLength(_) => "key length not the pairwise cipher's",
            Reject::KeyDataNotEncrypted => "key data not encrypted",
            Reject::KeyDataUnwrap => "key data unwrap failed",
            Reject::KeyDataFormat => "malformed key data",
            Reject::RsneMismatch => "RSNE differs from the beacon's",
            Reject::PairwiseCipher => "pairwise cipher assignment not CCMP-128",
            Reject::NoGtk => "no GTK KDE in the key data",
            Reject::NoIgtk => "no IGTK KDE in the key data",
        }
    }
}

/// An RSNE, element ID and length included.
#[derive(Clone)]
struct Element {
    bytes: [u8; 257],
    len: usize,
}

impl Element {
    /// An RSNE (ID 48) whose length octet matches the bytes given.
    fn rsne(e: &[u8]) -> Option<Element> {
        if e.len() < 2 || e[0] != 48 || e[1] as usize + 2 != e.len() {
            return None;
        }
        let mut bytes = [0u8; 257];
        bytes[..e.len()].copy_from_slice(e);
        Some(Element { bytes, len: e.len() })
    }

    fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

/// What the supplicant is given at association.
#[derive(Clone, Debug)]
pub struct Config<'a> {
    pub pmk: Pmk,
    pub akm: Akm,
    /// The authenticator's address (the BSSID).
    pub aa: [u8; 6],
    /// The supplicant's own address.
    pub spa: [u8; 6],
    /// The RSNE of the AP's Beacon or Probe Response, which message 3's
    /// must equal.
    pub ap_rsne: &'a [u8],
    /// The RSNE the STA sent in its (Re)Association Request, which
    /// message 2 carries.
    pub own_rsne: &'a [u8],
}

/// Why a configuration was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfigError {
    /// An RSNE is not a whole element with ID 48.
    Rsne,
    /// The RSNEs' MFP settings do not allow the association
    /// (`mfp::negotiate`).
    Mfp(mfp::MfpError),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    /// Waiting for message 1.
    Idle,
    /// Message 2 sent; waiting for message 3.
    WaitMessage3,
    /// Message 4 sent and the keys handed over.
    Complete,
}

/// The supplicant's side of the 4-way handshake (12.7.6).
#[derive(Clone)]
pub struct Supplicant {
    pmk: Pmk,
    akm: Akm,
    aa: [u8; 6],
    spa: [u8; 6],
    ap_rsne: Element,
    own_rsne: Element,
    state: State,
    anonce: [u8; 32],
    /// The PTK of the handshake under way (from the last message 1).
    tptk: Option<Ptk>,
    /// The PTK handed over to install.
    ptk: Option<Ptk>,
    /// The GTK handed over to install last.
    gtk: Option<Gtk>,
    /// Whether MFP is negotiated (both RSNEs set MFPC).
    mfp: bool,
    /// The IGTK handed over to install last.
    igtk: Option<Igtk>,
    /// The local Key Replay Counter: the last one of a frame whose MIC
    /// verified (12.7.2 c)).
    verified: Option<u64>,
    /// The largest replay counter of any frame acted on in this session
    /// (12.7.6.4: message 3's must be larger).
    seen: Option<u64>,
}

impl Supplicant {
    pub fn new(cfg: &Config<'_>) -> Result<Supplicant, ConfigError> {
        let mfp = mfp::negotiate(cfg.own_rsne, cfg.ap_rsne).map_err(ConfigError::Mfp)?;
        Ok(Supplicant {
            pmk: cfg.pmk.clone(),
            akm: cfg.akm,
            aa: cfg.aa,
            spa: cfg.spa,
            ap_rsne: Element::rsne(cfg.ap_rsne).ok_or(ConfigError::Rsne)?,
            own_rsne: Element::rsne(cfg.own_rsne).ok_or(ConfigError::Rsne)?,
            state: State::Idle,
            anonce: [0; 32],
            tptk: None,
            ptk: None,
            gtk: None,
            mfp,
            igtk: None,
            verified: None,
            seen: None,
        })
    }

    /// Whether management frame protection is negotiated: its IGTK is
    /// required in message 3 and group message 1.
    pub fn mfp(&self) -> bool {
        self.mfp
    }

    /// Whether the handshake completed and the keys were handed over.
    pub fn is_complete(&self) -> bool {
        self.state == State::Complete
    }

    /// Takes an EAPOL-Key frame from the authenticator. `random` fills a
    /// new SNonce (12.7.5: from the STA's random source) for message 1.
    pub fn receive(
        &mut self,
        frame: &[u8],
        random: &mut dyn FnMut(&mut [u8; 32]),
    ) -> Result<Step, Reject> {
        let (k, key_data) = KeyFrame::parse(frame).map_err(Reject::Malformed)?;
        let want = self.akm.descriptor_version();
        if k.info.version_bits() != want {
            return Err(Reject::DescriptorVersion { got: k.info.version_bits(), want });
        }
        if !k.info.contains(KeyInfo::ACK)
            || k.info.contains(KeyInfo::REQUEST)
            || k.info.contains(KeyInfo::ERROR)
        {
            return Err(Reject::Unexpected);
        }
        if !k.info.contains(KeyInfo::PAIRWISE) {
            self.group_message1(frame, &k, key_data)
        } else if k.info.contains(KeyInfo::MIC) {
            self.message3(frame, &k, key_data)
        } else {
            self.message1(&k, random)
        }
    }

    /// 12.7.6.2/12.7.6.3: a counter not larger than the local one is a
    /// replay; otherwise a new SNonce, the PTK, message 2 with the MIC and
    /// the STA's RSNE.
    fn message1(
        &mut self,
        k: &KeyFrame,
        random: &mut dyn FnMut(&mut [u8; 32]),
    ) -> Result<Step, Reject> {
        if let Some(last) = self.verified
            && k.replay_counter <= last
        {
            return Err(Reject::Replay { counter: k.replay_counter, last });
        }
        let mut snonce = [0u8; 32];
        random(&mut snonce);
        let ptk = Ptk::derive(self.akm, &self.pmk, &self.aa, &self.spa, &k.nonce, &snonce);
        let mut m2 = KeyFrame::new(
            k.protocol_version,
            KeyInfo::PAIRWISE | KeyInfo::MIC | KeyInfo::version(self.akm.descriptor_version()),
        );
        m2.replay_counter = k.replay_counter;
        m2.nonce = snonce;
        let frame = self.write(&m2, self.own_rsne.as_bytes(), &ptk.kck);
        self.anonce = k.nonce;
        self.tptk = Some(ptk);
        self.seen = Some(self.seen.map_or(k.replay_counter, |s| s.max(k.replay_counter)));
        // From Complete too: a new handshake (a PTK rekey), whose message 3
        // is the one now awaited.
        self.state = State::WaitMessage3;
        Ok(Step::Send(frame))
    }

    /// 12.7.6.4: checks message 3 and answers with message 4.
    fn message3(&mut self, frame: &[u8], k: &KeyFrame, key_data: &[u8]) -> Result<Step, Reject> {
        if !k.info.contains(KeyInfo::INSTALL) {
            return Err(Reject::Unexpected);
        }
        let ptk = match self.state {
            State::Idle => return Err(Reject::Unexpected),
            State::WaitMessage3 => self.tptk.clone(),
            State::Complete => self.ptk.clone(),
        }
        .ok_or(Reject::Unexpected)?;
        if let Some(last) = self.seen
            && k.replay_counter <= last
        {
            return Err(Reject::Replay { counter: k.replay_counter, last });
        }
        if k.nonce != self.anonce {
            return Err(Reject::AnonceChanged);
        }
        if !eapol::check_mic(self.akm, &ptk.kck, frame) {
            return Err(Reject::Mic);
        }
        if k.key_length != 16 {
            return Err(Reject::KeyLength(k.key_length));
        }
        if !k.info.contains(KeyInfo::ENCRYPTED_KEY_DATA) {
            return Err(Reject::KeyDataNotEncrypted);
        }
        let (gtk, igtk) =
            kde::unwrap_with(&ptk.kek, key_data, |kd| self.check_key_data(kd, k.rsc))?;

        // Accepted: the MIC verified, so the counter is the local one now.
        self.verified = Some(k.replay_counter);
        self.seen = Some(k.replay_counter);
        let mut m4 = KeyFrame::new(
            k.protocol_version,
            KeyInfo::PAIRWISE
                | KeyInfo::MIC
                | KeyInfo::SECURE
                | KeyInfo::version(self.akm.descriptor_version()),
        );
        m4.replay_counter = k.replay_counter;
        let reply = self.write(&m4, &[], &ptk.kck);
        if self.state == State::Complete {
            return Ok(Step::Send(reply));
        }
        self.state = State::Complete;
        self.ptk = Some(ptk.clone());
        let (gtk, igtk) = self.new_group_keys(Some(gtk), igtk);
        Ok(Step::SendAndInstall(reply, Keys { ptk, gtk, igtk }))
    }

    /// Message 3's decrypted Key Data (12.7.2 j)): its first RSNE must be
    /// the Beacon's; a second one assigns the pairwise cipher, which must
    /// be one the STA can use (12.7.6.4); its GTK KDE gives the group key,
    /// its IGTK KDE the integrity group key when MFP is negotiated.
    fn check_key_data(&self, kd: &[u8], rsc: [u8; 8]) -> Result<(Gtk, Option<Igtk>), Reject> {
        let d = kde::parse(kd, rsc)?;
        if d.rsne != Some(self.ap_rsne.as_bytes()) {
            return Err(Reject::RsneMismatch);
        }
        if let Some(second) = d.second_rsne
            && !kde::pairwise_assignment_usable(second, self.own_rsne.as_bytes())
        {
            return Err(Reject::PairwiseCipher);
        }
        self.group_keys(d)
    }

    /// The Key Data's GTK, and its IGTK with MFP (without MFP an IGTK
    /// KDE is not used).
    fn group_keys(&self, d: kde::KeyData<'_>) -> Result<(Gtk, Option<Igtk>), Reject> {
        let gtk = d.gtk.ok_or(Reject::NoGtk)?;
        let igtk = if self.mfp { Some(d.igtk.ok_or(Reject::NoIgtk)?) } else { None };
        Ok((gtk, igtk))
    }

    /// Of the group keys a frame brought, those not installed already,
    /// recorded as installed.
    fn new_group_keys(
        &mut self,
        gtk: Option<Gtk>,
        igtk: Option<Igtk>,
    ) -> (Option<Gtk>, Option<Igtk>) {
        let gtk = gtk.filter(|g| !self.gtk.as_ref().is_some_and(|old| old.same_key(g)));
        if let Some(g) = &gtk {
            self.gtk = Some(g.clone());
        }
        let igtk = igtk.filter(|i| !self.igtk.as_ref().is_some_and(|old| old.same_key(i)));
        if let Some(i) = &igtk {
            self.igtk = Some(i.clone());
        }
        (gtk, igtk)
    }

    fn write(&self, k: &KeyFrame, key_data: &[u8], kck: &[u8; 16]) -> Frame {
        let mut f = Frame { buf: [0; MAX_FRAME], len: 0 };
        // The Key Data here is at most an RSNE (257 octets): it fits.
        f.len = k.write(key_data, &mut f.buf).unwrap_or(0);
        eapol::set_mic(self.akm, kck, &mut f.buf[..f.len]);
        f
    }
}
