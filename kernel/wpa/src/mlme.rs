//! The station's MLME (802.11-2020 11.1 to 11.3, 12.4, 12.7, 11.13):
//! scanning, authentication (open system or SAE), association, the 4-way
//! and group key handshakes through [`Supplicant`], the keys installed,
//! the data path through CCMP, deauthentication and disassociation with
//! their reason codes, protected management frames once MFP is in use
//! and the SA Query procedure. Sans-IO: frames come in through
//! [`Station::receive`], time through [`Station::tick`] (milliseconds of
//! whatever clock the caller keeps), and everything the station does goes
//! out through an [`Out`]: frames to send, [`Event`]s, and the random
//! octets SAE and the SNonce need.
//!
//! A join runs: Authentication (open system: one request, one response;
//! SAE: commit and confirm both ways, 12.4.8.6) → Association Request
//! with the station's RSNE (CCMP-128, the AP's AKM, MFP capable) →
//! Association Response → the 4-way handshake in EAPOL-Key data frames
//! (LLC/SNAP, EtherType 0x888E) → the PTK, GTK and, with MFP, the IGTK
//! installed → connected. Each wait has a deadline: Authentication and
//! Association are retried ([`RETRIES`] tries, [`RESPONSE_MS`] apart;
//! SAE retransmits through `Sae::retransmit`), the 4-way handshake must
//! start and finish within [`HANDSHAKE_MS`]. Every way it ends other than
//! connected is a [`Failure`] with its reason.
//!
//! Once MFP is in use (12.6.1.1.6, 11.13) an individually addressed
//! robust management frame (Deauthentication, Disassociation, a robust
//! Action frame) is taken only CCMP-protected under the PTK, a
//! group-addressed one only with a valid MMIE under the IGTK (`bip`); any
//! other is dropped and counted. An unprotected Deauthentication or
//! Disassociation from the AP starts the SA Query procedure: a protected
//! SA Query Request, whose protected Response within [`SA_QUERY_MS`]
//! keeps the association; without one the station takes the association
//! as gone.

use crate::bip;
use crate::ccmp::ReplayCounters;
use crate::frame::{
    self, AUTH_OPEN_SYSTEM, AUTH_SAE, BROADCAST, CAP_ESS, CAP_PRIVACY, CATEGORY_SA_QUERY,
    ETHERTYPE_EAPOL, FC_TO_DS, Header, MAX_MPDU, SA_QUERY_REQUEST, SA_QUERY_RESPONSE, SNAP,
    TYPE_DATA, TYPE_MANAGEMENT, Writer, eid, reason, subtype,
};
use crate::link::CcmpKey;
use crate::sae::{Pwe, PweMethod, Sae, SaeReject, SaeStep};
use crate::{Akm, Config, ConfigError, Igtk, Pmk, PskError, Reject, Step, Supplicant, mfp};
use zeroize::Zeroize;

/// How long a request waits for its response before it is sent again.
pub const RESPONSE_MS: u64 = 200;
/// How many times Authentication or Association is tried.
pub const RETRIES: u8 = 3;
/// How long the 4-way handshake has, from the association.
pub const HANDSHAKE_MS: u64 = 2_000;
/// How long the SA Query procedure waits for the AP's response.
pub const SA_QUERY_MS: u64 = 1_000;
/// The rates the station offers (500 kb/s units, 802.11b and g).
pub const STATION_RATES: [u8; 8] = [0x82, 0x84, 0x8b, 0x96, 0x0c, 0x12, 0x18, 0x24];

/// A BSS heard in a Beacon or Probe Response: what a join needs of it.
#[derive(Clone)]
pub struct Bss {
    pub bssid: [u8; 6],
    ssid: [u8; 32],
    ssid_len: u8,
    pub channel: u8,
    pub capability: u16,
    pub interval: u16,
    pub timestamp: u64,
    /// The RSNE, ID and length included (64 octets hold any this MLME
    /// takes); none for an open network.
    rsne: [u8; 64],
    rsne_len: u8,
    /// The frame's elements as heard (at most [`IES_MAX`]).
    ies: [u8; IES_MAX],
    ies_len: u16,
    /// Heard in a Probe Response (else a Beacon).
    pub probe_response: bool,
}

/// The elements a [`Bss`] keeps.
pub const IES_MAX: usize = 256;

impl core::fmt::Debug for Bss {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Bss")
            .field("bssid", &self.bssid)
            .field("ssid", &self.ssid())
            .field("channel", &self.channel)
            .field("security", &self.security())
            .finish_non_exhaustive()
    }
}

/// What a BSS's RSNE asks of the station.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Security {
    /// No RSNE.
    Open,
    /// WPA2-Personal: AKM 00-0F-AC:2 with CCMP-128.
    Psk,
    /// WPA3-Personal: AKM 00-0F-AC:8 with CCMP-128.
    Sae,
    /// An RSNE this MLME cannot do (another cipher or AKM).
    Unsupported,
}

impl Bss {
    /// The BSS a Beacon or Probe Response (a management frame with its
    /// header) describes; none for another frame, or one without an SSID
    /// element or with elements that are not whole.
    pub fn from_frame(f: &[u8]) -> Option<Bss> {
        let h = frame::parse_header(f)?;
        if !h.is_management() || !matches!(h.subtype, subtype::BEACON | subtype::PROBE_RESPONSE) {
            return None;
        }
        let b = frame::parse_beacon(&f[h.len..])?;
        if !frame::whole(b.ies) {
            return None;
        }
        let ssid = frame::element(b.ies, eid::SSID).filter(|s| s.len() <= 32)?;
        let channel = frame::element(b.ies, eid::DS_PARAMETER_SET)
            .and_then(|d| d.first().copied())
            .unwrap_or(0);
        let mut bss = Bss {
            bssid: h.a3,
            ssid: [0; 32],
            ssid_len: ssid.len() as u8,
            channel,
            capability: b.capability,
            interval: b.interval,
            timestamp: b.timestamp,
            rsne: [0; 64],
            rsne_len: 0,
            ies: [0; IES_MAX],
            ies_len: 0,
            probe_response: h.subtype == subtype::PROBE_RESPONSE,
        };
        bss.ssid[..ssid.len()].copy_from_slice(ssid);
        if let Some(r) = frame::rsne(b.ies) {
            let n = r.len().min(64);
            bss.rsne[..n].copy_from_slice(&r[..n]);
            bss.rsne_len = n as u8;
            if r.len() > 64 {
                // Too long to keep whole: taken as one this MLME cannot do.
                bss.rsne_len = 0;
                bss.rsne[0] = 0xff;
            }
        }
        let n = b.ies.len().min(IES_MAX);
        bss.ies[..n].copy_from_slice(&b.ies[..n]);
        bss.ies_len = n as u16;
        Some(bss)
    }

    pub fn ssid(&self) -> &[u8] {
        &self.ssid[..self.ssid_len as usize]
    }

    pub fn rsne(&self) -> Option<&[u8]> {
        (self.rsne_len > 0).then(|| &self.rsne[..self.rsne_len as usize])
    }

    pub fn ies(&self) -> &[u8] {
        &self.ies[..self.ies_len as usize]
    }

    /// The security the RSNE asks for: SAE preferred when the AP offers
    /// both (WPA3 transition mode); CCMP-128 required, pairwise and group.
    pub fn security(&self) -> Security {
        if self.rsne_len == 0 {
            return if self.rsne[0] == 0xff { Security::Unsupported } else { Security::Open };
        }
        let Some(r) = self.rsne().and_then(frame::Rsn::parse) else {
            return Security::Unsupported;
        };
        if !r.pairwise_ccmp || r.group != frame::SUITE_CCMP {
            return Security::Unsupported;
        }
        if r.has_akm(Akm::Sae.suite_type()) {
            Security::Sae
        } else if r.has_akm(Akm::Psk.suite_type()) {
            Security::Psk
        } else {
            Security::Unsupported
        }
    }
}

/// The station's secret for a network: none (open) or a pass-phrase
/// (the PSK's, or SAE's password). Wiped when dropped.
#[derive(Clone)]
pub struct Credential {
    pass: [u8; 63],
    len: u8,
    /// A PSK given as such (a profile's 64-hex-digit network key): WPA2
    /// only, SAE needs the password.
    psk: [u8; 32],
    has_psk: bool,
}

impl Drop for Credential {
    fn drop(&mut self) {
        self.pass.zeroize();
        self.psk.zeroize();
    }
}

impl core::fmt::Debug for Credential {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(if self.is_open() { "Credential(open)" } else { "Credential(..)" })
    }
}

impl Credential {
    pub const fn open() -> Credential {
        Credential { pass: [0; 63], len: 0, psk: [0; 32], has_psk: false }
    }

    /// A PSK itself (12.7.1.3: the PMK of AKM 00-0F-AC:2).
    pub fn psk(psk: &[u8; 32]) -> Credential {
        let mut c = Credential::open();
        c.psk = *psk;
        c.has_psk = true;
        c
    }

    pub fn is_open(&self) -> bool {
        self.len == 0 && !self.has_psk
    }

    /// A pass-phrase of 8 to 63 printable ASCII characters (J.4.1).
    pub fn passphrase(p: &[u8]) -> Result<Credential, PskError> {
        if !(8..=63).contains(&p.len()) {
            return Err(PskError::PassphraseLength);
        }
        if p.iter().any(|c| !(32..=126).contains(c)) {
            return Err(PskError::PassphraseCharacter);
        }
        let mut c = Credential::open();
        c.pass[..p.len()].copy_from_slice(p);
        c.len = p.len() as u8;
        Ok(c)
    }

    fn bytes(&self) -> &[u8] {
        &self.pass[..self.len as usize]
    }
}

/// Why a join ended without a connection: each is an `events=net`
/// reason, and the caller maps it to what its users read (wlanapi's
/// WLAN_REASON_CODE in gala's kernel).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure {
    /// The BSS's RSNE asks for something this MLME cannot do.
    UnsupportedSecurity,
    /// A secured network and no pass-phrase.
    NoCredential,
    /// The pass-phrase or SSID gives no PSK.
    Credential(PskError),
    /// No Authentication response after every try.
    AuthTimeout,
    /// The AP refused the authentication with this status code.
    AuthRefused(u16),
    /// SAE refused the AP's frame and cannot go on.
    Sae(SaeReject),
    /// SAE's retransmissions ran out.
    SaeTimeout,
    /// No Association Response after every try.
    AssocTimeout,
    /// The AP refused the association with this status code.
    AssocRefused(u16),
    /// The station's and the AP's RSNEs cannot associate (MFP).
    Config(ConfigError),
    /// No message 1 of the 4-way handshake came in time.
    KeyStartTimeout,
    /// Message 2 went out and no message 3 came (or the AP gave up on the
    /// handshake): the AP could not verify message 2's MIC, which is
    /// what a wrong pass-phrase looks like from the station.
    PskMismatchSuspected,
    /// Message 3 was refused for this reason and the association with it.
    Handshake(Reject),
    /// The AP deauthenticated or disassociated the station during the
    /// join, with this reason code.
    Deauthenticated(u16),
}

impl Failure {
    /// A short reason, as an `events=net` entry and a `wifi:` line say it.
    pub fn reason(&self) -> &'static str {
        match self {
            Failure::UnsupportedSecurity => "the network's security is not supported",
            Failure::NoCredential => "no pass-phrase for a secured network",
            Failure::Credential(_) => "the pass-phrase gives no PSK",
            Failure::AuthTimeout => "no authentication response",
            Failure::AuthRefused(_) => "authentication refused",
            Failure::Sae(r) => r.reason(),
            Failure::SaeTimeout => "SAE retransmissions ran out",
            Failure::AssocTimeout => "no association response",
            Failure::AssocRefused(_) => "association refused",
            Failure::Config(ConfigError::Mfp(m)) => m.reason(),
            Failure::Config(ConfigError::Rsne) => "malformed RSNE",
            Failure::KeyStartTimeout => "the 4-way handshake did not start",
            Failure::PskMismatchSuspected => {
                "message 2 not answered: pass-phrase mismatch suspected"
            }
            Failure::Handshake(r) => r.reason(),
            Failure::Deauthenticated(_) => "deauthenticated by the AP during the join",
        }
    }
}

/// A frame the station took no action on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dropped {
    /// An unprotected robust management frame (its subtype) while MFP is
    /// in use.
    UnprotectedRobust(u8),
    /// A group-addressed robust management frame whose MMIE did not
    /// verify.
    Bip(bip::BipError),
    /// A protected frame CCMP refused (a replay, a MIC failure, ...).
    Ccmp(crate::ccmp::CcmpError),
    /// An unprotected data frame once the keys are installed, or a data
    /// frame before them that is not EAPOL.
    Unprotected,
    /// An SAE frame refused without ending the attempt.
    Sae(SaeReject),
}

/// What happened, as the station tells its user.
#[derive(Debug)]
pub enum Event<'a> {
    /// A Beacon or Probe Response.
    Seen(&'a Bss),
    /// Authentication succeeded (SAE: the PMK is there).
    Authenticated,
    /// Associated, with this AID.
    Associated(u16),
    /// The 4-way handshake completed: the keys are installed.
    KeysInstalled { mfp: bool },
    /// Connected: data may flow.
    Connected,
    /// The group key handshake installed a new GTK, IGTK or both.
    GroupRekeyed { gtk: bool, igtk: bool },
    /// The join failed.
    Failed(Failure),
    /// A connection ended: the reason code, and whether the AP ended it.
    Disconnected { reason: u16, by_peer: bool },
    /// An EAPOL-Key frame the supplicant refused, the handshake going on.
    Refused(Reject),
    /// A message 1 answered again (the AP retransmitting it).
    Message1Again(u8),
    /// A frame dropped.
    Dropped(Dropped),
    /// The SA Query procedure: started, or answered (the association
    /// stands).
    SaQuery { answered: bool },
    /// A data frame's payload for the station.
    Data { source: [u8; 6], ethertype: u16, payload: &'a [u8] },
}

/// Where the station's frames, events and random octets go.
pub trait Out {
    fn send(&mut self, frame: &[u8]);
    fn event(&mut self, e: Event<'_>);
    fn random(&mut self, out: &mut [u8; 32]);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Idle,
    Authenticating,
    Associating,
    /// Associated; the 4-way handshake under way.
    Handshake,
    Connected,
}

/// Why data could not be sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SendError {
    NotConnected,
    TooLong,
}

/// The station's MLME.
pub struct Station {
    addr: [u8; 6],
    state: State,
    bss: Option<Bss>,
    akm: Option<Akm>,
    cred: Credential,
    own_rsne: [u8; 22],
    sae: Option<Sae>,
    pmk: Option<Pmk>,
    supplicant: Option<Supplicant>,
    ptk: Option<CcmpKey>,
    gtk: Option<CcmpKey>,
    igtk: Option<(Igtk, bip::ReplayCounter)>,
    mfp: bool,
    aid: u16,
    deadline: Option<u64>,
    tries: u8,
    m2_sent: bool,
    m1_count: u8,
    seq: u16,
    /// The SA Query under way: its transaction identifier, deadline and
    /// the reason of the unprotected frame that started it.
    sa_query: Option<([u8; 2], u64, u16)>,
    /// Frames dropped since the join.
    pub dropped: u32,
}

impl core::fmt::Debug for Station {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Station")
            .field("state", &self.state)
            .field("mfp", &self.mfp)
            .field("aid", &self.aid)
            .finish_non_exhaustive()
    }
}

/// An RSNE for the station: version 1, group and pairwise CCMP-128, the
/// AKM, RSN Capabilities with MFPC set (the station can do MFP; it
/// requires it only where the AP does, 9.4.2.24.4).
fn station_rsne(akm: Akm) -> [u8; 22] {
    [
        48,
        20,
        1,
        0,
        0x00,
        0x0f,
        0xac,
        4,
        1,
        0,
        0x00,
        0x0f,
        0xac,
        4,
        1,
        0,
        0x00,
        0x0f,
        0xac,
        akm.suite_type(),
        mfp::MFPC as u8,
        0,
    ]
}

impl Station {
    pub fn new(addr: [u8; 6]) -> Station {
        Station {
            addr,
            state: State::Idle,
            bss: None,
            akm: None,
            cred: Credential::open(),
            own_rsne: [0; 22],
            sae: None,
            pmk: None,
            supplicant: None,
            ptk: None,
            gtk: None,
            igtk: None,
            mfp: false,
            aid: 0,
            deadline: None,
            tries: 0,
            m2_sent: false,
            m1_count: 0,
            seq: 0,
            sa_query: None,
            dropped: 0,
        }
    }

    pub fn addr(&self) -> [u8; 6] {
        self.addr
    }

    pub fn state(&self) -> State {
        self.state
    }

    pub fn bss(&self) -> Option<&Bss> {
        self.bss.as_ref()
    }

    /// Whether MFP is in use on the connection.
    pub fn mfp(&self) -> bool {
        self.mfp
    }

    pub fn aid(&self) -> u16 {
        self.aid
    }

    pub fn akm(&self) -> Option<Akm> {
        self.akm
    }

    /// The next time `tick` has something to do.
    pub fn deadline(&self) -> Option<u64> {
        match (self.deadline, self.sa_query.map(|q| q.1)) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

    fn next_seq(&mut self) -> u16 {
        self.seq = (self.seq + 1) & 0x0fff;
        self.seq
    }

    /// Back to Idle, every key dropped (and so wiped).
    fn reset(&mut self) {
        self.state = State::Idle;
        self.sae = None;
        self.pmk = None;
        self.supplicant = None;
        self.ptk = None;
        self.gtk = None;
        self.igtk = None;
        self.mfp = false;
        self.aid = 0;
        self.deadline = None;
        self.tries = 0;
        self.m2_sent = false;
        self.m1_count = 0;
        self.sa_query = None;
        self.cred = Credential::open();
    }

    fn fail(&mut self, f: Failure, out: &mut dyn Out) {
        self.reset();
        out.event(Event::Failed(f));
    }

    /// An active scan: a Probe Request, broadcast, for `ssid` (none: the
    /// wildcard SSID). The answers come in as [`Event::Seen`].
    pub fn probe(&mut self, ssid: Option<&[u8]>, out: &mut dyn Out) {
        let mut buf = [0u8; 128];
        let seq = self.next_seq();
        let mut w = Writer::new(&mut buf);
        w.header(
            TYPE_MANAGEMENT,
            subtype::PROBE_REQUEST,
            0,
            &BROADCAST,
            &self.addr,
            &BROADCAST,
            seq,
        );
        w.element(eid::SSID, ssid.unwrap_or(&[])).element(eid::SUPPORTED_RATES, &STATION_RATES);
        if let Some(n) = w.len() {
            out.send(&buf[..n]);
        }
    }

    /// Joins `bss` with `cred`: Authentication starts now. A join under
    /// way, or a connection, is dropped first (without a frame: the
    /// caller disconnects first to tell the AP).
    pub fn join(&mut self, bss: &Bss, cred: Credential, now: u64, out: &mut dyn Out) {
        self.reset();
        self.bss = Some(bss.clone());
        self.akm = match bss.security() {
            Security::Open => None,
            Security::Psk => Some(Akm::Psk),
            Security::Sae => Some(Akm::Sae),
            Security::Unsupported => return self.fail(Failure::UnsupportedSecurity, out),
        };
        if let Some(akm) = self.akm {
            if cred.is_open() || (akm == Akm::Sae && cred.len == 0) {
                return self.fail(Failure::NoCredential, out);
            }
            self.own_rsne = station_rsne(akm);
            if akm == Akm::Psk && cred.has_psk {
                self.pmk = Some(Pmk(cred.psk));
            } else if akm == Akm::Psk {
                match Pmk::from_passphrase(cred.bytes(), bss.ssid()) {
                    Ok(p) => self.pmk = Some(p),
                    Err(e) => return self.fail(Failure::Credential(e), out),
                }
            }
        }
        self.cred = cred;
        self.state = State::Authenticating;
        self.tries = 0;
        if self.akm == Some(Akm::Sae) {
            let pwe =
                match Pwe::hunting_and_pecking(self.cred.bytes(), None, &self.addr, &bss.bssid) {
                    Ok(p) => p,
                    Err(_) => return self.fail(Failure::SaeTimeout, out),
                };
            let mut sae = Sae::new(pwe, PweMethod::HuntingAndPecking);
            let mut random = |b: &mut [u8; 32]| out.random(b);
            match sae.start(&mut random) {
                Ok(f) => {
                    self.sae = Some(sae);
                    self.send_auth(f.as_bytes(), out);
                }
                Err(_) => return self.fail(Failure::SaeTimeout, out),
            }
        } else {
            self.send_auth(&[0, 0, 1, 0, 0, 0], out);
        }
        self.tries = 1;
        self.deadline = Some(now + RESPONSE_MS);
    }

    /// An Authentication frame to the BSS with this body.
    fn send_auth(&mut self, body: &[u8], out: &mut dyn Out) {
        let Some(bssid) = self.bss.as_ref().map(|b| b.bssid) else { return };
        let mut buf = [0u8; 512];
        let seq = self.next_seq();
        let mut w = Writer::new(&mut buf);
        w.header(TYPE_MANAGEMENT, subtype::AUTH, 0, &bssid, &self.addr, &bssid, seq).put(body);
        if let Some(n) = w.len() {
            out.send(&buf[..n]);
        }
    }

    fn send_assoc(&mut self, out: &mut dyn Out) {
        let Some(bss) = self.bss.as_ref() else { return };
        let (bssid, ssid_len) = (bss.bssid, bss.ssid_len as usize);
        let mut ssid = [0u8; 32];
        ssid[..ssid_len].copy_from_slice(bss.ssid());
        let mut buf = [0u8; 256];
        let seq = self.next_seq();
        let mut cap = CAP_ESS;
        if self.akm.is_some() {
            cap |= CAP_PRIVACY;
        }
        let mut w = Writer::new(&mut buf);
        w.header(TYPE_MANAGEMENT, subtype::ASSOC_REQUEST, 0, &bssid, &self.addr, &bssid, seq)
            .u16(cap)
            .u16(10)
            .element(eid::SSID, &ssid[..ssid_len])
            .element(eid::SUPPORTED_RATES, &STATION_RATES);
        if self.akm.is_some() {
            w.put(&self.own_rsne);
        }
        if let Some(n) = w.len() {
            out.send(&buf[..n]);
        }
    }

    /// A management frame to the AP, CCMP-protected when it is robust and
    /// MFP is in use.
    fn send_management(&mut self, sub: u8, body: &[u8], out: &mut dyn Out) {
        let Some(bssid) = self.bss.as_ref().map(|b| b.bssid) else { return };
        let mut buf = [0u8; 128];
        let seq = self.next_seq();
        let mut w = Writer::new(&mut buf);
        w.header(TYPE_MANAGEMENT, sub, 0, &bssid, &self.addr, &bssid, seq).put(body);
        let Some(n) = w.len() else { return };
        if self.mfp
            && mfp::is_robust(&buf[..n])
            && let Some(k) = self.ptk.as_mut()
        {
            let mut p = [0u8; 160];
            if let Ok(m) = k.protect(&buf[..n], &mut p) {
                out.send(&p[..m]);
            }
            return;
        }
        out.send(&buf[..n]);
    }

    /// Ends the connection (or the join) with a Deauthentication carrying
    /// `code`; nothing is sent when there is no BSS.
    pub fn disconnect(&mut self, code: u16, out: &mut dyn Out) {
        if self.state != State::Idle {
            self.send_management(subtype::DEAUTH, &code.to_le_bytes(), out);
            let was = self.state;
            self.reset();
            if was == State::Connected {
                out.event(Event::Disconnected { reason: code, by_peer: false });
            }
        }
        self.bss = None;
    }

    /// A data frame to `dst` through the AP: the payload behind the
    /// LLC/SNAP header, CCMP-protected once the keys are installed (an
    /// open network's go in the clear).
    pub fn send_data(
        &mut self,
        dst: &[u8; 6],
        ethertype: u16,
        payload: &[u8],
        out: &mut dyn Out,
    ) -> Result<(), SendError> {
        if self.state != State::Connected {
            return Err(SendError::NotConnected);
        }
        self.data_frame(dst, ethertype, payload, out)
    }

    fn data_frame(
        &mut self,
        dst: &[u8; 6],
        ethertype: u16,
        payload: &[u8],
        out: &mut dyn Out,
    ) -> Result<(), SendError> {
        let Some(bssid) = self.bss.as_ref().map(|b| b.bssid) else {
            return Err(SendError::NotConnected);
        };
        let mut buf = [0u8; MAX_MPDU];
        let seq = self.next_seq();
        let mut w = Writer::new(&mut buf[..MAX_MPDU - 16]);
        w.header(TYPE_DATA, subtype::DATA, FC_TO_DS, &bssid, &self.addr, dst, seq)
            .put(&SNAP)
            .put(&ethertype.to_be_bytes())
            .put(payload);
        let n = w.len().ok_or(SendError::TooLong)?;
        match self.ptk.as_mut() {
            Some(k) => {
                let mut p = [0u8; MAX_MPDU];
                let m = k.protect(&buf[..n], &mut p).map_err(|_| SendError::TooLong)?;
                out.send(&p[..m]);
            }
            None => out.send(&buf[..n]),
        }
        Ok(())
    }

    /// Time moves on: what is waiting past its deadline is retried or
    /// fails.
    pub fn tick(&mut self, now: u64, out: &mut dyn Out) {
        if let Some((_, due, code)) = self.sa_query
            && now >= due
        {
            // No protected answer: the AP lost the association (11.13).
            self.sa_query = None;
            if self.state == State::Connected {
                self.reset();
                out.event(Event::Disconnected { reason: code, by_peer: true });
            }
        }
        let Some(due) = self.deadline else { return };
        if now < due {
            return;
        }
        match self.state {
            State::Idle | State::Connected => self.deadline = None,
            State::Authenticating => {
                if let Some(sae) = self.sae.as_mut() {
                    match sae.retransmit() {
                        Ok(f) => {
                            self.send_auth(f.as_bytes(), out);
                            self.deadline = Some(now + RESPONSE_MS);
                        }
                        Err(_) => self.fail(Failure::SaeTimeout, out),
                    }
                } else if self.tries < RETRIES {
                    self.tries += 1;
                    self.send_auth(&[0, 0, 1, 0, 0, 0], out);
                    self.deadline = Some(now + RESPONSE_MS);
                } else {
                    self.fail(Failure::AuthTimeout, out);
                }
            }
            State::Associating => {
                if self.tries < RETRIES {
                    self.tries += 1;
                    self.send_assoc(out);
                    self.deadline = Some(now + RESPONSE_MS);
                } else {
                    self.fail(Failure::AssocTimeout, out);
                }
            }
            State::Handshake => {
                let f = if self.m2_sent {
                    Failure::PskMismatchSuspected
                } else {
                    Failure::KeyStartTimeout
                };
                self.send_management(
                    subtype::DEAUTH,
                    &reason::FOURWAY_HANDSHAKE_TIMEOUT.to_le_bytes(),
                    out,
                );
                self.fail(f, out);
            }
        }
    }

    /// A frame from the air.
    pub fn receive(&mut self, f: &[u8], now: u64, out: &mut dyn Out) {
        let Some(h) = frame::parse_header(f) else { return };
        if h.a1 != self.addr && !frame::is_group(&h.a1) {
            return;
        }
        if h.is_management() {
            if matches!(h.subtype, subtype::BEACON | subtype::PROBE_RESPONSE) {
                if let Some(bss) = Bss::from_frame(f) {
                    out.event(Event::Seen(&bss));
                }
                return;
            }
            if self.bss.as_ref().is_none_or(|b| b.bssid != h.a2) {
                return;
            }
            self.management(&h, f, now, out);
        } else if h.is_data() && self.bss.as_ref().is_some_and(|b| b.bssid == h.a2) {
            self.data(&h, f, now, out);
        }
    }

    /// A management frame from the BSS, unprotected first if MFP covers
    /// it.
    fn management(&mut self, h: &Header, f: &[u8], now: u64, out: &mut dyn Out) {
        let mut plain = [0u8; MAX_MPDU];
        let mut f = f;
        if h.protected() {
            let Some(k) = self.ptk.as_mut().filter(|_| self.mfp) else {
                self.drop_frame(Dropped::Unprotected, out);
                return;
            };
            match k.unprotect(f, &mut plain) {
                Ok(d) => f = &plain[..d.len],
                Err(e) => return self.drop_frame(Dropped::Ccmp(e), out),
            }
        } else if self.mfp && mfp::is_robust(f) {
            if frame::is_group(&h.a1) {
                let Some((igtk, counter)) = self.igtk.as_mut() else {
                    return self.drop_frame(Dropped::Bip(bip::BipError::NoMmie), out);
                };
                if let Err(e) = bip::verify_checked(igtk, counter, f) {
                    return self.drop_frame(Dropped::Bip(e), out);
                }
                // The MMIE is the body's last element; the reason code
                // is still the body's first field.
            } else {
                self.drop_frame(Dropped::UnprotectedRobust(h.subtype), out);
                if matches!(h.subtype, subtype::DEAUTH | subtype::DISASSOC)
                    && self.state == State::Connected
                    && self.sa_query.is_none()
                {
                    let code = frame::parse_reason(&f[h.len..]).unwrap_or(reason::UNSPECIFIED);
                    self.start_sa_query(code, now, out);
                }
                return;
            }
        }
        let body = &f[h.len..];
        match h.subtype {
            subtype::AUTH => self.auth(body, now, out),
            subtype::ASSOC_RESPONSE => self.assoc_response(body, now, out),
            subtype::DEAUTH | subtype::DISASSOC => {
                let code = frame::parse_reason(body).unwrap_or(reason::UNSPECIFIED);
                match self.state {
                    State::Idle => {}
                    State::Connected => {
                        self.reset();
                        out.event(Event::Disconnected { reason: code, by_peer: true });
                    }
                    State::Handshake if self.m2_sent => {
                        self.fail(Failure::PskMismatchSuspected, out);
                    }
                    _ => self.fail(Failure::Deauthenticated(code), out),
                }
            }
            subtype::ACTION => {
                if let Some((action, id)) = frame::parse_sa_query(body) {
                    self.sa_query_frame(action, id, out);
                }
            }
            _ => {}
        }
    }

    fn drop_frame(&mut self, why: Dropped, out: &mut dyn Out) {
        self.dropped = self.dropped.saturating_add(1);
        out.event(Event::Dropped(why));
    }

    fn start_sa_query(&mut self, code: u16, now: u64, out: &mut dyn Out) {
        let mut id = [0u8; 32];
        out.random(&mut id);
        let id = [id[0], id[1]];
        self.sa_query = Some((id, now + SA_QUERY_MS, code));
        self.send_management(
            subtype::ACTION,
            &[CATEGORY_SA_QUERY, SA_QUERY_REQUEST, id[0], id[1]],
            out,
        );
        out.event(Event::SaQuery { answered: false });
    }

    fn sa_query_frame(&mut self, action: u8, id: [u8; 2], out: &mut dyn Out) {
        if action == SA_QUERY_REQUEST {
            // 11.13: the response echoes the transaction identifier.
            self.send_management(
                subtype::ACTION,
                &[CATEGORY_SA_QUERY, SA_QUERY_RESPONSE, id[0], id[1]],
                out,
            );
        } else if self.sa_query.is_some_and(|q| q.0 == id) {
            self.sa_query = None;
            out.event(Event::SaQuery { answered: true });
        }
    }

    fn auth(&mut self, body: &[u8], now: u64, out: &mut dyn Out) {
        if self.state != State::Authenticating {
            return;
        }
        let Some(a) = frame::parse_auth(body) else { return };
        if let Some(sae) = self.sae.as_mut() {
            // A status SAE itself does not interpret (12.4.8.6) refuses
            // the authentication, whatever algorithm the AP echoed.
            if !matches!(a.status, 0 | 76 | 77 | 126) {
                return self.fail(Failure::AuthRefused(a.status), out);
            }
            if a.algorithm != AUTH_SAE {
                return;
            }
            match sae.receive(body) {
                Ok(SaeStep::Send(f)) => {
                    self.send_auth(f.as_bytes(), out);
                    self.deadline = Some(now + RESPONSE_MS);
                }
                Ok(SaeStep::Accept(keys)) => {
                    self.pmk = Some(keys.pmk.clone());
                    self.sae = None;
                    self.authenticated(now, out);
                }
                Err(
                    r @ (SaeReject::ConfirmMismatch
                    | SaeReject::GroupRefused
                    | SaeReject::Status(_)
                    | SaeReject::MethodMismatch { .. }
                    | SaeReject::TooManyRetries
                    | SaeReject::Reflection
                    | SaeReject::IdentityKey),
                ) => self.fail(Failure::Sae(r), out),
                // A frame refused changes nothing: the next may be right.
                Err(r) => self.drop_frame(Dropped::Sae(r), out),
            }
            return;
        }
        if a.algorithm != AUTH_OPEN_SYSTEM || a.seq != 2 {
            return;
        }
        if a.status != 0 {
            return self.fail(Failure::AuthRefused(a.status), out);
        }
        self.authenticated(now, out);
    }

    fn authenticated(&mut self, now: u64, out: &mut dyn Out) {
        out.event(Event::Authenticated);
        self.state = State::Associating;
        self.tries = 1;
        self.send_assoc(out);
        self.deadline = Some(now + RESPONSE_MS);
    }

    fn assoc_response(&mut self, body: &[u8], now: u64, out: &mut dyn Out) {
        if self.state != State::Associating {
            return;
        }
        let Some(r) = frame::parse_assoc_response(body) else { return };
        if r.status != 0 {
            return self.fail(Failure::AssocRefused(r.status), out);
        }
        self.aid = r.aid;
        out.event(Event::Associated(r.aid));
        let Some(akm) = self.akm else {
            self.state = State::Connected;
            self.deadline = None;
            out.event(Event::Connected);
            return;
        };
        let (Some(bss), Some(pmk)) = (self.bss.as_ref(), self.pmk.as_ref()) else { return };
        let cfg = Config {
            pmk: pmk.clone(),
            akm,
            aa: bss.bssid,
            spa: self.addr,
            ap_rsne: bss.rsne().unwrap_or(&[]),
            own_rsne: &self.own_rsne,
        };
        match Supplicant::new(&cfg) {
            Ok(s) => self.supplicant = Some(s),
            Err(e) => {
                self.send_management(
                    subtype::DEAUTH,
                    &reason::INVALID_RSNE_CAPABILITIES.to_le_bytes(),
                    out,
                );
                return self.fail(Failure::Config(e), out);
            }
        }
        self.state = State::Handshake;
        self.deadline = Some(now + HANDSHAKE_MS);
    }

    /// A data frame from the AP.
    fn data(&mut self, h: &Header, f: &[u8], now: u64, out: &mut dyn Out) {
        let mut plain = [0u8; MAX_MPDU];
        let f = if h.protected() {
            let key = if frame::is_group(&h.a1) { self.gtk.as_mut() } else { self.ptk.as_mut() };
            let Some(k) = key else { return self.drop_frame(Dropped::Unprotected, out) };
            match k.unprotect(f, &mut plain) {
                Ok(d) => &plain[..d.len],
                Err(e) => return self.drop_frame(Dropped::Ccmp(e), out),
            }
        } else {
            if self.ptk.is_some() {
                return self.drop_frame(Dropped::Unprotected, out);
            }
            f
        };
        let Some((ethertype, payload)) = frame::parse_llc(&f[h.len..]) else { return };
        if ethertype == ETHERTYPE_EAPOL {
            return self.eapol(payload, now, out);
        }
        if self.state != State::Connected || (self.akm.is_some() && !h.protected()) {
            return self.drop_frame(Dropped::Unprotected, out);
        }
        out.event(Event::Data { source: h.source(), ethertype, payload });
    }

    fn send_eapol(&mut self, frame: &[u8], out: &mut dyn Out) {
        let Some(bssid) = self.bss.as_ref().map(|b| b.bssid) else { return };
        let _ = self.data_frame(&bssid, ETHERTYPE_EAPOL, frame, out);
    }

    fn eapol(&mut self, payload: &[u8], now: u64, out: &mut dyn Out) {
        let Some(s) = self.supplicant.as_mut() else { return };
        let mut random = |b: &mut [u8; 32]| out.random(b);
        let step = s.receive(payload, &mut random);
        let mfp = s.mfp();
        match step {
            Ok(Step::Send(reply)) => {
                // Message 2 (Secure clear), or message 4 / group message
                // 2 again for a retransmission.
                let is_m2 = crate::eapol::KeyFrame::parse(reply.as_bytes())
                    .is_ok_and(|(k, _)| !k.info.contains(crate::KeyInfo::SECURE));
                self.send_eapol(reply.as_bytes(), out);
                if is_m2 && self.state == State::Handshake {
                    self.m1_count = self.m1_count.saturating_add(1);
                    if self.m2_sent {
                        out.event(Event::Message1Again(self.m1_count));
                    }
                    self.m2_sent = true;
                    self.deadline = Some(now + HANDSHAKE_MS);
                }
            }
            Ok(Step::SendAndInstall(reply, keys)) => {
                // Message 4 goes out before the PTK is installed (12.7.6.4).
                self.send_eapol(reply.as_bytes(), out);
                self.ptk = CcmpKey::new(&keys.ptk.tk, 0, ReplayCounters::new());
                if let Some(g) = keys.gtk.as_ref() {
                    self.gtk = CcmpKey::new(g.key(), g.key_id, g.rx_counters());
                }
                if let Some(i) = keys.igtk {
                    let c = i.rx_counter();
                    self.igtk = Some((i, c));
                }
                self.mfp = mfp;
                self.state = State::Connected;
                self.deadline = None;
                out.event(Event::KeysInstalled { mfp });
                out.event(Event::Connected);
            }
            Ok(Step::SendAndInstallGroup(reply, keys)) => {
                self.send_eapol(reply.as_bytes(), out);
                let (g, i) = (keys.gtk.is_some(), keys.igtk.is_some());
                if let Some(g) = keys.gtk.as_ref() {
                    self.gtk = CcmpKey::new(g.key(), g.key_id, g.rx_counters());
                }
                if let Some(i) = keys.igtk {
                    let c = i.rx_counter();
                    self.igtk = Some((i, c));
                }
                out.event(Event::GroupRekeyed { gtk: g, igtk: i });
            }
            Err(r) => {
                let fatal = matches!(
                    r,
                    Reject::RsneMismatch
                        | Reject::PairwiseCipher
                        | Reject::NoGtk
                        | Reject::NoIgtk
                        | Reject::KeyDataUnwrap
                        | Reject::KeyDataFormat
                        | Reject::KeyLength(_)
                        | Reject::KeyDataNotEncrypted
                );
                if fatal && self.state == State::Handshake {
                    let code = match r {
                        Reject::RsneMismatch => reason::HANDSHAKE_ELEMENT_MISMATCH,
                        Reject::PairwiseCipher => reason::INVALID_PAIRWISE_CIPHER,
                        _ => reason::UNSPECIFIED,
                    };
                    self.send_management(subtype::DEAUTH, &code.to_le_bytes(), out);
                    self.fail(Failure::Handshake(r), out);
                } else {
                    out.event(Event::Refused(r));
                }
            }
        }
    }
}
