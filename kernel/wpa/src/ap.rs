//! A small access point (802.11-2020 11.1 to 11.3, 12.4, 12.7): what the
//! MLME is tested against and what gala's simulated Wi-Fi adapter puts
//! on its simulated air. It sends Beacons and answers Probe Requests;
//! takes open-system authentication, or SAE with the crate's own [`Sae`]
//! playing the AP's side of 12.4.8.6 (on a peer's commit: its own commit
//! and confirm, then the peer's confirm verified); takes an Association
//! Request whose RSNE it can serve (status codes otherwise); runs the
//! authenticator's side of the 4-way handshake (12.7.6: message 1, message
//! 2's MIC checked, message 3 with its RSNE, the GTK and, with MFP, the
//! IGTK wrapped under the KEK, message 4) and of the group key handshake
//! (12.7.7); relays data frames under CCMP; deauthenticates, protected
//! under MFP; answers SA Queries. One station at a time (a second's
//! Association Request is refused with status 17).
//!
//! Message 2 with a bad MIC (a wrong pass-phrase) is dropped and message 1
//! sent again with a new replay counter ([`RETRIES`] times, every
//! [`RESEND_MS`]); then the station is deauthenticated with reason 15
//! (4-way handshake timeout), as 12.7.6.6 leaves to the authenticator.

use crate::ccmp::ReplayCounters;
use crate::crypto::aes_key_wrap;
use crate::eapol::{self, KeyFrame, MAX_FRAME, MAX_KEY_DATA};
use crate::frame::{
    self, AUTH_OPEN_SYSTEM, AUTH_SAE, BROADCAST, CAP_ESS, CAP_PRIVACY, CAP_SHORT_SLOT_TIME,
    CATEGORY_SA_QUERY, ETHERTYPE_EAPOL, FC_FROM_DS, Header, MAX_MPDU, SA_QUERY_REQUEST,
    SA_QUERY_RESPONSE, SNAP, TYPE_DATA, TYPE_MANAGEMENT, Writer, eid, reason, status, subtype,
};
use crate::link::CcmpKey;
use crate::sae::{Pwe, PweMethod, Sae, SaeStep};
use crate::{Akm, KeyInfo, Pmk, Ptk, bip, mfp};
use zeroize::Zeroize;

/// How long the authenticator waits for message 2 or 4 (or group message
/// 2) before sending again.
pub const RESEND_MS: u64 = 100;
/// How many times a handshake message is sent before giving up.
pub const RETRIES: u8 = 4;

/// What the network asks of its stations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Open,
    /// WPA2-Personal (AKM 00-0F-AC:2), MFP not offered.
    Psk,
    /// WPA3-Personal (AKM 00-0F-AC:8), MFP required.
    Sae,
}

/// The access point's configuration.
#[derive(Clone)]
pub struct ApConfig {
    pub bssid: [u8; 6],
    ssid: [u8; 32],
    ssid_len: u8,
    pub channel: u8,
    pub kind: Kind,
    /// The Supported Rates element's rates.
    rates: [u8; 8],
    rates_len: u8,
    pass: [u8; 63],
    pass_len: u8,
}

impl Drop for ApConfig {
    fn drop(&mut self) {
        self.pass.zeroize();
    }
}

impl core::fmt::Debug for ApConfig {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ApConfig")
            .field("bssid", &self.bssid)
            .field("channel", &self.channel)
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}

impl ApConfig {
    /// None when the SSID is longer than 32 octets, the rates more than
    /// 8, or a secured network's pass-phrase not 8 to 63 octets.
    pub fn new(
        bssid: [u8; 6],
        ssid: &[u8],
        channel: u8,
        kind: Kind,
        rates: &[u8],
        passphrase: &[u8],
    ) -> Option<ApConfig> {
        if ssid.len() > 32 || rates.len() > 8 || passphrase.len() > 63 {
            return None;
        }
        if kind != Kind::Open && passphrase.len() < 8 {
            return None;
        }
        let mut c = ApConfig {
            bssid,
            ssid: [0; 32],
            ssid_len: ssid.len() as u8,
            channel,
            kind,
            rates: [0; 8],
            rates_len: rates.len() as u8,
            pass: [0; 63],
            pass_len: passphrase.len() as u8,
        };
        c.ssid[..ssid.len()].copy_from_slice(ssid);
        c.rates[..rates.len()].copy_from_slice(rates);
        c.pass[..passphrase.len()].copy_from_slice(passphrase);
        Some(c)
    }

    pub fn ssid(&self) -> &[u8] {
        &self.ssid[..self.ssid_len as usize]
    }

    fn passphrase(&self) -> &[u8] {
        &self.pass[..self.pass_len as usize]
    }

    /// The AP's RSNE (9.4.2.24): version 1, group and pairwise CCMP-128,
    /// the AKM; with SAE, MFPC and MFPR set (WPA3-Personal requires MFP).
    pub fn rsne(&self) -> Option<[u8; 22]> {
        let (akm, caps) = match self.kind {
            Kind::Open => return None,
            Kind::Psk => (Akm::Psk, 0),
            Kind::Sae => (Akm::Sae, (mfp::MFPC | mfp::MFPR) as u8),
        };
        Some([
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
            caps,
            0,
        ])
    }

    /// Capability Information: ESS, Privacy when secured, Short Slot
    /// Time on 2.4 GHz (channels 1 to 14).
    pub fn capability(&self) -> u16 {
        let mut c = CAP_ESS;
        if self.kind != Kind::Open {
            c |= CAP_PRIVACY;
        }
        if self.channel <= 14 {
            c |= CAP_SHORT_SLOT_TIME;
        }
        c
    }

    /// The elements of a Beacon or Probe Response: SSID, Supported Rates,
    /// DS Parameter Set, RSNE; their length.
    pub fn ies(&self, out: &mut [u8]) -> Option<usize> {
        let mut w = Writer::new(out);
        w.element(eid::SSID, self.ssid())
            .element(eid::SUPPORTED_RATES, &self.rates[..self.rates_len as usize])
            .element(eid::DS_PARAMETER_SET, &[self.channel]);
        if let Some(r) = self.rsne() {
            w.put(&r);
        }
        w.len()
    }
}

/// What happened at the AP.
#[derive(Debug)]
pub enum ApEvent<'a> {
    Authenticated([u8; 6]),
    /// An Authentication or Association refused, or an SAE frame or
    /// EAPOL-Key frame dropped, with why.
    Refused([u8; 6], &'static str),
    Associated([u8; 6], u16),
    /// The 4-way handshake completed: the station's keys are installed.
    Secured {
        sta: [u8; 6],
        mfp: bool,
    },
    /// A group key handshake completed.
    GroupDone([u8; 6]),
    /// The station is gone: deauthenticated or disassociated, by itself
    /// (`by_sta`) or by the AP, with the reason code.
    Gone {
        sta: [u8; 6],
        reason: u16,
        by_sta: bool,
    },
    /// A frame the AP dropped (unprotected robust frame under MFP, CCMP
    /// refusal, a data frame from a station not associated).
    Dropped(&'static str),
    /// A data frame for the network (the AP relays it upward).
    Data {
        source: [u8; 6],
        destination: [u8; 6],
        ethertype: u16,
        payload: &'a [u8],
    },
}

/// Where the AP's frames, events and random octets go.
pub trait ApOut {
    fn send(&mut self, frame: &[u8]);
    fn event(&mut self, e: ApEvent<'_>);
    fn random(&mut self, out: &mut [u8; 32]);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Hs {
    /// Waiting for message 2 (`tries` messages 1 sent).
    WaitM2,
    WaitM4,
    Done,
    WaitG2,
}

/// The one station's state at the AP.
struct Peer {
    addr: [u8; 6],
    authenticated: bool,
    associated: bool,
    sae: Option<Sae>,
    pmk: Option<Pmk>,
    /// The RSNE of its Association Request.
    rsne: [u8; 64],
    rsne_len: u8,
    mfp: bool,
    hs: Hs,
    anonce: [u8; 32],
    counter: u64,
    tptk: Option<Ptk>,
    ptk: Option<CcmpKey>,
    tries: u8,
    deadline: Option<u64>,
}

/// The access point.
pub struct Ap {
    cfg: ApConfig,
    /// The PSK (Kind::Psk), worked out at the first association.
    psk: Option<Pmk>,
    gtk: [u8; 16],
    gtk_id: u8,
    group: CcmpKey,
    igtk: [u8; 16],
    ipn: u64,
    peer: Option<Peer>,
    seq: u16,
}

impl core::fmt::Debug for Ap {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Ap").field("cfg", &self.cfg).finish_non_exhaustive()
    }
}

impl Drop for Ap {
    fn drop(&mut self) {
        self.gtk.zeroize();
        self.igtk.zeroize();
    }
}

impl Ap {
    /// The AP with fresh group keys from `random`. With PSK, the PSK
    /// (PBKDF2, 4096 iterations) is worked out at the first association,
    /// so an AP that only answers a scan costs nothing.
    pub fn new(cfg: ApConfig, random: &mut dyn FnMut(&mut [u8; 32])) -> Option<Ap> {
        let psk = None;
        let mut r = [0u8; 32];
        random(&mut r);
        let mut gtk = [0u8; 16];
        gtk.copy_from_slice(&r[..16]);
        let mut igtk = [0u8; 16];
        igtk.copy_from_slice(&r[16..]);
        r.zeroize();
        let group = CcmpKey::new(&gtk, 1, ReplayCounters::new())?;
        Some(Ap { cfg, psk, gtk, gtk_id: 1, group, igtk, ipn: 0, peer: None, seq: 0 })
    }

    pub fn config(&self) -> &ApConfig {
        &self.cfg
    }

    /// The station associated with its keys installed, if any.
    pub fn secured_station(&self) -> Option<[u8; 6]> {
        self.peer
            .as_ref()
            .filter(|p| p.associated && p.hs != Hs::WaitM2 && p.hs != Hs::WaitM4)
            .map(|p| p.addr)
    }

    /// The next time `tick` has something to do.
    pub fn deadline(&self) -> Option<u64> {
        self.peer.as_ref().and_then(|p| p.deadline)
    }

    fn next_seq(&mut self) -> u16 {
        self.seq = (self.seq + 1) & 0x0fff;
        self.seq
    }

    /// A Beacon (to the broadcast address) or Probe Response (to `to`),
    /// with the TSF `tsf_us`.
    fn beacon_frame(&mut self, to: &[u8; 6], tsf_us: u64, out: &mut dyn ApOut) {
        let sub = if *to == BROADCAST { subtype::BEACON } else { subtype::PROBE_RESPONSE };
        let mut ies = [0u8; 128];
        let Some(n) = self.cfg.ies(&mut ies) else { return };
        let mut buf = [0u8; 256];
        let seq = self.next_seq();
        let bssid = self.cfg.bssid;
        let mut w = Writer::new(&mut buf);
        w.header(TYPE_MANAGEMENT, sub, 0, to, &bssid, &bssid, seq)
            .put(&tsf_us.to_le_bytes())
            .u16(100)
            .u16(self.cfg.capability())
            .put(&ies[..n]);
        if let Some(m) = w.len() {
            out.send(&buf[..m]);
        }
    }

    /// A Beacon now.
    pub fn beacon(&mut self, tsf_us: u64, out: &mut dyn ApOut) {
        self.beacon_frame(&BROADCAST, tsf_us, out);
    }

    fn management_to(&mut self, to: &[u8; 6], sub: u8, body: &[u8], out: &mut dyn ApOut) {
        let mut buf = [0u8; 512];
        let seq = self.next_seq();
        let bssid = self.cfg.bssid;
        let mut w = Writer::new(&mut buf);
        w.header(TYPE_MANAGEMENT, sub, 0, to, &bssid, &bssid, seq).put(body);
        let Some(n) = w.len() else { return };
        let protect = mfp::is_robust(&buf[..n])
            && self.peer.as_ref().is_some_and(|p| p.addr == *to && p.mfp && p.ptk.is_some());
        if protect && let Some(k) = self.peer.as_mut().and_then(|p| p.ptk.as_mut()) {
            let mut p = [0u8; 560];
            if let Ok(m) = k.protect(&buf[..n], &mut p) {
                out.send(&p[..m]);
            }
            return;
        }
        out.send(&buf[..n]);
    }

    /// Deauthenticates the station with `code` (protected under MFP).
    pub fn deauthenticate(&mut self, code: u16, out: &mut dyn ApOut) {
        let Some(sta) = self.peer.as_ref().map(|p| p.addr) else { return };
        self.management_to(&sta, subtype::DEAUTH, &code.to_le_bytes(), out);
        self.peer = None;
        out.event(ApEvent::Gone { sta, reason: code, by_sta: false });
    }

    /// A Deauthentication to every station (group-addressed; with MFP
    /// under BIP with the IGTK, 12.5.4).
    pub fn deauthenticate_all(&mut self, code: u16, out: &mut dyn ApOut) {
        let mut buf = [0u8; 64];
        let seq = self.next_seq();
        let bssid = self.cfg.bssid;
        let mut w = Writer::new(&mut buf);
        w.header(TYPE_MANAGEMENT, subtype::DEAUTH, 0, &BROADCAST, &bssid, &bssid, seq).u16(code);
        let Some(n) = w.len() else { return };
        if self.cfg.kind == Kind::Sae {
            self.ipn += 1;
            let mut p = [0u8; 96];
            if let Ok(m) = bip::protect(&self.igtk, 4, self.ipn, &buf[..n], &mut p) {
                out.send(&p[..m]);
            }
        } else {
            out.send(&buf[..n]);
        }
        if let Some(sta) = self.peer.take().map(|p| p.addr) {
            out.event(ApEvent::Gone { sta, reason: code, by_sta: false });
        }
    }

    /// A data frame from the network to `dst` (the station, or a group
    /// address), from `src`: CCMP under the PTK or the GTK once the keys
    /// are installed.
    pub fn send_data(
        &mut self,
        dst: &[u8; 6],
        src: &[u8; 6],
        ethertype: u16,
        payload: &[u8],
        out: &mut dyn ApOut,
    ) -> bool {
        let mut buf = [0u8; MAX_MPDU];
        let seq = self.next_seq();
        let bssid = self.cfg.bssid;
        let mut w = Writer::new(&mut buf[..MAX_MPDU - 16]);
        w.header(TYPE_DATA, subtype::DATA, FC_FROM_DS, dst, &bssid, src, seq)
            .put(&SNAP)
            .put(&ethertype.to_be_bytes())
            .put(payload);
        let Some(n) = w.len() else { return false };
        let key = if frame::is_group(dst) {
            (self.cfg.kind != Kind::Open).then_some(&mut self.group)
        } else {
            match self.peer.as_mut().filter(|p| p.addr == *dst && p.associated) {
                Some(p) => p.ptk.as_mut(),
                None => return false,
            }
        };
        match key {
            Some(k) => {
                let mut p = [0u8; MAX_MPDU];
                match k.protect(&buf[..n], &mut p) {
                    Ok(m) => out.send(&p[..m]),
                    Err(_) => return false,
                }
            }
            None if self.cfg.kind == Kind::Open || ethertype == ETHERTYPE_EAPOL => {
                out.send(&buf[..n])
            }
            None => return false,
        }
        true
    }

    /// A new GTK (and IGTK with MFP) to the station by the group key
    /// handshake (12.7.7).
    pub fn rekey_group(&mut self, now: u64, out: &mut dyn ApOut) {
        let mut r = [0u8; 32];
        out.random(&mut r);
        self.gtk.copy_from_slice(&r[..16]);
        self.igtk.copy_from_slice(&r[16..]);
        r.zeroize();
        self.gtk_id = if self.gtk_id == 1 { 2 } else { 1 };
        if let Some(k) = CcmpKey::new(&self.gtk, self.gtk_id, ReplayCounters::new()) {
            self.group = k;
        }
        self.ipn = 0;
        if self.peer.as_ref().is_some_and(|p| p.hs == Hs::Done) {
            if let Some(p) = self.peer.as_mut() {
                p.hs = Hs::WaitG2;
                p.tries = 0;
            }
            self.group_message1(now, out);
        }
    }

    /// Time moves on: handshake messages sent again, or the station given
    /// up on.
    pub fn tick(&mut self, now: u64, out: &mut dyn ApOut) {
        let Some(p) = self.peer.as_ref() else { return };
        let Some(due) = p.deadline else { return };
        if now < due {
            return;
        }
        if p.tries >= RETRIES {
            let code = if p.hs == Hs::WaitG2 {
                reason::GROUP_KEY_HANDSHAKE_TIMEOUT
            } else {
                reason::FOURWAY_HANDSHAKE_TIMEOUT
            };
            return self.deauthenticate(code, out);
        }
        match p.hs {
            Hs::WaitM2 => self.message1(now, out),
            Hs::WaitM4 => self.message3(now, out),
            Hs::WaitG2 => self.group_message1(now, out),
            Hs::Done => {
                if let Some(p) = self.peer.as_mut() {
                    p.deadline = None;
                }
            }
        }
    }

    /// A frame from the air.
    pub fn receive(&mut self, f: &[u8], now: u64, tsf_us: u64, out: &mut dyn ApOut) {
        let Some(h) = frame::parse_header(f) else { return };
        if h.a1 != self.cfg.bssid && !frame::is_group(&h.a1) {
            return;
        }
        if h.is_management() {
            if h.subtype == subtype::PROBE_REQUEST {
                let ssid = frame::element(&f[h.len..], eid::SSID);
                if ssid.is_some_and(|s| s.is_empty() || s == self.cfg.ssid()) {
                    self.beacon_frame(&h.a2, tsf_us, out);
                }
                return;
            }
            if h.a1 != self.cfg.bssid {
                return;
            }
            self.management(&h, f, now, out);
        } else if h.is_data() && h.a1 == self.cfg.bssid {
            self.data(&h, f, now, out);
        }
    }

    fn peer_is(&self, sta: &[u8; 6]) -> bool {
        self.peer.as_ref().is_some_and(|p| p.addr == *sta)
    }

    fn management(&mut self, h: &Header, f: &[u8], now: u64, out: &mut dyn ApOut) {
        let mut plain = [0u8; MAX_MPDU];
        let mut f = f;
        let mfp = self.peer.as_ref().is_some_and(|p| p.addr == h.a2 && p.mfp && p.ptk.is_some());
        if h.protected() {
            let key = self.peer.as_mut().filter(|p| p.addr == h.a2).and_then(|p| p.ptk.as_mut());
            let Some(k) = key else { return out.event(ApEvent::Dropped("protected, no key")) };
            match k.unprotect(f, &mut plain) {
                Ok(d) => f = &plain[..d.len],
                Err(_) => return out.event(ApEvent::Dropped("CCMP refused a management frame")),
            }
        } else if mfp && mfp::is_robust(f) {
            return out.event(ApEvent::Dropped("unprotected robust management frame"));
        }
        let body = &f[h.len..];
        match h.subtype {
            subtype::AUTH => self.auth(&h.a2, body, out),
            subtype::ASSOC_REQUEST => self.assoc(&h.a2, body, now, out),
            subtype::DEAUTH | subtype::DISASSOC => {
                if self.peer_is(&h.a2) {
                    self.peer = None;
                    let code = frame::parse_reason(body).unwrap_or(reason::UNSPECIFIED);
                    out.event(ApEvent::Gone { sta: h.a2, reason: code, by_sta: true });
                }
            }
            subtype::ACTION => {
                if let Some((SA_QUERY_REQUEST, id)) = frame::parse_sa_query(body)
                    && self.peer_is(&h.a2)
                {
                    let sta = h.a2;
                    self.management_to(
                        &sta,
                        subtype::ACTION,
                        &[CATEGORY_SA_QUERY, SA_QUERY_RESPONSE, id[0], id[1]],
                        out,
                    );
                }
            }
            _ => {}
        }
    }

    fn auth_reply(
        &mut self,
        sta: &[u8; 6],
        algorithm: u16,
        seq: u16,
        code: u16,
        out: &mut dyn ApOut,
    ) {
        let mut b = [0u8; 6];
        b[..2].copy_from_slice(&algorithm.to_le_bytes());
        b[2..4].copy_from_slice(&seq.to_le_bytes());
        b[4..].copy_from_slice(&code.to_le_bytes());
        self.management_to(sta, subtype::AUTH, &b, out);
    }

    fn fresh_peer(&mut self, sta: &[u8; 6]) -> bool {
        if let Some(p) = self.peer.as_ref()
            && p.addr != *sta
            && p.associated
        {
            return false;
        }
        if !self.peer_is(sta) {
            self.peer = Some(Peer {
                addr: *sta,
                authenticated: false,
                associated: false,
                sae: None,
                pmk: None,
                rsne: [0; 64],
                rsne_len: 0,
                mfp: false,
                hs: Hs::Done,
                anonce: [0; 32],
                counter: 0,
                tptk: None,
                ptk: None,
                tries: 0,
                deadline: None,
            });
        }
        true
    }

    fn auth(&mut self, sta: &[u8; 6], body: &[u8], out: &mut dyn ApOut) {
        let Some(a) = frame::parse_auth(body) else { return };
        if !self.fresh_peer(sta) {
            return self.auth_reply(sta, a.algorithm, a.seq + 1, status::DENIED_NO_MORE_STAS, out);
        }
        let want = if self.cfg.kind == Kind::Sae { AUTH_SAE } else { AUTH_OPEN_SYSTEM };
        if a.algorithm != want {
            out.event(ApEvent::Refused(*sta, "authentication algorithm not the network's"));
            return self.auth_reply(
                sta,
                a.algorithm,
                a.seq + 1,
                status::NOT_SUPPORTED_AUTH_ALGORITHM,
                out,
            );
        }
        if a.algorithm == AUTH_OPEN_SYSTEM {
            if a.seq != 1 {
                return;
            }
            if let Some(p) = self.peer.as_mut() {
                // A new authentication drops an earlier association.
                p.authenticated = true;
                p.associated = false;
                p.ptk = None;
            }
            out.event(ApEvent::Authenticated(*sta));
            return self.auth_reply(sta, AUTH_OPEN_SYSTEM, 2, status::SUCCESS, out);
        }
        self.sae_frame(sta, a.seq, body, out);
    }

    /// SAE from the AP's side (12.4.8.6): a commit starts an instance,
    /// which commits itself and takes the peer's (sending its commit and
    /// its confirm); a confirm that verifies authenticates the station.
    fn sae_frame(&mut self, sta: &[u8; 6], seq: u16, body: &[u8], out: &mut dyn ApOut) {
        let bssid = self.cfg.bssid;
        if seq == 1 {
            let Ok(pwe) = Pwe::hunting_and_pecking(self.cfg.passphrase(), None, &bssid, sta) else {
                return;
            };
            let mut sae = Sae::new(pwe, PweMethod::HuntingAndPecking);
            let mut random = |b: &mut [u8; 32]| out.random(b);
            let Ok(commit) = sae.start(&mut random) else { return };
            match sae.receive(body) {
                Ok(SaeStep::Send(confirm)) => {
                    self.management_to(sta, subtype::AUTH, commit.as_bytes(), out);
                    self.management_to(sta, subtype::AUTH, confirm.as_bytes(), out);
                    if let Some(p) = self.peer.as_mut() {
                        p.sae = Some(sae);
                        p.authenticated = false;
                        p.associated = false;
                        p.ptk = None;
                    }
                }
                Ok(SaeStep::Accept(_)) => {}
                Err(r) => {
                    out.event(ApEvent::Refused(*sta, r.reason()));
                    let code = match r {
                        crate::sae::SaeReject::Group(_) => {
                            crate::sae::status::FINITE_CYCLIC_GROUP_NOT_SUPPORTED
                        }
                        _ => status::UNSPECIFIED_FAILURE,
                    };
                    self.auth_reply(sta, AUTH_SAE, 1, code, out);
                }
            }
            return;
        }
        let Some(p) = self.peer.as_mut() else { return };
        let Some(sae) = p.sae.as_mut() else { return };
        match sae.receive(body) {
            Ok(SaeStep::Accept(keys)) => {
                p.pmk = Some(keys.pmk.clone());
                p.sae = None;
                p.authenticated = true;
                out.event(ApEvent::Authenticated(*sta));
            }
            Ok(SaeStep::Send(_)) => {}
            // A confirm that does not verify is dropped (12.4.8.6.5): a
            // wrong password, most likely.
            Err(r) => out.event(ApEvent::Refused(*sta, r.reason())),
        }
    }

    fn assoc_reply(&mut self, sta: &[u8; 6], code: u16, aid: u16, out: &mut dyn ApOut) {
        let mut b = [0u8; 32];
        let mut w = Writer::new(&mut b);
        w.u16(self.cfg.capability()).u16(code).u16(if code == 0 { aid | 0xc000 } else { 0 });
        let rates = self.cfg.rates;
        w.element(eid::SUPPORTED_RATES, &rates[..self.cfg.rates_len as usize]);
        if let Some(n) = w.len() {
            self.management_to(sta, subtype::ASSOC_RESPONSE, &b[..n], out);
        }
    }

    /// An Association Request: the station's RSNE checked against the
    /// network's (status codes of 9.4.1.9 when it cannot be served), then
    /// the response and, secured, message 1.
    fn assoc(&mut self, sta: &[u8; 6], body: &[u8], now: u64, out: &mut dyn ApOut) {
        let Some((_, _, ies)) = frame::parse_assoc_request(body) else { return };
        let authenticated = self.peer.as_ref().is_some_and(|p| p.addr == *sta && p.authenticated);
        if !authenticated {
            out.event(ApEvent::Refused(*sta, "association before authentication"));
            let mut b = [0u8; 2];
            b.copy_from_slice(&reason::CLASS2_FRAME_FROM_NONAUTH_STA.to_le_bytes());
            return self.management_to(sta, subtype::DEAUTH, &b, out);
        }
        let mut code = status::SUCCESS;
        let mut use_mfp = false;
        let theirs = frame::rsne(ies);
        if let Some(ours) = self.cfg.rsne() {
            match theirs.and_then(|t| frame::Rsn::parse(t).map(|r| (t, r))) {
                None => code = status::INVALID_ELEMENT,
                Some((t, r)) => {
                    let akm = if self.cfg.kind == Kind::Sae { Akm::Sae } else { Akm::Psk };
                    if !r.has_akm(akm.suite_type()) || r.akms.count_ones() != 1 {
                        code = status::INVALID_AKMP;
                    } else if !r.pairwise_ccmp {
                        code = status::INVALID_PAIRWISE_CIPHER;
                    } else if r.group != frame::SUITE_CCMP {
                        code = status::INVALID_GROUP_CIPHER;
                    } else if t.len() > 64 {
                        code = status::INVALID_ELEMENT;
                    } else {
                        match mfp::negotiate(t, &ours) {
                            Ok(m) => use_mfp = m,
                            Err(_) => code = status::ROBUST_MANAGEMENT_POLICY_VIOLATION,
                        }
                    }
                }
            }
        }
        if code != status::SUCCESS {
            out.event(ApEvent::Refused(*sta, frame::status_text(code)));
            return self.assoc_reply(sta, code, 0, out);
        }
        if self.cfg.kind == Kind::Psk && self.psk.is_none() {
            self.psk = Pmk::from_passphrase(self.cfg.passphrase(), self.cfg.ssid()).ok();
        }
        let pmk = match self.cfg.kind {
            Kind::Psk => self.psk.clone(),
            _ => self.peer.as_ref().and_then(|p| p.pmk.clone()),
        };
        if let Some(p) = self.peer.as_mut() {
            p.associated = true;
            p.mfp = use_mfp;
            p.ptk = None;
            p.tptk = None;
            p.pmk = pmk;
            if let Some(t) = theirs {
                p.rsne[..t.len()].copy_from_slice(t);
                p.rsne_len = t.len() as u8;
            }
        }
        self.assoc_reply(sta, status::SUCCESS, 1, out);
        out.event(ApEvent::Associated(*sta, 1));
        if self.cfg.kind != Kind::Open {
            let mut anonce = [0u8; 32];
            out.random(&mut anonce);
            if let Some(p) = self.peer.as_mut() {
                p.anonce = anonce;
                p.hs = Hs::WaitM2;
                p.tries = 0;
            }
            self.message1(now, out);
        } else if let Some(p) = self.peer.as_mut() {
            p.hs = Hs::Done;
        }
    }

    fn akm(&self) -> Akm {
        if self.cfg.kind == Kind::Sae { Akm::Sae } else { Akm::Psk }
    }

    /// An EAPOL-Key frame to the station (protected once its PTK is
    /// installed).
    fn send_eapol(&mut self, frame: &[u8], out: &mut dyn ApOut) {
        let Some(sta) = self.peer.as_ref().map(|p| p.addr) else { return };
        let bssid = self.cfg.bssid;
        self.send_data(&sta, &bssid, ETHERTYPE_EAPOL, frame, out);
    }

    /// Message 1 (12.7.6.2): Ack, pairwise, the ANonce, a new replay
    /// counter.
    fn message1(&mut self, now: u64, out: &mut dyn ApOut) {
        let v = self.akm().descriptor_version();
        let Some(p) = self.peer.as_mut() else { return };
        p.counter += 1;
        p.tries += 1;
        p.deadline = Some(now + RESEND_MS);
        let mut k = KeyFrame::new(2, KeyInfo::PAIRWISE | KeyInfo::ACK | KeyInfo::version(v));
        k.key_length = 16;
        k.replay_counter = p.counter;
        k.nonce = p.anonce;
        let mut buf = [0u8; MAX_FRAME];
        if let Ok(n) = k.write(&[], &mut buf) {
            self.send_eapol(&buf[..n], out);
        }
    }

    /// The Key Data of message 3 or group message 1: elements and KDEs,
    /// padded (12.7.2 j) and wrapped with the KEK (RFC 3394).
    fn key_data(&self, rsne: bool, mfp: bool, kek: &[u8; 16], out: &mut [u8]) -> Option<usize> {
        let mut kd = [0u8; MAX_KEY_DATA];
        let mut w = Writer::new(&mut kd);
        if rsne && let Some(r) = self.cfg.rsne() {
            w.put(&r);
        }
        // GTK KDE (12.7.2, Figure 12-37): Key ID, Tx clear, reserved, GTK.
        w.put(&[0xdd, 22, 0x00, 0x0f, 0xac, 1, self.gtk_id, 0]).put(&self.gtk);
        if mfp {
            // IGTK KDE: Key ID 4, the IPN, the IGTK.
            w.put(&[0xdd, 28, 0x00, 0x0f, 0xac, 9, 4, 0]).put(&self.ipn.to_le_bytes()[..6]);
            w.put(&self.igtk);
        }
        let mut n = w.len()?;
        if !n.is_multiple_of(8) || n < 16 {
            kd[n] = 0xdd;
            n += 1;
            while !n.is_multiple_of(8) || n < 16 {
                kd[n] = 0;
                n += 1;
            }
        }
        let r = aes_key_wrap(kek, &kd[..n], out.get_mut(..n + 8)?).ok().map(|()| n + 8);
        kd.zeroize();
        r
    }

    /// Message 3 (12.7.6.4): Install, Ack, MIC, Secure, Encrypted Key
    /// Data; the AP's RSNE, the GTK and, with MFP, the IGTK.
    fn message3(&mut self, now: u64, out: &mut dyn ApOut) {
        let akm = self.akm();
        let Some((ptk, mfp)) = self.peer.as_ref().and_then(|p| Some((p.tptk.clone()?, p.mfp)))
        else {
            return;
        };
        let mut wrapped = [0u8; MAX_KEY_DATA];
        let Some(n) = self.key_data(true, mfp, &ptk.kek, &mut wrapped) else { return };
        let Some(p) = self.peer.as_mut() else { return };
        p.counter += 1;
        p.tries += 1;
        p.deadline = Some(now + RESEND_MS);
        let mut k = KeyFrame::new(
            2,
            KeyInfo::PAIRWISE
                | KeyInfo::INSTALL
                | KeyInfo::ACK
                | KeyInfo::MIC
                | KeyInfo::SECURE
                | KeyInfo::ENCRYPTED_KEY_DATA
                | KeyInfo::version(akm.descriptor_version()),
        );
        k.key_length = 16;
        k.replay_counter = p.counter;
        k.nonce = p.anonce;
        k.rsc = self.group.tx_pn.to_le_bytes();
        let mut buf = [0u8; MAX_FRAME];
        if let Ok(m) = k.write(&wrapped[..n], &mut buf) {
            eapol::set_mic(akm, &ptk.kck, &mut buf[..m]);
            self.send_eapol(&buf[..m], out);
        }
    }

    /// Group message 1 (12.7.7.2) under the installed PTK.
    fn group_message1(&mut self, now: u64, out: &mut dyn ApOut) {
        let akm = self.akm();
        let Some((ptk, mfp)) = self.peer.as_ref().and_then(|p| Some((p.tptk.clone()?, p.mfp)))
        else {
            return;
        };
        let mut wrapped = [0u8; MAX_KEY_DATA];
        let Some(n) = self.key_data(false, mfp, &ptk.kek, &mut wrapped) else { return };
        let Some(p) = self.peer.as_mut() else { return };
        p.counter += 1;
        p.tries += 1;
        p.deadline = Some(now + RESEND_MS);
        let mut k = KeyFrame::new(
            2,
            KeyInfo::ACK
                | KeyInfo::MIC
                | KeyInfo::SECURE
                | KeyInfo::ENCRYPTED_KEY_DATA
                | KeyInfo::version(akm.descriptor_version()),
        );
        k.key_length = 16;
        k.replay_counter = p.counter;
        k.rsc = self.group.tx_pn.to_le_bytes();
        let mut buf = [0u8; MAX_FRAME];
        if let Ok(m) = k.write(&wrapped[..n], &mut buf) {
            eapol::set_mic(akm, &ptk.kck, &mut buf[..m]);
            self.send_eapol(&buf[..m], out);
        }
    }

    fn data(&mut self, h: &Header, f: &[u8], now: u64, out: &mut dyn ApOut) {
        let sta = h.a2;
        let Some(p) = self.peer.as_mut().filter(|p| p.addr == sta && p.associated) else {
            out.event(ApEvent::Dropped("data from a station not associated"));
            let mut b = [0u8; 2];
            b.copy_from_slice(&reason::CLASS3_FRAME_FROM_NONASSOC_STA.to_le_bytes());
            return self.management_to(&sta, subtype::DEAUTH, &b, out);
        };
        let mut plain = [0u8; MAX_MPDU];
        let f = if h.protected() {
            let Some(k) = p.ptk.as_mut() else {
                return out.event(ApEvent::Dropped("protected data, no key"));
            };
            match k.unprotect(f, &mut plain) {
                Ok(d) => &plain[..d.len],
                Err(_) => return out.event(ApEvent::Dropped("CCMP refused a data frame")),
            }
        } else {
            f
        };
        let Some((ethertype, payload)) = frame::parse_llc(&f[h.len..]) else { return };
        if ethertype == ETHERTYPE_EAPOL {
            return self.eapol(payload, now, out);
        }
        let secured =
            self.cfg.kind == Kind::Open || self.peer.as_ref().is_some_and(|p| p.ptk.is_some());
        if !secured || (self.cfg.kind != Kind::Open && !h.protected()) {
            return out.event(ApEvent::Dropped("unprotected data on a secured network"));
        }
        out.event(ApEvent::Data { source: sta, destination: h.destination(), ethertype, payload });
    }

    /// Message 2, message 4 or group message 2 from the station.
    fn eapol(&mut self, payload: &[u8], now: u64, out: &mut dyn ApOut) {
        let akm = self.akm();
        let bssid = self.cfg.bssid;
        let Ok((k, data)) = KeyFrame::parse(payload) else {
            return out.event(ApEvent::Dropped("malformed EAPOL-Key frame"));
        };
        let Some(p) = self.peer.as_mut() else { return };
        if k.replay_counter != p.counter || !k.info.contains(KeyInfo::MIC) {
            return out.event(ApEvent::Dropped("EAPOL-Key replay counter or flags"));
        }
        match p.hs {
            Hs::WaitM2 if !k.info.contains(KeyInfo::SECURE) => {
                let Some(pmk) = p.pmk.as_ref() else { return };
                let ptk = Ptk::derive(akm, pmk, &bssid, &p.addr, &p.anonce, &k.nonce);
                if !eapol::check_mic(akm, &ptk.kck, payload) {
                    // A wrong pass-phrase: dropped; message 1 goes again
                    // at the deadline.
                    let sta = p.addr;
                    return out.event(ApEvent::Refused(sta, "message 2's MIC failed"));
                }
                if data != &p.rsne[..p.rsne_len as usize] {
                    let sta = p.addr;
                    out.event(ApEvent::Refused(sta, "message 2's RSNE is not the association's"));
                    return self.deauthenticate(reason::HANDSHAKE_ELEMENT_MISMATCH, out);
                }
                p.tptk = Some(ptk);
                p.hs = Hs::WaitM4;
                p.tries = 0;
                self.message3(now, out);
            }
            Hs::WaitM4
                if k.info.contains(KeyInfo::SECURE) && k.info.contains(KeyInfo::PAIRWISE) =>
            {
                let Some(ptk) = p.tptk.clone() else { return };
                if !eapol::check_mic(akm, &ptk.kck, payload) {
                    let sta = p.addr;
                    return out.event(ApEvent::Refused(sta, "message 4's MIC failed"));
                }
                p.ptk = CcmpKey::new(&ptk.tk, 0, ReplayCounters::new());
                p.hs = Hs::Done;
                p.deadline = None;
                let (sta, mfp) = (p.addr, p.mfp);
                out.event(ApEvent::Secured { sta, mfp });
            }
            Hs::WaitG2 if !k.info.contains(KeyInfo::PAIRWISE) => {
                let Some(ptk) = p.tptk.as_ref() else { return };
                if !eapol::check_mic(akm, &ptk.kck, payload) {
                    return out.event(ApEvent::Dropped("group message 2's MIC failed"));
                }
                p.hs = Hs::Done;
                p.deadline = None;
                let sta = p.addr;
                out.event(ApEvent::GroupDone(sta));
            }
            _ => out.event(ApEvent::Dropped("unexpected EAPOL-Key frame")),
        }
    }
}
