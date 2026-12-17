//! The simulated air (ROADMAP WF layer 3; ARCHITECTURE "Wireless
//! interfaces and wlanapi", "The simulated air"): the `wlan=sim`
//! adapter as a radio. Its station is `wpa::mlme::Station`; each scripted
//! network is a `wpa::ap::Ap` with the network's pass-phrase; between
//! them go real 802.11 frames (Beacons, Probe Requests and Responses,
//! Authentication, Association, EAPOL-Key frames in data frames, CCMP
//! data, Deauthentication, SA Query) through a FIFO with a virtual clock
//! of its own, so a retransmission timeout costs no real time. Behind
//! each AP sits its network: a gateway (`Bss::gateway`) that answers
//! ICMP echo requests for itself and, on a network with an uplink
//! (`Bss::uplink`), for any address beyond the network's /24; an
//! isolated network's gateway answers only for itself. That is what a
//! trial connection's probe (`Assoc::probe`) reaches or not.
//!
//! Nothing here holds a lock: a join (PBKDF2 for WPA2, the SAE
//! exchange's P-256 arithmetic) runs on the caller's thread on values of
//! its own, and its outcome, an [`Assoc`] holding both ends' keys, is
//! installed in the interface's state afterwards. Operations on an
//! installed association (a probe, a deauthentication) are a few CCMP
//! frames, done under the state's lock.

use alloc::boxed::Box;
use alloc::vec::Vec;

use wpa::ap::{Ap, ApConfig, ApEvent, ApOut, Kind};
use wpa::frame::{self, ETHERTYPE_IPV4};
use wpa::mlme::{self, Credential, Event, Failure, Out, State, Station};

use super::super::status::NtStatus;
use super::{Adapter, Bss, MacText, SsidText};
use crate::mm::heap::{TryVec, try_box};

/// Frames the air holds in flight before it loses one (none of the
/// exchanges here has more than a handful in flight).
const IN_FLIGHT: usize = 32;
/// The virtual time a join may take before it is given up (the MLME's
/// own deadlines end it well before).
const JOIN_LIMIT_MS: u64 = 30_000;

#[derive(Clone, Copy, PartialEq, Eq)]
enum To {
    Ap,
    Sta,
}

/// The frames in flight, in order.
struct Medium {
    frames: Vec<(To, Vec<u8>)>,
    head: usize,
    /// Frames sent, and lost to a full heap.
    sent: u32,
    lost: u32,
    now: u64,
}

impl Medium {
    fn new() -> Result<Medium, NtStatus> {
        let mut frames = Vec::new();
        frames.try_reserve_exact(IN_FLIGHT).map_err(|_| NtStatus::NO_MEMORY)?;
        Ok(Medium { frames, head: 0, sent: 0, lost: 0, now: 0 })
    }

    fn push(&mut self, to: To, f: &[u8]) {
        self.sent += 1;
        if self.head == self.frames.len() {
            self.frames.clear();
            self.head = 0;
        }
        let mut v = Vec::new();
        if v.try_extend_from_slice(f).is_err() || self.frames.try_push((to, v)).is_err() {
            self.lost += 1;
        }
    }

    fn pop(&mut self) -> Option<(To, Vec<u8>)> {
        let (to, f) = self.frames.get_mut(self.head)?;
        let f = core::mem::take(f);
        let to = *to;
        self.head += 1;
        Some((to, f))
    }
}

/// Random octets: the machine's entropy (a counter in the host tests).
fn random(out: &mut [u8; 32]) {
    #[cfg(not(test))]
    {
        if super::super::platform::fill_entropy(out) {
            return;
        }
        let t = super::super::platform::ticks().to_le_bytes();
        for (i, b) in out.iter_mut().enumerate() {
            *b ^= t[i % 8].wrapping_add(i as u8);
        }
    }
    #[cfg(test)]
    {
        use core::sync::atomic::{AtomicU8, Ordering};
        static SEED: AtomicU8 = AtomicU8::new(7);
        for (i, b) in out.iter_mut().enumerate() {
            *b = SEED.fetch_add(13, Ordering::Relaxed) ^ (i as u8).wrapping_mul(31);
        }
    }
}

/// What a join (or an operation on an association) saw: the outcome and
/// what the log and the events tell.
#[derive(Default)]
pub struct Transcript {
    pub failure: Option<Failure>,
    pub connected: bool,
    pub mfp: bool,
    pub aid: u16,
    /// Message 1 answered again (the AP retransmitting it).
    pub m1_again: u8,
    /// Frames the station dropped (unprotected robust frames, replays).
    pub dropped: u32,
    /// The AP's reason for refusing something, last.
    pub ap_refused: Option<&'static str>,
    /// The AP deauthenticated the station (its reason code).
    pub ap_deauth: Option<u16>,
    pub disconnected: Option<(u16, bool)>,
    /// ICMP echo replies the station received (their sequence numbers).
    pub echo_replies: u32,
}

struct StaSide<'a> {
    m: &'a mut Medium,
    t: &'a mut Transcript,
    ssid: &'a [u8],
}

impl Out for StaSide<'_> {
    fn send(&mut self, f: &[u8]) {
        self.m.push(To::Ap, f);
    }

    fn event(&mut self, e: Event<'_>) {
        let s = SsidText(self.ssid);
        match e {
            Event::Seen(_) => {}
            Event::Authenticated => {
                log!(info, "wlan: mlme: {s}: authenticated");
            }
            Event::Associated(aid) => {
                self.t.aid = aid;
                log!(info, "wlan: mlme: {s}: associated, AID {aid}");
            }
            Event::KeysInstalled { mfp } => {
                self.t.mfp = mfp;
                log!(
                    info,
                    "wlan: mlme: {s}: 4-way handshake done, PTK and GTK installed{}",
                    if mfp { ", IGTK too (MFP in use)" } else { "" }
                );
            }
            Event::Connected => self.t.connected = true,
            Event::GroupRekeyed { gtk, igtk } => {
                log!(info, "wlan: mlme: {s}: group rekey (GTK {gtk}, IGTK {igtk})");
            }
            Event::Failed(f) => self.t.failure = Some(f),
            Event::Disconnected { reason, by_peer } => {
                self.t.disconnected = Some((reason, by_peer));
            }
            Event::Refused(r) => {
                log!(info, "wlan: mlme: {s}: EAPOL-Key frame refused: {}", r.reason());
            }
            Event::Message1Again(n) => {
                self.t.m1_again = n;
                log!(info, "wlan: mlme: {s}: message 1 again ({n} answered)");
            }
            Event::Dropped(d) => {
                self.t.dropped += 1;
                log!(info, "wlan: mlme: {s}: frame dropped: {d:?}");
            }
            Event::SaQuery { answered } => {
                log!(
                    info,
                    "wlan: mlme: {s}: SA Query {}",
                    if answered { "answered: the association stands" } else { "sent" }
                );
            }
            Event::Data { ethertype, payload, .. } => {
                if ethertype == ETHERTYPE_IPV4 && icmp_echo(payload, 0).is_some() {
                    self.t.echo_replies += 1;
                }
            }
        }
    }

    fn random(&mut self, out: &mut [u8; 32]) {
        random(out);
    }
}

/// An IPv4 packet the AP relayed upward, for the gateway.
struct ApSide<'a> {
    m: &'a mut Medium,
    t: &'a mut Transcript,
    up: &'a mut Option<Vec<u8>>,
    ssid: &'a [u8],
}

impl ApOut for ApSide<'_> {
    fn send(&mut self, f: &[u8]) {
        self.m.push(To::Sta, f);
    }

    fn event(&mut self, e: ApEvent<'_>) {
        let s = SsidText(self.ssid);
        match e {
            ApEvent::Refused(_, why) => {
                self.t.ap_refused = Some(why);
                log!(info, "wlan: ap {s}: refused: {why}");
            }
            ApEvent::Gone { reason, by_sta, .. } => {
                if !by_sta {
                    self.t.ap_deauth = Some(reason);
                }
                log!(
                    info,
                    "wlan: ap {s}: station gone ({} reason {reason}: {})",
                    if by_sta { "it left," } else { "deauthenticated," },
                    frame::reason_text(reason)
                );
            }
            ApEvent::Dropped(why) => {
                log!(info, "wlan: ap {s}: dropped: {why}");
            }
            ApEvent::Data { ethertype: ETHERTYPE_IPV4, payload, .. } => {
                let mut v = Vec::new();
                if v.try_extend_from_slice(payload).is_ok() {
                    *self.up = Some(v);
                }
            }
            _ => {}
        }
    }

    fn random(&mut self, out: &mut [u8; 32]) {
        random(out);
    }
}

impl Bss {
    fn kind(&self) -> Kind {
        match self.auth {
            super::AUTH_WPA3_SAE => Kind::Sae,
            super::AUTH_RSNA_PSK => Kind::Psk,
            _ => Kind::Open,
        }
    }

    /// The simulated AP of this network, its group keys fresh.
    fn access_point(&self) -> Result<Ap, NtStatus> {
        let cfg = ApConfig::new(
            self.bssid,
            self.ssid,
            self.channel as u8,
            self.kind(),
            self.rates(),
            self.passphrase.as_bytes(),
        )
        .ok_or(NtStatus::INVALID_PARAMETER)?;
        Ap::new(cfg, &mut random).ok_or(NtStatus::NO_MEMORY)
    }

    /// The gateway's MAC address: the BSSID with its last octet 0xfe.
    fn router(&self) -> [u8; 6] {
        let mut m = self.bssid;
        m[5] = 0xfe;
        m
    }

    /// The station's address on the network: .100 of the gateway's /24
    /// (the lease the network's DHCP server would give; DHCP over the
    /// air is not simulated).
    pub fn station_ip(&self) -> [u8; 4] {
        let g = self.gateway;
        [g[0], g[1], g[2], 100]
    }

    /// Whether the network's gateway answers for `dest`: itself, and,
    /// with an uplink, any address beyond the network's /24.
    pub fn answers(&self, dest: [u8; 4]) -> bool {
        dest == self.gateway || (self.uplink && dest[..3] != self.gateway[..3])
    }
}

/// Delivers what is in flight between the station and `ap`, moving the
/// virtual clock to the next deadline when nothing is, until nothing is
/// due before `until`. The gateway behind the AP answers what it relays.
fn run(m: &mut Medium, t: &mut Transcript, sta: &mut Station, ap: &mut Ap, bss: &Bss, until: u64) {
    let mut up: Option<Vec<u8>> = None;
    loop {
        while let Some((to, f)) = m.pop() {
            m.now += 1;
            let now = m.now;
            match to {
                To::Ap => {
                    let mut side = ApSide { m: &mut *m, t: &mut *t, up: &mut up, ssid: bss.ssid };
                    ap.receive(&f, now, now * 1000, &mut side);
                    if let Some(packet) = up.take() {
                        let mut side =
                            ApSide { m: &mut *m, t: &mut *t, up: &mut up, ssid: bss.ssid };
                        gateway(bss, &packet, ap, &mut side);
                    }
                }
                To::Sta => {
                    sta.receive(&f, now, &mut StaSide { m: &mut *m, t: &mut *t, ssid: bss.ssid })
                }
            }
        }
        let next = [sta.deadline(), ap.deadline()].into_iter().flatten().min();
        match next {
            Some(due) if due <= until => {
                m.now = m.now.max(due);
                let now = m.now;
                sta.tick(now, &mut StaSide { m: &mut *m, t: &mut *t, ssid: bss.ssid });
                ap.tick(now, &mut ApSide { m: &mut *m, t: &mut *t, up: &mut up, ssid: bss.ssid });
            }
            _ => return,
        }
    }
}

/// The ICMP echo of an IPv4 packet: (its destination, identifier and
/// sequence) when it is an echo of `kind` (8 request, 0 reply).
fn icmp_echo(p: &[u8], kind: u8) -> Option<([u8; 4], u16, u16)> {
    if p.len() < 28 || p[0] != 0x45 || p[9] != 1 || p[20] != kind {
        return None;
    }
    let dest = [p[16], p[17], p[18], p[19]];
    Some((dest, u16::from_be_bytes([p[24], p[25]]), u16::from_be_bytes([p[26], p[27]])))
}

/// The Internet checksum (RFC 1071).
fn checksum(b: &[u8]) -> u16 {
    let mut sum = 0u32;
    for pair in b.chunks(2) {
        let w = u16::from_be_bytes([pair[0], *pair.get(1).unwrap_or(&0)]);
        sum += u32::from(w);
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// An ICMP echo (RFC 792) in IPv4 (RFC 791): `kind` 8 request, 0 reply.
fn echo(src: [u8; 4], dest: [u8; 4], kind: u8, id: u16, seq: u16) -> [u8; 44] {
    let mut p = [0u8; 44];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&44u16.to_be_bytes());
    p[4..6].copy_from_slice(&seq.to_be_bytes());
    p[8] = 64;
    p[9] = 1;
    p[12..16].copy_from_slice(&src);
    p[16..20].copy_from_slice(&dest);
    let c = checksum(&p[..20]);
    p[10..12].copy_from_slice(&c.to_be_bytes());
    p[20] = kind;
    p[24..26].copy_from_slice(&id.to_be_bytes());
    p[26..28].copy_from_slice(&seq.to_be_bytes());
    p[28..].copy_from_slice(b"gala trial probe");
    let c = checksum(&p[20..]);
    p[22..24].copy_from_slice(&c.to_be_bytes());
    p
}

/// The network behind the AP: an echo request it answers goes back as a
/// reply from the address asked.
fn gateway(bss: &Bss, packet: &[u8], ap: &mut Ap, out: &mut ApSide<'_>) {
    let Some((dest, id, seq)) = icmp_echo(packet, 8) else { return };
    let src = [packet[12], packet[13], packet[14], packet[15]];
    if !bss.answers(dest) {
        log!(
            info,
            "wlan: ap {}: echo to {} not answered (no route: {})",
            SsidText(bss.ssid),
            Ip(dest),
            if bss.uplink { "inside the network, no such host" } else { "an isolated network" }
        );
        return;
    }
    let reply = echo(dest, src, 0, id, seq);
    let Some(sta) = ap.secured_station() else { return };
    ap.send_data(&sta, &bss.router(), ETHERTYPE_IPV4, &reply, out);
}

/// An IPv4 address for the log.
pub struct Ip(pub [u8; 4]);

impl core::fmt::Display for Ip {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let a = self.0;
        write!(f, "{}.{}.{}.{}", a[0], a[1], a[2], a[3])
    }
}

/// A scan over the air: each network's AP sends a Beacon and answers the
/// station's wildcard Probe Request. What was heard, per BSS of the
/// adapter (by BSSID), a Probe Response kept over a Beacon.
pub fn scan(a: &Adapter) -> Result<Vec<mlme::Bss>, NtStatus> {
    let mut heard: Vec<mlme::Bss> = Vec::new();
    heard.try_reserve_exact(a.bsses.len()).map_err(|_| NtStatus::NO_MEMORY)?;
    let mut sta = try_box(Station::new(a.mac)).map_err(|_| NtStatus::NO_MEMORY)?;
    for bss in a.bsses {
        let mut ap = try_box(bss.access_point()?).map_err(|_| NtStatus::NO_MEMORY)?;
        let mut m = Medium::new()?;
        let mut t = Transcript::default();
        let mut up = None;
        ap.beacon(0, &mut ApSide { m: &mut m, t: &mut t, up: &mut up, ssid: bss.ssid });
        sta.probe(None, &mut StaSide { m: &mut m, t: &mut t, ssid: bss.ssid });
        while let Some((to, f)) = m.pop() {
            match to {
                To::Ap => ap.receive(
                    &f,
                    1,
                    1000,
                    &mut ApSide { m: &mut m, t: &mut t, up: &mut up, ssid: bss.ssid },
                ),
                To::Sta => {
                    if let Some(b) = mlme::Bss::from_frame(&f).filter(|b| b.bssid == bss.bssid) {
                        match heard.iter_mut().find(|h| h.bssid == b.bssid) {
                            Some(h) if b.probe_response => *h = b,
                            Some(_) => {}
                            None => heard.try_push(b).map_err(|_| NtStatus::NO_MEMORY)?,
                        }
                    }
                }
            }
        }
    }
    Ok(heard)
}

/// An association over the simulated air: both ends, with their keys.
pub struct Assoc {
    pub sta: Station,
    pub ap: Ap,
    /// The BSS's index in the adapter's.
    pub bss: usize,
    /// Frames on the air so far, and the probes sent.
    pub frames: u32,
    pub probes: u32,
    /// The air's virtual clock (ms), which both ends' deadlines are on.
    now: u64,
}

/// A join's outcome.
pub struct Joined {
    pub assoc: Option<Box<Assoc>>,
    pub t: Transcript,
    /// Frames on the air, and the virtual milliseconds it took.
    pub frames: u32,
    pub ms: u64,
}

/// Joins BSS `b` of the adapter, as heard in `heard`, with `cred`.
pub fn join(
    a: &Adapter,
    b: usize,
    heard: &mlme::Bss,
    cred: Credential,
) -> Result<Joined, NtStatus> {
    let bss = &a.bsses[b];
    let mut ap = try_box(bss.access_point()?).map_err(|_| NtStatus::NO_MEMORY)?;
    let mut sta = try_box(Station::new(a.mac)).map_err(|_| NtStatus::NO_MEMORY)?;
    let mut m = Medium::new()?;
    let mut t = Transcript::default();
    log!(
        info,
        "wlan: mlme: joining {} ({}, channel {}, {:?})",
        SsidText(bss.ssid),
        MacText(&bss.bssid),
        heard.channel,
        heard.security()
    );
    sta.join(heard, cred, 0, &mut StaSide { m: &mut m, t: &mut t, ssid: bss.ssid });
    run(&mut m, &mut t, &mut sta, &mut ap, bss, JOIN_LIMIT_MS);
    if m.lost > 0 {
        log!(warn, "wlan: mlme: {} frames lost on the air (no memory)", m.lost);
    }
    let (frames, ms) = (m.sent, m.now);
    if sta.state() == State::Connected && t.connected {
        let assoc = Assoc { sta: *sta, ap: *ap, bss: b, frames, probes: 0, now: m.now };
        let assoc = try_box(assoc).map_err(|_| NtStatus::NO_MEMORY)?;
        return Ok(Joined { assoc: Some(assoc), t, frames, ms });
    }
    if t.failure.is_none() {
        // The MLME always ends a join one way or the other; a join cut by
        // the limit is a timeout.
        t.failure = Some(Failure::AssocTimeout);
    }
    Ok(Joined { assoc: None, t, frames, ms })
}

impl Assoc {
    /// An ICMP echo to `dest` (none: the network's gateway) under CCMP;
    /// whether a reply came back.
    pub fn probe(&mut self, a: &Adapter, dest: Option<[u8; 4]>) -> bool {
        let bss = &a.bsses[self.bss];
        let dest = dest.unwrap_or(bss.gateway);
        let Ok(mut m) = Medium::new() else { return false };
        m.now = self.now;
        let mut t = Transcript::default();
        self.probes += 1;
        let request = echo(bss.station_ip(), dest, 8, 0x6761, self.probes as u16);
        let sent = self.sta.send_data(
            &bss.router(),
            ETHERTYPE_IPV4,
            &request,
            &mut StaSide { m: &mut m, t: &mut t, ssid: bss.ssid },
        );
        if sent.is_err() {
            return false;
        }
        let until = m.now + 1_000;
        run(&mut m, &mut t, &mut self.sta, &mut self.ap, bss, until);
        self.frames += m.sent;
        self.now = m.now;
        t.echo_replies > 0
    }

    /// Leaves the BSS: a Deauthentication with `reason` (protected under
    /// MFP), which the AP takes.
    pub fn leave(&mut self, a: &Adapter, reason: u16) {
        let bss = &a.bsses[self.bss];
        let Ok(mut m) = Medium::new() else { return };
        m.now = self.now;
        let mut t = Transcript::default();
        self.sta.disconnect(reason, &mut StaSide { m: &mut m, t: &mut t, ssid: bss.ssid });
        let until = m.now + 100;
        run(&mut m, &mut t, &mut self.sta, &mut self.ap, bss, until);
        self.frames += m.sent;
        self.now = m.now;
        log!(
            info,
            "wlan: mlme: left {} with a Deauthentication, reason {reason} ({}){}",
            SsidText(bss.ssid),
            frame::reason_text(reason),
            if self.sta.mfp() { ", CCMP-protected (MFP)" } else { "" }
        );
    }
}
