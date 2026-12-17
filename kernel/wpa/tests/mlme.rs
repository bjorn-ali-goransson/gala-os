//! The MLME end to end over a simulated medium: the crate's station
//! (`mlme::Station`) against the crate's access point (`ap::Ap`), every
//! frame between them real 802.11 octets (9.3) on a FIFO "air" with a
//! virtual clock. Open, WPA2-PSK and WPA3-SAE joins; the data path under
//! CCMP; a wrong pass-phrase under PSK and under SAE failing with its
//! reason; timeouts; deauthentication both ways; MFP's dropping of
//! unprotected robust frames, the SA Query and BIP; a group rekey; a
//! replayed frame.
// A host test: std and allocation are fine here.
#![allow(clippy::disallowed_methods, clippy::disallowed_macros)]

use std::collections::VecDeque;
use wpa::ap::{Ap, ApConfig, ApEvent, ApOut, Kind};
use wpa::frame::{self, ETHERTYPE_IPV4, reason, subtype};
use wpa::mlme::{Bss, Credential, Dropped, Event, Failure, Out, Security, State, Station};
use wpa::sae::SaeReject;

const STA: [u8; 6] = [0x02, 0x67, 0x61, 0x6c, 0x61, 0x10];
const AP: [u8; 6] = [0x02, 0x67, 0x61, 0x6c, 0x61, 0x01];
const HOST: [u8; 6] = [0x02, 0x67, 0x61, 0x6c, 0x61, 0xfe];
const RATES: [u8; 8] = [0x82, 0x84, 0x8b, 0x96, 0x0c, 0x12, 0x18, 0x24];
const PASS: &[u8] = b"gala-test-passphrase";

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum To {
    Ap,
    Sta,
}

/// The air: frames in flight in order, everything sent kept, the events
/// of both ends as text, and a deterministic random source.
#[derive(Default)]
struct Air {
    queue: VecDeque<(To, Vec<u8>)>,
    sent: Vec<(To, Vec<u8>)>,
    sta: Vec<String>,
    ap: Vec<String>,
    data: Vec<Vec<u8>>,
    ap_data: Vec<Vec<u8>>,
    seed: u8,
    now: u64,
    /// Frames to the AP vanish (an AP out of range).
    mute_ap: bool,
}

struct StaSide<'a>(&'a mut Air);
struct ApSide<'a>(&'a mut Air);

fn fill(seed: &mut u8, b: &mut [u8; 32]) {
    for (i, x) in b.iter_mut().enumerate() {
        *seed = seed.wrapping_mul(29).wrapping_add(i as u8 ^ 0x5b);
        *x = *seed;
    }
}

impl Out for StaSide<'_> {
    fn send(&mut self, f: &[u8]) {
        self.0.sent.push((To::Ap, f.to_vec()));
        if !self.0.mute_ap {
            self.0.queue.push_back((To::Ap, f.to_vec()));
        }
    }
    fn event(&mut self, e: Event<'_>) {
        if let Event::Data { payload, .. } = &e {
            self.0.data.push(payload.to_vec());
        }
        self.0.sta.push(format!("{e:?}"));
    }
    fn random(&mut self, b: &mut [u8; 32]) {
        fill(&mut self.0.seed, b);
    }
}

impl ApOut for ApSide<'_> {
    fn send(&mut self, f: &[u8]) {
        self.0.sent.push((To::Sta, f.to_vec()));
        self.0.queue.push_back((To::Sta, f.to_vec()));
    }
    fn event(&mut self, e: ApEvent<'_>) {
        if let ApEvent::Data { payload, .. } = &e {
            self.0.ap_data.push(payload.to_vec());
        }
        self.0.ap.push(format!("{e:?}"));
    }
    fn random(&mut self, b: &mut [u8; 32]) {
        fill(&mut self.0.seed.wrapping_add(77), b);
        self.0.seed = self.0.seed.wrapping_add(1);
    }
}

struct Net {
    air: Air,
    sta: Box<Station>,
    ap: Box<Ap>,
}

impl Net {
    fn new(kind: Kind, pass: &[u8]) -> Net {
        let cfg = ApConfig::new(AP, b"gala-test", 6, kind, &RATES, pass).unwrap();
        let mut seed = 0x31;
        let ap = Ap::new(cfg, &mut |b| fill(&mut seed, b)).unwrap();
        Net {
            air: Air { seed: 9, ..Air::default() },
            sta: Box::new(Station::new(STA)),
            ap: Box::new(ap),
        }
    }

    /// Delivers what is in flight, then moves the clock to the next
    /// deadline, until nothing is in flight and nothing is due (or the
    /// clock passes `until`).
    fn run(&mut self, until: u64) {
        loop {
            while let Some((to, f)) = self.air.queue.pop_front() {
                self.air.now += 1;
                let now = self.air.now;
                match to {
                    To::Ap => self.ap.receive(&f, now, now * 1000, &mut ApSide(&mut self.air)),
                    To::Sta => self.sta.receive(&f, now, &mut StaSide(&mut self.air)),
                }
            }
            let next = [self.sta.deadline(), self.ap.deadline()].into_iter().flatten().min();
            match next {
                Some(t) if t <= until => {
                    self.air.now = self.air.now.max(t);
                    let now = self.air.now;
                    self.sta.tick(now, &mut StaSide(&mut self.air));
                    self.ap.tick(now, &mut ApSide(&mut self.air));
                }
                _ => return,
            }
        }
    }

    /// A scan: the AP's Beacon and an answered Probe Request; the BSS
    /// seen.
    fn scan(&mut self) -> Bss {
        self.ap.beacon(0, &mut ApSide(&mut self.air));
        self.sta.probe(None, &mut StaSide(&mut self.air));
        let mut seen = None;
        while let Some((to, f)) = self.air.queue.pop_front() {
            match to {
                To::Ap => self.ap.receive(&f, 0, 0, &mut ApSide(&mut self.air)),
                To::Sta => {
                    if let Some(b) = Bss::from_frame(&f) {
                        seen = Some(b);
                    }
                    self.sta.receive(&f, 0, &mut StaSide(&mut self.air));
                }
            }
        }
        seen.unwrap()
    }

    fn join(&mut self, pass: &[u8]) {
        let bss = self.scan();
        let cred = if pass.is_empty() {
            Credential::open()
        } else {
            Credential::passphrase(pass).unwrap()
        };
        let now = self.air.now;
        self.sta.join(&bss, cred, now, &mut StaSide(&mut self.air));
        self.run(now + 10_000);
    }

    fn sta_saw(&self, text: &str) -> bool {
        self.air.sta.iter().any(|e| e.contains(text))
    }

    fn ap_saw(&self, text: &str) -> bool {
        self.air.ap.iter().any(|e| e.contains(text))
    }

    /// The frames sent so far to `to` of a management subtype.
    fn count(&self, to: To, sub: u8) -> usize {
        self.air
            .sent
            .iter()
            .filter(|(t, f)| {
                *t == to
                    && frame::parse_header(f).is_some_and(|h| h.is_management() && h.subtype == sub)
            })
            .count()
    }
}

/// An IPv4-ish payload to carry.
const PAYLOAD: &[u8] = b"\x45\x00gala data path payload";

fn round_trip(n: &mut Net) {
    n.sta.send_data(&HOST, ETHERTYPE_IPV4, PAYLOAD, &mut StaSide(&mut n.air)).unwrap();
    n.run(n.air.now + 100);
    assert_eq!(n.air.ap_data.last().map(Vec::as_slice), Some(PAYLOAD));
    assert!(n.ap.send_data(&STA, &HOST, ETHERTYPE_IPV4, b"answer", &mut ApSide(&mut n.air)));
    n.run(n.air.now + 100);
    assert_eq!(n.air.data.last().map(Vec::as_slice), Some(&b"answer"[..]));
}

#[test]
fn scan_reads_the_security_from_the_rsne() {
    for (kind, want) in
        [(Kind::Open, Security::Open), (Kind::Psk, Security::Psk), (Kind::Sae, Security::Sae)]
    {
        let mut n = Net::new(kind, if kind == Kind::Open { b"" } else { PASS });
        let b = n.scan();
        assert_eq!(b.security(), want);
        assert_eq!((b.ssid(), b.bssid, b.channel), (&b"gala-test"[..], AP, 6));
        // The Beacon and the Probe Response both seen.
        assert_eq!(n.air.sta.iter().filter(|e| e.starts_with("Seen")).count(), 2);
        assert!(b.probe_response);
    }
}

#[test]
fn an_open_network_joins_and_carries_data_in_the_clear() {
    let mut n = Net::new(Kind::Open, b"");
    n.join(b"");
    assert_eq!(n.sta.state(), State::Connected);
    assert!(n.sta_saw("Authenticated") && n.sta_saw("Associated(1)") && n.sta_saw("Connected"));
    round_trip(&mut n);
    // In the clear on the air.
    let (_, f) = n.air.sent.iter().rev().find(|(t, _)| *t == To::Sta).unwrap();
    assert!(f.windows(6).any(|w| w == b"answer"));
}

#[test]
fn wpa2_psk_joins_through_the_four_way_handshake() {
    let mut n = Net::new(Kind::Psk, PASS);
    n.join(PASS);
    assert_eq!(n.sta.state(), State::Connected, "{:?}", n.air.sta);
    assert!(n.sta_saw("KeysInstalled { mfp: false }"));
    assert!(n.ap_saw("Secured") && n.ap_saw("mfp: false"));
    // Messages 1 to 4 went as EAPOL-Key data frames.
    let eapol = n
        .air
        .sent
        .iter()
        .filter(|(_, f)| {
            let h = frame::parse_header(f).unwrap();
            h.is_data()
                && frame::parse_llc(&f[h.len..]).is_some_and(|(t, _)| t == frame::ETHERTYPE_EAPOL)
        })
        .count();
    assert_eq!(eapol, 4);
    round_trip(&mut n);
    // Under CCMP: Protected set, the payload not on the air.
    let (_, f) = n.air.sent.iter().rev().find(|(t, _)| *t == To::Sta).unwrap();
    assert!(frame::parse_header(f).unwrap().protected());
    assert!(!f.windows(6).any(|w| w == b"answer"));
}

#[test]
fn wpa3_sae_joins_with_mfp() {
    let mut n = Net::new(Kind::Sae, PASS);
    n.join(PASS);
    assert_eq!(n.sta.state(), State::Connected, "{:?}", n.air.sta);
    assert!(n.sta.mfp());
    assert!(n.sta_saw("KeysInstalled { mfp: true }"));
    // Commit and confirm each way.
    assert_eq!(n.count(To::Ap, subtype::AUTH), 2);
    assert_eq!(n.count(To::Sta, subtype::AUTH), 2);
    round_trip(&mut n);
}

#[test]
fn a_wrong_passphrase_under_psk_is_a_suspected_mismatch() {
    let mut n = Net::new(Kind::Psk, PASS);
    n.join(b"not-the-passphrase");
    assert!(n.sta_saw("Failed(PskMismatchSuspected)"), "{:?}", n.air.sta);
    assert!(n.ap_saw("message 2's MIC failed"));
    // The AP sent message 1 again, then gave up with reason 15; the
    // station never installed a key.
    assert!(n.sta_saw("Message1Again"));
    assert!(n.ap_saw("reason: 15"));
    assert!(!n.sta_saw("KeysInstalled"));
    assert_eq!(n.sta.state(), State::Idle);
}

#[test]
fn a_wrong_password_under_sae_fails_the_confirm() {
    let mut n = Net::new(Kind::Sae, PASS);
    n.join(b"not-the-password");
    assert!(
        n.sta_saw(&format!("{:?}", Failure::Sae(SaeReject::ConfirmMismatch))),
        "{:?}",
        n.air.sta
    );
    assert!(n.ap_saw("confirm mismatch"));
    assert_eq!(n.count(To::Ap, subtype::ASSOC_REQUEST), 0);
}

#[test]
fn no_access_point_times_out_after_the_retries() {
    let mut n = Net::new(Kind::Psk, PASS);
    let bss = n.scan();
    n.air.mute_ap = true;
    n.sta.join(&bss, Credential::passphrase(PASS).unwrap(), 0, &mut StaSide(&mut n.air));
    n.run(10_000);
    assert!(n.sta_saw("Failed(AuthTimeout)"));
    assert_eq!(n.count(To::Ap, subtype::AUTH), wpa::mlme::RETRIES as usize);
}

#[test]
fn an_algorithm_the_ap_does_not_do_is_refused() {
    // The station believes in SAE (a beacon of an SAE AP); the AP on the
    // air does PSK: status 13.
    let mut sae = Net::new(Kind::Sae, PASS);
    let bss = sae.scan();
    let mut n = Net::new(Kind::Psk, PASS);
    n.sta.join(&bss, Credential::passphrase(PASS).unwrap(), 0, &mut StaSide(&mut n.air));
    n.run(10_000);
    assert!(n.sta_saw("Failed(AuthRefused(13))"), "{:?}", n.air.sta);
}

#[test]
fn a_secured_network_without_a_passphrase_fails_at_once() {
    let mut n = Net::new(Kind::Psk, PASS);
    let bss = n.scan();
    n.sta.join(&bss, Credential::open(), 0, &mut StaSide(&mut n.air));
    assert!(n.sta_saw("Failed(NoCredential)"));
    assert_eq!(n.count(To::Ap, subtype::AUTH), 0);
}

#[test]
fn the_station_deauthenticates_with_its_reason_protected_under_mfp() {
    let mut n = Net::new(Kind::Sae, PASS);
    n.join(PASS);
    n.sta.disconnect(reason::DEAUTH_LEAVING, &mut StaSide(&mut n.air));
    n.run(n.air.now + 100);
    assert!(n.ap_saw("Gone") && n.ap_saw("reason: 3, by_sta: true"), "{:?}", n.air.ap);
    let (_, f) = n.air.sent.iter().rev().find(|(t, _)| *t == To::Ap).unwrap();
    let h = frame::parse_header(f).unwrap();
    assert!(h.subtype == subtype::DEAUTH && h.protected());
    assert!(n.sta_saw("Disconnected { reason: 3, by_peer: false }"));
}

#[test]
fn the_ap_deauthenticates_and_the_station_takes_it() {
    for kind in [Kind::Psk, Kind::Sae] {
        let mut n = Net::new(kind, PASS);
        n.join(PASS);
        n.ap.deauthenticate(reason::DISASSOC_INACTIVITY, &mut ApSide(&mut n.air));
        n.run(n.air.now + 100);
        assert!(n.sta_saw("Disconnected { reason: 4, by_peer: true }"), "{kind:?} {:?}", n.air.sta);
        assert_eq!(n.sta.state(), State::Idle);
    }
}

/// A Deauthentication from the AP's address, unprotected (a forgery).
fn forged_deauth(to: [u8; 6]) -> Vec<u8> {
    let mut b = [0u8; 64];
    let mut w = frame::Writer::new(&mut b);
    w.header(frame::TYPE_MANAGEMENT, subtype::DEAUTH, 0, &to, &AP, &AP, 99)
        .u16(reason::DEAUTH_LEAVING);
    let n = w.len().unwrap();
    b[..n].to_vec()
}

#[test]
fn under_mfp_a_forged_deauth_is_dropped_and_sa_query_keeps_the_association() {
    let mut n = Net::new(Kind::Sae, PASS);
    n.join(PASS);
    n.air.queue.push_back((To::Sta, forged_deauth(STA)));
    n.run(n.air.now + 5_000);
    assert!(n.sta_saw(&format!("{:?}", Dropped::UnprotectedRobust(subtype::DEAUTH))));
    assert!(n.sta_saw("SaQuery { answered: false }") && n.sta_saw("SaQuery { answered: true }"));
    assert_eq!(n.sta.state(), State::Connected);
    // The SA Query frames went protected.
    let q = n.air.sent.iter().filter(|(_, f)| {
        let h = frame::parse_header(f).unwrap();
        h.is_management() && h.subtype == subtype::ACTION
    });
    assert!(
        q.clone().count() == 2
            && q.clone().all(|(_, f)| frame::parse_header(f).unwrap().protected())
    );
    round_trip(&mut n);
}

#[test]
fn under_mfp_an_unanswered_sa_query_ends_the_association() {
    let mut n = Net::new(Kind::Sae, PASS);
    n.join(PASS);
    n.air.mute_ap = true;
    n.air.queue.push_back((To::Sta, forged_deauth(STA)));
    n.run(n.air.now + 5_000);
    assert!(n.sta_saw("Disconnected { reason: 3, by_peer: true }"), "{:?}", n.air.sta);
}

#[test]
fn without_mfp_an_unprotected_deauth_is_taken() {
    let mut n = Net::new(Kind::Psk, PASS);
    n.join(PASS);
    n.air.queue.push_back((To::Sta, forged_deauth(STA)));
    n.run(n.air.now + 100);
    assert!(n.sta_saw("Disconnected { reason: 3, by_peer: true }"));
}

#[test]
fn a_group_deauth_needs_a_valid_mmie_under_mfp() {
    let mut n = Net::new(Kind::Sae, PASS);
    n.join(PASS);
    // Without an MMIE: dropped.
    n.air.queue.push_back((To::Sta, forged_deauth(frame::BROADCAST)));
    n.run(n.air.now + 10);
    assert!(n.sta_saw("Bip(NoMmie)"), "{:?}", n.air.sta);
    assert_eq!(n.sta.state(), State::Connected);
    // The AP's own, under BIP with the IGTK: taken.
    n.ap.deauthenticate_all(reason::UNSPECIFIED, &mut ApSide(&mut n.air));
    n.run(n.air.now + 10);
    assert!(n.sta_saw("Disconnected { reason: 1, by_peer: true }"), "{:?}", n.air.sta);
}

#[test]
fn a_group_rekey_installs_the_new_gtk_and_igtk() {
    let mut n = Net::new(Kind::Sae, PASS);
    n.join(PASS);
    let now = n.air.now;
    n.ap.rekey_group(now, &mut ApSide(&mut n.air));
    n.run(now + 1_000);
    assert!(n.sta_saw("GroupRekeyed { gtk: true, igtk: true }"), "{:?}", n.air.sta);
    assert!(n.ap_saw("GroupDone"));
    // Group-addressed data under the new GTK.
    assert!(n.ap.send_data(
        &frame::BROADCAST,
        &HOST,
        ETHERTYPE_IPV4,
        b"to all",
        &mut ApSide(&mut n.air)
    ));
    n.run(n.air.now + 10);
    assert_eq!(n.air.data.last().map(Vec::as_slice), Some(&b"to all"[..]));
}

#[test]
fn a_replayed_data_frame_is_dropped() {
    let mut n = Net::new(Kind::Psk, PASS);
    n.join(PASS);
    round_trip(&mut n);
    let (_, f) = n.air.sent.iter().rev().find(|(t, _)| *t == To::Sta).unwrap().clone();
    n.air.queue.push_back((To::Sta, f));
    n.run(n.air.now + 10);
    assert!(n.sta_saw("Ccmp(Replay"), "{:?}", n.air.sta);
}

#[test]
fn unprotected_data_after_the_keys_is_dropped() {
    let mut n = Net::new(Kind::Psk, PASS);
    n.join(PASS);
    let mut b = [0u8; 64];
    let mut w = frame::Writer::new(&mut b);
    w.header(frame::TYPE_DATA, subtype::DATA, frame::FC_FROM_DS, &STA, &AP, &HOST, 5)
        .put(&frame::SNAP)
        .put(&ETHERTYPE_IPV4.to_be_bytes())
        .put(b"forged");
    let len = w.len().unwrap();
    n.air.queue.push_back((To::Sta, b[..len].to_vec()));
    n.run(n.air.now + 10);
    assert!(n.sta_saw("Dropped(Unprotected)"));
    assert!(n.air.data.is_empty());
}
