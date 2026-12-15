//! The 4-way and group key handshakes end to end: a scripted
//! authenticator, written from IEEE 802.11-2020 12.7.6 and 12.7.7 (the
//! authenticator's side of messages 1 and 3 and of group message 1, its
//! checks of messages 2 and 4 and of group message 2), against the
//! crate's supplicant. Both must come out with the same PTK and GTK; each
//! way a frame can be wrong must be refused with its own reason.
// A host test: std and allocation are fine here.
#![allow(clippy::disallowed_methods, clippy::disallowed_macros)]

use wpa::crypto::aes_key_wrap;
use wpa::eapol::{self, KeyFrame, MAX_FRAME};
use wpa::{Akm, Config, KeyInfo, Pmk, Ptk, Reject, Step, Supplicant};

const AA: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
const SPA: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x02];
/// RSNE (9.4.2.24): version 1, group CCMP, one pairwise CCMP, one AKM
/// PSK (00-0F-AC:2), capabilities 0.
const RSNE_PSK: [u8; 22] = [
    0x30, 20, 1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, 2, 0, 0,
];
/// The same with AKM PSK-SHA256 (00-0F-AC:6).
const RSNE_PSK_SHA256: [u8; 22] = [
    0x30, 20, 1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, 6, 0, 0,
];
const GTK: [u8; 16] = *b"group-key-16byte";
/// The GTK of a rekey.
const GTK2: [u8; 16] = *b"second-group-key";
const ANONCE: [u8; 32] = [0xa5; 32];

struct Authenticator {
    akm: Akm,
    pmk: Pmk,
    rsne: &'static [u8],
    counter: u64,
    anonce: [u8; 32],
    ptk: Option<Ptk>,
    /// The GTK and Key ID messages 3 and group messages 1 carry.
    gtk: [u8; 16],
    gtk_id: u8,
}

/// A GTK KDE (12.7.2, Figure 12-37): OUI 00-0F-AC, data type 1, the Key
/// ID (Tx clear), a reserved octet, the GTK.
fn gtk_kde(key_id: u8, gtk: &[u8]) -> Vec<u8> {
    let mut kde = vec![0xdd, 6 + gtk.len() as u8, 0x00, 0x0f, 0xac, 1, key_id, 0];
    kde.extend_from_slice(gtk);
    kde
}

/// Key Data padded (12.7.2 j): 0xdd then zeros, to a multiple of 8 and at
/// least 16 octets) and wrapped with the KEK (RFC 3394).
fn wrap(kek: &[u8; 16], mut kd: Vec<u8>) -> Vec<u8> {
    if !kd.len().is_multiple_of(8) || kd.len() < 16 {
        kd.push(0xdd);
        while !kd.len().is_multiple_of(8) || kd.len() < 16 {
            kd.push(0);
        }
    }
    let mut wrapped = vec![0u8; kd.len() + 8];
    aes_key_wrap(kek, &kd, &mut wrapped).unwrap();
    wrapped
}

impl Authenticator {
    fn new(akm: Akm, pass: &[u8], rsne: &'static [u8]) -> Self {
        let pmk = Pmk::from_passphrase(pass, b"gala").unwrap();
        Authenticator { akm, pmk, rsne, counter: 0, anonce: ANONCE, ptk: None, gtk: GTK, gtk_id: 1 }
    }

    fn version(&self) -> u16 {
        match self.akm {
            Akm::Psk => 2,
            Akm::PskSha256 => 3,
            Akm::Sae => 0,
        }
    }

    /// Message 1: Key Ack, pairwise, the ANonce, no MIC.
    fn message1(&mut self) -> Vec<u8> {
        self.counter += 1;
        let mut k =
            KeyFrame::new(2, KeyInfo::PAIRWISE | KeyInfo::ACK | KeyInfo::version(self.version()));
        k.key_length = 16;
        k.replay_counter = self.counter;
        k.nonce = self.anonce;
        let mut buf = [0u8; MAX_FRAME];
        let n = k.write(&[], &mut buf).unwrap();
        buf[..n].to_vec()
    }

    /// Message 2's checks: the replay counter is message 1's, the PTK
    /// from its SNonce verifies its MIC, its RSNE is the one the STA
    /// associated with.
    fn take_message2(&mut self, m2: &[u8]) -> Result<(), &'static str> {
        let (k, data) = KeyFrame::parse(m2).map_err(|_| "malformed")?;
        if !k.info.contains(KeyInfo::MIC) || k.info.contains(KeyInfo::ACK) {
            return Err("not message 2");
        }
        if k.replay_counter != self.counter {
            return Err("replay counter");
        }
        let ptk = Ptk::derive(self.akm, &self.pmk, &AA, &SPA, &self.anonce, &k.nonce);
        if !eapol::check_mic(self.akm, &ptk.kck, m2) {
            return Err("MIC");
        }
        if data != self.rsne {
            return Err("RSNE");
        }
        self.ptk = Some(ptk);
        Ok(())
    }

    /// Message 3: Install, Ack, MIC, Secure, Encrypted Key Data; the
    /// ANonce again; Key Data (the AP's RSNE and the GTK KDE, 12.7.2
    /// Table 12-8 / Figure 12-35) padded and wrapped with the KEK.
    fn message3_with(&mut self, rsne: &[u8], counter_step: u64) -> Vec<u8> {
        let mut kd = rsne.to_vec();
        kd.extend(gtk_kde(self.gtk_id, &self.gtk));
        self.message3_key_data(kd, counter_step)
    }

    /// Message 3 with this Key Data (before padding and wrapping).
    fn message3_key_data(&mut self, kd: Vec<u8>, counter_step: u64) -> Vec<u8> {
        self.counter += counter_step;
        let ptk = self.ptk.as_ref().unwrap();
        let wrapped = wrap(&ptk.kek, kd);
        let mut k = KeyFrame::new(
            2,
            KeyInfo::PAIRWISE
                | KeyInfo::INSTALL
                | KeyInfo::ACK
                | KeyInfo::MIC
                | KeyInfo::SECURE
                | KeyInfo::ENCRYPTED_KEY_DATA
                | KeyInfo::version(self.version()),
        );
        k.key_length = 16;
        k.replay_counter = self.counter;
        k.nonce = self.anonce;
        k.rsc = [0x10, 0, 0, 0, 0, 0, 0, 0];
        let mut buf = [0u8; MAX_FRAME];
        let n = k.write(&wrapped, &mut buf).unwrap();
        eapol::set_mic(self.akm, &ptk.kck, &mut buf[..n]);
        buf[..n].to_vec()
    }

    fn message3(&mut self) -> Vec<u8> {
        let rsne = self.rsne;
        self.message3_with(rsne, 1)
    }

    /// Message 4: MIC and Secure, message 3's replay counter, a valid MIC.
    fn take_message4(&self, m4: &[u8]) -> Result<(), &'static str> {
        let (k, data) = KeyFrame::parse(m4).map_err(|_| "malformed")?;
        if !k.info.contains(KeyInfo::MIC | KeyInfo::SECURE) || k.info.contains(KeyInfo::ACK) {
            return Err("not message 4");
        }
        if k.replay_counter != self.counter || !data.is_empty() {
            return Err("replay counter or key data");
        }
        if !eapol::check_mic(self.akm, &self.ptk.as_ref().unwrap().kck, m4) {
            return Err("MIC");
        }
        Ok(())
    }

    /// Group message 1's Key Information (12.7.7.2): Secure, MIC, Ack,
    /// Encrypted Key Data, Key Type group, Install clear.
    fn group_info(&self) -> KeyInfo {
        KeyInfo::ACK
            | KeyInfo::MIC
            | KeyInfo::SECURE
            | KeyInfo::ENCRYPTED_KEY_DATA
            | KeyInfo::version(self.version())
    }

    /// A group message 1 with this Key Information and Key Data (before
    /// padding and wrapping): a new replay counter (unless `counter_step`
    /// is 0), the GTK's Key RSC, the MIC under the KCK.
    fn group_message1_raw(&mut self, info: KeyInfo, kd: Vec<u8>, counter_step: u64) -> Vec<u8> {
        self.counter += counter_step;
        let ptk = self.ptk.as_ref().unwrap();
        let wrapped = wrap(&ptk.kek, kd);
        let mut k = KeyFrame::new(2, info);
        k.replay_counter = self.counter;
        k.rsc = [0x20, 0x01, 0, 0, 0, 0, 0, 0];
        let mut buf = [0u8; MAX_FRAME];
        let n = k.write(&wrapped, &mut buf).unwrap();
        eapol::set_mic(self.akm, &ptk.kck, &mut buf[..n]);
        buf[..n].to_vec()
    }

    /// Group message 1 of a rekey to `gtk` under `key_id` (12.7.7.2).
    fn rekey(&mut self, gtk: [u8; 16], key_id: u8) -> Vec<u8> {
        self.gtk = gtk;
        self.gtk_id = key_id;
        let info = self.group_info();
        self.group_message1_raw(info, gtk_kde(key_id, &gtk), 1)
    }

    /// Group message 2's checks (12.7.7.3): Secure and MIC, no Ack, Key
    /// Type group, group message 1's replay counter, no Key Data, a valid
    /// MIC.
    fn take_group_message2(&self, m2: &[u8]) -> Result<(), &'static str> {
        let (k, data) = KeyFrame::parse(m2).map_err(|_| "malformed")?;
        if !k.info.contains(KeyInfo::MIC | KeyInfo::SECURE)
            || k.info.contains(KeyInfo::ACK)
            || k.info.contains(KeyInfo::PAIRWISE)
            || k.info.contains(KeyInfo::ENCRYPTED_KEY_DATA)
        {
            return Err("not group message 2");
        }
        if k.replay_counter != self.counter || !data.is_empty() {
            return Err("replay counter or key data");
        }
        if !eapol::check_mic(self.akm, &self.ptk.as_ref().unwrap().kck, m2) {
            return Err("MIC");
        }
        Ok(())
    }
}

fn supplicant(akm: Akm, pass: &[u8], ap_rsne: &[u8], own_rsne: &[u8]) -> Supplicant {
    let pmk = Pmk::from_passphrase(pass, b"gala").unwrap();
    Supplicant::new(&Config { pmk, akm, aa: AA, spa: SPA, ap_rsne, own_rsne }).unwrap()
}

fn rng(seed: u8) -> impl FnMut(&mut [u8; 32]) {
    let mut n = seed;
    move |b: &mut [u8; 32]| {
        n = n.wrapping_add(1);
        b.fill(n);
    }
}

fn sent(step: &Step) -> Vec<u8> {
    match step {
        Step::Send(f) | Step::SendAndInstall(f, _) | Step::SendAndInstallGtk(f, _) => {
            f.as_bytes().to_vec()
        }
    }
}

fn handshake(akm: Akm, rsne: &'static [u8]) {
    let mut ap = Authenticator::new(akm, b"correct horse battery", rsne);
    let mut sta = supplicant(akm, b"correct horse battery", rsne, rsne);
    let mut r = rng(0x30);
    let m2 = sta.receive(&ap.message1(), &mut r).unwrap();
    assert!(matches!(m2, Step::Send(_)));
    ap.take_message2(&sent(&m2)).unwrap();
    let m4 = sta.receive(&ap.message3(), &mut r).unwrap();
    let Step::SendAndInstall(f, keys) = &m4 else { panic!("no keys installed") };
    ap.take_message4(f.as_bytes()).unwrap();
    let ptk = ap.ptk.as_ref().unwrap();
    assert_eq!(keys.ptk, *ptk);
    assert_eq!(keys.ptk.tk, ptk.tk);
    let gtk = keys.gtk.as_ref().unwrap();
    assert_eq!(gtk.key(), &GTK);
    assert_eq!(gtk.key_id, 1);
    assert_eq!(gtk.rsc, [0x10, 0, 0, 0, 0, 0, 0, 0]);
    assert!(sta.is_complete());
}

#[test]
fn wpa2_psk_handshake() {
    handshake(Akm::Psk, &RSNE_PSK);
}

#[test]
fn wpa2_psk_sha256_handshake() {
    handshake(Akm::PskSha256, &RSNE_PSK_SHA256);
}

#[test]
fn wrong_passphrase_fails_message2_mic() {
    let mut ap = Authenticator::new(Akm::Psk, b"correct horse battery", &RSNE_PSK);
    let mut sta = supplicant(Akm::Psk, b"wrong horse battery", &RSNE_PSK, &RSNE_PSK);
    let m2 = sta.receive(&ap.message1(), &mut rng(1)).unwrap();
    assert_eq!(ap.take_message2(&sent(&m2)), Err("MIC"));
}

/// Runs messages 1 and 2 and gives message 3 to `tamper`.
fn at_message3(tamper: impl FnOnce(&mut Authenticator) -> Vec<u8>) -> (Supplicant, Reject) {
    let mut ap = Authenticator::new(Akm::Psk, b"correct horse battery", &RSNE_PSK);
    let mut sta = supplicant(Akm::Psk, b"correct horse battery", &RSNE_PSK, &RSNE_PSK);
    let mut r = rng(7);
    let m2 = sta.receive(&ap.message1(), &mut r).unwrap();
    ap.take_message2(&sent(&m2)).unwrap();
    let m3 = tamper(&mut ap);
    let e = sta.receive(&m3, &mut r).unwrap_err();
    (sta, e)
}

#[test]
fn bad_mic_in_message3() {
    let (sta, e) = at_message3(|ap| {
        let mut m3 = ap.message3();
        m3[90] ^= 1;
        m3
    });
    assert_eq!(e, Reject::Mic);
    assert_eq!(e.reason(), "MIC failure");
    assert!(!sta.is_complete());
}

#[test]
fn replayed_counter_in_message3() {
    // Message 3 with message 1's counter (not incremented): its MIC is
    // valid, but its counter is not larger than every counter seen in
    // this handshake (12.7.6.4).
    let (_, e) = at_message3(|ap| {
        let rsne = ap.rsne;
        ap.message3_with(rsne, 0)
    });
    assert_eq!(e, Reject::Replay { counter: 1, last: 1 });
}

#[test]
fn rsne_mismatch_in_message3() {
    let (_, e) = at_message3(|ap| ap.message3_with(&RSNE_PSK_SHA256, 1));
    assert_eq!(e, Reject::RsneMismatch);
}

#[test]
fn anonce_changed_in_message3() {
    let (_, e) = at_message3(|ap| {
        ap.anonce[0] ^= 1;
        ap.message3()
    });
    // The PTK is the supplicant's; a changed ANonce is refused before the
    // MIC is looked at.
    assert_eq!(e, Reject::AnonceChanged);
}

#[test]
fn message3_retransmitted_after_completion() {
    let mut ap = Authenticator::new(Akm::Psk, b"correct horse battery", &RSNE_PSK);
    let mut sta = supplicant(Akm::Psk, b"correct horse battery", &RSNE_PSK, &RSNE_PSK);
    let mut r = rng(3);
    let m2 = sta.receive(&ap.message1(), &mut r).unwrap();
    ap.take_message2(&sent(&m2)).unwrap();
    let m3 = ap.message3();
    assert!(matches!(sta.receive(&m3, &mut r).unwrap(), Step::SendAndInstall(..)));
    // The same frame again: a replay.
    assert_eq!(sta.receive(&m3, &mut r).unwrap_err(), Reject::Replay { counter: 2, last: 2 });
    // The authenticator, having lost message 4, sends message 3 again with
    // a new counter: answered with message 4, the keys not installed
    // again (12.7.6.4: a retransmitted message 3 does not reinstall).
    let again = ap.message3();
    let step = sta.receive(&again, &mut r).unwrap();
    assert!(matches!(step, Step::Send(_)));
    ap.take_message4(&sent(&step)).unwrap();
}

#[test]
fn unexpected_messages() {
    let mut ap = Authenticator::new(Akm::Psk, b"correct horse battery", &RSNE_PSK);
    let mut sta = supplicant(Akm::Psk, b"correct horse battery", &RSNE_PSK, &RSNE_PSK);
    let mut r = rng(9);
    let m1 = ap.message1();
    sta.receive(&m1, &mut r).unwrap();
    // A frame of the wrong descriptor version for the AKM.
    let mut other = KeyFrame::parse(&m1).unwrap().0;
    other.info = KeyInfo::PAIRWISE | KeyInfo::ACK | KeyInfo::version(1);
    let mut buf = [0u8; MAX_FRAME];
    let n = other.write(&[], &mut buf).unwrap();
    assert_eq!(
        sta.receive(&buf[..n], &mut r).unwrap_err(),
        Reject::DescriptorVersion { got: 1, want: 2 }
    );
    // A group key message (Key Type 0) before the 4-way handshake
    // completed: there is no PTK to check it with.
    other.info = KeyInfo::ACK | KeyInfo::MIC | KeyInfo::SECURE | KeyInfo::version(2);
    let n = other.write(&[], &mut buf).unwrap();
    assert_eq!(sta.receive(&buf[..n], &mut r).unwrap_err(), Reject::NoPairwiseKey);
    assert_eq!(Reject::NoPairwiseKey.reason(), "group key message before the pairwise key");
    // Too short for an EAPOL-Key frame.
    assert_eq!(
        sta.receive(&[2, 3, 0, 0], &mut r).unwrap_err(),
        Reject::Malformed(eapol::ParseError::Short)
    );
}

#[test]
fn rejected_supplicant_configuration() {
    let pmk = Pmk::from_passphrase(b"correct horse battery", b"gala").unwrap();
    let cfg =
        Config { pmk, akm: Akm::Psk, aa: AA, spa: SPA, ap_rsne: &[0x30], own_rsne: &RSNE_PSK };
    assert!(Supplicant::new(&cfg).is_err());
}

// ---- The group key handshake (12.7.7). ----

/// A completed 4-way handshake: the authenticator, the supplicant, its
/// random source.
fn associated(
    akm: Akm,
    rsne: &'static [u8],
) -> (Authenticator, Supplicant, impl FnMut(&mut [u8; 32])) {
    let mut ap = Authenticator::new(akm, b"correct horse battery", rsne);
    let mut sta = supplicant(akm, b"correct horse battery", rsne, rsne);
    let mut r = rng(0x50);
    let m2 = sta.receive(&ap.message1(), &mut r).unwrap();
    ap.take_message2(&sent(&m2)).unwrap();
    let m4 = sta.receive(&ap.message3(), &mut r).unwrap();
    assert!(matches!(m4, Step::SendAndInstall(..)));
    ap.take_message4(&sent(&m4)).unwrap();
    (ap, sta, r)
}

fn group_rekey(akm: Akm, rsne: &'static [u8]) {
    let (mut ap, mut sta, mut r) = associated(akm, rsne);
    let step = sta.receive(&ap.rekey(GTK2, 2), &mut r).unwrap();
    let Step::SendAndInstallGtk(f, gtk) = &step else { panic!("no GTK installed: {step:?}") };
    ap.take_group_message2(f.as_bytes()).unwrap();
    assert_eq!(gtk.key(), &GTK2);
    assert_eq!(gtk.key_id, 2);
    assert!(!gtk.tx);
    assert_eq!(gtk.rsc, [0x20, 0x01, 0, 0, 0, 0, 0, 0]);
    // The GTK's receive counter starts at its Key RSC (PN 0x0120).
    assert_eq!(gtk.rx_counters().last(None), 0x0120);
    // And back to Key ID 1 with yet another key.
    let step = sta.receive(&ap.rekey(*b"third group key!", 1), &mut r).unwrap();
    let Step::SendAndInstallGtk(f, gtk) = &step else { panic!("no GTK installed: {step:?}") };
    ap.take_group_message2(f.as_bytes()).unwrap();
    assert_eq!((gtk.key(), gtk.key_id), (&b"third group key!"[..], 1));
}

#[test]
fn wpa2_psk_group_rekey() {
    group_rekey(Akm::Psk, &RSNE_PSK);
}

#[test]
fn wpa2_psk_sha256_group_rekey() {
    group_rekey(Akm::PskSha256, &RSNE_PSK_SHA256);
}

#[test]
fn group_message_replayed() {
    let (mut ap, mut sta, mut r) = associated(Akm::Psk, &RSNE_PSK);
    let g1 = ap.rekey(GTK2, 2);
    assert!(matches!(sta.receive(&g1, &mut r).unwrap(), Step::SendAndInstallGtk(..)));
    // The same frame again: its counter is the local one.
    assert_eq!(sta.receive(&g1, &mut r).unwrap_err(), Reject::Replay { counter: 3, last: 3 });
    // A valid MIC with a counter not advanced past the local one.
    let info = ap.group_info();
    let g = ap.group_message1_raw(info, gtk_kde(1, &GTK), 0);
    assert_eq!(sta.receive(&g, &mut r).unwrap_err(), Reject::Replay { counter: 3, last: 3 });
}

#[test]
fn group_message_bad_mic_changes_nothing() {
    let (mut ap, mut sta, mut r) = associated(Akm::Psk, &RSNE_PSK);
    let mut g1 = ap.rekey(GTK2, 2);
    g1[90] ^= 1;
    assert_eq!(sta.receive(&g1, &mut r).unwrap_err(), Reject::Mic);
    // The refused frame moved no counter: the genuine one with the same
    // counter is taken.
    g1[90] ^= 1;
    let step = sta.receive(&g1, &mut r).unwrap();
    assert!(matches!(step, Step::SendAndInstallGtk(..)));
    ap.take_group_message2(&sent(&step)).unwrap();
}

#[test]
fn group_message_without_gtk_kde() {
    let (mut ap, mut sta, mut r) = associated(Akm::Psk, &RSNE_PSK);
    let info = ap.group_info();
    // Only a KDE of another type (a MAC address KDE, data type 3).
    let kd = vec![0xdd, 10, 0x00, 0x0f, 0xac, 3, 2, 0, 0, 0, 0, 2];
    let g1 = ap.group_message1_raw(info, kd, 1);
    let e = sta.receive(&g1, &mut r).unwrap_err();
    assert_eq!(e, Reject::NoGtk);
    assert_eq!(e.reason(), "no GTK KDE in the key data");
    // A GTK KDE that runs past the Key Data.
    let mut kd = gtk_kde(2, &GTK2);
    kd[1] += 8;
    let g1 = ap.group_message1_raw(info, kd, 1);
    assert_eq!(sta.receive(&g1, &mut r).unwrap_err(), Reject::KeyDataFormat);
}

#[test]
fn group_message_flags() {
    let (mut ap, mut sta, mut r) = associated(Akm::Psk, &RSNE_PSK);
    let info = ap.group_info();
    // Encrypted Key Data clear.
    let g1 = ap.group_message1_raw(
        KeyInfo(info.0 & !KeyInfo::ENCRYPTED_KEY_DATA.0),
        gtk_kde(2, &GTK2),
        1,
    );
    assert_eq!(sta.receive(&g1, &mut r).unwrap_err(), Reject::KeyDataNotEncrypted);
    // Install set, or Secure clear: not a group message 1.
    let g1 = ap.group_message1_raw(info | KeyInfo::INSTALL, gtk_kde(2, &GTK2), 1);
    assert_eq!(sta.receive(&g1, &mut r).unwrap_err(), Reject::Unexpected);
    let g1 = ap.group_message1_raw(KeyInfo(info.0 & !KeyInfo::SECURE.0), gtk_kde(2, &GTK2), 1);
    assert_eq!(sta.receive(&g1, &mut r).unwrap_err(), Reject::Unexpected);
    // A Key Data that does not unwrap under the KEK.
    let mut g1 = ap.group_message1_raw(info, gtk_kde(2, &GTK2), 1);
    let n = g1.len();
    g1[n - 1] ^= 1;
    eapol::set_mic(Akm::Psk, &ap.ptk.as_ref().unwrap().kck, &mut g1);
    assert_eq!(sta.receive(&g1, &mut r).unwrap_err(), Reject::KeyDataUnwrap);
}

#[test]
fn group_message_before_pairwise_key() {
    // Messages 1 and 2 only: the authenticator has the PTK, the
    // supplicant has not installed it.
    let mut ap = Authenticator::new(Akm::Psk, b"correct horse battery", &RSNE_PSK);
    let mut sta = supplicant(Akm::Psk, b"correct horse battery", &RSNE_PSK, &RSNE_PSK);
    let mut r = rng(11);
    let m2 = sta.receive(&ap.message1(), &mut r).unwrap();
    ap.take_message2(&sent(&m2)).unwrap();
    assert_eq!(sta.receive(&ap.rekey(GTK2, 2), &mut r).unwrap_err(), Reject::NoPairwiseKey);
    // The handshake goes on: message 3 (with the GTK of the refused
    // message) completes it.
    assert!(matches!(sta.receive(&ap.message3(), &mut r).unwrap(), Step::SendAndInstall(..)));
}

#[test]
fn group_message_retransmitted_same_gtk() {
    let (mut ap, mut sta, mut r) = associated(Akm::Psk, &RSNE_PSK);
    assert!(matches!(
        sta.receive(&ap.rekey(GTK2, 2), &mut r).unwrap(),
        Step::SendAndInstallGtk(..)
    ));
    // The authenticator lost group message 2 and sends the same GTK again
    // with a new counter: answered, the GTK not installed again (that
    // would reset its receive counter).
    let step = sta.receive(&ap.rekey(GTK2, 2), &mut r).unwrap();
    assert!(matches!(step, Step::Send(_)), "{step:?}");
    ap.take_group_message2(&sent(&step)).unwrap();
}

#[test]
fn ptk_rekey_keeps_the_gtk() {
    let (mut ap, mut sta, mut r) = associated(Akm::Psk, &RSNE_PSK);
    let first = ap.ptk.clone().unwrap();
    // A new 4-way handshake: a new ANonce, so a new PTK; message 3
    // carries the GTK already installed.
    ap.anonce = [0x5a; 32];
    let m2 = sta.receive(&ap.message1(), &mut r).unwrap();
    ap.take_message2(&sent(&m2)).unwrap();
    let step = sta.receive(&ap.message3(), &mut r).unwrap();
    let Step::SendAndInstall(f, keys) = &step else { panic!("no keys: {step:?}") };
    ap.take_message4(f.as_bytes()).unwrap();
    assert_eq!(keys.ptk, *ap.ptk.as_ref().unwrap());
    assert_ne!(keys.ptk, first);
    assert!(keys.gtk.is_none(), "the GTK in use is not handed over again");
}

// ---- A second RSNE in message 3 (12.7.6.4): the pairwise cipher
// assignment. ----

/// RSNE_PSK with its pairwise suite replaced by TKIP (00-0F-AC:2).
const RSNE_TKIP: [u8; 22] = [
    0x30, 20, 1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, 2, 1, 0, 0x00, 0x0f, 0xac, 2, 0, 0,
];
/// Two pairwise suites, CCMP-128 and TKIP.
const RSNE_TWO: [u8; 26] = [
    0x30, 24, 1, 0, 0x00, 0x0f, 0xac, 4, 2, 0, 0x00, 0x0f, 0xac, 4, 0x00, 0x0f, 0xac, 2, 1, 0,
    0x00, 0x0f, 0xac, 2, 0, 0,
];

fn message3_with_rsnes(rsnes: &[&[u8]]) -> Result<Step, Reject> {
    let mut ap = Authenticator::new(Akm::Psk, b"correct horse battery", &RSNE_PSK);
    let mut sta = supplicant(Akm::Psk, b"correct horse battery", &RSNE_PSK, &RSNE_PSK);
    let mut r = rng(13);
    let m2 = sta.receive(&ap.message1(), &mut r).unwrap();
    ap.take_message2(&sent(&m2)).unwrap();
    let mut kd = Vec::new();
    for e in rsnes {
        kd.extend_from_slice(e);
    }
    kd.extend(gtk_kde(1, &GTK));
    let step = sta.receive(&ap.message3_key_data(kd, 1), &mut r)?;
    ap.take_message4(&sent(&step)).unwrap();
    Ok(step)
}

#[test]
fn second_rsne_assigns_ccmp() {
    let step = message3_with_rsnes(&[&RSNE_PSK, &RSNE_PSK]).unwrap();
    assert!(matches!(step, Step::SendAndInstall(..)));
}

#[test]
fn second_rsne_assigns_another_cipher() {
    // A cipher the STA did not offer and cannot use: the STA does not use
    // the assignment, it refuses the association.
    let e = message3_with_rsnes(&[&RSNE_PSK, &RSNE_TKIP]).unwrap_err();
    assert_eq!(e, Reject::PairwiseCipher);
    assert_eq!(e.reason(), "pairwise cipher assignment not CCMP-128");
    // An assignment is one suite, not a list.
    assert_eq!(message3_with_rsnes(&[&RSNE_PSK, &RSNE_TWO]).unwrap_err(), Reject::PairwiseCipher);
    // An RSNE cut before its pairwise list assigns nothing.
    assert_eq!(
        message3_with_rsnes(&[&RSNE_PSK, &[0x30, 6, 1, 0, 0x00, 0x0f, 0xac, 4]]).unwrap_err(),
        Reject::PairwiseCipher
    );
    // The first RSNE is still the Beacon's.
    assert_eq!(message3_with_rsnes(&[&RSNE_TKIP, &RSNE_PSK]).unwrap_err(), Reject::RsneMismatch);
    // A third RSNE is no field message 3 has.
    assert_eq!(
        message3_with_rsnes(&[&RSNE_PSK, &RSNE_PSK, &RSNE_PSK]).unwrap_err(),
        Reject::KeyDataFormat
    );
}
