//! The 4-way and group key handshakes end to end: a scripted
//! authenticator, written from IEEE 802.11-2020 12.7.6 and 12.7.7 (the
//! authenticator's side of messages 1 and 3 and of group message 1, its
//! checks of messages 2 and 4 and of group message 2), against the
//! crate's supplicant. Both must come out with the same PTK, GTK and,
//! with management frame protection negotiated, IGTK; each way a frame
//! can be wrong must be refused with its own reason.
// A host test: std and allocation are fine here.
#![allow(clippy::disallowed_methods, clippy::disallowed_macros)]

use wpa::crypto::aes_key_wrap;
use wpa::eapol::{self, KeyFrame, MAX_FRAME};
use wpa::mfp::MfpError;
use wpa::{Akm, Config, ConfigError, KeyInfo, Pmk, Ptk, Reject, Step, Supplicant};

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
    /// The IGTK, its Key ID and IPN, with management frame protection
    /// (an IGTK KDE beside the GTK KDE).
    igtk: Option<([u8; 16], u16, u64)>,
}

/// A GTK KDE (12.7.2, Figure 12-37): OUI 00-0F-AC, data type 1, the Key
/// ID (Tx clear), a reserved octet, the GTK.
fn gtk_kde(key_id: u8, gtk: &[u8]) -> Vec<u8> {
    let mut kde = vec![0xdd, 6 + gtk.len() as u8, 0x00, 0x0f, 0xac, 1, key_id, 0];
    kde.extend_from_slice(gtk);
    kde
}

/// An IGTK KDE (12.7.2): OUI 00-0F-AC, data type 9, the
/// Key ID (2 octets), the IPN (6 octets), the IGTK; all little-endian.
fn igtk_kde(key_id: u16, ipn: u64, igtk: &[u8]) -> Vec<u8> {
    let mut kde = vec![0xdd, 12 + igtk.len() as u8, 0x00, 0x0f, 0xac, 9];
    kde.extend(key_id.to_le_bytes());
    kde.extend(&ipn.to_le_bytes()[..6]);
    kde.extend_from_slice(igtk);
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
        Authenticator {
            akm,
            pmk,
            rsne,
            counter: 0,
            anonce: ANONCE,
            ptk: None,
            gtk: GTK,
            gtk_id: 1,
            igtk: None,
        }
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
        kd.extend(self.group_kdes());
        self.message3_key_data(kd, counter_step)
    }

    /// The GTK KDE, and the IGTK KDE if there is an IGTK.
    fn group_kdes(&self) -> Vec<u8> {
        let mut kd = gtk_kde(self.gtk_id, &self.gtk);
        if let Some((igtk, id, ipn)) = self.igtk {
            kd.extend(igtk_kde(id, ipn, &igtk));
        }
        kd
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
        let kd = self.group_kdes();
        self.group_message1_raw(info, kd, 1)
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
        Step::Send(f) | Step::SendAndInstall(f, _) | Step::SendAndInstallGroup(f, _) => {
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
    let Step::SendAndInstallGroup(f, keys) = &step else { panic!("no GTK installed: {step:?}") };
    ap.take_group_message2(f.as_bytes()).unwrap();
    assert!(keys.igtk.is_none());
    let gtk = keys.gtk.as_ref().unwrap();
    assert_eq!(gtk.key(), &GTK2);
    assert_eq!(gtk.key_id, 2);
    assert!(!gtk.tx);
    assert_eq!(gtk.rsc, [0x20, 0x01, 0, 0, 0, 0, 0, 0]);
    // The GTK's receive counter starts at its Key RSC (PN 0x0120).
    assert_eq!(gtk.rx_counters().last(None), 0x0120);
    // And back to Key ID 1 with yet another key.
    let step = sta.receive(&ap.rekey(*b"third group key!", 1), &mut r).unwrap();
    let Step::SendAndInstallGroup(f, keys) = &step else { panic!("no GTK installed: {step:?}") };
    ap.take_group_message2(f.as_bytes()).unwrap();
    let gtk = keys.gtk.as_ref().unwrap();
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
    assert!(matches!(sta.receive(&g1, &mut r).unwrap(), Step::SendAndInstallGroup(..)));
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
    assert!(matches!(step, Step::SendAndInstallGroup(..)));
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
        Step::SendAndInstallGroup(..)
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

// ---- Management frame protection (802.11w): the IGTK KDE in message 3
// and group message 1 (12.7.2, 12.7.6.4, 12.7.7.2), negotiated through
// the RSNEs' MFPC and MFPR (9.4.2.24.4). ----

/// RSNE_PSK_SHA256 with MFPC set (RSN Capabilities bit 7).
const RSNE_PMF: [u8; 22] = [
    0x30, 20, 1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, 6,
    0x80, 0,
];
/// The same with MFPR too (bit 6), and the group management cipher
/// BIP-CMAC-128 (00-0F-AC:6) after an empty PMKID list.
const RSNE_PMF_REQUIRED: [u8; 28] = [
    0x30, 26, 1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, 6,
    0xc0, 0, 0, 0, 0x00, 0x0f, 0xac, 6,
];
const IGTK: [u8; 16] = *b"integrity-key-16";
const IGTK2: [u8; 16] = *b"second-igtk-16by";

/// A completed 4-way handshake with management frame protection: the
/// IGTK under Key ID 4, IPN 0x30.
fn associated_pmf(
    ap_rsne: &'static [u8],
    own_rsne: &'static [u8],
) -> (Authenticator, Supplicant, impl FnMut(&mut [u8; 32]), wpa::Igtk) {
    let mut ap = Authenticator::new(Akm::PskSha256, b"correct horse battery", ap_rsne);
    ap.igtk = Some((IGTK, 4, 0x30));
    let mut sta = supplicant(Akm::PskSha256, b"correct horse battery", ap_rsne, own_rsne);
    assert!(sta.mfp());
    let mut r = rng(0x70);
    let m2 = sta.receive(&ap.message1(), &mut r).unwrap();
    // Message 2 carries the STA's own RSNE: the authenticator compares it
    // with the one it was given (its own here, as the STA's is the same).
    if own_rsne == ap_rsne {
        ap.take_message2(&sent(&m2)).unwrap();
    } else {
        let (k, _) = KeyFrame::parse(&sent(&m2)).unwrap();
        ap.ptk = Some(Ptk::derive(ap.akm, &ap.pmk, &AA, &SPA, &ap.anonce, &k.nonce));
    }
    let step = sta.receive(&ap.message3(), &mut r).unwrap();
    let Step::SendAndInstall(f, keys) = &step else { panic!("no keys: {step:?}") };
    ap.take_message4(f.as_bytes()).unwrap();
    let igtk = keys.igtk.as_ref().expect("message 3's IGTK handed over");
    assert_eq!(igtk.key(), &IGTK);
    assert_eq!(igtk.key_id, 4);
    assert_eq!(igtk.ipn, [0x30, 0, 0, 0, 0, 0]);
    // Its BIP receive counter starts at the IPN.
    assert_eq!(igtk.rx_counter().last(), 0x30);
    assert!(keys.gtk.is_some());
    let igtk = igtk.clone();
    (ap, sta, r, igtk)
}

#[test]
fn pmf_handshake_installs_the_igtk() {
    let _ = associated_pmf(&RSNE_PMF, &RSNE_PMF);
    // The AP requires it, the STA is capable.
    let _ = associated_pmf(&RSNE_PMF_REQUIRED, &RSNE_PMF);
}

#[test]
fn pmf_igtk_protects_frames_end_to_end() {
    // The IGTK the STA got verifies what the AP protects with its own.
    let (_, _, _, igtk) = associated_pmf(&RSNE_PMF, &RSNE_PMF);
    let mut c = igtk.rx_counter();
    let deauth = [
        0xc0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 2, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0, 1,
        0x10, 0, 7, 0,
    ];
    let mut out = [0u8; 64];
    let n = wpa::bip::protect(&IGTK, 4, 0x31, &deauth, &mut out).unwrap();
    assert_eq!(wpa::bip::verify_checked(&igtk, &mut c, &out[..n]).unwrap().ipn, 0x31);
}

#[test]
fn pmf_message3_without_igtk() {
    let mut ap = Authenticator::new(Akm::PskSha256, b"correct horse battery", &RSNE_PMF);
    let mut sta = supplicant(Akm::PskSha256, b"correct horse battery", &RSNE_PMF, &RSNE_PMF);
    let mut r = rng(0x71);
    let m2 = sta.receive(&ap.message1(), &mut r).unwrap();
    ap.take_message2(&sent(&m2)).unwrap();
    let e = sta.receive(&ap.message3(), &mut r).unwrap_err();
    assert_eq!(e, Reject::NoIgtk);
    assert_eq!(e.reason(), "no IGTK KDE in the key data");
    assert!(!sta.is_complete());
    // A Key ID other than 4 or 5, or an IGTK of a length BIP-CMAC-128
    // does not have: malformed.
    for kde in [igtk_kde(3, 1, &IGTK), igtk_kde(4, 1, &[1; 32]), igtk_kde(4, 1, &[1; 8])] {
        let mut kd = RSNE_PMF.to_vec();
        kd.extend(gtk_kde(1, &GTK));
        kd.extend(kde);
        assert_eq!(
            sta.receive(&ap.message3_key_data(kd, 1), &mut r).unwrap_err(),
            Reject::KeyDataFormat
        );
    }
    // The genuine one still completes.
    ap.igtk = Some((IGTK, 5, 0));
    let step = sta.receive(&ap.message3(), &mut r).unwrap();
    let Step::SendAndInstall(_, keys) = &step else { panic!("{step:?}") };
    assert_eq!(keys.igtk.as_ref().unwrap().key_id, 5);
}

#[test]
fn igtk_ignored_without_pmf() {
    let mut ap = Authenticator::new(Akm::Psk, b"correct horse battery", &RSNE_PSK);
    ap.igtk = Some((IGTK, 4, 0));
    let mut sta = supplicant(Akm::Psk, b"correct horse battery", &RSNE_PSK, &RSNE_PSK);
    assert!(!sta.mfp());
    let mut r = rng(0x72);
    let m2 = sta.receive(&ap.message1(), &mut r).unwrap();
    ap.take_message2(&sent(&m2)).unwrap();
    let step = sta.receive(&ap.message3(), &mut r).unwrap();
    let Step::SendAndInstall(_, keys) = &step else { panic!("{step:?}") };
    assert!(keys.igtk.is_none(), "not negotiated: not installed");
}

#[test]
fn pmf_group_rekey() {
    let (mut ap, mut sta, mut r, _) = associated_pmf(&RSNE_PMF, &RSNE_PMF);
    // A new GTK and a new IGTK under Key ID 5.
    ap.igtk = Some((IGTK2, 5, 0x100));
    let step = sta.receive(&ap.rekey(GTK2, 2), &mut r).unwrap();
    let Step::SendAndInstallGroup(f, keys) = &step else { panic!("{step:?}") };
    ap.take_group_message2(f.as_bytes()).unwrap();
    assert_eq!(keys.gtk.as_ref().unwrap().key(), &GTK2);
    let igtk = keys.igtk.as_ref().unwrap();
    assert_eq!((igtk.key(), igtk.key_id, igtk.rx_counter().last()), (&IGTK2, 5, 0x100));
    // The same keys again (group message 2 lost): answered, nothing
    // installed again.
    let step = sta.receive(&ap.rekey(GTK2, 2), &mut r).unwrap();
    assert!(matches!(step, Step::Send(_)), "{step:?}");
    ap.take_group_message2(&sent(&step)).unwrap();
    // The same GTK, a new IGTK: only the IGTK is handed over.
    ap.igtk = Some((IGTK, 4, 0x200));
    let step = sta.receive(&ap.rekey(GTK2, 2), &mut r).unwrap();
    let Step::SendAndInstallGroup(_, keys) = &step else { panic!("{step:?}") };
    assert!(keys.gtk.is_none());
    assert_eq!(keys.igtk.as_ref().unwrap().key_id, 4);
    // A group message 1 without the IGTK KDE.
    let info = ap.group_info();
    let g1 = ap.group_message1_raw(info, gtk_kde(1, &GTK), 1);
    assert_eq!(sta.receive(&g1, &mut r).unwrap_err(), Reject::NoIgtk);
}

#[test]
fn pmf_ptk_rekey_keeps_the_igtk() {
    let (mut ap, mut sta, mut r, _) = associated_pmf(&RSNE_PMF, &RSNE_PMF);
    ap.anonce = [0x5b; 32];
    let m2 = sta.receive(&ap.message1(), &mut r).unwrap();
    ap.take_message2(&sent(&m2)).unwrap();
    let step = sta.receive(&ap.message3(), &mut r).unwrap();
    let Step::SendAndInstall(_, keys) = &step else { panic!("{step:?}") };
    assert!(keys.gtk.is_none() && keys.igtk.is_none(), "the keys in use are not handed over again");
}

#[test]
fn pmf_configuration_refused() {
    let pmk = Pmk::from_passphrase(b"correct horse battery", b"gala").unwrap();
    // The STA requires MFP, the AP does not offer it.
    let cfg = Config {
        pmk: pmk.clone(),
        akm: Akm::PskSha256,
        aa: AA,
        spa: SPA,
        ap_rsne: &RSNE_PSK_SHA256,
        own_rsne: &RSNE_PMF_REQUIRED,
    };
    assert_eq!(Supplicant::new(&cfg).err(), Some(ConfigError::Mfp(MfpError::PeerNotCapable)));
    // The AP requires it, the STA is not capable.
    let cfg = Config { ap_rsne: &RSNE_PMF_REQUIRED, own_rsne: &RSNE_PSK_SHA256, ..cfg };
    assert_eq!(Supplicant::new(&cfg).err(), Some(ConfigError::Mfp(MfpError::PeerRequires)));
}
