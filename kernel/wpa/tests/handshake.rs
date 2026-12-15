//! The 4-way handshake end to end: a scripted authenticator, written from
//! IEEE 802.11-2020 12.7.6 (the authenticator's side of messages 1 and 3,
//! its checks of messages 2 and 4), against the crate's supplicant. Both
//! must come out with the same PTK and GTK; each way a frame can be wrong
//! must be refused with its own reason.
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
const ANONCE: [u8; 32] = [0xa5; 32];

struct Authenticator {
    akm: Akm,
    pmk: Pmk,
    rsne: &'static [u8],
    counter: u64,
    anonce: [u8; 32],
    ptk: Option<Ptk>,
}

impl Authenticator {
    fn new(akm: Akm, pass: &[u8], rsne: &'static [u8]) -> Self {
        let pmk = Pmk::from_passphrase(pass, b"gala").unwrap();
        Authenticator { akm, pmk, rsne, counter: 0, anonce: ANONCE, ptk: None }
    }

    fn version(&self) -> u16 {
        match self.akm {
            Akm::Psk => 2,
            Akm::PskSha256 => 3,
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
    /// Table 12-8 / Figure 12-35) padded (12.7.2 j)) and wrapped with the
    /// KEK (RFC 3394).
    fn message3_with(&mut self, rsne: &[u8], counter_step: u64) -> Vec<u8> {
        self.counter += counter_step;
        let ptk = self.ptk.as_ref().unwrap();
        let mut kd = rsne.to_vec();
        kd.extend_from_slice(&[0xdd, 6 + GTK.len() as u8, 0x00, 0x0f, 0xac, 1, 0x01, 0]);
        kd.extend_from_slice(&GTK);
        if !kd.len().is_multiple_of(8) || kd.len() < 16 {
            kd.push(0xdd);
            while !kd.len().is_multiple_of(8) || kd.len() < 16 {
                kd.push(0);
            }
        }
        let mut wrapped = vec![0u8; kd.len() + 8];
        aes_key_wrap(&ptk.kek, &kd, &mut wrapped).unwrap();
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
        Step::Send(f) | Step::SendAndInstall(f, _) => f.as_bytes().to_vec(),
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
    assert_eq!(keys.gtk.key(), &GTK);
    assert_eq!(keys.gtk.key_id, 1);
    assert_eq!(keys.gtk.rsc, [0x10, 0, 0, 0, 0, 0, 0, 0]);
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
    // A group key message (Key Type 0): not this handshake's.
    other.info = KeyInfo::ACK | KeyInfo::MIC | KeyInfo::SECURE | KeyInfo::version(2);
    let n = other.write(&[], &mut buf).unwrap();
    assert_eq!(sta.receive(&buf[..n], &mut r).unwrap_err(), Reject::GroupKeyMessage);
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
