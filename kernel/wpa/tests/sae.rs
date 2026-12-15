//! SAE end to end: an AP scripted from IEEE 802.11-2020 12.4 (its
//! Authentication frames written and parsed here, octet by octet, from
//! 12.4.7 and 9.3.3.12; its keys from the crate's group arithmetic)
//! against the crate's station-side state machine. Both must come out with
//! the same PMK and PMKID, the PMK must run the 4-way handshake under AKM
//! 00-0F-AC:8, and each way a peer's frame can be wrong must be refused
//! with its own reason.
// A host test: std and allocation are fine here.
#![allow(clippy::disallowed_methods, clippy::disallowed_macros)]

use p256::elliptic_curve::sec1::{FromEncodedPoint, ToEncodedPoint};
use p256::{AffinePoint, EncodedPoint, ProjectivePoint, Scalar};
use wpa::eapol::{self, KeyFrame, MAX_FRAME};
use wpa::sae::{
    Commit, GROUP_P256, MAX_SYNC, PeerCommit, Pt, Pwe, PweMethod, Sae, SaeError, SaeKeys,
    SaeReject, SaeState, SaeStep, status,
};
use wpa::{Akm, Config, KeyInfo, Pmk, Ptk, Step, Supplicant};

const STA: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x02];
const AP: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
const SSID: &[u8] = b"gala";
const PASSWORD: &[u8] = b"correct horse battery";

/// A deterministic random source (the tests need repeatable runs, not
/// randomness): a counter spread over the 32 octets.
fn rng(seed: u8) -> impl FnMut(&mut [u8; 32]) {
    let mut n = seed;
    move |b: &mut [u8; 32]| {
        for (i, x) in b.iter_mut().enumerate() {
            n = n.wrapping_mul(29).wrapping_add(i as u8 ^ 0x5b);
            *x = n;
        }
    }
}

fn pwe(method: PweMethod, password: &[u8], me: &[u8; 6], peer: &[u8; 6]) -> Pwe {
    match method {
        PweMethod::HashToElement => Pwe::from_pt(&Pt::derive(SSID, password, None), me, peer),
        PweMethod::HuntingAndPecking => Pwe::hunting_and_pecking(password, None, me, peer).unwrap(),
    }
}

fn le16(b: &[u8]) -> u16 {
    u16::from_le_bytes([b[0], b[1]])
}

/// The AP: 12.4.8.6 from the responder's side.
struct Ap {
    method: PweMethod,
    pwe: Pwe,
    commit: Commit,
    /// The token it asks for before taking a commit (12.4.6), if any.
    token: Option<Vec<u8>>,
    keys: Option<SaeKeys>,
    peer: Option<PeerCommit>,
    sc: u16,
}

impl Ap {
    fn new(method: PweMethod, password: &[u8]) -> Ap {
        let pwe = pwe(method, password, &AP, &STA);
        let commit = Commit::new(&pwe, &mut rng(0x91)).unwrap();
        Ap { method, pwe, commit, token: None, keys: None, peer: None, sc: 0 }
    }

    fn commit_status(&self) -> u16 {
        match self.method {
            PweMethod::HashToElement => status::SAE_HASH_TO_ELEMENT,
            PweMethod::HuntingAndPecking => status::SUCCESS,
        }
    }

    /// The Authentication frame body's fixed fields (9.3.3.12): algorithm
    /// 3 (SAE), the transaction sequence number, the status code.
    fn header(seq: u16, status: u16) -> Vec<u8> {
        let mut f = Vec::new();
        f.extend_from_slice(&3u16.to_le_bytes());
        f.extend_from_slice(&seq.to_le_bytes());
        f.extend_from_slice(&status.to_le_bytes());
        f
    }

    /// Status 76 with the token (12.4.7.4): after the group, bare with
    /// hunting-and-pecking, in an Anti-Clogging Token Container element
    /// (Element ID 255, extension 93) with hash-to-element.
    fn token_request(&self, token: &[u8]) -> Vec<u8> {
        let mut f = Ap::header(1, status::ANTI_CLOGGING_TOKEN_REQUIRED);
        f.extend_from_slice(&GROUP_P256.to_le_bytes());
        match self.method {
            PweMethod::HashToElement => {
                f.extend_from_slice(&[255, token.len() as u8 + 1, 93]);
                f.extend_from_slice(token);
            }
            PweMethod::HuntingAndPecking => f.extend_from_slice(token),
        }
        f
    }

    fn own_commit(&self) -> Vec<u8> {
        let mut f = Ap::header(1, self.commit_status());
        f.extend_from_slice(&GROUP_P256.to_le_bytes());
        f.extend_from_slice(&self.commit.scalar_bytes());
        f.extend_from_slice(&self.commit.element_bytes());
        f
    }

    fn own_confirm(&mut self) -> Vec<u8> {
        self.sc += 1;
        let keys = self.keys.as_ref().unwrap();
        let c = keys.confirm(self.sc, &self.commit, self.peer.as_ref().unwrap());
        let mut f = Ap::header(2, status::SUCCESS);
        f.extend_from_slice(&self.sc.to_le_bytes());
        f.extend_from_slice(&c);
        f
    }

    /// Takes the station's commit: either asks for a token, or answers
    /// with its own commit and confirm.
    fn take_commit(&mut self, body: &[u8]) -> Result<Vec<Vec<u8>>, &'static str> {
        if le16(&body[0..]) != 3 || le16(&body[2..]) != 1 {
            return Err("not a commit");
        }
        if le16(&body[4..]) != self.commit_status() {
            return Err("status");
        }
        if le16(&body[6..]) != GROUP_P256 {
            return Err("group");
        }
        let mut rest = &body[8..];
        let mut token_seen: Option<Vec<u8>> = None;
        // Hunting-and-pecking's token is bare, before the scalar: the
        // frame's length says whether one is there (no element follows).
        if self.method == PweMethod::HuntingAndPecking
            && let Some(t) = &self.token
            && rest.len() == t.len() + 96
        {
            token_seen = Some(rest[..t.len()].to_vec());
            rest = &rest[t.len()..];
        }
        if rest.len() < 96 {
            return Err("short");
        }
        let (scalar, element) = (&rest[..32], &rest[32..96]);
        let mut elems = &rest[96..];
        while elems.len() >= 2 {
            let len = elems[1] as usize;
            let e = &elems[..2 + len];
            if e[0] == 255 && e[2] == 93 {
                token_seen = Some(e[3..].to_vec());
            }
            elems = &elems[2 + len..];
        }
        if let Some(t) = &self.token
            && token_seen.as_ref() != Some(t)
        {
            return Ok(vec![self.token_request(t)]);
        }
        let peer = PeerCommit::parse(scalar, element).map_err(|_| "peer commit")?;
        let keys = self.commit.derive(&self.pwe, &peer).map_err(|_| "derive")?;
        self.keys = Some(keys);
        self.peer = Some(peer);
        Ok(vec![self.own_commit(), self.own_confirm()])
    }

    /// Checks the station's confirm (12.4.5.5).
    fn take_confirm(&self, body: &[u8]) -> Result<(), &'static str> {
        if le16(&body[0..]) != 3 || le16(&body[2..]) != 2 || le16(&body[4..]) != 0 {
            return Err("not a confirm");
        }
        if body.len() != 6 + 2 + 32 {
            return Err("length");
        }
        let sc = le16(&body[6..]);
        let ok = self.keys.as_ref().unwrap().verify(
            sc,
            &body[8..],
            &self.commit,
            self.peer.as_ref().unwrap(),
        );
        if ok { Ok(()) } else { Err("confirm") }
    }
}

fn sent(step: SaeStep) -> Vec<u8> {
    match step {
        SaeStep::Send(f) => f.as_bytes().to_vec(),
        SaeStep::Accept(_) => panic!("accepted, not sent"),
    }
}

/// Runs SAE to the end; gives the station's PMK and PMKID and the AP's.
fn run(method: PweMethod, token: Option<&[u8]>) -> (SaeKeys, Ap) {
    let mut ap = Ap::new(method, PASSWORD);
    ap.token = token.map(<[u8]>::to_vec);
    let mut sta = Sae::new(pwe(method, PASSWORD, &STA, &AP), method);
    assert_eq!(sta.state(), SaeState::Nothing);
    let mut r = rng(0x17);
    let commit = sta.start(&mut r).unwrap();
    assert_eq!(sta.state(), SaeState::Committed);
    let mut replies = ap.take_commit(commit.as_bytes()).unwrap();
    if token.is_some() {
        assert_eq!(replies.len(), 1, "a token request");
        let again = sent(sta.receive(&replies[0]).unwrap());
        assert_eq!(sta.state(), SaeState::Committed);
        replies = ap.take_commit(&again).unwrap();
    }
    assert_eq!(replies.len(), 2, "commit and confirm");
    let confirm = sent(sta.receive(&replies[0]).unwrap());
    assert_eq!(sta.state(), SaeState::Confirmed);
    ap.take_confirm(&confirm).unwrap();
    let SaeStep::Accept(keys) = sta.receive(&replies[1]).unwrap() else { panic!("not accepted") };
    assert_eq!(sta.state(), SaeState::Accepted);
    (keys, ap)
}

#[test]
fn sae_hash_to_element() {
    let (keys, ap) = run(PweMethod::HashToElement, None);
    let theirs = ap.keys.as_ref().unwrap();
    assert_eq!(keys.pmk, theirs.pmk);
    assert_eq!(keys.pmkid, theirs.pmkid);
}

#[test]
fn sae_hunting_and_pecking() {
    let (keys, ap) = run(PweMethod::HuntingAndPecking, None);
    let theirs = ap.keys.as_ref().unwrap();
    assert_eq!(keys.pmk, theirs.pmk);
    assert_eq!(keys.pmkid, theirs.pmkid);
}

#[test]
fn both_ends_derive_the_same_pwe() {
    for method in [PweMethod::HashToElement, PweMethod::HuntingAndPecking] {
        let a = pwe(method, PASSWORD, &STA, &AP);
        let b = pwe(method, PASSWORD, &AP, &STA);
        assert_eq!(a.to_bytes(), b.to_bytes());
        let c = pwe(method, b"another password", &STA, &AP);
        assert_ne!(a.to_bytes(), c.to_bytes());
    }
    // The methods give different elements for the same password.
    assert_ne!(
        pwe(PweMethod::HashToElement, PASSWORD, &STA, &AP).to_bytes(),
        pwe(PweMethod::HuntingAndPecking, PASSWORD, &STA, &AP).to_bytes()
    );
}

#[test]
fn anti_clogging_token() {
    for method in [PweMethod::HashToElement, PweMethod::HuntingAndPecking] {
        let (keys, ap) = run(method, Some(b"a token from the AP"));
        assert_eq!(keys.pmk, ap.keys.as_ref().unwrap().pmk);
    }
}

#[test]
fn too_many_token_requests() {
    let method = PweMethod::HashToElement;
    let ap = Ap::new(method, PASSWORD);
    let mut sta = Sae::new(pwe(method, PASSWORD, &STA, &AP), method);
    sta.start(&mut rng(1)).unwrap();
    let req = ap.token_request(b"token");
    for _ in 0..MAX_SYNC {
        sent(sta.receive(&req).unwrap());
    }
    assert_eq!(sta.receive(&req).unwrap_err(), SaeReject::TooManyRetries);
}

/// The station's frames retransmitted on its timer (12.4.8.6): the commit
/// while Committed, the confirm with the next send-confirm while
/// Confirmed; at most [`MAX_SYNC`] times.
#[test]
fn retransmissions() {
    let method = PweMethod::HashToElement;
    let mut ap = Ap::new(method, PASSWORD);
    let mut sta = Sae::new(pwe(method, PASSWORD, &STA, &AP), method);
    assert_eq!(sta.retransmit().unwrap_err(), SaeError::State);
    let first = sta.start(&mut rng(2)).unwrap();
    let again = sta.retransmit().unwrap();
    assert_eq!(first.as_bytes(), again.as_bytes());
    let replies = ap.take_commit(again.as_bytes()).unwrap();
    let c1 = sent(sta.receive(&replies[0]).unwrap());
    assert_eq!(le16(&c1[6..]), 1);
    let c2 = sta.retransmit().unwrap();
    assert_eq!(le16(&c2.as_bytes()[6..]), 2);
    ap.take_confirm(c2.as_bytes()).unwrap();
    // The AP's commit again: the confirm again, the next counter.
    let c3 = sent(sta.receive(&replies[0]).unwrap());
    assert_eq!(le16(&c3[6..]), 3);
    ap.take_confirm(&c3).unwrap();
    for _ in 3..MAX_SYNC {
        sta.retransmit().unwrap();
    }
    assert_eq!(sta.retransmit().unwrap_err(), SaeError::TooManyRetries);
    // Still able to accept the AP's confirm.
    assert!(matches!(sta.receive(&replies[1]), Ok(SaeStep::Accept(_))));
}

#[test]
fn wrong_password() {
    let method = PweMethod::HashToElement;
    let mut ap = Ap::new(method, b"not the password");
    let mut sta = Sae::new(pwe(method, PASSWORD, &STA, &AP), method);
    let commit = sta.start(&mut rng(3)).unwrap();
    let replies = ap.take_commit(commit.as_bytes()).unwrap();
    let confirm = sent(sta.receive(&replies[0]).unwrap());
    assert_eq!(ap.take_confirm(&confirm), Err("confirm"));
    assert_eq!(sta.receive(&replies[1]).unwrap_err(), SaeReject::ConfirmMismatch);
    // A refused confirm changes nothing.
    assert_eq!(sta.state(), SaeState::Confirmed);
}

/// The station, committed, against a commit frame `edit` changes.
fn refuse_commit(edit: impl FnOnce(&mut Vec<u8>, &Pwe)) -> SaeReject {
    let method = PweMethod::HashToElement;
    let mut ap = Ap::new(method, PASSWORD);
    let pwe_sta = pwe(method, PASSWORD, &STA, &AP);
    let mut sta = Sae::new(pwe_sta.clone(), method);
    let commit = sta.start(&mut rng(4)).unwrap();
    let mut reply = ap.take_commit(commit.as_bytes()).unwrap().remove(0);
    edit(&mut reply, &pwe_sta);
    let err = sta.receive(&reply).unwrap_err();
    assert_eq!(sta.state(), SaeState::Committed, "{err:?} changed the state");
    err
}

const N: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
];
const P: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
];

#[test]
fn refuse_scalar_out_of_range() {
    let mut one = [0u8; 32];
    one[31] = 1;
    let mut over = N;
    over[31] += 1;
    for bad in [[0u8; 32], one, N, over, [0xff; 32]] {
        let err = refuse_commit(|f, _| f[8..40].copy_from_slice(&bad));
        assert_eq!(err, SaeReject::ScalarRange);
    }
}

#[test]
fn refuse_bad_elements() {
    // Not on the curve.
    let err = refuse_commit(|f, _| f[103] ^= 1);
    assert_eq!(err, SaeReject::ElementInvalid);
    // A coordinate not below p.
    let err = refuse_commit(|f, _| f[40..72].copy_from_slice(&P));
    assert_eq!(err, SaeReject::ElementInvalid);
    // The identity (encoded as zeros: it has no x and y).
    let err = refuse_commit(|f, _| f[40..104].fill(0));
    assert_eq!(err, SaeReject::ElementIdentity);
}

/// A commit whose element is -(scalar * PWE) makes K the identity
/// (12.4.5.4): refused, whatever the station's private value.
#[test]
fn refuse_identity_k() {
    let err = refuse_commit(|f, pwe| {
        let mut two = [0u8; 32];
        two[31] = 2;
        let pwe = pwe.to_bytes();
        let ep = EncodedPoint::from_untagged_bytes((&pwe[..]).into());
        let point = ProjectivePoint::from(AffinePoint::from_encoded_point(&ep).unwrap());
        let e = -(point * Scalar::from(2u64));
        let enc = e.to_affine().to_encoded_point(false);
        f[8..40].copy_from_slice(&two);
        f[40..104].copy_from_slice(&enc.as_bytes()[1..]);
    });
    assert_eq!(err, SaeReject::IdentityKey);
}

/// The station's own commit sent back (12.4.8.6.4: a reflection).
#[test]
fn refuse_reflection() {
    let method = PweMethod::HashToElement;
    let mut sta = Sae::new(pwe(method, PASSWORD, &STA, &AP), method);
    let commit = sta.start(&mut rng(5)).unwrap();
    assert_eq!(sta.receive(commit.as_bytes()).unwrap_err(), SaeReject::Reflection);
    assert_eq!(sta.state(), SaeState::Committed);
}

#[test]
fn refuse_frame_fields() {
    // Another group.
    assert_eq!(refuse_commit(|f, _| f[6] = 20), SaeReject::Group(20));
    // Another algorithm (Open System).
    assert_eq!(refuse_commit(|f, _| f[0] = 0), SaeReject::Algorithm(0));
    // Transaction sequence 3.
    assert_eq!(refuse_commit(|f, _| f[2] = 3), SaeReject::Transaction(3));
    // Hunting-and-pecking's status where hash-to-element was used.
    assert_eq!(
        refuse_commit(|f, _| f[4..6].copy_from_slice(&0u16.to_le_bytes())),
        SaeReject::MethodMismatch { got: 0, want: status::SAE_HASH_TO_ELEMENT }
    );
    // The AP does not support the group.
    // (12.4.7.4: status 77 carries the group alone.)
    assert_eq!(
        refuse_commit(|f, _| {
            f.truncate(8);
            f[4..6].copy_from_slice(&77u16.to_le_bytes());
        }),
        SaeReject::GroupRefused
    );
    // Any other failure status.
    assert_eq!(
        refuse_commit(|f, _| f[4..6].copy_from_slice(&1u16.to_le_bytes())),
        SaeReject::Status(1)
    );
    // Too short, and an element running past the frame.
    assert_eq!(refuse_commit(|f, _| f.truncate(50)), SaeReject::Malformed);
    assert_eq!(refuse_commit(|f, _| f.extend_from_slice(&[59, 5, 1])), SaeReject::Malformed);
}

#[test]
fn refuse_out_of_order() {
    let method = PweMethod::HashToElement;
    let mut ap = Ap::new(method, PASSWORD);
    let mut sta = Sae::new(pwe(method, PASSWORD, &STA, &AP), method);
    // Nothing started: a commit is unexpected.
    assert_eq!(sta.receive(&ap.own_commit()).unwrap_err(), SaeReject::Unexpected);
    let commit = sta.start(&mut rng(6)).unwrap();
    assert_eq!(sta.start(&mut rng(6)).unwrap_err(), SaeError::State);
    let replies = ap.take_commit(commit.as_bytes()).unwrap();
    // A confirm before the AP's commit.
    assert_eq!(sta.receive(&replies[1]).unwrap_err(), SaeReject::Unexpected);
    sent(sta.receive(&replies[0]).unwrap());
    // A token request once committed to the AP's commit.
    assert_eq!(sta.receive(&ap.token_request(b"t")).unwrap_err(), SaeReject::Unexpected);
    // A confirm of the wrong length.
    let mut long = replies[1].clone();
    long.push(0);
    assert_eq!(sta.receive(&long).unwrap_err(), SaeReject::Malformed);
    // A different commit from the AP once confirmed.
    let mut other = replies[0].clone();
    other[39] ^= 1;
    assert_eq!(sta.receive(&other).unwrap_err(), SaeReject::Unexpected);
    assert!(matches!(sta.receive(&replies[1]), Ok(SaeStep::Accept(_))));
    // Accepted: nothing more is taken.
    assert_eq!(sta.receive(&replies[1]).unwrap_err(), SaeReject::Unexpected);
}

#[test]
fn refuse_token_requests() {
    let method = PweMethod::HashToElement;
    let mut sta = Sae::new(pwe(method, PASSWORD, &STA, &AP), method);
    sta.start(&mut rng(7)).unwrap();
    // Status 76 with an empty token, or none at all.
    let mut empty = Ap::header(1, status::ANTI_CLOGGING_TOKEN_REQUIRED);
    empty.extend_from_slice(&GROUP_P256.to_le_bytes());
    assert_eq!(sta.receive(&empty).unwrap_err(), SaeReject::Malformed);
    // The token not in its container (hash-to-element).
    let mut bare = empty.clone();
    bare.extend_from_slice(b"token");
    assert_eq!(sta.receive(&bare).unwrap_err(), SaeReject::Malformed);
    // A container whose length runs past the frame.
    let mut f = empty.clone();
    f.extend_from_slice(&[255, 50, 93]);
    f.extend_from_slice(b"token");
    assert_eq!(sta.receive(&f).unwrap_err(), SaeReject::Malformed);
    // A token longer than the station keeps (hunting-and-pecking's bare
    // token has no element length to bound it).
    let long = vec![0x42u8; wpa::sae::MAX_TOKEN + 1];
    let mut hp = Sae::new(
        pwe(PweMethod::HuntingAndPecking, PASSWORD, &STA, &AP),
        PweMethod::HuntingAndPecking,
    );
    hp.start(&mut rng(8)).unwrap();
    let mut f = empty.clone();
    f.extend_from_slice(&long);
    assert_eq!(hp.receive(&f).unwrap_err(), SaeReject::TokenTooLong);
}

/// A random source that only gives zeros: no private value can come of
/// it, and the station says so instead of looping.
#[test]
fn broken_random_source() {
    let method = PweMethod::HashToElement;
    let mut sta = Sae::new(pwe(method, PASSWORD, &STA, &AP), method);
    let err = sta.start(&mut |b: &mut [u8; 32]| b.fill(0)).unwrap_err();
    assert_eq!(err, SaeError::Random);
    assert_eq!(sta.state(), SaeState::Nothing);
}

/// SAE's PMK runs the 4-way handshake under AKM 00-0F-AC:8: KDF-SHA256
/// for the PTK, AES-128-CMAC for the MIC, Key Descriptor Version 0
/// (12.7.2 b) 1)). The authenticator's messages 1 and 3 are written here.
#[test]
fn sae_pmk_runs_the_4way_handshake() {
    const RSNE_SAE: [u8; 22] = [
        0x30, 20, 1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, 8,
        0xc0, 0,
    ];
    const GTK: [u8; 16] = *b"group-key-16byte";
    let (keys, ap) = run(PweMethod::HashToElement, None);
    let ap_pmk: Pmk = ap.keys.as_ref().unwrap().pmk.clone();
    assert_eq!(Akm::Sae.suite_type(), 8);
    assert_eq!(Akm::Sae.descriptor_version(), 0);
    let mut sta = Supplicant::new(&Config {
        pmk: keys.pmk.clone(),
        akm: Akm::Sae,
        aa: AP,
        spa: STA,
        ap_rsne: &RSNE_SAE,
        own_rsne: &RSNE_SAE,
    })
    .unwrap();
    let anonce = [0x3c; 32];
    let mut m1 = KeyFrame::new(2, KeyInfo::PAIRWISE | KeyInfo::ACK | KeyInfo::version(0));
    m1.key_length = 16;
    m1.replay_counter = 1;
    m1.nonce = anonce;
    let mut buf = [0u8; MAX_FRAME];
    let n = m1.write(&[], &mut buf).unwrap();
    let Step::Send(m2) = sta.receive(&buf[..n], &mut |b| b.fill(0x77)).unwrap() else {
        panic!("no message 2")
    };
    let (k2, _) = KeyFrame::parse(m2.as_bytes()).unwrap();
    assert_eq!(k2.info.version_bits(), 0);
    let ptk = Ptk::derive(Akm::Sae, &ap_pmk, &AP, &STA, &anonce, &k2.nonce);
    assert!(eapol::check_mic(Akm::Sae, &ptk.kck, m2.as_bytes()));
    // Under PSK-SHA256 the same inputs give the same PTK (both
    // KDF-SHA256-384), but under PSK (PRF-384) another.
    assert_eq!(Ptk::derive(Akm::PskSha256, &ap_pmk, &AP, &STA, &anonce, &k2.nonce), ptk);
    assert_ne!(Ptk::derive(Akm::Psk, &ap_pmk, &AP, &STA, &anonce, &k2.nonce), ptk);

    let mut kd = RSNE_SAE.to_vec();
    kd.extend_from_slice(&[0xdd, 6 + GTK.len() as u8, 0x00, 0x0f, 0xac, 1, 0x01, 0]);
    kd.extend_from_slice(&GTK);
    // The RSNE sets MFPC and MFPR (WPA3-Personal runs with protected
    // management frames): message 3 carries the IGTK KDE (Key ID 4, IPN
    // 1).
    kd.extend_from_slice(&[0xdd, 28, 0x00, 0x0f, 0xac, 9, 4, 0, 1, 0, 0, 0, 0, 0]);
    kd.extend_from_slice(b"integrity-key-16");
    kd.push(0xdd);
    while !kd.len().is_multiple_of(8) {
        kd.push(0);
    }
    let mut wrapped = vec![0u8; kd.len() + 8];
    wpa::crypto::aes_key_wrap(&ptk.kek, &kd, &mut wrapped).unwrap();
    let mut m3 = KeyFrame::new(
        2,
        KeyInfo::PAIRWISE
            | KeyInfo::INSTALL
            | KeyInfo::ACK
            | KeyInfo::MIC
            | KeyInfo::SECURE
            | KeyInfo::ENCRYPTED_KEY_DATA
            | KeyInfo::version(0),
    );
    m3.key_length = 16;
    m3.replay_counter = 2;
    m3.nonce = anonce;
    let n = m3.write(&wrapped, &mut buf).unwrap();
    eapol::set_mic(Akm::Sae, &ptk.kck, &mut buf[..n]);
    let Step::SendAndInstall(m4, installed) = sta.receive(&buf[..n], &mut |b| b.fill(0)).unwrap()
    else {
        panic!("not installed")
    };
    assert!(eapol::check_mic(Akm::Sae, &ptk.kck, m4.as_bytes()));
    assert_eq!(installed.ptk, ptk);
    assert_eq!(installed.gtk.as_ref().expect("a first handshake hands over its GTK").key(), &GTK);
    let igtk = installed.igtk.as_ref().expect("MFP negotiated: the IGTK handed over");
    assert_eq!((igtk.key(), igtk.key_id), (b"integrity-key-16", 4));
}
