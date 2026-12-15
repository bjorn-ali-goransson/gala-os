//! Protected management frames (802.11w, IEEE 802.11-2020): BIP-CMAC-128
//! (12.5.4) for group-addressed robust management frames, CCMP (12.5.3)
//! for individually addressed ones, the MFPC/MFPR negotiation of the
//! RSNE's capabilities (9.4.2.24.4) and which management frames are
//! robust (the Category values of 9.4.1.11).
//!
//! The expected protected frames are not the standard's published Annex J
//! vectors (not available to this work): they were computed with OpenSSL's
//! AES-CMAC and AES-CCM (Python `cryptography`), an implementation other
//! than the crate's, over the AAD, nonce and MMIE as 12.5.3 and 12.5.4
//! define them. The CMAC itself is checked against RFC 4493's vectors in
//! the crate's unit tests.
// A host test: std and allocation are fine here.
#![allow(clippy::disallowed_methods, clippy::disallowed_macros)]

use wpa::bip::{self, BipError, Mmie};
use wpa::ccmp::{self, CcmpError, ReplayCounters};
use wpa::mfp::{self, MfpError};

fn hex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

const IGTK: [u8; 16] = [
    0x4e, 0xa9, 0x54, 0x3e, 0x09, 0xcf, 0x2b, 0x1e, 0xca, 0x66, 0xff, 0xc5, 0x8b, 0xde, 0xcb, 0xcf,
];

/// A broadcast Deauthentication frame (reason 2) from 02:00:00:00:00:00.
fn deauth() -> Vec<u8> {
    hex("c0000000ffffffffffff0200000000000200000000000000" /* header */)
        .into_iter()
        .chain([0x02, 0x00])
        .collect()
}

/// `deauth()` under BIP-CMAC-128 with Key ID 4, IPN 4.
const DEAUTH_BIP: &str =
    "c0000000ffffffffffff020000000000020000000000000002004c10040004000000000048dfbfa7b8278872";

fn protect(frame: &[u8], key_id: u16, ipn: u64) -> Vec<u8> {
    let mut out = vec![0u8; frame.len() + bip::MMIE_LEN];
    let n = bip::protect(&IGTK, key_id, ipn, frame, &mut out).unwrap();
    out.truncate(n);
    out
}

#[test]
fn bip_aad_masks_retry_power_management_and_more_data() {
    let mut f = deauth();
    assert_eq!(bip::aad(&f).unwrap().to_vec(), hex("c000ffffffffffff020000000000020000000000"));
    // Retry, Power Management, More Data masked; the sequence control
    // and duration are not in the AAD; Protected and Order are kept.
    f[1] |= 0x38;
    f[2] = 0x12;
    f[22] = 0x51;
    f[23] = 0x07;
    assert_eq!(bip::aad(&f).unwrap().to_vec(), hex("c000ffffffffffff020000000000020000000000"));
    f[1] |= 0x40;
    assert_eq!(bip::aad(&f).unwrap()[1], 0x40);
}

#[test]
fn bip_protects_a_broadcast_deauthentication() {
    let p = protect(&deauth(), 4, 4);
    assert_eq!(p, hex(DEAUTH_BIP));
    assert_eq!(bip::mmie(&p).unwrap(), Mmie { key_id: 4, ipn: 4 });
    assert_eq!(bip::verify(&IGTK, &p).unwrap(), Mmie { key_id: 4, ipn: 4 });
}

#[test]
fn bip_verifies_with_the_masked_fields_changed() {
    let mut p = hex(DEAUTH_BIP);
    p[1] |= 0x08; // a retransmission
    p[22] = 0x40; // another sequence number
    p[2] = 0x3a;
    assert!(bip::verify(&IGTK, &p).is_ok());
}

#[test]
fn bip_refuses_a_changed_frame() {
    let good = hex(DEAUTH_BIP);
    // The body, A2, the IPN, the Key ID and the MIC are each covered.
    for at in [24, 10, 30, 28, good.len() - 1] {
        let mut p = good.clone();
        p[at] ^= 1;
        let r = bip::verify(&IGTK, &p);
        assert!(matches!(r, Err(BipError::Mic) | Err(BipError::KeyId(_))), "octet {at}: {r:?}");
    }
    let mut p = good.clone();
    p[0] = 0xa0; // Disassociation: the subtype is in the AAD
    assert_eq!(bip::verify(&IGTK, &p), Err(BipError::Mic));
}

#[test]
fn bip_refuses_frames_that_are_not_its() {
    // Individually addressed: CCMP protects those.
    let mut p = hex(DEAUTH_BIP);
    p[4] = 0x02;
    assert_eq!(bip::verify(&IGTK, &p), Err(BipError::NotGroupAddressed));
    let mut f = deauth();
    f[4] = 0x02;
    assert_eq!(bip::protect(&IGTK, 4, 1, &f, &mut [0u8; 64]), Err(BipError::NotGroupAddressed));
    // A data frame.
    let mut p = hex(DEAUTH_BIP);
    p[0] = 0x08;
    assert_eq!(bip::verify(&IGTK, &p), Err(BipError::NotManagement));
    // No MMIE at the end of the body.
    assert_eq!(bip::verify(&IGTK, &deauth()), Err(BipError::NoMmie));
    let mut p = hex(DEAUTH_BIP);
    p[26] = 0xdd;
    assert_eq!(bip::verify(&IGTK, &p), Err(BipError::NoMmie));
    // A Key ID other than 4 or 5.
    let mut p = hex(DEAUTH_BIP);
    p[28] = 1;
    assert_eq!(bip::verify(&IGTK, &p), Err(BipError::KeyId(1)));
    assert_eq!(bip::protect(&IGTK, 3, 1, &deauth(), &mut [0u8; 64]), Err(BipError::Parameters));
    // An IPN over 48 bits, a buffer too small, a truncated header.
    assert_eq!(
        bip::protect(&IGTK, 4, 1 << 48, &deauth(), &mut [0u8; 64]),
        Err(BipError::Parameters)
    );
    assert_eq!(bip::protect(&IGTK, 4, 1, &deauth(), &mut [0u8; 30]), Err(BipError::Buffer));
    assert_eq!(bip::verify(&IGTK, &deauth()[..20]), Err(BipError::Short));
}

#[test]
fn bip_with_ht_control() {
    // Order set in a management frame: a 4-octet HT Control after the
    // header, not in the AAD, covered as part of what follows A3.
    let mut f = deauth();
    f[1] |= 0x80;
    f.splice(24..24, [1, 2, 3, 4]);
    let p = protect(&f, 5, 9);
    assert_eq!(bip::verify(&IGTK, &p).unwrap(), Mmie { key_id: 5, ipn: 9 });
    assert_eq!(&p[..f.len()], &f[..]);
}

#[test]
fn bip_replay_counter() {
    let igtk = wpa::Igtk::new(4, IGTK, [3, 0, 0, 0, 0, 0]);
    let mut c = igtk.rx_counter();
    assert_eq!(c.last(), 3);
    // The IPN the key came with is taken as used.
    let p3 = protect(&deauth(), 4, 3);
    assert_eq!(bip::verify_checked(&igtk, &mut c, &p3), Err(BipError::Replay { ipn: 3, last: 3 }));
    let p5 = protect(&deauth(), 4, 5);
    assert_eq!(bip::verify_checked(&igtk, &mut c, &p5).unwrap().ipn, 5);
    assert_eq!(c.last(), 5);
    assert_eq!(bip::verify_checked(&igtk, &mut c, &p5), Err(BipError::Replay { ipn: 5, last: 5 }));
    // A forged frame with a large IPN does not move the counter.
    let mut forged = protect(&deauth(), 4, 1000);
    *forged.last_mut().unwrap() ^= 1;
    assert_eq!(bip::verify_checked(&igtk, &mut c, &forged), Err(BipError::Mic));
    assert_eq!(c.last(), 5);
    assert!(bip::verify_checked(&igtk, &mut c, &protect(&deauth(), 4, 6)).is_ok());
    // The MMIE names the other IGTK.
    assert_eq!(
        bip::verify_checked(&igtk, &mut c, &protect(&deauth(), 5, 7)),
        Err(BipError::WrongKey { got: 5, want: 4 })
    );
    assert_eq!(c.last(), 6);
}

/// An SA Query Request (category 8) from the AP 02:..:01 to the STA
/// 02:..:02, sequence number 0x123.
fn sa_query() -> Vec<u8> {
    hex("d0003a0102000000000202000000000102000000000130120800abcd")
}

const SA_QUERY_CCMP: &str =
    "d0403a010200000000020200000000010200000000013012ab89002067452301ac38498654fad7486c9e7808";
const TK: [u8; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
const PN: u64 = 0x0123_4567_89ab;

#[test]
fn ccmp_protects_a_unicast_management_frame() {
    let f = sa_query();
    let mut out = [0u8; 128];
    let n = ccmp::encrypt(&TK, &f[..24], PN, 0, &f[24..], &mut out).unwrap();
    assert_eq!(out[..n].to_vec(), hex(SA_QUERY_CCMP));
    let mut plain = [0u8; 128];
    let d = ccmp::decrypt(&TK, &out[..n], &mut plain).unwrap();
    assert_eq!(d.pn, PN);
    assert_eq!(d.tid, None);
    assert!(d.management);
    assert_eq!(&plain[..d.len], &f[..]);
}

#[test]
fn ccmp_management_aad_keeps_the_subtype() {
    // Retry and another sequence number: still the same frame.
    let mut p = hex(SA_QUERY_CCMP);
    p[1] |= 0x08;
    p[23] = 0x77;
    assert!(ccmp::decrypt(&TK, &p, &mut [0u8; 128]).is_ok());
    // A management subtype is authenticated (12.5.3.3.3 masks it in data
    // frames only): an Action No Ack is another frame.
    let mut p = hex(SA_QUERY_CCMP);
    p[0] = 0xe0;
    assert_eq!(ccmp::decrypt(&TK, &p, &mut [0u8; 128]).unwrap_err(), CcmpError::Mic);
    // The nonce's Management flag: the same octets as a data frame do not
    // decrypt.
    let mut p = hex(SA_QUERY_CCMP);
    p[0] = 0x08;
    assert_eq!(ccmp::decrypt(&TK, &p, &mut [0u8; 128]).unwrap_err(), CcmpError::Mic);
    // A control frame is neither.
    let mut p = hex(SA_QUERY_CCMP);
    p[0] = 0xd4;
    assert_eq!(ccmp::decrypt(&TK, &p, &mut [0u8; 128]).unwrap_err(), CcmpError::FrameType);
}

#[test]
fn ccmp_management_replay_counter_is_its_own() {
    let mut c = ReplayCounters::new();
    let p = hex(SA_QUERY_CCMP);
    let mut out = [0u8; 128];
    assert!(ccmp::decrypt_checked(&TK, &mut c, &p, &mut out).is_ok());
    assert_eq!(c.last_management(), PN);
    assert_eq!(c.last(None), 0);
    assert_eq!(c.last(Some(0)), 0);
    assert_eq!(
        ccmp::decrypt_checked(&TK, &mut c, &p, &mut out).unwrap_err(),
        CcmpError::Replay { pn: PN, last: PN }
    );
    // A data frame's PN below the management counter is still taken.
    let data = hex("0801000002000000000102000000000202000000000110000102");
    let n = ccmp::encrypt(&TK, &data[..24], 7, 0, &data[24..], &mut out).unwrap();
    let mpdu = out[..n].to_vec();
    assert!(ccmp::decrypt_checked(&TK, &mut c, &mpdu, &mut [0u8; 128]).is_ok());
    assert_eq!(c.last(None), 7);
    assert_eq!(c.last_management(), PN);
}

/// An RSNE: version 1, group CCMP, pairwise CCMP, AKM `akm`, the given
/// capabilities, and optionally no PMKIDs and a group management cipher.
fn rsne(akm: u8, caps: u16, group_mgmt: Option<u8>) -> Vec<u8> {
    let mut e = vec![0x30, 0, 1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, 4, 1, 0];
    e.extend([0x00, 0x0f, 0xac, akm]);
    e.extend(caps.to_le_bytes());
    if let Some(s) = group_mgmt {
        e.extend([0, 0, 0x00, 0x0f, 0xac, s]);
    }
    e[1] = e.len() as u8 - 2;
    e
}

#[test]
fn mfp_negotiation() {
    let none = rsne(2, 0, None);
    let capable = rsne(6, mfp::MFPC, None);
    let required = rsne(6, mfp::MFPC | mfp::MFPR, None);
    let cmac = rsne(6, mfp::MFPC, Some(6));
    assert_eq!(mfp::negotiate(&none, &none), Ok(false));
    assert_eq!(mfp::negotiate(&capable, &none), Ok(false));
    assert_eq!(mfp::negotiate(&none, &capable), Ok(false));
    assert_eq!(mfp::negotiate(&capable, &capable), Ok(true));
    assert_eq!(mfp::negotiate(&required, &capable), Ok(true));
    assert_eq!(mfp::negotiate(&capable, &required), Ok(true));
    assert_eq!(mfp::negotiate(&capable, &cmac), Ok(true));
    assert_eq!(mfp::negotiate(&cmac, &cmac), Ok(true));
    // One side requires it, the other is not capable.
    assert_eq!(mfp::negotiate(&required, &none), Err(MfpError::PeerNotCapable));
    assert_eq!(mfp::negotiate(&none, &required), Err(MfpError::PeerRequires));
    // MFPR without MFPC is not a valid setting.
    let bad = rsne(6, mfp::MFPR, None);
    assert_eq!(mfp::negotiate(&bad, &capable), Err(MfpError::RequiredNotCapable));
    assert_eq!(mfp::negotiate(&capable, &bad), Err(MfpError::RequiredNotCapable));
    // BIP-GMAC-256 (00-0F-AC:12) is not BIP-CMAC-128.
    let gmac = rsne(6, mfp::MFPC, Some(12));
    assert_eq!(mfp::negotiate(&capable, &gmac), Err(MfpError::GroupManagementCipher));
    assert_eq!(mfp::negotiate(&gmac, &capable), Err(MfpError::GroupManagementCipher));
    // Not negotiated: the group management cipher does not matter.
    assert_eq!(mfp::negotiate(&none, &gmac), Ok(false));
    assert_eq!(mfp::negotiate(&[0x30, 1, 1], &capable), Err(MfpError::Rsne));
}

#[test]
fn robust_management_frames() {
    let mut f = deauth();
    assert!(mfp::is_robust(&f)); // Deauthentication
    f[0] = 0xa0;
    assert!(mfp::is_robust(&f)); // Disassociation
    for (fc, robust) in [(0x00, false), (0x10, false), (0x80, false), (0xb0, false), (0x40, false)]
    {
        f[0] = fc;
        assert_eq!(mfp::is_robust(&f), robust, "subtype {fc:#x}");
    }
    // Action and Action No Ack: by category.
    let mut a = sa_query();
    assert!(mfp::is_robust(&a)); // SA Query
    for (cat, robust) in [
        (0, true),
        (1, true),
        (3, true),
        (4, false), // Public
        (5, true),
        (7, false), // HT
        (9, true),
        (10, true),
        (11, false), // Unprotected WNM
        (12, false), // TDLS
        (15, false), // Self-protected
        (21, false), // VHT
        (126, true),
        (127, false),
    ] {
        a[24] = cat;
        assert_eq!(mfp::is_robust(&a), robust, "category {cat}");
        a[0] = 0xe0;
        assert_eq!(mfp::is_robust(&a), robust, "no ack, category {cat}");
        a[0] = 0xd0;
    }
    // A data frame, and a frame too short to tell.
    a[0] = 0x08;
    assert!(!mfp::is_robust(&a));
    assert!(!mfp::is_robust(&sa_query()[..24]));
}
