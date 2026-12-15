//! The published test vectors. Each says where it comes from; none is
//! made up or produced by this crate.

use crate::crypto::*;
use crate::*;

fn hex<const N: usize>(s: &str) -> [u8; N] {
    let s: std::string::String = s.chars().filter(|c| !c.is_whitespace()).collect();
    assert_eq!(s.len(), 2 * N, "{s}");
    let mut out = [0u8; N];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
    }
    out
}

// ---- RFC 6070: PBKDF2-HMAC-SHA1 (section 2). Test 4 (16777216
// iterations) is left out for its run time. ----

#[test]
fn rfc6070_pbkdf2() {
    let cases: [(&[u8], &[u8], u32, &str); 5] = [
        (b"password", b"salt", 1, "0c60c80f961f0e71f3a9b524af6012062fe037a6"),
        (b"password", b"salt", 2, "ea6c014dc72d6f8ccd1ed92ace1d41f0d8de8957"),
        (b"password", b"salt", 4096, "4b007901b765489abead49d926f721d065a429c1"),
        (
            b"passwordPASSWORDpassword",
            b"saltSALTsaltSALTsaltSALTsaltSALTsalt",
            4096,
            "3d2eec4fe41c849b80c8d83662c0e44a8b291a964cf2f07038",
        ),
        (b"pass\0word", b"sa\0lt", 4096, "56fa6aa75548099dcc37d7f03425e0c3"),
    ];
    for (p, s, c, want) in cases {
        let mut out = [0u8; 25];
        let out = &mut out[..want.len() / 2];
        pbkdf2_hmac_sha1(p, s, c, out);
        let mut w = [0u8; 25];
        for (i, b) in w[..out.len()].iter_mut().enumerate() {
            *b = u8::from_str_radix(&want[2 * i..2 * i + 2], 16).unwrap();
        }
        assert_eq!(out, &w[..out.len()], "{c} iterations");
    }
}

// ---- IEEE 802.11-2020 Annex J.4.2: the pass-phrase to PSK mapping. ----

#[test]
fn ieee80211_j4_psk() {
    let cases: [(&[u8], &[u8], &str); 3] = [
        (b"password", b"IEEE", "f42c6fc52df0ebef9ebb4b90b38a5f90 2e83fe1b135a70e23aed762e9710a12e"),
        (
            b"ThisIsAPassword",
            b"ThisIsASSID",
            "0dc0d6eb90555ed6419756b9a15ec3e3 209b63df707dd508d14581f8982721af",
        ),
        (
            b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            b"ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ",
            "becb93866bb8c3832cb777c2f559807c 8c59afcb6eae734885001300a981cc62",
        ),
    ];
    for (pass, ssid, want) in cases {
        let pmk = Pmk::from_passphrase(pass, ssid).unwrap();
        assert_eq!(pmk.0, hex::<32>(want));
    }
}

#[test]
fn passphrase_limits() {
    // 12.4.7.2 / Annex J.4.1: 8 to 63 printable ASCII characters; an SSID
    // of 1 to 32 octets.
    assert_eq!(Pmk::from_passphrase(b"1234567", b"x"), Err(PskError::PassphraseLength));
    assert_eq!(Pmk::from_passphrase(&[b'a'; 64], b"x"), Err(PskError::PassphraseLength));
    assert_eq!(Pmk::from_passphrase(b"12345678\x7f", b"x"), Err(PskError::PassphraseCharacter));
    assert_eq!(Pmk::from_passphrase(b"12345678", b""), Err(PskError::SsidLength));
    assert_eq!(Pmk::from_passphrase(b"12345678", &[0; 33]), Err(PskError::SsidLength));
    assert!(Pmk::from_passphrase(&[b'~'; 63], &[0; 32]).is_ok());
}

// ---- IEEE 802.11-2020 Annex J.3: the PRF (12.7.1.2) test vectors. ----

#[test]
fn ieee80211_j3_prf() {
    let mut out = [0u8; 64];
    prf_sha1(&[0x0b; 20], b"prefix", b"Hi There", &mut out[..24]);
    assert_eq!(out[..24], hex::<24>("bcd4c650b30b9684951829e0d75f9d54b862175ed9f00606"));
    prf_sha1(b"Jefe", b"prefix-2", b"what do ya want for nothing?", &mut out[..32]);
    assert_eq!(
        out[..32],
        hex::<32>("47c4908e30c947521ad20be9053450ecbea23d3aa604b77326d8b3825ff7475c")
    );
    prf_sha1(
        &[0xaa; 80],
        b"prefix-3",
        b"Test Using Larger Than Block-Size Key - Hash Key First",
        &mut out[..48],
    );
    assert_eq!(
        out[..48],
        hex::<48>(
            "0ab6c33ccf70d0d736f4b04c8a7373255511abc5073713163bd0b8c9eeb7e195\
             6fa066820a73ddee3f6d3bd407e0682a"
        )
    );
    prf_sha1(&[0x0b; 20], b"prefix-4", b"Hi There Again", &mut out);
    assert_eq!(
        out,
        hex::<64>(
            "248cfbc532ab38ffa483c8a2e40bf170eb542a2e0916d7bf6d97da2c4c5ca877\
             736c53a65b03fa4b3745ce7613f6ad68e0e4a798b7cf691c96176fd634a59a49"
        )
    );
}

// ---- RFC 3394 section 4: AES key wrap. ----

const KEK: &str = "000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F";
const KEY_DATA: &str = "00112233445566778899AABBCCDDEEFF000102030405060708090A0B0C0D0E0F";

#[test]
fn rfc3394_key_wrap() {
    let kek = hex::<32>(KEK);
    let data = hex::<32>(KEY_DATA);
    let cases: [(usize, usize, &str); 6] = [
        (16, 16, "1FA68B0A8112B447AEF34BD8FB5A7B829D3E862371D2CFE5"),
        (24, 16, "96778B25AE6CA435F92B5B97C050AED2468AB8A17AD84E5D"),
        (32, 16, "64E8C3F9CE0F5BA263E9777905818A2A93C8191E7D6E8AE7"),
        (24, 24, "031D33264E15D33268F24EC260743EDCE1C6C7DDEE725A936BA814915C6762D2"),
        (32, 24, "A8F9BC1612C68B3FF6E6F4FBE30E71E4769C8B80A32CB8958CD5D17D6B254DA1"),
        (
            32,
            32,
            "28C9F404C4B810F4CBCCB35CFB87F8263F5786E2D80ED326CBC7F0E71A99F43BFB988B9B7A02DD21",
        ),
    ];
    for (kek_len, data_len, want) in cases {
        let want = &hex::<40>(&std::format!("{want:0<80}"))[..data_len + 8];
        let mut wrapped = [0u8; 40];
        aes_key_wrap(&kek[..kek_len], &data[..data_len], &mut wrapped[..data_len + 8]).unwrap();
        assert_eq!(&wrapped[..data_len + 8], want, "KEK {kek_len}, data {data_len}");
        let mut plain = [0u8; 32];
        aes_key_unwrap(&kek[..kek_len], want, &mut plain[..data_len]).unwrap();
        assert_eq!(plain[..data_len], data[..data_len]);
        // The integrity check (RFC 3394 2.2.3): one bit changed anywhere
        // is refused.
        let mut bad = [0u8; 40];
        bad[..data_len + 8].copy_from_slice(want);
        bad[data_len + 7] ^= 1;
        assert_eq!(
            aes_key_unwrap(&kek[..kek_len], &bad[..data_len + 8], &mut plain[..data_len]),
            Err(WrapError::Integrity)
        );
    }
    let mut out = [0u8; 16];
    assert_eq!(aes_key_wrap(&kek[..16], &data[..12], &mut out), Err(WrapError::Length));
    assert_eq!(aes_key_wrap(&kek[..15], &data[..16], &mut [0; 24]), Err(WrapError::KeyLength));
}

// ---- RFC 4493 section 4: AES-CMAC. ----

#[test]
fn rfc4493_cmac() {
    let k = hex::<16>("2b7e151628aed2a6abf7158809cf4f3c");
    let m = hex::<64>(
        "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51\
         30c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710",
    );
    assert_eq!(aes_cmac(&k, &m[..0]), hex::<16>("bb1d6929e95937287fa37d129b756746"));
    assert_eq!(aes_cmac(&k, &m[..16]), hex::<16>("070a16b46b4d4144f79bdd9dd04a287c"));
    assert_eq!(aes_cmac(&k, &m[..40]), hex::<16>("dfa66747de9ae63030ca32611497c827"));
    assert_eq!(aes_cmac(&k, &m), hex::<16>("51f0bebf7e3b9d92fc49741779363cfe"));
    // The same messages in parts (BIP's AAD, body and zeroed MIC), split
    // on and off block boundaries.
    assert_eq!(aes_cmac_parts(&k, &[]), hex::<16>("bb1d6929e95937287fa37d129b756746"));
    assert_eq!(aes_cmac_parts(&k, &[&[], &m[..16], &[]]), aes_cmac(&k, &m[..16]));
    assert_eq!(aes_cmac_parts(&k, &[&m[..20], &m[20..33], &m[33..40]]), aes_cmac(&k, &m[..40]));
    assert_eq!(aes_cmac_parts(&k, &[&m[..16], &m[16..48], &m[48..]]), aes_cmac(&k, &m));
    assert_eq!(aes_cmac_parts(&k, &[&m[..1], &m[1..63], &m[63..]]), aes_cmac(&k, &m));
}

// ---- RFC 3610 section 8: CCM, packet vector #1 (M = 8, L = 2). ----

#[test]
fn rfc3610_packet_vector_1() {
    let key = hex::<16>("C0C1C2C3C4C5C6C7C8C9CACBCCCDCECF");
    let nonce = hex::<13>("00000003020100A0A1A2A3A4A5");
    let packet: [u8; 31] = core::array::from_fn(|i| i as u8);
    let want =
        hex::<39>("0001020304050607588C979A61C663D2F066D0C2C0F989806D5F6B61DAC38417E8D12CFDF926E0");
    let mut data = [0u8; 23];
    data.copy_from_slice(&packet[8..]);
    let mut tag = [0u8; 8];
    ccm::seal(&key, &nonce, &packet[..8], &mut data, &mut tag).unwrap();
    assert_eq!(data, want[8..31]);
    assert_eq!(tag, want[31..]);
    ccm::open(&key, &nonce, &packet[..8], &mut data, &tag).unwrap();
    assert_eq!(data, packet[8..]);
    data.copy_from_slice(&want[8..31]);
    let mut bad = tag;
    bad[0] ^= 0x80;
    assert_eq!(ccm::open(&key, &nonce, &packet[..8], &mut data, &bad), Err(ccm::CcmError::Mic));
    // A refused frame leaves no plaintext behind.
    assert_eq!(data, [0; 23]);
}

// ---- IEEE 802.11-2020 Annex J.6.4: the CCMP test vector (a data frame
// with Retry set, PN 0xB5039776E70C, key ID 0). ----

const CCMP_TK: &str = "c97c1f67ce371185514a8a19f2bdd52f";
const CCMP_HEADER: &str = "0848c32c0fd2e128a57c5030f1844408abaea5b8fcba8033";
const CCMP_PLAIN: &str = "f8ba1a55d02f85ae967bb62fb6cda8eb7e78a050";
const CCMP_MPDU: &str = "0848c32c0fd2e128a57c5030f1844408abaea5b8fcba8033\
                         0ce70020769703b5\
                         f3d0a2fe9a3dbf2342a643e43246e80c3c04d019\
                         7845ce0b16f97623";

#[test]
fn ieee80211_j6_ccmp() {
    let tk = hex::<16>(CCMP_TK);
    let header = hex::<24>(CCMP_HEADER);
    let plain = hex::<20>(CCMP_PLAIN);
    let want = hex::<60>(CCMP_MPDU);
    let mut out = [0u8; 64];
    let n = ccmp::encrypt(&tk, &header, 0xB503_9776_E70C, 0, &plain, &mut out).unwrap();
    assert_eq!(out[..n], want);

    let mut back = [0u8; 64];
    let d = ccmp::decrypt(&tk, &want, &mut back).unwrap();
    assert_eq!(d.pn, 0xB503_9776_E70C);
    assert_eq!(d.key_id, 0);
    assert_eq!(d.header_len, 24);
    // The header comes back with Protected cleared, the payload decrypted.
    assert_eq!(back[0..2], [0x08, 0x08]);
    assert_eq!(back[2..24], header[2..]);
    assert_eq!(back[24..d.len], plain);

    // One bit of the ciphertext, of the MIC, of a header field the AAD
    // covers (A2) or of the PN: refused.
    for at in [40, 59, 12, 25] {
        let mut bad = want;
        bad[at] ^= 1;
        assert_eq!(ccmp::decrypt(&tk, &bad, &mut back), Err(ccmp::CcmpError::Mic), "byte {at}");
    }
    // The fields the AAD masks (Retry, the sequence number) are not
    // covered: a retransmission decrypts.
    let mut retry = want;
    retry[1] &= !0x08;
    retry[23] ^= 0x10;
    assert!(ccmp::decrypt(&tk, &retry, &mut back).is_ok());
}

// ---- EAPOL-Key frames (12.7.2). ----

#[test]
fn eapol_key_round_trip() {
    let mut buf = [0u8; eapol::MAX_FRAME];
    let mut k = eapol::KeyFrame::new(2, KeyInfo::PAIRWISE | KeyInfo::ACK | KeyInfo::version(2));
    k.key_length = 16;
    k.replay_counter = 0x0102_0304_0506_0708;
    k.nonce = [0x55; 32];
    k.rsc = [9; 8];
    let n = k.write(&[0x30, 2, 1, 0], &mut buf).unwrap();
    assert_eq!(n, 4 + 95 + 4);
    // The 802.1X header: version, type 3 (EAPOL-Key), body length.
    assert_eq!(buf[..4], [2, 3, 0, 99]);
    // Descriptor type 2 (RSN), Key Information 0x008a, Key Length 16.
    assert_eq!(buf[4..9], [2, 0x00, 0x8a, 0, 16]);
    assert_eq!(buf[9..17], [1, 2, 3, 4, 5, 6, 7, 8]);
    let (p, data) = eapol::KeyFrame::parse(&buf[..n]).unwrap();
    assert_eq!(p, k);
    assert_eq!(data, [0x30, 2, 1, 0]);
    assert_eq!(p.info.version_bits(), 2);
    assert!(p.info.contains(KeyInfo::ACK) && !p.info.contains(KeyInfo::MIC));

    // Malformed: cut short, a body shorter than the fixed fields, not
    // EAPOL-Key, not RSN, a Key Data Length past the body, a body length
    // past the frame.
    assert_eq!(eapol::KeyFrame::parse(&buf[..50]), Err(eapol::ParseError::BodyLength));
    assert_eq!(eapol::KeyFrame::parse(&[2, 3, 0, 2, 2, 0]), Err(eapol::ParseError::Short));
    let mut bad = buf;
    bad[1] = 0;
    assert_eq!(eapol::KeyFrame::parse(&bad[..n]), Err(eapol::ParseError::NotKey(0)));
    let mut bad = buf;
    bad[4] = 254;
    assert_eq!(eapol::KeyFrame::parse(&bad[..n]), Err(eapol::ParseError::Descriptor(254)));
    let mut bad = buf;
    bad[98] = 5;
    assert_eq!(eapol::KeyFrame::parse(&bad[..n]), Err(eapol::ParseError::KeyDataLength));
    let mut bad = buf;
    bad[3] = 200;
    assert_eq!(eapol::KeyFrame::parse(&bad[..n]), Err(eapol::ParseError::BodyLength));
    // Padding after the body (an Ethernet minimum) is not the frame's.
    let (_, data) = eapol::KeyFrame::parse(&buf[..n + 1]).unwrap();
    assert_eq!(data.len(), 4);
}

#[test]
fn eapol_mic() {
    let kck = [7u8; 16];
    let mut buf = [0u8; eapol::MAX_FRAME];
    let k = eapol::KeyFrame::new(1, KeyInfo::PAIRWISE | KeyInfo::MIC | KeyInfo::version(2));
    let n = k.write(&[], &mut buf).unwrap();
    eapol::set_mic(Akm::Psk, &kck, &mut buf[..n]);
    assert!(eapol::check_mic(Akm::Psk, &kck, &buf[..n]));
    // The MIC is HMAC-SHA1 over the frame with its MIC field zero,
    // truncated to 128 bits (12.7.2 b) 1)).
    let mut zeroed = buf;
    zeroed[81..97].fill(0);
    assert_eq!(buf[81..97], hmac_sha1(&kck, &[&zeroed[..n]])[..16]);
    buf[20] ^= 1;
    assert!(!eapol::check_mic(Akm::Psk, &kck, &buf[..n]));
    // Version 3: AES-128-CMAC.
    let mut buf = [0u8; eapol::MAX_FRAME];
    let k = eapol::KeyFrame::new(1, KeyInfo::PAIRWISE | KeyInfo::MIC | KeyInfo::version(3));
    let n = k.write(&[], &mut buf).unwrap();
    eapol::set_mic(Akm::PskSha256, &kck, &mut buf[..n]);
    let mut zeroed = buf;
    zeroed[81..97].fill(0);
    assert_eq!(buf[81..97], aes_cmac(&kck, &zeroed[..n]));
}

// ---- CCMP's other header shapes (no published vector: round trips and
// what the AAD and nonce must cover). ----

#[test]
fn ccmp_qos_four_address_round_trip() {
    let tk = [0x42u8; 16];
    // QoS Data (subtype 8), ToDS and FromDS (four addresses), QoS Control
    // TID 5 with the A-MSDU and other bits set.
    let mut header = [0u8; 32];
    header[0] = 0x88;
    header[1] = 0x03;
    for (i, b) in header[4..30].iter_mut().enumerate() {
        *b = i as u8;
    }
    header[30] = 0x85;
    header[31] = 0x12;
    let payload = *b"four addresses and QoS";
    let mut out = [0u8; 80];
    let n = ccmp::encrypt(&tk, &header, 7, 2, &payload, &mut out).unwrap();
    assert_eq!(n, 32 + 8 + payload.len() + 8);
    assert_eq!(out[32 + 3], 0x20 | 2 << 6);
    let mut back = [0u8; 80];
    let d = ccmp::decrypt(&tk, &out[..n], &mut back).unwrap();
    assert_eq!((d.pn, d.key_id, d.header_len), (7, 2, 32));
    assert_eq!(back[32..d.len], payload);
    // The TID is in the nonce and the AAD; A4 is in the AAD; the QoS
    // Control's other bits are masked.
    for (at, bit, ok) in [(30, 0x01, false), (27, 0x01, false), (30, 0x10, true), (31, 0xff, true)]
    {
        let mut f = out;
        f[at] ^= bit;
        assert_eq!(ccmp::decrypt(&tk, &f[..n], &mut back).is_ok(), ok, "byte {at} bit {bit:#x}");
    }
    // Not protected, not a data frame, too short.
    let mut f = out;
    f[1] &= !0x40;
    assert_eq!(ccmp::decrypt(&tk, &f[..n], &mut back), Err(ccmp::CcmpError::NotProtected));
    let mut f = out;
    f[0] = 0xd4; // an Ack: neither data nor management
    assert_eq!(ccmp::decrypt(&tk, &f[..n], &mut back), Err(ccmp::CcmpError::FrameType));
    assert_eq!(ccmp::decrypt(&tk, &out[..40], &mut back), Err(ccmp::CcmpError::Short));
}

// ---- CCMP's receive replay counters (12.5.3.4.4): no published vector;
// frames this crate encrypts, checked against the rule "a PN not larger
// than the counter of its key and TID is refused". ----

/// A QoS data frame's header with this TID, or a non-QoS data frame's.
fn data_header(tid: Option<u8>) -> ([u8; 26], usize) {
    let mut h = [0u8; 26];
    h[0] = if tid.is_some() { 0x88 } else { 0x08 };
    h[1] = 0x02; // FromDS
    for (i, b) in h[4..22].iter_mut().enumerate() {
        *b = 0x10 + i as u8;
    }
    match tid {
        Some(t) => {
            h[24] = t;
            (h, 26)
        }
        None => (h, 24),
    }
}

fn protect(tk: &[u8; 16], tid: Option<u8>, pn: u64) -> ([u8; 64], usize) {
    let (h, hl) = data_header(tid);
    let mut out = [0u8; 64];
    let n = ccmp::encrypt(tk, &h[..hl], pn, 0, b"replay me", &mut out).unwrap();
    (out, n)
}

#[test]
fn ccmp_replay_counters() {
    let tk = [0x24u8; 16];
    let mut rx = ccmp::ReplayCounters::new();
    let mut back = [0u8; 64];
    let mut take = |rx: &mut ccmp::ReplayCounters, tid, pn| {
        let (f, n) = protect(&tk, tid, pn);
        ccmp::decrypt_checked(&tk, rx, &f[..n], &mut back)
    };
    // A PTK's counters start at 0: PN 0 is refused, PN 1 is the first.
    assert_eq!(take(&mut rx, Some(0), 0), Err(ccmp::CcmpError::Replay { pn: 0, last: 0 }));
    let d = take(&mut rx, Some(0), 1).unwrap();
    assert_eq!((d.pn, d.tid), (1, Some(0)));
    take(&mut rx, Some(0), 5).unwrap();
    // The same PN again, or a smaller one: refused.
    assert_eq!(take(&mut rx, Some(0), 5), Err(ccmp::CcmpError::Replay { pn: 5, last: 5 }));
    assert_eq!(take(&mut rx, Some(0), 3), Err(ccmp::CcmpError::Replay { pn: 3, last: 5 }));
    // Another TID has a counter of its own; so do non-QoS frames.
    take(&mut rx, Some(6), 3).unwrap();
    assert_eq!(rx.last(Some(6)), 3);
    assert_eq!(rx.last(Some(0)), 5);
    let d = take(&mut rx, None, 2).unwrap();
    assert_eq!(d.tid, None);
    assert_eq!(rx.last(None), 2);
    // A gap is fine: the counter is the largest PN taken.
    take(&mut rx, Some(0), 1000).unwrap();
    assert_eq!(rx.last(Some(0)), 1000);
    // The largest PN is taken; nothing after it.
    take(&mut rx, Some(7), ccmp::MAX_PN).unwrap();
    assert!(take(&mut rx, Some(7), ccmp::MAX_PN).is_err());
}

#[test]
fn ccmp_replay_refusals_change_nothing() {
    let tk = [0x24u8; 16];
    let mut rx = ccmp::ReplayCounters::new();
    // A forged frame (MIC failure) with a large PN does not move the
    // counter: the genuine frames after it are still taken.
    let (mut f, n) = protect(&tk, Some(2), 900);
    f[n - 1] ^= 1;
    let mut back = [0u8; 64];
    assert_eq!(ccmp::decrypt_checked(&tk, &mut rx, &f[..n], &mut back), Err(ccmp::CcmpError::Mic));
    assert_eq!(rx.last(Some(2)), 0);
    let (f, n) = protect(&tk, Some(2), 10);
    ccmp::decrypt_checked(&tk, &mut rx, &f[..n], &mut back).unwrap();
    // A replay is refused before it is decrypted: nothing is written.
    let mut back = [0xeeu8; 64];
    assert_eq!(
        ccmp::decrypt_checked(&tk, &mut rx, &f[..n], &mut back),
        Err(ccmp::CcmpError::Replay { pn: 10, last: 10 })
    );
    assert_eq!(back, [0xee; 64]);
}

#[test]
fn ccmp_replay_counters_from_key_rsc() {
    // A GTK's counters start at its Key RSC: PN0 first, six octets
    // (12.7.2); the frame at the RSC was sent before the key was given.
    let gtk_rx = ccmp::ReplayCounters::from_rsc(&[0x05, 0x01, 0, 0, 0, 0, 0, 0]);
    let tk = [0x33u8; 16];
    let mut rx = gtk_rx.clone();
    let mut back = [0u8; 64];
    for tid in [None, Some(0), Some(15)] {
        assert_eq!(rx.last(tid), 0x0105);
        let (f, n) = protect(&tk, tid, 0x0105);
        assert_eq!(
            ccmp::decrypt_checked(&tk, &mut rx, &f[..n], &mut back),
            Err(ccmp::CcmpError::Replay { pn: 0x0105, last: 0x0105 })
        );
        let (f, n) = protect(&tk, tid, 0x0106);
        ccmp::decrypt_checked(&tk, &mut rx, &f[..n], &mut back).unwrap();
    }
}

// ---- Key material zeroed (the crate's own invariant, no standard
// vector). Reading a value's memory after its drop would take `unsafe`;
// what is checked is that each key type has drop glue and that the wipe
// the drop runs clears every key octet. ----

#[test]
fn keys_are_wiped() {
    use zeroize::Zeroize;
    assert!(core::mem::needs_drop::<Pmk>());
    assert!(core::mem::needs_drop::<Ptk>());
    assert!(core::mem::needs_drop::<Gtk>());
    assert!(core::mem::needs_drop::<Igtk>());

    let mut pmk = Pmk([0x5a; 32]);
    pmk.zeroize();
    assert_eq!(pmk.0, [0; 32]);

    let mut ptk = Ptk { kck: [1; 16], kek: [2; 16], tk: [3; 16] };
    ptk.zeroize();
    assert_eq!((ptk.kck, ptk.kek, ptk.tk), ([0; 16], [0; 16], [0; 16]));

    let mut gtk = Gtk { key: [9; 32], len: 16, key_id: 1, tx: false, rsc: [0; 8] };
    gtk.zeroize();
    assert_eq!(gtk.key, [0; 32]);
    assert_eq!(gtk.key(), &[] as &[u8]);

    let mut igtk = Igtk::new(4, [7; 16], [1, 0, 0, 0, 0, 0]);
    igtk.zeroize();
    assert_eq!(igtk.key(), &[0; 16]);
}
