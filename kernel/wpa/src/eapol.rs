//! EAPOL-Key frames (IEEE 802.11-2020 12.7.2, in an IEEE 802.1X EAPOL
//! packet): parsed from and written to byte slices, and their MIC.
//!
//! The layout, all multi-octet fields big-endian:
//!
//! | offset | octets | field |
//! |---|---|---|
//! | 0 | 1 | 802.1X Protocol Version |
//! | 1 | 1 | Packet Type: 3, EAPOL-Key |
//! | 2 | 2 | Packet Body Length |
//! | 4 | 1 | Descriptor Type: 2, RSN |
//! | 5 | 2 | Key Information ([`KeyInfo`]) |
//! | 7 | 2 | Key Length |
//! | 9 | 8 | Key Replay Counter |
//! | 17 | 32 | Key Nonce |
//! | 49 | 16 | EAPOL-Key IV |
//! | 65 | 8 | Key RSC |
//! | 73 | 8 | Reserved |
//! | 81 | 16 | Key MIC (16 octets for the AKMs here) |
//! | 97 | 2 | Key Data Length |
//! | 99 | n | Key Data |
//!
//! The MIC (12.7.2 b) 1), Table 12-8) is computed with the KCK over the
//! whole EAPOL packet, from the Protocol Version to the end of the Key
//! Data, with the MIC field zero: HMAC-SHA1 truncated to 128 bits for
//! Key Descriptor Version 2, AES-128-CMAC for version 3 and for AKM
//! 00-0F-AC:8 (SAE, version 0). Octets after the
//! body (an Ethernet frame's padding) are not the packet's.

use crate::Akm;
use crate::crypto::{aes_cmac, ct_eq, hmac_sha1};
use core::ops::BitOr;

/// EAPOL packet type of an EAPOL-Key frame (IEEE 802.1X).
pub const PACKET_TYPE_KEY: u8 = 3;
/// Descriptor Type of an RSN EAPOL-Key frame.
pub const DESCRIPTOR_RSN: u8 = 2;
/// The fixed part of an EAPOL-Key body (Descriptor Type to Key Data
/// Length).
pub const BODY_FIXED: usize = 95;
/// The 802.1X header.
pub const HEADER: usize = 4;
/// Where the MIC field is in the packet.
pub const MIC_AT: usize = 81;
/// The largest frame built or checked here.
pub const MAX_FRAME: usize = 512;
/// The largest Key Data a frame here carries.
pub const MAX_KEY_DATA: usize = MAX_FRAME - HEADER - BODY_FIXED;

/// The Key Information field (12.7.2 b), Figure 12-33).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyInfo(pub u16);

impl KeyInfo {
    /// Bit 3, Key Type: 1 pairwise, 0 group.
    pub const PAIRWISE: KeyInfo = KeyInfo(1 << 3);
    pub const INSTALL: KeyInfo = KeyInfo(1 << 6);
    pub const ACK: KeyInfo = KeyInfo(1 << 7);
    pub const MIC: KeyInfo = KeyInfo(1 << 8);
    pub const SECURE: KeyInfo = KeyInfo(1 << 9);
    pub const ERROR: KeyInfo = KeyInfo(1 << 10);
    pub const REQUEST: KeyInfo = KeyInfo(1 << 11);
    pub const ENCRYPTED_KEY_DATA: KeyInfo = KeyInfo(1 << 12);
    pub const SMK_MESSAGE: KeyInfo = KeyInfo(1 << 13);

    /// Bits 0 to 2, the Key Descriptor Version.
    pub const fn version(v: u16) -> KeyInfo {
        KeyInfo(v & 7)
    }

    pub const fn version_bits(self) -> u16 {
        self.0 & 7
    }

    pub const fn contains(self, other: KeyInfo) -> bool {
        self.0 & other.0 == other.0
    }
}

impl BitOr for KeyInfo {
    type Output = KeyInfo;
    fn bitor(self, rhs: KeyInfo) -> KeyInfo {
        KeyInfo(self.0 | rhs.0)
    }
}

/// An EAPOL-Key frame's fields (the Key Data is beside it, a slice).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyFrame {
    /// The 802.1X Protocol Version (1, 2 or 3).
    pub protocol_version: u8,
    pub info: KeyInfo,
    pub key_length: u16,
    pub replay_counter: u64,
    pub nonce: [u8; 32],
    pub iv: [u8; 16],
    pub rsc: [u8; 8],
    pub mic: [u8; 16],
}

/// Why bytes are not an EAPOL-Key frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParseError {
    /// Shorter than an 802.1X header, or a body shorter than an
    /// EAPOL-Key body's fixed part.
    Short,
    /// An EAPOL packet of another type (EAP, Start, Logoff, ...).
    NotKey(u8),
    /// The Packet Body Length runs past the bytes received.
    BodyLength,
    /// Not the RSN descriptor (1 would be 802.11's old WPA one; 254 the
    /// pre-RSN WPA descriptor).
    Descriptor(u8),
    /// The Key Data Length runs past the body.
    KeyDataLength,
}

/// Why a frame was not written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BufferTooSmall;

fn be16(b: &[u8]) -> u16 {
    u16::from_be_bytes([b[0], b[1]])
}

/// The packet's own bytes (header and body), without padding after it.
fn packet(frame: &[u8]) -> Result<&[u8], ParseError> {
    if frame.len() < HEADER {
        return Err(ParseError::Short);
    }
    if frame[1] != PACKET_TYPE_KEY {
        return Err(ParseError::NotKey(frame[1]));
    }
    let body = be16(&frame[2..4]) as usize;
    if HEADER + body > frame.len() {
        return Err(ParseError::BodyLength);
    }
    if body < BODY_FIXED {
        return Err(ParseError::Short);
    }
    Ok(&frame[..HEADER + body])
}

impl KeyFrame {
    /// A frame with these fields and every other one zero.
    pub const fn new(protocol_version: u8, info: KeyInfo) -> KeyFrame {
        KeyFrame {
            protocol_version,
            info,
            key_length: 0,
            replay_counter: 0,
            nonce: [0; 32],
            iv: [0; 16],
            rsc: [0; 8],
            mic: [0; 16],
        }
    }

    /// Parses a received frame; gives its fields and its Key Data.
    pub fn parse(frame: &[u8]) -> Result<(KeyFrame, &[u8]), ParseError> {
        let p = packet(frame)?;
        if p[4] != DESCRIPTOR_RSN {
            return Err(ParseError::Descriptor(p[4]));
        }
        let data_len = be16(&p[97..99]) as usize;
        if HEADER + BODY_FIXED + data_len > p.len() {
            return Err(ParseError::KeyDataLength);
        }
        let mut k = KeyFrame::new(p[0], KeyInfo(be16(&p[5..7])));
        k.key_length = be16(&p[7..9]);
        let mut counter = [0u8; 8];
        counter.copy_from_slice(&p[9..17]);
        k.replay_counter = u64::from_be_bytes(counter);
        k.nonce.copy_from_slice(&p[17..49]);
        k.iv.copy_from_slice(&p[49..65]);
        k.rsc.copy_from_slice(&p[65..73]);
        k.mic.copy_from_slice(&p[81..97]);
        Ok((k, &p[99..99 + data_len]))
    }

    /// Writes the frame with `key_data` into `buf`; gives its length.
    pub fn write(&self, key_data: &[u8], buf: &mut [u8]) -> Result<usize, BufferTooSmall> {
        let len = HEADER + BODY_FIXED + key_data.len();
        if buf.len() < len || key_data.len() > u16::MAX as usize - BODY_FIXED {
            return Err(BufferTooSmall);
        }
        let b = &mut buf[..len];
        b.fill(0);
        b[0] = self.protocol_version;
        b[1] = PACKET_TYPE_KEY;
        b[2..4].copy_from_slice(&((BODY_FIXED + key_data.len()) as u16).to_be_bytes());
        b[4] = DESCRIPTOR_RSN;
        b[5..7].copy_from_slice(&self.info.0.to_be_bytes());
        b[7..9].copy_from_slice(&self.key_length.to_be_bytes());
        b[9..17].copy_from_slice(&self.replay_counter.to_be_bytes());
        b[17..49].copy_from_slice(&self.nonce);
        b[49..65].copy_from_slice(&self.iv);
        b[65..73].copy_from_slice(&self.rsc);
        b[81..97].copy_from_slice(&self.mic);
        b[97..99].copy_from_slice(&(key_data.len() as u16).to_be_bytes());
        b[99..].copy_from_slice(key_data);
        Ok(len)
    }
}

/// The MIC of a packet (header and body) whose MIC field is zero.
fn mic_of(akm: Akm, kck: &[u8; 16], zeroed: &[u8]) -> [u8; 16] {
    match akm {
        Akm::Psk => {
            let mut m = [0u8; 16];
            m.copy_from_slice(&hmac_sha1(kck, &[zeroed])[..16]);
            m
        }
        Akm::PskSha256 | Akm::Sae => aes_cmac(kck, zeroed),
    }
}

/// Computes and writes the MIC of a frame [`KeyFrame::write`] wrote.
/// A frame that is not an EAPOL-Key packet is left as it is.
pub fn set_mic(akm: Akm, kck: &[u8; 16], frame: &mut [u8]) {
    let Ok(len) = packet(frame).map(<[u8]>::len) else { return };
    frame[MIC_AT..MIC_AT + 16].fill(0);
    let mic = mic_of(akm, kck, &frame[..len]);
    frame[MIC_AT..MIC_AT + 16].copy_from_slice(&mic);
}

/// Whether a received frame's MIC is the one the KCK gives (compared in
/// constant time). False for anything that is not an EAPOL-Key packet of
/// at most [`MAX_FRAME`] octets.
pub fn check_mic(akm: Akm, kck: &[u8; 16], frame: &[u8]) -> bool {
    let Ok(p) = packet(frame) else { return false };
    if p.len() > MAX_FRAME {
        return false;
    }
    let mut zeroed = [0u8; MAX_FRAME];
    zeroed[..p.len()].copy_from_slice(p);
    zeroed[MIC_AT..MIC_AT + 16].fill(0);
    ct_eq(&mic_of(akm, kck, &zeroed[..p.len()]), &p[MIC_AT..MIC_AT + 16])
}
