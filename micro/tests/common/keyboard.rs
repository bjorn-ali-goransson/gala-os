//! A Bluetooth controller and a keyboard on its other side, for
//! tests/ble.rs. The controller is strict about what it is told; the
//! keyboard pairs with cryptography of its own, written from the Core
//! Specification's formulas (Vol 3, Part H, 2.2) over RustCrypto's AES and
//! P-256, and not from gala's.

use aes::Aes128;
use aes::cipher::{BlockEncrypt, KeyInit};
use gala_micro::ble::hci::Hci;
use p256::elliptic_curve::sec1::{FromEncodedPoint, ToEncodedPoint};
use p256::{EncodedPoint, ProjectivePoint, PublicKey, SecretKey};
use std::collections::VecDeque;

pub type Block = [u8; 16];

// --- The formulas ------------------------------------------------------------

pub fn e(key: &Block, block: &Block) -> Block {
    let mut block = (*block).into();
    Aes128::new(key.into()).encrypt_block(&mut block);
    block.into()
}

fn xored(a: &[u8], b: &[u8]) -> Block {
    std::array::from_fn(|n| a[n] ^ b[n])
}

pub fn cmac(key: &Block, message: &[u8]) -> Block {
    let shift = |b: Block| {
        let mut out: Block =
            std::array::from_fn(|n| b[n] << 1 | b.get(n + 1).map_or(0, |n| n >> 7));
        if b[0] & 0x80 != 0 {
            out[15] ^= 0x87;
        }
        out
    };
    let k1 = shift(e(key, &[0; 16]));
    let whole = !message.is_empty() && message.len().is_multiple_of(16);
    let mut padded = message.to_vec();
    if !whole {
        padded.push(0x80);
        padded.resize(padded.len().next_multiple_of(16), 0);
    }
    let last = padded.len() - 16;
    let end = xored(&padded[last..], &if whole { k1 } else { shift(k1) });
    let x = padded[..last].chunks(16).fold([0; 16], |x, m| e(key, &xored(&x, m)));
    e(key, &xored(&x, &end))
}

pub fn f4(u: &[u8], v: &[u8], x: &Block, z: u8) -> Block {
    cmac(x, &[u, v, &[z]].concat())
}

/// MacKey and LTK.
pub fn f5(w: &[u8], n1: &Block, n2: &Block, a1: &[u8], a2: &[u8]) -> (Block, Block) {
    let salt = 0x6C888391_AAF5A538_60370BDB_5A6083BEu128.to_be_bytes();
    let t = cmac(&salt, w);
    let half = |n: u8| cmac(&t, &[&[n][..], b"btle", n1, n2, a1, a2, &[1, 0]].concat());
    (half(0), half(1))
}

pub fn f6(w: &Block, n: [&Block; 2], r: &Block, io: &[u8], a1: &[u8], a2: &[u8]) -> Block {
    cmac(w, &[n[0], n[1], &r[..], io, a1, a2].concat())
}

pub fn g2(u: &[u8], v: &[u8], x: &Block, y: &Block) -> u32 {
    let out = cmac(x, &[u, v, y].concat());
    u32::from_be_bytes(out[12..].try_into().unwrap())
}

/// `req` and `res` high byte first; the addresses with their type first.
pub fn c1(k: &Block, r: &Block, req: &[u8], res: &[u8], ia: &[u8], ra: &[u8]) -> Block {
    let p1 = [res, req, &ra[..1], &ia[..1]].concat();
    let p2 = [&[0; 4], &ia[1..], &ra[1..]].concat();
    e(k, &xored(&e(k, &xored(r, &p1)), &p2))
}

pub fn s1(k: &Block, r1: &Block, r2: &Block) -> Block {
    e(k, &[&r1[8..], &r2[8..]].concat().try_into().unwrap())
}

pub fn ah(k: &Block, r: &[u8]) -> [u8; 3] {
    let out = e(k, &[&[0; 13], r].concat().try_into().unwrap());
    out[13..].try_into().unwrap()
}

fn rev(bytes: &[u8]) -> Vec<u8> {
    bytes.iter().rev().copied().collect()
}

fn block(bytes: &[u8]) -> Block {
    rev(bytes).try_into().expect("16 bytes")
}

/// x and y, high byte first.
pub fn point(key: &SecretKey) -> (Vec<u8>, Vec<u8>) {
    let point = key.public_key().to_encoded_point(false);
    (point.x().unwrap().to_vec(), point.y().unwrap().to_vec())
}

pub fn shared(key: &SecretKey, x: &[u8], y: &[u8]) -> Option<Vec<u8>> {
    let (x, y): ([u8; 32], [u8; 32]) = (x.try_into().unwrap(), y.try_into().unwrap());
    let point = EncodedPoint::from_affine_coordinates(&x.into(), &y.into(), false);
    let peer = Option::<PublicKey>::from(PublicKey::from_encoded_point(&point))?;
    let product = ProjectivePoint::from(*peer.as_affine()) * *key.to_nonzero_scalar();
    Some(product.to_affine().to_encoded_point(false).x().unwrap().to_vec())
}

#[derive(Clone)]
pub struct Rng(pub u64);

impl Rng {
    pub fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    pub fn below(&mut self, n: usize) -> usize {
        (self.next() >> 8) as usize % n
    }
    pub fn bytes<const N: usize>(&mut self) -> [u8; N] {
        std::array::from_fn(|_| (self.next() >> 16) as u8)
    }
    pub fn key(&mut self) -> SecretKey {
        SecretKey::from_slice(&self.bytes::<32>()).expect("a scalar")
    }
}

// --- The keyboard ------------------------------------------------------------

/// What it does wrong.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Fault {
    #[default]
    None,
    Confirm,
    Check,
    /// Sends our public key, or our confirm value and random, back.
    OurKey,
    OurRandom,
    OffCurve,
    ShortKey,
    MoreKeys,
    OutOfBand,
    /// Says no more after so many messages.
    Silent(usize),
    /// Keys that are typed before the link is encrypted.
    TypesInClear,
    /// Its report map never ends.
    EndlessMap,
    /// No fault: asks for our packet size in the middle of pairing.
    Asks,
    /// None either: a read past a value's end is an error, though exactly
    /// at its end.
    NotLong,
}

pub struct Attribute {
    pub handle: u16,
    pub kind: Vec<u8>,
    pub value: Vec<u8>,
}

/// A keyboard's half of the bond.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Kept {
    pub ltk: Block,
    pub ediv: u16,
    pub rand: [u8; 8],
}

pub struct Keyboard {
    pub identity: (u8, [u8; 6]),
    /// Its address on the air now; another one if it is private.
    pub address: (u8, [u8; 6]),
    pub irk: Option<Block>,
    pub secure: bool,
    pub io: u8,
    pub fault: Fault,
    /// It gives a key to come back with.
    pub bonds: bool,
    pub pairing_mode: bool,
    pub asleep: bool,
    pub name: &'static [u8],
    pub looks: u16,
    pub mtu: u16,
    pub attributes: Vec<Attribute>,
    /// The longest piece of a message that its controller sends.
    pub piece: usize,
    pub kept: Option<Kept>,
    /// What the person typed on it as the passkey.
    pub typed: Option<u32>,
    /// Messages it got, by channel; what was written, by handle.
    pub got: Vec<(u16, Vec<u8>)>,
    pub written: Vec<(u16, Vec<u8>)>,
    // One connection:
    host: Vec<u8>,
    stk: Option<Kept>,
    waiting: Option<Vec<u8>>,
    request: Vec<u8>,
    response: Vec<u8>,
    key: Option<SecretKey>,
    host_key: Vec<u8>,
    dhkey: Vec<u8>,
    na: Block,
    nb: Block,
    confirm: Block,
    round: u32,
    mac: Block,
    paired_ltk: Option<Block>,
    said: usize,
    pub encrypted: bool,
    agreed: usize,
    pub rng: Rng,
}

/// A usual report map: report 1 with modifiers, six keys and the lights;
/// report 2 with a media key.
#[rustfmt::skip]
pub const MAP: &[u8] = &[
    0x05, 0x01, 0x09, 0x06, 0xa1, 0x01, 0x85, 0x01, // Keyboard, report 1
    0x05, 0x07, 0x19, 0xe0, 0x29, 0xe7, 0x15, 0x00, 0x25, 0x01, 0x75, 0x01, 0x95, 0x08,
    0x81, 0x02, // Modifiers
    0x95, 0x01, 0x75, 0x08, 0x81, 0x01, // A constant byte
    0x95, 0x05, 0x75, 0x01, 0x05, 0x08, 0x19, 0x01, 0x29, 0x05, 0x91, 0x02, // Lights
    0x95, 0x01, 0x75, 0x03, 0x91, 0x01,
    0x95, 0x06, 0x75, 0x08, 0x15, 0x00, 0x26, 0xff, 0x00, 0x05, 0x07, 0x19, 0x00, 0x2a, 0xff, 0x00,
    0x81, 0x00, 0xc0, // Six keys
    0x05, 0x0c, 0x09, 0x01, 0xa1, 0x01, 0x85, 0x02, // Consumer Control, report 2
    0x15, 0x00, 0x25, 0x01, 0x75, 0x01, 0x95, 0x01, 0x09, 0xcd, 0x81, 0x06,
    0x95, 0x07, 0x81, 0x03, 0xc0,
];

pub const KEYS: u16 = 0x23;
pub const LIGHT: u16 = 0x2b;
pub const BOOT_KEYS: u16 = 0x2e;
pub const MAP_AT: u16 = 0x33;

fn attribute(handle: u16, kind: u16, value: &[u8]) -> Attribute {
    Attribute { handle, kind: kind.to_le_bytes().to_vec(), value: value.to_vec() }
}

/// GATT's own, then HID as HOGP wants it.
pub fn attributes(map: &[u8]) -> Vec<Attribute> {
    let a = attribute;
    vec![
        a(0x01, 0x2800, &[0x00, 0x18]),
        a(0x02, 0x2803, &[2, 3, 0, 0x00, 0x2a]),
        a(0x03, 0x2a00, b"Test"),
        a(0x20, 0x2800, &[0x12, 0x18]),
        a(0x21, 0x2803, &[0x12, 0x23, 0, 0x4d, 0x2a]),
        a(0x23, 0x2a4d, &[0; 8]),
        a(0x24, 0x2902, &[0, 0]),
        a(0x25, 0x2908, &[1, 1]),
        a(0x26, 0x2803, &[0x12, 0x27, 0, 0x4d, 0x2a]),
        a(0x27, 0x2a4d, &[0]),
        a(0x28, 0x2902, &[0, 0]),
        a(0x29, 0x2908, &[2, 1]),
        a(0x2a, 0x2803, &[0x0e, 0x2b, 0, 0x4d, 0x2a]),
        a(0x2b, 0x2a4d, &[0]),
        a(0x2c, 0x2908, &[1, 2]),
        a(0x2d, 0x2803, &[0x12, 0x2e, 0, 0x22, 0x2a]),
        a(0x2e, 0x2a22, &[0; 8]),
        a(0x2f, 0x2902, &[0, 0]),
        a(0x30, 0x2803, &[0x0e, 0x31, 0, 0x32, 0x2a]),
        a(0x31, 0x2a32, &[0]),
        a(0x32, 0x2803, &[2, 0x33, 0, 0x4b, 0x2a]),
        a(0x33, 0x2a4b, map),
        a(0x34, 0x2803, &[2, 0x35, 0, 0x4a, 0x2a]),
        a(0x35, 0x2a4a, &[0x11, 1, 0, 3]),
        a(0x36, 0x2803, &[6, 0x37, 0, 0x4e, 0x2a]),
        a(0x37, 0x2a4e, &[1]),
        // A vendor's own characteristic, with a long type.
        a(0x38, 0x2803, &[2, 0x39, 0]),
        Attribute { handle: 0x39, kind: (0..16).collect(), value: vec![1] },
    ]
}

/// Messages: their channel, and themselves.
type Said = Vec<(u16, Vec<u8>)>;

impl Keyboard {
    pub fn new() -> Self {
        let address = (1, [0x11, 0x22, 0x33, 0x44, 0x55, 0xc6]);
        Keyboard {
            identity: address,
            address,
            irk: None,
            secure: true,
            io: 3,
            fault: Fault::None,
            bonds: true,
            pairing_mode: true,
            asleep: false,
            name: b"Test Keys",
            looks: 0x03c1,
            mtu: 23,
            attributes: attributes(MAP),
            piece: 27,
            kept: None,
            typed: None,
            got: Vec::new(),
            written: Vec::new(),
            host: Vec::new(),
            stk: None,
            waiting: None,
            request: Vec::new(),
            response: Vec::new(),
            key: None,
            host_key: Vec::new(),
            dhkey: Vec::new(),
            na: [0; 16],
            nb: [0; 16],
            confirm: [0; 16],
            round: 0,
            mac: [0; 16],
            paired_ltk: None,
            said: 0,
            encrypted: false,
            agreed: 23,
            rng: Rng(0x1234_5678_9abc_def1),
        }
    }

    /// A new private address, if it has a key for them.
    pub fn new_address(&mut self) {
        if let Some(irk) = self.irk {
            let [a, b, c] = self.rng.bytes::<3>();
            let r = [c & 0x3f | 0x40, b, a];
            let hash = ah(&irk, &r);
            self.address = (1, [hash[2], hash[1], hash[0], r[2], r[1], r[0]]);
        }
    }

    fn connected(&mut self, host: &(u8, [u8; 6])) {
        self.host = [&[host.0][..], &rev(&host.1)].concat();
        (self.stk, self.waiting, self.encrypted) = (None, None, false);
        (self.typed, self.round, self.said, self.agreed) = (None, 0, 0, 23);
        (self.key, self.paired_ltk) = (None, None);
        self.request.clear();
    }

    fn uses_passkey(&self) -> bool {
        self.request[3] & 4 != 0 && self.request[1] == 0 && matches!(self.io, 2 | 4)
    }

    /// What a message makes it say.
    fn hears(&mut self, channel: u16, message: &[u8]) -> Said {
        self.got.push((channel, message.to_vec()));
        if matches!(self.fault, Fault::Silent(n) if self.said >= n) {
            return Vec::new();
        }
        let mut said: Said = match channel {
            4 => self.att(message).into_iter().map(|m| (4, m)).collect(),
            6 => self.smp(message).into_iter().map(|m| (6, m)).collect(),
            _ => Vec::new(),
        };
        if self.fault == Fault::Asks && message[0] == 1 {
            said.push((4, vec![2, 23, 0]));
        }
        self.said += said.len();
        said
    }

    /// The person has typed the digits.
    fn types(&mut self, digits: u32) -> Said {
        self.typed = Some(digits);
        let Some(message) = self.waiting.take() else { return Vec::new() };
        self.smp(&message).into_iter().map(|m| (6, m)).collect()
    }

    fn me(&self) -> Vec<u8> {
        [&[self.address.0][..], &rev(&self.address.1)].concat()
    }

    fn smp(&mut self, message: &[u8]) -> Vec<Vec<u8>> {
        let (code, value) = (message[0], &message[1..]);
        let say = |code: u8, value: &Block| [&[code][..], &rev(value)].concat();
        let (us, host) = (self.me(), self.host.clone());
        let typed = self.typed.unwrap_or(0);
        let r = u128::from(typed).to_be_bytes();
        match code {
            1 => {
                assert_eq!(message.len(), 7);
                self.request = message.to_vec();
                let secure = self.secure && value[2] & 8 != 0;
                let keys = u8::from(self.bonds && !secure) | if self.irk.is_some() { 2 } else { 0 };
                let auth = u8::from(self.bonds) | if self.secure { 8 } else { 0 };
                let size = if self.fault == Fault::ShortKey { 7 } else { 16 };
                let oob = u8::from(self.fault == Fault::OutOfBand);
                let more = if self.fault == Fault::MoreKeys { 4 } else { 0 };
                self.response = vec![2, self.io, oob, auth, size, 0, value[5] & keys | more];
                if !secure {
                    self.nb = self.rng.bytes();
                }
                vec![self.response.clone()]
            }
            0x0c => {
                assert_eq!(value.len(), 64);
                self.host_key = value.to_vec();
                let key = self.rng.key();
                let (hx, hy) = (rev(&value[..32]), rev(&value[32..]));
                self.dhkey = shared(&key, &hx, &hy).expect("the host's key is on the curve");
                let (x, mut y) = point(&key);
                self.key = Some(key);
                self.nb = self.rng.bytes();
                if self.fault == Fault::OffCurve {
                    y[7] ^= 1;
                }
                let mut mine = [&[0x0c][..], &rev(&x), &rev(&y)].concat();
                if self.fault == Fault::OurKey {
                    mine[1..].copy_from_slice(value);
                }
                let mut said = vec![mine];
                if !self.uses_passkey() {
                    let mut confirm = f4(&x, &hx, &self.nb, 0);
                    if self.fault == Fault::Confirm {
                        confirm[3] ^= 0x10;
                    }
                    said.push(say(3, &confirm));
                }
                said
            }
            3 => {
                if self.uses_passkey() && self.typed.is_none() {
                    self.waiting = Some(message.to_vec());
                    return Vec::new();
                }
                self.confirm = block(value);
                let mut mine = if let Some(key) = &self.key {
                    let bit = 0x80 | (typed >> self.round & 1) as u8;
                    f4(&point(key).0, &rev(&self.host_key[..32]), &self.nb, bit)
                } else {
                    c1(&r, &self.nb, &rev(&self.request), &rev(&self.response), &host, &us)
                };
                if self.fault == Fault::Confirm {
                    mine[0] ^= 1;
                }
                if self.fault == Fault::OurRandom {
                    mine = self.confirm;
                }
                vec![say(3, &mine)]
            }
            4 => {
                self.na = block(value);
                if self.fault == Fault::OurRandom {
                    return vec![message.to_vec()];
                }
                let Some(key) = &self.key else {
                    let theirs =
                        c1(&r, &self.na, &rev(&self.request), &rev(&self.response), &host, &us);
                    if theirs != self.confirm {
                        return vec![vec![5, 4]];
                    }
                    let ltk = s1(&r, &self.nb, &self.na);
                    self.stk = Some(Kept { ltk, ediv: 0, rand: [0; 8] });
                    return vec![say(4, &self.nb)];
                };
                let (x, hx) = (point(key).0, rev(&self.host_key[..32]));
                let said = vec![say(4, &self.nb)];
                if self.uses_passkey() {
                    let bit = 0x80 | (typed >> self.round & 1) as u8;
                    if f4(&hx, &x, &self.na, bit) != self.confirm {
                        return vec![vec![5, 4]];
                    }
                    self.round += 1;
                    if self.round < 20 {
                        self.nb = self.rng.bytes();
                        return said;
                    }
                }
                let (mac, ltk) = f5(&self.dhkey, &self.na, &self.nb, &host, &us);
                (self.mac, self.paired_ltk) = (mac, Some(ltk));
                said
            }
            0x0d => {
                let io = |m: &[u8]| [m[3], m[2], m[1]];
                let (na, nb) = (&self.na, &self.nb);
                let theirs = f6(&self.mac, [na, nb], &r, &io(&self.request), &host, &us);
                if block(value) != theirs {
                    return vec![vec![5, 0x0b]];
                }
                let mut mine = f6(&self.mac, [nb, na], &r, &io(&self.response), &us, &host);
                if self.fault == Fault::Check {
                    mine[15] ^= 0x80;
                }
                let ltk = self.paired_ltk.unwrap();
                self.stk = Some(Kept { ltk, ediv: 0, rand: [0; 8] });
                vec![say(0x0d, &mine)]
            }
            5 => Vec::new(),
            _ => vec![vec![5, 7]],
        }
    }

    /// The link is to be encrypted: None if it has another key, else what
    /// it says then.
    fn encrypts(&mut self, with: &Kept) -> Option<Said> {
        let pairing = self.stk.is_some();
        if self.stk.as_ref().or(self.kept.as_ref())? != with {
            return None;
        }
        self.encrypted = true;
        let mut said = Vec::new();
        if pairing {
            let keys = self.response[6];
            if self.key.is_some() {
                self.kept = Some(with.clone());
            } else if keys & 1 != 0 {
                let kept = Kept { ltk: self.rng.bytes(), ediv: 0x3456, rand: self.rng.bytes() };
                said.push([&[6][..], &rev(&kept.ltk)].concat());
                said.push([&[7, 0x56, 0x34][..], &kept.rand].concat());
                self.kept = Some(kept);
            }
            if keys & 2 != 0 {
                said.push([&[8][..], &rev(&self.irk.unwrap())].concat());
                said.push([&[9, self.identity.0][..], &self.identity.1].concat());
            }
        }
        Some(said.into_iter().map(|m| (6, m)).collect())
    }

    fn att(&mut self, message: &[u8]) -> Vec<Vec<u8>> {
        let two = |at: usize| u16::from_le_bytes([message[at], message[at + 1]]);
        let refuse = |handle: u16, code: u8| {
            let [a, b] = handle.to_le_bytes();
            vec![vec![1, message[0], a, b, code]]
        };
        // Answers to what it asked, or said to be answered.
        if matches!(message[0], 1 | 3 | 0x1e) {
            return Vec::new();
        }
        if !self.encrypted && message[0] != 2 {
            return refuse(two(1), 0x0f);
        }
        let room = self.agreed;
        let cut = |mut m: Vec<u8>| {
            m.truncate(room);
            vec![m]
        };
        match message[0] {
            2 => {
                assert!(two(1) >= 23);
                self.agreed = two(1).min(self.mtu).into();
                vec![[&[3][..], &self.mtu.to_le_bytes()].concat()]
            }
            6 => {
                let (from, to) = (two(1), two(3));
                assert_eq!(two(5), 0x2800);
                let all = &self.attributes;
                let is_service = |a: &&Attribute| a.kind == [0, 0x28];
                let mut found = vec![7];
                for s in all.iter().filter(is_service).filter(|s| (from..=to).contains(&s.handle)) {
                    if s.value == message[7..] {
                        let next = all.iter().filter(is_service).find(|n| n.handle > s.handle);
                        let end = next.map_or(0xffff, |n| n.handle - 1);
                        found.extend([s.handle.to_le_bytes(), end.to_le_bytes()].concat());
                    }
                }
                if found.len() == 1 { refuse(from, 0x0a) } else { cut(found) }
            }
            4 => {
                let (from, to) = (two(1), two(3));
                assert!(from != 0 && from <= to);
                let mut all = self.attributes.iter().filter(|a| (from..=to).contains(&a.handle));
                let Some(first) = all.next() else { return refuse(from, 0x0a) };
                let mut said = vec![5, if first.kind.len() == 2 { 1 } else { 2 }];
                for a in std::iter::once(first)
                    .chain(all)
                    .take_while(|a| a.kind.len() == first.kind.len())
                    .take((room - 2) / (2 + first.kind.len()))
                {
                    said.extend(a.handle.to_le_bytes());
                    said.extend(&a.kind);
                }
                vec![said]
            }
            0x0a | 0x0c => {
                let handle = two(1);
                let at = if message[0] == 0x0a { 0 } else { usize::from(two(3)) };
                if self.fault == Fault::EndlessMap && handle == MAP_AT {
                    return cut([&[message[0] + 1][..], &[0; 64]].concat());
                }
                match self.attributes.iter().find(|a| a.handle == handle) {
                    None => refuse(handle, 1),
                    Some(a) if at > a.value.len() => refuse(handle, 7),
                    Some(a) if at == a.value.len() && self.fault == Fault::NotLong => {
                        refuse(handle, 0x0b)
                    }
                    Some(a) => cut([&[message[0] + 1][..], &a.value[at..]].concat()),
                }
            }
            0x12 | 0x52 => {
                self.written.push((two(1), message[3..].to_vec()));
                if message[0] == 0x12 { vec![vec![0x13]] } else { Vec::new() }
            }
            code => panic!("ATT request {code:#x}"),
        }
    }
}

// --- The controller -------------------------------------------------------------

const HANDLE: u16 = 0x0042;
const HOST: (u8, [u8; 6]) = (0, [1, 2, 3, 4, 5, 6]);

pub struct Radio {
    pub keyboard: Keyboard,
    pub to_host: VecDeque<Vec<u8>>,
    /// Every packet the host sent.
    pub from_host: Vec<Vec<u8>>,
    pub linked: bool,
    pub scanning: bool,
    connecting: bool,
    /// It has elliptic curves; it says so though it has not.
    pub curve: bool,
    pub lies: bool,
    pub shared_buffers: bool,
    /// It answers nothing.
    pub dead: bool,
    pub acl_len: usize,
    /// Its buffers for our packets, and how many are free.
    pub buffers: u8,
    credits: usize,
    /// It keeps what it has to say of elliptic curves.
    pub holds: bool,
    pub held: Option<Vec<u8>>,
    key: Option<SecretKey>,
    /// The host's message in the making.
    partial: Vec<u8>,
    /// Refuses a packet now and then.
    pub busy: bool,
    calls: usize,
    /// The connection breaks after so many messages, either way.
    pub breaks_after: Option<usize>,
    /// Changes the keyboard's messages.
    pub mutate: Option<Rng>,
    outstanding: bool,
    /// How many packets it gives before it says there are none.
    pub given: usize,
    /// Connection times it was given.
    pub updates: Vec<Vec<u8>>,
}

impl Radio {
    pub fn new(keyboard: Keyboard) -> Self {
        Radio {
            keyboard,
            to_host: VecDeque::new(),
            from_host: Vec::new(),
            linked: false,
            scanning: false,
            connecting: false,
            curve: true,
            lies: false,
            shared_buffers: false,
            dead: false,
            acl_len: 27,
            buffers: 3,
            credits: 3,
            holds: false,
            held: None,
            key: None,
            partial: Vec::new(),
            busy: false,
            calls: 0,
            breaks_after: None,
            mutate: None,
            outstanding: false,
            given: usize::MAX,
            updates: Vec::new(),
        }
    }

    pub fn event(&mut self, code: u8, data: &[u8]) {
        self.to_host.push_back([&[4, code, data.len() as u8][..], data].concat());
    }

    fn curve_event(&mut self, data: &[u8]) {
        assert!(self.held.is_none(), "it is still busy with the last one");
        if self.holds {
            self.held = Some(data.to_vec());
        } else {
            self.event(0x3e, data);
        }
    }

    fn complete(&mut self, code: u16, values: &[u8]) {
        let [a, b] = code.to_le_bytes();
        self.event(0x0e, &[&[1, a, b][..], values].concat());
    }

    fn status(&mut self, code: u16, status: u8) {
        let [a, b] = code.to_le_bytes();
        self.event(0x0f, &[status, 1, a, b]);
    }

    pub fn hang_up(&mut self, reason: u8) {
        if self.linked {
            self.linked = false;
            // What it had not sent is gone, and nothing says so.
            self.credits = self.buffers.into();
            self.to_host.retain(|p| p[..2] != [4, 0x13]);
            self.partial.clear();
            self.keyboard.encrypted = false;
            let [a, b] = HANDLE.to_le_bytes();
            self.event(5, &[0, a, b, reason]);
        }
    }

    /// Whether this message is the one that breaks the connection.
    fn breaks(&mut self) -> bool {
        if let Some(n) = &mut self.breaks_after {
            if *n == 0 {
                self.breaks_after = None;
                self.hang_up(8);
                return true;
            }
            *n -= 1;
        }
        false
    }

    /// The keyboard's messages, in pieces.
    pub fn says(&mut self, all: Said) {
        for (channel, mut message) in all {
            if !self.linked || self.breaks() {
                return;
            }
            if let Some(rng) = &mut self.mutate
                && rng.below(4) == 0
            {
                for _ in 0..=rng.below(3) {
                    let at = rng.below(message.len().max(1));
                    match rng.below(4) {
                        0 => message.truncate(at),
                        1 => message.insert(at.min(message.len()), rng.next() as u8),
                        _ => {
                            if let Some(b) = message.get_mut(at) {
                                *b = rng.next() as u8;
                            }
                        }
                    }
                }
            }
            let len = (message.len() as u16).to_le_bytes();
            self.pieces(&[&len[..], &channel.to_le_bytes(), &message].concat());
        }
    }

    pub fn pieces(&mut self, whole: &[u8]) {
        for (n, piece) in whole.chunks(self.keyboard.piece).enumerate() {
            let head = (HANDLE | if n == 0 { 0x2000 } else { 0x1000 }).to_le_bytes();
            let len = (piece.len() as u16).to_le_bytes();
            self.to_host.push_back([&[2][..], &head, &len, piece].concat());
        }
    }

    /// The keyboard's input report.
    pub fn report(&mut self, handle: u16, report: &[u8]) {
        self.says(vec![(4, [&[0x1b][..], &handle.to_le_bytes(), report].concat())]);
    }

    pub fn types(&mut self, digits: u32) {
        let said = self.keyboard.types(digits);
        self.says(said);
    }

    /// The keyboard advertises.
    pub fn advertises(&mut self) {
        let k = &self.keyboard;
        if !self.scanning || k.asleep {
            return;
        }
        let looks = k.looks.to_le_bytes();
        let mut said = vec![2, 1, if k.pairing_mode { 6 } else { 4 }, 3, 3, 0x12, 0x18];
        if k.looks != 0 {
            said.extend([3, 0x19, looks[0], looks[1]]);
        }
        let name = [&[k.name.len() as u8 + 1, 9][..], k.name].concat();
        let (kind, address) = k.address;
        self.hears_of(0, kind, &address, &said, -56);
        self.hears_of(4, kind, &address, &name, -56);
    }

    /// An advertising report.
    pub fn hears_of(&mut self, event: u8, kind: u8, address: &[u8; 6], said: &[u8], signal: i8) {
        let head = [2, 1, event, kind];
        let report = [&head[..], address, &[said.len() as u8], said, &[signal as u8]].concat();
        self.event(0x3e, &report);
    }

    fn command(&mut self, code: u16, p: &[u8]) {
        assert!(!self.outstanding, "a command before the answer to the one before");
        self.outstanding = true;
        let handle = HANDLE.to_le_bytes();
        match code {
            0x0c03 => {
                (self.linked, self.scanning, self.connecting) = (false, false, false);
                self.complete(code, &[0]);
            }
            0x1002 => {
                let mut all = [0; 65];
                all[35] = if self.curve || self.lies { 6 } else { 0 };
                self.complete(code, &all);
            }
            0x1009 => self.complete(code, &[&[0][..], &HOST.1].concat()),
            0x0c01 | 0x2001 => {
                assert_eq!(p.len(), 8);
                self.complete(code, &[0]);
            }
            0x2002 => {
                let len = (self.acl_len as u16).to_le_bytes();
                let own = [0, len[0], len[1], self.buffers];
                self.credits = self.buffers.into();
                self.complete(code, if self.shared_buffers { &[0; 4] } else { &own });
            }
            0x1005 => {
                let len = (self.acl_len as u16).to_le_bytes();
                self.complete(code, &[0, len[0], len[1], 64, self.buffers, 0, 1, 0]);
            }
            0x200b => {
                assert_eq!(p.len(), 7);
                self.complete(code, &[0]);
            }
            0x200c => {
                assert_eq!(p.len(), 2);
                assert_ne!(self.scanning, p[0] == 1, "scanning, or not, already");
                self.scanning = p[0] == 1;
                self.complete(code, &[0]);
            }
            0x200d => {
                assert_eq!(p.len(), 25);
                assert!(!self.scanning && !self.linked && !self.connecting);
                self.status(code, 0);
                let there = p[5] == self.keyboard.address.0 && p[6..12] == self.keyboard.address.1;
                if there && !self.keyboard.asleep {
                    self.linked = true;
                    self.keyboard.connected(&HOST);
                    let event =
                        [&[1, 0][..], &handle, &[0], &p[5..12], &p[15..17], &p[17..21], &[0]];
                    self.event(0x3e, &event.concat());
                    if self.keyboard.fault == Fault::TypesInClear {
                        self.report(KEYS, &[0, 0, 4, 0, 0, 0, 0, 0]);
                    }
                } else {
                    self.connecting = true;
                }
            }
            0x200e => {
                if std::mem::take(&mut self.connecting) {
                    self.complete(code, &[0]);
                    let gone = [&[1, 2][..], &[0; 17]].concat();
                    self.event(0x3e, &gone);
                } else {
                    self.complete(code, &[0x0c]);
                }
            }
            0x2013 => {
                assert_eq!((p.len(), &p[..2]), (14, &handle[..]));
                self.updates.push(p[2..10].to_vec());
                self.status(code, 0);
                let event = [&[3, 0][..], &handle, &p[4..10]].concat();
                self.event(0x3e, &event);
            }
            0x2020 | 0x2021 => {
                assert_eq!(p.len(), if code == 0x2020 { 14 } else { 3 });
                self.updates.push(p[2..].to_vec());
                self.complete(code, &[&[0][..], &handle].concat());
            }
            0x2017 => {
                let out = e(&block(&p[..16]), &block(&p[16..]));
                self.complete(code, &[&[0][..], &rev(&out)].concat());
            }
            0x2018 => {
                let random = self.keyboard.rng.bytes::<8>();
                self.complete(code, &[&[0][..], &random].concat());
            }
            0x2025 if self.curve => {
                self.status(code, 0);
                let key = self.keyboard.rng.key();
                let (x, y) = point(&key);
                self.key = Some(key);
                self.curve_event(&[&[8, 0][..], &rev(&x), &rev(&y)].concat());
            }
            0x2026 if self.curve => {
                assert_eq!(p.len(), 64);
                self.status(code, 0);
                let key = self.key.as_ref().expect("a key pair");
                let out = shared(key, &rev(&p[..32]), &rev(&p[32..]));
                let out = out.map_or(vec![0xff; 32], |s| rev(&s));
                self.curve_event(&[&[9, 0][..], &out].concat());
            }
            0x2025 | 0x2026 => self.status(code, 1),
            0x2019 => {
                assert_eq!((p.len(), &p[..2]), (28, &handle[..]));
                if !self.linked {
                    return self.status(code, 2);
                }
                self.status(code, 0);
                let with = Kept {
                    rand: p[2..10].try_into().unwrap(),
                    ediv: u16::from_le_bytes([p[10], p[11]]),
                    ltk: block(&p[12..]),
                };
                let said = self.keyboard.encrypts(&with);
                let status = if said.is_some() { 0 } else { 6 };
                self.event(8, &[status, handle[0], handle[1], u8::from(said.is_some())]);
                self.says(said.unwrap_or_default());
            }
            0x0406 => {
                assert_eq!(p, [handle[0], handle[1], 0x13]);
                self.status(code, if self.linked { 0 } else { 2 });
                self.hang_up(0x16);
            }
            _ => panic!("command {code:#x}"),
        }
    }

    fn data(&mut self, packet: &[u8]) {
        let head = u16::from_le_bytes([packet[1], packet[2]]);
        let len = usize::from(u16::from_le_bytes([packet[3], packet[4]]));
        assert_eq!((head & 0xfff, packet.len()), (HANDLE, 5 + len));
        assert!(len <= self.acl_len, "a packet longer than the controller's buffers");
        self.credits = self.credits.checked_sub(1).expect("more packets than buffers");
        assert_eq!(head >> 12, u16::from(!self.partial.is_empty()), "first, or a continuation");
        self.partial.extend(&packet[5..]);
        let whole = 4 + usize::from(u16::from_le_bytes([self.partial[0], self.partial[1]]));
        assert!(self.partial.len() <= whole);
        let [a, b] = HANDLE.to_le_bytes();
        self.event(0x13, &[1, a, b, 1, 0]);
        if self.partial.len() == whole {
            let message = std::mem::take(&mut self.partial);
            if self.breaks() {
                return;
            }
            let channel = u16::from_le_bytes([message[2], message[3]]);
            let said = self.keyboard.hears(channel, &message[4..]);
            self.says(said);
        }
    }
}

impl Hci for Radio {
    fn send(&mut self, packet: &[u8]) -> bool {
        self.calls += 1;
        if self.busy && self.calls.is_multiple_of(3) {
            return false;
        }
        self.from_host.push(packet.to_vec());
        if self.dead {
            return true;
        }
        match packet[0] {
            1 => {
                assert_eq!(packet.len(), 4 + usize::from(packet[3]));
                self.command(u16::from_le_bytes([packet[1], packet[2]]), &packet[4..]);
            }
            // The connection may have ended while the packet was on its way.
            2 if !self.linked => {}
            2 => self.data(packet),
            _ => panic!("a packet of type {}", packet[0]),
        }
        true
    }

    fn receive(&mut self, buf: &mut [u8]) -> Option<usize> {
        self.given = self.given.checked_sub(1)?;
        let packet = self.to_host.pop_front()?;
        match packet[..] {
            [4, 0x0e | 0x0f, ..] => self.outstanding = false,
            [4, 0x13, _, _, _, _, 1, ..] => self.credits += 1,
            _ => {}
        }
        let len = packet.len().min(buf.len());
        buf[..len].copy_from_slice(&packet[..len]);
        Some(packet.len())
    }
}
