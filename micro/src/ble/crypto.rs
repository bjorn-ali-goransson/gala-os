//! AES as the controller does it (HCI_LE_Encrypt, a block at a time), and
//! what pairing makes of it: AES-CMAC (RFC 4493) and the functions of the
//! Core Specification's Vol 3, Part H, 2.2. Values are big-endian here, as
//! the Specification writes them; `Calc` turns them round for the wire.

pub type Block = [u8; 16];

/// The longest message (f4's and f6's 65 bytes), in whole blocks.
const LONGEST: usize = 80;

/// What a calculation is for.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Goal {
    /// Our confirm value, or our check.
    Ours,
    /// The peer's, to compare.
    Theirs,
    /// c1's inner block, for `Ours` or `Theirs`.
    Inner {
        ours: bool,
    },
    /// f5's key T, then MacKey and LTK.
    Salted,
    Mac,
    Ltk,
    /// Legacy pairing's STK.
    Stk,
    /// Whether an address is the bonded keyboard's.
    Address,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Stage {
    Idle,
    /// One block, no CMAC.
    Plain,
    /// CMAC's L.
    Subkey,
    Chain,
}

/// One calculation at a time.
pub struct Calc {
    stage: Stage,
    goal: Goal,
    key: Block,
    message: [u8; LONGEST],
    chain: Block,
    len: u8,
    block: u8,
    /// The controller has the current block.
    pub sent: bool,
}

pub fn reversed<const N: usize>(mut bytes: [u8; N]) -> [u8; N] {
    bytes.reverse();
    bytes
}

fn xor(a: &mut [u8], b: &[u8]) {
    a.iter_mut().zip(b).for_each(|(a, b)| *a ^= b);
}

/// Times x in GF(2^128), RFC 4493's subkey step.
fn double(block: Block) -> Block {
    let n = u128::from_be_bytes(block);
    ((n << 1) ^ if n >> 127 == 1 { 0x87 } else { 0 }).to_be_bytes()
}

impl Default for Calc {
    fn default() -> Self {
        Self::new()
    }
}

impl Calc {
    pub const fn new() -> Self {
        Calc {
            stage: Stage::Idle,
            goal: Goal::Ours,
            key: [0; 16],
            message: [0; LONGEST],
            chain: [0; 16],
            len: 0,
            block: 0,
            sent: false,
        }
    }

    pub fn is_idle(&self) -> bool {
        self.stage == Stage::Idle
    }

    /// One AES block.
    pub fn aes(&mut self, goal: Goal, key: &Block, block: Block) {
        *self = Calc { stage: Stage::Plain, goal, key: *key, chain: block, ..Self::new() };
    }

    /// AES-CMAC of the parts, one after another.
    pub fn cmac(&mut self, goal: Goal, key: &Block, parts: &[&[u8]]) {
        *self = Calc { stage: Stage::Subkey, goal, key: *key, ..Self::new() };
        let bytes = parts.iter().flat_map(|p| p.iter());
        for (to, from) in self.message.iter_mut().zip(bytes) {
            *to = *from;
            self.len += 1;
        }
    }

    /// The next block for the controller: HCI_LE_Encrypt's parameters.
    pub fn input(&self) -> Option<[u8; 32]> {
        if self.stage == Stage::Idle || self.sent {
            return None;
        }
        let mut out = [0; 32];
        out[..16].copy_from_slice(&reversed(self.key));
        out[16..].copy_from_slice(&reversed(self.chain));
        Some(out)
    }

    /// The controller's answer to it; the result once that was the last.
    pub fn output(&mut self, answer: Block) -> Option<(Goal, Block)> {
        if !core::mem::take(&mut self.sent) {
            return None;
        }
        let answer = reversed(answer);
        let blocks = usize::from(self.len).div_ceil(16).max(1);
        match self.stage {
            Stage::Idle => return None,
            Stage::Plain => {
                self.stage = Stage::Idle;
                return Some((self.goal, answer));
            }
            Stage::Subkey => {
                let len = usize::from(self.len);
                let mut subkey = double(answer);
                if len == 0 || !len.is_multiple_of(16) {
                    subkey = double(subkey);
                    if let Some(end) = self.message.get_mut(len) {
                        *end = 0x80;
                    }
                }
                xor(&mut self.message[(blocks - 1) * 16..], &subkey);
                self.chain = [0; 16];
                self.stage = Stage::Chain;
            }
            Stage::Chain => {
                self.chain = answer;
                self.block += 1;
            }
        }
        let at = usize::from(self.block);
        if at == blocks {
            self.stage = Stage::Idle;
            return Some((self.goal, self.chain));
        }
        xor(&mut self.chain, &self.message[at * 16..]);
        None
    }

    // --- The Specification's functions ------------------------------------

    /// f4: a confirm value of Secure Connections.
    pub fn f4(&mut self, goal: Goal, u: &[u8; 32], v: &[u8; 32], x: &Block, z: u8) {
        self.cmac(goal, x, &[u, v, &[z]]);
    }

    /// f5's first half: T from the DHKey.
    pub fn f5_salted(&mut self, dhkey: &[u8; 32]) {
        const SALT: Block = 0x6c88_8391_aaf5_a538_6037_0bdb_5a60_83beu128.to_be_bytes();
        self.cmac(Goal::Salted, &SALT, &[dhkey]);
    }

    /// Its second: MacKey, or LTK.
    pub fn f5(&mut self, goal: Goal, t: &Block, n: [&Block; 2], a: [&[u8; 7]; 2]) {
        let counter = u8::from(goal == Goal::Ltk);
        self.cmac(goal, t, &[&[counter], b"btle", n[0], n[1], a[0], a[1], &[1, 0]]);
    }

    /// f6: a check value.
    pub fn f6(
        &mut self,
        goal: Goal,
        mac: &Block,
        n: [&Block; 2],
        r: &Block,
        io: &[u8; 3],
        a: [&[u8; 7]; 2],
    ) {
        self.cmac(goal, mac, &[n[0], n[1], r, io, a[0], a[1]]);
    }

    /// c1, legacy pairing's confirm value: the inner block. The requests
    /// as they were on the wire; the addresses with their type first.
    pub fn c1(
        &mut self,
        ours: bool,
        tk: &Block,
        r: &Block,
        req: &[u8; 7],
        res: &[u8; 7],
        a: [&[u8; 7]; 2],
    ) {
        let mut p1 = [0; 16];
        p1[..7].copy_from_slice(&reversed(*res));
        p1[7..14].copy_from_slice(&reversed(*req));
        (p1[14], p1[15]) = (a[1][0], a[0][0]);
        xor(&mut p1, r);
        self.aes(Goal::Inner { ours }, tk, p1);
    }

    /// Its outer block.
    pub fn c1_outer(&mut self, ours: bool, tk: &Block, mut inner: Block, a: [&[u8; 7]; 2]) {
        xor(&mut inner[4..10], &a[0][1..]);
        xor(&mut inner[10..], &a[1][1..]);
        self.aes(if ours { Goal::Ours } else { Goal::Theirs }, tk, inner);
    }

    /// s1: the STK, from the responder's random and the initiator's.
    pub fn s1(&mut self, tk: &Block, responder: &Block, initiator: &Block) {
        let mut r = [0; 16];
        r[..8].copy_from_slice(&responder[8..]);
        r[8..].copy_from_slice(&initiator[8..]);
        self.aes(Goal::Stk, tk, r);
    }

    /// ah: the hash a private address with this random part has under the
    /// key; `is_hash` compares.
    pub fn ah(&mut self, irk: &Block, address: &[u8; 6]) {
        let mut r = [0; 16];
        r[13..].copy_from_slice(&[address[5], address[4], address[3]]);
        self.aes(Goal::Address, irk, r);
    }
}

pub fn is_hash(result: &Block, address: &[u8; 6]) -> bool {
    result[13..] == [address[2], address[1], address[0]]
}

// --- The curve ------------------------------------------------------------

/// A number modulo P-256's prime, its low word first.
type Field = [u32; 8];
const P: Field = [!0, !0, !0, 0, 0, 0, 1, !0];
const B: Field = [
    0x27d2_604b,
    0x3bce_3c3e,
    0xcc53_b0f6,
    0x651d_06b0,
    0x7698_86bc,
    0xb3eb_bd55,
    0xaa3a_93e7,
    0x5ac6_35d8,
];

fn field(bytes: &[u8; 32]) -> Option<Field> {
    let mut n = [0; 8];
    for (to, from) in n.iter_mut().rev().zip(bytes.chunks_exact(4)) {
        *to = from.iter().fold(0, |n, &b| n << 8 | u32::from(b));
    }
    minus_p(&n).1.then_some(n)
}

/// n - p, and whether that is below zero.
fn minus_p(n: &Field) -> (Field, bool) {
    let (mut out, mut borrow) = ([0; 8], false);
    for ((out, &n), &p) in out.iter_mut().zip(n).zip(&P) {
        let (d, b1) = n.overflowing_sub(p);
        let (d, b2) = d.overflowing_sub(u32::from(borrow));
        (*out, borrow) = (d, b1 | b2);
    }
    (out, borrow)
}

fn add(a: &Field, b: &Field) -> Field {
    let (mut sum, mut carry) = ([0; 8], false);
    for ((sum, &a), &b) in sum.iter_mut().zip(a).zip(b) {
        let (s, c1) = a.overflowing_add(b);
        let (s, c2) = s.overflowing_add(u32::from(carry));
        (*sum, carry) = (s, c1 | c2);
    }
    let (less, below) = minus_p(&sum);
    if below && !carry { sum } else { less }
}

fn mul(a: &Field, b: &Field) -> Field {
    let mut out = [0; 8];
    for bit in (0..256).rev() {
        out = add(&out, &out);
        if b[bit / 32] >> (bit % 32) & 1 == 1 {
            out = add(&out, a);
        }
    }
    out
}

/// y^2 = x^3 - 3x + b. Not every controller checks the key it multiplies
/// (CVE-2018-5383), and a point off the curve gives ours away.
pub fn on_curve(x: &[u8; 32], y: &[u8; 32]) -> bool {
    let (Some(x), Some(y)) = (field(x), field(y)) else { return false };
    let minus_3 = [P[0] - 3, P[1], P[2], P[3], P[4], P[5], P[6], P[7]];
    mul(&y, &y) == add(&mul(&x, &add(&mul(&x, &x), &minus_3)), &B)
}
