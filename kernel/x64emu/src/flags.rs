//! RFLAGS, computed lazily: an arithmetic instruction records its
//! operation, operand size, operands and result, and the six status flags
//! (CF, PF, AF, ZF, SF, OF) are worked out only when something reads them
//! (a condition, PUSHF, LAHF, a system call's saved flags). The SDM's
//! definitions of each flag per instruction (Vol. 1 3.4.3, Vol. 2 each
//! instruction's "Flags Affected") are the source; flags it leaves
//! undefined are what the processor was observed to give where that is
//! cheap (tests/native.rs masks them).

pub const CF: u64 = 1 << 0;
pub const PF: u64 = 1 << 2;
pub const AF: u64 = 1 << 4;
pub const ZF: u64 = 1 << 6;
pub const SF: u64 = 1 << 7;
pub const TF: u64 = 1 << 8;
pub const IF: u64 = 1 << 9;
pub const DF: u64 = 1 << 10;
pub const OF: u64 = 1 << 11;
pub const AC: u64 = 1 << 18;
pub const ID: u64 = 1 << 21;
/// The status flags.
pub const STATUS: u64 = CF | PF | AF | ZF | SF | OF;
/// What user mode can change with POPF (IOPL, VM, VIF and VIP are not
/// changeable at CPL 3; IF is ignored there with IOPL 0).
pub const USER_WRITABLE: u64 = STATUS | TF | DF | AC | ID | (1 << 14) /* NT */;

/// The operation the status flags come from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    /// `bits` holds them.
    Bits,
    Add,
    /// ADC: `carry` is the carry in.
    Adc,
    Sub,
    /// SBB: `carry` is the borrow in.
    Sbb,
    /// AND, OR, XOR, TEST: CF = OF = 0.
    Logic,
    /// INC: `carry` is the CF it keeps.
    Inc,
    /// DEC: `carry` is the CF it keeps.
    Dec,
}

/// RFLAGS: the status flags as `op` left them, and the other bits.
#[derive(Clone, Copy, Debug)]
pub struct Flags {
    pub op: Op,
    /// Operand size in bytes.
    pub size: u8,
    pub a: u64,
    pub b: u64,
    pub res: u64,
    pub carry: u64,
    /// The status flags when `op` is `Bits`, and always every other bit
    /// (DF, TF, AC, ID, the reserved bit 1).
    pub bits: u64,
}

pub fn mask(size: u8) -> u64 {
    if size >= 8 { u64::MAX } else { (1u64 << (size * 8)) - 1 }
}

pub fn sign(size: u8) -> u64 {
    1u64 << (size * 8 - 1)
}

/// PF of a result: set when its low byte has an even number of ones.
pub(crate) fn parity(v: u64) -> u64 {
    // Bit n of the constant: whether n (4 bits) has an odd number.
    let v = v as u32 & 0xff;
    let odd = 0x6996u32 >> ((v ^ v >> 4) & 15) & 1;
    u64::from((odd ^ 1) << 2)
}

impl Default for Flags {
    fn default() -> Self {
        Self::new(0x202)
    }
}

impl Flags {
    pub const fn new(rflags: u64) -> Flags {
        Flags { op: Op::Bits, size: 8, a: 0, b: 0, res: 0, carry: 0, bits: rflags | 2 }
    }

    /// Records an operation's result (operands masked to `size`).
    #[inline]
    pub fn set(&mut self, op: Op, size: u8, a: u64, b: u64, res: u64) {
        let m = mask(size);
        self.op = op;
        self.size = size;
        self.a = a & m;
        self.b = b & m;
        self.res = res & m;
    }

    #[inline]
    pub fn set_carry(&mut self, op: Op, size: u8, a: u64, b: u64, res: u64, carry: bool) {
        self.set(op, size, a, b, res);
        self.carry = u64::from(carry);
    }

    /// The status flags.
    pub fn status(&self) -> u64 {
        let (size, a, b, res) = (self.size, self.a, self.b, self.res);
        let s = sign(size);
        let zf_sf_pf = |res: u64| {
            (if res == 0 { ZF } else { 0 }) | (if res & s != 0 { SF } else { 0 }) | parity(res)
        };
        match self.op {
            Op::Bits => self.bits & STATUS,
            Op::Add | Op::Adc => {
                let cf = res < a || (self.op == Op::Adc && self.carry != 0 && res == a);
                let of = (a ^ res) & (b ^ res) & s != 0;
                zf_sf_pf(res)
                    | (if cf { CF } else { 0 })
                    | (if of { OF } else { 0 })
                    | ((a ^ b ^ res) & AF)
            }
            Op::Sub | Op::Sbb => {
                let cf = a < b || (self.op == Op::Sbb && self.carry != 0 && a == b);
                let of = (a ^ b) & (a ^ res) & s != 0;
                zf_sf_pf(res)
                    | (if cf { CF } else { 0 })
                    | (if of { OF } else { 0 })
                    | ((a ^ b ^ res) & AF)
            }
            Op::Logic => zf_sf_pf(res),
            Op::Inc => {
                zf_sf_pf(res)
                    | self.carry
                    | (if res == s { OF } else { 0 })
                    | (if res & 0xf == 0 { AF } else { 0 })
            }
            Op::Dec => {
                zf_sf_pf(res)
                    | self.carry
                    | (if res == s - 1 { OF } else { 0 })
                    | (if res & 0xf == 0xf { AF } else { 0 })
            }
        }
    }

    /// CF alone (cheaper than `status`).
    #[inline]
    pub fn cf(&self) -> bool {
        match self.op {
            Op::Add => self.res < self.a,
            Op::Adc => self.res < self.a || (self.carry != 0 && self.res == self.a),
            Op::Sub => self.a < self.b,
            Op::Sbb => self.a < self.b || (self.carry != 0 && self.a == self.b),
            Op::Logic => false,
            Op::Inc | Op::Dec => self.carry != 0,
            Op::Bits => self.bits & CF != 0,
        }
    }

    #[inline]
    pub fn zf(&self) -> bool {
        match self.op {
            Op::Bits => self.bits & ZF != 0,
            _ => self.res == 0,
        }
    }

    /// RFLAGS as a whole.
    pub fn get(&self) -> u64 {
        (self.bits & !STATUS) | self.status() | 2
    }

    /// Sets RFLAGS as a whole (bit 1 always reads 1).
    pub fn put(&mut self, rflags: u64) {
        self.op = Op::Bits;
        self.bits = rflags | 2;
    }

    /// Replaces the status flags in `which` with those of `value`, the
    /// others staying as they are.
    pub fn put_status(&mut self, which: u64, value: u64) {
        let now = self.get();
        self.put((now & !which) | (value & which));
    }

    /// The top bit of a value of the operation's size.
    #[inline(always)]
    fn top(&self, v: u64) -> bool {
        let shift = u32::from(self.size) * 8;
        // 32 bits at a time: a 64-bit shift is dear on a 32-bit processor.
        if shift == 64 { ((v >> 32) as i32) < 0 } else { v as u32 >> (shift - 1) & 1 != 0 }
    }

    #[inline(always)]
    fn sf(&self) -> bool {
        if self.op == Op::Bits { self.bits & SF != 0 } else { self.top(self.res) }
    }

    #[inline(always)]
    fn of(&self) -> bool {
        match self.op {
            Op::Bits => self.bits & OF != 0,
            Op::Add | Op::Adc => self.top((self.a ^ self.res) & (self.b ^ self.res)),
            Op::Sub | Op::Sbb => self.top((self.a ^ self.b) & (self.a ^ self.res)),
            Op::Logic => false,
            Op::Inc => self.res == sign(self.size),
            Op::Dec => self.res == sign(self.size) - 1,
        }
    }

    /// The condition of a Jcc/SETcc/CMOVcc (its low four opcode bits).
    pub fn cond(&self, cc: u8) -> bool {
        let r = match cc >> 1 & 7 {
            0 => self.of(),
            1 => self.cf(),
            2 => self.zf(),
            3 => self.cf() || self.zf(),
            4 => self.sf(),
            5 if self.op == Op::Bits => self.bits & PF != 0,
            5 => parity(self.res) != 0,
            6 => self.sf() != self.of(),
            _ => self.zf() || self.sf() != self.of(),
        };
        r != (cc & 1 != 0)
    }
}

/// The status flags the SDM leaves undefined after the instruction `i`
/// (Vol. 2, each instruction's "Flags Affected"): where a processor's
/// values need not be the interpreter's, so a comparison with one masks
/// them (gala-um's `--interp-check`). A superset where the SDM's
/// condition depends on an operand (a shift's count).
pub fn undefined_after(i: &crate::decode::Insn) -> u64 {
    use crate::decode::Map::{M0F, Primary};
    match (i.map, i.op) {
        // IMUL (two and three operands): SF, ZF, AF, PF.
        (Primary, 0x69 | 0x6b) | (M0F, 0xaf) => SF | ZF | AF | PF,
        // Group 3: TEST (AF), MUL and IMUL (SF, ZF, AF, PF), DIV and
        // IDIV (all six).
        (Primary, 0xf6 | 0xf7) => match i.ext() {
            0 | 1 => AF,
            4 | 5 => SF | ZF | AF | PF,
            6 | 7 => STATUS,
            _ => 0,
        },
        // AND, OR, XOR, TEST: AF.
        (Primary, 0x08..=0x0d | 0x20..=0x25 | 0x30..=0x35 | 0x84 | 0x85 | 0xa8 | 0xa9) => AF,
        (Primary, 0x80..=0x83) if matches!(i.ext(), 1 | 4 | 6) => AF,
        // Shifts and rotates, SHLD, SHRD: OF for a count other than 1,
        // AF, and CF for a count of the width or more.
        (Primary, 0xc0 | 0xc1 | 0xd0..=0xd3) | (M0F, 0xa4 | 0xa5 | 0xac | 0xad) => CF | OF | AF,
        // BSF, BSR: all but ZF.
        (M0F, 0xbc | 0xbd) => CF | OF | SF | AF | PF,
        // BT, BTS, BTR, BTC: all but CF.
        (M0F, 0xa3 | 0xab | 0xb3 | 0xbb | 0xba) => OF | SF | ZF | AF | PF,
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn undefined(code: &[u8]) -> u64 {
        undefined_after(&crate::decode::decode_in(code, false).unwrap())
    }

    #[test]
    fn undefined_flags_by_instruction() {
        // imul rax, r13, 0x470 / imul eax, ecx: SF, ZF, AF, PF.
        assert_eq!(undefined(&[0x49, 0x69, 0xc5, 0x70, 0x04, 0, 0]), SF | ZF | AF | PF);
        assert_eq!(undefined(&[0x0f, 0xaf, 0xc1]), SF | ZF | AF | PF);
        // bsr rax, rax: all but ZF.
        assert_eq!(undefined(&[0x48, 0x0f, 0xbd, 0xc0]), STATUS & !ZF);
        // div rcx: all; test eax, eax and and eax, 1: AF.
        assert_eq!(undefined(&[0x48, 0xf7, 0xf1]), STATUS);
        assert_eq!(undefined(&[0x85, 0xc0]), AF);
        assert_eq!(undefined(&[0x83, 0xe0, 0x01]), AF);
        // shl eax, cl: CF, OF, AF; bt eax, 3: all but CF.
        assert_eq!(undefined(&[0xd3, 0xe0]), CF | OF | AF);
        assert_eq!(undefined(&[0x0f, 0xba, 0xe0, 0x03]), STATUS & !CF);
        // add, sub, cmp (and with 0x83, /0, /5, /7), inc: all defined.
        assert_eq!(undefined(&[0x01, 0xc8]), 0);
        assert_eq!(undefined(&[0x83, 0xc0, 0x01]), 0);
        assert_eq!(undefined(&[0x83, 0xf8, 0x01]), 0);
        assert_eq!(undefined(&[0xff, 0xc0]), 0);
    }

    #[test]
    fn add_sub_flags() {
        let mut f = Flags::default();
        f.set(Op::Add, 1, 0xff, 1, 0x100);
        assert_eq!(f.status() & (CF | ZF | AF | OF | SF), CF | ZF | AF);
        f.set(Op::Add, 1, 0x7f, 1, 0x80);
        assert_eq!(f.status() & (CF | ZF | OF | SF), OF | SF);
        f.set(Op::Sub, 4, 1, 2, 1u64.wrapping_sub(2));
        assert_eq!(f.status() & (CF | ZF | OF | SF), CF | SF);
        assert!(f.cond(0x2)); // B
        assert!(f.cond(0xc)); // L
        f.set(Op::Sub, 8, 5, 5, 0);
        assert!(f.cond(0x4) && f.cond(0x6) && f.cond(0xd) && !f.cond(0xf));
    }

    #[test]
    fn conditions_are_those_of_the_flags() {
        let values = [0, 1, 2, 0x7f, 0x80, 0xff, 0x7fff_ffff, 0x8000_0000, 0xffff_ffff];
        let wide = [i64::MAX as u64, i64::MIN as u64, u64::MAX, 0xffff_ffff_0000_0000];
        let mut rng = 1u64;
        let mut value = |k: usize| {
            rng = rng.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(k as u64);
            values.iter().chain(&wide).nth(k % 16).copied().unwrap_or(rng >> 7)
        };
        for k in 0..40_000 {
            let (a, b, cin) = (value(k), value(k / 16), k / 256 % 2 == 1);
            for size in [1, 2, 4, 8] {
                let (sum, less) = (a.wrapping_add(b), a.wrapping_sub(b));
                let c = u64::from(cin);
                for (op, b, res) in [
                    (Op::Add, b, sum),
                    (Op::Adc, b, sum.wrapping_add(c)),
                    (Op::Sub, b, less),
                    (Op::Sbb, b, less.wrapping_sub(c)),
                    (Op::Logic, b, a & b),
                    (Op::Inc, 1, a.wrapping_add(1)),
                    (Op::Dec, 1, a.wrapping_sub(1)),
                ] {
                    let mut f = Flags::default();
                    f.set_carry(op, size, a, b, res, cin);
                    let known = Flags::new(f.get());
                    assert_eq!(f.cf(), known.cf());
                    for cc in 0..16 {
                        assert_eq!(f.cond(cc), known.cond(cc), "{f:x?} {cc:x}");
                    }
                }
            }
        }
        for v in 0..=255u8 {
            assert_eq!(parity(v.into()) != 0, v.count_ones() % 2 == 0);
        }
    }

    #[test]
    fn put_and_get() {
        let mut f = Flags::new(0);
        assert_eq!(f.get(), 2);
        f.put(CF | DF | ZF);
        assert_eq!(f.get(), CF | DF | ZF | 2);
        f.set(Op::Logic, 8, 0, 0, 0);
        assert_eq!(f.get(), DF | ZF | PF | 2);
    }
}
