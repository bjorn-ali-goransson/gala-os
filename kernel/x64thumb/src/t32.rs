//! The Thumb-2 encoder (Armv8-M Architecture Reference Manual, C2.4): the
//! instructions the translator uses, each in its shortest form that does
//! what was asked. `golden` holds each form against an assembler's words.
//!
//! The 16-bit forms of most data-processing instructions set the flags
//! (outside an IT block). `Asm::keep` says that the flags are wanted later:
//! then only an instruction that is asked to set them may.

/// A register, r0 to r15.
pub type Reg = u8;
pub const SP: Reg = 13;
pub const LR: Reg = 14;
pub const PC: Reg = 15;

/// A condition.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Cond {
    Eq,
    Ne,
    /// C set: unsigned higher or same.
    Hs,
    Lo,
    Mi,
    Pl,
    Vs,
    Vc,
    Hi,
    Ls,
    Ge,
    Lt,
    Gt,
    Le,
}

impl Cond {
    pub const ALL: [Cond; 14] = {
        use Cond::*;
        [Eq, Ne, Hs, Lo, Mi, Pl, Vs, Vc, Hi, Ls, Ge, Lt, Gt, Le]
    };
}

/// A data-processing operation, by its number in the encoding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Alu {
    And = 0,
    Bic = 1,
    Orr = 2,
    Orn = 3,
    Eor = 4,
    Add = 8,
    Adc = 10,
    Sbc = 11,
    Sub = 13,
    Rsb = 14,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Shift {
    Lsl,
    Lsr,
    Asr,
    Ror,
}

/// The second operand.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op2 {
    R(Reg),
    /// Shifted by 1 to 31.
    S(Reg, Shift, u8),
    /// One `modified` can encode.
    I(u32),
}

/// What a load or store moves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mem {
    Ldr,
    Ldrb,
    Ldrh,
    Ldrsb,
    Ldrsh,
    Str,
    Strb,
    Strh,
}

impl Mem {
    /// The wide form with an offset of 12 bits; the narrow ones with an
    /// offset of 5 bits (0: none) and with a register; log2 of the size.
    fn codes(self) -> (u16, u16, u16, u32) {
        match self {
            Mem::Str => (0xf8c0, 0x6000, 0x5000, 2),
            Mem::Strh => (0xf8a0, 0x8000, 0x5200, 1),
            Mem::Strb => (0xf880, 0x7000, 0x5400, 0),
            Mem::Ldrsb => (0xf990, 0, 0x5600, 0),
            Mem::Ldr => (0xf8d0, 0x6800, 0x5800, 2),
            Mem::Ldrh => (0xf8b0, 0x8800, 0x5a00, 1),
            Mem::Ldrb => (0xf890, 0x7800, 0x5c00, 0),
            Mem::Ldrsh => (0xf9b0, 0, 0x5e00, 1),
        }
    }
}

/// The immediate of a data-processing instruction (C1.4.3,
/// ThumbExpandImm): a byte, one repeated, or eight bits anywhere.
pub fn modified(v: u32) -> Option<u16> {
    let b = v & 0xff;
    if v == b {
        return Some(b as u16);
    }
    if v == b << 16 | b {
        return Some(0x100 | b as u16);
    }
    let c = v >> 8 & 0xff;
    if v == c << 24 | c << 8 {
        return Some(0x200 | c as u16);
    }
    if v == b * 0x0101_0101 {
        return Some(0x300 | b as u16);
    }
    let zeros = v.leading_zeros();
    let turn = zeros + 8; // to the right, of a byte with its top bit set
    let byte = v.rotate_left(turn);
    (byte < 0x100).then_some((turn << 7) as u16 | byte as u16 & 0x7f)
}

/// Halfwords written one after the other. What does not fit or cannot be
/// encoded sets `bad`, and the block is not used.
pub struct Asm<'a> {
    pub buf: &'a mut [u8],
    /// Bytes written.
    pub at: usize,
    pub bad: bool,
    /// Only count.
    pub dry: bool,
    /// The flags are wanted: see the module.
    pub keep: bool,
    /// Instructions left in the IT block.
    it: u8,
}

impl<'a> Asm<'a> {
    pub fn new(buf: &'a mut [u8]) -> Self {
        Asm { buf, at: 0, bad: false, dry: false, keep: false, it: 0 }
    }

    pub fn half(&mut self, h: u16) {
        match self.buf.get_mut(self.at..self.at + 2) {
            Some(b) => b.copy_from_slice(&h.to_le_bytes()),
            None => self.bad |= !self.dry,
        }
        self.at += 2;
    }

    /// An instruction of 16 bits.
    fn n(&mut self, h: u16) {
        self.it = self.it.saturating_sub(1);
        self.half(h);
    }

    /// One of 32 bits.
    fn w(&mut self, a: u16, b: u16) {
        self.it = self.it.saturating_sub(1);
        self.half(a);
        self.half(b);
    }

    pub fn word(&mut self, v: u32) {
        self.half(v as u16);
        self.half((v >> 16) as u16);
    }

    /// A 16-bit form that sets the flags outside an IT block, and does not
    /// in one, will do.
    fn short(&self, s: bool) -> bool {
        if self.it > 0 { !s } else { s || !self.keep }
    }

    // --- Data processing -------------------------------------------------

    /// `op rd, rn, b`; `s`: the flags set.
    pub fn alu(&mut self, op: Alu, s: bool, rd: Reg, rn: Reg, b: Op2) {
        let short = self.short(s);
        let low = |r: Reg| r < 8;
        let (d, n) = (u16::from(rd), u16::from(rn));
        match b {
            Op2::R(rm) if short && low(rd) && low(rn) && low(rm) => {
                let m = u16::from(rm);
                match op {
                    Alu::Add => return self.n(0x1800 | m << 6 | n << 3 | d),
                    Alu::Sub => return self.n(0x1a00 | m << 6 | n << 3 | d),
                    Alu::Rsb => return self.n(0x1a00 | n << 6 | m << 3 | d),
                    _ => {}
                }
                let two = |code: u16, turn: bool| {
                    if rd == rn {
                        Some(code | m << 3 | d)
                    } else if turn && rd == rm {
                        Some(code | n << 3 | d)
                    } else {
                        None
                    }
                };
                let code = match op {
                    Alu::And => two(0x4000, true),
                    Alu::Eor => two(0x4040, true),
                    Alu::Adc => two(0x4140, true),
                    Alu::Sbc => two(0x4180, false),
                    Alu::Orr => two(0x4300, true),
                    Alu::Bic => two(0x4380, false),
                    _ => None,
                };
                if let Some(code) = code {
                    return self.n(code);
                }
            }
            Op2::R(rm) if op == Alu::Add && !s && (rd == rn || rd == rm) && rd < 13 => {
                let other = u16::from(if rd == rn { rm } else { rn });
                return self.n(0x4400 | (d & 8) << 4 | other << 3 | d & 7);
            }
            Op2::I(v) if short && low(rd) && low(rn) => {
                let v = v as u16 | if v > 0xff { 0x100 } else { 0 };
                match op {
                    Alu::Add if v < 8 => return self.n(0x1c00 | v << 6 | n << 3 | d),
                    Alu::Sub if v < 8 => return self.n(0x1e00 | v << 6 | n << 3 | d),
                    Alu::Add if rd == rn && v < 256 => return self.n(0x3000 | d << 8 | v),
                    Alu::Sub if rd == rn && v < 256 => return self.n(0x3800 | d << 8 | v),
                    Alu::Rsb if v == 0 => return self.n(0x4240 | n << 3 | d),
                    _ => {}
                }
            }
            _ => {}
        }
        self.alu_w(op, s, d, n, b);
    }

    /// The wide form.
    fn alu_w(&mut self, op: Alu, s: bool, d: u16, n: u16, b: Op2) {
        let head = (op as u16) << 5 | u16::from(s) << 4 | n;
        match b {
            Op2::R(m) => self.w(0xea00 | head, d << 8 | u16::from(m)),
            Op2::S(m, how, by) => {
                let by = u16::from(by);
                self.bad |= !(1..32).contains(&by);
                let shift = (by & 0x1c) << 10 | (by & 3) << 6 | (how as u16) << 4;
                self.w(0xea00 | head, shift | d << 8 | u16::from(m));
            }
            Op2::I(v) => match modified(v) {
                Some(i) => {
                    let (hi, lo) = ((i >> 11) << 10, (i >> 8 & 7) << 12 | i & 0xff);
                    self.w(0xf000 | hi | head, lo | d << 8);
                }
                None => self.bad = true,
            },
        }
    }

    pub fn cmp(&mut self, rn: Reg, b: Op2) {
        let n = u16::from(rn);
        match b {
            Op2::R(rm) if rn < 8 && rm < 8 => self.n(0x4280 | u16::from(rm) << 3 | n),
            Op2::R(rm) => self.n(0x4500 | (n & 8) << 4 | u16::from(rm) << 3 | n & 7),
            Op2::I(v) if rn < 8 && v < 256 => self.n(0x2800 | n << 8 | v as u16),
            _ => self.alu_w(Alu::Sub, true, 15, n, b),
        }
    }

    pub fn cmn(&mut self, rn: Reg, b: Op2) {
        match b {
            Op2::R(rm) if rn < 8 && rm < 8 => {
                self.n(0x42c0 | u16::from(rm) << 3 | u16::from(rn));
            }
            _ => self.alu_w(Alu::Add, true, 15, rn.into(), b),
        }
    }

    pub fn tst(&mut self, rn: Reg, b: Op2) {
        match b {
            Op2::R(rm) if rn < 8 && rm < 8 => {
                self.n(0x4200 | u16::from(rm) << 3 | u16::from(rn));
            }
            _ => self.alu_w(Alu::And, true, 15, rn.into(), b),
        }
    }

    /// A copy; the flags stay.
    pub fn mov(&mut self, rd: Reg, rm: Reg) {
        if rd != rm {
            let d = u16::from(rd);
            self.n(0x4600 | (d & 8) << 4 | u16::from(rm) << 3 | d & 7);
        }
    }

    pub fn mvn(&mut self, rd: Reg, rm: Reg) {
        if self.short(false) && rd < 8 && rm < 8 {
            self.n(0x43c0 | u16::from(rm) << 3 | u16::from(rd));
        } else {
            self.alu_w(Alu::Orn, false, rd.into(), 15, Op2::R(rm));
        }
    }

    /// Any constant.
    pub fn imm(&mut self, rd: Reg, v: u32) {
        let d = u16::from(rd);
        if v < 256 && rd < 8 && self.short(false) {
            self.n(0x2000 | d << 8 | v as u16);
        } else if modified(v).is_some() {
            self.alu_w(Alu::Orr, false, d, 15, Op2::I(v));
        } else if modified(!v).is_some() {
            self.alu_w(Alu::Orn, false, d, 15, Op2::I(!v));
        } else {
            self.imm16(0xf240, d, v as u16);
            if v > 0xffff {
                self.imm16(0xf2c0, d, (v >> 16) as u16);
            }
        }
    }

    /// The low half; the upper one becomes 0.
    pub fn movw(&mut self, rd: Reg, v: u16) {
        self.imm16(0xf240, rd.into(), v);
    }

    /// MOVW and MOVT.
    fn imm16(&mut self, code: u16, d: u16, v: u16) {
        self.w(code | (v >> 11 & 1) << 10 | v >> 12, (v >> 8 & 7) << 12 | d << 8 | v & 0xff);
    }

    /// `rd = rn + v` for a `v` of -4095 to 4095; the flags stay.
    pub fn addw(&mut self, rd: Reg, rn: Reg, v: i32) {
        if v == 0 {
            return self.mov(rd, rn);
        }
        let by = v.unsigned_abs();
        let op = if v < 0 { Alu::Sub } else { Alu::Add };
        let narrow = rd < 8 && rn < 8 && (by < 8 || rd == rn && by < 256) && self.short(false);
        if narrow {
            return self.alu(op, false, rd, rn, Op2::I(by));
        }
        self.bad |= by > 4095;
        let by = by as u16;
        let code = if v < 0 { 0xf2a0 } else { 0xf200 };
        let low = (by >> 8 & 7) << 12 | u16::from(rd) << 8 | by & 0xff;
        self.w(code | (by >> 11 & 1) << 10 | u16::from(rn), low);
    }

    /// A shift by 1 to 31 (0: a copy).
    pub fn shift(&mut self, how: Shift, s: bool, rd: Reg, rm: Reg, by: u8) {
        if by == 0 {
            self.bad |= s;
            return self.mov(rd, rm);
        }
        if how != Shift::Ror && rd < 8 && rm < 8 && self.short(s) && by < 32 {
            let code = (how as u16) << 11 | u16::from(by) << 6;
            return self.n(code | u16::from(rm) << 3 | u16::from(rd));
        }
        self.alu_w(Alu::Orr, s, rd.into(), 15, Op2::S(rm, how, by));
    }

    /// A shift by a register's low byte.
    pub fn shift_by(&mut self, how: Shift, rd: Reg, rn: Reg, rm: Reg) {
        let (d, n, m) = (u16::from(rd), u16::from(rn), u16::from(rm));
        if rd == rn && rd < 8 && rm < 8 && self.short(false) {
            let code = [0x4080, 0x40c0, 0x4100, 0x41c0][how as usize];
            return self.n(code | m << 3 | d);
        }
        self.w(0xfa00 | (how as u16) << 5 | n, 0xf000 | d << 8 | m);
    }

    /// UBFX, or SBFX: `width` bits from `lsb` on.
    pub fn field(&mut self, signed: bool, rd: Reg, rn: Reg, lsb: u8, width: u8) {
        let (lsb, code) = (u16::from(lsb), if signed { 0xf340 } else { 0xf3c0 });
        let low = (lsb & 0x1c) << 10 | (lsb & 3) << 6 | (u16::from(width) - 1);
        self.w(code | u16::from(rn), low | u16::from(rd) << 8);
    }

    /// BFI: the low `width` bits of `rn` to `lsb` of `rd`.
    pub fn insert(&mut self, rd: Reg, rn: Reg, lsb: u8, width: u8) {
        let (l, msb) = (u16::from(lsb), u16::from(lsb + width - 1));
        let low = (l & 0x1c) << 10 | (l & 3) << 6 | msb;
        self.w(0xf360 | u16::from(rn), low | u16::from(rd) << 8);
    }

    /// The low 1 or 2 bytes (`half`) extended.
    pub fn extend(&mut self, signed: bool, half: bool, rd: Reg, rm: Reg) {
        let k = usize::from(!signed) * 2 + usize::from(!half);
        let (d, m) = (u16::from(rd), u16::from(rm));
        if rd < 8 && rm < 8 {
            self.n([0xb200, 0xb240, 0xb280, 0xb2c0][k] | m << 3 | d);
        } else {
            self.w([0xfa0f, 0xfa4f, 0xfa1f, 0xfa5f][k], 0xf080 | d << 8 | m);
        }
    }

    pub fn rev(&mut self, rd: Reg, rm: Reg) {
        let (d, m) = (u16::from(rd), u16::from(rm));
        if rd < 8 && rm < 8 {
            self.n(0xba00 | m << 3 | d)
        } else {
            self.w(0xfa90 | m, 0xf080 | d << 8 | m)
        }
    }

    pub fn mul(&mut self, rd: Reg, rn: Reg, rm: Reg) {
        self.w(0xfb00 | u16::from(rn), 0xf000 | u16::from(rd) << 8 | u16::from(rm));
    }

    /// `rd = rn * rm + ra`.
    pub fn mla(&mut self, rd: Reg, rn: Reg, rm: Reg, ra: Reg) {
        let low = u16::from(ra) << 12 | u16::from(rd) << 8 | u16::from(rm);
        self.w(0xfb00 | u16::from(rn), low);
    }

    /// UMULL, or SMULL: 64 bits.
    pub fn mull(&mut self, signed: bool, lo: Reg, hi: Reg, rn: Reg, rm: Reg) {
        let code = if signed { 0xfb80 } else { 0xfba0 };
        self.w(code | u16::from(rn), u16::from(lo) << 12 | u16::from(hi) << 8 | u16::from(rm));
    }

    /// UMAAL: `lo` and `hi` = `rn * rm + lo + hi`.
    pub fn umaal(&mut self, lo: Reg, hi: Reg, rn: Reg, rm: Reg) {
        let low = u16::from(lo) << 12 | u16::from(hi) << 8 | 0x60 | u16::from(rm);
        self.w(0xfbe0 | u16::from(rn), low);
    }

    pub fn udiv(&mut self, rd: Reg, rn: Reg, rm: Reg) {
        self.w(0xfbb0 | u16::from(rn), 0xf0f0 | u16::from(rd) << 8 | u16::from(rm));
    }

    pub fn sdiv(&mut self, rd: Reg, rn: Reg, rm: Reg) {
        self.w(0xfb90 | u16::from(rn), 0xf0f0 | u16::from(rd) << 8 | u16::from(rm));
    }

    /// `rd = ra - rn * rm`.
    pub fn mls(&mut self, rd: Reg, rn: Reg, rm: Reg, ra: Reg) {
        let low = u16::from(ra) << 12 | u16::from(rd) << 8 | 0x10 | u16::from(rm);
        self.w(0xfb00 | u16::from(rn), low);
    }

    /// `mem` from `off` bytes behind the BL that led here: LR is odd.
    pub fn mem_at_lr(&mut self, what: Mem, rt: Reg, off: u32) {
        let (wide, ..) = what.codes();
        let (rt, lr) = (u16::from(rt) << 12, u16::from(LR));
        match off.checked_sub(1) {
            Some(off) => self.w(wide | lr, rt | off as u16),
            // The form with an offset of -255 to 0.
            None => self.w(wide & !0x80 | lr, rt | 0xc01),
        }
    }

    /// A branch if `c` to code already written.
    pub fn b_if_back(&mut self, c: Cond, to: usize) {
        let by = to as i32 - (self.at as i32 + 4);
        if by >= -256 {
            self.n(0xd000 | (c as u16) << 8 | (by >> 1) as u16 & 0xff);
        } else {
            let at = self.b_if(c);
            self.lead(at, to);
        }
    }

    // --- Memory ------------------------------------------------------------

    /// At `rn + offset`, 0 to 4095.
    pub fn mem(&mut self, what: Mem, rt: Reg, rn: Reg, offset: u32) {
        let (wide, narrow, _, log) = what.codes();
        let (t, n) = (u16::from(rt), u16::from(rn));
        let scaled = offset >> log;
        if narrow != 0 && rt < 8 && rn < 8 && scaled < 32 && scaled << log == offset {
            return self.n(narrow | (scaled as u16) << 6 | n << 3 | t);
        }
        self.bad |= offset > 4095;
        self.w(wide | n, t << 12 | offset as u16);
    }

    /// At `rn + rm`.
    pub fn mem_at(&mut self, what: Mem, rt: Reg, rn: Reg, rm: Reg) {
        let (wide, _, narrow, _) = what.codes();
        let (t, n, m) = (u16::from(rt), u16::from(rn), u16::from(rm));
        if rt < 8 && rn < 8 && rm < 8 {
            self.n(narrow | m << 6 | n << 3 | t);
        } else {
            self.w(wide & !0x80 | n, t << 12 | m);
        }
    }

    /// LDRD, or STRD: at an offset of 0 to 1020, a multiple of 4.
    pub fn pair(&mut self, load: bool, a: Reg, b: Reg, rn: Reg, offset: u32) {
        self.bad |= offset > 1020 || !offset.is_multiple_of(4) || load && a == b;
        let code = if load { 0xe9d0 } else { 0xe9c0 };
        let low = u16::from(a) << 12 | u16::from(b) << 8 | (offset / 4) as u16;
        self.w(code | u16::from(rn), low);
    }

    /// LDMIA, or STMIA, `rn` staying.
    pub fn many(&mut self, load: bool, rn: Reg, list: u16) {
        self.w(if load { 0xe890 } else { 0xe880 } | u16::from(rn), list);
    }

    pub fn push(&mut self, list: u16) {
        if list & !(0xff | 1 << LR) == 0 {
            return self.n(0xb400 | (list >> LR) << 8 | list & 0xff);
        }
        self.w(0xe92d, list);
    }

    pub fn pop(&mut self, list: u16) {
        if list & !(0xff | 1 << PC) == 0 {
            return self.n(0xbc00 | (list >> PC) << 8 | list & 0xff);
        }
        self.w(0xe8bd, list);
    }

    /// SP goes up by `bytes`, a multiple of 4.
    pub fn add_sp(&mut self, bytes: u16) {
        self.n(0xb000 | (bytes / 4));
    }

    // --- Flags and branches --------------------------------------------------

    /// The next `then.len() + 1` instructions run if `c`, or if not where
    /// `then` says false.
    pub fn it(&mut self, c: Cond, then: &[bool]) {
        let first = c as u16 & 1;
        let mut mask = 0u16;
        for (i, t) in then.iter().enumerate() {
            mask |= (first ^ u16::from(!t)) << (3 - i);
        }
        mask |= 1 << (3 - then.len());
        self.half(0xbf00 | (c as u16) << 4 | mask);
        self.it = then.len() as u8 + 1;
    }

    /// The flags N, Z, C, V in bits 31 to 28.
    pub fn mrs(&mut self, rd: Reg) {
        self.w(0xf3ef, 0x8000 | u16::from(rd) << 8);
    }

    pub fn msr(&mut self, rn: Reg) {
        self.w(0xf380 | u16::from(rn), 0x8800);
    }

    pub fn bx(&mut self, rm: Reg) {
        self.n(0x4700 | u16::from(rm) << 3);
    }

    pub fn blx(&mut self, rm: Reg) {
        self.n(0x4780 | u16::from(rm) << 3);
    }

    /// A branch to `to`, an offset in the buffer or beyond it.
    pub fn b(&mut self, to: i32) {
        let by = to - (self.at as i32 + 4);
        if (-2048..2048).contains(&by) {
            self.n(0xe000 | (by >> 1) as u16 & 0x7ff);
        } else {
            self.b_w(to);
        }
    }

    /// The wide form, whatever the distance.
    pub fn b_w(&mut self, to: i32) {
        let [a, b] = branch(to - (self.at as i32 + 4), false);
        self.w(a, b);
    }

    pub fn bl(&mut self, to: i32) {
        let [a, b] = branch(to - (self.at as i32 + 4), true);
        self.w(a, b);
    }

    /// A conditional branch to be led somewhere by `land`: where it is.
    pub fn b_if(&mut self, c: Cond) -> usize {
        let at = self.at;
        self.w(0xf000 | (c as u16) << 6, 0x8000);
        at
    }

    /// The short form, for `land_short`.
    pub fn b_if_short(&mut self, c: Cond) -> usize {
        let at = self.at;
        self.n(0xd000 | (c as u16) << 8);
        at
    }

    /// The branch `b_if` wrote at `site` leads here.
    pub fn land(&mut self, site: usize) {
        self.lead(site, self.at);
    }

    /// The branch `b_if` wrote at `site` leads to `to`.
    pub fn lead(&mut self, site: usize, to: usize) {
        let by = (to as i32 - (site as i32 + 4)) >> 1;
        let Some(b) = self.buf.get_mut(site..site + 4) else { return self.bad |= !self.dry };
        let first = u16::from_le_bytes([b[0], b[1]]) & 0xfbc0;
        let (s, j2, j1) = (by >> 19 & 1, by >> 18 & 1, by >> 17 & 1);
        let first = first | (s << 10) as u16 | (by >> 11 & 0x3f) as u16;
        let second = 0x8000 | (j1 << 13 | j2 << 11) as u16 | by as u16 & 0x7ff;
        b[..2].copy_from_slice(&first.to_le_bytes());
        b[2..].copy_from_slice(&second.to_le_bytes());
    }

    /// The branch `b_if_short` wrote at `site` leads here.
    pub fn land_short(&mut self, site: usize) {
        let by = (self.at as i32 - (site as i32 + 4)) >> 1;
        self.bad |= !(-128..128).contains(&by);
        match self.buf.get_mut(site) {
            Some(b) => *b = by as u8,
            None => self.bad |= !self.dry,
        }
    }
}

/// B.W (T4), or BL, over `by` bytes from its own address + 4.
pub fn branch(by: i32, link: bool) -> [u16; 2] {
    let v = by >> 1;
    let s = v >> 31 & 1;
    let j1 = (v >> 22 ^ s ^ 1) & 1;
    let j2 = (v >> 21 ^ s ^ 1) & 1;
    let second = if link { 0xd000 } else { 0x9000 };
    [
        0xf000 | (s << 10) as u16 | (v >> 11 & 0x3ff) as u16,
        second | (j1 << 13 | j2 << 11) as u16 | v as u16 & 0x7ff,
    ]
}

/// `branch`'s distance, read back.
pub fn by([a, b]: [u16; 2]) -> i32 {
    let (a, b) = (u32::from(a), u32::from(b));
    let s = a >> 10 & 1;
    let (i1, i2) = (!(b >> 13 ^ s) & 1, !(b >> 11 ^ s) & 1);
    let by = s << 24 | i1 << 23 | i2 << 22 | (a & 0x3ff) << 12 | (b & 0x7ff) << 1;
    (by << 7) as i32 >> 7
}

/// B<c>.W (T3) over `by` bytes from its own address + 4.
pub fn branch_if(c: Cond, by: i32) -> [u16; 2] {
    let v = by >> 1;
    let (s, j2, j1) = (v >> 19 & 1, v >> 18 & 1, v >> 17 & 1);
    [
        0xf000 | (s << 10) as u16 | (c as u16) << 6 | (v >> 11 & 0x3f) as u16,
        0x8000 | (j1 << 13 | j2 << 11) as u16 | v as u16 & 0x7ff,
    ]
}

/// `branch_if`'s distance, read back.
pub fn by_if([a, b]: [u16; 2]) -> i32 {
    let (a, b) = (u32::from(a), u32::from(b));
    let (s, j1, j2) = (a >> 10 & 1, b >> 13 & 1, b >> 11 & 1);
    let by = s << 20 | j2 << 19 | j1 << 18 | (a & 0x3f) << 12 | (b & 0x7ff) << 1;
    (by << 11) as i32 >> 11
}
