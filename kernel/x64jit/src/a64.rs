//! The A64 encoder: one function per instruction form the translator and
//! the kernel's stubs emit, each returning the instruction's 32-bit word.
//! Encodings from the Arm Architecture Reference Manual for A-profile
//! (DDI 0487), chapter C4 "A64 Instruction Set Encoding" and each
//! instruction's page in C6. Checked against the manual's encodings
//! (`golden`, the unit tests) and against llvm-objdump's reading of the
//! same words (`cargo xtask x64jit-check`).
//!
//! The functions are `const` and take registers as `R` (0-30; 31 is the
//! zero register or SP, as the form says). An out-of-range field is a
//! caller's bug: the functions mask every field to its width, so a bad
//! value gives another instruction, never a word outside the form (the
//! translator checks ranges before it calls, e.g. `add_imm` only with
//! `imm < 4096`).

/// A general-purpose register (0-30), or 31: XZR/WZR or SP by form.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct R(pub u8);

pub const XZR: R = R(31);
pub const SP: R = R(31);

/// Operand width: W (32-bit) or X (64-bit) registers (the `sf` bit).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum W {
    W32 = 0,
    X64 = 1,
}

/// Condition codes (C1.2.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cond {
    Eq = 0,
    Ne = 1,
    /// Carry set (HS).
    Cs = 2,
    /// Carry clear (LO).
    Cc = 3,
    Mi = 4,
    Pl = 5,
    Vs = 6,
    Vc = 7,
    Hi = 8,
    Ls = 9,
    Ge = 10,
    Lt = 11,
    Gt = 12,
    Le = 13,
    Al = 14,
}

impl Cond {
    /// The opposite condition (the low bit flipped).
    pub const fn invert(self) -> Cond {
        Cond::from_bits(self as u32 ^ 1)
    }

    pub const fn from_bits(v: u32) -> Cond {
        match v & 15 {
            0 => Cond::Eq,
            1 => Cond::Ne,
            2 => Cond::Cs,
            3 => Cond::Cc,
            4 => Cond::Mi,
            5 => Cond::Pl,
            6 => Cond::Vs,
            7 => Cond::Vc,
            8 => Cond::Hi,
            9 => Cond::Ls,
            10 => Cond::Ge,
            11 => Cond::Lt,
            12 => Cond::Gt,
            13 => Cond::Le,
            _ => Cond::Al,
        }
    }
}

/// The shift of a shifted-register operand.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Shift {
    Lsl = 0,
    Lsr = 1,
    Asr = 2,
    Ror = 3,
}

/// The size of a memory access (the `size` field: 1 << size bytes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Size {
    B = 0,
    H = 1,
    S = 2,
    D = 3,
}

impl Size {
    /// The access of `bytes` bytes (1, 2, 4, else 8).
    pub const fn of(bytes: u8) -> Size {
        match bytes {
            1 => Size::B,
            2 => Size::H,
            4 => Size::S,
            _ => Size::D,
        }
    }
}

const fn rd(r: R) -> u32 {
    (r.0 & 31) as u32
}
const fn rn(r: R) -> u32 {
    ((r.0 & 31) as u32) << 5
}
const fn rm(r: R) -> u32 {
    ((r.0 & 31) as u32) << 16
}
const fn sf(w: W) -> u32 {
    (w as u32) << 31
}

// ---- data processing, immediate (C4.1.92) ------------------------------

/// ADD/ADDS/SUB/SUBS (immediate): `op` 0 add 1 sub, `s` sets flags;
/// `imm` 12 bits, `lsl12` shifts it by 12.
const fn addsub_imm(w: W, op: u32, s: u32, d: R, n: R, imm: u32, lsl12: bool) -> u32 {
    sf(w)
        | op << 30
        | s << 29
        | 0b100010 << 23
        | (lsl12 as u32) << 22
        | (imm & 0xfff) << 10
        | rn(n)
        | rd(d)
}

/// ADD Xd|SP, Xn|SP, #imm.
pub const fn add_imm(w: W, d: R, n: R, imm: u32) -> u32 {
    addsub_imm(w, 0, 0, d, n, imm, false)
}
/// ADDS Xd, Xn|SP, #imm (CMN with d = XZR).
pub const fn adds_imm(w: W, d: R, n: R, imm: u32) -> u32 {
    addsub_imm(w, 0, 1, d, n, imm, false)
}
/// SUB Xd|SP, Xn|SP, #imm.
pub const fn sub_imm(w: W, d: R, n: R, imm: u32) -> u32 {
    addsub_imm(w, 1, 0, d, n, imm, false)
}
/// SUBS Xd, Xn|SP, #imm (CMP with d = XZR).
pub const fn subs_imm(w: W, d: R, n: R, imm: u32) -> u32 {
    addsub_imm(w, 1, 1, d, n, imm, false)
}
/// ADD Xd|SP, Xn|SP, #imm, LSL #12.
pub const fn add_imm_lsl12(w: W, d: R, n: R, imm: u32) -> u32 {
    addsub_imm(w, 0, 0, d, n, imm, true)
}
/// SUB Xd|SP, Xn|SP, #imm, LSL #12.
pub const fn sub_imm_lsl12(w: W, d: R, n: R, imm: u32) -> u32 {
    addsub_imm(w, 1, 0, d, n, imm, true)
}

/// Logical (immediate): `opc` 0 AND, 1 ORR, 2 EOR, 3 ANDS; `nrs` the
/// N:immr:imms fields of `logical_imm`.
const fn logic_imm(w: W, opc: u32, d: R, n: R, nrs: u32) -> u32 {
    sf(w) | opc << 29 | 0b100100 << 23 | (nrs & 0x1fff) << 10 | rn(n) | rd(d)
}
/// AND Xd|SP, Xn, #bitmask (`nrs` from `logical_imm`).
pub const fn and_imm(w: W, d: R, n: R, nrs: u32) -> u32 {
    logic_imm(w, 0, d, n, nrs)
}
pub const fn orr_imm(w: W, d: R, n: R, nrs: u32) -> u32 {
    logic_imm(w, 1, d, n, nrs)
}
pub const fn eor_imm(w: W, d: R, n: R, nrs: u32) -> u32 {
    logic_imm(w, 2, d, n, nrs)
}
/// ANDS Xd, Xn, #bitmask (TST with d = XZR).
pub const fn ands_imm(w: W, d: R, n: R, nrs: u32) -> u32 {
    logic_imm(w, 3, d, n, nrs)
}

/// The N:immr:imms encoding of `value` as a logical immediate of width
/// `w` (DecodeBitMasks' inverse, C6.2 "AND (immediate)"): a pattern of
/// 2, 4, ..., 64 bits repeated, each a rotated run of ones. None for 0,
/// all ones, and values that are not such a pattern.
pub const fn logical_imm(w: W, value: u64) -> Option<u32> {
    let width: u32 = if matches!(w, W::X64) { 64 } else { 32 };
    let v = if width == 32 {
        if value >> 32 != 0 {
            return None;
        }
        value | value << 32
    } else {
        value
    };
    if v == 0 || v == u64::MAX {
        return None;
    }
    // The smallest element size the value repeats at.
    let mut size: u32 = 64;
    while size > 2 {
        let half = size / 2;
        let mask = (1u64 << half) - 1;
        if (v & mask) != ((v >> half) & mask) {
            break;
        }
        size = half;
    }
    let mask = if size == 64 { u64::MAX } else { (1u64 << size) - 1 };
    let elem = v & mask;
    // Rotate the element right until its ones are a run from bit 0.
    let ones = elem.count_ones();
    let mut rot: u32 = 0;
    while rot < size {
        let r = if rot == 0 { elem } else { ((elem >> rot) | (elem << (size - rot))) & mask };
        if r == (1u64 << ones) - 1 {
            // elem = ROR(run, size - rot): immr is the right rotation
            // that makes elem from the run.
            let immr = (size - rot) % size;
            let n: u32 = if size == 64 { 1 } else { 0 };
            // imms: the element size's marker (ones above a zero) and
            // the run's length minus one.
            let imms = ((!(size * 2 - 1)) & 0x3f) | (ones - 1);
            return Some(n << 12 | immr << 6 | imms);
        }
        rot += 1;
    }
    None
}

/// Move wide: `opc` 0 MOVN, 2 MOVZ, 3 MOVK; `hw` the 16-bit chunk.
const fn movw(w: W, opc: u32, d: R, imm16: u32, hw: u32) -> u32 {
    sf(w) | opc << 29 | 0b100101 << 23 | (hw & 3) << 21 | (imm16 & 0xffff) << 5 | rd(d)
}
pub const fn movn(w: W, d: R, imm16: u32, hw: u32) -> u32 {
    movw(w, 0, d, imm16, hw)
}
pub const fn movz(w: W, d: R, imm16: u32, hw: u32) -> u32 {
    movw(w, 2, d, imm16, hw)
}
pub const fn movk(w: W, d: R, imm16: u32, hw: u32) -> u32 {
    movw(w, 3, d, imm16, hw)
}

/// Bitfield: `opc` 0 SBFM, 1 BFM, 2 UBFM (N = sf).
const fn bitfield(w: W, opc: u32, d: R, n: R, immr: u32, imms: u32) -> u32 {
    sf(w)
        | opc << 29
        | 0b100110 << 23
        | (w as u32) << 22
        | (immr & 0x3f) << 16
        | (imms & 0x3f) << 10
        | rn(n)
        | rd(d)
}
pub const fn sbfm(w: W, d: R, n: R, immr: u32, imms: u32) -> u32 {
    bitfield(w, 0, d, n, immr, imms)
}
pub const fn bfm(w: W, d: R, n: R, immr: u32, imms: u32) -> u32 {
    bitfield(w, 1, d, n, immr, imms)
}
pub const fn ubfm(w: W, d: R, n: R, immr: u32, imms: u32) -> u32 {
    bitfield(w, 2, d, n, immr, imms)
}
const fn bits(w: W) -> u32 {
    if matches!(w, W::X64) { 64 } else { 32 }
}
/// LSL Xd, Xn, #shift (UBFM).
pub const fn lsl_imm(w: W, d: R, n: R, shift: u32) -> u32 {
    let b = bits(w);
    ubfm(w, d, n, (b - shift) % b, b - 1 - shift)
}
/// LSR Xd, Xn, #shift (UBFM).
pub const fn lsr_imm(w: W, d: R, n: R, shift: u32) -> u32 {
    ubfm(w, d, n, shift, bits(w) - 1)
}
/// ASR Xd, Xn, #shift (SBFM).
pub const fn asr_imm(w: W, d: R, n: R, shift: u32) -> u32 {
    sbfm(w, d, n, shift, bits(w) - 1)
}
/// UBFX Xd, Xn, #lsb, #width.
pub const fn ubfx(w: W, d: R, n: R, lsb: u32, width: u32) -> u32 {
    ubfm(w, d, n, lsb, lsb + width - 1)
}
/// SBFX Xd, Xn, #lsb, #width.
pub const fn sbfx(w: W, d: R, n: R, lsb: u32, width: u32) -> u32 {
    sbfm(w, d, n, lsb, lsb + width - 1)
}
/// BFI Xd, Xn, #lsb, #width: `width` low bits of Xn into Xd at `lsb`.
pub const fn bfi(w: W, d: R, n: R, lsb: u32, width: u32) -> u32 {
    let b = bits(w);
    bfm(w, d, n, (b - lsb) % b, width - 1)
}
/// BFXIL Xd, Xn, #lsb, #width: bits [lsb, lsb + width) of Xn into Xd's
/// low bits.
pub const fn bfxil(w: W, d: R, n: R, lsb: u32, width: u32) -> u32 {
    bfm(w, d, n, lsb, lsb + width - 1)
}
/// SXTB/SXTH/SXTW Xd, Wn: sign-extends the low `from` bits (8, 16, 32).
pub const fn sxt(w: W, d: R, n: R, from: u32) -> u32 {
    sbfm(w, d, n, 0, from - 1)
}
/// UXTB/UXTH Wd, Wn (UBFM; the 32-bit form zeroes the upper half).
pub const fn uxt(d: R, n: R, from: u32) -> u32 {
    ubfm(W::W32, d, n, 0, from - 1)
}

/// EXTR Xd, Xn, Xm, #lsb.
pub const fn extr(w: W, d: R, n: R, m: R, lsb: u32) -> u32 {
    sf(w) | 0b00100111 << 23 | (w as u32) << 22 | rm(m) | (lsb & 0x3f) << 10 | rn(n) | rd(d)
}

// ---- data processing, register (C4.1.95) --------------------------------

/// ADD/ADDS/SUB/SUBS (shifted register): `ops` is op:S (0 ADD, 1 ADDS,
/// 2 SUB, 3 SUBS).
const fn addsub_reg(w: W, ops: u32, d: R, n: R, m: R, sh: Shift, amount: u32) -> u32 {
    sf(w)
        | (ops & 3) << 29
        | 0b01011 << 24
        | (sh as u32) << 22
        | rm(m)
        | (amount & 0x3f) << 10
        | rn(n)
        | rd(d)
}
pub const fn add_reg(w: W, d: R, n: R, m: R) -> u32 {
    addsub_reg(w, 0, d, n, m, Shift::Lsl, 0)
}
pub const fn adds_reg(w: W, d: R, n: R, m: R) -> u32 {
    addsub_reg(w, 1, d, n, m, Shift::Lsl, 0)
}
pub const fn sub_reg(w: W, d: R, n: R, m: R) -> u32 {
    addsub_reg(w, 2, d, n, m, Shift::Lsl, 0)
}
pub const fn subs_reg(w: W, d: R, n: R, m: R) -> u32 {
    addsub_reg(w, 3, d, n, m, Shift::Lsl, 0)
}
/// ADD Xd, Xn, Xm, <shift> #amount.
pub const fn add_shifted(w: W, d: R, n: R, m: R, sh: Shift, amount: u32) -> u32 {
    addsub_reg(w, 0, d, n, m, sh, amount)
}
/// SUB Xd, Xn, Xm, <shift> #amount.
pub const fn sub_shifted(w: W, d: R, n: R, m: R, sh: Shift, amount: u32) -> u32 {
    addsub_reg(w, 2, d, n, m, sh, amount)
}

/// ADC/ADCS/SBC/SBCS.
const fn adc_sbc(w: W, op: u32, s: u32, d: R, n: R, m: R) -> u32 {
    sf(w) | op << 30 | s << 29 | 0b11010000 << 21 | rm(m) | rn(n) | rd(d)
}
pub const fn adc(w: W, d: R, n: R, m: R) -> u32 {
    adc_sbc(w, 0, 0, d, n, m)
}
pub const fn adcs(w: W, d: R, n: R, m: R) -> u32 {
    adc_sbc(w, 0, 1, d, n, m)
}
pub const fn sbc(w: W, d: R, n: R, m: R) -> u32 {
    adc_sbc(w, 1, 0, d, n, m)
}
pub const fn sbcs(w: W, d: R, n: R, m: R) -> u32 {
    adc_sbc(w, 1, 1, d, n, m)
}

/// Logical (shifted register): `opcn` is opc:N, opc 0 AND, 1 ORR, 2 EOR,
/// 3 ANDS, N negating the second operand (BIC, ORN, EON, BICS).
const fn logic_reg(w: W, opcn: u32, d: R, n: R, m: R, sh: Shift, amount: u32) -> u32 {
    sf(w)
        | (opcn >> 1 & 3) << 29
        | 0b01010 << 24
        | (sh as u32) << 22
        | (opcn & 1) << 21
        | rm(m)
        | (amount & 0x3f) << 10
        | rn(n)
        | rd(d)
}
pub const fn and_reg(w: W, d: R, n: R, m: R) -> u32 {
    logic_reg(w, 0, d, n, m, Shift::Lsl, 0)
}
pub const fn bic_reg(w: W, d: R, n: R, m: R) -> u32 {
    logic_reg(w, 1, d, n, m, Shift::Lsl, 0)
}
pub const fn orr_reg(w: W, d: R, n: R, m: R) -> u32 {
    logic_reg(w, 2, d, n, m, Shift::Lsl, 0)
}
pub const fn orn_reg(w: W, d: R, n: R, m: R) -> u32 {
    logic_reg(w, 3, d, n, m, Shift::Lsl, 0)
}
pub const fn eor_reg(w: W, d: R, n: R, m: R) -> u32 {
    logic_reg(w, 4, d, n, m, Shift::Lsl, 0)
}
pub const fn ands_reg(w: W, d: R, n: R, m: R) -> u32 {
    logic_reg(w, 6, d, n, m, Shift::Lsl, 0)
}
/// EOR Xd, Xn, Xm, <shift> #amount.
pub const fn eor_shifted(w: W, d: R, n: R, m: R, sh: Shift, amount: u32) -> u32 {
    logic_reg(w, 4, d, n, m, sh, amount)
}
/// ORR Xd, Xn, Xm, <shift> #amount.
pub const fn orr_shifted(w: W, d: R, n: R, m: R, sh: Shift, amount: u32) -> u32 {
    logic_reg(w, 2, d, n, m, sh, amount)
}
/// MOV Xd, Xm (ORR Xd, XZR, Xm; the 32-bit form zero-extends).
pub const fn mov_reg(w: W, d: R, m: R) -> u32 {
    orr_reg(w, d, XZR, m)
}
/// MVN Xd, Xm (ORN Xd, XZR, Xm).
pub const fn mvn(w: W, d: R, m: R) -> u32 {
    orn_reg(w, d, XZR, m)
}
/// MOV Xd|SP, Xn|SP (ADD #0): to or from SP.
pub const fn mov_sp(d: R, n: R) -> u32 {
    add_imm(W::X64, d, n, 0)
}

/// Conditional select: CSEL/CSINC/CSINV/CSNEG (`op`, `o2`).
const fn csel_form(w: W, op: u32, o2: u32, d: R, n: R, m: R, c: Cond) -> u32 {
    sf(w) | op << 30 | 0b11010100 << 21 | rm(m) | (c as u32) << 12 | o2 << 10 | rn(n) | rd(d)
}
pub const fn csel(w: W, d: R, n: R, m: R, c: Cond) -> u32 {
    csel_form(w, 0, 0, d, n, m, c)
}
pub const fn csinc(w: W, d: R, n: R, m: R, c: Cond) -> u32 {
    csel_form(w, 0, 1, d, n, m, c)
}
pub const fn csinv(w: W, d: R, n: R, m: R, c: Cond) -> u32 {
    csel_form(w, 1, 0, d, n, m, c)
}
pub const fn csneg(w: W, d: R, n: R, m: R, c: Cond) -> u32 {
    csel_form(w, 1, 1, d, n, m, c)
}
/// CSET Xd, cond (CSINC Xd, XZR, XZR, invert(cond)).
pub const fn cset(w: W, d: R, c: Cond) -> u32 {
    csinc(w, d, XZR, XZR, c.invert())
}

/// Data processing (2 source): UDIV, SDIV, LSLV, LSRV, ASRV, RORV.
const fn dp2(w: W, opcode: u32, d: R, n: R, m: R) -> u32 {
    sf(w) | 0b11010110 << 21 | rm(m) | opcode << 10 | rn(n) | rd(d)
}
pub const fn udiv(w: W, d: R, n: R, m: R) -> u32 {
    dp2(w, 0b000010, d, n, m)
}
pub const fn sdiv(w: W, d: R, n: R, m: R) -> u32 {
    dp2(w, 0b000011, d, n, m)
}
pub const fn lslv(w: W, d: R, n: R, m: R) -> u32 {
    dp2(w, 0b001000, d, n, m)
}
pub const fn lsrv(w: W, d: R, n: R, m: R) -> u32 {
    dp2(w, 0b001001, d, n, m)
}
pub const fn asrv(w: W, d: R, n: R, m: R) -> u32 {
    dp2(w, 0b001010, d, n, m)
}
pub const fn rorv(w: W, d: R, n: R, m: R) -> u32 {
    dp2(w, 0b001011, d, n, m)
}

/// Data processing (1 source): RBIT, REV16, REV32, REV, CLZ.
const fn dp1(w: W, opcode: u32, d: R, n: R) -> u32 {
    sf(w) | 1 << 30 | 0b11010110 << 21 | opcode << 10 | rn(n) | rd(d)
}
pub const fn rbit(w: W, d: R, n: R) -> u32 {
    dp1(w, 0b000000, d, n)
}
pub const fn rev16(w: W, d: R, n: R) -> u32 {
    dp1(w, 0b000001, d, n)
}
/// REV: the whole register's bytes reversed (REV Wd for 32 bits).
pub const fn rev(w: W, d: R, n: R) -> u32 {
    dp1(w, if matches!(w, W::X64) { 0b000011 } else { 0b000010 }, d, n)
}
pub const fn clz(w: W, d: R, n: R) -> u32 {
    dp1(w, 0b000100, d, n)
}

/// MADD Xd, Xn, Xm, Xa (MUL with a = XZR).
pub const fn madd(w: W, d: R, n: R, m: R, a: R) -> u32 {
    sf(w) | 0b0011011000 << 21 | rm(m) | ((a.0 & 31) as u32) << 10 | rn(n) | rd(d)
}
/// MSUB Xd, Xn, Xm, Xa.
pub const fn msub(w: W, d: R, n: R, m: R, a: R) -> u32 {
    madd(w, d, n, m, a) | 1 << 15
}
pub const fn mul(w: W, d: R, n: R, m: R) -> u32 {
    madd(w, d, n, m, XZR)
}
/// SMULH Xd, Xn, Xm.
pub const fn smulh(d: R, n: R, m: R) -> u32 {
    0x9b40_0000 | rm(m) | 31 << 10 | rn(n) | rd(d)
}
/// UMULH Xd, Xn, Xm.
pub const fn umulh(d: R, n: R, m: R) -> u32 {
    0x9bc0_0000 | rm(m) | 31 << 10 | rn(n) | rd(d)
}
/// SMADDL Xd, Wn, Wm, Xa (SMULL with a = XZR).
pub const fn smaddl(d: R, n: R, m: R, a: R) -> u32 {
    0x9b20_0000 | rm(m) | ((a.0 & 31) as u32) << 10 | rn(n) | rd(d)
}
/// UMADDL Xd, Wn, Wm, Xa (UMULL with a = XZR).
pub const fn umaddl(d: R, n: R, m: R, a: R) -> u32 {
    0x9ba0_0000 | rm(m) | ((a.0 & 31) as u32) << 10 | rn(n) | rd(d)
}

// ---- loads and stores (C4.1.94) ----------------------------------------

/// LDR/STR (unsigned offset): `opc` 0 store, 1 load, 2 signed load to
/// 64 bits; `offset` in bytes, a multiple of the size below 4096 sizes.
const fn ldst_uimm(size: Size, opc: u32, t: R, n: R, offset: u32) -> u32 {
    let scaled = offset >> (size as u32);
    (size as u32) << 30 | 0b111001 << 24 | opc << 22 | (scaled & 0xfff) << 10 | rn(n) | rd(t)
}
/// LDR (zero-extending for B, H, S) Wt/Xt, [Xn|SP, #offset].
pub const fn ldr(size: Size, t: R, n: R, offset: u32) -> u32 {
    ldst_uimm(size, 1, t, n, offset)
}
/// STR Wt/Xt, [Xn|SP, #offset].
pub const fn str(size: Size, t: R, n: R, offset: u32) -> u32 {
    ldst_uimm(size, 0, t, n, offset)
}
/// LDRSB/LDRSH/LDRSW Xt, [Xn|SP, #offset] (sign-extended to 64 bits).
pub const fn ldrs(size: Size, t: R, n: R, offset: u32) -> u32 {
    ldst_uimm(size, 2, t, n, offset)
}

/// The addressing of a load or store pair (C6.2: LDP, STP).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pair {
    /// [Xn|SP], #imm: the access at Xn, then Xn += imm.
    Post = 0b001,
    /// [Xn|SP, #imm]: no writeback.
    Offset = 0b010,
    /// [Xn|SP, #imm]!: Xn += imm, then the access there.
    Pre = 0b011,
}
/// STP Xt1, Xt2 (8 bytes each) with `mode`'s addressing, `offset` bytes
/// (a multiple of 8, -512..=504).
pub const fn stp(mode: Pair, t1: R, t2: R, n: R, offset: i32) -> u32 {
    0xa800_0000
        | (mode as u32) << 23
        | ((offset / 8) as u32 & 0x7f) << 15
        | (t2.0 as u32) << 10
        | rn(n)
        | rd(t1)
}
/// LDP Xt1, Xt2 (8 bytes each) with `mode`'s addressing.
pub const fn ldp(mode: Pair, t1: R, t2: R, n: R, offset: i32) -> u32 {
    stp(mode, t1, t2, n, offset) | 1 << 22
}

/// LDAR (load-acquire) of 1, 2, 4 or 8 bytes, zero-extended: Wt or Xt.
pub const fn ldar(size: Size, t: R, n: R) -> u32 {
    (size as u32) << 30 | 0x08df_fc00 | rn(n) | rd(t)
}
/// STLR (store-release) of 1, 2, 4 or 8 bytes.
pub const fn stlr(size: Size, t: R, n: R) -> u32 {
    (size as u32) << 30 | 0x089f_fc00 | rn(n) | rd(t)
}

/// LDAPR (load-acquire RCpc, FEAT_LRCPC) of 1, 2, 4 or 8 bytes,
/// zero-extended: Wt or Xt. Unlike LDAR it may be satisfied before an
/// earlier STLR to another address is seen (the store-to-load reordering
/// x86 allows too).
pub const fn ldapr(size: Size, t: R, n: R) -> u32 {
    (size as u32) << 30 | 0x38bf_c000 | rn(n) | rd(t)
}

/// The atomic memory operations of FEAT_LSE (C6.2: LDADD, LDCLR, LDEOR,
/// LDSET), each with acquire and release semantics (the AL forms): Rt
/// gets the old value (zero-extended), memory the old value op Rs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AtomicOp {
    Add = 0,
    /// Bit clear: memory AND NOT Rs.
    Clr = 1,
    Eor = 2,
    /// Bit set: memory OR Rs.
    Set = 3,
}
/// LD<op>AL Ws/Xs, Wt/Xt, [Xn|SP] of 1, 2, 4 or 8 bytes.
pub const fn ld_atomic_al(size: Size, op: AtomicOp, s: R, t: R, n: R) -> u32 {
    (size as u32) << 30 | 0x38e0_0000 | rm(s) | (op as u32) << 12 | rn(n) | rd(t)
}
/// SWPAL Ws/Xs, Wt/Xt, [Xn|SP]: Rt gets the old value, memory Rs.
pub const fn swpal(size: Size, s: R, t: R, n: R) -> u32 {
    (size as u32) << 30 | 0x38e0_8000 | rm(s) | rn(n) | rd(t)
}
/// CASAL Ws/Xs, Wt/Xt, [Xn|SP]: if memory equals Rs, memory gets Rt;
/// Rs gets the old value either way.
pub const fn casal(size: Size, s: R, t: R, n: R) -> u32 {
    (size as u32) << 30 | 0x08e0_fc00 | rm(s) | rn(n) | rd(t)
}
/// CASPAL Xs, X(s+1), Xt, X(t+1), [Xn|SP]: the 16-byte compare and
/// swap (s and t even; the first register of each pair the low half).
pub const fn caspal(s: R, t: R, n: R) -> u32 {
    0x4860_fc00 | rm(s) | rn(n) | rd(t)
}

// ---- SIMD and floating point (C4.1.95, C4.1.96) --------------------------

/// LDR Qt/Dt/St, [Xn|SP] (`bytes` 16, 8 or 4; a D or S load zeroes the
/// rest of the register).
pub const fn ldr_v(bytes: u32, t: R, n: R) -> u32 {
    let op = match bytes {
        16 => 0x3dc0_0000,
        8 => 0xfd40_0000,
        _ => 0xbd40_0000,
    };
    op | rn(n) | rd(t)
}
/// STR Qt/Dt/St, [Xn|SP].
pub const fn str_v(bytes: u32, t: R, n: R) -> u32 {
    let op = match bytes {
        16 => 0x3d80_0000,
        8 => 0xfd00_0000,
        _ => 0xbd00_0000,
    };
    op | rn(n) | rd(t)
}
/// The three-register logical operations on 16 bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VLogic {
    And = 0x4e20_1c00,
    /// Vn AND NOT Vm.
    Bic = 0x4e60_1c00,
    Orr = 0x4ea0_1c00,
    Eor = 0x6e20_1c00,
}
/// AND/BIC/ORR/EOR Vd.16B, Vn.16B, Vm.16B (ORR of a register with itself
/// is MOV).
pub const fn vlogic(op: VLogic, d: R, n: R, m: R) -> u32 {
    op as u32 | rm(m) | rn(n) | rd(d)
}
/// ADD/SUB/CMEQ Vd.T, Vn.T, Vm.T on lanes of `size` (16B, 8H, 4S, 2D).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VArith {
    Add = 0x4e20_8400,
    Sub = 0x6e20_8400,
    Cmeq = 0x6e20_8c00,
    /// Signed greater than.
    Cmgt = 0x4e20_3400,
}
pub const fn varith(op: VArith, size: Size, d: R, n: R, m: R) -> u32 {
    op as u32 | (size as u32) << 22 | rm(m) | rn(n) | rd(d)
}
/// INS Vd.S[0], Vn.S[0] (`bytes` 4) or Vd.D[0], Vn.D[0] (8): the low
/// element, the rest of Vd kept.
pub const fn ins_low(bytes: u32, d: R, n: R) -> u32 {
    ins_elem(if bytes == 8 { Size::D } else { Size::S }, d, 0, n, 0)
}
/// INS Vd.T[di], Vn.T[si] (MOV element): one lane of `size` copied, the
/// rest of Vd kept. imm5 holds the lane size (its lowest set bit) and
/// the destination's index above it, imm4 the source's index.
pub const fn ins_elem(size: Size, d: R, di: u32, n: R, si: u32) -> u32 {
    let imm5 = ((di << 1) | 1) << (size as u32);
    let imm4 = si << (size as u32);
    0x6e00_0400 | (imm5 & 31) << 16 | (imm4 & 15) << 11 | rn(n) | rd(d)
}
/// UMOV Xd, Vn.D[index] (MOV): a doubleword lane into a general register.
pub const fn umov_d(d: R, n: R, index: u32) -> u32 {
    0x4e00_3c00 | (((index & 1) << 4) | 0b1000) << 16 | rn(n) | rd(d)
}
/// The vector shifts by an immediate on 128 bits (Advanced SIMD shift by
/// immediate): SSHR and USHR by 1..=lane bits, SHL by 0..lane bits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VShift {
    Sshr = 0x4f00_0400,
    Ushr = 0x6f00_0400,
    Shl = 0x4f00_5400,
}
/// SSHR/USHR/SHL Vd.T, Vn.T, #shift on lanes of `size`: immh:immb is
/// twice the lane's bits less the shift for a right shift, the lane's
/// bits plus the shift for SHL.
pub const fn vshift(op: VShift, size: Size, d: R, n: R, shift: u32) -> u32 {
    let esize = 8u32 << (size as u32);
    let immhb = match op {
        VShift::Shl => esize + shift,
        _ => 2 * esize - shift,
    };
    op as u32 | (immhb & 0x7f) << 16 | rn(n) | rd(d)
}
/// EXT Vd.16B, Vn.16B, Vm.16B, #index: bytes `index..16` of Vn, then
/// bytes `0..index` of Vm (Vm:Vn shifted right by `index` bytes).
pub const fn ext(d: R, n: R, m: R, index: u32) -> u32 {
    0x6e00_0000 | rm(m) | (index & 15) << 11 | rn(n) | rd(d)
}
/// ZIP1 (`high` false: the low halves) or ZIP2 Vd.T, Vn.T, Vm.T: lanes of
/// `size` interleaved, Vn's first.
pub const fn zip(high: bool, size: Size, d: R, n: R, m: R) -> u32 {
    0x4e00_3800 | (high as u32) << 14 | (size as u32) << 22 | rm(m) | rn(n) | rd(d)
}
/// The saturating narrowings of signed lanes: SQXTN (to signed), SQXTUN
/// (to unsigned); either sets FPSR.QC when a lane saturates.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Narrow {
    Sqxtn = 0x0e21_4800,
    Sqxtun = 0x2e21_2800,
}
/// SQXTN/SQXTUN Vd.Tb, Vn.Ta (`upper` false: into the low half, the upper
/// half zeroed) or SQXTN2/SQXTUN2 (into the upper half, the low half
/// kept); `size` is the narrow lanes'.
pub const fn narrow(op: Narrow, upper: bool, size: Size, d: R, n: R) -> u32 {
    op as u32 | (upper as u32) << 30 | (size as u32) << 22 | rn(n) | rd(d)
}
/// XTN Vd.2S, Vn.2D: each 64-bit lane's low half, into the low 64 bits
/// (the upper half zeroed).
pub const fn xtn_2s(d: R, n: R) -> u32 {
    0x0ea1_2800 | rn(n) | rd(d)
}
/// UMULL Vd.2D, Vn.2S, Vm.2S: the low two 32-bit lanes multiplied,
/// unsigned, into 64-bit lanes.
pub const fn umull_2d(d: R, n: R, m: R) -> u32 {
    0x2ea0_c000 | rm(m) | rn(n) | rd(d)
}
/// FMOV Dd, Dn: the low 64 bits, the rest zeroed.
pub const fn fmov_d(d: R, n: R) -> u32 {
    0x1e60_4000 | rn(n) | rd(d)
}
/// FMOV Sd, Wn / Dd, Xn: a general register into the low element, the
/// rest zeroed.
pub const fn fmov_to_v(bytes: u32, d: R, n: R) -> u32 {
    (if bytes == 8 { 0x9e67_0000 } else { 0x1e27_0000 }) | rn(n) | rd(d)
}
/// FMOV Wd, Sn / Xd, Dn.
pub const fn fmov_from_v(bytes: u32, d: R, n: R) -> u32 {
    (if bytes == 8 { 0x9e66_0000 } else { 0x1e26_0000 }) | rn(n) | rd(d)
}

// ---- floating point (C4.1.96: scalar; C4.1.95: Advanced SIMD) ---------

/// A floating-point format: the scalar forms' `ftype`, the vector forms'
/// `sz` (S: .4S lanes, D: .2D).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fp {
    S = 0,
    D = 1,
}
/// The two-source arithmetic (the scalar forms' opcode field).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FArith {
    Mul = 0,
    Div = 1,
    Add = 2,
    Sub = 3,
}
/// FMUL/FDIV/FADD/FSUB Sd, Sn, Sm (or D): the rest of Vd zeroed.
pub const fn farith(op: FArith, f: Fp, d: R, n: R, m: R) -> u32 {
    0x1e20_0800 | (f as u32) << 22 | rm(m) | (op as u32) << 12 | rn(n) | rd(d)
}
/// FMUL/FDIV/FADD/FSUB Vd.T, Vn.T, Vm.T (4S or 2D).
pub const fn vfarith(op: FArith, f: Fp, d: R, n: R, m: R) -> u32 {
    let base = match op {
        FArith::Add => 0x4e20_d400,
        FArith::Sub => 0x4ea0_d400,
        FArith::Mul => 0x6e20_dc00,
        FArith::Div => 0x6e20_fc00,
    };
    base | (f as u32) << 22 | rm(m) | rn(n) | rd(d)
}
/// The lane compares: all ones where Vn = Vm, Vn >= Vm, Vn > Vm. EQ
/// signals (IOC) on an SNaN only, GE and GT on any NaN.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FCmp {
    Eq,
    Ge,
    Gt,
}
/// FCMEQ/FCMGE/FCMGT Sd, Sn, Sm (or D; scalar: the rest of Vd zeroed).
pub const fn fcm(op: FCmp, f: Fp, d: R, n: R, m: R) -> u32 {
    let base = match op {
        FCmp::Eq => 0x5e20_e400,
        FCmp::Ge => 0x7e20_e400,
        FCmp::Gt => 0x7ea0_e400,
    };
    base | (f as u32) << 22 | rm(m) | rn(n) | rd(d)
}
/// FCMEQ/FCMGE/FCMGT Vd.T, Vn.T, Vm.T (4S or 2D).
pub const fn vfcm(op: FCmp, f: Fp, d: R, n: R, m: R) -> u32 {
    fcm(op, f, d, n, m) & !(1 << 28) | 1 << 30
}
/// FSQRT Sd, Sn (or D).
pub const fn fsqrt(f: Fp, d: R, n: R) -> u32 {
    0x1e21_c000 | (f as u32) << 22 | rn(n) | rd(d)
}
/// FSQRT Vd.T, Vn.T.
pub const fn vfsqrt(f: Fp, d: R, n: R) -> u32 {
    0x6ea1_f800 | (f as u32) << 22 | rn(n) | rd(d)
}
/// FRINTX Sd, Sn (or D): to an integral value in FPCR's rounding mode,
/// IXC when that is inexact.
pub const fn frintx(f: Fp, d: R, n: R) -> u32 {
    0x1e27_4000 | (f as u32) << 22 | rn(n) | rd(d)
}
/// FRINTX Vd.T, Vn.T.
pub const fn vfrintx(f: Fp, d: R, n: R) -> u32 {
    0x6e21_9800 | (f as u32) << 22 | rn(n) | rd(d)
}
/// FCVT between single and double: `to` from `from` (the other one).
pub const fn fcvt(to: Fp, from: Fp, d: R, n: R) -> u32 {
    0x1e20_4000 | (from as u32) << 22 | (0b100 | to as u32) << 15 | rn(n) | rd(d)
}
/// FCVTL Vd.2D, Vn.2S: the low two singles widened.
pub const fn fcvtl(d: R, n: R) -> u32 {
    0x0e61_7800 | rn(n) | rd(d)
}
/// FCVTN Vd.2S, Vn.2D: two doubles narrowed into the low half, the upper
/// half zeroed.
pub const fn fcvtn(d: R, n: R) -> u32 {
    0x0e61_6800 | rn(n) | rd(d)
}
/// FCMP/FCMPE Sn, Sm (or D): NZCV from the comparison (unordered 0011,
/// equal 0110, less 1000, greater 0010); FCMPE signals on any NaN, FCMP
/// on an SNaN only.
pub const fn fcmp(f: Fp, n: R, m: R, signaling: bool) -> u32 {
    0x1e20_2000 | (f as u32) << 22 | rm(m) | rn(n) | if signaling { 0x10 } else { 0 }
}
/// SCVTF Sd/Dd, Wn/Xn: a signed integer converted in FPCR's rounding mode.
pub const fn scvtf(w: W, f: Fp, d: R, n: R) -> u32 {
    sf(w) | 0x1e22_0000 | (f as u32) << 22 | rn(n) | rd(d)
}
/// FCVTZS Wd/Xd, Sn/Dn: truncated, saturated with IOC out of range or
/// for a NaN.
pub const fn fcvtzs(w: W, f: Fp, d: R, n: R) -> u32 {
    sf(w) | 0x1e38_0000 | (f as u32) << 22 | rn(n) | rd(d)
}
/// SCVTF Vd.T, Vn.T (4S or 2D).
pub const fn vscvtf(f: Fp, d: R, n: R) -> u32 {
    0x4e21_d800 | (f as u32) << 22 | rn(n) | rd(d)
}
/// FCVTZS Vd.T, Vn.T (4S or 2D).
pub const fn vfcvtzs(f: Fp, d: R, n: R) -> u32 {
    0x4ea1_b800 | (f as u32) << 22 | rn(n) | rd(d)
}
/// SQXTN Vd.2S, Vn.2D: saturated (FPSR.QC) into the low half, the upper
/// half zeroed.
pub const fn sqxtn(d: R, n: R) -> u32 {
    0x0ea1_4800 | rn(n) | rd(d)
}
/// SXTL Vd.2D, Vn.2S (SSHLL #0): the low two words sign-extended.
pub const fn sxtl(d: R, n: R) -> u32 {
    0x0f20_a400 | rn(n) | rd(d)
}
/// MVN Vd.16B, Vn.16B.
pub const fn vnot(d: R, n: R) -> u32 {
    0x6e20_5800 | rn(n) | rd(d)
}
/// BSL Vd.16B, Vn.16B, Vm.16B: each bit Vn's where Vd's is set, else Vm's.
pub const fn bsl(d: R, n: R, m: R) -> u32 {
    0x6e60_1c00 | rm(m) | rn(n) | rd(d)
}
/// MRS Xt, FPSR / MSR FPSR, Xt (the cumulative exception bits, QC).
pub const fn mrs_fpsr(t: R) -> u32 {
    0xd53b_4420 | rd(t)
}
pub const fn msr_fpsr(t: R) -> u32 {
    0xd51b_4420 | rd(t)
}
/// MRS Xt, FPCR / MSR FPCR, Xt.
pub const fn mrs_fpcr(t: R) -> u32 {
    0xd53b_4400 | rd(t)
}
pub const fn msr_fpcr(t: R) -> u32 {
    0xd51b_4400 | rd(t)
}

// ---- branches, exceptions, system (C4.1.93) -----------------------------

/// B to `words` instructions from here (signed, 26 bits).
pub const fn b(words: i32) -> u32 {
    0x1400_0000 | (words as u32 & 0x03ff_ffff)
}
/// BL.
pub const fn bl(words: i32) -> u32 {
    0x9400_0000 | (words as u32 & 0x03ff_ffff)
}
/// B.cond (19 bits of words).
pub const fn b_cond(c: Cond, words: i32) -> u32 {
    0x5400_0000 | (words as u32 & 0x7ffff) << 5 | c as u32
}
/// CBZ/CBNZ Rt, `words`.
pub const fn cbz(w: W, t: R, words: i32) -> u32 {
    sf(w) | 0x3400_0000 | (words as u32 & 0x7ffff) << 5 | rd(t)
}
pub const fn cbnz(w: W, t: R, words: i32) -> u32 {
    sf(w) | 0x3500_0000 | (words as u32 & 0x7ffff) << 5 | rd(t)
}
/// TBZ/TBNZ Rt, #bit, `words` (14 bits).
pub const fn tbz(t: R, bit: u32, words: i32) -> u32 {
    (bit >> 5 & 1) << 31 | 0x3600_0000 | (bit & 31) << 19 | (words as u32 & 0x3fff) << 5 | rd(t)
}
pub const fn tbnz(t: R, bit: u32, words: i32) -> u32 {
    tbz(t, bit, words) | 1 << 24
}
/// ADR Xd, `words` instructions from here (signed: +-1 MiB).
pub const fn adr(d: R, words: i32) -> u32 {
    let bytes = (words * 4) as u32;
    0x1000_0000 | (bytes & 3) << 29 | (bytes >> 2 & 0x7ffff) << 5 | rd(d)
}
pub const fn br(n: R) -> u32 {
    0xd61f_0000 | rn(n)
}
pub const fn blr(n: R) -> u32 {
    0xd63f_0000 | rn(n)
}
pub const fn ret(n: R) -> u32 {
    0xd65f_0000 | rn(n)
}
/// SVC #imm16.
pub const fn svc(imm: u16) -> u32 {
    0xd400_0001 | (imm as u32) << 5
}
/// BRK #imm16.
pub const fn brk(imm: u16) -> u32 {
    0xd420_0000 | (imm as u32) << 5
}
pub const NOP: u32 = 0xd503_201f;
/// DMB ISH, ISHLD, ISHST; DSB ISH; ISB.
pub const DMB_ISH: u32 = 0xd503_3bbf;
pub const DMB_ISHLD: u32 = 0xd503_39bf;
pub const DMB_ISHST: u32 = 0xd503_3abf;
pub const DSB_ISH: u32 = 0xd503_3b9f;
pub const ISB: u32 = 0xd503_3fdf;
/// MRS Xt, NZCV.
pub const fn mrs_nzcv(t: R) -> u32 {
    0xd53b_4200 | rd(t)
}
/// MSR NZCV, Xt.
pub const fn msr_nzcv(t: R) -> u32 {
    0xd51b_4200 | rd(t)
}
/// CFINV (FEAT_FlagM): PSTATE.C inverted.
pub const CFINV: u32 = 0xd500_401f;

/// Where an instruction stream is written: a caller's buffer, filled
/// from the start. Writing past its end fails (`Full`) and leaves what
/// was written.
pub struct Asm<'a> {
    buf: &'a mut [u32],
    len: usize,
}

/// The buffer has no room for the instruction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Full;

impl<'a> Asm<'a> {
    pub fn new(buf: &'a mut [u32]) -> Self {
        Asm { buf, len: 0 }
    }

    /// Instructions written.
    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Room left, in instructions.
    pub fn room(&self) -> usize {
        self.buf.len() - self.len
    }

    pub fn emit(&mut self, word: u32) -> Result<(), Full> {
        let slot = self.buf.get_mut(self.len).ok_or(Full)?;
        *slot = word;
        self.len += 1;
        Ok(())
    }

    /// Replaces the instruction at `at` (a branch patched once its
    /// target is known).
    pub fn patch(&mut self, at: usize, word: u32) {
        if at < self.len {
            self.buf[at] = word;
        }
    }

    /// Forgets everything from `at` on (an instruction given up).
    pub fn truncate(&mut self, at: usize) {
        self.len = self.len.min(at);
    }

    /// The words written.
    pub fn words(&self) -> &[u32] {
        &self.buf[..self.len]
    }

    /// Xd = `value` in the fewest MOVZ/MOVN/MOVK: one per 16-bit chunk
    /// that is not all zeros (or all ones, from MOVN).
    pub fn mov_imm(&mut self, d: R, value: u64) -> Result<(), Full> {
        let chunks =
            [value as u16, (value >> 16) as u16, (value >> 32) as u16, (value >> 48) as u16];
        let zeros = chunks.iter().filter(|&&c| c == 0).count();
        let ones = chunks.iter().filter(|&&c| c == 0xffff).count();
        if ones > zeros {
            // MOVN for the first chunk that is not all ones, MOVK the rest.
            let mut first = true;
            for (hw, &c) in chunks.iter().enumerate() {
                if c == 0xffff {
                    continue;
                }
                if first {
                    self.emit(movn(W::X64, d, u32::from(!c), hw as u32))?;
                    first = false;
                } else {
                    self.emit(movk(W::X64, d, u32::from(c), hw as u32))?;
                }
            }
            if first {
                self.emit(movn(W::X64, d, 0, 0))?;
            }
            return Ok(());
        }
        let mut first = true;
        for (hw, &c) in chunks.iter().enumerate() {
            if c == 0 {
                continue;
            }
            if first {
                self.emit(movz(W::X64, d, u32::from(c), hw as u32))?;
                first = false;
            } else {
                self.emit(movk(W::X64, d, u32::from(c), hw as u32))?;
            }
        }
        if first {
            self.emit(movz(W::X64, d, 0, 0))?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn golden() {
        for g in crate::golden::GOLDEN {
            assert_eq!(
                g.word, g.manual,
                "{}: encoded {:#010x}, the manual {:#010x}",
                g.text, g.word, g.manual
            );
        }
    }

    /// DecodeBitMasks (the Arm ARM's pseudocode, "Shared Decode") over
    /// what `logical_imm` encodes: every encodable value comes back.
    fn decode_bit_masks(n: u32, imms: u32, immr: u32, width: u32) -> u64 {
        let len = 31 - ((n << 6) | (!imms & 0x3f)).leading_zeros();
        let esize = 1u32 << len;
        let levels = esize - 1;
        let s = imms & levels;
        let r = immr & levels;
        let welem: u64 = if s + 1 == 64 { u64::MAX } else { (1u64 << (s + 1)) - 1 };
        let emask = if esize == 64 { u64::MAX } else { (1u64 << esize) - 1 };
        let elem = if r == 0 { welem } else { ((welem >> r) | (welem << (esize - r))) & emask };
        let mut out = 0u64;
        let mut at = 0;
        while at < width {
            out |= elem << at;
            at += esize;
        }
        out
    }

    #[test]
    fn logical_immediates_round_trip() {
        let mut found = 0;
        // Every pattern: element size, run length, rotation.
        for esize in [2u32, 4, 8, 16, 32, 64] {
            for ones in 1..esize {
                for rot in 0..esize {
                    let emask = if esize == 64 { u64::MAX } else { (1u64 << esize) - 1 };
                    let run = (1u64 << ones) - 1;
                    let elem = if rot == 0 {
                        run
                    } else {
                        ((run >> rot) | (run << (esize - rot))) & emask
                    };
                    let mut v = 0u64;
                    let mut at = 0;
                    while at < 64 {
                        v |= elem << at;
                        at += esize;
                    }
                    let nrs = logical_imm(W::X64, v).expect("encodable");
                    let back = decode_bit_masks(nrs >> 12, nrs & 0x3f, (nrs >> 6) & 0x3f, 64);
                    assert_eq!(back, v, "esize {esize} ones {ones} rot {rot}");
                    if esize < 64 {
                        let v32 = v as u32 as u64;
                        let nrs = logical_imm(W::W32, v32).expect("encodable in 32 bits");
                        assert_eq!(nrs >> 12, 0);
                        let back = decode_bit_masks(0, nrs & 0x3f, (nrs >> 6) & 0x3f, 32);
                        assert_eq!(back & 0xffff_ffff, v32);
                    }
                    found += 1;
                }
            }
        }
        assert_eq!(found, 5334);
        for bad in [0u64, u64::MAX, 0x1234, 0x8000_0000_0000_0005] {
            assert!(logical_imm(W::X64, bad).is_none(), "{bad:#x}");
        }
        assert!(logical_imm(W::W32, 0x1_0000_0000).is_none());
    }

    #[test]
    fn mov_imm_is_shortest() {
        let mut buf = [0u32; 4];
        for (v, n) in [
            (0u64, 1),
            (0x1234, 1),
            (0x1234_0000, 1),
            (u64::MAX, 1),
            (0xffff_ffff_ffff_1234, 1),
            (0x1_0000_ffff, 2),
            (0x1234_5678_9abc_def0, 4),
        ] {
            let mut a = Asm::new(&mut buf);
            a.mov_imm(R(3), v).unwrap();
            assert_eq!(a.len(), n, "{v:#x}");
        }
        let mut small = [0u32; 1];
        let mut a = Asm::new(&mut small);
        assert_eq!(a.mov_imm(R(0), 0x1_0000_0001), Err(Full));
    }
}
