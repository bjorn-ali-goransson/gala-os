//! The x87's 80-bit extended format and its arithmetic, in software and
//! exact (SDM Vol. 1 ch. 4 and 8, "x86 programs on ARM64"): a 64-bit
//! significand with an explicit integer bit and a 15-bit exponent; each
//! result is worked out exactly (integer significands and a sticky bit)
//! and rounded once by the control word's RC to the precision its PC
//! names (24, 53 or 64 bits) with the extended exponent range kept, or to
//! a memory format's (binary32, binary64, an integer). The flags are the
//! status word's: IE, DE, ZE, OE, UE, PE, and C1 for a result rounded up.
//!
//! What the SDM leaves to the processor (the NaN a two-NaN operation
//! keeps, DE beside a NaN, the precision of the reduced precisions'
//! denormals, FPREM's partial step) is what the processor was observed
//! to do (tests/native.rs, the oracle).

/// The status word's exception flags (the control word's masks are at the
/// same bits), SF, ES and the condition codes (SDM Vol. 1 8.1.3).
pub const IE: u16 = 1 << 0;
pub const DE: u16 = 1 << 1;
pub const ZE: u16 = 1 << 2;
pub const OE: u16 = 1 << 3;
pub const UE: u16 = 1 << 4;
pub const PE: u16 = 1 << 5;
pub const SF: u16 = 1 << 6;
pub const ES: u16 = 1 << 7;
pub const C0: u16 = 1 << 8;
pub const C1: u16 = 1 << 9;
pub const C2: u16 = 1 << 10;
pub const C3: u16 = 1 << 14;
pub const B: u16 = 1 << 15;
/// The six exception flags.
pub const EXC: u16 = 0x3f;

/// The exponent bias and the extended format's normal range (the leading
/// bit's unbiased exponent).
const BIAS: i32 = 16383;
const EMIN: i32 = -16382;
const EMAX: i32 = 16383;
/// What an unmasked overflow or underflow adjusts a register result's
/// exponent by (SDM Vol. 1 8.5.4, 8.5.5).
const WRAP: i32 = 24576;

/// An 80-bit value: sign and exponent, and the significand with its
/// explicit integer bit (bit 63).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Ext {
    pub se: u16,
    pub sig: u64,
}

/// What an 80-bit encoding is (SDM Vol. 1 table 8-3 and 4.8.3).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Class {
    Zero,
    /// A denormal or a pseudo-denormal (exponent 0, integer bit set): both
    /// are operands (DE) with the smallest normal's exponent.
    Denormal,
    Normal,
    Inf,
    QNan,
    SNan,
    /// Pseudo-infinity, pseudo-NaN, unnormal: an invalid operand (IE).
    Unsupported,
}

const INT: u64 = 1 << 63;
const QUIET: u64 = 1 << 62;

impl Ext {
    /// The QNaN floating-point indefinite.
    pub const INDEFINITE: Ext = Ext { se: 0xffff, sig: 0xc000_0000_0000_0000 };
    pub const ONE: Ext = Ext { se: 0x3fff, sig: INT };

    pub fn from_bytes(b: &[u8; 10]) -> Ext {
        let mut s = [0u8; 8];
        s.copy_from_slice(&b[..8]);
        Ext { se: u16::from_le_bytes([b[8], b[9]]), sig: u64::from_le_bytes(s) }
    }

    pub fn to_bytes(self) -> [u8; 10] {
        let mut b = [0u8; 10];
        b[..8].copy_from_slice(&self.sig.to_le_bytes());
        b[8..].copy_from_slice(&self.se.to_le_bytes());
        b
    }

    pub fn sign(self) -> bool {
        self.se & 0x8000 != 0
    }

    pub fn exp(self) -> u16 {
        self.se & 0x7fff
    }

    pub fn zero(sign: bool) -> Ext {
        Ext { se: if sign { 0x8000 } else { 0 }, sig: 0 }
    }

    pub fn inf(sign: bool) -> Ext {
        Ext { se: if sign { 0xffff } else { 0x7fff }, sig: INT }
    }

    pub fn negate(self) -> Ext {
        Ext { se: self.se ^ 0x8000, sig: self.sig }
    }

    pub fn abs(self) -> Ext {
        Ext { se: self.se & 0x7fff, sig: self.sig }
    }

    pub fn class(self) -> Class {
        match self.exp() {
            0 if self.sig == 0 => Class::Zero,
            0 => Class::Denormal,
            0x7fff if self.sig & INT == 0 => Class::Unsupported,
            0x7fff if self.sig << 1 == 0 => Class::Inf,
            0x7fff if self.sig & QUIET != 0 => Class::QNan,
            0x7fff => Class::SNan,
            _ if self.sig & INT == 0 => Class::Unsupported,
            _ => Class::Normal,
        }
    }

    pub fn is_nan(self) -> bool {
        matches!(self.class(), Class::QNan | Class::SNan)
    }

    /// A finite value as (sign, exponent, significand): `sig * 2^exp`.
    fn unpack(self) -> (bool, i32, u64) {
        let e = i32::from(self.exp()).max(1) - BIAS - 63;
        (self.sign(), e, self.sig)
    }

    /// The finite value's leading bit's exponent (normalized: a denormal's
    /// below the smallest normal's).
    fn top(self) -> i32 {
        let (_, e, m) = self.unpack();
        e + 63 - m.leading_zeros() as i32
    }

    fn quiet(self) -> Ext {
        Ext { se: self.se, sig: self.sig | QUIET }
    }
}

/// A rounded finite result: `m * 2^(e - 63)`, with m's bit 63 set, or a
/// denormal (e the format's smallest normal exponent, bit 63 clear).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Out {
    Zero(bool),
    Inf(bool),
    Fin(bool, i32, u64),
}

/// A destination: its precision, exponent range and denormals' last bit;
/// a register's results take the unmasked overflow and underflow
/// responses (the exponent adjusted), a memory format's do not (the
/// store does not happen).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Target {
    pub p: u32,
    emin: i32,
    emax: i32,
    /// The format's own significand width (its denormals' precision).
    full: u32,
    reg: bool,
}

/// A register under the control word's precision.
pub(crate) fn reg(p: u32) -> Target {
    Target { p, emin: EMIN, emax: EMAX, full: 64, reg: true }
}
pub(crate) const F32: Target = Target { p: 24, emin: -126, emax: 127, full: 24, reg: false };
pub(crate) const F64: Target = Target { p: 53, emin: -1022, emax: 1023, full: 53, reg: false };

/// The control word an operation runs under and what it raised.
pub struct Env {
    pub fcw: u16,
    pub flags: u16,
    /// C1: the last rounding increased the magnitude.
    pub up: bool,
    /// The memory operand was a binary32/64 denormal (its extended value
    /// is normal): DE where an operand's denormal would raise it.
    pub mem_denormal: bool,
    /// C1 stays as it was (an instruction that defines it only for a
    /// stack fault).
    pub keep_c1: bool,
}

impl Env {
    pub fn new(fcw: u16) -> Self {
        Env { fcw, flags: 0, up: false, mem_denormal: false, keep_c1: false }
    }

    pub fn rc(&self) -> u32 {
        u32::from((self.fcw >> 10) & 3)
    }

    /// The precision PC names: 24, 53 or 64 bits (the reserved 01 is
    /// taken as 64, as the processor does).
    pub fn pc(&self) -> u32 {
        match (self.fcw >> 8) & 3 {
            0 => 24,
            2 => 53,
            _ => 64,
        }
    }

    pub fn masked(&self, flag: u16) -> bool {
        self.fcw & flag != 0
    }

    /// A raised exception whose mask is clear.
    pub fn unmasked(&self) -> u16 {
        self.flags & !self.fcw & EXC
    }

    fn invalid(&mut self) -> Ext {
        self.flags |= IE;
        Ext::INDEFINITE
    }

    /// Rounds `sig * 2^exp` (plus less than one unit when `sticky`) to the
    /// target under RC, with the flags and C1.
    pub(crate) fn round(
        &mut self,
        sign: bool,
        exp: i32,
        sig: u128,
        sticky: bool,
        t: Target,
    ) -> Out {
        self.up = false;
        let (mut sig, mut exp) = (sig, exp);
        if sig == 0 && !sticky {
            return Out::Zero(sign);
        }
        if sticky {
            let need = t.p as i32 + 3 - bitlen(sig);
            if need > 0 {
                sig <<= need;
                exp -= need;
            }
            sig |= 1;
        }
        let rc = self.rc();
        let top = exp + bitlen(sig) - 1;
        let p = t.p as i32;
        let wrap_under = t.reg && !self.masked(UE);
        // Tiny: below the smallest normal once rounded to the precision
        // with an unbounded exponent (IEEE 754's "after rounding": a value
        // just below that rounds up to it is not tiny).
        let tiny = top < t.emin && {
            let (q, _, _) = round_bits(sig, top - (p - 1) - exp, sign, rc);
            top - (p - 1) + bitlen(q) - 1 < t.emin
        };
        if tiny && !t.reg && !self.masked(UE) {
            // A store's: nothing stored, UE alone.
            self.flags |= UE;
            return Out::Zero(sign);
        }
        // A denormal keeps the precision's bits below the smallest
        // normal exponent (PC 24 or 53: fewer than the format's 64; the
        // processor's behaviour).
        let lsb = if tiny && !wrap_under { t.emin - (p - 1) } else { top - (p - 1) };
        let (q, inexact, up) = round_bits(sig, lsb - exp, sign, rc);
        self.up = up;
        if q == 0 {
            // Everything rounded away (a tiny value toward zero).
            self.flags |= PE | if tiny { UE } else { 0 };
            return Out::Zero(sign);
        }
        let mut e = lsb + bitlen(q) - 1;
        let m = (q << (127 - (bitlen(q) - 1))) >> 64;
        let m = m as u64;
        if e > t.emax {
            if t.reg && !self.masked(OE) {
                self.flags |= OE | if inexact { PE } else { 0 };
                if e - WRAP > t.emax {
                    // Beyond even the adjusted range (FSCALE): infinity.
                    self.flags |= PE;
                    self.up = true;
                    return Out::Inf(sign);
                }
                return Out::Fin(sign, e - WRAP, m);
            }
            self.flags |= OE;
            if !self.masked(OE) {
                // A store's: nothing stored, OE alone.
                self.up = false;
                return Out::Inf(sign);
            }
            self.flags |= PE;
            let to_inf = match rc {
                0 => true,
                1 => sign,
                2 => !sign,
                _ => false,
            };
            self.up = to_inf;
            if to_inf {
                return Out::Inf(sign);
            }
            let max = !0u64 << (64 - t.p);
            return Out::Fin(sign, t.emax, max);
        }
        if inexact {
            self.flags |= PE;
        }
        if tiny {
            if wrap_under {
                self.flags |= UE;
                if e + WRAP < t.emin {
                    // Beyond even the adjusted range (FSCALE): zero.
                    self.flags |= PE;
                    self.up = false;
                    return Out::Zero(sign);
                }
                return Out::Fin(sign, e + WRAP, m);
            }
            if inexact || !self.masked(UE) {
                self.flags |= UE;
            }
        }
        if e < t.emin {
            // A denormal: m as the format's smallest normal exponent has it.
            let m = m >> (t.emin - e);
            e = t.emin;
            return Out::Fin(sign, e, m);
        }
        Out::Fin(sign, e, m)
    }

    /// A rounded result as a register's value.
    pub(crate) fn round_ext(
        &mut self,
        sign: bool,
        exp: i32,
        sig: u128,
        sticky: bool,
        p: u32,
    ) -> Ext {
        pack_ext(self.round(sign, exp, sig, sticky, reg(p)))
    }

    /// An operand: DE for a denormal.
    fn operand(&mut self, a: Ext) {
        if a.class() == Class::Denormal || self.mem_denormal {
            self.flags |= DE;
        }
    }

    /// An unmasked DE: the operation is not carried out (its result is
    /// not used).
    fn de_stops(&self) -> bool {
        self.flags & DE != 0 && !self.masked(DE)
    }

    /// The NaN or invalid result of an operation on two values, if either
    /// is a NaN or unsupported (SDM Vol. 1 table 4-7, the x87 column):
    /// an SNaN is made quiet (IE); of two NaNs the one with the larger
    /// significand.
    fn nan2(&mut self, a: Ext, b: Ext) -> Option<Ext> {
        let (ca, cb) = (a.class(), b.class());
        if ca == Class::Unsupported || cb == Class::Unsupported {
            return Some(self.invalid());
        }
        let (na, nb) = (a.is_nan(), b.is_nan());
        if !na && !nb {
            return None;
        }
        if ca == Class::SNan || cb == Class::SNan {
            self.flags |= IE;
        }
        Some(match (na, nb) {
            (true, false) => a.quiet(),
            (false, true) => b.quiet(),
            _ => {
                // A QNaN beside an SNaN is kept; otherwise the larger
                // significand, the first operand's when they tie.
                if ca == Class::QNan && cb == Class::SNan {
                    a
                } else if cb == Class::QNan && ca == Class::SNan {
                    b
                } else {
                    let (qa, qb) = (a.quiet(), b.quiet());
                    if qb.sig > qa.sig || (qb.sig == qa.sig && !qb.sign() && qa.sign()) {
                        qb
                    } else {
                        qa
                    }
                }
            }
        })
    }

    /// Two operands' NaN and denormal checks (DE only when no NaN decides).
    fn operands(&mut self, a: Ext, b: Ext) -> Option<Ext> {
        if let Some(r) = self.nan2(a, b) {
            return Some(r);
        }
        self.operand(a);
        self.operand(b);
        self.de_stops().then_some(Ext::INDEFINITE)
    }

    // ---- arithmetic -----------------------------------------------------

    /// a + b (`sub`: a - b) at precision `p`.
    pub fn add(&mut self, a: Ext, b: Ext, sub: bool, p: u32) -> Ext {
        if let Some(r) = self.operands(a, b) {
            return r;
        }
        let b = if sub { b.negate() } else { b };
        let (ca, cb) = (a.class(), b.class());
        if ca == Class::Inf {
            if cb == Class::Inf && a.sign() != b.sign() {
                return self.invalid();
            }
            return a;
        }
        if cb == Class::Inf {
            return b;
        }
        let neg_zero = self.rc() == 1;
        match (ca == Class::Zero, cb == Class::Zero) {
            (true, true) => {
                let s = if a.sign() == b.sign() { a.sign() } else { neg_zero };
                return Ext::zero(s);
            }
            (true, false) => return self.repack(b, p),
            (false, true) => return self.repack(a, p),
            _ => {}
        }
        let (sa, ea, ma) = a.unpack();
        let (sb, eb, mb) = b.unpack();
        let (ta, tb) = (a.top(), b.top());
        let base = ta.max(tb) - 120;
        let (xa, ka) = align(ma, ea - base);
        let (xb, kb) = align(mb, eb - base);
        let sticky = ka || kb;
        if sa == sb {
            return self.round_ext(sa, base, xa + xb, sticky, p);
        }
        let (big, small, sign, small_sticky) =
            if xa > xb || (xa == xb && kb) { (xa, xb, sa, kb) } else { (xb, xa, sb, ka) };
        if big == small && !sticky {
            return Ext::zero(neg_zero);
        }
        let diff = if small_sticky { big - small - 1 } else { big - small };
        self.round_ext(sign, base, diff, small_sticky, p)
    }

    /// A finite value rounded to `p` (an addition of zero).
    fn repack(&mut self, a: Ext, p: u32) -> Ext {
        let (s, e, m) = a.unpack();
        self.round_ext(s, e, u128::from(m), false, p)
    }

    pub fn mul(&mut self, a: Ext, b: Ext, p: u32) -> Ext {
        if let Some(r) = self.operands(a, b) {
            return r;
        }
        let sign = a.sign() != b.sign();
        let (ca, cb) = (a.class(), b.class());
        if ca == Class::Inf || cb == Class::Inf {
            if ca == Class::Zero || cb == Class::Zero {
                return self.invalid();
            }
            return Ext::inf(sign);
        }
        if ca == Class::Zero || cb == Class::Zero {
            return Ext::zero(sign);
        }
        let (_, ea, ma) = a.unpack();
        let (_, eb, mb) = b.unpack();
        self.round_ext(sign, ea + eb, u128::from(ma) * u128::from(mb), false, p)
    }

    pub fn div(&mut self, a: Ext, b: Ext, p: u32) -> Ext {
        if let Some(r) = self.nan2(a, b) {
            return r;
        }
        let sign = a.sign() != b.sign();
        let (ca, cb) = (a.class(), b.class());
        if ca == Class::Inf {
            if cb == Class::Inf {
                return self.invalid();
            }
            self.operand(b);
            return if self.de_stops() { Ext::INDEFINITE } else { Ext::inf(sign) };
        }
        if cb == Class::Zero {
            if ca == Class::Zero {
                return self.invalid();
            }
            self.flags |= ZE;
            return Ext::inf(sign);
        }
        self.operand(a);
        self.operand(b);
        if self.de_stops() {
            return Ext::INDEFINITE;
        }
        if cb == Class::Inf {
            return Ext::zero(sign);
        }
        if ca == Class::Zero {
            return Ext::zero(sign);
        }
        let (_, ea, ma) = a.unpack();
        let (_, eb, mb) = b.unpack();
        let (q, e, sticky) = divide(ma, ea, mb, eb);
        self.round_ext(sign, e, q, sticky, p)
    }

    pub fn sqrt(&mut self, a: Ext, p: u32) -> Ext {
        match a.class() {
            Class::Unsupported => return self.invalid(),
            Class::SNan => {
                self.flags |= IE;
                return a.quiet();
            }
            Class::QNan => return a,
            Class::Zero => return a,
            _ => {}
        }
        if a.sign() {
            return self.invalid();
        }
        if a.class() == Class::Inf {
            return a;
        }
        self.operand(a);
        if self.de_stops() {
            return Ext::INDEFINITE;
        }
        let (_, e, m) = a.unpack();
        let (r, e, sticky) = root(m, e);
        self.round_ext(false, e, r, sticky, p)
    }

    /// FRNDINT: to an integer by RC (64-bit precision).
    pub fn rndint(&mut self, a: Ext) -> Ext {
        match a.class() {
            Class::Unsupported => return self.invalid(),
            Class::SNan => {
                self.flags |= IE;
                return a.quiet();
            }
            Class::QNan | Class::Zero | Class::Inf => return a,
            _ => {}
        }
        self.operand(a);
        if self.de_stops() {
            return Ext::INDEFINITE;
        }
        let (s, e, m) = a.unpack();
        if e >= 0 {
            return a;
        }
        let (q, inexact, up) = round_bits(u128::from(m), -e, s, self.rc());
        let r = if q == 0 { Ext::zero(s) } else { self.round_ext(s, 0, q, false, 64) };
        self.up = up;
        if inexact {
            self.flags |= PE;
        }
        r
    }

    // ---- conversions ----------------------------------------------------

    /// A binary32 or binary64 value (FLD m32/m64, the arithmetic's memory
    /// operands): exact; IE for an SNaN (made quiet), DE for a denormal.
    pub fn bin_in(&mut self, v: u64, double: bool) -> Ext {
        let (e_bits, m_bits) = if double { (11, 52) } else { (8, 23) };
        let sign = v >> (e_bits + m_bits) & 1 != 0;
        let field = (v >> m_bits) & ((1 << e_bits) - 1);
        let frac = v & ((1 << m_bits) - 1);
        let bias = (1i32 << (e_bits - 1)) - 1;
        let s = if sign { 0x8000 } else { 0 };
        if field == (1 << e_bits) - 1 {
            if frac == 0 {
                return Ext::inf(sign);
            }
            let quiet = frac & (1 << (m_bits - 1)) != 0;
            if !quiet {
                self.flags |= IE;
            }
            return Ext { se: s | 0x7fff, sig: INT | QUIET | (frac << (63 - m_bits)) };
        }
        if field == 0 {
            if frac == 0 {
                return Ext::zero(sign);
            }
            self.flags |= DE;
            let e = 1 - bias - m_bits;
            // Normalized: an exact extended value.
            let lz = frac.leading_zeros() as i32;
            let top = e + 63 - lz;
            return Ext { se: s | (top + BIAS) as u16, sig: frac << lz };
        }
        let top = field as i32 - bias;
        Ext { se: s | (top + BIAS) as u16, sig: INT | (frac << (63 - m_bits)) }
    }

    /// A binary32 or binary64 source of an arithmetic operation or a
    /// comparison, its exceptions left to the operation: an SNaN stays
    /// signaling, a denormal is told by `mem_denormal`.
    pub fn bin_operand_in(&mut self, v: u64, double: bool) -> Ext {
        let mut k = Env::new(self.fcw);
        let r = k.bin_in(v, double);
        self.mem_denormal = k.flags & DE != 0;
        if k.flags & IE != 0 {
            // Back to signaling: the operation raises IE.
            return Ext { se: r.se, sig: r.sig & !QUIET };
        }
        r
    }

    /// FST m32/m64: rounded by RC to the format. None: an unmasked
    /// exception leaves memory as it was.
    pub fn bin_out(&mut self, a: Ext, double: bool) -> Option<u64> {
        let (t, e_bits, m_bits) = if double { (F64, 11, 52) } else { (F32, 8, 23) };
        let sign_bit = 1u64 << (e_bits + m_bits);
        let s = if a.sign() { sign_bit } else { 0 };
        let inf = s | (((1 << e_bits) - 1) << m_bits);
        let r = match a.class() {
            Class::Unsupported => {
                self.flags |= IE;
                Some(sign_bit | inf | (1 << (m_bits - 1)))
            }
            Class::SNan | Class::QNan => {
                if a.class() == Class::SNan {
                    self.flags |= IE;
                }
                let frac = ((a.sig | QUIET) << 1) >> (64 - m_bits);
                Some(inf | frac)
            }
            Class::Inf => Some(inf),
            Class::Zero => Some(s),
            _ => {
                let (sign, e, m) = a.unpack();
                let bias = (1i32 << (e_bits - 1)) - 1;
                Some(match self.round(sign, e, u128::from(m), false, t) {
                    Out::Zero(_) => s,
                    Out::Inf(_) => inf,
                    Out::Fin(_, e, m) => {
                        let field = if m & INT != 0 { (e + bias) as u64 } else { 0 };
                        s | field << m_bits | ((m << 1) >> (64 - m_bits))
                    }
                })
            }
        };
        if self.unmasked() != 0 && self.flags & (IE | OE | UE) & !self.fcw != 0 {
            return None;
        }
        r
    }

    /// FILD: a signed integer, exact.
    pub fn int_in(&mut self, v: i64) -> Ext {
        if v == 0 {
            return Ext::zero(false);
        }
        let m = v.unsigned_abs();
        let lz = m.leading_zeros();
        Ext { se: if v < 0 { 0x8000 } else { 0 } | (BIAS + 63 - lz as i32) as u16, sig: m << lz }
    }

    /// FIST/FISTP (`truncate`: FISTTP) to a signed integer of `bits`: the
    /// integer indefinite with IE for a NaN, an infinity or what does not
    /// fit. None: an unmasked IE leaves memory as it was.
    pub fn int_out(&mut self, a: Ext, bits: u32, truncate: bool) -> Option<u64> {
        let indefinite = 1u64 << (bits - 1);
        let r = match a.class() {
            Class::Unsupported | Class::SNan | Class::QNan | Class::Inf => {
                self.flags |= IE;
                indefinite
            }
            Class::Zero => 0,
            // No DE for a denormal (the processor's behaviour).
            _ => {
                let (sign, e, m) = a.unpack();
                let rc = if truncate { 3 } else { self.rc() };
                let (mag, inexact, up) = if e >= 0 {
                    (if e > 64 { u128::MAX } else { u128::from(m) << e }, false, false)
                } else {
                    round_bits(u128::from(m), -e, sign, rc)
                };
                let limit = if sign { 1u128 << (bits - 1) } else { (1u128 << (bits - 1)) - 1 };
                if mag > limit {
                    self.flags |= IE;
                    indefinite
                } else {
                    if inexact {
                        self.flags |= PE;
                    }
                    self.up = up;
                    let v = mag as u64;
                    let v = if sign { v.wrapping_neg() } else { v };
                    v & (u64::MAX >> (64 - bits))
                }
            }
        };
        if self.flags & IE & !self.fcw != 0 {
            return None;
        }
        Some(r)
    }

    /// FBLD: 18 packed BCD digits and a sign.
    pub fn bcd_in(&mut self, b: &[u8; 10]) -> Ext {
        let mut v: u64 = 0;
        for i in (0..9).rev() {
            v = v * 100 + u64::from(b[i] >> 4) * 10 + u64::from(b[i] & 15);
        }
        let r = self.int_in(v as i64);
        if b[9] & 0x80 != 0 { r.negate() } else { r }
    }

    /// FBSTP: rounded by RC to 18 BCD digits; the BCD indefinite with IE
    /// for what does not fit. None: an unmasked IE.
    pub fn bcd_out(&mut self, a: Ext) -> Option<[u8; 10]> {
        const INDEF: [u8; 10] = [0, 0, 0, 0, 0, 0, 0, 0xc0, 0xff, 0xff];
        let mut out = [0u8; 10];
        match a.class() {
            Class::Unsupported | Class::SNan | Class::QNan | Class::Inf => {
                self.flags |= IE;
                out = INDEF;
            }
            Class::Zero => out[9] = if a.sign() { 0x80 } else { 0 },
            _ => {
                let (sign, e, m) = a.unpack();
                let (mag, inexact, up) = if e >= 0 {
                    (if e > 64 { u128::MAX } else { u128::from(m) << e }, false, false)
                } else {
                    round_bits(u128::from(m), -e, sign, self.rc())
                };
                if mag >= 1_000_000_000_000_000_000 {
                    self.flags |= IE;
                    out = INDEF;
                } else {
                    if inexact {
                        self.flags |= PE;
                    }
                    self.up = up;
                    let mut v = mag as u64;
                    for b in out.iter_mut().take(9) {
                        *b = (v % 10) as u8 | (((v / 10) % 10) as u8) << 4;
                        v /= 100;
                    }
                    out[9] = if sign { 0x80 } else { 0 };
                }
            }
        }
        if self.flags & IE & !self.fcw != 0 {
            return None;
        }
        Some(out)
    }

    // ---- comparisons ----------------------------------------------------

    /// FCOM (`signaling`) and FUCOM: None unordered. IE for an SNaN or an
    /// unsupported operand, and for any NaN when `signaling`.
    pub fn compare(&mut self, a: Ext, b: Ext, signaling: bool) -> Option<core::cmp::Ordering> {
        let (ca, cb) = (a.class(), b.class());
        if ca == Class::Unsupported || cb == Class::Unsupported {
            self.flags |= IE;
            return None;
        }
        if a.is_nan() || b.is_nan() {
            if signaling || ca == Class::SNan || cb == Class::SNan {
                self.flags |= IE;
            }
            return None;
        }
        self.operand(a);
        self.operand(b);
        Some(order(a, b))
    }

    // ---- FPREM, FSCALE, FXTRACT -------------------------------------------

    /// FPREM (`nearest`: FPREM1): the partial remainder of a / b and the
    /// condition codes: C2 for an incomplete reduction, else C0, C3 and C1
    /// the quotient's bits 2, 0 and 1 (SDM Vol. 2A, FPREM); None where
    /// no remainder is worked out.
    pub fn prem(&mut self, a: Ext, b: Ext, nearest: bool) -> (Ext, Option<u16>) {
        if let Some(r) = self.nan2(a, b) {
            return (r, None);
        }
        let (ca, cb) = (a.class(), b.class());
        if ca == Class::Inf || cb == Class::Zero {
            return (self.invalid(), None);
        }
        self.operand(a);
        self.operand(b);
        if self.de_stops() {
            return (Ext::INDEFINITE, None);
        }
        if ca == Class::Zero {
            return (a, Some(0));
        }
        if cb == Class::Inf {
            // a itself (a pseudo-denormal in its normal form).
            let a = if ca == Class::Denormal && a.sig & INT != 0 {
                Ext { se: a.se | 1, sig: a.sig }
            } else {
                a
            };
            return (a, Some(0));
        }
        let sa = a.sign();
        let (ta, tb) = (a.top(), b.top());
        // Both significands with their top bit at 63: a = na * 2^(ta - 63).
        let norm = |v: Ext| {
            let (_, e, m) = v.unpack();
            u128::from(m) << (63 - (v.top() - e))
        };
        let (na, nb) = (norm(a), norm(b));
        let d = ta - tb;
        if d >= 64 {
            // Partial: a less b * QQ * 2^(d - n), QQ the truncated
            // quotient's top n bits.
            let n = prem_n(d);
            let r = (na << n) % nb;
            let res =
                if r == 0 { Ext::zero(sa) } else { self.round_ext(sa, ta - 63 - n, r, false, 64) };
            return (res, Some(C2));
        }
        let (q, r, unit) = if d >= 0 {
            let x = na << d;
            (x / nb, x % nb, tb - 63)
        } else {
            (0, na, ta - 63)
        };
        let (mut q, mut r, mut sign) = (q, r, sa);
        if nearest {
            // b in r's units, and whether the quotient rounds up.
            let (bu, up) = if d >= 0 {
                (nb, (r << 1) > nb || ((r << 1) == nb && q & 1 == 1))
            } else {
                // d == -1: a / b in (1/4, 1): up past one half.
                (nb << 1, d == -1 && na > nb)
            };
            if up {
                q += 1;
                r = bu - r;
                sign = !sa;
            }
        }
        let cc = (if q & 4 != 0 { C0 } else { 0 })
            | (if q & 2 != 0 { C3 } else { 0 })
            | (if q & 1 != 0 { C1 } else { 0 });
        if r == 0 {
            return (Ext::zero(sa), Some(cc));
        }
        (self.round_ext(sign, unit, r, false, 64), Some(cc))
    }

    /// FXTRACT: (the exponent as a value, the significand with exponent 0).
    pub fn extract(&mut self, a: Ext) -> (Ext, Ext) {
        match a.class() {
            Class::Unsupported => {
                let i = self.invalid();
                (i, i)
            }
            Class::SNan | Class::QNan => {
                if a.class() == Class::SNan {
                    self.flags |= IE;
                }
                (a.quiet(), a.quiet())
            }
            Class::Inf => (Ext::inf(false), a),
            Class::Zero => {
                self.flags |= ZE;
                (Ext::inf(true), a)
            }
            _ => {
                self.operand(a);
                let (s, e, m) = a.unpack();
                let lz = m.leading_zeros() as i32;
                let top = e + 63 - lz;
                let sig = Ext { se: if s { 0x8000 } else { 0 } | BIAS as u16, sig: m << lz };
                (self.int_in(i64::from(top)), sig)
            }
        }
    }

    /// FSCALE: a * 2^trunc(b).
    pub fn scale(&mut self, a: Ext, b: Ext) -> Ext {
        if let Some(r) = self.operands(a, b) {
            return r;
        }
        let (ca, cb) = (a.class(), b.class());
        if cb == Class::Inf {
            return match (ca, b.sign()) {
                (Class::Zero, false) | (Class::Inf, true) => self.invalid(),
                (Class::Inf, false) | (Class::Zero, true) => a,
                (_, false) => Ext::inf(a.sign()),
                (_, true) => Ext::zero(a.sign()),
            };
        }
        if ca == Class::Zero || ca == Class::Inf {
            return a;
        }
        // trunc(b), clamped beyond any result's range.
        let n: i64 = if cb == Class::Zero {
            0
        } else {
            let (s, e, m) = b.unpack();
            let mag: i64 = if e >= 0 {
                1 << 20
            } else if e <= -64 {
                0
            } else {
                (m >> -e).min(1 << 20) as i64
            };
            if s { -mag } else { mag }
        };
        if cb == Class::Zero {
            // a itself (a pseudo-denormal in its normal form), no UE.
            return if ca == Class::Denormal && a.sig & INT != 0 {
                Ext { se: a.se | 1, sig: a.sig }
            } else {
                a
            };
        }
        let (s, e, m) = a.unpack();
        self.round_ext(s, e + n as i32, u128::from(m), false, 64)
    }
}

/// FPREM's partial reduction: the quotient bits one step takes for an
/// exponent difference `d` of 64 or more (SDM: "N, between 32 and 63").
#[allow(non_snake_case)]
fn prem_n(d: i32) -> i32 {
    32 + (d - 32) % 32
}

/// Orders two non-NaN values (zeros equal).
pub fn order(a: Ext, b: Ext) -> core::cmp::Ordering {
    use core::cmp::Ordering::*;
    let za = a.class() == Class::Zero;
    let zb = b.class() == Class::Zero;
    if za && zb {
        return Equal;
    }
    let key = |v: Ext| -> (i32, u64) {
        if v.class() == Class::Zero {
            return (i32::MIN, 0);
        }
        if v.class() == Class::Inf {
            return (i32::MAX, 0);
        }
        let t = v.top();
        let (_, e, m) = v.unpack();
        (t, m << (63 - (t - e)))
    };
    let (ka, kb) = (key(a), key(b));
    match (a.sign() && !za, b.sign() && !zb) {
        (false, false) => ka.cmp(&kb),
        (true, true) => kb.cmp(&ka),
        (true, false) => Less,
        (false, true) => Greater,
    }
}

/// A rounded finite result as an extended value.
pub(crate) fn pack_ext(o: Out) -> Ext {
    match o {
        Out::Zero(s) => Ext::zero(s),
        Out::Inf(s) => Ext::inf(s),
        Out::Fin(s, e, m) => {
            let field = if m & INT != 0 { (e + BIAS) as u16 & 0x7fff } else { 0 };
            Ext { se: if s { 0x8000 } else { 0 } | field, sig: m }
        }
    }
}

/// (a * 2^ea) / (b * 2^eb) as a 128-bit quotient, its exponent and
/// whether a remainder is left.
fn divide(ma: u64, ea: i32, mb: u64, eb: i32) -> (u128, i32, bool) {
    let (la, lb) = (ma.leading_zeros(), mb.leading_zeros());
    let a = u128::from(ma << la) << 63;
    let b = u128::from(mb << lb);
    let (q1, r1) = (a / b, a % b);
    let (q2, r2) = ((r1 << 64) / b, (r1 << 64) % b);
    let q = (q1 << 64) | q2;
    let exp = (ea - la as i32) - (eb - lb as i32) - 63 - 64;
    (q, exp, r2 != 0)
}

/// The square root of m * 2^e: (root, exponent, inexact) with at least 66
/// bits of root.
fn root(m: u64, e: i32) -> (u128, i32, bool) {
    // m with its top at bit 125 or 126 so that the exponent is even.
    let lz = m.leading_zeros() as i32;
    let mut shift = 62 + lz;
    if (e - shift) % 2 != 0 {
        shift += 1;
    }
    let n = u128::from(m) << shift;
    let mut r = isqrt(n);
    let mut rem = n - r * r;
    let mut ex = (e - shift) / 2;
    // Four more bits, digit by digit.
    for _ in 0..4 {
        rem <<= 2;
        r <<= 1;
        ex -= 1;
        let t = (r << 1) | 1;
        if rem >= t {
            rem -= t;
            r |= 1;
        }
    }
    (r, ex, rem != 0)
}

pub(crate) fn bitlen(v: u128) -> i32 {
    128 - v.leading_zeros() as i32
}

/// `m * 2^shift` in a u128, or the part that fits and a sticky bit.
fn align(m: u64, shift: i32) -> (u128, bool) {
    let m = u128::from(m);
    if shift >= 0 {
        (m << shift, false)
    } else if shift <= -128 {
        (0, m != 0)
    } else {
        let s = -shift;
        (m >> s, m & ((1u128 << s) - 1) != 0)
    }
}

/// Drops the low `drop` bits of `sig` rounding by `rc` (0 nearest even,
/// 1 down, 2 up, 3 toward zero) for a value of sign `sign`: the result,
/// whether anything was dropped, and whether it rounded away from zero.
pub(crate) fn round_bits(sig: u128, drop: i32, sign: bool, rc: u32) -> (u128, bool, bool) {
    if drop <= 0 {
        return (sig << (-drop).min(127), false, false);
    }
    let (q, rem, half) = if drop >= 129 {
        (0, sig, None)
    } else if drop == 128 {
        (0, sig, Some(1u128 << 127))
    } else {
        (sig >> drop, sig & ((1u128 << drop) - 1), Some(1u128 << (drop - 1)))
    };
    let inexact = rem != 0;
    let up = match rc {
        0 => half.is_some_and(|h| rem > h || (rem == h && q & 1 == 1)),
        1 => inexact && sign,
        2 => inexact && !sign,
        _ => false,
    };
    (q + u128::from(up), inexact, up)
}

fn isqrt(n: u128) -> u128 {
    if n == 0 {
        return 0;
    }
    let mut x = 1u128 << ((bitlen(n) + 1) / 2);
    loop {
        let y = (x + n / x) / 2;
        if y >= x {
            return x;
        }
        x = y;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A denormal result at PC 53 keeps 53 bits below the smallest
    /// normal exponent (the processor's: tests/native.rs found it).
    #[test]
    fn denormal_result_at_reduced_precision() {
        let mut e = Env::new(0x027f);
        let a = Ext { se: 0, sig: 0x1ba9554158b01f67 };
        let b = Ext { se: 0, sig: 0x1ba9554158b01f66 };
        let r = e.add(a, b, false, 53);
        assert_eq!(r.sig, 0x3752aa82b1604000, "{r:x?} {:x}", e.flags);
    }

    /// Tininess is detected after rounding: a value just below the
    /// smallest normal that rounds up to it is not an underflow.
    #[test]
    fn rounding_up_to_the_smallest_normal_is_no_underflow() {
        let mut e = Env::new(0x027f);
        let r = e.round_ext(false, 1 - 16383 - 63 - 1, u128::from(u64::MAX), false, 53);
        assert_eq!(r, Ext { se: 1, sig: 1 << 63 });
        assert_eq!(e.flags & (UE | PE), PE);
    }
}
