//! IEEE 754 binary32 and binary64 arithmetic as SSE does it, in
//! software and exact: every rounding mode of MXCSR.RC, DAZ and FTZ, the
//! six exception flags, SSE's NaN rules (SDM Vol. 1 4.8.3.5 and table
//! 4-7: the first source operand's NaN wins, an SNaN made quiet, the
//! "QNaN floating-point indefinite" for an invalid operation), tininess
//! detected after rounding. Values are bit patterns in a `u64` (binary32
//! in its low 32 bits); a finite value is worked on as an integer
//! significand times a power of two, so each result is the exact one
//! rounded once.
//!
//! What the processor does where the SDM is not explicit (DE beside a
//! NaN, FTZ of an exact tiny result, DAZ for conversions to integers) is
//! what it was observed to do (tests/native.rs, the oracle).

/// MXCSR's flags, DAZ and FZ (SDM Vol. 1 10.2.3).
pub const IE: u32 = 1 << 0;
pub const DE: u32 = 1 << 1;
pub const ZE: u32 = 1 << 2;
pub const OE: u32 = 1 << 3;
pub const UE: u32 = 1 << 4;
pub const PE: u32 = 1 << 5;
pub const DAZ: u32 = 1 << 6;
pub const FZ: u32 = 1 << 15;
/// The exception masks start at bit 7, in the flags' order.
const MASK_SHIFT: u32 = 7;

/// A binary format: exponent and fraction widths.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Fmt {
    e: u32,
    m: u32,
}

/// binary32 (single).
pub const S: Fmt = Fmt { e: 8, m: 23 };
/// binary64 (double).
pub const D: Fmt = Fmt { e: 11, m: 52 };

impl Fmt {
    fn bias(self) -> i32 {
        (1 << (self.e - 1)) - 1
    }
    fn emin(self) -> i32 {
        1 - self.bias()
    }
    fn emax_field(self) -> u64 {
        (1 << self.e) - 1
    }
    /// The width in bits (32 or 64).
    pub fn bits(self) -> u32 {
        1 + self.e + self.m
    }
    fn sign_bit(self) -> u64 {
        1 << (self.e + self.m)
    }
    fn sign(self, v: u64) -> bool {
        v & self.sign_bit() != 0
    }
    fn efield(self, v: u64) -> u64 {
        (v >> self.m) & self.emax_field()
    }
    fn frac(self, v: u64) -> u64 {
        v & ((1 << self.m) - 1)
    }
    fn quiet_bit(self) -> u64 {
        1 << (self.m - 1)
    }
    pub fn is_nan(self, v: u64) -> bool {
        self.efield(v) == self.emax_field() && self.frac(v) != 0
    }
    fn is_snan(self, v: u64) -> bool {
        self.is_nan(v) && v & self.quiet_bit() == 0
    }
    fn is_inf(self, v: u64) -> bool {
        self.efield(v) == self.emax_field() && self.frac(v) == 0
    }
    fn is_zero(self, v: u64) -> bool {
        v & !self.sign_bit() == 0
    }
    fn is_denormal(self, v: u64) -> bool {
        self.efield(v) == 0 && self.frac(v) != 0
    }
    fn zero(self, sign: bool) -> u64 {
        if sign { self.sign_bit() } else { 0 }
    }
    fn inf(self, sign: bool) -> u64 {
        self.zero(sign) | (self.emax_field() << self.m)
    }
    fn max_finite(self, sign: bool) -> u64 {
        self.inf(sign) - 1
    }
    /// The QNaN floating-point indefinite: sign set, the quiet bit only.
    pub fn indefinite(self) -> u64 {
        self.inf(true) | self.quiet_bit()
    }
    /// A finite nonzero value as (sign, exponent, significand): the value
    /// is `significand * 2^exponent`.
    fn unpack(self, v: u64) -> (bool, i32, u64) {
        let e = self.efield(v);
        if e == 0 {
            (self.sign(v), self.emin() - self.m as i32, self.frac(v))
        } else {
            (self.sign(v), e as i32 - self.bias() - self.m as i32, self.frac(v) | (1 << self.m))
        }
    }
}

/// binary32 in 32-bit integers, for what nearly every operation is: normal
/// numbers and zeros in, a normal number or an exact zero out, rounded to
/// nearest. No flag but PE can come of that, and DAZ and FZ have no say.
/// None: anything else, which `Env` works out the long way. Exact like it,
/// and several times faster on a 32-bit processor.
pub mod single {
    pub const SIGN: u32 = 1 << 31;
    const INF: u32 = 0xff << 23;
    const HIDDEN: u32 = 1 << 23;

    /// The biased exponent of a normal number; None for others.
    #[inline(always)]
    fn normal(v: u32) -> Option<i32> {
        let e = v >> 23 & 0xff;
        (e.wrapping_sub(1) < 0xfe).then_some(e as i32)
    }

    #[inline(always)]
    fn significand(v: u32) -> u32 {
        v & (HIDDEN - 1) | HIDDEN
    }

    /// `sig`'s top bit is set, and its lowest says that something lies
    /// below: 24 bits of it, and the exponent of the top one. With the
    /// result, whether it is inexact.
    #[inline(always)]
    fn round(sign: u32, e: i32, sig: u32) -> Option<(u32, bool)> {
        let (q, rest) = (sig >> 8, sig & 0xff);
        let up = u32::from(rest > 0x80 || rest == 0x80 && q & 1 != 0);
        if !(1..=0xfe).contains(&e) {
            return None;
        }
        // A carry out of the significand moves the exponent.
        let bits = ((e as u32 - 1) << 23) + q + up;
        (bits < INF).then_some((sign | bits, rest != 0))
    }

    #[inline]
    pub fn add(a: u32, b: u32) -> Option<(u32, bool)> {
        let (a, b) = if a & !SIGN >= b & !SIGN { (a, b) } else { (b, a) };
        let Some(ea) = normal(a) else {
            // -0 only of two of them.
            return (a & !SIGN == 0).then_some((a & b, false));
        };
        if b & !SIGN == 0 {
            return Some((a, false));
        }
        let by = (ea - normal(b)?) as u32;
        let (x, y) = (significand(a) << 7, significand(b) << 7);
        let y = if by < 31 { y >> by | u32::from(y << (31 - by) << 1 != 0) } else { 1 };
        let sum = if (a ^ b) & SIGN == 0 { x + y } else { x - y };
        if sum == 0 {
            return Some((0, false));
        }
        // More than one place to the left only if nothing was cut off.
        let left = sum.leading_zeros();
        round(a & SIGN, ea + 1 - left as i32, sum << left)
    }

    #[inline]
    pub fn mul(a: u32, b: u32) -> Option<(u32, bool)> {
        let sign = (a ^ b) & SIGN;
        let (Some(ea), Some(eb)) = (normal(a), normal(b)) else {
            let zero = |v: u32| v & !SIGN == 0;
            let some =
                zero(a) && (zero(b) || normal(b).is_some()) || zero(b) && normal(a).is_some();
            return some.then_some((sign, false));
        };
        let product = u64::from(significand(a) << 8) * u64::from(significand(b) << 8);
        let sig = (product >> 32) as u32 | u32::from(product as u32 != 0);
        let e = ea + eb - 126;
        if sig & SIGN != 0 { round(sign, e, sig) } else { round(sign, e - 1, sig << 1) }
    }

    #[inline]
    pub fn div(a: u32, b: u32) -> Option<(u32, bool)> {
        let sign = (a ^ b) & SIGN;
        let eb = normal(b)?;
        let Some(ea) = normal(a) else {
            return (a & !SIGN == 0).then_some((sign, false));
        };
        let (mut x, y) = (significand(a), significand(b));
        let mut e = ea - eb + 127;
        if x < y {
            x <<= 1;
            e -= 1;
        }
        // The one before the point, and 24 bits behind it, 8 at a time.
        let (mut q, mut rest) = (1, x - y);
        for _ in 0..3 {
            rest <<= 8;
            q = (q << 8) | (rest / y);
            rest %= y;
        }
        round(sign, e, q << 7 | u32::from(rest != 0))
    }
}

/// `single` for binary64, in 64-bit integers.
pub mod double {
    pub const SIGN: u64 = 1 << 63;
    const INF: u64 = 0x7ff << 52;
    const HIDDEN: u64 = 1 << 52;

    /// The biased exponent of a normal number; None for others.
    #[inline(always)]
    fn normal(v: u64) -> Option<i32> {
        let e = (v >> 52) as u32 & 0x7ff;
        (e.wrapping_sub(1) < 0x7fe).then_some(e as i32)
    }

    #[inline(always)]
    fn significand(v: u64) -> u64 {
        v & (HIDDEN - 1) | HIDDEN
    }

    /// `sig`'s top bit is set, and its lowest says that something lies
    /// below: 53 bits of it, and the exponent of the top one. With the
    /// result, whether it is inexact.
    #[inline(always)]
    fn round(sign: u64, e: i32, sig: u64) -> Option<(u64, bool)> {
        let (q, rest) = (sig >> 11, sig as u32 & 0x7ff);
        let up = u64::from(rest > 0x400 || rest == 0x400 && q & 1 != 0);
        if !(1..=0x7fe).contains(&e) {
            return None;
        }
        // A carry out of the significand moves the exponent.
        let bits = (u64::from(e as u32 - 1) << 52) + q + up;
        (bits < INF).then_some((sign | bits, rest != 0))
    }

    #[inline]
    pub fn add(a: u64, b: u64) -> Option<(u64, bool)> {
        let (a, b) = if a & !SIGN >= b & !SIGN { (a, b) } else { (b, a) };
        let Some(ea) = normal(a) else {
            // -0 only of two of them.
            return (a & !SIGN == 0).then_some((a & b, false));
        };
        if b & !SIGN == 0 {
            return Some((a, false));
        }
        let by = (ea - normal(b)?) as u32;
        let (x, y) = (significand(a) << 10, significand(b) << 10);
        let y = if by < 63 { y >> by | u64::from(y << (63 - by) << 1 != 0) } else { 1 };
        let sum = if (a ^ b) & SIGN == 0 { x + y } else { x - y };
        if sum == 0 {
            return Some((0, false));
        }
        // More than one place to the left only if nothing was cut off.
        let left = sum.leading_zeros();
        round(a & SIGN, ea + 1 - left as i32, sum << left)
    }

    /// The upper half of a product, its lowest bit set if there is anything
    /// in the lower one: four products of 32 bits, which a 32-bit processor
    /// has an instruction for.
    #[inline(always)]
    fn high(a: u64, b: u64) -> u64 {
        let half = |v: u64| (u64::from((v >> 32) as u32), u64::from(v as u32));
        let ((ah, al), (bh, bl)) = (half(a), half(b));
        let low = al * bl;
        let one = ah * bl + (low >> 32);
        let two = al * bh + u64::from(one as u32);
        (ah * bh + (one >> 32) + (two >> 32)) | u64::from(two as u32 | low as u32 != 0)
    }

    #[inline]
    pub fn mul(a: u64, b: u64) -> Option<(u64, bool)> {
        let sign = (a ^ b) & SIGN;
        let (Some(ea), Some(eb)) = (normal(a), normal(b)) else {
            let zero = |v: u64| v & !SIGN == 0;
            let some =
                zero(a) && (zero(b) || normal(b).is_some()) || zero(b) && normal(a).is_some();
            return some.then_some((sign, false));
        };
        let sig = high(significand(a) << 11, significand(b) << 11);
        let e = ea + eb - 1022;
        if sig & SIGN != 0 { round(sign, e, sig) } else { round(sign, e - 1, sig << 1) }
    }

    #[inline]
    pub fn div(a: u64, b: u64) -> Option<(u64, bool)> {
        let sign = (a ^ b) & SIGN;
        let eb = normal(b)?;
        let Some(ea) = normal(a) else {
            return (a & !SIGN == 0).then_some((sign, false));
        };
        let (mut x, y) = (significand(a), significand(b));
        let mut e = ea - eb + 1023;
        if x < y {
            x <<= 1;
            e -= 1;
        }
        // The one before the point, and 55 bits behind it, 11 at a time.
        let (mut q, mut rest) = (1, x - y);
        for _ in 0..5 {
            rest <<= 11;
            q = (q << 11) | (rest / y);
            rest %= y;
        }
        round(sign, e, q << 8 | u64::from(rest != 0))
    }

    #[inline]
    pub fn sqrt(v: u64) -> Option<(u64, bool)> {
        if v & !SIGN == 0 {
            return Some((v, false));
        }
        let e = normal(v).filter(|_| v & SIGN == 0)? - 1023;
        // An even exponent, and two bits of 110 for each of the root's 55.
        let mut sig = significand(v) << (e & 1) << 10;
        let (mut root, mut rest) = (0u64, 0u64);
        for _ in 0..55 {
            rest = rest << 2 | sig >> 62;
            sig <<= 2;
            let t = root << 2 | 1;
            root <<= 1;
            if rest >= t {
                rest -= t;
                root |= 1;
            }
        }
        round(0, (e >> 1) + 1023, root << 9 | u64::from(rest != 0))
    }
}

/// What `double::run` and `single::run` (`short`) do not have among numbers,
/// as they are rounded: an operation (their codes) with a NaN or an infinity, or by
/// zero. Programs that reckon with them do so in every round. None: a
/// denormal, or a flag to raise that is not raised and masked already.
#[cfg(feature = "doubles")]
#[inline(never)]
pub fn special(op: u32, a: u64, b: u64, short: bool, mxcsr: u32) -> Option<u64> {
    use crate::flags::{CF, PF, ZF};
    use crate::single::{ADD, COMPARE, DIV, MAX, MIN, MUL, SUB};
    let (sign, infinity, quiet) =
        if short { (1 << 31, 0xff << 23, 1 << 22) } else { (double::SIGN, 0x7ff << 52, 1 << 51) };
    let size = |v: u64| v & (sign - 1);
    let nan = |v: u64| size(v) > infinity;
    let signals = |v: u64| nan(v) && v & quiet == 0;
    let either = (a ^ b) & sign;
    let (r, flags) = if nan(a) || nan(b) {
        match op {
            COMPARE => (u64::from((ZF | PF | CF) as u32), IE),
            MIN | MAX => (b, IE),
            ADD | SUB | MUL | DIV => {
                let flags = if signals(a) || signals(b) { IE } else { 0 };
                (if nan(a) { a } else { b } | quiet, flags)
            }
            _ => return None,
        }
    } else {
        let denormal = |v: u64| size(v) != 0 && size(v) & infinity == 0;
        if denormal(a) || denormal(b) {
            return None;
        }
        let invalid = (sign | infinity | quiet, IE);
        match (op, size(a) == infinity, size(b) == infinity) {
            (ADD | SUB, x, y) if x || y => {
                let b = if op == SUB { b ^ sign } else { b };
                if x && y && a != b { invalid } else { (if x { a } else { b }, 0) }
            }
            (MUL, x, y) if x || y => {
                if size(a) == 0 || size(b) == 0 {
                    invalid
                } else {
                    (either | infinity, 0)
                }
            }
            (DIV, true, true) => invalid,
            (DIV, true, _) => (either | infinity, 0),
            (DIV, _, true) => (either, 0),
            (DIV, ..) if size(b) == 0 => {
                if size(a) == 0 {
                    invalid
                } else {
                    (either | infinity, ZE)
                }
            }
            _ => return None,
        }
    };
    let nearest = mxcsr & 3 << 13 == 0;
    (nearest && flags & !(mxcsr & mxcsr >> MASK_SHIFT) == 0).then_some(r)
}

/// The MXCSR an instruction runs under, and the flags it raised.
pub struct Env {
    pub mxcsr: u32,
    pub flags: u32,
}

impl Env {
    pub fn new(mxcsr: u32) -> Self {
        Env { mxcsr, flags: 0 }
    }

    fn rc(&self) -> u32 {
        (self.mxcsr >> 13) & 3
    }

    fn masked(&self, flag: u32) -> bool {
        self.mxcsr & (flag << MASK_SHIFT) != 0
    }

    /// A flag it raised that is not masked: the instruction ends in #XM.
    pub fn unmasked(&self) -> bool {
        self.flags & !(self.mxcsr >> MASK_SHIFT) & 0x3f != 0
    }

    /// DAZ: a denormal source is a zero of its sign (no DE).
    fn daz(&self, f: Fmt, v: u64) -> u64 {
        if self.mxcsr & DAZ != 0 && f.is_denormal(v) { v & f.sign_bit() } else { v }
    }

    /// A source operand of an arithmetic operation: DAZ, then DE if it is
    /// still a denormal.
    fn operand(&mut self, f: Fmt, v: u64) -> u64 {
        let v = self.daz(f, v);
        if f.is_denormal(v) {
            self.flags |= DE;
        }
        v
    }

    /// The two source operands: DAZ, then DE for a denormal unless either
    /// is a NaN (the processor's behaviour: the NaN decides the result
    /// and no denormal is used) or, for a division, the divisor is zero.
    fn operands(&mut self, f: Fmt, a: u64, b: u64, div: bool) -> (u64, u64) {
        let (a, b) = (self.daz(f, a), self.daz(f, b));
        let used = !f.is_nan(a) && !f.is_nan(b) && !(div && f.is_zero(b));
        if used && (f.is_denormal(a) || f.is_denormal(b)) {
            self.flags |= DE;
        }
        (a, b)
    }

    /// A NaN result from two sources, at least one a NaN: the first's if
    /// it is one, quiet; IE for an SNaN.
    fn nan2(&mut self, f: Fmt, a: u64, b: u64) -> u64 {
        if f.is_snan(a) || f.is_snan(b) {
            self.flags |= IE;
        }
        if f.is_nan(a) { a | f.quiet_bit() } else { b | f.quiet_bit() }
    }

    fn invalid(&mut self, f: Fmt) -> u64 {
        self.flags |= IE;
        f.indefinite()
    }

    /// Rounds `sig * 2^exp` (plus less than one unit of `sig` when
    /// `sticky`) to the format under MXCSR, with its flags.
    fn round(&mut self, f: Fmt, sign: bool, exp: i32, sig: u128, sticky: bool) -> u64 {
        let p = f.m as i32 + 1;
        let (mut sig, mut exp) = (sig, exp);
        if sig == 0 && !sticky {
            return f.zero(sign);
        }
        if sticky {
            // Below the round bit whatever the precision: at least two
            // bits beyond the significand's.
            let need = p + 2 - bitlen(sig);
            if need > 0 {
                sig <<= need;
                exp -= need;
            }
            sig |= 1;
        }
        let n = bitlen(sig);
        let top = exp + n - 1;
        let rc = self.rc();
        let emin = f.emin();
        // Tiny: below the smallest normal once rounded to the full
        // precision with an unbounded exponent.
        let tiny =
            top < emin - 1 || (top == emin - 1 && bitlen(round_bits(sig, n - p, sign, rc).0) <= p);
        let base = top.max(emin);
        let (q, inexact) = round_bits(sig, n - (p - (base - top)), sign, rc);
        if tiny && self.mxcsr & FZ != 0 && self.masked(UE) {
            self.flags |= UE | PE;
            return f.zero(sign);
        }
        if inexact {
            self.flags |= PE;
        }
        if tiny && (inexact || !self.masked(UE)) {
            self.flags |= UE;
        }
        // The exponent field and the significand add up: a carry out of
        // the significand moves the exponent, a subnormal's implicit bit
        // reaching the field makes the smallest normal.
        let bits = ((u64::try_from(base + f.bias() - 1).unwrap_or(0)) << f.m) + q as u64;
        if bits >> f.m >= f.emax_field() {
            self.flags |= OE | PE;
            let to_inf = match rc {
                0 => true,
                1 => sign,
                2 => !sign,
                _ => false,
            };
            return if to_inf { f.inf(sign) } else { f.max_finite(sign) };
        }
        bits | f.zero(sign)
    }

    // ---- the operations ---------------------------------------------------

    /// a + b (`sub`: a - b).
    /// The usual case, if this is one (`single`, `double`).
    fn usual(
        &mut self,
        f: Fmt,
        short: impl FnOnce() -> Option<(u32, bool)>,
        long: impl FnOnce() -> Option<(u64, bool)>,
    ) -> Option<u64> {
        if self.rc() != 0 || f != S && !cfg!(feature = "doubles") {
            return None;
        }
        let (r, inexact) = if f == S { short().map(|(r, i)| (r.into(), i)) } else { long() }?;
        self.flags |= if inexact { PE } else { 0 };
        Some(r)
    }

    pub fn add(&mut self, f: Fmt, a: u64, b: u64, sub: bool) -> u64 {
        let y = b as u32 ^ if sub { single::SIGN } else { 0 };
        let z = b ^ if sub { double::SIGN } else { 0 };
        if let Some(r) = self.usual(f, || single::add(a as u32, y), || double::add(a, z)) {
            return r;
        }
        self.add_any(f, a, b, sub)
    }

    pub(crate) fn add_any(&mut self, f: Fmt, a: u64, b: u64, sub: bool) -> u64 {
        let (a, b) = self.operands(f, a, b, false);
        if f.is_nan(a) || f.is_nan(b) {
            return self.nan2(f, a, b);
        }
        let b = if sub { b ^ f.sign_bit() } else { b };
        if f.is_inf(a) {
            if f.is_inf(b) && f.sign(a) != f.sign(b) {
                return self.invalid(f);
            }
            return a;
        }
        if f.is_inf(b) {
            return b;
        }
        let neg_zero = self.rc() == 1;
        match (f.is_zero(a), f.is_zero(b)) {
            (true, true) => {
                let s = if f.sign(a) == f.sign(b) { f.sign(a) } else { neg_zero };
                return f.zero(s);
            }
            (true, false) => return self.repack(f, b),
            (false, true) => return self.repack(f, a),
            _ => {}
        }
        let (sa, ea, ma) = f.unpack(a);
        let (sb, eb, mb) = f.unpack(b);
        let ta = ea + bitlen(u128::from(ma)) - 1;
        let tb = eb + bitlen(u128::from(mb)) - 1;
        // Both in units of 2^base, the larger's top bit at bit 120; the
        // smaller, if it falls below, leaves a sticky bit.
        let base = ta.max(tb) - 120;
        let (xa, ka) = align(ma, ea - base);
        let (xb, kb) = align(mb, eb - base);
        let sticky = ka || kb;
        if sa == sb {
            return self.round(f, sa, base, xa + xb, sticky);
        }
        // Different signs: the larger magnitude minus the smaller (the
        // sticky one is the smaller, and strictly so).
        let (big, small, sign, small_sticky) =
            if xa > xb || (xa == xb && kb) { (xa, xb, sa, kb) } else { (xb, xa, sb, ka) };
        if big == small && !sticky {
            return f.zero(neg_zero);
        }
        let diff = if small_sticky { big - small - 1 } else { big - small };
        self.round(f, sign, base, diff, small_sticky)
    }

    /// A finite value through `round` (FTZ and UE for a tiny one).
    fn repack(&mut self, f: Fmt, v: u64) -> u64 {
        let (s, e, m) = f.unpack(v);
        self.round(f, s, e, u128::from(m), false)
    }

    #[inline(never)]
    pub fn mul(&mut self, f: Fmt, a: u64, b: u64) -> u64 {
        if let Some(r) = self.usual(f, || single::mul(a as u32, b as u32), || double::mul(a, b)) {
            return r;
        }
        self.mul_any(f, a, b)
    }

    pub(crate) fn mul_any(&mut self, f: Fmt, a: u64, b: u64) -> u64 {
        let (a, b) = self.operands(f, a, b, false);
        if f.is_nan(a) || f.is_nan(b) {
            return self.nan2(f, a, b);
        }
        let sign = f.sign(a) != f.sign(b);
        if f.is_inf(a) || f.is_inf(b) {
            if f.is_zero(a) || f.is_zero(b) {
                return self.invalid(f);
            }
            return f.inf(sign);
        }
        if f.is_zero(a) || f.is_zero(b) {
            return f.zero(sign);
        }
        let (_, ea, ma) = f.unpack(a);
        let (_, eb, mb) = f.unpack(b);
        self.round(f, sign, ea + eb, u128::from(ma) * u128::from(mb), false)
    }

    #[inline(never)]
    pub fn div(&mut self, f: Fmt, a: u64, b: u64) -> u64 {
        if let Some(r) = self.usual(f, || single::div(a as u32, b as u32), || double::div(a, b)) {
            return r;
        }
        self.div_any(f, a, b)
    }

    pub(crate) fn div_any(&mut self, f: Fmt, a: u64, b: u64) -> u64 {
        let (a, b) = self.operands(f, a, b, true);
        if f.is_nan(a) || f.is_nan(b) {
            return self.nan2(f, a, b);
        }
        let sign = f.sign(a) != f.sign(b);
        if f.is_inf(a) {
            if f.is_inf(b) {
                return self.invalid(f);
            }
            return f.inf(sign);
        }
        if f.is_inf(b) {
            return f.zero(sign);
        }
        if f.is_zero(b) {
            if f.is_zero(a) {
                return self.invalid(f);
            }
            self.flags |= ZE;
            return f.inf(sign);
        }
        if f.is_zero(a) {
            return f.zero(sign);
        }
        let (_, ea, ma) = f.unpack(a);
        let (_, eb, mb) = f.unpack(b);
        // Both significands with their top bit at 63: a quotient of 64 or
        // 65 bits.
        let (la, lb) = (ma.leading_zeros(), mb.leading_zeros());
        let na = u128::from(ma << la) << 64;
        let nb = u128::from(mb << lb);
        let (q, r) = (na / nb, na % nb);
        let exp = ea - la as i32 - (eb - lb as i32) - 64;
        self.round(f, sign, exp, q, r != 0)
    }

    #[inline(never)]
    pub fn sqrt(&mut self, f: Fmt, a: u64) -> u64 {
        // DE only for the root of a positive denormal (not for an invalid
        // negative one).
        let a = self.daz(f, a);
        if f.is_denormal(a) && !f.sign(a) {
            self.flags |= DE;
        }
        if f.is_nan(a) {
            return self.nan2(f, a, a);
        }
        if f.is_zero(a) {
            return a;
        }
        if f.sign(a) {
            return self.invalid(f);
        }
        if f.is_inf(a) {
            return a;
        }
        let (_, e, m) = f.unpack(a);
        // The significand widened to 112 or 113 bits with an even
        // exponent: a root of 56 or more bits.
        let mut shift = 112 - (bitlen(u128::from(m)) - 1);
        if (e - shift) % 2 != 0 {
            shift += 1;
        }
        let n = u128::from(m) << shift;
        let r = isqrt(n);
        self.round(f, false, (e - shift) / 2, r, r * r != n)
    }

    /// MINSS/MINPD (`max`: MAXSS...): the second operand when either is a
    /// NaN (IE for a QNaN too) or both are zeros.
    pub fn minmax(&mut self, f: Fmt, a: u64, b: u64, max: bool) -> u64 {
        let (a, b) = self.operands(f, a, b, false);
        if f.is_nan(a) || f.is_nan(b) {
            self.flags |= IE;
            return b;
        }
        if f.is_zero(a) && f.is_zero(b) {
            return b;
        }
        let lt = less(f, a, b);
        let pick_a = if max { less(f, b, a) } else { lt };
        if pick_a { a } else { b }
    }

    /// A comparison: `None` unordered. IE for an SNaN, and for a QNaN when
    /// `signaling`.
    pub fn compare(
        &mut self,
        f: Fmt,
        a: u64,
        b: u64,
        signaling: bool,
    ) -> Option<core::cmp::Ordering> {
        let (a, b) = self.operands(f, a, b, false);
        if f.is_nan(a) || f.is_nan(b) {
            if signaling || f.is_snan(a) || f.is_snan(b) {
                self.flags |= IE;
            }
            return None;
        }
        Some(if less(f, a, b) {
            core::cmp::Ordering::Less
        } else if less(f, b, a) {
            core::cmp::Ordering::Greater
        } else {
            core::cmp::Ordering::Equal
        })
    }

    /// A signed integer to the format.
    pub fn int_to_float(&mut self, f: Fmt, v: i64) -> u64 {
        self.round(f, v < 0, 0, u128::from(v.unsigned_abs()), false)
    }

    /// To a signed integer of `bits` (32 or 64), rounded by MXCSR or
    /// truncated: the integer indefinite (the sign bit alone) with IE for
    /// a NaN, an infinity or what does not fit.
    pub fn float_to_int(&mut self, f: Fmt, v: u64, bits: u32, truncate: bool) -> u64 {
        let v = self.daz(f, v);
        let indefinite = 1u64 << (bits - 1);
        if f.is_nan(v) || f.is_inf(v) {
            self.flags |= IE;
            return indefinite;
        }
        if f.is_zero(v) {
            return 0;
        }
        let (sign, e, m) = f.unpack(v);
        let rc = if truncate { 3 } else { self.rc() };
        let (mag, inexact) = if e >= 0 {
            if e > 64 { (u128::MAX, false) } else { (u128::from(m) << e, false) }
        } else {
            round_bits(u128::from(m), -e, sign, rc)
        };
        let limit = if sign { 1u128 << (bits - 1) } else { (1u128 << (bits - 1)) - 1 };
        if mag > limit {
            self.flags |= IE;
            return indefinite;
        }
        if inexact {
            self.flags |= PE;
        }
        let m64 = mag as u64;
        let r = if sign { m64.wrapping_neg() } else { m64 };
        if bits == 32 { r & 0xffff_ffff } else { r }
    }

    /// From one format to the other (CVTSS2SD, CVTSD2SS).
    pub fn convert(&mut self, from: Fmt, to: Fmt, v: u64) -> u64 {
        let v = self.operand(from, v);
        let sign = from.sign(v);
        if from.is_nan(v) {
            if from.is_snan(v) {
                self.flags |= IE;
            }
            let frac = from.frac(v) | from.quiet_bit();
            let frac =
                if to.m > from.m { frac << (to.m - from.m) } else { frac >> (from.m - to.m) };
            return to.inf(sign) | frac;
        }
        if from.is_inf(v) {
            return to.inf(sign);
        }
        if from.is_zero(v) {
            return to.zero(sign);
        }
        let (_, e, m) = from.unpack(v);
        self.round(to, sign, e, u128::from(m), false)
    }
}

/// |a| < |b| with signs: the ordering of two non-NaN values (zeros equal).
fn less(f: Fmt, a: u64, b: u64) -> bool {
    if f.is_zero(a) && f.is_zero(b) {
        return false;
    }
    let mag = |v: u64| v & !f.sign_bit();
    match (f.sign(a), f.sign(b)) {
        (false, false) => mag(a) < mag(b),
        (true, true) => mag(a) > mag(b),
        (true, false) => true,
        (false, true) => false,
    }
}

/// The number of significant bits.
fn bitlen(v: u128) -> i32 {
    128 - v.leading_zeros() as i32
}

/// `m * 2^shift` in a u128 (exact), or the part that fits and a sticky
/// bit for what fell below bit 0.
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
/// 1 down, 2 up, 3 toward zero) for a value of sign `sign`; whether
/// anything was dropped.
fn round_bits(sig: u128, drop: i32, sign: bool, rc: u32) -> (u128, bool) {
    if drop <= 0 {
        return (sig << (-drop).min(127), false);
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
    (q + u128::from(up), inexact)
}

/// The integer square root (the largest r with r * r <= n).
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

    fn d(v: f64) -> u64 {
        v.to_bits()
    }

    #[test]
    fn round_to_nearest_matches_the_host() {
        let vals = [1.0, 3.0, 0.1, 1e300, -2.5e-310, 7.0e-320, 123456.789, -0.0, 1.0 / 3.0];
        for &a in &vals {
            for &b in &vals {
                let mut e = Env::new(0x1f80);
                assert_eq!(e.add(D, d(a), d(b), false), d(a + b), "{a} + {b}");
                assert_eq!(e.add(D, d(a), d(b), true), d(a - b), "{a} - {b}");
                assert_eq!(e.mul(D, d(a), d(b)), d(a * b), "{a} * {b}");
                if b != 0.0 {
                    assert_eq!(e.div(D, d(a), d(b)), d(a / b), "{a} / {b}");
                }
                let (fa, fb) = (a as f32, b as f32);
                let s = |v: f32| u64::from(v.to_bits());
                assert_eq!(e.add(S, s(fa), s(fb), false), s(fa + fb), "{fa} + {fb}");
                assert_eq!(e.mul(S, s(fa), s(fb)), s(fa * fb), "{fa} * {fb}");
                assert_eq!(e.convert(D, S, d(a)), s(a as f32), "{a} as f32");
            }
        }
    }

    /// `single` against the general way: the values and the flags, on
    /// patterns that meet its edges (equal exponents, ties, the ends of the
    /// range) as well as any bits at all.
    #[test]
    fn single_is_the_general_way() {
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let mut taken = [0; 3];
        for n in 0..3_000_000u32 {
            let r = next();
            let mut a = r as u32;
            let mut b = (r >> 32) as u32;
            let more = next();
            if n % 4 != 0 {
                // Exponents close to each other, fractions of few bits.
                let e = [1, 2, 30, 64, 126, 127, 128, 190, 253, 254][more as usize % 10];
                let near = (e + (more >> 8) as u32 % 30).saturating_sub(4).min(255);
                a = a & 0x807f_ffff | e << 23;
                b = b & 0x807f_ffff | near << 23;
                if more >> 16 & 1 != 0 {
                    a &= u32::MAX << (more >> 20 & 23);
                    b &= u32::MAX << (more >> 28 & 23);
                }
                if more >> 40 & 15 == 0 {
                    b &= 1 << 31;
                }
            }
            let (x, y) = (u64::from(a), u64::from(b));
            let any = |f: &dyn Fn(&mut Env) -> u64| {
                let mut e = Env::new(0x1f80);
                let r = f(&mut e);
                (r as u32, e.flags)
            };
            let all = [
                (single::add(a, b), any(&|e| e.add_any(S, x, y, false))),
                (single::mul(a, b), any(&|e| e.mul_any(S, x, y))),
                (single::div(a, b), any(&|e| e.div_any(S, x, y))),
            ];
            for (n, (short, long)) in all.into_iter().enumerate() {
                if let Some((r, inexact)) = short {
                    let short = (r, if inexact { PE } else { 0 });
                    assert_eq!(short, long, "operation {n} of {a:#x} and {b:#x}");
                    taken[n] += 1;
                }
            }
        }
        assert!(taken.iter().all(|&n| n > 1_500_000), "{taken:?}");
    }

    #[test]
    fn square_roots_and_flags() {
        let mut e = Env::new(0x1f80);
        assert_eq!(e.sqrt(D, d(2.0)), d(core::f64::consts::SQRT_2));
        assert_eq!(e.flags, PE);
        let mut e = Env::new(0x1f80);
        assert_eq!(e.sqrt(D, d(16.0)), d(4.0));
        assert_eq!(e.flags, 0);
        assert_eq!(e.sqrt(D, d(-1.0)), D.indefinite());
        assert_eq!(e.flags, IE);
        let mut e = Env::new(0x1f80);
        assert_eq!(e.div(D, d(1.0), d(0.0)), d(f64::INFINITY));
        assert_eq!(e.flags, ZE);
    }

    #[test]
    fn integer_conversions() {
        let mut e = Env::new(0x1f80);
        assert_eq!(e.float_to_int(D, d(2.5), 32, false), 2);
        assert_eq!(e.float_to_int(D, d(3.5), 32, false), 4);
        assert_eq!(e.float_to_int(D, d(-2.7), 64, true), (-2i64) as u64);
        assert_eq!(e.float_to_int(D, d(3e9), 32, true), 0x8000_0000);
        assert_eq!(e.flags, PE | IE);
        assert_eq!(e.int_to_float(S, 16_777_217), u64::from(16_777_216f32.to_bits()));
    }
}
