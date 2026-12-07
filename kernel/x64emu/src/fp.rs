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
pub(crate) const IE: u32 = 1 << 0;
pub(crate) const DE: u32 = 1 << 1;
pub(crate) const ZE: u32 = 1 << 2;
pub(crate) const OE: u32 = 1 << 3;
pub(crate) const UE: u32 = 1 << 4;
pub(crate) const PE: u32 = 1 << 5;
pub(crate) const DAZ: u32 = 1 << 6;
pub(crate) const FZ: u32 = 1 << 15;
/// The exception masks start at bit 7, in the flags' order.
const MASK_SHIFT: u32 = 7;

/// A binary format: exponent and fraction widths.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct Fmt {
    e: u32,
    m: u32,
}

/// binary32 (single).
pub(crate) const S: Fmt = Fmt { e: 8, m: 23 };
/// binary64 (double).
pub(crate) const D: Fmt = Fmt { e: 11, m: 52 };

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
    pub(crate) fn bits(self) -> u32 {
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
    pub(crate) fn is_nan(self, v: u64) -> bool {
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
    pub(crate) fn indefinite(self) -> u64 {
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

/// The MXCSR an instruction runs under, and the flags it raised.
pub(crate) struct Env {
    pub mxcsr: u32,
    pub flags: u32,
}

impl Env {
    pub(crate) fn new(mxcsr: u32) -> Self {
        Env { mxcsr, flags: 0 }
    }

    fn rc(&self) -> u32 {
        (self.mxcsr >> 13) & 3
    }

    fn masked(&self, flag: u32) -> bool {
        self.mxcsr & (flag << MASK_SHIFT) != 0
    }

    /// A flag it raised that is not masked: the instruction ends in #XM.
    pub(crate) fn unmasked(&self) -> bool {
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
    pub(crate) fn add(&mut self, f: Fmt, a: u64, b: u64, sub: bool) -> u64 {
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

    pub(crate) fn mul(&mut self, f: Fmt, a: u64, b: u64) -> u64 {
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

    pub(crate) fn div(&mut self, f: Fmt, a: u64, b: u64) -> u64 {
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

    pub(crate) fn sqrt(&mut self, f: Fmt, a: u64) -> u64 {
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
    pub(crate) fn minmax(&mut self, f: Fmt, a: u64, b: u64, max: bool) -> u64 {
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
    pub(crate) fn compare(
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
    pub(crate) fn int_to_float(&mut self, f: Fmt, v: i64) -> u64 {
        self.round(f, v < 0, 0, u128::from(v.unsigned_abs()), false)
    }

    /// To a signed integer of `bits` (32 or 64), rounded by MXCSR or
    /// truncated: the integer indefinite (the sign bit alone) with IE for
    /// a NaN, an infinity or what does not fit.
    pub(crate) fn float_to_int(&mut self, f: Fmt, v: u64, bits: u32, truncate: bool) -> u64 {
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
    pub(crate) fn convert(&mut self, from: Fmt, to: Fmt, v: u64) -> u64 {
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
