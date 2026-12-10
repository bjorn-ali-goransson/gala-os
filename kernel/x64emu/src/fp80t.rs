//! The x87's transcendental instructions (SDM Vol. 2A F2XM1, FCOS,
//! FPATAN, FPTAN, FSIN, FSINCOS, FYL2X, FYL2XP1): their special cases as
//! the SDM's tables give them, and the values worked out in a 128-bit
//! software float (`Big`: a 128-bit significand, series and argument
//! reduction exact to about 2^-120) and rounded once to 64 bits by RC.
//!
//! The SDM specifies these to an accuracy (an error under one unit in
//! the last place), not bit for bit; the processor's results are not
//! correctly rounded, these are (to the 2^-120 the series reach), so the
//! two can differ in the last bit (tests/native.rs compares them within
//! one unit, ARCHITECTURE "x86 programs on ARM64"). FSIN, FCOS, FSINCOS
//! and FPTAN reduce their argument by the processor's 66-bit pi, exactly,
//! as the SDM describes (8.3.10): near a multiple of pi their results
//! follow the processor's, not the true sine.

use crate::cpu::X87;
use crate::fp80::{C2, Class, DE, Env, Ext, IE, ZE};
use crate::x87::{blocked, overflow, underflow};

/// A value `m * 2^e`, m's bit 127 set (or m = 0: zero); `inexact` when
/// it is an approximation (the result then rounds with a sticky bit).
#[derive(Clone, Copy, Debug)]
struct Big {
    neg: bool,
    e: i32,
    m: u128,
    inexact: bool,
}

const ZERO: Big = Big { neg: false, e: 0, m: 0, inexact: false };

impl Big {
    fn new(neg: bool, e: i32, m: u128, inexact: bool) -> Big {
        if m == 0 {
            return Big { neg, e: 0, m: 0, inexact };
        }
        let lz = m.leading_zeros() as i32;
        Big { neg, e: e - lz, m: m << lz, inexact }
    }

    /// A constant: the leading bit's exponent and 128 bits.
    const fn k(top: i32, m: u128) -> Big {
        Big { neg: false, e: top - 127, m, inexact: true }
    }

    fn int(v: i64) -> Big {
        Big::new(v < 0, 0, u128::from(v.unsigned_abs()), false)
    }

    /// A finite extended value.
    fn ext(a: Ext) -> Big {
        let e = i32::from(a.exp()).max(1) - 16383 - 63;
        Big::new(a.sign(), e, u128::from(a.sig), false)
    }

    fn is_zero(self) -> bool {
        self.m == 0
    }

    fn neg(self) -> Big {
        Big { neg: !self.neg, ..self }
    }

    fn top(self) -> i32 {
        self.e + 127
    }

    fn scale(self, n: i32) -> Big {
        Big { e: self.e + n, ..self }
    }

    fn add(self, o: Big) -> Big {
        if self.is_zero() {
            return Big { inexact: self.inexact || o.inexact, ..o };
        }
        if o.is_zero() {
            return Big { inexact: self.inexact || o.inexact, ..self };
        }
        let (a, b) = if self.e >= o.e { (self, o) } else { (o, self) };
        let inexact = a.inexact || b.inexact;
        // Both at a's exponent less one (a guard bit for the carry).
        let d = a.e - b.e + 1;
        let am = a.m >> 1;
        let (bm, lost) =
            if d >= 128 { (0, b.m != 0) } else { (b.m >> d, b.m & ((1u128 << d) - 1) != 0) };
        // What falls below the last bit is jammed into it: a sticky bit
        // that keeps the side a tiny addend is on.
        let bm = bm | u128::from(lost);
        let am = am | (a.m & 1);
        let lost = lost || a.m & 1 != 0;
        if a.neg == b.neg {
            Big::new(a.neg, a.e + 1, am + bm, inexact || lost)
        } else if am >= bm {
            Big::new(a.neg, a.e + 1, am - bm, inexact || lost)
        } else {
            Big::new(b.neg, a.e + 1, bm - am, inexact || lost)
        }
    }

    fn sub(self, o: Big) -> Big {
        self.add(o.neg())
    }

    fn mul(self, o: Big) -> Big {
        let (hi, lo) = mul128(self.m, o.m);
        let inexact = self.inexact || o.inexact || lo != 0;
        Big::new(self.neg != o.neg, self.e + o.e + 128, hi | u128::from(lo != 0), inexact)
    }

    fn div(self, o: Big) -> Big {
        if self.is_zero() {
            return self;
        }
        // Restoring division: 128 quotient bits of a / b, both at bit 127.
        let (mut r, b) = (self.m, o.m);
        let mut q = 0u128;
        let mut carry = 0;
        for _ in 0..128 {
            q <<= 1;
            if carry == 1 || r >= b {
                r = r.wrapping_sub(b);
                q |= 1;
            }
            carry = r >> 127;
            r <<= 1;
        }
        // q = a / b * 2^127 (a >= b) or 2^128 (a < b: q's top bit 126).
        let sticky = u128::from(r != 0 || carry != 0);
        Big::new(self.neg != o.neg, self.e - o.e - 127, q | sticky, true)
    }

    fn small_div(self, n: u32) -> Big {
        let n = u128::from(n);
        Big::new(self.neg, self.e, (self.m / n) | u128::from(!self.m.is_multiple_of(n)), true)
    }

    /// Rounded to a register's 64 bits.
    fn round(self, env: &mut Env) -> Ext {
        if self.is_zero() {
            return Ext::zero(self.neg);
        }
        env.round_ext(self.neg, self.e, self.m, self.inexact, 64)
    }
}

/// The 256-bit product of two 128-bit values: (high, low).
fn mul128(a: u128, b: u128) -> (u128, u128) {
    let (a1, a0) = (a >> 64, a & u128::from(u64::MAX));
    let (b1, b0) = (b >> 64, b & u128::from(u64::MAX));
    let p00 = a0 * b0;
    let p01 = a0 * b1;
    let p10 = a1 * b0;
    let p11 = a1 * b1;
    let mid = (p00 >> 64) + (p01 & u128::from(u64::MAX)) + (p10 & u128::from(u64::MAX));
    let lo = (p00 & u128::from(u64::MAX)) | (mid << 64);
    let hi = p11 + (p01 >> 64) + (p10 >> 64) + (mid >> 64);
    (hi, lo)
}

const PI: Big = Big::k(1, 0xc90f_daa2_2168_c234_c4c6_628b_80dc_1cd1);
const LN2: Big = Big::k(-1, 0xb172_17f7_d1cf_79ab_c9e3_b398_03f2_f6af);
const LOG2E: Big = Big::k(0, 0xb8aa_3b29_5c17_f0bb_be87_fed0_691d_3e88);
/// atan(k/8), k = 1..8.
const ATAN: [Big; 8] = [
    Big::k(-4, 0xfead_d4d5_617b_6e32_c897_989f_3e88_8ef7),
    Big::k(-3, 0xfadb_afc9_6406_eb15_6dc7_9ef5_f7a2_17e5),
    Big::k(-2, 0xb7b0_ca0f_26f7_8473_8aa3_2122_dcfe_4483),
    Big::k(-2, 0xed63_382b_0dda_7b45_6fe4_45ec_bc3a_8d03),
    Big::k(-1, 0x8f00_5d5e_f7f5_9f9b_5c83_5e16_65c4_3747),
    Big::k(-1, 0xa4bc_7d19_34f7_0924_19a8_7f2a_457d_ac9e),
    Big::k(-1, 0xb805_3e2b_c231_9e73_cb2d_a552_10a4_443d),
    Big::k(-1, 0xc90f_daa2_2168_c234_c4c6_628b_80dc_1cd1),
];
/// The processor's pi for argument reduction: 66 bits, pi * 2^64.
const PI66: u128 = 0x3_243f_6a88_85a3_08d3;

/// Sums a series from its first term: each next term is the last times
/// `step(k)` (k = 1, 2...), until the terms fall 2^130 below the sum.
fn series(first: Big, mut step: impl FnMut(Big, u32) -> Big) -> Big {
    let mut sum = first;
    let mut term = first;
    for k in 1..200 {
        term = step(term, k);
        if term.is_zero() {
            break;
        }
        // The first term too small to count still gives the tail's side.
        sum = sum.add(term);
        if term.top() < sum.top() - 130 {
            break;
        }
    }
    Big { inexact: true, ..sum }
}

/// sin(r) and cos(r) for |r| <= pi/4.
fn sincos(r: Big) -> (Big, Big) {
    let r2 = r.mul(r);
    let sin = series(r, |t, k| t.mul(r2).small_div((2 * k) * (2 * k + 1)).neg());
    let cos = series(Big::int(1), |t, k| t.mul(r2).small_div((2 * k - 1) * (2 * k)).neg());
    (sin, cos)
}

/// x reduced by the processor's pi / 2: (r, k mod 4) with x = k pi/2 + r,
/// |r| <= pi/4, for 0 <= x < 2^63.
fn reduce(x: Big) -> (Big, u32) {
    // x and pi/2 as integers in units of 2^-129: pi/2 = PI66 << 64.
    const L: i32 = 129;
    let sh = x.e + L;
    if sh < 0 || x.top() < -1 {
        return (x, 0);
    }
    let xv = shl256([x.m as u64, (x.m >> 64) as u64, 0, 0], sh as u32);
    let p2 = shl256([PI66 as u64, (PI66 >> 64) as u64, 0, 0], 64);
    let (mut k, mut r) = (0u64, xv);
    for bit in (0..64).rev() {
        let d = shl256(p2, bit);
        if ge256(r, d) {
            r = sub256(r, d);
            k |= 1 << bit;
        }
    }
    // To nearest: past half of pi/2, the next multiple and r negative.
    let twice = shl256(r, 1);
    let (neg, r) = if ge256(twice, p2) && twice != p2 {
        k = k.wrapping_add(1);
        (true, sub256(p2, r))
    } else {
        (false, r)
    };
    // r < 2^130: its top 128 bits.
    let v = u128::from(r[0]) | u128::from(r[1]) << 64;
    let (m, e, lost) = if r[2] != 0 {
        let s = 64 - r[2].leading_zeros();
        let full = (u128::from(r[2]) << (128 - s)) | (v >> s);
        (full, s as i32 - L, v & ((1u128 << s) - 1) != 0)
    } else {
        (v, -L, false)
    };
    (Big::new(neg, e, m | u128::from(lost), lost), (k & 3) as u32)
}

fn shl256(v: [u64; 4], n: u32) -> [u64; 4] {
    let mut out = [0u64; 4];
    let (w, b) = ((n / 64) as usize, n % 64);
    for i in (0..4).rev() {
        if i < w {
            continue;
        }
        let mut x = v[i - w] << b;
        if b > 0 && i > w {
            x |= v[i - w - 1] >> (64 - b);
        }
        out[i] = x;
    }
    out
}

fn ge256(a: [u64; 4], b: [u64; 4]) -> bool {
    for i in (0..4).rev() {
        if a[i] != b[i] {
            return a[i] > b[i];
        }
    }
    true
}

fn sub256(a: [u64; 4], b: [u64; 4]) -> [u64; 4] {
    let mut out = [0u64; 4];
    let mut borrow = false;
    for i in 0..4 {
        let (d, b1) = a[i].overflowing_sub(b[i]);
        let (d, b2) = d.overflowing_sub(u64::from(borrow));
        out[i] = d;
        borrow = b1 || b2;
    }
    out
}

/// atan(t) for 0 <= t <= 1: atan(c) + atan((t - c) / (1 + tc)), c the
/// nearest eighth, then the series.
fn atan01(t: Big) -> Big {
    let v = t.scale(3).add(Big::int(1).scale(-1));
    let k = if v.top() < 0 { 0 } else { (v.m >> (127 - v.top())).min(8) as usize };
    let (base, u) = if k == 0 {
        (ZERO, t)
    } else {
        let c = Big::int(k as i64).scale(-3);
        (ATAN[k - 1], t.sub(c).div(Big::int(1).add(t.mul(c))))
    };
    if u.is_zero() {
        return base;
    }
    let u2 = u.mul(u);
    let mut sum = u;
    let mut p = u;
    for j in 1..100u32 {
        p = p.mul(u2).neg();
        let term = p.small_div(2 * j + 1);
        if term.is_zero() {
            break;
        }
        sum = sum.add(term);
        if term.top() < sum.top() - 130 {
            break;
        }
    }
    base.add(Big { inexact: true, ..sum })
}

/// ln(x) for x > 0.
fn ln(x: Big) -> Big {
    // x = 2^n * m, m in [sqrt(1/2), sqrt(2)).
    let mut n = x.top();
    let mut m = x.scale(-n);
    // sqrt(2) ~ 0xb504f333... at bit 127 (m in [1, 2)).
    if m.m > 0xb504_f333_f9de_6484_597d_89b3_754a_be9f {
        m = m.scale(-1);
        n += 1;
    }
    let one = Big::int(1);
    let s = m.sub(one).div(m.add(one));
    let l = if s.is_zero() { ZERO } else { atanh_series(s).scale(1) };
    Big::int(i64::from(n)).mul(LN2).add(l)
}

/// atanh(s) = s + s^3/3 + s^5/5... for small s.
fn atanh_series(s: Big) -> Big {
    let s2 = s.mul(s);
    let mut sum = s;
    let mut p = s;
    for j in 1..200u32 {
        p = p.mul(s2);
        let term = p.small_div(2 * j + 1);
        if term.is_zero() {
            break;
        }
        sum = sum.add(term);
        if term.top() < sum.top() - 130 {
            break;
        }
    }
    Big { inexact: true, ..sum }
}

/// The transcendental D9 instructions: Some(C2 for FSIN, FCOS, FPTAN and
/// FSINCOS: 0 or C2; None for the others), or None: not one of them.
pub(crate) fn exec(x: &mut X87, env: &mut Env, modrm: u8) -> Option<Option<u16>> {
    Some(match modrm {
        0xf0 => unary(x, env, f2xm1),
        0xfe => trig(x, env, Trig::Sin),
        0xff => trig(x, env, Trig::Cos),
        0xf2 => trig(x, env, Trig::Tan),
        0xfb => trig(x, env, Trig::SinCos),
        0xf1 => binary(x, env, fyl2x),
        0xf9 => binary(x, env, fyl2xp1),
        0xf3 => binary(x, env, fpatan),
        _ => return None,
    })
}

/// ST(0) = f(ST(0)).
fn unary(x: &mut X87, env: &mut Env, f: fn(&mut Env, Ext) -> Ext) -> Option<u16> {
    if x.empty(0) {
        if stack_fault(env, false) {
            x.set(0, Ext::INDEFINITE);
        }
        return None;
    }
    let r = f(env, x.st(0));
    if !blocked(env) {
        x.set(0, r);
    }
    None
}

/// ST(1) = f(ST(0), ST(1)), popped.
fn binary(x: &mut X87, env: &mut Env, f: fn(&mut Env, Ext, Ext) -> Ext) -> Option<u16> {
    if x.empty(0) || x.empty(1) {
        if stack_fault(env, false) {
            x.set(1, Ext::INDEFINITE);
            x.pop();
        }
        return None;
    }
    let r = f(env, x.st(0), x.st(1));
    if !blocked(env) {
        x.set(1, r);
        x.pop();
    }
    None
}

/// A stack overflow (`over`) or underflow: whether its masked response is
/// to be written.
fn stack_fault(env: &mut Env, over: bool) -> bool {
    if over {
        overflow(env)
    } else {
        underflow(env)
    }
    env.masked(IE)
}

/// NaN and unsupported operands of a one-operand instruction: the result.
fn special1(env: &mut Env, a: Ext) -> Option<Ext> {
    match a.class() {
        Class::Unsupported => {
            env.flags |= IE;
            Some(Ext::INDEFINITE)
        }
        Class::SNan => {
            env.flags |= IE;
            Some(Ext { se: a.se, sig: a.sig | 1 << 62 })
        }
        Class::QNan => Some(a),
        _ => None,
    }
}

/// An unmasked DE stops the instruction.
fn denormal(env: &mut Env, a: Ext) -> bool {
    if a.class() == Class::Denormal {
        env.flags |= DE;
        return !env.masked(DE);
    }
    false
}

fn f2xm1(env: &mut Env, a: Ext) -> Ext {
    if let Some(r) = special1(env, a) {
        return r;
    }
    match a.class() {
        Class::Zero => return a,
        Class::Inf => return if a.sign() { Ext::ONE.negate() } else { a },
        _ => {}
    }
    if denormal(env, a) {
        return Ext::INDEFINITE;
    }
    if a.abs() == Ext::ONE {
        // 2^1 - 1 = 1 and 2^-1 - 1 = -1/2, exactly, but reported inexact.
        env.flags |= crate::fp80::PE;
        return if a.sign() { Ext { se: 0xbffe, sig: 1 << 63 } } else { Ext::ONE };
    }
    if a.exp() >= 0x3fff {
        // Beyond [-1, 1] (undefined by the SDM): the processor leaves the
        // operand, inexact.
        env.flags |= crate::fp80::PE;
        return a;
    }
    // e^(x ln 2) - 1.
    let t = Big::ext(a).mul(LN2);
    let r = series(t, |term, k| term.mul(t).small_div(k + 1));
    r.round(env)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Trig {
    Sin,
    Cos,
    Tan,
    SinCos,
}

/// FSIN, FCOS, FPTAN (a push of 1), FSINCOS (cosine on top). |x| >= 2^63:
/// C2 and nothing else.
fn trig(x: &mut X87, env: &mut Env, op: Trig) -> Option<u16> {
    let pushes = matches!(op, Trig::Tan | Trig::SinCos);
    if x.empty(0) {
        if stack_fault(env, false) {
            x.set(0, Ext::INDEFINITE);
            if pushes {
                x.push(Ext::INDEFINITE);
            }
        }
        return Some(0);
    }
    if pushes && !x.empty(7) {
        if stack_fault(env, true) {
            x.set(0, Ext::INDEFINITE);
            x.push(Ext::INDEFINITE);
        }
        return Some(0);
    }
    let a = x.st(0);
    let (first, second) = if let Some(r) = special1(env, a) {
        (r, r)
    } else {
        match a.class() {
            Class::Inf => {
                env.flags |= IE;
                (Ext::INDEFINITE, Ext::INDEFINITE)
            }
            Class::Zero => match op {
                Trig::Sin => (a, a),
                Trig::Cos => (Ext::ONE, Ext::ONE),
                Trig::Tan => (a, Ext::ONE),
                Trig::SinCos => (a, Ext::ONE),
            },
            _ => {
                if a.exp() >= 16383 + 63 {
                    // Out of range: C2, the operand kept.
                    return Some(C2);
                }
                if denormal(env, a) {
                    return Some(0);
                }
                if a.exp() < 16383 - 32 {
                    // |x| < 2^-32: sin x = tan x = x and cos x = 1 to the
                    // last bit; the processor returns them as they are,
                    // inexact, whatever the rounding mode (C1 clear).
                    env.flags |= crate::fp80::PE;
                    if op == Trig::Cos {
                        return finish_trig(x, env, op, Ext::ONE, Ext::ONE);
                    }
                    // Exact, but a denormal x is a tiny inexact result (UE;
                    // unmasked, wrapped by the rounding).
                    let r = Big::ext(a).round(env);
                    if a.sig >> 63 == 0 {
                        env.flags |= crate::fp80::UE;
                    }
                    env.up = false;
                    return finish_trig(x, env, op, r, Ext::ONE);
                }
                let v = Big::ext(a);
                let neg = v.neg;
                let (r, k) = reduce(Big { neg: false, ..v });
                let (s, c) = sincos(r);
                let (s, c) = match k {
                    0 => (s, c),
                    1 => (c, s.neg()),
                    2 => (s.neg(), c.neg()),
                    _ => (c.neg(), s),
                };
                let s = if neg { s.neg() } else { s };
                match op {
                    Trig::Sin => {
                        let r = s.round(env);
                        (r, r)
                    }
                    Trig::Cos => {
                        let r = c.round(env);
                        (r, r)
                    }
                    Trig::Tan => (s.div(c).round(env), Ext::ONE),
                    Trig::SinCos => {
                        let rs = s.round(env);
                        let up_s = env.up;
                        let rc = c.round(env);
                        env.up = env.up || up_s;
                        (rs, rc)
                    }
                }
            }
        }
    };
    finish_trig(x, env, op, first, second)
}

/// Writes FSIN/FCOS's ST(0); FPTAN's ST(0) = tan and a push of 1;
/// FSINCOS's ST(0) = sin and a push of cos.
fn finish_trig(x: &mut X87, env: &Env, op: Trig, first: Ext, second: Ext) -> Option<u16> {
    if blocked(env) {
        return Some(0);
    }
    x.set(0, if op == Trig::Cos { second } else { first });
    if matches!(op, Trig::Tan | Trig::SinCos) {
        x.push(second);
    }
    Some(0)
}

fn fyl2x(env: &mut Env, xv: Ext, y: Ext) -> Ext {
    if let Some(r) = nan2(env, xv, y) {
        return r;
    }
    let (cx, cy) = (xv.class(), y.class());
    let x_neg = xv.sign() && cx != Class::Zero;
    if x_neg {
        env.flags |= IE;
        return Ext::INDEFINITE;
    }
    let dx = cx == Class::Denormal;
    let dy = cy == Class::Denormal;
    match (cx, cy) {
        (Class::Zero, Class::Zero) => {
            env.flags |= IE;
            return Ext::INDEFINITE;
        }
        (Class::Zero, Class::Inf) => return Ext::inf(!y.sign()),
        (Class::Zero, _) => {
            env.flags |= ZE;
            return Ext::inf(!y.sign());
        }
        (Class::Inf, Class::Zero) => {
            env.flags |= IE;
            return Ext::INDEFINITE;
        }
        (Class::Inf, _) => {
            if dy {
                env.flags |= DE;
            }
            return Ext::inf(y.sign());
        }
        _ => {}
    }
    if (dx || dy) && {
        env.flags |= DE;
        !env.masked(DE)
    } {
        return Ext::INDEFINITE;
    }
    let lx = ln(Big::ext(xv)).mul(LOG2E);
    let lx_zero = xv == Ext::ONE;
    if cy == Class::Inf {
        if lx_zero {
            env.flags |= IE;
            return Ext::INDEFINITE;
        }
        return Ext::inf(y.sign() != lx.neg);
    }
    if lx_zero {
        return Ext::zero(y.sign());
    }
    if cy == Class::Zero {
        return Ext::zero(y.sign() != lx.neg);
    }
    // An exact power of two: an exact logarithm, the result still
    // reported inexact.
    if xv.sig == 1 << 63 && xv.exp() != 0 {
        let r = Big::int(i64::from(xv.exp()) - 16383).mul(Big::ext(y)).round(env);
        env.flags |= crate::fp80::PE;
        return r;
    }
    lx.mul(Big::ext(y)).round(env)
}

fn fyl2xp1(env: &mut Env, xv: Ext, y: Ext) -> Ext {
    if let Some(r) = nan2(env, xv, y) {
        return r;
    }
    let (cx, cy) = (xv.class(), y.class());
    match (cx, cy) {
        (Class::Inf, Class::Zero) | (Class::Zero, Class::Inf) => {
            env.flags |= IE;
            return Ext::INDEFINITE;
        }
        (Class::Inf, _) if xv.sign() => {
            env.flags |= IE;
            return Ext::INDEFINITE;
        }
        (Class::Inf, _) => {
            if cy == Class::Denormal {
                env.flags |= DE;
            }
            return Ext::inf(y.sign());
        }
        (Class::Zero, _) => {
            if cy == Class::Denormal {
                env.flags |= DE;
            }
            return Ext::zero(xv.sign() != y.sign());
        }
        (_, Class::Zero) => {
            if cx == Class::Denormal {
                env.flags |= DE;
            }
            return Ext::zero(xv.sign() != y.sign());
        }
        (_, Class::Inf) => {
            if denormal(env, xv) {
                return Ext::INDEFINITE;
            }
            return Ext::inf(xv.sign() != y.sign());
        }
        _ => {}
    }
    if (cx == Class::Denormal || cy == Class::Denormal) && {
        env.flags |= DE;
        !env.masked(DE)
    } {
        return Ext::INDEFINITE;
    }
    if xv.sign() && xv.exp() >= 0x3fff {
        // x <= -1 (no logarithm, undefined by the SDM): the processor
        // returns x, inexact.
        env.flags |= crate::fp80::PE;
        return xv;
    }
    // ln(1 + x) = 2 atanh(x / (2 + x)) near 0 (exact for a tiny x);
    // further out (beyond the SDM's range) ln of 1 + x.
    let b = Big::ext(xv);
    let l = if b.top() < -2 {
        atanh_series(b.div(Big::int(2).add(b))).scale(1)
    } else {
        ln(Big::int(1).add(b))
    };
    let l = l.mul(LOG2E);
    l.mul(Big::ext(y)).round(env)
}

/// FPATAN: atan(ST(1) / ST(0)), in the quadrant of (ST(0), ST(1)) (the
/// SDM's table of special cases for zeros and infinities).
fn fpatan(env: &mut Env, xv: Ext, y: Ext) -> Ext {
    if let Some(r) = nan2(env, xv, y) {
        return r;
    }
    let (cx, cy) = (xv.class(), y.class());
    let signed = |b: Big| if y.sign() { b.neg() } else { b };
    let half = PI.scale(-1);
    if (cx == Class::Denormal || cy == Class::Denormal) && {
        env.flags |= DE;
        !env.masked(DE)
    } {
        return Ext::INDEFINITE;
    }
    let r = match (cx, cy) {
        (_, Class::Zero) => {
            if xv.sign() {
                signed(PI)
            } else {
                return Ext::zero(y.sign());
            }
        }
        (Class::Inf, Class::Inf) => {
            let q = PI.scale(-2);
            signed(if xv.sign() { PI.sub(q) } else { q })
        }
        (_, Class::Inf) | (Class::Zero, _) => signed(half),
        (Class::Inf, _) => {
            if xv.sign() {
                signed(PI)
            } else {
                return Ext::zero(y.sign());
            }
        }
        _ => {
            let (bx, by) = (Big::ext(xv.abs()), Big::ext(y.abs()));
            // atan(|y| / |x|) in [0, pi/2], through atan of a value <= 1.
            let swap = by.top() > bx.top() || (by.top() == bx.top() && by.m > bx.m);
            let t = if swap { bx.div(by) } else { by.div(bx) };
            let a = atan01(t);
            let a = if swap { half.sub(a) } else { a };
            signed(if xv.sign() { PI.sub(a) } else { a })
        }
    };
    r.round(env)
}

/// Two operands' NaNs and unsupported encodings (as the arithmetic).
fn nan2(env: &mut Env, a: Ext, b: Ext) -> Option<Ext> {
    let mut k = Env::new(env.fcw);
    let r = k.add(a, b, false, 64);
    if a.is_nan()
        || b.is_nan()
        || a.class() == Class::Unsupported
        || b.class() == Class::Unsupported
    {
        env.flags |= k.flags & IE;
        return Some(r);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn big_division() {
        let mut env = Env::new(0x37f);
        let q = Big::int(1).div(Big::int(3)).round(&mut env);
        assert_eq!(q, Ext { se: 0x3ffd, sig: 0xaaaa_aaaa_aaaa_aaab });
        let q = Big::int(3).div(Big::int(2)).round(&mut env);
        assert_eq!(q, Ext { se: 0x3fff, sig: 0xc000_0000_0000_0000 });
    }
}
