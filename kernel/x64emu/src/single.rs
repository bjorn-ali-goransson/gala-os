//! The scalar single-precision instructions in 32-bit integers, for what
//! nearly every one of them is (`fp::single`). None: `sse` works it out, or
//! raises what there is to raise; nothing has changed by then.

use crate::fp::{PE, single};

/// What `run` does; the first six replace the low 4 bytes of XMM.
pub const ADD: u32 = 0;
pub const MUL: u32 = 1;
pub const SUB: u32 = 2;
pub const DIV: u32 = 3;
pub const MIN: u32 = 4;
pub const MAX: u32 = 5;
/// UCOMISS and COMISS: the result is the status flags.
pub const COMPARE: u32 = 6;
/// CVTSI2SS of `a` (bits 0-31) and `b`.
pub const FROM_INT: u32 = 7;
/// CVTTSS2SI of `a`, sign-extended.
pub const TO_INT: u32 = 8;

const ROUNDING: u32 = 3 << 13;
const PRECISION_MASK: u32 = PE << 7;

/// A number, or an infinity, as an integer that compares the same.
fn ordered(v: u32) -> Option<i32> {
    let size = v & !single::SIGN;
    let normal = size.wrapping_sub(1 << 23) <= 0xfe << 23;
    let v = if v & single::SIGN != 0 { -(size as i32) } else { size as i32 };
    (normal || size == 0).then_some(v)
}

fn from_int(low: u32, high: u32) -> Option<(u32, bool)> {
    let v = (u64::from(high) << 32 | u64::from(low)) as i64;
    if v == 0 {
        return Some((0, false));
    }
    let size = v.unsigned_abs();
    let zeros = size.leading_zeros();
    let top = size << zeros;
    // 24 bits stay; a carry out of them moves the exponent.
    let (q, rest) = ((top >> 40) as u32, top << 24);
    let half = 1 << 63;
    let up = u32::from(rest > half || rest == half && q & 1 != 0);
    let bits = ((127 + 63 - zeros - 1) << 23) + q + up;
    Some((if v < 0 { bits | single::SIGN } else { bits }, rest != 0))
}

fn to_int(v: u32) -> Option<(u32, bool)> {
    let e = v >> 23 & 0xff;
    if e < 127 {
        // Less than 1; a denormal says so, too.
        return (e != 0 || v << 1 == 0).then_some((0, v << 1 != 0));
    }
    let by = e - 127;
    if by > 30 {
        return None;
    }
    let sig = v << 8 | 1 << 31;
    let size = sig >> (31 - by);
    let rest = sig << by << 1;
    Some((if v & single::SIGN != 0 { size.wrapping_neg() } else { size }, rest != 0))
}

/// One operation under `mxcsr`: its result, and MXCSR after it.
#[inline]
pub fn run(op: u32, a: u32, b: u32, mxcsr: u32) -> Option<(u32, u32)> {
    let usual = usual(op, a, b, mxcsr);
    #[cfg(feature = "doubles")]
    let usual = usual.or_else(|| {
        let r = crate::fp::special(op, a.into(), b.into(), true, mxcsr)?;
        Some((r as u32, mxcsr))
    });
    usual
}

/// `run` of numbers.
#[inline(always)]
fn usual(op: u32, a: u32, b: u32, mxcsr: u32) -> Option<(u32, u32)> {
    if op != TO_INT && mxcsr & ROUNDING != 0 {
        return None;
    }
    let (result, inexact) = match op {
        ADD => single::add(a, b)?,
        SUB => single::add(a, b ^ single::SIGN)?,
        MUL => single::mul(a, b)?,
        DIV => single::div(a, b)?,
        MIN => (if ordered(a)? < ordered(b)? { a } else { b }, false),
        MAX => (if ordered(a)? > ordered(b)? { a } else { b }, false),
        COMPARE => {
            let (a, b) = (ordered(a)?, ordered(b)?);
            let less = if a < b { crate::flags::CF as u32 } else { 0 };
            (if a == b { crate::flags::ZF as u32 } else { less }, false)
        }
        FROM_INT => from_int(a, b)?,
        _ => to_int(a)?,
    };
    if !inexact {
        return Some((result, mxcsr));
    }
    (mxcsr & PRECISION_MASK != 0).then_some((result, mxcsr | PE))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fp::{Env, S};
    use core::cmp::Ordering;

    const INFINITY: u32 = 0xff << 23;
    const QUIET: u32 = 1 << 22;

    #[test]
    fn as_the_long_way() {
        let mut seed = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        // Nothing raised yet, and all that numbers raise.
        const FRESH: u32 = 0x1f80;
        const RAISED: u32 = FRESH | 0x3d;
        let mut some = [0; 9];
        let mut specials = 0;
        for _ in 0..400_000 {
            let r = next();
            // Near each other, equal, whole, or anything.
            let mut v = [r as u32, (r >> 32) as u32];
            match next() % 5 {
                0 => v[1] = v[0] ^ (next() as u32 & 0x80ff_ffff),
                1 => v = v.map(|v| ((v as i32 >> (next() % 32)) as f32).to_bits()),
                2 => v[1] = v[0],
                3 => v[(next() % 2) as usize] &= 1 << 31,
                _ => {}
            }
            // Infinities, NaNs of both kinds, zeros: two of three at times.
            let odd = next();
            if odd & 7 == 0 {
                for (v, n) in v.iter_mut().zip([odd >> 8, odd >> 16]) {
                    let sign = *v >> (u32::BITS - 1) << (u32::BITS - 1);
                    *v = match n % 6 {
                        0 | 1 => sign | INFINITY,
                        2 => sign | INFINITY | QUIET | *v & 0xffff,
                        3 => sign | INFINITY | 5,
                        4 => sign,
                        _ => *v,
                    };
                }
            }
            #[allow(non_snake_case)]
            let MXCSR = if next() & 1 == 0 { FRESH } else { RAISED };
            let [a, b] = v;
            for op in ADD..=TO_INT {
                let mut env = Env::new(MXCSR);
                let (x, y) = (u64::from(a), u64::from(b));
                let long = i64::from(a as i32 >> (b % 32)) << (b >> 5 & 31);
                let mut expected = match op {
                    ADD => env.add(S, x, y, false),
                    SUB => env.add(S, x, y, true),
                    MUL => env.mul(S, x, y),
                    DIV => env.div(S, x, y),
                    MIN | MAX => env.minmax(S, x, y, op == MAX),
                    COMPARE => match env.compare(S, x, y, false) {
                        Some(Ordering::Less) => crate::flags::CF,
                        Some(Ordering::Equal) => crate::flags::ZF,
                        Some(Ordering::Greater) => 0,
                        None => crate::flags::ZF | crate::flags::PF | crate::flags::CF,
                    },
                    FROM_INT => env.int_to_float(S, long),
                    _ => env.float_to_int(S, x, 64, true),
                };
                if op == TO_INT {
                    // 32 bits say it all.
                    expected &= 0xffff_ffff;
                }
                let (p, q) =
                    if op == FROM_INT { (long as u32, (long >> 32) as u32) } else { (a, b) };
                if let Some((r, m)) = run(op, p, q, MXCSR) {
                    assert_eq!(u64::from(r), expected, "{op} of {p:x} and {q:x}");
                    assert_eq!(m, MXCSR | env.flags, "{op} of {p:x} and {q:x}");
                    some[op as usize] += 1;
                    let odd = v.iter().any(|v| v & INFINITY == INFINITY);
                    specials += u32::from(odd && op <= COMPARE);
                } else if cfg!(feature = "doubles")
                    && op <= COMPARE
                    && MXCSR == RAISED
                    && odd & 7 == 0
                {
                    // Only denormals, too large and too small are the long
                    // way's then.
                    let some = [a, b].iter().all(|v| v & INFINITY != INFINITY);
                    let small = |v: u32| v & INFINITY == 0 && v << 1 != 0;
                    assert!(some || small(a) || small(b), "{op} of {a:x} and {b:x}");
                }
                // No other way of rounding, and nothing to be raised.
                if op != TO_INT {
                    assert_eq!(run(op, p, q, MXCSR | 1 << 13), None);
                }
                if env.flags & PE != 0 {
                    assert_eq!(run(op, p, q, MXCSR & !(PE << 7)), None);
                }
            }
        }
        assert!(specials > 100_000 || !cfg!(feature = "doubles"), "{specials}");
        assert!(some.iter().all(|n| *n > 100_000), "{some:?}");
    }
}
