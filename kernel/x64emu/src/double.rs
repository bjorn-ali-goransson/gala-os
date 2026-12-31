//! The scalar double-precision instructions, as `single` has the others:
//! what nearly every one of them is, in integers (`fp::double`). None:
//! `sse` works it out, or raises what there is to raise; nothing has
//! changed by then.

use crate::fp::{PE, double};

/// What `run` does; the first six replace the low 8 bytes of XMM, by the
/// numbers of `single`.
pub use crate::single::{ADD, COMPARE, DIV, FROM_INT, MAX, MIN, MUL, SUB, TO_INT};
/// SQRTSD of `b`.
pub const SQRT: u32 = 9;
pub const OPS: u32 = 10;

const ROUNDING: u32 = 3 << 13;
const PRECISION_MASK: u32 = PE << 7;

/// A number as an integer that compares the same. None: denormal,
/// infinite, or none.
fn ordered(v: u64) -> Option<i64> {
    let size = v & !double::SIGN;
    let normal = (size >> 52).wrapping_sub(1) < 0x7fe;
    let v = if v & double::SIGN != 0 { -(size as i64) } else { size as i64 };
    (normal || size == 0).then_some(v)
}

fn from_int(v: i64) -> (u64, bool) {
    if v == 0 {
        return (0, false);
    }
    let size = v.unsigned_abs();
    let zeros = size.leading_zeros();
    // 53 bits stay; a carry out of them moves the exponent.
    let top = size << zeros;
    let (q, rest) = (top >> 11, top as u32 & 0x7ff);
    let up = u64::from(rest > 0x400 || rest == 0x400 && q & 1 != 0);
    let bits = (u64::from(1023 + 63 - zeros - 1) << 52) + q + up;
    (if v < 0 { bits | double::SIGN } else { bits }, rest != 0)
}

/// Less than 2^31 either way.
fn to_int(v: u64) -> Option<(i32, bool)> {
    let e = (v >> 52) as u32 & 0x7ff;
    if e < 1023 {
        // Less than 1; a denormal says so, too.
        return (e != 0 || v << 1 == 0).then_some((0, v << 1 != 0));
    }
    let by = e - 1023;
    if by > 30 {
        return None;
    }
    let sig = v << 11 | 1 << 63;
    let size = (sig >> (63 - by)) as i32;
    Some((if v & double::SIGN != 0 { -size } else { size }, sig << by << 1 != 0))
}

/// One operation under `mxcsr`: its result, and MXCSR after it. FROM_INT
/// takes `a`, TO_INT too, and its result fits in 32 bits, sign-extended.
#[inline]
pub fn run(op: u32, a: u64, b: u64, mxcsr: u32) -> Option<(u64, u32)> {
    if op != TO_INT && mxcsr & ROUNDING != 0 {
        return None;
    }
    let (result, inexact) = match op {
        ADD => double::add(a, b)?,
        SUB => double::add(a, b ^ double::SIGN)?,
        MUL => double::mul(a, b)?,
        DIV => double::div(a, b)?,
        MIN => (if ordered(a)? < ordered(b)? { a } else { b }, false),
        MAX => (if ordered(a)? > ordered(b)? { a } else { b }, false),
        COMPARE => {
            let (a, b) = (ordered(a)?, ordered(b)?);
            let less = if a < b { crate::flags::CF } else { 0 };
            (if a == b { crate::flags::ZF } else { less }, false)
        }
        FROM_INT => from_int(a as i64),
        SQRT => double::sqrt(b)?,
        _ => {
            let (v, inexact) = to_int(a)?;
            (i64::from(v) as u64, inexact)
        }
    };
    if !inexact {
        return Some((result, mxcsr));
    }
    (mxcsr & PRECISION_MASK != 0).then_some((result, mxcsr | PE))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fp::{D, Env};
    use core::cmp::Ordering;

    #[test]
    fn as_the_long_way() {
        let mut seed = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        const MXCSR: u32 = 0x1f80;
        let mut some = [0; OPS as usize];
        for _ in 0..400_000 {
            // Near each other, equal, whole, of few bits, or anything.
            let mut v = [next(), next()];
            let r = next();
            match r % 8 {
                0 => v[1] = v[0] ^ (next() & 0x801f_ffff_ffff_ffff),
                1 | 2 => v = v.map(|v| ((v as i64 >> (r >> 8 & 63)) as f64).to_bits()),
                3 => v[1] = v[0],
                4 => v[(r >> 8 & 1) as usize] &= 1 << 63,
                5 | 6 => {
                    let near = |v: u64| v & 0x800f_ffff_ffff_ffff | (980 + (v >> 52 & 63)) << 52;
                    v = v.map(near).map(|v| v & u64::MAX << ((r >> 8) % 53));
                }
                _ => {}
            }
            let [a, b] = v;
            for op in ADD..OPS {
                let mut env = Env::new(MXCSR);
                let long = a as i64 >> (b % 64);
                let expected = match op {
                    ADD => env.add_any(D, a, b, false),
                    SUB => env.add_any(D, a, b, true),
                    MUL => env.mul_any(D, a, b),
                    DIV => env.div_any(D, a, b),
                    MIN | MAX => env.minmax(D, a, b, op == MAX),
                    COMPARE => match env.compare(D, a, b, false) {
                        Some(Ordering::Less) => crate::flags::CF,
                        Some(Ordering::Equal) => crate::flags::ZF,
                        _ => 0,
                    },
                    FROM_INT => env.int_to_float(D, long),
                    SQRT => env.sqrt(D, b),
                    _ => env.float_to_int(D, a, 64, true),
                };
                let p = if op == FROM_INT { long as u64 } else { a };
                if let Some((r, m)) = run(op, p, b, MXCSR) {
                    assert_eq!(r, expected, "{op} of {p:x} and {b:x}");
                    assert_eq!(m, MXCSR | env.flags, "{op} of {p:x} and {b:x}");
                    some[op as usize] += 1;
                }
                // No other way of rounding, and nothing to be raised.
                if op != TO_INT {
                    assert_eq!(run(op, p, b, MXCSR | 1 << 13), None);
                }
                if env.flags & PE != 0 {
                    assert_eq!(run(op, p, b, 0x0f80), None);
                }
            }
        }
        assert!(some.iter().all(|n| *n > 100_000), "{some:?}");
    }
}
