//! The scalar double-precision instructions, as `single` has the others:
//! what nearly every one of them is, in integers (`fp::double`). None:
//! `sse` works it out, or raises what there is to raise; nothing has
//! changed by then.

#[cfg(feature = "doubles")]
use crate::fp;
use crate::fp::{PE, double};

/// What `run` does; the first six replace the low 8 bytes of XMM, by the
/// numbers of `single`.
pub use crate::single::{ADD, COMPARE, DIV, FROM_INT, MAX, MIN, MUL, SUB, TO_INT};
/// SQRTSD of `b`.
pub const SQRT: u32 = 9;
pub const OPS: u32 = 10;

const ROUNDING: u32 = 3 << 13;
const PRECISION_MASK: u32 = PE << 7;

/// A number, or an infinity, as an integer that compares the same.
fn ordered(v: u64) -> Option<i64> {
    let size = v & !double::SIGN;
    let normal = size.wrapping_sub(1 << 52) <= 0x7fe << 52;
    let v = if v & double::SIGN != 0 { -(size as i64) } else { size as i64 };
    (normal || size == 0).then_some(v)
}

fn from_int(v: i64) -> (u64, bool) {
    if v == 0 {
        return (0, false);
    }
    if let Ok(v) = i32::try_from(v) {
        // Exact, and what nearly all are: 32 bits at a time.
        let size = v.unsigned_abs();
        let zeros = size.leading_zeros();
        let top = size << zeros << 1; // without the first one
        let high = (1023 + 31 - zeros) << 20 | top >> 12 | v as u32 & 1 << 31;
        return (u64::from(high) << 32 | u64::from(top << 20), false);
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
    let usual = usual(op, a, b, mxcsr);
    #[cfg(feature = "doubles")]
    let usual = usual.or_else(|| Some((fp::special(op, a, b, false, mxcsr)?, mxcsr)));
    usual
}

/// `run` of ADD, SUB, MUL, DIV and SQRT by a processor that has them:
/// `f`, which rounds to nearest and says nothing of flags. None: other than
/// normal numbers, a result near the ends of their range, and all but a
/// program that rounds so and whose PE is raised and masked already.
#[cfg(feature = "doubles")]
#[inline(always)]
pub fn by(op: u32, a: u64, b: u64, mxcsr: u32, f: impl FnOnce(u64, u64) -> u64) -> Option<u64> {
    if mxcsr & (ROUNDING | PRECISION_MASK | PE) != PRECISION_MASK | PE {
        return None;
    }
    let field = |v: u64| (v >> 52) as u32 & 0x7ff;
    let normal = |v: u64| field(v).wrapping_sub(1) < 0x7fe;
    let first = if op == SQRT { b & double::SIGN == 0 } else { normal(a) };
    if !(first && normal(b)) {
        return None;
    }
    let r = f(a, b);
    // (The smallest may have been rounded up from less, which is told.)
    (field(r).wrapping_sub(2) < 0x7fd).then_some(r)
}

/// `run` of numbers.
#[inline(always)]
fn usual(op: u32, a: u64, b: u64, mxcsr: u32) -> Option<(u64, u32)> {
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

    /// `by` is `run`, but where it does not know, whatever `f` makes of
    /// denormals.
    #[cfg(feature = "doubles")]
    #[test]
    fn a_processor_that_has_them() {
        const MXCSR: u32 = 0x1fa0;
        let mut seed = 0x1234_5678_9abc_def1u64;
        let mut next = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let flush = |v: u64| if v & INFINITY == 0 { v & double::SIGN } else { v };
        let mut some = 0;
        for _ in 0..400_000 {
            let mut v = [next(), next()];
            let ends = [0, 0, 1 << 52, 0x7fe << 52, INFINITY, 0x3ff << 52];
            match next() % 5 {
                0 => v[0] = v[0] & !INFINITY | ends[(next() % 6) as usize],
                1 => v[1] = v[1] & !INFINITY | ends[(next() % 6) as usize],
                2 => v[1] = v[0] ^ next() & 0x800f_ffff_ffff_ffff,
                3 => v = v.map(|v| v & !(3 << 61) | 1 << 61),
                _ => {}
            }
            for op in [ADD, SUB, MUL, DIV, SQRT] {
                let f = |a, b| {
                    let (a, b) = (f64::from_bits(flush(a)), f64::from_bits(flush(b)));
                    let r = match op {
                        ADD => a + b,
                        SUB => a - b,
                        MUL => a * b,
                        DIV => a / b,
                        _ => b.sqrt(),
                    };
                    flush(r.to_bits())
                };
                if let Some(r) = by(op, v[0], v[1], MXCSR, f) {
                    assert_eq!(run(op, v[0], v[1], MXCSR), Some((r, MXCSR)), "{op} of {v:x?}");
                    some += 1;
                }
                // PE to raise, or to be told of; another way of rounding.
                for m in [MXCSR & !PE, MXCSR & !PRECISION_MASK, MXCSR | 1 << 13] {
                    assert_eq!(by(op, v[0], v[1], m, f), None);
                }
            }
        }
        assert!(some > 1_000_000, "{some}");
    }

    const INFINITY: u64 = 0x7ff << 52;
    const QUIET: u64 = 1 << 51;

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
        let mut some = [0; OPS as usize];
        let mut specials = 0;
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
            // Infinities, NaNs of both kinds, zeros: two of three at times.
            let odd = next();
            if odd & 7 == 0 {
                for (v, n) in v.iter_mut().zip([odd >> 8, odd >> 16]) {
                    let sign = *v >> (u64::BITS - 1) << (u64::BITS - 1);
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
                        Some(Ordering::Greater) => 0,
                        None => crate::flags::ZF | crate::flags::PF | crate::flags::CF,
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
                    let small = |v: u64| v & INFINITY == 0 && v << 1 != 0;
                    assert!(some || small(a) || small(b), "{op} of {a:x} and {b:x}");
                }
                // No other way of rounding, and nothing to be raised.
                if op != TO_INT {
                    assert_eq!(run(op, p, b, MXCSR | 1 << 13), None);
                }
                if env.flags & PE != 0 {
                    assert_eq!(run(op, p, b, MXCSR & !(PE << 7)), None);
                }
            }
        }
        assert!(specials > 100_000 || !cfg!(feature = "doubles"), "{specials}");
        assert!(some.iter().all(|n| *n > 100_000), "{some:?}");
    }
}
