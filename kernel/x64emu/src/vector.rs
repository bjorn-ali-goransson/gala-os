//! What `fast` has of the instructions between whole XMM registers: packed
//! arithmetic lane by lane (`double`, `single`), conversions, and integers.
//! None: `sse` works it out; nothing has changed by then.

use crate::fp::{PE, single};
use crate::{double, single as scalar};

/// XMM as words, the lowest first.
pub type Lanes = [u32; 4];

/// Codes below this: `double`'s operation on both numbers.
const SINGLES: u8 = 0x10;
/// To this: `single`'s on all four.
const OTHERS: u8 = 0x20;
const SQRTSS: u8 = 0x20;
const CVTSS2SD: u8 = 0x21;
const CVTSD2SS: u8 = 0x22;
const CVTDQ2PD: u8 = 0x23;
const CVTDQ2PS: u8 = 0x24;
const CVTTPS2DQ: u8 = 0x25;
const CVTPS2PD: u8 = 0x26;
const PADDD: u8 = 0x30;
const PSUBD: u8 = 0x31;
const PADDQ: u8 = 0x32;
const PSUBQ: u8 = 0x33;
const PCMPGTD: u8 = 0x34;
const PCMPEQD: u8 = 0x35;
const PMULUDQ: u8 = 0x36;
/// With ModRM.reg, and 8 for 0F 73; the immediate is in bits 8 to 15.
const SHIFT: u8 = 0x40;

/// The code of 0F `op` with a prefix, `ext` its ModRM.reg.
pub fn code(op: u8, prefix: u8, ext: u8, imm: u8) -> Option<u32> {
    let arithmetic = match op {
        0x51 if prefix != 0 => double::SQRT,
        0x58 => double::ADD,
        0x59 => double::MUL,
        0x5c => double::SUB,
        0x5d => double::MIN,
        0x5e => double::DIV,
        0x5f => double::MAX,
        _ => double::OPS,
    } as u8;
    let code = match (op, prefix) {
        (0x51 | 0x58 | 0x59 | 0x5c..=0x5f, 0x66) => arithmetic,
        (0x58 | 0x59 | 0x5c..=0x5f, 0) => SINGLES + arithmetic,
        (0x51, 0xf3) => SQRTSS,
        (0x5a, 0xf3) => CVTSS2SD,
        (0x5a, 0xf2) => CVTSD2SS,
        (0xe6, 0xf3) => CVTDQ2PD,
        (0x5b, 0) => CVTDQ2PS,
        (0x5b, 0xf3) => CVTTPS2DQ,
        (0x5a, 0) => CVTPS2PD,
        (0xfe, 0x66) => PADDD,
        (0xfa, 0x66) => PSUBD,
        (0xd4, 0x66) => PADDQ,
        (0xfb, 0x66) => PSUBQ,
        (0x66, 0x66) => PCMPGTD,
        (0x76, 0x66) => PCMPEQD,
        (0xf4, 0x66) => PMULUDQ,
        (0x72, 0x66) if matches!(ext, 2 | 4 | 6) => SHIFT + ext,
        (0x73, 0x66) if matches!(ext, 2 | 3 | 6 | 7) => SHIFT + 8 + ext,
        _ => return None,
    };
    Some(u32::from(code) | u32::from(imm) << 8)
}

/// `code`, for those that take all 16 bytes of an operand in memory (and
/// have no immediate).
pub fn whole(op: u8, prefix: u8) -> Option<u32> {
    let code = code(op, prefix, 0, 0)?;
    let part = [SQRTSS, CVTSS2SD, CVTSD2SS, CVTDQ2PD, CVTPS2PD];
    (code < SHIFT.into() && !part.contains(&(code as u8))).then_some(code)
}

fn join(l: u32, h: u32) -> u64 {
    u64::from(h) << 32 | u64::from(l)
}

fn split(v: u64) -> [u32; 2] {
    [v as u32, (v >> 32) as u32]
}

/// CVTSS2SD: exact.
fn widen(v: u32) -> Option<u64> {
    let sign = u64::from(v & single::SIGN) << 32;
    let size = v & !single::SIGN;
    if size == 0 {
        return Some(sign);
    }
    let normal = size.wrapping_sub(1 << 23) < 0xfe << 23;
    normal.then_some(sign | ((u64::from(size) << 29) + (896 << 52)))
}

/// CVTSD2SS, with whether it is inexact.
fn narrow(v: u64) -> Option<(u32, bool)> {
    let sign = (v >> 32) as u32 & single::SIGN;
    let e = (v >> 52) as i32 & 0x7ff;
    if v << 1 == 0 {
        return Some((sign, false));
    }
    if !(1..=254).contains(&(e - 896)) {
        return None;
    }
    let (q, rest) = ((v >> 29) as u32 & 0x7f_ffff, v as u32 & 0x1fff_ffff);
    let half = 1 << 28;
    let up = u32::from(rest > half || rest == half && q & 1 != 0);
    let bits = ((e - 896) as u32) << 23 | q;
    let bits = bits + up;
    (bits < 0xff << 23).then_some((sign | bits, rest != 0))
}

/// `code` on `a`, the destination, and `b`; `a` alone for a shift. With
/// MXCSR after it.
pub fn run(code: u32, a: Lanes, b: Lanes, mxcsr: u32) -> Option<(Lanes, u32)> {
    let (op, imm) = (code as u8, code >> 8);
    let mut m = mxcsr;
    let mut exact = |r: (u32, bool)| {
        if !r.1 {
            return Some(r.0);
        }
        if mxcsr & (3 << 13) != 0 || mxcsr & PE << 7 == 0 {
            return None;
        }
        m |= PE;
        Some(r.0)
    };
    let both = |f: &dyn Fn(u64, u64) -> u64| {
        let [l, h] = [f(join(a[0], a[1]), join(b[0], b[1])), f(join(a[2], a[3]), join(b[2], b[3]))];
        let ([p, q], [r, s]) = (split(l), split(h));
        [p, q, r, s]
    };
    let each = |f: &dyn Fn(u32, u32) -> u32| core::array::from_fn(|n| f(a[n], b[n]));
    let r = match op {
        ..SINGLES => {
            let mut to = a;
            for n in [0, 2] {
                let (x, y) = (join(a[n], a[n + 1]), join(b[n], b[n + 1]));
                let r;
                (r, m) = double::run(op.into(), x, y, m)?;
                [to[n], to[n + 1]] = split(r);
            }
            to
        }
        SINGLES..OTHERS => {
            let mut to = a;
            for n in 0..4 {
                (to[n], m) = scalar::run(u32::from(op - SINGLES), a[n], b[n], m)?;
            }
            to
        }
        // The root of 53 bits rounds as the exact one would: it has more
        // than twice the bits and two.
        SQRTSS => {
            let (r, some) = crate::fp::double::sqrt(widen(b[0])?)?;
            let (r, more) = narrow(r)?;
            [exact((r, some || more))?, a[1], a[2], a[3]]
        }
        CVTSS2SD => {
            let [l, h] = split(widen(b[0])?);
            [l, h, a[2], a[3]]
        }
        CVTSD2SS => [exact(narrow(join(b[0], b[1]))?)?, a[1], a[2], a[3]],
        CVTPS2PD => {
            let ([p, q], [r, s]) = (split(widen(b[0])?), split(widen(b[1])?));
            [p, q, r, s]
        }
        CVTDQ2PD => {
            let of = |v: u32| double::run(double::FROM_INT, v as i32 as u64, 0, 0x1f80);
            let ([p, q], [r, s]) = (split(of(b[0])?.0), split(of(b[1])?.0));
            [p, q, r, s]
        }
        CVTDQ2PS | CVTTPS2DQ => {
            let op = if op == CVTDQ2PS { scalar::FROM_INT } else { scalar::TO_INT };
            let mut to = a;
            for n in 0..4 {
                (to[n], m) = scalar::run(op, b[n], (b[n] as i32 >> 31) as u32, m)?;
            }
            to
        }
        PADDD => each(&|a, b| a.wrapping_add(b)),
        PSUBD => each(&|a, b| a.wrapping_sub(b)),
        PCMPGTD => each(&|a, b| if a as i32 > b as i32 { u32::MAX } else { 0 }),
        PCMPEQD => each(&|a, b| if a == b { u32::MAX } else { 0 }),
        PADDQ => both(&|a, b| a.wrapping_add(b)),
        PSUBQ => both(&|a, b| a.wrapping_sub(b)),
        PMULUDQ => both(&|a, b| u64::from(a as u32) * u64::from(b as u32)),
        // PSRLD, PSRAD, PSLLD; PSRLQ, PSLLQ.
        0x42 => a.map(|v| v.checked_shr(imm).unwrap_or(0)),
        0x44 => a.map(|v| (v as i32 >> imm.min(31)) as u32),
        0x46 => a.map(|v| v.checked_shl(imm).unwrap_or(0)),
        0x4a => both(&|a, _| a.checked_shr(imm).unwrap_or(0)),
        0x4e => both(&|a, _| a.checked_shl(imm).unwrap_or(0)),
        // PSRLDQ, PSLLDQ.
        _ => {
            let v = u128::from(join(a[2], a[3])) << 64 | u128::from(join(a[0], a[1]));
            let by = 8 * imm;
            let v = if op == 0x4b { v.checked_shr(by) } else { v.checked_shl(by) }.unwrap_or(0);
            core::array::from_fn(|n| (v >> (32 * n)) as u32)
        }
    };
    Some((r, m))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fp::{D, Env, S};

    /// What no other operation has: the root, and from one precision to the
    /// other. (The rest is tests/fast.rs's.)
    #[test]
    fn as_the_long_way() {
        let mut seed = 0x9e37_79b9_7f4a_7c15u64;
        let mut some = [0; 3];
        for _ in 0..1_000_000 {
            seed = seed.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(1);
            let r = seed ^ seed >> 29;
            // Anything, squares, and doubles near and between two singles.
            let v = match r % 4 {
                0 => r as u32,
                1 => (((r >> 40 & 0xfff) as f32) * ((r >> 40 & 0xfff) as f32)).to_bits(),
                _ => (r >> 20) as u32 & 0x7fff_ffff,
            };
            let near = f64::from(f32::from_bits((r >> 13) as u32)).to_bits() ^ (r >> 60) << 27;
            let long = [near, near | 1, near & !0 << 28, r][(r >> 2 & 3) as usize];
            let b = [v, 0, 0, 0];
            let of = split(long);
            for (n, (op, b)) in [(SQRTSS, b), (CVTSS2SD, b), (CVTSD2SS, [of[0], of[1], 0, 0])]
                .into_iter()
                .enumerate()
            {
                let mut env = Env::new(0x1f80);
                let expected = match op {
                    SQRTSS => env.sqrt(S, v.into()),
                    CVTSS2SD => env.convert(S, D, v.into()),
                    _ => env.convert(D, S, long),
                };
                if let Some((r, m)) = run(op.into(), [0; 4], b, 0x1f80) {
                    assert_eq!(join(r[0], r[1]), expected, "{op:x} of {b:x?}");
                    assert_eq!(m, 0x1f80 | env.flags, "{op:x} of {b:x?}");
                    some[n] += 1;
                }
            }
        }
        assert!(some.iter().all(|n| *n > 300_000), "{some:?}");
    }
}
