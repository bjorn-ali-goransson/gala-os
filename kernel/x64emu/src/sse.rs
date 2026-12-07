//! SSE and SSE2 on the XMM registers: moves, logic, the integer lanes and
//! MXCSR (SDM Vol. 2 per instruction; Vol. 1 chapters 10-11). The
//! floating-point arithmetic and conversions, MMX (the 64-bit forms
//! without a 66 prefix) and the three-byte maps are not implemented yet:
//! they end as `Exit::Unimplemented` (a ledger row and #UD).

use crate::cpu::{Bus, Cpu, MXCSR_MASK};
use crate::decode::{Insn, MAX_LEN};
use crate::exec::{R, Step, ea, get_reg, gp0, load, load128, set_reg, store, store128, ud};

/// The mandatory-prefix column of an SSE opcode.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Pfx {
    None,
    P66,
    F3,
    F2,
}

fn column(i: &Insn) -> Pfx {
    match i.rep {
        0xf3 => Pfx::F3,
        0xf2 => Pfx::F2,
        _ if i.pfx & crate::decode::OPSIZE != 0 => Pfx::P66,
        _ => Pfx::None,
    }
}

fn xreg(i: &Insn) -> usize {
    usize::from(i.reg())
}

/// The r/m operand as 128 bits (a 16-byte load; `aligned`: #GP unless on
/// a 16-byte boundary).
fn src128<B: Bus>(c: &Cpu, bus: &mut B, i: &Insn, next: u64, aligned: bool) -> R<u128> {
    if i.mem.is_some() {
        let a = ea(c, i, next);
        if aligned && !a.is_multiple_of(16) {
            return Err(gp0());
        }
        load128(bus, a)
    } else {
        Ok(c.xmm[usize::from(i.rm())])
    }
}

/// The r/m operand's low `size` bytes (a scalar or 64-bit load).
fn src_low<B: Bus>(c: &Cpu, bus: &mut B, i: &Insn, next: u64, size: u8) -> R<u64> {
    if i.mem.is_some() {
        load(bus, ea(c, i, next), size)
    } else {
        let v = c.xmm[usize::from(i.rm())] as u64;
        Ok(if size == 8 { v } else { v & ((1u64 << (8 * size)) - 1) })
    }
}

fn lanes<const N: usize>(v: u128) -> [u64; N] {
    let bits = 128 / N;
    let m = if bits == 64 { u64::MAX } else { (1u64 << bits) - 1 };
    core::array::from_fn(|k| ((v >> (k * bits)) as u64) & m)
}

fn join<const N: usize>(l: [u64; N]) -> u128 {
    let bits = 128 / N;
    let m = if bits == 64 { u64::MAX } else { (1u64 << bits) - 1 };
    l.iter().enumerate().fold(0u128, |acc, (k, &x)| acc | (u128::from(x & m) << (k * bits)))
}

/// Lane-wise `f(a, b)` with `N` lanes.
fn map2<const N: usize>(a: u128, b: u128, f: impl Fn(u64, u64) -> u64) -> u128 {
    let (x, y) = (lanes::<N>(a), lanes::<N>(b));
    join::<N>(core::array::from_fn(|k| f(x[k], y[k])))
}

fn sx(v: u64, bits: u32) -> i64 {
    ((v << (64 - bits)) as i64) >> (64 - bits)
}

fn sat_s(v: i64, bits: u32) -> u64 {
    let max = (1i64 << (bits - 1)) - 1;
    let min = -(1i64 << (bits - 1));
    v.clamp(min, max) as u64
}

fn sat_u(v: i64, bits: u32) -> u64 {
    v.clamp(0, (1i64 << bits) - 1) as u64
}

/// Interleaves the low (or high) halves of `a` and `b` in `N`-lane units.
fn unpack<const N: usize>(a: u128, b: u128, high: bool) -> u128 {
    let (x, y) = (lanes::<N>(a), lanes::<N>(b));
    let base = if high { N / 2 } else { 0 };
    join::<N>(core::array::from_fn(|k| if k % 2 == 0 { x[base + k / 2] } else { y[base + k / 2] }))
}

/// Packs two vectors of `N`-lane values into lanes half as wide.
fn pack<const N: usize, const M: usize>(a: u128, b: u128, signed: bool) -> u128 {
    let bits = (128 / N) as u32;
    let (x, y) = (lanes::<N>(a), lanes::<N>(b));
    join::<M>(core::array::from_fn(|k| {
        let v = if k < N { x[k] } else { y[k - N] };
        let v = sx(v, bits);
        if signed { sat_s(v, bits / 2) } else { sat_u(v, bits / 2) }
    }))
}

/// Shifts each `N`-lane by `count` (logical left/right, arithmetic right).
fn shift_lanes<const N: usize>(v: u128, count: u64, kind: u8) -> u128 {
    let bits = (128 / N) as u64;
    let l = lanes::<N>(v);
    join::<N>(core::array::from_fn(|k| match kind {
        // psrl
        2 => {
            if count >= bits {
                0
            } else {
                l[k] >> count
            }
        }
        // psra
        4 => (sx(l[k], bits as u32) >> count.min(bits - 1)) as u64,
        // psll
        _ => {
            if count >= bits {
                0
            } else {
                l[k] << count
            }
        }
    }))
}

/// 0F map: the SSE/SSE2 instructions.
#[allow(clippy::too_many_lines)]
pub(crate) fn exec_0f<B: Bus>(
    c: &mut Cpu,
    bus: &mut B,
    i: &Insn,
    next: u64,
    code: &[u8; MAX_LEN],
) -> R<Step> {
    let col = column(i);
    let unimpl = || Err(crate::exec::unimplemented(code, i.len));
    if i.pfx & crate::decode::LOCK != 0 {
        return Err(ud());
    }
    let d = xreg(i);
    match (i.op, col) {
        // MOVUPS/MOVUPD/MOVDQU-like loads and stores, MOVAPS/MOVAPD.
        (0x10, Pfx::None | Pfx::P66) | (0x28, Pfx::None | Pfx::P66) => {
            c.xmm[d] = src128(c, bus, i, next, i.op == 0x28)?;
        }
        (0x11, Pfx::None | Pfx::P66) | (0x29, Pfx::None | Pfx::P66) => {
            store_xmm(c, bus, i, next, c.xmm[d], i.op == 0x29)?;
        }
        // MOVSS / MOVSD: a load zeroes the rest, a register move keeps it.
        (0x10, Pfx::F3 | Pfx::F2) => {
            let size = if col == Pfx::F3 { 4 } else { 8 };
            let m = (1u128 << (8 * size)) - 1;
            if i.mem.is_some() {
                c.xmm[d] = u128::from(load(bus, ea(c, i, next), size)?);
            } else {
                c.xmm[d] = (c.xmm[d] & !m) | (c.xmm[usize::from(i.rm())] & m);
            }
        }
        (0x11, Pfx::F3 | Pfx::F2) => {
            let size = if col == Pfx::F3 { 4 } else { 8 };
            let m = (1u128 << (8 * size)) - 1;
            if i.mem.is_some() {
                store(bus, ea(c, i, next), size, c.xmm[d] as u64)?;
            } else {
                let r = usize::from(i.rm());
                c.xmm[r] = (c.xmm[r] & !m) | (c.xmm[d] & m);
            }
        }
        // MOVLPS/MOVLPD (memory), MOVHLPS (registers).
        (0x12, Pfx::None | Pfx::P66) => {
            let low = if i.mem.is_some() {
                u128::from(load(bus, ea(c, i, next), 8)?)
            } else if col == Pfx::None {
                c.xmm[usize::from(i.rm())] >> 64
            } else {
                return Err(ud());
            };
            c.xmm[d] = (c.xmm[d] & !u128::from(u64::MAX)) | low;
        }
        (0x13, Pfx::None | Pfx::P66) | (0x17, Pfx::None | Pfx::P66) => {
            if i.mem.is_none() {
                return Err(ud());
            }
            let v = if i.op == 0x13 { c.xmm[d] as u64 } else { (c.xmm[d] >> 64) as u64 };
            store(bus, ea(c, i, next), 8, v)?;
        }
        // MOVHPS/MOVHPD (memory), MOVLHPS (registers).
        (0x16, Pfx::None | Pfx::P66) => {
            let high = if i.mem.is_some() {
                load(bus, ea(c, i, next), 8)?
            } else if col == Pfx::None {
                c.xmm[usize::from(i.rm())] as u64
            } else {
                return Err(ud());
            };
            c.xmm[d] = (c.xmm[d] & u128::from(u64::MAX)) | (u128::from(high) << 64);
        }
        // UNPCKLPS/HPS, UNPCKLPD/HPD.
        (0x14 | 0x15, Pfx::None) => {
            let b = src128(c, bus, i, next, true)?;
            c.xmm[d] = unpack::<4>(c.xmm[d], b, i.op == 0x15);
        }
        (0x14 | 0x15, Pfx::P66) => {
            let b = src128(c, bus, i, next, true)?;
            c.xmm[d] = unpack::<2>(c.xmm[d], b, i.op == 0x15);
        }
        // MOVNTPS/PD: a store.
        (0x2b, Pfx::None | Pfx::P66) => {
            if i.mem.is_none() {
                return Err(ud());
            }
            store_xmm(c, bus, i, next, c.xmm[d], true)?;
        }
        // MOVMSKPS/PD.
        (0x50, Pfx::None | Pfx::P66) if i.mem.is_none() => {
            let v = c.xmm[usize::from(i.rm())];
            let m = if col == Pfx::None {
                lanes::<4>(v).iter().enumerate().fold(0, |m, (k, &x)| m | ((x >> 31) << k))
            } else {
                lanes::<2>(v).iter().enumerate().fold(0, |m, (k, &x)| m | ((x >> 63) << k))
            };
            set_reg(c, i.reg(), 8, m, true);
        }
        // ANDPS, ANDNPS, ORPS, XORPS (and the PD forms).
        (0x54..=0x57, Pfx::None | Pfx::P66) => {
            let b = src128(c, bus, i, next, true)?;
            let a = c.xmm[d];
            c.xmm[d] = match i.op {
                0x54 => a & b,
                0x55 => !a & b,
                0x56 => a | b,
                _ => a ^ b,
            };
        }
        // The integer SSE2 lanes (66 prefix).
        (0x60..=0x6d, Pfx::P66) => {
            let b = src128(c, bus, i, next, true)?;
            let a = c.xmm[d];
            c.xmm[d] = match i.op {
                0x60 => unpack::<16>(a, b, false),
                0x61 => unpack::<8>(a, b, false),
                0x62 => unpack::<4>(a, b, false),
                0x63 => pack::<8, 16>(a, b, true),
                0x64 => map2::<16>(a, b, |x, y| gt(x, y, 8)),
                0x65 => map2::<8>(a, b, |x, y| gt(x, y, 16)),
                0x66 => map2::<4>(a, b, |x, y| gt(x, y, 32)),
                0x67 => pack::<8, 16>(a, b, false),
                0x68 => unpack::<16>(a, b, true),
                0x69 => unpack::<8>(a, b, true),
                0x6a => unpack::<4>(a, b, true),
                0x6b => pack::<4, 8>(a, b, true),
                0x6c => unpack::<2>(a, b, false),
                _ => unpack::<2>(a, b, true),
            };
        }
        // MOVD/MOVQ xmm, r/m.
        (0x6e, Pfx::P66) => {
            let size = if i.rex_w() { 8 } else { 4 };
            let v = if i.mem.is_some() {
                load(bus, ea(c, i, next), size)?
            } else {
                get_reg(c, i.rm(), size, true)
            };
            c.xmm[d] = u128::from(v);
        }
        // MOVDQA / MOVDQU loads.
        (0x6f, Pfx::P66 | Pfx::F3) => {
            c.xmm[d] = src128(c, bus, i, next, col == Pfx::P66)?;
        }
        // PSHUFD, PSHUFHW, PSHUFLW.
        (0x70, Pfx::P66 | Pfx::F3 | Pfx::F2) => {
            let b = src128(c, bus, i, next, true)?;
            let sel = |k: usize| ((i.imm >> (2 * k)) & 3) as usize;
            c.xmm[d] = match col {
                Pfx::P66 => {
                    let l = lanes::<4>(b);
                    join::<4>(core::array::from_fn(|k| l[sel(k)]))
                }
                Pfx::F3 => {
                    let l = lanes::<8>(b);
                    join::<8>(core::array::from_fn(
                        |k| if k < 4 { l[k] } else { l[4 + sel(k - 4)] },
                    ))
                }
                _ => {
                    let l = lanes::<8>(b);
                    join::<8>(core::array::from_fn(|k| if k < 4 { l[sel(k)] } else { l[k] }))
                }
            };
        }
        // Shifts by an immediate (groups 12-14).
        (0x71..=0x73, Pfx::P66) if i.mem.is_none() => {
            let r = usize::from(i.rm());
            let n = i.imm & 0xff;
            let v = c.xmm[r];
            c.xmm[r] = match (i.op, i.ext()) {
                (0x71, k @ (2 | 4 | 6)) => shift_lanes::<8>(v, n, k),
                (0x72, k @ (2 | 4 | 6)) => shift_lanes::<4>(v, n, k),
                (0x73, k @ (2 | 6)) => shift_lanes::<2>(v, n, k),
                // PSRLDQ / PSLLDQ: bytes.
                (0x73, 3) => {
                    if n >= 16 {
                        0
                    } else {
                        v >> (8 * n)
                    }
                }
                (0x73, 7) => {
                    if n >= 16 {
                        0
                    } else {
                        v << (8 * n)
                    }
                }
                _ => return Err(ud()),
            };
        }
        // PCMPEQB/W/D.
        (0x74..=0x76, Pfx::P66) => {
            let b = src128(c, bus, i, next, true)?;
            let a = c.xmm[d];
            let eq = |x: u64, y: u64| if x == y { u64::MAX } else { 0 };
            c.xmm[d] = match i.op {
                0x74 => map2::<16>(a, b, eq),
                0x75 => map2::<8>(a, b, eq),
                _ => map2::<4>(a, b, eq),
            };
        }
        // MOVD/MOVQ r/m, xmm.
        (0x7e, Pfx::P66) => {
            let size = if i.rex_w() { 8 } else { 4 };
            let v = c.xmm[d] as u64;
            if i.mem.is_some() {
                store(bus, ea(c, i, next), size, v)?;
            } else {
                set_reg(c, i.rm(), size, v, true);
            }
        }
        // MOVQ xmm, xmm/m64 (the upper half zeroed).
        (0x7e, Pfx::F3) => {
            c.xmm[d] = u128::from(src_low(c, bus, i, next, 8)?);
        }
        // MOVDQA / MOVDQU stores.
        (0x7f, Pfx::P66 | Pfx::F3) => {
            store_xmm(c, bus, i, next, c.xmm[d], col == Pfx::P66)?;
        }
        (0xae, _) => return group15(c, bus, i, next, code),
        // MOVNTI.
        (0xc3, Pfx::None) if i.mem.is_some() => {
            let size = i.osize().max(4);
            let v = get_reg(c, i.reg(), size, true);
            store(bus, ea(c, i, next), size, v)?;
        }
        // PINSRW.
        (0xc4, Pfx::P66) => {
            let v = if i.mem.is_some() {
                load(bus, ea(c, i, next), 2)?
            } else {
                get_reg(c, i.rm(), 4, true) & 0xffff
            };
            let k = (i.imm & 7) as usize;
            let mut l = lanes::<8>(c.xmm[d]);
            l[k] = v;
            c.xmm[d] = join::<8>(l);
        }
        // PEXTRW r, xmm.
        (0xc5, Pfx::P66) if i.mem.is_none() => {
            let k = (i.imm & 7) as usize;
            let v = lanes::<8>(c.xmm[usize::from(i.rm())])[k];
            set_reg(c, i.reg(), 8, v, true);
        }
        // SHUFPS / SHUFPD.
        (0xc6, Pfx::None) => {
            let b = src128(c, bus, i, next, true)?;
            let (x, y) = (lanes::<4>(c.xmm[d]), lanes::<4>(b));
            let sel = |k: usize| ((i.imm >> (2 * k)) & 3) as usize;
            c.xmm[d] = join::<4>([x[sel(0)], x[sel(1)], y[sel(2)], y[sel(3)]]);
        }
        (0xc6, Pfx::P66) => {
            let b = src128(c, bus, i, next, true)?;
            let (x, y) = (lanes::<2>(c.xmm[d]), lanes::<2>(b));
            c.xmm[d] = join::<2>([x[(i.imm & 1) as usize], y[((i.imm >> 1) & 1) as usize]]);
        }
        // MOVQ xmm/m64, xmm.
        (0xd6, Pfx::P66) => {
            let v = c.xmm[d] as u64;
            if i.mem.is_some() {
                store(bus, ea(c, i, next), 8, v)?;
            } else {
                c.xmm[usize::from(i.rm())] = u128::from(v);
            }
        }
        // PMOVMSKB.
        (0xd7, Pfx::P66) if i.mem.is_none() => {
            let v = c.xmm[usize::from(i.rm())];
            let m = (0..16).fold(0u64, |m, k| m | ((((v >> (8 * k + 7)) & 1) as u64) << k));
            set_reg(c, i.reg(), 8, m, true);
        }
        // MOVNTDQ.
        (0xe7, Pfx::P66) if i.mem.is_some() => {
            store_xmm(c, bus, i, next, c.xmm[d], true)?;
        }
        // Shifts by an XMM count.
        (0xd1..=0xd3 | 0xe1 | 0xe2 | 0xf1..=0xf3, Pfx::P66) => {
            let src = src128(c, bus, i, next, true)?;
            let a = c.xmm[d];
            let count = if src >> 64 != 0 { u64::MAX } else { src as u64 };
            c.xmm[d] = match i.op {
                0xd1 => shift_lanes::<8>(a, count, 2),
                0xd2 => shift_lanes::<4>(a, count, 2),
                0xd3 => shift_lanes::<2>(a, count, 2),
                0xe1 => shift_lanes::<8>(a, count, 4),
                0xe2 => shift_lanes::<4>(a, count, 4),
                0xf1 => shift_lanes::<8>(a, count, 6),
                0xf2 => shift_lanes::<4>(a, count, 6),
                _ => shift_lanes::<2>(a, count, 6),
            };
        }
        // The rest of the integer lanes.
        (
            0xd4
            | 0xd5
            | 0xd8..=0xdf
            | 0xe0
            | 0xe3..=0xe5
            | 0xe8..=0xef
            | 0xf4..=0xf6
            | 0xf8..=0xfe,
            Pfx::P66,
        ) => {
            let b = src128(c, bus, i, next, true)?;
            let a = c.xmm[d];
            c.xmm[d] = int_op(i.op, a, b);
        }
        _ => return unimpl(),
    }
    Ok(Step::Next)
}

fn gt(x: u64, y: u64, bits: u32) -> u64 {
    if sx(x, bits) > sx(y, bits) { u64::MAX } else { 0 }
}

/// The two-operand integer lane operations of D4-FE (66 prefix).
fn int_op(op: u8, a: u128, b: u128) -> u128 {
    let add = |x: u64, y: u64| x.wrapping_add(y);
    let sub = |x: u64, y: u64| x.wrapping_sub(y);
    match op {
        0xd4 => map2::<2>(a, b, add),
        0xd5 => map2::<8>(a, b, |x, y| (sx(x, 16) * sx(y, 16)) as u64),
        0xd8 => map2::<16>(a, b, |x, y| x.saturating_sub(y)),
        0xd9 => map2::<8>(a, b, |x, y| x.saturating_sub(y)),
        0xda => map2::<16>(a, b, u64::min),
        0xdb => a & b,
        0xdc => map2::<16>(a, b, |x, y| (x + y).min(0xff)),
        0xdd => map2::<8>(a, b, |x, y| (x + y).min(0xffff)),
        0xde => map2::<16>(a, b, u64::max),
        0xdf => !a & b,
        0xe0 => map2::<16>(a, b, |x, y| (x + y + 1) >> 1),
        0xe3 => map2::<8>(a, b, |x, y| (x + y + 1) >> 1),
        0xe4 => map2::<8>(a, b, |x, y| (x * y) >> 16),
        0xe5 => map2::<8>(a, b, |x, y| ((sx(x, 16) * sx(y, 16)) >> 16) as u64),
        0xe8 => map2::<16>(a, b, |x, y| sat_s(sx(x, 8) - sx(y, 8), 8)),
        0xe9 => map2::<8>(a, b, |x, y| sat_s(sx(x, 16) - sx(y, 16), 16)),
        0xea => map2::<8>(a, b, |x, y| sx(x, 16).min(sx(y, 16)) as u64),
        0xeb => a | b,
        0xec => map2::<16>(a, b, |x, y| sat_s(sx(x, 8) + sx(y, 8), 8)),
        0xed => map2::<8>(a, b, |x, y| sat_s(sx(x, 16) + sx(y, 16), 16)),
        0xee => map2::<8>(a, b, |x, y| sx(x, 16).max(sx(y, 16)) as u64),
        0xef => a ^ b,
        0xf4 => map2::<2>(a, b, |x, y| (x & 0xffff_ffff) * (y & 0xffff_ffff)),
        0xf5 => {
            let (x, y) = (lanes::<8>(a), lanes::<8>(b));
            join::<4>(core::array::from_fn(|k| {
                let p = sx(x[2 * k], 16) * sx(y[2 * k], 16)
                    + sx(x[2 * k + 1], 16) * sx(y[2 * k + 1], 16);
                p as u64
            }))
        }
        0xf6 => {
            let (x, y) = (lanes::<16>(a), lanes::<16>(b));
            let sum = |h: usize| (0..8).map(|k| x[8 * h + k].abs_diff(y[8 * h + k])).sum::<u64>();
            join::<2>([sum(0), sum(1)])
        }
        0xf8 => map2::<16>(a, b, sub),
        0xf9 => map2::<8>(a, b, sub),
        0xfa => map2::<4>(a, b, sub),
        0xfb => map2::<2>(a, b, sub),
        0xfc => map2::<16>(a, b, add),
        0xfd => map2::<8>(a, b, add),
        _ => map2::<4>(a, b, add),
    }
}

fn store_xmm<B: Bus>(
    c: &mut Cpu,
    bus: &mut B,
    i: &Insn,
    next: u64,
    v: u128,
    aligned: bool,
) -> R<()> {
    if i.mem.is_some() {
        let a = ea(c, i, next);
        if aligned && !a.is_multiple_of(16) {
            return Err(gp0());
        }
        store128(bus, a, v)
    } else {
        c.xmm[usize::from(i.rm())] = v;
        Ok(())
    }
}

/// 0F AE: FXSAVE, FXRSTOR, LDMXCSR, STMXCSR, the fences, CLFLUSH. XSAVE
/// and its family are not in the profile (#UD).
fn group15<B: Bus>(c: &mut Cpu, bus: &mut B, i: &Insn, next: u64, code: &[u8; MAX_LEN]) -> R<Step> {
    if i.rep != 0 || i.pfx & crate::decode::OPSIZE != 0 {
        return Err(crate::exec::unimplemented(code, i.len));
    }
    if i.mem.is_none() {
        return match i.ext() {
            // LFENCE, MFENCE, SFENCE: the platform's memory accesses are
            // already ordered at least as strongly.
            5..=7 => Ok(Step::Next),
            _ => Err(ud()),
        };
    }
    let a = ea(c, i, next);
    match i.ext() {
        0 => {
            if !a.is_multiple_of(16) {
                return Err(gp0());
            }
            let mut img = [0u8; crate::cpu::FXSAVE_SIZE];
            c.fxsave(&mut img);
            if !i.rex_w() {
                // FXSAVE without REX.W: 32-bit FIP/FDP with their selectors.
                img[12..16].fill(0);
                img[20..24].fill(0);
            }
            bus.store(a, &img).map_err(crate::exec::pf)?;
        }
        1 => {
            if !a.is_multiple_of(16) {
                return Err(gp0());
            }
            let mut img = [0u8; crate::cpu::FXSAVE_SIZE];
            bus.load(a, &mut img).map_err(crate::exec::pf)?;
            let mxcsr = u32::from_le_bytes([img[24], img[25], img[26], img[27]]);
            if mxcsr & !MXCSR_MASK != 0 {
                return Err(gp0());
            }
            c.fxrstor(&img);
        }
        2 => {
            let v = load(bus, a, 4)? as u32;
            if v & !MXCSR_MASK != 0 {
                return Err(gp0());
            }
            c.mxcsr = v;
        }
        3 => store(bus, a, 4, u64::from(c.mxcsr))?,
        // CLFLUSH: nothing cached to write back (a load checks the page).
        7 => {
            load(bus, a, 1)?;
        }
        _ => return Err(ud()),
    }
    Ok(Step::Next)
}

/// The three-byte maps (SSSE3, SSE4): not implemented yet.
pub(crate) fn exec_3byte<B: Bus>(
    _c: &mut Cpu,
    _bus: &mut B,
    i: &Insn,
    _next: u64,
    code: &[u8; MAX_LEN],
) -> R<Step> {
    Err(crate::exec::unimplemented(code, i.len))
}
