//! SSE, SSE2 and SSE3 on the XMM registers: moves, logic, the integer lanes,
//! the floating-point arithmetic, comparisons and conversions (through
//! `fp`, exact under every MXCSR setting) and MXCSR (SDM Vol. 2 per
//! instruction; Vol. 1 chapters 10-11). MMX (the 64-bit forms without a
//! 66 prefix), RCPPS/RSQRTPS and the three-byte maps are not implemented
//! yet: they end as `Exit::Unimplemented` (a ledger row and #UD).

use crate::cpu::{Bus, Cpu, MXCSR_MASK, XM};
use crate::decode::{Insn, MAX_LEN};
use crate::exec::{R, Step, ea, fault, get_reg, gp0, load, load128, set_reg, store, store128, ud};
use crate::flags::{CF, PF, STATUS, ZF};
use crate::fp::{self, Env, Fmt};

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

/// A register as `N` lanes, each taken from it when it is asked for: arrays
/// of them would each have their own place in the frames here, 3 KB of a
/// microcontroller's stack.
#[derive(Clone, Copy)]
struct Lanes<const N: usize>(u128);

impl<const N: usize> Lanes<N> {
    const BITS: usize = 128 / N;
    const MASK: u64 = if N == 2 { u64::MAX } else { (1 << Self::BITS) - 1 };

    fn at(self, k: usize) -> u64 {
        (self.0 >> (k * Self::BITS)) as u64 & Self::MASK
    }
}

fn lanes<const N: usize>(v: u128) -> Lanes<N> {
    Lanes(v)
}

/// The register whose lane `k` is `f(k)`.
fn join<const N: usize>(mut f: impl FnMut(usize) -> u64) -> u128 {
    let lane = |k| u128::from(f(k) & Lanes::<N>::MASK) << (k * Lanes::<N>::BITS);
    (0..N).map(lane).fold(0, |all, lane| all | lane)
}

/// Lane-wise `a = f(a, b)` with `N` lanes. This and its likes below work in
/// place and are not inlined: each result would else have a place of its own
/// in their caller's frame.
#[inline(never)]
fn map2<const N: usize>(a: &mut u128, b: u128, f: impl Fn(u64, u64) -> u64) {
    let (x, y) = (lanes::<N>(*a), lanes::<N>(b));
    *a = join::<N>(|k| f(x.at(k), y.at(k)));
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
#[inline(never)]
fn unpack<const N: usize>(a: &mut u128, b: u128, high: bool) {
    let (x, y) = (lanes::<N>(*a), lanes::<N>(b));
    let base = if high { N / 2 } else { 0 };
    *a = join::<N>(|k| if k % 2 == 0 { x.at(base + k / 2) } else { y.at(base + k / 2) });
}

/// Packs two vectors of `N`-lane values into lanes half as wide.
#[inline(never)]
fn pack<const N: usize, const M: usize>(a: &mut u128, b: u128, signed: bool) {
    let bits = (128 / N) as u32;
    let (x, y) = (lanes::<N>(*a), lanes::<N>(b));
    *a = join::<M>(|k| {
        let v = if k < N { x.at(k) } else { y.at(k - N) };
        let v = sx(v, bits);
        if signed { sat_s(v, bits / 2) } else { sat_u(v, bits / 2) }
    });
}

/// Shifts each `N`-lane by `count` (logical left/right, arithmetic right).
#[inline(never)]
fn shift_lanes<const N: usize>(v: &mut u128, count: u64, kind: u8) {
    let bits = (128 / N) as u64;
    let l = lanes::<N>(*v);
    *v = join::<N>(|k| match kind {
        // psrl
        2 => {
            if count >= bits {
                0
            } else {
                l.at(k) >> count
            }
        }
        // psra
        4 => (sx(l.at(k), bits as u32) >> count.min(bits - 1)) as u64,
        // psll
        _ => {
            if count >= bits {
                0
            } else {
                l.at(k) << count
            }
        }
    });
}

/// 0F map: the SSE/SSE2 instructions, by kind, each a function of its own:
/// every arm of a match has places in its function's frame, and a
/// microcontroller's stack is short.
pub(crate) fn exec_0f<B: Bus>(
    c: &mut Cpu,
    bus: &mut B,
    i: &Insn,
    next: u64,
    code: &[u8; MAX_LEN],
) -> R<Step> {
    let col = column(i);
    if i.pfx & crate::decode::LOCK != 0 {
        return Err(ud());
    }
    match (i.op, col) {
        (0xae, _) => return group15(c, bus, i, next, code),
        // The floating-point arithmetic: SQRT, ADD, MUL, SUB, MIN, DIV, MAX.
        (0x51 | 0x58 | 0x59 | 0x5c..=0x5f, _) => arith(c, bus, i, next, col)?,
        // CMPPS/PD/SS/SD.
        (0xc2, _) => compare(c, bus, i, next, col)?,
        // SSE3: HADDPS/PD, HSUBPS/PD, ADDSUBPS/PD.
        (0x7c | 0x7d | 0xd0, Pfx::P66 | Pfx::F2) => horizontal(c, bus, i, next, col)?,
        _ => {
            if !whole(c, bus, i, next, col)?
                && !part_in(c, bus, i, next, col)?
                && !part_out(c, bus, i, next, col)?
                && !lane_op(c, bus, i, next, col)?
                && !lane_move(c, bus, i, next, col)?
                && !conversion(c, bus, i, next, col)?
            {
                return Err(crate::exec::unimplemented(code, i.len));
            }
        }
    }
    Ok(Step::Next)
}

/// What moves a whole register, and the operations on all its bits. False:
/// it is none.
#[inline(never)]
fn whole<B: Bus>(c: &mut Cpu, bus: &mut B, i: &Insn, next: u64, col: Pfx) -> R<bool> {
    let d = xreg(i);
    match (i.op, col) {
        // MOVUPS/PD, MOVAPS/PD, MOVDQA, MOVDQU; ANDPS, ANDNPS, ORPS, XORPS
        // (and the PD forms); SSE3's MOVSLDUP, MOVSHDUP and LDDQU.
        (0x10 | 0x28 | 0x54..=0x57, Pfx::None | Pfx::P66)
        | (0x6f, Pfx::P66 | Pfx::F3)
        | (0x12 | 0x16, Pfx::F3)
        | (0xf0, Pfx::F2) => {
            if i.op == 0xf0 && i.mem.is_none() {
                return Ok(false);
            }
            let aligned = !matches!((i.op, col), (0x10 | 0xf0, _) | (0x6f, Pfx::F3));
            let b = src128(c, bus, i, next, aligned)?;
            let to = &mut c.xmm[d];
            match i.op {
                0x54 => *to &= b,
                0x55 => *to = !*to & b,
                0x56 => *to |= b,
                0x57 => *to ^= b,
                // The even or the odd singles, each twice.
                0x12 | 0x16 => {
                    let odd = usize::from(i.op == 0x16);
                    *to = join::<4>(|k| lanes::<4>(b).at(k & 2 | odd));
                }
                _ => *to = b,
            }
        }
        // The stores, MOVNTPS/PD and MOVNTDQ too (which have no other form).
        (0x11 | 0x29 | 0x2b, Pfx::None | Pfx::P66)
        | (0x7f, Pfx::P66 | Pfx::F3)
        | (0xe7, Pfx::P66) => {
            match i.op {
                0x2b if i.mem.is_none() => return Err(ud()),
                0xe7 if i.mem.is_none() => return Ok(false),
                _ => {}
            }
            let aligned = !matches!((i.op, col), (0x11, _) | (0x7f, Pfx::F3));
            store_xmm(c, bus, i, next, c.xmm[d], aligned)?;
        }
        _ => return Ok(false),
    }
    Ok(true)
}

/// What brings a part of a register. False: it is none.
#[inline(never)]
fn part_in<B: Bus>(c: &mut Cpu, bus: &mut B, i: &Insn, next: u64, col: Pfx) -> R<bool> {
    let size = match (i.op, col) {
        (0x10, Pfx::F3) => 4,
        (0x6e, Pfx::P66) if !i.rex_w() => 4,
        (0x10, Pfx::F2)
        | (0x12, Pfx::None | Pfx::P66 | Pfx::F2)
        | (0x16, Pfx::None | Pfx::P66)
        | (0x6e, Pfx::P66)
        | (0x7e, Pfx::F3) => 8,
        _ => return Ok(false),
    };
    let from_memory = i.mem.is_some();
    let from = usize::from(i.rm());
    let v = if from_memory {
        load(bus, ea(c, i, next), size)?
    } else {
        match (i.op, col) {
            (0x6e, _) => get_reg(c, i.rm(), size, true),
            // MOVLPD, MOVHPD: from memory alone.
            (0x12 | 0x16, Pfx::P66) => return Err(ud()),
            (0x12, Pfx::None) => (c.xmm[from] >> 64) as u64, // MOVHLPS
            _ => c.xmm[from] as u64,
        }
    };
    let to = &mut c.xmm[xreg(i)];
    let (low, high) = (*to as u64, (*to >> 64) as u64);
    let (low, high) = match (i.op, col) {
        // MOVSS / MOVSD: a load zeroes the rest, a register move keeps it.
        (0x10, Pfx::F3) if !from_memory => (low & !0xffff_ffff | v & 0xffff_ffff, high),
        (0x10, _) if !from_memory => (v, high),
        // MOVLPS/PD, MOVHLPS; MOVHPS/PD, MOVLHPS.
        (0x12, Pfx::None | Pfx::P66) => (v, high),
        (0x16, _) => (low, v),
        // SSE3: MOVDDUP.
        (0x12, _) => (v, v),
        // MOVD, MOVQ: the rest is zeroed.
        _ => (v, 0),
    };
    *to = u128::from(low) | u128::from(high) << 64;
    Ok(true)
}

/// What puts a part of a register elsewhere, and MOVNTI. False: it is none.
#[inline(never)]
fn part_out<B: Bus>(c: &mut Cpu, bus: &mut B, i: &Insn, next: u64, col: Pfx) -> R<bool> {
    let from = c.xmm[xreg(i)];
    let (size, v) = match (i.op, col) {
        // MOVSS / MOVSD.
        (0x11, Pfx::F3) => (4, from as u64),
        (0x11, Pfx::F2) => (8, from as u64),
        // MOVLPS/PD, MOVHPS/PD.
        (0x13, Pfx::None | Pfx::P66) => (8, from as u64),
        (0x17, Pfx::None | Pfx::P66) => (8, (from >> 64) as u64),
        // MOVD/MOVQ r/m, xmm; MOVQ xmm/m64, xmm.
        (0x7e, Pfx::P66) => (if i.rex_w() { 8 } else { 4 }, from as u64),
        (0xd6, Pfx::P66) => (8, from as u64),
        // MOVNTI.
        (0xc3, Pfx::None) if i.mem.is_some() => {
            let size = i.osize().max(4);
            (size, get_reg(c, i.reg(), size, true))
        }
        _ => return Ok(false),
    };
    if i.mem.is_some() {
        store(bus, ea(c, i, next), size, v)?;
        return Ok(true);
    }
    let to = &mut c.xmm[usize::from(i.rm())];
    match i.op {
        0x11 if size == 4 => *to = *to & !0xffff_ffff | u128::from(v & 0xffff_ffff),
        0x11 => *to = *to & !u128::from(u64::MAX) | u128::from(v),
        0x7e => set_reg(c, i.rm(), size, v, true),
        0xd6 => *to = u128::from(v),
        _ => return Err(ud()),
    }
    Ok(true)
}

/// The instructions on the lanes of two registers (or one and memory), and
/// the shuffles. False: it is none.
#[inline(never)]
fn lane_op<B: Bus>(c: &mut Cpu, bus: &mut B, i: &Insn, next: u64, col: Pfx) -> R<bool> {
    match (i.op, col) {
        (0x14 | 0x15 | 0xc6, Pfx::None | Pfx::P66)
        | (0x70, Pfx::P66 | Pfx::F3 | Pfx::F2)
        | (
            0x60..=0x6d
            | 0x74..=0x76
            | 0xd1..=0xd5
            | 0xd8..=0xe5
            | 0xe8..=0xef
            | 0xf1..=0xf6
            | 0xf8..=0xfe,
            Pfx::P66,
        ) => {}
        _ => return Ok(false),
    }
    let b = src128(c, bus, i, next, true)?;
    let a = &mut c.xmm[xreg(i)];
    match (i.op, col) {
        // UNPCKLPS/HPS, UNPCKLPD/HPD.
        (0x14 | 0x15, Pfx::None) => unpack::<4>(a, b, i.op == 0x15),
        (0x14 | 0x15, _) => unpack::<2>(a, b, i.op == 0x15),
        // PSHUFD, PSHUFHW, PSHUFLW.
        (0x70, Pfx::P66) => shuffle(a, b, b, i.imm as u8),
        (0x70, _) => {
            let part = if col == Pfx::F3 { 4 } else { 0 };
            let sel = |k: usize| part + (i.imm >> (2 * (k - part)) & 3) as usize;
            let l = lanes::<8>(b);
            *a = join::<8>(|k| l.at(if k & 4 == part { sel(k) } else { k }));
        }
        // SHUFPS / SHUFPD.
        (0xc6, Pfx::None) => shuffle(a, *a, b, i.imm as u8),
        (0xc6, _) => {
            let (low, high) = ([*a, *a >> 64], [b, b >> 64]);
            let (low, high) = (low[(i.imm & 1) as usize], high[(i.imm >> 1 & 1) as usize]);
            *a = u128::from(low as u64) | high << 64;
        }
        // Shifts by an XMM count.
        (0xd1..=0xd3 | 0xe1 | 0xe2 | 0xf1..=0xf3, _) => {
            let count = if b >> 64 != 0 { u64::MAX } else { b as u64 };
            let kind = (i.op >> 4 & 3) * 2; // d: 2, e: 4, f: 6
            match i.op & 3 {
                1 => shift_lanes::<8>(a, count, kind),
                2 => shift_lanes::<4>(a, count, kind),
                _ => shift_lanes::<2>(a, count, kind),
            }
        }
        (0x60, _) => unpack::<16>(a, b, false),
        (0x61, _) => unpack::<8>(a, b, false),
        (0x62, _) => unpack::<4>(a, b, false),
        (0x63, _) => pack::<8, 16>(a, b, true),
        (0x64, _) => map2::<16>(a, b, |x, y| gt(x, y, 8)),
        (0x65, _) => map2::<8>(a, b, |x, y| gt(x, y, 16)),
        (0x66, _) => map2::<4>(a, b, |x, y| gt(x, y, 32)),
        (0x67, _) => pack::<8, 16>(a, b, false),
        (0x68, _) => unpack::<16>(a, b, true),
        (0x69, _) => unpack::<8>(a, b, true),
        (0x6a, _) => unpack::<4>(a, b, true),
        (0x6b, _) => pack::<4, 8>(a, b, true),
        (0x6c, _) => unpack::<2>(a, b, false),
        (0x6d, _) => unpack::<2>(a, b, true),
        // PCMPEQB/W/D.
        (0x74, _) => map2::<16>(a, b, eq),
        (0x75, _) => map2::<8>(a, b, eq),
        (0x76, _) => map2::<4>(a, b, eq),
        // The rest of the integer lanes.
        _ => int_op(i.op, a, b),
    }
    Ok(true)
}

/// Lanes 0 and 1 from `a`, 2 and 3 from `b`, each the one two bits of `sel`
/// say.
#[inline(never)]
fn shuffle(to: &mut u128, a: u128, b: u128, sel: u8) {
    let from = |k: usize| lanes::<4>(if k < 2 { a } else { b });
    *to = join::<4>(|k| from(k).at(usize::from(sel >> (2 * k) & 3)));
}

/// The instructions between lanes and the general registers, and the shifts
/// by an immediate. False: it is none.
#[inline(never)]
fn lane_move<B: Bus>(c: &mut Cpu, bus: &mut B, i: &Insn, next: u64, col: Pfx) -> R<bool> {
    let rm = usize::from(i.rm());
    match (i.op, col) {
        // MOVMSKPS/PD.
        (0x50, Pfx::None | Pfx::P66) if i.mem.is_none() => {
            let v = c.xmm[rm];
            let bits = if col == Pfx::None { 32 } else { 64 };
            let sign = |k| (v >> (k * bits + bits - 1)) as u64 & 1;
            let m = (0..128 / bits).fold(0, |m, k| m | sign(k) << k);
            set_reg(c, i.reg(), 8, m, true);
        }
        // Shifts by an immediate (groups 12-14).
        (0x71..=0x73, Pfx::P66) if i.mem.is_none() => {
            let n = i.imm & 0xff;
            let v = &mut c.xmm[rm];
            match (i.op, i.ext()) {
                (0x71, k @ (2 | 4 | 6)) => shift_lanes::<8>(v, n, k),
                (0x72, k @ (2 | 4 | 6)) => shift_lanes::<4>(v, n, k),
                (0x73, k @ (2 | 6)) => shift_lanes::<2>(v, n, k),
                // PSRLDQ / PSLLDQ: bytes.
                (0x73, 3 | 7) if n >= 16 => *v = 0,
                (0x73, 3) => *v >>= 8 * n,
                (0x73, 7) => *v <<= 8 * n,
                _ => return Err(ud()),
            }
        }
        // PINSRW.
        (0xc4, Pfx::P66) => {
            let v = if i.mem.is_some() {
                load(bus, ea(c, i, next), 2)?
            } else {
                get_reg(c, i.rm(), 4, true) & 0xffff
            };
            let at = 16 * (i.imm & 7) as u32;
            let to = &mut c.xmm[xreg(i)];
            *to = *to & !(0xffff << at) | u128::from(v) << at;
        }
        // PEXTRW r, xmm.
        (0xc5, Pfx::P66) if i.mem.is_none() => {
            let v = lanes::<8>(c.xmm[rm]).at((i.imm & 7) as usize);
            set_reg(c, i.reg(), 8, v, true);
        }
        // PMOVMSKB.
        (0xd7, Pfx::P66) if i.mem.is_none() => {
            let v = c.xmm[rm];
            let m = (0..16).fold(0u64, |m, k| m | ((((v >> (8 * k + 7)) & 1) as u64) << k));
            set_reg(c, i.reg(), 8, m, true);
        }
        _ => return Ok(false),
    }
    Ok(true)
}

/// The conversions and the comparison to flags. False: it is none.
#[inline(never)]
fn conversion<B: Bus>(c: &mut Cpu, bus: &mut B, i: &Insn, next: u64, col: Pfx) -> R<bool> {
    let d = xreg(i);
    match (i.op, col) {
        // UCOMISS/SD, COMISS/SD.
        (0x2e | 0x2f, Pfx::None | Pfx::P66) => {
            let f = if col == Pfx::None { fp::S } else { fp::D };
            let b = src_low(c, bus, i, next, width(f))?;
            let mut env = Env::new(c.mxcsr);
            let order = env.compare(f, lane(c.xmm[d], f, 0), b, i.op == 0x2f);
            finish(c, &env)?;
            let bits = match order {
                None => ZF | PF | CF,
                Some(core::cmp::Ordering::Less) => CF,
                Some(core::cmp::Ordering::Equal) => ZF,
                Some(core::cmp::Ordering::Greater) => 0,
            };
            c.flags.put_status(STATUS, bits);
        }
        // CVTSI2SS/SD xmm, r/m32/64.
        (0x2a, Pfx::F3 | Pfx::F2) => {
            let f = if col == Pfx::F3 { fp::S } else { fp::D };
            let size = if i.rex_w() { 8 } else { 4 };
            let v = if i.mem.is_some() {
                load(bus, ea(c, i, next), size)?
            } else {
                get_reg(c, i.rm(), size, true)
            };
            let v = if size == 4 { i64::from(v as u32 as i32) } else { v as i64 };
            let mut env = Env::new(c.mxcsr);
            let r = env.int_to_float(f, v);
            finish(c, &env)?;
            c.xmm[d] = with_lane(c.xmm[d], f, 0, r);
        }
        // CVTTSS2SI/CVTSS2SI, CVTTSD2SI/CVTSD2SI r32/64, xmm/m.
        (0x2c | 0x2d, Pfx::F3 | Pfx::F2) => {
            let f = if col == Pfx::F3 { fp::S } else { fp::D };
            let v = src_low(c, bus, i, next, width(f))?;
            let bits = if i.rex_w() { 64 } else { 32 };
            let mut env = Env::new(c.mxcsr);
            let r = env.float_to_int(f, v, bits, i.op == 0x2c);
            finish(c, &env)?;
            set_reg(c, i.reg(), if bits == 64 { 8 } else { 4 }, r, true);
        }
        // CVTPS2PD, CVTPD2PS, CVTSS2SD, CVTSD2SS.
        (0x5a, _) => {
            let mut env = Env::new(c.mxcsr);
            let a = c.xmm[d];
            let r = match col {
                Pfx::None => {
                    let b = src_low(c, bus, i, next, 8)?;
                    let mut l = |k: u32| env.convert(fp::S, fp::D, (b >> (32 * k)) & 0xffff_ffff);
                    let (x, y) = (l(0), l(1));
                    u128::from(x) | (u128::from(y) << 64)
                }
                Pfx::P66 => {
                    let b = src128(c, bus, i, next, true)?;
                    let x = env.convert(fp::D, fp::S, b as u64);
                    let y = env.convert(fp::D, fp::S, (b >> 64) as u64);
                    u128::from(x) | (u128::from(y) << 32)
                }
                Pfx::F3 => {
                    let b = src_low(c, bus, i, next, 4)?;
                    with_lane(a, fp::D, 0, env.convert(fp::S, fp::D, b))
                }
                Pfx::F2 => {
                    let b = src_low(c, bus, i, next, 8)?;
                    with_lane(a, fp::S, 0, env.convert(fp::D, fp::S, b))
                }
            };
            finish(c, &env)?;
            c.xmm[d] = r;
        }
        // CVTDQ2PS, CVTPS2DQ, CVTTPS2DQ.
        (0x5b, Pfx::None | Pfx::P66 | Pfx::F3) => {
            let b = src128(c, bus, i, next, true)?;
            let mut env = Env::new(c.mxcsr);
            let l = lanes::<4>(b);
            let r = join::<4>(|k| match col {
                Pfx::None => env.int_to_float(fp::S, i64::from(l.at(k) as u32 as i32)),
                _ => env.float_to_int(fp::S, l.at(k), 32, col == Pfx::F3),
            });
            finish(c, &env)?;
            c.xmm[d] = r;
        }
        // CVTTPD2DQ, CVTPD2DQ (the upper half zeroed), CVTDQ2PD.
        (0xe6, Pfx::P66 | Pfx::F2 | Pfx::F3) => {
            let mut env = Env::new(c.mxcsr);
            let r = if col == Pfx::F3 {
                let b = src_low(c, bus, i, next, 8)?;
                let l = |k: u32| i64::from((b >> (32 * k)) as u32 as i32);
                let x = env.int_to_float(fp::D, l(0));
                let y = env.int_to_float(fp::D, l(1));
                u128::from(x) | (u128::from(y) << 64)
            } else {
                let b = src128(c, bus, i, next, true)?;
                let x = env.float_to_int(fp::D, b as u64, 32, col == Pfx::P66);
                let y = env.float_to_int(fp::D, (b >> 64) as u64, 32, col == Pfx::P66);
                u128::from(x) | (u128::from(y) << 32)
            };
            finish(c, &env)?;
            c.xmm[d] = r;
        }
        _ => return Ok(false),
    }
    Ok(true)
}

/// A scalar operand's size in bytes.
fn width(f: Fmt) -> u8 {
    (f.bits() / 8) as u8
}

fn lane_mask(f: Fmt) -> u128 {
    (1u128 << f.bits()) - 1
}

/// Lane `k` of a register in format `f`.
fn lane(v: u128, f: Fmt, k: u32) -> u64 {
    ((v >> (k * f.bits())) & lane_mask(f)) as u64
}

fn with_lane(v: u128, f: Fmt, k: u32, x: u64) -> u128 {
    let at = k * f.bits();
    (v & !(lane_mask(f) << at)) | ((u128::from(x) & lane_mask(f)) << at)
}

/// The format and lane count of a floating-point opcode's column: PS,
/// PD, SS, SD.
fn shape(col: Pfx) -> (Fmt, u32) {
    match col {
        Pfx::None => (fp::S, 4),
        Pfx::P66 => (fp::D, 2),
        Pfx::F3 => (fp::S, 1),
        Pfx::F2 => (fp::D, 1),
    }
}

/// The second operand of a floating-point instruction: 128 bits (aligned)
/// for the packed forms, one lane for the scalar ones.
fn fp_src<B: Bus>(c: &Cpu, bus: &mut B, i: &Insn, next: u64, col: Pfx) -> R<u128> {
    match col {
        Pfx::None | Pfx::P66 => src128(c, bus, i, next, true),
        Pfx::F3 => src_low(c, bus, i, next, 4).map(u128::from),
        Pfx::F2 => src_low(c, bus, i, next, 8).map(u128::from),
    }
}

/// MXCSR takes the flags the instruction raised; one not masked is #XM
/// (before the destination is written).
fn finish(c: &mut Cpu, env: &Env) -> R<()> {
    c.mxcsr |= env.flags;
    if env.unmasked() { Err(fault(XM, 0)) } else { Ok(()) }
}

/// SQRT, ADD, MUL, SUB, MIN, DIV, MAX in their four forms.
#[inline(never)]
fn arith<B: Bus>(c: &mut Cpu, bus: &mut B, i: &Insn, next: u64, col: Pfx) -> R<()> {
    let (f, n) = shape(col);
    let d = xreg(i);
    let a = c.xmm[d];
    let b = fp_src(c, bus, i, next, col)?;
    let mut env = Env::new(c.mxcsr);
    let mut r = a;
    for k in 0..n {
        let (x, y) = (lane(a, f, k), lane(b, f, k));
        let z = match i.op {
            0x51 => env.sqrt(f, y),
            0x58 => env.add(f, x, y, false),
            0x59 => env.mul(f, x, y),
            0x5c => env.add(f, x, y, true),
            0x5d => env.minmax(f, x, y, false),
            0x5e => env.div(f, x, y),
            _ => env.minmax(f, x, y, true),
        };
        r = with_lane(r, f, k, z);
    }
    finish(c, &env)?;
    c.xmm[d] = r;
    Ok(())
}

/// SSE3's HADD, HSUB (pairs of adjacent lanes: the destination's pairs
/// make the low half of the result, the source's the high half) and
/// ADDSUB (even lanes subtract, odd ones add); 66 for doubles, F2 for
/// singles.
#[inline(never)]
fn horizontal<B: Bus>(c: &mut Cpu, bus: &mut B, i: &Insn, next: u64, col: Pfx) -> R<()> {
    let (f, n) = if col == Pfx::P66 { (fp::D, 2) } else { (fp::S, 4) };
    let d = xreg(i);
    let a = c.xmm[d];
    let b = src128(c, bus, i, next, true)?;
    let mut env = Env::new(c.mxcsr);
    let mut r = 0;
    for k in 0..n {
        let z = if i.op == 0xd0 {
            env.add(f, lane(a, f, k), lane(b, f, k), k % 2 == 0)
        } else {
            let (v, p) = if k < n / 2 { (a, 2 * k) } else { (b, 2 * k - n) };
            env.add(f, lane(v, f, p), lane(v, f, p + 1), i.op == 0x7d)
        };
        r = with_lane(r, f, k, z);
    }
    finish(c, &env)?;
    c.xmm[d] = r;
    Ok(())
}

/// CMPPS/PD/SS/SD: each lane all ones where the predicate (imm8 bits
/// 0-2: EQ, LT, LE, UNORD, NEQ, NLT, NLE, ORD) holds. LT, LE, NLT and NLE
/// signal on a QNaN too.
#[inline(never)]
fn compare<B: Bus>(c: &mut Cpu, bus: &mut B, i: &Insn, next: u64, col: Pfx) -> R<()> {
    use core::cmp::Ordering::{Equal, Less};
    let (f, n) = shape(col);
    let d = xreg(i);
    let a = c.xmm[d];
    let b = fp_src(c, bus, i, next, col)?;
    let pred = i.imm & 7;
    let signaling = matches!(pred, 1 | 2 | 5 | 6);
    let mut env = Env::new(c.mxcsr);
    let mut r = a;
    for k in 0..n {
        let o = env.compare(f, lane(a, f, k), lane(b, f, k), signaling);
        let t = match pred {
            0 => o == Some(Equal),
            1 => o == Some(Less),
            2 => matches!(o, Some(Less | Equal)),
            3 => o.is_none(),
            4 => o != Some(Equal),
            5 => o != Some(Less),
            6 => !matches!(o, Some(Less | Equal)),
            _ => o.is_some(),
        };
        r = with_lane(r, f, k, if t { u64::MAX } else { 0 });
    }
    finish(c, &env)?;
    c.xmm[d] = r;
    Ok(())
}

fn eq(x: u64, y: u64) -> u64 {
    if x == y { u64::MAX } else { 0 }
}

fn gt(x: u64, y: u64, bits: u32) -> u64 {
    if sx(x, bits) > sx(y, bits) { u64::MAX } else { 0 }
}

/// The two-operand integer lane operations of D4-FE (66 prefix).
fn int_op(op: u8, a: &mut u128, b: u128) {
    let add = |x: u64, y: u64| x.wrapping_add(y);
    let sub = |x: u64, y: u64| x.wrapping_sub(y);
    match op {
        0xd4 => map2::<2>(a, b, add),
        0xd5 => map2::<8>(a, b, |x, y| (sx(x, 16) * sx(y, 16)) as u64),
        0xd8 => map2::<16>(a, b, |x, y| x.saturating_sub(y)),
        0xd9 => map2::<8>(a, b, |x, y| x.saturating_sub(y)),
        0xda => map2::<16>(a, b, u64::min),
        0xdb => *a &= b,
        0xdc => map2::<16>(a, b, |x, y| (x + y).min(0xff)),
        0xdd => map2::<8>(a, b, |x, y| (x + y).min(0xffff)),
        0xde => map2::<16>(a, b, u64::max),
        0xdf => *a = !*a & b,
        0xe0 => map2::<16>(a, b, |x, y| (x + y + 1) >> 1),
        0xe3 => map2::<8>(a, b, |x, y| (x + y + 1) >> 1),
        0xe4 => map2::<8>(a, b, |x, y| (x * y) >> 16),
        0xe5 => map2::<8>(a, b, |x, y| ((sx(x, 16) * sx(y, 16)) >> 16) as u64),
        0xe8 => map2::<16>(a, b, |x, y| sat_s(sx(x, 8) - sx(y, 8), 8)),
        0xe9 => map2::<8>(a, b, |x, y| sat_s(sx(x, 16) - sx(y, 16), 16)),
        0xea => map2::<8>(a, b, |x, y| sx(x, 16).min(sx(y, 16)) as u64),
        0xeb => *a |= b,
        0xec => map2::<16>(a, b, |x, y| sat_s(sx(x, 8) + sx(y, 8), 8)),
        0xed => map2::<8>(a, b, |x, y| sat_s(sx(x, 16) + sx(y, 16), 16)),
        0xee => map2::<8>(a, b, |x, y| sx(x, 16).max(sx(y, 16)) as u64),
        0xef => *a ^= b,
        0xf4 => map2::<2>(a, b, |x, y| (x & 0xffff_ffff) * (y & 0xffff_ffff)),
        0xf5 => {
            let (x, y) = (lanes::<8>(*a), lanes::<8>(b));
            *a = join::<4>(|k| {
                let product = |n: usize| sx(x.at(n), 16) * sx(y.at(n), 16);
                (product(2 * k) + product(2 * k + 1)) as u64
            });
        }
        0xf6 => {
            let (x, y) = (lanes::<16>(*a), lanes::<16>(b));
            let sum =
                |h: usize| (0..8).map(|k| x.at(8 * h + k).abs_diff(y.at(8 * h + k))).sum::<u64>();
            *a = join::<2>(sum);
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

/// FXSAVE and FXRSTOR at `a`.
#[inline(never)]
fn fx<B: Bus>(c: &mut Cpu, bus: &mut B, i: &Insn, a: u64) -> R<()> {
    if !a.is_multiple_of(16) {
        return Err(gp0());
    }
    let mut img = [0u8; crate::cpu::FXSAVE_SIZE];
    if i.ext() == 0 {
        c.fxsave(&mut img);
        if !i.rex_w() {
            // FXSAVE without REX.W: 32-bit FIP/FDP with their selectors.
            img[12..16].fill(0);
            img[20..24].fill(0);
        }
        return bus.store(a, &img).map_err(crate::exec::pf);
    }
    bus.load(a, &mut img).map_err(crate::exec::pf)?;
    let mxcsr = u32::from_le_bytes([img[24], img[25], img[26], img[27]]);
    if mxcsr & !MXCSR_MASK != 0 {
        return Err(gp0());
    }
    c.fxrstor(&img);
    Ok(())
}

/// 0F AE: FXSAVE, FXRSTOR, LDMXCSR, STMXCSR, the fences, CLFLUSH. XSAVE
/// and its family are not in the profile (#UD).
fn group15<B: Bus>(c: &mut Cpu, bus: &mut B, i: &Insn, next: u64, code: &[u8; MAX_LEN]) -> R<Step> {
    if i.rep != 0 || i.pfx & crate::decode::OPSIZE != 0 {
        return Err(crate::exec::unimplemented(code, i.len));
    }
    if i.mem.is_none() {
        return match i.ext() {
            // MFENCE orders stores with later loads, which the
            // platform's accesses may not (`Bus::fence`); LFENCE and
            // SFENCE order loads with loads and stores with stores, as
            // they already are.
            6 => {
                bus.fence();
                Ok(Step::Next)
            }
            5 | 7 => Ok(Step::Next),
            _ => Err(ud()),
        };
    }
    let a = ea(c, i, next);
    match i.ext() {
        0 | 1 => fx(c, bus, i, a)?,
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
