//! SSE's floating point in translated code, where WebAssembly's result
//! is x86's bit for bit under the MXCSR the instruction runs with, and
//! the interpreter's (x64emu's soft float, `x64emu::fp`) everywhere else.
//!
//! WebAssembly rounds to nearest-even only, raises no flags, and may
//! give any NaN a canonical payload and either sign (spec 4.3.3); x86
//! rounds by MXCSR.RC, sets MXCSR's sticky flags, flushes or treats
//! denormals as zero under FZ and DAZ, and keeps the first source's NaN.
//! So each instruction runs here only on its fast path, tested when it
//! runs, and leaves by INTERP (before any change) otherwise:
//! - a rounding one needs MXCSR.RC = nearest and PM masked (the one flag
//!   the fast path can raise is PE, set when the result is inexact);
//! - no source is a NaN or a denormal (and, where it matters, an
//!   infinity or a value near the top of the range);
//! - the result is a normal number above the smallest normal, or a zero
//!   that is exact (no underflow, no overflow, no invalid operation, no
//!   division by zero: their flags and FZ are the interpreter's).
//!
//! What is left is one IEEE rounding to nearest, which WebAssembly does
//! exactly, and PE, computed: a single's sum is made in f64 (where a
//! Knuth two-sum gives its error), a single's product is exact in f64,
//! a single's quotient is inexact exactly when its f64 rounding is not a
//! single (see `arith_scalar`);
//! a single rounded through f64 is correctly rounded (53 >= 2 * 24 + 2,
//! so the double rounding is innocuous for +, -, *, /). A double's sum
//! has its error from the two-sum in f64 (its operands kept below 2^1022,
//! so no step overflows). The packed singles' ADD, SUB, MUL and DIV are
//! the scalar rules lane by lane (`arith_packed`). The doubles' products
//! and quotients, the packed doubles' arithmetic, SQRT, the horizontal SSE3 forms and RCP/RSQRT
//! stay the interpreter's.
//!
//! Compares (UCOMIS/COMIS, CMP, MIN, MAX) do not round: with no NaN and
//! no denormal among their sources they raise nothing under any MXCSR.

use super::sse::Col;
use super::{CTX, D0, Flow, H, J0, T, T0, T1, T2, T3, Tr, Unsup, V0, V1};

const V2: u32 = V0 + 2;
const V3: u32 = V0 + 3;
const V4: u32 = V0 + 4;
const V5: u32 = V0 + 5;
const V6: u32 = V0 + 6;
const V7: u32 = V0 + 7;
use crate::ctx;
use crate::translate::Code;
use x64emu::decode::Insn;
use x64emu::flags::{CF, STATUS, ZF};

const D1: u32 = D0 + 1;
const D2: u32 = D0 + 2;
const D3: u32 = D0 + 3;
const J1: u32 = J0 + 1;

/// MXCSR.PE.
const PE: i32 = 1 << 5;

const ABS32: i64 = 0x7fff_ffff;
const ABS64: u64 = 0x7fff_ffff_ffff_ffff;
const INF32: i64 = 0x7f80_0000;
const MIN_NORMAL32: i64 = 0x0080_0000;
const INF64: u64 = 0x7ff0_0000_0000_0000;
const MIN_NORMAL64: u64 = 0x0010_0000_0000_0000;
/// 2^1022: a double's sources stay below it, so a two-sum's steps cannot
/// overflow.
const BIG64: u64 = 0x7fe0_0000_0000_0000;

// Vector opcodes (after 0xFD).
const I32X4_EXTRACT_LANE: u32 = 0x1b;
const I32X4_REPLACE_LANE: u32 = 0x1c;
const I64X2_EXTRACT_LANE: u32 = 0x1d;
const I64X2_REPLACE_LANE: u32 = 0x1e;
const V128_AND: u32 = 0x4e;
const V128_OR: u32 = 0x50;
const V128_BITSELECT: u32 = 0x52;
const V128_ANY_TRUE: u32 = 0x53;
const V128_ANDNOT: u32 = 0x4f;
const I32X4_EQ: u32 = 0x37;
const I32X4_LT_U: u32 = 0x3a;
const I32X4_GT_S: u32 = 0x3b;
const I32X4_SUB: u32 = 0xb1;
const F64X2_NE: u32 = 0x48;
const F64X2_NEG: u32 = 0xed;
const F64X2_ADD: u32 = 0xf0;
const F64X2_SUB: u32 = 0xf1;
const F64X2_MUL: u32 = 0xf2;
const F64X2_DIV: u32 = 0xf3;
const F32X4_DEMOTE_F64X2_ZERO: u32 = 0x5e;
const F64X2_PROMOTE_LOW_F32X4: u32 = 0x5f;

/// A scalar format: single or double.
#[derive(Clone, Copy, PartialEq, Eq)]
enum F {
    S,
    D,
}

/// Which sources a form refuses (beside NaNs and denormals, always).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Range {
    /// Infinities are fine (compares, MIN, MAX, a widening).
    WithInf,
    /// Finite only (a rounding operation).
    Finite,
    /// Finite and below 2^1022 (a double's two-sum).
    Below2p1022,
}

fn splat32(v: u32) -> u128 {
    (0..4).fold(0, |a, k| a | (u128::from(v) << (32 * k)))
}

fn splat64(v: u64) -> u128 {
    u128::from(v) | (u128::from(v) << 64)
}

impl<C: Code> Tr<'_, C> {
    /// Leaves for the interpreter unless MXCSR rounds to nearest with PE
    /// masked (RC = 00, PM = 1).
    fn need_nearest(&mut self) {
        let f = &mut self.f;
        f.local_get(CTX);
        f.i32_load(ctx::MXCSR);
        f.i32_const(0x7000);
        f.i32_and();
        f.i32_const(0x1000);
        f.i32_ne();
        f.if_();
        self.interp_here();
        self.f.end();
    }

    /// MXCSR |= PE when the i32 in `inexact` is 1.
    fn raise_pe(&mut self, inexact: u32) {
        let f = &mut self.f;
        f.local_get(CTX);
        f.local_get(CTX);
        f.i32_load(ctx::MXCSR);
        f.local_get(inexact);
        f.i32_const(PE.trailing_zeros() as i32);
        f.i32_shl();
        f.i32_or();
        f.i32_store(ctx::MXCSR);
    }

    /// Leaves for the interpreter when the i32 on the stack is not 0.
    fn interp_if(&mut self) {
        self.f.if_();
        self.interp_here();
        self.f.end();
    }

    /// Pushes 1 if the bits in i64 local `v` (a value of format `fmt`)
    /// are a source the fast path refuses: a NaN, a denormal, and as
    /// `range` says an infinity or a large double.
    fn bad(&mut self, v: u32, fmt: F, range: Range) {
        let (abs, min, limit) = match (fmt, range) {
            (F::S, Range::WithInf) => (ABS32 as u64, MIN_NORMAL32 as u64, INF32 as u64 + 1),
            (F::S, _) => (ABS32 as u64, MIN_NORMAL32 as u64, INF32 as u64),
            (F::D, Range::WithInf) => (ABS64, MIN_NORMAL64, INF64 + 1),
            (F::D, Range::Finite) => (ABS64, MIN_NORMAL64, INF64),
            (F::D, Range::Below2p1022) => (ABS64, MIN_NORMAL64, BIG64),
        };
        let f = &mut self.f;
        f.local_get(v);
        f.u64_const(abs);
        f.i64_and();
        f.local_tee(T3);
        // A denormal: 1 <= |v| < the smallest normal.
        f.i64_const(1);
        f.i64_sub();
        f.u64_const(min - 1);
        f.i64_lt_u();
        f.local_get(T3);
        f.u64_const(limit);
        f.i64_ge_u();
        f.i32_or();
    }

    /// Pushes the f64 value of the bits in i64 local `v` (a single
    /// widened, exactly).
    fn as_f64(&mut self, v: u32, fmt: F) {
        self.f.local_get(v);
        if fmt == F::S {
            self.f.i32_wrap_i64();
            self.f.f32_reinterpret_i32();
            self.f.f64_promote_f32();
        } else {
            self.f.f64_reinterpret_i64();
        }
    }

    /// i64 local `dst` = lane 0 of XMM local `x` in format `fmt` (a
    /// single zero-extended).
    fn lane0(&mut self, x: u32, fmt: F, dst: u32) {
        self.f.local_get(x);
        if fmt == F::S {
            self.f.simd_lane(I32X4_EXTRACT_LANE, 0);
            self.f.i64_extend_i32_u();
        } else {
            self.f.simd_lane(I64X2_EXTRACT_LANE, 0);
        }
        self.f.local_set(dst);
    }

    /// XMM local `x`'s lane 0 = the bits in i64 local `v`.
    fn set_lane0(&mut self, x: u32, fmt: F, v: u32) {
        self.f.local_get(x);
        self.f.local_get(v);
        if fmt == F::S {
            self.f.i32_wrap_i64();
            self.f.simd_lane(I32X4_REPLACE_LANE, 0);
        } else {
            self.f.simd_lane(I64X2_REPLACE_LANE, 0);
        }
        self.f.local_set(x);
    }

    /// i64 local `dst` = the scalar source (r/m: an XMM register's lane 0
    /// or `size` bytes of memory, probed).
    fn scalar_src(&mut self, i: &Insn, fmt: F, dst: u32) {
        if i.mem.is_some() {
            let size = if fmt == F::S { 4 } else { 8 };
            self.ea(i, true);
            self.probe(size, false, H);
            self.load_at(H, size);
            self.f.local_set(dst);
        } else {
            let r = self.xmm(i.rm());
            self.lane0(r, fmt, dst);
        }
    }

    /// The SSE forms left after the integer ones (`sse`): those of the
    /// floating point translated exactly.
    pub(super) fn sse_fp(&mut self, i: &Insn, col: Col) -> T {
        let d = self.xmm(i.reg());
        let scalar = match col {
            Col::F3 => Some(F::S),
            Col::F2 => Some(F::D),
            _ => None,
        };
        let packed = match col {
            Col::None => Some(F::S),
            Col::P66 => Some(F::D),
            _ => None,
        };
        match (i.op, col) {
            // ADDSS, SUBSS, MULSS, DIVSS; ADDSD, SUBSD.
            (0x58 | 0x5c, Col::F3 | Col::F2) | (0x59 | 0x5e, Col::F3) => {
                let fmt = scalar.unwrap_or(F::S);
                self.arith_scalar(i, fmt, d)
            }
            // ADDPS, SUBPS, MULPS, DIVPS.
            (0x58 | 0x59 | 0x5c | 0x5e, Col::None) => self.arith_packed(i, d),
            // UCOMISS/SD, COMISS/SD.
            (0x2e | 0x2f, Col::None | Col::P66) => {
                let fmt = packed.unwrap_or(F::S);
                self.lane0(d, fmt, T0);
                self.scalar_src(i, fmt, T1);
                self.bad(T0, fmt, Range::WithInf);
                self.bad(T1, fmt, Range::WithInf);
                self.f.i32_or();
                self.interp_if();
                self.as_f64(T0, fmt);
                self.f.local_set(D0);
                self.as_f64(T1, fmt);
                self.f.local_set(D1);
                let f = &mut self.f;
                f.local_get(D0);
                f.local_get(D1);
                f.f64_lt();
                f.i64_extend_i32_u();
                f.u64_const(CF);
                f.i64_mul();
                f.local_get(D0);
                f.local_get(D1);
                f.f64_eq();
                f.i64_extend_i32_u();
                f.u64_const(ZF);
                f.i64_mul();
                f.i64_or();
                f.local_set(T2);
                self.put_status(STATUS, T2);
                Ok(Flow::Next)
            }
            // CMPPS/PD/SS/SD.
            (0xc2, _) => {
                let pred = (i.imm & 7) as u8;
                if let Some(fmt) = scalar {
                    self.lane0(d, fmt, T0);
                    self.scalar_src(i, fmt, T1);
                    self.bad(T0, fmt, Range::WithInf);
                    self.bad(T1, fmt, Range::WithInf);
                    self.f.i32_or();
                    self.interp_if();
                    self.scalar_pred(fmt, pred);
                    // All ones or zero in the lane.
                    self.f.i64_extend_i32_u();
                    self.f.local_set(T2);
                    self.f.i64_const(0);
                    self.f.local_get(T2);
                    self.f.i64_sub();
                    self.f.local_set(T2);
                    self.set_lane0(d, fmt, T2);
                } else {
                    let fmt = packed.unwrap_or(F::S);
                    self.src128(i, true, V0);
                    self.bad_lanes(d, fmt);
                    self.bad_lanes(V0, fmt);
                    self.f.simd(V128_OR);
                    self.f.simd(V128_ANY_TRUE);
                    self.interp_if();
                    self.vector_pred(d, fmt, pred);
                    self.f.local_set(d);
                }
                Ok(Flow::Next)
            }
            // MINPS/PD/SS/SD, MAXPS/PD/SS/SD: the first source where it is
            // less (greater), else the second (x86's rule for equal
            // values and zeros of either sign).
            (0x5d | 0x5f, _) => {
                let max = i.op == 0x5f;
                if let Some(fmt) = scalar {
                    self.lane0(d, fmt, T0);
                    self.scalar_src(i, fmt, T1);
                    self.bad(T0, fmt, Range::WithInf);
                    self.bad(T1, fmt, Range::WithInf);
                    self.f.i32_or();
                    self.interp_if();
                    self.f.local_get(T0);
                    self.f.local_get(T1);
                    self.scalar_pred(fmt, if max { 6 } else { 1 });
                    self.f.select();
                    self.f.local_set(T2);
                    self.set_lane0(d, fmt, T2);
                } else {
                    let fmt = packed.unwrap_or(F::S);
                    self.src128(i, true, V0);
                    self.bad_lanes(d, fmt);
                    self.bad_lanes(V0, fmt);
                    self.f.simd(V128_OR);
                    self.f.simd(V128_ANY_TRUE);
                    self.interp_if();
                    self.f.local_get(d);
                    self.f.local_get(V0);
                    self.vector_pred(d, fmt, if max { 6 } else { 1 });
                    self.f.simd(V128_BITSELECT);
                    self.f.local_set(d);
                }
                Ok(Flow::Next)
            }
            // CVTDQ2PS.
            (0x5b, Col::None) => {
                self.src128(i, true, V0);
                self.need_nearest();
                let f = &mut self.f;
                f.local_get(V0);
                f.simd(0xfa); // f32x4.convert_i32x4_s
                f.local_tee(V1);
                f.simd(0xf8); // i32x4.trunc_sat_f32x4_s
                f.local_get(V0);
                f.simd(0x38); // i32x4.ne
                // 2^31 (which no i32 is) where it rounded up to it.
                f.local_get(V1);
                f.v128_const(splat32(0x4f00_0000));
                f.simd(0x46); // f32x4.ge
                f.simd(V128_OR);
                f.simd(V128_ANY_TRUE);
                f.local_set(J0);
                f.local_get(V1);
                f.local_set(d);
                self.raise_pe(J0);
                Ok(Flow::Next)
            }
            // CVTSI2SS, CVTSI2SD.
            (0x2a, Col::F3 | Col::F2) => {
                let fmt = scalar.unwrap_or(F::S);
                let size = if i.rex_w() { 8 } else { 4 };
                self.read_rm(i, size, T0);
                if size == 4 {
                    self.f.local_get(T0);
                    self.f.i64_extend32_s();
                    self.f.local_set(T0);
                }
                if fmt == F::D && size == 4 {
                    // Every i32 is a double: exact under any MXCSR.
                    self.f.local_get(T0);
                    self.f.f64_convert_i64_s();
                    self.f.i64_reinterpret_f64();
                    self.f.local_set(T2);
                    self.set_lane0(d, fmt, T2);
                    return Ok(Flow::Next);
                }
                self.need_nearest();
                let f = &mut self.f;
                f.local_get(T0);
                if fmt == F::S {
                    f.f32_convert_i64_s();
                    f.f64_promote_f32();
                } else {
                    f.f64_convert_i64_s();
                }
                f.local_set(D0);
                // Inexact: back to an integer it is not the source (or
                // it rounded up to 2^63, which no i64 is).
                f.local_get(D0);
                f.trunc_sat(6); // i64.trunc_sat_f64_s
                f.local_get(T0);
                f.i64_ne();
                f.local_get(D0);
                f.u64_const(0x43e0_0000_0000_0000); // 2^63
                f.f64_reinterpret_i64();
                f.f64_ge();
                f.i32_or();
                f.local_set(J0);
                self.f64_bits(D0, fmt, T2);
                self.set_lane0(d, fmt, T2);
                self.raise_pe(J0);
                Ok(Flow::Next)
            }
            // CVTTSS2SI, CVTSS2SI, CVTTSD2SI, CVTSD2SI (32 and 64 bits).
            (0x2c | 0x2d, Col::F3 | Col::F2) => {
                let fmt = scalar.unwrap_or(F::S);
                self.scalar_src(i, fmt, T1);
                self.need_nearest();
                self.bad(T1, fmt, Range::Finite);
                self.interp_if();
                self.as_f64(T1, fmt);
                self.f.local_tee(D0);
                if i.op == 0x2c {
                    self.f.f64_trunc();
                } else {
                    self.f.f64_nearest();
                }
                self.f.local_set(D1);
                // In range of the destination, else the integer
                // indefinite and IE: the interpreter's.
                let half = if i.rex_w() { 0x43e0_0000_0000_0000u64 } else { 0x41e0_0000_0000_0000 };
                let f = &mut self.f;
                f.local_get(D1);
                f.u64_const(half);
                f.f64_reinterpret_i64();
                f.f64_ge();
                f.local_get(D1);
                f.u64_const(half | (1 << 63));
                f.f64_reinterpret_i64();
                f.f64_lt();
                f.i32_or();
                self.interp_if();
                let f = &mut self.f;
                f.local_get(D1);
                f.local_get(D0);
                f.f64_ne();
                f.local_set(J0);
                f.local_get(D1);
                f.i64_trunc_f64_s();
                f.local_set(T2);
                self.set(i.reg(), if i.rex_w() { 8 } else { 4 }, true, T2);
                self.raise_pe(J0);
                Ok(Flow::Next)
            }
            // CVTSS2SD: a widening, exact.
            (0x5a, Col::F3) => {
                self.scalar_src(i, F::S, T1);
                self.bad(T1, F::S, Range::WithInf);
                self.interp_if();
                self.as_f64(T1, F::S);
                self.f.i64_reinterpret_f64();
                self.f.local_set(T2);
                self.set_lane0(d, F::D, T2);
                Ok(Flow::Next)
            }
            // CVTSD2SS: a rounding.
            (0x5a, Col::F2) => {
                self.scalar_src(i, F::D, T1);
                self.need_nearest();
                self.bad(T1, F::D, Range::Finite);
                self.interp_if();
                self.as_f64(T1, F::D);
                self.f.local_set(D0);
                self.f.local_get(D0);
                self.f.f32_demote_f64();
                self.f.i32_reinterpret_f32();
                self.f.local_set(J1);
                // A zero only from a zero.
                self.f.local_get(T1);
                self.f.u64_const(ABS64);
                self.f.i64_and();
                self.f.i64_eqz();
                self.result_ok32();
                self.f.local_get(J1);
                self.f.f32_reinterpret_i32();
                self.f.f64_promote_f32();
                self.f.local_get(D0);
                self.f.f64_ne();
                self.f.local_set(J0);
                self.f.local_get(J1);
                self.f.i64_extend_i32_u();
                self.f.local_set(T2);
                self.set_lane0(d, F::S, T2);
                self.raise_pe(J0);
                Ok(Flow::Next)
            }
            _ => Err(Unsup),
        }
    }

    /// i64 local `dst` = the bits of the f64 in `v` in format `fmt` (a
    /// single: demoted, which is exact for a value already rounded to
    /// one).
    fn f64_bits(&mut self, v: u32, fmt: F, dst: u32) {
        self.f.local_get(v);
        if fmt == F::S {
            self.f.f32_demote_f64();
            self.f.i32_reinterpret_f32();
            self.f.i64_extend_i32_u();
        } else {
            self.f.i64_reinterpret_f64();
        }
        self.f.local_set(dst);
    }

    /// Leaves for the interpreter unless the single's bits in J1 are a
    /// normal number above the smallest one, or a zero where the i32 on
    /// the stack (1: a zero is exact here) allows it.
    fn result_ok32(&mut self) {
        let f = &mut self.f;
        f.local_set(J0);
        f.local_get(J1);
        f.i32_const(ABS32 as i32);
        f.i32_and();
        f.local_tee(J1 + 1);
        // 1 <= |r| <= the smallest normal: tiny (UE, FZ) or a rounding
        // to it from below.
        f.i32_const(1);
        f.i32_sub();
        f.i32_const(MIN_NORMAL32 as i32);
        f.i32_lt_u();
        f.local_get(J1 + 1);
        f.i32_const(INF32 as i32);
        f.i32_ge_u();
        f.i32_or();
        f.local_get(J1 + 1);
        f.i32_eqz();
        f.local_get(J0);
        f.i32_eqz();
        f.i32_and();
        f.i32_or();
        self.interp_if();
    }

    /// ADDSS, SUBSS, MULSS, DIVSS, ADDSD, SUBSD (`sse_fp`).
    fn arith_scalar(&mut self, i: &Insn, fmt: F, d: u32) -> T {
        let op = i.op;
        self.lane0(d, fmt, T0);
        self.scalar_src(i, fmt, T1);
        self.need_nearest();
        let range = if fmt == F::S { Range::Finite } else { Range::Below2p1022 };
        self.bad(T0, fmt, range);
        self.bad(T1, fmt, range);
        self.f.i32_or();
        if op == 0x5e {
            // A zero divisor: ZE or IE.
            self.f.local_get(T1);
            self.f.u64_const(ABS32 as u64);
            self.f.i64_and();
            self.f.i64_eqz();
            self.f.i32_or();
        }
        self.interp_if();
        self.as_f64(T0, fmt);
        self.f.local_set(D0);
        self.as_f64(T1, fmt);
        if op == 0x5c {
            self.f.f64_neg();
        }
        self.f.local_set(D1);
        let f = &mut self.f;
        match op {
            0x58 | 0x5c => {
                // D2 = a + b; J0 = whether D2 is inexact (Knuth's
                // two-sum: e = (a - (s - bp)) + (b - bp), bp = s - a).
                f.local_get(D0);
                f.local_get(D1);
                f.f64_add();
                f.local_tee(D2);
                f.local_get(D0);
                f.f64_sub();
                f.local_set(D3);
                f.local_get(D0);
                f.local_get(D2);
                f.local_get(D3);
                f.f64_sub();
                f.f64_sub();
                f.local_get(D1);
                f.local_get(D3);
                f.f64_sub();
                f.f64_add();
                f.i64_const(0);
                f.f64_convert_i64_s();
                f.f64_ne();
                f.local_set(J0);
            }
            0x59 => {
                // Exact: two 24-bit significands.
                f.local_get(D0);
                f.local_get(D1);
                f.f64_mul();
                f.local_set(D2);
                f.i32_const(0);
                f.local_set(J0);
            }
            _ => {
                f.local_get(D0);
                f.local_get(D1);
                f.f64_div();
                f.local_set(D2);
                f.i32_const(0);
                f.local_set(J0);
            }
        }
        if fmt == F::D {
            // The sum is the result: a normal number above the smallest,
            // or zero (exact: a sum's tiny result always is).
            let f = &mut self.f;
            f.local_get(D2);
            f.i64_reinterpret_f64();
            f.local_tee(T2);
            f.u64_const(ABS64);
            f.i64_and();
            f.local_tee(T3);
            f.i64_const(1);
            f.i64_sub();
            f.u64_const(MIN_NORMAL64);
            f.i64_lt_u();
            f.local_get(T3);
            f.u64_const(INF64);
            f.i64_ge_u();
            f.i32_or();
            self.interp_if();
            self.set_lane0(d, fmt, T2);
            self.raise_pe(J0);
            return Ok(Flow::Next);
        }
        // A single: D2 rounded once more, to the single J1.
        let f = &mut self.f;
        f.local_get(J0);
        f.local_set(J0 + 3);
        f.local_get(D2);
        f.f32_demote_f64();
        f.i32_reinterpret_f32();
        f.local_set(J1);
        // A zero is exact for a sum, for a product that is zero in f64,
        // for a quotient of a zero.
        match op {
            0x58 | 0x5c => f.i32_const(1),
            0x59 => {
                f.local_get(D2);
                f.i64_const(0);
                f.f64_convert_i64_s();
                f.f64_eq();
            }
            _ => {
                f.local_get(D0);
                f.i64_const(0);
                f.f64_convert_i64_s();
                f.f64_eq();
            }
        }
        self.result_ok32();
        let f = &mut self.f;
        // Inexact: the f64 step was, or the single is not it. For a
        // quotient J0 is 0 although D2 is rounded, and this alone decides:
        // a quotient of two 24-bit significands that is not a single lies
        // more than 2^-48 (relative) from every single, so its f64 rounding
        // is never one.
        f.local_get(J1);
        f.f32_reinterpret_i32();
        f.f64_promote_f32();
        f.local_get(D2);
        f.f64_ne();
        f.local_get(J0 + 3);
        f.i32_or();
        f.local_set(J0);
        f.local_get(J1);
        f.i64_extend_i32_u();
        f.local_set(T2);
        self.set_lane0(d, fmt, T2);
        self.raise_pe(J0);
        Ok(Flow::Next)
    }

    /// ADDPS, SUBPS, MULPS, DIVPS (`sse_fp`): `arith_scalar`'s rules lane
    /// by lane, each half of the vector widened to f64x2. Any lane off the
    /// fast path sends the whole instruction to the interpreter; PE is
    /// raised if any lane is inexact.
    fn arith_packed(&mut self, i: &Insn, d: u32) -> T {
        let op = i.op;
        self.src128(i, true, V0);
        self.need_nearest();
        // Sources: no NaN, denormal or infinity; DIVPS no zero divisor.
        // (An infinity or a zero divisor would also be caught by the
        // results' test below, an infinite or NaN lane or an inexact zero:
        // refused here, where the rule is the scalar forms'.)
        self.bad_lanes_in(d, F::S, Range::Finite);
        self.bad_lanes_in(V0, F::S, Range::Finite);
        self.f.simd(V128_OR);
        if op == 0x5e {
            // V1 is |V0| (`bad_lanes_in`).
            self.f.local_get(V1);
            self.f.v128_const(0);
            self.f.simd(I32X4_EQ);
            self.f.simd(V128_OR);
        }
        self.f.simd(V128_ANY_TRUE);
        self.interp_if();
        // Each half: V4, V5 = the operands in f64, V6 = their result
        // (rounded for a quotient only), V2 / V3 = it as singles (low
        // lanes), V1 = the lanes found inexact.
        for hi in [false, true] {
            let f = &mut self.f;
            for (src, dst) in [(d, V4), (V0, V5)] {
                f.local_get(src);
                if hi {
                    f.local_get(src);
                    f.i8x16_shuffle([8, 9, 10, 11, 12, 13, 14, 15, 8, 9, 10, 11, 12, 13, 14, 15]);
                }
                f.simd(F64X2_PROMOTE_LOW_F32X4);
                f.local_set(dst);
            }
            if op == 0x5c {
                f.local_get(V5);
                f.simd(F64X2_NEG);
                f.local_set(V5);
            }
            f.local_get(V4);
            f.local_get(V5);
            f.simd(match op {
                0x58 | 0x5c => F64X2_ADD,
                0x59 => F64X2_MUL,
                _ => F64X2_DIV,
            });
            f.local_set(V6);
            // Inexact: the single is not the f64 result.
            f.local_get(V6);
            f.simd(F32X4_DEMOTE_F64X2_ZERO);
            f.local_tee(if hi { V3 } else { V2 });
            f.simd(F64X2_PROMOTE_LOW_F32X4);
            f.local_get(V6);
            f.simd(F64X2_NE);
            if matches!(op, 0x58 | 0x5c) {
                // Or the f64 sum was: Knuth's two-sum, e = (a - (s - bp))
                // + (b - bp), bp = s - a (as in `arith_scalar`).
                f.local_get(V6);
                f.local_get(V4);
                f.simd(F64X2_SUB);
                f.local_set(V7);
                f.local_get(V4);
                f.local_get(V6);
                f.local_get(V7);
                f.simd(F64X2_SUB);
                f.simd(F64X2_SUB);
                f.local_get(V5);
                f.local_get(V7);
                f.simd(F64X2_SUB);
                f.simd(F64X2_ADD);
                f.v128_const(0);
                f.simd(F64X2_NE);
                f.simd(V128_OR);
            }
            if hi {
                f.local_get(V1);
                f.simd(V128_OR);
            }
            f.local_set(V1);
        }
        let f = &mut self.f;
        // V4 = the four singles.
        f.local_get(V2);
        f.local_get(V3);
        f.i8x16_shuffle([0, 1, 2, 3, 4, 5, 6, 7, 16, 17, 18, 19, 20, 21, 22, 23]);
        f.local_set(V4);
        // Results (`result_ok32` lane by lane): not tiny (1 <= |r| <= the
        // smallest normal), not infinite, and zero only where a zero is
        // exact: always for a sum, for a product of a zero, for a quotient
        // of one.
        f.local_get(V4);
        f.v128_const(splat32(ABS32 as u32));
        f.simd(V128_AND);
        f.local_tee(V5);
        f.v128_const(splat32(1));
        f.simd(I32X4_SUB);
        f.v128_const(splat32(MIN_NORMAL32 as u32));
        f.simd(I32X4_LT_U);
        f.local_get(V5);
        f.v128_const(splat32(INF32 as u32 - 1));
        f.simd(I32X4_GT_S);
        f.simd(V128_OR);
        if matches!(op, 0x59 | 0x5e) {
            f.local_get(V5);
            f.v128_const(0);
            f.simd(I32X4_EQ);
            let zero_ok: &[u32] = if op == 0x59 { &[d, V0] } else { &[d] };
            for (k, &src) in zero_ok.iter().enumerate() {
                f.local_get(src);
                f.v128_const(splat32(ABS32 as u32));
                f.simd(V128_AND);
                f.v128_const(0);
                f.simd(I32X4_EQ);
                if k > 0 {
                    f.simd(V128_OR);
                }
            }
            f.simd(V128_ANDNOT);
            f.simd(V128_OR);
        }
        f.simd(V128_ANY_TRUE);
        self.interp_if();
        let f = &mut self.f;
        f.local_get(V1);
        f.simd(V128_ANY_TRUE);
        f.local_set(J0);
        f.local_get(V4);
        f.local_set(d);
        self.raise_pe(J0);
        Ok(Flow::Next)
    }

    /// Pushes the i32 predicate `pred` (CMP's 0-7: EQ, LT, LE, UNORD, NEQ,
    /// NLT, NLE, ORD) of the values in T0 and T1, neither a NaN.
    fn scalar_pred(&mut self, fmt: F, pred: u8) {
        if matches!(pred, 3 | 7) {
            self.f.i32_const(i32::from(pred == 7));
            return;
        }
        self.as_f64(T0, fmt);
        self.as_f64(T1, fmt);
        let f = &mut self.f;
        match pred {
            0 => f.f64_eq(),
            1 => f.f64_lt(),
            2 => f.f64_le(),
            4 => f.f64_ne(),
            5 => f.f64_ge(),
            _ => f.f64_gt(),
        }
    }

    /// Pushes the lane mask of predicate `pred` of XMM local `a` and V0,
    /// no lane a NaN.
    fn vector_pred(&mut self, a: u32, fmt: F, pred: u8) {
        if matches!(pred, 3 | 7) {
            self.f.v128_const(if pred == 7 { u128::MAX } else { 0 });
            return;
        }
        self.f.local_get(a);
        self.f.local_get(V0);
        let base = if fmt == F::S { 0x41 } else { 0x47 };
        // eq, ne, lt, gt, le, ge in that order.
        self.f.simd(
            base + match pred {
                0 => 0,
                4 => 1,
                1 => 2,
                6 => 3,
                2 => 4,
                _ => 5,
            },
        );
    }

    /// Pushes a vector whose lanes are all ones where vector local `v`'s
    /// lane (format `fmt`) is a NaN or a denormal (leaving |v| in V1).
    fn bad_lanes(&mut self, v: u32, fmt: F) {
        self.bad_lanes_in(v, fmt, Range::WithInf);
    }

    /// `bad_lanes`, an infinity bad too where `range` is not `WithInf`
    /// (singles only).
    fn bad_lanes_in(&mut self, v: u32, fmt: F, range: Range) {
        let f = &mut self.f;
        f.local_get(v);
        if fmt == F::S {
            let above = if range == Range::WithInf { INF32 } else { INF32 - 1 };
            f.v128_const(splat32(ABS32 as u32));
            f.simd(V128_AND);
            f.local_tee(V1);
            f.v128_const(splat32(above as u32));
            f.simd(I32X4_GT_S); // a NaN (or an infinity)
            f.local_get(V1);
            f.v128_const(splat32(1));
            f.simd(0xb1); // i32x4.sub
            f.v128_const(splat32(MIN_NORMAL32 as u32 - 1));
            f.simd(0x3a); // i32x4.lt_u: a denormal
        } else {
            f.v128_const(splat64(ABS64));
            f.simd(V128_AND);
            f.local_tee(V1);
            f.v128_const(splat64(INF64));
            f.simd(0xd9); // i64x2.gt_s: a NaN
            // A denormal: |v| < the smallest normal and not 0 (i64x2 has
            // no unsigned compare; |v| is not negative).
            f.local_get(V1);
            f.v128_const(splat64(MIN_NORMAL64));
            f.simd(0xd8); // i64x2.lt_s
            f.local_get(V1);
            f.v128_const(0);
            f.simd(0xd7); // i64x2.ne
            f.simd(V128_AND);
        }
        f.simd(V128_OR);
    }
}
