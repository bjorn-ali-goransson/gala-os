//! SSE and SSE2 in translated code: the moves, the logic, the integer
//! lanes, the shuffles and the shifts, on WebAssembly's 128-bit vectors
//! (the XMM registers are v128 locals). Each is exact: x64emu's
//! `sse::exec_0f` is the reference, and every form here is checked
//! against it bit for bit (tests/diff.rs). What has no exact vector
//! counterpart (PSADBW, MMX, the floating-point arithmetic under MXCSR)
//! stays the interpreter's.
//!
//! The rules of the integer core hold: a memory operand is probed (and
//! a 16-byte one that must be aligned is tested first: misaligned, the
//! interpreter raises #GP) before any register changes, so every exit
//! leaves the state before the instruction.

use super::{Flow, H, T, T0, T2, Tr, Unsup, V0, V1, V2, VA, XMM0};
use crate::translate::Code;
use x64emu::decode::{self, Insn};

/// The mandatory-prefix column of an SSE opcode (x64emu's `column`).
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Col {
    None,
    P66,
    F3,
    F2,
}

pub(super) fn column(i: &Insn) -> Col {
    match i.rep {
        0xf3 => Col::F3,
        0xf2 => Col::F2,
        _ if i.pfx & decode::OPSIZE != 0 => Col::P66,
        _ => Col::None,
    }
}

// Vector opcodes (the SIMD proposal's binary format, after 0xFD).
const I16X8_REPLACE_LANE: u32 = 0x1a;
const I16X8_EXTRACT_LANE_U: u32 = 0x19;
const I64X2_EXTRACT_LANE: u32 = 0x1d;
const I64X2_REPLACE_LANE: u32 = 0x1e;
const I64X2_SPLAT: u32 = 0x12;
const V128_AND: u32 = 0x4e;
const V128_ANDNOT: u32 = 0x4f;
const V128_OR: u32 = 0x50;
const V128_XOR: u32 = 0x51;
const I8X16_BITMASK: u32 = 0x64;
const I32X4_BITMASK: u32 = 0xa4;
const I64X2_BITMASK: u32 = 0xc4;

/// The lanes of `i8x16.shuffle` for x86's unpack of `n` lanes (`high`:
/// the upper halves): result lane k is the first operand's lane
/// `base + k / 2` for an even k, the second's for an odd one.
fn unpack_lanes(n: usize, high: bool) -> [u8; 16] {
    let w = 16 / n;
    let base = if high { n / 2 } else { 0 };
    core::array::from_fn(|byte| {
        let (k, b) = (byte / w, byte % w);
        let lane = base + k / 2;
        let from = if k % 2 == 0 { 0 } else { 16 };
        (from + lane * w + b) as u8
    })
}

/// Bytes of 32-bit lanes `sel` (each 0-3 from the first operand, 4-7
/// from the second).
fn dword_lanes(sel: [usize; 4]) -> [u8; 16] {
    core::array::from_fn(|byte| (sel[byte / 4] * 4 + byte % 4) as u8)
}

/// Bytes of 16-bit lanes `sel` (0-7 the first operand, 8-15 the second).
fn word_lanes(sel: [usize; 8]) -> [u8; 16] {
    core::array::from_fn(|byte| (sel[byte / 2] * 2 + byte % 2) as u8)
}

impl<C: Code> Tr<'_, C> {
    /// XMM register `r`'s local (marked used).
    pub(super) fn xmm(&mut self, r: u8) -> u32 {
        self.xmm_used |= 1 << r;
        XMM0 + u32::from(r)
    }

    /// Leaves for the interpreter (#GP) unless VA is 16-aligned.
    fn check_aligned16(&mut self) {
        self.f.local_get(VA);
        self.f.i32_wrap_i64();
        self.f.i32_const(15);
        self.f.i32_and();
        self.f.if_();
        self.interp_here();
        self.f.end();
    }

    /// `dst` = the r/m operand's 128 bits (`aligned`: #GP unless a memory
    /// operand is on a 16-byte boundary), as x64emu's `src128`.
    pub(super) fn src128(&mut self, i: &Insn, aligned: bool, dst: u32) {
        if i.mem.is_some() {
            self.ea(i, true);
            if aligned {
                self.check_aligned16();
            }
            self.probe(16, false, H);
            self.f.local_get(H);
            self.f.v128_load(0);
            if self.opts.ordered {
                // No 16-byte atomic: a fence after the load orders it
                // before what follows (`Options::ordered`).
                self.f.atomic_fence();
            }
        } else {
            let r = self.xmm(i.rm());
            self.f.local_get(r);
        }
        self.f.local_set(dst);
    }

    /// `dst` = the r/m operand's low `size` bytes (4 or 8) in a vector,
    /// the rest zero (a scalar load; from a register, the rest is
    /// cleared too, as x64emu's `src_low`).
    fn src_low_v(&mut self, i: &Insn, size: u8, dst: u32) {
        if i.mem.is_some() {
            self.ea(i, true);
            self.probe(size, false, H);
            if self.opts.ordered {
                self.f.v128_const(0);
                self.load_at(H, size);
                self.f.simd_lane(I64X2_REPLACE_LANE, 0);
            } else {
                self.f.local_get(H);
                if size == 4 {
                    self.f.v128_load32_zero(0);
                } else {
                    self.f.v128_load64_zero(0);
                }
            }
        } else {
            let r = self.xmm(i.rm());
            self.f.local_get(r);
            self.f.v128_const(if size == 4 { 0xffff_ffff } else { u128::from(u64::MAX) });
            self.f.simd(V128_AND);
        }
        self.f.local_set(dst);
    }

    /// Stores the vector in `val` to the r/m operand (a register: moved),
    /// as x64emu's `store_xmm`.
    fn store128(&mut self, i: &Insn, aligned: bool, val: u32) {
        if i.mem.is_some() {
            self.ea(i, true);
            if aligned {
                self.check_aligned16();
            }
            self.probe(16, true, H);
            if self.opts.ordered {
                // A fence before the store orders what came before it.
                self.f.atomic_fence();
            }
            self.f.local_get(H);
            self.f.local_get(val);
            self.f.v128_store(0);
        } else {
            let r = self.xmm(i.rm());
            self.f.local_get(val);
            self.f.local_set(r);
        }
    }

    /// XMM `d` = `op` applied to it and the vector in `b` (`swap`: b is
    /// the instruction's first operand to wasm, as for ANDNOT).
    fn lanes2(&mut self, d: u32, b: u32, op: u32, swap: bool) {
        if swap {
            self.f.local_get(b);
            self.f.local_get(d);
        } else {
            self.f.local_get(d);
            self.f.local_get(b);
        }
        self.f.simd(op);
        self.f.local_set(d);
    }

    /// XMM `d` = the shuffle of (d, the vector in `b`).
    fn shuffle2(&mut self, d: u32, b: u32, lanes: [u8; 16]) {
        self.f.local_get(d);
        self.f.local_get(b);
        self.f.i8x16_shuffle(lanes);
        self.f.local_set(d);
    }

    /// The SSE/SSE2 forms of the 0F map (x64emu's `sse::exec_0f`).
    #[allow(clippy::too_many_lines)]
    pub(super) fn sse(&mut self, i: &Insn) -> T {
        let col = column(i);
        let mem = i.mem.is_some();
        let d = self.xmm(i.reg());
        match (i.op, col) {
            // MOVUPS/MOVUPD, MOVAPS/MOVAPD loads; MOVDQA/MOVDQU; LDDQU.
            (0x10 | 0x28, Col::None | Col::P66) | (0x6f, Col::P66 | Col::F3) => {
                let aligned = i.op == 0x28 || (i.op == 0x6f && col == Col::P66);
                self.src128(i, aligned, V0);
                self.f.local_get(V0);
                self.f.local_set(d);
            }
            (0xf0, Col::F2) if mem => {
                self.src128(i, false, V0);
                self.f.local_get(V0);
                self.f.local_set(d);
            }
            // The stores: MOVUPS/MOVAPS (and PD), MOVDQA/MOVDQU, MOVNTPS/PD,
            // MOVNTDQ.
            (0x11 | 0x29, Col::None | Col::P66) | (0x7f, Col::P66 | Col::F3) => {
                let aligned = i.op == 0x29 || (i.op == 0x7f && col == Col::P66);
                self.store128(i, aligned, d);
            }
            (0x2b, Col::None | Col::P66) | (0xe7, Col::P66) if mem => {
                self.store128(i, true, d);
            }
            // MOVSS / MOVSD: a load zeroes the rest, a register move keeps it.
            (0x10, Col::F3 | Col::F2) => {
                let size = if col == Col::F3 { 4 } else { 8 };
                if mem {
                    self.src_low_v(i, size, V0);
                    self.f.local_get(V0);
                    self.f.local_set(d);
                } else {
                    let r = self.xmm(i.rm());
                    let n = usize::from(size);
                    let lanes =
                        core::array::from_fn(|b| if b < n { 16 + b as u8 } else { b as u8 });
                    self.shuffle2(d, r, lanes);
                }
            }
            (0x11, Col::F3 | Col::F2) => {
                let size = if col == Col::F3 { 4 } else { 8 };
                if mem {
                    self.ea(i, true);
                    self.probe(size, true, H);
                    self.f.local_get(d);
                    self.f.simd_lane(I64X2_EXTRACT_LANE, 0);
                    self.f.local_set(T2);
                    self.store_at(H, size, T2);
                } else {
                    let r = self.xmm(i.rm());
                    let n = usize::from(size);
                    let lanes =
                        core::array::from_fn(|b| if b < n { 16 + b as u8 } else { b as u8 });
                    self.shuffle2(r, d, lanes);
                }
            }
            // MOVLPS/MOVLPD (memory), MOVHLPS (registers); MOVHPS/MOVHPD
            // (memory), MOVLHPS (registers).
            (0x12 | 0x16, Col::None | Col::P66) => {
                let lane = u8::from(i.op == 0x16);
                if mem {
                    self.ea(i, true);
                    self.probe(8, false, H);
                    self.load_at(H, 8);
                    self.f.local_set(T0);
                    self.f.local_get(d);
                    self.f.local_get(T0);
                    self.f.simd_lane(I64X2_REPLACE_LANE, lane);
                    self.f.local_set(d);
                } else if col == Col::None {
                    let r = self.xmm(i.rm());
                    // MOVHLPS: the low half from r's high; MOVLHPS: the
                    // high half from r's low.
                    let lanes = core::array::from_fn(|b| match (lane, b < 8) {
                        (0, true) => 24 + b as u8,
                        (0, false) => b as u8,
                        (_, true) => b as u8,
                        (_, false) => 16 + b as u8 - 8,
                    });
                    self.shuffle2(d, r, lanes);
                } else {
                    return Err(Unsup);
                }
            }
            (0x13 | 0x17, Col::None | Col::P66) if mem => {
                self.ea(i, true);
                self.probe(8, true, H);
                self.f.local_get(d);
                self.f.simd_lane(I64X2_EXTRACT_LANE, u8::from(i.op == 0x17));
                self.f.local_set(T2);
                self.store_at(H, 8, T2);
            }
            // MOVSLDUP, MOVSHDUP: the even or odd singles, each twice.
            (0x12 | 0x16, Col::F3) => {
                self.src128(i, true, V0);
                let o = usize::from(i.op == 0x16);
                self.f.local_get(V0);
                self.f.local_get(V0);
                self.f.i8x16_shuffle(dword_lanes([o, o, 2 + o, 2 + o]));
                self.f.local_set(d);
            }
            // MOVDDUP: the low double twice.
            (0x12, Col::F2) => {
                if mem {
                    self.ea(i, true);
                    self.probe(8, false, H);
                    self.load_at(H, 8);
                } else {
                    let r = self.xmm(i.rm());
                    self.f.local_get(r);
                    self.f.simd_lane(I64X2_EXTRACT_LANE, 0);
                }
                self.f.simd(I64X2_SPLAT);
                self.f.local_set(d);
            }
            // UNPCKLPS/HPS, UNPCKLPD/HPD.
            (0x14 | 0x15, Col::None | Col::P66) => {
                self.src128(i, true, V0);
                let n = if col == Col::None { 4 } else { 2 };
                self.shuffle2(d, V0, unpack_lanes(n, i.op == 0x15));
            }
            // MOVMSKPS/PD.
            (0x50, Col::None | Col::P66) if !mem => {
                let r = self.xmm(i.rm());
                self.f.local_get(r);
                self.f.simd(if col == Col::None { I32X4_BITMASK } else { I64X2_BITMASK });
                self.f.i64_extend_i32_u();
                self.f.local_set(T0);
                self.set(i.reg(), 8, true, T0);
            }
            // ANDPS, ANDNPS, ORPS, XORPS (and PD).
            (0x54..=0x57, Col::None | Col::P66) => {
                self.src128(i, true, V0);
                let (op, swap) = match i.op {
                    0x54 => (V128_AND, false),
                    0x55 => (V128_ANDNOT, true),
                    0x56 => (V128_OR, false),
                    _ => (V128_XOR, false),
                };
                self.lanes2(d, V0, op, swap);
            }
            // The integer lanes of 60-6D: unpacks, packs, PCMPGT.
            (0x60..=0x6d, Col::P66) => {
                self.src128(i, true, V0);
                match i.op {
                    0x60..=0x62 | 0x68..=0x6a => {
                        let n = [16, 8, 4][usize::from(i.op & 3)];
                        self.shuffle2(d, V0, unpack_lanes(n, i.op >= 0x68));
                    }
                    0x6c | 0x6d => self.shuffle2(d, V0, unpack_lanes(2, i.op == 0x6d)),
                    // PACKSSWB, PACKUSWB, PACKSSDW: the narrowing with
                    // saturation (a's lanes low, b's high).
                    0x63 => self.lanes2(d, V0, 0x65, false),
                    0x67 => self.lanes2(d, V0, 0x66, false),
                    0x6b => self.lanes2(d, V0, 0x85, false),
                    // PCMPGTB/W/D: gt_s.
                    0x64 => self.lanes2(d, V0, 0x27, false),
                    0x65 => self.lanes2(d, V0, 0x31, false),
                    _ => self.lanes2(d, V0, 0x3b, false),
                }
            }
            // MOVD/MOVQ xmm, r/m: the rest zeroed.
            (0x6e, Col::P66) => {
                let size = if i.rex_w() { 8 } else { 4 };
                self.read_rm(i, size, T0);
                self.f.v128_const(0);
                self.f.local_get(T0);
                self.f.simd_lane(I64X2_REPLACE_LANE, 0);
                self.f.local_set(d);
            }
            // PSHUFD, PSHUFHW, PSHUFLW.
            (0x70, Col::P66 | Col::F3 | Col::F2) => {
                self.src128(i, true, V0);
                let sel = |k: usize| ((i.imm >> (2 * k)) & 3) as usize;
                let lanes = match col {
                    Col::P66 => dword_lanes([sel(0), sel(1), sel(2), sel(3)]),
                    Col::F3 => {
                        word_lanes([0, 1, 2, 3, 4 + sel(0), 4 + sel(1), 4 + sel(2), 4 + sel(3)])
                    }
                    _ => word_lanes([sel(0), sel(1), sel(2), sel(3), 4, 5, 6, 7]),
                };
                self.f.local_get(V0);
                self.f.local_get(V0);
                self.f.i8x16_shuffle(lanes);
                self.f.local_set(d);
            }
            // Shifts by an immediate (groups 12-14).
            (0x71..=0x73, Col::P66) if !mem => {
                let r = self.xmm(i.rm());
                let n = i.imm & 0xff;
                match (i.op, i.ext()) {
                    (0x71, k @ (2 | 4 | 6)) => self.shift_imm(r, 16, k, n),
                    (0x72, k @ (2 | 4 | 6)) => self.shift_imm(r, 32, k, n),
                    (0x73, k @ (2 | 6)) => self.shift_imm(r, 64, k, n),
                    // PSRLDQ / PSLLDQ: whole bytes, zeros in.
                    (0x73, k @ (3 | 7)) => {
                        let n = n.min(16) as usize;
                        let lanes = core::array::from_fn(|b| {
                            let from = if k == 3 { b + n } else { b.wrapping_sub(n) };
                            if from < 16 { from as u8 } else { 16 }
                        });
                        self.f.local_get(r);
                        self.f.v128_const(0);
                        self.f.i8x16_shuffle(lanes);
                        self.f.local_set(r);
                    }
                    _ => return Err(Unsup),
                }
            }
            // PCMPEQB/W/D.
            (0x74..=0x76, Col::P66) => {
                self.src128(i, true, V0);
                let op = [0x23, 0x2d, 0x37][usize::from(i.op - 0x74)];
                self.lanes2(d, V0, op, false);
            }
            // MOVD/MOVQ r/m, xmm.
            (0x7e, Col::P66) => {
                let size = if i.rex_w() { 8 } else { 4 };
                self.probe_rm_write(i, size);
                self.f.local_get(d);
                self.f.simd_lane(I64X2_EXTRACT_LANE, 0);
                self.f.local_set(T0);
                self.write_rm(i, size, T0);
            }
            // MOVQ xmm, xmm/m64 (the upper half zeroed).
            (0x7e, Col::F3) => {
                self.src_low_v(i, 8, V0);
                self.f.local_get(V0);
                self.f.local_set(d);
            }
            // MOVNTI.
            (0xc3, Col::None) if mem => {
                let size = i.osize().max(4);
                self.get(i.reg(), size, true);
                self.f.local_set(T0);
                self.probe_rm_write(i, size);
                self.write_rm(i, size, T0);
            }
            // PINSRW.
            (0xc4, Col::P66) => {
                if mem {
                    self.read_rm(i, 2, T0);
                } else {
                    self.get(i.rm(), 4, true);
                    self.f.local_set(T0);
                }
                self.f.local_get(d);
                self.f.local_get(T0);
                self.f.i32_wrap_i64();
                self.f.simd_lane(I16X8_REPLACE_LANE, (i.imm & 7) as u8);
                self.f.local_set(d);
            }
            // PEXTRW r, xmm.
            (0xc5, Col::P66) if !mem => {
                let r = self.xmm(i.rm());
                self.f.local_get(r);
                self.f.simd_lane(I16X8_EXTRACT_LANE_U, (i.imm & 7) as u8);
                self.f.i64_extend_i32_u();
                self.f.local_set(T0);
                self.set(i.reg(), 8, true, T0);
            }
            // SHUFPS / SHUFPD.
            (0xc6, Col::None) => {
                self.src128(i, true, V0);
                let sel = |k: usize| ((i.imm >> (2 * k)) & 3) as usize;
                self.shuffle2(d, V0, dword_lanes([sel(0), sel(1), 4 + sel(2), 4 + sel(3)]));
            }
            (0xc6, Col::P66) => {
                self.src128(i, true, V0);
                let (x, y) = ((i.imm & 1) as usize, ((i.imm >> 1) & 1) as usize);
                self.shuffle2(d, V0, dword_lanes([2 * x, 2 * x + 1, 4 + 2 * y, 5 + 2 * y]));
            }
            // MOVQ xmm/m64, xmm.
            (0xd6, Col::P66) => {
                if mem {
                    self.ea(i, true);
                    self.probe(8, true, H);
                    self.f.local_get(d);
                    self.f.simd_lane(I64X2_EXTRACT_LANE, 0);
                    self.f.local_set(T2);
                    self.store_at(H, 8, T2);
                } else {
                    let r = self.xmm(i.rm());
                    self.f.local_get(d);
                    self.f.v128_const(u128::from(u64::MAX));
                    self.f.simd(V128_AND);
                    self.f.local_set(r);
                }
            }
            // PMOVMSKB.
            (0xd7, Col::P66) if !mem => {
                let r = self.xmm(i.rm());
                self.f.local_get(r);
                self.f.simd(I8X16_BITMASK);
                self.f.i64_extend_i32_u();
                self.f.local_set(T0);
                self.set(i.reg(), 8, true, T0);
            }
            // Shifts by an XMM count.
            (0xd1..=0xd3 | 0xe1 | 0xe2 | 0xf1..=0xf3, Col::P66) => {
                self.src128(i, true, V0);
                let (bits, kind) = match i.op {
                    0xd1 => (16, 2),
                    0xd2 => (32, 2),
                    0xd3 => (64, 2),
                    0xe1 => (16, 4),
                    0xe2 => (32, 4),
                    0xf1 => (16, 6),
                    0xf2 => (32, 6),
                    _ => (64, 6),
                };
                self.shift_count(d, bits, kind);
            }
            // The rest of the integer lanes.
            (
                0xd4
                | 0xd5
                | 0xd8..=0xdf
                | 0xe0
                | 0xe3..=0xe5
                | 0xe8..=0xef
                | 0xf4
                | 0xf5
                | 0xf8..=0xfe,
                Col::P66,
            ) => {
                self.src128(i, true, V0);
                self.int_op(i.op, d);
            }
            // MFENCE, LFENCE, SFENCE.
            (0xae, Col::None) if !mem && i.rep == 0 && matches!(i.ext(), 5..=7) => {
                // MFENCE orders stores with later loads: a sequentially
                // consistent fence. LFENCE and SFENCE order what
                // translated code's accesses already order.
                if i.ext() == 6 {
                    self.f.atomic_fence();
                }
            }
            // LDMXCSR, STMXCSR.
            (0xae, Col::None) if mem && i.rep == 0 && matches!(i.ext(), 2 | 3) => {
                if i.ext() == 3 {
                    self.ea(i, true);
                    self.probe(4, true, H);
                    self.f.local_get(H);
                    self.f.local_get(super::CTX);
                    self.f.i32_load(crate::ctx::MXCSR);
                    self.f.i32_store(0);
                } else {
                    self.read_rm(i, 4, T0);
                    // A reserved bit is #GP: the interpreter's.
                    self.f.local_get(T0);
                    self.f.u64_const(!u64::from(x64emu::cpu::MXCSR_MASK));
                    self.f.i64_and();
                    self.f.i64_const(0);
                    self.f.i64_ne();
                    self.f.if_();
                    self.interp_here();
                    self.f.end();
                    self.f.local_get(super::CTX);
                    self.f.local_get(T0);
                    self.f.i32_wrap_i64();
                    self.f.i32_store(crate::ctx::MXCSR);
                }
            }
            _ => return self.sse_fp(i, col),
        }
        Ok(Flow::Next)
    }

    /// A lane shift of register local `r` by the constant `n` (`kind`: 2
    /// logical right, 4 arithmetic right, 6 left), as x64emu's
    /// `shift_lanes`: a count past the lane gives 0 (or the sign).
    fn shift_imm(&mut self, r: u32, bits: u32, kind: u8, n: u64) {
        let base = match bits {
            16 => 0x8b,
            32 => 0xab,
            _ => 0xcb,
        };
        if kind != 4 && n >= u64::from(bits) {
            self.f.v128_const(0);
            self.f.local_set(r);
            return;
        }
        let n = n.min(u64::from(bits) - 1) as i32;
        self.f.local_get(r);
        self.f.i32_const(n);
        self.f.simd(match kind {
            2 => base + 2,
            4 => base + 1,
            _ => base,
        });
        self.f.local_set(r);
    }

    /// A lane shift of XMM local `d` by the count in V0's 128 bits (any
    /// bit of the high 64 set: a count past every lane).
    fn shift_count(&mut self, d: u32, bits: u32, kind: u8) {
        let base = match bits {
            16 => 0x8b,
            32 => 0xab,
            _ => 0xcb,
        };
        // T0 = the count, saturated to `bits` (wasm shifts take it modulo
        // the lane's width).
        self.f.local_get(V0);
        self.f.simd_lane(I64X2_EXTRACT_LANE, 0);
        self.f.local_tee(T0);
        self.f.i64_const(i64::from(bits));
        self.f.local_get(T0);
        self.f.i64_const(i64::from(bits));
        self.f.i64_lt_u();
        self.f.select();
        self.f.i64_const(i64::from(bits));
        self.f.local_get(V0);
        self.f.simd_lane(I64X2_EXTRACT_LANE, 1);
        self.f.i64_eqz();
        self.f.select();
        self.f.local_set(T0);
        if kind == 4 {
            // Arithmetic: by min(count, bits - 1).
            self.f.local_get(d);
            self.f.local_get(T0);
            self.f.i64_const(i64::from(bits) - 1);
            self.f.local_get(T0);
            self.f.i64_const(i64::from(bits));
            self.f.i64_lt_u();
            self.f.select();
            self.f.i32_wrap_i64();
            self.f.simd(base + 1);
            self.f.local_set(d);
            return;
        }
        // Logical: 0 when count == bits.
        self.f.local_get(d);
        self.f.local_get(T0);
        self.f.i32_wrap_i64();
        self.f.simd(if kind == 2 { base + 2 } else { base });
        self.f.v128_const(0);
        self.f.local_get(T0);
        self.f.i64_const(i64::from(bits));
        self.f.i64_lt_u();
        self.f.select();
        self.f.local_set(d);
    }

    /// The two-operand integer lane operations of D4-FE (x64emu's
    /// `int_op`): XMM local `d` op= V0.
    fn int_op(&mut self, op: u8, d: u32) {
        let simple = match op {
            0xd4 => Some((0xce, false)), // i64x2.add
            0xd5 => Some((0x95, false)), // i16x8.mul
            0xd8 => Some((0x73, false)), // i8x16.sub_sat_u
            0xd9 => Some((0x93, false)), // i16x8.sub_sat_u
            0xda => Some((0x77, false)), // i8x16.min_u
            0xdb => Some((V128_AND, false)),
            0xdc => Some((0x70, false)), // i8x16.add_sat_u
            0xdd => Some((0x90, false)), // i16x8.add_sat_u
            0xde => Some((0x79, false)), // i8x16.max_u
            0xdf => Some((V128_ANDNOT, true)),
            0xe0 => Some((0x7b, false)), // i8x16.avgr_u
            0xe3 => Some((0x9b, false)), // i16x8.avgr_u
            0xe8 => Some((0x72, false)), // i8x16.sub_sat_s
            0xe9 => Some((0x92, false)), // i16x8.sub_sat_s
            0xea => Some((0x96, false)), // i16x8.min_s
            0xeb => Some((V128_OR, false)),
            0xec => Some((0x6f, false)), // i8x16.add_sat_s
            0xed => Some((0x8f, false)), // i16x8.add_sat_s
            0xee => Some((0x98, false)), // i16x8.max_s
            0xef => Some((V128_XOR, false)),
            0xf5 => Some((0xba, false)), // i32x4.dot_i16x8_s
            0xf8 => Some((0x71, false)), // i8x16.sub
            0xf9 => Some((0x91, false)), // i16x8.sub
            0xfa => Some((0xb1, false)), // i32x4.sub
            0xfb => Some((0xd1, false)), // i64x2.sub
            0xfc => Some((0x6e, false)), // i8x16.add
            0xfd => Some((0x8e, false)), // i16x8.add
            0xfe => Some((0xae, false)), // i32x4.add
            _ => None,
        };
        if let Some((code, swap)) = simple {
            self.lanes2(d, V0, code, swap);
            return;
        }
        match op {
            // PMULHUW, PMULHW: the 32-bit products' high halves.
            0xe4 | 0xe5 => {
                let (lo, hi) = if op == 0xe4 { (0xbe, 0xbf) } else { (0xbc, 0xbd) };
                self.f.local_get(d);
                self.f.local_get(V0);
                self.f.simd(lo);
                self.f.local_set(V1);
                self.f.local_get(d);
                self.f.local_get(V0);
                self.f.simd(hi);
                self.f.local_set(V2);
                self.f.local_get(V1);
                self.f.local_get(V2);
                self.f.i8x16_shuffle(word_lanes([1, 3, 5, 7, 9, 11, 13, 15]));
                self.f.local_set(d);
            }
            // PMULUDQ: the even dwords' 64-bit products.
            _ => {
                let low = u128::from(0xffff_ffffu64) | (u128::from(0xffff_ffffu64) << 64);
                self.f.local_get(d);
                self.f.v128_const(low);
                self.f.simd(V128_AND);
                self.f.local_get(V0);
                self.f.v128_const(low);
                self.f.simd(V128_AND);
                self.f.simd(0xd5); // i64x2.mul
                self.f.local_set(d);
            }
        }
    }
}
